#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import queue
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path

PFBENCH = Path(__file__).resolve().parents[3]
MEASURE_ARCHIVE_COVERAGE = PFBENCH / "scripts" / "analysis" / "coverage" / "measure_archive_coverage.sh"
COVERAGE_NAMES = ("cov_over_time.csv", "cov_over_time_lines.json", "cov_over_time_html")
ARCHIVE_NAME = re.compile(r"^out-(?P<target>.+)-(?P<fuzzer>aflnet|stateafl|fandango)_\d+\.tar\.gz$")
MEASUREMENTS_DIRECTORY_NAME = ".remeasure"


class ResultArchive:
    def __init__(self, path: Path, target: str, fuzzer: str) -> None:
        self.path = path
        self.target = target
        self.fuzzer = fuzzer

    @property
    def image(self) -> str:
        return self.target if self.fuzzer == "aflnet" else f"{self.target}-{self.fuzzer}"

    def subject(self) -> str:
        key = re.sub(r"[^a-z0-9]", "", self.target)
        for env in (PFBENCH / "subjects").glob("*/*/coverage-replay.env"):
            if re.sub(r"[^a-z0-9]", "", env.parent.name.lower()) == key:
                return str(env.parent.relative_to(PFBENCH / "subjects"))
        raise KeyError(f"no subject with coverage-replay.env for target {self.target}")

    def copy_with_coverage(self, measured: Path, destination: Path) -> None:
        """Writes the archive to destination with the coverage files replaced by those in measured."""
        with tarfile.open(self.path) as source, tarfile.open(destination, "w:gz", compresslevel=6) as copy:
            top = ""
            for member in source:
                top = top or Path(member.name).parts[0]
                if Path(member.name).relative_to(top).parts[:1] in [(name,) for name in COVERAGE_NAMES]:
                    continue
                copy.addfile(member, source.extractfile(member) if member.isfile() else None)
            for name in COVERAGE_NAMES:
                copy.add(measured / name, arcname=f"{top}/{name}")


class CampaignRemeasure:
    """
    Measures the coverage of each result archive of the input directory again and writes the archive, with the new
    coverage files, to the same place in the output directory; archives already there are left as they are. The
    measured files and the log of each archive stay in .remeasure/ of the output directory.
    """

    def __init__(self, input_directory: Path, output_directory: Path, cores: list[int], sibling_offset: int) -> None:
        self.input_directory = input_directory
        self.output_directory = output_directory
        self.cores = cores
        self.sibling_offset = sibling_offset
        self._print_lock = threading.Lock()

    def output_of(self, path: Path) -> Path:
        return self.output_directory / path.relative_to(self.input_directory)

    def measurements_of(self, archive: ResultArchive) -> Path:
        relative = archive.path.relative_to(self.input_directory)
        return self.output_directory / MEASUREMENTS_DIRECTORY_NAME / relative.parent / relative.name.removesuffix(".tar.gz")

    def pending_archives(self) -> list[ResultArchive]:
        archives = []
        for path in sorted(self.input_directory.rglob("out-*.tar.gz")):
            match = ARCHIVE_NAME.match(path.name)
            if match is not None and not self.output_of(path).exists():
                archives.append(ResultArchive(path, match["target"], match["fuzzer"]))
        return archives

    def copy_other_files(self) -> None:
        for path in self.input_directory.rglob("*"):
            if path.is_file() and not ARCHIVE_NAME.match(path.name) and not self.output_of(path).exists():
                self.output_of(path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, self.output_of(path))

    def run(self) -> None:
        self.copy_other_files()
        waiting: queue.Queue[ResultArchive] = queue.Queue()
        for archive in self.pending_archives():
            waiting.put(archive)
        self._report(f"{waiting.qsize()} archives to measure on cores {self.cores}")
        workers = [threading.Thread(target=self._work_on, args=(core, waiting)) for core in self.cores]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()

    def _work_on(self, core: int, waiting: queue.Queue[ResultArchive]) -> None:
        while True:
            try:
                archive = waiting.get_nowait()
            except queue.Empty:
                return
            self._remeasure(archive, core)

    def _remeasure(self, archive: ResultArchive, core: int) -> None:
        destination = self.output_of(archive.path)
        measured = self.measurements_of(archive)
        measured.mkdir(parents=True, exist_ok=True)
        log_path = measured.parent / f"{measured.name}.log"
        started = time.monotonic()
        self._report(f"START  {archive.path.relative_to(self.input_directory)} core={core} image={archive.image}")
        command = [str(MEASURE_ARCHIVE_COVERAGE), archive.subject(), archive.image, str(archive.path), str(measured)]
        environment = {**os.environ, "COVERAGE_CPUSET": f"{core},{core + self.sibling_offset}"}
        with log_path.open("w") as log:
            completed = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, env=environment)
        if completed.returncode != 0 or not all((measured / name).exists() for name in COVERAGE_NAMES):
            self._report(f"FAILED {archive.path.name}, see {log_path}")
            return
        unfinished = measured.parent / f"{measured.name}.tar.gz.unfinished"
        archive.copy_with_coverage(measured, unfinished)
        destination.parent.mkdir(parents=True, exist_ok=True)
        os.replace(unfinished, destination)
        last_row = (measured / "cov_over_time.csv").read_text().strip().splitlines()[-1]
        self._report(f"DONE   {archive.path.name} {(time.monotonic() - started) / 60:.0f} min, last row {last_row}")

    def _report(self, line: str) -> None:
        with self._print_lock:
            print(f"[{time.strftime('%Y-%m-%dT%H:%M:%S')}] {line}", flush=True)


def cores_of(text: str) -> list[int]:
    cores: list[int] = []
    for part in filter(None, text.split(",")):
        first, _, last = part.partition("-")
        cores.extend(range(int(first), int(last or first) + 1))
    return [core for core in cores if core != 0]


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Measures the coverage of every result archive in INPUT again with measure_archive_coverage.sh of "
                    "the working tree, in the image of its fuzzer, and writes the archive with the new cov_over_time.csv, "
                    "_lines.json and _html/ to the same place in OUTPUT; the other files of INPUT are copied. "
                    "Archives already in OUTPUT are skipped, so a stopped run goes on where it stopped.")
    parser.add_argument("input", type=Path, help="results directory of a campaign, e.g. results/campaign-1")
    parser.add_argument("output", type=Path, help="directory for the remeasured results")
    parser.add_argument("--cores", default="1-14", help="cores to run the replays on, one replay per core; never core 0")
    parser.add_argument("--sibling-offset", type=int, default=16, help="CPU number of a core's hyperthread sibling")
    options = parser.parse_args(arguments)
    CampaignRemeasure(options.input.resolve(), options.output.resolve(), cores_of(options.cores),
                      options.sibling_offset).run()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
