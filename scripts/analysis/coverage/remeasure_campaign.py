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
MEASURE_QUEUE_COVERAGE = PFBENCH / "scripts" / "analysis" / "coverage" / "measure-queue-coverage.sh"
DRIVER_SOURCE = PFBENCH.parent / "fandango-driver" / "src"
SESSIONS_PER_SAMPLE = 5
COVERAGE_PREFIX = "cov_over_time"
MEASURE_IN_CONTAINER = f"""
set -eu
for DRIVER_PYTHON in /home/ubuntu/driver/bin/python /home/ubuntu/fandango/bin/python; do
  if [ -x "$DRIVER_PYTHON" ]; then break; fi
done
export DRIVER_PYTHON
EXTRACTED=$(mktemp -d)
tar -xzf /opt/archive.tar.gz -C "$EXTRACTED" --wildcards "*/replayable-queue/*" "*/fuzzer_stats"
tar -xzf /opt/archive.tar.gz -C "$EXTRACTED" --wildcards "*/replayable-queue-trees/*" 2>/dev/null || true
QUEUE=$(find "$EXTRACTED" -type d -name replayable-queue | head -1)
measure-queue-coverage "$QUEUE" /opt/output/cov_over_time.csv {SESSIONS_PER_SAMPLE}
if tar -tzf /opt/archive.tar.gz | grep -q "/cov_over_time_with_seeds.csv$"; then
  measure-queue-coverage "$QUEUE" /opt/output/cov_over_time_with_seeds.csv {SESSIONS_PER_SAMPLE} with-seeds
fi
"""
ARCHIVE_NAME = re.compile(r"^out-(?P<target>.+)-(?P<fuzzer>aflnet|stateafl|fandango|chatafl)_\d+\.tar\.gz$")
MEASUREMENTS_DIRECTORY_NAME = ".remeasure"


class ResultArchive:
    def __init__(self, path: Path, target: str, fuzzer: str) -> None:
        self.path = path
        self.target = target
        self.fuzzer = fuzzer

    @property
    def image(self) -> str:
        return self.target if self.fuzzer == "aflnet" else f"{self.target}-{self.fuzzer}"

    def subject_directory(self) -> Path:
        key = re.sub(r"[^a-z0-9]", "", self.target)
        for env in (PFBENCH / "subjects").glob("*/*/coverage-replay.env"):
            if re.sub(r"[^a-z0-9]", "", env.parent.name.lower()) == key:
                return env.parent
        raise KeyError(f"no subject with coverage-replay.env for target {self.target}")

    def measure_command(self, measured: Path, cpuset: str) -> list[str]:
        """Runs measure-queue-coverage of the working tree on the archive's queue in its fuzzer's image, as its run did
        at the end, with the driver and the specs of the working tree; also with the seeds if the archive holds a
        coverage with the seeds."""
        subject = self.subject_directory()
        return ["docker", "run", "--rm", f"--cpuset-cpus={cpuset}",
                "-v", f"{subject / 'coverage-replay.env'}:/opt/coverage-replay.env:ro",
                "-v", f"{MEASURE_QUEUE_COVERAGE}:/home/ubuntu/experiments/measure-queue-coverage:ro",
                "-v", f"{self.path.resolve()}:/opt/archive.tar.gz:ro",
                "-v", f"{DRIVER_SOURCE}:/opt/driver:ro",
                "-v", f"{subject / 'fan-specs'}:/opt/fan-specs:ro",
                "-v", f"{measured.resolve()}:/opt/output",
                "-e", "PYTHONPATH=/opt/driver",
                "-e", "COVERAGE_REPLAY_ENV=/opt/coverage-replay.env",
                "-e", "SIDE_PARTY_SPEC=/opt/fan-specs/" + self.spec_name(subject),
                self.image, "/bin/bash", "-c", MEASURE_IN_CONTAINER]

    @staticmethod
    def spec_name(subject: Path) -> str:
        specs = sorted(path.name for path in (subject / "fan-specs").glob("*.fan"))
        return specs[0] if specs else ""

    def copy_with_coverage(self, measured: Path, destination: Path) -> None:
        """Writes the archive to destination with each coverage file and directory replaced by the one in measured."""
        replaced = {path.name for path in measured.iterdir() if path.name.startswith(COVERAGE_PREFIX)}
        with tarfile.open(self.path) as source, tarfile.open(destination, "w:gz", compresslevel=6) as copy:
            top = ""
            for member in source:
                top = top or Path(member.name).parts[0]
                relative_parts = Path(member.name).relative_to(top).parts
                if relative_parts and relative_parts[0] in replaced:
                    continue
                copy.addfile(member, source.extractfile(member) if member.isfile() else None)
            for name in sorted(replaced):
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
        command = archive.measure_command(measured, f"{core},{core + self.sibling_offset}")
        with log_path.open("w") as log:
            completed = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
        if completed.returncode != 0 or not (measured / "cov_over_time.csv").exists():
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
        description="Measures the coverage of every result archive in INPUT again with measure-queue-coverage of the "
                    "working tree, in the image of its fuzzer, as the run did at its end, also with the seeds where "
                    "the archive has a coverage with them, "
                    "and writes the archive with the new coverage files to the same place in OUTPUT; the other files "
                    "of INPUT are copied. "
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
