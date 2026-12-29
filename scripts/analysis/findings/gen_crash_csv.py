"""
Replays the saved crashes of a campaign and writes those that AddressSanitizer confirms to CRASHES_CSV:

    python3 scripts/analysis/findings/gen_crash_csv.py RESULTS_DIR CRASHES_CSV
    python3 scripts/analysis/findings/gen_crash_csv.py RESULTS_DIR CRASHES_CSV --run live555-fandango_1 [--report DIR]

Crashes with the same top three functions count as one. A run without confirmed crashes gets a row with an empty crash.
Runs that are already in CRASHES_CSV are skipped. With --run, only this run is replayed, and its rows are replaced.
"""

import argparse
import collections
import concurrent.futures
import csv
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

PFBENCH = Path(__file__).resolve().parents[3]
SAVED = re.compile(r"[^/]+/(replayable-crashes(?:-trees)?/id:.*)")
FRAME = re.compile(r"\s*#(\d+) 0x[0-9a-f]+ in ([^\s(]+).*\((/[^()]+)\+0x[0-9a-f]+\)")
NOT_THE_SERVER = re.compile(r"__|std::|operator$|_start$|(malloc|calloc|realloc|free|abort|raise|ctime|strncpy|"
                            r"v?sn?printf|printf_common)$")
ARCHIVE = re.compile(r"out-(.+)-(\w+)_(\d+)\.tar\.gz")
IMAGE_ENDINGS = {"aflnet": "", "stateafl": "", "chatafl": "", "fandango": "-fandango"}
COLUMNS = ("target", "fuzzer", "run", "crash", "count", "example")


def replay(archive, report_directory):
    """The rows of a run. Writes the reports of its confirmed crashes to the report directory, if there is one."""
    target, fuzzer, run = ARCHIVE.fullmatch(archive.name).groups()
    with tarfile.open(archive) as tar:
        files = {match[1]: tar.extractfile(member).read() for member in tar if (match := SAVED.match(member.name))}
    reports = {}
    if any(name.startswith("replayable-crashes/") for name in files):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory, "output")
            output.mkdir()
            output.chmod(0o777)  # the user in the image can be another one
            for name, data in files.items():
                path = Path(directory, "crashes", name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            run_in_image(target + IMAGE_ENDINGS[fuzzer], target, directory)
            reports = {path.name[:-len(".txt")]: path.read_text(errors="replace") for path in sorted(output.iterdir())}
    if report_directory:
        report_directory.mkdir(parents=True, exist_ok=True)
        for name, report in reports.items():
            (report_directory / f"{name}.txt").write_text(report)
    crashes = collections.defaultdict(list)
    for name, report in reports.items():
        crashes[crash_of(report)].append(name)
    return [dict(zip(COLUMNS, (target, fuzzer, run, crash, len(names), *names[:1])))
            for crash, names in sorted(crashes.items()) or [("", [])]]


def run_in_image(image, target, directory):
    subject = next(path for path in PFBENCH.glob("subjects/*/*")
                   if path.name.lower().replace("-", "") == target.replace("-", ""))
    volumes = [f"{Path(__file__).resolve().with_name('replay.py')}:/opt/replay.py:ro", f"{subject}:/opt/subject:ro",
               f"{PFBENCH.parent}/fandango-driver/src:/opt/driver:ro",
               f"{directory}/crashes:/opt/crashes:ro", f"{directory}/output:/opt/output"]
    command = "set -a; for file in /opt/subject/{,fan-specs/}*.env; do source $file; done; python3 /opt/replay.py"
    subprocess.run(["docker", "run", "--rm", *(f"--volume={volume}" for volume in volumes), image, "bash", "-c",
                    command], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                   errors="replace")


def crash_of(report):
    """The kind of error and the top three functions of the server."""
    functions, last = [], -1
    for number, function, module in FRAME.findall(report):
        if int(number) < last:
            break  # the next stack trace, e.g., where the memory was freed
        last = int(number)
        if not NOT_THE_SERVER.match(function) and not re.match(r"/(usr/)?lib", module) and function not in functions:
            functions.append(function)
    return f"{re.search(r'AddressSanitizer: ((attempting )?[^ ]+)', report)[1]} in {' < '.join(functions[:3]) or '?'}"


def read(path):
    """The rows of each run in the file."""
    runs = collections.defaultdict(list)
    if path.exists():
        with path.open(newline="") as file:
            for row in csv.DictReader(file):
                runs[row["target"], row["fuzzer"], row["run"]].append(row)
    return runs


def write(path, runs):
    """Replaces the file in one step, so that it stays complete if the script is stopped."""
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_name(f"{path.name}.new")
    with new.open("w", newline="") as file:
        writer = csv.DictWriter(file, COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for _, rows in sorted(runs.items(), key=lambda item: (*item[0][:2], int(item[0][2]))):
            writer.writerows(rows)
    os.replace(new, path)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("results", type=Path)
    parser.add_argument("crashes", type=Path)
    parser.add_argument("--run", help="replay only this run, also if it is already in the file")
    parser.add_argument("--report", type=Path, metavar="DIR", help="write the reports of the run to DIR, needs --run")
    parser.add_argument("--jobs", type=int, default=4, help="runs that are replayed at the same time (default: 4)")
    arguments = parser.parse_args()
    if arguments.report and not arguments.run:
        parser.error("--report needs --run")
    archives = {ARCHIVE.fullmatch(path.name).groups(): path
                for path in sorted(arguments.results.glob("results-*/out-*.tar.gz"))}
    runs = read(arguments.crashes)
    if arguments.run:
        archives = {run: path for run, path in archives.items() if path.name == f"out-{arguments.run}.tar.gz"}
        if not archives:
            parser.error(f"no archive of the run {arguments.run}")
    else:
        archives = {run: path for run, path in archives.items() if run not in runs}
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(arguments.jobs) as executor:
        replays = {executor.submit(replay, path, arguments.report): run for run, path in archives.items()}
        for future in concurrent.futures.as_completed(replays):
            run = replays[future]
            try:
                runs[run] = future.result()
            except (subprocess.CalledProcessError, tarfile.TarError, EOFError) as error:
                message = (getattr(error, "stderr", None) or str(error)).strip()[-300:]
                print(f"FAILED {archives[run].name}, its rows are unchanged: {message}")
                failed += 1
                continue
            write(arguments.crashes, runs)
            print(f"{archives[run].name}: {sum(bool(row['crash']) for row in runs[run])} different crashes")
    sys.exit(f"{failed} of {len(archives)} runs failed" if failed else 0)


if __name__ == "__main__":
    main()
