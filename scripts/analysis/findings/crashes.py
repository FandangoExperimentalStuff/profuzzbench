"""
Replays the saved crashes of all fuzzers in Docker and lists those that AddressSanitizer confirms:

    python3 scripts/analysis/findings/crashes.py RESULTS_DIR FAULTS_DIR

Writes one row per run and distinct crash to FAULTS_DIR/crashes.csv, or a row without a crash if there is none.
Crashes with the same top three functions are the same. Reports are kept in FAULTS_DIR/reports, so it can be started again.
"""

import collections
import concurrent.futures
import csv
import hashlib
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


def replay(archive, reports):
    """The name and report of each saved crash. The report is empty if AddressSanitizer does not confirm the crash."""
    target, fuzzer = re.match(r"out-(.+)-(\w+)_", archive.name).groups()
    image = f"{target}-fandango" if fuzzer == "fandango" else target
    with tarfile.open(archive) as tar:
        files = {match[1]: tar.extractfile(member).read() for member in tar if (match := SAVED.match(member.name))}
    crashes = {Path(name).name: reports / image / f"{hashlib.sha1(data).hexdigest()}.txt"
               for name, data in files.items() if name.startswith("replayable-crashes/")}
    new = {name for name, report in crashes.items() if not report.exists()}
    if new:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory, "output")
            output.mkdir()
            output.chmod(0o777)  # the user in the image can be another one
            for name, data in files.items():
                if Path(name).name.removesuffix(".json.gz") in new:
                    path = Path(directory, "crashes", name)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(data)
            run_in_image(image, target, directory)
            (reports / image).mkdir(parents=True, exist_ok=True)
            for name in new:
                report = output / f"{name}.txt"
                crashes[name].write_bytes(report.read_bytes() if report.exists() else b"")
    return {name: (report, report.read_text(errors="replace")) for name, report in sorted(crashes.items())}


def run_in_image(image, target, directory):
    subject = next(path for path in PFBENCH.glob("subjects/*/*")
                   if path.name.lower().replace("-", "") == target.replace("-", ""))
    volumes = [f"{Path(__file__).resolve().with_name('replay.py')}:/opt/replay.py:ro", f"{subject}:/opt/subject:ro",
               f"{PFBENCH.parent}/fandango-driver/src:/opt/driver:ro",
               f"{directory}/crashes:/opt/crashes:ro", f"{directory}/output:/opt/output"]
    command = "set -a; for file in /opt/subject/{,fan-specs/}*.env; do source $file; done; python3 /opt/replay.py"
    subprocess.run(["docker", "run", "--rm", *(f"--volume={volume}" for volume in volumes), image, "bash", "-c",
                    command], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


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


def main():
    results, faults = (Path(argument).resolve() for argument in sys.argv[1:])
    archives = sorted(results.glob("results-*/out-*.tar.gz"))
    rows, skipped = [], 0
    with concurrent.futures.ThreadPoolExecutor(4) as executor:
        replays = [executor.submit(replay, archive, faults / "reports") for archive in archives]
        for archive, future in zip(archives, replays):
            target, fuzzer, run = re.match(r"out-(.+)-(\w+)_(\d+)\.", archive.name).groups()
            try:
                crashes = future.result()
            except (subprocess.CalledProcessError, tarfile.TarError, EOFError) as error:
                print(f"SKIPPED {archive.name}, run again: {str(error)[-100:]}")
                skipped += 1
                continue
            distinct = collections.defaultdict(list)
            for name, (report, text) in crashes.items():
                if "#0 " in text:
                    distinct[crash_of(text)].append((name, report.relative_to(faults)))
            rows += [(target, fuzzer, run, crash, len(found), *found[0]) for crash, found in sorted(distinct.items())]
            rows += [] if distinct else [(target, fuzzer, run, "", 0, "", "")]
    faults.mkdir(parents=True, exist_ok=True)
    with (faults / "crashes.csv").open("w", newline="") as file:
        csv.writer(file).writerows([("target", "fuzzer", "run", "crash", "count", "example", "report"), *rows])
    sys.exit(f"{skipped} of {len(archives)} archives are missing in crashes.csv" if skipped else 0)


if __name__ == "__main__":
    main()
