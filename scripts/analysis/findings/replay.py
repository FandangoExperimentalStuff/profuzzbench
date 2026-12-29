"""
Runs in the image of a target (Python 3.8), started by gen_crash_csv.py with the variables of the target's .env files.
Replays /opt/crashes and writes the AddressSanitizer reports to /opt/output/<crash>.txt.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

ENV = {**os.environ, "PYTHONPATH": "/opt/driver"}
CRASHES, OUTPUT = Path("/opt/crashes/replayable-crashes"), Path("/opt/output")
TREES = Path("/opt/crashes/replayable-crashes-trees")
SPEC = next(Path("/opt/subject/fan-specs").glob("*-adapted.fan"))
REPORTS = Path("/tmp/crash-reports")  # not in a home directory, as some targets clean theirs before each session
CHROOTED_REPORTS = [f"{root}{REPORTS}" for root in ("/home/ubuntu/ftpshare", "/home/fuzzing")]
COLLECT = "; ".join(f"cp -p {directory}/* {REPORTS}/ 2>/dev/null" for directory in CHROOTED_REPORTS)
PYTHON = next(path for name in ("fandango", "driver") for path in Path("/home/ubuntu").glob(f"{name}/bin/python"))
SYMBOLIZER = shutil.which("llvm-symbolizer") or next(map(str, Path("/usr/bin").glob("llvm-symbolizer-*")), "false")

# coverage-replay.env describes the build for coverage, <target>-gcov. The one for fuzzing lies next to it
WORKDIR = Path(ENV["WORKDIR"])
BUILD_SUFFIX = "-fandango" if any(WORKDIR.glob("*-fandango")) else ""
SERVER_DIRECTORY, SETUP, SERVER = (re.sub("-g?cov", BUILD_SUFFIX, ENV[name]) for name in ("GCOV_DIR", "SETUP", "SUT"))


def replay(crashes, attempt):
    """
    Replays the crashes and writes their reports; returns those without one. Sessions of Fandango are played from their
    trees as recorded, through the parties of the grammar, e.g., with the data connections of FTP. Later attempts wait
    longer. Every second one stops the server right after the last message.
    """
    shutil.rmtree(REPORTS, ignore_errors=True)
    corpus = REPORTS / "in" / CRASHES.name
    corpus.mkdir(parents=True)
    REPORTS.chmod(0o777)  # a server that gave up its rights writes there, too
    for number, crash in enumerate(crashes):  # the driver plays them by their time
        shutil.copy(crash, corpus)
        os.utime(corpus / crash.name, (number, number))
    options = []
    if TREES.exists():
        shutil.copytree(TREES, corpus.parent / TREES.name)
        options = ["--spec", str(SPEC)]
    options += ["--local-port", ENV["LOCAL_PORT"]] if ENV.get("LOCAL_PORT") else []
    chroots = " ".join(CHROOTED_REPORTS)
    # The n-th start of the server writes the report <n>.<pid>
    script = (f"echo >> {REPORTS}/.starts; mkdir -p {chroots} 2>/dev/null; chmod a+rwx {chroots} 2>/dev/null; "
              f'export ASAN_OPTIONS="$ASAN_OPTIONS:handle_abort=1:log_path={REPORTS}/$(wc -l < {REPORTS}/.starts)"; '
              f"exec {SERVER}")
    subprocess.run([PYTHON, "-m", "fandango_driver", "replay", "--corpus", corpus, "--out", REPORTS / "out",
                    "--endpoint", ENV["ENDPOINT"], "--executor", "plain", "-t", "60000", "-D", ENV["INIT_WAIT_US"],
                    "-W", str(max(int(ENV["FIRST_RESPONSE_MS"]), 1000 * (attempt > 1))), "-w", ENV["FOLLOW_UP_US"],
                    "-K", "--kill-signal", "TERM", "--exit-grace-ms", ENV["EXIT_GRACE_MS"] if attempt % 2 else "0",
                    "-c", f"{COLLECT}; {ENV['CLEANUP'] or ':'}", *options, "--", "bash", "-c", script],
                   cwd=WORKDIR / SERVER_DIRECTORY, env=ENV, check=True)
    subprocess.run(COLLECT, shell=True)
    for number, crash in enumerate(crashes, 1):
        texts = [path.read_text(errors="replace") for path in sorted(REPORTS.glob(f"{number}.*"), key=os.path.getmtime)]
        if texts and "#0 " in texts[0]:  # else the server was stopped while it wrote the report
            (OUTPUT / f"{crash.name}.txt").write_text(symbolized(texts[0]))
    return [crash for crash in crashes if not (OUTPUT / f"{crash.name}.txt").exists()]


def symbolized(report):
    """The report with the function, file and line of each frame."""
    lines = []
    for line in report.splitlines():
        frame = re.match(r"(\s*#\d+ 0x[0-9a-f]+)\s.*?\((/[^()]+)\+(0x[0-9a-f]+)\)", line)
        if frame is None:
            lines.append(line)
            continue
        output = subprocess.run([SYMBOLIZER, f"--obj={frame[2]}", frame[3]], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL).stdout.decode(errors="replace").split("\n")
        # The function and the place of each inlined call take two lines
        names = [f"{function} {place}" for function, place in zip(output[::2], output[1::2]) if function]
        lines += [f"{frame[1]} in {name} ({frame[2]}+{frame[3]})" for name in names if names[0][:2] != "??"] or [line]
    return "\n".join(lines) + "\n"


subprocess.run(SETUP or ":", shell=True, cwd=WORKDIR / SERVER_DIRECTORY)
remaining = sorted(CRASHES.iterdir())
for attempt in (1, 2, 3):
    remaining = replay(remaining, attempt) if remaining else []
