#!/usr/bin/env python3
"""
Replays the crashes of a campaign in Docker and adds the new ones to faults.csv:

    python3 scripts/analysis/findings/crashes.py RESULTS_DIR FINDINGS_DIR

Crashes with the same top three frames in their AddressSanitizer reports are one observation, observations on the same
memory are one fault. FINDINGS_DIR/cache/ keeps the reports, so that a later run only replays new crashes.
"""

import collections
import concurrent.futures
import hashlib
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from faults import PFBENCH, Findings, subject_of

FRAME = re.compile(r"\s*#(\d+) 0x[0-9a-f]+ (?:in (.+?) (\S+) )?\s*\((/[^()]+)\+(0x[0-9a-f]+)\)")
SYSTEM_MODULE = re.compile(r"/(?:usr/)?lib(?:64|32)?/")
RUNTIME_FUNCTION = re.compile(r"__(?:asan|interceptor|sanitizer|ubsan|lsan|interception|libc_|GI_|assert|gnu_cxx::)|"
                              r"std::|operator (?:new|delete)|(?:malloc|calloc|realloc|free|abort|raise|_start)$")


def replay(archive, cache):
    """The name, input, trees (of Fandango) and report of each crash. The report is empty if it does not reproduce."""
    target, fuzzer = re.match(r"out-(.+)-(\w+)_", archive.name).groups()
    image = f"{target}-fandango" if fuzzer == "fandango" else target
    with tempfile.TemporaryDirectory() as temporary:
        crashes, output = Path(temporary, "crashes"), Path(temporary, "output")
        with tarfile.open(archive) as tar:
            for member in tar:
                if "/replayable-crashes" in member.name and "/id:" in member.name:
                    member.name = member.name.split("/", 1)[1]
                    tar.extract(member, crashes, filter="data")
        paths = sorted(crashes.glob("replayable-crashes/id:*"))
        inputs = [path.read_bytes() for path in paths]
        reports = [cache / image / f"{hashlib.sha1(data).hexdigest()}.txt" for data in inputs]
        for path, report in zip(paths, reports):
            if report.exists():
                path.unlink()
        if any(path.exists() for path in paths):
            output.mkdir()
            output.chmod(0o777)  # the user in the image can be another one
            run_in_image(image, subject_of(target), crashes, output)
            (cache / image).mkdir(parents=True, exist_ok=True)
        for path, report in zip(paths, reports):
            if not report.exists():
                new_report = output / f"{path.name}.txt"
                report.write_bytes(new_report.read_bytes() if new_report.exists() else b"")
        trees = [crashes / "replayable-crashes-trees" / f"{path.name}.json.gz" for path in paths]
        return [(path.name, data, tree.read_bytes() if tree.exists() else b"", report.read_text(errors="replace"))
                for path, data, tree, report in zip(paths, inputs, trees, reports)]


def run_in_image(image, subject, crashes, output):
    mounts = (f"{Path(__file__).resolve().with_name('replay.py')}:/opt/replay.py:ro",
              f"{PFBENCH.parent}/fandango-driver/src:/opt/driver:ro", f"{subject}:/opt/subject:ro",
              f"{crashes}:/opt/crashes:ro", f"{output}:/opt/output")
    command = "set -a; for file in /opt/subject/{,fan-specs/}*.env; do source $file; done; python3 /opt/replay.py"
    subprocess.run(["docker", "run", "--rm", *(f"--volume={mount}" for mount in mounts), image, "bash", "-c", command],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def own_frames(text):
    """The function and place of the frames in the target's own code, from the first stack trace in the text."""
    trace = []
    for line in text.splitlines():
        frame = FRAME.match(line)
        if frame and (not trace or int(frame[1]) >= int(trace[-1][1])):
            trace.append(frame)
        elif trace:
            break
    has_places = any(frame[3] and frame[3][:2] != "??" for frame in trace)
    own = []
    for _, function, place, module, offset in (frame.groups() for frame in trace):
        function, place = re.sub(r"\(.*", "", function or ""), place or "??"
        if SYSTEM_MODULE.match(module) or RUNTIME_FUNCTION.match(function) or has_places and place[:2] == "??":
            continue
        function = function or f"{Path(module).name}+{offset}"
        if not own or own[-1][0] != function:  # a recursive function counts once
            own.append((function, place))
    return own


def error_of(text):
    return re.search(r"ERROR: AddressSanitizer: ([\w-]+)", text)[1]


def key_of(text):
    return " < ".join(function for function, _ in own_frames(text)[:3]) or f"no frame in the target ({error_of(text)})"


def memory_of(text):
    """What identifies the memory of the faulty access: where it was allocated and freed, or the local variable."""
    def places(heading):
        start = re.search(f"{heading} by thread.*\n", text)
        frames = own_frames(text[start.end():]) if start else []
        return tuple(f"{function} {Path(place).name.rsplit(':', 1)[0]}" for function, place in frames[:3])

    error, function = error_of(text), key_of(text).split(" < ")[0]
    allocated, freed = places("allocated"), places("freed")
    if allocated and (freed or error == "heap-buffer-overflow"):
        return error, allocated, freed or function
    variable = re.search(r"in stack of thread.*\n\s*#0 \S+ in ([^\n(]+)[\s\S]*?'(\w+)'.*<== Memory access", text)
    if variable:
        return error, *variable.groups(), "after-return" in error or function
    return None


def main():
    results, directory = map(Path, sys.argv[1:])
    archives = sorted(results.glob("results-*/out-*.tar.gz"))
    groups, not_reproduced = collections.defaultdict(list), collections.Counter()
    with concurrent.futures.ThreadPoolExecutor(2) as executor:
        replays = [executor.submit(replay, archive, directory / "cache/reports") for archive in archives]
        for archive, replayed in zip(archives, replays):
            target, fuzzer = re.match(r"out-(.+)-(\w+)_", archive.name).groups()
            try:
                crashes = replayed.result()
            except (subprocess.CalledProcessError, tarfile.TarError, EOFError) as error:
                print(f"SKIPPED {archive.name}, run again later: ...{str(error)[-80:]}")
                continue
            for name, session, tree, report in crashes:
                if report:
                    groups[target, key_of(report)].append((fuzzer, f"{archive.name}, {name}\n{report}", session, tree))
                else:
                    not_reproduced[f"{fuzzer} on {target}"] += 1

    findings = Findings(directory)  # only now, as somebody may have edited it during the replays
    memories = collections.defaultdict(set)
    for (target, key), observation in findings.observations.items():
        if "-C" in observation["id"]:
            memories[target, key].add(memory_of((findings.evidence(observation) / "asan.txt").read_text()))
    for group, crashes in groups.items():
        memories[group] |= {memory_of(report) for _, report, _, _ in crashes}
        is_new = group not in findings.observations
        observation = findings.add(group[0], "C", group[1]) if is_new else findings.observations[group]
        _, report, session, tree = max(crashes, key=lambda crash: bool(crash[3]))  # prefer a crash with trees
        evidence = findings.evidence(observation)
        if is_new or tree and not (evidence / "session.tree.json.gz").exists():
            (evidence / "asan.txt").write_text(report)
            (evidence / "session.raw").write_bytes(session)
            if tree:
                (evidence / "session.tree.json.gz").write_bytes(tree)
        if is_new:
            duplicates = [other for other_group, other in findings.observations.items()
                          if other_group[0] == group[0] and memories[other_group] & memories[group] - {None}]
            findings.assign(observation, duplicates, f"{error_of(report)} in {key_of(report).split(' < ')[0]}")
        findings.credit(observation, {fuzzer for fuzzer, *_ in crashes})
    findings.save()
    print("Not reproduced, so in no list:", ", ".join(f"{count} of {where}" for where, count in not_reproduced.items()))


if __name__ == "__main__":
    main()
