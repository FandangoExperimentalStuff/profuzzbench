"""Prints how long each fuzzer needed to reach the final coverage of the best other fuzzer, as a Markdown table.

    python3 scripts/analysis/time_to_coverage.py RESULTS_DIR [--metric b_abs|l_abs]

RESULTS_DIR holds one results-<subject>/ directory per subject with the archives out-<subject>-<fuzzer>_<run>.tar.gz,
as the campaigns write them. For each run, it reads cov_over_time.csv and the start time from fuzzer_stats. Per subject
and fuzzer, the target is the highest median final coverage among the other fuzzers of the subject; the table shows
the median minutes over the fuzzer's runs until a run reached it, or ">24h" if fewer than half of the runs did.
"""

from __future__ import annotations

import argparse
import csv
import io
import pathlib
import re
import statistics
import sys
import tarfile
from collections import defaultdict

ARCHIVE = re.compile(r"^out-(?P<subject>.+)-(?P<fuzzer>[^-_]+)_(?P<run>\d+)\.tar\.gz$")


def read_run(archive: pathlib.Path) -> tuple[list[dict], int] | None:
    """The rows of cov_over_time.csv and the start time of the run; None if either is missing."""
    rows, start_time = None, None
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            name = member.name.rsplit("/", 1)[-1]
            if member.name.count("/") != 1 or name not in ("cov_over_time.csv", "fuzzer_stats"):
                continue
            text = tar.extractfile(member).read().decode(errors="replace")
            if name == "cov_over_time.csv":
                rows = list(csv.DictReader(io.StringIO(text)))
            else:
                match = re.search(r"^start_time\s*:\s*(\d+)", text, re.MULTILINE)
                start_time = int(match.group(1)) if match else None
            if rows is not None and start_time is not None:
                break
    if not rows or start_time is None:
        return None
    return rows, start_time


def minutes_to_reach(rows: list[dict], start_time: int, metric: str, coverage: float) -> float:
    """The minutes after the start at which the run first reached the coverage; infinity if it never did."""
    for row in rows:
        if int(row[metric]) >= coverage:
            return (int(row["Time"]) - start_time) / 60
    return float("inf")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("results", type=pathlib.Path)
    parser.add_argument("--metric", default="b_abs", choices=("b_abs", "l_abs"), help="branches (default) or lines")
    arguments = parser.parse_args()
    metric = arguments.metric

    runs: dict[tuple[str, str], list[tuple[list[dict], int]]] = defaultdict(list)
    for archive in sorted(arguments.results.glob("results-*/out-*.tar.gz")):
        match = ARCHIVE.match(archive.name)
        if not match:
            continue
        run = read_run(archive)
        if run is None:
            print(f"skipped {archive}: no cov_over_time.csv or start time", file=sys.stderr)
            continue
        runs[(match["subject"], match["fuzzer"])].append(run)

    final_medians = {key: statistics.median(int(rows[-1][metric]) for rows, _ in key_runs)
                     for key, key_runs in runs.items()}
    subjects = sorted({subject for subject, _ in runs})
    fuzzers = sorted({fuzzer for _, fuzzer in runs})

    print(f"Minutes until reaching the final coverage of the best other fuzzer ({metric}), "
          f"median over all runs of each fuzzer; >24h: fewer than half of the runs reached it\n")
    print("| Subject | " + " | ".join(fuzzers) + " |")
    print("|---|" + "---|" * len(fuzzers))
    for subject in subjects:
        cells = []
        for fuzzer in fuzzers:
            others = [final_medians[(subject, other)] for other in fuzzers
                      if other != fuzzer and (subject, other) in final_medians]
            if (subject, fuzzer) not in runs or not others:
                cells.append("–")
                continue
            median = statistics.median(minutes_to_reach(rows, start, metric, max(others))
                                       for rows, start in runs[(subject, fuzzer)])
            cells.append(">24h" if median == float("inf") else f"{median:.0f}")
        print(f"| {subject} | " + " | ".join(cells) + " |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
