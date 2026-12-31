"""
Prints the coverage table, and the branches covered in the code of forked-daapd that handles DAAP

    python3 scripts/analysis/coverage_table.py RESULTS_DIR [--metric b_abs|l_abs] [--latex]
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import pathlib
import re
import statistics
import sys
import tarfile

# The fuzzers Fandango is compared with: (name in the result archives, LaTeX macro)
BASELINES = (("aflnet", "\\AFLNET"), ("stateafl", "\\StateAFL"), ("chatafl", "\\ChatAFL"))
FANDANGO = ("fandango", "\\FANDANGO")
# Per target: its name in the result archives, its protocol and its name in the table
TARGETS = (("forked-daapd", "DAAP", "forked-daapd"), ("dcmtk", "DICOM", "DCMTK"), ("dnsmasq", "DNS", "dnsmasq"),
           ("tinydtls", "DTLS", "TinyDTLS"), ("bftpd", "FTP", "BFTPD"), ("lightftp", "FTP", "LightFTP"),
           ("proftpd", "FTP", "ProFTPD"), ("pure-ftpd", "FTP", "Pure-FTPd"), ("live555", "RTSP", "Live555"),
           ("kamailio", "SIP", "Kamailio"), ("exim", "SMTP", "Exim"), ("openssh", "SSH", "OpenSSH"),
           ("openssl", "TLS", "OpenSSL"))
# The code of forked-daapd that handles DAAP: the source files with one of these words in their name
DAAP_TARGET = "forked-daapd"
DAAP_FILE_WORDS = ("daap", "dmap")
MISSING = "[--]"
NOT_REACHED = "--"


def read_run(archive: pathlib.Path, coverage_file: str) -> tuple[list[dict], int] | None:
    """The rows of the coverage file and the start time of the run; None if either is missing."""
    rows, start_time = None, None
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            name = member.name.rsplit("/", 1)[-1]
            if member.name.count("/") != 1 or name not in (coverage_file, "fuzzer_stats"):
                continue
            text = tar.extractfile(member).read().decode(errors="replace")
            if name == coverage_file:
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


def print_text(lines: list[list[str]]) -> None:
    """Prints the lines of cells as a table, the first column left-aligned and the others right-aligned."""
    widths = [max(len(line[column]) for line in lines) for column in range(len(lines[0]))]
    for line in lines:
        print((line[0].ljust(widths[0]) + "".join(f"  {text:>{width}}" for text, width in zip(line[1:], widths[1:])))
              .rstrip())


def runs_of(results: pathlib.Path, target: str, fuzzer: str, coverage_file: str) -> list[tuple[list[dict], int]]:
    """The coverage rows and start time of every run of the fuzzer on the target that has both."""
    runs = []
    for archive in sorted((results / f"results-{target}").glob(f"out-{target}-{fuzzer}_[0-9]*.tar.gz")):
        run = read_run(archive, coverage_file)
        if run is None:
            print(f"skipped {archive}: no {coverage_file} or start time", file=sys.stderr)
            continue
        runs.append(run)
    return runs


def final_median(runs: list[tuple[list[dict], int]], metric: str) -> float | None:
    if not runs:
        return None
    return statistics.median(int(rows[-1][metric]) for rows, _ in runs)


def target_cells(results: pathlib.Path, target: str, metric: str) -> tuple[list[float | None], str, float | None]:
    """The final coverage of the baselines and Fandango, the time cell, and the final coverage with the seeds."""
    fandango_runs = runs_of(results, target, FANDANGO[0], "cov_over_time.csv")
    baseline_finals = [final_median(runs_of(results, target, fuzzer, "cov_over_time.csv"), metric)
                       for fuzzer, _ in BASELINES]
    reached = [final for final in baseline_finals if final is not None]
    if not fandango_runs or not reached:
        time = MISSING
    else:
        minutes = statistics.median(minutes_to_reach(rows, start, metric, max(reached))
                                    for rows, start in fandango_runs)
        time = NOT_REACHED if minutes == float("inf") else f"{minutes / 60:.1f}"
    seeded = final_median(runs_of(results, target, FANDANGO[0], "cov_over_time_with_seeds.csv"), metric)
    return [*baseline_finals, final_median(fandango_runs, metric)], time, seeded


def daap_branches(archive: pathlib.Path) -> int | None:
    """The branches the run covered in the DAAP code at its end; None if the archive has no line coverage."""
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            if member.name.count("/") == 1 and member.name.endswith("/cov_over_time_lines.json"):
                files = json.load(tar.extractfile(member))["files"]
                return sum(branch["count"] > 0
                           for file in files if any(word in pathlib.Path(file["file"]).name for word in DAAP_FILE_WORDS)
                           for line in file["lines"] for branch in line["branches"])
    return None


def daap_medians(results: pathlib.Path) -> list[tuple[str, float | None, int]]:
    """Per fuzzer: its name, the median of the branches covered in the DAAP code, and the number of runs."""
    medians = []
    for fuzzer, _ in (*BASELINES, FANDANGO):
        counts = []
        for archive in sorted((results / f"results-{DAAP_TARGET}").glob(f"out-{DAAP_TARGET}-{fuzzer}_[0-9]*.tar.gz")):
            branches = daap_branches(archive)
            if branches is None:
                print(f"skipped {archive}: no cov_over_time_lines.json", file=sys.stderr)
                continue
            counts.append(branches)
        medians.append((fuzzer, statistics.median(counts) if counts else None, len(counts)))
    return medians


def count(value: float | None) -> str:
    return MISSING if value is None else f"{round(value):,}"


def coverage_cells(finals: list[float | None], mark) -> list[str]:
    """The final coverages, the highest marked."""
    best = max((final for final in finals if final is not None), default=None)
    return [mark(count(final)) if final is not None and final == best else count(final) for final in finals]


def print_latex(figures: dict) -> None:
    fuzzers = (*BASELINES, FANDANGO)
    print("\\rowcolors{2}{gray!20}{white}")
    print(f"\\begin{{tabular}}{{@{{}}ll{'r' * len(fuzzers)}@{{\\hspace{{1.5em}}}}rr@{{}}}}")
    header = [f"\\textbf{{{text}}}" for text in ("Protocol", "Target", *(macro for _, macro in fuzzers), "Time")]
    header.append(f"\\rule[-2ex]{{0pt}}{{5.2ex}}$\\vcenter{{\\hbox{{\\shortstack[r]{{\\textbf{{{FANDANGO[1]}}}\\\\\\textbf{{+ Seeds}}}}}}}}$")
    print("  \\rowcolor{orange!50} " + " & ".join(header) + " \\\\")
    for target, protocol, name in TARGETS:
        finals, time, seeded = figures[target]
        hours = time if time in (MISSING, NOT_REACHED) else f"{time}\\,h"
        cells = [f"\\{protocol}", name, *coverage_cells(finals, lambda text: f"\\textbf{{{text}}}"), hours,
                 count(seeded)]
        print("  " + " & ".join(cells) + " \\\\")
    print("\\end{tabular}")


def print_table(figures: dict, metric: str) -> None:
    lines = [["Protocol", "Target", *(fuzzer for fuzzer, _ in (*BASELINES, FANDANGO)), "Time [h]", "fandango + seeds"]]
    for target, protocol, name in TARGETS:
        finals, time, seeded = figures[target]
        lines.append([protocol, name, *coverage_cells(finals, lambda text: f"{text}*"), time, count(seeded)])
    print(f"Median final coverage ({metric}); *: highest without the seeds\n")
    print_text(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("results", type=pathlib.Path)
    parser.add_argument("--metric", default="b_abs", choices=("b_abs", "l_abs"), help="branches (default) or lines")
    parser.add_argument("--latex", action="store_true", help="print the tabular of a LaTeX table")
    arguments = parser.parse_args()
    figures = {target: target_cells(arguments.results, target, arguments.metric) for target, _, _ in TARGETS}
    if arguments.latex:
        print_latex(figures)
    else:
        print_table(figures, arguments.metric)
    cells = ", ".join(f"{fuzzer} {count(median)} ({runs} runs)" for fuzzer, median, runs in daap_medians(arguments.results))
    print(f"\n% Median branches covered in the DAAP code of {DAAP_TARGET}: {cells}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
