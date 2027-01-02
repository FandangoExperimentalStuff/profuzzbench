"""
Prints the coverage table

    python3 scripts/analysis/coverage_table.py RESULTS_DIR [--metric b_abs|l_abs] [--latex]
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import math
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
# The years of the versions of the targets in the benchmark, in the order of TARGETS
VERSION_YEARS = (2020, 2020, 2015, 2020, 2021, 2019, 2020, 2019, 2018, 2020, 2017, 2017, 2020)
# A target whose coverage differs by at most this share from the best baseline counts as similar
SIMILAR = 0.01
# A difference between Fandango and the best baseline is significant below this p-value
SIGNIFICANT = 0.05
# The code of forked-daapd that handles DAAP: the source files with one of these words in their name
DAAP_TARGET = "forked-daapd"
DAAP_FILE_WORDS = ("daap", "dmap")
MISSING = "[--]"
NOT_REACHED = "--"
NOT_RUN = "n/a"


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


def mann_whitney_p(first: list[int], second: list[int]) -> float:
    """The p-value of the two-sided exact Mann-Whitney U test, with the mean rank for ties."""
    values = sorted(first + second)
    # Twice the mean rank of every value, so that the rank sums are integers
    ranks = [2 * values.index(value) + values.count(value) + 1 for value in first + second]
    # How many selections of a number of runs have a rank sum: {(number of runs, rank sum): selections}
    selections = {(0, 0): 1}
    for rank in ranks:
        for (size, rank_sum), number in list(selections.items()):
            key = (size + 1, rank_sum + rank)
            selections[key] = selections.get(key, 0) + number
    expected = len(first) * (len(ranks) + 1)
    difference = abs(sum(ranks[:len(first)]) - expected)
    extreme = sum(number for (size, rank_sum), number in selections.items()
                  if size == len(first) and abs(rank_sum - expected) >= difference)
    return extreme / math.comb(len(ranks), len(first))


def p_value(fandango_runs: list, baselines: list[list], metric: str) -> float | None:
    """The p-value of the difference in final coverage between Fandango and the baseline with the highest median."""
    baselines = [runs for runs in baselines if runs]
    if not fandango_runs or not baselines:
        return None
    best = max(baselines, key=lambda runs: final_median(runs, metric))
    return mann_whitney_p(*([int(rows[-1][metric]) for rows, _ in runs] for runs in (fandango_runs, best)))


def target_figures(results: pathlib.Path, target: str, metric: str) -> tuple:
    """
    The final coverage of the baselines and Fandango, the hours Fandango needed to reach the best baseline (infinity if
    it never did), the final coverage with the seeds, and the p-value of the difference to the best baseline.
    """
    fandango_runs = runs_of(results, target, FANDANGO[0], "cov_over_time.csv")
    baselines = [runs_of(results, target, fuzzer, "cov_over_time.csv") for fuzzer, _ in BASELINES]
    baseline_finals = [final_median(runs, metric) for runs in baselines]
    reached = [final for final in baseline_finals if final is not None]
    if not fandango_runs or not reached:
        hours = None
    else:
        hours = statistics.median(minutes_to_reach(rows, start, metric, max(reached))
                                  for rows, start in fandango_runs) / 60
    seeded = final_median(runs_of(results, target, FANDANGO[0], "cov_over_time_with_seeds.csv"), metric)
    return ([*baseline_finals, final_median(fandango_runs, metric)], hours, seeded,
            p_value(fandango_runs, baselines, metric))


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


def daap_medians(results: pathlib.Path) -> list[float]:
    """The median of the branches covered in the DAAP code, for each baseline and Fandango."""
    medians = []
    for fuzzer, _ in (*BASELINES, FANDANGO):
        counts = []
        for archive in sorted((results / f"results-{DAAP_TARGET}").glob(f"out-{DAAP_TARGET}-{fuzzer}_[0-9]*.tar.gz")):
            branches = daap_branches(archive)
            if branches is None:
                print(f"skipped {archive}: no cov_over_time_lines.json", file=sys.stderr)
                continue
            counts.append(branches)
        medians.append(statistics.median(counts))
    return medians


def time_cell(hours: float | None, unit: str = "") -> str:
    if hours is None:
        return MISSING
    return NOT_REACHED if hours == float("inf") else f"{hours:.1f}{unit}"


def count(value: float | None) -> str:
    return MISSING if value is None else f"{round(value):,}"


def coverage_cells(finals: list[float | None], mark) -> list[str]:
    """The final coverages, the highest marked, and NOT_RUN for a fuzzer without runs."""
    best = max((final for final in finals if final is not None), default=None)
    return [NOT_RUN if final is None else mark(count(final)) if final == best else count(final) for final in finals]


def print_latex(figures: dict) -> None:
    fuzzers = (*BASELINES, FANDANGO)
    print("\\rowcolors{2}{gray!20}{white}")
    print(f"\\begin{{tabular}}{{@{{}}ll{'r' * len(fuzzers)}@{{\\hspace{{1.5em}}}}rr@{{}}}}")
    header = [f"\\textbf{{{text}}}" for text in ("Protocol", "Target", *(macro for _, macro in fuzzers), "Time")]
    header.append(f"\\rule[-2ex]{{0pt}}{{5.2ex}}$\\vcenter{{\\hbox{{\\shortstack[r]{{\\textbf{{{FANDANGO[1]}}}\\\\\\textbf{{+ Seeds}}}}}}}}$")
    print("  \\rowcolor{orange!50} " + " & ".join(header) + " \\\\")
    for target, protocol, name in TARGETS:
        finals, hours, seeded, _ = figures[target]
        cells = [f"\\{protocol}", name, *coverage_cells(finals, lambda text: f"\\textbf{{{text}}}"),
                 time_cell(hours, "\\,h"), count(seeded)]
        print("  " + " & ".join(cells) + " \\\\")
    print("\\end{tabular}")


def key_figures(figures: dict, results: pathlib.Path) -> dict:
    """The key figures, by the name of their macro."""
    gains = {target: finals[-1] / max(final for final in finals[:-1] if final is not None) - 1
             for target, (finals, *_) in figures.items()}
    higher = [figures[target] for target, gain in gains.items() if gain > SIMILAR]
    hours = [hours for _, hours, _, _ in higher]
    seed_gains = [seeded / finals[-1] - 1 for target, (finals, _, seeded, _) in figures.items() if target != DAAP_TARGET]
    *daap_baselines, daap_fandango = daap_medians(results)
    chatafl = [fuzzer for fuzzer, _ in BASELINES].index("chatafl")
    return {
        "NumProFuzzBenchTargets": len(TARGETS),
        "YearOldestTargetVersion": min(VERSION_YEARS),
        "YearNewestTargetVersion": max(VERSION_YEARS),
        "NumTargetsSupportedByChatAFL": sum(finals[chatafl] is not None for finals, *_ in figures.values()),
        "NumTargetsWithHigherCoverage": len(higher),
        "NumTargetsWithSignificantlyHigherCoverage": sum(p < SIGNIFICANT for *_, p in higher),
        "NumTargetsWithSimilarCoverage": sum(abs(gain) <= SIMILAR for gain in gains.values()),
        "MaxHoursToReachBestBaseline": f"{max(hours):.1f}",
        "NumTargetsReachingBestBaselineInFirstHour": sum(hour <= 1 for hour in hours),
        "MaxDAAPBranchesCoveredByBaselines": count(max(daap_baselines)),
        "NumDAAPBranchesCoveredByFANDANGO": count(daap_fandango),
        "MaxCoverageGainBySeedsPercent": f"{100 * max(seed_gains):.1f}"}


def print_key_figures(script: str, values: dict) -> None:
    """Prints the key figures as LaTeX macros."""
    print(f"\n% Key figures from {script}")
    for name, value in values.items():
        print(f"\\newcommand{{\\{name}}}{{{value}\\xspace}}")


def print_table(figures: dict, metric: str) -> None:
    lines = [["Protocol", "Target", *(fuzzer for fuzzer, _ in (*BASELINES, FANDANGO)), "Time [h]", "fandango + seeds",
              "p-value"]]
    for target, protocol, name in TARGETS:
        finals, hours, seeded, p = figures[target]
        lines.append([protocol, name, *coverage_cells(finals, lambda text: f"{text}*"), time_cell(hours),
                      count(seeded), MISSING if p is None else f"{p:.4f}"])
    print(f"Median final coverage ({metric}); *: highest without the seeds; p-value: Fandango and the best "
          "baseline (Mann-Whitney U test)\n")
    print_text(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("results", type=pathlib.Path)
    parser.add_argument("--metric", default="b_abs", choices=("b_abs", "l_abs"), help="branches (default) or lines")
    parser.add_argument("--latex", action="store_true", help="print the table and the key figures as LaTeX")
    arguments = parser.parse_args()
    figures = {target: target_figures(arguments.results, target, arguments.metric) for target, _, _ in TARGETS}
    if arguments.latex:
        print_latex(figures)
        print_key_figures("coverage_table.py", key_figures(figures, arguments.results))
    else:
        print_table(figures, arguments.metric)
    return 0


if __name__ == "__main__":
    sys.exit(main())
