"""
Prints the table of the faults that each fuzzer found in each target as LaTeX:

    python3 scripts/analysis/findings/fault_table.py FAULTS_DIR

C: a crash in crashes.csv (written by crashes.py) that is not in test-setup.csv. S: a violation in violations.csv. You
write the last two, see the README. "--": nothing found, "n/a": not replayed.
"""

import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from coverage_table import BASELINES, FANDANGO, TARGETS  # noqa: E402


def main():
    crashes, test_setup, violations = (
        list(csv.DictReader(path.open(encoding="utf-8-sig"))) if path.exists() else []
        for path in (Path(sys.argv[1], f"{name}.csv") for name in ("crashes", "test-setup", "violations")))
    replayed = {(row["target"], row["fuzzer"]) for row in crashes}
    ignored = {(row["target"], row["crash"]) for row in test_setup}
    found = {(row["target"], row["fuzzer"], "C") for row in crashes
             if row["crash"] and (row["target"], row["crash"]) not in ignored}
    found |= {(row["target"], FANDANGO[0], "S") for row in violations}
    fuzzers = (*BASELINES, FANDANGO)
    print(f"Protocol & Target & {' & '.join(macro for _, macro in fuzzers)} \\\\")
    for target, protocol, name in TARGETS:
        cells = [", ".join(mark for mark in "CS" if (target, fuzzer, mark) in found)
                 or ("--" if (target, fuzzer) in replayed else "n/a") for fuzzer, _ in fuzzers]
        print(f"\\{protocol} & {name} & {' & '.join(cells)} \\\\")


if __name__ == "__main__":
    main()
