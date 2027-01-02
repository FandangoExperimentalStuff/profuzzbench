"""
Prints the adaption table

    python3 scripts/analysis/adaptation_table.py [--latex]
"""

from __future__ import annotations

import argparse
import difflib
import pathlib
import re
import sys

from coverage_table import print_key_figures, print_text

SUBJECTS = pathlib.Path(__file__).resolve().parents[2] / "subjects"
# A row of a README's change table: | ID | Kind | Server bug | ...
CHANGE_ROW = re.compile(r"^\| PFB-\S+ \| (?P<kind>[^|]+?) \| (?P<server_bug>[^|]*?) \|", re.MULTILINE)
# The cause of a tolerance by its Server bug column: the target deviates from the documents, or the benchmark setup
TOLERANCE_CAUSES = {"[x]": "deviation", "[ ]": "setup"}
# The rows of the table: (label, key of the figure, whether it is a subrow); a row without a key is a group heading
ROWS = (("Lines", "lines", False), ("Changed [%]", "changed", False), ("Corrections", "corrections", False),
        ("Tolerances", None, False), ("target deviates", "deviation", True), ("benchmark setup", "setup", True))


def specification_lines(path: pathlib.Path) -> list[str]:
    """The lines of the grammar that are neither empty nor only a comment."""
    return [line for line in path.read_text().splitlines() if line.strip() and not line.lstrip().startswith("#")]


def tolerance_count(kinds: list[tuple[str, str]], cause: str) -> int:
    """The tolerances of a cause (deviation, setup) among the README's changes."""
    causes = [TOLERANCE_CAUSES.get(server_bug) for kind, server_bug in kinds if kind == "Tolerance"]
    if None in causes:
        raise ValueError(f"a tolerance has an unknown Server bug value: {kinds}")
    return causes.count(cause)


def figures_of(protocol: str) -> dict[str, str]:
    """The figures of the protocol's grammars, as table cells."""
    slug = protocol.lower()
    spec_directories = sorted(SUBJECTS.glob(f"{protocol}/*/fan-specs"))
    kinds, documented = [], None
    for spec_directory in spec_directories:
        kinds = CHANGE_ROW.findall((spec_directory / "README.md").read_text())
        if kinds:
            documented = spec_directory
            break
    if documented is None:
        documented = spec_directories[0]
    grammar = specification_lines(documented / f"{slug}.fan")
    adapted = specification_lines(documented / f"{slug}-adapted.fan")
    changed = sum(1 for line in difflib.unified_diff(grammar, adapted, lineterm="", n=0)
                  if line[:1] in "+-" and not line.startswith(("+++", "---")))
    return {"lines": f"{len(grammar):,}", "changed": f"{100 * changed / len(grammar):.1f}",
            "corrections": str(sum(1 for kind, _ in kinds if kind == "Correction")),
            "deviation": str(tolerance_count(kinds, "deviation")), "setup": str(tolerance_count(kinds, "setup"))}


def print_latex(protocols: list[str], figures: dict) -> None:
    print("\\setlength{\\tabcolsep}{4pt}")
    print("\\rowcolors{2}{gray!20}{white}")
    print(f"\\begin{{tabular}}{{@{{}}l{'c' * len(protocols)}@{{}}}}")
    print("  \\rowcolor{orange!50} & " + " & ".join(f"\\textbf{{\\{protocol}}}" for protocol in protocols) + " \\\\")
    for label, key, subrow in ROWS:
        label = label.replace("%", "\\%")
        label = f"\\hspace{{0.5em}}{label}" if subrow else f"\\textbf{{{label}}}"
        cells = (figures[protocol][key] if key else "" for protocol in protocols)
        print(f"  {label} & " + " & ".join(cells) + " \\\\")
    print("\\end{tabular}")


def key_figures(figures: dict) -> dict:
    """The key figures, by the name of their macro."""
    corrections = [int(cells["corrections"]) for cells in figures.values()]
    return {
        "NumTLSGrammarLines": figures["TLS"]["lines"],
        "ChangedGrammarLinesPercentDAAP": figures["DAAP"]["changed"],
        "MaxChangedGrammarLinesPercentExceptDAAP": max((cells["changed"] for protocol, cells in figures.items()
                                                        if protocol != "DAAP"), key=float),
        "NumCorrections": sum(corrections),
        "MaxCorrectionsPerProtocol": max(corrections),
        "NumAdaptationCauses": sum(corrections) + sum(int(cells["deviation"]) for cells in figures.values())}


def print_table(protocols: list[str], figures: dict) -> None:
    print_text([["", *protocols], *([("  " if subrow else "") + label,
                                     *(figures[protocol][key] if key else "" for protocol in protocols)]
                                    for label, key, subrow in ROWS)])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--latex", action="store_true", help="print the table and the key figures as LaTeX")
    arguments = parser.parse_args()
    protocols = sorted({path.parts[-3] for path in SUBJECTS.glob("*/*/fan-specs")})
    figures = {protocol: figures_of(protocol) for protocol in protocols}
    if arguments.latex:
        print_latex(protocols, figures)
        print_key_figures("adaptation_table.py", key_figures(figures))
    else:
        print_table(protocols, figures)
    return 0


if __name__ == "__main__":
    sys.exit(main())
