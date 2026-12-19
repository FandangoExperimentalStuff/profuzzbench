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

from coverage_table import print_text

SUBJECTS = pathlib.Path(__file__).resolve().parents[2] / "subjects"
# A row of a README's change table: | ID | Kind | Server bug | ...
CHANGE_ROW = re.compile(r"^\| PFB-\S+ \| (?P<kind>[^|]+?) \| (?P<server_bug>[^|]*?) \|", re.MULTILINE)
TOLERATED = re.compile(r"^TOLERATED=(?P<names>.*)$", re.MULTILINE)
ROWS = (("Lines", "lines"), ("Changed", "changed"), ("Corrections", "corrections"), ("Tolerances", "tolerances"),
        ("T. Enabled", "enabled"))


def specification_lines(path: pathlib.Path) -> list[str]:
    """The lines of the grammar that are neither empty nor only a comment."""
    return [line for line in path.read_text().splitlines() if line.strip() and not line.lstrip().startswith("#")]


def enabled_count(spec_directory: pathlib.Path, slug: str) -> int:
    match = TOLERATED.search((spec_directory / f"{slug}.env").read_text())
    return len([name for name in match["names"].split(",") if name.strip()]) if match else 0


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
    return {"lines": f"{len(grammar):,}", "changed": f"{changed:,} ({100 * changed / len(grammar):.1f}%)",
            "corrections": str(sum(1 for kind, _ in kinds if kind == "Correction")),
            "tolerances": f"{sum(1 for kind, _ in kinds if kind == 'Tolerance')} "
                          f"({sum(1 for kind, server_bug in kinds if kind == 'Tolerance' and server_bug == '[x]')})",
            "enabled": "/".join(str(enabled_count(directory, slug)) for directory in spec_directories)}


def print_latex(protocols: list[str], figures: dict) -> None:
    print("\\setlength{\\tabcolsep}{4pt}")
    print("\\rowcolors{2}{gray!20}{white}")
    print(f"\\begin{{tabular}}{{@{{}}l{'c' * len(protocols)}@{{}}}}")
    print("  \\rowcolor{orange!50} & " + " & ".join(f"\\textbf{{\\{protocol}}}" for protocol in protocols) + " \\\\")
    for label, key in ROWS:
        cells = (figures[protocol][key].replace("%", "\\%") for protocol in protocols)
        print(f"  \\textbf{{{label}}} & " + " & ".join(cells) + " \\\\")
    print("\\end{tabular}")


def print_table(protocols: list[str], figures: dict) -> None:
    print_text([["", *protocols], *([label, *(figures[protocol][key] for protocol in protocols)]
                                    for label, key in ROWS)])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--latex", action="store_true", help="print the tabular of a LaTeX table")
    arguments = parser.parse_args()
    protocols = sorted({path.parts[-3] for path in SUBJECTS.glob("*/*/fan-specs")})
    figures = {protocol: figures_of(protocol) for protocol in protocols}
    if arguments.latex:
        print_latex(protocols, figures)
    else:
        print_table(protocols, figures)
    return 0


if __name__ == "__main__":
    sys.exit(main())
