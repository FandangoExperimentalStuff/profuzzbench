"""
Checks that all runs of a campaign fuzzed for the full time. Prints the number of runs per target and fuzzer, and lists
the runs that are too short:

    python3 scripts/analysis/check_runs.py RESULTS_DIR [--hours 24]

The fuzzing time is last_update - start_time in the fuzzer_stats of a run, so it leaves out the coverage measurement.
"""

import argparse
import concurrent.futures
import re
import sys
import tarfile
from pathlib import Path

from coverage_table import BASELINES, FANDANGO, TARGETS, print_text

TOLERANCE = 0.99  # the fuzzers do not write their last update at the very end


def fuzzing_hours(archive):
    with tarfile.open(archive, "r|gz") as tar:
        for member in tar:
            if member.name.count("/") == 1 and member.name.endswith("/fuzzer_stats"):
                stats = tar.extractfile(member).read().decode()
                start, end = (int(re.search(rf"^{key}\s*:\s*(\d+)", stats, re.MULTILINE)[1])
                              for key in ("start_time", "last_update"))
                return (end - start) / 3600
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("results", type=Path)
    parser.add_argument("--hours", type=float, default=24)
    arguments = parser.parse_args()
    fuzzers = [name for name, _ in (*BASELINES, FANDANGO)]
    archives = {(target, fuzzer): sorted(arguments.results.glob(f"results-{target}/out-{target}-{fuzzer}_*.tar.gz"))
                for target, _, _ in TARGETS for fuzzer in fuzzers}
    paths = [path for runs in archives.values() for path in runs]
    with concurrent.futures.ProcessPoolExecutor() as pool:
        hours = dict(zip(paths, pool.map(fuzzing_hours, paths)))
    print_text([["", *fuzzers], *([name, *(str(len(archives[target, fuzzer])) for fuzzer in fuzzers)]
                                  for target, _, name in TARGETS)])
    short = [path for path in paths if hours[path] < TOLERANCE * arguments.hours]
    print(f"\n{len(paths)} runs, {len(short)} shorter than {arguments.hours:g} h")
    for path in short:
        print(f"  {path.name}: {hours[path]:.1f} h")
    return 1 if short else 0


if __name__ == "__main__":
    sys.exit(main())
