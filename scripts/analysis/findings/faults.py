"""
Prints the numbers for the paper: the faults per fuzzer, how many deviations are right, and the status of the faults:

    python3 scripts/analysis/findings/faults.py FINDINGS_DIR
"""

import collections
import csv
import sys
from pathlib import Path

PFBENCH = Path(__file__).resolve().parents[3]
FUZZERS = ("aflnet", "stateafl", "chatafl", "fandango")
REPORTED = ("reported", "acknowledged", "fixed", "rejected")
STATUSES = ("to check", "to report", *REPORTED, "already fixed", "will not report")
NO_FAULT = ("grammar error", "test setup", "undecided")
FAULT_COLUMNS = "id summary found_by status disclosure checked_version reported link fix note".split()
OBSERVATION_COLUMNS = "id fault note key".split()


class Findings:
    def __init__(self, directory):
        self.directory = directory
        self.faults = {row["id"]: row for row in read(directory / "faults.csv")}
        self.observations = {(row["id"].rsplit("-", 1)[0], row["key"]): row
                             for row in read(directory / "observations.csv")}
        for fault in list(self.faults.values()):
            if fault["status"] not in STATUSES:
                self._remove(fault, destination=fault["status"].removeprefix("same as "))

    def _remove(self, fault, destination):
        """Moves a duplicate ("same as exim-D7") or no fault out of faults.csv; observations.csv remembers it."""
        if destination not in (*self.faults, *NO_FAULT):
            sys.exit(f"faults.csv: {fault['id']} has the unknown status {fault['status']!r}")
        for observation in self.observations.values():
            if observation["fault"] == fault["id"]:
                same = f"same as {fault['id']}" if destination in NO_FAULT and observation["id"] != fault["id"] else ""
                observation.update(fault=destination, note=same or fault["note"] or observation["note"])
                self.credit(observation, fault["found_by"].split(", "))
        del self.faults[fault["id"]]

    def add(self, target, kind, key, fault=""):
        prefix = f"{target}-{kind}"
        ids = [*self.faults, *(observation["id"] for observation in self.observations.values())]
        number = 1 + max((int(id_.removeprefix(prefix)) for id_ in ids if id_.startswith(prefix)), default=0)
        observation = {"id": f"{prefix}{number}", "fault": fault, "note": "", "key": key}
        self.observations[target, key] = observation
        return observation

    def evidence(self, observation):
        directory = self.directory / "evidence" / observation["id"]
        directory.mkdir(parents=True, exist_ok=True)
        return directory

    def assign(self, observation, duplicates, summary, cause="same memory"):
        """Assigns an observation to the fault of its duplicates. If that is not clear, it is a new fault to check."""
        faults = {duplicate["fault"] for duplicate in duplicates} & {*self.faults, "test setup", "undecided"}
        if len(faults) == 1:
            observation.update(fault=faults.pop(), note=f"joined automatically: {cause}")
        else:
            observation["fault"] = observation["id"]
            self.faults[observation["id"]] = {**dict.fromkeys(FAULT_COLUMNS, ""), "id": observation["id"],
                                              "summary": summary, "status": "to check", "disclosure": "private"}
        print(f"{observation['id']}: {summary} -> {observation['fault']}")

    def credit(self, observation, fuzzers):
        fault = self.faults.get(observation["fault"])
        if fault:
            found_by = {*fault["found_by"].split(", "), *fuzzers}
            fault["found_by"] = ", ".join(fuzzer for fuzzer in (*FUZZERS, "manual") if fuzzer in found_by)

    def save(self):
        write(self.directory / "faults.csv", FAULT_COLUMNS, self.faults.values())
        write(self.directory / "observations.csv", OBSERVATION_COLUMNS, self.observations.values())


def is_duplicate(observation):
    """Whether another observation stands for the same fault or grammar error."""
    is_joined = "-" in observation["fault"] and observation["fault"] != observation["id"]
    return is_joined or observation["note"].startswith("same as ")


def subject_of(target):
    return next(path for path in PFBENCH.glob("subjects/*/*")
                if path.name.lower().replace("-", "") == target.replace("-", ""))


def read(path):
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8-sig") as file:
        delimiter = ";" if ";" in file.readline() else ","  # a German Excel saves semicolons
        file.seek(0)
        return list(csv.DictReader(file, delimiter=delimiter))


def write(path, columns, rows):
    with path.with_suffix(".new").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, columns)
        writer.writeheader()
        writer.writerows(sorted(rows, key=lambda row: (row["id"].rstrip("0123456789"), len(row["id"]), row["id"])))
    path.with_suffix(".new").replace(path)


def main():
    findings = Findings(Path(sys.argv[1]))
    def found(fuzzer, kind="-"):
        return {id_ for id_, fault in findings.faults.items() if fuzzer in fault["found_by"] and kind in id_}
    *baselines, fandango = FUZZERS
    shared = [f"{len(found(fuzzer, '-C'))} ({len(found(fuzzer, '-C') & found(fandango))})" for fuzzer in baselines]
    not_shared = [len(found(fandango) - found(fuzzer)) for fuzzer in baselines]
    for label, *cells in (("Crashes", len(found(fandango, "-C")), *shared),
                          ("Deviations", *(len(found(fuzzer, "-D")) for fuzzer in (fandango, *baselines))),
                          ("Only \\FANDANGO", "--", *not_shared)):
        print(f"\\textbf{{{label}}} & {' & '.join(map(str, cells))} \\\\")
    print("\nDeviations    faults  grammar errors  right")
    for target in ("", *sorted({target for target, _ in findings.observations})):
        verdicts = collections.Counter(observation["fault"] for observation in findings.observations.values()
                                       if observation["id"].startswith(target) and "-D" in observation["id"]
                                       and not is_duplicate(observation))
        right, wrong = sum(verdicts[id_] for id_ in findings.faults), verdicts["grammar error"]
        print(f"{target or 'all':12}{right:8}{wrong:16}{right / max(right + wrong, 1):7.0%}")
    counts = collections.Counter(fault["status"] for fault in findings.faults.values())
    counts["to review"] = sum(observation["fault"] == "to review" for observation in findings.observations.values())
    print(f"\nreported: {sum(counts[status] for status in REPORTED)}, of these acknowledged: "
          f"{counts['acknowledged'] + counts['fixed']}, of these fixed: {counts['fixed']}")
    print(", ".join(f"{count} {status}" for status, count in counts.items()))


if __name__ == "__main__":
    main()
