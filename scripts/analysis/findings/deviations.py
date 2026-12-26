#!/usr/bin/env python3
"""
Adds the deviations that Fandango found to faults.csv, replies that break the specification:

    python3 scripts/analysis/findings/deviations.py RESULTS_DIR FINDINGS_DIR [--review]

Deviations with the same kind of violation, violated constraint and expected syntax are one observation. With --review,
a model decides whether a new one is a fault or a `grammar error` (needs the setup of the spec-generator).
"""

import collections
import concurrent.futures
import json
import sys
import tarfile
from pathlib import Path

from faults import PFBENCH, Findings, subject_of

SPEC_GENERATOR = PFBENCH.parent / "spec-generator"
sys.path.insert(0, str(SPEC_GENERATOR / "src"))
from spec_generator.findings import ViolationKind, ViolationKindReviewer  # noqa: E402
from spec_generator.review.entry_judge import MISSING_VERDICT  # noqa: E402
from spec_generator.review.finding_reviewer import QUOTE_NOT_VERBATIM_NOTE  # noqa: E402
from spec_generator.run.run import Run  # noqa: E402
from spec_generator.workspace_checks.verify import Session  # noqa: E402
UNUSABLE = (MISSING_VERDICT["reasoning"], QUOTE_NOT_VERBATIM_NOTE)  # with such a judgement it stays `to review`


def violations_of(archives):
    """By key the kind of violation and the origin of its example, and how often two keys describe the same message."""
    kinds, origins, shared = {}, {}, collections.Counter()
    sessions = [session for archive in archives for session in sessions_with_violations(archive)]
    for archive, file, session in sorted(sessions, key=lambda item: not item[1]):  # the first one is the example
        for key, violation in session.keyed_violations():
            kinds.setdefault(key, ViolationKind(key)).add_occurrence(archive.name, session, violation)
            origins.setdefault(key, (archive, file))
        for violation in session.violations:
            keys = {key for key, _ in session.keyed_parts_of(violation)}
            shared.update((key, other) for key in keys for other in keys if key != other)
    return kinds, origins, shared


def sessions_with_violations(archive):
    """Each with its file if the driver saved it. Without crashes, as a closed connection is a violation, too."""
    sessions = []
    try:
        with tarfile.open(archive) as tar:
            member = next((member for member in tar if member.name.endswith("/sessions.jsonl")), None)
            for line in tar.extractfile(member) if member else ():
                if b'"violations": []' not in line or b'"no_answer": false' not in line:
                    record = json.loads(line)
                    session = Session.from_record(record)
                    directory = "replayable-hangs" if record["verdict"].startswith("hang") else "replayable-queue"
                    file = record["saved"] and f"{directory}/{record['saved']}"
                    if session.end != "crash":
                        sessions.append((archive, file, session))
    except (tarfile.TarError, EOFError) as error:
        print(f"SKIPPED {archive.name}, run again later: {error}")
    return sessions


def review(directory, target, kinds, shared):
    """Has the model judge what is `to review`. Keys that share half of their messages are the same fault."""
    observations = Findings(directory).observations
    to_review = [kind for key, kind in kinds.items() if observations[target, key]["fault"] == "to review"]
    if not to_review:
        return
    mining_run, = (SPEC_GENERATOR / "runs" / subject_of(target).parent.name.lower()).glob("*/")
    reviewer = ViolationKindReviewer(Run.load(mining_run), directory / "cache/reviews" / target, target)
    reviewer._model.sandbox.remove()  # one that exists only sees the directory of the target it was created for
    judgements = {key: judgement for key, judgement in reviewer.review(to_review).items()
                  if not judgement.reasoning.endswith(UNUSABLE)}
    reviewer.stop_sandbox()
    findings = Findings(directory)  # read again, as somebody may have edited it during the review
    for key, judgement in judgements.items():
        observation = findings.observations[target, key]
        verdict = "fault" if judgement.accepted else "grammar error"
        (findings.evidence(observation) / "review.txt").write_text(
            f"{verdict}\n\nRequirement: {judgement.details['spec_quote']}\n\nReasoning: {judgement.reasoning}\n")
        if judgement.accepted:
            duplicates = [findings.observations[target, other] for (this, other), count in shared.items()
                          if this == key and 2 * count >= kinds[key].count]
            findings.assign(observation, duplicates, judgement.reasoning.split(". ")[0])
            findings.credit(observation, ["fandango"])
        else:
            observation["fault"] = "grammar error"
    findings.save()


def main():
    results, directory = (Path(argument).resolve() for argument in sys.argv[1:3])  # the sandbox needs absolute paths
    archives = collections.defaultdict(list)
    for archive in sorted(results.glob("results-*/out-*-fandango_*.tar.gz")):
        archives[archive.name.removeprefix("out-").split("-fandango_")[0]].append(archive)
    with concurrent.futures.ProcessPoolExecutor(4) as executor:
        violations = dict(zip(archives, executor.map(violations_of, archives.values())))
    findings, copies = Findings(directory), collections.defaultdict(list)
    for target, (kinds, origins, _) in violations.items():
        for key, kind in kinds.items():
            if (target, key) not in findings.observations:
                is_event = key.startswith("unexpected party ") and key != "unexpected party Server"
                reason = "test setup" if is_event else "no answer" if key.startswith("no answer ") else "to review"
                observation = findings.add(target, "D", key, reason)
                evidence, (archive, file) = findings.evidence(observation), origins[key]
                kind.example_run_label = f"{archive.name} {file or ''}"
                kind.write_example(evidence)
                if file:  # then there are the exact bytes and the trees
                    copies[archive] += [(file, evidence / "session.raw"), (f"{file.replace('/', '-trees/')}.json.gz",
                                                                           evidence / "session.tree.json.gz")]
                print(f"{observation['id']}: {reason}")
            findings.credit(findings.observations[target, key], ["fandango"])
    for archive, files in copies.items():
        with tarfile.open(archive) as tar:
            for member in tar:
                for file, destination in files:
                    if member.name.endswith(f"/{file}"):
                        destination.write_bytes(tar.extractfile(member).read())
    findings.save()
    if "--review" in sys.argv:
        for target, (kinds, _, shared) in violations.items():
            review(directory, target, kinds, shared)


if __name__ == "__main__":
    main()
