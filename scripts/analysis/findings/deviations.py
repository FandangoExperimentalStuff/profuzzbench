"""
Adds the deviations that Fandango found to faults.csv, replies that break the specification:

    python3 scripts/analysis/findings/deviations.py RESULTS_DIR FINDINGS_DIR [--review]

Deviations with the same kind of violation, violated constraint and expected syntax are one observation. With --review,
a model decides whether a new one is a fault or a `grammar error`, and which ones have the same cause.
"""

import collections
import json
import sys
import tarfile
from pathlib import Path

from faults import PFBENCH, Findings, is_duplicate, subject_of

SPEC_GENERATOR = PFBENCH.parent / "spec-generator"
sys.path.insert(0, str(SPEC_GENERATOR / "src"))
from spec_generator.findings import ViolationKind, ViolationKindReviewer  # noqa: E402
from spec_generator.review.entry_judge import MISSING_VERDICT  # noqa: E402
from spec_generator.review.finding_reviewer import QUOTE_NOT_VERBATIM_NOTE  # noqa: E402
from spec_generator.run.run import Run  # noqa: E402
from spec_generator.workspace_checks.verify import Session  # noqa: E402
UNUSABLE = (MISSING_VERDICT["reasoning"], QUOTE_NOT_VERBATIM_NOTE)  # with such a judgement it stays `to review`
SAME_CAUSE = """`replies.json` lists replies of the server {} that our grammar rejects: a `session` that ends with the
reply, and a `review`: a `fault` of the server, or a `grammar error` if the server is right. Find those with the same
cause, so that one fix of the server (or the grammar) repairs all of them. A reply that is only wrong because of an
earlier fault, e.g., as all later replies belong to other commands, has the same cause. The same requirement or command
alone is not. Never group a fault with a grammar error. Give each group of at least two ids, and its cause."""
GROUP = {"type": "object", "required": ["ids", "cause"], "properties": {
    "ids": {"type": "array", "items": {"type": "string"}}, "cause": {"type": "string"}}}
GROUPS = {"type": "object", "required": ["groups"], "properties": {"groups": {"type": "array", "items": GROUP}}}


def violations_of(archives):
    """By key the kind of violation and the origin of its example."""
    kinds, origins = {}, {}
    sessions = [session for archive in archives for session in sessions_with_violations(archive)]
    for archive, file, session in sorted(sessions, key=lambda item: not item[1]):  # the first one is the example
        for key, violation in session.keyed_violations():
            kinds.setdefault(key, ViolationKind(key)).add_occurrence(archive.name, session, violation)
            origins.setdefault(key, (archive, file))
    return kinds, origins


def sessions_with_violations(archive):
    """Each with its file if the driver saved it. Without crashes, as a closed connection is a violation, too."""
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
                        yield archive, file, session
    except (tarfile.TarError, EOFError) as error:
        print(f"SKIPPED {archive.name}, run again later: {error}")


def review(directory, target, kinds):
    """Has the model judge what is `to review`, and then find those with the same cause, also among older ones."""
    findings = Findings(directory)
    to_review = [kind for key, kind in kinds.items() if findings.observations[target, key]["fault"] == "to review"]
    if not to_review:
        return
    mining_run, = (SPEC_GENERATOR / "runs" / subject_of(target).parent.name.lower()).glob("*/")
    reviewer = ViolationKindReviewer(Run.load(mining_run), directory / "cache/reviews" / target, target)
    reviewer._model.sandbox.remove()  # one that exists only sees the directory of the target it was created for
    judgements = {key: judgement for key, judgement in reviewer.review(to_review).items()
                  if not judgement.reasoning.endswith(UNUSABLE)}
    for key, judgement in judgements.items():
        observation = findings.observations[target, key]
        (findings.evidence(observation) / "review.txt").write_text(
            f"{'fault' if judgement.accepted else 'grammar error'}\n\n"
            f"Requirement: {judgement.details['spec_quote']}\n\nReasoning: {judgement.reasoning}\n")
    entries = [{"id": path.name, **{name: (path / f"{name}.txt").read_text() for name in ("review", "session")}}
               for path in (directory / "evidence").glob(f"{target}-D*") if (path / "review.txt").exists()]
    groups = reviewer._question_asker.ask("same-cause", SAME_CAUSE.format(target), GROUPS, with_grammar=False,
                                          inputs={"replies.json": entries})["groups"] if len(entries) > 1 else []
    reviewer.stop_sandbox()
    findings = Findings(directory)  # read again, as somebody may have edited it during the review
    for key, judgement in judgements.items():
        observation = findings.observations[target, key]
        group = next((group for group in groups if observation["id"] in group["ids"]), {"ids": (), "cause": ""})
        duplicates = [other for other in findings.observations.values() if other["id"] in group["ids"]]
        if judgement.accepted:
            findings.assign(observation, duplicates, judgement.reasoning.split(". ")[0], group["cause"])
            findings.credit(observation, ["fandango"])
        else:
            same = [other for other in duplicates if other["fault"] == "grammar error" and not is_duplicate(other)]
            observation.update(fault="grammar error", note=f"same as {same[0]['id']}: {group['cause']}" if same else "")
    findings.save()


def main():
    results, directory = (Path(argument).resolve() for argument in sys.argv[1:3])  # the sandbox needs absolute paths
    archives = collections.defaultdict(list)
    for archive in sorted(results.glob("results-*/out-*-fandango_*.tar.gz")):
        archives[archive.name.removeprefix("out-").split("-fandango_")[0]].append(archive)
    violations = {target: violations_of(paths) for target, paths in archives.items()}
    findings, copies = Findings(directory), collections.defaultdict(list)
    for target, (kinds, origins) in violations.items():
        for key, kind in kinds.items():
            if (target, key) not in findings.observations:
                is_event = key.startswith("unexpected party ") and key != "unexpected party Server"
                reason = "test setup" if is_event else "no answer" if key.startswith("no answer ") else "to review"
                observation = findings.add(target, "D", key, reason)
                evidence, (archive, file) = findings.evidence(observation), origins[key]
                kind.example_run_label = f"{archive.name} {file or ''}"
                kind.write_example(evidence)
                if file:  # then there are the exact bytes and the trees
                    trees = f"{file.replace('/', '-trees/')}.json.gz"
                    copies[archive] += [(file, evidence / "session.raw"), (trees, evidence / "session.tree.json.gz")]
            findings.credit(findings.observations[target, key], ["fandango"])
    for archive, files in copies.items():
        with tarfile.open(archive) as tar:
            for member in tar:
                for file, destination in files:
                    if member.name.endswith(f"/{file}"):
                        destination.write_bytes(tar.extractfile(member).read())
    findings.save()
    if "--review" in sys.argv:
        for target, (kinds, _) in violations.items():
            review(directory, target, kinds)


if __name__ == "__main__":
    main()
