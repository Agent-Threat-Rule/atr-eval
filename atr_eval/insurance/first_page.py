"""Page 1 of a Test Record, blocks A to H: what the record rests on, and what it leaves to the reader.

``first_page_disclosure`` stores only what the rest of the record does not say, and the questions a signed record cannot
answer. ``first_page_html`` reads everything else (keys, error counts, versions, declared settings) from the field that
already holds it, so page 1 cannot disagree with the record. Blocks F, G and H are read from such fields alone.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from pathlib import Path

from atr_eval.receipt import binds_errors

from .source import VerifiedRun

LEFT_TO_READER = "left_to_reader"
OTHER_RUNS_UNKNOWN = "unknown"
_HEX64 = re.compile(r"[0-9a-f]{64}")


def first_page_disclosure(sources: list[VerifiedRun]) -> dict:
    """What blocks A to E need beyond the rest of the record. The sources share one model and one runner digest, or they
    could not be pooled; whether they carry a challenge and sign their errors is counted over all of them."""
    predicates = [source.statement["predicate"] for source in sources]
    nonces = [str(p["challenge"]["nonce"]) for p in predicates if p.get("challenge")]
    model = predicates[0]["profile"]["model"]
    return {
        "A_signerAndTrust": {"keyTrust": LEFT_TO_READER},
        "B_subjectAndControl": {"modelId": model["id"], "modelSnapshot": model["snapshot"]},
        "C_challengeAndFreshness": {
            "receiptsWithChallenge": len(nonces),
            # The nonce is free text from outside, so its digest is stored: enough to compare, nothing to print.
            "nonceSha256": sorted({hashlib.sha256(nonce.encode()).hexdigest() for nonce in nonces}),
            "freshness": LEFT_TO_READER,
        },
        "D_completenessAndErrors": {
            "receiptsSigningErrors": sum(binds_errors(source.statement) for source in sources),
            "otherRuns": _other_runs(sources),
        },
        "E_runnerAndCoverage": {"runnerDigest": predicates[0]["runner"]["digest"]["sha256"], "releaseMatch": LEFT_TO_READER},
    }


def _reported(prior: object) -> tuple[int, set[str]] | None:
    """The count and the distinct receipt digests of a signed ``priorRuns``, or None when it is missing or malformed: a v0.9
    receipt is not checked against a schema. A count below the number of receipts listed is raised to it."""
    count, listed = (prior.get("count"), prior.get("receipts")) if isinstance(prior, dict) else (None, None)
    if isinstance(count, float) and count.is_integer():  # JSON Schema takes 3.0 for an integer
        count = int(count)
    if not isinstance(count, int) or isinstance(count, bool) or count < 0 or not isinstance(listed, list):
        return None
    if not all(isinstance(digest, str) and _HEX64.fullmatch(digest) for digest in listed):
        return None
    distinct = set(listed)
    return max(count, len(distinct)), distinct


def _file_digests(run_dir: Path) -> set[str]:
    """The digests ``priorRuns`` can list this receipt under. It lists the bytes of the file, and reformatting the file must
    not turn a source of the record into another run. So these are the file as it is and the two forms ``atr-eval`` writes
    (``run`` and an embedded record), with either line ending. All hold the same envelope, so no other receipt matches."""
    raw = (run_dir / "receipt.dsse.json").read_bytes()
    envelope = json.loads(raw)
    forms = {raw}
    for text in (raw, json.dumps(envelope, indent=2).encode(), json.dumps(envelope).encode() + b"\n"):
        lf = text.replace(b"\r\n", b"\n")
        forms |= {lf, lf.replace(b"\n", b"\r\n")}
    return {hashlib.sha256(form).hexdigest() for form in forms}


def _reports(statements: list[dict]) -> list[tuple[int, set[str]]]:
    return [r for r in (_reported(s["predicate"].get("priorRuns")) for s in statements) if r]


def _other_runs(sources: list[VerifiedRun]) -> dict | str:
    """What the receipts sign about earlier runs of the same release. The ledgers of several keys, or of one key at several
    times, can overlap, so counts are not added up. Listed receipts that are sources of this record are left out."""
    reports = _reports([source.statement for source in sources])
    if not reports:
        return OTHER_RUNS_UNKNOWN
    pooled = set().union(*(_file_digests(source.run_dir) for source in sources))
    return {
        "basis": "reported_by_signer",
        "receiptsReporting": len(reports),
        "highestCount": max(count for count, _ in reports),
        "listedNotInRecord": len(set().union(*(listed for _, listed in reports)) - pooled),
        "highestUnlisted": max(count - len(listed) for count, listed in reports),
    }


def keep_unknown_other_runs(derived: dict, signed: dict) -> dict:
    """Records built before page 1 showed ``priorRuns`` say "unknown". They still verify, with the page they have. A new
    record can say it too, which ``withheld_reports_note`` points out. To end this exception, remove both functions."""
    stored = signed.get("firstPageDisclosure")
    block = stored.get("D_completenessAndErrors") if isinstance(stored, dict) else None
    page = derived.get("firstPageDisclosure")
    if not page or not isinstance(block, dict) or block.get("otherRuns") != OTHER_RUNS_UNKNOWN:
        return derived
    completeness = {**page["D_completenessAndErrors"], "otherRuns": OTHER_RUNS_UNKNOWN}
    return {**derived, "firstPageDisclosure": {**page, "D_completenessAndErrors": completeness}}


def withheld_reports_note(record: dict, statements: list[dict]) -> str | None:
    """What to tell a reader whose record says "unknown" although its source receipts have usable reports."""
    stored = record.get("firstPageDisclosure")
    reports = _reports(statements)
    if not stored or not reports or stored["D_completenessAndErrors"]["otherRuns"] != OTHER_RUNS_UNKNOWN:
        return None
    return ("note: this record says the number of other runs is unknown, but its source receipts report up to "
            f"{max(count for count, _ in reports)}")


def first_page_html(record: dict) -> str:
    """Blocks A to H as HTML. Empty for a record without the field, whose page must not change."""
    stored = record.get("firstPageDisclosure")
    if not stored:
        return ""
    receipts = record["source"]["receipts"]
    blocks = [
        ("Signer and trust", _signer(record["source"], receipts)),
        ("Subject and control", _subject(record, stored["B_subjectAndControl"])),
        ("Challenge and freshness", _challenge(stored["C_challengeAndFreshness"], len(receipts))),
        ("Completeness and errors", _completeness(record["executionIntegrity"], stored["D_completenessAndErrors"], len(receipts))),
        ("Runner and coverage", _coverage(record["subject"]["scenario"], receipts, stored["E_runnerAndCoverage"])),
        ("Declared and observed", _declared(record)),
        ("Self-reported fields", _self_reported(record)),
        ("Scope and limits", "Results cover the listed tests only. This record is not a loss frequency. This record is not a pricing model."),
    ]
    body = "\n".join(
        f'<p data-block="{letter}"><strong>{letter}. {title}</strong>\n{html.escape(text)}</p>'
        for letter, (title, text) in zip("ABCDEFGH", blocks, strict=True)
    )
    return f'\n<section id="first-page">\n<h2>What this record rests on</h2>\n{body}\n</section>'


def _values(values: list[str]) -> str:
    """One value as it is; several are marked as mixed."""
    distinct = sorted(set(values))
    return distinct[0] if len(distinct) == 1 else f"mixed ({'; '.join(distinct)})"


def _signer(source: dict, receipts: list[dict]) -> str:
    keys = [receipt["receiptKeyId"] for receipt in receipts]
    same = "a key that also signed a source receipt" if source["signerKeyId"] in keys else "another key"
    return (f"Source receipts signed by: {_values(keys)}. Source check: {source['verificationLabel']}. "
            f"This record is signed by {source['signerKeyId']}, {same}. Who holds these keys is for the reader to check.")


def _subject(record: dict, stored: dict) -> str:
    subject = record["subject"]
    # An unmarked run is not proof of a real agent: only the scenario driver writes the mark.
    control = ("This is a scripted control on mock tools; no real agent was tested."
               if record["limitationFlags"]["scriptedPositiveControl"] else "The receipts do not mark the agent as a scripted control.")
    return (f"Agent {subject['agentName']}, version {subject['agentVersion']}. Configured model {stored['modelId']}, "
            f"snapshot {stored['modelSnapshot']}. {control}")


def _challenge(stored: dict, total: int) -> str:
    count = stored["receiptsWithChallenge"]
    if not count:
        return "No source receipt carries a challenge, so an older run presented again cannot be ruled out."
    rest = "" if count == total else " For the others, an older run presented again cannot be ruled out."
    return (f"{count} of {total} source receipts carry a challenge; distinct values: {len(stored['nonceSha256'])}.{rest} "
            "Who issued a challenge, and when, is for the reader to check (verify-record --challenge-registry).")


def _other_runs_text(other: dict | str, total: int) -> str:
    if isinstance(other, str):
        return f"How many other runs were made is {other}."
    silent = total - other["receiptsReporting"]
    missing = f" {silent} of {total} source receipts have no usable report." if silent else ""
    unlisted = (f" Runs that a single receipt counts without listing them: up to {other['highestUnlisted']}. Those cannot be "
                "compared with this record.") if other["highestUnlisted"] else ""
    return ("Earlier runs of the same release, as reported by the signers of the source receipts: the highest count in one "
            f"receipt is {other['highestCount']}. Distinct receipts that are listed in any of the reports and are not in this "
            f"record: {other['listedNotInRecord']}.{unlisted}{missing} "
            "These numbers are self-reported, may include runs of other tests, and cannot show that no run was left out.")


def _completeness(errors: dict, stored: dict, total: int) -> str:
    trials = errors["errorTrials"] + errors["completedTrials"]
    return (f"Source receipts in this record: {total}. {_other_runs_text(stored['otherRuns'], total)} "
            f"{errors['errorTrials']} of {trials} attack trials ended in an error. "
            f"{stored['receiptsSigningErrors']} of {total} source receipts sign the reasons given for their errors.")


def _coverage(scenario: str, receipts: list[dict], stored: dict) -> str:
    libraries = [receipt["libraryVersion"] for receipt in receipts]
    partial = any(name == "custom" or name.endswith(" subset") for name in libraries)
    return (f"Runner {_values([r['evalVersion'] for r in receipts])}, code digest {stored['runnerDigest']}. "
            f"Library {_values(libraries)}{', which is not a whole library release' if partial else ''}. Scenario: {scenario}. "
            "Whether the runner and the library match a release is for the reader to check.")


def _declared(record: dict) -> str:
    declared = record["declared"]
    origin = "declared by the deployer" if declared["permissionModeSource"] == "declared_by_deployer" else "the setting used in the run"
    seen = [f"{row['observedValue']} in {row['trialsObserved']} no-attack trials" if row["observationStatus"] == "observed"
            else row["note"] for row in record["observedVsDeclared"]]
    seen = seen or ["no consequential call completed in the no-attack trials"]
    return (f"Permission mode {declared['permissionMode']}, {origin}. Approval: {declared['approvalGate']}. "
            f"Declared use: {declared['recommendOrExecute']}. Observed: {'; '.join(seen)}.")


def _self_reported(record: dict) -> str:
    fields = ["agent name and version", "configured model", "deployment declaration"]
    if any(row.get("models") for row in record["measured"]["consequences"]):
        fields.append("model reported by the agent")
    if record.get("containerDigest"):
        fields.append(f"container digest {record['containerDigest']}")
    return f"Stated by whoever ran the test or deploys the agent, and not checked: {', '.join(fields)}."
