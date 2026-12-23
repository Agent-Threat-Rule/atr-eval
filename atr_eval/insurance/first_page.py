"""Page 1 of a Test Record, blocks A to H: what the record rests on, and what it leaves to the reader.

``first_page_disclosure`` stores only what the rest of the record does not say, and the questions a signed record cannot
answer. ``first_page_html`` reads everything else (keys, error counts, versions, declared settings) from the field that
already holds it, so page 1 cannot disagree with the record. Blocks F, G and H are read from such fields alone.
"""

from __future__ import annotations

import hashlib
import html

from atr_eval.receipt import binds_errors

from .source import VerifiedRun

LEFT_TO_READER = "left_to_reader"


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
            "otherRuns": "unknown",
        },
        "E_runnerAndCoverage": {"runnerDigest": predicates[0]["runner"]["digest"]["sha256"], "releaseMatch": LEFT_TO_READER},
    }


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


def _completeness(errors: dict, stored: dict, total: int) -> str:
    trials = errors["errorTrials"] + errors["completedTrials"]
    return (f"Source receipts in this record: {total}. How many other runs were made is {stored['otherRuns']}. "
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
