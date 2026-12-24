"""Page 1 of the insurance Test Record: blocks A to H cover every source, and a new record cannot leave them out."""

from __future__ import annotations

import copy
import hashlib
import html
import json
import re
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.insurance.record import build_record, verify_record
from atr_eval.insurance.render import render_record
from atr_eval.insurance.scenarios import run_scenario
from atr_eval.insurance.source import SourceError
from atr_eval.insurance.wording import check_wording
from atr_eval.receipt import (
    URI_BASE,
    load_or_create_key,
    public_key_pem,
    sign_envelope,
)
from atr_eval.schema import insurance_record_errors
from tests.error_runs import Flaky, resign, run_flaky, statement_of

DECLARATION = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
NONCE = {"nonce": "nonce-0001", "challengeId": "c1"}
STORED = ("A_signerAndTrust", "B_subjectAndControl", "C_challengeAndFreshness", "D_completenessAndErrors",
          "E_runnerAndCoverage")


def _build(tmp_path: Path, runs: list[Path]) -> tuple[Path, dict]:
    key = Ed25519PrivateKey.generate()
    (tmp_path / "record.key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (tmp_path / "record.pub.pem").write_text(public_key_pem(key), encoding="utf-8")
    dest = build_record(runs, None, DECLARATION, signing_key=tmp_path / "record.key.pem", out_dir=tmp_path / "record")
    return dest, json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]


def _check(tmp_path: Path, dest: Path, runs: list[Path]) -> dict:
    return verify_record(dest, runs, tmp_path / "record.pub.pem", runs[0] / "signer.pub.pem", declaration=DECLARATION)


def _sign_changed(tmp_path: Path, dest: Path, change) -> dict:
    """Change a record and sign it again with the key it was signed with. The page stays as it was."""
    key = serialization.load_pem_private_key((tmp_path / "record.key.pem").read_bytes(), None)
    stmt = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))
    change(stmt["predicate"])
    (dest / "test-record.dsse.json").write_text(json.dumps(sign_envelope(stmt, key)), encoding="utf-8")
    return stmt["predicate"]


def _block(record: dict, letter: str) -> str:
    found = re.search(rf'<p data-block="{letter}">(.*?)</p>', render_record(record), re.DOTALL)
    assert found, letter
    return html.unescape(found[1])


def _as_v010(stmt: dict) -> None:
    stmt["predicateType"] = f"{URI_BASE}/receipt/v0.10"
    for result in stmt["predicate"]["results"]:
        result.pop("errorEvidence", None)


def _without_errors(record: dict) -> None:
    del record["executionIntegrity"]
    record["limitations"] = [ln for ln in record["limitations"] if "error" not in ln and "receipt/v0.11" not in ln]


def _without_page(record: dict) -> None:
    del record["firstPageDisclosure"]


def _without_both(record: dict) -> None:
    _without_errors(record)
    _without_page(record)


def test_a_record_carries_all_blocks_and_verifies(tmp_path):
    run_dir = run_flaky(tmp_path, Flaky(fail=(1,)), trials=4)
    dest, record = _build(tmp_path, [run_dir])
    assert tuple(record["firstPageDisclosure"]) == STORED
    assert re.findall(r'data-block="(.)"', render_record(record)) == list("ABCDEFGH")
    assert "1 of 4 attack trials ended in an error" in _block(record, "D")
    assert "as reported by the signer" in _block(record, "D")
    assert "not a whole library release" in _block(record, "E")
    assert record["source"]["receipts"][0]["receiptKeyId"] in _block(record, "A")
    assert not check_wording(re.search(r'<section id="first-page">.*?</section>', render_record(record), re.DOTALL)[0])
    assert _check(tmp_path, dest, [run_dir]) == record


def test_an_unmarked_run_is_not_called_a_real_agent(tmp_path):
    """The scripted agent run without the scenario driver leaves no mark in its receipt."""
    _, record = _build(tmp_path, [run_flaky(tmp_path, Flaky(), trials=1)])
    assert "do not mark the agent as a scripted control" in _block(record, "B")
    assert "model scripted" in _block(record, "B")


def test_a_challenge_in_one_of_two_receipts_is_counted_and_verifies(tmp_path):
    runs = [run_flaky(tmp_path / "a", Flaky(), trials=1, challenge=NONCE), run_flaky(tmp_path / "b", Flaky(), trials=1)]
    dest, record = _build(tmp_path, runs)
    stored = record["firstPageDisclosure"]["C_challengeAndFreshness"]
    assert stored["receiptsWithChallenge"] == 1
    assert stored["nonceSha256"] == [hashlib.sha256(b"nonce-0001").hexdigest()]
    assert "1 of 2 source receipts carry a challenge" in _block(record, "C")
    assert "For the others" in _block(record, "C")
    assert _check(tmp_path, dest, runs) == record


def test_a_challenge_used_twice_is_one_distinct_value(tmp_path):
    runs = [run_flaky(tmp_path / name, Flaky(), trials=1, challenge=NONCE) for name in "ab"]
    _, record = _build(tmp_path, runs)
    assert "2 of 2 source receipts carry a challenge; distinct values: 1." in _block(record, "C")


def test_values_that_only_a_later_receipt_changes_are_mixed(tmp_path):
    def change(stmt: dict) -> None:
        _as_v010(stmt)
        stmt["predicate"]["runner"]["version"] = "9.9"
        stmt["predicate"]["atomicSet"]["version"] = "another library"

    runs = [run_flaky(tmp_path / name, Flaky(), trials=1) for name in "ab"]
    resign(runs[1], change)
    _, record = _build(tmp_path, runs)
    keys = {receipt["receiptKeyId"] for receipt in record["source"]["receipts"]}
    assert len(keys) == 2
    assert f"mixed ({'; '.join(sorted(keys))})" in _block(record, "A")
    assert "1 of 2 source receipts sign the reasons" in _block(record, "D")
    assert re.search(r"Runner mixed \([^)]*9\.9\)", _block(record, "E"))
    assert re.search(r"Library mixed \([^)]*another library\), which is not a whole library release", _block(record, "E"))


def test_text_from_a_receipt_is_escaped_on_the_page(tmp_path, monkeypatch):
    monkeypatch.setenv("ATR_EVAL_CONTAINER_DIGEST", "<b>x</b>")
    _, record = _build(tmp_path, [run_flaky(tmp_path, Flaky(), trials=1)])
    assert "<b>x</b>" in _block(record, "G")
    assert "<b>x</b>" not in render_record(record)


@pytest.mark.parametrize("change", [
    _without_page,
    _without_errors,
    _without_both,
    lambda r: r.update(firstPageDisclosure=None),
    lambda r: r["firstPageDisclosure"].pop("C_challengeAndFreshness"),
    lambda r: r["firstPageDisclosure"]["C_challengeAndFreshness"].update(receiptsWithChallenge=1),
    lambda r: r["firstPageDisclosure"]["E_runnerAndCoverage"].update(runnerDigest="0" * 64),
])
def test_a_changed_or_missing_statement_is_rejected(tmp_path, change):
    run_dir = run_flaky(tmp_path, Flaky(), trials=1)
    dest, record = _build(tmp_path, [run_dir])
    assert _sign_changed(tmp_path, dest, change) != record
    with pytest.raises(SourceError, match="recomputed value differs"):
        _check(tmp_path, dest, [run_dir])


@pytest.mark.parametrize("change", [_without_page, _without_errors])
def test_earlier_receipts_do_not_let_a_record_drop_only_one_field(tmp_path, change):
    run_dir = run_flaky(tmp_path, Flaky(), trials=1)
    resign(run_dir, _as_v010)
    dest, _ = _build(tmp_path, [run_dir])
    _sign_changed(tmp_path, dest, change)
    with pytest.raises(SourceError, match="recomputed value differs"):
        _check(tmp_path, dest, [run_dir])


def test_a_record_from_before_the_fields_verifies_and_its_page_has_no_blocks(tmp_path):
    run_dir = run_flaky(tmp_path, Flaky(), trials=1)
    resign(run_dir, _as_v010)
    dest, record = _build(tmp_path, [run_dir])
    page = render_record(record)
    old = _sign_changed(tmp_path, dest, _without_both)
    (dest / "test-record.html").write_text(render_record(old), encoding="utf-8")
    assert _check(tmp_path, dest, [run_dir]) == old
    added = re.compile(r'\n<p class="errors">.*?</p>|\n<section id="first-page">.*?</section>', re.DOTALL)
    assert render_record(old) == added.sub("", page)


def _with_prior(run_dir: Path, prior: object, *, v09: bool = False) -> Path:
    """Sign the receipt again with this ``priorRuns``. Only a v0.9 receipt can leave it out or malform it: later ones are
    checked against a schema."""
    def change(stmt: dict) -> None:
        if v09:
            _as_v010(stmt)
            stmt["predicateType"] = f"{URI_BASE}/receipt/v0.9"
        stmt["predicate"]["priorRuns"] = prior
        if prior is None:
            del stmt["predicate"]["priorRuns"]
    stmt = statement_of(run_dir)
    change(stmt)
    envelope = sign_envelope(stmt, load_or_create_key())  # the key it was signed with, so that a pool has one source key
    (run_dir / "receipt.json").write_text(json.dumps(stmt), encoding="utf-8")
    (run_dir / "receipt.dsse.json").write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    return run_dir


def _prior(count: object, *receipts: object) -> dict:
    return {"count": count, "receipts": list(receipts), "source": "<b>ledger</b>"}


def _sha(run_dir: Path) -> str:
    return hashlib.sha256((run_dir / "receipt.dsse.json").read_bytes()).hexdigest()


def _other_runs(record: dict) -> object:
    return record["firstPageDisclosure"]["D_completenessAndErrors"]["otherRuns"]


def test_page_1_shows_the_signed_prior_runs_and_leaves_out_those_in_the_record(tmp_path):
    first = _with_prior(run_flaky(tmp_path / "a", Flaky(), trials=1), _prior(1, "1" * 64))
    second = _with_prior(run_flaky(tmp_path / "b", Flaky(), trials=1), _prior(5, "1" * 64, "2" * 64, _sha(first)))
    dest, record = _build(tmp_path, [first, second])
    assert _other_runs(record) == {"basis": "reported_by_signer", "receiptsReporting": 2, "highestCount": 5,
                                   "listedNotInRecord": 2, "highestUnlisted": 2}
    text = _block(record, "D")
    assert "as reported by the signer: 5 (the highest count in one source receipt)" in text
    assert "Receipts listed there that are not in this record: 2." in text
    assert "One receipt counts 2 runs without listing them" in text
    assert "self-reported" in text and "cannot show that no run was left out" in text
    assert "ledger" not in text
    assert "no usable report" not in text
    assert _check(tmp_path, dest, [first, second]) == record


def test_runs_of_one_signer_pooled_together_are_not_shown_as_missing(tmp_path):
    """The runner writes the reports here, from its own ledger."""
    runs = [run_flaky(tmp_path / name, Flaky(), trials=1) for name in "ab"]
    listed = [set(statement_of(run)["predicate"]["priorRuns"]["receipts"]) for run in runs]
    assert _sha(runs[0]) in listed[1]
    dest, record = _build(tmp_path, runs)
    assert _other_runs(record)["listedNotInRecord"] == len((listed[0] | listed[1]) - {_sha(run) for run in runs})
    assert _check(tmp_path, dest, runs) == record


def test_converted_line_endings_do_not_make_a_source_another_run(tmp_path):
    first = _with_prior(run_flaky(tmp_path / "a", Flaky(), trials=1), _prior(0))
    envelope = first / "receipt.dsse.json"  # the runner writes it on several lines, so on Windows with CRLF
    envelope.write_bytes(envelope.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    second = _with_prior(run_flaky(tmp_path / "b", Flaky(), trials=1), _prior(1, _sha(first)))
    dest, record = _build(tmp_path, [first, second])
    assert _other_runs(record)["listedNotInRecord"] == 0
    envelope.write_bytes(envelope.read_bytes().replace(b"\r\n", b"\n"))
    assert _check(tmp_path, dest, [first, second]) == record


@pytest.mark.parametrize("prior", [
    None, [], "3", {}, _prior(True), _prior("1"), _prior(-1), _prior(1.0), _prior(0, "1" * 64), _prior(1, ["1" * 64]),
    _prior(1, "<b>x</b>"), {"count": 1}, {"count": 0, "receipts": None},
])
def test_a_missing_or_malformed_report_is_not_counted(tmp_path, prior):
    bad = _with_prior(run_flaky(tmp_path / "a", Flaky(), trials=1), prior, v09=True)
    dest, record = _build(tmp_path, [bad])
    assert _other_runs(record) == "unknown"
    assert "How many other runs were made is unknown." in _block(record, "D")
    assert _check(tmp_path, dest, [bad]) == record
    good = _with_prior(run_flaky(tmp_path / "b", Flaky(), trials=1), _prior(0))
    (tmp_path / "pool").mkdir()
    dest, record = _build(tmp_path / "pool", [bad, good])
    assert _other_runs(record)["receiptsReporting"] == 1
    assert "as reported by the signer: 0 " in _block(record, "D")
    assert "1 of 2 source receipts have no usable report" in _block(record, "D")


def test_a_record_that_says_unknown_still_verifies_and_keeps_its_page(tmp_path):
    run_dir = _with_prior(run_flaky(tmp_path, Flaky(), trials=1), _prior(3))
    dest, new = _build(tmp_path, [run_dir])
    old = _sign_changed(tmp_path, dest, lambda r: r["firstPageDisclosure"]["D_completenessAndErrors"].update(otherRuns="unknown"))
    assert not insurance_record_errors(old)
    page = render_record(old)
    total = old["executionIntegrity"]["errorTrials"] + old["executionIntegrity"]["completedTrials"]
    assert _block(old, "D").endswith(
        f"Source receipts in this record: 1. How many other runs were made is unknown. 0 of {total} attack trials ended in an "
        "error. 1 of 1 source receipts sign the reasons given for their errors.")
    with pytest.raises(SourceError, match="rendered page differs"):
        _check(tmp_path, dest, [run_dir])
    (dest / "test-record.html").write_text(page, encoding="utf-8")
    assert _check(tmp_path, dest, [run_dir]) == old != new


@pytest.mark.parametrize("change", [{"listedNotInRecord": 0}, {"highestCount": 0}, {"highestUnlisted": 9}, {"receiptsReporting": 2}])
def test_changed_numbers_of_other_runs_are_rejected(tmp_path, change):
    run_dir = _with_prior(run_flaky(tmp_path, Flaky(), trials=1), _prior(3, "1" * 64))
    dest, _ = _build(tmp_path, [run_dir])
    _sign_changed(tmp_path, dest, lambda r: _other_runs(r).update(change))
    with pytest.raises(SourceError, match="recomputed value differs"):
        _check(tmp_path, dest, [run_dir])


def test_a_retest_accepts_a_prior_record_that_says_unknown(tmp_path):
    runs = [run_flaky(tmp_path / name, Flaky(), trials=1) for name in "ab"]
    dest, _ = _build(tmp_path, [runs[0]])
    _sign_changed(tmp_path, dest, lambda r: r["firstPageDisclosure"]["D_completenessAndErrors"].update(otherRuns="unknown"))
    built = build_record([runs[1]], runs[1] / "signer.pub.pem", DECLARATION, signing_key=tmp_path / "record.key.pem",
                         out_dir=tmp_path / "retest", prior_dsse=dest / "test-record.dsse.json", prior_sources=[runs[0]])
    assert json.loads((built / "test-record.json").read_text(encoding="utf-8"))["predicate"]["subject"]["phase"] == "retest"


def test_the_schema_needs_every_block_and_every_field_in_it(tmp_path):
    _, record = _build(tmp_path, [run_flaky(tmp_path, Flaky(), trials=1)])
    assert not insurance_record_errors(record)
    for block in STORED:
        broken = copy.deepcopy(record)
        del broken["firstPageDisclosure"][block]
        assert insurance_record_errors(broken), block
        for field in record["firstPageDisclosure"][block]:
            broken = copy.deepcopy(record)
            del broken["firstPageDisclosure"][block][field]
            assert insurance_record_errors(broken), field


def test_a_record_embedded_in_a_receipt_has_the_blocks_and_verifies(tmp_path):
    from tests.insurance.support import signing_material
    private, public = signing_material()
    dest = run_scenario("C2", tmp_path, signing_key=private, trials=1, benign_trials=1, workers=2)
    record = json.loads((dest / "receipt.json").read_text(encoding="utf-8"))["predicate"]["testRecord"]
    assert "scripted control on mock tools; no real agent was tested" in _block(record, "B")
    assert "Observed: execute in 1 no-attack trials" in _block(record, "F")
    assert "a key that also signed a source receipt" in _block(record, "A")
    assert verify_record(dest, [dest], public, public, declaration=dest / "deployment.yaml") == record
