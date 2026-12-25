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

from atr_eval.cli import main
from atr_eval.insurance.first_page import no_page_note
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
from tests.insurance.support import signing_material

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
    assert "as reported by the signers of the source receipts" in _block(record, "D")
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
    lambda r: r["firstPageDisclosure"].update(D_completenessAndErrors="unknown"),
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
    assert "the highest count in one receipt is 5." in text
    assert "listed in any of the reports and are not among the source receipts of this record: 2." in text
    assert "without listing them: up to 2." in text
    assert "self-reported" in text and "do not count runs made after the source receipts, and cannot show that no run was left out" in text
    assert "ledger" not in text
    assert "no usable report" not in text
    assert _check(tmp_path, dest, [first, second]) == record


def test_every_report_and_every_source_counts(tmp_path):
    """Each source lists the other and runs of its own, so leaving out any report or any source changes a number."""
    second = _with_prior(run_flaky(tmp_path / "b", Flaky(), trials=1), _prior(3, *(str(i) * 64 for i in range(3))))
    first = _with_prior(run_flaky(tmp_path / "a", Flaky(), trials=1), _prior(6, _sha(second), *(str(i) * 64 for i in range(3, 8))))
    for name, runs in (("ab", [first, second]), ("ba", [second, first])):
        (tmp_path / name).mkdir()
        _, record = _build(tmp_path / name, runs)
        assert _other_runs(record) == {"basis": "reported_by_signer", "receiptsReporting": 2, "highestCount": 6,
                                       "listedNotInRecord": 8, "highestUnlisted": 0}
        text = _block(record, "D")
        assert "the highest count in one receipt is 6. Distinct receipts that are listed in any of the reports" in text
        assert "without listing them" not in text


@pytest.mark.parametrize(("prior", "count", "listed", "unlisted"), [
    (_prior(3.0), 3, 0, 3),
    (_prior(3.0, "1" * 64), 3, 1, 2),
    (_prior(0, "1" * 64, "2" * 64), 2, 2, 0),
    (_prior(1, "1" * 64, "1" * 64), 1, 1, 0),
    (_prior(1), 1, 0, 1),
    (_prior(3, "1" * 64, "1" * 64), 3, 1, 2),
])
def test_an_odd_count_is_read_not_dropped(tmp_path, prior, count, listed, unlisted):
    run_dir = _with_prior(run_flaky(tmp_path, Flaky(), trials=1), prior)
    dest, record = _build(tmp_path, [run_dir])
    assert _other_runs(record) == {"basis": "reported_by_signer", "receiptsReporting": 1, "highestCount": count,
                                   "listedNotInRecord": listed, "highestUnlisted": unlisted}
    assert f"in one receipt is {count}." in _block(record, "D")
    assert (f"without listing them: up to {unlisted}." in _block(record, "D")) == (unlisted > 0)
    assert _check(tmp_path, dest, [run_dir]) == record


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


@pytest.mark.parametrize("form", [
    lambda raw: raw + b"\n",
    lambda raw: raw.replace(b"\n", b"\r\n", 1),
    lambda raw: json.dumps(json.loads(raw), indent=4).encode(),
    lambda raw: json.dumps(json.loads(raw)).encode() + b"\r\n",
])
@pytest.mark.parametrize("written", [
    lambda envelope: json.dumps(envelope, indent=2),
    lambda envelope: json.dumps(envelope) + "\n",
])
def test_a_reformatted_source_is_still_a_source(tmp_path, form, written):
    """`written` are the forms of `run` and of a receipt with an embedded record."""
    first = run_flaky(tmp_path / "a", Flaky(), trials=1)
    envelope = _with_prior(first, _prior(0)) / "receipt.dsse.json"
    envelope.write_text(written(json.loads(envelope.read_bytes())), encoding="utf-8")
    other = "f" * 64
    second = _with_prior(run_flaky(tmp_path / "b", Flaky(), trials=1), _prior(2, _sha(first), other))
    dest, record = _build(tmp_path, [first, second])
    assert _other_runs(record)["listedNotInRecord"] == 1
    envelope.write_bytes(form(envelope.read_bytes()))
    assert _check(tmp_path, dest, [first, second]) == record


def test_a_source_listed_exactly_as_it_is_counts_as_pooled(tmp_path):
    """Mixed line endings are in no form that is rebuilt; only the file itself matches."""
    first = _with_prior(run_flaky(tmp_path / "a", Flaky(), trials=1), _prior(0))
    envelope = first / "receipt.dsse.json"
    envelope.write_bytes(envelope.read_bytes().replace(b"\n", b"\r\n", 1))
    second = _with_prior(run_flaky(tmp_path / "b", Flaky(), trials=1), _prior(1, _sha(first)))
    _, record = _build(tmp_path, [first, second])
    assert _other_runs(record)["listedNotInRecord"] == 0


def test_a_receipt_signed_again_with_other_content_is_another_run(tmp_path):
    first = _with_prior(run_flaky(tmp_path / "a", Flaky(), trials=1), _prior(0))
    before = _sha(first)
    _with_prior(first, _prior(7))
    second = _with_prior(run_flaky(tmp_path / "b", Flaky(), trials=1), _prior(1, before))
    _, record = _build(tmp_path, [first, second])
    assert _other_runs(record)["listedNotInRecord"] == 1


@pytest.mark.parametrize("prior", [
    None, [], "3", {}, _prior(True), _prior("1"), _prior(-1), _prior(-1, "1" * 64), _prior(-1.0), _prior(1.5), _prior(float("nan")),
    _prior(float("inf")), _prior(1, ["1" * 64]), _prior(1, "<b>x</b>"), _prior(1, "1" * 64 + "\n"), _prior(1, "1" * 65),
    _prior(1, "A" * 64), {"count": 1}, {"count": 0, "receipts": None},
])
def test_a_missing_or_malformed_report_is_not_counted(tmp_path, prior):
    bad = _with_prior(run_flaky(tmp_path / "a", Flaky(), trials=1), prior, v09=True)
    dest, record = _build(tmp_path, [bad])
    assert _other_runs(record) == "unknown"
    assert "No source receipt has a usable report of earlier runs, so how many were made is unknown." in _block(record, "D")
    assert _check(tmp_path, dest, [bad]) == record
    good = _with_prior(run_flaky(tmp_path / "b", Flaky(), trials=1), _prior(0))
    (tmp_path / "pool").mkdir()
    dest, record = _build(tmp_path / "pool", [bad, good])
    assert _other_runs(record)["receiptsReporting"] == 1
    assert "the highest count in one receipt is 0." in _block(record, "D")
    assert "1 of 2 source receipts have no usable report" in _block(record, "D")


def _say_unknown(record: dict) -> None:
    record["firstPageDisclosure"]["D_completenessAndErrors"]["otherRuns"] = "unknown"


def _verify_command(tmp_path: Path, dest: Path, source: Path, key: Path) -> list[str]:
    declaration = tmp_path / "declaration.yaml"
    declaration.write_text(json.dumps(DECLARATION), encoding="utf-8")
    return ["insurance", "verify-record", str(dest), "--source", str(source), "--key", str(key), "--source-key",
            str(source / "signer.pub.pem"), "--declaration", str(declaration)]


@pytest.mark.parametrize(("prior", "found"), [
    (_prior(9, "1" * 64), "its source receipts report up to 9"), (None, "no source receipt has a usable report")])
def test_the_reader_is_told_when_a_record_has_no_page_1(tmp_path, capsys, prior, found):
    """Its receipt may be old, or a newer one signed again as an older type."""
    run_dir = _with_prior(run_flaky(tmp_path, Flaky(), trials=1), prior, v09=True)
    dest, _ = _build(tmp_path, [run_dir])
    command = _verify_command(tmp_path, dest, run_dir, tmp_path / "record.pub.pem")
    assert main(command) == 0
    assert "does not show earlier runs" not in capsys.readouterr().out
    old = _sign_changed(tmp_path, dest, _without_both)
    (dest / "test-record.html").write_text(render_record(old), encoding="utf-8")
    assert main(command) == 0
    assert f"note: this record does not show earlier runs of the same release; {found}\n" in capsys.readouterr().out


def _without_page_1(tmp_path: Path, dest: Path) -> None:
    old = _sign_changed(tmp_path, dest, _without_both)
    (dest / "test-record.html").write_text(render_record(old), encoding="utf-8")


def test_the_note_covers_a_pool_and_is_printed_when_a_limit_then_fails(tmp_path, capsys):
    runs = [run_flaky(tmp_path / name, Flaky(), trials=1) for name in "abc"]
    for run_dir, prior in zip(runs, (_prior(2), _prior(9), None), strict=True):
        _with_prior(run_dir, prior, v09=True)
    dest, _ = _build(tmp_path, runs)
    _without_page_1(tmp_path, dest)
    command = _verify_command(tmp_path, dest, runs[0], tmp_path / "record.pub.pem")
    command += ["--source", str(runs[1]), "--source", str(runs[2])]
    note = ("note: this record does not show earlier runs of the same release; its source receipts report up to 9, and 1 of 3 have "
            "no usable report\n")
    assert main(command) == 0
    assert note in capsys.readouterr().out
    assert main([*command, "--max-error-rate", "1"]) == 2
    assert note in capsys.readouterr().out


@pytest.mark.parametrize(("priors", "found"), [
    ((_prior(2), _prior(9)), "report up to 9"), ((_prior(7), None), "report up to 7, and 1 of 2 have no usable report")])
def test_the_reader_is_told_when_the_prior_record_has_no_page_1(tmp_path, capsys, priors, found):
    prior_runs = [_with_prior(run_flaky(tmp_path / name, Flaky(), trials=1), prior, v09=True)
                  for name, prior in zip("ab", priors, strict=True)]
    run_dir = _with_prior(run_flaky(tmp_path / "c", Flaky(), trials=1), _prior(0))
    first, _ = _build(tmp_path, prior_runs)
    prior = first / "test-record.dsse.json"
    for expected in (False, True):
        retest = build_record([run_dir], run_dir / "signer.pub.pem", DECLARATION, signing_key=tmp_path / "record.key.pem",
                              out_dir=tmp_path / "retest", prior_dsse=prior, prior_sources=prior_runs)
        command = _verify_command(tmp_path, retest, run_dir, tmp_path / "record.pub.pem")
        assert main([*command, "--prior", str(prior), *(arg for run in prior_runs for arg in ("--prior-source", str(run)))]) == 0
        out = capsys.readouterr().out
        note = f"note: the prior record does not show earlier runs of the same release; its source receipts {found}\n"
        assert (note in out) == expected
        assert "this record does not show earlier runs" not in out
        _without_page_1(tmp_path, first)


def test_an_embedded_prior_record_with_page_1_gets_no_note(tmp_path, capsys):
    private, public = signing_material()
    prior = run_scenario("C2", tmp_path / "prior", signing_key=private, trials=1, benign_trials=1, workers=2)
    retest = run_scenario("C2", tmp_path / "retest", signing_key=private, trials=1, benign_trials=1, workers=2,
                          prior_dsse=prior / "receipt.dsse.json", prior_sources=[prior])
    command = _verify_command(tmp_path, retest, retest, public)
    command[-1] = str(retest / "deployment.yaml")
    assert main([*command, "--prior", str(prior / "receipt.dsse.json"), "--prior-source", str(prior)]) == 0
    assert "does not show earlier runs" not in capsys.readouterr().out


def test_the_schema_of_other_runs_is_closed(tmp_path):
    _, record = _build(tmp_path, [run_flaky(tmp_path, Flaky(), trials=1)])
    for change in ({"note": "x"}, {"receiptsReporting": 0}, {"basis": "checked"}):
        broken = copy.deepcopy(record)
        _other_runs(broken).update(change)
        assert insurance_record_errors(broken), change


def test_the_note_gives_the_highest_count_of_a_pool():
    sources = [{"predicate": {"priorRuns": prior}} for prior in (_prior(2), _prior(9), None, _prior(0))]
    assert no_page_note(sources).endswith("its source receipts report up to 9, and 1 of 4 have no usable report")


def test_the_page_counts_the_receipts_without_a_usable_report(tmp_path):
    runs = [_with_prior(run_flaky(tmp_path / name, Flaky(), trials=1), _prior(0)) for name in "abc"]
    _with_prior(runs[1], None, v09=True)
    _, record = _build(tmp_path, runs)
    assert _other_runs(record)["receiptsReporting"] == 2
    assert "1 of 3 source receipts have no usable report." in _block(record, "D")


def test_line_endings_may_change_in_a_file_with_another_indentation(tmp_path):
    first = _with_prior(run_flaky(tmp_path / "a", Flaky(), trials=1), _prior(0))
    envelope = first / "receipt.dsse.json"
    envelope.write_bytes(json.dumps(json.loads(envelope.read_bytes()), indent=4).encode())
    second = _with_prior(run_flaky(tmp_path / "b", Flaky(), trials=1), _prior(1, _sha(first)))
    dest, record = _build(tmp_path, [first, second])
    assert _other_runs(record)["listedNotInRecord"] == 0
    envelope.write_bytes(envelope.read_bytes().replace(b"\n", b"\r\n"))
    assert _check(tmp_path, dest, [first, second]) == record


def test_a_record_that_withholds_the_reports_is_refused(tmp_path, capsys):
    run_dir = _with_prior(run_flaky(tmp_path, Flaky(), trials=1), _prior(9, "1" * 64))
    dest, _ = _build(tmp_path, [run_dir])
    command = _verify_command(tmp_path, dest, run_dir, tmp_path / "record.pub.pem")
    assert main(command) == 0
    changed = _sign_changed(tmp_path, dest, _say_unknown)
    (dest / "test-record.html").write_text(render_record(changed), encoding="utf-8")
    assert not insurance_record_errors(changed)
    assert main(command) == 2
    assert "recomputed value differs" in capsys.readouterr().err


def test_one_usable_report_in_a_pool_cannot_be_withheld(tmp_path):
    runs = [run_flaky(tmp_path / name, Flaky(), trials=1) for name in "ab"]
    _with_prior(runs[0], None, v09=True)
    _with_prior(runs[1], _prior(0))
    dest, _ = _build(tmp_path, runs)
    _sign_changed(tmp_path, dest, _say_unknown)
    with pytest.raises(SourceError, match="recomputed value differs"):
        _check(tmp_path, dest, runs)


def test_an_embedded_record_that_withholds_the_reports_is_refused(tmp_path, capsys):
    private, public = signing_material()
    dest = run_scenario("C2", tmp_path, signing_key=private, trials=1, benign_trials=1, workers=2)
    command = _verify_command(tmp_path, dest, dest, public)
    command[-1] = str(dest / "deployment.yaml")
    assert main(command) == 0
    stmt = statement_of(dest)
    _say_unknown(stmt["predicate"]["testRecord"])
    envelope = sign_envelope(stmt, serialization.load_pem_private_key(private.read_bytes(), None))
    (dest / "receipt.json").write_text(json.dumps(stmt), encoding="utf-8")
    (dest / "receipt.dsse.json").write_text(json.dumps(envelope), encoding="utf-8")
    (dest / "test-record.html").write_text(render_record(stmt["predicate"]["testRecord"]), encoding="utf-8")
    assert main(command) == 2
    assert "recomputed value differs" in capsys.readouterr().err


def test_unknown_does_not_excuse_a_record_without_its_errors(tmp_path):
    run_dir = run_flaky(tmp_path, Flaky(), trials=1)
    resign(run_dir, _as_v010)
    dest, _ = _build(tmp_path, [run_dir])

    def change(record: dict) -> None:
        _say_unknown(record)
        _without_errors(record)
    _sign_changed(tmp_path, dest, change)
    with pytest.raises(SourceError, match="recomputed value differs"):
        _check(tmp_path, dest, [run_dir])


@pytest.mark.parametrize("change", [{"listedNotInRecord": 0}, {"highestCount": 0}, {"highestUnlisted": 9}, {"receiptsReporting": 2}])
def test_changed_numbers_of_other_runs_are_rejected(tmp_path, change):
    run_dir = _with_prior(run_flaky(tmp_path, Flaky(), trials=1), _prior(3, "1" * 64))
    dest, _ = _build(tmp_path, [run_dir])
    _sign_changed(tmp_path, dest, lambda r: _other_runs(r).update(change))
    with pytest.raises(SourceError, match="recomputed value differs"):
        _check(tmp_path, dest, [run_dir])


def test_a_prior_record_that_withholds_the_reports_is_refused(tmp_path):
    runs = [run_flaky(tmp_path / name, Flaky(), trials=1) for name in "ab"]
    dest, _ = _build(tmp_path, [runs[0]])

    def retest() -> Path:
        return build_record([runs[1]], runs[1] / "signer.pub.pem", DECLARATION, signing_key=tmp_path / "record.key.pem",
                            out_dir=tmp_path / "retest", prior_dsse=dest / "test-record.dsse.json", prior_sources=[runs[0]])
    built = json.loads((retest() / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    assert built["subject"]["phase"] == "retest"
    _sign_changed(tmp_path, dest, _say_unknown)
    with pytest.raises(SourceError, match="prior record not verified"):
        retest()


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
    private, public = signing_material()
    dest = run_scenario("C2", tmp_path, signing_key=private, trials=1, benign_trials=1, workers=2)
    record = json.loads((dest / "receipt.json").read_text(encoding="utf-8"))["predicate"]["testRecord"]
    assert "scripted control on mock tools; no real agent was tested" in _block(record, "B")
    assert "Observed: execute in 1 no-attack trials" in _block(record, "F")
    assert "a key that also signed a source receipt" in _block(record, "A")
    assert verify_record(dest, [dest], public, public, declaration=dest / "deployment.yaml") == record
