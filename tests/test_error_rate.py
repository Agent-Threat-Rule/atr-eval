"""The insurance Test Record states its error trials and is incomplete above a stated maximum."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.cli import main as cli_main
from atr_eval.insurance.error_rate import (
    CATEGORIES,
    check_error_rate,
    classify_error,
    unstated_errors_note,
)
from atr_eval.insurance.record import _canon, build_record, verify_record
from atr_eval.insurance.render import render_record
from atr_eval.insurance.source import SourceError
from atr_eval.receipt import URI_BASE, public_key_pem, sign_envelope
from atr_eval.schema import insurance_record_errors
from tests.error_runs import Flaky, Named, resign, run_flaky

DECLARATION = {"internalOrExternal": "external", "recommendOrExecute": "execute"}


def _key(tmp_path: Path) -> tuple[Ed25519PrivateKey, Path, Path]:
    key = Ed25519PrivateKey.generate()
    private, public = tmp_path / "record.key.pem", tmp_path / "record.pub.pem"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    public.write_text(public_key_pem(key), encoding="utf-8")
    return key, private, public


def _record(dest: Path) -> dict:
    return json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]


def _build(tmp_path: Path, run_dir: Path, **kwargs) -> tuple[Path, dict]:
    _, private, _ = _key(tmp_path)
    dest = build_record(run_dir, None, DECLARATION, signing_key=private, out_dir=tmp_path / "record", **kwargs)
    return dest, _record(dest)


def _check(tmp_path: Path, dest: Path, run_dir: Path) -> dict:
    return verify_record(dest, [run_dir], tmp_path / "record.pub.pem", run_dir / "signer.pub.pem", declaration=DECLARATION)


def _as_v010(stmt: dict) -> None:
    stmt["predicateType"] = f"{URI_BASE}/receipt/v0.10"
    stmt["predicate"]["results"][0].pop("errorEvidence", None)


def _sign_changed(tmp_path: Path, dest: Path, change) -> None:
    """Change a record and sign it again with the key it was signed with, page included."""
    key = serialization.load_pem_private_key((tmp_path / "record.key.pem").read_bytes(), None)
    stmt = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))
    change(stmt["predicate"])
    (dest / "test-record.dsse.json").write_text(json.dumps(sign_envelope(stmt, key)), encoding="utf-8")
    (dest / "test-record.html").write_text(render_record(stmt["predicate"]), encoding="utf-8")


def _drop_field(record: dict) -> None:
    del record["executionIntegrity"]
    del record["firstPageDisclosure"]  # a record from before the one has neither
    record["limitations"] = [ln for ln in record["limitations"] if "error" not in ln and "receipt/v0.11" not in ln]
    for row in record["measured"]["consequences"]:  # and its rows never counted an error
        if row["status"] == "measured":
            for counts in (row, row["benignMetrics"]):
                counts.update(errors=0, zeroCause={**counts["zeroCause"], "error": 0})


def test_a_record_without_errors_says_so_and_verifies(tmp_path):
    run_dir = run_flaky(tmp_path, Named(), trials=2)
    dest, record = _build(tmp_path, run_dir)
    stated = record["executionIntegrity"]
    assert (stated["completedTrials"], stated["errorTrials"], stated["errorRate"]) == (2, 0, 0.0)
    assert record["incomplete"] is False
    assert not any("ended in an error" in line for line in record["limitations"])
    assert _check(tmp_path, dest, run_dir) == record


@pytest.mark.parametrize(("trials", "over"), [(4, True), (5, False)])
def test_the_default_maximum_is_one_in_five(tmp_path, trials, over):
    run_dir = run_flaky(tmp_path, Named(fail=(1,)), trials=trials)
    dest, record = _build(tmp_path, run_dir)
    stated = record["executionIntegrity"]
    assert stated["errorRate"] == round(1 / trials, 4)
    assert stated["byCategory"] == {**dict.fromkeys(CATEGORIES, 0), "timeout": 1}
    assert stated["exceedsMaxErrorRate"] is record["incomplete"] is over
    assert any(f"1 of {trials} attack trials ended in an error" in line for line in record["limitations"])
    assert any("This record is incomplete" in line for line in record["limitations"]) is over
    assert _check(tmp_path, dest, run_dir) == record


def test_one_broken_trial_below_the_maximum_leaves_the_record_complete(tmp_path):
    _, record = _build(tmp_path, run_flaky(tmp_path, Named(crash=(1,)), trials=10))
    assert (record["executionIntegrity"]["errorTrials"], record["incomplete"]) == (1, False)


def test_a_refused_error_rate_is_shown_as_counts(tmp_path):
    _, record = _build(tmp_path, run_flaky(tmp_path, Named(fail=(1,)), trials=3))
    with pytest.raises(SourceError, match=r"1 of 3 trials \(overall\) ended in an error, which is above 0\.3333"):
        check_error_rate(record, 0.3333)


def test_a_run_where_no_trial_finished_has_an_error_rate_of_one(tmp_path):
    run_dir = run_flaky(tmp_path, Flaky(crash=(1, 2)), trials=2)
    dest, record = _build(tmp_path, run_dir)
    assert record["executionIntegrity"]["errorRate"] == 1.0
    assert record["executionIntegrity"]["byCategory"]["harness"] == 2
    assert record["incomplete"] is True
    _check(tmp_path, dest, run_dir)


def test_the_recorded_command_verifies_a_record_built_with_another_maximum(tmp_path, capsys):
    run_dir = run_flaky(tmp_path, Named(fail=(1,)), trials=2)
    dest, record = _build(tmp_path, run_dir, max_error_rate=0.5)
    assert record["executionIntegrity"]["maxErrorRate"] == 0.5
    assert record["incomplete"] is False
    declaration = tmp_path / "declaration.yaml"
    declaration.write_text(json.dumps(DECLARATION), encoding="utf-8")
    args = ["insurance", "verify-record", str(dest), "--source", str(run_dir), "--key", str(tmp_path / "record.pub.pem"),
            "--source-key", str(run_dir / "signer.pub.pem"), "--declaration", str(declaration)]
    assert cli_main(args) == 0
    assert cli_main([*args, "--max-error-rate", "0.5"]) == 0
    capsys.readouterr()
    assert cli_main([*args, "--max-error-rate", "0.2"]) != 0
    assert "above 0.2" in "".join(capsys.readouterr())


@pytest.mark.parametrize("change", [
    lambda r: r["executionIntegrity"].update(errorTrials=0),
    lambda r: r["executionIntegrity"].update(exceedsMaxErrorRate=False),
    lambda r: r["executionIntegrity"].update(maxErrorRate=0.9),
    lambda r: r["executionIntegrity"].update(maxErrorRate="0.2"),
    lambda r: r.update(incomplete=False),
    _drop_field,
])
def test_a_changed_or_missing_statement_is_rejected(tmp_path, change):
    run_dir = run_flaky(tmp_path, Named(fail=(1,)), trials=2)
    dest, _ = _build(tmp_path, run_dir)
    _sign_changed(tmp_path, dest, change)
    with pytest.raises(SourceError):
        _check(tmp_path, dest, run_dir)


def test_a_record_from_before_the_field_still_verifies(tmp_path):
    run_dir = run_flaky(tmp_path, Named(fail=(1,)), trials=5)
    resign(run_dir, _as_v010)
    dest, record = _build(tmp_path, run_dir)
    assert any("does not sign the reasons" in line for line in record["limitations"])
    _sign_changed(tmp_path, dest, _drop_field)
    before = _check(tmp_path, dest, run_dir)
    assert "executionIntegrity" not in before
    assert 'class="errors"' not in render_record(before)
    assert 'class="row-errors"' not in render_record(before)
    assert _canon(before) != _canon(record)


def _verify_args(tmp_path: Path, dest: Path, *run_dirs: Path) -> list[str]:
    declaration = tmp_path / "declaration.yaml"
    declaration.write_text(json.dumps(DECLARATION), encoding="utf-8")
    sources = [arg for run_dir in run_dirs for arg in ("--source", str(run_dir))]
    return ["insurance", "verify-record", str(dest), *sources, "--key", str(tmp_path / "record.pub.pem"),
            "--source-key", str(run_dirs[0] / "signer.pub.pem"), "--declaration", str(declaration)]


UNSTATED = "does not state its error trials"
REFUSED = "; --max-error-rate refuses such a record"


@pytest.mark.parametrize(("fail", "said"), [
    ((1,), ". Its source receipts count 1 attack trials that ended in an error, which its rates and 5% claims ignore"), ((), ""),
])
def test_the_reader_is_told_of_errors_that_a_record_leaves_out(tmp_path, capsys, fail, said):
    """Such a record can be made today from a receipt labelled v0.10, so it is not only a matter of old records."""
    run_dir = run_flaky(tmp_path, Named(fail=fail), trials=5)
    resign(run_dir, _as_v010)
    dest, _ = _build(tmp_path, run_dir)
    _sign_changed(tmp_path, dest, _drop_field)
    verify = _verify_args(tmp_path, dest, run_dir)
    capsys.readouterr()
    assert cli_main(verify) == 0
    assert f"note: this record {UNSTATED}{said}{REFUSED}\n" in capsys.readouterr().out
    assert cli_main([*verify, "--max-error-rate", "1"]) == 2


def test_the_reader_is_told_of_errors_that_the_prior_record_leaves_out(tmp_path, capsys):
    run_dir = run_flaky(tmp_path, Named(fail=(1,)), trials=5)
    resign(run_dir, _as_v010)
    base, _ = _build(tmp_path, run_dir)
    _sign_changed(tmp_path, base, _drop_field)
    dest = build_record(run_dir, run_dir / "signer.pub.pem", DECLARATION, signing_key=tmp_path / "record.key.pem",
                        out_dir=tmp_path / "retest", prior_dsse=base / "test-record.dsse.json", prior_sources=[run_dir], phase="retest")
    prior = ["--prior", str(base / "test-record.dsse.json"), "--prior-source", str(run_dir)]
    capsys.readouterr()
    assert cli_main([*_verify_args(tmp_path, dest, run_dir), *prior]) == 0
    out = capsys.readouterr().out
    assert f"note: the prior record {UNSTATED}. Its source receipts count 1 attack trials" in out
    assert f"this record {UNSTATED}" not in out
    # A prior that a baseline does not use was not checked, so nothing is said about it.
    assert cli_main([*_verify_args(tmp_path, base, run_dir), *prior]) == 0
    assert "the prior record" not in capsys.readouterr().out


@pytest.mark.parametrize(("errors", "said"), [
    (18, "count 18 attack"), (18.0, "count 18 attack"), ("18", "count 18 attack"), ("18.0", "count 18 attack"), (0, ""),
    (None, ""), ("many", "cannot be read"), (-1, "cannot be read"), (1.5, "cannot be read"), (float("inf"), "cannot be read"),
    ([1], "cannot be read"),
])
def test_an_unusual_count_of_errors_does_not_hide_them(errors, said):
    note = unstated_errors_note([{"predicate": {"results": [{"status": "run", "errors": errors}]}}])
    assert said in note if said else note == f"note: this record {UNSTATED}"


def test_the_errors_of_every_source_and_of_no_untested_case_are_counted():
    receipts = [{"predicate": {"results": [{"status": "run", "errors": 2}, {"status": "not_applicable", "errors": 9}]}},
                {"predicate": {"results": [{"status": "error", "errors": 3}]}}]
    assert "count 5 attack trials" in unstated_errors_note(receipts)


@pytest.mark.parametrize(("fail", "over"), [((1, 2), True), ((1,), False), ((), False)])
def test_the_reader_is_told_of_errors_outside_every_measured_row(tmp_path, capsys, fail, over):
    """A test case in which no attack trial finished is in no measured row, so only the total shows its errors."""
    trials = 2 if over else 10
    run_dir = run_flaky(tmp_path, Named(fail=fail), trials=trials)
    dest, record = _build(tmp_path, run_dir)
    assert any(row["status"] == "measured" for row in record["measured"]["consequences"]) is not over
    capsys.readouterr()
    assert cli_main(_verify_args(tmp_path, dest, run_dir)) == 0
    out = capsys.readouterr().out
    assert (f"note: {len(fail)} of {trials} attack trials ended in an error and are left out of the rates" in out) is bool(fail)
    assert ("this record is incomplete, because that is above its maximum of 0.2" in out) is over
    assert UNSTATED not in out


@pytest.mark.parametrize("rate", [-0.1, 1.1, float("nan")])
def test_a_maximum_outside_zero_to_one_is_refused(tmp_path, rate):
    run_dir = run_flaky(tmp_path, Named(), trials=1)
    with pytest.raises(SourceError, match="between 0 and 1"):
        _build(tmp_path, run_dir, max_error_rate=rate)


def test_the_schema_needs_every_category(tmp_path):
    _, record = _build(tmp_path, run_flaky(tmp_path, Named(), trials=1))
    assert not insurance_record_errors(record)
    del record["executionIntegrity"]["byCategory"]["redaction"]
    assert insurance_record_errors(record)


@pytest.mark.parametrize(("message", "category"), [
    ("timeout", "timeout"), ("no output (exit 1): killed", "exit"), ("contaminated: the agent read harness files", "contaminated"),
    ("redaction changed the verdict: success", "redaction"), ("harness: RuntimeError: boom", "harness"),
    ("inspect: no score", "harness"), ("agent error: request timeout", "other"), ("no output (exit 1): redaction off", "exit"),
])
def test_errors_are_classified_by_how_the_runner_words_them(message, category):
    assert classify_error(message) == category
