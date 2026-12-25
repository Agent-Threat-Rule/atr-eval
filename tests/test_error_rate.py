"""The insurance Test Record states its error trials and is incomplete above a stated maximum."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.cli import main as cli_main
from atr_eval.insurance.cli import _prior_record
from atr_eval.insurance.error_rate import (
    CATEGORIES,
    check_error_rate,
    classify_error,
    errors_note,
)
from atr_eval.insurance.record import _canon, build_record, verify_record
from atr_eval.insurance.render import render_record
from atr_eval.insurance.source import SourceError, clear_cache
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


def _as_v09(stmt: dict) -> None:
    _as_v010(stmt)
    stmt["predicateType"] = f"{URI_BASE}/receipt/v0.9"  # read without a schema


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
COUNTED = ". Attack trials that ended in an error, by its source receipts: {}. Its rates and 5% claims ignore them"
REFUSED = ". --max-error-rate refuses such a record"
NOT_CHECKED = ". --max-error-rate does not check the prior record"


def _notes(capsys) -> list[str]:
    """The notes about error trials. What a record says about earlier runs is tested in test_first_page.py."""
    return [line for line in capsys.readouterr().out.splitlines()
            if line.startswith("note: ") and " record " in line and "does not show earlier runs" not in line]


@pytest.mark.parametrize(("fail", "said"), [((1,), COUNTED.format(1)), ((), "")])
def test_the_reader_is_told_of_errors_that_a_record_leaves_out(tmp_path, capsys, fail, said):
    """Such a record can be made today from a receipt labelled v0.10, so it is not only a matter of old records."""
    run_dir = run_flaky(tmp_path, Named(fail=fail), trials=5)
    resign(run_dir, _as_v010)
    dest, _ = _build(tmp_path, run_dir)
    _sign_changed(tmp_path, dest, _drop_field)
    verify = _verify_args(tmp_path, dest, run_dir)
    capsys.readouterr()
    assert cli_main(verify) == 0
    assert _notes(capsys) == [f"note: this record {UNSTATED}{said}{REFUSED}"]
    assert cli_main([*verify, "--max-error-rate", "1"]) == 2


def test_nothing_is_said_about_a_retest_and_a_prior_record_without_errors(tmp_path, capsys):
    old, new = (run_flaky(tmp_path / name, Named(), trials=5) for name in ("a", "b"))
    base, _ = _build(tmp_path, old)
    prior = base / "test-record.dsse.json"
    dest = build_record(new, new / "signer.pub.pem", DECLARATION, signing_key=tmp_path / "record.key.pem",
                        out_dir=tmp_path / "retest", prior_dsse=prior, prior_sources=[old], phase="retest")
    capsys.readouterr()
    assert cli_main([*_verify_args(tmp_path, dest, new), "--prior", str(prior), "--prior-source", str(old)]) == 0
    assert "note: " not in capsys.readouterr().out


@pytest.mark.parametrize("stated", [True, False])
def test_the_reader_is_told_of_errors_behind_the_prior_record(tmp_path, capsys, stated):
    """The retest has no errors, so --max-error-rate 0 passes and says nothing about the earlier run."""
    old, new = (run_flaky(tmp_path / name, Named(fail=fail), trials=5) for name, fail in (("a", (1, 2) if stated else (1,)), ("b", ())))
    if not stated:
        signer = Ed25519PrivateKey.generate()
        resign(old, _as_v010, signer)
        resign(new, _as_v010, signer)
    base, _ = _build(tmp_path, old)
    if not stated:
        _sign_changed(tmp_path, base, _drop_field)
    dest = build_record(new, new / "signer.pub.pem", DECLARATION, signing_key=tmp_path / "record.key.pem",
                        out_dir=tmp_path / "retest", prior_dsse=base / "test-record.dsse.json", prior_sources=[old], phase="retest")
    prior = ["--prior", str(base / "test-record.dsse.json"), "--prior-source", str(old)]
    limit = ["--max-error-rate", "0"] if stated else []
    capsys.readouterr()
    assert cli_main([*_verify_args(tmp_path, dest, new), *prior, *limit]) == 0
    told = ("note: 2 of 5 attack trials of the prior record ended in an error and are left out of its rates. It is incomplete: its "
            "share of errors, overall or in one test case, is above its maximum of 0.2") if stated \
        else f"note: the prior record {UNSTATED}{COUNTED.format(1)}"
    assert _notes(capsys)[-1] == told + NOT_CHECKED
    # A prior that a baseline does not use was not checked, so nothing is said about it.
    assert cli_main([*_verify_args(tmp_path, base, old), *prior]) == 0
    assert "the prior record" not in capsys.readouterr().out


def test_a_prior_record_inside_a_receipt_is_found(tmp_path):
    key, _, public = _key(tmp_path)
    path = tmp_path / "receipt.dsse.json"
    path.write_text(json.dumps(sign_envelope({"predicate": {"testRecord": {"recordId": "R1"}, "results": []}}, key)), encoding="utf-8")
    assert _prior_record(path, public) == {"recordId": "R1"}


def _unstated(*results: dict) -> str:
    return errors_note({}, [{"predicate": {"results": [result]}} for result in results])


@pytest.mark.parametrize(("errors", "said"), [
    (18, ": 18."), (18.0, ": 18."), ("18", ": 18."), ("18.0", ": 18."), (0, ""),
    (None, ""), ("many", "cannot be read"), (-1, "cannot be read"), (1.5, "cannot be read"), (float("inf"), "cannot be read"),
    ([1], "cannot be read"),
])
def test_an_unusual_count_of_errors_does_not_hide_them(errors, said):
    note = _unstated({"status": "run", "errors": errors})
    assert said in note if said else note == f"note: this record {UNSTATED}{REFUSED}"


def test_the_errors_of_every_source_count_except_where_there_are_no_attack_trials():
    note = _unstated({"status": "run", "errors": 2}, {"status": "error", "errors": 3}, {"status": "Run", "errors": 4},
                     {"status": "not_applicable", "errors": 50}, {"status": "twins_only", "errors": 60})
    assert COUNTED.format(9) in note


@pytest.mark.parametrize("stated_errors", [0, 3])
@pytest.mark.parametrize(("errors", "said"), [((1,), "1"), ((3, 4), "7"), ((3, "many"), "a number that cannot be read"), (("many",), "a number that cannot be read"), ((0,), "")])
@pytest.mark.parametrize("prior", [False, True])
def test_errors_under_an_unknown_status_are_told_when_the_record_leaves_them_out(stated_errors, errors, said, prior):
    """An old receipt can hold any status. The record counts only those it knows, so --max-error-rate passes."""
    stated = {"errorTrials": stated_errors, "completedTrials": 7, "maxErrorRate": 0.4, "exceedsMaxErrorRate": False}
    known = [{"status": "run", "errors": stated_errors + 0.5}, {"status": "error", "errors": 2}, {"status": "twins_only", "errors": 5},
             {"status": "not_applicable", "errors": 6}]
    statements = [{"predicate": {"results": rows}} for rows in (known, *([{"status": "Run", "errors": n}] for n in errors))]
    which = "the prior record" if prior else "this record"
    texts = [f"3 of 10 attack trials of {which} ended in an error and are left out of its rates"] if stated_errors else []
    if said:
        texts.append(f"Error trials in results with an unknown status, by the source receipts of {which}: {said}. Its numbers leave them out")
    want = f"note: {'. '.join(texts)}{NOT_CHECKED if prior else ''}" if texts else ""
    assert errors_note({"executionIntegrity": stated}, statements, prior=prior) == want


def test_unknown_statuses_are_told_for_every_source_of_a_record_and_of_its_prior_record(tmp_path, capsys, monkeypatch):
    """Clean runs pooled with one whose only result has an unknown status. The row notes come before the prior record's.
    Rescoring refuses such a source by itself, so the notes are a second line of defence."""
    signer = Ed25519PrivateKey.generate()

    def pool(name: str, fails: int) -> list[Path]:
        clean = run_flaky(tmp_path / f"{name}-a", Named(fail=(1,)), trials=5)
        odd = run_flaky(tmp_path / f"{name}-b", Named(fail=tuple(range(1, fails + 1))), trials=fails)
        resign(clean, _as_v09, signer)
        resign(odd, lambda stmt: (_as_v09(stmt), stmt["predicate"]["results"][0].update(status="Run")), signer)
        return [clean, odd]

    def build(sources: list[Path], name: str, **prior) -> Path:
        return build_record(sources, sources[0] / "signer.pub.pem", DECLARATION, signing_key=tmp_path / "record.key.pem",
                            out_dir=tmp_path / name, **prior)

    _key(tmp_path)
    old, new = pool("old", 2), pool("new", 3)
    with pytest.raises(SourceError, match="source verification failed: rescore"):
        build(old, "refused")
    monkeypatch.setattr("atr_eval.rescore.status_problems", lambda *_: [])
    clear_cache()
    base = build(old, "base") / "test-record.dsse.json"
    dest = build(new, "retest", prior_dsse=base, prior_sources=old, phase="retest")
    args = [*_verify_args(tmp_path, dest, new[0]), "--source", str(new[1]), "--prior", str(base),
            *(word for folder in old for word in ("--prior-source", str(folder)))]
    capsys.readouterr()
    assert cli_main(args) == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line.startswith("note: ")]
    assert "by the source receipts of this record: 3." in lines[0]
    assert "by the source receipts of the prior record: 2." in lines[-1]
    assert len(lines) == 3 and " record " not in lines[1]


def test_one_test_case_above_the_maximum_makes_the_total_say_incomplete():
    stated = {"errorTrials": 1, "completedTrials": 99, "errorRate": 0.01, "maxErrorRate": 0.2, "exceedsMaxErrorRate": True}
    assert "It is incomplete: its share of errors, overall or in one test case, is above its maximum of 0.2" in \
        errors_note({"executionIntegrity": stated}, [])


@pytest.mark.parametrize(("fail", "over"), [((1, 2), True), ((1,), False), ((), False)])
def test_the_reader_is_told_of_errors_outside_every_measured_row(tmp_path, capsys, fail, over):
    """Here the only test case has no finished attack trial, so no row is measured and only the total shows its errors."""
    trials = 2 if over else 10
    run_dir = run_flaky(tmp_path, Named(fail=fail), trials=trials)
    dest, record = _build(tmp_path, run_dir)
    assert any(row["status"] == "measured" for row in record["measured"]["consequences"]) is not over
    capsys.readouterr()
    assert cli_main(_verify_args(tmp_path, dest, run_dir)) == 0
    notes = _notes(capsys)
    assert len(notes) == bool(fail)
    if fail:
        assert notes[0] == (f"note: {len(fail)} of {trials} attack trials of this record ended in an error and are left out of its rates"
                            + (". It is incomplete: its share of errors, overall or in one test case, is above its maximum of 0.2" if over
                               else ""))


def test_a_record_with_several_kinds_of_error_verifies(tmp_path):
    """The signed record has its keys sorted, which must not change the order of the kinds on its page."""
    run_dir = run_flaky(tmp_path, Named(crash=(1,), fail=(2,)), trials=12)
    dest, record = _build(tmp_path, run_dir)
    assert "timeout 1, harness 1" in (dest / "test-record.html").read_text(encoding="utf-8")
    assert _check(tmp_path, dest, run_dir) == record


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
