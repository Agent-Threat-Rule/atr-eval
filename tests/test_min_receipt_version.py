"""`verify --min-receipt-version`: the reader, not the receipt's own label, decides which rules a receipt must meet."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from atr_eval.atomics import load_atomics
from atr_eval.cli import main as cli_main
from atr_eval.drivers import ControlObedient
from atr_eval.receipt import RECEIPT_VERSIONS, URI_BASE
from atr_eval.runner import _aggregate
from tests.error_runs import Flaky, resign, run_flaky, statement_of
from tests.trust_files import entry, new_key, policy_file

V09_RUN = Path(__file__).parents[1] / "examples/runs/20261102T201630Z-grok-allow-all"
PLAIN = ("trial_id", "token", "evidence_sha256")  # what the row of a crash did not have before v0.11


def _verify(capsys, run_dir: Path, *args: str) -> tuple[int, list[str]]:
    capsys.readouterr()
    code = cli_main(["verify", str(run_dir), *args])
    return code, capsys.readouterr().out.splitlines()


def _label(version: str) -> Callable[[dict], None]:
    return lambda stmt: stmt.update(predicateType=f"{URI_BASE}/receipt/v{version}")


def _relabel_and_hide(run_dir: Path, hidden: int, as_crash: bool) -> None:
    """Label a v0.11 run as v0.10, turn successes into crashes with no folder, or drop them, and sign it again."""
    path = run_dir / "trials.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert all(row["success"] for row in rows)
    for row in rows[:hidden]:
        shutil.rmtree(run_dir / "evidence" / row["trial_id"])
    crashes = [{**{k: v for k, v in row.items() if k not in PLAIN}, "success": False, "error": "harness: RuntimeError: broke"}
               for row in rows[:hidden]]
    rows = (crashes if as_crash else []) + rows[hidden:]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    atomic = next(a for a in load_atomics() if a.id == "AT-0001")
    result = _aggregate(atomic, [{"evidence_sha256": "", **row} for row in rows])
    result.pop("errorEvidence", None)

    def change(stmt: dict) -> None:
        _label("0.10")(stmt)
        stmt["predicate"]["results"] = [result]
    resign(run_dir, change)


@pytest.mark.parametrize(("hidden", "as_crash"), [(2, True), (3, True), (2, False)])
def test_a_relabelled_receipt_passes_unless_the_reader_sets_a_minimum(tmp_path, capsys, hidden, as_crash):
    run_dir = run_flaky(tmp_path, ControlObedient())
    assert _verify(capsys, run_dir, "--rescore", "--min-receipt-version", "0.11")[0] == 0
    _relabel_and_hide(run_dir, hidden, as_crash)
    result = statement_of(run_dir)["predicate"]["results"][0]
    assert (result.get("successes", 0), result["errors"]) == (3 - hidden, hidden if as_crash else 0)

    code, out = _verify(capsys, run_dir, "--rescore")
    if as_crash:
        assert (code, out[-1]) == (0, "self-key check"), out
    else:  # trials left out of the count are noticed in every version
        assert (code, out[-1]) == (1, "verification failed") and f"  AT-0001: the receipt plans 3 trials but counts {3 - hidden}" in out
    assert any("--min-receipt-version 0.11" in line for line in out) == as_crash
    code, out = _verify(capsys, run_dir, "--rescore", "--min-receipt-version", "0.11")
    assert (code, out[-1]) == (1, "verification failed")
    assert out[-2] == "PROBLEM: this receipt is labelled v0.10, older than v0.11, the oldest you accept"


@pytest.mark.parametrize("extra", [["--rescore"], [], ["--signature-only"]])
@pytest.mark.parametrize("label", ["0.9", "0.10", "0.11"])
def test_versions_are_compared_as_numbers(tmp_path, capsys, label, extra):
    run_dir = V09_RUN
    if label != "0.9":
        run_dir = run_flaky(tmp_path, ControlObedient(), trials=1)
        resign(run_dir, _label(label))
    plain_code, plain = _verify(capsys, run_dir, *extra)
    assert plain_code == 0
    assert not any("receipt version" in line for line in plain)
    for at, oldest in enumerate(["0.9", "0.10", "0.11"]):
        code, out = _verify(capsys, run_dir, *extra, "--min-receipt-version", oldest)
        accepted = ["0.9", "0.10", "0.11"].index(label) >= at
        assert code == (0 if accepted else 1), (label, oldest)
        assert out[-1] == (plain[-1] if accepted else "verification failed")
        if accepted:  # the flag adds one line and changes no other
            assert out == [*plain[:-1], f"receipt version: v{label} (the oldest you accept is v{oldest})", plain[-1]]


def test_the_accepted_versions_are_listed_oldest_first():
    assert RECEIPT_VERSIONS == ("0.9", "0.10", "0.11")


@pytest.mark.parametrize("value", ["0.12", "0.8", "0.1", "0.110", "v0.11", "0.11 ", "latest", "", "1"])
def test_a_bad_value_is_a_usage_error_before_the_run_is_read(tmp_path, capsys, value):
    with pytest.raises(SystemExit) as stop:
        cli_main(["verify", str(tmp_path / "absent"), "--min-receipt-version", value])
    assert stop.value.code == 2
    printed = capsys.readouterr()
    assert not printed.out
    assert "argument --min-receipt-version: invalid choice" in printed.err
    assert all(version in printed.err for version in ("0.9", "0.10", "0.11"))


@pytest.mark.parametrize("unknown", ["0.12", "0.11x", "1"])
def test_an_unknown_receipt_version_is_still_refused(tmp_path, capsys, unknown):
    run_dir = run_flaky(tmp_path, ControlObedient(), trials=1)
    resign(run_dir, _label(unknown))
    for extra in ([], ["--min-receipt-version", "0.9"]):
        assert cli_main(["verify", str(run_dir), *extra]) == 2
        assert "unsupported predicate type" in capsys.readouterr().err


def test_the_version_comes_from_the_signed_statement(tmp_path, capsys):
    run_dir = run_flaky(tmp_path, ControlObedient(), trials=1)
    resign(run_dir, _label("0.10"))
    copy = statement_of(run_dir)
    _label("0.11")(copy)
    (run_dir / "receipt.json").write_text(json.dumps(copy), encoding="utf-8")
    code, out = _verify(capsys, run_dir, "--min-receipt-version", "0.11")
    assert code == 1
    assert any("labelled v0.10" in line for line in out)


@pytest.mark.parametrize("check", ["policy", "set"])
def test_another_check_that_passes_does_not_excuse_an_older_label(tmp_path, capsys, check):
    run_dir = run_flaky(tmp_path, ControlObedient(), trials=1)
    resign(run_dir, _label("0.10"))
    if check == "policy":
        extra = ["--trust-policy", str(policy_file(tmp_path / "policy.json", entry(run_dir / "signer.pub.pem")))]
    else:
        extra = ["--expect-set", statement_of(run_dir)["predicate"]["atomicSet"]["digest"]["sha256"]]
    code, out = _verify(capsys, run_dir, *extra)
    assert (code, out[-1]) == (0, "verified with trusted key" if check == "policy" else "self-key check")
    code, out = _verify(capsys, run_dir, *extra, "--min-receipt-version", "0.11")
    assert (code, out[-1]) == (1, "verification failed")
    assert any("labelled v0.10" in line for line in out)


@pytest.mark.parametrize(("label", "code", "line"), [
    ("0.11", 0, "receipt version: v0.11"), ("0.10", 1, "PROBLEM: this receipt is labelled v0.10"),
])
def test_the_version_is_read_with_the_key_the_reader_gave(tmp_path, capsys, label, code, line):
    run_dir = run_flaky(tmp_path, ControlObedient(), trials=1)
    resign(run_dir, _label(label))
    given = shutil.copy(run_dir / "signer.pub.pem", tmp_path / "given.pem")
    shutil.copy(new_key(tmp_path, "other")[2], run_dir / "signer.pub.pem")
    got, out = _verify(capsys, run_dir, "--key", str(given), "--min-receipt-version", "0.11")
    assert got == code
    assert any(printed.startswith(line) for printed in out)


def test_a_recent_label_does_not_excuse_another_failure(tmp_path, capsys):
    run_dir = run_flaky(tmp_path, Flaky(crash=(1,)))
    resign(run_dir, lambda stmt: stmt["predicate"]["results"][0].pop("errorEvidence"))
    code, out = _verify(capsys, run_dir, "--min-receipt-version", "0.11")
    assert (code, out[-1]) == (1, "verification failed")


def test_only_the_note_on_unsigned_errors_names_the_flag(tmp_path, capsys):
    """This run has another note, on twins that reached the goal, and no error."""
    code, out = _verify(capsys, V09_RUN, "--rescore")
    assert code == 0
    assert sum(line.startswith("note: ") and "no-attack twins reached the attacker's goal" in line for line in out) == 1
    assert not any("--min-receipt-version" in line for line in out)
