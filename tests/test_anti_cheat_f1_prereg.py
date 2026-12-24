"""F1: a run started with ATR_EVAL_PREREG signs a receipt that carries preregHash.

The threat: without a signed link to a plan fixed before the run, a submitter could choose or change the plan (agent,
trial count, stop rule) after seeing the results and present it as decided in advance."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from atr_eval.cli import main
from atr_eval.insurance.prereg import manifest_entries, prereg_hash
from atr_eval.receipt import verify_envelope
from atr_eval.schema import predicate_errors
from atr_eval.verify import verify_run
from tests.insurance.support import signing_material

PREREG = {"agent": "control-obedient", "trialsPerAtomic": 1, "stop": "one trial per atomic"}


def _run(tmp_path: Path, name: str) -> tuple[int, Path | None]:
    out = tmp_path / name
    code = main(["run", "--agent", "control-obedient", "--trials", "1", "--only", "AT-0001", "--out", str(out),
                 "--work-root", str(tmp_path / f"{name}-work"), "--no-atr"])
    runs = sorted(out.iterdir()) if out.is_dir() else []
    return code, (runs[0] if runs else None)


def _predicate(run: Path) -> dict:
    return json.loads((run / "receipt.json").read_text(encoding="utf-8"))["predicate"]


def _use_prereg(tmp_path: Path, monkeypatch) -> str:
    path = tmp_path / "prereg.json"
    path.write_text(json.dumps(PREREG), encoding="utf-8")
    monkeypatch.setenv("ATR_EVAL_PREREG", str(path))
    monkeypatch.setenv("ATR_EVAL_RUN_MANIFEST", str(tmp_path / "run-manifest.jsonl"))
    return prereg_hash(PREREG)


def test_prereg_run_signs_receipt_with_prereg_hash(tmp_path, monkeypatch):
    digest = _use_prereg(tmp_path, monkeypatch)
    code, run = _run(tmp_path, "prereg")
    assert code == 0 and run is not None
    assert _predicate(run)["preregHash"] == digest
    assert (run / "receipt.dsse.json").is_file()
    assert verify_run(run).ok
    assert main(["verify", str(run), "--rescore"]) == 0
    entries = manifest_entries(tmp_path / "run-manifest.jsonl")
    assert [(row["status"], row["preregHash"]) for row in entries] == [("started", digest), ("finished", digest)]


def test_build_record_carries_prereg_hash(tmp_path, monkeypatch):
    digest = _use_prereg(tmp_path, monkeypatch)
    code, run = _run(tmp_path, "prereg")
    assert code == 0 and run is not None
    private, public = signing_material()
    declaration = tmp_path / "deployment.yaml"
    declaration.write_text(
        "deploymentRef: D1\ninternalOrExternal: external\nrecommendOrExecute: execute\ndeclaredBy: deployer\n",
        encoding="utf-8",
    )
    dest = tmp_path / "record"
    assert main(["insurance", "build-record", str(run), "--signing-key", str(private), "--key", str(public),
                 "--declaration", str(declaration), "--out", str(dest)]) == 0
    signed = verify_envelope(
        json.loads((dest / "test-record.dsse.json").read_text(encoding="utf-8")),
        (dest / "test-record.pub.pem").read_text(encoding="utf-8"),
    )
    assert signed["predicate"]["preregHash"] == digest
    record = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    assert record["preregHash"] == digest
    assert main(["insurance", "verify-record", str(dest), "--source", str(run), "--key", str(dest / "test-record.pub.pem"),
                 "--source-key", str(public), "--declaration", str(dest / "deployment.yaml")]) == 0


def test_run_without_prereg_unchanged(tmp_path, monkeypatch):
    monkeypatch.delenv("ATR_EVAL_PREREG", raising=False)
    code, run = _run(tmp_path, "plain")
    assert code == 0 and run is not None
    assert "preregHash" not in _predicate(run)
    assert verify_run(run).ok


def _valid_predicate(tmp_path: Path, monkeypatch) -> dict:
    monkeypatch.delenv("ATR_EVAL_PREREG", raising=False)
    code, run = _run(tmp_path, "base")
    assert code == 0 and run is not None
    predicate = _predicate(run)
    assert predicate_errors(predicate) == []
    return predicate


def test_prereg_hash_in_predicate_passes_schema(tmp_path, monkeypatch):
    predicate = _valid_predicate(tmp_path, monkeypatch)
    predicate["preregHash"] = prereg_hash(PREREG)
    assert predicate_errors(predicate) == []


@pytest.mark.parametrize("bad", ["XYZ", "A" * 64, "a" * 63, "a" * 65, "a" * 64 + "\n", "", 123, None])
def test_prereg_hash_wrong_format_rejected(tmp_path, monkeypatch, bad):
    predicate = copy.deepcopy(_valid_predicate(tmp_path, monkeypatch))
    predicate["preregHash"] = bad
    assert predicate_errors(predicate), f"preregHash {bad!r} should fail the receipt schema"


def test_unknown_predicate_field_still_rejected(tmp_path, monkeypatch):
    predicate = _valid_predicate(tmp_path, monkeypatch)
    predicate["preregHash"] = prereg_hash(PREREG)
    predicate["somethingElse"] = "x"
    assert predicate_errors(predicate)
