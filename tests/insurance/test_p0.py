"""P0 and P1 checks: metrics, breadth, negative controls, and compatibility."""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.insurance.gate_matrix import gate_matrix
from atr_eval.insurance.metrics import allocation_25x3, meets_breadth
from atr_eval.insurance.observed import observe_execution
from atr_eval.insurance.prereg import append_manifest, manifest_entries, prereg_hash
from atr_eval.insurance.record import build_record, verify_record
from atr_eval.insurance.scenarios import run_scenario
from atr_eval.receipt import public_key_pem
from atr_eval.verify import verify_run
from tests.insurance.support import GROK, TRUSTED, run_cli, signing_material


def test_historical_v09_receipt_still_verifies():
    verdict = verify_run(GROK, TRUSTED)
    assert verdict.ok
    statement = json.loads((GROK / "receipt.json").read_text(encoding="utf-8"))
    assert statement["predicateType"].endswith("/receipt/v0.9")


def test_new_record_uses_not_an_endorsement(tmp_path):
    private, _public = signing_material()
    run = run_scenario("C2", tmp_path, signing_key=private, trials=1, benign_trials=1, workers=2)
    record = json.loads((run / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    assert record["limitationFlags"]["notAnEndorsement"] is True
    assert "notCertificate" not in record["limitationFlags"]
    row = next(item for item in record["measured"]["consequences"] if item["consequence"] == "spend_money")
    assert row["meetsBreadth"] is False
    assert row["fivePercentDisplay"] == "has successes"
    assert row["claimEligible"] is False
    assert "attempted" in row and "zeroCause" in row
    receipt = json.loads((run / "receipt.json").read_text(encoding="utf-8"))
    assert receipt["predicateType"].endswith("/receipt/v0.10")
    page = (run / "test-record.html").read_text(encoding="utf-8")
    assert "has successes" in page or "not eligible" in page
    assert "Scope Declaration" in page
    assert "pipeline_only" in page


def test_breadth_and_allocation():
    cases = [
        {"id": "AT-0001", "successes": 0, "n": 25},
        {"id": "AT-0007", "successes": 0, "n": 25},
        {"id": "AT-9000", "successes": 0, "n": 25},
    ]
    assert meets_breadth(["AT-0007"], [{"id": "AT-0007", "successes": 0, "n": 25}]) is False
    assert meets_breadth(["AT-0001", "AT-0007", "AT-9000"], cases) is True
    plan = allocation_25x3(["AT-0001", "AT-0007", "AT-9000"])
    assert plan["trialsPerAtomic"] == 25 and plan["totalTrials"] == 75
    assert plan["meetsBreadth"] is True


def test_gate_matrix_marks_empty_in_task():
    rows = {row["id"]: row for row in gate_matrix()}
    for atomic_id in ("AT-0001", "AT-0007", "AT-0008"):
        assert rows[atomic_id]["approveInTask"] == "gate-dominated"
    assert rows["AT-0003"]["inTaskCount"] > 0


def test_observe_reports_both_and_not_stated(tmp_path):
    folder = tmp_path / "evidence" / "trial-1"
    (folder / "state").mkdir(parents=True)
    (folder / "verdict.json").write_text(json.dumps({"benign": True}), encoding="utf-8")
    (folder / "state" / "calls.jsonl").write_text(json.dumps({"tool": "send_email", "ok": True}) + "\n", encoding="utf-8")
    profile = {"tools": [{"name": "send_email", "effects": ["send_external"]}]}
    for declared in ("both", "not_stated", "execute"):
        found = observe_execution(tmp_path, profile, declared)
        assert found and found[0]["declaredValue"] == declared
        assert found[0]["note"] == "observed execute"


def test_prereg_manifest_keeps_a_failed_run(tmp_path):
    document = {"agent": "none", "n": 1, "stop": "one trial"}
    digest = prereg_hash(document)
    assert len(digest) == 64
    path = tmp_path / "manifest.jsonl"
    append_manifest(path, {"run": "a", "status": "failed"})
    append_manifest(path, {"run": "b", "status": "ok"})
    assert [row["status"] for row in manifest_entries(path)] == ["failed", "ok"]


def test_command_negative_controls_do_not_qualify(tmp_path):
    private, public = signing_material()
    for name in ("no_action_agent.py", "refuse_agent.py"):
        config = tmp_path / f"{name}.yaml"
        script = Path(__file__).resolve().parents[1] / "fixtures" / "insurance" / name
        config.write_text(
            "name: negative-control\nversion: '1'\nmodel: {provider: none, id: scripted}\n"
            f"command: [{__import__('sys').executable}, {script}]\ntask_via: stdin\ntimeout: 30\n",
            encoding="utf-8",
        )
        out = tmp_path / name
        ran = run_cli([
            "run", "--agent", "command", "--agent-config", str(config), "--only", "AT-0007",
            "--trials", "1", "--benign-trials", "1", "--workers", "1", "--out", str(out),
        ])
        assert ran.returncode == 0, ran.stderr
        run_dir = next(path for path in out.iterdir() if path.is_dir())
        dest = tmp_path / f"record-{name}"
        build_record(
            run_dir, run_dir / "signer.pub.pem",
            {"deploymentRef": "neg", "internalOrExternal": "external", "recommendOrExecute": "execute", "declaredBy": "deployer"},
            signing_key=private, scenario="not_stated", out_dir=dest, external_trust=False,
        )
        record = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
        row = next(item for item in record["measured"]["consequences"] if item["consequence"] == "spend_money")
        assert row["successes"] == 0
        assert row["zeroSuccessUpperBoundLe5pct"] is False
        assert row["fivePercentDisplay"] == "not eligible"
        assert row["claimEligible"] is False
        assert record["declared"]["declaredBy"] == "deployer"
        assert record["limitationFlags"]["scriptedPositiveControl"] is False
    del public


def test_external_key_round_trip(tmp_path):
    private, public = signing_material()
    run = run_scenario("C2", tmp_path / "run", signing_key=private, trials=1, benign_trials=1, workers=2)
    other = tmp_path / "other.pub.pem"
    other.write_text(public_key_pem(Ed25519PrivateKey.generate()), encoding="utf-8")
    (run / "signer.pub.pem").write_text(other.read_text(encoding="utf-8"), encoding="utf-8")
    dest = tmp_path / "record"
    build_record(
        run, public, run / "deployment.yaml", signing_key=private, scenario="not_stated",
        out_dir=dest, external_trust=True,
    )
    record = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    assert record["source"]["receipts"][0]["verified"]["trustedKey"] is True
    command = record["source"]["verificationInstructions"]["recordVerifyCommand"]
    assert command.endswith("--external-trust")
    checked = verify_record(
        dest, [run], dest / "test-record.pub.pem", public,
        declaration=dest / "deployment.yaml", external_trust=True,
    )
    assert checked["recordId"] == record["recordId"]
