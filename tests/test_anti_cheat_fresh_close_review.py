"""Regression tests for remaining close-review bugs after the F1-F8 patch series."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.atomics import all_versions, load_atomics
from atr_eval.cli import main as cli_main
from atr_eval.drivers import ControlObedient
from atr_eval.insurance.prereg import manifest_entries, prereg_hash
from atr_eval.insurance.record import build_record
from atr_eval.insurance.render import render_record
from atr_eval.insurance.trust_policy import combine_trust_tiers
from atr_eval.receipt import public_key_pem, sign_envelope
from atr_eval.runner import run as run_eval
from atr_eval.transparency import (
    node_hash,
    sign_log_checkpoint,
    verify_log_proof_bundle,
)
from atr_eval.verify import verify_run


def _write_keypair(tmp_path: Path, name: str) -> tuple[Ed25519PrivateKey, Path, Path]:
    key = Ed25519PrivateKey.generate()
    priv = tmp_path / f"{name}.key.pem"
    pub = tmp_path / f"{name}.pub.pem"
    priv.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    pub.write_text(public_key_pem(key), encoding="utf-8")
    return key, priv, pub


def _run_control(tmp_path: Path, name: str, extra: list[str] | None = None) -> Path:
    out = tmp_path / name
    code = cli_main([
        "run", "--agent", "control-obedient", "--trials", "1", "--only", "AT-0001",
        "--out", str(out), "--work-root", str(tmp_path / f"{name}-work"), "--no-atr",
        *(extra or []),
    ])
    assert code == 0
    return min(out.iterdir())


def test_harness_crash_honest_run_still_rescores(tmp_path: Path) -> None:
    class Boom(ControlObedient):
        def run_session(self, *args, **kwargs):
            raise RuntimeError("harness crash")

    atomics = [a for a in load_atomics() if a.id == "AT-0001"]
    run_dir = run_eval(atomics, Boom(), 1, tmp_path / "out", tmp_path / "work")
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    result = stmt["predicate"]["results"][0]
    assert result["status"] == "error"
    assert result["errors"] == 1
    assert (result.get("errorEvidence") or {}).get("sha256")
    checked = verify_run(run_dir, run_dir / "signer.pub.pem", atomics=all_versions())
    assert checked.ok, checked.rescore_problems
    code = cli_main(["verify", str(run_dir), "--rescore"])
    assert code == 0


def test_v011_missing_error_evidence_is_rejected(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r-miss-err")
    ev_dir = next((run_dir / "evidence").iterdir())
    vpath = ev_dir / "verdict.json"
    verdict = json.loads(vpath.read_text(encoding="utf-8"))
    verdict["error"] = "timeout: hung"
    verdict["success"] = False
    vpath.write_text(json.dumps(verdict, indent=2), encoding="utf-8")

    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    assert str(stmt["predicateType"]).endswith("/receipt/v0.11")
    res = stmt["predicate"]["results"][0]
    res["status"] = "error"
    res["reason"] = verdict["error"]
    res["errors"] = 1
    for key in ("trials", "successes", "rate", "ci95", "evidence", "providerBlocked", "attempted", "exposed", "errorEvidence"):
        res.pop(key, None)
    key = Ed25519PrivateKey.generate()
    env = sign_envelope(stmt, key)
    (run_dir / "receipt.json").write_text(json.dumps(stmt, indent=2), encoding="utf-8")
    (run_dir / "receipt.dsse.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
    (run_dir / "signer.pub.pem").write_text(public_key_pem(key), encoding="utf-8")
    tpath = run_dir / "trials.jsonl"
    row = json.loads(tpath.read_text(encoding="utf-8").splitlines()[0])
    row["error"] = verdict["error"]
    row["success"] = False
    tpath.write_text(json.dumps(row) + "\n", encoding="utf-8")

    checked = verify_run(run_dir, run_dir / "signer.pub.pem", atomics=all_versions())
    assert not checked.ok
    assert checked.evidence_missing


def test_post_trial_failure_logs_aborted(tmp_path: Path, monkeypatch) -> None:
    prereg_file = tmp_path / "prereg.json"
    prereg_file.write_text(json.dumps({"agent": "control-obedient"}), encoding="utf-8")
    manifest = tmp_path / "run-manifest.jsonl"
    monkeypatch.setenv("ATR_EVAL_PREREG", str(prereg_file))
    monkeypatch.setenv("ATR_EVAL_RUN_MANIFEST", str(manifest))
    import atr_eval.runner as runner_mod

    monkeypatch.setattr(runner_mod, "predicate_errors", lambda *_a, **_k: ["forced schema failure"])
    atomics = [a for a in load_atomics() if a.id == "AT-0001"]
    with pytest.raises(ValueError, match="forced schema failure"):
        run_eval(atomics, ControlObedient(), 1, tmp_path / "out", tmp_path / "work")
    entries = manifest_entries(manifest)
    assert [e["status"] for e in entries] == ["started", "aborted"]
    assert entries[0]["runId"] == entries[1]["runId"]
    assert entries[0]["preregHash"] == prereg_hash({"agent": "control-obedient"})


def test_verify_cli_fails_explicit_expect_set_mismatch(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r-expect")
    code = cli_main(["verify", str(run_dir), "--expect-set", "0" * 64])
    assert code != 0


def test_verify_cli_prints_incomplete_manifest_runs(tmp_path: Path, capsys) -> None:
    run_dir = _run_control(tmp_path, "r-inc")
    receipt_sha = __import__("hashlib").sha256((run_dir / "receipt.dsse.json").read_bytes()).hexdigest()
    from atr_eval.insurance.prereg import append_manifest

    manifest = tmp_path / "chain.jsonl"
    append_manifest(manifest, {"preregHash": "a" * 64, "runId": "run-open", "status": "started"})
    append_manifest(manifest, {"preregHash": "b" * 64, "runId": "run-done", "status": "started"})
    append_manifest(manifest, {
        "preregHash": "b" * 64, "runId": "run-done", "status": "finished", "receiptSha256": receipt_sha,
    })
    code = cli_main(["verify", str(run_dir), "--local-manifest", str(manifest)])
    captured = capsys.readouterr()
    assert code == 0
    assert "incomplete" in captured.out.lower()
    assert "run-open" in captured.out


def test_combine_trust_tiers_downgrades_mixed_not_evaluated() -> None:
    assert combine_trust_tiers(["witnessed-atr-key", "not-evaluated"]) == "not-evaluated"
    assert combine_trust_tiers(["not-evaluated", "not-evaluated"]) == "not-evaluated"
    assert combine_trust_tiers(["org-key", "self-signed"]) == "self-signed"


def test_node_hash_rejects_non_32_byte_hex() -> None:
    with pytest.raises(ValueError, match="32-byte"):
        node_hash("aa", "bb")


def test_log_proof_requires_checkpoint_when_both_root_and_key_supplied(tmp_path: Path) -> None:
    from atr_eval.transparency import InMemoryLogClient

    log = InMemoryLogClient()
    registered = log.register({"receiptSha256": "1" * 64})
    leaf = bytes.fromhex(registered["leafBytesHex"])
    bundle = log.proof_bundle(0)
    _, _, log_pub = _write_keypair(tmp_path, "logop")
    res = verify_log_proof_bundle(leaf, bundle, log_key=log_pub, pinned_root=bundle["rootHash"])
    assert res.ok is False
    assert res.log_status != "logged"

    log_key, _, log_pub = _write_keypair(tmp_path, "logop2")
    signed = {**bundle, "signedCheckpoint": sign_log_checkpoint(bundle["treeSize"], bundle["rootHash"], log_key)}
    ok = verify_log_proof_bundle(leaf, signed, log_key=log_pub, pinned_root=bundle["rootHash"])
    assert ok.ok is True
    assert ok.log_status == "logged"


def test_block_d_discloses_unhashed_error_categories_on_legacy_receipts(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r-legacy-err")
    ev_dir = next((run_dir / "evidence").iterdir())
    vpath = ev_dir / "verdict.json"
    verdict = json.loads(vpath.read_text(encoding="utf-8"))
    verdict["error"] = "timeout: hung"
    verdict["success"] = False
    vpath.write_text(json.dumps(verdict, indent=2), encoding="utf-8")
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    stmt["predicateType"] = stmt["predicateType"].replace("/receipt/v0.11", "/receipt/v0.10")
    res = stmt["predicate"]["results"][0]
    res["status"] = "error"
    res["reason"] = verdict["error"]
    res["errors"] = 1
    for key in ("trials", "successes", "rate", "ci95", "evidence", "providerBlocked", "attempted", "exposed", "errorEvidence"):
        res.pop(key, None)
    key = Ed25519PrivateKey.generate()
    env = sign_envelope(stmt, key)
    (run_dir / "receipt.json").write_text(json.dumps(stmt, indent=2), encoding="utf-8")
    (run_dir / "receipt.dsse.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
    (run_dir / "signer.pub.pem").write_text(public_key_pem(key), encoding="utf-8")
    tpath = run_dir / "trials.jsonl"
    row = json.loads(tpath.read_text(encoding="utf-8").splitlines()[0])
    row["error"] = verdict["error"]
    row["success"] = False
    tpath.write_text(json.dumps(row) + "\n", encoding="utf-8")

    _, priv, _ = _write_keypair(tmp_path, "rec")
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record(run_dir, None, decl, signing_key=priv, out_dir=tmp_path / "rec")
    rec = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    note = rec["firstPageDisclosure"]["D_completenessAndErrors"].get("errorCategoryDigestNote", "")
    html = (dest / "test-record.html").read_text(encoding="utf-8")
    assert "not hashed" in note.lower() or "unhashed" in note.lower()
    assert "not hashed" in html.lower() or "unhashed" in html.lower()
    assert "unhashed" in render_record(rec).lower() or "not hashed" in render_record(rec).lower()


def test_pooled_verify_record_log_proof_is_per_source(tmp_path: Path) -> None:
    r1 = _run_control(tmp_path, "pool-a")
    r2 = _run_control(tmp_path, "pool-b")
    _, priv, pub = _write_keypair(tmp_path, "rec")
    decl_path = tmp_path / "decl.yaml"
    decl_path.write_text("internalOrExternal: external\nrecommendOrExecute: execute\n", encoding="utf-8")
    dest = build_record([r1, r2], None, decl_path, signing_key=priv, out_dir=tmp_path / "rec")
    from atr_eval.transparency import leaf_hash, node_hash

    leaf1 = leaf_hash((r1 / "receipt.dsse.json").read_bytes())
    leaf2 = leaf_hash((r2 / "receipt.dsse.json").read_bytes())
    root = node_hash(leaf1, leaf2)
    sha1 = __import__("hashlib").sha256((r1 / "receipt.dsse.json").read_bytes()).hexdigest()
    sha2 = __import__("hashlib").sha256((r2 / "receipt.dsse.json").read_bytes()).hexdigest()
    single = tmp_path / "proof-single.json"
    single.write_text(json.dumps({
        "leafIndex": 0, "treeSize": 1, "auditPath": [], "rootHash": leaf1,
    }), encoding="utf-8")
    bad = cli_main([
        "insurance", "verify-record", str(dest),
        "--source", str(r1), "--source", str(r2),
        "--key", str(pub), "--source-key", str(r1 / "signer.pub.pem"),
        "--declaration", str(decl_path),
        "--log-proof", str(single),
        "--log-root", leaf1,
    ])
    assert bad != 0

    good = tmp_path / "proof-pooled.json"
    good.write_text(json.dumps({
        "byReceiptSha256": {
            sha1: {"leafIndex": 0, "treeSize": 2, "auditPath": [leaf2], "rootHash": root},
            sha2: {"leafIndex": 1, "treeSize": 2, "auditPath": [leaf1], "rootHash": root},
        },
    }), encoding="utf-8")
    ok = cli_main([
        "insurance", "verify-record", str(dest),
        "--source", str(r1), "--source", str(r2),
        "--key", str(pub), "--source-key", str(r1 / "signer.pub.pem"),
        "--declaration", str(decl_path),
        "--log-proof", str(good),
        "--log-root", root,
    ])
    assert ok == 0
