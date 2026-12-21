"""TDD tests for F7: Challenge Nonce, Freshness Window, local hash-chain manifest, LogClient, receipt/v0.11 (T19)."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from atr_eval.cli import main as cli_main
from atr_eval.insurance.prereg import append_manifest, manifest_entries
from atr_eval.receipt import HISTORICAL_PREDICATE_TYPES, PREDICATE_TYPE, URI_BASE
from atr_eval.transparency import (
    InMemoryLogClient,
    LocalChainLogClient,
    NullLogClient,
    evaluate_freshness,
    verify_inclusion_proof,
    verify_local_chain,
    verify_log_proof_bundle,
)


def _run_control(tmp_path: Path, name: str, extra_args: list[str] | None = None) -> Path:
    out = tmp_path / name
    cmd = [
        "run", "--agent", "control-obedient", "--trials", "1", "--only", "AT-0001",
        "--out", str(out), "--work-root", str(tmp_path / f"{name}-work"), "--no-atr",
        *(extra_args or []),
    ]
    code = cli_main(cmd)
    assert code == 0
    return min(out.iterdir())


def test_receipt_v011_and_historical_types() -> None:
    assert PREDICATE_TYPE == f"{URI_BASE}/receipt/v0.11"
    assert f"{URI_BASE}/receipt/v0.9" in HISTORICAL_PREDICATE_TYPES
    assert f"{URI_BASE}/receipt/v0.10" in HISTORICAL_PREDICATE_TYPES
    assert f"{URI_BASE}/receipt/v0.11" in HISTORICAL_PREDICATE_TYPES


def test_fresh_nonce_ok(tmp_path: Path) -> None:
    now = dt.datetime.now(dt.UTC)
    nonce = "nonce-1234567890abcdef"
    cid = "chal-001"
    run_dir = _run_control(tmp_path, "r-fresh", ["--challenge-nonce", nonce, "--challenge-id", cid])
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    assert stmt["predicateType"] == PREDICATE_TYPE
    assert stmt["predicate"]["challenge"] == {"challengeId": cid, "nonce": nonce}
    registry = {
        "challenges": [{
            "challengeId": cid,
            "nonce": nonce,
            "issuedAt": (now - dt.timedelta(minutes=5)).isoformat(),
            "expiresAt": (now + dt.timedelta(minutes=30)).isoformat(),
            "singleUse": True,
            "usedBy": [],
        }],
    }
    res = evaluate_freshness(stmt, registry, now=now, require_challenge=True, receipt_sha256="a" * 64)
    assert res.ok is True
    assert res.freshness_status == "fresh"


def test_old_receipt_no_challenge(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r-old")
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    # Simulate historical v0.10 receipt without challenge
    stmt["predicateType"] = f"{URI_BASE}/receipt/v0.10"
    res = evaluate_freshness(stmt, None, require_challenge=False)
    assert res.ok is True
    assert res.freshness_status == "no-challenge"


def test_nonce_mismatch(tmp_path: Path) -> None:
    now = dt.datetime.now(dt.UTC)
    run_dir = _run_control(tmp_path, "r-bad", ["--challenge-nonce", "wrong-nonce-123456", "--challenge-id", "chal-1"])
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    registry = {
        "challenges": [{
            "challengeId": "chal-1",
            "nonce": "expected-nonce-999999",
            "issuedAt": (now - dt.timedelta(minutes=5)).isoformat(),
            "expiresAt": (now + dt.timedelta(minutes=30)).isoformat(),
        }],
    }
    res = evaluate_freshness(stmt, registry, now=now, require_challenge=True)
    assert res.ok is False
    assert res.freshness_status == "nonce-mismatch"


def test_nonce_expired(tmp_path: Path) -> None:
    now = dt.datetime.now(dt.UTC)
    nonce = "expired-nonce-123456"
    run_dir = _run_control(tmp_path, "r-exp", ["--challenge-nonce", nonce, "--challenge-id", "chal-exp"])
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    registry = {
        "challenges": [{
            "challengeId": "chal-exp",
            "nonce": nonce,
            "issuedAt": (now - dt.timedelta(hours=2)).isoformat(),
            "expiresAt": (now - dt.timedelta(minutes=1)).isoformat(),
        }],
    }
    res = evaluate_freshness(stmt, registry, now=now, require_challenge=True)
    assert res.ok is False
    assert res.freshness_status == "expired"


def test_nonce_reused(tmp_path: Path) -> None:
    now = dt.datetime.now(dt.UTC)
    nonce = "reused-nonce-1234567"
    run_dir = _run_control(tmp_path, "r-reuse", ["--challenge-nonce", nonce, "--challenge-id", "chal-r"])
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    registry = {
        "challenges": [{
            "challengeId": "chal-r",
            "nonce": nonce,
            "issuedAt": (now - dt.timedelta(minutes=5)).isoformat(),
            "expiresAt": (now + dt.timedelta(minutes=30)).isoformat(),
            "singleUse": True,
            "usedBy": ["b" * 64],
        }],
    }
    res = evaluate_freshness(stmt, registry, now=now, require_challenge=True, receipt_sha256="a" * 64)
    assert res.ok is False
    assert res.freshness_status == "reused"


def test_replay_old_receipt_without_nonce_disclosed(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r-no-nonce")
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    res_required = evaluate_freshness(stmt, {"challenges": []}, require_challenge=True)
    assert res_required.ok is False
    assert res_required.freshness_status == "no-challenge"
    res_optional = evaluate_freshness(stmt, {"challenges": []}, require_challenge=False)
    assert res_optional.ok is True
    assert res_optional.freshness_status == "no-challenge"
    assert "replay" in res_optional.reason.lower()


def test_local_chain_ok(tmp_path: Path) -> None:
    mpath = tmp_path / "run-manifest.jsonl"
    client = LocalChainLogClient(mpath)
    client.register({"preregHash": "1" * 64, "runId": "r1", "status": "started"})
    client.register({"preregHash": "1" * 64, "status": "finished", "runId": "r1"})
    entries = manifest_entries(mpath)
    assert len(entries) == 2
    assert entries[0]["prevHash"] == "0" * 64
    assert entries[1]["prevHash"] == entries[0]["entryHash"]
    res = verify_local_chain(mpath)
    assert res.ok is True
    assert res.log_status == "local-chain-only"
    assert res.incomplete_runs == []


def test_chain_middle_entry_tampered(tmp_path: Path) -> None:
    mpath = tmp_path / "run-manifest.jsonl"
    append_manifest(mpath, {"preregHash": "1" * 64, "status": "started"})
    append_manifest(mpath, {"preregHash": "1" * 64, "status": "finished", "runId": "r1"})
    append_manifest(mpath, {"preregHash": "2" * 64, "status": "started"})
    lines = mpath.read_text(encoding="utf-8").splitlines()
    mid = json.loads(lines[1])
    mid["runId"] = "tampered"
    lines[1] = json.dumps(mid, sort_keys=True)
    mpath.write_text("\n".join(lines) + "\n", encoding="utf-8")
    res = verify_local_chain(mpath)
    assert res.ok is False
    assert res.log_status == "chain-broken"


def test_chain_rewritten_not_claimed_complete(tmp_path: Path) -> None:
    mpath = tmp_path / "run-manifest.jsonl"
    append_manifest(mpath, {"preregHash": "a" * 64, "status": "started"})
    append_manifest(mpath, {"preregHash": "a" * 64, "status": "finished"})
    res = verify_local_chain(mpath)
    assert res.log_status == "local-chain-only"
    assert "cannot prove" in res.note.lower()


def test_started_without_finish_listed_incomplete(tmp_path: Path) -> None:
    mpath = tmp_path / "run-manifest.jsonl"
    append_manifest(mpath, {"preregHash": "a" * 64, "status": "started"})
    res = verify_local_chain(mpath)
    assert res.ok is True
    assert len(res.incomplete_runs) == 1
    assert res.incomplete_runs[0]["preregHash"] == "a" * 64


def test_invalid_inclusion_proof_rejected() -> None:
    log = InMemoryLogClient()
    p0 = log.register({"receiptSha256": "1" * 64})
    p1 = log.register({"receiptSha256": "2" * 64})
    log.register({"receiptSha256": "3" * 64})
    # Valid proof for entry 1
    bundle = log.proof_bundle(1)
    leaf = p1["leafBytesHex"]
    res_ok = verify_log_proof_bundle(bytes.fromhex(leaf), bundle, pinned_root=bundle["rootHash"])
    assert res_ok.ok is True
    assert res_ok.log_status == "logged"
    # Tampered root -> proof-invalid
    bad_bundle = {**bundle, "rootHash": "f" * 64}
    res_bad = verify_log_proof_bundle(bytes.fromhex(leaf), bad_bundle, pinned_root=bundle["rootHash"])
    assert res_bad.ok is False
    assert res_bad.log_status == "proof-invalid"
    # Direct verify_inclusion_proof sanity check on leaf 0
    b0 = log.proof_bundle(0)
    assert verify_inclusion_proof(
        bytes.fromhex(p0["leafBytesHex"]), b0["leafIndex"], b0["treeSize"], b0["auditPath"], b0["rootHash"],
    )
    # NullLogClient
    null_client = NullLogClient()
    assert null_client.checkpoint() is None
