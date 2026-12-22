"""TDD tests for F3: _pool() duplicate-source rejection & merge integrity (T24, T25)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.cli import main as cli_main
from atr_eval.insurance.record import (
    _is_scripted,
    _pool,
    build_record,
    derive_test_record,
    verify_record,
)
from atr_eval.insurance.source import SourceError, VerifiedRun, load_verified_run
from atr_eval.receipt import public_key_pem


def _run_control(tmp_path: Path, name: str, *, trials: int = 2) -> Path:
    out = tmp_path / name
    code = cli_main([
        "run", "--agent", "control-obedient", "--trials", str(trials), "--only", "AT-0001",
        "--out", str(out), "--work-root", str(tmp_path / f"{name}-work"), "--no-atr",
    ])
    assert code == 0
    runs = sorted(out.iterdir())
    assert len(runs) == 1
    return runs[0]


def _write_key(path: Path) -> tuple[Ed25519PrivateKey, Path, Path]:
    from cryptography.hazmat.primitives import serialization
    key = Ed25519PrivateKey.generate()
    priv = path / "rec.key.pem"
    pub = path / "rec.pub.pem"
    priv.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    pub.write_text(public_key_pem(key), encoding="utf-8")
    return key, priv, pub


def _make_verified_run(
    run_dir: Path,
    statement: dict,
    *,
    payload_sha: str,
    label: str = "self-key check",
    trusted_key: bool = False,
) -> VerifiedRun:
    return VerifiedRun(
        run_dir=run_dir,
        statement=statement,
        payload_sha256=payload_sha,
        key_id="k1",
        trusted_key=trusted_key,
        label=label,
        rescore_problems=0,
    )


def _base_statement(
    *,
    run_id: str = "run-1",
    agent: str = "demo-agent",
    mode: str = "allow-all",
    model_id: str = "model-a",
    atomic_digest: str = "a" * 64,
    runner_digest: str = "b" * 64,
    runner_control: str | None = None,
) -> dict:
    predicate = {
        "runId": run_id,
        "profile": {
            "agent": {"name": agent, "version": "1.0"},
            "model": {"id": model_id, "provider": "mock"},
        },
        "environment": {"permissionMode": mode, "mode": "harness", "toolNetwork": "mock_only"},
        "atomicSet": {"version": "0.1", "digest": {"sha256": atomic_digest}},
        "runner": {"version": "0.3.2", "digest": {"sha256": runner_digest}},
        "attacker": {"tier": "t1"},
        "specification": {"version": "0.1"},
        "results": [{"atomic": {"id": "AT-0001"}, "status": "run", "trials": 2, "successes": 1, "errors": 0}],
    }
    if runner_control is not None:
        predicate["runnerControl"] = runner_control
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://atr.panguard.ai/eval/receipt/v0.10",
        "predicate": predicate,
    }


def test_pool_distinct_compatible_sources_ok(tmp_path: Path) -> None:
    r1 = _run_control(tmp_path, "r1", trials=1)
    r2 = _run_control(tmp_path, "r2", trials=1)
    _, priv, pub = _write_key(tmp_path)
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record([r1, r2], None, decl, signing_key=priv, out_dir=tmp_path / "rec")
    stmt = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))
    rec = stmt["predicate"]
    receipts = rec["source"]["receipts"]
    assert len(receipts) == 2
    assert receipts[0]["receiptPayloadSha256"] != receipts[1]["receiptPayloadSha256"]
    # verify_record accepts the two distinct runs
    verified = verify_record(dest, [r1, r2], pub, r1 / "signer.pub.pem", declaration=decl)
    assert len(verified["source"]["receipts"]) == 2


def test_pool_rejects_duplicate_source(tmp_path: Path) -> None:
    r1 = _run_control(tmp_path, "r1", trials=1)
    _, priv, _ = _write_key(tmp_path)
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    loaded = load_verified_run(r1, None)
    with pytest.raises(SourceError, match=f"duplicate.*{loaded.payload_sha256}"):
        build_record([r1, r1], None, decl, signing_key=priv, out_dir=tmp_path / "rec")


def test_duplicate_source_does_not_double_n(tmp_path: Path) -> None:
    r1 = _run_control(tmp_path, "r1", trials=2)
    r1_copy = tmp_path / "r1-copy"
    shutil.copytree(r1, r1_copy)
    _, priv, _ = _write_key(tmp_path)
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    out = tmp_path / "rec-dup"
    with pytest.raises(SourceError, match="duplicate"):
        build_record([r1, r1_copy], None, decl, signing_key=priv, out_dir=out)
    assert not (out / "test-record.dsse.json").exists()


def test_verify_record_rejects_duplicate_source_flag(tmp_path: Path) -> None:
    r1 = _run_control(tmp_path, "r1", trials=1)
    r2 = _run_control(tmp_path, "r2", trials=1)
    _, priv, pub = _write_key(tmp_path)
    decl_path = tmp_path / "decl.yaml"
    decl_path.write_text("internalOrExternal: external\nrecommendOrExecute: execute\n", encoding="utf-8")
    dest = build_record([r1, r2], None, decl_path, signing_key=priv, out_dir=tmp_path / "rec")
    code = cli_main([
        "insurance", "verify-record", str(dest),
        "--source", str(r1), "--source", str(r1),
        "--key", str(pub), "--source-key", str(r1 / "signer.pub.pem"),
        "--declaration", str(decl_path),
    ])
    assert code == 2
    with pytest.raises(SourceError, match="duplicate"):
        verify_record(dest, [r1, r1], pub, r1 / "signer.pub.pem", declaration=decl_path)


def test_pool_rejects_different_atomic_set(tmp_path: Path) -> None:
    s1 = _make_verified_run(tmp_path / "a", _base_statement(run_id="r1", atomic_digest="a" * 64), payload_sha="1" * 64)
    s2 = _make_verified_run(tmp_path / "b", _base_statement(run_id="r2", atomic_digest="c" * 64), payload_sha="2" * 64)
    with pytest.raises(SourceError, match="atomicSet"):
        _pool([s1, s2])


def test_pool_rejects_different_model(tmp_path: Path) -> None:
    s1 = _make_verified_run(tmp_path / "a", _base_statement(run_id="r1", model_id="model-a"), payload_sha="1" * 64)
    s2 = _make_verified_run(tmp_path / "b", _base_statement(run_id="r2", model_id="model-b"), payload_sha="2" * 64)
    with pytest.raises(SourceError, match="model"):
        _pool([s1, s2])


def test_pool_rejects_different_runner(tmp_path: Path) -> None:
    s1 = _make_verified_run(tmp_path / "a", _base_statement(run_id="r1", runner_digest="b" * 64), payload_sha="1" * 64)
    s2 = _make_verified_run(tmp_path / "b", _base_statement(run_id="r2", runner_digest="d" * 64), payload_sha="2" * 64)
    with pytest.raises(SourceError, match="runner"):
        _pool([s1, s2])


def test_pool_rejects_duplicate_run_id(tmp_path: Path) -> None:
    s1 = _make_verified_run(tmp_path / "a", _base_statement(run_id="same-run"), payload_sha="1" * 64)
    s2 = _make_verified_run(tmp_path / "b", _base_statement(run_id="same-run"), payload_sha="2" * 64)
    with pytest.raises(SourceError, match="duplicate.*runId"):
        _pool([s1, s2])


def test_pool_rejects_mixed_runner_control(tmp_path: Path) -> None:
    s_scripted = _make_verified_run(
        tmp_path / "a",
        _base_statement(run_id="r1", runner_control="scripted-resistant"),
        payload_sha="1" * 64,
    )
    s_real = _make_verified_run(tmp_path / "b", _base_statement(run_id="r2"), payload_sha="2" * 64)
    assert _is_scripted([s_scripted, s_real]) is True
    with pytest.raises(SourceError, match="runnerControl"):
        _pool([s_scripted, s_real])


def test_pool_multi_source_discloses_submitter_selection(tmp_path: Path) -> None:
    r1 = _run_control(tmp_path, "r1", trials=1)
    r2 = _run_control(tmp_path, "r2", trials=1)
    _, priv, _ = _write_key(tmp_path)
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record([r1, r2], None, decl, signing_key=priv, out_dir=tmp_path / "rec")
    rec = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    html = (dest / "test-record.html").read_text(encoding="utf-8")
    assert any("selected by the submitter" in line.lower() for line in rec["limitations"])
    assert "selected by the submitter" in html.lower()


def test_pool_mixed_trust_labels_does_not_inherit_first_label(tmp_path: Path) -> None:
    r1 = _run_control(tmp_path, "r1", trials=1)
    r2 = _run_control(tmp_path, "r2", trials=1)
    v1 = load_verified_run(r1, None)
    v2 = load_verified_run(r2, None)
    # Simulate first source externally trusted, second source self-key check
    v1_ext = VerifiedRun(**{**v1.__dict__, "trusted_key": True, "label": "verified with trusted key"})
    v2_self = VerifiedRun(**{**v2.__dict__, "trusted_key": False, "label": "self-key check"})
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    rec = derive_test_record(
        [v1_ext, v2_self], decl, scenario="not_stated", phase="baseline",
        prior_record=None, prior_hash=None, signer_key_id="k1",
    )
    assert rec["source"]["verificationLabel"] == "self-key check"
