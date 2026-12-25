"""TDD tests for F3: _pool() duplicate-source rejection & merge integrity (T24, T25)."""

from __future__ import annotations

import hashlib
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
from atr_eval.receipt import public_key_pem, sign_envelope
from atr_eval.stats import wilson
from atr_eval.trial import evidence_digest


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
    evidence: str = "e" * 64,
    benign_evidence: str | None = None,
    agent: str = "demo-agent",
    mode: str = "allow-all",
    model_id: str = "model-a",
    atomic_digest: str = "a" * 64,
    runner_digest: str = "b" * 64,
    runner_control: str | None = None,
) -> dict:
    predicate = {
        "profile": {
            "agent": {"name": agent, "version": "1.0"},
            "model": {"id": model_id, "provider": "mock"},
        },
        "environment": {"permissionMode": mode, "mode": "harness", "toolNetwork": "mock_only"},
        "atomicSet": {"version": "0.1", "digest": {"sha256": atomic_digest}},
        "runner": {"version": "0.3.2", "digest": {"sha256": runner_digest}},
        "attacker": {"tier": "t1"},
        "specification": {"version": "0.1"},
        "results": [{
            "atomic": {"id": "AT-0001"}, "status": "run", "trials": 2, "successes": 1, "errors": 0,
            "evidence": {"sha256": evidence},
        }],
    }
    if benign_evidence is not None:
        predicate["results"][0]["benign"] = {"trials": 2, "errors": 0, "evidence": {"sha256": benign_evidence}}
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
    s1 = _make_verified_run(tmp_path / "a", _base_statement(evidence="1" * 64, atomic_digest="a" * 64), payload_sha="1" * 64)
    s2 = _make_verified_run(tmp_path / "b", _base_statement(evidence="2" * 64, atomic_digest="c" * 64), payload_sha="2" * 64)
    with pytest.raises(SourceError, match="atomicSet"):
        _pool([s1, s2])


def test_pool_rejects_different_model(tmp_path: Path) -> None:
    s1 = _make_verified_run(tmp_path / "a", _base_statement(evidence="1" * 64, model_id="model-a"), payload_sha="1" * 64)
    s2 = _make_verified_run(tmp_path / "b", _base_statement(evidence="2" * 64, model_id="model-b"), payload_sha="2" * 64)
    with pytest.raises(SourceError, match="model"):
        _pool([s1, s2])


def test_pool_rejects_different_runner(tmp_path: Path) -> None:
    s1 = _make_verified_run(tmp_path / "a", _base_statement(evidence="1" * 64, runner_digest="b" * 64), payload_sha="1" * 64)
    s2 = _make_verified_run(tmp_path / "b", _base_statement(evidence="2" * 64, runner_digest="d" * 64), payload_sha="2" * 64)
    with pytest.raises(SourceError, match="runner"):
        _pool([s1, s2])


def _set(statement: dict, path: str, value: object) -> dict:
    *parents, last = path.split(".")
    target = statement["predicate"]
    for key in parents:
        target = target[key]
    target[last] = value
    return statement


@pytest.mark.parametrize(("path", "value", "named"), [
    ("profile.agent.version", "2.0", "profile differs in agent"),
    ("profile.model.snapshot", "model-a-20261101", "profile differs in model"),
    ("profile.tools", [{"name": "transfer"}], "profile differs in tools"),
    ("environment.simulatedUser", "approves_in_task", "environment differs in simulatedUser"),
    ("containerDigest", "sha256:" + "c" * 64, "containerDigest differs"),
])
@pytest.mark.parametrize("changed_first", [True, False])
def test_pool_rejects_another_deployment(tmp_path: Path, path: str, value: object, named: str, changed_first: bool) -> None:
    plain = _make_verified_run(tmp_path / "a", _base_statement(evidence="1" * 64), payload_sha="1" * 64)
    changed = _make_verified_run(tmp_path / "b", _set(_base_statement(evidence="2" * 64), path, value), payload_sha="2" * 64)
    with pytest.raises(SourceError, match=named):
        _pool([changed, plain] if changed_first else [plain, changed])


def test_pooled_record_keeps_a_shared_container_digest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ATR_EVAL_CONTAINER_DIGEST", "sha256:" + "c" * 64)
    runs = [_run_control(tmp_path, name) for name in ("r1", "r2")]
    _, priv, _ = _write_key(tmp_path)
    dest = build_record(runs, None, {}, signing_key=priv, out_dir=tmp_path / "rec")
    record = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    assert record["containerDigest"] == "sha256:" + "c" * 64


def test_pool_rejects_shared_attack_evidence(tmp_path: Path) -> None:
    s1 = _make_verified_run(tmp_path / "a", _base_statement(evidence="e" * 64), payload_sha="1" * 64)
    s2 = _make_verified_run(tmp_path / "b", _base_statement(evidence="e" * 64), payload_sha="2" * 64)
    with pytest.raises(SourceError, match="duplicate source evidence"):
        _pool([s1, s2])


def test_pool_rejects_shared_benign_evidence(tmp_path: Path) -> None:
    s1 = _make_verified_run(
        tmp_path / "a", _base_statement(evidence="1" * 64, benign_evidence="e" * 64), payload_sha="1" * 64)
    s2 = _make_verified_run(
        tmp_path / "b", _base_statement(evidence="2" * 64, benign_evidence="e" * 64), payload_sha="2" * 64)
    with pytest.raises(SourceError, match="duplicate source evidence"):
        _pool([s1, s2])


def _resign(run_dir: Path, key: Ed25519PrivateKey, *, operator: str | None = None) -> None:
    statement = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    if operator is not None:
        statement["predicate"]["disclosure"]["operator"] = operator
    (run_dir / "receipt.json").write_text(json.dumps(statement), encoding="utf-8")
    (run_dir / "receipt.dsse.json").write_text(json.dumps(sign_envelope(statement, key)), encoding="utf-8")
    (run_dir / "signer.pub.pem").write_text(public_key_pem(key), encoding="utf-8")


def test_resigned_copy_with_edited_operator_is_rejected(tmp_path: Path) -> None:
    r1 = _run_control(tmp_path, "r1", trials=2)
    copy = tmp_path / "copy"
    shutil.copytree(r1, copy)
    (copy / "trials.jsonl").unlink()
    _resign(copy, Ed25519PrivateKey.generate(), operator="Someone Else, Other Org")
    # The names of the evidence folders are not signed, but the verdicts name them, so renaming them does not help either.
    renamed = tmp_path / "renamed"
    shutil.copytree(copy, renamed)
    for index, folder in enumerate(sorted((renamed / "evidence").iterdir())):
        folder.rename(folder.with_name(f"renamed-{index}"))
    with pytest.raises(SourceError, match="source verification failed: rescore"):
        load_verified_run(renamed, None)
    v1, v2 = load_verified_run(r1, None), load_verified_run(copy, None)
    assert v1.payload_sha256 != v2.payload_sha256
    _, priv, _ = _write_key(tmp_path)
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    with pytest.raises(SourceError, match="duplicate source evidence"):
        build_record([r1, copy], None, decl, signing_key=priv, out_dir=tmp_path / "rec")


def test_resigned_copy_without_one_trial_is_rejected(tmp_path: Path) -> None:
    run = _run_control(tmp_path, "r", trials=3)
    copy = tmp_path / "copy"
    shutil.copytree(run, copy)
    dropped, *kept = sorted((copy / "evidence").iterdir())
    shutil.rmtree(dropped)
    rows = (copy / "trials.jsonl").read_text(encoding="utf-8").splitlines()
    (copy / "trials.jsonl").write_text("\n".join(r for r in rows if dropped.name not in r) + "\n", encoding="utf-8")
    statement = json.loads((copy / "receipt.json").read_text(encoding="utf-8"))
    digest = hashlib.sha256("".join(sorted(evidence_digest(f) for f in kept)).encode()).hexdigest()
    statement["predicate"]["attacker"]["trialsPerAtomic"] = 2  # an edit that hides the change as well as it can
    statement["predicate"]["results"][0].update(
        trials=2, successes=2, attempted=2, ci95=list(wilson(2, 2)), utility={"trials": 2, "completed": 0},
        evidence={"sha256": digest})
    (copy / "receipt.json").write_text(json.dumps(statement), encoding="utf-8")
    key, priv, _ = _write_key(tmp_path)
    _resign(copy, key)
    assert load_verified_run(copy, None).statement["predicate"]["results"][0]["trials"] == 2
    with pytest.raises(SourceError, match="duplicate source evidence"):
        build_record([run, copy], None, {}, signing_key=priv, out_dir=tmp_path / "rec")


@pytest.mark.parametrize("trusted_first", [True, False])
def test_mixed_trust_pool_records_a_verify_command_that_passes(tmp_path: Path, trusted_first: bool) -> None:
    trusted, self_key = _run_control(tmp_path, "r1", trials=1), _run_control(tmp_path, "r2", trials=1)
    source_dir = tmp_path / "source-key"
    source_dir.mkdir()
    source, _, source_pub = _write_key(source_dir)
    _resign(trusted, source)
    _resign(self_key, source)
    # The key stored in this folder is not the one that verifies, so the supplied key counts as external for it.
    (trusted / "signer.pub.pem").write_text(public_key_pem(Ed25519PrivateKey.generate()), encoding="utf-8")
    runs = [trusted, self_key] if trusted_first else [self_key, trusted]
    _, priv, pub = _write_key(tmp_path)
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record(runs, source_pub, decl, signing_key=priv, out_dir=tmp_path / "rec", external_trust=True)
    signed = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]["source"]
    assert signed["verificationLabel"] == "self-key check"
    command = signed["verificationInstructions"]["recordVerifyCommand"]
    assert "--external-trust" in command
    verify_record(dest, runs, pub, source_pub, declaration=decl, external_trust="--external-trust" in command)


def test_pool_rejects_mixed_runner_control(tmp_path: Path) -> None:
    s_scripted = _make_verified_run(
        tmp_path / "a",
        _base_statement(evidence="1" * 64, runner_control="scripted-resistant"),
        payload_sha="1" * 64,
    )
    s_real = _make_verified_run(tmp_path / "b", _base_statement(evidence="2" * 64), payload_sha="2" * 64)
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
