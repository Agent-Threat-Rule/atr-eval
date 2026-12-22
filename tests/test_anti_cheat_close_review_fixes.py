"""Regression tests for all 6 P0 and 8 P1 findings from 09-close-review-findings.md."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.atomics import all_versions
from atr_eval.cli import main as cli_main
from atr_eval.insurance.prereg import append_manifest, manifest_entries, prereg_hash
from atr_eval.insurance.record import _is_scripted, _pool, build_record, verify_record
from atr_eval.insurance.source import SourceError, VerifiedRun
from atr_eval.insurance.trust_policy import (
    POLICY_PREDICATE_TYPE,
    load_trust_policy,
    public_key_sha256,
)
from atr_eval.insurance.wording import check_wording
from atr_eval.receipt import URI_BASE, public_key_pem, sign_envelope
from atr_eval.release_manifest import (
    VERIFIER_MODULES,
    check_release,
    load_release_manifest,
    sign_release_manifest,
    verifier_digest,
)
from atr_eval.rescore import _count_problems
from atr_eval.transparency import (
    InMemoryLogClient,
    evaluate_freshness,
    sign_log_checkpoint,
    verify_local_chain,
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


# --- P0-1: Block H wording must pass wording.py allowlist ---
def test_p0_1_block_h_wording_passes_allowlist(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r-p01")
    _, priv, _ = _write_keypair(tmp_path, "rec")
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record(run_dir, None, decl, signing_key=priv, out_dir=tmp_path / "rec")
    html = (dest / "test-record.html").read_text(encoding="utf-8")
    findings = check_wording(html)
    assert not any(f.kind in {"loss_frequency_review", "pricing_claim"} for f in findings), findings


# --- P0-2: Multi-source verify-record must check EVERY source using verified_statement ---
def test_p0_2_verify_record_checks_all_sources_freshness(tmp_path: Path) -> None:
    now = dt.datetime.now(dt.UTC)
    r1 = _run_control(tmp_path, "r1", ["--challenge-nonce", "good-nonce-12345678", "--challenge-id", "c1"])
    r2 = _run_control(tmp_path, "r2")  # NO challenge nonce on source[1]!
    _, priv, pub = _write_keypair(tmp_path, "rec")
    decl_path = tmp_path / "decl.yaml"
    decl_path.write_text("internalOrExternal: external\nrecommendOrExecute: execute\n", encoding="utf-8")
    dest = build_record([r1, r2], None, decl_path, signing_key=priv, out_dir=tmp_path / "rec")
    reg_path = tmp_path / "reg.json"
    reg_path.write_text(json.dumps({
        "challenges": [{
            "challengeId": "c1",
            "nonce": "good-nonce-12345678",
            "issuedAt": (now - dt.timedelta(minutes=5)).isoformat(),
            "expiresAt": (now + dt.timedelta(minutes=30)).isoformat(),
        }],
    }), encoding="utf-8")
    # Must FAIL because source[1] has no challenge nonce even though source[0] is fresh
    code = cli_main([
        "insurance", "verify-record", str(dest),
        "--source", str(r1), "--source", str(r2),
        "--key", str(pub), "--source-key", str(r1 / "signer.pub.pem"),
        "--declaration", str(decl_path),
        "--challenge-registry", str(reg_path), "--require-challenge",
    ])
    assert code == 2


# --- P0-3: Historical receipt/v0.10 with embedded testRecord must still verify ---
def test_p0_3_v010_receipt_with_embedded_test_record_verifies(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r-v10")
    _, priv, _pub = _write_keypair(tmp_path, "rec")
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record(run_dir, None, decl, signing_key=priv, out_dir=tmp_path / "rec")
    tr = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    stmt["predicateType"] = f"{URI_BASE}/receipt/v0.10"
    stmt["predicate"]["testRecord"] = tr
    key = Ed25519PrivateKey.generate()
    env = sign_envelope(stmt, key)
    (run_dir / "receipt.json").write_text(json.dumps(stmt, indent=2), encoding="utf-8")
    (run_dir / "receipt.dsse.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
    (run_dir / "signer.pub.pem").write_text(public_key_pem(key), encoding="utf-8")
    verdict = verify_run(run_dir, run_dir / "signer.pub.pem", atomics=all_versions())
    assert verdict.ok


# --- P0-4: _pool() rejects mixed runnerControl & _is_scripted() uses any() ---
def test_p0_4_pool_rejects_mixed_runner_control(tmp_path: Path) -> None:
    def _mk(run_id: str, sha: str, ctrl: str | None) -> VerifiedRun:
        pred = {
            "runId": run_id,
            "profile": {"agent": {"name": "a"}, "model": {"id": "m1"}},
            "environment": {"permissionMode": "allow-all"},
            "atomicSet": {"digest": {"sha256": "a" * 64}},
            "runner": {"digest": {"sha256": "b" * 64}},
            "results": [],
        }
        if ctrl is not None:
            pred["runnerControl"] = ctrl
        return VerifiedRun(tmp_path / run_id, {"predicate": pred}, sha, "k1", False, "self-key check", 0)

    s_scripted = _mk("r1", "1" * 64, "scripted-resistant")
    s_real = _mk("r2", "2" * 64, None)
    assert _is_scripted([s_scripted, s_real]) is True
    with pytest.raises(SourceError, match="runnerControl"):
        _pool([s_scripted, s_real])


# --- P0-5: runner.py logs started at start & aborted on failure; verify_local_chain keys by runId ---
def test_p0_5_manifest_aborted_and_run_id_keying(tmp_path: Path, monkeypatch) -> None:
    # Part A: two runs share preregHash; run1 never finished, run2 finished -> run1 MUST remain incomplete
    mpath = tmp_path / "m.jsonl"
    append_manifest(mpath, {"preregHash": "a" * 64, "runId": "run-1", "status": "started"})
    append_manifest(mpath, {"preregHash": "a" * 64, "runId": "run-2", "status": "started"})
    append_manifest(mpath, {"preregHash": "a" * 64, "runId": "run-2", "status": "finished", "receiptSha256": "c" * 64})
    res = verify_local_chain(mpath)
    assert res.ok is True
    assert len(res.incomplete_runs) == 1
    assert res.incomplete_runs[0]["runId"] == "run-1"

    # Part B: a mid-run failure logs started + aborted in manifest
    prereg_file = tmp_path / "prereg.json"
    prereg_file.write_text(json.dumps({"agent": "control-obedient"}), encoding="utf-8")
    mpath2 = tmp_path / "m-abort.jsonl"
    monkeypatch.setenv("ATR_EVAL_PREREG", str(prereg_file))
    monkeypatch.setenv("ATR_EVAL_RUN_MANIFEST", str(mpath2))
    from atr_eval.atomics import load_atomics
    from atr_eval.runner import run as run_eval

    class _BoomDriver:
        name = "boom"
        config = "na"
        def environment(self):
            return {"mode": "harness", "permissionMode": "allow-all", "toolNetwork": "mock_only"}
        def describe(self):
            return {"agent": {"name": "boom", "version": "0"}, "model": {"id": "m", "provider": "p"}}
        def run_session(self, *args, **kwargs):
            raise RuntimeError("boom")

    atomics = [a for a in load_atomics() if a.id == "AT-0001"]
    # Cause failure inside run() after started is logged (by raising from _check_controls)
    import atr_eval.runner as runner_mod
    monkeypatch.setattr(runner_mod, "_check_controls", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError, match="boom"):
        run_eval(atomics, _BoomDriver(), 1, tmp_path / "out", tmp_path / "work")
    entries = manifest_entries(mpath2)
    assert [e["status"] for e in entries] == ["started", "aborted"]
    assert entries[0]["runId"] == entries[1]["runId"]
    assert entries[0]["preregHash"] == prereg_hash({"agent": "control-obedient"})


# --- P0-6: Unsigned / self-forged RFC 6962 --log-proof must NOT be accepted as logged ---
def test_p0_6_forged_unsigned_log_proof_rejected(tmp_path: Path) -> None:
    log = InMemoryLogClient()
    p0 = log.register({"receiptSha256": "1" * 64})
    leaf = bytes.fromhex(p0["leafBytesHex"])
    forged_bundle = log.proof_bundle(0)  # no signedCheckpoint, no pinned_root
    res_unsigned = verify_log_proof_bundle(leaf, forged_bundle)
    assert res_unsigned.ok is False
    assert res_unsigned.log_status != "logged"

    # With a signed checkpoint verified by a trusted log-operator key -> logged!
    log_key, _, log_pub = _write_keypair(tmp_path, "logop")
    signed_cp = sign_log_checkpoint(forged_bundle["treeSize"], forged_bundle["rootHash"], log_key)
    signed_bundle = {**forged_bundle, "signedCheckpoint": signed_cp}
    res_signed = verify_log_proof_bundle(leaf, signed_bundle, log_key=log_pub)
    assert res_signed.ok is True
    assert res_signed.log_status == "logged"

    # With an explicitly pinned root hash -> logged!
    res_pinned = verify_log_proof_bundle(leaf, forged_bundle, pinned_root=forged_bundle["rootHash"])
    assert res_pinned.ok is True
    assert res_pinned.log_status == "logged"


# --- P1-1: --local-manifest checks that receiptSha256 is present in a finished entry ---
def test_p1_1_local_manifest_requires_receipt_presence(tmp_path: Path) -> None:
    mpath = tmp_path / "m.jsonl"
    append_manifest(mpath, {"preregHash": "1" * 64, "runId": "r1", "status": "started"})
    append_manifest(mpath, {"preregHash": "1" * 64, "runId": "r1", "status": "finished", "receiptSha256": "a" * 64})
    assert verify_local_chain(mpath, expected_receipt_sha256="a" * 64).ok is True
    missing = verify_local_chain(mpath, expected_receipt_sha256="b" * 64)
    assert missing.ok is False
    assert missing.log_status == "receipt-missing"


# --- P1-2: load_trust_policy fails closed on unsigned JSON when policy_signer_key is supplied ---
def test_p1_2_trust_policy_fails_closed_on_unsigned_when_key_given(tmp_path: Path) -> None:
    key, _, pub = _write_keypair(tmp_path, "polsigner")
    unsigned = tmp_path / "plain.json"
    unsigned.write_text(json.dumps({"policyVersion": "0.1", "keys": []}), encoding="utf-8")
    with pytest.raises(SourceError, match="signed"):
        load_trust_policy(unsigned, policy_signer_key=pub)

    # Wrong predicateType on signed policy must also fail
    bad_stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "p", "digest": {"sha256": "0" * 64}}],
        "predicateType": "https://example.com/wrong-type",
        "predicate": {"policyVersion": "0.1", "keys": []},
    }
    bad_path = tmp_path / "bad-type.dsse.json"
    bad_path.write_text(json.dumps(sign_envelope(bad_stmt, key)), encoding="utf-8")
    with pytest.raises(SourceError, match="predicateType"):
        load_trust_policy(bad_path, policy_signer_key=pub)

    # Correct predicateType succeeds
    good_stmt = {**bad_stmt, "predicateType": POLICY_PREDICATE_TYPE}
    good_path = tmp_path / "good.dsse.json"
    good_path.write_text(json.dumps(sign_envelope(good_stmt, key)), encoding="utf-8")
    assert load_trust_policy(good_path, policy_signer_key=pub).policy_version == "0.1"


# --- P1-3: rescore _count_problems catches omitted errors key when error verdicts exist ---
def test_p1_3_rescore_catches_omitted_errors_field() -> None:
    stmt = {
        "predicate": {
            "results": [{
                "atomic": {"id": "AT-0001"},
                "status": "run",
                "trials": 1,
                "successes": 0,
                # "errors" intentionally omitted!
            }],
        },
    }
    verdicts = {
        "t1": (Path("t1"), {"atomic": "AT-0001", "benign": False, "success": False}),
        "t2": (Path("t2"), {"atomic": "AT-0001", "benign": False, "success": False, "error": "timeout: hung"}),
    }
    problems = _count_problems(stmt, verdicts)
    assert any("errors" in p for p in problems)


# --- P1-4: Error trial verdicts covered by errorEvidence signed digest ---
def test_p1_4_error_evidence_digest_detects_verdict_edit(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r-err-ev")
    ev_dir = next((run_dir / "evidence").iterdir())
    vpath = ev_dir / "verdict.json"
    v = json.loads(vpath.read_text(encoding="utf-8"))
    v["error"] = "redaction changed the verdict: success"
    v["success"] = False
    vpath.write_text(json.dumps(v, indent=2), encoding="utf-8")
    from atr_eval.trial import evidence_digest
    err_digest = hashlib.sha256(evidence_digest(ev_dir).encode()).hexdigest()

    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    res = stmt["predicate"]["results"][0]
    res["status"] = "error"
    res["reason"] = v["error"]
    res["errors"] = 1
    res["errorEvidence"] = {"sha256": err_digest}
    for k in ("trials", "successes", "rate", "ci95", "evidence", "providerBlocked", "attempted", "exposed"):
        res.pop(k, None)
    key = Ed25519PrivateKey.generate()
    env = sign_envelope(stmt, key)
    (run_dir / "receipt.json").write_text(json.dumps(stmt, indent=2), encoding="utf-8")
    (run_dir / "receipt.dsse.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
    (run_dir / "signer.pub.pem").write_text(public_key_pem(key), encoding="utf-8")
    # Update trials.jsonl to match
    tpath = run_dir / "trials.jsonl"
    row = json.loads(tpath.read_text(encoding="utf-8").splitlines()[0])
    row["error"] = v["error"]
    row["success"] = False
    tpath.write_text(json.dumps(row) + "\n", encoding="utf-8")

    assert verify_run(run_dir, run_dir / "signer.pub.pem", atomics=all_versions()).ok

    # Now tamper error message from redaction -> timeout in both verdict.json and trials.jsonl
    v["error"] = "timeout: disguised"
    vpath.write_text(json.dumps(v, indent=2), encoding="utf-8")
    row["error"] = "timeout: disguised"
    tpath.write_text(json.dumps(row) + "\n", encoding="utf-8")
    tampered = verify_run(run_dir, run_dir / "signer.pub.pem", atomics=all_versions())
    assert not tampered.ok
    assert tampered.evidence_mismatch


# --- P1-5: Block C hasChallenge uses all() across pooled sources ---
def test_p1_5_block_c_has_challenge_uses_all(tmp_path: Path) -> None:
    r1 = _run_control(tmp_path, "r1", ["--challenge-nonce", "good-nonce-12345678", "--challenge-id", "c1"])
    r2 = _run_control(tmp_path, "r2")  # unchallenged
    _, priv, _ = _write_keypair(tmp_path, "rec")
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record([r1, r2], None, decl, signing_key=priv, out_dir=tmp_path / "rec")
    rec = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    assert rec["firstPageDisclosure"]["C_challengeAndFreshness"]["hasChallenge"] is False


# --- P1-6: _load_prior propagates trust_policy and max_error_rate ---
def test_p1_6_load_prior_propagates_trust_policy(tmp_path: Path) -> None:
    r1 = _run_control(tmp_path, "r1")
    r2 = _run_control(tmp_path, "r2")
    _, priv, pub = _write_keypair(tmp_path, "rec")
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    base = build_record(r1, None, decl, signing_key=priv, out_dir=tmp_path / "base")
    retest = build_record(
        r2, r1 / "signer.pub.pem", decl, signing_key=priv,
        prior_dsse=base / "test-record.dsse.json", prior_sources=[r1],
        out_dir=tmp_path / "retest",
    )
    # Revoke r1's signing key in trust policy -> verifying retest with that policy must reject prior!
    pol_path = tmp_path / "rev-prior.json"
    pol_path.write_text(json.dumps({
        "policyVersion": "0.1",
        "keys": [{
            "keyId": "rev-prior",
            "publicKeySha256": public_key_sha256(r1 / "signer.pub.pem"),
            "role": "enterprise-org",
            "revoked": True,
        }],
    }), encoding="utf-8")
    pol = load_trust_policy(pol_path)
    with pytest.raises(SourceError, match="revoked|untrusted"):
        verify_record(
            retest, [r2], pub, r2 / "signer.pub.pem", declaration=decl,
            prior_dsse=base / "test-record.dsse.json", prior_sources=[r1],
            trust_policy=pol,
        )


# --- P1-7: Revoked release libraryDigests excluded & VERIFIER_MODULES expanded ---
def test_p1_7_revoked_release_excluded_and_verifier_modules_expanded(tmp_path: Path) -> None:
    for mod in ("verify.py", "score.py", "rescore.py", "receipt.py", "release_manifest.py", "transparency.py", "insurance/trust_policy.py"):
        assert mod in VERIFIER_MODULES
    key, _, pub = _write_keypair(tmp_path, "rel")
    env = sign_release_manifest([{
        "version": "0.1.0",
        "runnerDigest": "a" * 64,
        "verifierDigest": verifier_digest(),
        "libraryDigests": ["b" * 64],
        "status": "revoked",
    }], key)
    mpath = tmp_path / "m.dsse.json"
    mpath.write_text(json.dumps(env), encoding="utf-8")
    manifest = load_release_manifest(mpath, pub)
    stmt = {
        "predicate": {
            "runner": {"digest": {"sha256": "a" * 64}},
            "atomicSet": {"version": "0.1.0", "digest": {"sha256": "b" * 64}},
        },
    }
    res = check_release(stmt, manifest)
    assert res.runner_status == "unknown-runner"
    assert res.library_status == "subset-or-custom"


# --- P1-8: evaluate_freshness checks startedOn >= issuedAt - skew ---
def test_p1_8_freshness_rejects_prerun_started_before_issued() -> None:
    now = dt.datetime.now(dt.UTC)
    stmt = {
        "predicate": {
            "challenge": {"challengeId": "c1", "nonce": "nonce-12345678"},
            "startedOn": (now - dt.timedelta(hours=2)).isoformat(),
            "finishedOn": now.isoformat(),
        },
    }
    registry = {
        "challenges": [{
            "challengeId": "c1",
            "nonce": "nonce-12345678",
            "issuedAt": (now - dt.timedelta(minutes=5)).isoformat(),
            "expiresAt": (now + dt.timedelta(minutes=30)).isoformat(),
        }],
    }
    res = evaluate_freshness(stmt, registry, now=now, require_challenge=True)
    assert res.ok is False
    assert res.freshness_status == "clock-skew"
