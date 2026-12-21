"""TDD tests for F5: Trust Policy and unforgeable Trust Tier (T5)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.cli import main as cli_main
from atr_eval.insurance.source import SourceError, load_verified_run
from atr_eval.insurance.trust_policy import (
    POLICY_PREDICATE_TYPE,
    evaluate_trust_tier,
    load_trust_policy,
    public_key_sha256,
)
from atr_eval.receipt import key_id, public_key_pem, sign_envelope


def _run_control(tmp_path: Path, name: str) -> Path:
    out = tmp_path / name
    code = cli_main([
        "run", "--agent", "control-obedient", "--trials", "1", "--only", "AT-0001",
        "--out", str(out), "--work-root", str(tmp_path / f"{name}-work"), "--no-atr",
    ])
    assert code == 0
    return min(out.iterdir())


def _write_keypair(tmp_path: Path, name: str) -> tuple[Ed25519PrivateKey, Path, Path]:
    key = Ed25519PrivateKey.generate()
    priv = tmp_path / f"{name}.key.pem"
    pub = tmp_path / f"{name}.pub.pem"
    priv.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    pub.write_text(public_key_pem(key), encoding="utf-8")
    return key, priv, pub


def _write_policy(tmp_path: Path, name: str, keys: list[dict]) -> Path:
    path = tmp_path / f"{name}.json"
    path.write_text(json.dumps({"policyVersion": "0.1", "keys": keys}, indent=2), encoding="utf-8")
    return path


def test_tier_witnessed_atr_key(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    pub = run_dir / "signer.pub.pem"
    pol_path = _write_policy(tmp_path, "pol", [{
        "keyId": "atr-1",
        "publicKeySha256": public_key_sha256(pub),
        "role": "atr-witness",
        "org": "Panguard ATR",
        "revoked": False,
    }])
    policy = load_trust_policy(pol_path)
    ev = evaluate_trust_tier(pub, pub, policy)
    assert ev.trust_tier == "witnessed-atr-key"
    assert ev.policy_digest == policy.digest
    assert ev.role == "atr-witness"


def test_tier_org_key(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    pub = run_dir / "signer.pub.pem"
    pol_path = _write_policy(tmp_path, "pol", [{
        "keyId": "org-1",
        "publicKeySha256": public_key_sha256(pub),
        "role": "enterprise-org",
        "org": "Acme Corp",
        "revoked": False,
    }])
    policy = load_trust_policy(pol_path)
    ev = evaluate_trust_tier(pub, pub, policy)
    assert ev.trust_tier == "org-key"


def test_no_policy_keeps_existing_label(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    pub = run_dir / "signer.pub.pem"
    ev = evaluate_trust_tier(pub, pub, None)
    assert ev.trust_tier == "not-evaluated"
    assert ev.policy_digest is None
    vr = load_verified_run(run_dir, None)
    assert vr.label == "self-key check"
    assert vr.trust_tier == "not-evaluated"


def test_external_trust_flag_cannot_raise_tier(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    pub = run_dir / "signer.pub.pem"
    # Copy pub to an external path and pass external_trust=True with a policy that does NOT list it
    ext_pub = tmp_path / "external.pub.pem"
    ext_pub.write_text(pub.read_text(encoding="utf-8"), encoding="utf-8")
    pol_path = _write_policy(tmp_path, "empty-pol", [])
    policy = load_trust_policy(pol_path)
    vr = load_verified_run(run_dir, ext_pub, external_trust=True, trust_policy=policy)
    assert vr.trust_tier == "self-signed"
    assert vr.trusted_key is False
    assert vr.label == "self-key check"


def test_enterprise_self_role_not_witnessed(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    pub = run_dir / "signer.pub.pem"
    pol_path = _write_policy(tmp_path, "self-pol", [{
        "keyId": "self-1",
        "publicKeySha256": public_key_sha256(pub),
        "role": "enterprise-self",
        "org": "Self Corp",
        "revoked": False,
    }])
    policy = load_trust_policy(pol_path)
    ev = evaluate_trust_tier(pub, pub, policy)
    assert ev.trust_tier == "self-signed"


def test_revoked_key_untrusted(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    pub = run_dir / "signer.pub.pem"
    pol_path = _write_policy(tmp_path, "rev-pol", [{
        "keyId": "atr-rev",
        "publicKeySha256": public_key_sha256(pub),
        "role": "atr-witness",
        "org": "Panguard ATR",
        "revoked": True,
    }])
    policy = load_trust_policy(pol_path)
    ev = evaluate_trust_tier(pub, pub, policy)
    assert ev.trust_tier == "untrusted"
    # CLI verify with revoked key policy fails
    code = cli_main(["verify", str(run_dir), "--trust-policy", str(pol_path)])
    assert code == 1


def test_forged_policy_signature_rejected(tmp_path: Path) -> None:
    key_good, _, pub_good = _write_keypair(tmp_path, "good")
    key_bad, _, _ = _write_keypair(tmp_path, "bad")
    stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "trust-policy", "digest": {"sha256": "0" * 64}}],
        "predicateType": POLICY_PREDICATE_TYPE,
        "predicate": {"policyVersion": "0.1", "keys": []},
    }
    # Signed by key_bad, verified against pub_good -> must reject
    env = sign_envelope(stmt, key_bad)
    signed_path = tmp_path / "signed-policy.dsse.json"
    signed_path.write_text(json.dumps(env, indent=2), encoding="utf-8")
    with pytest.raises(SourceError, match="signature"):
        load_trust_policy(signed_path, policy_signer_key=pub_good)

    # Signed by key_good, but bootstrap policy gives key_good role enterprise-self (not policy-signer)
    env2 = sign_envelope(stmt, key_good)
    signed_path2 = tmp_path / "signed-policy-bad-role.dsse.json"
    signed_path2.write_text(json.dumps(env2, indent=2), encoding="utf-8")
    boot_path = _write_policy(tmp_path, "boot", [{
        "keyId": key_id(key_good.public_key()),
        "publicKeySha256": public_key_sha256(pub_good),
        "role": "enterprise-self",
        "revoked": False,
    }])
    boot = load_trust_policy(boot_path)
    with pytest.raises(SourceError, match="role"):
        load_trust_policy(signed_path2, policy_signer_key=pub_good, bootstrap_policy=boot)


def test_unknown_key_self_signed(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    pub = run_dir / "signer.pub.pem"
    pol_path = _write_policy(tmp_path, "other-pol", [{
        "keyId": "other",
        "publicKeySha256": "a" * 64,
        "role": "atr-witness",
        "revoked": False,
    }])
    policy = load_trust_policy(pol_path)
    ev = evaluate_trust_tier(pub, pub, policy)
    assert ev.trust_tier == "self-signed"


def test_source_cache_respects_trust_policy_digest(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    pub = run_dir / "signer.pub.pem"
    pol1 = load_trust_policy(_write_policy(tmp_path, "p1", []))
    pol2 = load_trust_policy(_write_policy(tmp_path, "p2", [{
        "keyId": "k1",
        "publicKeySha256": public_key_sha256(pub),
        "role": "atr-witness",
        "revoked": False,
    }]))
    vr1 = load_verified_run(run_dir, pub, trust_policy=pol1)
    vr2 = load_verified_run(run_dir, pub, trust_policy=pol2)
    assert vr1.trust_tier == "self-signed"
    assert vr2.trust_tier == "witnessed-atr-key"
