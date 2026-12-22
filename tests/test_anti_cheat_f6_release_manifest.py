"""TDD tests for F6: Signed Release Manifest, verify.py in runner.digest, and subset disclosure (T11, T23)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.cli import main as cli_main
from atr_eval.insurance.record import build_record
from atr_eval.insurance.render import render_record
from atr_eval.insurance.trust_policy import load_trust_policy, public_key_sha256
from atr_eval.receipt import public_key_pem
from atr_eval.release_manifest import (
    check_release,
    load_release_manifest,
    sign_release_manifest,
    verifier_digest,
)
from atr_eval.runner import VIEW_MODULES, _runner_digest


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


def test_verify_py_is_covered_by_runner_digest() -> None:
    assert "verify.py" not in VIEW_MODULES


def test_known_release_matches(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    key, _, pub = _write_keypair(tmp_path, "rel")
    env = sign_release_manifest([{
        "version": stmt["predicate"]["runner"]["version"],
        "runnerDigest": _runner_digest(),
        "verifierDigest": verifier_digest(),
        "libraryDigests": [stmt["predicate"]["atomicSet"]["digest"]["sha256"]],
        "status": "active",
    }], key)
    mpath = tmp_path / "manifest.dsse.json"
    mpath.write_text(json.dumps(env, indent=2), encoding="utf-8")
    pol_path = tmp_path / "pol.json"
    pol_path.write_text(json.dumps({
        "policyVersion": "0.1",
        "keys": [{
            "keyId": "rel-1",
            "publicKeySha256": public_key_sha256(pub),
            "role": "release-signer",
            "revoked": False,
        }],
    }), encoding="utf-8")
    manifest = load_release_manifest(mpath, pub, trust_policy=load_trust_policy(pol_path))
    res = check_release(stmt, manifest)
    assert res.runner_status == "known-release"
    assert res.verifier_status == "known-verifier"


def test_no_manifest_not_checked(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    res = check_release(stmt, None)
    assert res.runner_status == "not-checked"
    assert res.verifier_status == "not-checked"


def test_unknown_runner_flagged(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    key, _, pub = _write_keypair(tmp_path, "rel")
    env = sign_release_manifest([{
        "version": "0.9.9",
        "runnerDigest": "f" * 64,
        "verifierDigest": verifier_digest(),
        "libraryDigests": [],
        "status": "active",
    }], key)
    mpath = tmp_path / "manifest.dsse.json"
    mpath.write_text(json.dumps(env, indent=2), encoding="utf-8")
    manifest = load_release_manifest(mpath, pub)
    res = check_release(stmt, manifest)
    assert res.runner_status == "unknown-runner"


def test_manifest_wrong_role_rejected(tmp_path: Path) -> None:
    key, _, pub = _write_keypair(tmp_path, "not-rel")
    env = sign_release_manifest([], key)
    mpath = tmp_path / "manifest.dsse.json"
    mpath.write_text(json.dumps(env, indent=2), encoding="utf-8")
    pol_path = tmp_path / "pol.json"
    pol_path.write_text(json.dumps({
        "policyVersion": "0.1",
        "keys": [{
            "keyId": "self-1",
            "publicKeySha256": public_key_sha256(pub),
            "role": "enterprise-self",
            "revoked": False,
        }],
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="release-signer"):
        load_release_manifest(mpath, pub, trust_policy=load_trust_policy(pol_path))


def test_subset_flagged(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    res = check_release(stmt, None)
    assert res.library_status == "subset-or-custom"


def test_not_stated_scenario_disclosed(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    _, priv, _ = _write_keypair(tmp_path, "rec")
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record(run_dir, None, decl, signing_key=priv, scenario="not_stated", out_dir=tmp_path / "rec")
    html = (dest / "test-record.html").read_text(encoding="utf-8")
    assert "scenario: not_stated" in html or "scenario not stated" in html.lower()
    assert "subset" in html.lower()


def test_unexpected_set_flagged(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    res = check_release(stmt, None, expect_set="0" * 64)
    assert res.library_status == "unexpected-set"


def test_modified_verifier_detected(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    key, _, pub = _write_keypair(tmp_path, "rel")
    env = sign_release_manifest([{
        "version": stmt["predicate"]["runner"]["version"],
        "runnerDigest": _runner_digest(),
        "verifierDigest": verifier_digest(),
        "libraryDigests": [],
        "status": "active",
    }], key)
    mpath = tmp_path / "manifest.dsse.json"
    mpath.write_text(json.dumps(env, indent=2), encoding="utf-8")
    manifest = load_release_manifest(mpath, pub)

    # Copy verifier modules to a temp dir and tamper verify.py
    fake_root = tmp_path / "fake_pkg"
    fake_root.mkdir()
    pkg = Path(__file__).resolve().parent.parent / "atr_eval"
    for name in ("verify.py", "score.py", "rescore.py"):
        shutil.copy2(pkg / name, fake_root / name)
    (fake_root / "verify.py").write_text("# tampered\n", encoding="utf-8")
    res = check_release(stmt, manifest, verifier_root=fake_root)
    assert res.verifier_status == "modified-verifier"


def test_container_digest_always_claimed(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    stmt["predicate"]["containerDigest"] = "sha256:" + "a" * 64
    res = check_release(stmt, None)
    assert res.container_digest_status == "claimed"
    # Also rendered as claimed on Test Record page 1
    _, priv, _ = _write_keypair(tmp_path, "rec")
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record(run_dir, None, decl, signing_key=priv, out_dir=tmp_path / "rec")
    rec = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    rec["containerDigest"] = "sha256:" + "a" * 64
    html = render_record(rec)
    assert "claimed" in html.lower()
    assert "sha256:" + "a" * 64 in html
