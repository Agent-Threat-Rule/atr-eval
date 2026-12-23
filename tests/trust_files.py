"""Keys, trust policies and release manifests that a reader would hold, for tests."""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.insurance.trust_policy import POLICY_PREDICATE_TYPE, public_key_sha256
from atr_eval.receipt import public_key_pem, sign_envelope
from atr_eval.release_manifest import sign_release_manifest, verifier_digest


def new_key(folder: Path, name: str) -> tuple[Ed25519PrivateKey, Path, Path]:
    """(the key, its private PEM file, its public PEM file)"""
    folder.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    private, public = folder / f"{name}.key.pem", folder / f"{name}.pub.pem"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    public.write_text(public_key_pem(key), encoding="utf-8")
    return key, private, public


def entry(public: Path, role: str = "enterprise-org", **extra) -> dict:
    return {"keyId": f"{role}-1", "publicKeySha256": public_key_sha256(public), "role": role, **extra}


def policy_file(path: Path, *keys: dict, signer: Ed25519PrivateKey | None = None, **extra) -> Path:
    document = {"policyVersion": "0.1", "keys": list(keys), **extra}
    if signer is not None:
        document = sign_envelope({"_type": "https://in-toto.io/Statement/v1", "subject": [],
                                  "predicateType": POLICY_PREDICATE_TYPE, "predicate": document}, signer)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def release(stmt: dict, **changes) -> dict:
    """The release that made this receipt, with this copy of atr-eval as its verifier."""
    predicate = stmt["predicate"]
    return {"version": "1.0", "runnerDigest": predicate["runner"]["digest"]["sha256"], "verifierDigest": verifier_digest(),
            "libraryDigests": [predicate["atomicSet"]["digest"]["sha256"]], "status": "active", **changes}


def manifest_file(path: Path, signer: Ed25519PrivateKey, *releases: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sign_release_manifest(list(releases), signer)), encoding="utf-8")
    return path
