"""Signed Release Manifest verification and subset / container disclosure (F6, threats T11, T23).

A verifier can supply a DSSE-signed release manifest to check whether a receipt's runner.digest
and the local verifier code match a known release, and whether atomicSet.digest matches an
expected library or is a subset/custom set. Everything works offline.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .receipt import sign_envelope, verify_envelope

if TYPE_CHECKING:
    from .insurance.trust_policy import TrustPolicy

MANIFEST_PREDICATE_TYPE = "https://atr.panguard.ai/eval/release-manifest/v0.1"
VERIFIER_MODULES = (
    "verify.py",
    "score.py",
    "rescore.py",
    "receipt.py",
    "release_manifest.py",
    "transparency.py",
    "insurance/trust_policy.py",
    "insurance/source.py",
    "insurance/record.py",
)


@dataclass(frozen=True)
class ReleaseCheckResult:
    runner_status: str
    verifier_status: str
    library_status: str
    scenario_status: str
    container_digest_status: str
    matched_release: str | None = None
    notes: list[str] = field(default_factory=list)


def verifier_digest(root: Path | None = None) -> str:
    """Deterministic SHA-256 over the local verifier modules (verify.py, score.py, rescore.py)."""
    base = root or Path(__file__).parent
    h = hashlib.sha256()
    for name in sorted(VERIFIER_MODULES):
        path = base / name
        if path.is_file():
            h.update(name.encode("utf-8"))
            h.update(b"\0")
            h.update(path.read_bytes())
    return h.hexdigest()


def sign_release_manifest(releases: list[dict], signing_key: Ed25519PrivateKey) -> dict:
    """Create a DSSE-signed release manifest envelope."""
    predicate = {"manifestVersion": "0.1", "releases": releases}
    body = json.dumps(predicate, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "atr-eval-release-manifest", "digest": {"sha256": hashlib.sha256(body).hexdigest()}}],
        "predicateType": MANIFEST_PREDICATE_TYPE,
        "predicate": predicate,
    }
    return sign_envelope(stmt, signing_key)


def load_release_manifest(
    path: Path,
    signer_key: Path,
    *,
    trust_policy: TrustPolicy | None = None,
) -> dict:
    """Verify and load a DSSE-signed release manifest."""
    if not path.is_file():
        raise ValueError(f"release manifest not found: {path}")
    if not signer_key.is_file():
        raise ValueError(f"release manifest signer key not found: {signer_key}")
    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
        stmt = verify_envelope(envelope, signer_key.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, json.JSONDecodeError, InvalidSignature) as exc:
        raise ValueError(f"release manifest signature verification failed: {exc}") from exc
    if stmt.get("predicateType") != MANIFEST_PREDICATE_TYPE:
        raise ValueError("not a release-manifest statement")
    if trust_policy is not None:
        from .insurance.trust_policy import public_key_sha256

        sha = public_key_sha256(signer_key)
        entry = trust_policy.find_by_sha256(sha)
        if entry is None or entry.revoked or entry.role != "release-signer":
            raise ValueError("manifest signer does not have release-signer role in trust policy")
    predicate = stmt.get("predicate")
    if not isinstance(predicate, dict) or not isinstance(predicate.get("releases"), list):
        raise TypeError("release manifest missing releases list")
    return predicate


def check_release(
    stmt: dict,
    manifest: dict | None = None,
    *,
    expect_set: str | None = None,
    scenario: str | None = None,
    verifier_root: Path | None = None,
) -> ReleaseCheckResult:
    """Compare a receipt against an optional signed release manifest and expected atomic set."""
    predicate = stmt.get("predicate") or {}
    runner_dig = ((predicate.get("runner") or {}).get("digest") or {}).get("sha256")
    atomic_set = predicate.get("atomicSet") or {}
    lib_ver = str(atomic_set.get("version") or "")
    lib_dig = (atomic_set.get("digest") or {}).get("sha256")
    notes: list[str] = []

    matched_release: str | None = None
    if manifest is None:
        runner_status = "not-checked"
        verifier_status = "not-checked"
    else:
        active = [r for r in manifest.get("releases") or [] if r.get("status", "active") != "revoked"]
        matched = next((r for r in active if r.get("runnerDigest") == runner_dig), None)
        if matched is not None:
            runner_status = "known-release"
            matched_release = str(matched.get("version") or "")
        else:
            runner_status = "unknown-runner"
            notes.append(f"runner digest {str(runner_dig or '')[:16]} is not in the signed release manifest")

        local_v = verifier_digest(verifier_root)
        known_verifiers = {r.get("verifierDigest") for r in active if r.get("verifierDigest")}
        if not known_verifiers:
            verifier_status = "not-checked"
        elif local_v in known_verifiers:
            verifier_status = "known-verifier"
        else:
            verifier_status = "modified-verifier"
            notes.append(f"local verifier digest {local_v[:16]} does not match the signed release manifest")

    is_subset = "subset" in lib_ver.lower() or lib_ver.lower() == "custom"
    if expect_set is not None and lib_dig != expect_set:
        library_status = "unexpected-set"
        notes.append(f"atomicSet digest {str(lib_dig or '')[:16]} does not match expected {expect_set[:16]}")
    elif is_subset:
        library_status = "subset-or-custom"
        notes.append(f"atomicSet version {lib_ver!r} is a subset or custom set")
    elif manifest is not None:
        active_releases = [r for r in manifest.get("releases") or [] if r.get("status", "active") != "revoked"]
        known_libs = {d for r in active_releases for d in (r.get("libraryDigests") or [])}
        if lib_dig in known_libs:
            library_status = "known-library"
        else:
            library_status = "subset-or-custom"
            notes.append("atomicSet digest is not in the signed release manifest")
    elif expect_set is not None and lib_dig == expect_set:
        library_status = "known-library"
    else:
        library_status = "not-checked"

    scenario_status = "not-stated" if (not scenario or scenario == "not_stated") else "stated"
    if scenario_status == "not-stated":
        notes.append("scenario is not_stated")

    container_status = "claimed" if predicate.get("containerDigest") else "none"
    if container_status == "claimed":
        notes.append("containerDigest is self-claimed by the runner environment and not externally attested")

    return ReleaseCheckResult(
        runner_status=runner_status,
        verifier_status=verifier_status,
        library_status=library_status,
        scenario_status=scenario_status,
        container_digest_status=container_status,
        matched_release=matched_release,
        notes=notes,
    )
