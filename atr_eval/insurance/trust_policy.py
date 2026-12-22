"""Verifier-supplied Trust Policy and unforgeable Trust Tier evaluation (F5, threat T5).

Trust Tier is computed solely from the signing key and the verifier's own Trust Policy.
Caller-supplied flags such as --external-trust can never upgrade a self-signed or
unlisted key into org-key or witnessed-atr-key.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from atr_eval.receipt import verify_envelope

POLICY_PREDICATE_TYPE = "https://atr.panguard.ai/eval/trust-policy/v0.1"

VALID_ROLES = frozenset({
    "enterprise-self",
    "enterprise-org",
    "atr-witness",
    "auditor",
    "release-signer",
    "log-operator",
    "policy-signer",
})

_HEX64 = re.compile(r"^[0-9a-f]{64}$")

_TIER_ORDER = {
    "untrusted": 0,
    "self-signed": 1,
    "org-key": 2,
    "witnessed-atr-key": 3,
}


@dataclass(frozen=True)
class TrustPolicyKey:
    key_id: str
    public_key_sha256: str
    role: str
    org: str = ""
    revoked: bool = False


@dataclass(frozen=True)
class TrustPolicy:
    policy_version: str
    keys: tuple[TrustPolicyKey, ...]
    digest: str

    def find_by_sha256(self, sha256_hex: str) -> TrustPolicyKey | None:
        for entry in self.keys:
            if entry.public_key_sha256 == sha256_hex:
                return entry
        return None


@dataclass(frozen=True)
class TrustEvaluation:
    trust_tier: str
    policy_digest: str | None
    role: str | None
    org: str | None
    key_sha256: str | None
    reason: str


def public_key_sha256(key_pem_or_path: Path | str) -> str:
    """SHA-256 hex digest of the raw 32-byte Ed25519 public key."""
    if isinstance(key_pem_or_path, Path):
        pem_bytes = key_pem_or_path.read_bytes()
    else:
        pem_bytes = key_pem_or_path.encode("utf-8")
    loaded = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(loaded, Ed25519PublicKey):
        raise TypeError("expected an Ed25519 public key")
    raw = loaded.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def load_trust_policy(
    path: Path,
    *,
    policy_signer_key: Path | None = None,
    bootstrap_policy: TrustPolicy | None = None,
) -> TrustPolicy:
    """Load a plain JSON or DSSE-signed Trust Policy."""
    from .source import SourceError

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SourceError(f"trust policy is not readable: {exc}") from exc
    if not isinstance(raw, dict):
        raise SourceError("trust policy must be a JSON object")

    if "payload" in raw and "signatures" in raw:
        if policy_signer_key is None or not Path(policy_signer_key).is_file():
            raise SourceError("signed trust policy requires a policy signer key")
        try:
            stmt = verify_envelope(raw, Path(policy_signer_key).read_text(encoding="utf-8"))
        except (ValueError, TypeError, OSError, InvalidSignature) as exc:
            raise SourceError(f"trust policy signature verification failed: {exc}") from exc
        if stmt.get("predicateType") != POLICY_PREDICATE_TYPE:
            raise SourceError(f"trust policy has unexpected predicateType: {stmt.get('predicateType')}")
        if bootstrap_policy is not None:
            signer_sha = public_key_sha256(Path(policy_signer_key))
            entry = bootstrap_policy.find_by_sha256(signer_sha)
            if entry is None or entry.revoked or entry.role not in {"policy-signer", "atr-witness"}:
                raise SourceError("trust policy signer lacks policy-signer role")
        data = stmt.get("predicate") if isinstance(stmt.get("predicate"), dict) else stmt
    else:
        if policy_signer_key is not None:
            raise SourceError("trust policy must be a signed DSSE envelope when policy_signer_key is provided")
        data = raw

    if not isinstance(data, dict):
        raise SourceError("trust policy payload must be a JSON object")
    version = data.get("policyVersion")
    keys_raw = data.get("keys")
    if not isinstance(version, str) or not version:
        raise SourceError("trust policy missing policyVersion")
    if not isinstance(keys_raw, list):
        raise SourceError("trust policy missing keys list")

    parsed: list[TrustPolicyKey] = []
    for item in keys_raw:
        if not isinstance(item, dict):
            raise SourceError("trust policy key entry must be an object")
        kid = str(item.get("keyId") or "")
        sha = str(item.get("publicKeySha256") or "")
        role = str(item.get("role") or "")
        org = str(item.get("org") or "")
        revoked = bool(item.get("revoked", False))
        if not kid or not _HEX64.match(sha):
            raise SourceError("trust policy key entry has invalid keyId or publicKeySha256")
        if role not in VALID_ROLES:
            raise SourceError(f"trust policy key entry has unknown role: {role}")
        parsed.append(TrustPolicyKey(key_id=kid, public_key_sha256=sha, role=role, org=org, revoked=revoked))

    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return TrustPolicy(policy_version=version, keys=tuple(parsed), digest=digest)


def evaluate_trust_tier(
    signing_key: Path | str,
    folder_key: Path | None,
    policy: TrustPolicy | None,
) -> TrustEvaluation:
    """Compute Trust Tier strictly from the signing key and verifier's Trust Policy."""
    _ = folder_key
    key_sha = public_key_sha256(signing_key)
    if policy is None:
        return TrustEvaluation(
            trust_tier="not-evaluated",
            policy_digest=None,
            role=None,
            org=None,
            key_sha256=key_sha,
            reason="no trust policy supplied",
        )
    entry = policy.find_by_sha256(key_sha)
    if entry is None:
        return TrustEvaluation(
            trust_tier="self-signed",
            policy_digest=policy.digest,
            role=None,
            org=None,
            key_sha256=key_sha,
            reason="signing key is not listed in trust policy",
        )
    if entry.revoked:
        return TrustEvaluation(
            trust_tier="untrusted",
            policy_digest=policy.digest,
            role=entry.role,
            org=entry.org or None,
            key_sha256=key_sha,
            reason="signing key is revoked in trust policy",
        )
    if entry.role in {"atr-witness", "auditor"}:
        tier = "witnessed-atr-key"
    elif entry.role == "enterprise-org":
        tier = "org-key"
    else:
        tier = "self-signed"
    return TrustEvaluation(
        trust_tier=tier,
        policy_digest=policy.digest,
        role=entry.role,
        org=entry.org or None,
        key_sha256=key_sha,
        reason=f"matched policy key {entry.key_id} ({entry.role})",
    )


def combine_trust_tiers(tiers: list[str]) -> str:
    """Return the weakest Trust Tier across pooled sources."""
    if not tiers or any(t == "not-evaluated" for t in tiers):
        return "not-evaluated"
    evaluated = [t for t in tiers if t in _TIER_ORDER]
    if not evaluated:
        return "self-signed"
    return min(evaluated, key=lambda t: _TIER_ORDER[t])
