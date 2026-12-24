"""A reader's own list of the keys they trust, and the trust tier it gives the key that signed something.

A signature shows which key signed, not whose key it is. That answer has to come from the reader, so the tier depends only
on the signing key and this policy: nothing in a receipt or record, and no --external-trust, can raise it. The tier is
printed and never stored in a Test Record, because another reader has another policy.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from atr_eval.paths import URI_BASE
from atr_eval.receipt import WrongKeyType, verify_envelope

POLICY_PREDICATE_TYPE = f"{URI_BASE}/trust-policy/v0.1"
POLICY_VERSION = "0.1"

NOT_EVALUATED, UNTRUSTED, SELF_SIGNED = "not-evaluated", "untrusted", "self-signed"
# What a role says about a run its key signed. The other roles are for keys that sign other things, so a run signed with
# one of them is no better than a run signed with a key nobody listed.
_ROLE_TIERS = {"atr-witness": "witnessed-atr-key", "auditor": "auditor-key", "enterprise-org": "org-key",
               "enterprise-self": SELF_SIGNED, "release-signer": SELF_SIGNED, "log-operator": SELF_SIGNED}
VALID_ROLES = frozenset(_ROLE_TIERS)
TRUSTED_TIERS = frozenset(_ROLE_TIERS.values()) - {SELF_SIGNED}

_HEX64 = re.compile(r"[0-9a-f]{64}")


class TrustPolicyError(ValueError):
    """The trust policy, or a file signed for the reader, cannot be used."""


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
        return next((entry for entry in self.keys if entry.public_key_sha256 == sha256_hex), None)


@dataclass(frozen=True)
class TrustEvaluation:
    trust_tier: str
    reason: str
    key_sha256: str | None = None
    policy_digest: str | None = None
    role: str | None = None
    org: str | None = None

    @property
    def trusted(self) -> bool:
        return self.trust_tier in TRUSTED_TIERS


def is_sha256(value: object) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def public_key_sha256(key: Path | str) -> str:
    """SHA-256 of the raw 32-byte Ed25519 public key, given as a PEM file or PEM text. The same value as --key-fingerprint."""
    pem = key.read_bytes() if isinstance(key, Path) else key.encode("utf-8")
    loaded = serialization.load_pem_public_key(pem)
    if not isinstance(loaded, Ed25519PublicKey):
        raise WrongKeyType("the key is not an Ed25519 public key")
    return hashlib.sha256(loaded.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest()


def read_json(path: Path, what: str) -> dict:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise TrustPolicyError(f"the {what} is not readable: {exc}") from exc
    if not isinstance(raw, dict):
        raise TrustPolicyError(f"the {what} must be a JSON object")
    return raw


def signed_predicate(envelope: dict, signer_key: Path, predicate_type: str, what: str) -> dict:
    """The predicate of a DSSE envelope, after checking its signature with the reader's key and that it is the right kind."""
    try:
        stmt = verify_envelope(envelope, signer_key.read_text(encoding="utf-8"))
    except InvalidSignature as exc:
        raise TrustPolicyError(f"the signature of the {what} does not verify with the key given for it") from exc
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, UnsupportedAlgorithm) as exc:
        raise TrustPolicyError(f"the signature of the {what} cannot be checked: {type(exc).__name__}: {exc}") from exc
    if not isinstance(stmt, dict) or stmt.get("predicateType") != predicate_type:
        found = stmt.get("predicateType") if isinstance(stmt, dict) else None
        raise TrustPolicyError(f"the {what} has the predicateType {found!r}, not {predicate_type}")
    if not isinstance(stmt.get("predicate"), dict):
        raise TrustPolicyError(f"the {what} has no predicate")
    return stmt["predicate"]


def check_fields(value: object, required: set[str], optional: set[str], what: str) -> dict:
    """Refuse a missing field, and one nobody reads: a misspelled `revoked` must not leave a key trusted."""
    if not isinstance(value, dict):
        raise TrustPolicyError(f"{what} must be an object")
    if missing := sorted(required - set(value)):
        raise TrustPolicyError(f"{what} has no {', '.join(missing)}")
    if unknown := sorted(set(value) - required - optional):
        raise TrustPolicyError(f"{what} has an unknown field: {', '.join(unknown)}")
    return value


def load_trust_policy(path: Path, *, policy_signer_key: Path | None = None) -> TrustPolicy:
    """Read a policy: plain JSON the reader wrote, or a DSSE envelope checked with the key the reader gives for it."""
    data = read_json(path, "trust policy")
    if "payload" in data or "signatures" in data:
        if policy_signer_key is None:
            raise TrustPolicyError("the trust policy is signed: give the key to check it with")
        data = signed_predicate(data, policy_signer_key, POLICY_PREDICATE_TYPE, "trust policy")
    elif policy_signer_key is not None:
        raise TrustPolicyError("a key was given for the trust policy, but the policy is not signed")
    return _parse(data)


def _parse(data: dict) -> TrustPolicy:
    check_fields(data, {"policyVersion", "keys"}, set(), "the trust policy")
    if data["policyVersion"] != POLICY_VERSION:
        raise TrustPolicyError(f"the trust policy has policyVersion {data['policyVersion']!r}; this atr-eval reads {POLICY_VERSION}")
    if not isinstance(data["keys"], list):
        raise TrustPolicyError("keys in the trust policy must be a list")
    keys = tuple(_parse_key(item, f"key {n} of the trust policy") for n, item in enumerate(data["keys"], 1))
    digests = [entry.public_key_sha256 for entry in keys]
    if repeated := sorted({d for d in digests if digests.count(d) > 1}):
        # Whichever entry was read first would win, so a later one that revokes the key would have no effect.
        raise TrustPolicyError(f"the trust policy lists the key {repeated[0]} more than once")
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return TrustPolicy(POLICY_VERSION, keys, hashlib.sha256(canonical).hexdigest())


def _parse_key(item: object, what: str) -> TrustPolicyKey:
    entry = check_fields(item, {"keyId", "publicKeySha256", "role"}, {"org", "revoked"}, what)
    if not isinstance(entry["keyId"], str) or not entry["keyId"]:
        raise TrustPolicyError(f"{what} has an invalid keyId")
    if not is_sha256(entry["publicKeySha256"]):
        raise TrustPolicyError(f"{what} has a publicKeySha256 that is not 64 lowercase hex characters")
    if not isinstance(entry["role"], str) or entry["role"] not in VALID_ROLES:
        raise TrustPolicyError(f"{what} has an unknown role: {entry['role']!r}")
    if not isinstance(entry.get("org", ""), str):
        raise TrustPolicyError(f"{what} has an invalid org")
    if not isinstance(entry.get("revoked", False), bool):
        raise TrustPolicyError(f"{what} has a revoked that is not true or false")
    return TrustPolicyKey(entry["keyId"], entry["publicKeySha256"], entry["role"], entry.get("org", ""), entry.get("revoked", False))


def require_role(policy: TrustPolicy, key: Path, role: str, whose: str) -> None:
    """Refuse a key that signs something other than a run unless the reader's policy lists it for that, and not as revoked."""
    entry = policy.find_by_sha256(public_key_sha256(key))
    if entry is not None and entry.role == role and not entry.revoked:
        return
    why = "it is not listed" if entry is None else "it is marked as revoked" if entry.revoked else f"its role is {entry.role}"
    raise TrustPolicyError(f"the trust policy does not list {whose} as a {role}: {why}")


def evaluate_trust_tier(signing_key: Path | str, policy: TrustPolicy | None) -> TrustEvaluation:
    """The tier of a signing key, from the key and the reader's policy alone."""
    if policy is None:
        return TrustEvaluation(NOT_EVALUATED, "no trust policy given")
    sha = public_key_sha256(signing_key)
    entry = policy.find_by_sha256(sha)
    if entry is None:
        return TrustEvaluation(SELF_SIGNED, "the key is not in the trust policy", sha, policy.digest)
    tier, reason = _ROLE_TIERS[entry.role], f"listed as {entry.key_id}, role {entry.role}"
    if entry.revoked:
        tier, reason = UNTRUSTED, f"the trust policy marks {entry.key_id} as revoked"
    return TrustEvaluation(tier, reason, sha, policy.digest, entry.role, entry.org or None)
