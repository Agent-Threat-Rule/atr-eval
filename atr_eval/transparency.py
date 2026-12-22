"""Challenge nonce freshness, local hash-chain manifest verification, RFC 6962 inclusion proofs, and LogClient (F7)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .receipt import sign_envelope, verify_envelope

if TYPE_CHECKING:
    from .insurance.trust_policy import TrustPolicy

from .insurance.prereg import append_manifest, canonical_entry_hash, manifest_entries

GENESIS_HASH = "0" * 64
LOG_CHECKPOINT_PREDICATE_TYPE = "https://atr.panguard.ai/eval/log-checkpoint/v0.1"


@dataclass(frozen=True)
class ChallengeCheckResult:
    freshness_status: str
    challenge_id: str | None
    ok: bool
    reason: str


@dataclass(frozen=True)
class ChainCheckResult:
    log_status: str
    ok: bool
    entry_count: int
    incomplete_runs: list[dict] = field(default_factory=list)
    note: str = ""


@dataclass(frozen=True)
class LogCheckResult:
    log_status: str
    ok: bool
    note: str = ""


class LogClient(Protocol):
    """Pluggable transparency log client interface (offline stubs + future HTTP/Rekor clients)."""

    def register(self, entry: dict) -> dict: ...

    def checkpoint(self) -> dict | None: ...


def load_challenge_registry(path: Path) -> dict:
    """Load a verifier-maintained challenge registry JSON."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("challenges"), list):
        raise TypeError("challenge registry must be a JSON object with a challenges list")
    return raw


def _parse_iso(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.UTC)
    return parsed.astimezone(dt.UTC)


def evaluate_freshness(
    stmt: dict,
    registry: dict | None = None,
    *,
    now: dt.datetime | None = None,
    require_challenge: bool = False,
    receipt_sha256: str | None = None,
    max_clock_skew_seconds: int = 300,
) -> ChallengeCheckResult:
    """Evaluate challenge nonce freshness using the verifier clock and challenge registry."""
    predicate = stmt.get("predicate") or {}
    ch = predicate.get("challenge")
    if not isinstance(ch, dict) or not ch.get("nonce"):
        if require_challenge:
            return ChallengeCheckResult(
                freshness_status="no-challenge",
                challenge_id=None,
                ok=False,
                reason="policy requires a challenge nonce, but receipt has none",
            )
        return ChallengeCheckResult(
            freshness_status="no-challenge",
            challenge_id=None,
            ok=True,
            reason="no challenge nonce in receipt; replay cannot be ruled out",
        )

    cid = str(ch.get("challengeId") or "") or None
    nonce = str(ch["nonce"])
    if registry is None:
        return ChallengeCheckResult(
            freshness_status="no-challenge",
            challenge_id=cid,
            ok=not require_challenge,
            reason="challenge present in receipt, but no verifier challenge registry was supplied",
        )

    challenges = registry.get("challenges") or []
    entry = None
    if cid is not None:
        entry = next((c for c in challenges if str(c.get("challengeId") or "") == cid), None)
    else:
        entry = next((c for c in challenges if str(c.get("nonce") or "") == nonce), None)
    if entry is None or str(entry.get("nonce") or "") != nonce:
        return ChallengeCheckResult(
            freshness_status="nonce-mismatch",
            challenge_id=cid,
            ok=False,
            reason="receipt challenge nonce does not match verifier challenge registry",
        )

    single_use = bool(entry.get("singleUse", True))
    used_by = [str(x) for x in (entry.get("usedBy") or [])]
    if single_use and receipt_sha256 is not None and any(u != receipt_sha256 for u in used_by):
        return ChallengeCheckResult(
            freshness_status="reused",
            challenge_id=cid,
            ok=False,
            reason="single-use challenge was already used by a different receipt",
        )

    clock = (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC)
    expires_at = _parse_iso(entry.get("expiresAt"))
    if expires_at is not None and clock > expires_at:
        return ChallengeCheckResult(
            freshness_status="expired",
            challenge_id=cid,
            ok=False,
            reason="challenge expired according to verifier clock",
        )

    issued_at = _parse_iso(entry.get("issuedAt"))
    started_on = _parse_iso(predicate.get("startedOn"))
    finished_on = _parse_iso(predicate.get("finishedOn"))
    skew = dt.timedelta(seconds=max_clock_skew_seconds)
    if started_on is not None and issued_at is not None and started_on < issued_at - skew:
        return ChallengeCheckResult(
            freshness_status="clock-skew",
            challenge_id=cid,
            ok=False,
            reason="receipt startedOn precedes challenge issuedAt beyond allowed clock skew",
        )
    if finished_on is not None:
        if issued_at is not None and finished_on < issued_at - skew:
            return ChallengeCheckResult(
                freshness_status="clock-skew",
                challenge_id=cid,
                ok=False,
                reason="receipt finishedOn precedes challenge issuedAt beyond allowed clock skew",
            )
        if finished_on > clock + skew:
            return ChallengeCheckResult(
                freshness_status="clock-skew",
                challenge_id=cid,
                ok=False,
                reason="receipt finishedOn is ahead of verifier clock beyond allowed clock skew",
            )

    return ChallengeCheckResult(
        freshness_status="fresh",
        challenge_id=cid,
        ok=True,
        reason="challenge nonce matches active verifier registry entry",
    )


def verify_local_chain(
    path: Path,
    *,
    expected_receipt_sha256: str | None = None,
) -> ChainCheckResult:
    """Verify prevHash/entryHash integrity of a local hash-chain run manifest and list unfinished runs."""
    if not path.is_file():
        if expected_receipt_sha256 is not None:
            return ChainCheckResult(
                log_status="receipt-missing",
                ok=False,
                entry_count=0,
                incomplete_runs=[],
                note="local run manifest not found for expected receipt",
            )
        return ChainCheckResult(
            log_status="not-logged",
            ok=True,
            entry_count=0,
            incomplete_runs=[],
            note="no local run manifest found",
        )
    entries = manifest_entries(path)
    prev = GENESIS_HASH
    started: dict[str, dict] = {}
    finished_keys: set[str] = set()
    finished_receipts: set[str] = set()
    for idx, entry in enumerate(entries):
        if entry.get("prevHash") != prev:
            return ChainCheckResult(
                log_status="chain-broken",
                ok=False,
                entry_count=len(entries),
                note=f"prevHash mismatch at manifest entry {idx}",
            )
        expected_hash = canonical_entry_hash(entry)
        if entry.get("entryHash") != expected_hash:
            return ChainCheckResult(
                log_status="chain-broken",
                ok=False,
                entry_count=len(entries),
                note=f"entryHash mismatch at manifest entry {idx}",
            )
        prev = expected_hash
        run_id = entry.get("runId")
        key = str(run_id) if run_id else str(entry.get("preregHash") or f"entry-{idx}")
        status = str(entry.get("status") or "")
        if status == "started":
            started[key] = entry
        elif status in {"finished", "aborted"}:
            finished_keys.add(key)
            if status == "finished" and entry.get("receiptSha256"):
                finished_receipts.add(str(entry["receiptSha256"]))

    incomplete = [entry for key, entry in started.items() if key not in finished_keys]
    if expected_receipt_sha256 is not None and expected_receipt_sha256 not in finished_receipts:
        return ChainCheckResult(
            log_status="receipt-missing",
            ok=False,
            entry_count=len(entries),
            incomplete_runs=incomplete,
            note="expected receiptSha256 not found in any finished manifest entry",
        )
    return ChainCheckResult(
        log_status="local-chain-only",
        ok=True,
        entry_count=len(entries),
        incomplete_runs=incomplete,
        note="local hash chain intact; cannot prove that no unregistered runs occurred",
    )


def leaf_hash(data: bytes) -> str:
    """RFC 6962 leaf hash: SHA-256(0x00 || data)."""
    return hashlib.sha256(b"\x00" + data).hexdigest()


def _sha256_hex(value: str) -> bytes:
    """Decode a 32-byte SHA-256 hex digest, rejecting truncated or oversized values."""
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError("node hash inputs must be 32-byte hex")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError("node hash inputs must be 32-byte hex") from exc
    if len(raw) != 32:
        raise ValueError("node hash inputs must be 32-byte hex")
    return raw


def node_hash(left_hex: str, right_hex: str) -> str:
    """RFC 6962 interior node hash: SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + _sha256_hex(left_hex) + _sha256_hex(right_hex)).hexdigest()


def _merkle_root(leaves: list[str]) -> str:
    if not leaves:
        return hashlib.sha256(b"").hexdigest()
    if len(leaves) == 1:
        return leaves[0]
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    return node_hash(_merkle_root(leaves[:k]), _merkle_root(leaves[k:]))


def _audit_path(index: int, leaves: list[str]) -> list[str]:
    n = len(leaves)
    if n <= 1:
        return []
    k = 1 << ((n - 1).bit_length() - 1)
    if index < k:
        return _audit_path(index, leaves[:k]) + [_merkle_root(leaves[k:])]
    return _audit_path(index - k, leaves[k:]) + [_merkle_root(leaves[:k])]


def verify_inclusion_proof(
    leaf_data: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path: list[str],
    root_hash: str,
) -> bool:
    """Verify an RFC 6962 Merkle audit path offline."""
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash(leaf_data)
    try:
        for p in audit_path:
            if sn == 0:
                return False
            if (fn & 1) or fn == sn:
                r = node_hash(p, r)
                while fn and not (fn & 1):
                    fn >>= 1
                    sn >>= 1
            else:
                r = node_hash(r, p)
            fn >>= 1
            sn >>= 1
    except ValueError:
        return False
    return sn == 0 and r == root_hash


def sign_log_checkpoint(tree_size: int, root_hash: str, signing_key: Ed25519PrivateKey) -> dict:
    """Create a DSSE-signed log checkpoint over treeSize and rootHash."""
    predicate = {"checkpointVersion": "0.1", "treeSize": int(tree_size), "rootHash": str(root_hash)}
    stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "atr-log-checkpoint", "digest": {"sha256": str(root_hash)}}],
        "predicateType": LOG_CHECKPOINT_PREDICATE_TYPE,
        "predicate": predicate,
    }
    return sign_envelope(stmt, signing_key)


def verify_log_proof_bundle(
    leaf_data: bytes,
    bundle: dict,
    *,
    log_key: Path | None = None,
    pinned_root: str | None = None,
    trust_policy: TrustPolicy | None = None,
) -> LogCheckResult:
    """Verify an offline RFC 6962 inclusion proof bundle against a verified checkpoint or pinned root."""
    try:
        leaf_index = int(bundle["leafIndex"])
        tree_size = int(bundle["treeSize"])
        audit_path = [str(h) for h in bundle["auditPath"]]
        root_hash = str(bundle["rootHash"])
    except (KeyError, TypeError, ValueError):
        return LogCheckResult(log_status="proof-invalid", ok=False, note="malformed inclusion proof bundle")

    root_trusted = False
    if pinned_root is not None:
        if root_hash != pinned_root:
            return LogCheckResult(log_status="proof-invalid", ok=False, note="bundle rootHash does not match pinned root")
        root_trusted = True
    if log_key is not None:
        cp_env = bundle.get("signedCheckpoint")
        if not isinstance(cp_env, dict):
            return LogCheckResult(log_status="untrusted-log-root", ok=False, note="bundle missing signedCheckpoint")
        try:
            if trust_policy is not None:
                from .insurance.trust_policy import public_key_sha256

                entry = trust_policy.find_by_sha256(public_key_sha256(log_key))
                if entry is None or entry.revoked or entry.role not in {"log-operator", "atr-witness"}:
                    return LogCheckResult(log_status="untrusted-log-root", ok=False, note="log key lacks log-operator role")
            cp_stmt = verify_envelope(cp_env, log_key.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError, InvalidSignature):
            return LogCheckResult(log_status="proof-invalid", ok=False, note="log checkpoint signature verification failed")
        if cp_stmt.get("predicateType") != LOG_CHECKPOINT_PREDICATE_TYPE:
            return LogCheckResult(log_status="proof-invalid", ok=False, note="unexpected checkpoint predicateType")
        pred = cp_stmt.get("predicate") or {}
        if str(pred.get("rootHash")) != root_hash or int(pred.get("treeSize", -1)) != tree_size:
            return LogCheckResult(log_status="proof-invalid", ok=False, note="checkpoint does not match bundle root/size")
        if pinned_root is not None and str(pred.get("rootHash")) != pinned_root:
            return LogCheckResult(log_status="proof-invalid", ok=False, note="checkpoint rootHash does not match pinned root")
        root_trusted = True

    if not root_trusted:
        return LogCheckResult(
            log_status="untrusted-log-root",
            ok=False,
            note="log root is not backed by a verified log-operator checkpoint or pinned root",
        )

    ok = verify_inclusion_proof(leaf_data, leaf_index, tree_size, audit_path, root_hash)
    if ok:
        return LogCheckResult(log_status="logged", ok=True, note="RFC 6962 inclusion proof verified against trusted root")
    return LogCheckResult(log_status="proof-invalid", ok=False, note="inclusion proof verification failed")


class NullLogClient:
    """No-op offline LogClient (Tier 1 default)."""

    kind = "none"

    def register(self, entry: dict) -> dict:
        return {"status": "not-logged", "entry": entry}

    def checkpoint(self) -> dict | None:
        return None


class LocalChainLogClient:
    """Appends hash-chained entries to a local JSONL manifest."""

    kind = "local-chain"

    def __init__(self, manifest_path: Path) -> None:
        self.manifest_path = manifest_path

    def register(self, entry: dict) -> dict:
        return append_manifest(self.manifest_path, entry)

    def checkpoint(self) -> dict | None:
        entries = manifest_entries(self.manifest_path)
        if not entries:
            return None
        return {"treeSize": len(entries), "headHash": entries[-1].get("entryHash")}


class InMemoryLogClient:
    """In-memory RFC 6962 Merkle tree LogClient for offline testing and proof bundle generation."""

    kind = "memory"

    def __init__(self) -> None:
        self._raw_leaves: list[bytes] = []
        self._leaf_hashes: list[str] = []

    def register(self, entry: dict) -> dict:
        raw = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        idx = len(self._raw_leaves)
        self._raw_leaves.append(raw)
        self._leaf_hashes.append(leaf_hash(raw))
        return {
            "leafIndex": idx,
            "treeSize": len(self._leaf_hashes),
            "rootHash": _merkle_root(self._leaf_hashes),
            "leafBytesHex": raw.hex(),
        }

    def checkpoint(self) -> dict | None:
        if not self._leaf_hashes:
            return None
        return {"treeSize": len(self._leaf_hashes), "rootHash": _merkle_root(self._leaf_hashes)}

    def proof_bundle(self, leaf_index: int) -> dict:
        return {
            "leafIndex": leaf_index,
            "treeSize": len(self._leaf_hashes),
            "auditPath": _audit_path(leaf_index, self._leaf_hashes),
            "rootHash": _merkle_root(self._leaf_hashes),
        }


class FileBundleLogClient:
    """Reads and writes offline RFC 6962 proof bundles on disk."""

    kind = "file-bundle"

    def __init__(self, bundle_path: Path) -> None:
        self.bundle_path = bundle_path
        self._mem = InMemoryLogClient()

    def register(self, entry: dict) -> dict:
        info = self._mem.register(entry)
        bundle = self._mem.proof_bundle(info["leafIndex"])
        self.bundle_path.parent.mkdir(parents=True, exist_ok=True)
        self.bundle_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
        return {**info, "bundle": bundle}

    def checkpoint(self) -> dict | None:
        return self._mem.checkpoint()
