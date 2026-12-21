"""Challenge nonce freshness, local hash-chain manifest verification, RFC 6962 inclusion proofs, and LogClient (F7)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from .insurance.prereg import append_manifest, canonical_entry_hash, manifest_entries

GENESIS_HASH = "0" * 64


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
    finished_on = _parse_iso(predicate.get("finishedOn"))
    skew = dt.timedelta(seconds=max_clock_skew_seconds)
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


def verify_local_chain(path: Path) -> ChainCheckResult:
    """Verify prevHash/entryHash integrity of a local hash-chain run manifest and list unfinished runs."""
    if not path.is_file():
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
        key = str(entry.get("preregHash") or entry.get("runId") or f"entry-{idx}")
        status = str(entry.get("status") or "")
        if status == "started":
            started[key] = entry
        elif status in {"finished", "aborted"}:
            finished_keys.add(key)

    incomplete = [entry for key, entry in started.items() if key not in finished_keys]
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


def node_hash(left_hex: str, right_hex: str) -> str:
    """RFC 6962 interior node hash: SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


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


def verify_log_proof_bundle(leaf_data: bytes, bundle: dict) -> LogCheckResult:
    """Verify an offline inclusion proof bundle."""
    try:
        ok = verify_inclusion_proof(
            leaf_data,
            int(bundle["leafIndex"]),
            int(bundle["treeSize"]),
            [str(h) for h in bundle["auditPath"]],
            str(bundle["rootHash"]),
        )
    except (KeyError, TypeError, ValueError):
        ok = False
    if ok:
        return LogCheckResult(log_status="logged", ok=True, note="RFC 6962 inclusion proof verified")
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
