"""Load a run folder only after signature, evidence and rescore check out."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidSignature

from atr_eval.atomics import all_versions
from atr_eval.receipt import verify_envelope
from atr_eval.verify import verify_run

if TYPE_CHECKING:
    from .trust_policy import TrustPolicy

_CACHE: dict[tuple, VerifiedRun] = {}


class SourceError(ValueError):
    """The folder cannot back a signed Test Record."""


@dataclass(frozen=True)
class VerifiedRun:
    run_dir: Path
    statement: dict
    payload_sha256: str
    key_id: str
    trusted_key: bool
    label: str
    rescore_problems: int
    trust_tier: str = "not-evaluated"
    trust_policy_digest: str | None = None


def payload_sha256(envelope: dict) -> str:
    body = base64.b64decode(envelope["payload"])
    return hashlib.sha256(body).hexdigest()


def load_verified_run(
    run_dir: Path,
    trusted_key: Path | None,
    *,
    rescore: bool = True,
    external_trust: bool = False,
    trust_policy: TrustPolicy | None = None,
) -> VerifiedRun:
    """Refuse an unsigned folder, a bad signature, or evidence that does not match.

    ``external_trust`` is true only when the caller supplied a key they trust. The public key
    stored in the run folder is a self-key check even when that same file is passed in.
    """
    run_dir = run_dir.resolve()
    dsse = run_dir / "receipt.dsse.json"
    if not dsse.is_file():
        raise SourceError("unsigned source: not a signed Test Record")
    key_path = trusted_key if trusted_key is not None else run_dir / "signer.pub.pem"
    if not key_path.is_file():
        raise SourceError("trusted key required")
    file_digest = hashlib.sha256(dsse.read_bytes()).hexdigest()
    key_label = str(key_path.resolve())
    key_digest = hashlib.sha256(key_path.read_bytes()).hexdigest()
    evidence_digest = _evidence_digest(run_dir)
    policy_digest = trust_policy.digest if trust_policy is not None else None
    cache_key = (str(run_dir), file_digest, key_label, key_digest, evidence_digest, rescore, external_trust, policy_digest)
    cached = _CACHE.get(cache_key)
    if cached:
        return cached
    atomics = all_versions() if rescore else None
    try:
        verdict = verify_run(run_dir, key_path, atomics=atomics)
    except (ValueError, FileNotFoundError, OSError, InvalidSignature) as exc:
        raise SourceError(str(exc) or "source verification failed") from exc
    if not verdict.ok:
        detail = ""
        if verdict.evidence_mismatch:
            detail = " evidence mismatch"
        if verdict.rescore_problems:
            detail += " rescore"
        raise SourceError(f"source verification failed:{detail}".rstrip())
    pem = key_path.read_text(encoding="utf-8")
    envelope = json.loads(dsse.read_text(encoding="utf-8"))
    statement = verify_envelope(envelope, pem)
    from atr_eval.verify import same_public_key

    from .trust_policy import evaluate_trust_tier

    folder_key = run_dir / "signer.pub.pem"
    trust_eval = evaluate_trust_tier(key_path, folder_key, trust_policy)
    if trust_policy is not None:
        # When a Trust Policy is supplied, --external-trust can NEVER upgrade self-signed/untrusted keys.
        external = trust_eval.trust_tier in {"org-key", "witnessed-atr-key"}
    else:
        external = bool(external_trust) and trusted_key is not None and not same_public_key(Path(trusted_key), folder_key)
    label = "verified with trusted key" if external else "self-key check"
    loaded = VerifiedRun(
        run_dir=run_dir,
        statement=statement,
        payload_sha256=payload_sha256(envelope),
        key_id=verdict.key,
        trusted_key=external,
        label=label,
        rescore_problems=len(verdict.rescore_problems or []),
        trust_tier=trust_eval.trust_tier,
        trust_policy_digest=trust_eval.policy_digest,
    )
    _CACHE[cache_key] = loaded
    return loaded


def _evidence_digest(run_dir: Path) -> str:
    digest = hashlib.sha256()
    evidence = run_dir / "evidence"
    if evidence.is_dir():
        for path in sorted(evidence.rglob("verdict.json")):
            digest.update(path.relative_to(run_dir).as_posix().encode())
            digest.update(path.read_bytes())
    trials = run_dir / "trials.jsonl"
    if trials.is_file():
        digest.update(trials.read_bytes())
    return digest.hexdigest()


def clear_cache() -> None:
    _CACHE.clear()
