"""Load a run folder only after signature, evidence and rescore check out."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from atr_eval.atomics import all_versions
from atr_eval.receipt import verify_envelope
from atr_eval.verify import verify_run

_CACHE: dict[tuple[str, str, bool], VerifiedRun] = {}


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


def payload_sha256(envelope: dict) -> str:
    body = base64.b64decode(envelope["payload"])
    return hashlib.sha256(body).hexdigest()


def load_verified_run(run_dir: Path, trusted_key: Path | None, *, rescore: bool = True) -> VerifiedRun:
    """Refuse an unsigned folder, a bad signature, or evidence that does not match."""
    run_dir = run_dir.resolve()
    dsse = run_dir / "receipt.dsse.json"
    if not dsse.is_file():
        raise SourceError("unsigned source: not a signed Test Record")
    key_label = str(trusted_key.resolve()) if trusted_key else ""
    cache_key = (str(run_dir), key_label, rescore)
    cached = _CACHE.get(cache_key)
    if cached:
        return cached
    atomics = all_versions() if rescore else None
    try:
        verdict = verify_run(run_dir, trusted_key, atomics=atomics)
    except (ValueError, FileNotFoundError, OSError, InvalidSignature) as exc:
        raise SourceError(str(exc) or "source verification failed") from exc
    if not verdict.ok:
        detail = ""
        if verdict.evidence_mismatch:
            detail = " evidence mismatch"
        if verdict.rescore_problems:
            detail += " rescore"
        raise SourceError(f"source verification failed:{detail}".rstrip())
    pem = (trusted_key or run_dir / "signer.pub.pem").read_text(encoding="utf-8")
    envelope = json.loads(dsse.read_text(encoding="utf-8"))
    statement = verify_envelope(envelope, pem)
    label = "verified with trusted key" if trusted_key else "self-key check"
    loaded = VerifiedRun(
        run_dir=run_dir,
        statement=statement,
        payload_sha256=payload_sha256(envelope),
        key_id=verdict.key,
        trusted_key=trusted_key is not None,
        label=label,
        rescore_problems=len(verdict.rescore_problems or []),
    )
    _CACHE[cache_key] = loaded
    return loaded


def clear_cache() -> None:
    _CACHE.clear()
