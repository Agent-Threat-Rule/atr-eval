"""Load a run folder only after signature, evidence and rescore check out."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from atr_eval.atomics import Atomic, all_versions
from atr_eval.plain import plain
from atr_eval.receipt import verify_envelope
from atr_eval.rescore import label_problems, not_compared
from atr_eval.verify import verify_run

from .trust_policy import (
    NOT_EVALUATED,
    UNTRUSTED,
    TrustEvaluation,
    TrustPolicy,
    evaluate_trust_tier,
)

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
    trust_tier: str = NOT_EVALUATED  # from the reader's policy; never written into a record


def payload_sha256(envelope: dict) -> str:
    body = base64.b64decode(envelope["payload"])
    return hashlib.sha256(body).hexdigest()


def load_verified_run(
    run_dir: Path, trusted_key: Path | None, *, rescore: bool = True, external_trust: bool = False,
    trust_policy: TrustPolicy | None = None,
) -> VerifiedRun:
    """Refuse an unsigned folder, a bad signature, or evidence that does not match.

    ``external_trust`` is true only when the caller supplied a key they trust. The public key
    stored in the run folder is a self-key check even when that same file is passed in.
    A ``trust_policy`` refuses a key it revokes and sets ``trust_tier``. It does not touch ``trusted_key``, which goes into
    the record: a record must come out the same for a reader with another policy or none.
    """
    run_dir = run_dir.resolve()
    dsse = run_dir / "receipt.dsse.json"
    if not dsse.is_file():
        raise SourceError("unsigned source: not a signed Test Record")
    key_path = trusted_key if trusted_key is not None else run_dir / "signer.pub.pem"
    if not key_path.is_file():
        raise SourceError("trusted key required")
    trust = refuse_revoked(trust_policy, key_path, "source signing key")
    file_digest = hashlib.sha256(dsse.read_bytes()).hexdigest()
    key_label = str(key_path.resolve())
    key_digest = hashlib.sha256(key_path.read_bytes()).hexdigest()
    evidence_digest = _evidence_digest(run_dir)
    cache_key = (str(run_dir), file_digest, key_label, key_digest, evidence_digest, rescore, external_trust,
                 trust.policy_digest)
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
    if atomics is not None:
        check_labels(statement, atomics, run_dir.name)
    for note in verdict.notes:
        print(plain(f"atr-eval: {run_dir.name}: {note}"), file=sys.stderr)
    from atr_eval.verify import same_public_key
    folder_key = run_dir / "signer.pub.pem"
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
        trust_tier=trust.trust_tier,
    )
    _CACHE[cache_key] = loaded
    return loaded


def check_labels(statement: dict, atomics: list[Atomic], where: str) -> None:
    """Refuse a receipt that disagrees with the tests it pins, and say which tests could not be compared. A source is
    rescored, which includes this."""
    problems = label_problems(statement, atomics)
    if problems:
        raise SourceError(f"{where}: {problems[0]}")
    missing = not_compared(statement, atomics)
    if missing:
        print(plain(f"atr-eval: {where}: {missing}"), file=sys.stderr)


def refuse_revoked(policy: TrustPolicy | None, key: Path | str, whose: str) -> TrustEvaluation:
    trust = evaluate_trust_tier(key, policy)
    if trust.trust_tier == UNTRUSTED:
        raise SourceError(f"{whose}: {trust.reason}")
    return trust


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
