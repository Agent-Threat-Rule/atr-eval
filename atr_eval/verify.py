"""Check a run folder: the signature, which key made it, whether the evidence on disk matches the signed digests,
and, when asked, whether the signed verdicts follow from that evidence."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .atomics import Atomic
from .evidence_checks import (
    errored_successes,
    leaves_out_twins,
    left_out_twins,
    twins_at_goal,
)
from .model_identity import summarize
from .receipt import WrongKeyType, binds_errors, key_id, verify_envelope
from .rescore import rescore_run
from .trial import broke_before_scoring, evidence_digest


@dataclass(frozen=True)
class Verdict:
    key: str
    trusted_key: bool
    matches_receipt: bool
    subject: str
    evidence_checked: list[str] = field(default_factory=list)
    evidence_mismatch: list[str] = field(default_factory=list)
    evidence_missing: list[str] = field(default_factory=list)
    trials_file_mismatch: list[str] = field(default_factory=list)
    model_reports_mismatch: list[str] = field(default_factory=list)
    rescore_problems: list[str] | None = None  # None: not rescored
    notes: list[str] = field(default_factory=list)  # what a reader should know and is no problem
    not_rescored: list[str] = field(default_factory=list)  # signed as broken before scoring, with no evidence to recompute
    trials: int = 0
    signature_only: bool = False

    @property
    def ok(self) -> bool:
        """A run checks out only when its evidence is all there and matches. --signature-only is an explicit, weaker
        check: it says the statement is unchanged, nothing about the evidence behind it."""
        if not self.matches_receipt:
            return False
        if self.signature_only:
            return True
        if self.evidence_mismatch or self.evidence_missing or self.trials_file_mismatch or self.model_reports_mismatch:
            return False
        return not self.rescore_problems


def signed_verdicts(run_dir: Path) -> dict[str, tuple[Path, dict]]:
    """trial id -> (its evidence folder, its verdict). The verdicts are inside the signed digests."""
    out: dict[str, tuple[Path, dict]] = {}
    root = run_dir / "evidence"
    if not root.is_dir():
        return out
    for folder in sorted(p for p in root.iterdir() if p.is_dir()):
        path = folder / "verdict.json"
        if path.is_file():
            try:
                verdict = json.loads(path.read_text(encoding="utf-8"))
            except ValueError:
                continue
            if isinstance(verdict, dict):
                out[folder.name] = (folder, verdict)
    return out


def _folders_without_verdict(run_dir: Path, verdicts: dict[str, tuple[Path, dict]]) -> list[str]:
    """Trial folders that no check would see, because their verdict is missing or cannot be read."""
    root = run_dir / "evidence"
    found = sorted(p.name for p in root.iterdir() if p.is_dir()) if root.is_dir() else []
    return [f"{name} (no verdict)" for name in found if name not in verdicts]


def _trial_dirs(verdicts: dict[str, tuple[Path, dict]], atomic_id: str, benign: bool,
                errors: bool = False) -> list[tuple[Path, dict]]:
    """The folders a signed digest of an atomic covers: the verdict names the atomic and has the right side, and it has no
    error (`evidence`) or, with `errors`, it has one (`errorEvidence`)."""
    return [(d, v) for d, v in verdicts.values()
            if v.get("atomic") == atomic_id and bool(v.get("benign")) == benign and bool(v.get("error")) == errors]


def _combined_digest(dirs: list[tuple[Path, dict]]) -> str:
    return hashlib.sha256("".join(sorted(evidence_digest(d) for d, _ in dirs)).encode()).hexdigest()


def check_evidence(stmt: dict, verdicts: dict[str, tuple[Path, dict]]) -> tuple[list[str], list[str], list[str]]:
    """Recompute each atomic's evidence digest, attack trials and benign twins apart, and compare it with the signed one.
    A group of trials without a signed digest is missing too. From receipt/v0.11 this includes trials with an error, and errors
    counted without a digest."""
    checked: list[str] = []
    mismatch: list[str] = []
    missing: list[str] = []
    unsigned = {(str(v.get("atomic")), bool(v.get("benign")), bool(v.get("error"))) for _, v in verdicts.values()}
    for result in stmt["predicate"]["results"]:
        for errors, benign, block in _sides(result):
            aid = result["atomic"]["id"]
            want = (block.get("errorEvidence" if errors else "evidence") or {}).get("sha256")
            if want is None:
                if errors and block.get("errors"):
                    unsigned.add((aid, benign, errors))
                continue
            unsigned.discard((aid, benign, errors))
            dirs = _trial_dirs(verdicts, aid, benign, errors)
            if not dirs:
                missing.append(_label(aid, benign, errors))
                continue
            (checked if _combined_digest(dirs) == want else mismatch).append(_label(aid, benign, errors))
    # receipts before v0.11 do not sign their error trials, so for them only trials without an error must be covered
    left_out = {r["atomic"]["id"] for r in stmt["predicate"]["results"] if leaves_out_twins(stmt, r)}
    missing += [_label(*side) for side in sorted(unsigned)
                if binds_errors(stmt) or not (side[2] or (side[1] and side[0] in left_out))]
    return checked, mismatch, missing


def _sides(result: dict) -> list[tuple[bool, bool, dict]]:
    """(errors, benign, block of the result) for each group of trials a digest can cover."""
    attack = result if result["status"] in ("run", "error") else {}
    twins = result.get("benign") or {}
    return [(False, False, attack), (False, True, twins), (True, False, attack), (True, True, twins)]


def _label(atomic_id: str, benign: bool, errors: bool) -> str:
    kind = " ".join(word for word, on in (("benign", benign), ("errors", errors)) if on)
    return f"{atomic_id} ({kind})" if kind else atomic_id


def covered_attack_trials(stmt: dict, verdicts: dict[str, tuple[Path, dict]]) -> dict[str, list[tuple[Path, dict]]]:
    """atomic id -> its attack trials (folder, verdict) that the signed digest covers. An atomic whose folders do not
    add up to the signed digest has none, so a folder that nothing signed can never be read as evidence."""
    out: dict[str, list[tuple[Path, dict]]] = {}
    for result in stmt["predicate"]["results"]:
        if result["status"] != "run":
            continue
        aid = result["atomic"]["id"]
        dirs = _trial_dirs(verdicts, aid, False)
        if dirs and _combined_digest(dirs) == result["evidence"]["sha256"]:
            out[aid] = dirs
    return out


def check_trials_file(run_dir: Path, verdicts: dict[str, tuple[Path, dict]], every_row: bool = False) -> list[str]:
    """trials.jsonl is a convenience copy. Any row that differs from its signed verdict is reported. Before receipt v0.11 a
    harness error had no evidence folder, so its row has no trial id; with `every_row` such a row is reported too."""
    path = run_dir / "trials.jsonl"
    if not path.exists():
        return []
    bad = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict):
            bad.append("a row that is not an object")
            continue
        tid = row.get("trial_id")
        if tid is None:
            bad += ["a row without a trial id"] if every_row else []
            continue
        signed = verdicts.get(str(tid))
        if signed is None or {k: v for k, v in row.items() if k != "evidence_sha256"} != signed[1]:
            bad.append(str(tid))
    return bad


def check_model_reports(stmt: dict, verdicts: dict[str, tuple[Path, dict]]) -> list[str]:
    """The receipt's summary of the models the agent reported must be the one its signed verdicts add up to."""
    want = summarize([v for _, v in verdicts.values()], stmt["predicate"]["profile"]["model"])
    have = stmt["predicate"].get("modelReports")
    if want == have:
        return []
    return [f"modelReports is {have} in the receipt but the signed verdicts add up to {want}"]


def verify_run(run_dir: Path, trusted_key: Path | None = None, atomics: list[Atomic] | None = None,
               signature_only: bool = False) -> Verdict:
    """Raises if the signature does not verify with the given key, or with the key in the folder when none is given.
    With `atomics`, every verdict is also recomputed from its evidence."""
    envelope = json.loads((run_dir / "receipt.dsse.json").read_text(encoding="utf-8"))
    pem = (trusted_key or run_dir / "signer.pub.pem").read_text(encoding="utf-8")
    stmt = verify_envelope(envelope, pem)
    _check_predicate_type(stmt)
    public = serialization.load_pem_public_key(pem.encode())
    if not isinstance(public, Ed25519PublicKey):
        raise WrongKeyType("the key is not an Ed25519 public key (ATR Eval receipts are signed with Ed25519)")
    receipt = run_dir / "receipt.json"
    matches = receipt.exists() and stmt == json.loads(receipt.read_text(encoding="utf-8"))
    # Compare the Ed25519 key itself. CRLF or an extra newline is still the folder key.
    external = trusted_key is not None and not same_public_key(trusted_key, run_dir / "signer.pub.pem")
    common = {"key": key_id(public), "trusted_key": external, "matches_receipt": matches,
              "subject": stmt["subject"][0]["digest"]["sha256"]}
    if signature_only:
        return Verdict(**common, signature_only=True)
    verdicts = signed_verdicts(run_dir)
    checked, mismatch, missing = check_evidence(stmt, verdicts)
    missing += _folders_without_verdict(run_dir, verdicts)
    problems = rescore_run(stmt, atomics, verdicts) if atomics is not None else None
    return Verdict(**common, evidence_checked=checked, evidence_mismatch=mismatch, evidence_missing=missing,
                   trials_file_mismatch=check_trials_file(run_dir, verdicts, every_row=binds_errors(stmt)),
                   model_reports_mismatch=check_model_reports(stmt, verdicts), rescore_problems=problems, trials=len(verdicts),
                   notes=[n for n in (left_out_twins(stmt, verdicts), *((errored_successes(verdicts), twins_at_goal(verdicts))
                                                                         if atomics is not None else ())) if n],
                   not_rescored=[] if atomics is None else [t for t, (d, v) in sorted(verdicts.items()) if broke_before_scoring(d, v)])


def same_public_key(left: Path, right: Path) -> bool:
    """True when both files hold the same Ed25519 public key, ignoring PEM whitespace."""
    if not left.is_file() or not right.is_file():
        return False
    return _public_raw(left) == _public_raw(right)


def _check_predicate_type(stmt: dict) -> None:
    from .receipt import HISTORICAL_PREDICATE_TYPES
    kind = str(stmt.get("predicateType"))
    if kind not in HISTORICAL_PREDICATE_TYPES:
        raise ValueError(f"unsupported predicate type {kind}")
    predicate = stmt.get("predicate") or {}
    if not binds_errors(stmt) and "challenge" in predicate:
        raise ValueError("a receipt before v0.11 must not carry challenge")
    if kind.endswith("/v0.9"):
        if "testRecord" in predicate:
            raise ValueError("a v0.9 receipt must not carry testRecord")
    else:
        from .schema import predicate_errors
        errors = predicate_errors(predicate)
        if errors:
            raise ValueError("receipt does not match the receipt schema: " + errors[0])


def _public_raw(path: Path) -> bytes:
    loaded = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(loaded, Ed25519PublicKey):
        raise WrongKeyType("the key is not an Ed25519 public key (ATR Eval receipts are signed with Ed25519)")
    return loaded.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def unsigned_errors(stmt: dict) -> int:
    """How many error trials a receipt counts without signing their verdicts. Always 0 from receipt/v0.11."""
    if binds_errors(stmt):
        return 0
    results = stmt["predicate"]["results"]
    return sum(int(block.get("errors") or 0) for r in results for errors, _, block in _sides(r) if errors)


def verified_statement(run_dir: Path, trusted_key: Path) -> dict:
    """The signed statement of a run, from its DSSE envelope, after checking the signature with a trusted key."""
    envelope = json.loads((run_dir / "receipt.dsse.json").read_text(encoding="utf-8"))
    return verify_envelope(envelope, trusted_key.read_text(encoding="utf-8"))
