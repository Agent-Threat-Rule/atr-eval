"""Optional checks of a receipt against records kept outside it: the challenges a verifier issued, the operator's local run
log, and an inclusion proof from a Merkle tree log (RFC 6962). Nothing here uses the network or writes a file."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .insurance.prereg import (
    GENESIS_HASH,
    entry_hash,
    entry_line,
    is_chained,
    lines_hash,
    split_lines,
)
from .paths import URI_BASE
from .receipt import WrongKeyType, sign_envelope, verify_envelope
from .schema import challenge_errors

LOG_CHECKPOINT_TYPE = f"{URI_BASE}/log-checkpoint/v0.1"
CLOCK_SKEW = dt.timedelta(minutes=5)
_CHALLENGE_FIELDS = {"challengeId", "nonce", "issuedAt", "expiresAt", "singleUse", "usedBy", "note"}
_HEX64 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Check:
    """The outcome of one check: `ok` decides whether verification passes, `status` names the outcome."""

    status: str
    ok: bool
    note: str


@dataclass(frozen=True)
class ChainCheck(Check):
    entry_count: int = 0
    incomplete_runs: list[dict] = field(default_factory=list)


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def _is_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**63


# ---------------------------------------------------------- challenge --
def _time(value: object, what: str) -> dt.datetime:
    """A time with a zone. A time without one could mean any of a day's worth of instants, so it is refused."""
    try:
        parsed = dt.datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        parsed = None
    if parsed is None or parsed.tzinfo is None:
        raise ValueError(f"{what} is not a date and time with a time zone")
    try:
        return parsed.astimezone(dt.UTC)
    except OverflowError:
        raise ValueError(f"{what} is out of range") from None


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _check_challenge_entry(entry: object, where: str) -> None:
    fields = entry if isinstance(entry, dict) else {}
    _require(isinstance(entry, dict), f"{where} is not an object")
    unknown = sorted(set(fields) - _CHALLENGE_FIELDS)  # a misspelt singleUse or usedBy must not be ignored
    _require(not unknown, f"{where} has unknown fields: {', '.join(unknown)}")
    bad = challenge_errors({k: fields[k] for k in ("nonce", "challengeId") if k in fields})
    _require(not bad, f"{where}: {'; '.join(bad)}")
    issued, expires = (_time(fields.get(k), f"{where} {k}") for k in ("issuedAt", "expiresAt"))
    _require(issued < expires, f"{where} expires before it was issued")
    _require(isinstance(fields.get("singleUse", True), bool), f"{where} singleUse is not true or false")
    used = fields.get("usedBy", [])
    _require(isinstance(used, list) and all(_is_sha256(u) for u in used),
             f"{where} usedBy is not a list of SHA-256 digests in lowercase hex")


def check_registry(registry: object) -> list[dict]:
    """The challenges of a registry, or ValueError when any of it is unclear. The verifier wrote it, so a mistake in it is
    an error to fix, not a reason to accept or reject a receipt."""
    found = registry.get("challenges") if isinstance(registry, dict) else None
    _require(isinstance(found, list), "the challenge registry must be a JSON object with a list named challenges")
    challenges: list[dict] = found or []
    for i, entry in enumerate(challenges):
        _check_challenge_entry(entry, f"challenge registry entry {i}")
    for name in ("nonce", "challengeId"):
        if any(n > 1 for n in Counter(c[name] for c in challenges if name in c).values()):
            raise ValueError(f"the challenge registry lists the same {name} twice")
    return challenges


def evaluate_freshness(stmt: dict, registry: dict, *, now: dt.datetime | None = None, require_challenge: bool = False,
                       receipt_sha256: str | None = None) -> Check:
    """Compare a receipt's challenge with the verifier's own registry. Times the receipt repeats about the challenge are
    not used. `startedOn` and `finishedOn` come from the signer's clock, so they can only count against a receipt."""
    challenges = check_registry(registry)
    predicate = stmt.get("predicate") or {}
    if "challenge" not in predicate:
        return Check("no-challenge", not require_challenge, "the receipt has no challenge, so an old run cannot be ruled out")
    challenge = predicate["challenge"]
    if not isinstance(challenge, dict) or challenge_errors(challenge):
        return Check("nonce-mismatch", False, "the receipt's challenge is malformed")
    entry = next((c for c in challenges if c["nonce"] == challenge["nonce"]), None)
    if entry is None:
        return Check("nonce-mismatch", False, "the registry has no challenge with the receipt's nonce")
    if "challengeId" in challenge and challenge["challengeId"] != entry.get("challengeId"):
        return Check("nonce-mismatch", False, "the receipt's nonce belongs to another challengeId in the registry")
    single = entry.get("singleUse", True)
    if single and any(u != receipt_sha256 for u in entry.get("usedBy", [])):
        return Check("reused", False, "the registry says another receipt used this single-use challenge")
    clock = now or dt.datetime.now(dt.UTC)
    expired = clock > _time(entry["expiresAt"], "expiresAt")
    accepted = receipt_sha256 is not None and set(entry.get("usedBy", [])) == {receipt_sha256}
    if expired and not accepted:
        return Check("expired", False, "the challenge has expired by this machine's clock")
    if problem := _time_problem(predicate, _time(entry["issuedAt"], "issuedAt"), clock):
        return Check("clock-skew", False, problem)
    if expired:
        return Check("previously-accepted", True, "the challenge has expired by this machine's clock, but the registry lists "
                     "this receipt, and no other, in usedBy: whoever keeps the registry accepted it earlier")
    use = ("; single use is not recorded here: to enforce it, add this receipt's SHA-256 to usedBy "
           f"({receipt_sha256})" if single and not entry.get("usedBy") else "")
    return Check("fresh", True, f"the receipt was signed by someone who knew the nonce, and the challenge has not expired{use}")


def _time_problem(predicate: dict, issued: dt.datetime, clock: dt.datetime) -> str | None:
    for name in ("startedOn", "finishedOn"):
        try:
            at = _time(predicate.get(name), name)
        except ValueError as e:
            return f"the receipt's {e}"
        if at < issued - CLOCK_SKEW:
            return f"the receipt's {name} is before the challenge was issued"
        if at > clock + CLOCK_SKEW:
            return f"the receipt's {name} is ahead of this machine's clock"
    return None


# ------------------------------------------------------ local run log --
class _Broken(ValueError):
    pass


def _read_chain(path: Path) -> tuple[list[dict], int]:
    """The chained entries, and how many entries before them were written without a chain. Raises _Broken otherwise."""
    lines = split_lines(path.read_bytes())
    chained: list[dict] = []
    older = 0
    for i, line in enumerate(lines):
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            entry = None
        if not isinstance(entry, dict):
            raise _Broken(f"entry {i} is not a JSON object")
        if not is_chained(entry):
            if chained:
                raise _Broken(f"entry {i} has no hash, but entries before it do")
            older += 1
            continue
        want = chained[-1]["entryHash"] if chained else (lines_hash(lines[:i]) if i else GENESIS_HASH)
        if entry.get("prevHash") != want:
            raise _Broken(f"entry {i} does not follow from the entries before it")
        # The exact line, so that a duplicate key or another spelling of the same JSON does not pass.
        if entry.get("entryHash") != entry_hash(entry) or line != entry_line(entry):
            raise _Broken(f"entry {i} was changed after it was written")
        chained.append(entry)
    return chained, older


def receipt_digest(raw: bytes) -> str:
    """The digest the run log knows a receipt by, as `prereg.keeps_run_log` writes it and `_logged_receipt` reads it."""
    return hashlib.sha256(raw).hexdigest()


def _logged_receipt(entry: dict) -> str | None:
    digest = entry.get("receiptSha256")
    return digest if _is_sha256(digest) else None


def _runs(entries: list[dict]) -> tuple[list[dict], dict[str, dict], int]:
    """(starts with no end, receipt digest -> the entry of a run that started and finished, aborted runs). A run is
    matched by runId, or by preregHash in an entry without one; each end closes one start. `entries` are the chained ones:
    a start written before the log was chained could have been added later, so it does not count."""
    open_runs: dict[str, list[dict]] = {}
    finished: dict[str, dict] = {}
    aborted = 0
    for entry in entries:
        key = json.dumps([entry.get("runId"), entry.get("preregHash")])
        status = entry.get("status")
        if status == "started":
            open_runs.setdefault(key, []).append(entry)
        elif status in ("finished", "aborted"):
            began = open_runs.get(key)
            if began:
                began.pop()
                aborted += status == "aborted"
                if status == "finished" and (receipt := _logged_receipt(entry)):
                    finished[receipt] = entry
    return [e for group in open_runs.values() for e in group], finished, aborted


def verify_local_chain(path: Path, *, expected_receipt_sha256: str | None = None, prereg: str | None = None) -> ChainCheck:
    """Check the hash chain of a local run log and, when asked, that this receipt is the end of a run logged in it, under
    the same pre-registration. A log kept by the operator can be rewritten as a whole, and the note says so."""
    if not path.is_file():
        return ChainCheck("log-missing", False, f"there is no run log at {path}")
    try:
        entries, older = _read_chain(path)
    except _Broken as e:
        return ChainCheck("chain-broken", False, str(e))
    incomplete, finished, aborted = _runs(entries)

    def result(status: str, ok: bool, note: str) -> ChainCheck:
        return ChainCheck(status, ok, note, len(entries) + older, incomplete)

    if not entries:
        return result("not-chained", False, f"{older} entries, none with a hash, so nothing can be checked")
    if expected_receipt_sha256 is not None:
        entry = finished.get(expected_receipt_sha256)
        if entry is None:
            return result("receipt-missing", False, "no run that the log shows starting and finishing has this receipt")
        if entry.get("preregHash") != prereg:
            return result("prereg-mismatch", False, "the log and the receipt name different pre-registrations")
    note = (f"{len(entries)} entries follow from each other; {aborted} runs aborted, {len(incomplete)} not ended. The "
            "operator keeps this log: it cannot prove that no run was left out or removed")
    if older:
        note = f"the first {older} entries were written without hashes, so they are not checked or matched with receipts; the other " + note
    return result("local-chain-partial" if older else "local-chain-only", True, note)


def _finished_elsewhere(path: Path, submitted: set[str]) -> list[dict]:
    """The runs in the log that finished with a receipt that was not submitted, once for each pre-registration. An entry with
    no receipt digest is among them, since nothing shows it was submitted; so is one with no logged start. Entries without
    hashes are not looked at, as in `verify_local_chain`, which also reports a log that cannot be read."""
    try:
        entries, _ = _read_chain(path)
    except (OSError, _Broken):
        return []
    found: dict[str, dict] = {}
    for entry in entries:
        receipt = _logged_receipt(entry)
        if entry.get("status") == "finished" and receipt not in submitted:
            key = json.dumps([entry.get("preregHash"), receipt or entry.get("runId") or entry["entryHash"]])
            found.setdefault(key, entry)
    return list(found.values())


def unsubmitted_runs(path: Path, submitted: set[str], preregs: list[object]) -> list[dict]:
    """The finished runs that were not submitted and name one of these pre-registrations."""
    plans = [prereg for prereg in preregs if _is_sha256(prereg)]
    return [entry for entry in _finished_elsewhere(path, submitted) if entry.get("preregHash") in plans]


def _logged_runs(path: Path) -> dict[str, dict]:
    """receipt digest -> the first entry that finished with it."""
    return {receipt: entry for entry in reversed(_finished_elsewhere(path, set())) if (receipt := _logged_receipt(entry))}


def runs_without_prereg(path: Path, submitted: set[str]) -> int:
    """How many finished runs that were not submitted name no usable pre-registration, so that nothing can be said of them."""
    return sum(not _is_sha256(entry.get("preregHash")) for entry in _finished_elsewhere(path, submitted))


# ------------------------------------------------------- Merkle proof --
def leaf_hash(data: bytes) -> str:
    """RFC 6962 leaf hash: SHA-256(0x00 || data)."""
    return hashlib.sha256(b"\x00" + data).hexdigest()


def node_hash(left: str, right: str) -> str:
    """RFC 6962 interior node hash: SHA-256(0x01 || left || right)."""
    if not (_is_sha256(left) and _is_sha256(right)):
        raise ValueError("a node hash needs two 32-byte values in lowercase hex")
    return hashlib.sha256(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def verify_inclusion_proof(leaf_data: bytes, leaf_index: int, tree_size: int, audit_path: list[str], root_hash: str) -> bool:
    """Whether the audit path leads from this leaf to the root (RFC 9162, section 2.1.3.2)."""
    if not (_is_count(leaf_index) and _is_count(tree_size) and leaf_index < tree_size and _is_sha256(root_hash)):
        return False
    if not isinstance(audit_path, list) or not all(_is_sha256(p) for p in audit_path):
        return False
    index, last = leaf_index, tree_size - 1
    node = leaf_hash(leaf_data)
    for sibling in audit_path:
        if last == 0:
            return False
        if index & 1 or index == last:
            node = node_hash(sibling, node)
            while index and not index & 1:
                index, last = index >> 1, last >> 1
        else:
            node = node_hash(node, sibling)
        index, last = index >> 1, last >> 1
    return last == 0 and node == root_hash


def sign_log_checkpoint(tree_size: int, root_hash: str, signing_key: Ed25519PrivateKey) -> dict:
    """The statement a log operator signs over the state of its log, in a DSSE envelope."""
    if not _is_count(tree_size) or not _is_sha256(root_hash):
        raise ValueError("a checkpoint needs a tree size and a root hash in lowercase hex")
    return sign_envelope({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "atr-log-checkpoint", "digest": {"sha256": root_hash}}],
        "predicateType": LOG_CHECKPOINT_TYPE,
        "predicate": {"checkpointVersion": "0.1", "treeSize": tree_size, "rootHash": root_hash},
    }, signing_key)


def _public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise WrongKeyType(f"{path} is not an Ed25519 public key")
    return key


def _checkpoint_problem(envelope: object, log_key: Path, size: object, root: object) -> str | None:
    if not isinstance(envelope, dict):
        return "the proof has no signedCheckpoint"
    try:
        stmt = verify_envelope(envelope, log_key.read_text(encoding="utf-8"))
        kind, signed = stmt["predicateType"], stmt["predicate"]
        signed_size, signed_root = signed["treeSize"], signed["rootHash"]
    except (InvalidSignature, ValueError, TypeError, KeyError, IndexError, AttributeError):
        return "the checkpoint is malformed or not signed with the log key"
    if kind != LOG_CHECKPOINT_TYPE:
        return "the signed statement is not a log checkpoint"
    if not _is_count(signed_size) or (signed_size, signed_root) != (size, root):
        return "the checkpoint is for another tree size or root"
    return None


def verify_log_proof_bundle(leaf_data: bytes, bundle: object, *, log_key: Path | None = None,
                            pinned_root: str | None = None) -> Check:
    """Check an inclusion proof against a root the verifier trusts: one signed with `log_key`, the pinned one, or, when
    both are given, one that is both."""
    if not isinstance(bundle, dict):
        return Check("proof-invalid", False, "the proof is not a JSON object")
    size, root = bundle.get("treeSize"), bundle.get("rootHash")
    if pinned_root is None and log_key is None:
        return Check("untrusted-log-root", False, "nothing says the root in the proof is the log's")
    if pinned_root is not None and root != pinned_root:
        return Check("proof-invalid", False, "the proof is for another root than the one you gave")
    if log_key is not None and (problem := _checkpoint_problem(bundle.get("signedCheckpoint"), log_key, size, root)):
        return Check("untrusted-log-root", False, problem)
    if not verify_inclusion_proof(leaf_data, bundle.get("leafIndex"), size, bundle.get("auditPath"), root):  # type: ignore[arg-type]
        return Check("proof-invalid", False, "the audit path does not lead from this receipt to the root")
    return Check("logged", True, "the receipt is in the log with that root; this does not show when it was added or that "
                                 "every run was logged")


def _proof_for(document: object, receipt_sha256: str) -> object:
    """A proof file holds one proof, or one per receipt under byReceiptSha256."""
    if isinstance(document, dict) and "byReceiptSha256" in document:
        proofs = document["byReceiptSha256"]
        return proofs.get(receipt_sha256) if isinstance(proofs, dict) else None
    return document


# ------------------------------------------------------- command line --
def add_flags(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("checks against records kept outside the receipt")
    group.add_argument("--challenge-registry", type=Path, help="JSON list of the challenges you issued; the receipt's challenge "
                       "must be one of them, unused and not expired (a receipt without one is reported, not refused)")
    group.add_argument("--require-challenge", action="store_true", help="also refuse a receipt with no challenge")
    group.add_argument("--local-manifest", type=Path, help="the operator's run log (JSONL); the receipt must end a run in it, and "
                       "finished runs under the same pre-registration that the command did not verify are listed")
    group.add_argument("--log-proof", type=Path, help="JSON inclusion proof (RFC 6962) of receipt.dsse.json in a log; needs "
                       "--log-key or --log-root, and with several sources one proof for each under byReceiptSha256")
    group.add_argument("--log-key", type=Path, help="the log operator's public key (PEM); it must have signed the "
                       "proof's root, and with --trust-policy be listed there as log-operator")
    group.add_argument("--log-root", help="the log's root hash, obtained from the log itself (64 hex digits)")


@dataclass
class OutsideChecks:
    """The checks asked for on the command line. Bad input raises ValueError before any receipt is looked at."""

    registry: dict | None
    require_challenge: bool
    manifest: Path | None
    proof: object
    log_key: Path | None
    log_root: str | None
    has_proof: bool

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> OutsideChecks:
        if args.require_challenge and args.challenge_registry is None:
            raise ValueError("--require-challenge needs --challenge-registry: without it there is nothing to compare with")
        if args.log_proof is None and (args.log_key is not None or args.log_root is not None):
            raise ValueError("--log-key and --log-root need --log-proof")
        if args.log_proof is not None and args.log_key is None and args.log_root is None:
            raise ValueError("--log-proof needs --log-key or --log-root: a proof alone can be made up by anyone")
        if args.log_root is not None and not _is_sha256(args.log_root):
            raise ValueError("--log-root must be 64 lowercase hex digits")
        if args.log_key is not None:
            _public_key(args.log_key)
        registry = json.loads(args.challenge_registry.read_text(encoding="utf-8")) if args.challenge_registry else None
        if args.challenge_registry is not None:
            check_registry(registry)
        proof = json.loads(args.log_proof.read_text(encoding="utf-8")) if args.log_proof else None
        return cls(registry, args.require_challenge, args.local_manifest, proof, args.log_key, args.log_root,
                   args.log_proof is not None)

    def run(self, run_dirs: list[Path], receipt_key: Path, also_verified: Sequence[tuple[str, Path, Path]] = ()) -> bool:
        """Check every receipt, print one line per check, and return whether all passed. `also_verified` holds
        other run folders that the caller verified, each with its role and its receipt key. They are not checked against the
        log, and are listed by role instead of as not verified. A folder that was only named must not be passed."""
        if self.registry is None and self.manifest is None and not self.has_proof:
            return True
        ok = True
        used: dict[str, str] = {}
        plans: dict[str, object] = {}
        statements: list[dict] = []
        for run_dir in run_dirs:
            raw, stmt, digest = _signed_receipt(run_dir, receipt_key)
            statements.append(stmt)
            plans[digest] = stmt["predicate"].get("preregHash")
            where = f"{_plain(run_dir.name)}: " if len(run_dirs) > 1 else ""
            for name, check in self._checks(raw, stmt, digest, receipt_key, used):
                print(f"{where}{name}: {check.status} ({check.note})")
                if isinstance(check, ChainCheck) and check.incomplete_runs:
                    print(f"{where}runs not ended: {_names(check.incomplete_runs)}")
                ok = ok and check.ok
        if self.manifest is not None:
            known = self._report_other_roles(plans, statements, also_verified)
            self._report_unsubmitted(set(plans), known, list(plans.values()))
        return ok

    def _report_other_roles(self, plans: dict[str, object], statements: list[dict],
                            also_verified: Sequence[tuple[str, Path, Path]]) -> set[str]:
        """Name the runs that were verified, but not as a source, and return their digests. Which runs these are and their
        pre-registrations come from the signed receipts: the operator can edit the log, so it only gives a name."""
        assert self.manifest is not None
        logged, known = _logged_runs(self.manifest), set()
        same: dict[str, list[str]] = {}
        other: dict[str, list[str]] = {}
        for role, folder, key in also_verified:
            _, stmt, digest = _signed_receipt(folder, key)
            if stmt in statements:  # a source, also when its file was reformatted and has another digest
                continue
            known.add(digest)
            plan = stmt["predicate"].get("preregHash")
            group = same if _is_sha256(plan) and plan in plans.values() else other
            group.setdefault(role, []).append(_run_name(logged.get(digest), folder))
        for group, plan_text in ((same, "the same pre-registration"), (other, "another pre-registration or none")):
            if group:
                parts = "; ".join(f"{role}: {', '.join(names)}" for role, names in group.items())
                print(f"runs that are not sources of this record, verified in another role, under {plan_text}: {parts}. "
                      "This record's rates do not count their trials")
        return known

    def _report_unsubmitted(self, submitted: set[str], known: set[str], preregs: list[object]) -> None:
        """For the reader only. Silent when there is none, because that does not show that no run was left out."""
        assert self.manifest is not None
        if others := unsubmitted_runs(self.manifest, submitted | known, preregs):
            print(f"runs finished under the same pre-registration whose receipts this command did not verify: {len(others)} ({_names(others)}). "
                  "Each may be of another agent, release or test set under that plan, or later than the ones verified. This does "
                  "not change the result. A run is listed too when its receipt file was changed after it was logged, for example "
                  "by reformatting")
        if unclear := runs_without_prereg(self.manifest, submitted | known):
            print(f"finished runs that this command did not verify and that could not be compared, because their preregHash is missing or malformed: {unclear}")

    def _checks(self, raw: bytes, stmt: dict, digest: str, receipt_key: Path, used: dict[str, str]) -> list[tuple[str, Check]]:
        out: list[tuple[str, Check]] = []
        if self.registry is not None:
            out.append(("challenge", self._challenge(stmt, digest, used)))
        if self.manifest is not None:
            prereg = stmt["predicate"].get("preregHash")
            out.append(("run log", verify_local_chain(self.manifest, expected_receipt_sha256=digest, prereg=prereg)))
        if self.has_proof:
            out.append(("log proof", self._proof(raw, digest, receipt_key)))
        return out

    def _challenge(self, stmt: dict, digest: str, used: dict[str, str]) -> Check:
        """`used` holds the nonces seen in this command, since the registry does not list these receipts yet."""
        assert self.registry is not None
        check = evaluate_freshness(stmt, self.registry, require_challenge=self.require_challenge, receipt_sha256=digest)
        if check.status not in ("fresh", "previously-accepted"):
            return check
        nonce = stmt["predicate"]["challenge"]["nonce"]
        single = next(c for c in self.registry["challenges"] if c["nonce"] == nonce).get("singleUse", True)
        if single and used.setdefault(nonce, digest) != digest:
            return Check("reused", False, "another receipt in this command used this single-use challenge")
        return check

    def _proof(self, raw: bytes, digest: str, receipt_key: Path) -> Check:
        if self.log_key is not None and _public_key(self.log_key) == _public_key(receipt_key):
            return Check("untrusted-log-root", False, "the log key is the key that signed the receipt")
        proof = _proof_for(self.proof, digest)
        if proof is None:
            return Check("proof-missing", False, "the proof file has no proof for this receipt")
        return verify_log_proof_bundle(raw, proof, log_key=self.log_key, pinned_root=self.log_root)


def _signed_receipt(run_dir: Path, key: Path) -> tuple[bytes, dict, str]:
    raw = (run_dir / "receipt.dsse.json").read_bytes()
    return raw, verify_envelope(json.loads(raw), key.read_text(encoding="utf-8")), receipt_digest(raw)


def _plain(name: object) -> str:
    """For a terminal: names are not trusted, so anything but plain characters is escaped."""
    return ascii(str(name))[1:-1][:120]


def _run_name(entry: dict | None, folder: Path) -> str:
    """Quoted, so that a name cannot pass for the text around it."""
    if entry is not None and entry.get("runId"):
        return ascii(str(entry["runId"])[:120])
    return f"{folder.resolve().name[:120]!a} (folder name; no usable entry in the log)"


def _names(entries: list[dict]) -> str:
    names = [_plain(e.get("runId") or e.get("preregHash") or "?") for e in entries]
    return ", ".join(names[:10]) + (f" and {len(names) - 10} more" if len(names) > 10 else "")
