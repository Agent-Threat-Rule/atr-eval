"""Checks of a receipt against records kept outside it: issued challenges, the operator's run log, and a log proof.

The threat: a submitter shows an old run as a new one, hides runs that went badly, or edits the log of runs afterwards."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval import runner
from atr_eval.cli import main
from atr_eval.drivers import ControlObedient
from atr_eval.insurance import prereg
from atr_eval.insurance.prereg import append_manifest, manifest_entries, prereg_hash
from atr_eval.insurance.record import build_record
from atr_eval.receipt import public_key_pem, sign_envelope
from atr_eval.transparency import (
    OutsideChecks,
    check_registry,
    evaluate_freshness,
    node_hash,
    runs_without_prereg,
    sign_log_checkpoint,
    unsubmitted_runs,
    verify_inclusion_proof,
    verify_local_chain,
    verify_log_proof_bundle,
)
from tests.error_runs import resign, run_flaky, statement_of
from tests.insurance.support import signing_material
from tests.merkle_tree import proof, tree_hash

NONCE = "nonce-from-verifier"
NOW = dt.datetime(2026, 12, 1, 12, tzinfo=dt.UTC)
PLAN = {"agent": "control-obedient", "trialsPerAtomic": 1}


def _iso(minutes: float, now: dt.datetime = NOW) -> str:
    return (now + dt.timedelta(minutes=minutes)).isoformat()


def _entry(now: dt.datetime = NOW, **fields) -> dict:
    return {"challengeId": "c-1", "nonce": NONCE, "issuedAt": _iso(-60, now), "expiresAt": _iso(60, now), **fields}


def _stmt(challenge: object = None, start: object = None, end: object = None) -> dict:
    return {"predicate": {"challenge": {"nonce": NONCE, "challengeId": "c-1"} if challenge is None else challenge,
                          "startedOn": start or _iso(-30), "finishedOn": end or _iso(-20)}}


def _fresh(stmt: dict, *entries: dict, sha: str = "a" * 64, **kwargs):
    return evaluate_freshness(stmt, {"challenges": list(entries) or [_entry()]}, now=NOW, payload_sha256=sha, **kwargs)


def _payload(run_dir: Path) -> bytes:
    return base64.b64decode(json.loads((run_dir / "receipt.dsse.json").read_bytes())["payload"])


def _sha(run_dir: Path) -> str:
    return hashlib.sha256(_payload(run_dir)).hexdigest()


def _json(path: Path, value: object) -> str:
    path.write_text(json.dumps(value), encoding="utf-8")
    return str(path)


def _key(path: Path) -> tuple[Ed25519PrivateKey, Path]:
    key = Ed25519PrivateKey.generate()
    path.write_text(public_key_pem(key), encoding="utf-8")
    return key, path


# ---------------------------------------------------------- challenge --
def test_a_receipt_with_an_issued_challenge_is_fresh():
    result = _fresh(_stmt())
    assert (result.status, result.ok) == ("fresh", True)
    assert "a" * 64 in result.note and "usedBy" in result.note, "the note says that single use is not recorded here"
    assert "usedBy" not in _fresh(_stmt(), _entry(singleUse=False)).note


@pytest.mark.parametrize(("stmt", "entry", "status"), [
    (_stmt({"nonce": "another-nonce-1"}), _entry(), "nonce-mismatch"),
    (_stmt({"nonce": NONCE, "challengeId": "c-2"}), _entry(), "nonce-mismatch"),
    (_stmt({"nonce": NONCE, "challengeId": "c-1"}), {k: v for k, v in _entry().items() if k != "challengeId"}, "nonce-mismatch"),
    (_stmt({"nonce": [NONCE]}), _entry(), "nonce-mismatch"),
    (_stmt({"challengeId": "c-1"}), _entry(), "nonce-mismatch"),
    (_stmt([]), _entry(), "nonce-mismatch"),
    (_stmt(), _entry(expiresAt=_iso(-1)), "expired"),
    (_stmt(), _entry(usedBy=["b" * 64]), "reused"),
    (_stmt(), _entry(usedBy=["a" * 64, "b" * 64]), "reused"),
    (_stmt(start=_iso(-120)), _entry(), "clock-skew"),
    (_stmt(end=_iso(30)), _entry(), "clock-skew"),
    (_stmt(start="2026-12-01T11:30:00"), _entry(), "clock-skew"),
    (_stmt(start="yesterday"), _entry(), "clock-skew"),
    (_stmt(end=5), _entry(), "clock-skew"),
])
def test_a_receipt_that_does_not_match_its_challenge_is_refused(stmt, entry, status):
    result = _fresh(stmt, entry)
    assert (result.status, result.ok) == (status, False)


def test_a_nonce_is_not_accepted_under_another_challenge_id():
    swapped = _stmt({"nonce": "nonce-of-the-second", "challengeId": "c-1"})
    assert _fresh(swapped, _entry(), _entry(challengeId="c-2", nonce="nonce-of-the-second")).status == "nonce-mismatch"


def test_a_receipt_accepted_before_the_challenge_expired_still_passes():
    result = _fresh(_stmt(), _entry(expiresAt=_iso(-1), usedBy=["a" * 64]))
    assert (result.status, result.ok) == ("previously-accepted", True)
    assert "has expired" in result.note
    for entry, status in [
        (_entry(expiresAt=_iso(-1), usedBy=["b" * 64]), "reused"),
        (_entry(expiresAt=_iso(-1), usedBy=["a" * 64, "b" * 64]), "reused"),
        (_entry(expiresAt=_iso(-1), usedBy=["a" * 64, "b" * 64], singleUse=False), "expired"),
        (_entry(expiresAt=_iso(-1), usedBy=[]), "expired"),
    ]:
        assert _fresh(_stmt(), entry).status == status
    late = _stmt(start=_iso(-120))
    assert _fresh(late, _entry(expiresAt=_iso(-1), usedBy=["a" * 64])).status == "clock-skew", "only the expiry is excused"


def test_a_run_begun_before_the_log_was_chained_is_not_matched(tmp_path):
    path = tmp_path / "log.jsonl"
    path.write_text('{"preregHash": "%s", "status": "started"}\n' % ("1" * 64), encoding="utf-8")
    _log(path, ("a", "finished"))
    found = verify_local_chain(path, expected_payload_sha256=hashlib.sha256(b"a").hexdigest(), prereg="1" * 64)
    assert (found.status, found.ok) == ("receipt-missing", False)


def test_a_challenge_may_be_checked_again_for_the_same_receipt_or_reused_when_allowed():
    assert _fresh(_stmt(), _entry(usedBy=["a" * 64])).ok
    assert _fresh(_stmt(), _entry(usedBy=["b" * 64], singleUse=False)).ok


def test_times_in_another_zone_are_compared_as_instants():
    assert _fresh(_stmt(), _entry(expiresAt="2026-12-01T14:00:00+01:00")).ok  # 13:00 UTC
    assert _fresh(_stmt(), _entry(expiresAt="2026-12-01T12:30:00+01:00")).status == "expired"  # 11:30 UTC


def test_a_receipt_without_a_challenge_is_reported_and_refused_only_on_request():
    stmt = {"predicate": {"startedOn": _iso(-30), "finishedOn": _iso(-20)}}
    assert _fresh(stmt).ok
    assert (_fresh(stmt).status, "old run" in _fresh(stmt).note) == ("no-challenge", True)
    assert not _fresh(stmt, require_challenge=True).ok


@pytest.mark.parametrize("registry", [
    [], {}, {"challenges": {}}, {"challenges": ["x"]}, {"challenges": [None]}, {"challenges": [[]]},
    {"challenges": [_entry(nonce=["x"])]}, {"challenges": [_entry(nonce="short")]}, {"challenges": [_entry(challengeId=7)]},
    {"challenges": [_entry(issuedAt="2026-12-01T11:00:00")]}, {"challenges": [_entry(expiresAt="2026-12-02")]},
    {"challenges": [_entry(expiresAt="soon")]}, {"challenges": [_entry(expiresAt=None)]},
    {"challenges": [{"nonce": NONCE, "issuedAt": _iso(-60)}]}, {"challenges": [_entry(issuedAt=_iso(90))]},
    {"challenges": [_entry(expiresAt="9999-12-31T23:59:59-23:00")]},
    {"challenges": [_entry(singleUse="false")]}, {"challenges": [_entry(usedBy="a" * 64)]},
    {"challenges": [_entry(usedBy=["A" * 64])]}, {"challenges": [_entry(usedby=["b" * 64])]},
    {"challenges": [_entry(), _entry(challengeId="c-2")]}, {"challenges": [_entry(), _entry(nonce="another-nonce")]},
])
def test_an_unclear_registry_is_an_error_not_an_answer(registry):
    with pytest.raises(ValueError, match="registry"):
        check_registry(registry)


# ------------------------------------------------------ local run log --
def _log(path: Path, *entries: tuple[str, str], **extra) -> Path:
    for run_id, status in entries:
        end = {"receiptPayloadSha256": hashlib.sha256(run_id.encode()).hexdigest()} if status == "finished" else {}
        append_manifest(path, {"preregHash": "1" * 64, "runId": run_id, "status": status, **end, **extra})
    return path


def _rewrite(path: Path, change) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(change(lines)) + "\n", encoding="utf-8")


def test_an_untouched_log_checks_out_and_claims_no_more_than_that(tmp_path):
    path = _log(tmp_path / "log.jsonl", ("a", "started"), ("b", "started"), ("b", "aborted"), ("c", "started"), ("c", "finished"))
    result = verify_local_chain(path)
    assert (result.status, result.ok, result.entry_count) == ("local-chain-only", True, 5)
    assert [e["runId"] for e in result.incomplete_runs] == ["a"]
    assert "1 runs aborted, 1 not ended" in result.note
    assert "cannot prove that no run was left out" in result.note


@pytest.mark.parametrize("change", [
    lambda lines: [lines[0], lines[1].replace('"b"', '"x"'), *lines[2:]],
    lambda lines: [lines[0], *lines[2:]],
    lambda lines: lines[1:],
    lambda lines: [lines[1], lines[0], *lines[2:]],
    lambda lines: [*lines, lines[-1]],
    lambda lines: [*lines, '{"status": "started"}'],
    lambda lines: [*lines, "not json"],
    lambda lines: [*lines, "[]"],
    lambda lines: [lines[0].replace('"status"', '"status": "aborted", "status"'), *lines[1:]],
])
def test_an_edited_log_is_reported_as_broken(tmp_path, change):
    path = _log(tmp_path / "log.jsonl", ("a", "started"), ("b", "started"), ("b", "finished"))
    _rewrite(path, change)
    result = verify_local_chain(path)
    assert (result.status, result.ok) == ("chain-broken", False)


def test_a_receipt_must_end_a_run_that_the_log_shows_starting(tmp_path):
    path = _log(tmp_path / "log.jsonl", ("a", "started"), ("a", "finished"), ("b", "finished"))
    sha = {name: hashlib.sha256(name.encode()).hexdigest() for name in "abc"}
    assert verify_local_chain(path, expected_payload_sha256=sha["a"], prereg="1" * 64).ok
    assert verify_local_chain(path, expected_payload_sha256=sha["b"], prereg="1" * 64).status == "receipt-missing"
    assert verify_local_chain(path, expected_payload_sha256=sha["c"], prereg="1" * 64).status == "receipt-missing"
    assert verify_local_chain(path, expected_payload_sha256=sha["a"], prereg="2" * 64).status == "prereg-mismatch"
    assert verify_local_chain(path, expected_payload_sha256=sha["a"]).status == "prereg-mismatch"
    assert verify_local_chain(tmp_path / "none.jsonl").status == "log-missing"


def _digests(*names: str) -> set[str]:
    return {hashlib.sha256(name.encode()).hexdigest() for name in names}


def _unsubmitted(path: Path, *names: str, prereg: object = "1" * 64) -> list:
    return [e.get("runId") for e in unsubmitted_runs(path, _digests(*names), [prereg])]


def test_finished_runs_of_the_same_plan_that_were_not_submitted_are_found(tmp_path):
    path = _log(tmp_path / "log.jsonl", ("a", "started"), ("a", "finished"), ("b", "started"), ("b", "finished"),
                ("open", "started"), ("stopped", "started"), ("stopped", "aborted"))
    _log(path, ("other plan", "started"), ("other plan", "finished"), preregHash="2" * 64)
    assert _unsubmitted(path, "a") == ["b"]
    assert _unsubmitted(path, "a", "b") == []
    assert _unsubmitted(path) == ["a", "b"]
    assert _unsubmitted(path, "a", prereg="2" * 64) == ["other plan"]
    assert _unsubmitted(path, prereg=None) == _unsubmitted(path, prereg=["1" * 64]) == []


def test_runs_without_a_usable_plan_are_counted_not_listed(tmp_path):
    path = _log(tmp_path / "log.jsonl", ("a", "started"), ("a", "finished"))
    _log(path, ("bad plan", "started"), ("bad plan", "finished"), ("bad plan", "finished"), preregHash="1" * 63 + "A")
    for name in ("no plan", "given"):
        append_manifest(path, {"status": "finished", "runId": name, "receiptPayloadSha256": hashlib.sha256(name.encode()).hexdigest()})
    assert _unsubmitted(path, "a") == _unsubmitted(path, prereg=None) == []
    assert runs_without_prereg(path, _digests("a", "given")) == 2
    assert runs_without_prereg(tmp_path / "none.jsonl", set()) == 0


def test_one_run_id_can_stand_for_two_receipts_but_not_for_two_unreadable_ones(tmp_path):
    path = _log(tmp_path / "log.jsonl", ("same", "finished"))
    for digest in ("e" * 64, "x", "y"):
        _log(path, ("same", "finished"), receiptPayloadSha256=digest)
    assert _unsubmitted(path) == ["same"] * 3, "two receipts, and the entries whose digest cannot be read as one"


def test_a_run_logged_under_two_plans_is_found_under_each(tmp_path):
    path = _log(tmp_path / "log.jsonl", ("b", "finished"), preregHash="2" * 64)
    _log(path, ("b", "finished"))
    assert _unsubmitted(path) == _unsubmitted(path, prereg="2" * 64) == ["b"]


def test_unsubmitted_runs_are_listed_once_and_with_incomplete_entries(tmp_path):
    path = tmp_path / "log.jsonl"
    path.write_text('{"preregHash": "%s", "status": "finished", "runId": "unhashed"}\n' % ("1" * 64), encoding="utf-8")
    _log(path, ("no start", "finished"), ("twice", "started"), ("twice", "finished"), ("twice", "finished"))
    _log(path, ("no digest", "finished"), ("no digest", "finished"), receiptPayloadSha256=["x"])
    append_manifest(path, {"status": "finished", "runId": "no plan"})
    for _ in range(2):
        append_manifest(path, {"preregHash": "1" * 64, "status": "finished"})
    assert _unsubmitted(path) == ["no start", "twice", "no digest", None, None]
    _rewrite(path, lambda lines: lines[1:])
    assert _unsubmitted(path) == [], "a broken chain is reported as such, not read"
    assert _unsubmitted(tmp_path / "none.jsonl") == []


def test_one_end_does_not_close_two_starts(tmp_path):
    path = _log(tmp_path / "log.jsonl", ("a", "started"), ("a", "started"), ("a", "finished"))
    assert len(verify_local_chain(path).incomplete_runs) == 1


def test_a_log_from_before_the_chain_is_continued_but_not_called_intact(tmp_path):
    path = tmp_path / "log.jsonl"
    old = '{"preregHash": "%s", "status": "started"}' % ("1" * 64)
    path.write_bytes(f"{old}\r\n{old}\r\n".encode())
    assert (verify_local_chain(path).status, verify_local_chain(path).ok) == ("not-chained", False)
    _log(path, ("a", "started"), ("a", "finished"))
    result = verify_local_chain(path, expected_payload_sha256=hashlib.sha256(b"a").hexdigest(), prereg="1" * 64)
    assert (result.status, result.ok) == ("local-chain-partial", True)
    assert "first 2 entries were written without hashes, so they are not checked or matched with receipts" in result.note
    _rewrite(path, lambda lines: lines[1:])
    assert verify_local_chain(path).status == "chain-broken", "the older entries are fixed once a chained one follows them"


def test_a_damaged_log_still_takes_entries_and_stays_reported(tmp_path):
    path = _log(tmp_path / "log.jsonl", ("a", "started"))
    with path.open("ab") as handle:
        handle.write(b'{"cut off')
    _log(path, ("b", "started"))
    assert json.loads(path.read_text(encoding="utf-8").splitlines()[-1])["runId"] == "b"
    assert verify_local_chain(path).status == "chain-broken"


def test_line_separators_inside_a_value_do_not_split_an_entry(tmp_path):
    path = _log(tmp_path / "log.jsonl", ("a\u2028b\x85c", "started"), ("d", "started"))
    assert verify_local_chain(path).ok
    assert manifest_entries(path)[0]["runId"] == "a\u2028b\x85c"


def test_processes_appending_at_once_keep_one_chain(tmp_path):
    path = tmp_path / "log.jsonl"
    code = ("import sys; from pathlib import Path; from atr_eval.insurance.prereg import append_manifest\n"
            "for i in range(25): append_manifest(Path(sys.argv[1]), {'runId': f'{sys.argv[2]}-{i}', 'status': 'started'})")
    writers = [subprocess.Popen([sys.executable, "-c", code, str(path), str(n)]) for n in range(4)]
    assert [w.wait(timeout=120) for w in writers] == [0] * 4
    result = verify_local_chain(path)
    assert (result.ok, result.entry_count) == (True, 100)
    assert len({e["runId"] for e in manifest_entries(path)}) == 100


# ------------------------------------------------------- the run's log --
def _use_plan(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.setenv("ATR_EVAL_PREREG", _json(tmp_path / "plan.json", PLAN))
    monkeypatch.setenv("ATR_EVAL_RUN_MANIFEST", str(tmp_path / "log.jsonl"))
    return tmp_path / "log.jsonl"


def test_a_run_logs_its_start_and_its_receipt(tmp_path, monkeypatch, capsys):
    log = _use_plan(tmp_path, monkeypatch)
    run_dir = run_flaky(tmp_path, ControlObedient(), trials=1)
    start, end = manifest_entries(log)
    assert (start["status"], end["status"], end["receiptPayloadSha256"]) == ("started", "finished", _sha(run_dir))
    assert start["runId"] == end["runId"] == run_dir.name
    assert start["preregHash"] == statement_of(run_dir)["predicate"]["preregHash"] == prereg_hash(PLAN)
    append_manifest(log, {"preregHash": prereg_hash(PLAN), "runId": "other\x1b[2J", "status": "started"})
    assert main(["verify", str(run_dir), "--local-manifest", str(log)]) == 0
    out = capsys.readouterr().out
    assert "run log: local-chain-only" in out and "cannot prove" in out
    assert "runs not ended: other\\x1b[2J" in out


def test_verify_lists_finished_runs_it_was_not_given_and_still_passes(tmp_path, monkeypatch, capsys):
    log = _use_plan(tmp_path, monkeypatch)
    run_dir = run_flaky(tmp_path, ControlObedient(), trials=1)
    args = ["verify", str(run_dir), "--local-manifest", str(log)]
    assert main(args) == 0
    assert "did not verify" not in capsys.readouterr().out, "silence, not a statement that nothing was left out"
    _log(log, ("bad\x1b[2J", "started"), ("bad\x1b[2J", "finished"), preregHash=prereg_hash(PLAN))
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "did not verify: 1 (bad\\x1b[2J)" in out and "\x1b" not in out
    assert "does not change the result" in out
    assert "may be of another agent, release or test set under that plan, or later than the ones verified" in out
    assert "could not be compared" not in out
    append_manifest(log, {"status": "finished", "runId": "no plan"})
    assert main(args) == 0
    assert "could not be compared, because their preregHash is missing or malformed: 1\n" in capsys.readouterr().out


@pytest.mark.parametrize("error", [RuntimeError("text the agent wrote"), KeyboardInterrupt()])
def test_a_run_that_stops_is_logged_as_aborted(tmp_path, monkeypatch, error):
    log = _use_plan(tmp_path, monkeypatch)

    def stop(*_):
        raise error
    monkeypatch.setattr(runner, "predicate_errors", stop)
    with pytest.raises(type(error)):
        run_flaky(tmp_path, ControlObedient(), trials=1)
    start, end = manifest_entries(log)
    assert (start["status"], end["status"], end["reason"]) == ("started", "aborted", type(error).__name__)
    assert start["runId"] == end["runId"]
    assert "text the agent wrote" not in log.read_text(encoding="utf-8")
    assert verify_local_chain(log).incomplete_runs == []


def test_a_run_that_was_refused_before_it_began_is_not_logged(tmp_path, monkeypatch):
    log = _use_plan(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="at least one trial"):
        run_flaky(tmp_path, ControlObedient(), trials=0)
    assert not log.exists()


def test_a_log_that_cannot_be_written_at_the_end_does_not_lose_the_run(tmp_path, monkeypatch, capsys):
    log = _use_plan(tmp_path, monkeypatch)
    real = prereg.append_manifest

    def full(path, entry):
        if entry["status"] != "started":
            raise OSError("no space left")
        return real(path, entry)
    monkeypatch.setattr(prereg, "append_manifest", full)
    run_dir = run_flaky(tmp_path, ControlObedient(), trials=1)
    assert "could not log this run as finished" in capsys.readouterr().err
    assert main(["verify", str(run_dir)]) == 0
    assert main(["verify", str(run_dir), "--local-manifest", str(log)]) == 1


def test_a_run_waits_for_the_log_and_gives_up_before_any_trial(tmp_path, monkeypatch):
    log = _use_plan(tmp_path, monkeypatch)
    monkeypatch.setattr(prereg, "LOCK_SECONDS", 0.1)
    with prereg.FileIO(log, "a+") as other, prereg._locked(other, log), pytest.raises(TimeoutError, match="locked"):
        run_flaky(tmp_path, ControlObedient(), trials=1)
    assert not (tmp_path / "out").exists()


# ------------------------------------------------------- Merkle proof --
LEAVES = [f"receipt {i}".encode() for i in range(21)]


@pytest.mark.parametrize("size", range(1, 22))
def test_a_proof_holds_for_its_own_leaf_index_and_tree_only(size):
    leaves = LEAVES[:size]
    for index in range(size):
        good = proof(index, leaves)
        path, root = good["auditPath"], good["rootHash"]

        def holds(data=leaves[index], at=index, size=size, path=path, root=root) -> bool:
            return verify_inclusion_proof(data, at, size, path, root)
        assert holds()
        assert not any(holds(data=other) for i, other in enumerate(leaves) if i != index)
        assert not any(holds(at=i) for i in range(-1, size + 1) if i != index)
        assert not holds(path=[*path, "0" * 64]) and not holds(root="0" * 64)
        for i in range(len(path)):
            assert not holds(path=path[:i] + path[i + 1:])
            assert not holds(path=[*path[:i], "0" * 64, *path[i + 1:]])
            assert not holds(path=[*path[:i], path[i], *path[i:]])
            if i and path[i] != path[i - 1]:
                assert not holds(path=[*path[:i - 1], path[i], path[i - 1], *path[i + 1:]])


def test_an_inner_node_is_not_accepted_as_a_leaf():
    left, right = (tree_hash([leaf]) for leaf in LEAVES[:2])
    assert not verify_inclusion_proof(left + right, 0, 1, [], tree_hash(LEAVES[:2]).hex())


def test_a_proof_with_another_spelling_or_type_is_refused():
    good = proof(1, LEAVES[:3])
    root = good["rootHash"]
    first = good["auditPath"][0]
    for bad in ({"leafIndex": True}, {"leafIndex": "1"}, {"leafIndex": 1.0}, {"leafIndex": -1}, {"leafIndex": None}, {"treeSize": 3.0},
                {"treeSize": "3"}, {"treeSize": 0}, {"treeSize": 2**64}, {"auditPath": None}, {"auditPath": "".join(good["auditPath"])},
                {"auditPath": [first.upper(), good["auditPath"][1]]}, {"auditPath": [first + "\n", good["auditPath"][1]]},
                {"auditPath": [None, good["auditPath"][1]]}, {"rootHash": root.upper()}, {"rootHash": None}):
        assert not verify_log_proof_bundle(LEAVES[1], {**good, **bad}, pinned_root=root).ok, bad
    for bundle in (None, [], "x", {}):
        assert not verify_log_proof_bundle(LEAVES[1], bundle, pinned_root=root).ok
    assert verify_log_proof_bundle(LEAVES[1], good, pinned_root=root).status == "logged"
    with pytest.raises(ValueError, match="32-byte"):
        node_hash("aa", "bb")


def test_a_proof_needs_a_root_the_verifier_trusts(tmp_path):
    good = proof(1, LEAVES[:3])
    root = good["rootHash"]
    key, public = _key(tmp_path / "log.pem")
    signed = {**good, "signedCheckpoint": sign_log_checkpoint(3, root, key)}
    assert verify_log_proof_bundle(LEAVES[1], signed).status == "untrusted-log-root"
    assert verify_log_proof_bundle(LEAVES[1], good, log_key=public).status == "untrusted-log-root"
    assert verify_log_proof_bundle(LEAVES[1], good, log_key=public, pinned_root=root).status == "untrusted-log-root"
    assert verify_log_proof_bundle(LEAVES[1], signed, log_key=public, pinned_root="0" * 64).status == "proof-invalid"
    assert verify_log_proof_bundle(LEAVES[1], signed, log_key=public, pinned_root=root).ok
    other, _ = _key(tmp_path / "other.pem")
    for envelope in (sign_log_checkpoint(3, root, other), sign_log_checkpoint(4, root, key), sign_log_checkpoint(3, "0" * 64, key),
                     sign_envelope({"predicateType": "x", "predicate": {"treeSize": 3, "rootHash": root}}, key),
                     sign_envelope([], key), {}, {"payload": "!"}, {"payload": "", "signatures": ["x"]}, "x"):
        assert not verify_log_proof_bundle(LEAVES[1], {**good, "signedCheckpoint": envelope}, log_key=public).ok


# ------------------------------------------------------- command line --
def _challenged(tmp_path: Path, name: str, **challenge) -> Path:
    return run_flaky(tmp_path / name, ControlObedient(), trials=1, challenge={"nonce": NONCE, **challenge})


def _registry(tmp_path: Path, **fields) -> str:
    return _json(tmp_path / "registry.json", {"challenges": [_entry(dt.datetime.now(dt.UTC), **fields)]})


def test_verify_prints_nothing_new_without_the_flags(tmp_path, capsys):
    run_dir = _challenged(tmp_path, "a")
    assert main(["verify", str(run_dir)]) == 0
    out = capsys.readouterr().out
    assert "challenge" not in out and "log" not in out


def test_verify_checks_the_challenge(tmp_path, capsys):
    run_dir = _challenged(tmp_path, "a", challengeId="c-1")
    plain = run_flaky(tmp_path / "b", ControlObedient(), trials=1)
    registry = ["--challenge-registry", _registry(tmp_path)]
    assert main(["verify", str(run_dir), *registry, "--require-challenge"]) == 0
    assert "challenge: fresh" in capsys.readouterr().out
    assert main(["verify", str(plain), *registry]) == 0
    assert "challenge: no-challenge" in capsys.readouterr().out
    assert main(["verify", str(plain), *registry, "--require-challenge"]) == 1
    assert "verification failed" in capsys.readouterr().out
    assert main(["verify", str(run_dir), "--signature-only", "--challenge-registry", _registry(tmp_path, usedBy=["b" * 64])]) == 1


def test_flags_that_would_be_ignored_are_refused(tmp_path, capsys):
    run_dir = _challenged(tmp_path, "a")
    _, public = _key(tmp_path / "log.pem")
    bundle = _json(tmp_path / "proof.json", proof(0, LEAVES[:1]))
    for flags, message in (
        (["--require-challenge"], "needs --challenge-registry"),
        (["--log-key", str(public)], "need --log-proof"),
        (["--log-root", "0" * 64], "need --log-proof"),
        (["--log-proof", bundle], "needs --log-key or --log-root"),
        (["--log-proof", bundle, "--log-root", "A" * 64], "64 lowercase hex"),
        (["--log-proof", bundle, "--log-root", ""], "64 lowercase hex"),
        (["--challenge-registry", bundle], "list named challenges"),
        (["--log-proof", bundle, "--log-key", bundle], ""),
    ):
        assert main(["verify", str(run_dir), *flags]) == 2, flags
        printed = capsys.readouterr()
        assert message in printed.err and not printed.out


def test_the_run_log_and_the_log_proof_are_both_checked(tmp_path, monkeypatch, capsys):
    log = _use_plan(tmp_path, monkeypatch)
    run_dir = run_flaky(tmp_path, ControlObedient(), trials=1)
    good = proof(1, [b"x", _payload(run_dir), b"y"])
    key, public = _key(tmp_path / "log.pem")
    signed = {**good, "signedCheckpoint": sign_log_checkpoint(3, good["rootHash"], key)}
    flags = ["--log-proof", _json(tmp_path / "proof.json", signed), "--log-key", str(public), "--local-manifest"]
    assert main(["verify", str(run_dir), *flags, str(log)]) == 0
    out = capsys.readouterr().out
    assert "run log: local-chain-only" in out and "log proof: logged" in out
    assert main(["verify", str(run_dir), *flags, str(tmp_path / "none.jsonl")]) == 1
    bad = _json(tmp_path / "bad.json", {**signed, "leafIndex": 0})
    assert main(["verify", str(run_dir), "--log-proof", bad, "--log-key", str(public), "--local-manifest", str(log)]) == 1


def test_a_log_run_by_the_receipt_signer_is_not_trusted(tmp_path, capsys):
    run_dir = _challenged(tmp_path, "a")
    key = runner.load_or_create_key()
    good = proof(0, [_payload(run_dir)])
    path = _json(tmp_path / "proof.json", {**good, "signedCheckpoint": sign_log_checkpoint(1, good["rootHash"], key)})
    assert main(["verify", str(run_dir), "--log-proof", path, "--log-key", str(run_dir / "signer.pub.pem")]) == 1
    assert "log proof: untrusted-log-root" in capsys.readouterr().out


@pytest.fixture
def pooled(tmp_path) -> tuple[list[Path], Callable[[Path, Path], list[str]]]:
    """Three runs, the first and last with the same challenge, and the verify-record arguments for a record of any two."""
    private, public = signing_material()
    runs = [_challenged(tmp_path, "a"), run_flaky(tmp_path / "b", ControlObedient(), trials=1), _challenged(tmp_path, "c")]
    declaration = tmp_path / "declaration.yaml"
    declaration.write_text("internalOrExternal: external\nrecommendOrExecute: execute\n", encoding="utf-8")

    def command(first: Path, second: Path) -> list[str]:
        dest = build_record([first, second], None, declaration, signing_key=private, out_dir=tmp_path / f"record-{second.parent.parent.name}")
        return ["insurance", "verify-record", str(dest), "--source", str(first), "--source", str(second), "--key", str(public),
                "--source-key", str(public), "--declaration", str(declaration)]
    return runs, command


def test_every_pooled_receipt_is_checked(tmp_path, pooled, capsys):
    (first, plain, second), command = pooled
    mixed, same = command(first, plain), command(first, second)
    registry = ["--challenge-registry", _registry(tmp_path)]
    assert main(mixed) == 0
    assert "challenge" not in capsys.readouterr().out
    assert main([*mixed, *registry, "--require-challenge"]) == 2, "the second receipt has no challenge"
    assert main([*same, *registry]) == 2, "two receipts share a single-use challenge"
    assert "reused" in capsys.readouterr().out
    assert main([*same, "--challenge-registry", _registry(tmp_path, singleUse=False)]) == 0
    assert main([*same, "--require-challenge"]) == 2


def test_every_pooled_receipt_needs_its_own_log_proof(tmp_path, pooled, capsys):
    (first, plain, _), command = pooled
    args = command(first, plain)
    leaves = [_payload(r) for r in (first, plain)]
    proofs = {_sha(r): proof(i, leaves) for i, r in enumerate((first, plain))}

    def check(document: object) -> int:
        return main([*args, "--log-proof", _json(tmp_path / "proof.json", document), "--log-root", tree_hash(leaves).hex()])
    assert check({"byReceiptPayloadSha256": proofs}) == 0
    assert capsys.readouterr().out.count("log proof: logged") == 2
    assert check({"byReceiptPayloadSha256": {_sha(first): proofs[_sha(first)]}}) == 2
    assert "proof-missing" in capsys.readouterr().out
    assert check(proofs[_sha(first)]) == 2, "one proof cannot stand for both"
    assert check({"byReceiptPayloadSha256": {**proofs, _sha(plain): proofs[_sha(first)]}}) == 2
    assert check({"byReceiptPayloadSha256": []}) == 2


def test_only_run_folders_that_were_verified_count_as_submitted(tmp_path, monkeypatch, capsys):
    """A prior source is read only for a retest. Named with a baseline record, it must not take its run off the list."""
    log = _use_plan(tmp_path, monkeypatch)
    private, public = signing_material()
    first, second, other = (run_flaky(tmp_path / name, ControlObedient(), trials=1) for name in "abc")
    copied = tmp_path / "only the receipt"
    copied.mkdir()
    (copied / "receipt.dsse.json").write_bytes((other / "receipt.dsse.json").read_bytes())
    declaration = tmp_path / "declaration.yaml"
    declaration.write_text("internalOrExternal: external\nrecommendOrExecute: execute\n", encoding="utf-8")

    def build(name: str, **kwargs) -> Path:
        return build_record([first, second], public, declaration, signing_key=private, out_dir=tmp_path / name, **kwargs)

    def verify(dest: Path, *extra: object) -> tuple[int, str]:
        code = main(["insurance", "verify-record", str(dest), "--source", str(first), "--source", str(second), "--key", str(public),
                     "--source-key", str(public), "--declaration", str(declaration), "--local-manifest", str(log), *map(str, extra)])
        return code, capsys.readouterr().out
    baseline = build("record")
    for extra in ((), ("--prior-source", other), ("--prior-source", copied)):
        code, out = verify(baseline, *extra)
        assert code == 0 and out.count("did not verify: 1 (") == 1
        assert other.name in out.split("did not verify: 1 (")[1]
    assert verify(baseline, "--reference-run", other)[0] == 2, "a reference run that the record does not use"

    prior = build_record([other], public, declaration, signing_key=private, out_dir=tmp_path / "prior") / "test-record.dsse.json"
    retest = build("retest", prior_dsse=prior, prior_sources=[other])
    code, out = verify(retest, "--prior", prior, "--prior-source", other)
    assert code == 0 and "did not verify" not in out
    assert f"in another role, under the same pre-registration: prior source: '{other.name}" in out
    assert verify(retest, "--prior", prior, "--prior-source", copied)[0] == 2
    referenced = build("referenced", reference_run=other)
    code, out = verify(referenced, "--reference-run", other)
    assert code == 0 and "did not verify" not in out
    assert f"in another role, under the same pre-registration: reference run: '{other.name}" in out
    assert verify(referenced, "--reference-run", copied)[0] == 2


def _other_role_lines(tmp_path: Path, log: Path, capsys, prior_runs: list[Path], reference: Path,
                      unverified: bool = False) -> list[str]:
    """What verify-record prints about runs in another role, for a retest of the run in `tmp_path / "a"`."""
    private, public = signing_material()
    source = next((tmp_path / "a" / "out").iterdir())
    declaration = tmp_path / "declaration.yaml"
    declaration.write_text("internalOrExternal: external\nrecommendOrExecute: execute\n", encoding="utf-8")
    prior = build_record(prior_runs, public, declaration, signing_key=private, out_dir=tmp_path / "prior") / "test-record.dsse.json"
    dest = build_record([source], public, declaration, signing_key=private, out_dir=tmp_path / "record", prior_dsse=prior,
                        prior_sources=prior_runs, reference_run=reference, reference_key=reference / "signer.pub.pem")
    command = ["insurance", "verify-record", str(dest), "--source", str(source), "--key", str(public), "--source-key", str(public),
               "--declaration", str(declaration), "--local-manifest", str(log), "--prior", str(prior), "--reference-run", str(reference),
               "--reference-key", str(reference / "signer.pub.pem")]
    for run_dir in prior_runs:
        command += ["--prior-source", str(run_dir)]
    assert main(command) == 0
    out = capsys.readouterr().out
    assert ("did not verify" in out) == unverified
    return [line for line in out.splitlines() if "in another role" in line]


def _relog(log: Path, change) -> None:
    """Write the log again, with a valid chain, from what `change` returns for each entry. None leaves the entry out."""
    entries = [change(entry) for entry in manifest_entries(log)]
    log.unlink()
    for entry in entries:
        if entry is not None:
            append_manifest(log, entry)


def _run_ids(log: Path) -> dict[str, str]:
    return {e["receiptPayloadSha256"]: e["runId"] for e in manifest_entries(log) if e["status"] == "finished"}


SAME_PLAN = "runs that are not sources of this record, verified in another role, under the same pre-registration: "
OTHER_PLAN = "runs that are not sources of this record, verified in another role, under another pre-registration or none: "
NOT_COUNTED = ". This record's rates do not count their trials"


def test_every_run_verified_in_another_role_is_named_with_it(tmp_path, monkeypatch, capsys):
    log = _use_plan(tmp_path, monkeypatch)
    _, first, second, reference = (run_flaky(tmp_path / name, ControlObedient(), trials=1) for name in "abcd")
    ids = _run_ids(log)
    a, b, c = (f"'{ids[_sha(run)]}'" for run in (first, second, reference))
    assert _other_role_lines(tmp_path, log, capsys, [first, second], reference) == [
        f"{SAME_PLAN}reference run: {c}; prior source: {a}, {b}{NOT_COUNTED}"]
    assert _other_role_lines(tmp_path, log, capsys, [first], first, unverified=True) == [
        f"{SAME_PLAN}reference run: {a}; prior source: {a}{NOT_COUNTED}"]


@pytest.mark.parametrize("change", ["removed", "2" * 64, "bad", None])
def test_changing_the_log_does_not_hide_a_run_verified_in_another_role(tmp_path, monkeypatch, capsys, change):
    log = _use_plan(tmp_path, monkeypatch)
    source, prior, reference = (run_flaky(tmp_path / name, ControlObedient(), trials=1) for name in "abc")
    ids = _run_ids(log)

    def edit(entry: dict) -> dict | None:
        if entry["runId"] == ids[_sha(source)]:
            return entry
        return None if change == "removed" else {**entry, "preregHash": change}
    _relog(log, edit)
    if change == "removed":
        resign(reference, lambda stmt: None)  # by another signer, so it verifies only with --reference-key
    a, b = ((f"'{run.name}' (folder name; no usable entry in the log)" if change == "removed" else f"'{ids[_sha(run)]}'")
            for run in (prior, reference))
    assert _other_role_lines(tmp_path, log, capsys, [prior], reference) == [
        f"{SAME_PLAN}reference run: {b}; prior source: {a}{NOT_COUNTED}"]


def test_a_run_in_another_role_under_another_plan_or_none_is_named_too(tmp_path, monkeypatch, capsys):
    log = _use_plan(tmp_path, monkeypatch)
    run_flaky(tmp_path / "a", ControlObedient(), trials=1)
    _json(tmp_path / "plan.json", {**PLAN, "note": "another plan"})
    reference = run_flaky(tmp_path / "b", ControlObedient(), trials=1)
    monkeypatch.delenv("ATR_EVAL_PREREG")
    prior = run_flaky(tmp_path / "c", ControlObedient(), trials=1)
    ids = _run_ids(log)
    # A log that claims the source's plan for it changes nothing: the signed receipt decides.
    _relog(log, lambda entry: {**entry, "preregHash": prereg_hash(PLAN)})
    assert _other_role_lines(tmp_path, log, capsys, [prior], reference) == [
        f"{OTHER_PLAN}reference run: '{ids[_sha(reference)]}'; prior source: '{prior.name}' (folder name; no usable entry in the log){NOT_COUNTED}"]


def test_a_role_run_shares_a_plan_if_any_source_has_it_and_no_plan_is_not_a_shared_one(tmp_path, monkeypatch, capsys):
    unplanned, prior = (run_flaky(tmp_path / name, ControlObedient(), trials=1) for name in "ab")
    log = _use_plan(tmp_path, monkeypatch)
    planned, reference = (run_flaky(tmp_path / name, ControlObedient(), trials=1) for name in "cd")
    key = planned / "signer.pub.pem"
    OutsideChecks(None, False, log, None, None, None, False).run(
        [unplanned, planned], key, [("reference run", reference, key), ("prior source", prior, key)])
    out = capsys.readouterr().out
    assert f"{SAME_PLAN}reference run: '{_run_ids(log)[_sha(reference)]}'{NOT_COUNTED}\n" in out
    assert f"{OTHER_PLAN}prior source: '{prior.name}' (folder name; no usable entry in the log){NOT_COUNTED}\n" in out


@pytest.mark.parametrize(("run_id", "shown"), [
    ("x; prior source: q", "'x; prior source: q'"), ("x'; prior source: 'q", '''"x'; prior source: 'q"'''),
    ("x'\"; \x1b[2J", "'x\\'\"; \\x1b[2J'")])
def test_a_run_id_cannot_pass_for_another_role(tmp_path, monkeypatch, capsys, run_id, shown):
    log = _use_plan(tmp_path, monkeypatch)
    source, reference = (run_flaky(tmp_path / name, ControlObedient(), trials=1) for name in "ab")
    ids = _run_ids(log)
    _relog(log, lambda entry: {**entry, "runId": run_id} if entry["runId"] == ids[_sha(reference)] else entry)
    checks = OutsideChecks(None, False, log, None, None, None, False)
    key = source / "signer.pub.pem"
    assert checks.run([source], key, [("reference run", reference, key), ("prior source", source, key)])
    assert f"{SAME_PLAN}reference run: {shown}{NOT_COUNTED}\n" in capsys.readouterr().out


@pytest.mark.parametrize("reformat", [lambda raw: raw + b"\n", lambda raw: json.dumps(json.loads(raw), indent=1, sort_keys=True).encode()])
def test_a_reformatted_copy_of_a_source_is_still_that_source(tmp_path, monkeypatch, capsys, reformat):
    log = _use_plan(tmp_path, monkeypatch)
    source = run_flaky(tmp_path / "a", ControlObedient(), trials=1)
    copied = Path(shutil.copytree(source, tmp_path / "copy"))
    (copied / "receipt.dsse.json").write_bytes(reformat((source / "receipt.dsse.json").read_bytes()))
    assert _sha(copied) == _sha(source)
    key = source / "signer.pub.pem"
    assert OutsideChecks(None, False, log, None, None, None, False).run([source], key, [("reference run", copied, key)])
    assert "verified in another role" not in capsys.readouterr().out


def test_a_log_entry_without_a_run_id_leaves_the_folder_name(tmp_path, monkeypatch, capsys):
    log = _use_plan(tmp_path, monkeypatch)
    source, reference = (run_flaky(tmp_path / name, ControlObedient(), trials=1) for name in "ab")
    ids = _run_ids(log)
    long = reference.rename(reference.with_name("r" * 150))
    (tmp_path / "link").symlink_to(long, target_is_directory=True)
    _relog(log, lambda entry: {k: v for k, v in entry.items() if k != "runId"} if entry["runId"] == ids[_sha(long)] else entry)
    key = source / "signer.pub.pem"
    OutsideChecks(None, False, log, None, None, None, False).run([source], key, [("reference run", tmp_path / "link", key)])
    assert f"reference run: '{'r' * 120}' (folder name; no usable entry in the log){NOT_COUNTED}\n" in capsys.readouterr().out


def test_the_folder_names_of_a_pool_are_escaped(tmp_path, monkeypatch, capsys):
    log = _use_plan(tmp_path, monkeypatch)
    first, second = (run_flaky(tmp_path / name, ControlObedient(), trials=1) for name in "ab")
    renamed = first.rename(first.with_name("bad\x9b2J"))  # a control character that Windows allows in a name
    assert OutsideChecks(None, False, log, None, None, None, False).run([renamed, second], second / "signer.pub.pem")
    out = capsys.readouterr().out
    assert "bad\\x9b2J: run log: local-chain-only" in out and "\x9b" not in out


def test_a_verified_run_logged_without_a_plan_is_not_counted_as_unclear(tmp_path, monkeypatch, capsys):
    log = _use_plan(tmp_path, monkeypatch)
    run_dir = run_flaky(tmp_path, ControlObedient(), trials=1)
    append_manifest(log, {"status": "finished", "runId": "again", "receiptPayloadSha256": _sha(run_dir)})
    assert main(["verify", str(run_dir), "--local-manifest", str(log)]) == 0
    assert "could not be compared" not in capsys.readouterr().out
    monkeypatch.delenv("ATR_EVAL_PREREG")
    other = run_flaky(tmp_path / "b", ControlObedient(), trials=1)
    append_manifest(log, {"status": "finished", "runId": "reference", "receiptPayloadSha256": _sha(other)})
    key = run_dir / "signer.pub.pem"
    assert OutsideChecks(None, False, log, None, None, None, False).run([run_dir], key, [("reference run", other, key)])
    out = capsys.readouterr().out
    assert "could not be compared" not in out
    assert f"{OTHER_PLAN}reference run: 'reference'{NOT_COUNTED}\n" in out


def test_the_list_is_printed_when_another_check_fails(tmp_path, monkeypatch, capsys):
    log = _use_plan(tmp_path, monkeypatch)
    run_dir, other = (run_flaky(tmp_path / name, ControlObedient(), trials=1) for name in "ab")
    assert main(["verify", str(run_dir), "--local-manifest", str(log), "--challenge-registry", _registry(tmp_path),
                 "--require-challenge"]) == 1
    assert f"did not verify: 1 ({other.name}" in capsys.readouterr().out


def test_runs_under_the_plan_of_any_receipt_are_listed(tmp_path, monkeypatch, capsys):
    log = _use_plan(tmp_path, monkeypatch)
    first = run_flaky(tmp_path / "a", ControlObedient(), trials=1)
    _json(tmp_path / "plan.json", {**PLAN, "trialsPerAtomic": 2})
    second, other = (run_flaky(tmp_path / name, ControlObedient(), trials=1) for name in "bc")
    checks = OutsideChecks(None, False, log, None, None, None, False)
    assert checks.run([first, second], first / "signer.pub.pem")
    assert f"did not verify: 1 ({other.name}" in capsys.readouterr().out


@pytest.mark.parametrize("change", ["another layout", "Windows line endings", "signed again"])
def test_a_receipt_keeps_its_name_when_only_its_file_changes(tmp_path, monkeypatch, capsys, change):
    """The run log, usedBy and the proof all name the signed payload, not the bytes of the file."""
    log = _use_plan(tmp_path, monkeypatch)
    run_dir = _challenged(tmp_path, "a")
    before = _sha(run_dir)
    used = _registry(tmp_path, expiresAt=_iso(-1, dt.datetime.now(dt.UTC)), usedBy=[before])
    leaves = _json(tmp_path / "proof.json", {"byReceiptPayloadSha256": {before: proof(0, [_payload(run_dir), b"x"])}})
    root = proof(0, [_payload(run_dir), b"x"])["rootHash"]
    file = run_dir / "receipt.dsse.json"
    envelope = json.loads(file.read_bytes())
    if change == "another layout":
        file.write_text(json.dumps(envelope, indent=7, sort_keys=True), encoding="utf-8")
    elif change == "Windows line endings":
        file.write_bytes(file.read_bytes().replace(b"\n", b"\r\n") + b"\r\n")
    else:
        key = Ed25519PrivateKey.generate()
        file.write_text(json.dumps(sign_envelope(json.loads(_payload(run_dir)), key)), encoding="utf-8")
        (run_dir / "signer.pub.pem").write_text(public_key_pem(key), encoding="utf-8")
    assert _sha(run_dir) == before
    capsys.readouterr()
    assert main(["verify", str(run_dir), "--signature-only", "--local-manifest", str(log), "--log-proof", str(leaves), "--log-root", root,
                 "--challenge-registry", used]) == 0
    out = capsys.readouterr().out
    assert "run log: local-chain-only" in out and "log proof: logged" in out and "challenge: previously-accepted" in out
    stmt = json.loads(_payload(run_dir))
    assert before == manifest_entries(log)[-1]["receiptPayloadSha256"]
    assert stmt["predicate"]["preregHash"] == manifest_entries(log)[-1]["preregHash"]


def test_a_log_entry_with_the_hash_of_the_file_does_not_match(tmp_path, monkeypatch):
    log = _use_plan(tmp_path, monkeypatch)
    run_dir = run_flaky(tmp_path / "a", ControlObedient(), trials=1)
    file_hash = hashlib.sha256((run_dir / "receipt.dsse.json").read_bytes()).hexdigest()
    _relog(log, lambda entry: {**{k: v for k, v in entry.items() if k != "receiptPayloadSha256"}, "receiptSha256": file_hash}
           if entry["status"] == "finished" else entry)
    assert verify_local_chain(log, expected_payload_sha256=_sha(run_dir)).status == "receipt-missing"
