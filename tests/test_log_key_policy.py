"""With a trust policy, the key of a log must be one the reader lists as a log operator."""

from __future__ import annotations

import hashlib
import json
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from atr_eval.cli import main as cli_main
from atr_eval.insurance.record import build_record
from atr_eval.insurance.trust_policy import public_key_sha256
from atr_eval.runner import load_or_create_key
from atr_eval.transparency import sign_log_checkpoint
from tests.error_runs import Flaky, run_flaky
from tests.merkle_tree import proof
from tests.trust_files import entry, new_key, policy_file

COMMANDS = ["verify", "verify-record"]
POLICY_NOTE = "note: the log key also signed your trust policy, so the log and the policy come from the same party"
RECORD_NOTE = "note: the log key also signed this Test Record, so the log and the record come from the same party"


@pytest.fixture(scope="module")
def signed_runs(tmp_path_factory) -> list[Path]:
    return [run_flaky(tmp_path_factory.mktemp(name), Flaky(), trials=1) for name in ("one", "two")]


@pytest.fixture
def runs(signed_runs, tmp_path) -> list[Path]:
    return [Path(shutil.copytree(run, tmp_path / f"run-{n}")) for n, run in enumerate(signed_runs, 1)]


@pytest.fixture
def command(runs, tmp_path) -> Callable[[str], list[str]]:
    """The arguments of a command that passes: `verify` of one run, or `verify-record` of a record of both."""
    def arguments(name: str) -> list[str]:
        if name == "verify":
            return ["verify", str(runs[0])]
        _, private, public = new_key(tmp_path / "keys", "record")
        declared = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
        declaration = tmp_path / "declaration.yaml"
        declaration.write_text(json.dumps(declared), encoding="utf-8")
        dest = build_record(runs, None, declared, signing_key=private, out_dir=tmp_path / "record")
        args = ["insurance", "verify-record", dest, "--key", public, "--source-key", runs[0] / "signer.pub.pem",
                "--declaration", declaration, "--source", runs[0], "--source", runs[1]]
        return [str(a) for a in args]
    return arguments


def _log(tmp_path: Path, runs: list[Path], key) -> tuple[str, str]:
    """A log with every receipt and a checkpoint signed with `key`: the proof file and the root."""
    leaves = [(run / "receipt.dsse.json").read_bytes() for run in runs]
    proofs = [proof(n, leaves) for n in range(len(leaves))]
    root = proofs[0]["rootHash"]
    checkpoint = sign_log_checkpoint(len(leaves), root, key)
    by_receipt = {hashlib.sha256(leaf).hexdigest(): {**p, "signedCheckpoint": checkpoint}
                  for leaf, p in zip(leaves, proofs, strict=True)}
    path = tmp_path / "proof.json"
    path.write_text(json.dumps({"byReceiptSha256": by_receipt}), encoding="utf-8")
    return str(path), root


def _copy(key: Path, tmp_path: Path) -> Path:
    """Another file with the same key, with other line endings."""
    copy = tmp_path / "log.pub.pem"
    copy.write_bytes(key.read_bytes().replace(b"\n", b"\r\n"))
    return copy


def _run(capsys, args: list[str]) -> tuple[int, str, str]:
    capsys.readouterr()
    code = cli_main(args)
    return code, *capsys.readouterr()


@pytest.mark.parametrize("name", COMMANDS)
@pytest.mark.parametrize("signed_policy", [False, True])
def test_a_listed_log_operator_is_accepted(command, runs, tmp_path, capsys, name, signed_policy):
    key, _, public = new_key(tmp_path / "keys", "log")
    proofs, _ = _log(tmp_path, runs, key)
    signer, _, signer_public = new_key(tmp_path / "keys", "policy")
    policy = policy_file(tmp_path / "policy.json", entry(public, "log-operator"), signer=signer if signed_policy else None)
    policy_flags = ["--trust-policy", str(policy), *(["--trust-policy-key", str(signer_public)] if signed_policy else [])]
    code, out, _ = _run(capsys, [*command(name), "--log-proof", proofs, "--log-key", str(public), *policy_flags])
    assert code == 0
    assert f"log key: {public_key_sha256(public)} (listed as log-operator in your trust policy)\n" in out
    assert out.count("log proof: logged") == (1 if name == "verify" else 2)
    assert POLICY_NOTE not in out
    assert RECORD_NOTE not in out


@pytest.mark.parametrize("name", COMMANDS)
@pytest.mark.parametrize(("role", "revoked", "reason"), [
    ("log-operator", True, "marked as revoked"), (None, False, "not listed"),
    ("release-signer", False, "its role is release-signer"), ("atr-witness", False, "its role is atr-witness"),
])
def test_any_other_log_key_is_refused_before_anything_is_checked(command, runs, tmp_path, capsys, name, role, revoked, reason):
    key, _, public = new_key(tmp_path / "keys", "log")
    proofs, root = _log(tmp_path, runs, key)
    policy = policy_file(tmp_path / "policy.json", *([entry(public, role, revoked=revoked)] if role else []))
    args = [*command(name), "--log-proof", proofs, "--log-key", str(public)]
    for extra in ([], ["--log-root", root]):  # a pinned root does not excuse the key
        code, out, err = _run(capsys, [*args, *extra, "--trust-policy", str(policy)])
        assert (code, out) == (2, "")
        assert "does not list the --log-key as a log-operator" in err
        assert reason in err
    code, out, _ = _run(capsys, args)
    assert code == 0, "without a policy the key is taken as given"
    assert "log proof: logged" in out
    assert "log key:" not in out


@pytest.mark.parametrize("name", COMMANDS)
def test_a_log_root_alone_works_with_a_policy(command, runs, tmp_path, capsys, name):
    key, _, _ = new_key(tmp_path / "keys", "log")
    proofs, root = _log(tmp_path, runs, key)
    policy = policy_file(tmp_path / "policy.json")
    code, out, _ = _run(capsys, [*command(name), "--log-proof", proofs, "--log-root", root, "--trust-policy", str(policy)])
    assert code == 0
    assert "log proof: logged" in out
    assert "log key:" not in out


def _with_policy(command: list[str], tmp_path: Path, proofs: str, log_key: Path, *listed: dict) -> list[str]:
    policy = policy_file(tmp_path / "policy.json", *listed)
    return [*command, "--log-proof", proofs, "--log-key", str(log_key), "--trust-policy", str(policy)]


@pytest.mark.parametrize("name", COMMANDS)
def test_the_key_of_the_receipts_is_refused_even_when_listed(command, runs, tmp_path, capsys, name):
    proofs, _ = _log(tmp_path, runs, load_or_create_key())
    signer = runs[0] / "signer.pub.pem"
    code, out, _ = _run(capsys, _with_policy(command(name), tmp_path, proofs, signer, entry(signer, "log-operator")))
    assert code == (1 if name == "verify" else 2)
    assert "untrusted-log-root (the log key is the key that signed the receipt)" in out
    assert "log proof: logged" not in out


def test_a_log_operator_may_also_sign_the_record(command, runs, tmp_path, capsys):
    """The proof covers the source receipts, which another key signed."""
    args = command("verify-record")
    private, public = tmp_path / "keys" / "record.key.pem", tmp_path / "keys" / "record.pub.pem"
    proofs, _ = _log(tmp_path, runs, serialization.load_pem_private_key(private.read_bytes(), None))
    copy = _copy(public, tmp_path)
    code, out, _ = _run(capsys, _with_policy(args, tmp_path, proofs, copy, entry(public, "log-operator")))
    assert code == 0
    assert out.count("log proof: logged") == 2
    assert RECORD_NOTE in out


def test_a_reference_key_that_checks_nothing_is_an_error(command, runs, tmp_path, capsys):
    """Without a reference run there is nothing for --reference-key to check, also with a trust policy and a log."""
    key, _, public = new_key(tmp_path / "keys", "log")
    proofs, _ = _log(tmp_path, runs, key)
    args = _with_policy(command("verify-record"), tmp_path, proofs, public, entry(public, "log-operator"))
    assert _run(capsys, args)[0] == 0
    for unused in (public, tmp_path / "missing.pem"):
        code, _, err = _run(capsys, [*args, "--reference-key", str(unused)])
        assert code == 2
        assert "--reference-key needs --reference-run" in err


@pytest.mark.parametrize("name", COMMANDS)
def test_a_log_operator_that_signed_the_policy_is_pointed_out(command, runs, tmp_path, capsys, name):
    key, _, public = new_key(tmp_path / "keys", "log")
    proofs, _ = _log(tmp_path, runs, key)
    policy = policy_file(tmp_path / "policy.json", entry(public, "log-operator"), signer=key)
    code, out, _ = _run(capsys, [*command(name), "--log-proof", proofs, "--log-key", str(_copy(public, tmp_path)), "--trust-policy", str(policy),
                                 "--trust-policy-key", str(public)])
    assert code == 0
    assert POLICY_NOTE in out
    assert RECORD_NOTE not in out


@pytest.mark.parametrize("name", COMMANDS)
def test_the_policy_and_not_the_place_of_the_file_decides(command, runs, tmp_path, capsys, name):
    args = command(name)
    key, _, inside = new_key(runs[0], "log")
    proofs, _ = _log(tmp_path, runs, key)
    code, out, _ = _run(capsys, _with_policy(args, tmp_path, proofs, inside, entry(inside, "log-operator")))
    assert code == 0
    assert "log proof: logged" in out
    code, out, err = _run(capsys, _with_policy(args, tmp_path, proofs, inside))
    assert (code, out) == (2, "")
    assert "it is not listed" in err


@pytest.mark.parametrize("name", COMMANDS)
def test_a_listed_key_must_still_have_signed_the_checkpoint(command, runs, tmp_path, capsys, name):
    _, _, public = new_key(tmp_path / "keys", "log")
    other, _, _ = new_key(tmp_path / "keys", "other")
    proofs, _ = _log(tmp_path, runs, other)
    code, out, _ = _run(capsys, _with_policy(command(name), tmp_path, proofs, public, entry(public, "log-operator")))
    assert code == (1 if name == "verify" else 2)
    assert "untrusted-log-root (the checkpoint is malformed or not signed with the log key)" in out
