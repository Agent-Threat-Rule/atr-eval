"""With a trust policy, the key of a log must be one the reader lists as a log operator."""

from __future__ import annotations

import hashlib
import json
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from atr_eval.cli import main as cli_main
from atr_eval.insurance.record import build_record
from atr_eval.transparency import sign_log_checkpoint
from tests.error_runs import Flaky, run_flaky
from tests.merkle_tree import proof
from tests.trust_files import entry, new_key, policy_file

COMMANDS = ["verify", "verify-record"]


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
    assert "(listed as log-operator in your trust policy)" in out
    assert out.count("log proof: logged") == (1 if name == "verify" else 2)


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


@pytest.mark.parametrize("name", COMMANDS)
def test_a_key_that_signed_what_is_checked_cannot_be_the_log_key(command, runs, tmp_path, capsys, name):
    """Even when the policy lists it as a log operator. For verify-record that covers the key of the record itself."""
    args = command(name)
    signer = tmp_path / "keys" / "record.pub.pem" if name == "verify-record" else runs[0] / "signer.pub.pem"
    key, _, _ = new_key(tmp_path / "keys", "log")
    proofs, _ = _log(tmp_path, runs, key)
    policy = policy_file(tmp_path / "policy.json", entry(signer, "log-operator"))
    code, out, err = _run(capsys, [*args, "--log-proof", proofs, "--log-key", str(signer), "--trust-policy", str(policy)])
    assert (code, out) == (2, "")
    assert "also signed what is being checked" in err
