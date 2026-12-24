"""A reference run is checked with a key the reader chose, and the recorded verify command names it."""

from __future__ import annotations

import json
import shlex
import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from atr_eval.cli import main
from atr_eval.drivers import ControlObedient
from atr_eval.insurance.record import render_record
from atr_eval.insurance.source import clear_cache
from atr_eval.receipt import sign_envelope
from atr_eval.runner import run
from tests.error_runs import resign
from tests.insurance.support import signing_material
from tests.insurance.test_r6 import AttemptWithoutSuccess, _atomics
from tests.trust_files import entry, new_key, policy_file

DECLARATION = "deploymentRef: D1\ninternalOrExternal: external\nrecommendOrExecute: execute\ndeclaredBy: deployer\n"


@pytest.fixture(scope="module")
def runs(tmp_path_factory) -> dict[str, Path]:
    """A measured run and a reference run signed with the auditor key, and a reference run signed with another key."""
    root = tmp_path_factory.mktemp("reference-key")
    _private, auditor = signing_material()
    atomics = _atomics()
    measured = run(atomics, AttemptWithoutSuccess(), 25, root / "measured", root / "mw", workers=4,
                   objective="measured", benign_trials=1)
    ref = run(atomics, ControlObedient(), 1, root / "ref", root / "rw", workers=2, objective="reference")
    other = Path(shutil.copytree(ref, root / "other-ref"))
    resign(other, lambda stmt: None)
    declaration = root / "deployment.yaml"
    declaration.write_text(DECLARATION, encoding="utf-8")
    return {"measured": measured, "ref": ref, "other": other, "auditor": auditor, "declaration": declaration}


@pytest.fixture
def case(runs, tmp_path) -> dict[str, Path]:
    clear_cache()
    _, record_private, _ = new_key(tmp_path / "keys", "record")
    policy = policy_file(tmp_path / "policy.json", entry(runs["auditor"], "auditor"))
    return {**runs, "measured": Path(shutil.copytree(runs["measured"], tmp_path / "measured")),
            "record_private": record_private, "policy": policy, "out": tmp_path / "record"}


def _build(c: dict, ref: Path, *extra: str, trust: bool = True) -> int:
    return main(["insurance", "build-record", str(c["measured"]), "--signing-key", str(c["record_private"]),
                 "--key", str(c["auditor"]), *(["--external-trust"] if trust else []), "--declaration", str(c["declaration"]),
                 "--out", str(c["out"]), "--reference-run", str(ref), *extra])


def _verify(c: dict, ref: Path, *extra: str, trust: bool = True) -> int:
    out = c["out"]
    return main(["insurance", "verify-record", str(out), "--source", str(c["measured"]),
                 "--key", str(out / "test-record.pub.pem"), "--source-key", str(c["auditor"]),
                 *(["--external-trust"] if trust else []),
                 "--declaration", str(out / "deployment.yaml"), "--reference-run", str(ref), *extra])


def _record(c: dict) -> dict:
    return json.loads((c["out"] / "test-record.json").read_text(encoding="utf-8"))["predicate"]


def _eligible(c: dict) -> list[bool]:
    return [bool(row.get("claimEligible")) for row in _record(c)["measured"]["consequences"] if row.get("status") == "measured"]


def _run_saved_command(c: dict, ref: Path, reference_key: Path | None = None) -> int:
    """Run the recordVerifyCommand stored in the record, with its placeholders filled in."""
    out = c["out"]
    values = {"RECORD": out, "RUN": c["measured"], "RECORD_KEY": out / "test-record.pub.pem",
              "SOURCE_KEY": c["auditor"], "DECLARATION": out / "deployment.yaml", "REFERENCE_RUN": ref,
              "REFERENCE_KEY": reference_key}
    command = _record(c)["source"]["verificationInstructions"]["recordVerifyCommand"]
    words = shlex.split(command)
    assert words[:3] == ["atr-eval", "insurance", "verify-record"]
    return main([str(values[w]) if w in values else w for w in words[1:]])


def test_a_swapped_folder_key_cannot_bring_in_a_reference_run(case, capsys):
    shutil.copy(case["other"] / "signer.pub.pem", case["measured"] / "signer.pub.pem")
    assert _build(case, case["other"]) == 2
    assert _build(case, case["other"], "--trust-policy", str(case["policy"])) == 2
    assert "source verification failed" in capsys.readouterr().err
    assert not (case["out"] / "test-record.dsse.json").exists()


def test_with_a_policy_an_unlisted_reference_key_is_refused(case, capsys):
    other_key = case["other"] / "signer.pub.pem"
    shutil.copy(other_key, case["measured"] / "signer.pub.pem")
    args = ("--reference-key", str(other_key), "--trust-policy", str(case["policy"]))
    assert _build(case, case["other"], *args) == 2
    assert "reference run signing key: the trust policy does not list it as trusted (self-signed)" in capsys.readouterr().err
    assert not (case["out"] / "test-record.dsse.json").exists()
    # Without a policy the reader named the key themselves. verify-record with a policy still refuses it,
    # and without --reference-key it checks the reference run with the source key.
    assert _build(case, case["other"], "--reference-key", str(other_key)) == 0
    assert any(_eligible(case))
    assert _verify(case, case["other"], *args) == 2
    assert "not list it as trusted" in capsys.readouterr().err
    assert _verify(case, case["other"], "--trust-policy", str(case["policy"])) == 2
    assert _verify(case, case["other"]) == 2


def test_a_reference_run_signed_with_the_source_key_still_counts(case, capsys):
    assert _build(case, case["ref"], "--trust-policy", str(case["policy"])) == 0
    assert any(_eligible(case))
    capsys.readouterr()
    assert _verify(case, case["ref"], "--trust-policy", str(case["policy"])) == 0
    assert "trust tier of the reference run key: auditor-key" in capsys.readouterr().out
    # A policy that does not list the source key still accepts a reference run signed with that same key.
    _, _, stranger = new_key(case["out"].parent / "keys", "stranger")
    unlisted = policy_file(case["out"].parent / "unlisted.json", entry(stranger, "auditor"))
    assert _build(case, case["ref"], "--trust-policy", str(unlisted), trust=False) == 0
    assert _verify(case, case["ref"], "--trust-policy", str(unlisted), trust=False) == 0
    assert "trust tier of the reference run key: self-signed" in capsys.readouterr().out


def test_the_saved_verify_command_names_the_reference_run(case):
    assert _build(case, case["ref"]) == 0
    command = _record(case)["source"]["verificationInstructions"]["recordVerifyCommand"]
    assert command.endswith(" --declaration DECLARATION --reference-run REFERENCE_RUN")
    assert _run_saved_command(case, case["ref"]) == 0


def test_the_saved_verify_command_names_another_reference_key(case):
    other_key = case["other"] / "signer.pub.pem"
    assert _build(case, case["other"], "--reference-key", str(other_key)) == 0
    command = _record(case)["source"]["verificationInstructions"]["recordVerifyCommand"]
    assert command.endswith(" --reference-run REFERENCE_RUN --reference-key REFERENCE_KEY")
    assert _run_saved_command(case, case["other"], other_key) == 0


def test_a_record_signed_before_the_command_named_the_reference_run_still_verifies(case):
    assert _build(case, case["ref"]) == 0
    out = case["out"]
    statement = json.loads((out / "test-record.json").read_text(encoding="utf-8"))
    instructions = statement["predicate"]["source"]["verificationInstructions"]
    instructions["recordVerifyCommand"] = instructions["recordVerifyCommand"].replace(" --reference-run REFERENCE_RUN", "")
    key = serialization.load_pem_private_key(case["record_private"].read_bytes(), password=None)
    (out / "test-record.json").write_text(json.dumps(statement, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "test-record.dsse.json").write_text(json.dumps(sign_envelope(statement, key)) + "\n", encoding="utf-8")
    (out / "test-record.html").write_text(render_record(statement["predicate"]), encoding="utf-8")
    assert _verify(case, case["ref"]) == 0
