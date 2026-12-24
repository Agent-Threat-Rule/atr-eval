"""The recordVerifyCommand stored in a Test Record runs as written, also for a record with a reference run."""

from __future__ import annotations

import json
import shlex
import shutil
from collections.abc import Callable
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
from tests.trust_files import new_key

DECLARATION = "deploymentRef: D1\ninternalOrExternal: external\nrecommendOrExecute: execute\ndeclaredBy: deployer\n"


@pytest.fixture(scope="module")
def runs(tmp_path_factory) -> dict[str, Path]:
    root = tmp_path_factory.mktemp("verify-command")
    _private, public = signing_material()
    atomics = _atomics()
    measured = run(atomics, AttemptWithoutSuccess(), 25, root / "measured", root / "mw", workers=4,
                   objective="measured", benign_trials=1)
    ref = run(atomics, ControlObedient(), 1, root / "ref", root / "rw", workers=2, objective="reference")
    other = Path(shutil.copytree(ref, root / "other-ref"))
    resign(other, lambda stmt: None)
    declaration = root / "deployment.yaml"
    declaration.write_text(DECLARATION, encoding="utf-8")
    return {"measured": measured, "ref": ref, "other": other, "source_key": public, "declaration": declaration}


@pytest.fixture
def record(runs, tmp_path) -> dict[str, Path]:
    """A Test Record built with a reference run."""
    clear_cache()
    _, private, _ = new_key(tmp_path / "keys", "record")
    out = tmp_path / "record"
    assert main(["insurance", "build-record", str(runs["measured"]), "--signing-key", str(private),
                 "--key", str(runs["source_key"]), "--declaration", str(runs["declaration"]), "--out", str(out),
                 "--reference-run", str(runs["ref"])]) == 0
    return {**runs, "out": out, "private": private}


@pytest.fixture
def other_key_record(record, tmp_path) -> dict[str, Path]:
    """A Test Record whose reference run was signed with a key other than the source key."""
    c = {**record, "ref": record["other"], "out": tmp_path / "other-record"}
    assert _build(c, "--reference-run", str(c["ref"]), "--reference-key", str(c["ref"] / "signer.pub.pem")) == 0
    return c


def _build(c: dict, *extra: str) -> int:
    return main(["insurance", "build-record", str(c["measured"]), "--signing-key", str(c["private"]),
                 "--key", str(c["source_key"]), "--declaration", str(c["declaration"]), "--out", str(c["out"]), *extra])


def _resign(c: dict, change: Callable[[dict], None]) -> None:
    """Change the predicate of a built record and sign it again with the same key."""
    out = c["out"]
    statement = json.loads((out / "test-record.json").read_text(encoding="utf-8"))
    change(statement["predicate"])
    key = serialization.load_pem_private_key(c["private"].read_bytes(), password=None)
    (out / "test-record.json").write_text(json.dumps(statement, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "test-record.dsse.json").write_text(json.dumps(sign_envelope(statement, key)) + "\n", encoding="utf-8")


def _command(out: Path) -> str:
    stmt = json.loads((out / "test-record.json").read_text(encoding="utf-8"))
    return stmt["predicate"]["source"]["verificationInstructions"]["recordVerifyCommand"]


def _run(command: str, c: dict) -> int:
    """Run a recorded command with its placeholders filled in."""
    out = c["out"]
    values = {"RECORD": out, "RUN": c["measured"], "RECORD_KEY": out / "test-record.pub.pem",
              "SOURCE_KEY": c["source_key"], "DECLARATION": out / "deployment.yaml", "REFERENCE_RUN": c["ref"],
              "REFERENCE_KEY": c["ref"] / "signer.pub.pem", "PRIOR": c.get("prior"), "PRIOR_RUN": c.get("prior_run")}
    words = shlex.split(command)
    assert words[:3] == ["atr-eval", "insurance", "verify-record"]
    return main([str(values[w]) if w in values else w for w in words[1:]])


def test_the_saved_command_names_the_reference_run_and_passes(record):
    command = _command(record["out"])
    assert command.endswith(" --declaration DECLARATION --reference-run REFERENCE_RUN")
    assert _run(command, record) == 0


def test_a_record_signed_before_the_command_named_the_reference_run_still_verifies(record):
    out = record["out"]
    statement = json.loads((out / "test-record.json").read_text(encoding="utf-8"))
    instructions = statement["predicate"]["source"]["verificationInstructions"]
    old = instructions["recordVerifyCommand"].replace(" --reference-run REFERENCE_RUN", "")
    instructions["recordVerifyCommand"] = old
    key = serialization.load_pem_private_key(record["private"].read_bytes(), password=None)
    (out / "test-record.json").write_text(json.dumps(statement, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "test-record.dsse.json").write_text(json.dumps(sign_envelope(statement, key)) + "\n", encoding="utf-8")
    (out / "test-record.html").write_text(render_record(statement["predicate"]), encoding="utf-8")
    assert _run(old + " --reference-run REFERENCE_RUN", record) == 0


def test_a_record_without_a_reference_run_keeps_its_command(runs, tmp_path):
    clear_cache()
    _, private, _ = new_key(tmp_path / "keys", "record")
    out = tmp_path / "plain"
    copy = Path(shutil.copytree(runs["measured"], tmp_path / "measured"))
    assert main(["insurance", "build-record", str(copy), "--signing-key", str(private), "--key", str(runs["source_key"]),
                 "--declaration", str(runs["declaration"]), "--out", str(out)]) == 0
    assert "--reference-run" not in _command(out)


def test_the_saved_command_names_a_reference_key_other_than_the_source_key(other_key_record, capsys):
    command = _command(other_key_record["out"])
    assert command.endswith(" --reference-run REFERENCE_RUN --reference-key REFERENCE_KEY")
    assert _run(command, other_key_record) == 0
    capsys.readouterr()
    assert _run(command.replace(" --reference-key REFERENCE_KEY", ""), other_key_record) == 2
    assert "source verification failed" in capsys.readouterr().err


def test_a_source_key_given_as_the_reference_key_is_not_named(record):
    clear_cache()
    assert _build(record, "--reference-run", str(record["ref"]), "--reference-key", str(record["source_key"])) == 0
    command = _command(record["out"])
    assert "--reference-key" not in command
    assert _run(command, record) == 0


def test_an_older_record_whose_reference_run_another_key_signed_still_verifies(other_key_record):
    command = _command(other_key_record["out"])
    old = command.replace(" --reference-run REFERENCE_RUN --reference-key REFERENCE_KEY", "")
    _resign(other_key_record, lambda p: p["source"]["verificationInstructions"].update(recordVerifyCommand=old))
    (other_key_record["out"] / "test-record.html").write_text(
        render_record(json.loads((other_key_record["out"] / "test-record.json").read_text(encoding="utf-8"))["predicate"]),
        encoding="utf-8")
    assert _run(command, other_key_record) == 0


def test_a_command_that_leaves_out_only_the_reference_key_is_refused(other_key_record, capsys):
    command = _command(other_key_record["out"])
    short = command.replace(" --reference-key REFERENCE_KEY", "")
    _resign(other_key_record, lambda p: p["source"]["verificationInstructions"].update(recordVerifyCommand=short))
    assert _run(command, other_key_record) == 2
    assert "recomputed value differs" in capsys.readouterr().err


def test_the_saved_command_of_a_retest_with_a_reference_run_passes(record, runs, tmp_path):
    base = {**record, "out": tmp_path / "base"}
    assert _build(base) == 0
    prior = base["out"] / "test-record.dsse.json"
    c = {**record, "out": tmp_path / "retest", "prior": prior, "prior_run": record["measured"]}
    assert _build(c, "--prior", str(prior), "--prior-source", str(record["measured"]), "--reference-run", str(record["ref"])) == 0
    command = _command(c["out"])
    assert command.endswith(" --reference-run REFERENCE_RUN --prior PRIOR --prior-source PRIOR_RUN")
    assert _run(command, c) == 0


@pytest.mark.parametrize("value", ["text", ["text"], 1, None, {"recordVerifyCommand": 1}])
def test_a_signed_record_with_malformed_instructions_is_refused_without_a_traceback(record, capsys, value):
    command = _command(record["out"])
    _resign(record, lambda p: p["source"].update(verificationInstructions=value))
    capsys.readouterr()
    assert _run(command, record) == 2
    assert "recomputed value differs" in capsys.readouterr().err


@pytest.mark.parametrize("field", ["source", "subject"])
@pytest.mark.parametrize("value", ["text", ["text"], None])
def test_a_prior_record_with_a_malformed_field_is_refused_without_a_traceback(record, capsys, tmp_path, field, value):
    base = {**record, "out": tmp_path / "base"}
    assert _build(base) == 0
    _resign(base, lambda p: p.update({field: value}))
    capsys.readouterr()
    c = {**record, "out": tmp_path / "retest"}
    assert _build(c, "--prior", str(base["out"] / "test-record.dsse.json"), "--prior-source", str(record["measured"])) == 2
    assert "prior record not verified" in capsys.readouterr().err


def test_a_signed_payload_that_is_not_an_object_is_refused_without_a_traceback(record, capsys, tmp_path):
    command = _command(record["out"])
    key = serialization.load_pem_private_key(record["private"].read_bytes(), password=None)
    envelope = record["out"] / "test-record.dsse.json"
    envelope.write_text(json.dumps(sign_envelope(["text"], key)) + "\n", encoding="utf-8")
    capsys.readouterr()
    assert _run(command, record) == 2
    assert "not a test-record statement" in capsys.readouterr().err
    c = {**record, "out": tmp_path / "retest"}
    assert _build(c, "--prior", str(envelope), "--prior-source", str(record["measured"])) == 2
    assert "prior record not verified" in capsys.readouterr().err


def test_a_prior_receipt_whose_embedded_record_is_not_an_object_is_refused_without_a_traceback(record, capsys, tmp_path):
    key = serialization.load_pem_private_key(record["private"].read_bytes(), password=None)
    envelope = record["out"] / "test-record.dsse.json"
    envelope.write_text(json.dumps(sign_envelope({"predicateType": "other", "predicate": {"testRecord": "text"}}, key)), encoding="utf-8")
    c = {**record, "out": tmp_path / "retest"}
    capsys.readouterr()
    assert _build(c, "--prior", str(envelope), "--prior-source", str(record["measured"])) == 2
    assert "prior record not verified" in capsys.readouterr().err


@pytest.mark.parametrize("value", [None, 1, ["text"], {}])
def test_an_envelope_whose_payload_type_is_not_text_is_refused_without_a_traceback(record, capsys, tmp_path, value):
    """The check comes before the signature, so anyone who can edit the file could cause this."""
    command = _command(record["out"])
    path = record["out"] / "test-record.dsse.json"
    path.write_text(json.dumps({**json.loads(path.read_text(encoding="utf-8")), "payloadType": value}), encoding="utf-8")
    capsys.readouterr()
    assert _run(command, record) == 2
    assert "payloadType is not text" in capsys.readouterr().err
    c = {**record, "out": tmp_path / "retest"}
    assert _build(c, "--prior", str(path), "--prior-source", str(record["measured"])) == 2
    assert "prior record not verified" in capsys.readouterr().err


@pytest.mark.parametrize("value", [None, 1, ["retest"], "retest-hidden"])
def test_a_signed_record_with_another_phase_is_refused(record, capsys, value):
    command = _command(record["out"])
    _resign(record, lambda p: p["subject"].update(phase=value))
    capsys.readouterr()
    assert _run(command, record) == 2
    assert "neither baseline nor retest" in capsys.readouterr().err
