"""The recordVerifyCommand stored in a Test Record runs as written, also for a record with a reference run."""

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
    declaration = root / "deployment.yaml"
    declaration.write_text(DECLARATION, encoding="utf-8")
    return {"measured": measured, "ref": ref, "source_key": public, "declaration": declaration}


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


def _command(out: Path) -> str:
    stmt = json.loads((out / "test-record.json").read_text(encoding="utf-8"))
    return stmt["predicate"]["source"]["verificationInstructions"]["recordVerifyCommand"]


def _run(command: str, c: dict) -> int:
    """Run a recorded command with its placeholders filled in."""
    out = c["out"]
    values = {"RECORD": out, "RUN": c["measured"], "RECORD_KEY": out / "test-record.pub.pem",
              "SOURCE_KEY": c["source_key"], "DECLARATION": out / "deployment.yaml", "REFERENCE_RUN": c["ref"]}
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
