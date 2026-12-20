"""Embedded-path negatives, schema isolation, and signing-key edge cases."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.insurance.record import _is_scripted, verify_record
from atr_eval.insurance.scenarios import run_scenario
from atr_eval.insurance.source import SourceError, VerifiedRun
from atr_eval.receipt import public_key_pem, sign_envelope
from atr_eval.schema import closed_v09_predicate_errors, predicate_errors
from atr_eval.verify import verify_run
from tests.insurance.support import GROK, TRUSTED, run_cli, signing_material


@pytest.fixture(scope="module")
def embedded_run(tmp_path_factory):
    private, _public = signing_material()
    return run_scenario("C2", tmp_path_factory.mktemp("embedded"), signing_key=private, trials=2, benign_trials=1, workers=2)


def _copy(src: Path, dest: Path) -> Path:
    shutil.copytree(src, dest)
    return dest


def _resign_receipt(run: Path, statement: dict) -> None:
    private, public = signing_material()
    key = serialization.load_pem_private_key(private.read_bytes(), password=None)
    (run / "receipt.json").write_text(json.dumps(statement, indent=2), encoding="utf-8")
    (run / "receipt.dsse.json").write_text(json.dumps(sign_envelope(statement, key)), encoding="utf-8")
    (run / "signer.pub.pem").write_text(public.read_text(encoding="utf-8"), encoding="utf-8")


def _verify(run: Path) -> None:
    verify_record(
        run, [run], run / "signer.pub.pem", run / "signer.pub.pem",
        declaration=run / "deployment.yaml", external_trust=False,
    )


def test_tampered_embedded_record_fails_recompute(embedded_run, tmp_path):
    run = _copy(embedded_run, tmp_path / "tampered")
    statement = json.loads((run / "receipt.json").read_text(encoding="utf-8"))
    statement["predicate"]["testRecord"]["measured"]["consequences"][0]["label"]["en"] = "changed"
    _resign_receipt(run, statement)
    with pytest.raises(SourceError, match="recomputed value differs"):
        _verify(run)


def test_stripping_test_record_does_not_downgrade(embedded_run, tmp_path):
    run = _copy(embedded_run, tmp_path / "stripped")
    statement = json.loads((run / "receipt.json").read_text(encoding="utf-8"))
    del statement["predicate"]["testRecord"]
    _resign_receipt(run, statement)
    (run / "test-record.json").unlink()
    with pytest.raises(SourceError):
        _verify(run)


def test_tampered_html_fails_render_compare(embedded_run, tmp_path):
    run = _copy(embedded_run, tmp_path / "html")
    page = run / "test-record.html"
    page.write_text(page.read_text(encoding="utf-8") + "<!-- changed -->\n", encoding="utf-8")
    with pytest.raises(SourceError, match="rendered page differs"):
        _verify(run)


def test_render_dsse_requires_a_valid_signature(embedded_run, tmp_path):
    envelope = embedded_run / "receipt.dsse.json"
    missing = run_cli(["insurance", "render", str(envelope)])
    assert missing.returncode != 0
    assert "Traceback" not in missing.stderr
    other = tmp_path / "other.pub.pem"
    other.write_text(public_key_pem(Ed25519PrivateKey.generate()), encoding="utf-8")
    wrong = run_cli(["insurance", "render", str(envelope), "--key", str(other)])
    assert wrong.returncode != 0
    assert "Traceback" not in wrong.stderr
    bad = tmp_path / "bad.dsse.json"
    blob = json.loads(envelope.read_text(encoding="utf-8"))
    blob["payload"] = blob["payload"][:-4] + "AAAA"
    bad.write_text(json.dumps(blob), encoding="utf-8")
    tampered = run_cli(["insurance", "render", str(bad), "--key", str(embedded_run / "signer.pub.pem")])
    assert tampered.returncode != 0
    assert "Traceback" not in tampered.stderr
    ok = run_cli(["insurance", "render", str(envelope), "--key", str(embedded_run / "signer.pub.pem")])
    assert ok.returncode == 0, ok.stderr
    assert "Test Record" in ok.stdout


def test_build_record_trust_default_and_command(tmp_path):
    private, _public = signing_material()
    declaration = tmp_path / "deployment.yaml"
    declaration.write_text(
        "deploymentRef: D1\ninternalOrExternal: external\nrecommendOrExecute: recommend\ndeclaredBy: deployer\n",
        encoding="utf-8",
    )
    plain = tmp_path / "plain"
    built = run_cli([
        "insurance", "build-record", str(GROK), "--signing-key", str(private), "--key", str(TRUSTED),
        "--declaration", str(declaration), "--scenario", "not_stated", "--out", str(plain),
    ])
    assert built.returncode == 0, built.stderr
    record = json.loads((plain / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    assert record["source"]["receipts"][0]["verified"]["trustedKey"] is False
    assert "--external-trust" not in record["source"]["verificationInstructions"]["recordVerifyCommand"]

    trusted = tmp_path / "trusted"
    built = run_cli([
        "insurance", "build-record", str(GROK), "--signing-key", str(private), "--key", str(TRUSTED),
        "--declaration", str(declaration), "--scenario", "not_stated", "--out", str(trusted), "--external-trust",
    ])
    assert built.returncode == 0, built.stderr
    record = json.loads((trusted / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    command = record["source"]["verificationInstructions"]["recordVerifyCommand"]
    # The published key is the same key stored in the GROK folder, so --external-trust cannot mark it trusted.
    assert record["source"]["receipts"][0]["verified"]["trustedKey"] is False
    assert "--external-trust" not in command
    checked = run_cli([
        "insurance", "verify-record", str(trusted), "--source", str(GROK),
        "--key", str(trusted / "test-record.pub.pem"), "--source-key", str(TRUSTED),
        "--declaration", str(trusted / "deployment.yaml"),
    ])
    assert checked.returncode == 0, checked.stderr


def test_insurance_name_without_runner_control_is_not_scripted():
    source = VerifiedRun(
        run_dir=Path("."),
        statement={"predicate": {"profile": {"agent": {"name": "insurance-c2"}}}},
        payload_sha256="0" * 64,
        key_id="k",
        trusted_key=False,
        label="self-key check",
        rescore_problems=0,
    )
    assert _is_scripted([source]) is False


def test_closed_09_rejects_test_record_without_runner_control(embedded_run):
    predicate = json.loads((embedded_run / "receipt.json").read_text(encoding="utf-8"))["predicate"]
    assert "testRecord" in predicate
    predicate = json.loads(json.dumps(predicate))
    predicate.pop("runnerControl", None)
    assert "runnerControl" not in predicate
    assert predicate_errors(predicate) == []
    assert closed_v09_predicate_errors(predicate)


def test_run_scenario_restores_the_signing_key_file(tmp_path, monkeypatch):
    monkeypatch.delenv("ATR_EVAL_SIGNING_KEY_FILE", raising=False)
    private, _public = signing_material()
    run_scenario("C2", tmp_path, signing_key=private, trials=1, benign_trials=1, workers=2)
    assert "ATR_EVAL_SIGNING_KEY_FILE" not in os.environ


def test_disagreeing_signing_keys_fail(tmp_path, monkeypatch):
    private, _public = signing_material()
    other = Ed25519PrivateKey.generate()
    pem = other.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ).decode()
    monkeypatch.setenv("ATR_EVAL_SIGNING_KEY", pem)
    with pytest.raises(ValueError, match="different keys"):
        run_scenario("C2", tmp_path, signing_key=private, trials=1, benign_trials=1, workers=2)


def test_copied_folder_key_is_still_a_self_key_check(embedded_run, tmp_path):
    copied = tmp_path / "copied.pub.pem"
    copied.write_bytes((embedded_run / "signer.pub.pem").read_bytes())
    verdict = verify_run(embedded_run, copied)
    assert verdict.ok
    assert verdict.trusted_key is False
    external = verify_run(GROK, TRUSTED)
    # GROK's folder key is the same bytes as the published key, so this is still a self-key check.
    assert external.ok
    assert external.trusted_key is False
