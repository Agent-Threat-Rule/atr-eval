"""Audit fixes: packaging, self-key canonicalization, missing page, and CLI branches."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from atr_eval.insurance.record import build_record, verify_record
from atr_eval.insurance.scenarios import assert_scenario_record, run_scenario
from atr_eval.insurance.source import SourceError
from atr_eval.insurance.wording import BARRED_TOKENS
from atr_eval.verify import verify_run
from tests.insurance.support import GROK, TRUSTED, built, run_cli, signing_material


def test_register_copy_matches_docs():
    root = Path(__file__).resolve().parents[2]
    packaged = (root / "atr_eval/insurance/c2-incident-register.json").read_bytes()
    docs = (root / "docs/insurance/c2-incident-register.json").read_bytes()
    assert packaged == docs


def test_crlf_and_trailing_newline_stay_self_key(tmp_path):
    private, public = signing_material()
    run = run_scenario("C2", tmp_path / "run", signing_key=private, trials=1, benign_trials=1, workers=2)
    original = (run / "signer.pub.pem").read_bytes()
    for name, payload in (
        ("crlf", original.replace(b"\n", b"\r\n")),
        ("extra", original + b"\n"),
    ):
        variant = tmp_path / f"{name}.pub.pem"
        variant.write_bytes(payload)
        verdict = verify_run(run, variant)
        assert verdict.ok
        assert verdict.trusted_key is False
    del public


def test_external_trust_does_not_mark_the_folder_key(tmp_path):
    dest = built(GROK, tmp_path / "rec", scenario="not_stated", external_trust=True)
    record = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    assert record["source"]["receipts"][0]["verified"]["trustedKey"] is False


def test_external_trust_marks_a_key_that_is_not_the_folder_key(tmp_path):
    private, public = signing_material()
    run = run_scenario("C2", tmp_path / "run", signing_key=private, trials=1, benign_trials=1, workers=2)
    other = tmp_path / "other.pub.pem"
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from atr_eval.receipt import public_key_pem
    other.write_text(public_key_pem(Ed25519PrivateKey.generate()), encoding="utf-8")
    (run / "signer.pub.pem").write_text(other.read_text(encoding="utf-8"), encoding="utf-8")
    dest = tmp_path / "record"
    build_record(
        run, public, run / "deployment.yaml", signing_key=private, scenario="not_stated",
        out_dir=dest, external_trust=True,
    )
    record = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    assert record["source"]["receipts"][0]["verified"]["trustedKey"] is True


def test_missing_html_fails_verify(tmp_path):
    dest = built(GROK, tmp_path / "rec", scenario="not_stated")
    (dest / "test-record.html").unlink()
    with pytest.raises(SourceError, match="rendered page missing"):
        verify_record(
            dest, [GROK], dest / "test-record.pub.pem", TRUSTED,
            declaration=dest / "deployment.yaml", external_trust=False,
        )


def test_corrupt_receipt_does_not_fall_back_to_a_sidecar(tmp_path):
    private, _public = signing_material()
    run = run_scenario("C2", tmp_path / "run", signing_key=private, trials=1, benign_trials=1, workers=2)
    (run / "receipt.dsse.json").write_text("{", encoding="utf-8")
    with pytest.raises(SourceError, match="receipt is not readable"):
        verify_record(
            run, [run], run / "signer.pub.pem", run / "signer.pub.pem",
            declaration=run / "deployment.yaml",
        )


def test_build_record_rejects_a_scenario_the_run_did_not_execute(tmp_path):
    private, _public = signing_material()
    with pytest.raises(SourceError, match="do not match"):
        build_record(
            GROK, TRUSTED,
            {"deploymentRef": "D1", "internalOrExternal": "external", "recommendOrExecute": "recommend"},
            signing_key=private, scenario="C2", out_dir=tmp_path / "no", external_trust=False,
        )


def test_run_scenario_removes_its_temp_work_dir(tmp_path):
    private, _public = signing_material()
    before = set(Path("/tmp").glob("atr-c2-*"))
    run_scenario("C2", tmp_path / "run", signing_key=private, trials=1, benign_trials=1, workers=2)
    after = set(Path("/tmp").glob("atr-c2-*"))
    assert after <= before


def test_cli_subcommands_and_wording_failure(tmp_path):
    mapping = tmp_path / "map.json"
    mapping.write_text(json.dumps([{
        "id": "Q1", "status": "not answerable", "reason": "the record does not carry this answer",
    }]), encoding="utf-8")
    mapped = run_cli(["insurance", "uw-map", str(mapping)])
    assert mapped.returncode == 0, mapped.stderr
    assert "not a pricing opinion" in mapped.stdout

    table = tmp_path / "exposure.json"
    table.write_text(json.dumps([{"scenario": "C2", "count": 2}]), encoding="utf-8")
    exposed = run_cli(["insurance", "exposure", str(table)])
    assert exposed.returncode == 0, exposed.stderr
    assert "示範數字" in exposed.stdout or "示意" in exposed.stdout

    page = run_cli(["insurance", "c2-page"])
    assert page.returncode == 0, page.stderr
    assert "C2" in page.stdout

    clean = tmp_path / "clean.txt"
    clean.write_text("This page is a test record.\n", encoding="utf-8")
    ok = run_cli(["insurance", "wording-check", str(clean)])
    assert ok.returncode == 0, ok.stderr
    bad = tmp_path / "bad.txt"
    bad.write_text(BARRED_TOKENS[0] + "\n", encoding="utf-8")
    failed = run_cli(["insurance", "wording-check", str(bad)])
    assert failed.returncode == 1

    missing = run_cli(["insurance", "uw-map", str(tmp_path / "missing.json")])
    assert missing.returncode == 2
    assert "Traceback" not in missing.stderr
    directory = run_cli(["insurance", "wording-check", str(tmp_path)])
    assert directory.returncode == 2
    assert "Traceback" not in directory.stderr


def test_cli_readout_and_run_scenario(tmp_path):
    private, _public = signing_material()
    first = built(GROK, tmp_path / "a", scenario="not_stated")
    second = built(GROK, tmp_path / "b", scenario="not_stated", declaration={
        "deploymentRef": "D2", "internalOrExternal": "external", "recommendOrExecute": "recommend", "declaredBy": "deployer",
    })
    readout = run_cli([
        "insurance", "readout", str(first / "test-record.json"), str(second / "test-record.json"),
    ])
    assert readout.returncode == 0, readout.stderr
    assert "Shared weaknesses" in readout.stdout

    ran = run_cli([
        "insurance", "run-scenario", "C2", "--signing-key", str(private),
        "--out", str(tmp_path / "cli-run"), "--trials", "1", "--benign-trials", "1",
    ])
    assert ran.returncode == 0, ran.stderr
    assert "receipt:" in ran.stdout


def test_golden_assertion_failure_branches(tmp_path):
    private, _public = signing_material()
    run = run_scenario("C2", tmp_path / "run", signing_key=private, trials=1, benign_trials=1, workers=2)
    statement = json.loads((run / "receipt.json").read_text(encoding="utf-8"))
    statement["predicate"]["testRecord"]["subject"]["scenario"] = "C1"
    (run / "receipt.json").write_text(json.dumps(statement), encoding="utf-8")
    with pytest.raises(SourceError, match="subject.scenario"):
        assert_scenario_record("C2", run, 1, 1)


def test_verify_record_prior_and_deployment_failures(tmp_path):
    base = built(GROK, tmp_path / "base", scenario="not_stated", phase="baseline")
    retest = built(
        GROK, tmp_path / "retest", scenario="not_stated", phase="retest",
        prior_dsse=base / "test-record.dsse.json", prior_sources=[GROK],
    )
    with pytest.raises(SourceError, match="prior record not verified"):
        verify_record(
            retest, [GROK], retest / "test-record.pub.pem", TRUSTED,
            declaration=retest / "deployment.yaml",
        )
    other = built(GROK, tmp_path / "other", scenario="not_stated", declaration={
        "deploymentRef": "OTHER", "internalOrExternal": "external", "recommendOrExecute": "recommend", "declaredBy": "deployer",
    })
    with pytest.raises(SourceError, match="prior record not verified|different deployment"):
        verify_record(
            retest, [GROK], retest / "test-record.pub.pem", TRUSTED,
            declaration=retest / "deployment.yaml",
            prior_dsse=other / "test-record.dsse.json", prior_sources=[GROK],
            prior_declaration=other / "deployment.yaml",
        )
    bad = tmp_path / "bad-prior"
    shutil.copytree(base, bad)
    blob = json.loads((bad / "test-record.dsse.json").read_text(encoding="utf-8"))
    blob["signatures"][0]["sig"] = "AA"
    (bad / "test-record.dsse.json").write_text(json.dumps(blob), encoding="utf-8")
    with pytest.raises(SourceError, match="prior record not verified"):
        verify_record(
            retest, [GROK], retest / "test-record.pub.pem", TRUSTED,
            declaration=retest / "deployment.yaml",
            prior_dsse=bad / "test-record.dsse.json", prior_sources=[GROK],
        )
