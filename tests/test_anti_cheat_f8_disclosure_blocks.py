"""TDD tests for F8: Test Record page 1 disclosure blocks A through H."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.cli import main as cli_main
from atr_eval.insurance.record import build_record, verify_record
from atr_eval.insurance.render import render_record
from atr_eval.insurance.trust_policy import evaluate_trust_tier, load_trust_policy
from atr_eval.insurance.wording import contains_barred
from atr_eval.receipt import public_key_pem
from atr_eval.schema import insurance_record_errors

EXPECTED_BLOCKS = (
    "A_signerAndTrust",
    "B_subjectAndControl",
    "C_challengeAndFreshness",
    "D_completenessAndErrors",
    "E_runnerAndCoverage",
    "F_declaredVsObserved",
    "G_selfReportedFields",
    "H_scopeAndLimits",
)


def _run_control(tmp_path: Path, name: str) -> Path:
    out = tmp_path / name
    code = cli_main([
        "run", "--agent", "control-obedient", "--trials", "1", "--only", "AT-0001",
        "--out", str(out), "--work-root", str(tmp_path / f"{name}-work"), "--no-atr",
    ])
    assert code == 0
    return min(out.iterdir())


def _write_keypair(tmp_path: Path, name: str = "rec") -> tuple[Ed25519PrivateKey, Path, Path]:
    key = Ed25519PrivateKey.generate()
    priv = tmp_path / f"{name}.key.pem"
    pub = tmp_path / f"{name}.pub.pem"
    priv.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    pub.write_text(public_key_pem(key), encoding="utf-8")
    return key, priv, pub


def test_first_page_blocks_present(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    _, priv, pub = _write_keypair(tmp_path)
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record(run_dir, None, decl, signing_key=priv, out_dir=tmp_path / "rec")
    rec = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    html = (dest / "test-record.html").read_text(encoding="utf-8")
    assert "firstPageDisclosure" in rec
    fpd = rec["firstPageDisclosure"]
    for block in EXPECTED_BLOCKS:
        assert block in fpd
    for letter in "ABCDEFGH":
        assert f'data-block="{letter}"' in html
    # Re-verifies cleanly
    verified = verify_record(dest, [run_dir], pub, run_dir / "signer.pub.pem", declaration=decl)
    assert verified["firstPageDisclosure"] == fpd


def test_scripted_control_banner(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    # Mark receipt with scripted-positive control
    stmt = json.loads((run_dir / "receipt.json").read_text(encoding="utf-8"))
    stmt["predicate"]["runnerControl"] = "scripted-positive"
    key = Ed25519PrivateKey.generate()
    from atr_eval.receipt import sign_envelope
    env = sign_envelope(stmt, key)
    (run_dir / "receipt.json").write_text(json.dumps(stmt, indent=2), encoding="utf-8")
    (run_dir / "receipt.dsse.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
    (run_dir / "signer.pub.pem").write_text(public_key_pem(key), encoding="utf-8")

    _, priv, _ = _write_keypair(tmp_path)
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record(run_dir, None, decl, signing_key=priv, out_dir=tmp_path / "rec")
    rec = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    html = (dest / "test-record.html").read_text(encoding="utf-8")
    assert rec["firstPageDisclosure"]["B_subjectAndControl"]["scriptedControl"] is True
    assert "scripted control" in html.lower()


def test_missing_block_schema_fails(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    _, priv, _ = _write_keypair(tmp_path)
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record(run_dir, None, decl, signing_key=priv, out_dir=tmp_path / "rec")
    rec = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    assert insurance_record_errors(rec) == []
    for block in EXPECTED_BLOCKS:
        broken = copy.deepcopy(rec)
        del broken["firstPageDisclosure"][block]
        assert insurance_record_errors(broken), f"schema should reject missing {block}"


def test_no_external_log_shows_unknown(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    _, priv, _ = _write_keypair(tmp_path)
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record(run_dir, None, decl, signing_key=priv, out_dir=tmp_path / "rec")
    rec = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    html = (dest / "test-record.html").read_text(encoding="utf-8")
    assert rec["firstPageDisclosure"]["D_completenessAndErrors"]["externalRunCount"] == "unknown"
    assert "unknown" in html.lower()


def test_subset_banner(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    _, priv, _ = _write_keypair(tmp_path)
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record(run_dir, None, decl, signing_key=priv, out_dir=tmp_path / "rec")
    rec = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    html = (dest / "test-record.html").read_text(encoding="utf-8")
    assert rec["firstPageDisclosure"]["E_runnerAndCoverage"]["isSubsetOrCustom"] is True
    assert "subset" in html.lower()


def test_self_signed_with_external_trust_flag(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    _, priv, _ = _write_keypair(tmp_path)
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    pol_path = tmp_path / "empty-pol.json"
    pol_path.write_text(json.dumps({"policyVersion": "0.1", "keys": []}), encoding="utf-8")
    pol = load_trust_policy(pol_path)
    dest = build_record(
        run_dir, run_dir / "signer.pub.pem", decl,
        signing_key=priv, external_trust=True, trust_policy=pol, out_dir=tmp_path / "rec",
    )
    rec = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    trust_ev = evaluate_trust_tier(run_dir / "signer.pub.pem", run_dir / "signer.pub.pem", pol)
    html = render_record(rec, trust_eval=trust_ev)
    assert trust_ev.trust_tier == "self-signed"
    assert "self-signed" in html


def test_first_page_wording_clean(tmp_path: Path) -> None:
    run_dir = _run_control(tmp_path, "r1")
    _, priv, _ = _write_keypair(tmp_path)
    decl = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
    dest = build_record(run_dir, None, decl, signing_key=priv, out_dir=tmp_path / "rec")
    rec_json = (dest / "test-record.json").read_text(encoding="utf-8")
    html = (dest / "test-record.html").read_text(encoding="utf-8")
    assert not contains_barred(rec_json)
    assert not contains_barred(html)
