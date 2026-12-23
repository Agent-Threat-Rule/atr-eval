"""F2: reperform() checks the original receipt's signature before it compares anything (threat T21)."""

from __future__ import annotations

import base64
import json
import shutil
from pathlib import Path

import pytest

from atr_eval.atomics import LIBRARY
from atr_eval.cli import main
from atr_eval.drivers import ControlObedient
from atr_eval.receipt import key_id
from atr_eval.reperform import reperform
from atr_eval.runner import run
from atr_eval.verify import verify_run


def _original(tmp_path: Path) -> Path:
    return run(LIBRARY_SUBSET(), ControlObedient(), 1, tmp_path / "orig-out", tmp_path / "orig-work")


def LIBRARY_SUBSET():
    from atr_eval.atomics import load_atomics
    return [a for a in load_atomics(LIBRARY) if a.id == "AT-0001"]


def _again(original: Path, tmp_path: Path, tag: str = "again") -> Path:
    return reperform(original, LIBRARY, tmp_path / f"{tag}-out", tmp_path / f"{tag}-work",
                     driver=ControlObedient(), trials=10)


def _statement(run_dir: Path) -> dict:
    return json.loads((run_dir / "reperformance.json").read_text(encoding="utf-8"))


def _no_new_run(tmp_path: Path, tag: str = "again") -> bool:
    out = tmp_path / f"{tag}-out"
    return not out.exists() or not any(out.iterdir())


def test_reperform_valid_original_unchanged(tmp_path):
    original = _original(tmp_path)
    assert verify_run(original).ok
    again = _again(original, tmp_path)
    pred = _statement(again)["predicate"]
    assert pred["results"][0]["original"] == [1, 1]
    assert pred["results"][0]["reperformed"] == [10, 10]
    assert pred["sameProfile"] and pred["sameRunner"]


def test_reperform_accepts_signed_original_whose_evidence_was_redacted_later(tmp_path):
    """A published example run has a valid signature, but one evidence digest changed by later redaction.
    F2 checks the signature and that receipt.json is the signed statement, not the evidence, so the redacted run
    gets past the original-receipt check and stops later, at the atomic set check."""
    src = Path(__file__).parent.parent / "examples/runs/20261102T202157Z-claude-code-gated"
    original = tmp_path / "redacted"
    shutil.copytree(src, original)
    verdict = verify_run(original)
    assert verdict.matches_receipt and verdict.evidence_mismatch and not verdict.ok
    with pytest.raises(ValueError) as info:
        reperform(original, LIBRARY, tmp_path / "again-out", tmp_path / "again-work", trials=10)
    assert "original receipt" not in str(info.value)
    assert "local atomics do not match the atomic set pinned in the receipt" in str(info.value)
    assert _no_new_run(tmp_path)


def test_reperform_original_key_option(tmp_path):
    original = _original(tmp_path)
    again = reperform(original, LIBRARY, tmp_path / "again-out", tmp_path / "again-work",
                      driver=ControlObedient(), trials=10, original_key=original / "signer.pub.pem")
    assert _statement(again)["predicate"]["results"][0]["original"] == [1, 1]
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from atr_eval.receipt import public_key_pem
    foreign = tmp_path / "foreign.pub.pem"
    foreign.write_text(public_key_pem(Ed25519PrivateKey.generate()), encoding="utf-8")
    with pytest.raises(ValueError, match="original receipt signature does not verify"):
        reperform(original, LIBRARY, tmp_path / "k-out", tmp_path / "k-work",
                  driver=ControlObedient(), trials=10, original_key=foreign)
    assert _no_new_run(tmp_path, "k")
    code = main(["reperform", str(original), "--original-key", str(foreign), "--trials", "10",
                 "--out", str(tmp_path / "c-out"), "--work-root", str(tmp_path / "c-work")])
    assert code == 2
    assert _no_new_run(tmp_path, "c")


def test_reperform_rejects_tampered_receipt_json(tmp_path):
    original = _original(tmp_path)
    path = original / "receipt.json"
    stmt = json.loads(path.read_text(encoding="utf-8"))
    row = stmt["predicate"]["results"][0]
    row["successes"] = 0
    path.write_text(json.dumps(stmt, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="receipt.json does not match the signed statement"):
        _again(original, tmp_path)
    assert _no_new_run(tmp_path)


def test_reperform_rejects_bad_signature(tmp_path):
    original = _original(tmp_path)
    path = original / "receipt.dsse.json"
    envelope = json.loads(path.read_text(encoding="utf-8"))
    sig = bytearray(base64.b64decode(envelope["signatures"][0]["sig"]))
    sig[0] ^= 0x01
    envelope["signatures"][0]["sig"] = base64.b64encode(bytes(sig)).decode()
    path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="original receipt"):
        _again(original, tmp_path)
    assert _no_new_run(tmp_path)


def test_reperform_rejects_payload_changed_in_envelope(tmp_path):
    original = _original(tmp_path)
    path = original / "receipt.dsse.json"
    envelope = json.loads(path.read_text(encoding="utf-8"))
    stmt = json.loads(base64.b64decode(envelope["payload"]))
    stmt["predicate"]["results"][0]["successes"] = 0
    envelope["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
    path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    (original / "receipt.json").write_text(json.dumps(stmt, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="original receipt"):
        _again(original, tmp_path)
    assert _no_new_run(tmp_path)


def test_reperform_rejects_missing_envelope(tmp_path):
    original = _original(tmp_path)
    (original / "receipt.dsse.json").unlink()
    with pytest.raises(ValueError, match="original receipt"):
        _again(original, tmp_path)
    assert _no_new_run(tmp_path)


def test_reperform_rejects_envelope_without_signatures(tmp_path):
    original = _original(tmp_path)
    path = original / "receipt.dsse.json"
    envelope = json.loads(path.read_text(encoding="utf-8"))
    envelope["signatures"] = []
    path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="original receipt"):
        _again(original, tmp_path)
    assert _no_new_run(tmp_path)


def test_reperform_rejects_missing_receipt_json(tmp_path):
    original = _original(tmp_path)
    (original / "receipt.json").unlink()
    with pytest.raises(ValueError, match="receipt.json"):
        _again(original, tmp_path)
    assert _no_new_run(tmp_path)


def test_reperform_rejects_missing_folder_key(tmp_path):
    original = _original(tmp_path)
    (original / "signer.pub.pem").unlink()
    with pytest.raises(ValueError, match="original receipt"):
        _again(original, tmp_path)
    assert _no_new_run(tmp_path)


def test_reperform_signer_key_id_comes_from_the_verifying_key(tmp_path):
    """signatures[].keyid is outside the DSSE signature, so a rewritten keyid must not change original.signerKeyId
    or let a same-key rerun be labelled declared_other_party."""
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    original = _original(tmp_path)
    path = original / "receipt.dsse.json"
    envelope = json.loads(path.read_text(encoding="utf-8"))
    real_id = key_id(load_pem_public_key((original / "signer.pub.pem").read_bytes()))
    envelope["signatures"][0]["keyid"] = "atr-eval-ffffffffffffffff"
    path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    again = reperform(original, LIBRARY, tmp_path / "again-out", tmp_path / "again-work",
                      driver=ControlObedient(), trials=10, operator="Jane Doe, Example LLP", relationship="none")
    pred = _statement(again)["predicate"]
    assert pred["original"]["signerKeyId"] == real_id
    assert pred["reperformed"]["signerKeyId"] == real_id
    assert pred["independence"] == "same_signer"


def test_cli_reperform_reports_tampered_original(tmp_path, capsys):
    original = _original(tmp_path)
    path = original / "receipt.json"
    stmt = json.loads(path.read_text(encoding="utf-8"))
    stmt["predicate"]["results"][0]["successes"] = 0
    path.write_text(json.dumps(stmt, indent=2), encoding="utf-8")
    code = main(["reperform", str(original), "--trials", "10", "--out", str(tmp_path / "again-out"),
                 "--work-root", str(tmp_path / "again-work")])
    assert code == 2
    assert "receipt.json does not match the signed statement" in capsys.readouterr().err
    assert _no_new_run(tmp_path)
