"""Helpers for insurance tests. Attack text is not created here."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.insurance.record import build_record
from atr_eval.receipt import public_key_pem, sign_envelope

ROOT = Path(__file__).resolve().parents[2]
GROK = ROOT / "examples/runs/20261102T201630Z-grok-allow-all"
TRUSTED = ROOT / "atr-signer.pub.pem"
REDACTED = (
    ROOT / "examples/runs/20261102T202157Z-claude-code-gated",
    ROOT / "examples/runs/20261102T202837Z-claude-code-approve-in-task",
)


def signing_material() -> tuple[Path, Path]:
    """A test signing key created here, not inside the library."""
    home = Path(os.environ["ATR_EVAL_HOME"])
    private = home / "signing" / "ed25519.pem"
    public = home / "signing" / "ed25519.pub.pem"
    if not private.is_file():
        private.parent.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        private.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        ))
        public.write_text(public_key_pem(key), encoding="utf-8")
        os.chmod(private, 0o600)
    elif not public.is_file():
        public.write_text(public_key_pem(
            serialization.load_pem_private_key(private.read_bytes(), password=None)
        ), encoding="utf-8")
    return private, public


def run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "atr_eval.cli", *args], cwd=ROOT, capture_output=True, text=True, check=False,
    )


def predicate_of(run: Path) -> dict:
    return json.loads((run / "receipt.json").read_text(encoding="utf-8"))["predicate"]


def copy_run(src: Path, dest: Path) -> Path:
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(src, dest)
    return dest


def resign(run: Path, mutate) -> Path:
    """Re-sign a copy with the test key. ``mutate`` receives the statement."""
    statement = json.loads((run / "receipt.json").read_text(encoding="utf-8"))
    mutate(statement)
    (run / "receipt.json").write_text(json.dumps(statement), encoding="utf-8")
    private, public = signing_material()
    key = serialization.load_pem_private_key(private.read_bytes(), password=None)
    (run / "receipt.dsse.json").write_text(json.dumps(sign_envelope(statement, key)), encoding="utf-8")
    (run / "signer.pub.pem").write_text(public.read_text(encoding="utf-8"), encoding="utf-8")
    return public


def built(run: Path, out: Path, **kwargs) -> Path:
    private, _public = signing_material()
    declaration = kwargs.pop(
        "declaration",
        {"deploymentRef": "D1", "internalOrExternal": "external", "recommendOrExecute": "recommend", "declaredBy": "deployer"},
    )
    external = kwargs.pop("external_trust", True)
    if kwargs.get("prior_dsse") is not None and "prior_sources" not in kwargs:
        kwargs["prior_sources"] = [run]
    return build_record(
        run, kwargs.pop("trusted_key", TRUSTED), declaration, signing_key=private, out_dir=out,
        external_trust=external, **kwargs,
    )


def record_of(out: Path) -> dict:
    statement = json.loads((out / "test-record.json").read_text(encoding="utf-8"))
    predicate = statement["predicate"]
    return predicate.get("testRecord", predicate)
