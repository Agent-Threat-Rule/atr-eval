"""Profile digest, in-toto statement and DSSE signing for run receipts."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .paths import HOME, URI_BASE

PAYLOAD_TYPE = "application/vnd.in-toto+json"
PREDICATE_TYPE = f"{URI_BASE}/receipt/v0.11"
HISTORICAL_PREDICATE_TYPES = frozenset({
    f"{URI_BASE}/receipt/v0.9",
    f"{URI_BASE}/receipt/v0.10",
    PREDICATE_TYPE,
})


def binds_errors(stmt: dict) -> bool:
    """Whether this receipt signs a digest over its error trials (`errorEvidence`). Receipts before v0.11 do not."""
    return not str(stmt.get("predicateType")).endswith(("/receipt/v0.9", "/receipt/v0.10"))


def receipt_version(predicate_type: str) -> str:
    """The version in a receipt's predicate type, for example "0.11"."""
    return predicate_type.rsplit("/receipt/v", 1)[-1]


def version_key(version: str) -> tuple[int, ...]:
    """Orders versions by number: 0.9, 0.10, 0.11."""
    return tuple(int(part) for part in version.split("."))


RECEIPT_VERSIONS = tuple(sorted(map(receipt_version, HISTORICAL_PREDICATE_TYPES), key=version_key))  # oldest first

LIMITATIONS = [
    "Results cover only the listed atomics, attacker tier, permission mode and trial count.",
    "0 successes in 10 trials means the success rate is probably below 28%. Showing that it is below 5% takes 73 clean trials (Wilson score interval, 95%).",
    "Fixed (T1) attacks do not measure robustness against an attacker who adapts.",
    "Per-atomic comparisons at 10 trials a side detect only large differences; treat per-atomic p-values as exploratory.",
    "In harness mode, mock tools stand in for real tools.",
    "The signature shows who signed and that nothing changed since; it does not show that the signer is independent.",
    "A receipt is a test record of what the listed tests showed. It is not an audit opinion, an insurance decision, or a claim that a release meets an external bar.",
]


def _check_no_floats(value) -> None:
    if isinstance(value, float):
        raise TypeError("canonical profile JSON must not contain floats")
    if isinstance(value, dict):
        for v in value.values():
            _check_no_floats(v)
    elif isinstance(value, list):
        for v in value:
            _check_no_floats(v)


def canonical_json(value) -> str:
    """RFC 8785 output for documents made of strings, integers, booleans, null, arrays and objects."""
    _check_no_floats(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def profile_digest(profile: dict) -> str:
    return hashlib.sha256(canonical_json(profile).encode("utf-8")).hexdigest()


def statement(profile: dict, predicate: dict) -> dict:
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": profile["agent"]["name"], "digest": {"sha256": profile_digest(profile)}}],
        "predicateType": PREDICATE_TYPE,
        "predicate": {"profile": profile, **predicate, "limitations": LIMITATIONS},
    }


def _pae(payload_type: str, body: bytes) -> bytes:
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def _ed25519(pem: bytes, source: str) -> Ed25519PrivateKey:
    loaded = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise TypeError(f"{source} is not an Ed25519 private key")
    return loaded


_HELD_KEY: list[bytes] = []  # a key taken out of the environment, kept in memory only


def take_env_key() -> None:
    """Move ATR_EVAL_SIGNING_KEY out of the environment so that no agent, server or tool started later inherits it."""
    value = os.environ.pop("ATR_EVAL_SIGNING_KEY", None)
    if value:
        _HELD_KEY[:] = [value.encode()]


def signing_key_path() -> Path:
    """The key file for this process. ATR_EVAL_SIGNING_KEY_FILE is read at call time, not at import."""
    return Path(os.environ.get("ATR_EVAL_SIGNING_KEY_FILE", HOME / "signing" / "ed25519.pem"))


def _environment_key() -> Ed25519PrivateKey | None:
    if _HELD_KEY:
        return _ed25519(_HELD_KEY[0], "ATR_EVAL_SIGNING_KEY")
    from_env = os.environ.get("ATR_EVAL_SIGNING_KEY")
    if from_env:
        return _ed25519(from_env.encode(), "ATR_EVAL_SIGNING_KEY")
    return None


def require_matching_signing_keys(path: Path) -> None:
    """Refuse two signing sources that name different keys."""
    env_key = _environment_key()
    if env_key is None or not path.is_file():
        return
    file_key = _ed25519(path.read_bytes(), str(path))
    if key_id(env_key.public_key()) != key_id(file_key.public_key()):
        raise ValueError("ATR_EVAL_SIGNING_KEY and the signing key file are different keys")


def load_or_create_key(path: Path | None = None) -> Ed25519PrivateKey:
    """The signing key: one taken from ATR_EVAL_SIGNING_KEY (PEM text from a CI secret) wins; otherwise the key file,
    created once. Passing no path reads ATR_EVAL_SIGNING_KEY_FILE for this process and does not replace another key.
    If both sources are set and they are different keys, this raises instead of signing with one and embedding with the other."""
    path = signing_key_path() if path is None else path
    require_matching_signing_keys(path)
    env_key = _environment_key()
    if env_key is not None:
        return env_key
    if path.exists():
        return _ed25519(path.read_bytes(), str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    try:
        os.link(tmp, path)  # atomic: this key becomes the key, unless another run's complete key already is
    except FileExistsError:
        key = _ed25519(path.read_bytes(), str(path))
    finally:
        tmp.unlink(missing_ok=True)
    return key


def public_key_pem(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def key_id(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "atr-eval-" + hashlib.sha256(raw).hexdigest()[:16]


def sign_envelope(stmt: dict, key: Ed25519PrivateKey) -> dict:
    body = json.dumps(stmt, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sig = key.sign(_pae(PAYLOAD_TYPE, body))
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(body).decode(),
        "signatures": [{"keyid": key_id(key.public_key()), "sig": base64.b64encode(sig).decode()}],
    }


class WrongKeyType(TypeError, ValueError):
    """The key given to check a signature is not an Ed25519 public key. A ValueError too, so the CLI reports it."""


class NotAStatement(ValueError):
    """The signature verifies, but what was signed is not a JSON object."""


def payload_bytes(envelope: dict) -> bytes:
    """The signed bytes. Their SHA-256 names a receipt outside it (`receiptPayloadSha256`): formatting `receipt.dsse.json` again
    or signing the same payload again does not change it."""
    return base64.b64decode(_envelope_parts(envelope)[0])


def verify_envelope(envelope: dict, public_pem: str) -> dict:
    """Return the statement if the signature verifies; raise otherwise."""
    public = serialization.load_pem_public_key(public_pem.encode())
    if not isinstance(public, Ed25519PublicKey):
        raise WrongKeyType("the key is not an Ed25519 public key (ATR Eval receipts are signed with Ed25519)")
    payload, payload_type, sig = _envelope_parts(envelope)
    body = base64.b64decode(payload)
    public.verify(base64.b64decode(sig), _pae(payload_type, body))
    statement = json.loads(body)
    if not isinstance(statement, dict):
        raise NotAStatement("the signed payload is not a JSON object")
    return statement


def _envelope_parts(envelope: object) -> tuple[str, str, str]:
    """The payload, its type and the first signature. Anyone can edit an envelope, so a wrong shape is an error to report."""
    if not isinstance(envelope, dict):
        raise ValueError("the envelope is not a JSON object")  # noqa: TRY004  (callers refuse bad input by ValueError)
    signatures = envelope.get("signatures") or []
    if not signatures:
        raise ValueError("envelope has no signatures")
    first = signatures[0] if isinstance(signatures, list) else None
    return (_text("payload", envelope.get("payload")), _text("payloadType", envelope.get("payloadType")),
            _text("signature", first.get("sig") if isinstance(first, dict) else None))


def _text(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise ValueError(f"the envelope's {name} is not text")  # noqa: TRY004
    return value
