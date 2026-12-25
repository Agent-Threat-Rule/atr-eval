"""JSON Schema validation for atomics, profiles, receipt predicates, re-performance statements, shares and Test Records."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

_DIR = Path(__file__).parent / "schemas"
_NAMES = ("profile.schema.json", "atomic.schema.json", "receipt-predicate.schema.json",
          "receipt-predicate-0.9.schema.json", "reperformance-predicate.schema.json",
          "share.schema.json", "test-record.schema.json")


@lru_cache(maxsize=1)
def _registry() -> tuple[Registry, dict]:
    docs = {n: json.loads((_DIR / n).read_text(encoding="utf-8")) for n in _NAMES}
    resources = [(d["$id"], Resource.from_contents(d)) for d in docs.values()]
    resources += [(n, Resource.from_contents(d)) for n, d in docs.items()]
    # The receipt schema resolves sibling refs against its own $id directory.
    profile = docs["profile.schema.json"]
    resources.append(("https://agentthreatrule.org/eval/0.11/profile.schema.json", Resource.from_contents(profile)))
    resources.append(("https://agentthreatrule.org/eval/0.11/test-record.schema.json",
                      Resource.from_contents(docs["test-record.schema.json"])))
    return Registry().with_resources(resources), docs


def _errors(schema_name: str, instance) -> list[str]:
    registry, docs = _registry()
    validator = Draft202012Validator(docs[schema_name], registry=registry)
    return [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message[:200]}" for e in validator.iter_errors(instance)]


def atomic_errors(atomic: dict) -> list[str]:
    return _errors("atomic.schema.json", atomic)


def predicate_errors(predicate: dict) -> list[str]:
    return _errors("receipt-predicate.schema.json", predicate)


def challenge_errors(challenge: dict) -> list[str]:
    """The `challenge` field on its own, so a run can refuse a bad one before any trial."""
    schema = _registry()[1]["receipt-predicate.schema.json"]["properties"]["challenge"]
    return [e.message[:200] for e in Draft202012Validator(schema).iter_errors(challenge)]


def profile_errors(profile: dict) -> list[str]:
    return _errors("profile.schema.json", profile)


def share_errors(share: dict) -> list[str]:
    return _errors("share.schema.json", share)


def reperformance_errors(predicate: dict) -> list[str]:
    return _errors("reperformance-predicate.schema.json", predicate)


def insurance_record_errors(record: dict) -> list[str]:
    """The insurance Test Record predicate (test-record/v0.1)."""
    errors = _errors("test-record.schema.json", record)
    flags = record.get("limitationFlags") or {}
    if flags.get("notAnEndorsement") is not True and flags.get("notCertificate") is not True:
        errors.append("limitationFlags: need notAnEndorsement, or notCertificate on a historical record")
    return errors


def closed_v09_predicate_errors(predicate: dict) -> list[str]:
    """The draft 0.9 receipt schema, which has no testRecord field."""
    return _errors("receipt-predicate-0.9.schema.json", predicate)
