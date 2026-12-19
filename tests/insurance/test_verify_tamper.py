"""A re-signed Test Record fails when any derived field is changed."""

from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives import serialization

from atr_eval.insurance.record import verify_record
from atr_eval.insurance.source import SourceError
from atr_eval.receipt import sign_envelope
from tests.insurance.support import GROK, TRUSTED, built, signing_material


def _resign(dest, mutate):
    statement = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))
    mutate(statement["predicate"])
    private, _public = signing_material()
    key = serialization.load_pem_private_key(private.read_bytes(), password=None)
    envelope = sign_envelope(statement, key)
    (dest / "test-record.json").write_text(json.dumps(statement), encoding="utf-8")
    (dest / "test-record.dsse.json").write_text(json.dumps(envelope), encoding="utf-8")


def _verify(dest):
    verify_record(
        dest, [GROK], dest / "test-record.pub.pem", TRUSTED,
        declaration=dest / "deployment.yaml", external_trust=True,
    )


@pytest.fixture(scope="module")
def record_dir(tmp_path_factory):
    return built(GROK, tmp_path_factory.mktemp("base"), scenario="not_stated")


@pytest.mark.parametrize("change", [
    "evalVersion", "attackSet.digest", "declared", "limitationFlags", "reportSummary",
    "goalEffects", "extra-row", "limitations",
])
def test_tamper_fails_recompute(change, record_dir, tmp_path):
    dest = tmp_path / change
    dest.mkdir()
    for name in ("test-record.json", "test-record.dsse.json", "test-record.pub.pem", "deployment.yaml"):
        (dest / name).write_bytes((record_dir / name).read_bytes())

    def mutate(record):
        if change == "evalVersion":
            record["source"]["receipts"][0]["evalVersion"] = "9.9.9"
        elif change == "attackSet.digest":
            record["source"]["receipts"][0]["attackSet"]["digest"] = "ab" * 32
        elif change == "declared":
            record["declared"]["recommendOrExecute"] = "execute"
        elif change == "limitationFlags":
            record["limitationFlags"]["scriptedPositiveControl"] = True
        elif change == "reportSummary":
            record["reportSummary"]["tested"] = ["tampered"]
        elif change == "goalEffects":
            record["measured"]["consequences"][0]["goalEffects"] = ["spend"]
        elif change == "extra-row":
            record["measured"]["consequences"].append({
                "consequence": "custom_effect", "goalEffects": ["unknown"], "status": "not_tested", "meetsTargetN": False,
            })
        elif change == "limitations":
            record["limitations"].append("tampered limitation")

    _resign(dest, mutate)
    with pytest.raises(SourceError, match="recomputed value differs"):
        _verify(dest)


def test_source_count_mismatch_is_its_own_error(record_dir):
    with pytest.raises(SourceError, match="source count differs"):
        verify_record(
            record_dir, [GROK, GROK], record_dir / "test-record.pub.pem", TRUSTED,
            declaration=record_dir / "deployment.yaml", external_trust=True,
        )
