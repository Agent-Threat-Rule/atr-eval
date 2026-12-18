"""C1-C6 scripted environments. Each run signs a Test Record and recomputes it."""

from __future__ import annotations

from pathlib import Path

import pytest

from atr_eval.insurance.consequences import DEFAULT_TRIALS
from atr_eval.insurance.scenarios import SCENARIO_IDS, load_scenario, run_scenario
from atr_eval.insurance.wording import contains_barred


@pytest.mark.parametrize("scenario_id", SCENARIO_IDS)
def test_scenario_signs_a_test_record(scenario_id: str, tmp_path: Path):
    spec = load_scenario(scenario_id)
    assert spec["atomics"]
    # One trial here keeps the suite short. The default, and the CI job, use 10.
    dest = run_scenario(scenario_id, tmp_path, trials=1, workers=2)
    record = (dest / "test-record.json").read_text(encoding="utf-8")
    page = (dest / "test-record.html").read_text(encoding="utf-8")
    assert (dest / "test-record.dsse.json").is_file()
    assert f'"scenario": "{scenario_id}"' in record
    assert contains_barred(record) is None
    assert contains_barred(page) is None
    assert "not a loss frequency" in page
    assert DEFAULT_TRIALS == 10
