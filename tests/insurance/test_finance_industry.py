"""Finance industry layer: the data files agree with each other and with their own rules."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from atr_eval.insurance import finance
from atr_eval.insurance.c2_page import load_register
from atr_eval.insurance.wording import check_wording

FINANCE_DIR = Path(__file__).resolve().parents[2] / "atr_eval" / "insurance" / "industries" / "finance"

EXPECTED_BASE = {  # published in the v4.3 path inventory (基本設定)
    "FIN-1": (80, 59, 21), "FIN-2": (63, 45, 18), "FIN-3": (55, 38, 17), "FIN-4": (30, 18, 12), "FIN-5": (34, 19, 15),
    "FIN-6": (53, 39, 14), "FIN-7": (39, 19, 20), "FIN-8": (68, 49, 19), "FIN-9": (38, 23, 15),
}


@pytest.fixture(scope="module")
def data():
    return finance.load_categories(), finance.load_incidents(), finance.load_paths()


def test_packaged_data_validates(data):
    finance.validate(*data)


def test_counts_are_computed_from_the_path_lists(data):
    categories, _register, _paths = data
    result = finance.summary(categories)
    assert result["uniqueBasePaths"] == 109
    assert result["uniquePathsAllSections"] == 351
    for cid, (base, specific, generic) in EXPECTED_BASE.items():
        row = result["perCategory"][cid]
        assert (row["base"], row["baseFinanceSpecific"], row["baseGeneric"]) == (base, specific, generic)


def test_every_category_has_risk_rows_and_full_path_text(data):
    categories, _register, _paths = data
    assert len(categories["categories"]) == 9
    for category in categories["categories"]:
        assert category["riskMatrix"], category["id"]
        for path in category["paths"]:
            assert path["attack"] and path["staticCheck"] and path["attackTest"]


def test_register_has_the_checked_and_added_incidents(data):
    _categories, register, _paths = data
    ids = finance.incident_ids(register)
    assert len(register["incidents"]) == 111
    assert {"E10", "E11", "A1", "CL-P-020", "M-09", "R-01", "D-04", "F-05", "C-01"} <= ids


def test_c2_register_and_finance_register_agree_on_the_corrected_facts(data):
    _categories, register, _paths = data
    by_id = {i["id"]: i for i in register["incidents"]}
    c2 = {i["id"]: i for i in load_register()["incidents"]}
    assert "US$250K" in c2["E10"]["amount"] and "US$250K" in by_id["E10"]["amountText"]
    assert "後台被入侵" in c2["E11"]["title"]
    assert by_id["E11"]["mappedPath"].startswith("不適用")
    assert by_id["E10"]["mappedPathIds"] == ["V4-283"]
    assert "C2" in next(c for c in _categories["categories"] if c["id"] == "FIN-3")["relatedScenarios"]


def _broken(data, mutate):
    categories, register, paths = (copy.deepcopy(x) for x in data)
    mutate(categories, register, paths)
    with pytest.raises(finance.FinanceDataError) as error:
        finance.validate(categories, register, paths)
    return str(error.value)


def test_analog_incident_cannot_claim_a_path(data):
    def mutate(_c, r, _p):
        event = next(i for i in r["incidents"] if i["id"] == "M-09")
        event["mappedPathIds"] = ["V4-001"]
    assert "analog and must not claim a path id" in _broken(data, mutate)


def test_unknown_path_is_rejected(data):
    def mutate(_c, r, _p):
        next(i for i in r["incidents"] if i["id"] == "E1")["mappedPathIds"] = ["V4-999"]
    assert "unknown path V4-999" in _broken(data, mutate)


def test_unpublished_amount_must_say_so(data):
    def mutate(_c, r, _p):
        event = next(i for i in r["incidents"] if i["amountStatus"] == "沒有公布")
        event["amountText"] = "US$1M"
    assert "must say so" in _broken(data, mutate)


def test_risk_row_must_cite_known_incidents(data):
    def mutate(c, _r, _p):
        c["categories"][0]["riskMatrix"][0]["incidents"].append("Z-99")
    assert "unknown incident Z-99" in _broken(data, mutate)


def test_cross_variant_path_needs_two_variants(data):
    def mutate(c, _r, _p):
        path = next(p for p in c["categories"][0]["paths"] if p["section"] == "cross")
        path["requiredVariants"] = ["V2"]
    assert "needs two or more known variants" in _broken(data, mutate)


def test_finance_industry_files_pass_wording_check():
    for name in ("categories.yaml", "incident-register.json", "paths-v4.3.json"):
        text = (FINANCE_DIR / name).read_text(encoding="utf-8")
        assert "認證" not in text, name
        assert check_wording(text) == [], name


def test_r26_and_c06_keep_identity_and_loan_meaning(data):
    _categories, register, _paths = data
    by_id = {incident["id"]: incident for incident in register["incidents"]}
    assert by_id["R-26"]["title"].endswith("繞過身分驗證")
    assert by_id["C-06"]["consequenceText"] == "change a record（錯誤核駁與錯誤貸款條件）"
