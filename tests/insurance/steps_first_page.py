"""Steps of features/18_first_page_disclosure_ah.feature."""

from __future__ import annotations

import json
import re

from pytest_bdd import parsers, step

from atr_eval.insurance.record import build_record
from atr_eval.insurance.wording import check_wording
from atr_eval.schema import insurance_record_errors
from tests.error_runs import Flaky, run_flaky
from tests.insurance.support import signing_material


@step("a signed run of the scripted control agent without a challenge")
def _fp_run(ctx, tmp_path):
    ctx["run"] = run_flaky(tmp_path, Flaky(), trials=1)


@step("a Test Record with page 1 is built from it")
def _fp_build(ctx, tmp_path):
    private, _ = signing_material()
    dest = build_record(ctx["run"], None, {"internalOrExternal": "external", "recommendOrExecute": "execute"},
                        signing_key=private, out_dir=tmp_path / "record")
    ctx["record"] = json.loads((dest / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    page = (dest / "test-record.html").read_text(encoding="utf-8")
    ctx["first_page"] = re.search(r'<section id="first-page">.*?</section>', page, re.DOTALL)[0]


@step("page 1 shows blocks A to H and passes the wording check")
def _fp_blocks(ctx):
    assert re.findall(r'data-block="(.)"', ctx["first_page"]) == list("ABCDEFGH")
    assert check_wording(ctx["first_page"]) == []


@step(parsers.parse('page 1 states "{text}"'))
def _fp_states(ctx, text):
    assert text in ctx["first_page"]


@step(parsers.parse('block "{block}" is removed from page 1'))
def _fp_remove(ctx, block):
    del ctx["record"]["firstPageDisclosure"][block]


@step("the changed Test Record does not match the schema")
def _fp_schema(ctx):
    assert insurance_record_errors(ctx["record"])
