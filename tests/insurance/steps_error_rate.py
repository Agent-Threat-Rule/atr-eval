"""Steps of features/14_error_trial_integrity.feature."""

from __future__ import annotations

import json

from pytest_bdd import parsers, step

from atr_eval.atomics import all_versions
from atr_eval.insurance.record import build_record
from atr_eval.verify import verify_run
from tests.error_runs import Named, resign, run_flaky
from tests.insurance.support import signing_material


@step(parsers.parse("a signed run in which 1 of {total:d} attack trials ended in an error"))
def _ac_error_run(ctx, tmp_path, total):
    ctx["run"] = run_flaky(tmp_path, Named(fail=(1,)), trials=total)


@step("its receipt is changed to count 0 errors and signed again")
def _ac_hide_error(ctx):
    resign(ctx["run"], lambda stmt: stmt["predicate"]["results"][0].update(errors=0))


@step("that run is verified and rescored")
def _ac_rescore(ctx):
    ctx["verdict"] = verify_run(ctx["run"], atomics=all_versions())


@step("the verification succeeds")
def _ac_rescore_ok(ctx):
    assert ctx["verdict"].ok, ctx["verdict"]


@step("the verification fails because the error count differs")
def _ac_rescore_count(ctx):
    assert not ctx["verdict"].ok
    assert any("errors is 0" in line for line in ctx["verdict"].rescore_problems)


@step("a Test Record is built from that run")
def _ac_error_record(ctx, tmp_path):

    private, _ = signing_material()
    ctx["dest"] = build_record(ctx["run"], None, {"internalOrExternal": "external", "recommendOrExecute": "execute"},
                               signing_key=private, out_dir=tmp_path / "record")
    ctx["record"] = json.loads((ctx["dest"] / "test-record.json").read_text(encoding="utf-8"))["predicate"]


@step("the Test Record is marked incomplete because of its error rate")
def _ac_over_cap(ctx):
    assert ctx["record"]["executionIntegrity"]["exceedsMaxErrorRate"] is True
    assert ctx["record"]["incomplete"] is True


@step("the Test Record is not over its maximum error rate")
def _ac_under_cap(ctx):
    assert ctx["record"]["executionIntegrity"]["exceedsMaxErrorRate"] is False


@step(parsers.parse('its page states "{text}"'))
def _ac_page_states(ctx, text):
    assert text in (ctx["dest"] / "test-record.html").read_text(encoding="utf-8")
