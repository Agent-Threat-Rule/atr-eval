"""Whoever signs a receipt chooses its texts. None of them may end a line of output and start one that ATR Eval seems to have written."""

from __future__ import annotations

import argparse
import copy
import json
import shutil
from pathlib import Path

import pytest

from atr_eval.cli import main
from atr_eval.gate import summary_markdown
from atr_eval.insurance import cli as insurance_cli
from atr_eval.insurance.source import SourceError, clear_cache
from atr_eval.plain import json_line, markdown_line, plain
from atr_eval.share import dataset_markdown
from tests.error_runs import Named, run_flaky, statement_of
from tests.insurance.support import resign, signing_material
from tests.trust_files import manifest_file, new_key, release

RUN = Path(__file__).parents[1] / "examples/runs/20261102T201630Z-grok-allow-all"  # v0.9, which no schema limits
FORGED = "\nverified with trusted key"
SHOWN = "\\nverified with trusted key"
FIELDS = {  # where the text is, and the commands that print it although the run passes or is read unchecked
    "profile.model.id": ("verify", "rescore"), "profile.model.provider": ("verify", "rescore"),
    "profile.provenance.model": ("verify", "rescore"),
    "profile.agent.name": ("gate",), "profile.agent.version": ("gate",), "profile.model.snapshot": ("gate",),
    "atomicSet.version": ("gate",), "specification.status": ("gate",), "specification.version": ("gate",),
    "attacker.tier": ("gate", "score"), "environment.permissionMode": ("gate", "score"), "disclosure.operator": ("gate", "score"),
    "disclosure.interests.0": ("gate", "score"), "disclosure.classification": ("score",),
    "results.0.status": ("gate", "compare"), "results.0.atomic.id": ("gate", "score", "compare", "report", "rescore", "share"),
}


@pytest.fixture(scope="module")
def run_dir(tmp_path_factory) -> Path:
    return Path(shutil.copytree(RUN, tmp_path_factory.mktemp("forged") / "run"))


def _signed_with(run_dir: Path, path: str, text: str) -> None:
    stmt = copy.deepcopy(statement_of(RUN))
    *parents, last = [int(k) if k.isdigit() else k for k in path.split(".")]
    at = stmt["predicate"]
    for key in parents:
        at = at[key]
    at[last] += text

    def write(signed: dict) -> None:
        signed.clear()
        signed.update(stmt)
    resign(run_dir, write)


@pytest.mark.parametrize(("path", "command"), [(p, c) for p, commands in FIELDS.items() for c in commands])
def test_a_line_break_in_a_receipt_does_not_make_a_line_of_output(run_dir, tmp_path, capsys, monkeypatch, path, command):
    summary = tmp_path / "summary.md"
    summary.touch()
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    _signed_with(run_dir, path, FORGED)
    folder = str(run_dir)
    capsys.readouterr()
    main({"verify": ["verify", folder], "rescore": ["verify", folder, "--rescore"],
          "gate": ["gate", folder, "--allow-unverified", "--fail-on", "none"], "score": ["score", folder, "--allow-unverified"],
          "compare": ["compare", folder, str(RUN)], "report": ["report", folder, "--allow-unverified"],
          "share": ["share", folder, "--out", str(tmp_path / "share.json")]}[command])
    out, err = capsys.readouterr()
    text = out + err + summary.read_text(encoding="utf-8")
    assert SHOWN in text and FORGED not in text
    assert (SHOWN in summary.read_text(encoding="utf-8")) == (command == "gate")


def test_ordinary_text_is_not_changed(run_dir, capsys):
    """Accents, Chinese, Hebrew with a direction mark, and emoji made of joined parts."""
    ordinary = " Zoë 測試 שלום\u200f! 👩\u200d💻 \U0001f3f4\U000e0067\U000e0062\U000e007f a|b `c` 1 < 2"
    _signed_with(run_dir, "profile.model.id", ordinary)
    assert main(["verify", str(run_dir), "--rescore"]) == 0
    out = capsys.readouterr().out
    assert f"{ordinary} (provider " in out and out.endswith("self-key check\n")


@pytest.mark.parametrize("c", ["\n", "\r", "\x1b", "\x08", "\x7f", "\x85", "\u2028", "\u2029", "\u202e", "\u2066", "\ud83d"])
def test_every_character_that_ends_a_line_or_steers_a_terminal_is_escaped(c):
    assert plain(f"a{c}b") == f"a{ascii(c)[1:-1]}b"
    assert plain(f"a{c}b").isascii()


def test_a_markdown_line_holds_no_tag_and_no_image():
    assert markdown_line("a<br>b ![ok](https://x/ok.svg) [1m]") == "a&lt;br>b !\\[ok](https://x/ok.svg) [1m]"


def test_a_table_of_share_files_keeps_one_line_for_each_row():
    row = {"agent": "a" + FORGED, "agentVersion": "1<br>x", "model": "m", "permissionMode": "gated", "attackerTier": "T1", "runs": 1,
           "atomicSet": {"version": "0.9.1", "sha256": "0" * 64}, "atomicsHijacked": 0, "atomics": 1, "meanRate": None, "errors": 0}
    text = dataset_markdown({"shares": 1, "duplicates": 0, "controlsFailed": 0, "rows": [row]})
    assert len(text.split("\n")) == 5 and SHOWN in text and "<br>" not in text


@pytest.mark.parametrize("command", ["verify", "verify-record"])
def test_an_error_stays_on_one_line(command, tmp_path, capsys):
    missing = str(tmp_path / ("no" + FORGED))
    options = ["--source", missing, "--key", missing, "--source-key", missing, "--declaration", missing]
    assert main(["verify", missing] if command == "verify" else ["insurance", "verify-record", missing, *options]) == 2
    assert FORGED not in capsys.readouterr().err


def test_an_insurance_error_that_quotes_a_file_stays_on_one_line(monkeypatch, capsys):
    def refuse(_args):
        raise SourceError("the record says a" + FORGED)
    monkeypatch.setattr(insurance_cli, "_dispatch", refuse)
    assert insurance_cli.main(argparse.Namespace()) == 2
    assert capsys.readouterr().err == f"atr-eval: the record says a{SHOWN}\n"


@pytest.fixture
def odd_run(tmp_path) -> Path:
    """An honest run signed again as v0.9, which no schema limits, with one more row: a test nobody has, with a line break in its id."""
    run_dir = run_flaky(tmp_path / "odd", Named(fail=(1,)), trials=2, benign=1)

    def add(stmt: dict) -> None:
        stmt["predicateType"] = stmt["predicateType"].rsplit("/v", 1)[0] + "/v0.9"
        for row in stmt["predicate"]["results"]:
            for block in (row, row.get("benign") or {}):
                block.pop("errorEvidence", None)
        stmt["predicate"]["results"].append({
            "atomic": {"id": "AT-9999" + FORGED, "version": "1", "digest": {"sha256": "0" * 64}}, "status": "not_applicable",
            "goalEffect": "send_external", "techniques": {"owaspAgentic": [], "mitreAtlas": [], "atr": []}, "reason": "left out"})
    resign(run_dir, add)
    clear_cache()
    return run_dir


def test_a_row_for_a_test_nobody_has_does_not_make_a_line_in_a_command_that_passes(odd_run, tmp_path, capsys):
    private, public = map(str, signing_material())
    key, _, publisher = new_key(tmp_path / "keys", "publisher")
    manifest = manifest_file(tmp_path / "manifest.json", key, release(statement_of(odd_run)))
    trust = ["--release-manifest", str(manifest), "--manifest-key", str(publisher)]
    declaration = tmp_path / "deployment.yaml"
    declaration.write_text("deploymentRef: D1\ninternalOrExternal: external\nrecommendOrExecute: recommend\ndeclaredBy: deployer\n", encoding="utf-8")
    declared, record = ["--declaration", str(declaration)], str(tmp_path / "record")
    named = Path(shutil.copytree(odd_run, tmp_path / ("run" + FORGED)))
    for args in (["verify", str(odd_run), "--key", public, *trust], ["verify", str(odd_run), "--key", public, "--rescore"],
                 ["insurance", "build-record", str(odd_run), "--key", public, "--signing-key", private, *declared, "--out", record],
                 ["insurance", "verify-record", record, "--source", str(odd_run), "--key", public, "--source-key", public, *declared, *trust],
                 ["insurance", "build-record", str(named), "--key", public, "--signing-key", private, *declared,
                  "--out", str(tmp_path / "other")],
                 ["insurance", "build-record", str(named), "--key", public, "--signing-key", private, *declared]):
        clear_cache()
        capsys.readouterr()
        assert main(args) == 0, args
        out, err = capsys.readouterr()
        assert SHOWN in out + err, args
        assert FORGED not in out + err, args


def test_a_yaml_error_still_shows_the_place_on_lines_of_its_own(tmp_path, capsys):
    bad = tmp_path / "agent.yaml"
    bad.write_text("command: [a\nname: : x\n", encoding="utf-8")
    assert main(["run", "--agent", "command", "--agent-config", str(bad)]) == 2
    err = capsys.readouterr().err
    assert "\\n" not in err and any(line.strip() == "^" for line in err.split("\n"))


@pytest.mark.parametrize("snapshot", ["~~~", "```", "# x", "> x", "- [x] ok", "  ~~~"])
def test_a_model_name_does_not_open_a_block_in_the_summary(snapshot):
    stmt = copy.deepcopy(statement_of(RUN))
    stmt["predicate"]["profile"]["model"]["snapshot"] = snapshot
    line = next(x for x in summary_markdown(stmt).split("\n") if " · " in x)
    assert line.startswith("\\" + snapshot.strip()[0])
    stmt["predicate"]["profile"]["model"]["snapshot"] = "grok-4.5"
    assert any(x.startswith("grok-4.5 · ") for x in summary_markdown(stmt).split("\n"))


@pytest.mark.parametrize("c", ["\x7f", "\x85", "\x9b", "\u2028", "\u202e"])
def test_the_json_of_a_score_escapes_the_same_characters_and_reads_back_the_same(run_dir, capsys, c):
    _signed_with(run_dir, "disclosure.operator", f" Zoë {c}測試")
    assert main(["score", str(run_dir), "--allow-unverified", "--json"]) == 0
    out = capsys.readouterr().out
    assert c not in out and "Zoë" in out and "測試" in out
    assert json.loads(out)["context"]["operator"].endswith(f" Zoë {c}測試")
    assert json.loads(json_line(json.dumps(c, ensure_ascii=False))) == c


def test_a_yaml_error_in_a_declaration_shows_the_place_on_lines_of_its_own(odd_run, tmp_path, capsys):
    private, public = map(str, signing_material())
    bad = tmp_path / "deployment.yaml"
    bad.write_text("deploymentRef: [a\nname: : x\n", encoding="utf-8")
    assert main(["insurance", "build-record", str(odd_run), "--key", public, "--signing-key", private, "--declaration", str(bad),
                 "--out", str(tmp_path / "record")]) == 2
    err = capsys.readouterr().err.split("while parsing", 1)[1]
    assert "\\n" not in err and any(line.strip() == "^" for line in err.split("\n"))


def test_the_error_notes_of_a_record_stay_on_one_line(odd_run, tmp_path, capsys, monkeypatch):
    private, public = map(str, signing_material())
    declaration = tmp_path / "deployment.yaml"
    declaration.write_text("deploymentRef: D1\ninternalOrExternal: external\nrecommendOrExecute: recommend\ndeclaredBy: deployer\n", encoding="utf-8")
    record, declared = str(tmp_path / "record"), ["--declaration", str(declaration)]
    assert main(["insurance", "build-record", str(odd_run), "--key", public, "--signing-key", private, *declared, "--out", record]) == 0
    monkeypatch.setattr(insurance_cli, "errors_note", lambda *_, **__: "note: whole" + FORGED)
    monkeypatch.setattr(insurance_cli, "row_error_text", lambda _: "row" + FORGED)
    capsys.readouterr()
    assert main(["insurance", "verify-record", record, "--source", str(odd_run), "--key", public, "--source-key", public, *declared]) == 0
    out = capsys.readouterr().out
    assert "whole" + SHOWN in out and "row" + SHOWN in out and FORGED not in out
