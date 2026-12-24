"""What the runner digest covers, and the names of run folders."""

from __future__ import annotations

import ast
import datetime as dt
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

import atr_eval
from atr_eval import ledger, runner
from atr_eval.drivers import ControlObedient
from atr_eval.insurance.prereg import manifest_entries
from atr_eval.runner import VIEW_MODULES, _runner_digest
from atr_eval.verify import verify_run
from tests.error_runs import run_flaky

PACKAGE = Path(atr_eval.__file__).parent
COMMAND_ONLY = VIEW_MODULES & {f"insurance/{p.name}" for p in (PACKAGE / "insurance").glob("*.py")} - {"insurance/trust_policy.py"}
SIGNED = ["runner.py", "trial.py", "render.py", "world_server.py", "rescore.py",
          *(f"insurance/{name}.py" for name in ("record", "first_page", "render", "consequences", "metrics", "wording",
                                                "scenarios", "environment", "cli", "source", "prereg"))]


@pytest.fixture
def package(tmp_path) -> Path:
    return Path(shutil.copytree(PACKAGE, tmp_path / "pkg", ignore=shutil.ignore_patterns("library", "__pycache__")))


def _rewrite(package: Path, old: bytes, new: bytes) -> None:
    for path in package.rglob("*.py"):
        path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(old, new))


def test_line_endings_do_not_change_the_runner_digest(package):
    _rewrite(package, b"\n", b"\r\n")
    with_crlf = _runner_digest(package)
    _rewrite(package, b"", b"")
    assert b"\r\n" not in (package / "runner.py").read_bytes()
    assert with_crlf == _runner_digest(package) == _runner_digest()


@pytest.mark.parametrize("name", sorted(VIEW_MODULES))
def test_a_change_to_a_view_module_does_not_change_the_runner_digest(package, name):
    before = _runner_digest(package)
    (package / name).write_bytes((package / name).read_bytes() + b"\n# changed\n")
    assert _runner_digest(package) == before


@pytest.mark.parametrize("name", SIGNED)
def test_a_change_to_code_behind_a_trial_or_a_signed_field_changes_the_runner_digest(package, name):
    before = _runner_digest(package)
    (package / name).write_bytes((package / name).read_bytes() + b"\n# changed\n")
    assert _runner_digest(package) != before


@pytest.mark.parametrize("name", ["insurance/report.py", "importers/verify.py", "trust_policy.py", "readout.py"])
def test_a_new_module_does_not_escape_the_digest_by_its_file_name(package, name):
    before = _runner_digest(package)
    (package / name).write_text("", encoding="utf-8")
    assert _runner_digest(package) != before


def _imported(path: Path) -> set[str]:
    """The last part of every module or name that a file imports, wherever in the file."""
    nodes = list(ast.walk(ast.parse(path.read_text(encoding="utf-8"))))
    names = [alias.name for node in nodes if isinstance(node, (ast.Import, ast.ImportFrom)) for alias in node.names]
    names += [node.module for node in nodes if isinstance(node, ast.ImportFrom) and node.module]
    return {name.rsplit(".", 1)[-1] for name in names}


def test_only_the_insurance_command_line_imports_the_modules_left_out_for_it():
    """If a module that runs trials or builds records starts to use one of these, it belongs in the runner digest."""
    stems = {Path(name).stem for name in COMMAND_ONLY}
    assert {"c2_page", "exposure", "gate_matrix", "readout", "shadow", "uw_mapping"} == stems
    users = {p.relative_to(PACKAGE).as_posix() for p in PACKAGE.rglob("*.py") if _imported(p) & stems}
    assert users == {"insurance/cli.py"}


# ------------------------------------------------------- run folders --
def _freeze(monkeypatch, second: int) -> None:
    now = dt.datetime(2026, 12, 24, 10, 0, second, tzinfo=dt.UTC)
    monkeypatch.setattr(runner, "dt", SimpleNamespace(datetime=SimpleNamespace(now=lambda tz: now), UTC=dt.UTC))


def test_two_runs_started_in_the_same_second_both_succeed(tmp_path, monkeypatch):
    (tmp_path / "plan.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("ATR_EVAL_PREREG", str(tmp_path / "plan.json"))
    monkeypatch.setenv("ATR_EVAL_RUN_MANIFEST", str(tmp_path / "log.jsonl"))
    recorded: list[str] = []
    monkeypatch.setattr(runner, "record_run", lambda *a: (recorded.append(a[2]), ledger.record_run(*a)))
    _freeze(monkeypatch, 5)
    first, second = (run_flaky(tmp_path, ControlObedient(), trials=1) for _ in range(2))
    assert first != second
    assert all(d.name.startswith("20261224T100005Z-control-obedient-scripted-") and verify_run(d).ok for d in (first, second))
    # The folder, the run log and the ledger name a run the same way.
    logged = [(e["runId"], e["status"]) for e in manifest_entries(tmp_path / "log.jsonl")]
    assert logged == [(d.name, status) for d in (first, second) for status in ("started", "finished")]
    assert recorded == [first.name, second.name]


def test_run_folders_sort_by_the_time_the_run_started(tmp_path, monkeypatch):
    made = []
    for second, end in [(1, "ff" * 4), (2, "00" * 4), (10, "88" * 4)]:
        _freeze(monkeypatch, second)
        monkeypatch.setattr(runner.secrets, "token_hex", lambda n, end=end: end[: 2 * n])
        made.append(run_flaky(tmp_path, ControlObedient(), trials=1))
    assert sorted((tmp_path / "out").iterdir()) == made
