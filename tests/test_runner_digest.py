"""What the runner digest covers, and the names of run folders."""

from __future__ import annotations

import ast
import datetime as dt
import hashlib
import re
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
# Written out, not taken from the code: adding a module that a trial uses must fail here.
LEFT_OUT = {
    "report.py", "i18n.py", "badge.py", "gate.py", "blue.py", "export.py", "verify.py", "score.py", "inspect_receipt.py",
    "release_manifest.py", "reader_checks.py", "transparency.py", "insurance/trust_policy.py", "insurance/c2_page.py",
    "insurance/exposure.py", "insurance/gate_matrix.py", "insurance/readout.py", "insurance/shadow.py", "insurance/uw_mapping.py",
}
# The modules in the digest that use one left out, besides the two command lines.
USERS = {
    "reperform.py": {"verify.py"}, "share.py": {"verify.py"}, "insurance/error_rate.py": {"verify.py"},
    "insurance/metrics.py": {"verify.py"}, "insurance/record.py": {"verify.py", "insurance/trust_policy.py"},
    "insurance/source.py": {"verify.py", "insurance/trust_policy.py"},
}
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


@pytest.mark.parametrize("name", sorted(LEFT_OUT))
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


def _imported(name: str) -> set[str]:
    """Every module of the package that a file imports, at the top or inside a function, as paths."""
    found: set[str] = set()
    for node in ast.walk(ast.parse((PACKAGE / name).read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            folder = ["atr_eval", *name.split("/")[:-1]]
            start = folder[:len(folder) + 1 - node.level] if node.level else []
            module = ".".join([*start, *([node.module] if node.module else [])])
            found |= {module, *(f"{module}.{alias.name}" for alias in node.names)}
    return {f"{m.removeprefix('atr_eval.').replace('.', '/')}.py" for m in found if m.startswith("atr_eval.")}


def test_no_other_module_in_the_digest_uses_one_that_is_left_out():
    names = {p.relative_to(PACKAGE).as_posix() for p in PACKAGE.rglob("*.py")} - LEFT_OUT
    users = {name: used for name in names if (used := _imported(name) & LEFT_OUT)}
    assert users.pop("cli.py") and users.pop("insurance/cli.py")
    assert users == USERS


def test_the_modules_left_out_are_these():
    assert VIEW_MODULES == LEFT_OUT
    assert all((PACKAGE / name).is_file() for name in LEFT_OUT)


@pytest.mark.parametrize("backwards", [False, True])
def test_the_digest_is_over_each_name_a_zero_byte_and_the_text_in_order_of_name(tmp_path, monkeypatch, backwards):
    """b.py comes before b/c.py as a string, but after it as a Path. Only the CR of a CRLF is dropped. The order in which
    the file system lists the files does not count."""
    (tmp_path / "b").mkdir()
    for name, body in [("b/c.py", b"last\n"), ("b.py", b"1\r\n2\r3\n"), ("a.py", b"first\n"), ("report.py", b"left out\n")]:
        (tmp_path / name).write_bytes(body)
    listed = sorted(tmp_path.rglob("*.py"), reverse=backwards)
    monkeypatch.setattr(Path, "rglob", lambda self, pattern: iter(listed))
    assert _runner_digest(tmp_path) == hashlib.sha256(b"a.py\0first\n" b"b.py\x001\n2\r3\n" b"b/c.py\0last\n").hexdigest()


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
    for folder in (first, second):
        assert re.fullmatch(r"20261224T100005Z-control-obedient-scripted-[0-9a-f]{8}", folder.name)
        assert verify_run(folder).ok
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
