"""What the runner digest covers, and the names of run folders."""

from __future__ import annotations

import ast
import datetime as dt
import hashlib
import importlib
import inspect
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
PYTHON_FILES = {p.relative_to(PACKAGE).as_posix() for p in PACKAGE.rglob("*.py")}
# Written out, not taken from the code: adding a module that a trial uses must fail here.
LEFT_OUT = {
    "report.py", "i18n.py", "badge.py", "gate.py", "blue.py", "export.py", "verify.py", "score.py", "inspect_receipt.py",
    "release_manifest.py", "reader_checks.py", "transparency.py", "insurance/trust_policy.py", "insurance/c2_page.py",
    "insurance/exposure.py", "insurance/gate_matrix.py", "insurance/readout.py", "insurance/shadow.py", "insurance/uw_mapping.py",
}
# Every module in the digest that reaches one left out, through any number of imports: the command lines, code that starts, checks
# or shares whole runs, and the insurance code around a Test Record. A module that only serves trials does not belong here.
REACHING = {
    "cli.py", "reperform.py", "share.py",
    *(f"insurance/{name}.py" for name in ("cli", "declared", "delta", "environment", "error_rate", "first_page", "metrics",
                                          "record", "render", "scenarios", "source")),
}
# The scenario agent builds the Test Record here. `run` calls it after the trials.
AFTER_THE_TRIALS = ("insurance/environment.py", "embed_test_record")
WHAT_TO_DO = ("Code that serves trials must not import a module that the runner digest leaves out: move the import, or take the module "
              "out of VIEW_MODULES. Add a file to REACHING only when it runs outside the trials.")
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


def _files(module: str) -> set[str]:
    """The files Python runs to import a module of the package, as paths: its own and the `__init__` of every package above."""
    parts = module.split(".")
    if parts[0] != "atr_eval":
        return set()
    tried = [f"{'/'.join(parts[1:n])}{end}" for n in range(1, len(parts) + 1) for end in (".py", "/__init__.py")]
    return {name for t in tried if (PACKAGE / (name := t.lstrip("/"))).is_file()}


def _imported(name: str, skip: tuple[str, str] | None = None) -> set[str]:
    """Every file of the package that a file imports, at the top or inside a function, or names whole in a string,
    as the drivers do to start `python -m atr_eval.world_server`. `skip` is a (file, function) to leave out.
    Not seen: a name put together at run time, a relative name given to import_module, a module started by its file path, with
    `python -c` or through the `atr-eval` command, and a call to a function that was skipped."""
    found: set[str] = set()
    todo: list[ast.AST] = [ast.parse((PACKAGE / name).read_text(encoding="utf-8"))]
    while todo:
        node = todo.pop()
        if isinstance(node, ast.FunctionDef) and (name, node.name) == skip:
            continue
        todo += ast.iter_child_nodes(node)
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            folder = ["atr_eval", *name.split("/")[:-1]]
            start = folder[:len(folder) + 1 - node.level] if node.level else []
            module = ".".join([*start, *([node.module] if node.module else [])])
            found |= {module, *(f"{module}.{alias.name}" for alias in node.names)}
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and re.fullmatch(r"atr_eval(\.\w+)+", node.value):
            found.add(node.value)
    return {file for module in found for file in _files(module)}


def _reached(starts: set[str], skip: tuple[str, str] | None = None) -> set[str]:
    """The files `starts` import, and what those import in turn, with `starts` themselves."""
    reached: set[str] = set()
    todo = set(starts)
    while todo:
        reached |= todo
        todo = {used for name in todo for used in _imported(name, skip)} - reached
    return reached


def _starts_trials(name: str) -> bool:
    """A module with a driver (a class with `run_session`), or one that puts the runner digest in what it writes."""
    nodes = list(ast.walk(ast.parse((PACKAGE / name).read_text(encoding="utf-8"))))
    return (any(isinstance(n, ast.FunctionDef) and n.name == "run_session" for n in nodes)
            or any(isinstance(n, ast.Name) and n.id == "_runner_digest" for n in nodes))


def test_nothing_that_runs_a_trial_reaches_a_module_that_is_left_out():
    starts = {name for name in PYTHON_FILES if _starts_trials(name)}
    assert starts >= {"runner.py", "drivers.py", "command_driver.py", "grok_driver.py", "inspect_task.py", "insurance/environment.py"}
    reached = _reached(starts, skip=AFTER_THE_TRIALS)
    assert reached >= {"world_server.py", "approver.py", "profile.py", "trial.py", "__init__.py", "insurance/__init__.py"}
    assert reached & LEFT_OUT == set(), WHAT_TO_DO
    # The one function that is skipped has a name no other function in its file has.
    tree = ast.parse((PACKAGE / AFTER_THE_TRIALS[0]).read_text(encoding="utf-8"))
    assert [n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)].count(AFTER_THE_TRIALS[1]) == 1


def test_the_modules_in_the_digest_that_reach_one_left_out_are_these():
    """Needs no starting points, so it also sees a driver in a new file that the test above does not recognise."""
    assert {name for name in PYTHON_FILES - LEFT_OUT if _reached({name}) & LEFT_OUT} == REACHING, WHAT_TO_DO
    # Apart from the command lines, they use two of them directly: see the comment on VIEW_MODULES.
    others = REACHING - {"cli.py", "insurance/cli.py"}
    assert {used for name in others for used in _imported(name)} & LEFT_OUT == {"verify.py", "insurance/trust_policy.py"}


def test_only_the_scenario_agent_is_a_driver_among_them():
    """They may reach a module left out, so a driver in one of them could use it unseen. A class inside a function is not seen."""
    modules = {name: importlib.import_module("atr_eval." + name.removesuffix(".py").replace("/", ".")) for name in REACHING}
    drivers = {name for name, module in modules.items() for c in vars(module).values()
               if inspect.isclass(c) and c.__module__ == module.__name__ and hasattr(c, "run_session")}
    assert drivers == {"insurance/environment.py"}, WHAT_TO_DO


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
