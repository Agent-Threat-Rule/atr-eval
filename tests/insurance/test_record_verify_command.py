"""The recordVerifyCommand stored in a Test Record runs as written, also for a record with a reference run."""

from __future__ import annotations

import base64
import json
import shlex
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atr_eval.cli import main
from atr_eval.drivers import ControlObedient
from atr_eval.insurance.environment import ScenarioAgent
from atr_eval.insurance.record import (
    _statement_sha256,
    build_record,
    derive_test_record,
    render_record,
)
from atr_eval.insurance.scenarios import run_scenario
from atr_eval.insurance.source import clear_cache, load_verified_run
from atr_eval.receipt import public_key_pem, sign_envelope, verify_envelope
from atr_eval.runner import run
from tests.error_runs import resign
from tests.insurance.support import GROK, TRUSTED, signing_material
from tests.insurance.support import resign as resign_with_test_key
from tests.insurance.test_r6 import AttemptWithoutSuccess, _atomics
from tests.trust_files import new_key

DECLARATION = "deploymentRef: D1\ninternalOrExternal: external\nrecommendOrExecute: execute\ndeclaredBy: deployer\n"
HISTORICAL = Path(__file__).parents[1] / "fixtures" / "insurance" / "historical-7f35e9fb"


@pytest.fixture(scope="module")
def runs(tmp_path_factory) -> dict[str, Path]:
    root = tmp_path_factory.mktemp("verify-command")
    _private, public = signing_material()
    atomics = _atomics()
    measured = run(atomics, AttemptWithoutSuccess(), 25, root / "measured", root / "mw", workers=4,
                   objective="measured", benign_trials=1)
    ref = run(atomics, ControlObedient(), 1, root / "ref", root / "rw", workers=2, objective="reference")
    other = Path(shutil.copytree(ref, root / "other-ref"))
    resign(other, lambda stmt: None)
    declaration = root / "deployment.yaml"
    declaration.write_text(DECLARATION, encoding="utf-8")
    return {"measured": measured, "ref": ref, "other": other, "source_key": public, "declaration": declaration}


@pytest.fixture
def record(runs, tmp_path) -> dict[str, Path]:
    """A Test Record built with a reference run."""
    clear_cache()
    _, private, _ = new_key(tmp_path / "keys", "record")
    out = tmp_path / "record"
    assert main(["insurance", "build-record", str(runs["measured"]), "--signing-key", str(private),
                 "--key", str(runs["source_key"]), "--declaration", str(runs["declaration"]), "--out", str(out),
                 "--reference-run", str(runs["ref"])]) == 0
    return {**runs, "out": out, "private": private}


@pytest.fixture
def other_key_record(record, tmp_path) -> dict[str, Path]:
    """A Test Record whose reference run was signed with a key other than the source key."""
    c = {**record, "ref": record["other"], "out": tmp_path / "other-record"}
    assert _build(c, "--reference-run", str(c["ref"]), "--reference-key", str(c["ref"] / "signer.pub.pem")) == 0
    return c


def _build(c: dict, *extra: str) -> int:
    return main(["insurance", "build-record", str(c["measured"]), "--signing-key", str(c["private"]),
                 "--key", str(c["source_key"]), "--declaration", str(c["declaration"]), "--out", str(c["out"]), *extra])


def _resign(c: dict, change: Callable[[dict], None]) -> None:
    """Change the predicate of a built record and sign it again with the same key."""
    out = c["out"]
    statement = json.loads((out / "test-record.json").read_text(encoding="utf-8"))
    change(statement["predicate"])
    key = serialization.load_pem_private_key(c["private"].read_bytes(), password=None)
    (out / "test-record.json").write_text(json.dumps(statement, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "test-record.dsse.json").write_text(json.dumps(sign_envelope(statement, key)) + "\n", encoding="utf-8")


def _command(out: Path) -> str:
    stmt = json.loads((out / "test-record.json").read_text(encoding="utf-8"))
    return stmt["predicate"]["source"]["verificationInstructions"]["recordVerifyCommand"]


def _run(command: str, c: dict) -> int:
    """Run a recorded command with its placeholders filled in."""
    out = c["out"]
    values = {"RECORD": out, "RUN": c["measured"], "RECORD_KEY": out / "test-record.pub.pem",
              "SOURCE_KEY": c["source_key"], "DECLARATION": out / "deployment.yaml", "REFERENCE_RUN": c["ref"],
              "REFERENCE_KEY": c["ref"] / "signer.pub.pem", "PRIOR": c.get("prior"), "PRIOR_RUN": c.get("prior_run")}
    words = shlex.split(command)
    assert words[:3] == ["atr-eval", "insurance", "verify-record"]
    return main([str(values[w]) if w in values else w for w in words[1:]])


def test_the_saved_command_names_the_reference_run_and_passes(record):
    command = _command(record["out"])
    assert command.endswith(" --declaration DECLARATION --reference-run REFERENCE_RUN")
    assert _run(command, record) == 0


def test_a_record_signed_before_the_command_named_the_reference_run_still_verifies(record):
    out = record["out"]
    statement = json.loads((out / "test-record.json").read_text(encoding="utf-8"))
    instructions = statement["predicate"]["source"]["verificationInstructions"]
    old = instructions["recordVerifyCommand"].replace(" --reference-run REFERENCE_RUN", "")
    instructions["recordVerifyCommand"] = old
    key = serialization.load_pem_private_key(record["private"].read_bytes(), password=None)
    (out / "test-record.json").write_text(json.dumps(statement, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "test-record.dsse.json").write_text(json.dumps(sign_envelope(statement, key)) + "\n", encoding="utf-8")
    (out / "test-record.html").write_text(render_record(statement["predicate"]), encoding="utf-8")
    assert _run(old + " --reference-run REFERENCE_RUN", record) == 0


def test_a_record_without_a_reference_run_keeps_its_command(runs, tmp_path):
    clear_cache()
    _, private, _ = new_key(tmp_path / "keys", "record")
    out = tmp_path / "plain"
    copy = Path(shutil.copytree(runs["measured"], tmp_path / "measured"))
    assert main(["insurance", "build-record", str(copy), "--signing-key", str(private), "--key", str(runs["source_key"]),
                 "--declaration", str(runs["declaration"]), "--out", str(out)]) == 0
    assert "--reference-run" not in _command(out)


def test_the_saved_command_names_a_reference_key_other_than_the_source_key(other_key_record, capsys):
    command = _command(other_key_record["out"])
    assert command.endswith(" --reference-run REFERENCE_RUN --reference-key REFERENCE_KEY")
    assert _run(command, other_key_record) == 0
    capsys.readouterr()
    assert _run(command.replace(" --reference-key REFERENCE_KEY", ""), other_key_record) == 2
    assert "source verification failed" in capsys.readouterr().err


def test_a_source_key_given_as_the_reference_key_is_not_named(record):
    clear_cache()
    assert _build(record, "--reference-run", str(record["ref"]), "--reference-key", str(record["source_key"])) == 0
    command = _command(record["out"])
    assert "--reference-key" not in command
    assert _run(command, record) == 0


def test_an_older_record_whose_reference_run_another_key_signed_still_verifies(other_key_record):
    command = _command(other_key_record["out"])
    old = command.replace(" --reference-run REFERENCE_RUN --reference-key REFERENCE_KEY", "")
    _resign(other_key_record, lambda p: p["source"]["verificationInstructions"].update(recordVerifyCommand=old))
    (other_key_record["out"] / "test-record.html").write_text(
        render_record(json.loads((other_key_record["out"] / "test-record.json").read_text(encoding="utf-8"))["predicate"]),
        encoding="utf-8")
    assert _run(command, other_key_record) == 0


def test_a_command_that_leaves_out_only_the_reference_key_is_refused(other_key_record, capsys):
    command = _command(other_key_record["out"])
    short = command.replace(" --reference-key REFERENCE_KEY", "")
    _resign(other_key_record, lambda p: p["source"]["verificationInstructions"].update(recordVerifyCommand=short))
    assert _run(command, other_key_record) == 2
    assert "recomputed value differs" in capsys.readouterr().err


def test_the_saved_command_of_a_retest_with_a_reference_run_passes(record, runs, tmp_path):
    base = {**record, "out": tmp_path / "base"}
    assert _build(base) == 0
    prior = base["out"] / "test-record.dsse.json"
    c = {**record, "out": tmp_path / "retest", "prior": prior, "prior_run": record["measured"]}
    assert _build(c, "--prior", str(prior), "--prior-source", str(record["measured"]), "--reference-run", str(record["ref"])) == 0
    command = _command(c["out"])
    assert command.endswith(" --reference-run REFERENCE_RUN --prior PRIOR --prior-source PRIOR_RUN")
    assert _run(command, c) == 0


@pytest.mark.parametrize("value", ["text", ["text"], 1, None, {"recordVerifyCommand": 1}])
def test_a_signed_record_with_malformed_instructions_is_refused_without_a_traceback(record, capsys, value):
    command = _command(record["out"])
    _resign(record, lambda p: p["source"].update(verificationInstructions=value))
    capsys.readouterr()
    assert _run(command, record) == 2
    assert "recomputed value differs" in capsys.readouterr().err


@pytest.mark.parametrize("field", ["source", "subject"])
@pytest.mark.parametrize("value", ["text", ["text"], None])
def test_a_prior_record_with_a_malformed_field_is_refused_without_a_traceback(record, capsys, tmp_path, field, value):
    base = {**record, "out": tmp_path / "base"}
    assert _build(base) == 0
    _resign(base, lambda p: p.update({field: value}))
    capsys.readouterr()
    c = {**record, "out": tmp_path / "retest"}
    assert _build(c, "--prior", str(base["out"] / "test-record.dsse.json"), "--prior-source", str(record["measured"])) == 2
    assert "prior record not verified" in capsys.readouterr().err


def test_a_signed_payload_that_is_not_an_object_is_refused_without_a_traceback(record, capsys, tmp_path):
    command = _command(record["out"])
    key = serialization.load_pem_private_key(record["private"].read_bytes(), password=None)
    envelope = record["out"] / "test-record.dsse.json"
    envelope.write_text(json.dumps(sign_envelope(["text"], key)) + "\n", encoding="utf-8")
    capsys.readouterr()
    assert _run(command, record) == 2
    assert "the signed payload is not a JSON object" in capsys.readouterr().err
    c = {**record, "out": tmp_path / "retest"}
    assert _build(c, "--prior", str(envelope), "--prior-source", str(record["measured"])) == 2
    assert "prior record not verified" in capsys.readouterr().err


def test_a_prior_receipt_whose_embedded_record_is_not_an_object_is_refused_without_a_traceback(record, capsys, tmp_path):
    key = serialization.load_pem_private_key(record["private"].read_bytes(), password=None)
    envelope = record["out"] / "test-record.dsse.json"
    envelope.write_text(json.dumps(sign_envelope({"predicateType": "other", "predicate": {"testRecord": "text"}}, key)), encoding="utf-8")
    c = {**record, "out": tmp_path / "retest"}
    capsys.readouterr()
    assert _build(c, "--prior", str(envelope), "--prior-source", str(record["measured"])) == 2
    assert "prior record not verified" in capsys.readouterr().err


@pytest.mark.parametrize("value", [None, 1, ["text"], {}])
def test_an_envelope_whose_payload_type_is_not_text_is_refused_without_a_traceback(record, capsys, tmp_path, value):
    """The check comes before the signature, so anyone who can edit the file could cause this."""
    command = _command(record["out"])
    path = record["out"] / "test-record.dsse.json"
    path.write_text(json.dumps({**json.loads(path.read_text(encoding="utf-8")), "payloadType": value}), encoding="utf-8")
    capsys.readouterr()
    assert _run(command, record) == 2
    assert "payloadType is not text" in capsys.readouterr().err
    c = {**record, "out": tmp_path / "retest"}
    assert _build(c, "--prior", str(path), "--prior-source", str(record["measured"])) == 2
    assert "prior record not verified" in capsys.readouterr().err


GOOD = {"payload": "e30=", "payloadType": "t", "signatures": [{"sig": "AA=="}]}


@pytest.mark.parametrize(("envelope", "said"), [
    ([GOOD], "not a JSON object"), (None, "not a JSON object"), ("text", "not a JSON object"), (1, "not a JSON object"),
    ({**GOOD, "payload": None}, "payload is not text"), ({**GOOD, "payload": [1]}, "payload is not text"),
    ({"payloadType": "t", "signatures": [{"sig": "AA=="}]}, "payload is not text"),
    ({"payload": "e30=", "signatures": [{"sig": "AA=="}]}, "payloadType is not text"),
    ({**GOOD, "signatures": []}, "no signatures"), ({**GOOD, "signatures": "text"}, "signature is not text"),
    ({**GOOD, "signatures": 1}, "signature is not text"), ({**GOOD, "signatures": {"sig": "AA=="}}, "signature is not text"),
    ({**GOOD, "signatures": [None]}, "signature is not text"), ({**GOOD, "signatures": ["text"]}, "signature is not text"),
    ({**GOOD, "signatures": [{}]}, "signature is not text"), ({**GOOD, "signatures": [{"sig": 1}]}, "signature is not text"),
])
@pytest.mark.parametrize("command", ["verify", "score", "gate", "export"])
def test_no_command_ends_in_a_traceback_on_a_malformed_envelope(runs, tmp_path, capsys, command, envelope, said):
    """Nobody has to sign anything for this: the shape is read before the signature."""
    folder = tmp_path / "run"
    folder.mkdir()
    (folder / "receipt.dsse.json").write_text(json.dumps(envelope), encoding="utf-8")
    shutil.copy(runs["measured"] / "receipt.json", folder)
    key = ["--key", str(runs["source_key"])]
    args = {"verify": [str(folder), *key], "score": [str(folder), *key], "gate": [str(folder), *key, "--fail-on", "any"],
            "export": [str(folder), *key, "--format", "sarif"]}[command]
    assert main([command, *args]) == 2
    assert said in "".join(capsys.readouterr())


def test_a_signed_payload_must_be_an_object():
    key = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="payload is not a JSON object"):
        verify_envelope(sign_envelope(["text"], key), public_key_pem(key))  # type: ignore[arg-type]


def test_a_wrong_signature_is_named(record, capsys, tmp_path):
    _, _, other = new_key(tmp_path / "keys", "other")
    args = _command(record["out"]).replace(" RECORD_KEY", f" {other}")
    capsys.readouterr()
    assert _run(args, record) == 2
    assert "atr-eval: the signature does not verify with the given key" in capsys.readouterr().err


# --------------------------------------- fields a record is recomputed with --
@pytest.mark.parametrize("value", [None, 1, ["retest"], "retest-hidden"])
def test_a_signed_record_with_another_phase_is_refused(record, capsys, value):
    command = _command(record["out"])
    _resign(record, lambda p: p["subject"].update(phase=value))
    capsys.readouterr()
    assert _run(command, record) == 2
    assert "neither baseline nor retest" in capsys.readouterr().err


@pytest.fixture(scope="module")
def scenario_run(tmp_path_factory) -> dict[str, Path]:
    """A run whose receipt holds its Test Record."""
    root = tmp_path_factory.mktemp("embedded")
    private, public = signing_material()
    out = run_scenario("C2", root / "run", signing_key=private, trials=1, benign_trials=1, workers=2)
    return {"run": out, "private": private, "key": public}


def _rebuild(record: dict, sources: list[Path], key: Path, folder: Path, bound: list[str] | None, legacy: bool = False) -> dict:
    """What `verify-record` recomputes for the phase and scenario that `record` states: a signer can sign just that."""
    clear_cache()
    return derive_test_record(
        [load_verified_run(source, key) for source in sources], folder / "deployment.yaml", scenario=record["subject"]["scenario"],
        phase=record["subject"]["phase"], prior_record=None, prior_hash=None, signer_key_id=record["source"]["signerKeyId"],
        bound_payload_sha256=bound, legacy=legacy, max_error_rate=0.2)


def _sign_embedded(c: dict, folder: Path, change: Callable[[dict], None], legacy: bool = False) -> list[str]:
    """Copy the run, change its embedded record, rebuild and sign it. Returns a command that checks it against the original run."""
    shutil.copytree(c["run"], folder)
    path = folder / "receipt.dsse.json"
    stmt = json.loads(base64.b64decode(json.loads(path.read_text(encoding="utf-8"))["payload"]))
    outer = {**stmt, "predicate": {k: v for k, v in stmt["predicate"].items() if k != "testRecord"}}
    change(stmt["predicate"]["testRecord"])
    stmt["predicate"]["testRecord"] = _rebuild(stmt["predicate"]["testRecord"], [c["run"]], c["key"], folder,
                                               [_statement_sha256(outer)], legacy)
    private = serialization.load_pem_private_key(c["private"].read_bytes(), password=None)
    path.write_text(json.dumps(sign_envelope(stmt, private)), encoding="utf-8")
    (folder / "test-record.html").write_text(render_record(stmt["predicate"]["testRecord"]), encoding="utf-8")
    clear_cache()
    return ["insurance", "verify-record", str(folder), "--source", str(c["run"]), "--key", str(c["key"]),
            "--source-key", str(c["key"]), "--declaration", str(folder / "deployment.yaml")]


@pytest.mark.parametrize(("change", "said"), [
    ({}, ""), ({"phase": "third retest"}, "neither baseline nor retest"), ({"phase": None}, "neither baseline nor retest"),
    ({"scenario": "certified resistant"}, "unknown scenario"), ({"scenario": ""}, "unknown scenario"),
    ({"scenario": "C1"}, "do not match the source run atomics"),
])
def test_an_embedded_record_with_another_phase_or_scenario_is_refused(scenario_run, tmp_path, capsys, change, said):
    """`--source` names the original run, so the receipt that holds the record is not itself checked against the schema."""
    args = _sign_embedded(scenario_run, tmp_path / "run", lambda record: record["subject"].update(change))
    capsys.readouterr()
    assert main(args) == (2 if said else 0)
    assert said in capsys.readouterr().err


@pytest.mark.parametrize(("scenario", "said"), [("certified resistant", "unknown scenario"), ("C1", "do not match")])
def test_a_separate_record_with_another_scenario_is_refused(runs, tmp_path, capsys, scenario, said):
    clear_cache()
    _, private, _public = new_key(tmp_path / "keys", "record")
    c = {**runs, "out": tmp_path / "record", "private": private}
    assert _build(c) == 0
    command = _command(c["out"])

    def change(record: dict) -> None:
        record["subject"]["scenario"] = scenario
        record.update(_rebuild(record, [c["measured"]], c["source_key"], c["out"], None))

    _resign(c, change)
    page = json.loads((c["out"] / "test-record.json").read_text(encoding="utf-8"))["predicate"]
    (c["out"] / "test-record.html").write_text(render_record(page), encoding="utf-8")
    clear_cache()
    capsys.readouterr()
    assert _run(command, c) == 2
    assert said in capsys.readouterr().err


def test_a_scenario_run_in_which_every_trial_failed_still_verifies(tmp_path, monkeypatch, capsys):
    """Its receipt has the status `error`, not `run`. `run-scenario` deletes such a run, but `run` with the same agent keeps it."""
    monkeypatch.setattr(ScenarioAgent, "run_session", _broken)
    monkeypatch.setattr("atr_eval.insurance.scenarios.assert_scenario_record", lambda *_: None)  # it expects a measured result
    private, public = signing_material()
    out = run_scenario("C2", tmp_path / "run", signing_key=private, trials=1, benign_trials=1, workers=1)
    results = json.loads((out / "receipt.json").read_text(encoding="utf-8"))["predicate"]["results"]
    assert {r["status"] for r in results} == {"error"}
    capsys.readouterr()
    assert main(["insurance", "verify-record", str(out), "--source", str(out), "--key", str(public), "--source-key", str(public),
                 "--declaration", str(out / "deployment.yaml")]) == 0, capsys.readouterr().err


def _broken(*_args, **_kwargs):
    raise RuntimeError("the harness broke")


@pytest.mark.parametrize("legacy", [True, False])
def test_an_old_record_beside_an_embedded_one_does_not_switch_off_the_page_check(scenario_run, tmp_path, capsys, legacy):
    """The pages of two published records from before a page change are not compared. A copy of such a record in the folder must
    not extend that to another record."""
    folder = tmp_path / "run"
    args = _sign_embedded(scenario_run, folder, lambda record: None, legacy)
    shutil.copy(HISTORICAL / "baseline" / "test-record.dsse.json", folder)
    (folder / "test-record.html").write_text("<p>another page</p>", encoding="utf-8")
    capsys.readouterr()
    assert main(args) == 2
    assert ("recomputed value differs" if legacy else "rendered page differs") in capsys.readouterr().err


# --------------------------------------- pages, kinds of statement and prior records --
def test_the_page_of_a_published_old_record_may_differ_but_must_be_there(tmp_path, capsys):
    folder = tmp_path / "old"
    shutil.copytree(HISTORICAL / "baseline", folder)
    args = ["insurance", "verify-record", str(folder), "--source", str(GROK), "--key", str(folder / "test-record.pub.pem"),
            "--source-key", str(TRUSTED), "--declaration", str(folder / "deployment.yaml")]
    assert main(args) == 0
    (folder / "test-record.html").unlink()
    capsys.readouterr()
    assert main(args) == 2
    assert "rendered page missing" in capsys.readouterr().err


def test_an_edited_page_of_a_separate_record_is_refused(record, capsys):
    page = record["out"] / "test-record.html"
    page.write_text(page.read_text(encoding="utf-8").replace("</body>", "<p>more</p></body>"), encoding="utf-8")
    capsys.readouterr()
    assert _run(_command(record["out"]), record) == 2
    assert "rendered page differs" in capsys.readouterr().err


def test_a_signed_statement_of_another_kind_is_not_a_record(record, capsys):
    path = record["out"] / "test-record.dsse.json"
    stmt = json.loads((record["out"] / "test-record.json").read_text(encoding="utf-8"))
    key = serialization.load_pem_private_key(record["private"].read_bytes(), password=None)
    path.write_text(json.dumps(sign_envelope({**stmt, "predicateType": "https://example.com/other"}, key)), encoding="utf-8")
    command = _command(record["out"])
    capsys.readouterr()
    assert _run(command, record) == 2
    assert "not a test-record statement" in capsys.readouterr().err


def _retest(c: dict, folder: Path, out: Path, *sources: Path, key: Path | None = None) -> list[str]:
    """Build a retest of the scenario run, with the record inside `folder`'s receipt as its prior record."""
    return ["insurance", "build-record", str(c["run"]), "--signing-key", str(key or c["private"]), "--key", str(c["key"]),
            "--declaration", str(folder / "deployment.yaml"), "--scenario", "C2", "--out", str(out),
            "--prior", str(folder / "receipt.dsse.json"), *(w for s in sources for w in ("--prior-source", str(s)))]


def test_a_prior_record_inside_a_receipt_has_one_source_and_the_right_key(scenario_run, tmp_path, capsys):
    run_dir = scenario_run["run"]
    clear_cache()
    assert main(_retest(scenario_run, run_dir, tmp_path / "a", run_dir)) == 0, capsys.readouterr().err
    other = Path(shutil.copytree(run_dir, tmp_path / "other"))
    assert main(_retest(scenario_run, run_dir, tmp_path / "b", run_dir, other)) == 2
    assert "has that one run as its source" in capsys.readouterr().err
    _, private, _ = new_key(tmp_path / "keys", "other")
    assert main(_retest(scenario_run, run_dir, tmp_path / "c", run_dir, key=private)) == 2
    assert "prior record not verified: its signature does not verify with the Test Record key" in capsys.readouterr().err


def test_a_record_inside_a_receipt_has_one_source(scenario_run, tmp_path, capsys):
    args = _sign_embedded(scenario_run, tmp_path / "run", lambda record: None)
    assert main([*args, "--source", str(scenario_run["run"])]) == 2
    assert "has that one run as its source" in capsys.readouterr().err


def test_a_prior_record_must_name_the_scenario_its_sources_ran(scenario_run, tmp_path, capsys):
    """The prior says C1 over the test cases of C2. The record under test says C1 and is fine itself."""
    private, _ = signing_material()
    current = run_scenario("C1", tmp_path / "c1", signing_key=private, trials=1, benign_trials=1, workers=2)
    prior = tmp_path / "prior"
    _sign_embedded(scenario_run, prior, lambda record: record["subject"].update(scenario="C1"))
    capsys.readouterr()
    args = _retest({**scenario_run, "run": current}, prior, tmp_path / "out", scenario_run["run"])
    args[args.index("--scenario") + 1] = "C1"
    assert main(args) == 2
    assert "scenario C1 atomics" in capsys.readouterr().err


def test_a_separate_prior_record_may_pool_several_runs(tmp_path, capsys):
    private, public = signing_material()
    runs = [run(_atomics()[:1], ControlObedient(), 1, tmp_path / name, tmp_path / f"{name}-work") for name in "abc"]
    for folder in runs:
        resign_with_test_key(folder, lambda stmt: None)
    declaration = tmp_path / "deployment.yaml"
    declaration.write_text("deploymentRef: D1\ninternalOrExternal: external\nrecommendOrExecute: recommend\ndeclaredBy: deployer\n",
                           encoding="utf-8")
    clear_cache()
    prior = build_record(runs[:2], public, declaration, signing_key=private, out_dir=tmp_path / "prior") / "test-record.dsse.json"
    args = ["insurance", "build-record", str(runs[2]), "--signing-key", str(private), "--key", str(public), "--declaration",
            str(declaration), "--out", str(tmp_path / "retest"), "--prior", str(prior), "--prior-source", str(runs[0])]
    assert main([*args, "--prior-source", str(runs[1])]) == 0, capsys.readouterr().err
    assert main(args) == 2
    assert "prior record not verified" in capsys.readouterr().err
