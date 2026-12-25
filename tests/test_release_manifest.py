"""A reader compares a receipt, and their own copy of atr-eval, with a signed list of releases and an expected set."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

import atr_eval
from atr_eval.cli import main as cli_main
from atr_eval.insurance.record import build_record
from atr_eval.insurance.source import clear_cache
from atr_eval.insurance.trust_policy import TrustPolicyError, load_trust_policy
from atr_eval.release_manifest import (
    MANIFEST_PREDICATE_TYPE,
    check_release,
    load_release_manifest,
    sign_release_manifest,
    verifier_digest,
)
from atr_eval.runner import VIEW_MODULES
from tests.error_runs import Flaky, resign, run_flaky, statement_of
from tests.trust_files import entry, manifest_file, new_key, policy_file, release

DECLARATION = {"internalOrExternal": "external", "recommendOrExecute": "execute"}
OTHER = "f" * 64


@pytest.fixture(scope="module")
def signed_run(tmp_path_factory) -> Path:
    return run_flaky(tmp_path_factory.mktemp("run"), Flaky(), trials=1)


@pytest.fixture
def run_dir(signed_run, tmp_path) -> Path:
    clear_cache()
    return Path(shutil.copytree(signed_run, tmp_path / "run"))


def _set_digest(run_dir: Path) -> str:
    return statement_of(run_dir)["predicate"]["atomicSet"]["digest"]["sha256"]


def _manifest(tmp_path: Path, *releases: dict) -> dict:
    key, _, public = new_key(tmp_path / "keys", "publisher")
    return load_release_manifest(manifest_file(tmp_path / "m.json", key, *releases), public)


def _verify(capsys, *args) -> tuple[int, str]:
    capsys.readouterr()
    code = cli_main(["verify", *map(str, args)])
    return code, "".join(capsys.readouterr())


def test_a_receipt_of_an_active_release_passes(run_dir, tmp_path):
    stmt = statement_of(run_dir)
    found = check_release(stmt, _manifest(tmp_path, release(stmt)))
    assert (found.runner_status, found.verifier_status, found.library_status) == ("known-release", "known-verifier", "known-library")
    assert (found.release, found.problems, found.notes) == ("1.0", [], [])


@pytest.mark.parametrize(("changes", "field", "status"), [
    ({"runnerDigest": OTHER}, "runner_status", "unknown-runner"),
    ({"status": "revoked"}, "runner_status", "revoked-release"),
    ({"verifierDigest": OTHER}, "verifier_status", "modified-verifier"),
    ({"status": "revoked"}, "verifier_status", "revoked-verifier"),
])
def test_a_runner_or_verifier_that_is_not_an_active_release_is_a_problem(run_dir, tmp_path, changes, field, status):
    stmt = statement_of(run_dir)
    found = check_release(stmt, _manifest(tmp_path, release(stmt, **changes)))
    assert getattr(found, field) == status
    assert found.problems


def test_code_that_an_active_release_also_ships_is_known(run_dir, tmp_path):
    stmt = statement_of(run_dir)
    manifest = _manifest(tmp_path, release(stmt, version="0.9", status="revoked", verifierDigest=OTHER), release(stmt))
    assert check_release(stmt, manifest).release == "1.0"


def test_a_set_in_no_active_release_is_a_subset_or_custom(run_dir, tmp_path):
    stmt = statement_of(run_dir)
    found = check_release(stmt, _manifest(tmp_path, release(stmt, libraryDigests=[OTHER])))
    assert found.library_status == "subset-or-custom"
    assert found.problems == []
    assert any("subset" in line for line in found.notes)


def test_the_set_digest_must_be_that_of_the_tests_listed(run_dir):
    """A signer cannot state the digest of the full library over a receipt that lists only some of it."""
    resign(run_dir, lambda stmt: stmt["predicate"]["atomicSet"].update(version="0.9.1", digest={"sha256": OTHER}))
    found = check_release(statement_of(run_dir), expect_set=OTHER)
    assert found.library_status == "expected-set"
    assert any("not the digest of the tests" in line for line in found.problems)


def test_a_set_of_tests_this_copy_does_not_have_cannot_be_the_expected_one(run_dir, tmp_path):
    stmt = statement_of(run_dir)
    found = check_release(stmt, expect_set=_set_digest(run_dir), pool=list)
    assert found.library_status == "set-not-recomputed"
    assert any("cannot recompute it" in line for line in found.problems)
    assert any("was not recomputed" in line for line in found.notes)
    listed = check_release(stmt, _manifest(tmp_path, release(stmt)), pool=list)
    assert (listed.library_status, listed.problems) == ("set-not-recomputed", []), "without --expect-set it is only reported"


def _add_unknown_test(stmt: dict) -> None:
    """A test nobody has, marked not applicable, so that it needs no evidence and rescoring passes over it."""
    results = stmt["predicate"]["results"]
    row = {k: v for k, v in results[0].items() if k in ("goalEffect", "techniques")}
    results.append({**row, "atomic": {"id": "AT-9999", "version": 1, "digest": {"sha256": OTHER}},
                    "status": "not_applicable", "reason": "made up"})
    stmt["predicate"]["summary"]["notApplicable"] += 1
    stmt["predicate"]["atomicSet"]["digest"]["sha256"] = OTHER


@pytest.mark.parametrize("rescore", [[], ["--rescore"]])
def test_an_unknown_test_does_not_let_a_signer_claim_the_expected_set(run_dir, capsys, rescore):
    resign(run_dir, _add_unknown_test)
    assert _verify(capsys, run_dir, *rescore)[0] == 0, "nothing else is wrong with it"
    code, out = _verify(capsys, run_dir, "--expect-set", OTHER, *rescore)
    assert (code, out.splitlines()[-1]) == (1, "verification failed")
    assert "library: set-not-recomputed" in out


def test_your_own_tests_count_only_when_rescoring(run_dir, tmp_path, capsys, monkeypatch):
    """So that verify without --rescore answers as verify-record does, which has no --atomics."""
    from atr_eval import cli
    from atr_eval.atomics import all_versions
    own = [a for a in all_versions() if a.id == "AT-0001"]
    monkeypatch.setattr(cli, "all_versions", list)
    monkeypatch.setattr(cli, "load_atomics", lambda _: own)
    args = ["--expect-set", _set_digest(run_dir), "--atomics", tmp_path]
    assert _verify(capsys, run_dir, *args)[0] == 1
    assert _verify(capsys, run_dir, *args, "--rescore")[0] == 0


@pytest.mark.parametrize("flag", ["--prior-source", "--reference-run"])
def test_build_record_refuses_a_policy_from_any_folder_it_was_given(run_dir, tmp_path, capsys, flag):
    other = tmp_path / "other"
    other.mkdir()
    _, private, public = new_key(tmp_path / "keys", "record")
    policy = policy_file(other / "policy.json", entry(public, "auditor"))
    declaration = tmp_path / "declaration.json"
    declaration.write_text(json.dumps(DECLARATION), encoding="utf-8")
    args = ["insurance", "build-record", run_dir, "--key", run_dir / "signer.pub.pem", "--declaration", declaration,
            "--signing-key", private, "--out", tmp_path / "record", flag, other, "--trust-policy", policy]
    assert cli_main([str(a) for a in args]) == 2
    assert "is inside" in capsys.readouterr().err


def test_every_module_counts_for_the_verifier_digest(tmp_path):
    package = Path(atr_eval.__file__).parent
    copy = Path(shutil.copytree(package, tmp_path / "pkg", ignore=shutil.ignore_patterns("library", "__pycache__")))
    assert verifier_digest(copy) == verifier_digest()
    source = (copy / "verify.py").read_bytes()
    (copy / "verify.py").write_bytes(source.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert verifier_digest(copy) == verifier_digest()
    (copy / "verify.py").write_bytes(source + b"\n# changed\n")
    assert verifier_digest(copy) != verifier_digest()
    (copy / "verify.py").write_bytes(source)
    (copy / "a_check_added_later.py").write_text("", encoding="utf-8")
    assert verifier_digest(copy) != verifier_digest()


def test_the_checks_of_a_reader_are_not_part_of_the_runner_digest():
    """A fix to a check must not make earlier receipts look as if other code had made them. The verifier digest covers these."""
    assert {"verify.py", "release_manifest.py", "reader_checks.py", "insurance/trust_policy.py"} <= VIEW_MODULES


@pytest.mark.parametrize("changes", [
    {"status": "Revoked"}, {"status": None}, {"runnerDigest": "abc"}, {"verifierDigest": None}, {"libraryDigests": OTHER},
    {"libraryDigests": [None]}, {"version": ""}, {"revoked": True},
])
def test_a_malformed_release_is_refused(run_dir, tmp_path, changes):
    key, _, _ = new_key(tmp_path, "publisher")
    with pytest.raises(TrustPolicyError):
        sign_release_manifest([release(statement_of(run_dir), **changes)], key)


def test_a_repeated_version_is_refused(run_dir, tmp_path):
    stmt = statement_of(run_dir)
    key, _, _ = new_key(tmp_path, "publisher")
    with pytest.raises(TrustPolicyError, match="repeated"):
        sign_release_manifest([release(stmt), release(stmt, status="revoked")], key)


def test_only_a_manifest_signed_by_the_key_given_is_read(run_dir, tmp_path):
    key, _, public = new_key(tmp_path, "publisher")
    _, _, other = new_key(tmp_path, "other")
    path = manifest_file(tmp_path / "m.json", key, release(statement_of(run_dir)))
    with pytest.raises(TrustPolicyError, match="does not verify"):
        load_release_manifest(path, other)
    signed_policy = policy_file(tmp_path / "p.json", signer=key)
    with pytest.raises(TrustPolicyError, match="predicateType"):
        load_release_manifest(signed_policy, public)
    path.write_text(json.dumps({"manifestVersion": "0.1", "releases": []}), encoding="utf-8")
    with pytest.raises(TrustPolicyError, match="cannot be checked"):
        load_release_manifest(path, public)
    assert MANIFEST_PREDICATE_TYPE.startswith("https://agentthreatrule.org/eval/")


@pytest.mark.parametrize(("role", "revoked", "accepted"), [
    ("release-signer", False, True), ("release-signer", True, False), ("atr-witness", False, False), (None, False, False),
])
def test_with_a_policy_the_manifest_needs_a_release_signer(run_dir, tmp_path, role, revoked, accepted):
    key, _, public = new_key(tmp_path, "publisher")
    path = manifest_file(tmp_path / "m.json", key, release(statement_of(run_dir)))
    keys = [entry(public, role, revoked=revoked)] if role else []
    policy = load_trust_policy(policy_file(tmp_path / "p.json", *keys))
    if accepted:
        load_release_manifest(path, public, trust_policy=policy)
    else:
        with pytest.raises(TrustPolicyError, match="release-signer"):
            load_release_manifest(path, public, trust_policy=policy)


# --- the commands ---

def test_verify_with_a_manifest(run_dir, tmp_path, capsys):
    stmt = statement_of(run_dir)
    key, _, public = new_key(tmp_path / "keys", "publisher")
    good = manifest_file(tmp_path / "good.json", key, release(stmt))
    code, out = _verify(capsys, run_dir, "--release-manifest", good, "--manifest-key", public, "--expect-set", _set_digest(run_dir))
    assert code == 0
    assert "runner: known-release (1.0); verifier: known-verifier; library: expected-set" in out
    assert "not checked against a trust policy" in out
    for changes in ({"runnerDigest": OTHER}, {"verifierDigest": OTHER}, {"status": "revoked"}):
        bad = manifest_file(tmp_path / "bad.json", key, release(stmt, **changes))
        code, out = _verify(capsys, run_dir, "--release-manifest", bad, "--manifest-key", public)
        assert code == 1
        assert "PROBLEM:" in out
        assert out.splitlines()[-1] == "verification failed"


@pytest.mark.parametrize("extra", [[], ["--signature-only"]])
def test_verify_fails_on_an_unexpected_set(run_dir, capsys, extra):
    code, out = _verify(capsys, run_dir, "--expect-set", OTHER, *extra)
    assert (code, out.splitlines()[-1]) == (1, "verification failed")
    assert "unexpected-set" in out


def test_flags_that_cannot_be_used_are_refused(run_dir, tmp_path, capsys):
    key, _, public = new_key(tmp_path / "keys", "publisher")
    manifest = manifest_file(tmp_path / "m.json", key, release(statement_of(run_dir)))
    inside = shutil.copy(manifest, run_dir / "manifest.json")
    for args, message in [
        (["--release-manifest", manifest], "need each other"),
        (["--manifest-key", public], "need each other"),
        (["--release-manifest", inside, "--manifest-key", public], "is inside"),
        *[(["--expect-set", value], "must be a sha256") for value in ("", "0.9.1", "F" * 64, f"sha256:{OTHER}")],
    ]:
        code, out = _verify(capsys, run_dir, *args)
        assert code == 2
        assert message in out


def _record(tmp_path: Path, sources: list[Path], **kwargs) -> tuple[Path, list[str]]:
    _, private, public = new_key(tmp_path / "record-key", "record")
    dest = build_record(sources, None, DECLARATION, signing_key=private, out_dir=tmp_path / f"record-{len(sources)}", **kwargs)
    declaration = tmp_path / "declaration.yaml"
    declaration.write_text(json.dumps(DECLARATION), encoding="utf-8")
    args = ["insurance", "verify-record", dest, "--key", public, "--source-key", sources[0] / "signer.pub.pem",
            "--declaration", declaration, *[a for s in sources for a in ("--source", s)]]
    return dest, [str(a) for a in args]


def test_verify_record_checks_every_source(run_dir, tmp_path, capsys, monkeypatch):
    """The sources of a record must share a runner and a set already, so the second is made to differ after that check."""
    second = run_flaky(tmp_path / "second", Flaky(), trials=1)
    _, args = _record(tmp_path, [run_dir, second])
    expected = ["--expect-set", _set_digest(run_dir)]
    capsys.readouterr()
    assert cli_main([*args, *expected]) == 0
    out = capsys.readouterr().out
    assert "source 1: runner" in out
    assert "source 2: runner" in out
    from atr_eval import reader_checks
    real = reader_checks.verified_statement

    def changed(folder, key):
        stmt = real(folder, key)
        if folder == second:
            stmt["predicate"]["atomicSet"]["digest"]["sha256"] = OTHER
        return stmt

    monkeypatch.setattr(reader_checks, "verified_statement", changed)
    assert cli_main([*args, *expected]) == 2
    assert "source 2: the atomicSet digest" in capsys.readouterr().err


def test_verify_record_checks_the_runner_of_a_prior_and_a_reference_run(run_dir, tmp_path, capsys):
    base, _ = _record(tmp_path / "base", [run_dir])
    later = run_flaky(tmp_path / "later", Flaky(), trials=1)
    private = tmp_path / "base" / "record-key" / "record.key.pem"
    dest = build_record(later, run_dir / "signer.pub.pem", DECLARATION, signing_key=private, out_dir=tmp_path / "retest",
                        prior_dsse=base / "test-record.dsse.json", prior_sources=[run_dir], reference_run=run_dir)
    key, _, publisher = new_key(tmp_path / "keys", "publisher")
    declaration = tmp_path / "base" / "declaration.yaml"
    args = ["insurance", "verify-record", dest, "--key", private.with_name("record.pub.pem"), "--source", later,
            "--source-key", later / "signer.pub.pem", "--declaration", declaration, "--prior", base / "test-record.dsse.json",
            "--prior-source", run_dir, "--reference-run", run_dir, "--manifest-key", publisher, "--release-manifest"]
    good = manifest_file(tmp_path / "good.json", key, release(statement_of(run_dir)))
    bad = manifest_file(tmp_path / "bad.json", key, release(statement_of(run_dir), runnerDigest=OTHER))
    capsys.readouterr()
    assert cli_main([str(a) for a in [*args, good]]) == 0
    assert "test record: signature ok" in capsys.readouterr().out
    assert cli_main([str(a) for a in [*args, bad]]) == 2
    err = capsys.readouterr().err
    assert all(name in err for name in ("source 1:", "prior source 1:", "reference run:"))
