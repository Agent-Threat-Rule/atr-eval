"""A reader's trust policy decides the trust tier of a signing key, and nothing the signer supplies can raise it."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from atr_eval.cli import main as cli_main
from atr_eval.insurance.record import build_record, embed_in_receipt, verify_record
from atr_eval.insurance.source import SourceError, clear_cache, load_verified_run
from atr_eval.insurance.trust_policy import (
    TrustPolicyError,
    evaluate_trust_tier,
    load_trust_policy,
)
from atr_eval.receipt import sign_envelope
from tests.error_runs import Flaky, resign, run_flaky, statement_of
from tests.trust_files import entry, new_key, policy_file

DECLARATION = {"internalOrExternal": "external", "recommendOrExecute": "execute"}


@pytest.fixture(scope="module")
def signed_run(tmp_path_factory) -> Path:
    return run_flaky(tmp_path_factory.mktemp("run"), Flaky(), trials=1)


@pytest.fixture
def run_dir(signed_run, tmp_path) -> Path:
    clear_cache()
    return Path(shutil.copytree(signed_run, tmp_path / "run"))


def _again(run_dir: Path, tmp_path: Path, name: str) -> Path:
    """A second, separate run, signed with a key of its own."""
    other = run_flaky(tmp_path / name, Flaky(), trials=1)
    resign(other, lambda stmt: None)
    return other


@pytest.mark.parametrize(("role", "tier", "trusted"), [
    ("atr-witness", "witnessed-atr-key", True), ("auditor", "auditor-key", True), ("enterprise-org", "org-key", True),
    ("enterprise-self", "self-signed", False), ("release-signer", "self-signed", False), ("log-operator", "self-signed", False),
])
def test_the_role_in_the_policy_gives_the_tier(tmp_path, role, tier, trusted):
    _, _, public = new_key(tmp_path, "signer")
    found = evaluate_trust_tier(public, load_trust_policy(policy_file(tmp_path / "p.json", entry(public, role))))
    assert (found.trust_tier, found.trusted, found.role) == (tier, trusted, role)


def test_an_unlisted_key_is_self_signed_and_a_revoked_one_untrusted(tmp_path):
    _, _, public = new_key(tmp_path, "signer")
    _, _, other = new_key(tmp_path, "other")
    assert evaluate_trust_tier(public, None).trust_tier == "not-evaluated"
    unlisted = load_trust_policy(policy_file(tmp_path / "a.json", entry(other, "atr-witness")))
    assert evaluate_trust_tier(public, unlisted).trust_tier == "self-signed"
    revoked = load_trust_policy(policy_file(tmp_path / "b.json", entry(public, "atr-witness", revoked=True)))
    assert evaluate_trust_tier(public, revoked).trust_tier == "untrusted"


@pytest.mark.parametrize(("change", "message"), [
    ({"revoked": "true"}, "not true or false"), ({"revoked": 1}, "not true or false"), ({"revokd": True}, "unknown field"),
    ({"role": "admin"}, "unknown role"), ({"role": ["auditor"]}, "unknown role"), ({"publicKeySha256": "A" * 64}, "64 lowercase"),
    ({"publicKeySha256": "a" * 64 + "\n"}, "64 lowercase"), ({"keyId": ""}, "keyId"), ({"org": 3}, "org"),
])
def test_a_malformed_key_entry_is_refused(tmp_path, change, message):
    _, _, public = new_key(tmp_path, "signer")
    with pytest.raises(TrustPolicyError, match=message):
        load_trust_policy(policy_file(tmp_path / "p.json", {**entry(public), **change}))


def test_a_malformed_policy_is_refused(tmp_path):
    _, _, public = new_key(tmp_path, "signer")
    with pytest.raises(TrustPolicyError, match="more than once"):
        load_trust_policy(policy_file(tmp_path / "p.json", entry(public), entry(public, revoked=True)))
    with pytest.raises(TrustPolicyError, match="unknown field"):
        load_trust_policy(policy_file(tmp_path / "p.json", revokedKeys=[]))
    for text in ("[]", "{", "{}", '{"policyVersion": "9", "keys": []}', '{"policyVersion": "0.1", "keys": {}}',
                 '{"policyVersion": "0.1", "keys": ["x"]}'):
        (tmp_path / "p.json").write_text(text, encoding="utf-8")
        with pytest.raises(TrustPolicyError):
            load_trust_policy(tmp_path / "p.json")
    with pytest.raises(TrustPolicyError, match="not readable"):
        load_trust_policy(tmp_path)


def test_a_signed_policy_needs_the_right_key(tmp_path):
    key, _, public = new_key(tmp_path, "policy")
    _, _, other = new_key(tmp_path, "other")
    signed = policy_file(tmp_path / "signed.json", entry(other), signer=key)
    plain = policy_file(tmp_path / "plain.json", entry(other))
    assert load_trust_policy(signed, policy_signer_key=public) == load_trust_policy(plain)
    with pytest.raises(TrustPolicyError, match="does not verify"):
        load_trust_policy(signed, policy_signer_key=other)
    with pytest.raises(TrustPolicyError, match="give the key"):
        load_trust_policy(signed)
    with pytest.raises(TrustPolicyError, match="not signed"):
        load_trust_policy(plain, policy_signer_key=public)
    with pytest.raises(TrustPolicyError, match="cannot be checked"):
        load_trust_policy(signed, policy_signer_key=tmp_path / "absent.pem")


def test_a_statement_of_another_kind_is_not_a_policy(tmp_path):
    key, _, public = new_key(tmp_path, "policy")
    path = tmp_path / "p.json"
    for stmt in ({"predicateType": "https://example.com/other", "predicate": {"policyVersion": "0.1", "keys": []}}, []):
        path.write_text(json.dumps(sign_envelope(stmt, key)), encoding="utf-8")
        with pytest.raises(TrustPolicyError, match="predicateType"):
            load_trust_policy(path, policy_signer_key=public)
    path.write_text(json.dumps({"payload": "e30=", "signatures": ["x"]}), encoding="utf-8")
    with pytest.raises(TrustPolicyError, match="cannot be checked"):
        load_trust_policy(path, policy_signer_key=public)


def test_the_source_cache_does_not_mix_policies(run_dir, tmp_path):
    public = run_dir / "signer.pub.pem"
    policies = [load_trust_policy(policy_file(tmp_path / "a.json")),
                load_trust_policy(policy_file(tmp_path / "b.json", entry(public, "atr-witness"))), None]
    loaded = [load_verified_run(run_dir, public, trust_policy=policy) for policy in policies]
    assert [v.trust_tier for v in loaded] == ["self-signed", "witnessed-atr-key", "not-evaluated"]
    revoked = load_trust_policy(policy_file(tmp_path / "c.json", entry(public, revoked=True)))
    with pytest.raises(SourceError, match="revoked"):
        load_verified_run(run_dir, public, trust_policy=revoked)


# --- atr-eval verify ---

def _verify(capsys, *args) -> tuple[int, str]:
    capsys.readouterr()
    code = cli_main(["verify", *map(str, args)])
    return code, "".join(capsys.readouterr())


def test_verify_without_a_policy_prints_nothing_about_one(run_dir, capsys):
    code, out = _verify(capsys, run_dir)
    assert code == 0
    assert out.splitlines()[-1] == "self-key check"
    assert not any(word in out for word in ("trust policy", "trust tier", "runner", "library", "not-checked", "not-evaluated"))


def test_the_policy_decides_the_final_line_of_verify(run_dir, tmp_path, capsys):
    public = run_dir / "signer.pub.pem"
    _, _, other = new_key(tmp_path, "other")
    listed = policy_file(tmp_path / "listed.json", entry(public))
    code, out = _verify(capsys, run_dir, "--trust-policy", listed)
    assert code == 0
    assert "trust tier of the signing key: org-key" in out
    assert load_trust_policy(listed).digest in out
    assert out.splitlines()[-1] == "verified with trusted key"
    code, out = _verify(capsys, run_dir, "--trust-policy", policy_file(tmp_path / "unlisted.json", entry(other)))
    assert (code, out.splitlines()[-1]) == (0, "self-key check")
    revoked = policy_file(tmp_path / "revoked.json", entry(public, revoked=True))
    for extra in ([], ["--signature-only"]):
        code, out = _verify(capsys, run_dir, "--trust-policy", revoked, *extra)
        assert (code, out.splitlines()[-1]) == (1, "verification failed")


def test_a_key_given_with_key_is_not_trusted_unless_the_policy_lists_it(run_dir, tmp_path, capsys):
    key_copy = shutil.copy(run_dir / "signer.pub.pem", tmp_path / "given.pem")
    _, _, other = new_key(tmp_path, "other")
    shutil.copy(other, run_dir / "signer.pub.pem")  # so the key given counts as another key than the folder's
    assert _verify(capsys, run_dir, "--key", key_copy)[1].splitlines()[-1] == "verified with trusted key"
    out = _verify(capsys, run_dir, "--key", key_copy, "--trust-policy", policy_file(tmp_path / "p.json", entry(other)))[1]
    assert out.splitlines()[-1] == "self-key check"


def test_flags_that_cannot_be_used_are_refused(run_dir, tmp_path, capsys):
    key, _, public = new_key(tmp_path, "policy")
    signed = policy_file(tmp_path / "signed.json", signer=key)
    plain = policy_file(tmp_path / "plain.json")
    for args, message in [
        (["--trust-policy-key", public], "needs --trust-policy"),
        (["--trust-policy", signed], "is signed"),
        (["--trust-policy", plain, "--trust-policy-key", public], "not signed"),
        (["--trust-policy", tmp_path / "absent.json"], "not readable"),
    ]:
        code, out = _verify(capsys, run_dir, *args)
        assert code == 2
        assert message in out


def test_the_run_folder_cannot_supply_the_policy_or_its_key(run_dir, tmp_path, capsys):
    key, _, public = new_key(tmp_path, "policy")
    inside = policy_file(run_dir / "policy.json", entry(run_dir / "signer.pub.pem", "atr-witness"))
    code, out = _verify(capsys, run_dir, "--trust-policy", inside)
    assert code == 2
    assert "is inside" in out
    signed = policy_file(tmp_path / "signed.json", signer=key)
    code, out = _verify(capsys, run_dir, "--trust-policy", signed, "--trust-policy-key", shutil.copy(public, run_dir / "policy.pem"))
    assert code == 2
    assert "is inside" in out


def test_a_policy_signed_with_the_key_it_vouches_for_is_refused(run_dir, tmp_path, capsys):
    key, _, public = new_key(tmp_path / "keys", "signer")
    stmt = statement_of(run_dir)
    (run_dir / "receipt.dsse.json").write_text(json.dumps(sign_envelope(stmt, key)), encoding="utf-8")
    shutil.copy(public, run_dir / "signer.pub.pem")
    signed = policy_file(tmp_path / "p.json", entry(public, "atr-witness"), signer=key)
    code, out = _verify(capsys, run_dir, "--trust-policy", signed, "--trust-policy-key", public)
    assert code == 2
    assert "same key as what is being checked" in out


def test_verify_says_when_the_policy_and_its_key_came_together(run_dir, tmp_path, capsys):
    key, _, public = new_key(tmp_path / "keys", "policy")
    beside = policy_file(tmp_path / "keys" / "p.json", signer=key)
    apart = policy_file(tmp_path / "p.json", signer=key)
    assert "lies in the same folder" in _verify(capsys, run_dir, "--trust-policy", beside, "--trust-policy-key", public)[1]
    code, out = _verify(capsys, run_dir, "--trust-policy", apart, "--trust-policy-key", public)
    assert code == 0
    assert "signed by key" in out
    assert "same folder" not in out


# --- Test Records ---

def _verify_args(dest: Path, sources: list[Path], record_key: Path, declaration: Path, *extra) -> list[str]:
    args = ["insurance", "verify-record", dest, "--key", record_key, "--source-key", sources[0] / "signer.pub.pem",
            "--declaration", declaration, *extra]
    return [str(a) for a in args] + [str(a) for source in sources for a in ("--source", source)]


@pytest.fixture
def declaration(tmp_path) -> Path:
    path = tmp_path / "declaration.yaml"
    path.write_text(json.dumps(DECLARATION), encoding="utf-8")
    return path


def test_a_record_does_not_depend_on_the_policy_it_was_built_or_checked_with(run_dir, tmp_path, declaration, capsys):
    _, private, public = new_key(tmp_path, "record")
    _, _, other = new_key(tmp_path, "other")
    source_key = run_dir / "signer.pub.pem"
    listed = policy_file(tmp_path / "listed.json", entry(source_key))
    unlisted = policy_file(tmp_path / "unlisted.json", entry(other, "atr-witness"))
    build = ["insurance", "build-record", run_dir, "--signing-key", private, "--key", source_key, "--declaration", declaration]
    assert cli_main([str(a) for a in [*build, "--out", tmp_path / "plain"]]) == 0
    assert "trust" not in capsys.readouterr().out
    assert cli_main([str(a) for a in [*build, "--out", tmp_path / "with", "--trust-policy", listed]]) == 0
    assert "trust tier of the source key: org-key" in capsys.readouterr().out
    for name in ("test-record.dsse.json", "test-record.html"):
        assert (tmp_path / "plain" / name).read_bytes() == (tmp_path / "with" / name).read_bytes()
    verify = _verify_args(tmp_path / "with", [run_dir], public, declaration)
    assert cli_main(verify) == 0
    assert capsys.readouterr().out == "test record: signature ok; recomputed value matches\n"
    for policy, tier in ((listed, "org-key"), (unlisted, "self-signed")):
        assert cli_main([*verify, "--trust-policy", str(policy)]) == 0
        out = capsys.readouterr().out
        assert f"trust tier of the source key: {tier}" in out
        assert "trust tier of the Test Record key: self-signed" in out


def test_external_trust_cannot_contradict_the_policy(run_dir, tmp_path, declaration, capsys):
    _, private, public = new_key(tmp_path, "record")
    _, _, other = new_key(tmp_path, "other")
    source_key = Path(shutil.copy(run_dir / "signer.pub.pem", tmp_path / "source.pem"))
    shutil.copy(other, run_dir / "signer.pub.pem")
    unlisted = policy_file(tmp_path / "unlisted.json", entry(other))
    listed = policy_file(tmp_path / "listed.json", entry(source_key))
    kwargs = {"signing_key": private, "external_trust": True, "out_dir": tmp_path / "record"}
    with pytest.raises(SourceError, match="does not list it"):
        build_record(run_dir, source_key, DECLARATION, trust_policy=load_trust_policy(unlisted), **kwargs)
    dest = build_record(run_dir, source_key, DECLARATION, trust_policy=load_trust_policy(listed), **kwargs)
    verify = [*_verify_args(dest, [run_dir], public, declaration, "--external-trust"), "--source-key", str(source_key)]
    assert cli_main(verify) == 0  # the command the record gives, without a policy
    capsys.readouterr()
    assert cli_main([*verify, "--trust-policy", str(unlisted)]) == 0
    out = capsys.readouterr().out
    assert "trust tier of the source key: self-signed" in out
    assert "your trust policy does not" in out


def test_a_revoked_key_is_refused_wherever_it_signed(run_dir, tmp_path):
    _, private, public = new_key(tmp_path, "record")
    source_key = run_dir / "signer.pub.pem"
    dest = build_record(run_dir, None, DECLARATION, signing_key=private, out_dir=tmp_path / "record")
    for revoked in (public, source_key):
        policy = load_trust_policy(policy_file(tmp_path / "p.json", entry(revoked, revoked=True)))
        with pytest.raises(SourceError, match="revoked"):
            build_record(run_dir, None, DECLARATION, signing_key=private, out_dir=tmp_path / "x", trust_policy=policy)
        with pytest.raises(SourceError, match="revoked"):
            verify_record(dest, [run_dir], public, source_key, declaration=DECLARATION, trust_policy=policy)
    assert not (tmp_path / "x").exists()


def test_a_revoked_key_of_a_later_source_or_the_reference_run_is_refused(run_dir, tmp_path):
    _, private, _ = new_key(tmp_path, "record")
    second = _again(run_dir, tmp_path, "second")
    policy = load_trust_policy(policy_file(tmp_path / "p.json", entry(second / "signer.pub.pem", revoked=True)))
    with pytest.raises(SourceError, match="source signing key: .*revoked"):
        build_record([run_dir, second], None, DECLARATION, signing_key=private, out_dir=tmp_path / "x", trust_policy=policy)
    source_key = Path(shutil.copy(run_dir / "signer.pub.pem", tmp_path / "source.pem"))
    shutil.copy(second / "signer.pub.pem", run_dir / "signer.pub.pem")  # the folder key checks the reference run
    with pytest.raises(SourceError, match="reference run signing key: .*revoked"):
        build_record(run_dir, source_key, DECLARATION, signing_key=private, out_dir=tmp_path / "x", trust_policy=policy,
                     reference_run=second)


def test_a_revoked_key_behind_a_prior_record_is_refused(run_dir, tmp_path):
    _, private, public = new_key(tmp_path, "record")
    first = _again(run_dir, tmp_path, "first")
    old_key = first / "signer.pub.pem"
    base = build_record(first, None, DECLARATION, signing_key=private, out_dir=tmp_path / "base")
    policy = load_trust_policy(policy_file(tmp_path / "p.json", entry(old_key, revoked=True)))
    prior = {"prior_dsse": base / "test-record.dsse.json", "prior_sources": [first]}
    from atr_eval.insurance.record import _load_prior
    with pytest.raises(SourceError, match="revoked"):
        _load_prior(prior["prior_dsse"], public, old_key, [first], DECLARATION, external_trust=False, scenario="not_stated",
                    trust_policy=policy)
    second = run_flaky(tmp_path / "second", Flaky(), trials=1)
    shared = second / "signer.pub.pem"
    third = run_flaky(tmp_path / "third", Flaky(), trials=1)
    base = build_record(second, None, DECLARATION, signing_key=private, out_dir=tmp_path / "base2")
    prior = {"prior_dsse": base / "test-record.dsse.json", "prior_sources": [second]}
    dest = build_record(third, shared, DECLARATION, signing_key=private, out_dir=tmp_path / "retest", **prior)
    fine = load_trust_policy(policy_file(tmp_path / "q.json", entry(shared)))
    verify_record(dest, [third], public, shared, declaration=DECLARATION, trust_policy=fine, **prior)


def test_a_record_inside_a_receipt_is_checked_against_the_policy_too(run_dir, tmp_path):
    key, private, public = new_key(tmp_path, "record")
    stmt = statement_of(run_dir)
    (run_dir / "receipt.dsse.json").write_text(json.dumps(sign_envelope(stmt, key)), encoding="utf-8")
    shutil.copy(public, run_dir / "signer.pub.pem")
    embed_in_receipt(run_dir, None, DECLARATION, signing_key=private, scenario="not_stated")
    listed = load_trust_policy(policy_file(tmp_path / "listed.json", entry(public)))
    verify_record(run_dir, [run_dir], public, declaration=DECLARATION)
    verify_record(run_dir, [run_dir], public, declaration=DECLARATION, trust_policy=listed)
    revoked = load_trust_policy(policy_file(tmp_path / "revoked.json", entry(public, revoked=True)))
    with pytest.raises(SourceError, match="revoked"):
        verify_record(run_dir, [run_dir], public, declaration=DECLARATION, trust_policy=revoked)
