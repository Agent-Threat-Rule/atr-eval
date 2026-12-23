"""Steps of features/15_trust_policy_tier.feature and features/16_release_manifest_subset.feature."""

from __future__ import annotations

import pytest
from pytest_bdd import parsers, step

from atr_eval.insurance.source import SourceError, load_verified_run
from atr_eval.insurance.trust_policy import load_trust_policy
from atr_eval.release_manifest import check_release, load_release_manifest
from tests.error_runs import statement_of
from tests.trust_files import entry, manifest_file, new_key, policy_file, release

OTHER = "f" * 64


@step(parsers.parse('a trust policy that lists the run signing key with role "{role}"'))
def _ac_policy_role(ctx, tmp_path, role):
    ctx["policy"] = load_trust_policy(policy_file(tmp_path / "policy.json", entry(ctx["original"] / "signer.pub.pem", role)))


@step("a trust policy that does not list the run signing key")
def _ac_policy_unlisted(ctx, tmp_path):
    ctx["policy"] = load_trust_policy(policy_file(tmp_path / "policy.json"))


@step("a trust policy that marks the run signing key as revoked")
def _ac_policy_revoked(ctx, tmp_path):
    listed = entry(ctx["original"] / "signer.pub.pem", "atr-witness", revoked=True)
    ctx["policy"] = load_trust_policy(policy_file(tmp_path / "policy.json", listed))


@step(parsers.re(r"the run is loaded with that trust policy(?P<external> and external trust)?$"))
def _ac_load_with_policy(ctx, external):
    run = ctx["original"]
    ctx["load"] = lambda: load_verified_run(run, run / "signer.pub.pem", external_trust=bool(external), trust_policy=ctx["policy"])


@step(parsers.parse('its trust tier is "{tier}"'))
def _ac_tier(ctx, tier):
    assert ctx["load"]().trust_tier == tier


@step("it is refused because the key is revoked")
def _ac_revoked(ctx):
    with pytest.raises(SourceError, match="revoked"):
        ctx["load"]()


def _manifest(ctx, tmp_path, **changes):
    key, _, public = new_key(tmp_path, "publisher")
    path = manifest_file(tmp_path / "manifest.json", key, release(statement_of(ctx["original"]), **changes))
    ctx["manifest"] = load_release_manifest(path, public)


@step("a signed release manifest that lists its runner and this verifier")
def _ac_manifest(ctx, tmp_path):
    _manifest(ctx, tmp_path)


@step("a signed release manifest that lists another runner")
def _ac_manifest_other(ctx, tmp_path):
    _manifest(ctx, tmp_path, runnerDigest=OTHER, libraryDigests=[OTHER])


@step("the run is checked against that release manifest")
def _ac_check_manifest(ctx):
    ctx["check"] = check_release(statement_of(ctx["original"]), ctx["manifest"])


@step("the run is checked against an atomic set digest it does not have")
def _ac_check_set(ctx):
    ctx["check"] = check_release(statement_of(ctx["original"]), expect_set=OTHER)


@step(parsers.re(r'the (?P<which>runner|verifier|library) status is "(?P<status>[^"]+)"'))
def _ac_status(ctx, which, status):
    assert getattr(ctx["check"], f"{which}_status") == status


@step("the check passes")
def _ac_check_passes(ctx):
    assert ctx["check"].problems == []


@step("the check fails")
def _ac_check_fails(ctx):
    assert ctx["check"].problems
