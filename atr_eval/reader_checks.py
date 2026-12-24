"""The optional checks a reader adds to `verify` and `verify-record`: a trust policy, a release manifest, an expected set.

Everything here is chosen by the reader and nothing here changes a receipt or a record. With none of the flags, nothing is
checked and nothing is printed.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .atomics import Atomic, all_versions
from .insurance.trust_policy import (
    SELF_SIGNED,
    UNTRUSTED,
    TrustEvaluation,
    TrustPolicy,
    TrustPolicyError,
    evaluate_trust_tier,
    is_sha256,
    load_trust_policy,
    public_key_sha256,
    require_role,
)
from .release_manifest import check_release, load_release_manifest
from .verify import verified_statement


def add_policy_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--trust-policy", type=Path,
                        help="your own list of trusted keys (JSON, or signed); gives the signing key a trust tier and refuses a revoked key")
    parser.add_argument("--trust-policy-key", type=Path, help="the public key that signed the trust policy, when it is signed")


def add_release_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--release-manifest", type=Path,
                        help="a signed list of releases; fails when the runner, or this copy of atr-eval, is not an active one")
    parser.add_argument("--manifest-key", type=Path, help="the public key that signed the release manifest")
    parser.add_argument("--expect-set", metavar="SHA256", help="fail unless the receipt's atomicSet digest is this one")


@dataclass(frozen=True)
class ReaderChecks:
    policy: TrustPolicy | None = None
    manifest: dict | None = None
    expect_set: str | None = None
    origin: tuple[str, ...] = ()  # where the policy and the manifest came from, for the output

    @property
    def active(self) -> bool:
        return self.policy is not None or self.manifest is not None or self.expect_set is not None


def load_checks(args: argparse.Namespace, received: list[Path], signing_keys: list[Path]) -> ReaderChecks:
    """Read the flags, before anything else is checked. `received` are the folders under test and `signing_keys` the keys
    they are checked with: neither may also supply the trust policy, the release manifest or the key of either."""
    policy_path, policy_key = args.trust_policy, args.trust_policy_key
    manifest_path, manifest_key = getattr(args, "release_manifest", None), getattr(args, "manifest_key", None)
    expect_set, log_key = getattr(args, "expect_set", None), getattr(args, "log_key", None)
    if policy_key is not None and policy_path is None:
        raise TrustPolicyError("--trust-policy-key needs --trust-policy")
    if (manifest_path is None) != (manifest_key is None):
        raise TrustPolicyError("--release-manifest and --manifest-key need each other")
    if expect_set is not None and not is_sha256(expect_set):
        raise TrustPolicyError("--expect-set must be a sha256 digest: 64 lowercase hex characters")
    for path in (policy_path, policy_key, manifest_path, manifest_key):
        _refuse_received(path, received)
    origin: list[str] = []
    policy = manifest = None
    if policy_path is not None:
        policy = load_trust_policy(policy_path, policy_signer_key=policy_key)
        signed = _signed_by("trust policy", policy_path, policy_key, signing_keys) if policy_key else "not signed, taken as your own"
        origin.append(f"trust policy: digest {policy.digest}; {signed}")
    if policy is not None and log_key is not None:
        require_role(policy, log_key, "log-operator", "the --log-key")
        origin.append(f"log key: {public_key_sha256(log_key)} (listed as log-operator in your trust policy)"
                      + _also_signed(log_key, policy_key, signing_keys))
    if manifest_path is not None and manifest_key is not None:
        manifest = load_release_manifest(manifest_path, manifest_key, trust_policy=policy)
        signed = _signed_by("release manifest", manifest_path, manifest_key, signing_keys)
        listed = "listed as release-signer in your trust policy" if policy else "not checked against a trust policy"
        origin.append(f"release manifest: {signed} ({listed})")
    return ReaderChecks(policy, manifest, expect_set, tuple(origin))


def _refuse_received(path: Path | None, received: list[Path]) -> None:
    if path is None:
        return
    for folder in received:
        if path.resolve().is_relative_to(folder.resolve()):
            raise TrustPolicyError(f"{path} is inside {folder}, which is what is being checked: use a file you got another way")


def _also_signed(log_key: Path, policy_key: Path | None, signing_keys: list[Path]) -> str:
    """What else the log key signed. A policy may list such a key, but then the log is not an independent witness of it."""
    sha = public_key_sha256(log_key)
    signed = [what for what, keys in (("what is being checked", signing_keys), ("the trust policy", [policy_key] if policy_key else []))
              if any(public_key_sha256(key) == sha for key in keys)]
    return f"; the same key also signed {' and '.join(signed)}, so this log is not independent of it" if signed else ""


def _signed_by(what: str, path: Path, key: Path, signing_keys: list[Path]) -> str:
    sha = public_key_sha256(key)
    if any(public_key_sha256(other) == sha for other in signing_keys):
        raise TrustPolicyError(f"the {what} is signed with the same key as what is being checked, so it says nothing about that key")
    beside = path.resolve().parent == key.resolve().parent
    return f"signed by key {sha}" + (", which lies in the same folder: compare it with a copy you got another way" if beside else "")


def check_run(checks: ReaderChecks, run_dir: Path, key: Path, trusted: bool,
              pool: Callable[[], list[Atomic]] = all_versions) -> tuple[bool, bool]:
    """Print the checks of one verified run. Returns whether they passed, and whether its key counts as trusted: with a
    policy only the policy decides that, and otherwise it is `trusted`."""
    _print_origin(checks)
    ok = True
    if checks.policy is not None:
        tier = _print_tier("signing key", key, checks.policy)
        ok, trusted = tier.trust_tier != UNTRUSTED, tier.trusted
    problems = _check_statement(checks, "", verified_statement(run_dir, key), checks.expect_set, pool)
    for line in problems:
        print(f"PROBLEM: {line}")
    return ok and not problems, trusted


def report_build(checks: ReaderChecks, source_key: Path) -> None:
    """Print the tier of a source key while a record is built. The record itself does not carry it."""
    _print_origin(checks)
    if checks.policy is not None:
        _print_tier("source key", source_key, checks.policy)


def check_record(checks: ReaderChecks, args: argparse.Namespace, record: dict) -> None:
    """Print the checks of a verified Test Record and raise if one fails. Every source is checked, and so are the runs behind
    a prior record and the reference run, whose results the record also uses."""
    _print_origin(checks)
    reference_key = getattr(args, "reference_key", None) or args.source_key  # verify-record checks the reference run with this
    if checks.policy is not None:
        _print_tier("Test Record key", args.key, checks.policy)
        source = _print_tier("source key", args.source_key, checks.policy)
        if args.reference_run:
            _print_tier("reference run key", reference_key, checks.policy)
        if not source.trusted and any(r["verified"]["trustedKey"] for r in record["source"]["receipts"]):
            print("note: whoever built the record marked the source key as trusted; your trust policy does not")
    # A prior record may cover another set, and the record says so itself, so --expect-set is only for its own sources.
    runs = [(f"source {n}", folder, args.source_key, checks.expect_set) for n, folder in enumerate(args.source, 1)]
    runs += [(f"prior source {n}", folder, args.source_key, None) for n, folder in enumerate(args.prior_source or [], 1)]
    runs += [("reference run", args.reference_run, reference_key, None)] if args.reference_run else []
    problems = []
    for label, folder, key, expect_set in runs:
        found = _check_statement(checks, f"{label}: ", verified_statement(folder, key), expect_set, all_versions)
        problems += [f"{label}: {line}" for line in found]
    if problems:
        raise TrustPolicyError("; ".join(problems))


def _check_statement(checks: ReaderChecks, label: str, stmt: dict, expect_set: str | None,
                     pool: Callable[[], list[Atomic]]) -> list[str]:
    if checks.manifest is None and expect_set is None:
        return []
    found = check_release(stmt, checks.manifest, expect_set=expect_set, pool=pool)
    release = f" ({found.release})" if found.release else ""
    print(f"{label}runner: {found.runner_status}{release}; verifier: {found.verifier_status}; library: {found.library_status}")
    for line in found.notes:
        print(f"{label}note: {line}")
    return found.problems


def _print_origin(checks: ReaderChecks) -> None:
    for line in checks.origin:
        print(line)


def _print_tier(whose: str, key: Path, policy: TrustPolicy) -> TrustEvaluation:
    found = evaluate_trust_tier(key, policy)
    org = f", {found.org}" if found.org and found.trust_tier != SELF_SIGNED else ""
    print(f"trust tier of the {whose}: {found.trust_tier} ({found.reason}{org})")
    return found
