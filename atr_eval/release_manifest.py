"""Compare a receipt, and this copy of atr-eval, with a signed list of released versions.

`runner.digest` and `atomicSet.digest` say which code and which tests made a receipt, but a reader cannot tell from a digest
whether that code was ever released. A release manifest, signed by whoever publishes the releases, answers that offline.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .atomics import Atomic, all_versions, atomic_set_digest, pinned
from .insurance.trust_policy import (
    TrustPolicy,
    TrustPolicyError,
    check_fields,
    is_sha256,
    public_key_sha256,
    read_json,
    signed_predicate,
)
from .paths import URI_BASE
from .receipt import sign_envelope

MANIFEST_PREDICATE_TYPE = f"{URI_BASE}/release-manifest/v0.1"
MANIFEST_VERSION = "0.1"
NOT_CHECKED = "not-checked"


@dataclass(frozen=True)
class ReleaseCheck:
    """One receipt against the manifest and the expected set. `problems` fail the check; `notes` are for the reader."""
    runner_status: str = NOT_CHECKED
    verifier_status: str = NOT_CHECKED
    library_status: str = NOT_CHECKED
    release: str | None = None
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def verifier_digest(root: Path | None = None) -> str:
    """SHA-256 over every Python file and JSON schema of the installed package. The whole package rather than a list of
    modules: a check added later is then covered without anyone having to remember it. Line endings do not count, so a
    checkout and an installed wheel of the same release agree."""
    base = root or Path(__file__).parent
    h = hashlib.sha256()
    for path in sorted([*base.rglob("*.py"), *base.glob("schemas/*.json")], key=lambda p: p.relative_to(base).as_posix()):
        body = path.read_bytes().replace(b"\r\n", b"\n")
        h.update(path.relative_to(base).as_posix().encode() + b"\0" + hashlib.sha256(body).digest())
    return h.hexdigest()


def sign_release_manifest(releases: list[dict], signing_key: Ed25519PrivateKey) -> dict:
    """The signed manifest for these releases. Refuses a list that a reader could not load."""
    predicate = _parse({"manifestVersion": MANIFEST_VERSION, "releases": releases})
    body = json.dumps(predicate, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return sign_envelope({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "atr-eval-releases", "digest": {"sha256": hashlib.sha256(body).hexdigest()}}],
        "predicateType": MANIFEST_PREDICATE_TYPE,
        "predicate": predicate,
    }, signing_key)


def load_release_manifest(path: Path, signer_key: Path, *, trust_policy: TrustPolicy | None = None) -> dict:
    """Check the signature of a manifest with the reader's key and read it. With a trust policy, that key must be listed
    there as a release-signer."""
    predicate = signed_predicate(read_json(path, "release manifest"), signer_key, MANIFEST_PREDICATE_TYPE, "release manifest")
    if trust_policy is not None:
        entry = trust_policy.find_by_sha256(public_key_sha256(signer_key))
        if entry is None or entry.revoked or entry.role != "release-signer":
            raise TrustPolicyError("the trust policy does not list the key of the release manifest as a release-signer")
    return _parse(predicate)


def _parse(predicate: dict) -> dict:
    check_fields(predicate, {"manifestVersion", "releases"}, set(), "the release manifest")
    if predicate["manifestVersion"] != MANIFEST_VERSION:
        raise TrustPolicyError(f"the release manifest has manifestVersion {predicate['manifestVersion']!r}; "
                               f"this atr-eval reads {MANIFEST_VERSION}")
    if not isinstance(predicate["releases"], list):
        raise TrustPolicyError("releases in the release manifest must be a list")
    seen: set[str] = set()
    for n, release in enumerate(predicate["releases"], 1):
        what = f"release {n} of the release manifest"
        check_fields(release, {"version", "runnerDigest", "verifierDigest", "libraryDigests", "status"}, set(), what)
        if not isinstance(release["version"], str) or not release["version"] or release["version"] in seen:
            raise TrustPolicyError(f"{what} has an invalid or repeated version")
        seen.add(release["version"])
        libraries = release["libraryDigests"]
        if not isinstance(libraries, list) or not all(map(is_sha256, [release["runnerDigest"], release["verifierDigest"], *libraries])):
            raise TrustPolicyError(f"{what} has a digest that is not 64 lowercase hex characters")
        if release["status"] not in ("active", "revoked"):
            raise TrustPolicyError(f"{what} has the status {release['status']!r}, not active or revoked")
    return predicate


def check_release(stmt: dict, manifest: dict | None = None, *, expect_set: str | None = None,
                  verifier_root: Path | None = None, pool: Callable[[], list[Atomic]] = all_versions) -> ReleaseCheck:
    """Compare a verified statement with a loaded manifest, an expected atomic set digest, or both. `pool` gives the atomics
    used to recompute the set digest from the tests the receipt lists."""
    if manifest is None and expect_set is None:
        return ReleaseCheck()
    predicate = stmt["predicate"]
    problems: list[str] = []
    notes: list[str] = []
    runner = verifier = NOT_CHECKED
    version = None
    if manifest is not None:
        runner, version = _status(manifest, "runnerDigest", _sha(predicate, "runner"), ("known-release", "revoked-release", "unknown-runner"))
        verifier, _ = _status(manifest, "verifierDigest", verifier_digest(verifier_root),
                              ("known-verifier", "revoked-verifier", "modified-verifier"))
        if runner != "known-release":
            problems.append("the runner digest of the receipt is " + ("only in a revoked release" if version else "in no release")
                            + " of the release manifest")
        if verifier != "known-verifier":
            problems.append("this copy of atr-eval is not an active release of the release manifest")
    library = _library(predicate, manifest, expect_set, problems, notes)
    if not _check_set_digest(predicate, pool(), problems, notes) and library in ("expected-set", "known-library"):
        library = "set-not-recomputed"  # the digest matches, but only the signer says that it is the digest of these tests
        if expect_set is not None:
            problems.append("the atomicSet digest is the expected one, but this copy cannot recompute it, because it does not "
                            "have every test the receipt lists")
    return ReleaseCheck(runner, verifier, library, version, problems, notes)


def _status(manifest: dict, name: str, digest: str | None, words: tuple[str, str, str]) -> tuple[str, str | None]:
    """(known, revoked or unknown, the release). Code that an active release also ships is known: a release can be
    withdrawn for a fault elsewhere in it."""
    found = [r for r in manifest["releases"] if r[name] == digest]
    active = next((r for r in found if r["status"] == "active"), None)
    if active:
        return words[0], active["version"]
    return (words[1], found[0]["version"]) if found else (words[2], None)


def _library(predicate: dict, manifest: dict | None, expect_set: str | None, problems: list[str], notes: list[str]) -> str:
    digest, name = _sha(predicate, "atomicSet"), str((predicate.get("atomicSet") or {}).get("version"))
    known = manifest is not None and any(
        digest in r["libraryDigests"] for r in manifest["releases"] if r["status"] == "active")
    if manifest is not None and not known:
        notes.append(f"the atomic set {name!r} is a subset or a custom set: its digest is in no active release")
    if expect_set is not None:
        if digest == expect_set:
            return "expected-set"
        problems.append(f"the atomicSet digest is {digest}, not the expected {expect_set}")
        return "unexpected-set"
    return "known-library" if known else "subset-or-custom"


def _check_set_digest(predicate: dict, atomics: list[Atomic], problems: list[str], notes: list[str]) -> bool:
    """The set digest is a claim of the signer. Recompute it from the tests the receipt lists, so that a receipt cannot
    name the full library and leave out the tests that went badly. Returns whether it could be recomputed."""
    listed = [result["atomic"] for result in predicate.get("results") or []]
    found = [pinned(atomics, a["id"], a["digest"]["sha256"]) for a in listed]
    if unknown := sorted(a["id"] for a, have in zip(listed, found, strict=True) if have is None):
        notes.append(f"the atomicSet digest was not recomputed: this copy does not have {len(unknown)} of the listed tests "
                     f"({', '.join(unknown[:5])})")
        return False
    if atomic_set_digest([a for a in found if a is not None]) != _sha(predicate, "atomicSet"):
        problems.append("the atomicSet digest is not the digest of the tests the receipt lists")
    return True


def _sha(predicate: dict, name: str) -> str | None:
    digest = (predicate.get(name) or {}).get("digest") or {}
    return digest.get("sha256")
