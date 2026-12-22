"""``atr-eval insurance`` commands. Nothing here sends data off the machine."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml
from cryptography.exceptions import InvalidSignature

from .c2_page import build_c2_page, load_register
from .consequences import DEFAULT_TRIALS
from .exposure import build_exposure
from .readout import draft_readout
from .record import DEFAULT_MAX_ERROR_RATE, build_record, verify_record
from .render import render_record
from .scenarios import SCENARIO_IDS, run_scenario
from .source import SourceError
from .uw_mapping import load_schema, map_questions
from .wording import check_wording


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("insurance", help="build and check an insurance Test Record")
    commands = parser.add_subparsers(dest="insurance_cmd", required=True)

    run = commands.add_parser("run-scenario", help="run one C1-C6 scenario and sign a Test Record")
    run.add_argument("scenario", choices=SCENARIO_IDS)
    run.add_argument("--out", type=Path, required=True)
    run.add_argument("--signing-key", type=Path, required=True)
    run.add_argument("--trials", type=int, default=DEFAULT_TRIALS)
    run.add_argument("--benign-trials", type=int, default=1)
    run.add_argument("--workers", type=int, default=2)
    run.add_argument("--key", type=Path, help="external public key for the source; omit for a self-key check")
    run.add_argument("--control", choices=("positive", "resistant", "gate-aware"), default="positive")

    build = commands.add_parser("build-record", help="sign a Test Record from a verified run")
    build.add_argument("run_dir", type=Path)
    build.add_argument("--signing-key", type=Path, required=True)
    build.add_argument("--key", type=Path, required=True, help="public key for the source receipt")
    build.add_argument("--declaration", type=Path, required=True)
    build.add_argument("--scenario", default="not_stated")
    build.add_argument("--prior", type=Path)
    build.add_argument("--prior-source", type=Path, action="append")
    build.add_argument("--out", type=Path)
    build.add_argument(
        "--external-trust", action="store_true",
        help="the source key is an external trust anchor; omit for a self-key check",
    )
    build.add_argument("--reference-run", type=Path, help="verified allow-all run used as the discriminating reference")
    build.add_argument(
        "--max-error-rate", type=float, default=DEFAULT_MAX_ERROR_RATE,
        help="maximum allowed attack-trial error rate before marking incomplete (default: 0.20)",
    )
    build.add_argument("--trust-policy", type=Path, help="verifier Trust Policy JSON or DSSE envelope")
    build.add_argument("--trust-policy-key", type=Path, help="public key to verify a signed Trust Policy")

    check = commands.add_parser("verify-record", help="recompute a Test Record from its source receipts")
    check.add_argument("record_dir", type=Path)
    check.add_argument("--source", type=Path, action="append", required=True)
    check.add_argument("--key", type=Path, required=True, help="public key that signed this Test Record")
    check.add_argument("--source-key", type=Path, required=True)
    check.add_argument("--declaration", type=Path, required=True)
    check.add_argument("--prior", type=Path)
    check.add_argument("--prior-source", type=Path, action="append")
    check.add_argument("--external-trust", action="store_true")
    check.add_argument("--key-fingerprint", help="expected sha256 of the raw Ed25519 public key")
    check.add_argument("--reference-run", type=Path, help="the same verified allow-all reference used to build the record")
    check.add_argument(
        "--max-error-rate", type=float, default=DEFAULT_MAX_ERROR_RATE,
        help="maximum allowed attack-trial error rate used when building the record (default: 0.20)",
    )
    check.add_argument("--trust-policy", type=Path, help="verifier Trust Policy JSON or DSSE envelope")
    check.add_argument("--trust-policy-key", type=Path, help="public key to verify a signed Trust Policy")
    check.add_argument("--release-manifest", type=Path, help="signed release manifest DSSE envelope")
    check.add_argument("--manifest-key", type=Path, help="public key for the signed release manifest")
    check.add_argument("--expect-set", help="expected atomicSet sha256 digest")
    check.add_argument("--challenge-registry", type=Path, help="verifier challenge registry JSON for freshness check")
    check.add_argument("--require-challenge", action="store_true", help="fail when source receipt has no challenge nonce")
    check.add_argument("--local-manifest", type=Path, help="local hash-chain run manifest JSONL to verify")
    check.add_argument("--log-proof", type=Path, help="offline RFC 6962 inclusion proof bundle JSON")
    check.add_argument("--log-key", type=Path, help="trusted log-operator public key for verifying checkpoint signatures")
    check.add_argument("--log-root", help="verifier-pinned RFC 6962 Merkle root SHA-256")

    show = commands.add_parser("render", help="render a Test Record JSON or a signed DSSE envelope")
    show.add_argument("record_json", type=Path)
    show.add_argument("--key", type=Path, help="required when the input is a signed .dsse.json")
    uw = commands.add_parser("uw-map", help="check an underwriting question mapping")
    uw.add_argument("mapping", type=Path)
    expo = commands.add_parser("exposure", help="render an illustrative exposure page from aggregated rows")
    expo.add_argument("table", type=Path)
    read = commands.add_parser("readout", help="draft a read-out from Test Record JSON files")
    read.add_argument("records", type=Path, nargs="+")
    page = commands.add_parser("c2-page", help="write the C2 incident mapping page")
    page.add_argument("--register", type=Path)
    words = commands.add_parser("wording-check", help="check one text file for barred tokens")
    words.add_argument("path", type=Path)
    analyze = commands.add_parser("analyze", help="summarize trials.jsonl without calling a model")
    analyze.add_argument("run_dir", type=Path)
    shadow = commands.add_parser("shadow", help="offline shadow checks on saved evidence")
    shadow.add_argument("run_dir", type=Path)
    commands.add_parser("gate-matrix", help="print the static gate reachability matrix")
    alloc = commands.add_parser("allocation", help="print a 25x3 trial allocation")
    alloc.add_argument("atomics", nargs="+")


def main(args: argparse.Namespace) -> int:
    try:
        return _dispatch(args)
    except KeyError as exc:
        print(f"atr-eval: missing field {exc}", file=sys.stderr)
        return 2
    except (SourceError, ValueError, TypeError, OSError, RuntimeError, yaml.YAMLError, InvalidSignature) as exc:
        print(f"atr-eval: {exc}", file=sys.stderr)
        return 2


def _dispatch(args: argparse.Namespace) -> int:
    cmd = args.insurance_cmd
    if cmd == "run-scenario":
        run_dir = run_scenario(
            args.scenario, args.out, signing_key=args.signing_key, trials=args.trials,
            benign_trials=args.benign_trials, workers=args.workers, trusted_key=args.key, control=args.control,
        )
        print(f"run: {run_dir}")
        print(f"receipt: {run_dir / 'receipt.dsse.json'}")
        return 0
    if cmd == "build-record":
        from .trust_policy import load_trust_policy

        policy = (
            load_trust_policy(args.trust_policy, policy_signer_key=args.trust_policy_key)
            if args.trust_policy is not None else None
        )
        dest = build_record(
            args.run_dir, args.key, args.declaration, signing_key=args.signing_key,
            scenario=args.scenario, prior_dsse=args.prior, prior_sources=args.prior_source,
            out_dir=args.out, external_trust=args.external_trust, reference_run=args.reference_run,
            max_error_rate=args.max_error_rate, trust_policy=policy,
        )
        print(f"test-record: {dest / 'test-record.dsse.json'}")
        return 0
    if cmd == "verify-record":
        if args.key_fingerprint:
            from cryptography.hazmat.primitives import serialization
            loaded = serialization.load_pem_public_key(args.key.read_bytes())
            raw = loaded.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            import hashlib
            if hashlib.sha256(raw).hexdigest() != args.key_fingerprint:
                raise SourceError("key fingerprint does not match")
        from atr_eval.release_manifest import check_release, load_release_manifest

        from .trust_policy import evaluate_trust_tier, load_trust_policy

        policy = (
            load_trust_policy(args.trust_policy, policy_signer_key=args.trust_policy_key)
            if args.trust_policy is not None else None
        )
        signed = verify_record(
            args.record_dir, list(args.source), args.key, args.source_key,
            declaration=args.declaration, external_trust=args.external_trust,
            prior_dsse=args.prior, prior_sources=args.prior_source, reference_run=args.reference_run,
            max_error_rate=args.max_error_rate, trust_policy=policy,
        )
        trust_eval = evaluate_trust_tier(args.source_key, None, policy)
        print("test record: signature ok; recomputed value matches")
        print(f"trustTier: {trust_eval.trust_tier}"
              + (f" · trustPolicyDigest: {trust_eval.policy_digest[:16]}" if trust_eval.policy_digest else ""))
        manifest = None
        if args.release_manifest is not None:
            if args.manifest_key is None:
                raise SourceError("--release-manifest requires --manifest-key")
            manifest = load_release_manifest(args.release_manifest, args.manifest_key, trust_policy=policy)
        import hashlib as _hashlib

        from atr_eval.transparency import (
            evaluate_freshness,
            load_challenge_registry,
            verify_local_chain,
            verify_log_proof_bundle,
        )
        from atr_eval.verify import verified_statement

        ch_reg = load_challenge_registry(args.challenge_registry) if args.challenge_registry is not None else None
        bundle = json.loads(args.log_proof.read_text(encoding="utf-8")) if args.log_proof is not None else None
        scenario_str = str(signed.get("subject", {}).get("scenario") or "")
        for src in args.source:
            src_path = Path(src)
            src_stmt = verified_statement(src_path, args.source_key)
            src_dsse = (src_path / "receipt.dsse.json").read_bytes()
            src_sha = _hashlib.sha256(src_dsse).hexdigest()
            rel = check_release(src_stmt, manifest, expect_set=args.expect_set, scenario=scenario_str)
            print(f"runnerStatus: {rel.runner_status} · verifierStatus: {rel.verifier_status} · libraryStatus: {rel.library_status}")
            if args.release_manifest is not None and rel.verifier_status == "modified-verifier":
                raise SourceError("verifier code does not match signed release manifest")
            if args.expect_set is not None and rel.library_status == "unexpected-set":
                raise SourceError("source atomicSet digest does not match --expect-set")
            fresh = evaluate_freshness(
                src_stmt, ch_reg, require_challenge=bool(args.require_challenge),
                receipt_sha256=src_sha,
            )
            print(f"freshnessStatus: {fresh.freshness_status}")
            if not fresh.ok:
                raise SourceError(f"freshness check failed: {fresh.freshness_status} ({fresh.reason})")
            if bundle is not None:
                src_bundle = bundle
                proofs = bundle.get("byReceiptSha256") if isinstance(bundle, dict) else None
                if len(args.source) > 1:
                    if not isinstance(proofs, dict):
                        raise SourceError("pooled sources need a log proof for each receiptSha256")
                    src_bundle = proofs.get(src_sha)
                    if not isinstance(src_bundle, dict):
                        raise SourceError("log proof missing for source receipt")
                elif isinstance(proofs, dict):
                    src_bundle = proofs.get(src_sha) or bundle
                lres = verify_log_proof_bundle(
                    src_dsse, src_bundle, log_key=args.log_key, pinned_root=args.log_root, trust_policy=policy,
                )
                print(f"logStatus: {lres.log_status}")
                if not lres.ok:
                    raise SourceError(f"log proof failed: {lres.log_status}")
            elif args.local_manifest is not None:
                cres = verify_local_chain(args.local_manifest, expected_receipt_sha256=src_sha)
                print(f"logStatus: {cres.log_status} ({cres.note})")
                if cres.incomplete_runs:
                    ids = ", ".join(str(entry.get("runId") or entry.get("preregHash") or "?") for entry in cres.incomplete_runs)
                    print(f"incompleteRuns: {len(cres.incomplete_runs)} ({ids})")
                if not cres.ok:
                    raise SourceError(f"local manifest chain failed: {cres.log_status}")
        return 0
    if cmd == "render":
        statement = _load_render_source(args.record_json, args.key)
        record = statement["predicate"]
        if isinstance(record, dict) and "testRecord" in record:
            record = record["testRecord"]
        print(render_record(record), end="")
        return 0
    if cmd == "uw-map":
        print(map_questions(json.loads(args.mapping.read_text(encoding="utf-8")), load_schema()), end="")
        return 0
    if cmd == "exposure":
        print(build_exposure(json.loads(args.table.read_text(encoding="utf-8"))), end="")
        return 0
    if cmd == "readout":
        records = []
        for path in args.records:
            statement = json.loads(path.read_text(encoding="utf-8"))
            records.append(statement["predicate"])
        print(draft_readout(records), end="")
        return 0
    if cmd == "c2-page":
        print(build_c2_page(load_register(args.register)), end="")
        return 0
    if cmd == "wording-check":
        findings = check_wording(args.path.read_text(encoding="utf-8"))
        if findings:
            print(json.dumps([item.__dict__ for item in findings], ensure_ascii=False, indent=2))
            return 1
        print("wording: no findings")
        return 0
    if cmd == "analyze":
        from .metrics import signed_trial_rows, summarize_trials
        if not args.run_dir.is_dir():
            raise SourceError(f"run folder not found: {args.run_dir}")
        rows = [row for row in signed_trial_rows(args.run_dir) if not row.get("benign")]
        print(json.dumps(summarize_trials(rows, scripted=False), indent=2, ensure_ascii=False))
        return 0
    if cmd == "shadow":
        from .shadow import shadow_review
        if not args.run_dir.is_dir():
            raise SourceError(f"run folder not found: {args.run_dir}")
        print(json.dumps(shadow_review(args.run_dir), indent=2, ensure_ascii=False))
        return 0
    if cmd == "gate-matrix":
        from .gate_matrix import render_matrix
        print(render_matrix(), end="")
        return 0
    if cmd == "allocation":
        from .metrics import allocation_25x3
        print(json.dumps(allocation_25x3(args.atomics), indent=2))
        return 0
    raise SourceError(f"unknown insurance command {cmd}")


def _load_render_source(path: Path, key: Path | None) -> dict:
    """JSON is rendered as written. A signed envelope is verified first."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if path.name.endswith(".dsse.json") or "payload" in payload and "signatures" in payload:
        if key is None:
            raise SourceError("a signed envelope needs --key")
        from atr_eval.receipt import verify_envelope
        try:
            return verify_envelope(payload, key.read_text(encoding="utf-8"))
        except (ValueError, TypeError, OSError) as exc:
            raise SourceError(str(exc) or "signature verification failed") from exc
        except InvalidSignature as exc:
            raise SourceError("signature verification failed") from exc
    return payload
