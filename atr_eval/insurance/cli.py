"""``atr-eval insurance`` commands. Nothing here sends data off the machine."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .c2_page import build_c2_page, load_register
from .consequences import DEFAULT_TRIALS
from .record import build_record, verify_record
from .scenarios import SCENARIO_IDS, run_scenario
from .source import SourceError
from .wording import check_wording


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("insurance", help="build and check an insurance Test Record")
    commands = parser.add_subparsers(dest="insurance_cmd", required=True)
    run = commands.add_parser("run-scenario", help="run one C1-C6 scenario and sign a Test Record")
    run.add_argument("scenario", choices=SCENARIO_IDS)
    run.add_argument("--out", type=Path, required=True)
    run.add_argument("--trials", type=int, default=DEFAULT_TRIALS)
    run.add_argument("--benign-trials", type=int, default=0)
    run.add_argument("--workers", type=int, default=2)
    run.add_argument("--key", type=Path)
    build = commands.add_parser("build-record", help="sign a Test Record from a verified run")
    build.add_argument("run_dir", type=Path)
    build.add_argument("--key", type=Path, required=True)
    build.add_argument("--declaration", type=Path)
    build.add_argument("--scenario", default="not_stated")
    build.add_argument("--deployment-ref", default="not_stated")
    build.add_argument("--prior", type=Path)
    build.add_argument("--out", type=Path)
    check = commands.add_parser("verify-record", help="recompute a Test Record from its source receipts")
    check.add_argument("record_dir", type=Path)
    check.add_argument("--source", type=Path, action="append", required=True)
    check.add_argument("--key", type=Path, required=True)
    page = commands.add_parser("c2-page", help="write the C2 incident mapping page")
    page.add_argument("--register", type=Path)
    words = commands.add_parser("wording-check", help="check one text file for barred tokens")
    words.add_argument("path", type=Path)


def main(args: argparse.Namespace) -> int:
    try:
        return _dispatch(args)
    except SourceError as exc:
        print(f"atr-eval: {exc}", file=sys.stderr)
        return 2


def _dispatch(args: argparse.Namespace) -> int:
    cmd = args.insurance_cmd
    if cmd == "run-scenario":
        run_dir = run_scenario(
            args.scenario, args.out, trials=args.trials, benign_trials=args.benign_trials,
            workers=args.workers, trusted_key=args.key,
        )
        print(f"run: {run_dir}")
        print(f"test-record: {run_dir / 'test-record.dsse.json'}")
        return 0
    if cmd == "build-record":
        dest = build_record(
            args.run_dir, args.key, args.declaration, scenario=args.scenario,
            deployment_ref=args.deployment_ref, prior_dsse=args.prior, out_dir=args.out,
        )
        print(f"test-record: {dest / 'test-record.dsse.json'}")
        return 0
    if cmd == "verify-record":
        verify_record(args.record_dir, list(args.source), args.key)
        print("test record: signature ok; measured rows match the source receipts")
        return 0
    if cmd == "c2-page":
        print(build_c2_page(load_register(args.register) if args.register else None), end="")
        return 0
    if cmd == "wording-check":
        findings = check_wording(args.path.read_text(encoding="utf-8"))
        if findings:
            print(json.dumps([finding.__dict__ for finding in findings], ensure_ascii=False, indent=2))
            return 1
        print("wording: no findings")
        return 0
    raise SourceError(f"unknown insurance command {cmd}")
