"""Pre-registration hash, and the local run log of the runs started under a pre-registration.

Each entry of the log carries the hash of the entry before it, so an edit in the middle shows. The operator keeps the file
and can rewrite all of it, so it cannot show that no run was left out.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from io import FileIO
from pathlib import Path
from typing import ParamSpec

from atr_eval.receipt import payload_bytes

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

GENESIS_HASH = "0" * 64
LOCK_SECONDS = 30.0
_LOCK_AT = 0x7FFFFFFE  # a byte far past the end of the file: a Windows lock on a byte in use would also block readers
P = ParamSpec("P")


def prereg_hash(document: dict) -> str:
    body = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def entry_hash(entry: dict) -> str:
    """SHA-256 of an entry without its own `entryHash`."""
    return prereg_hash({k: v for k, v in entry.items() if k != "entryHash"})


def entry_line(entry: dict) -> str:
    return json.dumps(entry, sort_keys=True, ensure_ascii=False)


def is_chained(entry: object) -> bool:
    return isinstance(entry, dict) and ("prevHash" in entry or "entryHash" in entry)


def lines_hash(lines: list[str]) -> str:
    """What the first chained entry links to when the log already had entries, written before entries were chained."""
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest() if lines else GENESIS_HASH


def split_lines(raw: bytes) -> list[str]:
    """The non-empty lines. Only a newline ends one: str.splitlines also breaks at characters JSON leaves unescaped."""
    return [line.strip() for line in raw.decode("utf-8", errors="replace").split("\n") if line.strip()]


def _try_lock(fd: int) -> bool:
    try:
        if sys.platform == "win32":
            os.lseek(fd, _LOCK_AT, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (PermissionError, BlockingIOError):
        return False
    return True


def _unlock(fd: int) -> None:
    if sys.platform == "win32":
        os.lseek(fd, _LOCK_AT, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)


@contextmanager
def _locked(handle: FileIO, path: Path) -> Iterator[None]:
    """One writer at a time: reading the last entry and adding the next must not interleave with another run."""
    deadline = time.monotonic() + LOCK_SECONDS
    while not _try_lock(handle.fileno()):
        if time.monotonic() > deadline:
            raise TimeoutError(f"the run log {path} is locked by another process")
        time.sleep(0.02)
    try:
        yield
    finally:
        _unlock(handle.fileno())


def _link(lines: list[str]) -> str:
    """The `prevHash` of the next entry. A log that is damaged or older still takes entries; checking it reports that."""
    try:
        last = json.loads(lines[-1]) if lines else None
    except ValueError:
        last = None
    if isinstance(last, dict) and isinstance(last.get("entryHash"), str):
        return last["entryHash"]
    return lines_hash(lines)


def append_manifest(path: Path, entry: dict) -> dict:
    """Append one entry, including a failed or aborted run, linked to the entry before it. Returns it as written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with FileIO(path, "a+") as handle, _locked(handle, path):
        handle.seek(0)
        raw = handle.readall()
        body = {k: v for k, v in entry.items() if k not in ("prevHash", "entryHash")}
        chained = {**body, "prevHash": _link(split_lines(raw))}
        chained["entryHash"] = entry_hash(chained)
        start = "\n" if raw and not raw.endswith(b"\n") else ""  # a write that was cut off must not swallow this entry
        handle.write(f"{start}{entry_line(chained)}\n".encode())
    return chained


def manifest_entries(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in split_lines(path.read_bytes())]


@dataclass
class RunLog:
    """The log entries of one run: `started`, then `finished` with the receipt's hash, or `aborted`."""

    manifest: Path
    prereg: str
    run_id: str | None = None

    @classmethod
    def from_env(cls) -> RunLog | None:
        path = os.environ.get("ATR_EVAL_PREREG")
        if not path:
            return None
        digest = prereg_hash(json.loads(Path(path).read_text(encoding="utf-8")))
        return cls(Path(os.environ.get("ATR_EVAL_RUN_MANIFEST", str(Path(path).with_name("run-manifest.jsonl")))), digest)

    def start(self, run_id: str) -> str:
        """Log the start and return the hash the receipt carries. `run_id` is the name of the run folder, which is unique."""
        append_manifest(self.manifest, {"preregHash": self.prereg, "runId": run_id, "status": "started"})
        self.run_id = run_id
        return self.prereg

    def end(self, status: str, **fields: str) -> None:
        """Log the end. A log that cannot be written must not lose a signed run or hide why one stopped, so this warns; the
        log then lists the run as not ended."""
        if self.run_id is None:
            return
        try:
            append_manifest(self.manifest, {"preregHash": self.prereg, "runId": self.run_id, "status": status, **fields})
        except OSError as e:
            print(f"atr-eval: could not log this run as {status} in {self.manifest}: {e}", file=sys.stderr)


def _receipt_payload_sha256(run_dir: Path) -> str:
    return hashlib.sha256(payload_bytes(json.loads((run_dir / "receipt.dsse.json").read_bytes()))).hexdigest()


def keeps_run_log(run: Callable[P, Path]) -> Callable[P, Path]:
    """Log each call of `run` when ATR_EVAL_PREREG names a pre-registration. `run` gets the log as `run_log` and starts it."""
    @functools.wraps(run)
    def logged(*args: P.args, **kwargs: P.kwargs) -> Path:
        log = RunLog.from_env()
        kwargs["run_log"] = log
        try:
            run_dir = run(*args, **kwargs)
            receipt = _receipt_payload_sha256(run_dir) if log else ""
        except BaseException as e:  # an interrupted run is logged too
            if log:
                log.end("aborted", reason=type(e).__name__)  # the type only: a message can quote the agent
            raise
        if log:
            log.end("finished", receiptPayloadSha256=receipt)
        return run_dir
    return logged
