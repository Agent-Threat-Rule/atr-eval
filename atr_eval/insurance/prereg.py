"""Pre-registration hash and a hash-chained local run manifest that keeps failed runs."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

_GENESIS_HASH = "0" * 64


def prereg_hash(document: dict) -> str:
    body = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def canonical_entry_hash(entry: dict) -> str:
    """SHA-256 of an entry without its entryHash field."""
    body = {k: v for k, v in entry.items() if k != "entryHash"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def append_manifest(path: Path, entry: dict) -> dict:
    """Append one hash-chained run entry, including a failed or aborted run. The file is the full list."""
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = manifest_entries(path)
    prev = str(existing[-1]["entryHash"]) if existing and existing[-1].get("entryHash") else _GENESIS_HASH
    chained = {**{k: v for k, v in entry.items() if k not in {"prevHash", "entryHash"}}, "prevHash": prev}
    chained["entryHash"] = canonical_entry_hash(chained)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(chained, sort_keys=True, ensure_ascii=False) + "\n")
    return chained


def manifest_entries(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
