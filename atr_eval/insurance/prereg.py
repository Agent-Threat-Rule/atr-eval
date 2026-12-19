"""Pre-registration hash and a run manifest that keeps failed runs."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


def prereg_hash(document: dict) -> str:
    body = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def append_manifest(path: Path, entry: dict) -> None:
    """Append one run, including a failed or aborted run. The file is the full list."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")


def manifest_entries(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
