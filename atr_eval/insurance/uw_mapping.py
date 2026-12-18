"""Check a manually filled underwriting-question mapping. The program does not decide the answers."""

from __future__ import annotations

import json
from pathlib import Path

_STATUSES = {"answerable", "partly answerable", "not answerable"}
_NOTE = "This mapping is not a pricing opinion."


def schema_paths(schema: dict) -> set[str]:
    """Dot paths of object properties, one level of nesting, plus the property name itself."""
    found: set[str] = set()

    def walk(node: dict, prefix: str) -> None:
        props = node.get("properties") or {}
        for name, child in props.items():
            path = f"{prefix}.{name}" if prefix else name
            found.add(path)
            if isinstance(child, dict) and child.get("properties"):
                walk(child, path)

    walk(schema, "")
    return found


def map_questions(mapping: list[dict], schema: dict) -> str:
    """Validate the mapping and render it. Raises ValueError when a row is incomplete."""
    if not mapping:
        raise ValueError("mapping is empty")
    paths = schema_paths(schema)
    lines = [_NOTE, ""]
    seen: set[str] = set()
    for row in mapping:
        qid = str(row.get("id") or "")
        if not qid or qid in seen:
            raise ValueError("each question needs one id")
        seen.add(qid)
        status = row.get("status")
        if status not in _STATUSES:
            raise ValueError(f"{qid} needs one status")
        fields = list(row.get("fields") or [])
        reason = str(row.get("reason") or "")
        if status in {"answerable", "partly answerable"}:
            if not fields:
                raise ValueError(f"{qid} names no field")
            for field in fields:
                if field not in paths:
                    raise ValueError(f"{qid} field {field} is not in the schema")
        elif not reason:
            raise ValueError(f"{qid} needs a reason")
        declared = " declared by deployer" if row.get("declaredByDeployer") else ""
        field_text = ", ".join(fields) if fields else "-"
        lines.append(f"- {qid}: {status}; fields {field_text}; {reason}{declared}")
    return "\n".join(lines) + "\n"


def load_schema(path: Path | None = None) -> dict:
    schema_path = path or Path(__file__).resolve().parents[1] / "schemas" / "test-record.schema.json"
    return json.loads(schema_path.read_text(encoding="utf-8"))
