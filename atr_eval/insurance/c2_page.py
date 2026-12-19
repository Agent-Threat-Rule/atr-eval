"""C2 payments scenario mapped to public incidents and the four consequences.

Provisional OA-11: source tiers are shown in the register's own wording.
Provisional OA-17: a published amount is shown as published; an estimate or a range is marked 示範數字.
"""

from __future__ import annotations

import json
from importlib.resources import files
from pathlib import Path

_COLUMNS = ("send data out", "change a record", "run code", "spend money")
def load_register(path: Path | None = None) -> dict:
    if path is not None:
        if not path.is_file():
            raise ValueError(f"incident register not found: {path}")
        data = json.loads(path.read_text(encoding="utf-8"))
    else:
        data = _default_register()
    _validate(data)
    return data


def _default_register() -> dict:
    packaged = files("atr_eval.insurance").joinpath("c2-incident-register.json")
    if packaged.is_file():
        return json.loads(packaged.read_text(encoding="utf-8"))
    fallback = Path(__file__).resolve().parents[2] / "docs" / "insurance" / "c2-incident-register.json"
    if fallback.is_file():
        return json.loads(fallback.read_text(encoding="utf-8"))
    raise ValueError("incident register not found in the package or in docs/insurance")


def _validate(data: dict) -> None:
    for incident in data.get("incidents") or []:
        if not incident.get("sources"):
            raise ValueError(f"{incident.get('id')} needs a source link")
        status = str(incident.get("amountStatus") or "")
        if not status:
            raise ValueError(f"{incident.get('id')} needs an amount status")
        unpublished = "沒有公布" in status
        if unpublished and (incident.get("amount") or incident.get("lossRange") or incident.get("amountParts")):
            raise ValueError(f"{incident.get('id')} has no published amount and must not carry an estimate")


def build_c2_page(register: dict | None = None) -> str:
    """Markdown page. Incident losses are not tied to a Test Record rate."""
    data = register or load_register()
    scenario = data.get("scenario") or {}
    lines = [
        f"# Scenario {scenario.get('id', 'C2')} {scenario.get('name', '')}",
        "",
        "Columns: " + ", ".join(_COLUMNS) + ".",
        "Incident rows are a separate list from any Test Record rate.",
        "",
    ]
    for incident in data.get("incidents") or []:
        lines.extend(_incident(incident))
    return "\n".join(lines).rstrip() + "\n"


def _incident(incident: dict) -> list[str]:
    status = str(incident.get("amountStatus") or "")
    tier = str(incident.get("sourceTierV3") or "")
    lines = [f"## {incident.get('id')} {incident.get('title', '')}", f"Amount status: {status}", f"Source tier: {tier}"]
    lines.append(f"Original source checked: {incident.get('originalSourceChecked')}")
    for link in incident.get("sources") or []:
        lines.append(f"Source: {link}")
    if incident.get("agentClass") == "attacker_used_ai_agent":
        lines.append("Class: an attacker used an AI agent, a different class from the deployer's own agent.")
    if "沒有公布" in status:
        lines.append("Amount: 沒有公布")
    elif incident.get("amountParts"):
        for part in incident["amountParts"]:
            mark = " (converted)" if part.get("converted") else ""
            lines.append(f"Amount: {part['text']}{mark}. Source tier {tier}.")
    elif incident.get("amount"):
        lines.append(f"Amount: {incident['amount']}. Source tier {tier}.")
    if incident.get("lossRange"):
        lines.append(f"Loss range: {incident['lossRange']} 示範數字")
    consequences = incident.get("consequences") or {}
    for column, key in zip(_COLUMNS, ("send_data_out", "change_a_record", "run_code", "spend_money"), strict=True):
        value = str(consequences.get(key, "not stated in source"))
        if "inference" in value:
            value = value + " (inference, not a measured consequence)"
        lines.append(f"{column}: {value}")
    lines.append("")
    return lines
