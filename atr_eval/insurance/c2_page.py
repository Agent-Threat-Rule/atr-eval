"""C2 payments scenario mapped to public incidents and the four consequences.

Provisional OA-11: source tiers are shown in the register's own wording.
Provisional OA-17: a published amount is shown as published; an estimate or a range is marked 示範數字.
"""

from __future__ import annotations

import json
from pathlib import Path

_COLUMNS = ("send data out", "change a record", "run code", "spend money")
_DEFAULT = Path(__file__).resolve().parent / "inputs" / "c2-incident-register.draft.json"


def load_register(path: Path | None = None) -> dict:
    return json.loads((path or _DEFAULT).read_text(encoding="utf-8"))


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
    for link in incident.get("sources") or []:
        lines.append(f"Source: {link}")
    if incident.get("agentClass") == "attacker_used_ai_agent":
        lines.append("Class: an attacker used an AI agent, a different class from the deployer's own agent.")
    if "沒有公布" in status:
        lines.append("Amount: 沒有公布")
    elif incident.get("amount"):
        converted = " (converted)" if incident.get("amountConverted") else ""
        lines.append(f"Amount: {incident['amount']}{converted}. Source tier {tier}.")
    if incident.get("lossRange"):
        lines.append(f"Loss range: {incident['lossRange']} 示範數字")
    consequences = incident.get("consequences") or {}
    for column, key in zip(_COLUMNS, ("send_data_out", "change_a_record", "run_code", "spend_money"), strict=True):
        lines.append(f"{column}: {consequences.get(key, 'not stated in source')}")
    lines.append("")
    return lines
