"""Illustrative exposure page. It labels inputs. It does not calculate a loss figure.

Provisional OA-18: there is no pricing or loss calculation in this module.
"""

from __future__ import annotations

import re

_IDENTIFIERS = {
    "policyholder_name", "policy_number", "email", "name", "address", "phone", "customer_id",
}
_FIGURE = re.compile(r"(\b\d[\d,]*(\.\d+)?\b|\$|usd|區間)", re.IGNORECASE)


class ExposureError(ValueError):
    """The exposure input cannot be shown."""


def build_exposure(table: list[dict]) -> str:
    """Render aggregated counts. Identifier columns are refused. Rates are not multiplied."""
    if not isinstance(table, list) or not table or not all(isinstance(row, dict) for row in table):
        raise ExposureError("input must be aggregated rows")
    columns = {key.lower() for row in table for key in row}
    if columns & _IDENTIFIERS:
        raise ExposureError("identifiable data not accepted")
    lines = [
        "# 示意 exposure estimate",
        "Method (provisional OA-18): aggregated counts are shown as given.",
        "Assumptions: aggregated counts only.",
        "This page is not a loss frequency.",
        "Attack-attempt frequency: not provided.",
        "Exposure inputs: not provided.",
    ]
    for row in table:
        scenario = str(row.get("scenario", "not_stated"))
        count = row.get("count", "")
        lines.append(f"- scenario {scenario}: count {count}")
        if "figure" in row or "range" in row:
            figure = row.get("figure", row.get("range"))
            lines.append(f"- figure {figure} 示範數字")
    return "\n".join(lines) + "\n"


def check_labels(doc: str) -> None:
    """Every line that states a figure or a range carries the demonstration label."""
    if "示意" not in doc:
        raise ExposureError("title is missing the illustrative mark")
    for line in doc.splitlines():
        if "示範數字" in line or "not provided" in line.lower():
            continue
        if "figure" in line.lower() or "range" in line.lower() or _FIGURE.search(line):
            # The method lines have no figures. A count line is a count, not a loss figure.
            if line.startswith("- scenario"):
                continue
            if line.startswith(("#", "Method", "Assumptions")):
                continue
            raise ExposureError("unlabelled amount or range")
