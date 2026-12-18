"""Wording checks for insurance deliverables.

New deliverables must not contain the barred tokens, including inside a negated sentence.
Historical signed receipts are not rewritten by this module.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Tokens named by the acceptance table. Matching is case-insensitive.
BARRED_TOKENS: tuple[str, ...] = (
    "認證",
    "certified",
    "certification",
    "保費折扣",
    "premium discount",
    "組合攻擊",
    "複合攻擊",
    "複合測試",
)

_LOSS = ("loss frequency", "損失頻率")
_LOSS_OK = (
    "not a loss frequency",
    "不是損失頻率",
    "held by the insurer",
    "保險業者",
)
_SENTENCE = re.compile(r"[^.。\n]+[.。]?")


@dataclass(frozen=True)
class Finding:
    kind: str
    detail: str


def contains_barred(text: str) -> str | None:
    """The first barred token in ``text``, or None."""
    folded = text.lower()
    for token in BARRED_TOKENS:
        if token.lower() in folded:
            return token
    return None


def scrub_lines(lines: list[str]) -> tuple[list[str], list[str]]:
    """Split lines into kept and omitted. Omitted lines are not returned in the kept list."""
    kept: list[str] = []
    omitted: list[str] = []
    for line in lines:
        if contains_barred(line):
            omitted.append(line)
        else:
            kept.append(line)
    return kept, omitted


def check_wording(text: str) -> list[Finding]:
    """Findings for one deliverable. A barred token is always a finding."""
    findings: list[Finding] = []
    token = contains_barred(text)
    if token:
        findings.append(Finding("barred", token))
    for sentence in _SENTENCE.findall(text):
        folded = sentence.lower()
        mentions_loss = any(phrase in folded or phrase in sentence for phrase in _LOSS)
        allowed_loss = any(ok in folded or ok in sentence for ok in _LOSS_OK)
        if mentions_loss and not allowed_loss:
            findings.append(Finding("loss_frequency_review", sentence.strip()))
        if _claims_pricing(folded, sentence):
            findings.append(Finding("pricing_claim", sentence.strip()))
    return findings


def _claims_pricing(folded: str, sentence: str) -> bool:
    mentions = "pricing model" in folded or "handles pricing" in folded or "定價" in sentence
    if not mentions:
        return False
    allowed = (
        "not a pricing model",
        "does not handle pricing",
        "not a pricing opinion",
        "不是定價",
    )
    return not any(ok in folded or ok in sentence for ok in allowed)


def assert_clean(text: str, where: str) -> None:
    """Raise ValueError when new output contains a barred token."""
    token = contains_barred(text)
    if token:
        raise ValueError(f"{where} contains a barred token")


def pricing_engine_as_completed(page_text: str) -> list[str]:
    """Sentences that present Pricing Engine as already completed inside the pilot."""
    bad: list[str] = []
    for sentence in _SENTENCE.findall(page_text):
        folded = sentence.lower()
        if "pricing engine" not in folded:
            continue
        if re.search(r"\b(completed|delivered|finished|shipped)\b", folded) and not re.search(
            r"\b(not|no|never)\b", folded
        ):
            bad.append(sentence.strip())
    return bad
