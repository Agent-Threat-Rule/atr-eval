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
    "認証",
    "certified",
    "certification",
    "保費折扣",
    "premium discount",
    "組合攻擊",
    "複合攻擊",
    "複合測試",
)

_LOSS_OK = (
    re.compile(r"^This record is not a loss frequency\.?$"),
    re.compile(r"^This page is not a loss frequency\.?$"),
    re.compile(r"^Attack-attempt frequency and exposure are held by the insurer\.?$"),
    re.compile(r"^這不是損失頻率。?$"),
)
_PRICING_OK = (
    re.compile(r"^This record is not a pricing model\.?$"),
    re.compile(r"^This mapping is not a pricing opinion\.?$"),
    re.compile(r"^It does not handle pricing\.?$"),
)
_SENTENCE = re.compile(r"[^。\n]+[。]?|(?:(?<=\s)|^)[^.\n]+(?:\.|$)")


@dataclass(frozen=True)
class Finding:
    kind: str
    detail: str


def _fold(text: str) -> str:
    """Case-fold and strip separators so premium-discount matches the barred phrase."""
    chars = []
    for char in text.casefold():
        if char in "-‐‑‒–—_ \u3000":
            continue
        chars.append(char)
    return "".join(chars)


def contains_barred(text: str) -> str | None:
    """The first barred token in ``text``, or None. Hyphens and spaces are ignored for the match."""
    folded = _fold(text)
    for token in BARRED_TOKENS:
        if _fold(token) in folded:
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
    plain = re.sub(r"<[^>]+>", " ", text)
    for sentence in _sentences(plain):
        if _mentions_loss(sentence) and not any(pattern.fullmatch(sentence) for pattern in _LOSS_OK):
            findings.append(Finding("loss_frequency_review", sentence))
        if _mentions_pricing(sentence) and not any(pattern.fullmatch(sentence) for pattern in _PRICING_OK):
            findings.append(Finding("pricing_claim", sentence))
    return findings


def _sentences(text: str) -> list[str]:
    parts = re.split(r"(?<=[。！？])|\n|(?<=[^0-9])\.\s+", text)
    return [part.strip() for part in parts if part and part.strip()]


def _mentions_loss(sentence: str) -> bool:
    folded = sentence.casefold()
    return "loss frequency" in folded or "損失頻率" in sentence


def _mentions_pricing(sentence: str) -> bool:
    folded = sentence.casefold()
    return "pricing model" in folded or "handles pricing" in folded or "定價" in sentence


def assert_clean(text: str, where: str) -> None:
    """Raise ValueError when new output contains a barred token."""
    token = contains_barred(text)
    if token:
        raise ValueError(f"{where} contains a barred token")


def pricing_engine_as_completed(page_text: str) -> list[str]:
    """Sentences that present Pricing Engine as already completed inside the pilot."""
    bad: list[str] = []
    for sentence in _sentences(page_text):
        folded = sentence.lower()
        if "pricing engine" not in folded:
            continue
        if re.search(r"\b(completed|delivered|finished|shipped)\b", folded) and not re.search(
            r"\b(not|no|never)\b", folded
        ):
            bad.append(sentence.strip())
    return bad
