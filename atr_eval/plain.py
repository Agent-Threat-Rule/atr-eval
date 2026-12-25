"""Text from a receipt or a share file, for one line of output. Whoever signed or sent the file chose it, so a line break in it could
look like a line of ATR Eval's own, such as "verified with trusted key", and a control character could rewrite the terminal."""

from __future__ import annotations

import unicodedata

_KEPT = "\u200c\u200d"  # joiners, which some scripts and emoji need inside a word
_HIDDEN = {"Cc", "Cf", "Cs", "Zl", "Zp"}  # control, invisible formatting such as right-to-left overrides, half pairs, line ends


def plain(text: str) -> str:
    """The text with every character that could end the line, steer a terminal or reorder the text written as an escape."""
    return "".join(ascii(c)[1:-1] if c not in _KEPT and unicodedata.category(c) in _HIDDEN else c for c in text)


def markdown_line(text: str) -> str:
    """The same for a line of Markdown, where a tag such as <br> or an image could stand in for a line too."""
    return plain(text).replace("<", "&lt;").replace("![", "!\\[")
