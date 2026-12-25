"""Text from a receipt or a share file, for one line of output. Whoever signed or sent the file chose it, so a line break in it could
look like a line of ATR Eval's own, such as "verified with trusted key", and a control character could rewrite the terminal."""

from __future__ import annotations

import unicodedata

_ENDS_OR_STEERS = {"Cc", "Cs", "Zl", "Zp"}  # control characters, half pairs, line and paragraph separators
_REORDERS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")  # not the marks and joiners that honest text needs


def _unsafe(c: str) -> bool:
    return c in _REORDERS or unicodedata.category(c) in _ENDS_OR_STEERS


def plain(text: str) -> str:
    """The text with every character that could end the line, steer a terminal or reorder the text written as an escape."""
    return "".join(ascii(c)[1:-1] if _unsafe(c) else c for c in text)


def json_line(text: str) -> str:
    """The same for a line of JSON, with escapes that JSON reads back as the character."""
    return "".join(f"\\u{ord(c):04x}" if _unsafe(c) else c for c in text)


def markdown_line(text: str) -> str:
    """The same for a line of Markdown, where a tag such as <br> or an image could stand in for a line too."""
    return plain(text).replace("<", "&lt;").replace("![", "!\\[")
