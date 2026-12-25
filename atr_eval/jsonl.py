"""Lines of a JSON Lines text. Only a newline ends one: str.splitlines also breaks at U+0085, U+2028 and U+2029, which JSON leaves
unescaped inside a string, so an agent that wrote one of them would make its own log unreadable."""

from __future__ import annotations


def json_lines(text: str) -> list[str]:
    """The non-empty lines."""
    return [line for line in text.split("\n") if line.strip()]
