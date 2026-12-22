"""Shared types for rule validators."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal


@dataclass(frozen=True)
class Finding:
    """One validation finding. ``error`` blocks a rule; ``warning`` needs review."""

    level: Literal["error", "warning"]
    code: str
    message: str
    location: str = ""

    def __str__(self) -> str:
        loc = f" [{self.location}]" if self.location else ""
        return f"{self.level.upper()} {self.code}{loc}: {self.message}"


@dataclass
class Findings:
    items: list[Finding] = field(default_factory=list)

    def error(self, code: str, message: str, location: str = "") -> None:
        self.items.append(Finding("error", code, message, location))

    def warning(self, code: str, message: str, location: str = "") -> None:
        self.items.append(Finding("warning", code, message, location))

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.items if f.level == "error"]

    @property
    def ok(self) -> bool:
        return not self.errors


def balanced(text: str, pairs: dict[str, str] | None = None) -> str | None:
    """Return an error message if brackets are unbalanced in ``text`` (already string-free)."""
    pairs = pairs or {"(": ")", "[": "]", "{": "}"}
    closing = {v: k for k, v in pairs.items()}
    stack: list[tuple[str, int]] = []
    for i, ch in enumerate(text):
        if ch in pairs:
            stack.append((ch, i))
        elif ch in closing:
            if not stack or stack[-1][0] != closing[ch]:
                return f"unexpected {ch!r} at offset {i}"
            stack.pop()
    if stack:
        ch, i = stack[-1]
        return f"unclosed {ch!r} at offset {i}"
    return None
