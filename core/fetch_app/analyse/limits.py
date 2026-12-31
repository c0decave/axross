"""Small helpers every analyser shares: bounded text, safe JSON values."""

from __future__ import annotations

import datetime
import re

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def clean(value, limit: int = 300) -> str:
    """*value* as text for a report: control and bidi characters replaced,
    clipped to *limit* characters. Everything an app says goes through here."""
    text = value if isinstance(value, str) else str(value)
    text = _CONTROL.sub("�", text)
    if len(text) > limit:
        text = text[:limit] + "..."
    return text


class Budget:
    """A count of what a parser may still read or collect."""

    def __init__(self, **limits: int) -> None:
        self.left = dict(limits)
        self.exhausted: set[str] = set()

    def take(self, what: str, n: int = 1) -> bool:
        if self.left.get(what, 0) < n:
            self.exhausted.add(what)
            return False
        self.left[what] -= n
        return True


def jsonable(value, depth: int = 0, budget: list[int] | None = None):
    """A plist / parsed value as JSON-safe plain data: bytes become
    ``{"data": N bytes}``, dates ISO text, depth and size bounded."""
    if budget is None:
        budget = [50_000]
    budget[0] -= 1
    if budget[0] < 0 or depth > 24:
        return "..."
    if isinstance(value, dict):
        return {clean(k, 120): jsonable(v, depth + 1, budget) for k, v in list(value.items())[:500]}
    if isinstance(value, (list, tuple)):
        return [jsonable(v, depth + 1, budget) for v in list(value)[:500]]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return value if abs(value) < 1 << 62 else str(value)
    if isinstance(value, float):
        return value if value == value and abs(value) < 1e300 else str(value)
    if isinstance(value, str):
        return clean(value, 500)
    if isinstance(value, (bytes, bytearray)):
        return {"data": f"{len(value)} bytes"}
    if isinstance(value, datetime.datetime):
        return value.isoformat()
    return clean(value, 100)
