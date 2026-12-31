"""What Watermark Spy reports: findings and per-file reports (no Qt).

A :class:`Finding` is one thing a detector saw; a :class:`FileReport`
holds a file's findings and what was (not) analysed. Both round-trip
through plain dicts, which is how the scanning child process hands them
to the parent (core.watermark.worker) and how they are exported.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

OVERLAY = "overlay"
TRACKING = "tracking"
PROVENANCE = "provenance"
STEGO = "stego"
CATEGORIES = (OVERLAY, TRACKING, PROVENANCE, STEGO)
CATEGORY_TITLES = {
    OVERLAY: "Visible watermarks and overlays",
    TRACKING: "Tracking fingerprints",
    PROVENANCE: "Provenance and AI marks",
    STEGO: "Hidden data (heuristic)",
}

INFO, LOW, MEDIUM, HIGH = "info", "low", "medium", "high"
SEVERITIES = (INFO, LOW, MEDIUM, HIGH)
_SEVERITY_RANK = {s: n for n, s in enumerate(SEVERITIES)}

#: Longest evidence excerpt kept.
MAX_EVIDENCE = 200
#: Most findings one file keeps (a hostile file could make millions).
MAX_FINDINGS = 500
#: Most findings of one kind (a per-page detector must not use up the limit).
MAX_PER_KIND = 100

#: Control characters (C0 with line breaks and tabs, C1), line / paragraph
#: separators and bidirectional controls: an excerpt is one line that cannot
#: imitate further report lines or reorder what is shown.
_CONTROL = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u200e\u200f\u202a-\u202e\u2066-\u2069]")
#: Largest integer taken from a report (a page number goes into a 64-bit
#: Qt signal argument).
MAX_INT = 2**63 - 1
_INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200d\u2060-\u2064"
    "\u206a-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)


def excerpt(value, limit: int = MAX_EVIDENCE) -> str:
    """Display text of *value*: bytes decoded leniently, control and
    bidirectional characters removed, invisible ones shown as ``<U+XXXX>``,
    cut at *limit* characters."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        value = bytes(value[: limit * 4]).decode("utf-8", errors="replace")
    text = str(value)[: limit * 8]
    text = _INVISIBLE.sub(lambda m: f"<U+{ord(m.group()):04X}>", text[: limit * 4])
    text = _CONTROL.sub(" ", text).strip()
    if len(text) > limit:
        text = text[:limit] + "…"
    return text


@dataclass
class Finding:
    category: str
    kind: str
    title: str
    severity: str = LOW
    confidence: float = 1.0
    evidence: str = ""
    #: page (1-based), offset (bytes), part (a zip member, a box path),
    #: time (seconds), field (a metadata key) - whichever apply.
    location: dict = field(default_factory=dict)
    heuristic: bool = False
    #: Whether the cleaned copy strips it (metadata), as the detector expects;
    #: the copy's rescan says what really happened.
    removable: bool = False
    detector: str = ""

    def __post_init__(self) -> None:
        if self.category not in CATEGORIES:
            raise ValueError(f"unknown category {self.category!r}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")
        self.confidence = round(min(1.0, max(0.0, float(self.confidence))), 2)
        self.evidence = excerpt(self.evidence)
        self.title = excerpt(self.title, 160)

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self.severity]

    def where(self) -> str:
        """The location as short text: ``page 3, offset 0x1f0``."""
        loc, parts = self.location, []
        if "page" in loc:
            parts.append(f"page {loc['page']}")
        if "part" in loc:
            parts.append(str(loc["part"]))
        if "field" in loc:
            parts.append(str(loc["field"]))
        if "offset" in loc:
            parts.append(f"offset {int(loc['offset'])} (0x{int(loc['offset']):x})")
        if "time" in loc:
            parts.append(f"{float(loc['time']):.2f} s")
        if "channel" in loc:
            parts.append(f"channel {loc['channel']}")
        return ", ".join(parts)

    def key(self) -> tuple:
        """What identifies the finding across the original and its cleaned
        copy (offsets shift, so they are left out)."""
        loc = {k: v for k, v in self.location.items() if k != "offset"}
        return (self.kind, tuple(sorted(loc.items())), self.evidence)

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "kind": self.kind,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "location": dict(self.location),
            "where": self.where(),
            "heuristic": self.heuristic,
            "removable": self.removable,
            "detector": self.detector,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Finding:
        if not isinstance(data, dict):
            raise TypeError("a finding is not an object")
        loc = data.get("location") or {}
        if not isinstance(loc, dict):
            raise TypeError("a location is not an object")
        clean_loc = {}
        for k, v in loc.items():
            if k in ("page", "offset"):
                clean_loc[k] = _int(v)
            elif k == "time":
                clean_loc[k] = _float(v)
            elif k in ("part", "field", "channel"):
                clean_loc[k] = excerpt(v, 120)
        return cls(
            category=str(data["category"]),
            kind=excerpt(data.get("kind", ""), 80),
            title=str(data.get("title", "")),
            severity=str(data.get("severity", LOW)),
            confidence=_float(data.get("confidence", 0.0)),
            evidence=str(data.get("evidence", "")),
            location=clean_loc,
            heuristic=bool(data.get("heuristic", False)),
            removable=bool(data.get("removable", False)),
            detector=excerpt(data.get("detector", ""), 40),
        )


@dataclass
class FileReport:
    path: str
    name: str
    kind: str | None = None
    size: int = 0
    findings: list[Finding] = field(default_factory=list)
    #: Detectors that ran, and ones that did not with the reason.
    analysed: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    error: str = ""
    truncated: bool = False
    seconds: float = 0.0
    #: Results of consented online checks (core.watermark.online); made in
    #: the parent only, never taken from a scanning child.
    online: list[dict] = field(default_factory=list)
    #: Detectors that did not finish (an error, their time budget): what
    #: they would have found is unknown (the cleaned copy's check needs it).
    incomplete: list[str] = field(default_factory=list)
    #: Data a later step needs: "c2pa_chains" - per manifest the signer's
    #: certificate chain, base64 DER (core.watermark.online checks it).
    extras: dict = field(default_factory=dict)
    #: Kinds that reached :data:`MAX_PER_KIND` (more of them were dropped);
    #: ``truncated`` is set too. Other kinds' lists are whole unless
    #: ``stopped`` (time, read or total limits).
    capped: list[str] = field(default_factory=list)

    def __setattr__(self, name, value) -> None:
        if name == "truncated" and value:
            # Set from outside add(): a time, read or total limit.
            self.__dict__["_cap_only"] = False
        object.__setattr__(self, name, value)

    @property
    def stopped(self) -> bool:
        """Whether the list is incomplete for more than the kinds in ``capped``
        (``truncated`` set by anything but the per-kind limit)."""
        return self.truncated and not self.__dict__.get("_cap_only", False)

    def add(self, finding: Finding) -> None:
        """Keep *finding* within the limits: at most :data:`MAX_PER_KIND` of
        one kind, :data:`MAX_FINDINGS` in all - when full, a less severe
        finding makes room, so a high one is never dropped for low ones."""
        findings = self.findings
        # Findings per kind (not a field: not part of the report).
        counts = self.__dict__.setdefault("_kinds", Counter())
        if sum(counts.values()) != len(findings):  # the list was changed directly
            counts.clear()
            counts.update(f.kind for f in findings)
        if counts[finding.kind] >= MAX_PER_KIND:
            same = [i for i, f in enumerate(findings) if f.kind == finding.kind]
            if same:
                if not self.truncated:
                    self.__dict__["_cap_only"] = True
                    self.__dict__["truncated"] = True
                if finding.kind not in self.capped:
                    self.capped.append(finding.kind)
                weakest = min(same, key=lambda i: findings[i].rank)
                if findings[weakest].rank < finding.rank:
                    findings[weakest] = finding
                return
        if len(findings) >= MAX_FINDINGS:
            self.truncated = True
            weakest = min(range(len(findings)), key=lambda i: findings[i].rank)
            if findings[weakest].rank < finding.rank:
                counts[findings[weakest].kind] -= 1
                counts[finding.kind] += 1
                findings[weakest] = finding
            return
        counts[finding.kind] += 1
        findings.append(finding)

    def by_category(self) -> dict[str, list[Finding]]:
        out: dict[str, list[Finding]] = {c: [] for c in CATEGORIES}
        for f in self.findings:
            out[f.category].append(f)
        for items in out.values():
            items.sort(key=lambda f: (-f.rank, -f.confidence, f.kind))
        return out

    def worst(self) -> str | None:
        return max((f.severity for f in self.findings), key=_SEVERITY_RANK.get, default=None)

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "name": self.name,
            "kind": self.kind,
            "size": self.size,
            "error": self.error,
            "truncated": self.truncated,
            "stopped": self.stopped,
            "capped": list(self.capped),
            "seconds": round(self.seconds, 3),
            "analysed": list(self.analysed),
            "skipped": list(self.skipped),
            "incomplete": list(self.incomplete),
            "findings": [f.to_dict() for f in self.findings],
            "online": list(self.online),
            "extras": dict(self.extras),
        }

    @classmethod
    def from_dict(cls, data: dict) -> FileReport:
        """A report from a scanning child's answer, validated: anything that is
        not the expected shape raises ValueError / TypeError; online results
        are not taken (only the parent makes them)."""
        if not isinstance(data, dict):
            raise TypeError("the report is not an object")

        def strings(key: str, limit: int, most: int) -> list[str]:
            items = data.get(key) or []
            if not isinstance(items, list):
                raise TypeError(f"{key} is not a list")
            return [excerpt(a, limit) for a in items[:most]]

        kind = data.get("kind")
        from core.watermark.scan import KINDS

        report = cls(
            path=excerpt(data.get("path", ""), 4096),
            name=excerpt(data.get("name", ""), 1024),
            kind=kind if kind in KINDS else None,
            size=_int(data.get("size") or 0),
            error=excerpt(data.get("error", ""), 500),
            truncated=bool(data.get("truncated", False)),
            seconds=_float(data.get("seconds") or 0.0),
            analysed=strings("analysed", 80, 100),
            skipped=strings("skipped", 300, 100),
            incomplete=strings("incomplete", 80, 100),
        )
        report.capped = [c for c in strings("capped", 80, 100) if c]
        if report.truncated and report.capped and data.get("stopped") is False:
            report.__dict__["_cap_only"] = True
        findings = data.get("findings") or []
        if not isinstance(findings, list):
            raise TypeError("findings is not a list")
        for item in findings[:MAX_FINDINGS]:
            try:
                report.findings.append(Finding.from_dict(item))
            except (KeyError, TypeError, ValueError, OverflowError):
                report.truncated = True
        extras = data.get("extras") or {}
        chains = extras.get("c2pa_chains") if isinstance(extras, dict) else None
        if isinstance(chains, list):
            report.extras["c2pa_chains"] = [
                [str(c) for c in chain[:8] if isinstance(c, str) and len(c) <= 65536]
                for chain in chains[:8] if isinstance(chain, list)
            ]
        roles = extras.get("c2pa_roles") if isinstance(extras, dict) else None
        if isinstance(roles, list):
            report.extras["c2pa_roles"] = [r if r in ("active", "ingredient") else "ingredient"
                                           for r in roles[:8]]
        if isinstance(extras, dict) and extras.get("c2pa_active_unsigned") is True:
            report.extras["c2pa_active_unsigned"] = True
        claims = extras.get("c2pa_claims") if isinstance(extras, dict) else None
        if isinstance(claims, list):
            report.extras["c2pa_claims"] = [
                {k: str(c.get(k)) for k in ("protected", "claim", "signature")
                 if isinstance(c.get(k), str) and len(c.get(k)) <= 2 * 1024**2}
                if isinstance(c, dict) else {} for c in claims[:8]
            ]
        return report


def _int(value) -> int:
    """An integer of a report: 0 ... :data:`MAX_INT` (bools and non-numbers refused)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"not a number: {type(value).__name__}")
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError("not a finite number")
    return max(0, min(MAX_INT, int(value)))


def _float(value) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"not a number: {type(value).__name__}")
    value = float(value)
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError("not a finite number")
    return value
