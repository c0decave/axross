"""Export Watermark Spy reports as JSON or Markdown (no Qt).

Evidence and names come from hostile files: in Markdown every value is
escaped (Markdown and HTML special characters, table pipes, line breaks),
so an exported report never renders a link, an image or markup that the
file chose.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from core.watermark import model as M

FORMAT_VERSION = 1
EXPORT_FORMATS = ("json", "markdown")
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|<>~&])")


def md(text) -> str:
    """*text* safe in a Markdown table cell: one line, special characters escaped."""
    text = M.excerpt(text, 400).replace("\r", " ").replace("\n", " ")
    return _MD_SPECIAL.sub(r"\\\1", text)


def to_json(reports, *, cleaned=None) -> str:
    """The reports as JSON; without the internal ``extras`` (certificate
    chains and raw claim bytes the online check uses): an export carries
    the evidence excerpts, not the file's contents."""
    files = []
    for r in reports:
        item = r.to_dict()
        item.pop("extras", None)
        files.append(item)
    data = {
        "tool": "watermark-spy",
        "version": FORMAT_VERSION,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "files": files,
    }
    if cleaned:
        data["cleaned_copies"] = [c.to_dict() for c in cleaned]
    return json.dumps(data, indent=2, ensure_ascii=False)


def _table(findings) -> list[str]:
    lines = ["| Severity | Confidence | Finding | Where | Evidence |",
             "|---|---|---|---|---|"]
    for f in findings:
        title = md(f.title) + (" *(heuristic)*" if f.heuristic else "")
        lines.append(f"| {f.severity} | {f.confidence:.2f} | {title} | {md(f.where())} | "
                     f"{md(f.evidence)} |")
    return lines


def to_markdown(reports, *, cleaned=None) -> str:
    out = ["# Watermark Spy report", "",
           f"Created {datetime.now(timezone.utc).isoformat(timespec='seconds')}. "
           "Heuristic findings can be false positives; nothing was validated online "
           "unless a section says so.", ""]
    for r in reports:
        out += [f"## {md(r.name)}", "", f"- Path: {md(r.path)}", f"- Type: {md(r.kind or '?')}",
                f"- Size: {r.size} bytes"]
        if r.error:
            out.append(f"- Error: {md(r.error)}")
        if r.stopped:
            out.append("- The scan stopped early; the list is incomplete.")
        elif r.capped:
            out.append(f"- Only the first {M.MAX_PER_KIND} findings of each of these kinds are "
                       f"listed: {md(', '.join(r.capped))}")
        for note in r.skipped:
            out.append(f"- Not analysed: {md(note)}")
        if r.incomplete:
            out.append(f"- Did not finish: {md(', '.join(r.incomplete))}")
        out.append("")
        if not r.findings and not r.error:
            out += ["No findings.", ""]
        for category, items in r.by_category().items():
            if items:
                out += [f"### {M.CATEGORY_TITLES[category]}", ""] + _table(items) + [""]
        for check in r.online:
            out += [f"### Online check ({md(check.get('host', '?'))})", "",
                    f"- {md(check.get('result', ''))}", f"- At: {md(check.get('at', ''))}", ""]
    for c in cleaned or []:
        out += [f"## Cleaned copy of {md(c.path)}", ""]
        if c.error:
            out += [f"Not written: {md(c.error)}", ""]
            continue
        out += [f"- Written: {md(c.output)}", f"- SHA-256: {md(c.sha256)}",
                f"- Original: {md(c.original_text())}", f"- Result: {c.summary()}"]
        if c.c2pa_present:
            out.append(f"- {c.c2pa_text()}")  # (our own words, no file data)
        out += [f"- Step: {md(s)}" for s in c.steps]
        out += [f"- Not fully checked: {md(n)}" for n in c.notes] + [""]
        if c.removed:
            out += ["### Removed", ""] + _table(c.removed) + [""]
        if c.remains:
            out += ["### Remains in the copy", ""] + _table(c.remains) + [""]
        if c.new:
            out += ["### New in the copy", ""] + _table(c.new) + [""]
        if c.unverified:
            out += ["### Not confirmed (removed or not: the copy's rescan cannot say)", ""]
            out += _table(c.unverified) + [""]
    return "\n".join(out).rstrip() + "\n"


def export(reports, fmt: str = "json", *, cleaned=None) -> str:
    if fmt == "json":
        return to_json(reports, cleaned=cleaned)
    if fmt == "markdown":
        return to_markdown(reports, cleaned=cleaned)
    raise ValueError(f"format must be one of {EXPORT_FORMATS}")
