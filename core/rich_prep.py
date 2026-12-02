"""Untrusted HTML and Markdown made safe to lay out: one linear pass.

Before a page is laid out (core.rich_render, in a child process) its text
is scanned once, character run by character run - no regular expression
that can back-track, no ``find`` repeated from every ``<``: a regex for
table tags was quadratic (``"<td " * 60000``, 240 KB, held all of axross
19 s with Python's lock; release review 0.15.186, N3-C2).

* **Tables nested deeper than** :data:`MAX_TABLE_DEPTH` are taken apart:
  their tags dropped (a cell's end a space, a row's a line break), their
  content kept in the cell around them. Qt's layout cost grows about 1.8
  times per level (N-C1).
* **Long lines are folded:** a run of more than :data:`MAX_LINE` characters
  without a line break gets one (at a space when there is one near, else
  where it is): one 100 KB ``<pre>`` line or word took Qt 10 s and more to
  lay out, and more the narrower the window (N3-C1). Not inside a tag, an
  entity or a ``<style>`` / ``<script>`` block, nor inside a Markdown link
  destination, autolink or reference definition (up to
  :data:`MAX_LINK_CHARS`). A fold is :data:`FOLD_MARK` (a word joiner and
  a zero-width space: a pair no page holds by itself) and the break: the
  text copied from the page drops both, so a long hash, key or URL is
  copied as the page has it (N4-L2, N5-L5).

Both are bounded by the length of the text and use nothing but Python.
"""

from __future__ import annotations

#: Tables nested deeper than this are taken apart.
MAX_TABLE_DEPTH = 6
#: The longest run without a line break left as it is.
MAX_LINE = 400
#: How far back from :data:`MAX_LINE` a fold looks for a space.
FOLD_LOOKBACK = 80
#: The longest tag name looked at.
_NAME_MAX = 16
#: What a fold puts before its line break (core.rich_render drops both
#: from the copied text).
FOLD_MARK = "\u2060\u200b"
#: The longest Markdown link destination, autolink or reference definition
#: kept whole (a fold inside one broke the link: N5-L5); a longer one is
#: folded like any run.
MAX_LINK_CHARS = 8192
#: What ends a tag's name (``<style-x>`` is no ``<style>``: N4-L9).
_NAME_END = " \t\r\n\f/>"

_TABLE_PARTS = frozenset({"table", "tr", "td", "th", "thead", "tbody", "tfoot", "caption",
                          "colgroup", "col"})
_RAW_TEXT = frozenset({"style", "script"})


def _tag_name(tag: str) -> tuple[bool, str]:
    """(closing, lower-case name) of the tag text *tag* (``<...>``)."""
    k, end = 1, len(tag)
    while k < end and tag[k] in " \t\r\n":
        k += 1
    closing = k < end and tag[k] == "/"
    if closing:
        k += 1
        while k < end and tag[k] in " \t\r\n":
            k += 1
    start = k
    while k < end and k - start <= _NAME_MAX and tag[k] not in _NAME_END:
        k += 1
    if k - start > _NAME_MAX:
        return closing, ""  # (no name this pass knows: it stays as it is)
    return closing, tag[start:k].lower()


def _fold(text: str, out: list[str], run: int, max_line: int) -> int:
    """Append *text* (outside any tag) to *out*, a line break into every run
    longer than *max_line*; *run* is the length of the current line so far.
    Returns it after *text*. Linear: every character is looked at a bounded
    number of times."""
    start, n = 0, len(text)
    while start < n:
        newline = text.find("\n", start)
        stop = n if newline < 0 else newline + 1
        piece_end = stop if newline < 0 else newline
        k = start
        while piece_end - k > max_line - run:
            cut = k + max(1, max_line - run)
            # (a space near the end of the run, else the run's end - never
            # inside an entity: "&...;" is short)
            window_start = max(k, cut - FOLD_LOOKBACK)
            space = text.rfind(" ", window_start, cut)
            if space > k:
                cut = space + 1
            amp = text.rfind("&", max(k, cut - 12), cut)
            if amp >= 0 and text.find(";", amp, cut) < 0:
                cut = amp if amp > k else cut
            out.append(text[k:cut])
            out.append(FOLD_MARK + "\n")
            k, run = cut, 0
        out.append(text[k:stop])
        run = 0 if newline >= 0 else run + (piece_end - k)
        start = stop
    return run


def prepare_html(text: str, *, max_depth: int = MAX_TABLE_DEPTH, max_line: int = MAX_LINE) -> str:
    """*text* (HTML) with deep tables taken apart and long lines folded (see
    the module). One pass: ``<`` and ``>`` split the text into tags and
    runs; a ``<`` inside a tag starts the tag anew, as a browser would
    read it as text."""
    out: list[str] = []
    depth = 0
    run = 0
    raw_until = ""  # inside <style> / <script>: copied as it is, up to its end tag
    pos, n = 0, len(text)
    # The next "<" and ">" found so far: each is searched for again only
    # once passed, so the searches together read the text once.
    next_lt = next_gt = -1
    while pos < n:
        if next_lt < pos:
            next_lt = text.find("<", pos)
            if next_lt < 0:
                next_lt = n
        lt = next_lt
        if lt > pos:
            if raw_until:
                out.append(text[pos:lt])
            else:
                run = _fold(text[pos:lt], out, run, max_line)
        if lt >= n:
            break
        # the tag: up to its ">", or to the next "<" (then it was text)
        if next_gt <= lt:
            next_gt = text.find(">", lt + 1)
            if next_gt < 0:
                next_gt = n
        next_lt = text.find("<", lt + 1)
        if next_lt < 0:
            next_lt = n
        gt = min(next_gt, next_lt)
        if gt >= n or text[gt] == "<":
            chunk = text[lt:gt]
            if raw_until:
                out.append(chunk)
            else:
                run = _fold(chunk.replace("<", "&lt;", 1), out, run, max_line)
            pos = gt
            continue
        tag = text[lt:gt + 1]
        pos = gt + 1
        closing, name = _tag_name(tag)
        if raw_until:
            out.append(tag)
            if closing and name == raw_until:
                raw_until = ""
            continue
        if not closing and name in _RAW_TEXT and not tag.rstrip(">").rstrip().endswith("/"):
            raw_until = name
            out.append(tag)
            continue
        if name not in _TABLE_PARTS:
            out.append(tag)
            continue
        if name == "table":
            if closing:
                deep = depth > max_depth
                depth = max(0, depth - 1)
            else:
                depth += 1
                deep = depth > max_depth
            if not deep:
                out.append(tag)
            continue
        if depth > max_depth:
            if name in ("td", "th"):
                out.append(" ")
            elif name == "tr" and closing:
                out.append("<br>")
            continue
        out.append(tag)
    return "".join(out)


def _link_spans(line: str) -> list[tuple[int, int]]:
    """The spans of *line* a fold must not cut: a reference definition
    (``[x]: url``) whole, the destination of an inline link or image
    (``](...)``), an autolink (``<scheme:...>``). Linear: each find moves on."""
    spans: list[tuple[int, int]] = []
    head = line.lstrip(" ")
    if len(line) - len(head) <= 3 and head.startswith("["):
        close = head.find("]:")
        if close > 0:
            return [(0, min(len(line), MAX_LINK_CHARS))]
    pos = 0
    n = len(line)
    while pos < n:
        paren = line.find("](", pos)
        angle = line.find("<", pos)
        if paren < 0 and angle < 0:
            break
        if paren >= 0 and (angle < 0 or paren < angle):
            end = line.find(")", paren + 2)
            if end < 0:
                break
            if end + 1 - paren <= MAX_LINK_CHARS:
                spans.append((paren, end + 1))
            pos = end + 1
            continue
        end = line.find(">", angle + 1)
        if end < 0:
            break
        inner = line[angle + 1:end]
        if end + 1 - angle <= MAX_LINK_CHARS and inner and " " not in inner \
                and (":" in inner or "@" in inner):
            spans.append((angle, end + 1))
        pos = end + 1
    return spans


def prepare_markdown(text: str, *, max_line: int = MAX_LINE) -> str:
    """*text* (Markdown) with long lines folded (a soft break in a
    paragraph, a wrapped line in code) - never inside a link's destination,
    an autolink or a reference definition (see :func:`_link_spans`)."""
    out: list[str] = []
    run = 0
    for line in text.splitlines(keepends=True):
        if len(line) <= max_line - run and "\n" in line:
            out.append(line)
            run = 0
            continue
        spans = _link_spans(line) if ("](" in line or "<" in line or "]:" in line) else []
        at = 0
        for start, stop in spans:
            if start > at:
                run = _fold(line[at:start], out, run, max_line)
            out.append(line[start:stop])  # (kept whole: it is a link)
            run += stop - start
            at = stop
        if at < len(line):
            run = _fold(line[at:], out, run, max_line)
    return "".join(out)


def prepare(kind: str, text: str) -> str:
    """:func:`prepare_html` or :func:`prepare_markdown` by *kind*."""
    return prepare_markdown(text) if kind == "markdown" else prepare_html(text)


__all__ = ["FOLD_MARK", "MAX_LINE", "MAX_TABLE_DEPTH", "prepare", "prepare_html", "prepare_markdown"]
