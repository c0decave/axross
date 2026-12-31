"""Mermaid ``sequenceDiagram`` drawn as SVG (see core.mermaid): participants and actors (``as`` names),
messages (``->> -->> -> --> -x --x -) --)``, ``+``/``-`` activation marks read, not drawn), notes
(left of / right of / over), blocks (loop, alt/else, opt, par/and, critical/option, break, rect),
autonumber, comments. Anything else raises Unsupported. Bounded: MAX_PARTICIPANTS, MAX_EVENTS."""
from __future__ import annotations

import re
import time

from core import mermaid as M
from core.mermaid_parse import Unsupported, clean_label

MAX_PARTICIPANTS = 20
MAX_EVENTS = 200
_MSG = re.compile(r"(?P<a>[\w.]+)[ \t]*(?P<arrow>--?(?:>>|>|x|\)))[ \t]*(?P<act>[+-])?(?P<b>[\w.]+)[ \t]*(?::(?P<text>.*))?\Z")
_NOTE = re.compile(r"[Nn]ote[ \t]+(?P<side>left of|right of|over)[ \t]+(?P<who>[\w.]+(?:[ \t]*,[ \t]*[\w.]+)?)[ \t]*:(?P<text>.*)\Z")
_PART = re.compile(r"(?P<kind>participant|actor)[ \t]+(?P<id>[\w.]+)(?:[ \t]+as[ \t]+(?P<alias>.+))?\Z")
_BLOCKS = {"loop": "loop", "alt": "alt", "opt": "opt", "par": "par", "critical": "critical", "break": "break",
           "rect": "", "box": None}
_ELSE = {"else": "alt", "and": "par", "option": "critical"}
PART_H = 36.0
STEP = 34.0


def parse(source: str):
    parts: dict = {}
    events: list = []
    auto = False
    stack: list = []
    source = re.sub(r"\A\s*---\n.*?\n---[ \t]*\n", "", source.replace("\r\n", "\n").replace("\r", "\n"), count=1, flags=re.S)
    lines = [x.strip() for x in source.split("\n")]
    if len(lines) > 4 * MAX_EVENTS:
        raise Unsupported("more than %d lines in the diagram" % (4 * MAX_EVENTS))
    seen_head = False
    for raw in lines:
        if not raw or raw.startswith("%%"):
            continue
        if not seen_head:
            seen_head = True
            if raw != "sequenceDiagram":
                raise Unsupported("not a sequence diagram")
            continue
        raw = raw.rstrip(";")
        if re.match(r"(?:title|accTitle|accDescr)\b[ \t]*:", raw):
            continue
        if len(events) > MAX_EVENTS:
            raise Unsupported("more than %d lines in the diagram" % MAX_EVENTS)
        word = raw.split(None, 1)[0]
        rest = raw[len(word):].strip()
        found = _PART.match(raw)
        if found:
            ident = found.group("id")
            if ident not in parts:
                parts[ident] = [clean_label(found.group("alias") or ident), found.group("kind")]
            continue
        if word == "autonumber":
            auto = True
            continue
        if word in ("activate", "deactivate", "title", "accTitle", "accDescr", "link", "links", "properties", "details"):
            continue
        if word in _BLOCKS and (word != "box"):
            events.append(("open", _BLOCKS[word], clean_label(rest)))
            stack.append(word)
            continue
        if word in _ELSE:
            if not stack:
                raise Unsupported("%s outside a block" % word)
            events.append(("else", _ELSE[word], clean_label(rest)))
            continue
        if word == "end":
            if not stack:
                raise Unsupported("end without a block")
            stack.pop()
            events.append(("close",))
            continue
        found = _NOTE.match(raw)
        if found:
            who = [x.strip() for x in found.group("who").split(",")]
            for w in who:
                parts.setdefault(w, [w, "participant"])
            events.append(("note", found.group("side"), who, clean_label(found.group("text"))))
            continue
        found = _MSG.match(raw)
        if found:
            for w in (found.group("a"), found.group("b")):
                parts.setdefault(w, [w, "participant"])
            arrow = found.group("arrow")
            events.append(("msg", found.group("a"), found.group("b"), clean_label(found.group("text") or ""),
                           arrow.startswith("--"), arrow.lstrip("-")))
            continue
        raise Unsupported("cannot read: %s" % raw[:30])
    if stack:
        raise Unsupported("a block is not closed (no end)")
    if not parts:
        raise Unsupported("the diagram has no participants")
    if len(parts) > MAX_PARTICIPANTS:
        raise Unsupported("more than %d participants" % MAX_PARTICIPANTS)
    return parts, events, auto


def draw(source: str, theme, deadline: float):
    parts, events, auto = parse(source)
    ids = list(parts)
    index = {p: i for i, p in enumerate(ids)}
    n = len(ids)
    head_lines = {p: M.wrap(parts[p][0], 160) for p in ids}
    box_w = {p: max(80.0, max(M.text_width(x) for x in head_lines[p]) + 28) for p in ids}
    gap = [0.0] * max(0, n - 1)  # centre to centre of neighbours
    for i in range(n - 1):
        gap[i] = (box_w[ids[i]] + box_w[ids[i + 1]]) / 2 + 24

    def need(a, b, width):
        lo, hi = sorted((a, b))
        if hi == lo:
            return
        have = sum(gap[lo:hi])
        if have < width:
            extra = (width - have) / (hi - lo)
            for k in range(lo, hi):
                gap[k] += extra
    number = 0
    for ev in events:
        if time.monotonic() > deadline:
            raise Unsupported("it takes too long to lay out")
        if ev[0] == "msg":
            w = M.text_width(ev[3]) + 40 + (24 if auto else 0)
            need(index[ev[1]], index[ev[2]], w if ev[1] != ev[2] else 0)
            if ev[1] == ev[2] and index[ev[1]] < n - 1:
                need(index[ev[1]], index[ev[1]] + 1, w + 30)
        elif ev[0] == "note":
            w = max(M.text_width(x) for x in M.wrap(ev[3], 200)) + 24 if ev[3] else 60
            who = [index[x] for x in ev[2]]
            if ev[1] == "over" and len(who) == 2:
                need(who[0], who[1], w)
            elif ev[1] == "right of" and who[0] < n - 1:
                need(who[0], who[0] + 1, w + 20)
            elif ev[1] == "left of" and who[0] > 0:
                need(who[0] - 1, who[0], w + 20)
    left = max(40.0, box_w[ids[0]] / 2 + 10)
    for ev in events:  # (a note left of the first)
        if ev[0] == "note" and ev[1] == "left of" and index[ev[2][0]] == 0:
            left = max(left, M.text_width(ev[3]) + 60)
    xs = [left]
    for g in gap:
        xs.append(xs[-1] + g)
    cx = {p: xs[i] for i, p in enumerate(ids)}
    y = PART_H + 26.0
    body, frames, stack = [], [], []
    labels = []
    lo_x, hi_x = left - box_w[ids[0]] / 2, xs[-1] + box_w[ids[-1]] / 2
    fg, edge = theme.text, theme.edge
    fg = M.readable(fg, theme.page)
    for ev in events:
        kind = ev[0]
        if kind == "open":
            stack.append({"kind": ev[1], "label": ev[2], "y": y, "lo": 1e9, "hi": -1e9, "seps": []})
            y += 26 if ev[2] else 20
        elif kind == "else":
            stack[-1]["seps"].append((y, ev[2]))
            y += 24
        elif kind == "close":
            frame = stack.pop()
            frame["end"] = y
            frames.append((len(stack), frame))
            y += 12
            if stack:
                stack[-1]["lo"], stack[-1]["hi"] = min(stack[-1]["lo"], frame["lo"]), max(stack[-1]["hi"], frame["hi"])
        elif kind == "msg":
            a, b = cx[ev[1]], cx[ev[2]]
            text = ev[3]
            if auto:
                number += 1
                text = "%d. %s" % (number, text) if text else str(number)
            dotted = ev[4]
            dash = ' stroke-dasharray="5 4"' if dotted else ""
            lines = M.wrap(text, 260) if text else []
            used_lo, used_hi = min(a, b), max(a, b)
            if ev[1] == ev[2]:
                h = 26.0
                body.append('<path d="M%.1f,%.1f h30 v%.1f h-30" fill="none" stroke="%s" stroke-width="1.6"%s/>'
                            % (a, y + 6, h, edge, dash))
                body.append(M.head_svg(_head(ev[5]), (a, y + 6 + h), (-1.0, 0.0), edge, 1.6))
                labels.append(M.text_svg(lines, a + 36 + max([M.text_width(x) for x in lines] + [0]) / 2, y + 6 + h / 2, fg, 13.0))
                used_hi = a + 36 + max([M.text_width(x) for x in lines] + [0])
                y += h + STEP - 10
            else:
                ty = y + 6 + len(lines) * 16
                end = (b - 1.0, ty) if b > a else (b + 1.0, ty)
                d = (1.0, 0.0) if b > a else (-1.0, 0.0)
                tip = M.head_svg(_head(ev[5]), end, d, edge, 1.6)
                short = M._inset(end, d, 9.0 if _head(ev[5]) == "arrow" else 0.0)
                body.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="1.6"%s/>'
                            % (a, ty, short[0], short[1], edge, dash))
                body.append(tip if ev[5] != ")" else _open_head(end, d, edge))
                if lines:
                    labels.append(M.text_svg(lines, (a + b) / 2, ty - 12 - (len(lines) - 1) * 8, fg, 13.0))
                y = ty + STEP - 8
            for fr in stack:
                fr["lo"], fr["hi"] = min(fr["lo"], used_lo), max(fr["hi"], used_hi)
        elif kind == "note":
            lines = M.wrap(ev[3], 200) if ev[3] else [""]
            w = max([M.text_width(x) for x in lines] + [30.0]) + 22
            h = len(lines) * M.LINE + 12
            who = [cx[x] for x in ev[2]]
            if ev[1] == "over":
                mid = sum(who) / len(who)
                if len(who) == 2:
                    w = max(w, abs(who[1] - who[0]) + 40)
                x0 = mid - w / 2
            elif ev[1] == "right of":
                x0 = who[0] + 12
            else:
                x0 = who[0] - 12 - w
            fill = M.mix("#e3b341", theme.page, 0.28)
            ink = M.readable(theme.text, fill)
            body.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="3" fill="%s" stroke="%s"/>'
                        % (x0, y, w, h, fill, M.mix("#e3b341", theme.page, 0.8)))
            labels.append(M.text_svg(lines, x0 + w / 2, y + h / 2, ink, 13.0))
            lo_x, hi_x = min(lo_x, x0), max(hi_x, x0 + w)
            for fr in stack:
                fr["lo"], fr["hi"] = min(fr["lo"], x0), max(fr["hi"], x0 + w)
            y += h + 14
    end_y = y + 6
    out = []
    for p in ids:  # lifelines, then the boxes at both ends
        out.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="1" stroke-dasharray="4 4" '
                   'stroke-opacity="0.7"/>' % (cx[p], PART_H, cx[p], end_y, theme.cluster_stroke if False else edge))
    frame_out = []
    for depth, fr in sorted(frames, key=lambda t: t[0]):
        lo = min(fr["lo"], 1e9)
        x0 = (lo if lo < 1e8 else lo_x) - 14
        x1 = (fr["hi"] if fr["hi"] > -1e8 else hi_x) + 14
        x0, x1 = max(x0, lo_x - 14), min(max(x1, x0 + 80), hi_x + 40)
        ytop, ybot = fr["y"] - 2, fr["end"] - 4
        if fr["kind"]:
            frame_out.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="none" stroke="%s" stroke-width="1.2"/>'
                             % (x0, ytop, x1 - x0, ybot - ytop, edge))
            tag = fr["kind"]
            tw = M.text_width(tag) + 16
            frame_out.append('<path d="M%.1f,%.1f h%.1f v%.1f l-6,6 h-%.1f z" fill="%s" stroke="%s"/>'
                             % (x0, ytop, tw, 12, tw - 6, M.mix(theme.link, theme.page, 0.2), edge))
            frame_out.append(M.text_svg([tag], x0 + tw / 2 - 2, ytop + 9, M.readable(theme.text, M.mix(theme.link, theme.page, 0.2)), 12.0))
            if fr["label"]:
                frame_out.append(M.text_svg(["[%s]" % fr["label"]], x0 + tw + 8 + M.text_width(fr["label"], 13.0) / 2 + 6, ytop + 10,
                                            fg, 13.0))
            for sy, label in fr["seps"]:
                frame_out.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-dasharray="6 4"/>'
                                 % (x0, sy - 4, x1, sy - 4, edge))
                if label:
                    frame_out.append(M.text_svg(["[%s]" % label], x0 + 10 + M.text_width(label, 13.0) / 2, sy + 8, fg, 13.0))
        else:
            frame_out.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="%s" fill-opacity="0.12"/>'
                             % (x0, ytop, x1 - x0, ybot - ytop, theme.link))
    boxes = []
    for p in ids:
        for top in (0.0, end_y):
            w = box_w[p]
            h = PART_H if len(head_lines[p]) == 1 else len(head_lines[p]) * M.LINE + 14
            boxes.append(M.shape_svg("round" if parts[p][1] == "actor" else "rect", cx[p], top + h / 2, w, h,
                                     theme.node_fill, 'stroke="%s" stroke-width="1.5"' % theme.node_stroke))
            boxes.append(M.text_svg(head_lines[p], cx[p], top + h / 2, theme.node_text))
    width = int(max(hi_x, xs[-1] + box_w[ids[-1]] / 2) + 30)
    height = int(end_y + PART_H + 24)
    return width, height, "".join(frame_out + out + body + boxes + labels)


def _head(arrow: str) -> str:
    return {">>": "arrow", ">": "none", "x": "cross", ")": "none"}.get(arrow, "arrow")


def _open_head(tip, d, colour: str) -> str:
    x, y = tip
    nx, ny = -d[1], d[0]
    return ('<path d="M%.1f,%.1f L%.1f,%.1f L%.1f,%.1f" fill="none" stroke="%s" stroke-width="1.6"/>'
            % (x - d[0] * 9 + nx * 5, y - d[1] * 9 + ny * 5, x, y, x - d[0] * 9 - nx * 5, y - d[1] * 9 - ny * 5, colour))
