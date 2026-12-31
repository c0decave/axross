"""Mermaid diagrams drawn natively (axross-markdown 0.17.6): text -> SVG, offline.

``to_svg(source, colours, seconds)`` returns an SVG document or raises
:class:`Unsupported` (the message is one line for the page). No Qt, no
network, no script: the SVG holds shapes and text only - every label is escaped
as text, every colour was checked (core.mermaid_parse.colour), every number is
ours. The source rides along in a ``<desc>`` (base64) so a viewer can copy it.
Read the module docstring of core.mermaid_parse for what is drawn; the layout
is core.mermaid_layout's. ``sequenceDiagram`` is core.mermaid_sequence's.
"""
from __future__ import annotations

import base64
import functools
import re
import time
import unicodedata

from core import mermaid_layout as L
from core.mermaid_parse import MAX_LINE, MAX_SOURCE, NotDrawn, Unsupported, parse

MAX_SIDE = 30000
MAX_AREA = 16_000_000
FONT = 14.0
LINE = 18.0
WRAP = 220.0
MAX_LINES = 14
SOURCE_ID = "axross-mermaid-source"

_NARROW = set("iljtfI.,:;!|'` ()[]{}-/\\\"")
_WIDE = set("mwMW@%")


def char_width(c: str) -> float:
    """The width of *c* in em of a sans-serif font (an estimate: the drawing centres its text, so it
    only has to leave room)."""
    if c in _NARROW:
        return 0.32
    if c in _WIDE:
        return 0.86
    if c.isupper():
        return 0.68
    if c.isdigit():
        return 0.58
    if ord(c) < 128:
        return 0.55
    if unicodedata.combining(c):
        return 0.0
    return 1.0 if unicodedata.east_asian_width(c) in ("W", "F") else 0.6


def text_width(text: str, size: float = FONT) -> float:
    return sum(char_width(c) for c in text) * size * 1.04


def wrap(label: str, width: float = WRAP, size: float = FONT) -> list:
    """*label* as lines no wider than *width* (words kept, a longer word cut), at most MAX_LINES. One pass
    over the text (running sums of widths); the same label asked again is not worked out again."""
    return list(_wrapped(label[:2000], width, size))


@functools.lru_cache(maxsize=512)
def _wrapped(label: str, width: float, size: float) -> tuple:
    unit = size * 1.04
    space = char_width(" ") * unit
    lines: list = []
    for raw in label.split("\n"):
        line, current = "", 0.0
        for word in raw.split(" "):
            widths = [char_width(c) * unit for c in word]
            whole = sum(widths)
            if whole > width and len(word) > 1:  # (a word wider than a line: cut where the running sum passes it)
                if line:
                    lines.append(line)
                start, run = 0, 0.0
                for i, w in enumerate(widths):
                    if run + w > width and i > start:
                        lines.append(word[start:i])
                        start, run = i, 0.0
                    run += w
                line, current = word[start:], run
            elif line and current + space + whole > width:
                lines.append(line)
                line, current = word, whole
            else:
                line, current = (line + " " + word, current + space + whole) if line else (word, whole)
            if len(lines) > MAX_LINES:
                break
        lines.append(line)
        if len(lines) > MAX_LINES:
            break
    if len(lines) > MAX_LINES:
        lines = lines[:MAX_LINES - 1] + [lines[MAX_LINES - 1].rstrip()[:30] + "…"]
    return tuple(lines)


def esc(text: str) -> str:
    """*text* as XML text: escaped, characters XML 1.0 cannot hold left out."""
    text = "".join(c for c in text if c in "\t\n" or (c >= " " and c not in "\x7f￾￿" and not "\ud800" <= c <= "\udfff"))
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


# -- colours --

def rgb(value: str, fallback=(128, 128, 128)):
    try:
        v = value.lstrip("#")
        if len(v) == 3:
            v = "".join(c * 2 for c in v)
        return int(v[0:2], 16), int(v[2:4], 16), int(v[4:6], 16)
    except (ValueError, AttributeError):
        return fallback


def hexa(c) -> str:
    return "#%02x%02x%02x" % tuple(max(0, min(255, round(v))) for v in c)


def mix(a: str, b: str, t: float) -> str:
    """*a* with *t* of it over *b*."""
    ca, cb = rgb(a), rgb(b)
    return hexa(tuple(x * t + y * (1 - t) for x, y in zip(ca, cb)))


def luminance(value: str) -> float:
    def lin(v):
        v /= 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = (lin(v) for v in rgb(value))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a: str, b: str) -> float:
    la, lb = luminance(a), luminance(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def readable(preferred: str, ground: str, need: float = 4.5) -> str:
    """*preferred* on *ground* when it reads (contrast of *need*), else black or white, whichever reads better."""
    if contrast(preferred, ground) >= need:
        return preferred
    return "#000000" if contrast("#000000", ground) >= contrast("#ffffff", ground) else "#ffffff"


class Theme:
    def __init__(self, palette: dict):
        g = lambda key, default: palette.get(key) or default  # noqa: E731
        self.page = g("page_bg", "#ffffff")
        self.text = g("text", "#1f2328")
        self.link = g("link", "#0969da")
        self.muted = g("muted", "#59636e")
        self.dark = luminance(self.page) < 0.3
        self.node_fill = mix(self.link, self.page, 0.13)
        self.node_stroke = mix(self.link, self.text, 0.8) if not self.dark else mix(self.link, self.page, 0.9)
        self.node_text = readable(self.text, self.node_fill)
        self.edge = self.muted if contrast(self.muted, self.page) >= 3.5 else self.text
        self.edge_text = readable(self.text, self.page)
        self.cluster_fill = mix(self.text, self.page, 0.05)
        self.cluster_stroke = mix(self.muted, self.page, 0.6)
        self.label_bg = self.page


# -- shapes: (width, height) of a label's block and the drawing of each shape --

def node_size(shape: str, lines: list, size: float = FONT):
    tw = max([text_width(line, size) for line in lines] + [0.0])
    th = max(1, len(lines)) * LINE
    if shape in ("circle", "dcircle"):
        d = max(40.0, 2 * ((tw / 2) ** 2 + (th / 2) ** 2) ** 0.5 + 12)
        d += 10 if shape == "dcircle" else 0
        return d, d
    if shape == "diamond":
        return max(60.0, tw * 1.8 + 26), max(50.0, th * 2.2 + 18)
    if shape == "hexagon":
        return max(70.0, tw + 56), max(40.0, th + 22)
    if shape == "cylinder":
        return max(60.0, tw + 34), max(50.0, th + 38)
    if shape in ("para", "paraalt", "trap", "trapalt", "asym"):
        return max(70.0, tw + 52), max(38.0, th + 20)
    if shape == "stadium":
        return max(70.0, tw + 44), max(38.0, th + 20)
    return max(56.0, tw + 34), max(38.0, th + 20)


def shape_svg(shape: str, cx: float, cy: float, w: float, h: float, fill: str, line: str) -> str:
    x, y = cx - w / 2, cy - h / 2
    style = 'fill="%s" %s' % (fill, line)
    if shape in ("rect", "subroutine"):
        out = '<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" %s/>' % (x, y, w, h, style)
        if shape == "subroutine":
            out += ('<path d="M%.1f,%.1f V%.1f M%.1f,%.1f V%.1f" %s fill="none"/>'
                    % (x + 8, y, y + h, x + w - 8, y, y + h, line))
        return out
    if shape == "round":
        return '<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="9" %s/>' % (x, y, w, h, style)
    if shape == "stadium":
        return '<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="%.1f" %s/>' % (x, y, w, h, h / 2, style)
    if shape in ("circle", "dcircle"):
        out = '<circle cx="%.1f" cy="%.1f" r="%.1f" %s/>' % (cx, cy, w / 2, style)
        if shape == "dcircle":
            out += '<circle cx="%.1f" cy="%.1f" r="%.1f" %s fill="none"/>' % (cx, cy, w / 2 - 5, line)
        return out
    if shape == "diamond":
        pts = [(cx, y), (x + w, cy), (cx, y + h), (x, cy)]
    elif shape == "hexagon":
        k = h / 4
        pts = [(x + k, y), (x + w - k, y), (x + w, cy), (x + w - k, y + h), (x + k, y + h), (x, cy)]
    elif shape == "para":
        k = 12
        pts = [(x + k, y), (x + w, y), (x + w - k, y + h), (x, y + h)]
    elif shape == "paraalt":
        k = 12
        pts = [(x, y), (x + w - k, y), (x + w, y + h), (x + k, y + h)]
    elif shape == "trap":
        k = 14
        pts = [(x + k, y), (x + w - k, y), (x + w, y + h), (x, y + h)]
    elif shape == "trapalt":
        k = 14
        pts = [(x, y), (x + w, y), (x + w - k, y + h), (x + k, y + h)]
    elif shape == "asym":
        k = 14
        pts = [(x, y), (x + w, y), (x + w, y + h), (x, y + h), (x + k, cy)]
    elif shape == "cylinder":
        e = 8.0
        d = ("M%.1f,%.1f A%.1f,%.1f 0 0 1 %.1f,%.1f V%.1f A%.1f,%.1f 0 0 1 %.1f,%.1f Z"
             % (x, y + e, w / 2, e, x + w, y + e, y + h - e, w / 2, e, x, y + h - e))
        d2 = "M%.1f,%.1f A%.1f,%.1f 0 0 0 %.1f,%.1f" % (x, y + e, w / 2, e, x + w, y + e)
        return '<path d="%s" %s/><path d="%s" %s fill="none"/>' % (d, style, d2, line)
    else:
        return '<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" %s/>' % (x, y, w, h, style)
    return '<polygon points="%s" %s/>' % (" ".join("%.1f,%.1f" % p for p in pts), style)


def text_svg(lines: list, cx: float, cy: float, fill: str, size: float = FONT, weight: str = "") -> str:
    """The *lines* centred on (cx, cy): one <text> a line (QtSvg takes no tspan positions, no dominant-baseline)."""
    top = cy - (len(lines) - 1) * LINE / 2 + size * 0.36
    extra = (' font-weight="%s"' % weight if weight else "") + (' font-size="%.0f"' % size if size != FONT else "")
    return "".join('<text x="%.1f" y="%.1f" text-anchor="middle" fill="%s"%s>%s</text>'
                   % (cx, top + i * LINE, fill, extra, esc(line)) for i, line in enumerate(lines) if line)


# -- edges --

def curve_d(points: list, axis: str) -> str:
    d = "M%.1f,%.1f" % points[0]
    for (px, py), (qx, qy) in zip(points, points[1:]):
        if axis == "v":
            m = (py + qy) / 2
            d += "C%.1f,%.1f %.1f,%.1f %.1f,%.1f" % (px, m, qx, m, qx, qy)
        else:
            m = (px + qx) / 2
            d += "C%.1f,%.1f %.1f,%.1f %.1f,%.1f" % (m, py, m, qy, qx, qy)
    return d


def head_svg(kind: str, tip, direction, colour: str, width: float) -> str:
    """The head of a link at *tip* looking along *direction* (a unit vector)."""
    tx, ty = tip
    dx, dy = direction
    nx, ny = -dy, dx
    if kind == "arrow":
        s = 1.0 + 0.12 * width
        bx, by = tx - dx * 10 * s, ty - dy * 10 * s
        return ('<polygon points="%.1f,%.1f %.1f,%.1f %.1f,%.1f" fill="%s"/>'
                % (tx, ty, bx + nx * 4.6 * s, by + ny * 4.6 * s, bx - nx * 4.6 * s, by - ny * 4.6 * s, colour))
    if kind == "circle":
        return '<circle cx="%.1f" cy="%.1f" r="4.5" fill="%s" stroke="%s" stroke-width="1"/>' % (
            tx - dx * 5, ty - dy * 5, colour, colour)
    if kind == "cross":
        cx, cy = tx - dx * 5, ty - dy * 5
        return ('<path d="M%.1f,%.1f L%.1f,%.1f M%.1f,%.1f L%.1f,%.1f" stroke="%s" stroke-width="2" fill="none"/>'
                % (cx - 4, cy - 4, cx + 4, cy + 4, cx - 4, cy + 4, cx + 4, cy - 4, colour))
    return ""


def _unit(a, b, fallback):
    dx, dy = b[0] - a[0], b[1] - a[1]
    n = (dx * dx + dy * dy) ** 0.5
    return (dx / n, dy / n) if n > 1e-6 else fallback


def _inset(point, direction, amount):
    return (point[0] - direction[0] * amount, point[1] - direction[1] * amount)


class Drawing:
    def __init__(self, graph, theme: Theme, seconds: float):
        self.g, self.t = graph, theme
        self.deadline = time.monotonic() + seconds

    def style_of(self, node):
        """(fill, stroke, text colour, extra attributes) of a node: the theme's, the classes', its own style."""
        t = self.t
        merged: dict = {}
        if "default" in self.g.classdefs:
            merged.update(self.g.classdefs["default"])
        for name in node.classes:
            merged.update(self.g.classdefs.get(name, {}))
        merged.update(node.style)
        fill = merged.get("fill", t.node_fill)
        stroke = merged.get("stroke", t.node_stroke)
        ground = fill if fill != "none" else t.page
        wanted = merged.get("color")
        ink = readable(wanted, ground, 3.0) if wanted else readable(t.text if fill == t.node_fill else t.node_text, ground)
        if fill == t.node_fill and not wanted:
            ink = t.node_text
        extra = ""
        if "stroke-width" in merged:
            extra += ' stroke-width="%.1f"' % merged["stroke-width"]
        else:
            extra += ' stroke-width="1.5"'
        if "stroke-dasharray" in merged:
            extra += ' stroke-dasharray="%s"' % merged["stroke-dasharray"]
        return fill, stroke, ink, extra


def to_svg(source: str, palette: dict, seconds: float = 1.5) -> str:
    """The mermaid *source* as an SVG document in the colours of *palette* (a page's: page_bg, text, link,
    muted, ...) - Unsupported (one line) when it is not drawn."""
    started = time.monotonic()
    if len(source) > MAX_SOURCE:  # (every kind: the sequence diagrams had no bound)
        raise Unsupported("the diagram is longer than %d characters" % MAX_SOURCE)
    if any(len(line) > MAX_LINE for line in source.split("\n")):
        raise Unsupported("a line of the diagram is longer than %d characters" % MAX_LINE)
    head = ""
    plain = re.sub(r"\A\s*---\n.*?\n---[ \t]*\n", "", source.replace("\r\n", "\n").replace("\r", "\n"), count=1, flags=re.S)
    for line in plain.split("\n"):
        line = line.strip()
        if line and not line.startswith("%%"):
            head = line
            break
    word = re.match(r"[\w-]+", head)
    kind = word.group(0) if word else ""
    if kind == "sequenceDiagram":
        from core import mermaid_sequence

        body = mermaid_sequence.draw(source, Theme(palette), started + seconds)
    elif kind in ("flowchart", "flowchart-v2", "flowchart-elk", "graph"):
        body = _flowchart(source, Theme(palette), started + seconds)
    else:
        raise NotDrawn("%s diagrams are not drawn yet" % (kind[:30] or "these"))
    width, height, inner = body
    if width > MAX_SIDE or height > MAX_SIDE or width * height > MAX_AREA:
        raise Unsupported("the diagram is too large to draw (%d x %d)" % (width, height))
    stamp = base64.b64encode(source.encode("utf-8", "replace")).decode("ascii")
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" '
            'font-family="Segoe UI, Helvetica, Arial, DejaVu Sans, sans-serif" font-size="14">'
            '<desc id="%s">%s</desc>%s</svg>' % (width, height, width, height, SOURCE_ID, stamp, inner))



def source_of(svg: str) -> str | None:
    """The mermaid source an SVG of :func:`to_svg` carries."""
    found = re.search(r'<desc id="%s">([A-Za-z0-9+/=]*)</desc>' % SOURCE_ID, svg)
    if not found:
        return None
    try:
        return base64.b64decode(found.group(1)).decode("utf-8", "replace")
    except ValueError:
        return None


def _flowchart(source: str, theme: Theme, deadline: float):
    graph = parse(source)
    d = Drawing(graph, theme, 0)
    sizes, lines_of, labels, titles = {}, {}, {}, {}
    for node in graph.nodes.values():
        L._check(deadline)
        lines = wrap(node.label)
        lines_of[node.id] = lines
        sizes[node.id] = node_size(node.shape, lines)
    for i, e in enumerate(graph.edges):
        if e.label and e.line != "invisible":
            ls = wrap(e.label, 180)
            labels[i] = (max(text_width(x) for x in ls) + 14, len(ls) * LINE + 6)
    clines = {}
    for c in graph.clusters.values():
        clines[c.id] = wrap(c.title, 300)[:2]
        titles[c.id] = (max(text_width(x, FONT) for x in clines[c.id]) + 20, LINE * len(clines[c.id]))
    res = L.layout(graph, sizes, labels, titles, deadline)
    parts_back, parts_edges, parts_nodes, parts_labels = [], [], [], []
    xs0, ys0, xs1, ys1 = [0.0], [0.0], [res.width], [res.height]

    def grow(x0, y0, x1, y1):
        xs0.append(x0)
        ys0.append(y0)
        xs1.append(x1)
        ys1.append(y1)
    order = sorted(res.clusters, key=lambda c: (_depth(graph, c), c))
    for ident in order:
        x, y, w, h = res.clusters[ident]
        c = graph.clusters[ident]
        fill = c.style.get("fill", theme.cluster_fill)
        stroke = c.style.get("stroke", theme.cluster_stroke)
        ground = fill if fill != "none" else theme.page
        ink = readable(c.style.get("color", theme.text), ground, 3.0)
        extra = ' stroke-width="%.1f"' % c.style["stroke-width"] if "stroke-width" in c.style else ""
        parts_back.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="7" fill="%s" stroke="%s"%s/>'
                          % (x, y, w, h, fill, stroke, extra))
        if c.title:
            parts_back.append(text_svg(clines[ident], x + w / 2, y + 6 + LINE * len(clines[ident]) / 2, ink,
                                       weight="600"))
        grow(x, y, x + w, y + h)
    for ident, (cx, cy) in res.nodes.items():
        node = graph.nodes[ident]
        w, h = sizes[ident]
        fill, stroke, ink, extra = d.style_of(node)
        parts_nodes.append(shape_svg(node.shape, cx, cy, w, h, fill, 'stroke="%s"%s' % (stroke, extra)))
        yy = cy + (4 if node.shape == "cylinder" else 0)
        parts_nodes.append(text_svg(lines_of[ident], cx, yy, ink))
        grow(cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2)
    for index in sorted(res.routes):
        _edge(graph, theme, res, index, sizes, labels, parts_edges, parts_labels, grow)
    for index, (cx, cy, w, h) in sorted(res.loops.items()):
        _loop(graph, theme, index, cx, cy, w, h, labels, parts_edges, parts_labels, grow)
    margin = 14.0
    x0, y0 = min(xs0) - margin, min(ys0) - margin
    x1, y1 = max(xs1) + margin, max(ys1) + margin
    inner = '<g transform="translate(%.1f,%.1f)">%s</g>' % (
        -x0, -y0, "".join(parts_back + parts_edges + parts_nodes + parts_labels))
    return int(x1 - x0 + 0.999), int(y1 - y0 + 0.999), inner


def _depth(graph, ident):
    n = 0
    while ident is not None:
        ident = graph.clusters[ident].parent
        n += 1
    return n


def _edge_look(graph, theme, edge):
    style = dict(graph.link_default)
    style.update(edge.style)
    stroke = style.get("stroke", theme.edge)
    if contrast(stroke, theme.page) < 1.6:
        stroke = theme.edge
    width = style.get("stroke-width", 3.2 if edge.line == "thick" else 1.6)
    dash = style.get("stroke-dasharray", "3 4" if edge.line == "dotted" else "")
    ink = readable(style.get("color", theme.edge_text), theme.page, 3.0)
    return stroke, width, dash, ink


def _node_port(res, graph, sizes, ident, flow, out: bool):
    """The point where a link leaves (*out*) or enters the node *ident* of a scope flowing along *flow*."""
    cx, cy = res.nodes[ident]
    w, h = sizes[ident]
    sign = 1 if out else -1
    return (cx + flow[0] * sign * w / 2, cy + flow[1] * sign * h / 2)


def _edge(graph, theme, res, index, sizes, labels, parts_edges, parts_labels, grow):
    route = res.routes[index]
    edge = graph.edges[index]
    flow = route["flow"]
    points = list(route["points"])
    # (a link of a node inside a subgraph: from the node to the box's edge first)
    lo_id, hi_id = (edge.dst, edge.src) if route["reversed"] else (edge.src, edge.dst)
    if lo_id != route["low"] and lo_id in res.nodes:
        points.insert(0, _node_port(res, graph, sizes, lo_id, flow, True))
    if hi_id != route["high"] and hi_id in res.nodes:
        points.append(_node_port(res, graph, sizes, hi_id, flow, False))
    if route["reversed"]:
        points.reverse()
    axis = "v" if flow[0] == 0 else "h"
    if edge.line == "invisible":
        return
    stroke, width, dash, ink = _edge_look(graph, theme, edge)
    fallback = (-flow[0], -flow[1]) if route["reversed"] else flow
    end_dir = _unit(_ctrl_before(points[-2], points[-1], axis), points[-1], fallback)
    start_dir = _unit(_ctrl_before(points[1], points[0], axis), points[0], (-fallback[0], -fallback[1]))
    shown = list(points)
    inset = {"arrow": 9.0, "circle": 10.0, "cross": 10.0, "none": 0.0}
    shown[-1] = _inset(shown[-1], end_dir, inset[edge.head])
    shown[0] = _inset(shown[0], start_dir, inset[edge.tail])
    dash_attr = ' stroke-dasharray="%s"' % dash if dash else ""
    parts_edges.append('<path d="%s" fill="none" stroke="%s" stroke-width="%.1f"%s/>'
                       % (curve_d(shown, axis), stroke, width, dash_attr))
    parts_edges.append(head_svg(edge.head, points[-1], end_dir, stroke, width))
    parts_edges.append(head_svg(edge.tail, points[0], start_dir, stroke, width))
    for p in points:
        grow(p[0], p[1], p[0], p[1])
    if route["label"] and index in labels:
        _label(edge, route["label"][0], route["label"][1], labels[index], ink, theme, parts_labels, grow)


def _ctrl_before(a, b, axis):
    """The control point of the S-curve a -> b next to b (the curve reaches b along it)."""
    return (b[0], (a[1] + b[1]) / 2) if axis == "v" else ((a[0] + b[0]) / 2, b[1])


def _label(edge, cx, cy, size, ink, theme, parts, grow):
    w, h = size
    ls = wrap(edge.label, 180)
    parts.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="4" fill="%s" fill-opacity="0.94"/>'
                 % (cx - w / 2, cy - h / 2, w, h, theme.label_bg))
    parts.append(text_svg(ls, cx, cy, ink, 13.0))
    grow(cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2)


def _loop(graph, theme, index, cx, cy, w, h, labels, parts_edges, parts_labels, grow):
    edge = graph.edges[index]
    stroke, width, dash, ink = _edge_look(graph, theme, edge)
    x = cx + w / 2
    d = "M%.1f,%.1f C%.1f,%.1f %.1f,%.1f %.1f,%.1f" % (x, cy - h / 4, x + 34, cy - h / 2, x + 34, cy + h / 2, x + 9, cy + h / 4)
    dash_attr = ' stroke-dasharray="%s"' % dash if dash else ""
    parts_edges.append('<path d="%s" fill="none" stroke="%s" stroke-width="%.1f"%s/>' % (d, stroke, width, dash_attr))
    parts_edges.append(head_svg(edge.head, (x, cy + h / 4), (-1.0, 0.3), stroke, width))
    grow(x, cy - h / 2, x + 36, cy + h / 2)
    if index in labels:
        lw, lh = labels[index]
        _label(edge, x + 36 + lw / 2, cy, labels[index], ink, theme, parts_labels, grow)
