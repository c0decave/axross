"""Mermaid flowchart text -> :class:`Graph` (axross-markdown 0.17.6).

Pure Python, no Qt, bounded: the source is at most MAX_SOURCE characters,
a line MAX_LINE, a graph MAX_NODES nodes, MAX_EDGES edges, MAX_SUBGRAPHS
subgraphs nested MAX_DEPTH deep. Anything the reader does not know raises
:class:`Unsupported` - the page then shows the source with that sentence.

Read: ``flowchart`` / ``graph`` (TD TB BT LR RL), the node shapes
``[] () ([]) [[]] [()] (()) ((())) {} {{}} >] [/ /] [\\ \\] [/ \\] [\\ /]`` with
plain, quoted or markdown-string text, the links ``--> --- -.-> ==> --o --x
<--> ~~~`` (also ``-- text -->``, ``-->|text|``), chains, ``&`` lists, nested
subgraphs with their direction, comments (``%%``), classDef / class / ``:::`` /
style / linkStyle (fill, stroke, color, stroke-width, stroke-dasharray only);
click, accTitle, accDescr and title lines are ignored.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_SOURCE = 40_000
MAX_LINE = 2_000
MAX_NODES = 150
MAX_EDGES = 300
MAX_SUBGRAPHS = 40
MAX_DEPTH = 6
MAX_LABEL = 240


class Unsupported(Exception):
    """The text is not a diagram this reader draws (the message says why, in a line)."""


class NotDrawn(Unsupported):
    """A kind of diagram this reader does not draw (yet): the message is a whole sentence of its own."""


@dataclass
class Node:
    id: str
    label: str
    shape: str = "rect"
    parent: str | None = None
    classes: list = field(default_factory=list)
    style: dict = field(default_factory=dict)
    explicit: bool = False


@dataclass
class Edge:
    src: str
    dst: str
    label: str = ""
    line: str = "solid"  # solid | dotted | thick | invisible
    head: str = "arrow"  # arrow | none | circle | cross
    tail: str = "none"
    style: dict = field(default_factory=dict)


@dataclass
class Cluster:
    id: str
    title: str
    parent: str | None = None
    direction: str | None = None
    items: list = field(default_factory=list)  # ids of nodes and clusters, in order of mention
    style: dict = field(default_factory=dict)


@dataclass
class Graph:
    direction: str = "TB"
    nodes: dict = field(default_factory=dict)
    edges: list = field(default_factory=list)
    clusters: dict = field(default_factory=dict)
    root: list = field(default_factory=list)  # ids at the top level
    classdefs: dict = field(default_factory=dict)
    link_default: dict = field(default_factory=dict)


DIRECTIONS = {"TD": "TB", "TB": "TB", "BT": "BT", "LR": "LR", "RL": "RL"}
_SHAPES = (  # (opener, ((closer, shape), ...)) - the longest opener first
    ("(((", ((")))", "dcircle"),)), ("((", (("))", "circle"),)), ("([", (("])", "stadium"),)),
    ("(", ((")", "round"),)), ("[[", (("]]", "subroutine"),)), ("[(", ((")]", "cylinder"),)),
    ("[/", (("/]", "para"), ("\\]", "trap"))), ("[\\", (("\\]", "paraalt"), ("/]", "trapalt"))),
    ("[", (("]", "rect"),)), ("{{", (("}}", "hexagon"),)), ("{", (("}", "diamond"),)), (">", (("]", "asym"),)))
_ID = re.compile(r"\w+(?:-(?=\w)\w*)*")
_CLASS = re.compile(r":::([\w-]+)")
_EDGE = re.compile(r"(?P<lh><|[xo](?=[-=]))?(?:(?P<th>={2,})(?P<thh>>|=|[xo](?!\w))?"
                   r"|(?P<dt>-\.+-)(?P<dth>>|[xo](?!\w))?|(?P<nm>-{2,})(?P<nmh>>|-|[xo](?!\w))?|(?P<iv>~{3,}))")
_TEXT_FORM = re.compile(r"(?P<lh><|[xo](?=[-=]))?(?P<open>--|==|-\.)[ \t]+(?!-|=|\.)")
_CLOSE = {"--": re.compile(r"-{2,}(?:>|-|[xo](?!\w))?"), "==": re.compile(r"={2,}(?:>|=|[xo](?!\w))?"),
          "-.": re.compile(r"\.+-(?:>|[xo](?!\w))?")}
_ENTITY = re.compile(r"#(\d{1,6}|[a-z]{2,8});")
_NAMED = {"quot": '"', "amp": "&", "lt": "<", "gt": ">", "nbsp": " ", "apos": "'"}
_TAG = re.compile(r"</?[A-Za-z][^<>]{0,60}>")
COLOURS = {  # (the names a classDef may use; anything else is dropped, never passed on)
    "white": "#ffffff", "black": "#000000", "red": "#ff0000", "green": "#008000", "blue": "#0000ff",
    "yellow": "#ffff00", "orange": "#ffa500", "purple": "#800080", "pink": "#ffc0cb", "gray": "#808080",
    "grey": "#808080", "brown": "#a52a2a", "cyan": "#00ffff", "magenta": "#ff00ff", "lime": "#00ff00",
    "navy": "#000080", "teal": "#008080", "gold": "#ffd700", "silver": "#c0c0c0", "maroon": "#800000",
    "olive": "#808000", "aqua": "#00ffff", "fuchsia": "#ff00ff", "lightblue": "#add8e6",
    "lightgreen": "#90ee90", "lightgray": "#d3d3d3", "lightgrey": "#d3d3d3", "darkgreen": "#006400",
    "darkblue": "#00008b", "darkred": "#8b0000", "lightyellow": "#ffffe0", "lightpink": "#ffb6c1",
    "salmon": "#fa8072", "khaki": "#f0e68c", "violet": "#ee82ee", "indigo": "#4b0082", "crimson": "#dc143c",
    "coral": "#ff7f50", "tomato": "#ff6347", "beige": "#f5f5dc", "ivory": "#fffff0", "lavender": "#e6e6fa",
    "skyblue": "#87ceeb", "steelblue": "#4682b4", "orchid": "#da70d6", "plum": "#dda0dd", "tan": "#d2b48c",
    "darkgray": "#a9a9a9", "darkgrey": "#a9a9a9", "dimgray": "#696969", "whitesmoke": "#f5f5f5",
    "limegreen": "#32cd32", "forestgreen": "#228b22", "royalblue": "#4169e1", "firebrick": "#b22222"}
_HEX = re.compile(r"#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})\Z")
_RGB = re.compile(r"rgb\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*\)\Z")


def colour(value: str) -> str | None:
    """*value* as ``#rrggbb`` when it is a colour a style may name (hex, rgb(), a common name), else None."""
    value = value.strip().lower()
    if _HEX.match(value):
        return value if len(value) == 7 else "#" + "".join(c * 2 for c in value[1:])
    found = _RGB.match(value)
    if found and all(int(n) <= 255 for n in found.groups()):
        return "#%02x%02x%02x" % tuple(int(n) for n in found.groups())
    return COLOURS.get(value)


def style_of(text: str) -> dict:
    """``{"fill": "#..", "stroke": "#..", "color": "#..", "stroke-width": n, "stroke-dasharray": "4 2"}``
    of ``fill:#f9f,stroke:#333`` - only these, only valid values."""
    out: dict = {}
    for part in re.split(r",(?![^()]*\))", text):
        key, _, value = part.partition(":")
        key, value = key.strip().lower(), value.strip().rstrip(";").strip()
        if key in ("fill", "stroke", "color"):
            made = colour(value) or ("none" if value.lower() in ("none", "transparent") and key != "color" else None)
            if made:
                out[key] = made
        elif key == "stroke-width":
            number = re.match(r"(\d{1,2}(?:\.\d)?)(?:px)?\Z", value)
            if number:
                out[key] = min(8.0, float(number.group(1)))
        elif key == "stroke-dasharray":
            if re.match(r"\d{1,2}(?:[ ,]+\d{1,2}){0,3}\Z", value):
                out[key] = " ".join(re.split(r"[ ,]+", value))
    return out


def clean_label(text: str) -> str:
    """A label as shown: ``<br/>`` and ``\\n`` line ends, other tags, markdown marks and ``#35;``
    entities dealt with, the length bounded. Never HTML - the renderer escapes it as text."""
    text = text[:MAX_LABEL * 3]  # (cut first: the patterns below are run on a bounded text, never on a megabyte)
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.I).replace("\\n", "\n")
    text = _TAG.sub("", text)
    text = _ENTITY.sub(lambda m: _entity(m.group(1)), text)
    text = text.replace("`", "")
    text = re.sub(r"(\*\*|__)(?=\S)(.+?)(?<=\S)\1", r"\2", text)
    text = re.sub(r"(?<![\w*])([*_])(?=\S)([^*_\n]+?)(?<=\S)\1(?![\w*])", r"\2", text)
    text = "".join(c for c in text if c == "\n" or c == "\t" or c >= " " and c not in "\x7f￾￿")
    text = "\n".join(line.strip() for line in text.strip().split("\n"))
    if len(text) > MAX_LABEL:
        text = text[:MAX_LABEL - 1] + "…"
    return text


def _entity(code: str) -> str:
    if code.isdigit():
        n = int(code)
        return chr(n) if 32 <= n < 0x10FFFF and not 0xD800 <= n < 0xE000 else ""
    return _NAMED.get(code, "")


class _Reader:
    def __init__(self, text: str):
        self.s, self.i = text, 0

    def ws(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in " \t":
            self.i += 1

    def done(self) -> bool:
        self.ws()
        return self.i >= len(self.s)

    def starts(self, text: str) -> bool:
        return self.s.startswith(text, self.i)

    def rest(self) -> str:
        return self.s[self.i:self.i + 40]


class Parser:
    def __init__(self, source: str):
        self.g = Graph()
        self.stack: list[str] = []
        self.source = source
        self.link_count = 0
        self.pending_class: list = []
        self.link_styles: list = []
        self.subgraph_total = 0

    # -- the lines --

    def parse(self) -> Graph:
        text = self.source.replace("\r\n", "\n").replace("\r", "\n")
        if len(text) > MAX_SOURCE:
            raise Unsupported("the diagram is longer than %d characters" % MAX_SOURCE)
        text = re.sub(r"\A\s*---\n.*?\n---[ \t]*\n", "", text, count=1, flags=re.S)  # (front matter)
        statements = []
        for number, line in enumerate(text.split("\n"), 1):
            if len(line) > MAX_LINE:
                raise Unsupported("line %d is longer than %d characters" % (number, MAX_LINE))
            stripped = line.strip()
            if not stripped or stripped.startswith("%%"):
                continue
            for part in _split_statements(re.sub(r"\s%%(?![{]).*\Z", "", stripped) if " %%" in stripped else stripped):
                if part.strip():
                    statements.append((number, part.strip()))
        if not statements:
            raise Unsupported("the diagram is empty")
        number, head = statements[0]
        found = re.match(r"(?:flowchart(?:-v2|-elk)?|graph)\b[ \t]*([A-Za-z]*)\Z", head)
        if not found:
            raise Unsupported("not a flowchart: %s" % head.split()[0][:30])
        if found.group(1):
            if found.group(1).upper() not in DIRECTIONS:
                raise Unsupported("unknown direction %s" % found.group(1)[:10])
            self.g.direction = DIRECTIONS[found.group(1).upper()]
        for number, part in statements[1:]:
            try:
                self.statement(part)
            except Unsupported as exc:
                raise Unsupported("line %d: %s" % (number, exc)) from None
        if self.stack:
            raise Unsupported("a subgraph is not closed (no end)")
        self.finish()
        return self.g

    def statement(self, line: str) -> None:
        if re.match(r"(?:accTitle|accDescr|title)[ \t]*:", line):
            return
        word = line.split(None, 1)[0]
        rest = line[len(word):].strip()
        if word == "subgraph" and (not rest or rest[0] != "-"):
            return self.subgraph(rest)
        if word == "end" and not rest:
            if not self.stack:
                raise Unsupported("end without subgraph")
            self.stack.pop()
            return
        if word == "direction" and rest.upper() in DIRECTIONS and self.stack:
            self.g.clusters[self.stack[-1]].direction = DIRECTIONS[rest.upper()]
            return
        if word in ("click", "accTitle", "accDescr", "title", "callback", "href") and not _looks_edge(rest):
            return
        if word == "classDef" and rest:
            names, _, body = rest.partition(" ")
            for name in names.split(","):
                self.g.classdefs[name.strip()] = style_of(body.strip())
            return
        if word == "class" and rest:
            names, _, cls = rest.rpartition(" ")
            for name in names.replace(" ", "").split(","):
                if name in self.g.nodes:
                    self.g.nodes[name].classes.append(cls.strip())
                elif name not in self.g.clusters:
                    self.pending_class.append((name, cls.strip()))
            return
        if word == "style" and rest:
            name, _, body = rest.partition(" ")
            if name in self.g.nodes:
                self.g.nodes[name].style.update(style_of(body))
            elif name in self.g.clusters:
                self.g.clusters[name].style.update(style_of(body))
            else:
                self.pending_class.append((name, style_of(body)))
            return
        if word == "linkStyle" and rest:
            which, _, body = rest.partition(" ")
            style = style_of(body)
            for n in which.split(","):
                n = n.strip()
                if n == "default":
                    self.g.link_default.update(style)
                elif n.isdigit() and int(n) < MAX_EDGES:
                    self.link_styles.append((int(n), style))  # (applied at the end: also one written before its link)
                else:
                    raise Unsupported("linkStyle %s" % n[:20])
            return
        self.chain(line)

    def subgraph(self, rest: str) -> None:
        self.subgraph_total += 1
        if self.subgraph_total > MAX_SUBGRAPHS:
            raise Unsupported("more than %d subgraphs" % MAX_SUBGRAPHS)
        if len(self.stack) >= MAX_DEPTH:
            raise Unsupported("subgraphs nested deeper than %d" % MAX_DEPTH)
        ident, title = "", ""
        found = re.match(r'(\w+)[ \t]*\[\s*(?:"([^"]*)"|([^\]]*))\s*\]\Z', rest)
        if found:
            ident, title = found.group(1), found.group(2) if found.group(2) is not None else found.group(3)
        elif re.match(r'"[^"]*"\Z', rest):
            title = rest[1:-1]
            ident = title
        elif re.match(r"\w+\Z", rest):
            ident = title = rest
        elif rest:
            ident = title = rest
        else:
            raise Unsupported("subgraph without a name")
        ident = ident.strip()[:60]
        if ident in self.g.clusters or ident in self.g.nodes:
            if ident in self.g.nodes and not self.g.nodes[ident].explicit:
                self.drop_node(ident)
            else:
                raise Unsupported("the name %s is used twice" % ident[:30])
        parent = self.stack[-1] if self.stack else None
        self.g.clusters[ident] = Cluster(ident, clean_label(title) or ident, parent)
        self.mention(ident, True)
        self.stack.append(ident)

    def mention(self, ident: str, cluster: bool = False) -> None:
        """Put *ident* in the scope being read (a node belongs to the innermost subgraph it was met in)."""
        scope = self.stack[-1] if (self.stack and not (cluster and ident == self.stack[-1])) else None
        if cluster and self.stack:
            scope = self.stack[-1]
        elif cluster:
            scope = None
        item = self.g.clusters[ident] if cluster else self.g.nodes[ident]
        current = item.parent
        if cluster:
            item.parent = scope
            (self.g.clusters[scope].items if scope else self.g.root).append(ident)
            return
        if current is None and ident in self.g.root and scope is None:
            return
        if current == scope and (ident in (self.g.clusters[scope].items if scope else self.g.root)):
            return
        if scope is None:
            return  # (met again outside: stays where it was first put)
        if current is not None and self._depth(scope) <= self._depth(current):
            return
        (self.g.clusters[current].items if current else self.g.root).remove(ident)
        item.parent = scope
        self.g.clusters[scope].items.append(ident)

    def _depth(self, scope: str | None) -> int:
        depth = 0
        while scope is not None:
            scope = self.g.clusters[scope].parent
            depth += 1
        return depth

    def drop_node(self, ident: str) -> None:
        node = self.g.nodes.pop(ident)
        (self.g.clusters[node.parent].items if node.parent else self.g.root).remove(ident)

    # -- nodes and links --

    def chain(self, line: str) -> None:
        cur = _Reader(line)
        group = self.group(cur)
        while not cur.done():
            op = self.edge_op(cur)
            if op is None:
                raise Unsupported("cannot read: %s" % cur.rest().strip()[:30])
            cur.ws()
            label = op["label"]
            if cur.starts("|"):
                end = cur.s.find("|", cur.i + 1)
                if end < 0:
                    raise Unsupported("a link text is not closed (|)")
                label = _quoted(cur.s[cur.i + 1:end])
                cur.i = end + 1
            following = self.group(cur)
            cleaned = clean_label(label)  # (once for the operator: not once for each pair of an & fan)
            for a in group:
                for b in following:
                    if len(self.g.edges) >= MAX_EDGES:
                        raise Unsupported("more than %d links" % MAX_EDGES)
                    self.g.edges.append(Edge(a, b, cleaned, op["line"], op["head"], op["tail"]))
            group = following

    def group(self, cur: _Reader) -> list:
        found = [self.node(cur)]
        while True:
            cur.ws()
            if cur.starts("&"):
                cur.i += 1
                cur.ws()
                found.append(self.node(cur))
            else:
                return found

    def node(self, cur: _Reader) -> str:
        cur.ws()
        match = _ID.match(cur.s, cur.i)
        if not match:
            raise Unsupported("cannot read: %s" % cur.rest().strip()[:30])
        ident = match.group(0)
        cur.i = match.end()
        if cur.starts("@{"):
            raise Unsupported("the @{ } node syntax")
        shape, label = None, None
        for opener, closers in _SHAPES:
            if cur.starts(opener):
                shape, label = self.shaped(cur, opener, closers)
                break
        if ident in self.g.clusters:
            if shape:
                raise Unsupported("%s is a subgraph" % ident[:30])
            return ident
        node = self.g.nodes.get(ident)
        if node is None:
            if len(self.g.nodes) >= MAX_NODES:
                raise Unsupported("more than %d nodes" % MAX_NODES)
            node = self.g.nodes[ident] = Node(ident, ident)
            node.parent = self.stack[-1] if self.stack else None
            (self.g.clusters[node.parent].items if node.parent else self.g.root).append(ident)
        else:
            self.mention(ident)
        if shape:
            node.shape, node.label, node.explicit = shape, label, True
        found = _CLASS.match(cur.s, cur.i)
        while found:
            node.classes.append(found.group(1))
            cur.i = found.end()
            found = _CLASS.match(cur.s, cur.i)
        return ident

    def shaped(self, cur: _Reader, opener: str, closers: tuple):
        cur.i += len(opener)
        cur.ws()
        if cur.starts('"'):
            end = cur.s.find('"', cur.i + 1)
            if end < 0:
                raise Unsupported("a text is not closed (\")")
            text, cur.i = cur.s[cur.i + 1:end], end + 1
            cur.ws()
            for closer, shape in closers:
                if cur.starts(closer):
                    cur.i += len(closer)
                    return shape, clean_label(text)
            raise Unsupported("a shape is not closed (%s)" % closers[0][0])
        best = None
        for closer, shape in closers:
            at = cur.s.find(closer, cur.i)
            if at >= 0 and (best is None or at < best[0]):
                best = (at, closer, shape)
        if best is None:
            raise Unsupported("a shape is not closed (%s)" % closers[0][0])
        text, cur.i = cur.s[cur.i:best[0]], best[0] + len(best[1])
        return best[2], clean_label(text)

    def edge_op(self, cur: _Reader):
        cur.ws()
        text = _TEXT_FORM.match(cur.s, cur.i)
        if text:
            closing = _CLOSE[text.group("open")].search(cur.s, text.end())
            if closing is None:
                raise Unsupported("a link text is not closed")
            label = cur.s[text.end():closing.start()]
            tail_head = text.group("lh") or ""
            cur.i = closing.end()
            body = closing.group(0)
            line = {"--": "solid", "==": "thick", "-.": "dotted"}[text.group("open")]
            head = {">": "arrow", "x": "cross", "o": "circle"}.get(body[-1], "none")
            return {"line": line, "head": head, "tail": _ends(tail_head), "label": _quoted(label.strip())}
        found = _EDGE.match(cur.s, cur.i)
        if not found:
            return None
        cur.i = found.end()
        lead = _ends(found.group("lh") or "")
        if found.group("iv"):
            return {"line": "invisible", "head": "none", "tail": "none", "label": ""}
        if found.group("th") is not None:
            line, mark = "thick", found.group("thh")
        elif found.group("dt") is not None:
            line, mark = "dotted", found.group("dth")
        else:
            line, mark = "solid", found.group("nmh")
        head = {">": "arrow", "x": "cross", "o": "circle"}.get(mark, "none")
        if lead == "none" and found.group("lh") and head == "none":
            return None
        return {"line": line, "head": head, "tail": lead, "label": ""}

    def finish(self) -> None:
        g = self.g
        for number, style in self.link_styles:
            if number < len(g.edges):
                g.edges[number].style.update(style)
        for name, what in self.pending_class:
            if name in g.nodes:
                if isinstance(what, dict):
                    g.nodes[name].style.update(what)
                else:
                    g.nodes[name].classes.append(what)
            elif name in g.clusters and isinstance(what, dict):
                g.clusters[name].style.update(what)
        for edge in g.edges:  # (an edge to a name that was no subgraph: a node; checked it is one of the two)
            for end in (edge.src, edge.dst):
                if end not in g.nodes and end not in g.clusters:
                    raise Unsupported("unknown name %s" % end[:30])
        for cluster in g.clusters.values():
            if cluster.parent == cluster.id:
                raise Unsupported("a subgraph in itself")
        if not g.nodes:
            raise Unsupported("the diagram has no nodes")


def _ends(mark: str) -> str:
    return {"<": "arrow", "x": "cross", "o": "circle"}.get(mark, "none")


def _quoted(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    return text


def _looks_edge(rest: str) -> bool:
    return bool(re.match(r"\s*(?:-{2,}|={2,}|-\.|~{3}|&|\[|\(|\{|>)", rest))


def _split_statements(line: str) -> list[str]:
    """*line* cut at the ``;`` outside quotes and brackets."""
    parts, depth, quote, start = [], 0, False, 0
    for i, c in enumerate(line):
        if c == '"':
            quote = not quote
        elif quote:
            continue
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth = max(0, depth - 1)
        elif c == ";" and depth == 0:
            parts.append(line[start:i])
            start = i + 1
    parts.append(line[start:])
    return parts


def parse(source: str) -> Graph:
    """The flowchart *source* as a :class:`Graph`, or Unsupported."""
    return Parser(source).parse()
