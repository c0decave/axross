"""Mermaid diagrams drawn natively (0.17.6): core.mermaid_parse, core.mermaid_layout, core.mermaid(_sequence),
and the page: ui.markdown_html, the viewer.

Asked for: "mermaid flowcharts are not shown properly" - they were shown as their source. Now a flowchart (and a
sequence diagram) is drawn by the program itself: no script, no web engine, nothing from the network. Anything
it cannot draw is shown as its source with a line saying why. What the file holds is untrusted: every label is
escaped, every colour checked; and opening a file never waits for a diagram (a cap on the size, the nodes, the
links, the time of one and of all of a page - the pathological inputs below are the regression tests).
"""
from __future__ import annotations

import os
import random
import re
import sys
import time
import xml.dom.minidom
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from core import markdown_doc as MD  # noqa: E402
from core import mermaid  # noqa: E402
from core.mermaid_parse import MAX_NODES, Unsupported, parse  # noqa: E402
from tests.mermaid_corpus import CORPUS, SEQUENCE, UNSUPPORTED  # noqa: E402

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")
from PyQt6.QtWidgets import QApplication  # noqa: E402
from tests import markdown_timing as TB  # noqa: E402
from ui import markdown_html as H  # noqa: E402

APP = QApplication.instance() or QApplication([])

LIGHT, DARK = H.colours(False), H.colours(True)
#: Seconds any one input may take end to end (a diagram's own budget is H.MERMAID_SECONDS).
BUDGET = 3.0


def svg_of(source, palette=LIGHT, seconds=1.5) -> str:
    return mermaid.to_svg(source, palette, seconds)


def assert_xml(svg: str):
    return xml.dom.minidom.parseString(svg.encode("utf-8"))


# -- the parser: a corpus of flowcharts as they are written -------------------------------------------------

@pytest.mark.parametrize("name", sorted(CORPUS))
def test_happy_the_corpus_is_read(name):
    source, nodes, edges, clusters = CORPUS[name]
    graph = parse(source)
    assert (len(graph.nodes), len(graph.edges), len(graph.clusters)) == (nodes, edges, clusters)


def test_happy_directions_and_shapes():
    assert parse("flowchart LR\nA-->B").direction == "LR"
    assert parse("graph TD\nA-->B").direction == "TB"
    assert parse("flowchart BT\nA-->B").direction == "BT"
    assert parse("flowchart RL\nA-->B").direction == "RL"
    shapes = {n.id: n.shape for n in parse(CORPUS["lr_shapes"][0]).nodes.values()}
    assert shapes == {"id1": "round", "id2": "stadium", "id3": "subroutine", "id4": "cylinder", "id5": "circle",
                      "id6": "asym", "id7": "diamond", "id8": "hexagon", "id9": "para", "id10": "paraalt",
                      "id11": "trap", "id12": "trapalt", "id13": "dcircle"}


def test_happy_links_and_their_texts():
    graph = parse(CORPUS["edges"][0])
    got = [(e.line, e.head, e.tail, e.label) for e in graph.edges]
    assert ("dotted", "arrow", "none", "") in got and ("thick", "arrow", "none", "") in got
    assert ("solid", "circle", "none", "") in got and ("solid", "cross", "none", "") in got
    assert ("solid", "arrow", "arrow", "") in got and ("invisible", "none", "none", "") in got
    assert ("solid", "arrow", "none", "text") in got and ("dotted", "arrow", "none", "dotted text") in got
    assert ("thick", "arrow", "none", "thick text") in got and ("solid", "arrow", "none", "pipe text") in got
    assert ("solid", "none", "none", "quoted: text") in got


def test_happy_chains_lists_subgraphs_and_styles():
    graph = parse(CORPUS["ci"][0])
    assert graph.clusters["CI"].direction == "TB" and graph.clusters["CI"].title == "Continuous integration"
    assert graph.nodes["lint"].parent == "CI" and graph.nodes["push"].parent is None
    nested = parse(CORPUS["nested"][0])
    assert nested.clusters["inner"].parent == "three" and nested.nodes["d1"].parent == "inner"
    styled = parse(CORPUS["styles"][0])
    assert styled.nodes["A"].classes == ["green"] and styled.classdefs["green"]["stroke-width"] == 2.0
    assert styled.nodes["A"].style == {"stroke-dasharray": "5 5"}
    assert styled.edges[0].style["stroke"] == "#ffff33" and styled.link_default == {"stroke": "#999999"}
    assert len(parse(CORPUS["ampersand"][0]).edges) == 6


def test_happy_labels_are_text_only():
    graph = parse("flowchart TD\nA[\"<b>x</b> <script>alert(1)</script> &amp; #35; <br/>y\"] --> B")
    label = graph.nodes["A"].label
    assert "<" not in label and "script" not in label.replace("alert(1)", "") and "\n" in label
    assert parse('flowchart TD\nA["`**Bold** and _it_`"]').nodes["A"].label == "Bold and it"


def test_sad_styles_take_only_known_properties_and_valid_colours():
    from core.mermaid_parse import style_of

    assert style_of("fill:#f9f,stroke:#333,color:white,stroke-width:3px") == {
        "fill": "#ff99ff", "stroke": "#333333", "color": "#ffffff", "stroke-width": 3.0}
    assert style_of("fill:url(http://evil/x),stroke:expression(1),color:#12345,x:y,fill:rgb(300,0,0)") == {}
    assert style_of('fill:#fff" onload="x') == {}


@pytest.mark.parametrize("name", sorted(UNSUPPORTED))
def test_sad_what_is_not_drawn_says_why_in_a_line(name):
    with pytest.raises(Unsupported) as caught:
        svg_of(UNSUPPORTED[name])
    assert "\n" not in str(caught.value) and 0 < len(str(caught.value)) < 120


# -- the layout and the picture ------------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(CORPUS))
@pytest.mark.parametrize("dark", [False, True])
def test_happy_every_corpus_chart_is_valid_svg_with_its_source(name, dark):
    source = CORPUS[name][0]
    svg = svg_of(source, DARK if dark else LIGHT)
    document = assert_xml(svg)
    root = document.documentElement
    assert root.tagName == "svg" and 20 < int(root.getAttribute("width")) < 12000
    assert mermaid.source_of(svg) == source
    assert "<script" not in svg and "href" not in svg and "http" not in svg.replace("http://www.w3.org/2000/svg", "")
    assert document.getElementsByTagName("text")


def test_happy_the_layout_is_deterministic_and_nodes_do_not_overlap():
    from core import mermaid_layout as L

    for name, (source, *_rest) in CORPUS.items():
        assert svg_of(source) == svg_of(source), name
        graph = parse(source)
        sizes = {n.id: mermaid.node_size(n.shape, mermaid.wrap(n.label)) for n in graph.nodes.values()}
        labels = {i: (60.0, 22.0) for i, e in enumerate(graph.edges) if e.label}
        titles = {c.id: (80.0, 18.0) for c in graph.clusters.values()}
        res = L.layout(graph, sizes, labels, titles, L.deadline(5))
        boxes = {k: (x - sizes[k][0] / 2, y - sizes[k][1] / 2, sizes[k][0], sizes[k][1]) for k, (x, y) in res.nodes.items()}
        assert set(boxes) == set(graph.nodes), name
        items = list(boxes.items())
        for i, (a, (ax, ay, aw, ah)) in enumerate(items):
            assert min(ax, ay) > -1 and ax + aw <= res.width + 1 and ay + ah <= res.height + 1, (name, a)
            for b, (bx, by, bw, bh) in items[i + 1:]:
                assert ax + aw <= bx + 0.5 or bx + bw <= ax + 0.5 or ay + ah <= by + 0.5 or by + bh <= ay + 0.5, (name, a, b)
        for ident, node in graph.nodes.items():  # (a node inside its subgraph's box)
            if node.parent:
                x, y, w, h = res.clusters[node.parent]
                bx, by, bw, bh = boxes[ident]
                assert x <= bx and y <= by and bx + bw <= x + w + 0.5 and by + bh <= y + h + 0.5, (name, ident)


def test_happy_the_directions_put_the_first_node_where_they_say():
    from core import mermaid_layout as L

    for direction, axis, first_low in (("TB", 1, True), ("BT", 1, False), ("LR", 0, True), ("RL", 0, False)):
        graph = parse("flowchart %s\nA-->B-->C" % direction)
        sizes = {k: (60.0, 30.0) for k in graph.nodes}
        res = L.layout(graph, sizes, {}, {}, L.deadline(5))
        a, c = res.nodes["A"][axis], res.nodes["C"][axis]
        assert (a < c) is first_low


def test_happy_the_colours_follow_the_theme_and_read():
    for palette in (LIGHT, DARK):
        svg = svg_of("flowchart TD\nA[Hello] --> B\nclassDef x fill:#ffff00,color:#ffff00\nclass A x", palette)
        theme = mermaid.Theme(palette)
        assert mermaid.contrast(theme.node_text, theme.node_fill) >= 4.5
        assert mermaid.contrast(theme.edge, theme.page) >= 3.0
        # (text of the same colour as its ground is not kept: black on that yellow)
        assert 'fill="#ffff00"' in svg and svg.count('fill="#ffff00"') == 1
        assert "#000000" in svg
    assert svg_of("flowchart TD\nA-->B", LIGHT) != svg_of("flowchart TD\nA-->B", DARK)


def test_happy_a_sequence_diagram_is_drawn():
    svg = svg_of(SEQUENCE)
    document = assert_xml(svg)
    assert document.getElementsByTagName("line") and mermaid.source_of(svg) == SEQUENCE
    assert "Web" in svg and "200 OK" in svg
    for source in ("sequenceDiagram\nA->>B: hi\ncreate participant C\n", "sequenceDiagram\nloop x\nA->>B: hi\n"):
        with pytest.raises(Unsupported):
            svg_of(source)


def test_sad_labels_are_escaped_in_the_picture():
    hostile = ('flowchart TD\nA["</text><script>alert(1)</script>&<>\'"] --> B["x\\u0000y\u0001z"]\n'
               'A -->|"</text><svg onload=alert(1)>"| B\nsubgraph s ["<img src=x onerror=alert(1)>"]\nC\nend')
    svg = svg_of(hostile)
    document = assert_xml(svg)
    assert "<script" not in svg and "<img" not in svg and "<svg onload" not in svg
    assert len(document.getElementsByTagName("script")) == 0 and len(document.getElementsByTagName("svg")) == 1
    seq = svg_of('sequenceDiagram\nA->>B: <script>x</script> &amp;\nNote over A: </text><b>')
    assert_xml(seq)
    assert "<script" not in seq and "<b>" not in seq


# -- bounds: opening a file never waits for a diagram ----------------------------------------------------------

def drawn_or_said(source, palette=LIGHT, seconds=1.5):
    """*source* drawn (valid SVG) or said not to be (one short line) - in time, the budget of one input."""
    began = time.monotonic()
    try:
        result = mermaid.to_svg(source, palette, seconds)
    except Unsupported as exc:
        result = exc
    TB.budget(time.monotonic() - began < BUDGET, f"more than {BUDGET} s for {source[:60]!r}")
    if isinstance(result, Unsupported):
        assert "\n" not in str(result) and len(str(result)) < 200
    else:
        assert_xml(result)


def chain(n, arrow=" --> "):
    return "flowchart TD\n" + "\n".join("N%d%sN%d" % (i, arrow, i + 1) for i in range(n))


PATHOLOGICAL = {
    "huge_graph": chain(5000),
    "many_nodes": "flowchart LR\n" + "\n".join("N%d --> N%d" % (i, (i * 7 + 3) % 400) for i in range(400)),
    "dense_graph": "flowchart LR\n" + "\n".join("N%d --> N%d\nN%d --> N%d" % (i, (i * 7 + 3) % 150, i, (i * 13 + 5) % 150)
                                                  for i in range(150)),
    "complete_graph": "flowchart TD\n" + "\n".join("A%d --> A%d" % (i, j) for i in range(17) for j in range(17) if i != j),
    "long_back_edges": "flowchart TD\n" + "\n".join("N%d --> N%d\nN%d --> N%d" % (i, i + 1, i + 1, max(0, i - 30))
                                                      for i in range(140)),
    "long_chain": chain(149),
    "wide_fan": "flowchart TD\nA --> " + " & ".join("B%d" % i for i in range(149)),
    "deep_subgraphs": "flowchart TD\n" + "".join("subgraph s%d\n" % i for i in range(60)) + "A-->B\n" + "end\n" * 60,
    "max_nesting": "flowchart TD\n" + "".join("subgraph s%d\n" % i for i in range(6)) + "A-->B\n" + "end\n" * 6,
    "many_subgraphs": "flowchart TD\n" + "".join("subgraph s%d\nA%d-->B%d\nend\n" % (i, i, i) for i in range(60)),
    "subgraph_links": "flowchart TD\n" + "".join("subgraph s%d\nA%d-->B%d\nend\n" % (i, i, i) for i in range(30))
                      + "\n".join("s%d --> s%d\nA%d --> B%d" % (i, (i + 1) % 30, i, (i + 7) % 30) for i in range(30)),
    "long_labels": "flowchart TD\n" + "\n".join('N%d["%s"] --> N%d' % (i, "word " * 300, i + 1) for i in range(20)),
    "one_huge_word": 'flowchart TD\nA["%s"] --> B' % ("x" * 1900),
    "cycles": "flowchart TD\n" + "\n".join("N%d --> N%d" % (i, (i + 1) % 60) for i in range(60)) + "\nN0 --> N30\nN10 --> N40",
    "self_loops": "flowchart TD\n" + "\n".join("N%d --> N%d\nN%d --> N%d" % (i, i, i, i + 1) for i in range(100)),
    "bracket_bomb": "flowchart TD\nA" + "[" * 1900,
    "dash_bomb": "flowchart TD\n" + "A-" * 900,
    "text_form_bomb": "flowchart TD\nA " + "-- x " * 350 + "--> B",
    "amp_bomb": "flowchart TD\nA" + "&" * 1900,
    "pipe_bomb": "flowchart TD\nA -->" + "|" * 1900,
    "quote_bomb": "flowchart TD\nA[" + '"' * 1900,
    "semicolons": "flowchart TD\n" + "A-->B;" * 300,
    "huge_line_count": "flowchart TD\n" + "\n" * 30000 + "A-->B",
    "comment_flood": "flowchart TD\n" + "%% c\n" * 7000 + "A-->B",
    "entity_flood": "flowchart TD\nA[\"" + "#35;" * 450 + "\"]",
    # (what the 0.17.6 review found: all inside the caps, each took seconds before)
    "review_sequence_label_bomb": "sequenceDiagram\n" + "\n".join("participant A%d as %s" % (i, "**a " * 470) for i in range(20)),
    "review_sequence_message_bomb": "sequenceDiagram\n" + "\n".join("A->>B: %s" % ("**a " * 470) for i in range(20)),
    "review_cjk_labels": "flowchart TD\n" + "\n".join('N%d["%s"]' % (i, "日本語" * 76) for i in range(150)),
    "review_fan_with_a_long_label": "flowchart TD\n" + " & ".join("a%d" % i for i in range(17)) + " -->|" + "**a " * 470 + "| "
                                    + " & ".join("b%d" % i for i in range(17)),
    "sequence_flood": "sequenceDiagram\n" + "A->>B: hi\n" * 5000,
    "sequence_wide": "sequenceDiagram\n" + "".join("P%d->>P%d: m\n" % (i, i + 1) for i in range(60)),
    "sequence_nest": "sequenceDiagram\n" + "loop x\n" * 150 + "A->>B: hi\n" + "end\n" * 150,
}


@pytest.mark.parametrize("name", sorted(PATHOLOGICAL))
def test_sad_pathological_input_ends_in_time_drawn_or_said(name):
    drawn_or_said(PATHOLOGICAL[name])


def test_sad_the_layout_stops_at_its_deadline(monkeypatch):
    from core import mermaid_layout as L

    source = PATHOLOGICAL["complete_graph"]
    began = time.monotonic()
    with pytest.raises(L.TooSlow):
        mermaid.to_svg(source, LIGHT, 0.0)
    TB.budget(time.monotonic() - began < 0.5, "the layout went on past its deadline")


def test_sad_a_page_full_of_heavy_diagrams_is_made_and_each_block_says_why():
    heavy = PATHOLOGICAL["complete_graph"].replace("flowchart TD", "flowchart TD\n%% {n}")
    text = "\n\n".join("```mermaid\n%s\n```" % heavy.replace("{n}", str(i)) for i in range(40))
    H._MERMAID_CACHE.clear()
    page = "".join(H.to_html_parts(MD.parse(text), False, 0))
    assert page.count("<img") + page.count("shown as its source") >= 39  # (each: a picture or a line saying why)
    H._MERMAID_CACHE.clear()


class FakeClock:
    """The page budget's clock, and a to_svg that takes *step* seconds of it - no wall clock in the test."""

    def __init__(self, monkeypatch, step):
        self.now, self.step, self.asked = 0.0, step, []
        monkeypatch.setattr(H, "_now", lambda: self.now)
        real = mermaid.to_svg

        def fake(source, palette, seconds=1.5):
            self.asked.append(seconds)
            self.now += self.step
            return real("flowchart TD\nA-->B", palette, seconds)
        monkeypatch.setattr(mermaid, "to_svg", fake)


def _blocks(first, count):
    return "\n\n".join("```mermaid\nflowchart TD\nX%d --> Y\n```" % i for i in range(first, first + count))


def test_sad_the_seconds_of_a_page_are_a_files_not_a_pieces(monkeypatch):
    H._MERMAID_CACHE.clear()
    clock = FakeClock(monkeypatch, 2.0)
    first = "".join(H.to_html_parts(MD.parse(_blocks(0, 2)), False, 0))
    second = "".join(H.to_html_parts(MD.parse(_blocks(10, 3)), False, 0, first_details=500))  # (a later piece)
    assert first.count("<img") == 2
    assert second.count("<img") == 1 and "s diagrams took their time" in second
    assert clock.asked == [1.5, 1.5, 1.5]
    third = "".join(H.to_html_parts(MD.parse(_blocks(20, 1)), False, 0))  # (the next file's first piece: its own)
    assert third.count("<img") == 1
    H._MERMAID_CACHE.clear()


def test_sad_the_blocks_of_a_page_are_a_files_not_a_pieces(monkeypatch):
    H._MERMAID_CACHE.clear()
    FakeClock(monkeypatch, 0.0)
    pieces = ["".join(H.to_html_parts(MD.parse(_blocks(i * 10, 10)), False, 0, first_details=i * 500)) for i in range(4)]
    assert sum(p.count("<img") for p in pieces) == H.MERMAID_BLOCKS  # (the first piece began the file)
    H._MERMAID_CACHE.clear()


def test_sad_the_cache_is_kept_by_threads_together(monkeypatch):
    import threading

    H._MERMAID_CACHE.clear()
    FakeClock(monkeypatch, 0.0)
    monkeypatch.setattr(H, "MERMAID_BLOCKS", 10 ** 6)
    monkeypatch.setattr(H, "MERMAID_PAGE_SECONDS", 1e9)
    H.new_mermaid_page()
    errors = []

    def work(n):
        try:
            for i in range(300):
                H.mermaid_drawn("flowchart TD\nA%d_%d --> B" % (n, i), LIGHT, {})
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
    threads = [threading.Thread(target=work, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors and len(H._MERMAID_CACHE) <= 48
    H._MERMAID_CACHE.clear()


def test_sad_fuzzed_diagrams_never_raise_anything_else_and_never_hang():
    rng = random.Random(1234)
    sources = [s for s, *_ in CORPUS.values()] + [SEQUENCE]
    alphabet = list("[](){}<>|-=.~&;:\"'`%#@\\/ \n_x0Aoz") + ["-->", "---", "==>", "subgraph ", "end\n", "classDef ", "style ",
                                                           "&amp;", "<br/>", "\u0000", "日本", "-.->", "[/", "\\]", "(((", "))))"]
    began = time.monotonic()
    drawn = said = 0
    for round_ in range(600):
        text = list(rng.choice(sources))
        for _ in range(rng.randint(1, 6)):
            at = rng.randrange(len(text) + 1)
            op = rng.random()
            if op < 0.4:
                text.insert(at, rng.choice(alphabet))
            elif op < 0.7 and text:
                del text[min(at, len(text) - 1):min(at, len(text) - 1) + rng.randint(1, 5)]
            elif text:
                text[min(at, len(text) - 1)] = rng.choice(alphabet)
        source = "".join(text)
        started = time.monotonic()
        try:
            svg = mermaid.to_svg(source, LIGHT if round_ % 2 else DARK, 1.0)
        except Unsupported as exc:
            said += 1
            assert "\n" not in str(exc), repr(source)
        else:
            drawn += 1
            assert_xml(svg)
            assert "<script" not in svg
        TB.budget(time.monotonic() - started < BUDGET, repr(source))
    assert drawn > 50 and said > 50
    TB.budget(time.monotonic() - began < 60, "the fuzz took more than a minute")


def test_sad_random_text_and_bytes_never_raise_anything_else():
    rng = random.Random(99)
    for _ in range(300):
        junk = "".join(chr(rng.randint(0, 0x2FFF)) for _ in range(rng.randint(0, 300)))
        for head in ("flowchart TD\n", "graph\n", "sequenceDiagram\n", ""):
            try:
                mermaid.to_svg(head + junk, LIGHT, 0.5)
            except Unsupported:
                pass


# -- the page ------------------------------------------------------------------------------------------------

DOC = "# T\n\ntext\n\n```mermaid\nflowchart LR\n  A[Start] --> B{Ok?}\n  B -->|yes| C\n```\n\nafter\n"


def test_happy_the_window_page_has_the_picture_not_the_source():
    H._MERMAID_CACHE.clear()
    page = H.to_html(MD.parse(DOC))
    assert 'src="data:image/svg+xml;base64,' in page and "Start" not in page and "shown as its source" not in page
    assert re.search(r'<p><img src="data:image/svg\+xml;base64,[A-Za-z0-9+/=]+" alt="Mermaid diagram"', page)


def test_sad_a_diagram_not_drawn_is_its_source_with_a_line_saying_why():
    page = H.to_html(MD.parse("```mermaid\npie title Pets\n  \"Dogs\" : 386\n```\n"))
    assert "<img" not in page and "pie title Pets" in page
    assert '<p class="code-label">mermaid – pie diagrams are not drawn yet, shown as its source</p>' in page and "not drawn (" not in page
    page = H.to_html(MD.parse("```mermaid\nflowchart TD\n  A[open --> B\n```\n"))
    assert "mermaid – not drawn: line 2: a shape is not closed (]), shown as its source" in page and "A[open --&gt; B" in page


def test_happy_a_picture_is_drawn_once_for_one_text_and_theme():
    H._MERMAID_CACHE.clear()
    calls = []
    real = mermaid.to_svg
    mermaid.to_svg = lambda *a, **k: calls.append(1) or real(*a, **k)
    try:
        H.to_html(MD.parse(DOC))
        H.to_html(MD.parse(DOC))
        assert len(calls) == 1
        H.to_html(MD.parse(DOC), True)  # (another theme: drawn again, in its colours)
        assert len(calls) == 2
    finally:
        mermaid.to_svg = real


def test_happy_the_html_export_embeds_the_svg_and_keeps_the_source():
    page = H.export_html(MD.parse(DOC), "t")
    address = re.search(r'<img src="(data:image/svg\+xml;base64,[A-Za-z0-9+/=]+)"', page)
    assert address and "<details><summary>Mermaid source</summary>" in page
    assert "A[Start] --&gt; B{Ok?}" in page and "<script" not in page
    assert "img-src data:" in page and "default-src 'none'" in page
    hostile = H.export_html(MD.parse("```mermaid\nflowchart TD\nA[\"<script>x()</script>\"] --> B\n```\n"), "t")
    assert "<script>x()" not in hostile


def test_happy_the_terminal_keeps_the_source():
    from core import markdown_term

    out = re.sub(r"\x1b\[[0-9;]*m", "", markdown_term.render(DOC, markdown_term.Options(width=80)))
    assert "Start" in out and "mermaid – diagram, shown as its source" in out


# -- the window ------------------------------------------------------------------------------------------------

def _shots_dir(tmp_path) -> Path:
    where = os.environ.get("AXROSS_MERMAID_SHOTS")
    if where:
        Path(where).mkdir(parents=True, exist_ok=True)
        return Path(where)
    return tmp_path


def _render_png(svg: str, path: Path, dark: bool) -> None:
    from PyQt6.QtGui import QImage, QPainter
    from PyQt6.QtSvg import QSvgRenderer

    renderer = QSvgRenderer(svg.encode("utf-8"))
    assert renderer.isValid()
    size = renderer.defaultSize()
    image = QImage(size.width() * 2, size.height() * 2, QImage.Format.Format_ARGB32)
    image.fill(0xFF0D1117 if dark else 0xFFFFFFFF)
    painter = QPainter(image)
    renderer.render(painter)
    painter.end()
    assert image.save(str(path))
    # (drawn: more than the ground's colour on it)
    assert len({image.pixel(x, y) for x in range(0, image.width(), 7) for y in range(0, image.height(), 7)}) > 3


def test_happy_offscreen_every_corpus_chart_renders_and_screenshots_are_saved(tmp_path):
    where = _shots_dir(tmp_path)
    for name, (source, *_rest) in sorted(CORPUS.items()):
        for dark in (False, True):
            _render_png(svg_of(source, DARK if dark else LIGHT), where / ("%s-%s.png" % (name, "dark" if dark else "light")), dark)
    for dark in (False, True):
        _render_png(svg_of(SEQUENCE, DARK if dark else LIGHT), where / ("sequence-%s.png" % ("dark" if dark else "light")), dark)
    assert len(list(where.glob("*.png"))) >= 2 * len(CORPUS)


def test_happy_the_viewer_shows_the_diagram_scaled_and_copies_its_source(tmp_path):
    from PyQt6.QtCore import QPoint
    from PyQt6.QtGui import QImage, QTextCursor
    from tests.test_markdown_viewer import _close, _viewer, wait_until

    path = tmp_path / "d.md"
    path.write_text(DOC, encoding="utf-8")
    viewer = _viewer(path)
    try:
        view = viewer.view
        assert wait_until(lambda: any(isinstance(i, QImage) and name.startswith("data:image/svg+xml")
                                      for name, i in view.images.items()), TB.READY_SECONDS)
        name = next(n for n in view.images if n.startswith("data:image/svg+xml"))
        assert wait_until(lambda: view.images[name].width() > 150, TB.READY_SECONDS)
        image = view.images[name]
        assert image.width() <= view.room() and image.height() > 40
        document = view.browser.document()
        block = document.begin()
        found = ""
        while block.isValid() and not found:
            it = block.begin()
            while not it.atEnd():
                if it.fragment().charFormat().isImageFormat():
                    cursor = QTextCursor(document)
                    cursor.setPosition(it.fragment().position())
                    found = view.browser.mermaid_source_at(view.browser.cursorRect(cursor).center())
                it += 1
            block = block.next()
        assert found.startswith("flowchart LR") and "A[Start]" in found
        assert view.browser.mermaid_source_at(QPoint(1, 1)) == ""
    finally:
        _close(viewer)


def test_sad_opening_a_file_of_pathological_diagrams_does_not_wait_for_them(tmp_path):
    from tests.test_markdown_viewer import _close, _viewer

    text = "# T\n\n" + "\n\n".join("```mermaid\n%s\n```" % PATHOLOGICAL[k] for k in sorted(PATHOLOGICAL)
                                     if not k.startswith("sequence")) + "\n\nend\n"
    path = tmp_path / "p.md"
    path.write_text(text, encoding="utf-8")
    H._MERMAID_CACHE.clear()
    began = time.monotonic()
    viewer = _viewer(path)  # (waits until the page is shown)
    try:
        TB.budget(time.monotonic() - began < H.MERMAID_PAGE_SECONDS + 12, "the file took its diagrams' time to open")
    finally:
        _close(viewer)


def test_sad_too_many_diagrams_on_a_page_are_shown_as_source_past_the_limit():
    import threading

    # (the page's count and seconds are the process's until a file begins: the test before it - a viewer's
    # "markdown-view" thread still drawing - had spent some; wait for it to end, then begin a page)
    end = time.monotonic() + 30
    while time.monotonic() < end and any(t.name == "markdown-view" and t.is_alive() for t in threading.enumerate()):
        time.sleep(0.05)
    H._MERMAID_CACHE.clear()
    H.new_mermaid_page()
    text = "\n\n".join("```mermaid\nflowchart TD\nA%d --> B\n```" % i for i in range(H.MERMAID_BLOCKS + 5))
    page = H.to_html(MD.parse(text))
    assert page.count("<img") == H.MERMAID_BLOCKS
    assert page.count("not drawn: more than %d diagrams on the page, shown as its source" % H.MERMAID_BLOCKS) == 5
    assert MAX_NODES == 150


def test_sad_the_windows_thread_draws_no_diagram_it_has_not_got():
    H._MERMAID_CACHE.clear()
    page = H.to_html(MD.parse(DOC), diagrams=False)
    assert "<img" not in page and "mermaid – diagram, shown as its source" in page
    H.to_html(MD.parse(DOC))  # (drawn by a worker: kept)
    assert "<img" in H.to_html(MD.parse(DOC), diagrams=False)


def test_happy_a_diagram_is_drawn_at_the_screens_pixel_ratio_and_other_svgs_are_not(monkeypatch):
    from ui import markdown_view as MDV

    svg = svg_of("flowchart LR\nA --> B")
    width = int(re.search(r'width="(\d+)"', svg).group(1))
    monkeypatch.setattr(MDV, "_device_ratio", lambda: 2.0)
    image, why = MDV.decode(svg.encode("utf-8"))
    assert why is None and image.devicePixelRatio() == 2.0 and image.width() == 2 * width
    assert image.deviceIndependentSize().width() == width
    other, _ = MDV.decode(b'<svg xmlns="http://www.w3.org/2000/svg" width="40" height="30"><rect width="40" height="30"/></svg>')
    assert other.devicePixelRatio() == 1.0 and other.width() == 40
    monkeypatch.setattr(MDV, "_device_ratio", lambda: 1.0)
    image, _ = MDV.decode(svg.encode("utf-8"))
    assert image.width() == width and image.devicePixelRatio() == 1.0


def test_happy_a_wide_diagram_is_fitted_to_the_view_in_logical_pixels(tmp_path, monkeypatch):
    from PyQt6.QtGui import QImage
    from tests.test_markdown_viewer import _close, _viewer, wait_until
    from ui import markdown_view as MDV

    monkeypatch.setattr(MDV, "_device_ratio", lambda: 2.0)
    path = tmp_path / "w.md"
    path.write_text("```mermaid\nflowchart LR\n" + "\n".join("N%d --> N%d" % (i, i + 1) for i in range(30)) + "\n```\n",
                    encoding="utf-8")
    H._MERMAID_CACHE.clear()
    viewer = _viewer(path)
    try:
        view = viewer.view
        name = None
        assert wait_until(lambda: any(n.startswith("data:image/svg+xml") and isinstance(i, QImage) and i.width() > 400
                                      for n, i in view.images.items()), TB.READY_SECONDS)
        name = next(n for n in view.images if n.startswith("data:image/svg+xml"))
        view.fit_images()
        shown = view.images[name]
        assert shown.devicePixelRatio() == 2.0 and shown.deviceIndependentSize().width() <= view.room() + 1
        assert shown.width() > view.room()  # (more pixels than the room: sharp)
    finally:
        _close(viewer)


def test_sad_sequence_diagrams_have_the_caps_of_flowcharts():
    for source in ("sequenceDiagram\n" + "A->>B: hi\n" * 5000, "sequenceDiagram\nA->>B: " + "x" * 3000):
        with pytest.raises(Unsupported):
            svg_of(source)


def test_happy_a_sequence_diagram_may_have_front_matter_and_a_title():
    svg = svg_of("---\ntitle: x\n---\nsequenceDiagram\ntitle: A title\naccTitle: t\nA->>B: hi\n")
    assert "hi" in svg and "A title" not in svg


def test_happy_a_link_style_before_its_link_is_applied():
    graph = parse("flowchart TD\nlinkStyle 0 stroke:#ff0000\nA --> B\n")
    assert graph.edges[0].style == {"stroke": "#ff0000"}


def test_happy_a_narrow_diagram_is_not_stretched_on_a_screen_of_more_pixels(tmp_path, monkeypatch):
    from PyQt6.QtGui import QImage
    from tests.test_markdown_viewer import _close, _viewer, wait_until
    from ui import markdown_view as MDV

    monkeypatch.setattr(MDV, "_device_ratio", lambda: 2.0)
    path = tmp_path / "n.md"
    path.write_text("```mermaid\nflowchart LR\nA-->B\n```\n", encoding="utf-8")
    H._MERMAID_CACHE.clear()
    viewer = _viewer(path)
    try:
        view = viewer.view
        assert wait_until(lambda: any(n.startswith("data:image/svg+xml") and isinstance(i, QImage) and i.width() > 200
                                      for n, i in view.images.items()), TB.READY_SECONDS)
        name = next(n for n in view.images if n.startswith("data:image/svg+xml"))
        logical = view.images[name].deviceIndependentSize().width()
        assert logical < view.room()
        for _ in range(5):
            view.clamp_images()
            APP.processEvents()
        document = view.browser.document()
        widths = []
        block = document.begin()
        while block.isValid():
            it = block.begin()
            while not it.atEnd():
                fmt = it.fragment().charFormat()
                if fmt.isImageFormat() and fmt.toImageFormat().name() == name:
                    widths.append(fmt.toImageFormat().width())
                it += 1
            block = block.next()
        assert widths and all(w == 0 or abs(w - logical) <= 1 for w in widths), (widths, logical)
        assert view.shown_width(name) == round(logical)
    finally:
        _close(viewer)
