"""Release review 0.15.186, round 4: the page drawn by the child
(core.rich_render, ui.rendered_page).

* N4-H1: the child's picture was decoded on the GUI thread - 0.5-2.3 s
  per open and per resize of any long page. Tiles are decoded on a worker.
* N4-M1: on HiDPI or in a wide window the one picture passed Qt's 256 MB
  image limit and the page showed blank; now tiles, the device pixels
  capped (the page cut and said to be).
* N4-L1 links wrapped over lines or right to left; N4-L2 Copy Text kept
  the folds; N4-L3 Copy before the page emptied the clipboard; N4-L4 a cut
  Markdown Preview said nothing; N4-L5 English reasons; N4-L6 no cap on
  drawing children; N4-L9 the wall limit and ``<style-x>``; N4-L10 the
  child's environment.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QPointF  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does
from tests import markdown_heartbeat as HB  # noqa: E402

APP = QApplication.instance() or QApplication([])
ROOT = Path(__file__).resolve().parents[1]


def pump(until, seconds: float = 60.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until():
            return True
        time.sleep(0.005)
    return until()


def tall_page(paragraphs: int = 20000) -> str:
    return "".join(f"<p>Paragraph {n} of a long page.</p>" for n in range(paragraphs))


def drawn(page, seconds: float = 90.0) -> None:
    assert pump(lambda: page.state != "drawing" and page._job is None, seconds), page.state
    assert page.state == "shown", page.state


# -- N4-H1 / N4-M1 ------------------------------------------------------------------------------


def test_sad_a_long_page_opened_and_widened_never_holds_the_window():
    from ui.rendered_page import RenderedPage

    page = RenderedPage()
    try:
        heart = HB.Heartbeat()
        page.resize(780, 700)
        page.show()
        page.set_text("html", tall_page())
        drawn(page)
        page.resize(2500, 900)
        assert pump(lambda: page._drawn_width > 2000, 90)
        drawn(page)
        # scrolled through: every tile decoded on the worker as it comes into view
        bar = page.verticalScrollBar()
        for value in range(0, bar.maximum(), max(1, bar.maximum() // 12)):
            bar.setValue(value)
            pump(lambda: not getattr(page, "_asked_tiles", ()), 10)
        turn, gap = heart.stop()
        # (a turn is the GUI thread's own CPU time: the decode of one
        # 16-62 Mpx picture was 0.5-2.3 s of it)
        assert turn < 0.15, f"one turn of the GUI thread took {turn:.2f} s (gap {gap:.2f} s)"
        assert len(getattr(page, "tiles", ())) > 10
    finally:
        page.shutdown()
        page.deleteLater()


def test_sad_a_long_page_on_a_hidpi_screen_in_a_wide_window_is_drawn_and_its_cut_said(monkeypatch):
    from core import rich_render as RR
    from ui.rendered_page import RenderedPage

    monkeypatch.setattr(RenderedPage, "devicePixelRatioF", lambda self: 2.0)
    page = RenderedPage()
    try:
        page.resize(1900, 800)
        page.show()
        page.set_text("markdown", "\n\n".join(f"Section {n}\n\nSome text of it." for n in range(3000)))
        drawn(page)
        assert page.cut  # (device pixels capped: the rest is said to be cut)
        assert page.canvas.note.isVisible() and "beginning" in page.canvas.note.text()
        width = page._drawn_width * 2
        assert sum(h for _y, h, *_r in page.tiles) * 2 * width <= RR.MAX_PIXELS * 1.01
        image = page.picture()
        assert not image.isNull() and image.width() >= width
        # every tile within the per-tile cap - far below Qt's 256 MB image limit
        assert all(h * 2 * width <= RR.TILE_PIXELS * 1.01 for _y, h, *_r in page.tiles)
    finally:
        page.shutdown()
        page.deleteLater()


# -- N4-L1 links ---------------------------------------------------------------------------------


def _hits(page, href: str) -> tuple[int, int]:
    """(points of the link's own text box that find it, points looked at)."""
    rects = [r for r in page.links if r[4] == href]
    found = total = 0
    for x, y, w, h, _href in rects:
        for fx in (0.1, 0.5, 0.9):
            total += 1
            found += page.canvas._link_at(QPointF(x + w * fx, y + h / 2)) == href
    return found, total


def test_sad_a_link_wrapped_over_lines_and_a_right_to_left_link_are_clickable_where_drawn():
    from core import rich_render as RR
    from ui.rendered_page import RenderedPage

    words = " ".join(f"word{n}" for n in range(80))
    page = RenderedPage()
    try:
        page.resize(400, 600)
        page.show()
        page.set_text("html", f"<p>before <a href='https://wrapped.invalid/'>{words}</a> after</p>"
                              "<p dir='rtl'><a href='https://rtl.invalid/'>"
                              + "שלום עולם " * 6 + "</a></p>")
        drawn(page)
        wrapped = [r for r in page.links if r[4] == "https://wrapped.invalid/"]
        assert len(wrapped) >= 3  # one per line it runs over
        assert sum(r[2] for r in wrapped) > 3 * 300
        rtl = [r for r in page.links if r[4] == "https://rtl.invalid/"]
        assert rtl and all(r[2] > 50 for r in rtl)
        for href in ("https://wrapped.invalid/", "https://rtl.invalid/"):
            found, total = _hits(page, href)
            assert found == total, (href, found, total)
        # the link rectangles are within the page drawn
        assert all(0 <= r[0] <= page._drawn_width for r in page.links)
        assert RR.MAX_LINKS >= 2000
    finally:
        page.shutdown()
        page.deleteLater()


# -- N4-L2 / N4-L3 Copy Text -----------------------------------------------------------------


def test_sad_copy_text_keeps_long_tokens_as_the_page_has_them():
    from core import rich_render as RR

    token = "".join("0123456789abcdef"[(n * 7) % 16] for n in range(1024))
    url = "https://example.invalid/" + "p" * 600
    for kind, text in (("html", f"<p>key {token} end</p><p>{url}</p>"),
                       ("html", f"<pre>{token}</pre>"),
                       ("markdown", f"code:\n\n```\n{token}\n```\n\nand `{token[:500]}` and {url}\n")):
        result = RR.render(kind, text, width=500)
        plain = result["text"]
        assert token[:500] in plain and "​" not in plain, kind
        if kind == "html" and "<pre>" not in text:
            assert f"key {token} end" in plain and url in plain
        else:
            assert token in plain


def test_sad_copy_text_before_or_without_a_picture_leaves_the_clipboard_alone(monkeypatch):
    from core import rich_render as RR
    from ui.html_safe_view import SafeHtmlDialog

    clipboard = QApplication.clipboard()
    clipboard.setText("what the user copied")
    gate = threading.Event()
    real = RR.render

    def slow(*a, **k):
        gate.wait(10)
        return real(*a, **k)

    monkeypatch.setattr(RR, "render", slow)
    dialog = SafeHtmlDialog("<p>the page</p>", "p.html")
    try:
        dialog.show()
        APP.processEvents()
        assert dialog.page.state == "drawing" and not dialog.copy_button.isEnabled()
        dialog.page.copy_text()
        assert clipboard.text() == "what the user copied"
        gate.set()
        drawn(dialog.page)
        assert dialog.copy_button.isEnabled()
        dialog.copy_button.click()
        assert clipboard.text().strip() == "the page"
    finally:
        gate.set()
        dialog.done(0)


def test_sad_a_page_that_could_not_be_drawn_says_why_in_german_and_copy_stays_off(monkeypatch):
    from core import i18n
    from core import rich_render as RR
    from ui.html_safe_view import SafeHtmlDialog

    monkeypatch.setattr(RR, "render", lambda *a, **k: (_ for _ in ()).throw(RR.RenderFailed("memory")))
    de = json.loads((ROOT / "resources" / "i18n" / "de.json").read_text(encoding="utf-8"))
    for code in RR.REASONS:
        english = RR.RenderFailed(code).text()
        assert english in de, english
    assert "the drawing process failed" in de
    monkeypatch.setattr(i18n, "tr", lambda text: de.get(text, text))
    dialog = SafeHtmlDialog("<p>x</p>", "p.html")
    try:
        dialog.show()
        assert pump(lambda: dialog.page.state == "failed", 10)
        assert de["drawing it took more memory than a page may"] in dialog.cut_note.text()
        assert not dialog.copy_button.isEnabled()
    finally:
        dialog.done(0)


# -- N4-L4 ---------------------------------------------------------------------------------------


def test_sad_a_markdown_preview_cut_short_says_so():
    from ui.rendered_page import RenderedPage

    page = RenderedPage()
    try:
        page.resize(300, 500)
        page.show()
        page.set_text("markdown", "\n\n".join(f"Section {n} with a few words in it." for n in range(1500)))
        drawn(page)
        assert page.cut
        assert page.canvas.note.isVisible()
        assert "beginning" in page.canvas.note.text()
    finally:
        page.shutdown()
        page.deleteLater()


# -- N4-L6 ---------------------------------------------------------------------------------------


def test_sad_no_more_than_two_drawing_children_run_at_once(monkeypatch):
    from core import rich_render as RR

    running, most = [0], [0]
    lock = threading.Lock()

    def child(data, seconds, started):
        with lock:
            running[0] += 1
            most[0] = max(most[0], running[0])
        time.sleep(0.3)
        with lock:
            running[0] -= 1
        return {"tiles": []}

    monkeypatch.setattr(RR, "_render_in_child", child)
    stale = threading.Event()
    threads = [threading.Thread(target=RR.render, args=("html", "<p>x</p>"), kwargs={"width": 100})
               for _ in range(6)]
    # a stale request (a newer width asked for) gives up its place in the queue
    gave_up = []
    threads.append(threading.Thread(target=lambda: gave_up.append(_try(RR, stale))))
    for t in threads:
        t.start()
    stale.set()
    for t in threads:
        t.join(10)
    assert most[0] == RR.MAX_CHILDREN == 2
    assert gave_up == ["cancelled"]


def _try(RR, stale) -> str:
    try:
        RR.render("html", "<p>x</p>", width=100, cancelled=stale.is_set)
    except RR.RenderFailed as exc:
        return exc.code
    return "drawn"


# -- N4-L9 / N4-L10 ------------------------------------------------------------------------------


def test_sad_a_tag_named_like_style_is_no_style_and_the_cpu_limit_decides_first():
    from core import rich_prep as RP
    from core import rich_render as RR

    long_run = "x" * 5000
    out = RP.prepare_html(f"<style-x>{long_run}</style-x>")
    assert out.count(RP.FOLD_MARK + "\n") >= 10  # folded: it is text to Qt, not a style sheet
    assert RP.prepare_html(f"<style>{long_run}</style>").count(RP.FOLD_MARK) == 0
    assert RP._tag_name("<style-x>") == (False, "style-x")
    assert RP._tag_name("<style >") == (False, "style")
    assert RP._tag_name("</STYLE>") == (True, "style")
    assert RR.WALL_SECONDS >= 5 * RR.CPU_SECONDS


def test_sad_the_drawing_child_gets_no_proxy_and_no_token_of_the_users(monkeypatch):
    from core import rich_render as RR

    env = {"PATH": "/usr/bin", "HOME": "/home/u", "LANG": "de_DE.UTF-8", "LC_ALL": "C",
           "QT_QPA_PLATFORM": "offscreen", "LD_LIBRARY_PATH": "/opt/lib", "XDG_RUNTIME_DIR": "/run/u",
           "https_proxy": "http://proxy:3128", "HTTP_PROXY": "http://proxy:3128",
           "ALL_PROXY": "socks5://p", "OPENAI_API_KEY": "sk-secret", "GITHUB_TOKEN": "ghp_x",
           "SSH_AUTH_SOCK": "/run/agent", "AWS_SECRET_ACCESS_KEY": "a"}
    out = RR.child_env(env)
    assert {"PATH", "HOME", "LANG", "LC_ALL", "QT_QPA_PLATFORM", "LD_LIBRARY_PATH"} <= set(out)
    # (nor the session bus: XDG_RUNTIME_DIR holds its socket - review 5, N5-L6)
    for name in ("https_proxy", "HTTP_PROXY", "ALL_PROXY", "OPENAI_API_KEY", "GITHUB_TOKEN",
                 "SSH_AUTH_SOCK", "AWS_SECRET_ACCESS_KEY", "XDG_RUNTIME_DIR"):
        assert name not in out
    assert "unshare" in RR._CHILD_SOURCE  # (no network where the kernel allows it)
    # and it still draws
    assert RR.render("html", "<p>still drawn</p>", width=200)["tiles"]
