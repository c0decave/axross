"""The Markdown view lets go of a QTextCursor only where Qt is not emptying its page (ui.markdown_view).

Found by the distro-native CI after 0.15.187 (run 47294641885, Debian 13: PyQt6 6.8.1, Qt 6.8.2):
tests/test_markdown_viewer.py::test_links_are_routed_by_the_window aborted the process now and then - SIGSEGV or
"corrupted double-linked list" in QTextDocument::setMarkdown, in _style_md4c's endEditBlock, in _list_items' - or
its headings never came back after Back. Reproduced in a venv of those versions: 2 to 4 runs in 100 under load.

Why: Qt empties a document (QTextDocument::clear(), which setMarkdown and setHtml begin with) with its set of
cursors put aside; the empty page it lays out meanwhile moves the scroll bar, and the view's slot on it
(_moved) let go of the place it held after a jump (#code) - a QTextCursor of that document. Freed while the set
was put aside, it stayed in the set once Qt put it back: every later change of the page wrote through the freed
cursor (heap corruption; the crash came wherever the memory was used next). PyQt6 6.8 to 6.10 freed it there;
6.11 happened not to. Find's marks (setExtraSelections from the same scroll bar) were the same hazard.

Now: what the view keeps (the place held, the parts' starts) belongs to one page and is let go of a turn later
(markdown_view._let_go_later), never inside a slot that may run in Qt's change of the page; the place held is
dropped as the page is replaced; Find's marks are not set while the page is replaced. The probe here records
every QTextCursor of the page that existed before Qt began to empty or replace it and was freed before Qt was
done - exactly the cursor that corrupted the heap, whichever PyQt frees it when."""

from __future__ import annotations

import contextlib
import gc
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6 import sip  # noqa: E402
from PyQt6.QtCore import QCoreApplication, QEvent, QUrl  # noqa: E402
from PyQt6.QtGui import QColor, QImage, QTextCursor, QTextDocument  # noqa: E402
from PyQt6.QtWidgets import QApplication, QTextEdit  # noqa: E402

from core.local_fs import LocalFS  # noqa: E402
from ui import markdown_view as MDV  # noqa: E402

APP = QApplication.instance() or QApplication([])

#: How often the end-to-end case goes round in one test (each round a jump, a link followed, Back).
ROUNDS = 6


def wait_until(predicate, timeout: float = 30.0) -> bool:  # (a wait, not a budget: it returns when true)
    end = time.time() + timeout
    while time.time() < end:
        APP.processEvents()
        if predicate():
            return True
        time.sleep(0.01)
    return bool(predicate())


def pump(seconds: float = 0.05) -> None:
    end = time.time() + seconds
    while time.time() < end:
        APP.processEvents()
        time.sleep(0.01)
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)


class _Probe:
    """While Qt empties or replaces a document (QTextDocument.clear, setMarkdown, setHtml called from Python):
    which QTextCursor of that document - one that existed before - is freed, and whether a text edit's extra
    selections (cursors Qt frees itself) are replaced."""

    def __init__(self) -> None:
        self.changing: list = []  # (the documents being emptied now, with the ids of their cursors before)
        self.freed: list[str] = []
        self.calls = 0

    def wrap(self, name: str, original):
        probe = self

        def changed(document, *args, **kwargs):
            before = {id(obj) for obj in gc.get_objects()
                      if type(obj) is QTextCursor and not sip.isdeleted(obj) and obj.document() is document}
            probe.changing.append((document, before, name))
            probe.calls += 1
            try:
                return original(document, *args, **kwargs)
            finally:
                probe.changing.pop()

        return changed

    def cursor_freed(self, cursor) -> None:
        for _document, before, name in self.changing:
            if id(cursor) in before:
                self.freed.append(f"a QTextCursor of the page freed inside QTextDocument.{name}")

    def selections_set(self, name: str) -> None:
        if self.changing:
            self.freed.append(f"{name} inside QTextDocument.{self.changing[-1][2]}")


@pytest.fixture
def probe(monkeypatch):
    found = _Probe()
    for name in ("clear", "setMarkdown", "setHtml", "setPlainText"):
        monkeypatch.setattr(QTextDocument, name, found.wrap(name, getattr(QTextDocument, name)))
    monkeypatch.setattr(QTextCursor, "__del__", lambda cursor: found.cursor_freed(cursor), raising=False)
    original = QTextEdit.setExtraSelections

    def selections(edit, marks):
        found.selections_set("setExtraSelections")
        return original(edit, marks)

    monkeypatch.setattr(QTextEdit, "setExtraSelections", selections)
    yield found
    gc.collect()


def _png(path: Path, width: int = 40, height: int = 300) -> None:
    image = QImage(width, height, QImage.Format.Format_RGB32)
    image.fill(QColor("red"))
    assert image.save(str(path), "PNG")


@pytest.fixture(params=["md4c", "markdown-it"])
def kind(request):
    if request.param == "markdown-it":
        pytest.importorskip("markdown_it", reason="markdown-it-py not installed")
    return request.param


@pytest.fixture
def docs(tmp_path):
    folder = tmp_path / "docs"
    folder.mkdir()
    _png(folder / "pic.png")
    (folder / "other.md").write_text("# Other\n")
    # (images make the page taller than the window: the jump to #code scrolls, and Qt's emptying of the page
    # moves the scroll bar back - as test_markdown_viewer's README)
    (folder / "README.md").write_text(
        "# Title\n"
        "Intro with a note[^1] and <img src=pic.png> end.\n\n"
        + "".join(f"Paragraph {n} ![p{n}](pic.png)\n\n" for n in range(6))
        + "## Code\n\n```python\nif a < b:  # comment\n    return \"s\"\n```\n\n"
        "| a | b |\n|---|---|\n| 1 | 2 |\n\n- [x] done\n- [ ] open\n\n"
        "[other](other.md) [code](#code)\n\n## Title\n\n[^1]: The note.\n")
    return folder


def _viewer(path: Path, kind: str):
    from ui.markdown_viewer import MarkdownViewerDialog

    viewer = MarkdownViewerDialog(LocalFS(), str(path))
    viewer.view.full = kind == "markdown-it"
    viewer.resize(700, 900)  # (taller than what follows "## Code": a jump there holds the place)
    viewer.show()
    viewer.reload()
    assert wait_until(lambda: viewer.loaded_once and viewer.view._readable and viewer.view.headings()[:1] == ["Title"])
    return viewer


def _close(viewer) -> None:
    if not sip.isdeleted(viewer):
        viewer.close()
        viewer.deleteLater()
    pump()


def test_regression_back_after_a_jump_frees_no_cursor_inside_qts_change_of_the_page(docs, probe, kind):
    """The CI's case, round and round: a jump within the page (the place held), a link to another file, Back.
    Before the fix the held place was freed inside setMarkdown's clear() in every round (then, now and
    then, the heap corrupted: SIGSEGV in setMarkdown or endEditBlock, or the headings never back)."""
    viewer = _viewer(docs / "README.md", kind)
    try:
        for _round in range(ROUNDS):
            assert wait_until(lambda: viewer.view.images.get("pic.png") is not None
                              and isinstance(viewer.view.images["pic.png"], QImage)
                              and viewer.view.images["pic.png"].height() == 300)
            viewer.view.clicked(QUrl("#code"))
            assert viewer.view.browser.verticalScrollBar().value() > 0  # (the jump scrolled: the case)
            viewer.follow(QUrl("other.md"))
            assert wait_until(lambda: viewer.path == str(docs / "other.md")
                              and viewer.view.headings() == ["Other"])
            assert viewer.back()
            assert wait_until(lambda: viewer.path == str(docs / "README.md")
                              and viewer.view.headings() == ["Title", "Code", "Title"])
            assert wait_until(lambda: viewer.view._readable)
        assert probe.calls, "the probe saw no change of a page"
        assert probe.freed == []
    finally:
        _close(viewer)


def test_regression_the_place_held_is_let_go_with_its_page(docs, probe, kind):
    """A place held (a jump) and a new page made while the view is scrolled: the held cursor is the old page's
    - dropped before Qt empties the document, freed a turn later; never used for the new page."""
    viewer = _viewer(docs / "README.md", kind)
    view = viewer.view
    try:
        assert wait_until(lambda: isinstance(view.images.get("pic.png"), QImage)
                          and view.images["pic.png"].height() == 300)
        bar = view.browser.verticalScrollBar()
        bar.setValue(bar.maximum())
        view._hold()  # (the place on top of the view held - as a jump's)
        assert view._held is not None and bar.value() > 0
        view.show_text("# Other\n\nshort\n", scroll=0)
        assert wait_until(lambda: view.headings() == ["Other"])
        assert view._held is None or view._held[0][0].document() is view.browser.document()
        assert probe.freed == []
        pump(0.1)
        assert MDV._LET_GO == []  # (what was let go of: freed in a later turn)
    finally:
        _close(viewer)


def test_regression_finds_marks_are_not_set_while_the_page_is_replaced(docs, probe, kind):
    """Find's marks follow the scroll bar (setExtraSelections frees the marks' cursors in Qt): not while Qt
    empties the page - the bar moves then too. They are the new page's once it is shown."""
    viewer = _viewer(docs / "README.md", kind)
    try:
        assert wait_until(lambda: isinstance(viewer.view.images.get("pic.png"), QImage)
                          and viewer.view.images["pic.png"].height() == 300)
        viewer.find_field.setText("Paragraph")
        assert viewer.find_next()
        assert viewer.view.browser.extraSelections()
        bar = viewer.view.browser.verticalScrollBar()
        bar.setValue(bar.maximum())
        viewer.follow(QUrl("other.md"))
        assert wait_until(lambda: viewer.view.headings() == ["Other"])
        assert viewer.back()
        assert wait_until(lambda: viewer.view.headings() == ["Title", "Code", "Title"])
        assert probe.freed == []
    finally:
        _close(viewer)


def test_regression_an_edit_block_is_closed_when_a_pass_over_the_page_fails(monkeypatch):
    """A pass over Qt's own parser's page that raises (here _style_tables) closes its edit block on the way
    out: left open, no change of the page was ever finished again (no contentsChanged, no layout) - and the next
    setMarkdown ran inside it."""
    document = QTextDocument()
    document.setMarkdown("# Title\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")

    def broken(*_args):
        raise RuntimeError("a pass that fails")

    monkeypatch.setattr(MDV, "_style_tables", broken)
    with pytest.raises(RuntimeError):
        MDV._style_md4c(document, 0, False)
    changes = []
    document.contentsChanged.connect(lambda: changes.append(True))
    cursor = QTextCursor(document)
    cursor.insertText("x")
    assert changes, "the edit block _style_md4c began was left open"


def test_edge_let_go_later_frees_in_a_later_turn_and_only_then():
    """markdown_view._let_go_later: kept until the event loop's next turn (never freed in the slot that let go)."""
    document = QTextDocument()
    document.setPlainText("text")
    freed = []

    class Kept:
        def __del__(self):
            freed.append(True)

    MDV._let_go_later(Kept(), None)
    assert freed == []
    with contextlib.suppress(Exception):
        pump(0.05)
    assert freed == [True] and MDV._LET_GO == []
