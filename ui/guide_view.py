"""The view of the in-app guides: a safe QTextBrowser, going to a heading,
find-in-page.

Shared by Help > Scripting Guide (ui.scripting_guide) and Help > Handbook
(ui.handbook). The guides are Markdown files of docs/:

* **Nothing is loaded.** The view's document answers every request with
  an empty image or a blank (ui.no_resources) - no image, no style sheet,
  local or remote (the guides have none; a file that asked for one would
  get nothing). An answer of None made Qt read the file itself.
* **No raw HTML.** The Markdown is rendered without HTML spans and blocks
  (ui.update_ui.NOTES_MARKDOWN), so ``<name>`` in the prose is text.
* **No link opens by itself.** ``setOpenLinks(False)``: every click goes
  to the dialog's handler, which decides what a link may do.
"""

from __future__ import annotations

import threading
from collections.abc import Callable

from PyQt6.QtCore import QUrl
from PyQt6.QtGui import QTextCursor
from PyQt6.QtWidgets import QTextBrowser, QWidget


class GuideBrowser(QTextBrowser):
    """A guide's text: Markdown without raw HTML, no resource loaded, every
    link to the owner (``anchorClicked``)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setOpenLinks(False)
        self.setOpenExternalLinks(False)
        #: The resources the text asked for and did not get (for tests).
        self.refused_resources: set[str] = set()
        from ui.no_resources import shield

        shield(self, self._refused)

    def set_guide_markdown(self, text: str) -> None:
        """Show *text*: the document parsed on a worker beforehand when it is
        there (:func:`prebuild`), else parsed here."""
        from ui.markdown_safe import NOTES_MARKDOWN
        from ui.no_resources import NoResourceDocument

        doc = take_prebuilt(text)
        if doc is not None:
            # (and the next open's made meanwhile, on a worker)
            start_prebuild(text)
            doc.setParent(self)
            doc._on_ask = self._refused
            doc.setDefaultFont(self.font())
            self.setDocument(doc)
        else:
            self.document().setMarkdown(text, NOTES_MARKDOWN)
        assert isinstance(self.document(), NoResourceDocument)
        self.moveCursor(QTextCursor.MoveOperation.Start)

    def _refused(self, name: str) -> None:
        if len(self.refused_resources) < 100:
            self.refused_resources.add(name)

    def loadResource(self, kind: int, name: QUrl):  # noqa: N802 - Qt
        """Nothing, for every resource (see the module docstring; the
        document answers first - this is never asked)."""
        from ui.no_resources import blank_resource

        self._refused(name.toString())
        return blank_resource(kind)


#: Guide documents parsed on a worker (:func:`prebuild`), by their text:
#: the Handbook's Markdown took 0.5 s of the GUI thread at every open
#: (release review 0.15.186, N-L9). One use each.
_PREBUILT: dict[int, object] = {}
_PREBUILT_LOCK = threading.Lock()
#: Set when the application ends (:func:`finish`): no document is begun after.
_STOPPING = threading.Event()
#: The prebuild threads started here (start_prebuild), while they run.
_THREADS: list[threading.Thread] = []


def start_prebuild(text: str) -> threading.Thread | None:
    """:func:`prebuild` of *text* on a daemon thread of its own."""
    if _STOPPING.is_set():
        return None
    thread = threading.Thread(target=prebuild, args=(text,), name="guide-prebuild", daemon=True)
    with _PREBUILT_LOCK:
        _THREADS[:] = [t for t in _THREADS if t.is_alive()]
        _THREADS.append(thread)
    try:
        thread.start()
    except RuntimeError:  # can't start new thread: the next open parses it itself
        return None
    return thread


def finish(timeout: float) -> bool:
    """At the end of the application, before Qt is taken down: no new
    document is begun, and the ones being parsed are waited for (up to
    *timeout* seconds in all). A worker still inside QTextDocument's
    setMarkdown while the main thread deleted the Qt objects and the
    application crashed the process at its exit (SIGSEGV under load, release
    review 0.15.186 N7). True when none is left."""
    import time

    _STOPPING.set()
    with _PREBUILT_LOCK:
        threads = list(_THREADS)
    deadline = time.monotonic() + timeout
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    return not any(t.is_alive() for t in threads)


def prebuild(text: str) -> None:
    """Parse *text* into a guide document on the calling (worker) thread and
    keep it for the next :meth:`GuideBrowser.set_guide_markdown` of it - the
    document handed to the GUI thread (moveToThread). Nothing once the
    application ends (:func:`finish`)."""
    from PyQt6.QtCore import QCoreApplication

    from ui.markdown_safe import NOTES_MARKDOWN
    from ui.no_resources import NoResourceDocument

    app = QCoreApplication.instance()
    if app is None or _STOPPING.is_set():
        return
    doc = NoResourceDocument()
    doc.setMarkdown(text, NOTES_MARKDOWN)
    doc.moveToThread(app.thread())
    with _PREBUILT_LOCK:
        _PREBUILT[hash(text)] = (text, doc)


def take_prebuilt(text: str):
    """The document :func:`prebuild` made of *text* (then forgotten), or None."""
    with _PREBUILT_LOCK:
        entry = _PREBUILT.pop(hash(text), None)
    if entry is None or entry[0] != text:
        return None
    return entry[1]


def heading_block(view: QTextBrowser, match: Callable[[str], bool]) -> QTextCursor | None:
    """A cursor at the first heading block of *view* for which *match(text)*
    holds, or None."""
    block = view.document().begin()
    while block.isValid():
        if block.blockFormat().headingLevel() > 0 and match(block.text()):
            return QTextCursor(block)
        block = block.next()
    return None


def scroll_to(view: QTextBrowser, cursor: QTextCursor) -> None:
    """Put the heading of *cursor* at the top of *view*."""
    view.setTextCursor(cursor)
    rect = view.document().documentLayout().blockBoundingRect(cursor.block())
    view.verticalScrollBar().setValue(int(rect.top()))


def find_next(view: QTextBrowser, needle: str) -> bool:
    """Select the next match of *needle* in *view*, wrapping at the end.
    False when there is none (or *needle* is empty)."""
    if not needle:
        return False
    if view.find(needle):
        return True
    # Wrap: from the start once more. Nothing there either - the view goes
    # back where it was (it was left at the top, the place read lost).
    before = view.textCursor()
    scroll = view.verticalScrollBar().value()
    cursor = QTextCursor(before)
    cursor.movePosition(QTextCursor.MoveOperation.Start)
    view.setTextCursor(cursor)
    if view.find(needle):
        return True
    view.setTextCursor(before)
    view.verticalScrollBar().setValue(scroll)
    return False


__all__ = ["GuideBrowser", "find_next", "heading_block", "scroll_to"]
