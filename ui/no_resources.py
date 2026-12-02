"""Rich text that loads nothing it names: the safe HTML view, the guides,
the release notes, the mail project's message view.

Qt's rich text loads what a page names - a picture, a style sheet, a CSS
``url()`` - in several places, and answering "nothing" (``None``) from a
view's ``loadResource`` is not one of them: for an empty answer
``QTextDocument::loadResource`` decodes a ``data:`` URL and reads a local
file itself (``QFile::readAll`` on the GUI thread), and for an image that
is no image ``QTextImageHandler`` loads the name directly. A hostile page
showed local pictures (``<img src="/home/...">``, ``file://``, CSS
``url()``), froze the window on a FIFO and ended axross on ``/dev/zero``
(std::bad_alloc).

Here every request - of every kind, from every path into the document -
gets a valid, empty answer: a transparent 1x1 image for a picture, a blank
for anything else (:func:`blank_resource`). :class:`NoResourceDocument`
answers in its own ``loadResource``, so neither the view's
``loadResource`` nor a QTextBrowser's search paths are ever asked;
:func:`shield` gives a view such a document.
"""

from __future__ import annotations

from collections.abc import Callable

from PyQt6.QtCore import QByteArray, QUrl
from PyQt6.QtGui import QImage, QTextDocument

#: How many asked-for names a document remembers (for the window and tests).
MAX_RECORDED = 200


def blank_resource(kind: int):
    """What a resource of *kind* is answered with: never the thing named.
    A picture is a transparent 1x1 image (a null image would make Qt load
    the name itself); anything else a blank (an empty answer would too)."""
    if kind == QTextDocument.ResourceType.ImageResource.value:
        image = QImage(1, 1, QImage.Format.Format_ARGB32)
        image.fill(0)
        return image
    return QByteArray(b" ")


class NoResourceDocument(QTextDocument):
    """A QTextDocument that loads no resource; *on_ask(url_text)* is told
    each name asked for (cut to 300 characters)."""

    def __init__(self, parent=None, on_ask: Callable[[str], None] | None = None) -> None:
        super().__init__(parent)
        self.asked: list[str] = []
        self._on_ask = on_ask
        # (No resource provider of its own: Qt's std::function kept a Python
        # callable that outlived its wrapper - a later document called a
        # freed object, "'tuple' object is not callable", then a segfault.
        # Nothing in axross sets a default provider; loadResource answers.)

    def _note(self, url: QUrl) -> None:
        text = url.toString()[:300]
        if len(self.asked) < MAX_RECORDED:
            self.asked.append(text)
        if self._on_ask is not None:
            self._on_ask(text)

    def loadResource(self, kind: int, url: QUrl):  # noqa: N802 - Qt's name
        self._note(url)
        return blank_resource(kind)


def shield(view, on_ask: Callable[[str], None] | None = None) -> NoResourceDocument:
    """Give the QTextEdit / QTextBrowser *view* a :class:`NoResourceDocument`
    (and a QTextBrowser no search paths); returns the document."""
    document = NoResourceDocument(view, on_ask)
    view.setDocument(document)
    if hasattr(view, "setSearchPaths"):
        view.setSearchPaths([])
    return document


__all__ = ["MAX_RECORDED", "NoResourceDocument", "blank_resource", "shield"]
