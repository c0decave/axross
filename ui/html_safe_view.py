"""An HTML file drawn safely: Open With ▸ Open Rendered (Safe).

A double-click opens HTML as text, which is safe. This view draws it - and
neither loads anything the page names nor lays it out in axross' own
process:

* **Drawn in a child** (ui.rendered_page, core.rich_render): the page is
  prepared in one linear pass (core.rich_prep: tables nested deeper than 6
  taken apart, long lines folded), laid out at the window's width and
  painted by a child process with CPU, memory and time limits; the window
  shows the picture and draws it anew, in a child, when its width changes.
  Laid out in this process, a 529-byte page of nested tables held the
  window 7.4 s, one 100 KB ``<pre>`` line 10 s and 470 KB more than 90 s,
  and every resize again - a budget measured beforehand on another
  document did not hold (release review 0.15.186, N-C1, N3-C1).
* **Nothing loaded:** the child answers every resource (a picture, a style
  sheet, a frame; ``http:``, ``file:``, ``qrc:``, ``data:``, a bare path)
  with a blank and notes it; what the page asks for is said in the window,
  never fetched.
* **No link followed:** a click shows where it would lead.
* A page past its budget, or larger than :data:`MAX_RENDER_BYTES`, is
  offered as text; the extracted text can be copied.

The file is read once on a worker - from where it lies, or from the
private copy the pane fetched (core.remote_open), removed right after -
never a FIFO or a device, with a busy note that has Cancel
(ui.background_task): the window takes input meanwhile.
"""

from __future__ import annotations

import logging
import re

from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
)

from core.i18n import tr
from core.remote_name import sanitize_for_display
from ui import viewer_window as VW
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon
from ui.plain_text import as_written

log = logging.getLogger(__name__)

_CHARSET = re.compile(rb"""<meta[^>]{0,400}charset\s*=\s*["']?([A-Za-z0-9_.:-]{1,40})""", re.I)

#: The largest file drawn: a larger one is offered as text.
MAX_RENDER_BYTES = 1024 * 1024


def decode(data: bytes) -> str:
    """*data* as text: its BOM, its ``<meta charset>``, else UTF-8 (bad
    bytes replaced). (The charset is looked for in the first 4 KiB only,
    with bounded repeats: no search scans the rest.)"""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    found = _CHARSET.search(data[:4096])
    if found:
        try:
            return data.decode(found.group(1).decode("ascii"), "replace")
        except LookupError:
            pass
    return data.decode("utf-8", "replace")


class SafeHtmlDialog(QDialog):
    """The page *html* drawn (see the module). *as_text*: shows the file as
    text (offered for a cut page and for one that cannot be drawn)."""

    def __init__(self, html: str, name: str, parent=None, *, as_text=None) -> None:
        super().__init__(parent)
        from ui.rendered_page import RenderedPage

        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        VW.allow_maximize(self)
        self.setWindowTitle(tr("{name} (rendered safely)").format(
            name=sanitize_for_display(name)))
        set_window_icon(self, "globe")
        self._as_text = as_text
        layout = QVBoxLayout(self)
        self.note = QLabel(tr("Nothing the page names is loaded: no pictures, style sheets or "
                              "scripts, from the network or the disk; links are not followed."))
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        row = QHBoxLayout()
        self.cut_note = QLabel()
        self.cut_note.setWordWrap(True)
        row.addWidget(self.cut_note, 1)
        self.copy_button = QPushButton(tr("&Copy Text"))
        row.addWidget(self.copy_button)
        self.as_text_button = None
        if as_text is not None:
            self.as_text_button = QPushButton(tr("Show as &Text"))
            self.as_text_button.clicked.connect(lambda: (as_text(), self.close()))
            row.addWidget(self.as_text_button)
        layout.addLayout(row)
        self.page = RenderedPage(self)
        self.page.setMinimumWidth(240)
        self.page.link_clicked.connect(self._link)
        self.page.rendered.connect(self._drawn)
        self.page.failed.connect(self._not_drawn)
        self.copy_button.clicked.connect(self.page.copy_text)
        # (only a drawn page's text: Copy before it emptied the clipboard)
        self.copy_button.setEnabled(False)
        self.page.copy_ready.connect(self.copy_button.setEnabled)
        layout.addWidget(self.page, 1)
        # (the size first, then the page: it is drawn once, at the width shown)
        self.resize(820, 700)
        add_close_corner(self)
        self.page.set_text("html", html)

    @property
    def cut(self) -> bool:
        return self.page.cut

    @property
    def blocked(self) -> list[str]:
        """What the page asked for and did not get."""
        return self.page.asked

    def _drawn(self) -> None:
        self.cut_note.setText(tr("Only the beginning of the page is drawn: show it as text for "
                                 "all of it.") if self.page.cut else "")

    def _not_drawn(self, reason: str) -> None:
        self.cut_note.setText(tr("This page would hold the window too long to draw: show it as "
                                 "text.") if reason == "too_costly" else as_written(reason))

    def _link(self, href: str) -> None:
        self.note.setText(as_written(tr("Not followed: {url}").format(url=QUrl(href).toString()[:300])))

    def done(self, result: int) -> None:  # noqa: D401 - Qt override
        self.page.shutdown()
        super().done(result)


def read_html(path: str, limit: int) -> bytes:
    """At most *limit* + 1 bytes of the regular file *path*: a FIFO, a
    device or a socket is refused before anything is read from it."""
    from core.regular_file import read_regular

    return read_regular(path, limit + 1)


def _read(path: str):
    data = read_html(path, MAX_RENDER_BYTES)
    if len(data) > MAX_RENDER_BYTES:
        return None
    return decode(data)


def open_safe_html(parent, path: str, name: str, *, copy=None, as_text=None, opened=None):
    """Read the local file *path* on a worker - the window goes on
    meanwhile, a busy note offers Cancel (ui.background_task) - remove
    *copy* and show the page, drawn by a child (see the module). *as_text()*
    shows the file as text: offered for a file too large to draw, a cut
    page and one too costly. *opened(window)* is told the window. Returns
    the task (None when it could not start)."""
    from ui import background_task

    shown = sanitize_for_display(name)
    done = []

    def clean_up() -> None:
        if copy is not None and not done:
            done.append(True)
            copy.cleanup()

    def ready(text) -> None:
        clean_up()
        if text is None:
            message = tr("{name} is too large to draw (more than {size} MB).").format(
                name=shown, size=MAX_RENDER_BYTES // (1024 * 1024))
            if as_text is None:
                QMessageBox.information(parent, tr("Cannot Draw"), as_written(message))
                return
            answer = QMessageBox.question(
                parent, tr("Cannot Draw"), as_written(message + " " + tr("Show it as text?")),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes)
            if answer == QMessageBox.StandardButton.Yes:
                as_text()
            return
        dialog = SafeHtmlDialog(text, name, parent=VW.owner_window(parent), as_text=as_text)
        VW.show_independent(dialog)
        if opened is not None:
            opened(dialog)

    def failed(exc: BaseException) -> None:
        clean_up()
        QMessageBox.warning(parent, tr("Cannot Open"), as_written(str(exc)))

    return background_task.start(
        parent, lambda: _read(path), ready, failed=failed, on_cancel=clean_up,
        text=tr("Reading {name}…").format(name=shown), title=tr("Open Rendered (Safe)"))
