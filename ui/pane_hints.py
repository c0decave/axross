"""What the file pane's right-click menu and its empty list tell you.

* :func:`open_label` - the bold *Open* entry says what opens the file:
  "Open in SQLite Browser", "Open in Image Viewer", ... (it said only
  "Open"; UX audit of 2026-11-26, M7). The choice is core.open_dispatch's,
  the one a double-click makes.
* :func:`may_be_sqlite` - *Open as SQLite Database* only for a file that is
  plausibly one: its name ends like a database's, or its first 16 bytes
  are the SQLite header (it was offered for every file, .txt and .tar.gz
  included).

Both may need a file's first bytes. They are read lazily and never hold
the window: from :class:`HeaderCache` when a double-click (or an earlier
look) read them; for a file on this computer's own disk by a worker the
menu waits 50 ms for, once per file (a read still running answers "not
known" at once; at most four run at a time); never for a phone (MTP), a
FUSE or network mount or another backend - the name decides until the
bytes are known.

* :class:`EmptyFolderHint` - an empty folder says so, with a link to
  connect to a server (UX audit L7: no call to action to connect).
"""

from __future__ import annotations

import logging
import threading
from collections import OrderedDict

from PyQt6.QtCore import QEvent, QObject, Qt
from PyQt6.QtWidgets import QLabel

from core import open_dispatch as OD
from core.i18n import tr

log = logging.getLogger(__name__)

#: How many bytes are read: the SQLite header is 16, the other checks of
#: core.open_dispatch (pictures, binary) look at up to 512.
HEADER_BYTES = 512
#: How long the right-click menu waits for a local file's first bytes.
LOCAL_WAIT_S = 0.05
#: Files whose first bytes are remembered.
CACHE_SIZE = 512


def _key(backend, path: str, item) -> tuple:
    modified = getattr(item, "modified", None)
    stamp = modified.timestamp() if hasattr(modified, "timestamp") else 0
    return (id(backend), path, getattr(item, "size", 0), stamp)


#: At most this many reads of first bytes run at once (a read that hangs
#: on a dead mount keeps its thread; past this, the name decides).
MAX_PEEKS = 4
#: Stored for a file whose first bytes are not read (it lies on a phone's,
#: a FUSE or a network mount): the name decides, and no read is tried again.
SKIP = b"\x00axross-skip"


def _mount_reason(path: str) -> str:
    """Why *path* lies on a mount whose reads may be slow or fetch the whole
    file ("" for a local disk). On the peek's worker: it reads mountinfo."""
    try:
        from core.sqlite_remote import mount_reason

        return mount_reason(path)
    except Exception:  # noqa: BLE001 - in doubt the name decides
        log.debug("mount of %s not told", path, exc_info=True)
        return "unknown"


class HeaderCache:
    """The first bytes of recently looked-at files, by backend, path, size
    and modification time (a changed file is read again).

    The GUI thread never waits for more than *wait* seconds per call, and
    only once per file: a read still running from an earlier look (a hung
    mount) makes the next look answer None at once. One read per file, at
    most :data:`MAX_PEEKS` at a time (UX release review, M1)."""

    def __init__(self, size: int = CACHE_SIZE) -> None:
        self._size = size
        self._data: OrderedDict[tuple, bytes] = OrderedDict()
        self._pending: dict[tuple, threading.Event] = {}
        self._lock = threading.Lock()

    def get(self, backend, path: str, item) -> bytes | None:
        """The first bytes, or None when they are not known (not read yet,
        or :data:`SKIP`: they are not read at all)."""
        with self._lock:
            key = _key(backend, path, item)
            header = self._data.get(key)
            if header is not None:
                self._data.move_to_end(key)
            return None if header is None or header == SKIP else header

    def known(self, backend, path: str, item) -> bool:
        """Whether a look at *item* has ended (read, or skipped)."""
        with self._lock:
            return _key(backend, path, item) in self._data

    def pending(self) -> int:
        with self._lock:
            return len(self._pending)

    def put(self, backend, path: str, item, header: bytes) -> None:
        with self._lock:
            key = _key(backend, path, item)
            self._data[key] = SKIP if header == SKIP else bytes(header or b"")[:HEADER_BYTES]
            self._data.move_to_end(key)
            while len(self._data) > self._size:
                self._data.popitem(last=False)

    def read_local(self, backend, path: str, item, wait: float = LOCAL_WAIT_S) -> bytes | None:
        """The first bytes of a file on this computer's own disk: from the
        cache, else read by a worker that the caller waits *wait* seconds
        for. None when not there in time - also at once when a read of this
        file is still running, or :data:`MAX_PEEKS` reads are: the name
        decides then. A file on a phone's, a FUSE or a network mount is
        never read (the worker asks mountinfo first)."""
        if self.known(backend, path, item):
            return self.get(backend, path, item)
        key = _key(backend, path, item)
        with self._lock:
            if key in self._pending or len(self._pending) >= MAX_PEEKS:
                return None
            event = threading.Event()
            self._pending[key] = event

        def run() -> None:
            header = b""
            try:
                if _mount_reason(path):
                    header = SKIP
                else:
                    with backend.open_read(path) as handle:
                        header = handle.read(HEADER_BYTES) or b""
            except (OSError, ValueError):
                header = b""
            except Exception:  # noqa: BLE001 - a look at a file never raises
                log.debug("header of %s not read", path, exc_info=True)
            finally:
                self.put(backend, path, item, header)
                with self._lock:
                    self._pending.pop(key, None)
                event.set()

        try:
            threading.Thread(target=run, name="axross-header-peek", daemon=True).start()
        except RuntimeError:  # no thread to be had: the name decides
            with self._lock:
                self._pending.pop(key, None)
            return None
        event.wait(max(0.0, wait))
        return self.get(backend, path, item)


#: One cache for every pane.
HEADERS = HeaderCache()


def _is_local(backend) -> bool:
    """This computer's own file system - LocalFS itself, not a subclass: an
    MTP phone (MtpSession) is a LocalFS over a FUSE mount that may fetch the
    whole file on open (as file_pane._content_says_disk_image decides)."""
    from core.local_fs import LocalFS

    return type(backend) is LocalFS


def known_header(pane, item, path: str) -> bytes | None:
    """*item*'s first bytes when they can be had without waiting on a
    remote backend; None when the name has to decide."""
    backend = getattr(pane, "_backend", None)
    if backend is None:
        return None
    if _is_local(backend):
        return HEADERS.read_local(backend, path, item)
    return HEADERS.get(backend, path, item)


def opener_of(pane, item, path: str) -> str | None:
    """The opener core.open_dispatch chooses for *item* (as a double-click
    does), or None when its first bytes would decide and are not known."""
    abilities = pane._abilities(item.name)
    if not OD.needs_header(item.name, abilities):
        return OD.choose(item.name, abilities, size=item.size)
    header = known_header(pane, item, path)
    if header is None:
        return None
    return OD.choose(item.name, abilities, header, size=item.size)


#: The Open entry's label per opener (with its "&O" as before).
OPEN_LABELS = {
    OD.MARKDOWN: "&Open in Markdown Viewer",
    OD.IMAGE: "&Open in Image Viewer",
    OD.PDF: "&Open in Media Viewer",
    OD.VIDEO: "&Open in Media Viewer",
    OD.AUDIO: "&Open in Media Player",
    OD.FONT: "&Open in Font Preview",
    OD.SYSTEM: "&Open with the System Application",
    OD.ARCHIVE: "&Open in Archive Preview",
    OD.SQLITE: "&Open in SQLite Browser",
    OD.TEXT: "&Open in Text Editor",
    OD.TOO_LARGE: "&Open in Text Editor",
    OD.HEX: "&Open in Hex Editor",
}


def open_label(pane, item, path: str | None) -> str:
    """The Open entry's text for *item*: a folder "Open", a file "Open in
    …" what opens it - "Open" alone while that is not known yet."""
    if item.is_dir or path is None:
        return tr("&Open")
    try:
        opener = opener_of(pane, item, path)
    except Exception:  # noqa: BLE001 - a label never breaks the menu
        log.debug("open label of %s", path, exc_info=True)
        opener = None
    return tr(OPEN_LABELS.get(opener, "&Open"))


def may_be_sqlite(pane, item, path: str) -> bool:
    """Whether to offer *Open as SQLite Database* for *item*: its name ends
    like a database's, or its first bytes (when known without waiting on a
    remote backend) are the SQLite header."""
    from core import sqlite_browser as SB

    if SB.has_sqlite_name(item.name):
        return True
    header = known_header(pane, item, path)
    return header is not None and SB.is_sqlite_header(header)


def remember_header(pane, item, path: str, header) -> None:
    """A double-click read *item*'s first bytes: kept for the menu."""
    backend = getattr(pane, "_backend", None)
    if backend is not None and isinstance(header, (bytes, bytearray)):
        HEADERS.put(backend, path, item, bytes(header))


class EmptyFolderHint(QObject):
    """A line in the middle of an empty file list: "This folder is empty."
    and a link to connect to a server (the window's Connection Manager)."""

    def __init__(self, pane, view, model) -> None:
        super().__init__(pane)
        self._pane = pane
        self._view = view
        self._model = model
        self.label = QLabel(view.viewport())
        self.label.setObjectName("axEmptyFolderHint")
        self.label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.label.setWordWrap(True)
        self.label.setTextFormat(Qt.TextFormat.RichText)
        self.label.setTextInteractionFlags(Qt.TextInteractionFlag.LinksAccessibleByMouse
                                           | Qt.TextInteractionFlag.LinksAccessibleByKeyboard)
        self.label.setText(
            "<p>{}</p><p><a href='connect'>{}</a></p>".format(
                tr("This folder is empty."), tr("Connect to a server…")))
        self.label.setToolTip(tr("The Connection Manager (Ctrl+Shift+N): a server, a phone, "
                                 "a cloud drive in a pane"))
        self.label.linkActivated.connect(self._connect)
        self.label.hide()
        for name in ("modelReset", "rowsInserted", "rowsRemoved", "layoutChanged"):
            getattr(model, name).connect(self.update)
        view.viewport().installEventFilter(self)

    def _connect(self, _link: str = "") -> None:
        window = self._pane.window()
        opener = getattr(window, "_on_connect", None)
        if callable(opener):
            opener()

    def update(self, *_args) -> None:
        try:
            empty = self._model.entry_count() == 0 and not self._pane.is_loading
        except (AttributeError, RuntimeError):
            empty = False
        if empty:
            self._place()
        self.label.setVisible(empty)

    def _place(self) -> None:
        port = self._view.viewport()
        width = min(port.width() - 20, 360)
        height = self.label.heightForWidth(width) if width > 0 else 0
        self.label.setGeometry((port.width() - width) // 2,
                               max(0, (port.height() - height) // 2), width, height)

    def eventFilter(self, obj, event) -> bool:  # noqa: N802 - Qt
        if event.type() == QEvent.Type.Resize and self.label.isVisible():
            self._place()
        return False


__all__ = ["HEADERS", "EmptyFolderHint", "HeaderCache", "may_be_sqlite", "open_label",
           "opener_of", "remember_header"]
