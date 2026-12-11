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

* :class:`EmptyFolderHint` - an empty folder says so and offers what fits
  there: *New Folder*, *Paste* while something waits to be pasted, a word
  that files can be dragged in - none on a connection that creates nothing
  (:func:`declared_create`); greyed out, with the reason, in a folder that
  looks read-only (:func:`folder_looks_writable`, advice only). *Connect to a server…* only where nothing is
  connected yet: a pane on this computer while no connection is saved (the
  very first start; UX audit L7). A pane of a closed connection is a
  placeholder with Reconnect (ui.disconnected_pane), not an empty folder.
"""

from __future__ import annotations

import html
import logging
import os
import threading
from collections import OrderedDict

from PyQt6.QtCore import QEvent, QObject, Qt
from PyQt6.QtGui import QAction, QKeySequence
from PyQt6.QtWidgets import QApplication, QLabel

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


#: os.access can check the effective uid/gid here (Linux, BSD, macOS): a
#: process whose real ids differ from its effective ones is answered for
#: the ids mkdir uses.
EFFECTIVE_IDS = os.access in os.supports_effective_ids


def declared_create(backend) -> tuple[bool, bool]:
    """``(can_create, can_mkdir)`` as *backend* declares them
    (``BackendCapabilities``): certain and static, so they may refuse an
    operation - a backend that creates nothing only raises. Reads the
    registry (on the listing worker: its first use may import), never the
    connection. In doubt both True."""
    try:
        from core.capability_contracts import caps_for_backend

        caps = caps_for_backend(backend)
        can_create = bool(caps.can_create)
        return can_create, can_create and bool(caps.can_mkdir)
    except Exception:  # noqa: BLE001 - in doubt the operation decides
        log.debug("capabilities of %r not told", backend, exc_info=True)
        return True, True


def folder_looks_writable(backend, path: str) -> bool:
    """Whether this user may make entries in the folder *path* - advice
    only: it is shown (the hint, the menu's tooltip) but never refuses an
    operation, which reports its own error. On this computer's own disk the
    file system is asked (``os.access`` W_OK and X_OK, with the effective
    ids where the platform has them); a connection is never asked - True.
    In doubt True. Never on the GUI thread: the listing worker and
    :func:`probe_in_background` call it."""
    if not _is_local(backend):
        return True
    mode = os.W_OK | os.X_OK
    try:
        if EFFECTIVE_IDS:
            return os.access(path, mode, effective_ids=True)
        return os.access(path, mode)
    except (OSError, ValueError, TypeError, NotImplementedError):
        return True


#: At most this many writability checks run at once, in all panes (one
#: that hangs on a dead mount keeps its thread; past this, none starts).
MAX_PROBES = 4
_PROBES = threading.BoundedSemaphore(MAX_PROBES)


def probe_in_background(backend, path: str, done) -> bool:
    """:func:`folder_looks_writable` on a thread of its own; *done(answer)*
    is called there (the caller bounces it to the GUI thread). False when
    no thread was started (not this computer's disk, :data:`MAX_PROBES`
    running, no thread to be had)."""
    if not _is_local(backend):
        return False
    if not _PROBES.acquire(blocking=False):
        return False

    def run() -> None:
        try:
            answer = folder_looks_writable(backend, path)
        finally:
            _PROBES.release()
        done(answer)

    try:
        threading.Thread(target=run, name="axross-writable-probe", daemon=True).start()
    except RuntimeError:
        _PROBES.release()
        return False
    return True


def _key_text(key: str | None) -> str:
    """*key* ("Ctrl+V") as menus show it on this system."""
    if not key:
        return ""
    return QKeySequence(key).toString(QKeySequence.SequenceFormat.NativeText)


#: The window's Connection Manager (its File menu entry, Ctrl+Shift+N).
CONNECT_ACTION = "axConnectionManagerAction"


def _call(obj, name: str, default):
    """``obj.name()``, or *default* when it has none or is going away."""
    check = getattr(obj, name, None)
    try:
        return check() if callable(check) else default
    except RuntimeError:  # the pane is going away
        return default


class EmptyFolderHint(QObject):
    """A few lines in the middle of an empty file list: "This folder is
    empty.", then what fits there, each a link that runs the pane's own
    command (the right-click menu's handler, enabled state and key):

    * *New Folder* (F7) - :meth:`FilePaneWidget._create_folder`, unless the
      connection declares it has no folders to make (``can_mkdir_here``);
    * *Paste* (Ctrl+V) - :meth:`FilePaneWidget.paste_cut`, only while
      ``can_paste()``: it follows the app's Cut/Copy buffer
      (ui.cut_clipboard) and the system clipboard live;
    * that files can be dragged in from the other pane;
    * *Connect to a server…* (Ctrl+Shift+N, the window's Connection
      Manager action) only in a pane on this computer while no connection
      is saved - read from the profiles the window has loaded, nothing is
      read from disk or the network.

    A folder that looks read-only (``folder_looks_writable``, advice only)
    shows New Folder and Paste greyed out with the reason; their keys still
    try, and the operation says what failed.

    Every text is escaped. The links are rich text for the mouse; from the
    keyboard the keys printed beside them work in the file list (Tab there
    switches panes), as the label's tooltip says."""

    def __init__(self, pane, view, model) -> None:
        super().__init__(pane)
        self._pane = pane
        self._view = view
        self._model = model
        self._action: QAction | None = None
        self._action_window = None
        self.label = QLabel(view.viewport())
        self.label.setObjectName("axEmptyFolderHint")
        self.label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.label.setWordWrap(True)
        self.label.setTextFormat(Qt.TextFormat.RichText)
        self.label.setTextInteractionFlags(Qt.TextInteractionFlag.LinksAccessibleByMouse
                                           | Qt.TextInteractionFlag.LinksAccessibleByKeyboard)
        self.label.linkActivated.connect(self._activate)
        self.label.hide()
        for name in ("modelReset", "rowsInserted", "rowsRemoved", "layoutChanged"):
            getattr(model, name).connect(self.update)
        # This pane's own changes: its folder's writability checked again
        # (on focus, on a watcher report), and focus coming back to it -
        # from the Connection Manager, say, with a connection saved now.
        for name in ("writable_changed", "pane_focused"):
            signal = getattr(pane, name, None)
            if signal is not None:
                signal.connect(self._pane_changed)
        # Paste comes and goes with what waits to be pasted: a Cut or Copy
        # in any pane, and the system clipboard (a newer copy elsewhere
        # ends a pending Copy). Only a shown hint looks.
        from ui.cut_clipboard import cut_clipboard

        cut_clipboard().changed.connect(self._pane_changed)
        app = QApplication.instance()
        if app is not None:
            app.clipboard().dataChanged.connect(self._pane_changed)
        view.viewport().installEventFilter(self)

    # -- what is offered ------------------------------------------------------------

    def offers(self) -> list[str]:
        """The links shown now, in order ("new-folder", "paste", "connect")."""
        return self._state(self._connect_action())["links"]

    def _state(self, action: QAction | None) -> dict:
        """What the hint shows: ``links`` (live), ``greyed`` (shown, not
        live: the folder looks read-only), ``drag`` (the drag line)."""
        pane = self._pane
        writable = bool(_call(pane, "folder_looks_writable", True))
        mkdir = bool(_call(pane, "can_mkdir_here", False))
        paste = bool(_call(pane, "can_paste", False))
        wanted = (["new-folder"] if mkdir else []) + (["paste"] if paste else [])
        return {
            "links": (wanted if writable else []) + (["connect"] if action is not None else []),
            "greyed": [] if writable else wanted,
            "drag": writable and bool(_call(pane, "can_create_here", False)),
        }

    def _connect_action(self) -> QAction | None:
        """The window's Connection Manager action when the link belongs
        here: a pane on this computer, no connection saved yet. None
        otherwise (a connection's pane, saved profiles, no such window)."""
        if not _is_local(getattr(self._pane, "_backend", None)):
            return None
        window = self._pane.window()
        profiles = getattr(window, "_profile_manager", None)
        if profiles is None:
            return None
        try:
            if profiles.list_names():  # what the window loaded: no I/O
                return None
        except Exception:  # noqa: BLE001 - in doubt no link
            return None
        from PyQt6 import sip

        action = self._action
        if action is None or sip.isdeleted(action) or self._action_window is not window:
            # Looked up once per window, not on every update.
            action = self._action = window.findChild(QAction, CONNECT_ACTION)
            self._action_window = window
        if action is None or not action.isEnabled():
            return None
        return action

    def _text(self, state: dict, action: QAction | None) -> str:
        def esc(text: str) -> str:
            return html.escape(text, quote=False)

        def keyed(shown: str, key: str) -> str:
            return f"{shown} ({esc(key)})" if key else shown

        from ui.file_pane import CONTEXT_COMMANDS

        names = {"new-folder": tr("New Folder"), "paste": tr("Paste")}
        lines = [f"<p>{esc(tr('This folder is empty.'))}</p>"]
        items = []
        for command in ("new-folder", "paste"):
            key = _key_text(CONTEXT_COMMANDS[command][1])
            if command in state["links"]:
                items.append(keyed(f"<a href='{command}'>{esc(names[command])}</a>", key))
            elif command in state["greyed"]:
                items.append(keyed(f"<span style='color:gray'>{esc(names[command])}</span>",
                                   key))
        if items:
            lines.append("<p>" + " &nbsp;·&nbsp; ".join(items) + "</p>")
        if state["greyed"]:
            advice = _call(self._pane, "create_advice", "")
            if advice:
                lines.append(f"<p><i>{esc(advice)}</i></p>")
        if state["drag"]:
            lines.append(f"<p>{esc(tr('Or drag files here from the other pane.'))}</p>")
        if action is not None:
            key = action.shortcut().toString(QKeySequence.SequenceFormat.NativeText)
            lines.append("<p>" + keyed(f"<a href='connect'>{esc(tr('Connect to a server…'))}</a>",
                                       key) + "</p>")
        return "".join(lines)

    def _tooltip(self, state: dict, action: QAction | None) -> str:
        """The keys that do the same from the file list (Tab there switches
        panes, so they are the keyboard's way to these links)."""
        from ui.file_pane import CONTEXT_COMMANDS

        keys = []
        if "new-folder" in state["links"] + state["greyed"]:
            keys.append(tr("{key}: New Folder").format(
                key=_key_text(CONTEXT_COMMANDS["new-folder"][1])))
        if "paste" in state["links"] + state["greyed"]:
            keys.append(tr("{key}: Paste").format(key=_key_text(CONTEXT_COMMANDS["paste"][1])))
        if action is not None:
            keys.append(tr("{key}: Connection Manager").format(
                key=action.shortcut().toString(QKeySequence.SequenceFormat.NativeText)))
        if not keys:
            return ""
        return tr("From the file list: {keys}").format(keys=", ".join(keys))

    def _activate(self, link: str = "") -> None:
        """A link clicked (or Enter on it): the pane's own command."""
        if link == "new-folder":
            self._pane._create_folder()  # noqa: SLF001 - the menu's handler, its own checks
        elif link == "paste":
            self._pane.paste_cut()  # checks can_paste() itself
        elif link == "connect":
            action = self._connect_action()
            if action is not None:
                action.trigger()

    # -- shown or not -----------------------------------------------------------------

    def update(self, *_args) -> None:
        try:
            empty = self._model.entry_count() == 0 and not self._pane.is_loading
        except (AttributeError, RuntimeError):
            empty = False
        if empty:
            action = self._connect_action()
            state = self._state(action)
            text = self._text(state, action)
            if text != self.label.text():  # (a link with the focus keeps it)
                self.label.setText(text)
                tip = self._tooltip(state, action)
                self.label.setToolTip(tip)
                self.label.setAccessibleDescription(tip)
            self._place()
        self.label.setVisible(empty)

    def _pane_changed(self, *_args) -> None:
        """Something this hint shows may have changed: looked at again
        while it is shown (an empty folder's next listing shows it anyway;
        a shown hint in a workspace not in view counts as shown)."""
        if not self.label.isHidden():
            self.update()

    def _place(self) -> None:
        port = self._view.viewport()
        width = min(port.width() - 20, 360)
        height = self.label.heightForWidth(width) if width > 0 else 0
        self.label.setGeometry((port.width() - width) // 2,
                               max(0, (port.height() - height) // 2), width, height)

    def keep_in_place(self) -> None:
        """The list scrolled: Qt moved the label along with the rows; it
        goes back to the middle of what is in view."""
        if self.label.isVisible():
            self._place()

    def eventFilter(self, obj, event) -> bool:  # noqa: N802 - Qt
        if event.type() == QEvent.Type.Resize and self.label.isVisible():
            self._place()
        return False


__all__ = ["HEADERS", "EmptyFolderHint", "HeaderCache", "declared_create",
           "folder_looks_writable", "may_be_sqlite", "open_label", "opener_of",
           "probe_in_background", "remember_header"]
