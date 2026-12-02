"""Dragging a file of another backend into another program.

A program a file is dropped on (a mail client, an image editor, a file
manager) gets ``file://`` URLs and reads the file itself, at once. A file
on a server, a phone or the RAM workspace has no such path. Before, the
pane offered ``sftp:<path>`` - no host, the wrong scheme for ADB, S3 and
the rest - and a viewer offered nothing.

Qt asks a drag's data on the GUI thread when the target wants it
(:meth:`QMimeData.retrieveData`); fetching it there would freeze the
window for the whole download. So :class:`RemoteDragMime` offers the
local file only once it is there:

* when the target asks for the URLs and a private copy (core.remote_open)
  of every dragged file is already fetched, it gets their ``file://`` URLs;
* otherwise the copies are fetched in the background (ui.remote_fetch:
  progress, Cancel), the target gets nothing for this drop, and the status
  line says to drag again when the copy is there - the next drag of the
  same files hands it over at once.

Folders are not offered (a folder would be fetched whole); a file larger
than :data:`core.remote_open.CONFIRM_BYTES` is not fetched for a drag (no
question can be asked in the middle of one): the status line says to copy
it to a local pane. Inside axross nothing changes: the panes take the
drag's own payload, which never asks for the URLs. A copy for a drag is
read-only and stays until axross exits (the other program reads it when
it likes).
"""

from __future__ import annotations

import logging
import os

from PyQt6.QtCore import QMetaType, QMimeData, QTimer, QUrl

from core import remote_open as RO
from core.i18n import tr
from core.remote_name import sanitize_for_display

log = logging.getLogger(__name__)

URI_LIST = "text/uri-list"
#: (id(backend), path, size, mtime) -> PrivateCopy fetched for a drag.
_COPIES: dict = {}
#: The same keys while their fetch runs.
_FETCHING: set = set()


def _key(backend, entry) -> tuple:
    path, _name, size, mtime = entry
    return id(backend), path, size, mtime


def ready_copy(backend, entry):
    """The copy fetched earlier for *entry*, when it is still there."""
    copy = _COPIES.get(_key(backend, entry))
    if copy is not None and copy.folder and os.path.exists(copy.path):
        return copy
    _COPIES.pop(_key(backend, entry), None)
    return None


class RemoteDragMime(QMimeData):
    """A drag's data whose ``text/uri-list`` is the dragged remote files'
    local copies - once fetched (see the module). *entries*: ``(path,
    name, size, mtime)`` of the dragged files; *say(text)* tells the user
    (the pane's status line); *parent* owns the progress window."""

    def __init__(self, backend, entries, *, say=None, parent=None) -> None:
        super().__init__()
        self.backend, self.entries = backend, list(entries)
        self.say, self.owner = say, parent
        self.asked = 0

    def formats(self):  # noqa: D401 - Qt override
        found = list(super().formats())
        if self.entries and URI_LIST not in found:
            found.append(URI_LIST)
        return found

    def hasFormat(self, mimetype: str) -> bool:  # noqa: N802 - Qt override
        if mimetype == URI_LIST and self.entries:
            return True
        return super().hasFormat(mimetype)

    def retrieveData(self, mimetype: str, preferred):  # noqa: N802 - Qt override
        if mimetype != URI_LIST or not self.entries:
            return super().retrieveData(mimetype, preferred)
        self.asked += 1
        urls = self.local_urls()
        if urls is None:
            return None
        if preferred is not None and preferred.id() == QMetaType.Type.QByteArray.value:
            return "".join(url.toString() + "\r\n" for url in urls).encode()
        return urls

    def local_urls(self) -> list[QUrl] | None:
        """The copies' URLs when all are there; else None, after the
        missing ones were sent for (in the background)."""
        copies = [ready_copy(self.backend, entry) for entry in self.entries]
        if all(copy is not None for copy in copies):
            return [QUrl.fromLocalFile(copy.path) for copy in copies]
        missing = [e for e, c in zip(self.entries, copies) if c is None]
        large = [e for e in missing if e[2] > RO.CONFIRM_BYTES]
        if large:
            self._say(tr("{name} is too large to drag into another program from here; copy "
                         "it to a local pane first.").format(
                name=sanitize_for_display(large[0][1])))
            return None
        # Not from inside Qt's call: the fetch starts once the drop is over.
        QTimer.singleShot(0, lambda: self._fetch(missing))
        self._say(tr("{name} is being fetched for the drop; drag it again when it is "
                     "there.").format(name=sanitize_for_display(missing[0][1])))
        return None

    def _say(self, text: str) -> None:
        if self.say is not None:
            self.say(text)

    def _fetch(self, missing) -> None:
        from ui.remote_fetch import fetch_then

        backend = self.backend
        for entry in missing:
            key = _key(backend, entry)
            if key in _FETCHING:
                continue
            _FETCHING.add(key)
            path, name, size, _mtime = entry

            def done(local: str, copy, key=key, name=name) -> None:
                _FETCHING.discard(key)
                os.chmod(local, 0o400)  # the other program's to read, nothing goes back
                _COPIES[key] = copy
                self._say(tr("{name} is ready: drag it again to drop it.").format(
                    name=sanitize_for_display(name)))

            def failed(exc, key=key, name=name) -> None:
                _FETCHING.discard(key)
                self._say(tr("{name} could not be fetched: {error}").format(
                    name=sanitize_for_display(name), error=exc))

            if fetch_then(self.owner, backend, path, name, size, done,
                          limit=RO.CONFIRM_BYTES, failed=failed) is None:
                _FETCHING.discard(key)


def drag_mime(backend, entries, *, say=None, parent=None) -> QMimeData:
    """The QMimeData of a drag of *entries* (``(path, name, size, mtime)``
    of files) from *backend*: plain with ``file://`` URLs for the local
    disk, :class:`RemoteDragMime` for any other backend."""
    from ui.remote_fetch import is_local

    if is_local(backend):
        mime = QMimeData()
        mime.setUrls([QUrl.fromLocalFile(entry[0]) for entry in entries])
        return mime
    return RemoteDragMime(backend, entries, say=say, parent=parent)
