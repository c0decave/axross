"""A private local copy of a file on another backend, for a viewer that
needs a file of its own.

Most viewers read through the backend (the editors, the Markdown viewer,
the media viewer, the SQLite browser's working copy). The image viewer's
decoder, the archive view and the desktop's application need a path on
the local disk; for a file on a server, a phone or the RAM workspace
:func:`fetch` copies it first - always on a worker thread, called by
ui.remote_fetch, which shows the progress and lets the user cancel.

The copy is private and named safely:

* a new folder per copy (0700) in axross's spool area
  (core.read_spool.named_spool_dir: ``$XDG_CACHE_HOME/axross/spool`` unless
  the user chose the temp folder), named ``.axross-spool-open-...`` so a
  crash's leftovers are swept on a later run;
* the file inside created exclusively, without following a link, 0600
  (core.local_fs.create_private_file);
* its name the remote name reduced to letters, digits, ``. _ -`` and
  spaces (core.file_analysis's temp names): a remote name is hostile
  input - no path separator, no control or bidi character, no leading dot
  reaches the local disk - with the extension kept, which the decoders and
  the archive reader go by.

At most *limit* bytes are read (one more tells a file that grew past it);
Cancel stops between chunks. Whatever is not handed out is removed: on an
error, a cancel, a file too large. A copy handed out is removed by its
owner (:meth:`PrivateCopy.cleanup`) - and every copy still there when
axross exits, at exit.
"""

from __future__ import annotations

import atexit
import logging
import os
import shutil
import tempfile
import threading

log = logging.getLogger(__name__)

#: The tag of the copies' folders: ``.axross-spool-open-...``.
TAG = "open"
#: Bytes read per call.
CHUNK = 1024 * 1024
#: A remote file larger than this is fetched only after a question.
CONFIRM_BYTES = 64 * 1024 * 1024
#: The largest copy for a viewer without a cap of its own (the archive
#: view, the desktop's application): a local archive is read whatever its
#: size, a remote one up to this - after the question, with the free space
#: checked first.
FETCH_LIMIT = 4 * 1024 * 1024 * 1024


def is_local_backend(backend) -> bool:
    """Whether *backend*'s paths are paths of the local disk - opened where
    they are, never copied. Decided by the capabilities the registry gives
    its class (``BackendCapabilities.is_local``: the MTP mount yes, the RAM
    workspace, NFS-over-RPC and every server no), found through the class
    and its bases (a subclass has its base's capabilities); a class the
    registry does not know is local only when it is a LocalFS."""
    try:
        from core import backend_registry

        registered = {(info.module, info.class_name): info.capabilities
                      for info in backend_registry.all_backends()}
        for cls in type(backend).__mro__:
            caps = registered.get((cls.__module__, cls.__name__))
            if caps is not None:
                return bool(getattr(caps, "is_local", False))
    except Exception as exc:  # noqa: BLE001 - the registry should not fail; remote is the safe answer
        log.debug("capability lookup failed: %s", exc)
    try:
        from core.local_fs import LocalFS

        return isinstance(backend, LocalFS)
    except Exception:  # noqa: BLE001
        return False


class CopyStopped(Exception):
    """The user cancelled the copy; nothing is left behind."""


class CopyTooLarge(OSError):
    """The file is larger than the copy may be."""

    def __init__(self, size: int, limit: int) -> None:
        super().__init__(f"{size} bytes, more than the {limit} a copy may have")
        self.size, self.limit = size, limit


_LIVE: set[str] = set()
_LIVE_LOCK = threading.Lock()


class PrivateCopy:
    """A fetched copy: ``path`` (the file), ``folder`` (its private folder)."""

    def __init__(self, folder: str, path: str, size: int) -> None:
        self.folder, self.path, self.size = folder, path, size

    def cleanup(self) -> None:
        """Remove the copy and its folder; a second call does nothing."""
        folder, self.folder = self.folder, ""
        if folder:
            with _LIVE_LOCK:
                _LIVE.discard(folder)
            shutil.rmtree(folder, ignore_errors=True)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"PrivateCopy({self.path!r})"


def safe_name(name: str) -> str:
    """*name* (a remote file's, hostile) as the copy's file name: the
    extension kept, nothing but ``[A-Za-z0-9._ -]``, no leading dot."""
    from core.file_analysis import _temp_name

    shown = _temp_name(name or "")
    return shown.lstrip(".") or "file"


def new_folder() -> str:
    """A new private folder (0700) for one copy."""
    from core import read_spool

    directory = read_spool.named_spool_dir()
    folder = tempfile.mkdtemp(prefix=read_spool.spool_name_prefix(TAG), dir=directory)
    os.chmod(folder, 0o700)
    with _LIVE_LOCK:
        _LIVE.add(folder)
    return folder


def fetch(backend, path: str, name: str, *, limit: int, size: int | None = None,
          cancelled=None, progress=None) -> PrivateCopy:
    """Copy *path* of *backend* into a new private folder (see the module).
    *size* is what the listing said (None: unknown), checked against
    *limit* before a byte is read; ``progress(done, total)`` after each
    chunk (*total* 0 when unknown); ``cancelled()`` true stops the copy
    (:class:`CopyStopped`). :class:`CopyTooLarge` past *limit*; the
    backend's OSError as it is. Runs on a worker thread."""
    from core import read_spool
    from core.local_fs import create_private_file

    if size is not None and size > limit:
        raise CopyTooLarge(size, limit)
    if cancelled is not None and cancelled():
        raise CopyStopped()
    read_spool.ensure_spool_room(read_spool.named_spool_dir(), size)
    folder = new_folder()
    target = os.path.join(folder, safe_name(name))
    done = 0
    try:
        with backend.open_read(path) as source, create_private_file(target, 0o600) as out:
            while True:
                if cancelled is not None and cancelled():
                    raise CopyStopped()
                data = source.read(min(CHUNK, limit + 1 - done))
                if not data:
                    break
                done += len(data)
                if done > limit:
                    raise CopyTooLarge(done, limit)
                out.write(data)
                if progress is not None:
                    progress(done, size or 0)
        if cancelled is not None and cancelled():
            raise CopyStopped()
    except BaseException:
        PrivateCopy(folder, target, done).cleanup()
        raise
    log.debug("fetched %d bytes of %s into a private copy", done, name)
    return PrivateCopy(folder, target, done)


def live_folders() -> list[str]:
    """The copies' folders not yet removed (diagnostics and tests)."""
    with _LIVE_LOCK:
        return sorted(_LIVE)


@atexit.register
def _cleanup_at_exit() -> None:
    with _LIVE_LOCK:
        folders = list(_LIVE)
        _LIVE.clear()
    for folder in folders:
        shutil.rmtree(folder, ignore_errors=True)
