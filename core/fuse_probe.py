"""Whether FUSE mounts are possible - asked off the GUI thread.

Importing core.fuse_mount imports fusepy, whose ``find_library`` runs
``ldconfig`` in a subprocess and waits for it: on the GUI thread that was
the first right-click on a file pane (the menu asks whether to offer
*Mount as FUSE*), held for as long as ldconfig took. The import runs once
on a thread of its own - started with the window (main.py) or by the
first menu that asks - and the menu offers the entries once it is done.
"""

from __future__ import annotations

import logging
import threading

log = logging.getLogger(__name__)

_lock = threading.Lock()
_ready = threading.Event()
_thread: threading.Thread | None = None
_module = None


def _load() -> None:
    global _module
    try:
        from core import fuse_mount

        _module = fuse_mount
    except Exception as exc:  # noqa: BLE001 - no FUSE then
        log.debug("FUSE support not loaded: %s", exc)
    finally:
        _ready.set()


def start() -> None:
    """Load core.fuse_mount on a thread (once)."""
    global _thread
    with _lock:
        if _thread is not None:
            return
        _thread = threading.Thread(target=_load, name="fuse-probe", daemon=True)
        _thread.start()


def loaded():
    """core.fuse_mount once loaded, else None - and its loading started.
    Never waits."""
    if _ready.is_set():
        return _module
    start()
    return None


def wait(timeout: float = 10.0):
    """Wait (here: a worker or a test) for the load; the module or None."""
    start()
    _ready.wait(timeout)
    return _module if _ready.is_set() else None
