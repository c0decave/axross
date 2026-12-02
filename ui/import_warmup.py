"""The modules the first right-click and the first double-click need,
imported on a worker shortly after the start.

A menu is built on the GUI thread, and the first one imported what it
asked: whether a name is an archive (core.archive), a database
(core.sqlite_browser, sqlite3), what Pack offers (core.packer), whether a
preview may be fetched (core.previews and its image decoder) - half a
second to a second the first right-click after the start held the window.
The menus themselves import nothing heavy any more (7z, zstd and RAR are
looked up, not imported; the media viewer only for a PDF or a video);
these modules are made ready meanwhile, so the first menu finds them.
"""

from __future__ import annotations

import importlib
import logging
import threading

log = logging.getLogger(__name__)

#: What is imported, in this order (core modules only: a ui module may make
#: Qt objects when it is imported, which a worker thread must not).
MODULES = (
    "core.open_dispatch",
    "core.file_type",
    "core.archive",
    "core.packer",
    "core.sqlite_browser",
    "core.previews",
    "core.media_collect",
    "core.media_load",
    "core.extensions",
    "core.fuse_mount",
    "core.terminal_here",
    "core.startup_guard",
)
#: The window's own modules the first menu imports: on the GUI thread, one
#: per event-loop pass (a few milliseconds each), after the worker's.
GUI_MODULES = (
    "ui.mnemonics",
    "ui.workspaces",
    "ui.android_menu",
    "ui.apk_install",
    "ui.extension_host",
)
#: The pause between two of them (ms).
GUI_STEP_MS = 30
#: How long after the window is up the imports start (ms): its first paint
#: and the restored layout come first.
DELAY_MS = 500

_started: list[threading.Thread] = []
#: Set when the application ends (:func:`finish`): the worker stops between steps.
_stopping = threading.Event()


def warm_up(modules=MODULES) -> threading.Thread | None:
    """Import *modules* on a daemon thread (once per process; a module that
    does not import is left for its first use to say why). Returns the
    thread, or None when it was started before or could not start."""
    if _started:
        return None

    def run() -> None:
        for name in modules:
            if _stopping.is_set():
                return
            try:
                importlib.import_module(name)
            except Exception:  # noqa: BLE001 - its first real use says why
                log.debug("warm-up: %s did not import", name, exc_info=True)
        if modules is MODULES and not _stopping.is_set():
            look_up_programs()
        if modules is MODULES and not _stopping.is_set():
            prebuild_guides()

    thread = threading.Thread(target=run, name="import-warmup", daemon=True)
    try:
        thread.start()
    except RuntimeError:  # can't start new thread: the first menu imports them
        return None
    _started.append(thread)
    return thread


def look_up_programs() -> None:
    """The desktop's opener (xdg-open) looked up here, on the worker, and
    kept (core.desktop_open.find_xdg_open): a double-click on a file axross
    has no viewer of asked shutil.which on the GUI thread, which stats every
    PATH folder - one on a dead mount held the window (final release review
    1, P2-M3)."""
    import sys

    if sys.platform.startswith("win") or sys.platform == "darwin":
        return  # (no xdg-open there)
    try:
        from core import desktop_open

        desktop_open.find_xdg_open()
    except Exception:  # noqa: BLE001 - the pane looks it up on its probe worker then
        log.debug("warm-up: xdg-open not looked up", exc_info=True)


def prebuild_guides() -> None:
    """The Handbook and the scripting API reference parsed into documents
    here, on the worker (ui.guide_view.prebuild): their Markdown took 0.3 to
    0.8 s of the GUI thread at every open (release review N-L9)."""
    try:
        from core import handbook, scripting
        from ui import guide_view

        guide_view.prebuild(handbook.load().text)
        if not _stopping.is_set():
            guide_view.prebuild(scripting.docs())
    except Exception:  # noqa: BLE001 - the window parses them itself then
        log.debug("warm-up: guides not prebuilt", exc_info=True)


def finish(timeout: float = 20.0) -> bool:
    """At the end of the application, after the event loop and before Qt is
    taken down: the worker stops between its steps and is waited for, and
    so are the guide documents being parsed (ui.guide_view.finish), up to
    *timeout* seconds in all. The worker parses the Handbook into a
    QTextDocument; still at it when the main thread deleted the Qt objects
    and the application, it crashed the process at its exit (SIGSEGV after
    "Cleanup complete", under load: release review 0.15.186 N7). True when
    nothing is left running."""
    import time

    _stopping.set()
    deadline = time.monotonic() + timeout
    for thread in list(_started):
        thread.join(max(0.0, deadline - time.monotonic()))
    import sys

    guides = sys.modules.get("ui.guide_view")
    left = max(0.0, deadline - time.monotonic())
    done = guides.finish(left) if guides is not None else True
    return done and not any(t.is_alive() for t in _started)


def warm_up_gui(modules=GUI_MODULES, step_ms: int = GUI_STEP_MS, done=None) -> None:
    """Import *modules* on the GUI thread, one per event-loop pass;
    *done()* after the last."""
    from PyQt6.QtCore import QTimer

    left = list(modules)

    def step() -> None:
        if not left:
            if done is not None:
                done()
            return
        name = left.pop(0)
        try:
            importlib.import_module(name)
        except Exception:  # noqa: BLE001 - its first real use says why
            log.debug("warm-up: %s did not import", name, exc_info=True)
        QTimer.singleShot(step_ms, step)

    QTimer.singleShot(step_ms, step)


def schedule(delay_ms: int = DELAY_MS) -> None:
    """:func:`warm_up` and :func:`warm_up_gui` once the event loop has run
    *delay_ms*."""
    from PyQt6.QtCore import QTimer

    def start() -> None:
        warm_up()
        warm_up_gui()

    QTimer.singleShot(delay_ms, start)


__all__ = ["DELAY_MS", "GUI_MODULES", "MODULES", "finish", "look_up_programs", "schedule",
           "warm_up", "warm_up_gui"]
