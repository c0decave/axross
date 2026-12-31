"""Hand files to axross-notepad from a window: the one path the file pane
and the editor take (core.notepad finds and starts the program)."""

from __future__ import annotations

import logging
import os
import tempfile
import threading

from PyQt6.QtWidgets import QMessageBox

from core import notepad as NP
from core.i18n import format_count, tr
from core.read_spool import SPOOL_PREFIX
from core.security_mode import current_policy
from ui import background_task
from ui.plain_text import as_written

log = logging.getLogger(__name__)

#: More files than this at once are asked about (each becomes a tab).
ASK_ABOVE_FILES = 50


class TemporaryCopy(OSError):
    """A file found to be a temporary copy once its path was resolved."""


def temporary_text() -> str:
    return tr("This is a temporary copy: what notepad saved there would be lost.")


def allowed() -> bool:
    """Whether the security mode lets a file go to another program."""
    return bool(current_policy().allow_external_viewer)


def is_temporary_copy(path: str, *, resolve: bool = True) -> bool:
    """Whether *path* lies in a temporary folder axross made (an archive
    member's extract, a private copy) or is a spooled copy: a save there
    reaches nothing. *resolve*: follow links, which asks the file system -
    False on the GUI thread (a mount that does not answer held the window)."""
    normal = os.path.realpath if resolve else os.path.abspath
    real = normal(path)
    if any(part.startswith(SPOOL_PREFIX) for part in real.split(os.sep)):
        return True
    for base in (tempfile.gettempdir(), os.environ.get("XDG_RUNTIME_DIR", "")):
        if not base:
            continue
        folder = normal(base) + os.sep
        if real.startswith(folder) and real[len(folder):].lstrip(".").startswith("axross"):
            return True
    return False


def confirm_many(parent, count: int) -> bool:
    """Whether *count* files may go to notepad at once."""
    if count <= ASK_ABOVE_FILES:
        return True
    reply = QMessageBox.question(parent, tr("Start Notepad"), as_written(tr(
        "{count} files are selected: each becomes a tab in notepad. Open them all?").format(
            count=format_count(count))),
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No)
    return reply == QMessageBox.StandardButton.Yes


def start(parent, paths: list[str], *, position: tuple[int, int] | None = None,
          refuse_temporary: bool = False) -> None:
    """Find and start notepad with *paths* on a worker: the PATH and the
    program may sit on a mount that does not answer. Says what went wrong.
    *position*: see core.notepad.command. *refuse_temporary*: the worker
    resolves the paths and refuses a temporary copy. Cancel before the
    program was found starts nothing."""
    cancelled = threading.Event()

    def work():
        if refuse_temporary and any(is_temporary_copy(p) for p in paths):
            raise TemporaryCopy(temporary_text())
        return NP.launch(paths, position=position, cancelled=cancelled.is_set)

    def started(argv) -> None:
        if argv:
            log.info("Started %s with %d path(s)", argv[0], len(paths))

    def failed(exc: BaseException) -> None:
        if isinstance(exc, NP.NotepadMissing):
            explain_missing(parent, exc.configured, batch=exc.batch)
            return
        if isinstance(exc, TemporaryCopy):
            QMessageBox.information(parent, tr("Start Notepad"), as_written(str(exc)))
            return
        log.warning("axross-notepad could not be started: %s", exc)
        QMessageBox.warning(parent, tr("Start Notepad"), as_written(
            tr("axross-notepad could not be started: {reason}").format(reason=exc)))

    background_task.start(parent, work, started, failed=failed, on_cancel=cancelled.set,
                          text=tr("Starting axross-notepad…"))


def batch_text(configured: str) -> str:
    return tr("{path} cannot be used: set the path of axross-notepad.exe itself. Only a "
              "program ending in .exe is started: Windows runs a batch file or script through "
              "the command interpreter, which could execute part of a file name as a "
              "command.").format(path=configured)


def explain_missing(parent, configured: str, *, batch: bool = False) -> None:
    if batch:
        QMessageBox.warning(parent, tr("Start Notepad"), as_written(batch_text(configured)))
        return
    if configured:
        text = tr("The program set for axross-notepad in Settings ▸ Files is not a "
                  "runnable file: {path}").format(path=configured)
    else:
        text = tr("axross-notepad is not installed.")
    text += "\n\n" + tr(
        "axross-notepad is a separate editor and is not part of axross. There is no "
        "release to download yet; its project page says how to get it:\n{url}\n\nIf it "
        "is installed in another place, set its path in Settings ▸ Files.").format(
            url=NP.PROJECT_URL)
    QMessageBox.information(parent, tr("Start Notepad"), as_written(text))


__all__ = ["ASK_ABOVE_FILES", "TemporaryCopy", "allowed", "batch_text", "confirm_many",
           "explain_missing", "is_temporary_copy", "start", "temporary_text"]
