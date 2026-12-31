"""Run a long walk / hashing job off the UI thread, with progress and cancel.

Dialogs that used to block on a synchronous walk (Duplicate Finder,
metadata index) use :class:`ScanJob` for the thread and
:class:`BusyStrip` for the one status line at the bottom: an
indeterminate bar, "Working… N indexed, M scanned — <path>" and a
Cancel button. Esc / Close / the window's X call :meth:`ScanJob.abandon`,
so a running scan never outlives its dialog.

The worker thread only writes to a plain dict; every widget is touched
from the UI thread by a polling timer.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any

from PyQt6.QtCore import QObject, Qt, QTimer, pyqtSignal
from PyQt6.QtWidgets import QHBoxLayout, QLabel, QProgressBar, QPushButton, QWidget

from core.thread_relay import GuiCall
from core.i18n import tr

Work = Callable[[Callable[[], bool], Callable[[int, int, str], None]], Any]


def shorten(text: str, limit: int = 70) -> str:
    return text if len(text) <= limit else "…" + text[-(limit - 1) :]


class ScanJob(QObject):
    """One background job at a time.

    *work* receives ``(cancel, progress)``: ``cancel()`` is true once a stop
    was requested, ``progress(scanned, indexed, path)`` reports headway.
    ``finished(kind, value, cancelled)`` fires in the UI thread with kind
    ``"done"`` (value = the work's return value) or ``"error"`` (value =
    the exception); not at all after :meth:`abandon`.
    """

    started = pyqtSignal()
    progress = pyqtSignal(str)
    finished = pyqtSignal(str, object, bool)

    def __init__(
        self,
        parent: QObject | None = None,
        interval_ms: int = 150,
        formatter: Callable[[dict], str] | None = None,
    ) -> None:
        """*formatter* turns the progress state (``scanned``, ``indexed``,
        ``path``) into the status text; the default speaks of files."""
        super().__init__(parent)
        self._formatter = formatter
        self._cancel = threading.Event()
        self._state: dict = {}
        self._thread: threading.Thread | None = None
        self._timer = QTimer(self)
        self._timer.setInterval(interval_ms)
        self._timer.timeout.connect(self._poll)
        # Called by the worker thread when it ends, so a short job is reported
        # at once instead of at the next poll tick. Not a signal of this
        # object: the job may be being deleted (its window closed) while the
        # worker ends, and emitting on it then crashes (core/thread_relay.py).
        self._wake = GuiCall(self._poll)
        self._abandoned = False

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() or self._timer.isActive()

    @property
    def cancelling(self) -> bool:
        return self._cancel.is_set()

    def start(self, work: Work, *, replace: bool = False) -> bool:
        """Start *work*; ``False`` when a job is already running.

        With ``replace=True`` a running job is superseded instead: it is told
        to stop, its result is dropped and *work* starts in its place."""
        if replace:
            self.abandon()
        elif self.running and not self._cancel.is_set():
            return False
        self._abandoned = False
        cancel = threading.Event()
        state: dict = {"scanned": 0, "indexed": 0, "path": "", "result": None}
        self._cancel, self._state = cancel, state

        def report(scanned: int, indexed: int, current: str) -> None:
            state["scanned"], state["indexed"], state["path"] = scanned, indexed, current

        def run() -> None:
            try:
                state["result"] = ("done", work(cancel.is_set, report))
            except Exception as exc:  # noqa: BLE001 — handed to the UI thread
                state["result"] = ("error", exc)
            if self._state is state:  # not superseded meanwhile
                self._wake()

        self._thread = threading.Thread(target=run, name="scan-job", daemon=True)
        self.started.emit()
        self._thread.start()
        self._timer.start()
        return True

    def cancel(self) -> None:
        """Stop the job; ``finished`` still fires (cancelled=True)."""
        if self._thread is not None and self._thread.is_alive():
            self._cancel.set()

    def abandon(self) -> None:
        """Stop the job and drop its result (the owner is going away)."""
        self._abandoned = True
        self._cancel.set()
        self._timer.stop()

    def _poll(self) -> None:
        state = self._state
        if not state or self._abandoned:
            return
        result = state.get("result")
        if result is None:
            if self._cancel.is_set():
                self.progress.emit(tr("Cancelling…"))
            else:
                self.progress.emit(
                    self._formatter(state)
                    if self._formatter is not None
                    else tr("Working… {indexed} indexed, {scanned} scanned – {path}").format(
                        indexed=state["indexed"], scanned=state["scanned"],
                        path=shorten(state["path"]))
                )
            return
        self._timer.stop()
        # Delivered: the worker's queued wake and the timer race, and the
        # loser must find nothing left to report.
        self._state = {}
        self.finished.emit(result[0], result[1], self._cancel.is_set())


class BusyStrip(QWidget):
    """The status line: bar + text + Cancel, hidden while no job runs."""

    def __init__(
        self, job: ScanJob, parent: QWidget | None = None, cancel_text: str | None = None
    ) -> None:
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.bar = QProgressBar(self)
        self.bar.setRange(0, 0)  # indeterminate: the total is unknown
        self.bar.setTextVisible(False)
        self.bar.setFixedWidth(120)
        layout.addWidget(self.bar)
        self.label = QLabel("", self)
        # Plain text: the progress names files and folders, which are anyone's
        # words (an <img src=...> in a name made Qt open that path).
        self.label.setTextFormat(Qt.TextFormat.PlainText)
        self.label.setProperty("role", "muted")
        layout.addWidget(self.label, stretch=1)
        # *cancel_text* comes translated (the callers pass tr("Stop")):
        # translating it again looked "Stopp" up as English.
        self.cancel_button = QPushButton(
            cancel_text if cancel_text is not None else tr("Cancel scan"), self)
        self.cancel_button.setToolTip(tr("Stop what is running"))
        self.cancel_button.clicked.connect(job.cancel)
        layout.addWidget(self.cancel_button)
        self._job = job
        job.started.connect(self._on_started)
        job.progress.connect(self.label.setText)
        job.progress.connect(self._on_progress)
        job.finished.connect(self._on_finished)
        self._set_busy(False)

    def _set_busy(self, busy: bool) -> None:
        for w in (self.bar, self.label, self.cancel_button):
            w.setVisible(busy)

    def _on_started(self) -> None:
        self.label.setText(tr("Working… scanning"))
        self.cancel_button.setEnabled(True)
        self._set_busy(True)

    def _on_progress(self, _text: str) -> None:
        # The job's state, not its text: "Cancelling…" is translated (in
        # German the button stayed enabled while cancelling).
        if self._job.cancelling:
            self.cancel_button.setEnabled(False)

    def _on_finished(self, *_args) -> None:
        self._set_busy(False)


__all__ = ["BusyStrip", "ScanJob", "shorten"]
