"""Log dock widget — shows application log messages in real time.

Two filters over the records received: the level, and the areas
(core.log_areas) - a multi-select next to it, "All" by default; an area takes
its sub-areas, "Other" the loggers outside every area. Changing either shows
the records kept so far again, filtered (as many as the view keeps lines).
The handler has the collapse of repeated records (core.log_config)."""

from __future__ import annotations

import logging
import threading
import time
import weakref
from collections import deque

from PyQt6 import sip
from PyQt6.QtCore import QObject, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QTextCharFormat, QTextCursor, QTextOption
from PyQt6.QtWidgets import (
    QComboBox,
    QDockWidget,
    QHBoxLayout,
    QLabel,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from core import log_areas as LA
from core.i18n import tr, tr_n
from core.thread_relay import GuiCall
from ui.dock_frame import framed
from ui.icon_provider import set_window_icon

#: The area filter's entry for every area, and for loggers outside every area.
ALL_AREAS = "all"
OTHER_AREA = "other"


#: Records waiting for the GUI thread at most. The handler used to queue one
#: Qt signal per record: with the GUI thread busy (a long listing, a modal
#: question) a DEBUG flood from worker threads grew Qt's event queue without
#: a bound. The oldest records beyond this are dropped and counted.
INBOX_MAX = 20_000
#: Characters of one record the dock shows; the rest is cut, with a note
#: (:func:`display_text`). Qt lays out a run without a break opportunity in
#: quadratic time: one record of 1 MiB of escaped binary (``\x00\x01...``)
#: held the GUI thread for 47 s, 2 MiB for 193 s, ~31 MiB for 12 hours
#: (axross 0.15.188 - and every repaint, resize or filter change again).
RECORD_DISPLAY_CHARS = 8 * 1024
#: Characters one write to the view takes at most; the rest waits for the
#: next write (WRITE_INTERVAL_MS later).
WRITE_BUDGET_CHARS = 256 * 1024
#: Characters waiting to be written at most; the oldest beyond are dropped
#: and counted, as the count cap does.
PENDING_MAX_CHARS = 2 * 1024 * 1024
#: How often the view is written at most while records arrive (ms): a write
#: a turn of the event loop cost a 100,000-file copy 135,000 writes, 29 s of
#: the GUI thread. A record after a quiet spell is written at once.
WRITE_INTERVAL_MS = 75


def display_text(message: str, limit: int = RECORD_DISPLAY_CHARS) -> str:
    """*message* as the dock shows it: at most *limit* characters, the rest
    replaced by a note of how many bytes were cut (the log file has them)."""
    if len(message) <= limit:
        return message
    cut = len(message[limit:].encode("utf-8", "replace"))
    return message[:limit] + f" (\u2026 {cut} bytes cut, the log file has them)"


class _LogSignalBridge(QObject):
    """Hands records from any thread to the GUI thread through a bounded
    inbox: :meth:`push` stores, and wakes the GUI thread (one queued signal)
    only when the inbox was empty."""

    wake = pyqtSignal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._lock = threading.Lock()
        self._inbox: deque[tuple[str, int, str]] = deque(maxlen=INBOX_MAX)
        self._dropped = 0
        # Any thread that logs wakes the GUI thread through this, and
        # ``wake`` is emitted there: never an emit on the bridge from a
        # worker, which may log while the window - and this bridge - is
        # being deleted at quit (core/thread_relay.py).
        self._post_wake = GuiCall(self._emit_wake)

    def _emit_wake(self) -> None:
        self.wake.emit()

    def push(self, message: str, level: int, area: str) -> None:
        with self._lock:
            first = not self._inbox
            if len(self._inbox) == INBOX_MAX:
                self._dropped += 1
            self._inbox.append((message, level, area))
        if first:
            self._post_wake()

    def take(self) -> tuple[list[tuple[str, int, str]], int]:
        """Everything waiting, and how many records were dropped meanwhile."""
        with self._lock:
            records = list(self._inbox)
            self._inbox.clear()
            dropped, self._dropped = self._dropped, 0
        return records, dropped


def _detach_handler(handler: logging.Handler) -> None:
    """Take *handler* off the root logger and close it (any thread)."""
    root = logging.getLogger()
    if handler in root.handlers:
        root.removeHandler(handler)
    handler.close()


class _QtLogHandler(logging.Handler):
    """Logging handler that emits records via a Qt signal."""

    def __init__(self, bridge: _LogSignalBridge):
        super().__init__()
        self._bridge_ref = weakref.ref(bridge)
        self._closed = False

    def emit(self, record: logging.LogRecord) -> None:
        if self._closed:
            return
        bridge = self._bridge_ref()
        # (only a Qt object can be deleted under its wrapper: sip.isdeleted()
        # raised TypeError for any other bridge, out of the logging call)
        if bridge is None or (isinstance(bridge, sip.simplewrapper) and sip.isdeleted(bridge)):
            self._closed = True  # (its dock deleted without shutdown())
            return
        try:
            # Cut on the logging thread: the GUI thread never holds the rest.
            msg = display_text(self.format(record))
            bridge.push(msg, record.levelno, LA.area_of(record.name) or "")
        except RuntimeError as exc:
            if "has been deleted" in str(exc):
                self._closed = True
                return
            self.handleError(record)
        except Exception:
            self.handleError(record)

    def close(self) -> None:
        self._closed = True
        super().close()


class _StickyMenu(QMenu):
    """A menu of check boxes that stays open while they are ticked."""

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt override
        action = self.actionAt(event.position().toPoint())
        if action is not None and action.isEnabled() and action.isCheckable():
            action.trigger()
            return
        super().mouseReleaseEvent(event)


LEVEL_COLORS = {
    logging.DEBUG: "#888888",
    logging.INFO: "#d4d4d4",
    logging.WARNING: "#e5c07b",
    logging.ERROR: "#e06c75",
    logging.CRITICAL: "#ff0000",
}


class LogDock(QDockWidget):
    """Dockable panel showing application log messages."""

    # Fires when a log line lands AND passes the level filter - once for
    # the records of one burst, which are written together.
    # MainWindow uses this to colour the dock's tab label when the
    # dock isn't currently raised, so background activity doesn't
    # stay invisible.
    activity = pyqtSignal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(tr("Log"), parent)
        set_window_icon(self, "log")
        self.setAllowedAreas(
            Qt.DockWidgetArea.BottomDockWidgetArea | Qt.DockWidgetArea.TopDockWidgetArea
        )
        self._min_level = logging.DEBUG
        #: None: every area; else the chosen area ids (and OTHER_AREA).
        self._area_filter: frozenset[str] | None = None
        self._area_pass: dict[str, bool] = {}
        #: (message, level, area) of the records received, as many as the
        #: view keeps lines - what a filter change shows again.
        self._records: deque[tuple[str, int, str]] = deque()
        self._setup_ui()
        self._install_handler()

    def _setup_ui(self) -> None:
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(2)

        # Toolbar
        toolbar = QHBoxLayout()

        toolbar.addWidget(QLabel(tr("Level:")))

        self._level_combo = QComboBox()
        self._level_combo.addItems(["DEBUG", "INFO", "WARNING", "ERROR"])
        self._level_combo.setCurrentText("DEBUG")
        self._level_combo.currentTextChanged.connect(self._on_level_changed)
        toolbar.addWidget(self._level_combo)

        self._area_button = QToolButton()
        self._area_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self._area_button.setToolTip(tr("Show the records of these areas only"))
        menu = _StickyMenu(self._area_button)
        self._area_actions = {}
        entries = [(ALL_AREAS, tr("All Areas"))]
        # "&" doubled: a label like "Connections & Proxy" is no mnemonic.
        entries += [(a.id, ("    " if a.parent else "") + tr(a.label).replace("&", "&&"))
                    for a in LA.AREAS]
        entries.append((OTHER_AREA, tr("Other (outside every area)")))
        for area_id, label in entries:
            action = menu.addAction(label)
            action.setCheckable(True)
            action.setData(area_id)
            action.toggled.connect(lambda on, a=area_id: self._on_area_toggled(a, on))
            self._area_actions[area_id] = action
            if area_id == ALL_AREAS:
                menu.addSeparator()
        self._area_button.setMenu(menu)
        self._sync_area_actions()
        toolbar.addWidget(self._area_button)

        self._btn_clear = QPushButton(tr("Clear"))
        self._btn_clear.clicked.connect(self._clear)
        toolbar.addWidget(self._btn_clear)

        self._btn_scroll = QPushButton(tr("Auto-Scroll"))
        self._btn_scroll.setCheckable(True)
        self._btn_scroll.setChecked(True)
        self._btn_scroll.setToolTip(tr("Keep the newest line in view"))
        # Switched on: the newest line at once, not only with the next record.
        self._btn_scroll.toggled.connect(self._on_auto_scroll_toggled)
        toolbar.addWidget(self._btn_scroll)

        toolbar.addStretch()

        self._count_label = QLabel(tr_n(0, "{n} message", "{n} messages"))
        toolbar.addWidget(self._count_label)

        layout.addLayout(toolbar)

        # Log output
        self._log_view = QPlainTextEdit()
        self._log_view.setReadOnly(True)
        self._log_view.setMaximumBlockCount(5000)
        font = QFont("Monospace", 9)
        font.setStyleHint(QFont.StyleHint.Monospace)
        self._log_view.setFont(font)
        self._log_view.setStyleSheet(
            "QPlainTextEdit { background-color: #1e1e1e; color: #d4d4d4; }"
        )
        # Wrapped anywhere: the layout of a long line stays linear (at a word
        # boundary Qt searched each line's break again: quadratic in a run
        # without one - 16 s for 512 KiB at 300 px, 0.06 s this way).
        self._log_view.setWordWrapMode(QTextOption.WrapMode.WrapAnywhere)
        layout.addWidget(self._log_view, stretch=1)
        # The scroll range also changes after a record: when the layout runs
        # late (a dock behind another tab), on a resize, when the line cap
        # drops the oldest lines. Auto-Scroll follows every one of them.
        self._log_view.verticalScrollBar().rangeChanged.connect(self._follow_newest)

        # In a scroll area (ui.dock_frame), as the Terminal: the bottom area
        # sits beside the right dock column, and the row of controls above
        # - wider with a larger font - made every window with a right dock
        # at least that row wide plus the column.
        self.setWidget(framed(container, self))
        self._msg_count = 0
        # Records wait here for the next turn of the event loop and are
        # written together (_write_pending): a burst is one edit per run of
        # lines of one level, not one edit, label and scroll per record.
        self._pending: list[tuple[str, int]] = []
        self._pending_chars = 0
        self._formats: dict[int, QTextCharFormat] = {}
        self._write_timer = QTimer(self)
        self._write_timer.setSingleShot(True)
        self._write_timer.setInterval(0)
        self._last_write = float("-inf")
        self._write_timer.timeout.connect(self._write_pending)

    def _install_handler(self) -> None:
        self._bridge = _LogSignalBridge(self)
        self._bridge.wake.connect(self._drain_inbox)

        self._handler = _QtLogHandler(self._bridge)
        from core.log_config import EscapingFormatter

        # A server's names and texts arrive with escapes, never raw controls.
        self._handler.setFormatter(
            EscapingFormatter(
                "%(asctime)s [%(levelname)-7s] %(name)s: %(message)s",
                datefmt="%H:%M:%S",
            )
        )
        self._handler.setLevel(logging.DEBUG)
        self._handler._axross_log_dock = True  # type: ignore[attr-defined]
        from core import log_config

        log_config.attach_filters(self._handler)  # a burst of one record: one line
        # The dock collected without shutdown(): its handler leaves the root
        # logger. A finalizer over the handler, not a Python slot on the
        # dock's own destroyed signal (that called self.shutdown() inside
        # the deletion); a dock whose C++ side is deleted first
        # has a handler that closes itself (_QtLogHandler.emit).
        self._finalizer = weakref.finalize(self, _detach_handler, self._handler)
        self._finalizer.atexit = False

        # Attach to root logger to capture all messages
        root = logging.getLogger()
        for handler in list(root.handlers):
            if getattr(handler, "_axross_log_dock", False):
                root.removeHandler(handler)
        root.addHandler(self._handler)

    def _drain_inbox(self) -> None:
        records, dropped = self._bridge.take()
        if dropped:
            self._on_log_record(
                f"[log] {dropped} message(s) dropped - they came faster than the window "
                "could show them (the log file has them)", logging.WARNING, "")
        for message, level, area in records:
            self._on_log_record(message, level, area)

    def _on_log_record(self, message: str, level: int, area: str = "") -> None:
        message = display_text(message)  # (cut by the handler already; a direct call too)
        self._records.append((message, level, area))
        cap = self._log_view.maximumBlockCount()
        if cap > 0 and len(self._records) > cap + 50:
            for _ in range(len(self._records) - cap):
                self._records.popleft()
        if not self._passes(level, area):
            return
        self._pending.append((message, level))
        self._pending_chars += len(message)
        if cap > 0 and len(self._pending) > 2 * cap:
            # Only the newest lines are shown; the GUI thread fell behind.
            # Counted all the same, as the cap's own drops are.
            cut = len(self._pending) - cap
            self._pending_chars -= sum(len(m) for m, _lv in self._pending[:cut])
            del self._pending[:cut]
            self._msg_count += cut
        while self._pending_chars > PENDING_MAX_CHARS and len(self._pending) > 1:
            dropped, _lv = self._pending.pop(0)
            self._pending_chars -= len(dropped)
            self._msg_count += 1
        if not self._write_timer.isActive():
            self._schedule_write()
            self.activity.emit()  # once per burst, as its first record arrives

    def _schedule_write(self) -> None:
        """The next write: at once after a quiet spell, else WRITE_INTERVAL_MS
        after the last one."""
        since = (time.monotonic() - self._last_write) * 1000
        self._write_timer.start(int(max(0, WRITE_INTERVAL_MS - since)))

    def _format(self, level: int) -> QTextCharFormat:
        fmt = self._formats.get(level)
        if fmt is None:
            fmt = QTextCharFormat()
            fmt.setForeground(QColor(LEVEL_COLORS.get(level, "#d4d4d4")))
            self._formats[level] = fmt
        return fmt

    def _write_pending(self) -> None:
        """Write the records collected since the last write: at most
        WRITE_BUDGET_CHARS of them, the rest WRITE_INTERVAL_MS later."""
        if not self._pending:
            return
        # The view keeps its newest lines only: older records of the burst
        # would be written just to be dropped again.
        cap = self._log_view.maximumBlockCount()
        if cap > 0 and len(self._pending) > cap:
            skipped = len(self._pending) - cap
            self._pending_chars -= sum(len(m) for m, _lv in self._pending[:skipped])
            del self._pending[:skipped]
            self._msg_count += skipped
        taken, budget = 0, WRITE_BUDGET_CHARS
        while taken < len(self._pending) and (taken == 0 or budget > 0):
            budget -= len(self._pending[taken][0])
            taken += 1
        pending, self._pending = self._pending[:taken], self._pending[taken:]
        self._pending_chars = sum(len(m) for m, _lv in self._pending)
        self._last_write = time.monotonic()
        if self._pending and not self._write_timer.isActive():
            self._schedule_write()
        self._msg_count += len(pending)
        # A cursor of its own: the view's cursor is where the user clicked
        # or marked text, and must stay there.
        document = self._log_view.document()
        # Past the line cap the document drops its first lines for the new
        # ones. The scroll bar counts (wrapped) lines from the top, so with
        # Auto-Scroll off the text slid up under a reader by as many lines
        # as were dropped (reported: the log could not be scrolled with
        # Auto-Scroll off). Measured here, while those lines still exist.
        dropped_lines = 0
        if cap > 0 and not self._btn_scroll.isChecked():
            dropping = document.blockCount() + sum(len(p[0].split("\n")) for p in pending) - cap
            block = document.firstBlock()
            while dropping > 0 and block.isValid():
                dropped_lines += max(1, block.lineCount())
                block = block.next()
                dropping -= 1
        bar = self._log_view.verticalScrollBar()
        value_before = bar.value()
        cursor = QTextCursor(document)
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.beginEditBlock()
        try:
            run: list[str] = []
            run_level = pending[0][1]
            for message, level in pending:
                if level != run_level:
                    cursor.insertText("".join(run), self._format(run_level))
                    run, run_level = [], level
                run.append(message + "\n")
            cursor.insertText("".join(run), self._format(run_level))
        finally:
            cursor.endEditBlock()
        if dropped_lines:
            bar.setValue(max(0, value_before - dropped_lines))

        self._count_label.setText(tr_n(self._msg_count, "{n} message", "{n} messages"))

        self._follow_newest()

    def _follow_newest(self, *_range) -> None:
        """With Auto-Scroll on, show the newest line.

        By the scroll bar, not ``ensureCursorVisible()``: that shows the
        view's text cursor, which a click into the log moves - Auto-Scroll
        then pinned the view to the clicked line (reported: "auto scroll
        ... scheint ... nicht zu funktionieren")."""
        if self._btn_scroll.isChecked():
            bar = self._log_view.verticalScrollBar()
            bar.setValue(bar.maximum())

    def _on_auto_scroll_toggled(self, on: bool) -> None:
        if on:
            self._follow_newest()

    def _on_level_changed(self, text: str) -> None:
        level_map = {
            "DEBUG": logging.DEBUG,
            "INFO": logging.INFO,
            "WARNING": logging.WARNING,
            "ERROR": logging.ERROR,
        }
        self._min_level = level_map.get(text, logging.DEBUG)
        self._refilter()

    # -- the area filter --------------------------------------------------------

    def _passes(self, level: int, area: str) -> bool:
        if level < self._min_level:
            return False
        if self._area_filter is None:
            return True
        ok = self._area_pass.get(area)
        if ok is None:
            chain = LA.ancestors(area) if area in LA.AREAS_BY_ID else [OTHER_AREA]
            ok = any(a in self._area_filter for a in chain)
            self._area_pass[area] = ok
        return ok

    def area_filter(self) -> frozenset[str] | None:
        """The chosen area ids, or None for every area."""
        return self._area_filter

    def set_area_filter(self, area_ids) -> None:
        """Show the records of *area_ids* (and their sub-areas) only; None or
        an empty set shows every area. Unknown ids are dropped."""
        known = set(LA.AREA_IDS) | {OTHER_AREA}
        chosen = frozenset(a for a in (area_ids or ()) if a in known)
        self._area_filter = chosen or None
        self._area_pass = {}
        self._sync_area_actions()
        self._refilter()

    def _on_area_toggled(self, area_id: str, on: bool) -> None:
        if area_id == ALL_AREAS:
            self.set_area_filter(None)
            return
        chosen = set(self._area_filter or ())
        if on:
            chosen.add(area_id)
        else:
            chosen.discard(area_id)
        self.set_area_filter(chosen)

    def _sync_area_actions(self) -> None:
        for area_id, action in self._area_actions.items():
            action.blockSignals(True)
            if area_id == ALL_AREAS:
                action.setChecked(self._area_filter is None)
            else:
                action.setChecked(self._area_filter is not None and area_id in self._area_filter)
            action.blockSignals(False)
        if self._area_filter is None:
            self._area_button.setText(tr("Areas: All"))
        else:
            self._area_button.setText(tr("Areas: {n}").format(n=len(self._area_filter)))

    def _refilter(self) -> None:
        """Show the kept records again through the current filters."""
        if not hasattr(self, "_log_view"):
            return
        self._pending = [(m, lv) for m, lv, a in self._records if self._passes(lv, a)]
        self._pending_chars = sum(len(m) for m, _lv in self._pending)
        self._log_view.clear()
        self._msg_count = 0
        self._write_pending()
        self._count_label.setText(tr_n(self._msg_count, "{n} message", "{n} messages"))

    def _clear(self) -> None:
        self._pending.clear()  # arrived before the click: cleared with the rest
        self._pending_chars = 0
        self._records.clear()
        self._log_view.clear()
        self._msg_count = 0
        self._count_label.setText(tr_n(0, "{n} message", "{n} messages"))

    def shutdown(self) -> None:
        root = logging.getLogger()
        if getattr(self, "_handler", None) is not None:
            if self._handler in root.handlers:
                root.removeHandler(self._handler)
            self._handler.close()
            self._handler = None
