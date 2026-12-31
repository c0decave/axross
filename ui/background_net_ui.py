"""The question before a background connection, and the window that shows what
connected and what may (core.background_net).

The question is a card inside the window that wants to connect: never a modal
box, it takes no focus and no Enter key, and closing it (or its window) is
"No". One card at a time; the others wait for its answer.

Used by axross and by axross-markdown (core.i18n and Qt only).
"""

from __future__ import annotations

import logging
import time

from PyQt6 import sip
from PyQt6.QtCore import QEvent, QObject, Qt, QTimer
from PyQt6.QtWidgets import (
    QApplication,
    QBoxLayout,
    QComboBox,
    QDialog,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from core import background_net as BN
from core.i18n import tr
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon

log = logging.getLogger(__name__)

#: The card's widest, and its distance from the window's edges.
CARD_WIDTH, MARGIN = 560, 12


def purpose_name(pid: str) -> str:
    return {
        "update_check": tr("Looking for a new version of axross"),
        "companion_check": tr("Looking for a new version of the phone companion app"),
        "packs_check": tr("Checking whether the installed packs were re-issued"),
        "markdown_update": tr("Looking for a new version of axross-markdown"),
        "reconnect": tr("Reconnecting a session you opened"),
        "chat_autoconnect": tr("Chat that connects when axross starts"),
        "scheduled_job": tr("Scheduled job"),
        "mail_timer": tr("Mail dock on its timer"),
        "llm_check": tr("Checking the connection to your LLM"),
    }.get(pid, pid)


def _sent(pid: str) -> str:
    """What goes over the wire, in plain words."""
    if pid == "update_check":
        return tr("Sent: a request for the latest release, with the version of axross. GitHub sees your "
                  "IP address and the time. With automatic download on, a new version is downloaded too.")
    if pid == "companion_check":
        return tr("Sent: a request for the companion app's releases. GitHub sees your IP address and the "
                  "time. A newer app is downloaded and checked. Nothing about your phone is sent.")
    if pid == "packs_check":
        return tr("Sent: a request for the file list of this version's release. GitHub sees your IP "
                  "address and the time.")
    return tr("Sent: a request for the latest release. GitHub sees your IP address and the time. With "
              "automatic installation on, a new version is downloaded too.")


def question_text(pid: str) -> str:
    return tr("May axross connect to {host} by itself?").format(host=BN.GATED[pid].host) \
        if pid != "markdown_update" else \
        tr("May axross-markdown connect to {host} by itself?").format(host=BN.GATED[pid].host)


class Card(QFrame):
    """One question: Always / Yes / No, and a corner button that means No."""

    def __init__(self, pid: str, answer, window: QWidget) -> None:
        super().__init__(window)
        self.pid, self._answer = pid, answer
        self.setObjectName("axBackgroundNetCard")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setAutoFillBackground(True)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        layout = QVBoxLayout(self)
        top = QHBoxLayout()
        title = self._label(question_text(pid))
        font = title.font()
        font.setBold(True)
        title.setFont(font)
        top.addWidget(title, 1)
        close = QToolButton()
        close.setObjectName("axBackgroundNetClose")
        close.setText("×")
        close.setAutoRaise(True)
        close.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        close.setToolTip(tr("Close (means No)"))
        close.setAccessibleName(tr("Close (means No)"))
        close.clicked.connect(lambda _checked=False: self._answer(BN.NO))
        top.addWidget(close, 0, Qt.AlignmentFlag.AlignTop)
        layout.addLayout(top)
        layout.addWidget(self._label(tr("Purpose: {purpose}.").format(purpose=purpose_name(pid))))
        layout.addWidget(self._label(_sent(pid)))
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        self.buttons = {}
        for value, text, tip in (
                (BN.ALWAYS, tr("Always"), tr("From now on without asking (can be changed under Help)")),
                (BN.ONCE, tr("Yes"), tr("This one time; asked again next time")),
                (BN.NO, tr("No"), tr("Not now; asked again next time"))):
            button = QPushButton(text)
            button.setObjectName(f"axBackgroundNet_{value}")
            button.setToolTip(tip)
            # (in a dialog Enter would press a default button)
            button.setAutoDefault(False)
            button.setDefault(False)
            button.setFocusPolicy(Qt.FocusPolicy.TabFocus)
            button.clicked.connect(lambda _checked=False, v=value: self._answer(v))
            buttons.addWidget(button)
            self.buttons[value] = button
        layout.addLayout(buttons)
        # The card takes no focus: it says itself to a screen reader.
        self.setAccessibleName(question_text(pid))
        self.setAccessibleDescription(
            tr("Purpose: {purpose}.").format(purpose=purpose_name(pid)) + " " + _sent(pid))
        for button in self.buttons.values():
            button.setAccessibleDescription(f"{button.toolTip()} {question_text(pid)}")

    @staticmethod
    def _label(text: str) -> QLabel:
        label = QLabel(text)
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setWordWrap(True)
        return label


def _announce(card) -> None:
    """Tell a screen reader that the card is there (it takes no focus)."""
    try:
        from PyQt6.QtGui import QAccessible, QAccessibleEvent

        if QAccessible.isActive():
            QAccessible.updateAccessibility(QAccessibleEvent(card, QAccessible.Event.Alert))
    except ImportError:  # this PyQt6 does not offer it: name and description are all it gets
        pass


class _Holder(QObject):
    """Keeps a card in its window: placed in a dialog's layout, or laid over a
    main window's lower right corner; the window closing is "No"."""

    def __init__(self, card: Card, window: QWidget) -> None:
        super().__init__(card)
        self.card, self.window = card, window
        layout = window.layout()
        self.floating = isinstance(window, QMainWindow) or not (
            isinstance(layout, QBoxLayout)
            and layout.direction() == QBoxLayout.Direction.TopToBottom)
        if not self.floating:
            layout.insertWidget(0, card)
        window.installEventFilter(self)
        if isinstance(window, QDialog):  # (Escape ends a dialog without a close event)
            window.finished.connect(self._window_done)
        self.place()
        card.show()
        card.raise_()

    def watch(self, recheck) -> None:
        """Ask *recheck* every second while the card is open (it takes the card down)."""
        self._recheck = recheck
        self._timer = QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._look)  # (a bound method: no closure for Qt to keep)
        self._timer.start()

    def _look(self) -> None:
        self._recheck()

    def place(self) -> None:
        if not self.floating:
            return
        width = min(CARD_WIDTH, self.window.width() - 2 * MARGIN)
        inner = self.card.layout()
        height = inner.heightForWidth(width) if inner.hasHeightForWidth() else self.card.sizeHint().height()
        below = 0
        if isinstance(self.window, QMainWindow):
            from PyQt6.QtWidgets import QStatusBar

            bar = self.window.findChild(QStatusBar, options=Qt.FindChildOption.FindDirectChildrenOnly)
            below = bar.height() if bar is not None and bar.isVisible() else 0
        self.card.setGeometry(self.window.width() - width - MARGIN,
                              max(0, self.window.height() - height - below - MARGIN), width, height)

    def _window_done(self, *_args) -> None:
        if not sip.isdeleted(self) and not sip.isdeleted(self.card):
            self.card._answer(BN.NO)  # noqa: SLF001 - the holder is the card's

    def eventFilter(self, watched, event) -> bool:  # noqa: N802 - Qt
        if watched is self.window:
            if event.type() == QEvent.Type.Resize:
                self.place()
            elif event.type() == QEvent.Type.Close:
                self._window_done()
        return False

    def take_down(self) -> None:
        if not sip.isdeleted(self.window):
            self.window.removeEventFilter(self)
            if isinstance(self.window, QDialog):
                try:
                    self.window.finished.disconnect(self._window_done)
                except TypeError:
                    pass
        if not sip.isdeleted(self.card):
            self.card.hide()
            self.card.deleteLater()


def _window_for(window) -> QWidget | None:
    """The window the card goes into: *window* (None: gone or closed - not
    asked somewhere else), or without one any of the application's main
    windows or dialogs on screen."""
    if window is not None:
        if sip.isdeleted(window):
            return None
        window = window.window()
        return window if window.isVisible() else None
    tops = [w for w in QApplication.topLevelWidgets()
            if w.isVisible() and isinstance(w, (QMainWindow, QDialog)) and not w.isModal()]
    tops.sort(key=lambda w: not isinstance(w, QMainWindow))
    return tops[0] if tops else None


def ask(pid: str, answer, window=None):
    """core.background_net's asker: the card, or None without a window."""
    target = _window_for(window)
    if target is None:
        return None
    card = Card(pid, answer, target)
    holder = _Holder(card, target)
    _announce(card)
    recheck = getattr(answer, "recheck", None)
    if recheck is not None:  # goes away when "never", paranoid mode, ... comes true
        holder.watch(recheck)

    def take_down() -> None:
        if not sip.isdeleted(holder):
            holder.take_down()

    take_down.alive = lambda: not sip.isdeleted(card)
    return take_down


def _result_text(result: str, purpose: str = "") -> str:
    if result == "started":
        return tr("Started")
    if purpose == "scheduled_job" and result in ("ok", "failed"):
        return tr("Job ran") if result == "ok" else tr("Job failed")
    if result == "ok":
        return tr("Connected")
    if result == "failed":
        return tr("Not reachable")
    if result.startswith("failed: "):
        return tr("Failed ({error})").format(error=result[len("failed: "):])
    if result == "refused: answered no":
        return tr("Not connected: you said No")
    if result == "refused: set to never":
        return tr("Not connected: set to Never")
    if result == "refused: no window to ask in":
        return tr("Not connected: no window to ask in")
    if result.startswith("refused: "):
        return tr("Not connected: {reason}").format(reason=result[len("refused: "):])
    return result


class LogDialog(QDialog):
    """"Background connections": what connected, what was refused, and what
    may. *purposes* are the program's own gated ones."""

    COLUMNS = 5

    def __init__(self, gate: BN.Gate, parent=None, *, purposes=("update_check", "companion_check",
                                                               "packs_check")) -> None:
        super().__init__(parent)
        self.gate = gate
        self.setWindowTitle(tr("Background Connections"))
        set_window_icon(self, "shield")
        self.resize(900, 500)
        root = QVBoxLayout(self)
        intro = QLabel(tr("Connections started without your click. What you start yourself is not listed."))
        intro.setTextFormat(Qt.TextFormat.PlainText)
        intro.setWordWrap(True)
        root.addWidget(intro)
        box = QGroupBox(tr("May connect by itself"))
        form = QFormLayout(box)
        self.combos: dict[str, QComboBox] = {}
        for pid in purposes:
            combo = QComboBox()
            combo.setObjectName(f"axBackgroundNetPolicy_{pid}")
            for value, text in ((BN.ASK, tr("Ask every time")), (BN.ALLOW, tr("Always allow")),
                                (BN.NEVER, tr("Never"))):
                combo.addItem(text, value)
            combo.activated.connect(lambda _index, p=pid: self._chosen(p))
            label = QLabel(f"{purpose_name(pid)} ({BN.GATED[pid].host})")
            label.setTextFormat(Qt.TextFormat.PlainText)
            label.setWordWrap(True)
            form.addRow(label, combo)
            self.combos[pid] = combo
        root.addWidget(box)
        self.table = QTableWidget(0, self.COLUMNS)
        self.table.setHorizontalHeaderLabels([tr("Time"), tr("Purpose"), tr("Host"), tr("Result"),
                                              tr("Received")])
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setWordWrap(False)
        from ui.column_fit import ColumnFitter

        # every divider draggable, the purpose takes the free width (ui.column_fit)
        self._columns = ColumnFitter(self.table, fill=1)
        root.addWidget(self.table, 1)
        buttons = QHBoxLayout()
        self.clear_button = QPushButton(tr("Clear Log"))
        self.clear_button.setAutoDefault(False)
        self.clear_button.clicked.connect(self._clear)
        close = QPushButton(tr("Close"))
        close.clicked.connect(self.close)
        buttons.addWidget(self.clear_button)
        buttons.addStretch(1)
        buttons.addWidget(close)
        root.addLayout(buttons)
        add_close_corner(self)
        self.reload()

    def _chosen(self, pid: str) -> None:
        try:
            self.gate.set_policy(pid, self.combos[pid].currentData())
        except OSError:
            log.warning("The setting cannot be written", exc_info=True)
        self.reload()

    def _clear(self) -> None:
        try:
            self.gate.log.clear()
        except OSError:
            log.warning("The log cannot be cleared", exc_info=True)
        self.reload()

    def reload(self) -> None:
        for pid, combo in self.combos.items():
            combo.setCurrentIndex(combo.findData(self.gate.policy(pid)))
        entries = list(reversed(self.gate.log.entries()))
        self.table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            try:
                when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(entry.get("time", 0)))
            except (TypeError, ValueError, OverflowError, OSError):
                when = "?"
            port = entry.get("port")
            host = f"{entry.get('host', '')}:{port}" if entry.get("host") and port else entry.get("host", "")
            size = entry.get("bytes")
            cells = (when, purpose_name(str(entry.get("purpose", ""))), str(host),
                     _result_text(str(entry.get("result", "")), str(entry.get("purpose", ""))),
                     f"{size} B" if isinstance(size, int) and size else "")
            for column, text in enumerate(cells):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                self.table.setItem(row, column, item)


__all__ = ["Card", "LogDialog", "ask", "purpose_name", "question_text"]
