"""Writing a message in the Messages window: the recipients field with
completion from the address book, the text, the part counter, the SIM.

:class:`ComposeBox` is the bottom of the chat: a reply in a conversation
(its recipients fixed) or a new message (:attr:`ComposeBox.recipients`
shown). The counter says what the phone will send: GSM-7 or UCS-2 (the
first character that forced it is named), the parts, what is left in the
last one - core.messages_model.segments. Ctrl+Enter sends; nothing is
sent without that or the Send button.
"""

from __future__ import annotations

from PyQt6.QtCore import QStringListModel, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QKeySequence, QPalette, QShortcut
from PyQt6.QtWidgets import (
    QComboBox,
    QCompleter,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from core import messages_model as M
from core.i18n import format_count, tr, tr_n

#: The text field's height in lines, at least and at most.
MIN_LINES, MAX_LINES = 2, 8
#: The draft in presentation mode: no colour, also under a style sheet (N4-L3).
PRIVATE_SHEET = ("color: transparent; selection-color: transparent; "
                 "selection-background-color: transparent;")


def split_recipients(text: str) -> list[str]:
    """The recipients of the field: separated by commas or semicolons; a
    "Name <number>" entry (what the completion puts in) counts as its
    number."""
    out = []
    for part in text.replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        if "<" in part and part.endswith(">"):
            part = part[part.rindex("<") + 1:-1].strip()
        out.append(part)
    return out


class RecipientEdit(QLineEdit):
    """Recipients, comma-separated, completed from the contacts by name or
    number: the word being typed is completed, the others stay."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.book = M.ContactBook()
        self._model = QStringListModel(self)
        self._completer = QCompleter(self._model, self)
        self._completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self._completer.setCompletionMode(QCompleter.CompletionMode.PopupCompletion)
        self._completer.setWidget(self)
        self._completer.activated[str].connect(self._insert)
        self.textEdited.connect(self._edited)
        self.setPlaceholderText(tr("Name or number; several separated by commas"))
        self.setAccessibleName(tr("Recipients"))

    def set_book(self, book: M.ContactBook) -> None:
        self.book = book

    def set_private(self, on: bool) -> None:
        """Presentation mode: what is typed is not shown, and no contact is
        offered (names and numbers - N-M4)."""
        self.private = bool(on)
        self.setEchoMode(QLineEdit.EchoMode.Password if on else QLineEdit.EchoMode.Normal)
        if on:
            self._completer.popup().hide()

    def _word(self) -> str:
        return self.text()[:self.cursorPosition()].rsplit(",", 1)[-1].strip()

    def _edited(self, _text: str) -> None:
        word = self._word()
        if len(word) < 2 or getattr(self, "private", False):
            self._completer.popup().hide()
            return
        hits = self.book.complete(word, 20)
        entries = [f"{name} <{number}>" if name else number for name, number in hits]
        self._model.setStringList(entries)
        self._completer.setCompletionPrefix("")
        if entries:
            self._completer.complete()
        else:
            self._completer.popup().hide()

    def _insert(self, entry: str) -> None:
        before = self.text()[:self.cursorPosition()]
        after = self.text()[self.cursorPosition():]
        head = before.rsplit(",", 1)[0] + ", " if "," in before else ""
        tail = after.split(",", 1)[1] if "," in after else ""
        text = head + entry + ", "
        self.setText(text + tail.lstrip())
        self.setCursorPosition(len(text))

    def recipients(self) -> list[str]:
        return split_recipients(self.text())


class MessageEdit(QPlainTextEdit):
    """The text: Ctrl+Enter (or Ctrl+Return) asks to send."""

    send_requested = pyqtSignal()

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt override
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and \
                event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            self.send_requested.emit()
            return
        super().keyPressEvent(event)


class ComposeBox(QWidget):
    """See the module. ``send_clicked`` when the user asks to send."""

    send_clicked = pyqtSignal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("axMessagesCompose")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 4, 8, 8)
        layout.setSpacing(4)
        self.to_row = QWidget(self)
        to_layout = QHBoxLayout(self.to_row)
        to_layout.setContentsMargins(0, 0, 0, 0)
        self.to_label = QLabel(tr("&To:"), self.to_row)
        self.recipients = RecipientEdit(self.to_row)
        self.to_label.setBuddy(self.recipients)
        to_layout.addWidget(self.to_label)
        to_layout.addWidget(self.recipients, 1)
        layout.addWidget(self.to_row)
        row = QHBoxLayout()
        row.setSpacing(6)
        self.text = MessageEdit(self)
        self.text.setPlaceholderText(tr("Write a message (Ctrl+Enter sends)"))
        self.text.setAccessibleName(tr("Message text"))
        self.text.setTabChangesFocus(True)
        self.text.textChanged.connect(self._changed)
        self.text.send_requested.connect(self._send)
        row.addWidget(self.text, 1)
        side = QVBoxLayout()
        side.setSpacing(4)
        self.sim = QComboBox(self)
        self.sim.setAccessibleName(tr("SIM to send from"))
        self.sim.setToolTip(tr("The SIM the message is sent from"))
        self.sim.hide()
        side.addWidget(self.sim)
        self.send_button = QPushButton(tr("&Send"), self)
        self.send_button.setObjectName("axMessagesSend")
        self.send_button.setDefault(False)
        self.send_button.setAutoDefault(False)
        self.send_button.setToolTip(tr("Send the message (Ctrl+Enter)"))
        self.send_button.clicked.connect(lambda _checked=False: self._send())
        side.addWidget(self.send_button)
        side.addStretch(1)
        row.addLayout(side)
        layout.addLayout(row)
        self.counter = QLabel("", self)
        self.counter.setProperty("role", "muted")
        self.counter.setTextFormat(Qt.TextFormat.PlainText)
        self.counter.setAccessibleName(tr("Characters and parts"))
        self.counter.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        layout.addWidget(self.counter)
        self._fit()
        self._changed()
        QShortcut(QKeySequence("Ctrl+Return"), self.text, self._send,
                  context=Qt.ShortcutContext.WidgetShortcut)

    def set_new(self, new: bool) -> None:
        self.to_row.setVisible(new)

    def set_noting(self, on: bool) -> None:
        """While a send is being noted on disk (its writer thread): the box
        keeps its text and takes no typing and no second Send (N4-M2)."""
        self._noting = bool(on)
        self.text.setReadOnly(self._noting)
        self._changed()

    def set_private(self, on: bool) -> None:
        """Presentation mode: the draft is not shown - its letters are drawn
        in no colour, also under axross's own style sheets, which win over a
        widget's palette (N4-L3); the recipients field shows dots - and the
        counter's tip names no character of it (N3-L6). Typing goes on."""
        self.private = bool(on)
        self.recipients.set_private(on)
        if on and not hasattr(self, "_plain_palette"):
            self._plain_palette = QPalette(self.text.palette())   # (before the sheet)
        self.text.setStyleSheet(PRIVATE_SHEET if on else "")
        palette = self.text.palette()
        if on:
            if not hasattr(self, "_plain_palette"):
                self._plain_palette = QPalette(palette)
            clear = QColor(0, 0, 0, 0)
            for role in (QPalette.ColorRole.Text, QPalette.ColorRole.HighlightedText):
                palette.setColor(role, clear)
            palette.setColor(QPalette.ColorRole.Highlight, clear)
            self.text.setPalette(palette)
            self.text.setToolTip(tr("The text is hidden in the presentation mode."))
        elif hasattr(self, "_plain_palette"):
            self.text.setPalette(self._plain_palette)
            self.text.setToolTip("")
        self._changed()

    def set_sims(self, sims: list[M.Sim]) -> None:
        self.sim.clear()
        for sim in sims:
            self.sim.addItem(sim.label, sim.slot)
        self.sim.setVisible(len(sims) > 1)

    def chosen_sim(self) -> int | None:
        if not self.sim.isVisible() or self.sim.count() == 0:
            return None
        return self.sim.currentData()

    def _fit(self) -> None:
        fm = self.text.fontMetrics()
        lines = max(MIN_LINES, min(MAX_LINES, int(self.text.document().size().height())))
        self.text.setFixedHeight(fm.lineSpacing() * lines + 14)

    def _changed(self) -> None:
        text = self.text.toPlainText()
        info = M.segments(M.normalise_text(text))
        if not text:
            self.counter.setText(tr("GSM-7: 160 characters a part"))
            self.counter.setToolTip("")
        else:
            parts = tr_n(info.segments, "{count} part", "{count} parts", count=format_count(info.segments))
            self.counter.setText(tr("{encoding} · {parts} · {left} left in this part").format(
                encoding=info.encoding, parts=parts, left=format_count(info.left)))
            self.counter.setToolTip(
                "" if getattr(self, "private", False) else
                tr("Sent as UCS-2 (70 characters a part, 67 when split) because of: {chars}")
                .format(chars=" ".join(info.wide)) if info.wide else
                tr("Sent as GSM-7 (160 characters a part, 153 when split; € [ ] { } \\ ^ ~ | count "
                   "twice)"))
        self._fit()
        self.send_button.setEnabled(bool(text.strip()) and self.isEnabled()
                                    and not getattr(self, "_noting", False))

    def _send(self) -> None:
        if self.send_button.isEnabled() and self.text.toPlainText().strip():
            self.send_clicked.emit()

    def message(self) -> str:
        return M.normalise_text(self.text.toPlainText())

    def clear_text(self) -> None:
        self.text.clear()


__all__ = ["ComposeBox", "MessageEdit", "RecipientEdit", "split_recipients"]
