"""Placeholder for a remote pane that came back from a saved session.

A restored layout never connects by itself: a file pane or a terminal of a
saved connection profile comes back as this placeholder, in its old place,
with a Reconnect button. Reconnect hands the profile to the main window,
which connects it exactly like opening the profile does.
"""

from __future__ import annotations

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from core.i18n import tr

#: The two kinds of pane a placeholder can stand for.
KIND_PANE = "pane"
KIND_TERMINAL = "terminal"


class DisconnectedPanePlaceholder(QWidget):
    """Stands in for a remote file pane (``kind="pane"``) or a profile
    terminal (``kind="terminal"``) until the user reconnects it."""

    reconnect_requested = pyqtSignal()
    close_requested = pyqtSignal()

    def __init__(
        self,
        kind: str,
        profile_name: str,
        path: str = "",
        *,
        profile_known: bool = True,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        if kind not in (KIND_PANE, KIND_TERMINAL):
            raise ValueError(f"unknown placeholder kind: {kind!r}")
        self.kind = kind
        self.profile_name = profile_name
        self.path = path
        self.setMinimumWidth(220)
        self.setMinimumHeight(120)

        frame = QFrame(self)
        frame.setFrameShape(QFrame.Shape.Box)
        frame.setObjectName("axPaneBorder")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(frame)

        layout = QVBoxLayout(frame)
        header = QHBoxLayout()
        # Plain text: the profile name and the path come from session.json
        # and must never be read as rich text.
        self._title = QLabel(tr("Not connected – {name}").format(name=profile_name))
        self._title.setTextFormat(Qt.TextFormat.PlainText)
        font = self._title.font()
        font.setBold(True)
        self._title.setFont(font)
        header.addWidget(self._title)
        header.addStretch()
        close_btn = QPushButton("✕")  # ✕
        close_btn.setFixedSize(22, 22)
        close_btn.setToolTip(tr("Close this pane"))
        close_btn.setAccessibleName(tr("Close this pane"))
        close_btn.clicked.connect(self.close_requested.emit)
        header.addWidget(close_btn)
        layout.addLayout(header)

        what = tr("Terminal") if kind == KIND_TERMINAL else tr("Folder")
        detail = f"{what}: {path}" if path else what
        self._detail = QLabel(detail)
        self._detail.setTextFormat(Qt.TextFormat.PlainText)
        self._detail.setWordWrap(True)
        layout.addWidget(self._detail)

        self._note = QLabel("")
        self._note.setTextFormat(Qt.TextFormat.PlainText)
        self._note.setWordWrap(True)
        layout.addWidget(self._note)
        if not profile_known:
            self.set_note(tr("The profile '{name}' no longer exists.").format(name=profile_name))

        self.reconnect_button = QPushButton(tr("Reconnect"))
        self.reconnect_button.setToolTip(
            tr("Connect '{name}' and open it here").format(name=profile_name))
        self.reconnect_button.clicked.connect(self.reconnect_requested.emit)
        # While it connects in the background (a restored session): Cancel.
        self.cancel_button = QPushButton(tr("Cancel"))
        self.cancel_button.setToolTip(tr("Stop connecting '{name}'").format(name=profile_name))
        self.cancel_button.clicked.connect(self._cancel)
        self.cancel_button.hide()
        self._on_cancel = None
        row = QHBoxLayout()
        row.addStretch()
        row.addWidget(self.reconnect_button)
        row.addWidget(self.cancel_button)
        row.addStretch()
        layout.addStretch()
        layout.addLayout(row)
        layout.addStretch()

    def title_text(self) -> str:
        return self._title.text()

    def rename_profile(self, name: str) -> None:
        """The profile was renamed (Connection dialog): show and keep *name*."""
        self.profile_name = name
        self._title.setText(tr("Not connected – {name}").format(name=name))
        self.reconnect_button.setToolTip(
            tr("Connect '{name}' and open it here").format(name=name))

    def set_note(self, text: str) -> None:
        self._note.setText(text)

    def set_connecting(self, connecting: bool, on_cancel=None) -> None:
        """Connecting in the background: Cancel instead of Reconnect
        (*on_cancel()* on a click)."""
        self._on_cancel = on_cancel if connecting else None
        self.cancel_button.setVisible(connecting)
        self.reconnect_button.setVisible(not connecting)

    def connecting(self) -> bool:
        return self.cancel_button.isVisibleTo(self)

    def _cancel(self) -> None:
        cancel, self._on_cancel = self._on_cancel, None
        if cancel is not None:
            cancel()

    def deleteLater(self) -> None:  # noqa: N802 - Qt override
        """Its Python side kept until Qt has deleted it (ui.qt_lifetime)."""
        from ui.qt_lifetime import keep_until_destroyed

        keep_until_destroyed(self)
        super().deleteLater()

    def serialize(self) -> dict:
        """The session entry of the pane this placeholder stands for, so a
        layout saved before reconnecting still holds it."""
        if self.kind == KIND_TERMINAL:
            # (its shell's history mode and display, when the session kept them)
            entry = {"type": "terminal", "profile": self.profile_name,
                     **getattr(self, "keeps", {})}
            if self.path:
                entry["cwd"] = self.path  # the folder its shell is sent to
            return entry
        return {"type": "pane", "profile": self.profile_name, "path": self.path or "/"}


__all__ = ["KIND_PANE", "KIND_TERMINAL", "DisconnectedPanePlaceholder"]
