"""Permissions editor (chmod) — reusable widget plus a standalone dialog.

The editor lives in :class:`PermissionsWidget` rather than inline in the
dialog because two callers need it: the standalone
:class:`PermissionsDialog` (Alt+Enter's original behaviour) and the
Permissions tab of :class:`ui.properties_dialog.PropertiesDialog`.
Duplicating a control that writes file modes is exactly how two copies
drift until one of them grants a bit the other does not.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from PyQt6 import sip
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QLabel,
    QLineEdit,
    QMessageBox,
    QVBoxLayout,
    QWidget,
)

from ui.close_corner import add_close_corner
from ui.elided_label import WrapAnywhereLabel
from ui.icon_provider import set_window_icon
from core.i18n import tr
from ui.plain_text import defused, plain_tooltip

if TYPE_CHECKING:
    from core.backend import FileBackend
    from models.file_item import FileItem

log = logging.getLogger(__name__)

#: A chmod, at most (s).
CHMOD_TIMEOUT_S = 120.0

# Owner r/w/x, group r/w/x, others r/w/x — the order the checkbox grid
# is built in, so index i in ``_checks`` maps to ``_MODE_BITS[i]``.
_MODE_BITS = (0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001)

_OCTAL_DIGITS = frozenset("01234567")

#: Shown instead of an editor for a symbolic link.
LINK_NOTE = (
    "This is a symbolic link. Its own permissions cannot be changed, and a "
    "change made here would be applied to the file it points to. Open the "
    "target to change that file's permissions."
)


def _format_octal(mode: int) -> str:
    """Three digits, or four when a setuid/setgid/sticky bit is set."""
    return f"{mode:04o}" if mode & 0o7000 else f"{mode:03o}"


def _value_label(text: str) -> WrapAnywhereLabel:
    """A label for a value from outside: plain text, defused, wrapped at
    any width (a long name has no blank to wrap at), whole as tooltip."""
    shown = defused(text or "")
    label = WrapAnywhereLabel(shown)
    label.setToolTip(plain_tooltip(shown) if len(shown) > 60 else "")
    return label


class PermissionsWidget(QWidget):
    """Checkbox grid + octal field + preview for one file's mode.

    ``apply()`` writes the selection through ``backend.chmod`` and
    returns whether the write succeeded. It is a no-op (returning
    ``True``) when the user did not actually change anything.

    The octal field takes three digits (the rwx bits; the file's own
    setuid/setgid/sticky bits are kept) or four (the full mode, as
    chmod(1) reads it, so ``0755`` clears a setuid bit). Text that is not
    such a mode marks the field invalid: ``is_valid()`` turns false,
    ``validity_changed`` fires, and ``apply()`` refuses to write.

    A symbolic link gets a read-only view: chmod follows the link, so an
    edit here would land on the target, whose mode is not what is shown.
    """

    #: Emitted whenever the selected mode changes, with the new mode.
    mode_changed = pyqtSignal(int)
    #: Emitted when the octal field turns valid (True) or invalid (False).
    validity_changed = pyqtSignal(bool)

    def __init__(
        self,
        backend: FileBackend,
        file_path: str,
        item: FileItem,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self._backend = backend
        self._file_path = file_path
        self._item = item
        self._original_mode = item.permissions
        # The setuid/setgid/sticky bits the next write carries: the
        # file's own until the user types a four-digit mode.
        self._special = self._original_mode & 0o7000
        self._valid = True
        self._build()

    # -- construction ----------------------------------------------------

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        info = QFormLayout()
        # The name, owner and group are the server's text: plain, shown as
        # the pane shows a name (a bidi override is U+FFFD) and wrapped
        # inside the window - a 140-character name made it 1050 px wide,
        # past a 1024x600 screen; the whole value is the tooltip.
        info.addRow(tr("File:"), _value_label(self._item.name))
        info.addRow(tr("Type:"), QLabel(self._item.type_char))
        info.addRow(tr("Owner:"), _value_label(f"{self._item.owner}:{self._item.group}"))
        info.addRow(tr("Current:"), QLabel(
            f"{self._item.mode_str}  ({self._original_mode & 0o7777:04o})"))
        layout.addLayout(info)

        self._link_note = QLabel(tr(LINK_NOTE))
        self._link_note.setWordWrap(True)
        self._link_note.setVisible(self._item.is_link)
        layout.addWidget(self._link_note)

        perm_group = QGroupBox(tr("Permissions"))
        grid = QGridLayout(perm_group)

        for col, header in enumerate(("Read", "Write", "Execute")):
            grid.addWidget(QLabel(tr(header)), 0, col + 1, alignment=Qt.AlignmentFlag.AlignCenter)

        self._checks: list[QCheckBox] = []
        for row_idx, row_name in enumerate(("Owner", "Group", "Others")):
            grid.addWidget(QLabel(tr(row_name)), row_idx + 1, 0)
            for col_idx in range(3):
                cb = QCheckBox()
                cb.setChecked(bool(self._original_mode & _MODE_BITS[row_idx * 3 + col_idx]))
                cb.toggled.connect(self._update_octal)
                grid.addWidget(
                    cb, row_idx + 1, col_idx + 1, alignment=Qt.AlignmentFlag.AlignCenter
                )
                self._checks.append(cb)

        layout.addWidget(perm_group)

        octal_layout = QFormLayout()
        self._octal_edit = QLineEdit(_format_octal(self._original_mode & 0o7777))
        self._octal_edit.setMaxLength(4)
        self._octal_edit.setFixedWidth(80)
        self._octal_edit.textChanged.connect(self._on_octal_changed)
        octal_layout.addRow(tr("Octal:"), self._octal_edit)
        layout.addLayout(octal_layout)

        self._preview = QLabel()
        layout.addWidget(self._preview)
        self._update_preview()

        if self._item.is_link:
            perm_group.setEnabled(False)
            for cb in self._checks:
                cb.setEnabled(False)
            self._octal_edit.setEnabled(False)

    # -- state -----------------------------------------------------------

    def selected_mode(self) -> int:
        """The mode the checkboxes currently describe (low 9 bits)."""
        mode = 0
        for cb, bit in zip(self._checks, _MODE_BITS):
            if cb.isChecked():
                mode |= bit
        return mode

    def full_mode(self) -> int:
        """The mode a write would set: the rwx bits plus setuid/setgid/sticky."""
        return self.selected_mode() | self._special

    def is_valid(self) -> bool:
        """Whether the octal field holds a mode (three or four octal digits)."""
        return self._valid

    def is_modified(self) -> bool:
        """Whether the selection differs from the mode we opened with.

        Compares the full mode including setuid/setgid/sticky: those are
        carried over from the file unless a four-digit mode was typed, so
        a file whose rwx bits are untouched counts as unmodified and
        pressing OK cannot strip a high bit via a chmod the user never
        asked for.
        """
        return self.full_mode() != self._original_mode & 0o7777

    # -- signal handlers -------------------------------------------------

    def _set_valid(self, valid: bool) -> None:
        if valid == self._valid:
            return
        self._valid = valid
        self._octal_edit.setStyleSheet("" if valid else "QLineEdit { border: 1px solid red; }")
        self._octal_edit.setToolTip(
            "" if valid else tr("Enter three or four octal digits (0-7), e.g. 644 or 1777.")
        )
        self.validity_changed.emit(valid)

    def _update_octal(self) -> None:
        mode = self.full_mode()
        self._octal_edit.blockSignals(True)
        self._octal_edit.setText(_format_octal(mode))
        self._octal_edit.blockSignals(False)
        self._set_valid(True)
        self._update_preview()
        self.mode_changed.emit(mode)

    def _on_octal_changed(self, text: str) -> None:
        text = text.strip()
        # Every keystroke lands here, so a partial entry ("17" on the way
        # to "1777") is applied for a moment; the complete value wins,
        # because it is the last call. Four digits are the full mode.
        if not text or len(text) > 4 or not set(text) <= _OCTAL_DIGITS:
            self._set_valid(False)
            return
        mode = int(text, 8)
        if len(text) == 4:
            self._special = mode & 0o7000
        else:
            self._special = self._original_mode & 0o7000

        for cb, bit in zip(self._checks, _MODE_BITS):
            cb.blockSignals(True)
            cb.setChecked(bool(mode & bit))
            cb.blockSignals(False)
        self._set_valid(True)
        self._update_preview()
        self.mode_changed.emit(self.full_mode())

    def _update_preview(self) -> None:
        from models.file_item import permission_string

        mode = self.full_mode()
        perm_str = permission_string(mode)
        self._preview.setText(tr("Preview: {mode}").format(
            mode=f"{self._item.type_char}{perm_str}  ({mode:04o})"))

    # -- action ----------------------------------------------------------

    def apply(self, then=None) -> str | None:
        """Write the selected mode.

        With *then*: in the background (a chmod on a server is a round trip,
        and a wait held every key and click, release review 0.15.186,
        N5-H1), the widget off meanwhile; *then(error)* afterwards - None on
        success or when there was nothing to write, else the error text -
        and None is returned. Without *then* (a test, a caller off the GUI
        thread) it is written here and the same answer returned.

        Deliberately does NOT pop up a message box: this widget is
        embedded in a tab as well as in a dialog, and a reusable control
        that opens its own modal decides for every host how failure is
        presented — besides being untestable without a click.
        Presentation is the caller's job.
        """
        def answer(error):
            if then is not None:
                then(error)
                return None
            return error

        if self._item.is_link:
            if not self.is_modified():
                return answer(None)
            # chmod follows the link: it would rewrite the target's mode.
            return answer(tr("Refusing to change permissions through a symbolic link."))
        if not self._valid:
            return answer(tr("Not an octal mode: {text!r}").format(text=self._octal_edit.text()))
        if not self.is_modified():
            return answer(None)

        new_mode = self.full_mode()
        backend, path = self._backend, self._file_path

        def chmod() -> None:
            backend.chmod(path, new_mode)
            log.info("Changed permissions of %s to %03o", path, new_mode)

        if then is None:
            try:
                chmod()
            except OSError as exc:
                log.error("chmod failed for %s: %s", path, exc)
                return str(exc)
            return None
        from ui import background_task

        keeper = background_task.FocusKeeper(self)  # (the focus back afterwards: N6-H1)
        self.setEnabled(False)
        keeper.disabled()

        def over(error) -> None:
            if not sip.isdeleted(self):
                self.setEnabled(True)
                keeper.restore()
            then(error)

        def failed(exc: BaseException) -> None:
            log.error("chmod failed for %s: %s", path, exc)
            over(str(exc))

        # A chmod cannot be taken back halfway: its Cancel hides the note.
        task = background_task.start(
            self, chmod, lambda _r: over(None), failed=failed, write=True,
            timeout=CHMOD_TIMEOUT_S, text=tr("Changing the permissions…"), title=tr("Permissions"))
        if task is None:
            over(tr("no thread could be started for it"))
        return None


class PermissionsDialog(QDialog):
    """Standalone chmod dialog around :class:`PermissionsWidget`."""

    def __init__(
        self,
        backend: FileBackend,
        file_path: str,
        item: FileItem,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        set_window_icon(self, "lock")
        self.setWindowTitle(tr("Permissions: {name}").format(name=defused(item.name)))
        self.setMinimumWidth(350)

        layout = QVBoxLayout(self)
        self._widget = PermissionsWidget(backend, file_path, item, self)
        layout.addWidget(self._widget)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._apply)
        buttons.rejected.connect(self.reject)
        ok = buttons.button(QDialogButtonBox.StandardButton.Ok)
        self._widget.validity_changed.connect(ok.setEnabled)
        layout.addWidget(buttons)
        add_close_corner(self)

    def _apply(self) -> None:
        def applied(error) -> None:
            if error is None:
                self.accept()
                return
            QMessageBox.critical(self, tr("Permission Error"), tr(
                "Failed to change permissions:\n{error}").format(error=error))

        self._widget.apply(applied)


__all__ = ["PermissionsDialog", "PermissionsWidget"]
