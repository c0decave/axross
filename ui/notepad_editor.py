"""Open in Notepad in axross's editors: the File, text and tab menus of the
editor window and the single-file editor. Imported by axross's main window;
the editors know nothing of it (ui.editor_window.window_hooks), so that
axross-markdown's export does not take it along.
"""

from __future__ import annotations

from PyQt6 import sip
from PyQt6.QtCore import QObject, Qt
from PyQt6.QtGui import QAction
from PyQt6.QtWidgets import QMessageBox, QPushButton

from core import notepad as NP
from core.i18n import tr
from ui import editor_window as EW
from ui import notepad_icon  # noqa: F401 - registers icon("notepad")
from ui import notepad_launch, text_editor
from ui.icon_provider import icon
from ui.menu_tips import set_enabled
from ui.plain_text import as_written


def caret(edit) -> tuple[int, int]:
    """(line, column) of *edit*'s caret, from 1, the column in characters
    (Qt counts in UTF-16 units)."""
    cursor = edit.textCursor()
    before = cursor.block().text().encode("utf-16-le", "surrogatepass")[:2 * cursor.positionInBlock()]
    return cursor.blockNumber() + 1, len(before.decode("utf-16-le", "replace")) + 1


def _entry(menu, slot) -> QAction:
    action = menu.addAction(icon("notepad"), tr("Open in Notepa&d"))
    action.setObjectName("axEditorNotepadAction")
    action.triggered.connect(lambda _checked=False: slot())
    return action


def _common_refusal(backend, path: str) -> str:
    """Why *backend*'s *path* cannot go to notepad, "" when it can. Asked as
    menus open: nothing here asks the file system."""
    if not NP.is_own_disk(backend):
        return tr("This file is not on your disk: notepad could not save it back to "
                  "the server.")
    if notepad_launch.is_temporary_copy(path, resolve=False):
        return notepad_launch.temporary_text()
    return ""


def _ask_about_changes(parent, name: str, can_save: bool) -> str:
    """"save", "disk" or "" (cancelled) for a text with unsaved changes."""
    box = QMessageBox(QMessageBox.Icon.Question, tr("Open in Notepad"), as_written(tr(
        "{name} has unsaved changes. Notepad reads the file on disk.").format(name=name)),
        parent=parent)
    save = None
    if can_save:
        save = box.addButton(tr("Save and Open"), QMessageBox.ButtonRole.AcceptRole)
    disk = box.addButton(tr("Open Saved Version"), QMessageBox.ButtonRole.ActionRole)
    box.setDefaultButton(box.addButton(QMessageBox.StandardButton.Cancel))
    box.exec()
    chosen = box.clickedButton()
    box.deleteLater()
    if save is not None and chosen is save:
        return "save"
    return "disk" if chosen is disk else ""


class WindowEntries(QObject):
    """The entries of one editor window (window.notepad)."""

    def __init__(self, window) -> None:
        super().__init__(window)
        self.window = window
        menu = window.file_menu
        #: The File menu's entry, after Reload.
        self.action = _entry(menu, lambda: self.open(window.current_tab()))
        menu.removeAction(self.action)
        actions = menu.actions()
        menu.insertAction(actions[actions.index(window.reload_action) + 1], self.action)
        menu.setToolTipsVisible(True)
        menu.aboutToShow.connect(self.sync)
        window.menu_extras.append(self.add_to)

    def sync(self) -> None:
        self._sync(self.action, self.window.current_tab())

    def _sync(self, action: QAction, tab) -> None:
        reason = self.refusal(tab)
        set_enabled(action, not reason, reason)

    def add_to(self, menu, tab) -> None:
        """The entry in *tab*'s right-click menus."""
        menu.setToolTipsVisible(True)
        self._sync(_entry(menu, lambda: self.open(tab)), tab)

    def refusal(self, tab) -> str:
        """Why *tab* cannot go to notepad, "" when it can."""
        if tab is None:
            return tr("No file is open.")
        if not notepad_launch.allowed():
            return tr("The security mode does not allow other programs.")
        if tab.loading:
            return tr("The file is still being read.")
        if tab.untitled:
            return ""  # (saved first)
        return _common_refusal(tab.backend, tab.path)

    def open(self, tab) -> None:
        """*tab*'s file in axross-notepad, at the caret. Unsaved changes are
        asked about first: nothing is written without that answer, and the
        tab stays open."""
        window = self.window
        reason = self.refusal(tab)
        if reason:
            window.statusBar().showMessage(reason, 6000)
            return
        if window._is_busy(tab):  # noqa: SLF001 - the window's own entries
            return

        def launch() -> None:
            # (again: Save As may have gone to a place notepad cannot have)
            refused = self.refusal(tab)
            if refused:
                window.statusBar().showMessage(refused, 6000)
                return
            notepad_launch.start(window, [tab.path], position=caret(tab.editor),
                                 refuse_temporary=True)

        def saved(ok: bool) -> None:
            if ok and not window._gone(tab):  # noqa: SLF001
                launch()

        if tab.untitled:
            box = QMessageBox(QMessageBox.Icon.Question, tr("Open in Notepad"), as_written(tr(
                "{name} has no file yet. Save it first?").format(name=tab.name)), parent=window)
            save = box.addButton(tr("Save As…"), QMessageBox.ButtonRole.AcceptRole)
            box.setDefaultButton(box.addButton(QMessageBox.StandardButton.Cancel))
            box.exec()
            chosen = box.clickedButton()
            box.deleteLater()
            if chosen is save:
                window.save_as(tab, done=saved)
            return
        if not tab.is_modified():
            launch()
            return
        answer = _ask_about_changes(window, tab.name, not tab.read_only)
        if answer == "save":
            window.save_tab(tab, done=saved)
        elif answer == "disk":
            launch()


class DialogEntries(QObject):
    """The single-file editor's button and right-click entry (dialog.notepad)."""

    def __init__(self, dialog) -> None:
        super().__init__(dialog)
        self.dialog = dialog
        self.button = QPushButton(icon("notepad"), tr("Open in Notepad"))
        self.button.setObjectName("axDialogNotepadButton")
        self.button.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.button.setAutoDefault(False)
        self.button.clicked.connect(lambda _checked=False: self.open())
        dialog._buttons.insertWidget(2, self.button)  # noqa: SLF001 - after Save and Reload
        edit = dialog._editor  # noqa: SLF001
        edit.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        edit.customContextMenuRequested.connect(self._show_menu)

    def menu(self):
        """The text's right-click menu: Qt's own, and the entry."""
        menu = self.dialog._editor.createStandardContextMenu()  # noqa: SLF001
        menu.addSeparator()
        menu.setToolTipsVisible(True)
        action = _entry(menu, self.open)
        reason = self.refusal()
        set_enabled(action, not reason, reason)
        return menu

    def _show_menu(self, pos) -> None:
        menu = self.menu()
        menu.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        menu.popup(self.dialog._editor.viewport().mapToGlobal(pos))  # noqa: SLF001

    def refusal(self) -> str:
        dialog = self.dialog
        if not notepad_launch.allowed():
            return tr("The security mode does not allow other programs.")
        if dialog.loading or not dialog.loaded:
            return tr("The file is still being read.")
        return _common_refusal(dialog._backend, dialog._file_path)  # noqa: SLF001

    def open(self) -> None:
        dialog = self.dialog
        reason = self.refusal()
        if reason:
            dialog._status_label.setText(reason)  # noqa: SLF001
            return
        if dialog._saving:  # noqa: SLF001
            return

        def launch() -> None:
            notepad_launch.start(dialog, [dialog._file_path],  # noqa: SLF001
                                 position=caret(dialog._editor), refuse_temporary=True)  # noqa: SLF001

        def saved(ok: bool) -> None:
            if ok and not sip.isdeleted(dialog):
                launch()

        if not dialog._modified:  # noqa: SLF001
            launch()
            return
        answer = _ask_about_changes(dialog, dialog._file_path,  # noqa: SLF001
                                    not dialog._was_read_only)  # noqa: SLF001
        if answer == "save":
            dialog.save_then(saved)
        elif answer == "disk":
            launch()


def _add_to_window(window) -> None:
    if EW.program_name() == "axross":
        window.notepad = WindowEntries(window)


def _add_to_dialog(dialog) -> None:
    if EW.program_name() == "axross":
        dialog.notepad = DialogEntries(dialog)


EW.window_hooks.append(_add_to_window)
text_editor.dialog_hooks.append(_add_to_dialog)
