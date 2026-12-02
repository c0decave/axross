"""Batch rename dialog — rename multiple files using pattern/regex."""

from __future__ import annotations

import logging
import re
import uuid
from typing import TYPE_CHECKING

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.path_policy import hidden_sibling_name
from core.server_ops import rename_no_replace, rename_target_taken
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon
from ui.plain_text import as_written
from core.i18n import tr, tr_n

if TYPE_CHECKING:
    from core.backend import FileBackend
    from models.file_item import FileItem

log = logging.getLogger(__name__)

#: A batch of renames, at most: this, and RENAME_SECONDS_EACH a file (s).
RENAME_TIMEOUT_S = 60.0
RENAME_SECONDS_EACH = 5.0


def _validate_leaf_name(name: str, backend=None) -> None:
    """One safe name, by *backend*'s own rules as a transfer checks it
    (a backslash is an ordinary character of a local name on POSIX)."""
    from core.path_policy import BackendPathPolicy, safe_leaf

    if backend is None:
        safe_leaf(name)
    else:
        BackendPathPolicy.for_backend(backend).validate_leaf(name)


def _validate_new_name(name: str, backend=None) -> None:
    """safe_leaf, and no control character at all: safe_leaf lets a TAB
    through (a remote listing may hold one), but a name made here with one
    - a regex template's "\\t" - is a mistake."""
    import unicodedata

    _validate_leaf_name(name, backend)
    bad = sorted({c for c in name if unicodedata.category(c) == "Cc"})
    if bad:
        raise ValueError("name contains control characters: "
                         + ",".join(f"U+{ord(c):04X}" for c in bad))


class BatchRenameDialog(QDialog):
    """Dialog for renaming multiple files using find/replace or regex patterns."""

    def __init__(
        self,
        backend: FileBackend,
        base_path: str,
        items: list[FileItem],
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        set_window_icon(self, "edit")
        self._backend = backend
        self._base_path = base_path
        self._items = items
        self._renamed_paths: list[tuple[str, str, str]] = []

        self.setWindowTitle(tr_n(len(items), "Batch Rename – {n} file", "Batch Rename – {n} files"))
        self.setMinimumWidth(600)
        self.setMinimumHeight(400)
        self._setup_ui()
        add_close_corner(self)

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)

        # Pattern input
        pattern_group = QGroupBox(tr("Rename Pattern"))
        form = QFormLayout(pattern_group)

        self._mode = QComboBox()
        self._mode.addItems([tr("Find & Replace"), tr("Regex")])
        self._mode.currentIndexChanged.connect(self._update_preview)
        form.addRow(tr("Mode:"), self._mode)

        self._find_edit = QLineEdit()
        self._find_edit.setPlaceholderText(tr("Search pattern"))
        self._find_edit.textChanged.connect(self._update_preview)
        form.addRow(tr("Find:"), self._find_edit)

        self._replace_edit = QLineEdit()
        self._replace_edit.setPlaceholderText(tr("Replacement"))
        self._replace_edit.textChanged.connect(self._update_preview)
        form.addRow(tr("Replace:"), self._replace_edit)

        options = QHBoxLayout()
        self._case_sensitive = QCheckBox(tr("Case sensitive"))
        self._case_sensitive.setChecked(True)
        self._case_sensitive.toggled.connect(self._update_preview)
        options.addWidget(self._case_sensitive)

        self._replace_all = QCheckBox(tr("Replace all occurrences"))
        self._replace_all.setChecked(True)
        self._replace_all.toggled.connect(self._update_preview)
        options.addWidget(self._replace_all)
        options.addStretch()
        form.addRow("", options)

        layout.addWidget(pattern_group)

        # Preview table
        preview_group = QGroupBox(tr("Preview"))
        preview_layout = QVBoxLayout(preview_group)

        self._table = QTableWidget(len(self._items), 2)
        self._table.setHorizontalHeaderLabels([tr("Current Name"), tr("New Name")])
        self._table.horizontalHeader().setStretchLastSection(True)
        self._table.verticalHeader().setVisible(False)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionMode(QTableWidget.SelectionMode.NoSelection)

        for row, item in enumerate(self._items):
            self._table.setItem(row, 0, QTableWidgetItem(item.name))
            self._table.setItem(row, 1, QTableWidgetItem(item.name))

        self._table.resizeColumnsToContents()
        preview_layout.addWidget(self._table)

        self._status = QLabel(tr_n(len(self._items), "{n} file selected, 0 will be renamed",
                                   "{n} files selected, 0 will be renamed"))
        preview_layout.addWidget(self._status)

        layout.addWidget(preview_group, stretch=1)

        # Buttons
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._apply)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _compute_new_names(self) -> list[tuple[str, str]]:
        """Return list of (old_name, new_name) pairs."""
        find = self._find_edit.text()
        replace = self._replace_edit.text()
        if not find:
            return [(item.name, item.name) for item in self._items]

        results = []
        is_regex = self._mode.currentIndex() == 1
        flags = 0 if self._case_sensitive.isChecked() else re.IGNORECASE
        count = 0 if self._replace_all.isChecked() else 1

        for item in self._items:
            try:
                if is_regex:
                    new_name = re.sub(find, replace, item.name, count=count, flags=flags)
                else:
                    if self._case_sensitive.isChecked():
                        if self._replace_all.isChecked():
                            new_name = item.name.replace(find, replace)
                        else:
                            new_name = item.name.replace(find, replace, 1)
                    else:
                        # Case-insensitive find & replace. The replacement
                        # as written, not a template: "C:\temp" made a TAB.
                        pattern = re.escape(find)
                        new_name = re.sub(pattern, lambda _m: replace, item.name,
                                          count=count, flags=flags)
            except re.error:
                new_name = item.name
            results.append((item.name, new_name))
        return results

    def _unique_temp_path(self, old_name: str) -> str:
        for _ in range(32):
            temp_name = hidden_sibling_name(old_name, f".rename-{uuid.uuid4().hex[:12]}")
            temp_path = self._backend.join(self._base_path, temp_name)
            if not self._backend.exists(temp_path):
                return temp_path
        raise OSError(f"Could not allocate a unique temp name for {old_name!r}")

    def _recovery_path(self, old_name: str) -> str:
        """Return a free visible ``name (n).ext`` path next to *old_name*."""
        stem, dot, ext = old_name.rpartition(".")
        if not stem:  # no extension, or a dot file such as ".bashrc"
            stem, dot, ext = old_name, "", ""
        for n in range(1, 1000):
            candidate = f"{stem} ({n}){dot}{ext}"
            path = self._backend.join(self._base_path, candidate)
            if not self._backend.exists(path):
                return path
        raise OSError(f"No free recovery name for {old_name!r}")

    def _roll_back(self, old_name: str, temp_path: str) -> str:
        """Move a staged entry back out of its hidden temporary name.

        The original name is preferred. When another entry of the same
        batch has taken it already (a chain such as ``a -> b, b -> c``),
        the entry goes to a visible ``name (n)`` path instead. Returns a
        note for the error report when the entry did not get its
        original name back, so the user can find it.
        """
        rollback_path = self._backend.join(self._base_path, old_name)
        try:
            # No-replace: an entry another program saved under the name
            # after a check is refused, not replaced (core.server_ops).
            try:
                rename_no_replace(self._backend, temp_path, rollback_path)
                return ""
            except FileExistsError:
                log.error("Batch rename rollback target already exists: %s", rollback_path)
            for _attempt in range(8):
                recovery_path = self._recovery_path(old_name)
                try:
                    rename_no_replace(self._backend, temp_path, recovery_path)
                    break
                except FileExistsError:
                    continue  # taken since _recovery_path looked
            else:
                raise OSError(f"No free recovery name for {old_name!r}")
        except OSError as exc:
            log.error("Batch rename rollback failed for %s: %s", temp_path, exc)
            return tr("left as {path}").format(path=temp_path)
        return tr("kept as {path}").format(path=recovery_path)

    def _update_preview(self) -> None:
        pairs = self._compute_new_names()
        changed = 0
        for row, (old, new) in enumerate(pairs):
            item = QTableWidgetItem(new)
            if new != old:
                item.setForeground(Qt.GlobalColor.blue)
                changed += 1
            self._table.setItem(row, 1, item)
        self._status.setText(tr_n(len(self._items), "{n} file selected, {changed} will be renamed",
                                   "{n} files selected, {changed} will be renamed", changed=changed))

    def _apply(self) -> None:
        pairs = self._compute_new_names()
        to_rename = [(old, new) for old, new in pairs if old != new]

        if not to_rename:
            self.accept()
            return

        # Check for conflicts (duplicate new names)
        new_names = [new for _, new in to_rename]
        if len(new_names) != len(set(new_names)):
            QMessageBox.warning(self, tr("Conflict"), tr("Some new names are duplicates. Fix the pattern."))
            return

        selected_old_names = {old for old, _ in to_rename}
        for old_name, new_name in to_rename:
            try:
                _validate_leaf_name(old_name, self._backend)
                _validate_new_name(new_name, self._backend)
            except ValueError as exc:
                QMessageBox.warning(
                    self,
                    tr("Invalid Name"),
                    tr("Refusing unsafe rename '{old_name}' -> '{new_name}':\n{exc}").format(old_name=old_name, new_name=new_name, exc=exc),
                )
                return

        # The server's part in the background (ui.background_task): five or
        # so round trips a file - a thousand remote files take minutes, and a
        # wait held every key and click meanwhile (release review 0.15.186,
        # N5-H1). The dialog is off and says how far it is; the rest of
        # axross takes input. It cannot be cancelled halfway - the batch is
        # never left half staged under its temporary names: the note's
        # Cancel says so, and its end is said either way.
        from PyQt6.QtCore import QTimer

        from ui import background_task

        progress = {"done": 0, "total": len(to_rename), "phase": "Checking"}
        ticker = QTimer(self)
        ticker.setInterval(150)
        ticker.timeout.connect(lambda: self._status.setText(
            tr("{phase} {done} of {total}…").format(
                phase=tr(progress["phase"]), done=progress["done"], total=progress["total"])))
        ticker.start()
        self._running = True
        keeper = background_task.FocusKeeper(self)  # (the focus back afterwards: N6-H1)
        for child in self.findChildren(QWidget):
            if child is not self._status and child.parentWidget() is self:
                child.setEnabled(False)
        keeper.disabled()

        def over() -> None:
            ticker.stop()
            self._running = False
            for child in self.findChildren(QWidget):
                if child.parentWidget() is self:
                    child.setEnabled(True)
            keeper.restore()

        def ended(outcome) -> None:
            over()
            self._renamed(outcome)

        def failed(exc: BaseException) -> None:
            over()
            if isinstance(exc, TimeoutError):
                text = tr("The renames did not end within {seconds} s; they go on in the "
                          "background and their end is said when it comes.").format(
                    seconds=f"{timeout:g}")
            else:
                text = tr("The renames stopped: {error}").format(error=exc)
            QMessageBox.warning(self, tr("Rename Errors"), as_written(text))
            self._update_preview()

        timeout = RENAME_TIMEOUT_S + RENAME_SECONDS_EACH * len(to_rename)
        task = background_task.start(
            self, lambda: self._rename_all(to_rename, selected_old_names, progress), ended,
            failed=failed, write=True, cancellable=False, timeout=timeout,
            text=tr("Renaming {n} entries…").format(n=len(to_rename)), title=tr("Batch Rename"))
        if task is None:
            over()

    def _renamed(self, outcome) -> None:
        if outcome[0] == "conflict":
            QMessageBox.warning(
                self,
                tr("Conflict"),
                as_written(tr("Target '{name}' already exists and is not part of the rename "
                              "set.").format(name=outcome[1])),
            )
            self._update_preview()
            return
        _kind, renamed, errors = outcome
        self._tags_follow(self._renamed_paths)
        if errors:
            QMessageBox.warning(
                self,
                tr("Rename Errors"),
                as_written(tr("Renamed {renamed}, failed {n}:\n").format(
                    renamed=renamed, n=len(errors)) + "\n".join(errors[:10])),
            )
        self.accept()

    def reject(self) -> None:
        if getattr(self, "_running", False):
            return  # (the renames run: the dialog closes once they have ended)
        super().reject()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt
        if getattr(self, "_running", False):
            event.ignore()
            return
        super().closeEvent(event)

    def _tags_follow(self, moves: list[tuple[str, str, str]]) -> None:
        """The tags of each renamed entry (and of everything below a
        renamed folder) move to its new name - by way of its temporary
        name, as the files did: one after the other, x -> xx while
        xx -> xxx handed x's tags on to xxx."""
        from core import tags as T

        backend_name = getattr(self._backend, "name", "")
        try:
            store = T.store()
            index = store.tagged_index(backend_name)
            moves = [m for m in moves if index.has_tags_under(m[0])]
            if not moves:
                return
            with store.batch():
                for old_path, temp_path, _new_path in moves:
                    store.rename_path(backend_name, old_path, temp_path)
                for _old_path, temp_path, new_path in moves:
                    store.rename_path(backend_name, temp_path, new_path)
        except OSError as exc:  # tags.json not writable: the renames stand
            log.warning("Tags could not follow the batch rename: %s", exc)

    def _rename_all(self, to_rename, selected_old_names, progress) -> tuple:
        """On a worker: ("conflict", name) before anything moved when a new
        name is taken by an entry outside the set; else ("done", renamed,
        errors) - each entry staged under a hidden temporary name first,
        then given its new one (a chain a -> b, b -> c works)."""
        for old_name, new_name in to_rename:
            new_path = self._backend.join(self._base_path, new_name)
            old_path = self._backend.join(self._base_path, old_name)
            # Case-aware: on a case-insensitive backend "Report.txt" for
            # "report.txt" finds the file itself, not another one.
            if new_name not in selected_old_names and rename_target_taken(
                self._backend, old_path, new_path
            ):
                return ("conflict", new_name)

        errors = []
        renamed = 0
        staged: list[tuple[str, str, str]] = []
        # (old path, temporary path, new path) of each entry renamed: its
        # tags follow (_tags_follow), on the GUI thread.
        self._renamed_paths = []
        progress["phase"] = "Preparing"
        for done, (old_name, new_name) in enumerate(to_rename, 1):
            old_path = self._backend.join(self._base_path, old_name)
            try:
                temp_path = self._unique_temp_path(old_name)
                self._backend.rename(old_path, temp_path)
                staged.append((old_name, new_name, temp_path))
            except OSError as e:
                log.error("Batch rename staging failed: %s -> %s: %s", old_name, new_name, e)
                errors.append(f"{old_name}: {e}")
            progress["done"] = done
        # Renaming counts each entry once more; one that failed staging is
        # done already.
        progress["phase"], progress["done"] = "Renaming", len(to_rename) - len(staged)

        for old_name, new_name, temp_path in staged:
            new_path = self._backend.join(self._base_path, new_name)
            try:
                # Not "exists? then rename": a file another program saves
                # under the new name in between was replaced (LocalFS
                # os.rename, SFTP posix-rename) - lost.
                try:
                    rename_no_replace(self._backend, temp_path, new_path)
                except FileExistsError as exc:
                    raise OSError(f"target already exists: {new_name}") from exc
                renamed += 1
                self._renamed_paths.append(
                    (self._backend.join(self._base_path, old_name), temp_path, new_path))
                log.info("Batch rename: %s -> %s", old_name, new_name)
            except OSError as e:
                log.error("Batch rename finalize failed: %s -> %s: %s", old_name, new_name, e)
                errors.append(f"{old_name}: {e}")
                note = self._roll_back(old_name, temp_path)
                if note:
                    errors[-1] += f" ({note})"
            progress["done"] += 1
        return ("done", renamed, errors)
