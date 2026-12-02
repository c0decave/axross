"""A phone in fastboot (the bootloader or fastbootd) and a phone in
recovery's sideload mode, as panels of the Android Devices window
(ui.android_hub). The commands are core.fastboot's.

**Fastboot** - three tabs:

* *Overview*: the mode, the product, the serial, the bootloader lock,
  secure boot, the slots, the bootloader and baseband versions, the
  battery; Reboot (Android, bootloader, fastbootd, recovery, EDL),
  Set Active (A/B), the lock commands (``flashing unlock / lock /
  unlock_critical / lock_critical``, ``oem unlock / lock``) and Check
  Unlock Ability;
* *Partitions*: the partitions the phone names; Flash Image…, Boot
  Image…, Erase…, Format…;
* *Variables*: every ``getvar all`` variable, filtered.

**Sideload** - ``adb sideload`` of an OTA package with its progress, and
Reboot.

Safety: nothing changes the phone without a confirmation naming the
phone (product + serial), the partition and what happens
(:class:`DangerDialog`). Unlock and lock (they wipe the phone), erase and
format (any partition), flashing a firmware or boot-chain partition
(core.fastboot.FIRMWARE_PARTITIONS) and an image that does not look right
want the serial typed. An image is checked first (core.fastboot.check_image:
missing, empty, a zip, larger than the partition are refused), and a change
is refused when the phones in fastboot are not those the user chose from
(Fastboot.ensure_unchanged). Every command runs on a worker thread
(ui.scan_job) with Stop; the paranoid security mode turns the changes off.
"""

from __future__ import annotations

import logging
import os
import threading

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core import fastboot as F
from core.i18n import tr, tr_n
from ui.scan_job import BusyStrip, ScanJob

log = logging.getLogger(__name__)


def _changes_allowed() -> bool:
    from core.security_mode import current_policy

    return bool(current_policy().allow_remote_exec)


PARANOID_TEXT = "The paranoid security mode turns changes on a device off."


def _size(count: int | None) -> str:
    if count is None:
        return "–"
    value = float(count)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{count} B"


def _error_text(exc: BaseException) -> str:
    if isinstance(exc, F.ToolError):
        if exc.kind == "changed":
            return tr("Nothing was done: the phones attached changed since you chose this one. "
                      "Look at the list again and choose once more.")
        if exc.kind == "identity":
            return tr("Nothing was done: the phone is no longer what the question named (another "
                      "phone with its serial, or another mode or lock state). It is read again.")
        if exc.kind == "duplicate":
            return tr("Nothing was done: two phones answer with this serial, and fastboot would "
                      "reach whichever it finds first. Unplug all but one.")
        if exc.kind == "refused":
            return tr("Not done: {why}").format(why=str(exc))
        if exc.kind == "gone":
            return tr("The phone is no longer in fastboot (unplugged or restarting).")
        if exc.kind == "missing":
            return tr("The program is not installed: {why}").format(why=str(exc))
        if exc.kind == "timeout":
            return tr("The phone gave no answer in time: {why}").format(why=str(exc))
        return tr("The phone refused: {why}").format(why=str(exc))
    from core.user_errors import describe

    return describe(exc)


def _cell(text) -> QTableWidgetItem:
    item = QTableWidgetItem("" if text is None else str(text))
    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
    return item


def _notes(notes) -> str:
    """The image check's sentences in the interface language."""
    return " ".join(n.text(tr) if isinstance(n, F.Note) else tr(str(n)) for n in notes)


def _yes_no(value: bool | None) -> str:
    return tr("unknown") if value is None else tr("yes") if value else tr("no")


# ---------------------------------------------------------------------------
# The confirmation
# ---------------------------------------------------------------------------

class DangerDialog(QDialog):
    """What is about to happen to which phone: the phone, the partition,
    the file, the consequence; Cancel is the default. With *confirm_word*
    the go-ahead button stays off until that word (the serial) is typed."""

    def __init__(self, parent: QWidget | None, title: str, action: str, *, device: str,
                 consequence: str, partition: str = "", file: str = "",
                 confirm_word: str = "", go_text: str = "") -> None:
        super().__init__(parent)
        from ui.close_corner import add_close_corner
        from ui.icon_provider import set_window_icon
        from ui.plain_text import set_plain

        set_window_icon(self, "shield")
        self.setWindowTitle(title)
        self.confirm_word = confirm_word
        layout = QVBoxLayout(self)
        head = set_plain(QLabel(self), action)
        head.setWordWrap(True)
        font = head.font()
        font.setBold(True)
        head.setFont(font)
        layout.addWidget(head)
        form = QFormLayout()
        for label, value in ((tr("Phone"), device), (tr("Partition"), partition),
                             (tr("File"), file)):
            if value:
                shown = set_plain(QLabel(self), value)
                shown.setWordWrap(True)
                shown.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                form.addRow(label, shown)
        layout.addLayout(form)
        self.consequence = set_plain(QLabel(self), consequence)
        self.consequence.setWordWrap(True)
        self.consequence.setProperty("role", "warning")
        layout.addWidget(self.consequence)
        self.typed: QLineEdit | None = None
        if confirm_word:
            ask = set_plain(QLabel(self), tr("Type {word} to go ahead:").format(word=confirm_word))
            ask.setWordWrap(True)
            layout.addWidget(ask)
            self.typed = QLineEdit(self)
            self.typed.setObjectName("axDangerConfirmWord")
            self.typed.textChanged.connect(lambda _t: self._sync())
            layout.addWidget(self.typed)
        buttons = QDialogButtonBox(self)
        self.go = buttons.addButton(go_text or tr("Go Ahead"), QDialogButtonBox.ButtonRole.AcceptRole)
        self.go.setObjectName("axDangerGo")
        self.go.setAutoDefault(False)
        cancel = buttons.addButton(QDialogButtonBox.StandardButton.Cancel)
        cancel.setDefault(True)
        cancel.setFocus()
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self._sync()
        add_close_corner(self)
        self.resize(520, self.sizeHint().height())

    def _sync(self) -> None:
        self.go.setEnabled(self.typed is None or self.typed.text().strip() == self.confirm_word)

    def accept(self) -> None:  # noqa: D102 - never without the word
        if self.typed is not None and self.typed.text().strip() != self.confirm_word:
            return
        super().accept()


def confirm_stop(parent) -> bool:
    """Whether a change that writes to a phone may be stopped (or its
    window closed): *Keep Waiting* is the default."""
    box = QMessageBox(QMessageBox.Icon.Warning, tr("Stop the Change?"),
                      tr("A change is being written to the phone. Stopping it now can leave a "
                         "partition half written and the phone unable to start until it is "
                         "written again."), QMessageBox.StandardButton.NoButton, parent)
    keep = box.addButton(tr("Keep Waiting"), QMessageBox.ButtonRole.RejectRole)
    stop = box.addButton(tr("Stop Anyway"), QMessageBox.ButtonRole.DestructiveRole)
    box.setDefaultButton(keep)
    box.setEscapeButton(keep)
    box.exec()
    return box.clickedButton() is stop


def confirm_quit(parent, waiting: int = 0) -> bool:
    """Whether axross may quit while a change writes to a phone - leaving
    the change to finish on its own (*waiting*: changes still in their
    checks, which then do not start): *Keep Waiting* is the default."""
    text = tr("A flash, an erase or another change is being written to a phone. Quit now and "
              "it goes on without axross until it is done – do not unplug the phone or switch "
              "it off before it has restarted or says it is done. The next start says how it "
              "ended.")
    if waiting:
        text += "\n\n" + tr_n(waiting, "{n} change is still checking the phone: it does not "
                                         "start if you quit now.",
                               "{n} changes are still checking the phone: they do not start if "
                               "you quit now.")
    box = QMessageBox(QMessageBox.Icon.Warning, tr("A Change Is Written to a Phone"), text,
                      QMessageBox.StandardButton.NoButton, parent)
    keep = box.addButton(tr("Keep Waiting"), QMessageBox.ButtonRole.RejectRole)
    leave = box.addButton(tr("Quit, Let It Finish"), QMessageBox.ButtonRole.DestructiveRole)
    box.setDefaultButton(keep)
    box.setEscapeButton(keep)
    box.exec()
    return box.clickedButton() is leave


def confirm_server_start(parent) -> bool:
    """Whether the platform tools' adb may start an adb server (none runs):
    No is the default."""
    box = QMessageBox(QMessageBox.Icon.Warning, tr("Start an adb Server?"),
                      tr("No adb server runs on this computer. The platform tools' adb starts "
                         "one for this, and that server takes every phone axross reaches "
                         "directly over USB: their panes lose the connection until they "
                         "connect again (through the server then)."),
                      QMessageBox.StandardButton.NoButton, parent)
    cancel = box.addButton(QMessageBox.StandardButton.Cancel)
    go = box.addButton(tr("Start the Server"), QMessageBox.ButtonRole.AcceptRole)
    box.setDefaultButton(cancel)
    box.setEscapeButton(cancel)
    box.exec()
    return box.clickedButton() is go


def confirm_danger(parent, title: str, action: str, **kw) -> bool:
    """Whether the user lets *action* go ahead (:class:`DangerDialog`); the
    paranoid mode says no at once."""
    if not _changes_allowed():
        QMessageBox.information(parent, title, tr(PARANOID_TEXT))
        return False
    return DangerDialog(parent, title, action, **kw).exec() == QDialog.DialogCode.Accepted


# ---------------------------------------------------------------------------
# A panel: one job, a progress bar, a note
# ---------------------------------------------------------------------------

class _Panel(QWidget):
    def __init__(self, hub, serial: str) -> None:
        super().__init__(hub)
        self.hub = hub
        self.serial = serial
        self.present = True
        self.job = ScanJob(self, formatter=self._format)
        # The strip first: a command that starts the next one from its
        # result (check the image, then flash it) must find the strip
        # hidden already, not have it hidden after the next one started.
        self.strip = BusyStrip(self.job, self, cancel_text=tr("Stop"))
        # Stop asks first while a change writes to the phone.
        self.strip.cancel_button.clicked.disconnect()
        self.strip.cancel_button.clicked.connect(lambda _checked=False: self.stop())
        self.job.finished.connect(self._finished)
        self._done = None
        self._stopped_text = ""
        self._busy_text = ""
        #: A change that writes to the phone runs (flash, erase, format,
        #: lock / unlock, set_active, sideload): stopping it asks first.
        self.writing = False
        #: Set when axross quits while a change writes: the program is left
        #: to finish on its own (never ended mid-write).
        self._detached = threading.Event()
        self._run_id = 0
        #: Whether the change of this run has started its program; set under
        #: the lock, so axross quitting either leaves it to finish or keeps it
        #: from starting - never half of each.
        self._start_lock = threading.Lock()
        self._change_started = False
        self._not_to_start = False
        self.layout_ = QVBoxLayout(self)
        self.progress = QProgressBar(self)
        self.progress.setRange(0, 100)
        self.progress.setVisible(False)
        self.note = QLabel("", self)
        self.note.setWordWrap(True)
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        self.note.setProperty("role", "muted")
        self.note.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.change_buttons: list[QPushButton] = []

    def finish_layout(self) -> None:
        self.layout_.addWidget(self.progress)
        self.layout_.addWidget(self.note)
        self.layout_.addWidget(self.strip)
        if not _changes_allowed():
            for button in self.change_buttons:
                button.setEnabled(False)
                button.setToolTip(tr(PARANOID_TEXT))

    def _format(self, state: dict) -> str:
        line = state.get("path") or ""
        percent = state.get("scanned", -1)
        if isinstance(percent, int) and 0 <= percent <= 100:
            self.progress.setVisible(True)
            self.progress.setValue(percent)
        text = self._busy_text or tr("Asking the phone…")
        return f"{text} – {line}" if line else text

    def run(self, work, done, *, busy: str = "", stopped: str = "", writes: bool = False) -> bool:
        """``work(cancel, line, percent)`` off the GUI thread, ``done(value)``
        on it. False (nothing started) while the last one still runs.
        *writes*: the call changes the phone (Stop and closing ask first)."""
        if self.job.running:
            self.note.setText(tr("The phone is still busy with the last command."))
            return False
        self._run_id += 1
        with self._start_lock:
            self._change_started = False
            self._not_to_start = False
        self._detached = threading.Event()
        detached = self._detached
        self.writing = writes
        self._done = done
        self._busy_text = busy
        self._stopped_text = stopped
        self.note.setText("")
        self.progress.setVisible(False)
        self.progress.setValue(0)

        def job(cancel, progress):
            def line(text: str) -> None:
                progress(-1, 0, text)

            def percent(value: int, text: str) -> None:
                progress(value, 0, text)

            def stopped() -> bool:
                return cancel() and not detached.is_set()

            return work(stopped, line, percent)

        return self.job.start(job)

    def stop(self) -> bool:
        """Stop what runs - after a question while it writes to the phone;
        True when it was told to stop."""
        if not self.job.running:
            return False
        if self.writing:
            asked_for = self._run_id
            if not confirm_stop(self):
                return False
            if not (self.job.running and self.writing and self._run_id == asked_for):
                # It ended while the question was open: nothing to stop
                # (Stop Anyway would have cut the re-read after it instead).
                self.note.setText(tr("The change had already finished; nothing was stopped."))
                return False
        self.job.cancel()
        return True

    def detach(self) -> None:
        """axross quits while this writes: the program goes on and finishes
        on its own - Stop and the window's end no longer end it."""
        if self.writing and self.job.running:
            self._detached.set()

    def begin_change(self) -> bool:
        """Called by the worker right before the change's program starts:
        False when axross quits before it began (it is not started then)."""
        with self._start_lock:
            if self._not_to_start:
                return False
            self._change_started = True
            return True

    def change_started(self) -> bool:
        with self._start_lock:
            return self._change_started

    def leave_for_quit(self) -> bool:
        """axross quits now: a change whose program runs is left to finish
        on its own (True); one still in its checks is kept from starting
        (False)."""
        with self._start_lock:
            if self._change_started:
                self._detached.set()
                return True
            self._not_to_start = True
            return False

    def _finished(self, kind: str, value, cancelled: bool) -> None:
        done, self._done = self._done, None
        self.writing = False
        self.progress.setVisible(False)
        if cancelled:
            self.note.setText(self._stopped_text or tr("Stopped."))
            return
        if kind == "error":
            self.note.setText(_error_text(value))
            self.failed(value)
            return
        if done is not None:
            done(value)

    def failed(self, exc: BaseException) -> None:
        """A call failed (its note is shown)."""

    def busy(self) -> bool:
        return self.job.running

    def set_present(self, present: bool) -> None:
        self.present = present

    def guard(self) -> bool:
        """Whether a change may start: allowed, not busy, phone present."""
        if not _changes_allowed():
            QMessageBox.information(self, tr("Android Devices"), tr(PARANOID_TEXT))
            return False
        if not self.present:
            self.note.setText(tr("The phone is not attached any more. Refresh the list."))
            return False
        if getattr(self, "loaded", True) is False:
            self.note.setText(tr("The phone is being read again; wait until it is shown."))
            return False
        if self.job.running:
            self.note.setText(tr("The phone is still busy with the last command."))
            return False
        return True


# ---------------------------------------------------------------------------
# Fastboot
# ---------------------------------------------------------------------------

#: Reboot choices: (target, label).
REBOOT_CHOICES = (("system", "Android"), ("bootloader", "Bootloader"),
                  ("fastbootd", "Fastbootd (userspace fastboot)"), ("recovery", "Recovery"),
                  ("edl", "EDL (Qualcomm emergency download)"))
#: Lock commands: (group, command, button label).
LOCK_CHOICES = (("flashing", "unlock", "Unlock Bootloader…"),
                ("flashing", "lock", "Lock Bootloader…"),
                ("flashing", "unlock_critical", "Unlock Critical…"),
                ("flashing", "lock_critical", "Lock Critical…"),
                ("oem", "unlock", "OEM Unlock…"),
                ("oem", "lock", "OEM Lock…"))
#: Flash slot choices: (slot, label).
SLOT_CHOICES = (("", "Current slot"), ("a", "Slot A"), ("b", "Slot B"), ("all", "Both slots"))


def _lock_consequence(group: str, command: str) -> str:
    if command in ("unlock", "unlock_critical"):
        text = tr("Unlocking ERASES ALL DATA on the phone (a factory reset): apps, photos, "
                  "accounts. The phone then starts with a warning, some apps (banking, payment) "
                  "may refuse to run, and the warranty may end. Confirm on the phone with the "
                  "volume keys and the power key.")
        if command == "unlock_critical":
            text += " " + tr("Unlock Critical also opens the bootloader's own partitions: a wrong "
                             "image there can make the phone unusable for good.")
        return text
    return tr("Locking ERASES ALL DATA on the phone. Lock only with the phone's original, "
              "unmodified firmware on it: with a custom system or a patched boot image the "
              "phone may not start any more. Confirm on the phone with the volume keys and the "
              "power key.")


class FastbootPanel(_Panel):
    """The phone *serial* in fastboot."""

    PART_COLUMNS = ("Partition", "Type", "Size", "A/B", "Logical")

    def __init__(self, hub, serial: str) -> None:
        super().__init__(hub, serial)
        self.variables: dict[str, str] = {}
        self.transport: str | None = None
        self.mode_listed: str | None = None
        self.generation = 0
        self._keep_note = ""
        self.summary = F.Summary()
        self.parts: list[F.Partition] = []
        self.loaded = False
        from ui.plain_text import set_plain

        self.header = set_plain(QLabel(self), tr("Phone {serial} in fastboot").format(serial=serial))
        font = self.header.font()
        font.setBold(True)
        self.header.setFont(font)
        self.header.setWordWrap(True)
        self.layout_.addWidget(self.header)
        self.tabs = QTabWidget(self)
        self.layout_.addWidget(self.tabs, 1)
        self._build_overview()
        self._build_partitions()
        self._build_variables()
        self.finish_layout()
        self._sync_buttons()

    # -- building ------------------------------------------------------------
    def _build_overview(self) -> None:
        page = QWidget(self)
        layout = QVBoxLayout(page)
        form = QFormLayout()
        self.values: dict[str, QLabel] = {}
        for key, label in (("mode", "Mode"), ("product", "Product"), ("serial", "Serial number"),
                           ("lock", "Bootloader"), ("critical", "Critical partitions"),
                           ("secure", "Secure boot"), ("slot", "Active slot"),
                           ("bootloader", "Bootloader version"), ("baseband", "Baseband version"),
                           ("battery", "Battery")):
            value = QLabel("–", page)
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            value.setWordWrap(True)
            self.values[key] = value
            form.addRow(tr(label), value)
        layout.addLayout(form)
        row = QHBoxLayout()
        self.refresh_button = QPushButton(tr("Refresh"), page)
        self.refresh_button.clicked.connect(lambda _checked=False: self.refresh())
        row.addWidget(self.refresh_button)
        row.addStretch(1)
        self.reboot_target = QComboBox(page)
        for target, label in REBOOT_CHOICES:
            self.reboot_target.addItem(tr(label), target)
        row.addWidget(self.reboot_target)
        self.reboot_button = QPushButton(tr("Reboot…"), page)
        self.reboot_button.clicked.connect(lambda _checked=False: self.reboot())
        row.addWidget(self.reboot_button)
        layout.addLayout(row)
        slots = QHBoxLayout()
        slots.addWidget(QLabel(tr("Start from slot:"), page))
        self.slot_choice = QComboBox(page)
        for slot, label in (("a", "Slot A"), ("b", "Slot B")):
            self.slot_choice.addItem(tr(label), slot)
        slots.addWidget(self.slot_choice)
        self.set_active_button = QPushButton(tr("Set Active…"), page)
        self.set_active_button.clicked.connect(lambda _checked=False: self.set_active())
        slots.addWidget(self.set_active_button)
        slots.addStretch(1)
        layout.addLayout(slots)
        box = QGroupBox(tr("Bootloader lock"), page)
        grid = QGridLayout(box)
        self.lock_buttons: dict[tuple[str, str], QPushButton] = {}
        for n, (group, command, label) in enumerate(LOCK_CHOICES):
            button = QPushButton(tr(label), box)
            button.clicked.connect(lambda _checked=False, g=group, c=command: self.lock_command(g, c))
            grid.addWidget(button, n // 2, n % 2)
            self.lock_buttons[(group, command)] = button
        self.ability_button = QPushButton(tr("Check Unlock Ability"), box)
        self.ability_button.clicked.connect(lambda _checked=False: self.unlock_ability())
        grid.addWidget(self.ability_button, 3, 0)
        layout.addWidget(box)
        layout.addStretch(1)
        self.tabs.addTab(page, tr("Overview"))
        self.change_buttons += [self.reboot_button, self.set_active_button,
                                *self.lock_buttons.values()]

    def _build_partitions(self) -> None:
        page = QWidget(self)
        layout = QVBoxLayout(page)
        self.part_table = QTableWidget(0, len(self.PART_COLUMNS), page)
        self.part_table.setHorizontalHeaderLabels([tr(c) for c in self.PART_COLUMNS])
        self.part_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.part_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.part_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.part_table, 1)
        row = QHBoxLayout()
        row.addWidget(QLabel(tr("Slot:"), page))
        self.flash_slot = QComboBox(page)
        for slot, label in SLOT_CHOICES:
            self.flash_slot.addItem(tr(label), slot)
        row.addWidget(self.flash_slot)
        self.part_buttons: dict[str, QPushButton] = {}
        for key, label, slot in (("flash", "Flash Image…", self.flash),
                                 ("boot", "Boot Image…", self.boot_image),
                                 ("erase", "Erase…", lambda: self.wipe("erase")),
                                 ("format", "Format…", lambda: self.wipe("format"))):
            button = QPushButton(tr(label), page)
            button.clicked.connect(lambda _checked=False, s=slot: s())
            row.addWidget(button)
            self.part_buttons[key] = button
        row.addStretch(1)
        layout.addLayout(row)
        self.tabs.addTab(page, tr("Partitions"))
        self.change_buttons += list(self.part_buttons.values())

    def _build_variables(self) -> None:
        page = QWidget(self)
        layout = QVBoxLayout(page)
        self.var_filter = QLineEdit(page)
        self.var_filter.setPlaceholderText(tr("Filter the variables"))
        self.var_filter.textChanged.connect(lambda _t: self._fill_variables())
        layout.addWidget(self.var_filter)
        self.var_table = QTableWidget(0, 2, page)
        self.var_table.setHorizontalHeaderLabels([tr("Variable"), tr("Value")])
        self.var_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.var_table, 1)
        self.tabs.addTab(page, tr("Variables"))

    # -- what the phone is ---------------------------------------------------
    def device_label(self) -> str:
        s = self.summary
        name = s.product or tr("Android phone")
        if s.variant:
            name = f"{name} ({s.variant})"
        return tr("{name} – serial {serial}").format(name=name, serial=self.serial)

    def invalidate(self, why: str = "") -> None:
        """What the panel shows is no longer known to be true (the phone was
        replugged, restarted or changed its mode): every change is off
        until :meth:`refresh` has read the phone again, and a question asked
        before is void (:attr:`generation`)."""
        self.generation += 1
        if not self.loaded and not self.variables:
            return
        self.loaded = False
        for button in self.change_buttons:
            button.setEnabled(False)
        self.header.setText(tr("Phone {serial} in fastboot – reading it again…").format(
            serial=self.serial))
        if why:
            self.note.setText(why)

    def failed(self, exc: BaseException) -> None:
        if isinstance(exc, F.ToolError) and exc.kind in ("identity", "changed", "duplicate", "gone"):
            # What the panel showed is not what is attached: read it again
            # (the list first: the phone may have left).
            self.invalidate()
            self.hub.refresh_soon()

    def set_present(self, present: bool, transport: str | None = None,
                    state: str | None = None) -> None:
        """The device list's word: a phone that is back, on another USB port
        (another phone may answer with its serial) or in another mode is
        read again."""
        came_back = present and not self.present
        moved = present and transport is not None and self.transport is not None \
            and transport != self.transport
        switched = present and state is not None and self.mode_listed is not None \
            and state != self.mode_listed
        super().set_present(present)
        if transport is not None:
            self.transport = transport
        if state is not None:
            self.mode_listed = state
        if came_back or moved or switched:
            self.invalidate(tr("The phone was plugged in again: reading it again."))

    def fastboot(self, cancel, line) -> F.Fastboot:
        if not self.hub.fastboot_binary:
            raise F.ToolError("missing", F.missing_tool_text("fastboot"))
        detached = self._detached  # this run's: its change may be left to finish
        return F.Fastboot(self.hub.fastboot_binary, self.serial, cancelled=cancel, on_line=line,
                          journal_dir=F.journal_dir(), label=self.device_label(),
                          before_change=self.begin_change, kept=detached.is_set)

    def refresh(self, *, note: str = "") -> bool:
        return self.run(lambda cancel, line, _p: self.fastboot(cancel, line).getvar_all(),
                        lambda variables: self._show(variables, note=note),
                        busy=tr("Reading the phone's variables…"))

    def _show(self, variables: dict, *, note: str = "") -> None:
        self.loaded = True
        if _changes_allowed():
            for button in self.change_buttons:
                button.setEnabled(True)
        self.variables = variables
        self.summary = s = F.summarize(variables)
        self.parts = F.partitions(variables)
        self.header.setText((tr("{device} – in fastbootd (userspace)") if s.userspace else
                             tr("{device} – in the bootloader (fastboot)")).format(
                                 device=self.device_label()))
        self.values["mode"].setText(tr("fastbootd (userspace)") if s.userspace
                                    else tr("Bootloader (fastboot)"))
        self.values["product"].setText(s.product or "–")
        self.values["serial"].setText(s.serial or self.serial)
        self.values["lock"].setText(
            tr("unlocked") if s.unlocked else tr("locked") if s.unlocked is False else tr("unknown"))
        self.values["critical"].setText(
            tr("unlocked") if s.critical_unlocked else tr("locked") if s.critical_unlocked is False
            else tr("unknown"))
        self.values["secure"].setText(_yes_no(s.secure))
        if s.slot_count >= 2:
            self.values["slot"].setText(tr("{slot} of {count}").format(
                slot=s.current_slot.upper() or "?", count=s.slot_count))
            index = self.slot_choice.findData("b" if s.current_slot == "a" else "a")
            if index >= 0:
                self.slot_choice.setCurrentIndex(index)
        else:
            self.values["slot"].setText(tr("no A/B slots"))
        self.values["bootloader"].setText(s.bootloader or "–")
        self.values["baseband"].setText(s.baseband or "–")
        battery = []
        if s.battery_voltage:
            battery.append(f"{s.battery_voltage} mV")
        if s.battery_ok is not None:
            battery.append(tr("charge enough to flash") if s.battery_ok else
                           tr("charge too low to flash"))
        self.values["battery"].setText(", ".join(battery) or "–")
        self._fill_partitions()
        self._fill_variables()
        self._sync_buttons()
        kept, self._keep_note = self._keep_note, ""
        self.note.setText(note or kept or tr("{count} variables, {parts} partitions").format(
            count=len(variables), parts=len(self.parts)))
        self.hub.panel_read(self)

    def _fill_partitions(self) -> None:
        self.part_table.setRowCount(len(self.parts))
        for row, part in enumerate(self.parts):
            self.part_table.setItem(row, 0, _cell(part.name))
            self.part_table.setItem(row, 1, _cell(part.type))
            self.part_table.setItem(row, 2, _cell(_size(part.size) if part.size else "–"))
            self.part_table.setItem(row, 3, _cell(tr("yes") if part.slotted else ""))
            self.part_table.setItem(row, 4, _cell(tr("yes") if part.logical else ""))

    def _fill_variables(self) -> None:
        wanted = self.var_filter.text().strip().lower()
        rows = [(k, v) for k, v in sorted(self.variables.items())
                if wanted in k.lower() or wanted in v.lower()]
        self.var_table.setRowCount(len(rows))
        for row, (key, value) in enumerate(rows):
            self.var_table.setItem(row, 0, _cell(key))
            self.var_table.setItem(row, 1, _cell(value))

    def _sync_buttons(self) -> None:
        if not _changes_allowed():
            return
        s = self.summary
        slotted = s.slot_count >= 2
        self.set_active_button.setEnabled(slotted)
        self.slot_choice.setEnabled(slotted)
        self.flash_slot.setEnabled(slotted)
        self.set_active_button.setToolTip("" if slotted else tr("This phone has no A/B slots."))
        for (group, command), button in self.lock_buttons.items():
            enabled, tip = True, ""
            if s.userspace:
                enabled, tip = False, tr("Only in the bootloader, not in fastbootd: reboot into "
                                         "the bootloader first.")
            elif command.startswith("unlock") and s.unlocked and command == "unlock":
                enabled, tip = False, tr("The bootloader is unlocked already.")
            elif command == "lock" and s.unlocked is False:
                enabled, tip = False, tr("The bootloader is locked already.")
            button.setEnabled(enabled)
            button.setToolTip(tip)

    def selected_partition(self) -> F.Partition | None:
        row = self.part_table.currentRow()
        if 0 <= row < len(self.parts):
            return self.parts[row]
        return None

    def _need_partition(self) -> F.Partition | None:
        part = self.selected_partition()
        if part is None:
            self.note.setText(tr("Choose a partition in the list first."))
        return part

    def _slot_text(self, slot: str) -> str:
        if not (self.summary.slot_count >= 2):
            return ""
        if slot == "all":
            return tr("both slots (A and B)")
        if slot in F.SLOTS:
            return tr("slot {slot}").format(slot=slot.upper())
        return tr("the active slot ({slot})").format(slot=(self.summary.current_slot or "?").upper())

    def _target(self, part: F.Partition, slot: str) -> str:
        where = self._slot_text(slot) if part.slotted else ""
        return f"{part.name} – {where}" if where else part.name

    def _after_change(self, text: str, *, read_again: bool = True):
        def done(_value) -> None:
            self.note.setText(text)
            if read_again:
                self.hub.refresh_soon()
                self.refresh(note=text)  # the result stays the note
        return done

    def _asked(self) -> tuple:
        """What a question is asked about, taken before it is shown: the
        phones listed, what this phone said it is, its USB path and the
        panel's generation (each re-read after a replug, a move or a
        restart is a new one). The change is refused when any of them is no
        longer so when it runs."""
        return self.hub.snapshot(), dict(self.variables), self.transport, self.generation

    def _still_asked(self, asked) -> None:
        if asked[3] != self.generation:
            raise F.ToolError("identity", "the phone was replugged, moved or restarted while "
                                          "the question was open; nothing was done")

    def _checked_fastboot(self, cancel, line, asked) -> F.Fastboot:
        """The fastboot of this phone, once it is certain to be the one the
        question named - the list of phones checked last, right before the
        change (a phone that arrives during the identity reads is seen)."""
        expected, shown, transport, _generation = asked
        self._still_asked(asked)
        fb = self.fastboot(cancel, line)
        fb.ensure_identity(shown)
        fb.ensure_unchanged(expected, transport=transport)
        self._still_asked(asked)
        return fb

    def _gone_during_question(self, asked) -> bool:
        """After a question: the phone was read again meanwhile - said, and
        nothing runs (the Go-ahead was dropped without a word before)."""
        if asked[3] == self.generation and self.loaded and not self.job.running:
            return False
        self._keep_note = tr("Nothing was done: the phone was plugged in again, moved or "
                             "restarted while the question was open. Look at it and ask again.")
        self.note.setText(self._keep_note)
        return True

    # -- changes ---------------------------------------------------------------
    def reboot(self) -> None:
        if not self.guard():
            return
        target = self.reboot_target.currentData()
        label = self.reboot_target.currentText()
        consequence = tr("The phone leaves fastboot and starts {mode}.").format(mode=label)
        if target == "edl":
            consequence += " " + tr("In EDL the phone answers only Qualcomm's flashing tools; "
                                    "only a long press on the power key (or those tools) brings "
                                    "it back. Not every phone has it.")
        asked = self._asked()
        if not confirm_danger(self, tr("Reboot"), tr("Reboot the phone into {mode}?").format(mode=label),
                              device=self.device_label(), consequence=consequence,
                              go_text=tr("Reboot")):
            return
        if self._gone_during_question(asked):
            return

        def work(cancel, line, _p):
            return self._checked_fastboot(cancel, line, asked).reboot(target)

        def done(_out) -> None:
            # Whatever it was, it is not any more: read it again once it is back.
            self.invalidate(tr("The phone is restarting into {mode}.").format(mode=label))
            self.hub.refresh_soon()

        self.run(work, done, busy=tr("Restarting the phone…"))

    def set_active(self) -> None:
        if not self.guard():
            return
        slot = self.slot_choice.currentData()
        asked = self._asked()
        if not confirm_danger(
                self, tr("Set Active Slot"),
                tr("Make slot {slot} the one the phone starts from?").format(slot=slot.upper()),
                device=self.device_label(),
                consequence=tr("From its next start the phone runs the system in slot {slot}. "
                               "If that slot holds no working system the phone does not start; "
                               "set the other slot active again from the bootloader then.")
                .format(slot=slot.upper()), go_text=tr("Set Active")):
            return
        if self._gone_during_question(asked):
            return

        def work(cancel, line, _p):
            return self._checked_fastboot(cancel, line, asked).set_active(slot)

        self.run(work, self._after_change(tr("Slot {slot} is active now.").format(slot=slot.upper())),
                 busy=tr("Setting the active slot…"), writes=True)

    def _choose_file(self, title: str) -> str:
        path, _filter = QFileDialog.getOpenFileName(
            self, title, "", tr("Images (*.img *.bin *.mbn *.elf);;All files (*)"))
        return path

    def flash(self) -> None:
        if not self.guard():
            return
        part = self._need_partition()
        if part is None:
            return
        slot = self.flash_slot.currentData() if part.slotted and self.summary.slot_count >= 2 else ""
        expected = self._asked()
        path = self._choose_file(tr("Image for {partition}").format(partition=part.name))
        if not path:
            return
        current = self.summary.current_slot
        self.run(lambda _c, _l, _p: F.check_image(path, part.name, part, slot=slot, current_slot=current),
                 lambda check: self._flash_checked(part, slot, path, check, expected),
                 busy=tr("Checking the image…"))

    def _flash_checked(self, part: F.Partition, slot: str, path: str, check: F.ImageCheck,
                       asked: tuple) -> None:
        if not check.ok:
            from ui.plain_text import plain_message

            plain_message(self, QMessageBox.Icon.Warning, tr("Flash Image"),
                          tr("Not flashed: {why}").format(why=_notes(check.problems))
                          ).exec()
            return
        target = self._target(part, slot)
        consequence = tr("Writes the file into {partition}; what it holds now is lost. A wrong "
                         "image can leave the phone unable to start.").format(partition=target)
        firmware = F.is_firmware(part.name) and not part.logical
        if firmware:
            consequence += " " + tr("{partition} is not a boot image or a system partition: it "
                                    "may belong to the boot chain, the firmware or the phone's "
                                    "calibration, and a wrong image there can make the phone "
                                    "unusable for good (a hard brick).").format(partition=part.name)
        if part.logical:
            consequence += " " + tr("A logical partition is written in fastbootd: fastboot may "
                                    "restart the phone into fastbootd first.")
        if check.warnings:
            consequence += "\n\n" + tr("Check: {warnings}").format(
                warnings=_notes(check.warnings))
        size = _size(check.size)
        if check.expanded is not None:
            size = tr("{size} (sparse, writes {written})").format(size=size, written=_size(check.expanded))
        typed = self.serial if (firmware or check.warnings or slot == "all") else ""
        if not confirm_danger(self, tr("Flash Image"),
                              tr("Flash {file} into {partition}?").format(
                                  file=os.path.basename(path), partition=target),
                              device=self.device_label(), partition=target,
                              file=f"{path} ({size})", consequence=consequence,
                              confirm_word=typed, go_text=tr("Flash")):
            return
        if self._gone_during_question(asked):
            return

        def work(cancel, line, _p):
            # The file is checked again: it may have changed since the question
            # (its size, its time, its inode - another file in its place);
            # then the phone, last, right before the flash.
            again = F.check_image(path, part.name, part, slot=slot,
                                  current_slot=self.summary.current_slot)
            if not again.ok or again.stamp != check.stamp:
                raise F.ToolError("refused", "the image changed since it was checked; nothing "
                                             "was flashed")
            fb = self._checked_fastboot(cancel, line, asked)
            return fb.flash(part.name, path, slot=slot, size=check.size)

        self.run(work, self._after_change(tr("{partition} is flashed.").format(partition=target)),
                 busy=tr("Flashing {partition} – do not unplug the phone…").format(partition=target),
                 stopped=tr("Stopped. {partition} may hold part of the image: flash it again "
                            "before you restart the phone.").format(partition=target),
                 writes=True)

    def boot_image(self) -> None:
        if not self.guard():
            return
        expected = self._asked()
        path = self._choose_file(tr("Image to start once"))
        if not path:
            return
        self.run(lambda _c, _l, _p: F.check_image(path, "boot"),
                 lambda check: self._boot_checked(path, check, expected),
                 busy=tr("Checking the image…"))

    def _boot_checked(self, path: str, check: F.ImageCheck, asked: tuple) -> None:
        problems = [p for p in check.problems if "larger than the partition" not in str(p)]
        if problems:
            from ui.plain_text import plain_message

            plain_message(self, QMessageBox.Icon.Warning, tr("Boot Image"),
                          tr("Not started: {why}").format(why=_notes(problems))).exec()
            return
        consequence = tr("The phone starts once from this image without writing it; the next "
                         "start is the usual one again. A locked bootloader refuses it.")
        if check.warnings:
            consequence += "\n\n" + tr("Check: {warnings}").format(
                warnings=_notes(check.warnings))
        if not confirm_danger(self, tr("Boot Image"),
                              tr("Start the phone from {file}?").format(file=os.path.basename(path)),
                              device=self.device_label(), file=f"{path} ({_size(check.size)})",
                              consequence=consequence, go_text=tr("Boot")):
            return
        if self._gone_during_question(asked):
            return

        def work(cancel, line, _p):
            return self._checked_fastboot(cancel, line, asked).boot(path, size=check.size)

        def done(_out) -> None:
            self.invalidate(tr("The phone is starting from the image."))
            self.hub.refresh_soon()

        self.run(work, done, busy=tr("Sending the image…"))

    def wipe(self, how: str) -> None:
        if not self.guard():
            return
        part = self._need_partition()
        if part is None:
            return
        slot = self.flash_slot.currentData() if part.slotted and self.summary.slot_count >= 2 else ""
        name = part.name if not part.slotted or not slot or slot == "all" else f"{part.name}_{slot}"
        if part.slotted and slot == "all":
            self.note.setText(tr("Erase and Format work on one slot: choose Slot A, Slot B or the "
                                 "current slot."))
            return
        target = self._target(part, slot)
        if how == "erase":
            title, go = tr("Erase Partition"), tr("Erase")
            consequence = tr("Everything in {partition} is lost.").format(partition=target)
        else:
            title, go = tr("Format Partition"), tr("Format")
            consequence = tr("{partition} gets a new, empty file system; everything in it is "
                             "lost.").format(partition=target)
        if part.name in ("userdata", "metadata"):
            consequence += " " + tr("This wipes the phone's data: apps, photos, accounts.")
        elif F.is_firmware(part.name) or part.name in F.BOOT_IMAGE_PARTITIONS or part.logical:
            consequence += " " + tr("Without it the phone may not start any more.")
        question = tr("Erase {partition} on this phone?") if how == "erase" else \
            tr("Format {partition} on this phone?")
        asked = self._asked()
        if not confirm_danger(self, title, question.format(partition=target),
                              device=self.device_label(), partition=target,
                              consequence=consequence, confirm_word=self.serial, go_text=go):
            return
        if self._gone_during_question(asked):
            return

        def work(cancel, line, _p):
            fb = self._checked_fastboot(cancel, line, asked)
            return fb.erase(name) if how == "erase" else fb.format(name)

        self.run(work, self._after_change(tr("{partition} is done.").format(partition=target)),
                 busy=tr("Working on {partition}…").format(partition=target), writes=True)

    def lock_command(self, group: str, command: str) -> None:
        if not self.guard():
            return
        s = self.summary
        if s.userspace:
            self.note.setText(tr("Only in the bootloader, not in fastbootd: reboot into the "
                                 "bootloader first."))
            return
        now = tr("unlocked") if s.unlocked else tr("locked") if s.unlocked is False else tr("unknown")
        title = tr(dict((c[:2], c[2]) for c in LOCK_CHOICES)[(group, command)]).rstrip("…")
        asked = self._asked()
        if not confirm_danger(
                self, title, tr("Run “fastboot {group} {command}” on this phone?").format(
                    group=group, command=command), device=self.device_label(),
                partition=tr("The bootloader is now: {state}").format(state=now),
                consequence=_lock_consequence(group, command), confirm_word=self.serial,
                go_text=title):
            return
        if self._gone_during_question(asked):
            return

        def work(cancel, line, _p):
            return self._checked_fastboot(cancel, line, asked).lock_command(group, command)

        self.run(work, self._after_change(tr("Done. The phone may restart; wait for it before "
                                             "anything else.")),
                 busy=tr("Waiting for the phone – confirm on its screen with the volume keys and "
                         "the power key…"), writes=True)

    def unlock_ability(self) -> None:
        if self.job.running:
            return
        self.run(lambda cancel, line, _p: self.fastboot(cancel, line).unlock_ability(),
                 lambda value: self.note.setText(
                     tr("Unlock ability: {value} (1: the bootloader may be unlocked; 0: turn on "
                        "OEM unlocking in Android's developer options first)").format(value=value)),
                 busy=tr("Asking the phone…"))


# ---------------------------------------------------------------------------
# Sideload / recovery (the platform tools' adb)
# ---------------------------------------------------------------------------

ADB_REBOOT_CHOICES = (("system", "Android"), ("bootloader", "Bootloader"),
                      ("fastbootd", "Fastbootd (userspace fastboot)"), ("recovery", "Recovery"),
                      ("sideload", "Sideload"))


class AdbToolPanel(_Panel):
    """A phone the adb server names but axross has no pane for: in
    sideload or recovery (no shell), or an ordinary one. Reboot and
    ``adb sideload`` through the platform tools' adb; Connect… opens it as
    an ADB pane."""

    def __init__(self, hub, serial: str, state: str, label: str = "") -> None:
        super().__init__(hub, serial)
        from ui.plain_text import set_plain

        self.state = state
        self.label = label or serial
        self.header = set_plain(QLabel(self), "")
        font = self.header.font()
        font.setBold(True)
        self.header.setFont(font)
        self.header.setWordWrap(True)
        self.layout_.addWidget(self.header)
        self.explain = set_plain(QLabel(self), "")
        self.explain.setWordWrap(True)
        self.layout_.addWidget(self.explain)
        row = QHBoxLayout()
        self.connect_button = QPushButton(tr("Connect…"), self)
        self.connect_button.setToolTip(tr("Open the phone as an ADB pane (files, apps, log)"))
        self.connect_button.clicked.connect(lambda _checked=False: self.hub.connect_adb(self.serial))
        row.addWidget(self.connect_button)
        row.addStretch(1)
        self.reboot_target = QComboBox(self)
        for target, label_ in ADB_REBOOT_CHOICES:
            self.reboot_target.addItem(tr(label_), target)
        row.addWidget(self.reboot_target)
        self.reboot_button = QPushButton(tr("Reboot…"), self)
        self.reboot_button.clicked.connect(lambda _checked=False: self.reboot())
        row.addWidget(self.reboot_button)
        self.layout_.addLayout(row)
        side = QHBoxLayout()
        self.sideload_button = QPushButton(tr("Sideload OTA Package…"), self)
        self.sideload_button.clicked.connect(lambda _checked=False: self.sideload())
        side.addWidget(self.sideload_button)
        side.addStretch(1)
        self.layout_.addLayout(side)
        self.layout_.addStretch(1)
        self.change_buttons += [self.reboot_button, self.sideload_button]
        self.finish_layout()
        self.set_state(state, label)

    def set_state(self, state: str, label: str = "") -> None:
        self.state = state
        if label:
            self.label = label
        self.header.setText(tr("{name} – serial {serial} – {state}").format(
            name=self.label, serial=self.serial, state=state))
        if state == "sideload":
            text = tr("The phone waits for an update package (recovery's “Apply update from "
                      "ADB”). Sideload OTA Package… sends one.")
        elif state in ("recovery", "rescue"):
            text = tr("The phone is in recovery. To install an update package choose “Apply "
                      "update from ADB” on the phone, then refresh the list.")
        elif state == "device":
            text = tr("The phone is attached with USB debugging. Connect… opens it as an ADB "
                      "pane; its Android Device window then shows the bootloader state.")
        elif state == "unauthorized":
            text = tr("The phone has not allowed this computer yet: unlock its screen and allow "
                      "USB debugging.")
        else:
            text = tr("The phone is {state}.").format(state=state)
        if not self.hub.adb_binary:
            text += "\n" + tr("Reboot and Sideload need the platform tools' adb, which is not "
                              "installed.")
        self.explain.setText(text)
        allowed = _changes_allowed() and bool(self.hub.adb_binary)
        self.connect_button.setVisible(state == "device")
        self.reboot_button.setEnabled(allowed and state in ("device", "sideload", "recovery", "rescue"))
        self.sideload_button.setEnabled(allowed and state == "sideload")

    def device_label(self) -> str:
        return tr("{name} – serial {serial}").format(name=self.label, serial=self.serial)

    def server_allowed(self) -> bool:
        """The platform tools' adb starts an adb server when none runs, and
        that server takes every phone axross reaches directly over USB
        (their panes lose the connection): asked first then."""
        if self.hub.adb_server_running():
            return True
        return confirm_server_start(self)

    def reboot(self) -> None:
        if not self.guard():
            return
        target = self.reboot_target.currentData()
        label = self.reboot_target.currentText()
        if not confirm_danger(self, tr("Reboot"), tr("Reboot the phone into {mode}?").format(mode=label),
                              device=self.device_label(),
                              consequence=tr("Every app ends and unsaved work is lost; the phone "
                                             "restarts into {mode}.").format(mode=label),
                              go_text=tr("Reboot")):
            return
        if not self.server_allowed():
            return
        binary = self.hub.adb_binary

        def work(cancel, _line, _p):
            F.ensure_adb_server(binary, cancelled=cancel)
            return F.adb_reboot(binary, self.serial, target, cancelled=cancel)

        def done(_out) -> None:
            self.note.setText(tr("The phone is restarting into {mode}.").format(mode=label))
            self.hub.refresh_soon()

        self.run(work, done, busy=tr("Restarting the phone…"))

    def sideload(self) -> None:
        if not self.guard():
            return
        path, _filter = QFileDialog.getOpenFileName(self, tr("OTA package to sideload"), "",
                                                    tr("Update packages (*.zip);;All files (*)"))
        if not path:
            return
        self.run(lambda _c, _l, _p: F.check_ota(path), lambda check: self._sideload_checked(path, check),
                 busy=tr("Checking the package…"))

    def _sideload_checked(self, path: str, check: F.ImageCheck) -> None:
        if not check.ok:
            from ui.plain_text import plain_message

            plain_message(self, QMessageBox.Icon.Warning, tr("Sideload"),
                          tr("Not sent: {why}").format(why=_notes(check.problems))
                          ).exec()
            return
        consequence = tr("Recovery installs the package. A package for another phone or a broken "
                         "one can leave the phone unable to start; keep it plugged in and charged "
                         "until recovery says it is done.")
        if check.warnings:
            consequence += "\n\n" + tr("Check: {warnings}").format(
                warnings=_notes(check.warnings))
        if not confirm_danger(self, tr("Sideload"), tr("Install {file} on this phone?").format(
                file=os.path.basename(path)), device=self.device_label(),
                file=f"{path} ({_size(check.size)})", consequence=consequence,
                confirm_word=self.serial if check.warnings else "", go_text=tr("Sideload")):
            return
        if not self.server_allowed():
            return
        binary = self.hub.adb_binary

        def work(cancel, _line, percent):
            detached = self._detached  # this run's: the sideload may be left to finish
            F.ensure_adb_server(binary, cancelled=cancel)
            if not self.begin_change():
                raise F.ToolError("cancelled", "not started: axross quits")
            return F.adb_sideload(binary, self.serial, path, cancelled=cancel, on_percent=percent,
                                  journal_dir=F.journal_dir(), label=self.device_label(),
                                  kept=detached.is_set)

        def done(_out) -> None:
            self.note.setText(tr("The package is sent. Recovery shows on the phone's screen "
                                 "whether it installed; then restart the phone from there."))
            self.hub.refresh_soon()

        self.run(work, done, busy=tr("Sending the package – do not unplug the phone…"),
                 stopped=tr("Stopped. Recovery has not installed the package; start again or "
                            "restart the phone."), writes=True)


__all__ = ["AdbToolPanel", "DangerDialog", "FastbootPanel", "confirm_danger"]
