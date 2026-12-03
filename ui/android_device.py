"""The Android Device window: what an ADB connection's phone is, its apps,
its SMS, its log and its screen - the device tools of core.adb_device in
axross's own window.

Opened from an ADB pane (right-click > More > Android Device…) and from
Pane > Android Device… in the menu bar, one window per connection. Five
tabs:

* **Info** - model, Android version, security patch, serial, IMEI where
  the shell may read it, battery; Reboot…;
* **Apps** - the installed apps, filtered by name and kind; Details
  (version, permissions, Grant / Revoke), Start, Stop, Uninstall…,
  Install APK…, Back Up APK…;
* **SMS** - the messages of one box; Write into Store… and Prepare SMS…
  (the safe paths of the MCP tools: written into the store and read back,
  or composed in the SMS app - never sent by axross);
* **Logcat** - the newest lines by priority, tag or app; a search over
  them (text or regular expression, show only the matching lines or hide
  them, jump between hits); Follow, Pause, Save…;
* **Screenshot** - the screen, and Save….

Every device call runs on a worker thread (ui.scan_job.ScanJob, one per
tab), so a slow phone never holds the window. Every change asks first;
Uninstall and Reboot count down as the production gate does, and on a
profile flagged production every change passes ui.production_gate. In
the paranoid security mode the changes are off (as in the MCP server).
"""

from __future__ import annotations

import logging
import os
import re
import time
import weakref

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QColor, QKeySequence, QPixmap, QShortcut, QTextCharFormat, QTextCursor
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core import adb_device as A
from core.i18n import tr
from ui.scan_job import BusyStrip, ScanJob

log = logging.getLogger(__name__)

#: Seconds Uninstall and Reboot count down before they go ahead.
COUNTDOWN_S = 3.0
#: Milliseconds between two reads of the log while Follow is on.
FOLLOW_MS = 2000

#: One window per connection (the backend object).
_WINDOWS: "weakref.WeakValueDictionary[int, AndroidDeviceWindow]" = weakref.WeakValueDictionary()


def is_android(backend) -> bool:
    """Whether *backend* is an ADB connection (an Android device)."""
    return callable(getattr(backend, "exec", None)) and any(
        cls.__name__ == "AdbSession" for cls in type(backend).__mro__)


def open_for(backend, parent: QWidget | None = None, tab: str = "") -> "AndroidDeviceWindow":
    """The Android Device window of *backend*, made or raised; *tab* (info,
    apps, sms, logcat, screenshot, boot) is shown when given."""
    from PyQt6 import sip

    window = _WINDOWS.get(id(backend))
    if window is None or sip.isdeleted(window) or window.backend is not backend:
        window = AndroidDeviceWindow(backend, parent)
        _WINDOWS[id(backend)] = window
    if tab:
        window.show_tab(tab)
    window.show()
    window.raise_()
    window.activateWindow()
    return window


def _changes_allowed() -> bool:
    from core.security_mode import current_policy

    return bool(current_policy().allow_remote_exec)


def _error_text(exc: BaseException) -> str:
    from core.user_errors import describe

    if isinstance(exc, (A.DeviceRefused, ValueError)):
        return str(exc)
    return describe(exc)


def _cell(text) -> QTableWidgetItem:
    item = QTableWidgetItem("" if text is None else str(text))
    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
    return item


class CountdownDialog(QDialog):
    """A change that cannot be taken back, with a countdown as the
    production gate has: Esc or Cancel stops it, the end of the countdown
    lets it go ahead."""

    def __init__(self, action: str, seconds: float, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        from ui.close_corner import add_close_corner
        from ui.icon_provider import set_window_icon
        from ui.plain_text import set_plain

        set_window_icon(self, "shield")
        self.setWindowTitle(tr("Confirm"))
        self._seconds = max(0.0, float(seconds))
        self._deadline = 0.0
        layout = QVBoxLayout(self)
        text = set_plain(QLabel(self), tr("About to: {action}\n\nPress Esc or Cancel to stop. It "
                                          "goes ahead when the countdown ends.").format(action=action))
        text.setWordWrap(True)
        layout.addWidget(text)
        self._bar = QProgressBar(self)
        self._bar.setRange(0, max(1, int(self._seconds * 10)))
        self._bar.setTextVisible(False)
        layout.addWidget(self._bar)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel, self)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self._timer = QTimer(self)
        self._timer.setInterval(100)
        self._timer.timeout.connect(self._tick)
        add_close_corner(self)

    def exec(self) -> int:  # noqa: D102 - QDialog.exec with the countdown running
        self._deadline = time.monotonic() + self._seconds
        self._tick()
        self._timer.start()
        try:
            return super().exec()
        finally:
            self._timer.stop()

    def _tick(self) -> None:
        left = self._deadline - time.monotonic()
        if left <= 0:
            self._timer.stop()
            self.accept()
            return
        self._bar.setValue(int((self._seconds - left) * 10))


class _Tab(QWidget):
    """A tab: its own background job, a busy strip and a note line."""

    def __init__(self, window: "AndroidDeviceWindow") -> None:
        super().__init__(window)
        self.window_ = window
        self.job = ScanJob(self, formatter=lambda _state: tr("Asking the device…"))
        self._done = None
        self.layout_ = QVBoxLayout(self)
        self.note = QLabel("", self)
        self.note.setWordWrap(True)
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        self.note.setProperty("role", "muted")
        self.strip = BusyStrip(self.job, self, cancel_text=tr("Stop"))
        # After the strip: a result that starts the next call must find the
        # strip hidden already - connected first, it hid the next call's.
        self.job.finished.connect(self._finished)

    def finish_layout(self) -> None:
        self.layout_.addWidget(self.note)
        self.layout_.addWidget(self.strip)

    def run(self, work, done, *, keep_note: bool = False) -> bool:
        """Run ``work(tools)`` off the GUI thread with an AndroidTools of
        this connection; ``done(value)`` on the GUI thread. False (and
        nothing started) while the tab's last call still runs."""
        backend = self.window_.backend
        if self.job.running:
            self.note.setText(tr("The device is still answering the last request."))
            return False
        self._done = done
        if not keep_note:
            self.note.setText("")
        return self.job.start(lambda cancel, _progress: work(
            A.AndroidTools(backend, cancelled=cancel)))

    def _finished(self, kind: str, value, cancelled: bool) -> None:
        done, self._done = self._done, None
        if cancelled:
            self.note.setText(tr("Stopped."))
            return
        if kind == "error":
            self.note.setText(_error_text(value))
            return
        if done is not None:
            done(value)

    def confirm(self, title: str, question: str, action: str, *, countdown: bool = False) -> bool:
        """Whether the change *action* may go ahead: a question, a countdown
        for what cannot be taken back, the production gate."""
        if not _changes_allowed():
            QMessageBox.information(self, title, tr("The paranoid security mode turns changes on a "
                                                    "device off."))
            return False
        from ui.plain_text import as_written

        if QMessageBox.question(self, title, as_written(question),
                                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return False
        from ui.production_gate import confirm_production

        backend = self.window_.backend
        production = getattr(getattr(backend, "_axross_profile", None), "production", False)
        if not confirm_production(self, backend, action):
            return False
        if countdown and not production:
            return CountdownDialog(action, self.window_.countdown_s, self).exec() == QDialog.DialogCode.Accepted
        return True


# ---------------------------------------------------------------------------
# Info
# ---------------------------------------------------------------------------

class InfoTab(_Tab):
    FIELDS = (("manufacturer", "Manufacturer"), ("model", "Model"), ("device", "Device"),
              ("android_version", "Android version"), ("sdk", "SDK level"),
              ("security_patch", "Security patch"), ("build_id", "Build"),
              ("abis", "CPU ABIs"), ("serial", "Serial number"), ("imei", "IMEI"),
              ("meid", "MEID"))

    def __init__(self, window) -> None:
        super().__init__(window)
        form = QFormLayout()
        self.values: dict[str, QLabel] = {}
        for key, label in self.FIELDS + (("battery", "Battery"), ("storage", "Storage")):
            value = QLabel("–", self)
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            value.setWordWrap(True)
            self.values[key] = value
            form.addRow(tr(label), value)
        self.layout_.addLayout(form)
        row = QHBoxLayout()
        self.refresh_button = QPushButton(tr("Refresh"), self)
        self.refresh_button.clicked.connect(lambda _checked=False: self.refresh())
        row.addWidget(self.refresh_button)
        row.addStretch(1)
        self.reboot_mode = QComboBox(self)
        for mode, label in (("system", "Android"), ("recovery", "Recovery"),
                            ("bootloader", "Bootloader")):
            self.reboot_mode.addItem(tr(label), mode)
        row.addWidget(self.reboot_mode)
        self.reboot_button = QPushButton(tr("Reboot…"), self)
        self.reboot_button.clicked.connect(lambda _checked=False: self.reboot())
        row.addWidget(self.reboot_button)
        self.layout_.addLayout(row)
        self.layout_.addStretch(1)
        self.finish_layout()

    def refresh(self) -> None:
        def work(tools):
            info = tools.device_info()
            try:
                battery = tools.battery()
            except (OSError, ValueError) as exc:
                battery = {"error": _error_text(exc)}
            try:
                _status, out = tools.run("df", "/data", timeout=20.0, cap=64 * 1024)
                storage = _df(out)
            except (OSError, ValueError):
                storage = None
            return info, battery, storage

        self.run(work, self._show)

    def _show(self, value) -> None:
        info, battery, storage = value
        for key, _label in self.FIELDS:
            text = info.get(key)
            if text in (None, ""):
                text = info.get(f"{key}_note") or "–"
            self.values[key].setText(str(text))
        if not info.get("imei"):
            self.values["imei"].setText(info.get("imei_note") or "–")
        if "error" in battery:
            self.values["battery"].setText(battery["error"])
        else:
            parts = [f"{battery['level_percent']} %" if battery["level_percent"] is not None else "",
                     tr(battery["status"]), tr(battery["health"])]
            if battery["temperature_c"] is not None:
                parts.append(f"{battery['temperature_c']:.1f} °C")
            if battery["simulated"]:
                parts.append(tr("simulated values"))
            self.values["battery"].setText(", ".join(p for p in parts if p))
        if storage:
            self.values["storage"].setText(tr("{free} free of {total}").format(
                free=_size(storage[1]), total=_size(storage[0])))
        else:
            self.values["storage"].setText(tr("not readable"))

    def reboot(self) -> None:
        mode = self.reboot_mode.currentData()
        label = self.reboot_mode.currentText()
        action = tr("reboot the device into {mode}").format(mode=label)
        if not self.confirm(tr("Reboot"), tr("Reboot the device into {mode}? Every app ends and "
                                             "unsaved work is lost; the connection drops.")
                            .format(mode=label), action, countdown=True):
            return
        self.run(lambda tools: tools.reboot({"mode": mode}),
                 lambda _out: self.note.setText(tr("The device is restarting. Close this "
                                                   "connection and connect again once it is up.")))


def _df(out: str) -> tuple[int, int] | None:
    """``(total, free)`` bytes of a ``df`` line (1K blocks), None when
    the answer has none."""
    for line in out.replace("\r", "").split("\n")[1:]:
        fields = line.split()
        if len(fields) >= 4:
            total, free = A.ascii_int(fields[1]), A.ascii_int(fields[3])
            if total is not None and free is not None:
                return total * 1024, free * 1024
    return None


def _size(count: int) -> str:
    value = float(count)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{count} B"


# ---------------------------------------------------------------------------
# Apps
# ---------------------------------------------------------------------------

class AppsTab(_Tab):
    COLUMNS = ("Package", "Version", "Installer", "Kind", "State")

    def __init__(self, window) -> None:
        super().__init__(window)
        top = QHBoxLayout()
        self.filter_edit = QLineEdit(self)
        self.filter_edit.setPlaceholderText(tr("Filter by package name"))
        self.filter_edit.textChanged.connect(lambda _text: self._fill())
        top.addWidget(self.filter_edit, 1)
        self.kind = QComboBox(self)
        for kind, label in (("all", "All apps"), ("user", "User apps"), ("system", "System apps")):
            self.kind.addItem(tr(label), kind)
        self.kind.currentIndexChanged.connect(lambda _i: self.refresh())
        top.addWidget(self.kind)
        self.refresh_button = QPushButton(tr("Refresh"), self)
        self.refresh_button.clicked.connect(lambda _checked=False: self.refresh())
        top.addWidget(self.refresh_button)
        self.layout_.addLayout(top)
        self.table = QTableWidget(0, len(self.COLUMNS), self)
        self.table.setHorizontalHeaderLabels([tr(c) for c in self.COLUMNS])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        from ui.column_fit import ColumnFitter

        # Package takes the free width; every divider stays draggable.
        self._columns = ColumnFitter(self.table, fill=0)
        self.table.doubleClicked.connect(lambda _index: self.details())
        self.layout_.addWidget(self.table, 1)
        buttons = QHBoxLayout()
        self.buttons = {}
        for key, label, slot in (("details", "Details…", self.details), ("start", "Start", self.start),
                                 ("stop", "Stop", self.stop), ("uninstall", "Uninstall…", self.uninstall),
                                 ("install", "Install APK…", self.install),
                                 ("backup", "Back Up APK…", self.backup)):
            button = QPushButton(tr(label), self)
            button.clicked.connect(lambda _checked=False, s=slot: s())
            buttons.addWidget(button)
            self.buttons[key] = button
        buttons.addStretch(1)
        self.layout_.addLayout(buttons)
        self.finish_layout()
        self.apps: list[dict] = []

    def refresh(self, *, keep_note: bool = False) -> None:
        kind = self.kind.currentData()
        self.run(lambda tools: tools.list_apps({"kind": kind, "max_results": A.MAX_APPS}),
                 lambda out: self._listed(out, keep_note), keep_note=keep_note)

    def _listed(self, out, keep_note: bool = False) -> None:
        self.apps = out["apps"]
        self._fill()
        if not keep_note:
            self.note.setText(tr("{count} apps").format(count=out["count"]))

    def _fill(self) -> None:
        wanted = self.filter_edit.text().strip().lower()
        rows = [a for a in self.apps if wanted in a["package"].lower()]
        self.table.setRowCount(len(rows))
        for row, app in enumerate(rows):
            self.table.setItem(row, 0, _cell(app["package"]))
            self.table.setItem(row, 1, _cell(app["version_code"]))
            self.table.setItem(row, 2, _cell(app["installer"]))
            self.table.setItem(row, 3, _cell(tr("system") if app["system"] else tr("user")))
            self.table.setItem(row, 4, _cell(tr("enabled") if app["enabled"] else tr("disabled")))

    def selected(self) -> str | None:
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        if item is None:
            self.note.setText(tr("Select an app first."))
            return None
        return item.text()

    def details(self) -> None:
        package = self.selected()
        if package is None:
            return
        self.run(lambda tools: tools.app_info({"package": package}),
                 lambda info: AppInfoDialog(self, info).exec())

    def start(self) -> None:
        package = self.selected()
        if package is None or not self.confirm(
                tr("Start"), tr("Start {package} on the device?").format(package=package),
                tr("start {package}").format(package=package)):
            return
        self.run(lambda tools: tools.start_app({"package": package}),
                 lambda out: self.note.setText(tr("{package} started.").format(package=package)))

    def stop(self) -> None:
        package = self.selected()
        if package is None or not self.confirm(
                tr("Stop"), tr("Force-stop {package}? What it has not saved is lost.").format(
                    package=package), tr("force-stop {package}").format(package=package)):
            return
        self.run(lambda tools: tools.stop_app({"package": package}),
                 lambda out: self.note.setText(tr("{package} stopped.").format(package=package)))

    def uninstall(self) -> None:
        package = self.selected()
        if package is None or not self.confirm(
                tr("Uninstall"), tr("Uninstall {package} and everything it stored? This cannot "
                                    "be undone.").format(package=package),
                tr("uninstall {package}").format(package=package), countdown=True):
            return

        def done(_out):
            self.note.setText(tr("{package} uninstalled.").format(package=package))
            self.refresh_later()

        self.run(lambda tools: tools.uninstall_app({"package": package}), done)

    def refresh_later(self) -> None:
        """The list again after a change, the change's note kept."""
        QTimer.singleShot(0, lambda: self.refresh(keep_note=True))

    def install(self) -> None:
        path, _filter = QFileDialog.getOpenFileName(self, tr("Install APK"), "",
                                                    tr("Android apps (*.apk)"))
        if not path or not self.confirm(
                tr("Install APK"), tr("Install {name} on the device? An installed app of that "
                                      "package is updated.").format(name=os.path.basename(path)),
                tr("install {name}").format(name=os.path.basename(path))):
            return

        def done(_out):
            self.note.setText(tr("{name} installed.").format(name=os.path.basename(path)))
            self.refresh_later()

        real = os.path.realpath(path)  # picked by a person: a link of theirs is fine
        self.run(lambda tools: tools.install_app({}, real, one_name=False), done)

    def backup(self) -> None:
        package = self.selected()
        if package is None:
            return
        folder = QFileDialog.getExistingDirectory(self, tr("Back Up APK to"))
        if not folder:
            return

        def place(name, write):
            target = _free_local_name(folder, name)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(os.open(target, flags, 0o644), "wb") as fh:
                try:
                    write(fh)
                except BaseException:
                    fh.close()
                    os.unlink(target)
                    raise
            return target, os.path.getsize(target)

        self.run(lambda tools: tools.export_app({"package": package}, place),
                 lambda out: self.note.setText(tr("{count} files saved in {folder}.").format(
                     count=len(out["files"]), folder=folder)))


def _free_local_name(folder: str, name: str) -> str:
    """``folder/name``, or ``name (2)`` ... when it is taken; *name* is
    the device's (a package and an APK name) and holds no folder."""
    name = os.path.basename(name.replace("\\", "/")) or "app.apk"
    stem, ext = os.path.splitext(name)
    for n in range(1, 10_000):
        candidate = os.path.join(folder, name if n == 1 else f"{stem} ({n}){ext}")
        if not os.path.lexists(candidate):
            return candidate
    raise OSError(f"no free name for {name} in {folder}")


class AppInfoDialog(QDialog):
    """One app's details and runtime permissions, with Grant / Revoke."""

    def __init__(self, tab: AppsTab, info: dict) -> None:
        super().__init__(tab)
        from ui.close_corner import add_close_corner
        from ui.icon_provider import set_window_icon

        set_window_icon(self, "android")
        self.tab = tab
        self.info = info
        self.setWindowTitle(tr("App: {package}").format(package=info["package"]))
        layout = QVBoxLayout(self)
        form = QFormLayout()
        for key, label in (("version_name", "Version"), ("version_code", "Version code"),
                           ("target_sdk", "Target SDK"), ("installer", "Installer"),
                           ("first_install_time", "Installed"), ("last_update_time", "Updated"),
                           ("uid", "UID")):
            value = QLabel("–" if info.get(key) in (None, "") else str(info[key]), self)
            value.setTextFormat(Qt.TextFormat.PlainText)
            form.addRow(tr(label), value)
        layout.addLayout(form)
        if not info.get("consistent", True):
            warning = QLabel(info.get("note", ""), self)
            warning.setTextFormat(Qt.TextFormat.PlainText)
            warning.setWordWrap(True)
            layout.addWidget(warning)
        self.table = QTableWidget(0, 2, self)
        self.table.setHorizontalHeaderLabels([tr("Permission"), tr("Granted")])
        from ui.column_fit import ColumnFitter

        self._columns = ColumnFitter(self.table, fill=0)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        perms = info.get("runtime_permissions", [])
        self.table.setRowCount(len(perms))
        for row, perm in enumerate(perms):
            self.table.setItem(row, 0, _cell(perm["name"]))
            self.table.setItem(row, 1, _cell(tr("yes") if perm["granted"] else tr("no")))
        layout.addWidget(self.table, 1)
        row = QHBoxLayout()
        self.grant_button = QPushButton(tr("Grant…"), self)
        self.grant_button.clicked.connect(lambda _checked=False: self.change("grant"))
        self.revoke_button = QPushButton(tr("Revoke…"), self)
        self.revoke_button.clicked.connect(lambda _checked=False: self.change("revoke"))
        row.addWidget(self.grant_button)
        row.addWidget(self.revoke_button)
        row.addStretch(1)
        close = QPushButton(tr("Close"), self)
        close.clicked.connect(self.accept)
        row.addWidget(close)
        layout.addLayout(row)
        self.resize(560, 480)
        add_close_corner(self)

    def change(self, verb: str) -> None:
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        if item is None:
            return
        permission, package = item.text(), self.info["package"]
        if verb == "grant":
            ok = self.tab.confirm(tr("Grant"), tr("Grant {permission} to {package}?").format(
                permission=permission, package=package),
                tr("grant {permission} to {package}").format(permission=permission, package=package))
        else:
            ok = self.tab.confirm(tr("Revoke"), tr("Revoke {permission} of {package}? Android ends "
                                                   "the app; what it has not saved is lost.").format(
                permission=permission, package=package),
                tr("revoke {permission} of {package}").format(permission=permission, package=package))
        if not ok:
            return
        method = "grant_permission" if verb == "grant" else "revoke_permission"

        def done(out, row=row):
            granted = out.get("granted")
            self.table.setItem(row, 1, _cell("?" if granted is None else tr("yes") if granted else tr("no")))

        self.tab.run(lambda tools: getattr(tools, method)({"package": package, "permission": permission}),
                     done)


# ---------------------------------------------------------------------------
# SMS
# ---------------------------------------------------------------------------

class SmsTab(_Tab):
    def __init__(self, window) -> None:
        super().__init__(window)
        top = QHBoxLayout()
        self.box = QComboBox(self)
        for box, label in (("inbox", "Inbox"), ("sent", "Sent"), ("draft", "Drafts"), ("all", "All")):
            self.box.addItem(tr(label), box)
        top.addWidget(self.box)
        self.read_button = QPushButton(tr("Read Messages"), self)
        self.read_button.setToolTip(tr("Messages are private; Android lets the shell read them on "
                                       "some builds only"))
        self.read_button.clicked.connect(lambda _checked=False: self.refresh())
        top.addWidget(self.read_button)
        top.addStretch(1)
        # The phone's conversations, contacts and sending: the Messages window.
        self.messages_button = QPushButton(tr("Open Messages…"), self)
        self.messages_button.setToolTip(tr("Conversations, contacts and sending in the Messages "
                                           "window (with the companion app)"))
        self.messages_button.clicked.connect(lambda _checked=False: self.open_messages())
        top.addWidget(self.messages_button)
        self.layout_.addLayout(top)
        self.table = QTableWidget(0, 3, self)
        self.table.setHorizontalHeaderLabels([tr("Date"), tr("From / To"), tr("Text")])
        from ui.column_fit import ColumnFitter

        self._columns = ColumnFitter(self.table, fill=2)  # the text takes the free width
        self.layout_.addWidget(self.table, 1)
        row = QHBoxLayout()
        self.write_button = QPushButton(tr("Write into Store…"), self)
        self.write_button.setToolTip(tr("Store a message on the device without sending it"))
        self.write_button.clicked.connect(lambda _checked=False: self.write())
        self.send_button = QPushButton(tr("Prepare SMS…"), self)
        self.send_button.setToolTip(tr("Open the phone's SMS app with number and text; a person "
                                       "at the phone taps Send"))
        self.send_button.clicked.connect(lambda _checked=False: self.prepare())
        row.addWidget(self.write_button)
        row.addWidget(self.send_button)
        row.addStretch(1)
        self.layout_.addLayout(row)
        self.finish_layout()

    def open_messages(self):
        from ui.messages_window import open_for_adb

        return open_for_adb(self.window_.backend, self.window_)

    def refresh(self) -> None:
        box = self.box.currentData()
        self.run(lambda tools: tools.list_sms({"box": box, "max_results": A.SMS_MAX_LIMIT}),
                 self._listed)

    def _listed(self, out) -> None:
        messages = out["messages"]
        self.table.setRowCount(len(messages))
        for row, msg in enumerate(messages):
            self.table.setItem(row, 0, _cell((msg["date"] or "").replace("T", " ").rstrip("Z")))
            self.table.setItem(row, 1, _cell(msg["address"]))
            self.table.setItem(row, 2, _cell((msg["body"] or "").replace("\n", " ")))
        self.note.setText(tr("{shown} of {count} messages").format(shown=len(messages),
                                                                    count=out["count"]))

    def _ask(self, title: str, who: str) -> tuple[str, str] | None:
        dialog = SmsDialog(self, title, who)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return None
        return dialog.who.text().strip(), dialog.text.toPlainText()

    def write(self) -> None:
        got = self._ask(tr("Write into Store"), tr("Sender or recipient"))
        if got is None:
            return
        address, body = got
        if not self.confirm(tr("Write into Store"), tr("Store a message from or to {address} on the "
                                                       "device? Nothing is sent.").format(address=address),
                            tr("write an SMS into the store")):
            return
        self.run(lambda tools: tools.write_sms({"address": address, "body": body}),
                 lambda out: self.note.setText(tr("Stored.") if out.get("stored")
                                               else out.get("note", "")))

    def prepare(self) -> None:
        got = self._ask(tr("Prepare SMS"), tr("Number"))
        if got is None:
            return
        number, text = got
        if not self.confirm(tr("Prepare SMS"), tr("Open the SMS app on the phone with a message to "
                                                  "{number}? axross does not send it: a person at "
                                                  "the phone taps Send.").format(number=number),
                            tr("prepare an SMS to {number}").format(number=number)):
            return
        self.run(lambda tools: tools.compose_sms({"number": number, "text": text}),
                 lambda out: self.note.setText(tr("The SMS app is open on the phone; nothing "
                                                  "has been sent.")))


class SmsDialog(QDialog):
    """An address or number, and a text."""

    def __init__(self, parent: QWidget, title: str, who: str) -> None:
        super().__init__(parent)
        from ui.close_corner import add_close_corner
        from ui.icon_provider import set_window_icon

        set_window_icon(self, "chat")
        self.setWindowTitle(title)
        layout = QFormLayout(self)
        self.who = QLineEdit(self)
        self.who.setMaxLength(40)
        layout.addRow(who, self.who)
        self.text = QPlainTextEdit(self)
        layout.addRow(tr("Text"), self.text)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                                   | QDialogButtonBox.StandardButton.Cancel, self)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addRow(buttons)
        add_close_corner(self)


# ---------------------------------------------------------------------------
# Logcat
# ---------------------------------------------------------------------------

#: Right-to-left letters (Hebrew, Arabic, Syriac, Thaana, NKo ...).
_RTL = "\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc"
#: Left-to-right letters, roughly (Latin, Greek, Cyrillic, the Indic and
#: South-East Asian scripts, Tibetan, kana and CJK, Hangul).
_LTR = ("A-Za-z\u00c0-\u024f\u0370-\u03ff\u0400-\u052f\u0900-\u0dff\u0e00-\u0eff"
        "\u0f00-\u0fff\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af")
_RTL_RE = re.compile(f"[{_RTL}]")
#: The last letter of a run of one direction before a letter of the other
#: (blanks, digits and signs between them change nothing).
_DIRECTION_SWITCH_RE = re.compile(f"[{_RTL}](?=[^{_RTL}{_LTR}]*[{_LTR}])"
                                  f"|[{_LTR}](?=[^{_RTL}{_LTR}]*[{_RTL}])")
#: Direction changes past which a line is shown cut (its first characters
#: and a note) - when it also switches at least every ten characters: a
#: line that switches direction every few characters costs the layout 4-5
#: times a CJK line, and a screen of them 0.4 s to paint. Ordinary Arabic
#: or Hebrew with Latin words in it switches far less.
DIRECTION_SWITCHES_MAX = 24
VIEW_CUT_CHARS = 160


def _view_line(line: str) -> str:
    """How the view shows *line*: as it is - or, for a line crafted to switch
    direction all the time, its start and how much is left out. The search
    and F3 still go by the whole line; Save writes it in full."""
    if len(line) <= VIEW_CUT_CHARS or not _RTL_RE.search(line):
        return line
    switches = len(_DIRECTION_SWITCH_RE.findall(line))
    if switches <= DIRECTION_SWITCHES_MAX or switches * 10 < len(line):
        return line  # (mixed text switches far less than every ten characters)
    return line[:VIEW_CUT_CHARS] + " " + tr("[… {count} more characters; Save writes the "
                                             "whole line]").format(count=len(line) - VIEW_CUT_CHARS)


class LogcatTab(_Tab):
    def __init__(self, window) -> None:
        super().__init__(window)
        top = QHBoxLayout()
        self.priority = QComboBox(self)
        for code, label in (("V", "Verbose"), ("D", "Debug"), ("I", "Info"), ("W", "Warning"),
                            ("E", "Error"), ("F", "Fatal")):
            self.priority.addItem(tr(label), code)
        top.addWidget(self.priority)
        self.tag = QLineEdit(self)
        self.tag.setPlaceholderText(tr("Tag"))
        top.addWidget(self.tag)
        self.package = QLineEdit(self)
        self.package.setPlaceholderText(tr("App package"))
        top.addWidget(self.package)
        self.lines = QSpinBox(self)
        self.lines.setRange(10, A.LOGCAT_MAX_LINES)
        self.lines.setValue(300)
        self.lines.setSuffix(tr(" lines"))
        top.addWidget(self.lines)
        self.refresh_button = QPushButton(tr("Read"), self)
        self.refresh_button.clicked.connect(lambda _checked=False: self.refresh())
        top.addWidget(self.refresh_button)
        self.follow = QCheckBox(tr("Follow"), self)
        self.follow.toggled.connect(self._follow_toggled)
        top.addWidget(self.follow)
        self.pause_button = QPushButton(tr("Pause"), self)
        self.pause_button.setCheckable(True)
        top.addWidget(self.pause_button)
        self.save_button = QPushButton(tr("Save…"), self)
        self.save_button.clicked.connect(lambda _checked=False: self.save())
        top.addWidget(self.save_button)
        self.layout_.addLayout(top)
        # -- the search over the lines read: as they are typed, also while
        # Follow reads new ones (on the lines here, nothing asks the phone)
        search_row = QHBoxLayout()
        self.search = QLineEdit(self)
        self.search.setPlaceholderText(tr("Search the log (Ctrl+F)"))
        self.search.setClearButtonEnabled(True)
        self.search.setAccessibleName(tr("Search the log"))
        # Debounced, and a regular expression off the GUI thread with a time
        # budget (ui.logcat_search: the phone's lines can make a pattern
        # backtrack for seconds).
        from ui import logcat_search as LS

        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(LS.DEBOUNCE_MS)
        self._search_timer.timeout.connect(lambda: self._render(keep_end=False))
        self._regex_search = LS.RegexSearch(self)
        self._regex_search.finished.connect(self._regex_done)
        # Its child ended with the window (AndroidDeviceWindow.done /
        # closeEvent), or once the tab is collected: a finalizer over the
        # search, not a Python slot on the tab's own destroyed signal (that
        # ran inside the deletion). stop() is safe on any thread.
        import weakref

        self._finalizer = weakref.finalize(self, self._regex_search.stop)
        self._finalizer.atexit = False
        self._result = None
        self._version = 0
        self._shown: list[str] | None = None
        self._loading = None  # a part of a big text is due in the next GUI turn
        self._part_size = 8_000  # bytes a part, by what a byte cost the last time
        self._byte_cost = None  # seconds a byte of the last part cost the layout
        self._painted_at = 0.0  # when the view was last let paint during a load
        self._goto = None  # F3's line, gone to when the view has taken it in
        self._shown_for = None  # (key, version, mode) of the answer _shown was made from
        self._in_view: list[str] = []  # the first lines of _shown the view holds
        self._restore = None  # the cursor's line, put back once the view has it all
        self._keep_end = False
        self.search.textChanged.connect(lambda _text: self._apply_search())
        self.search.returnPressed.connect(lambda: self.find_next(backward=False))
        search_row.addWidget(self.search, 1)
        self.search_mode = QComboBox(self)
        for key, label in (("find", "Mark the hits"), ("only", "Only matching lines"),
                           ("hide", "Hide matching lines")):
            self.search_mode.addItem(tr(label), key)
        self.search_mode.setAccessibleName(tr("What the search does"))
        self.search_mode.currentIndexChanged.connect(lambda _i: self._apply_search())
        search_row.addWidget(self.search_mode)
        self.regex = QCheckBox(tr("Regular expression"), self)
        self.regex.toggled.connect(lambda _on: self._apply_search())
        search_row.addWidget(self.regex)
        self.case = QCheckBox(tr("Match case"), self)
        self.case.toggled.connect(lambda _on: self._apply_search())
        search_row.addWidget(self.case)
        self.prev_button = QPushButton(tr("Previous"), self)
        self.prev_button.clicked.connect(lambda _checked=False: self.find_next(backward=True))
        search_row.addWidget(self.prev_button)
        self.next_button = QPushButton(tr("Next"), self)
        self.next_button.clicked.connect(lambda _checked=False: self.find_next(backward=False))
        search_row.addWidget(self.next_button)
        self.hits = QLabel("", self)
        self.hits.setProperty("role", "muted")
        search_row.addWidget(self.hits)
        self.layout_.addLayout(search_row)
        self.view = QPlainTextEdit(self)
        self.view.setReadOnly(True)
        self.view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.view.setMaximumBlockCount(A.LOGCAT_MAX_LINES)
        self._mark_timer = QTimer(self)  # the marks follow the view as it scrolls
        self._mark_timer.setSingleShot(True)
        self._mark_timer.setInterval(30)
        self._mark_timer.timeout.connect(self._mark_window)
        self.view.verticalScrollBar().valueChanged.connect(lambda _v: self._mark_timer.start())
        self.layout_.addWidget(self.view, 1)
        self.finish_layout()
        #: The lines last read from the phone, as read (the view shows them
        #: filtered by the search).
        self._lines: list[str] = []
        self._count = 0
        for keys, slot in ((QKeySequence.StandardKey.Find, self._focus_search),
                           (QKeySequence.StandardKey.FindNext, lambda: self.find_next(backward=False)),
                           (QKeySequence.StandardKey.FindPrevious, lambda: self.find_next(backward=True))):
            shortcut = QShortcut(QKeySequence(keys), self)
            shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            shortcut.activated.connect(slot)
        self.timer = QTimer(self)
        self.timer.setInterval(FOLLOW_MS)
        self.timer.timeout.connect(self._tick)

    def _follow_toggled(self, on: bool) -> None:
        if on:
            self.timer.start()
            self.refresh()
        else:
            self.timer.stop()

    def _tick(self) -> None:
        if not self.pause_button.isChecked() and not self.job.running and self.isVisible():
            self.refresh()

    def args(self) -> dict:
        args = {"max_lines": self.lines.value(), "min_priority": self.priority.currentData()}
        if self.tag.text().strip():
            args["tag"] = self.tag.text().strip()
        if self.package.text().strip():
            args["package"] = self.package.text().strip()
        return args

    def refresh(self) -> None:
        args = self.args()
        self.run(lambda tools: tools.logcat(args), self._show)

    def _show(self, out) -> None:
        if self.pause_button.isChecked():
            return
        lines = list(out["lines"])
        if lines == self._lines and out["count"] == self._count:
            return  # nothing new: no search again (a regex child, a render)
        self._lines = lines
        self._count = out["count"]
        self._version += 1
        self._render(keep_end=True)

    # -- the search --------------------------------------------------------
    def _focus_search(self) -> None:
        self.search.setFocus(Qt.FocusReason.ShortcutFocusReason)
        self.search.selectAll()

    def search_key(self) -> tuple:
        return (self.search.text(), self.regex.isChecked(), self.case.isChecked())

    def search_result(self, *, start: bool = True):
        """The search over the lines read: None without one, the
        :class:`ui.logcat_search.Result`, or "pending" while a regular
        expression runs off the GUI thread (*start*: start it then)."""
        from ui import logcat_search as LS

        key = self.search_key()
        text, regex, case = key
        if not text:
            return None
        result = self._result
        if result is not None and result.key == key and result.version == self._version:
            return result
        if not regex:
            self._result = LS.plain_search(self._lines, text, case, key, self._version)
            return self._result
        if self._regex_search.known_too_slow(text, case):
            # Too slow once: not tried again on every Follow tick (a child
            # killed every 2 s burnt most of a core) - until the key changes.
            self._result = LS.Result(key, self._version, error="too slow", too_slow=True)
            return self._result
        if start:
            self._regex_search.start(self._lines, text, case, key, self._version)
        return "pending"

    def searching(self) -> bool:
        """Whether a search waits (typing) or runs (a regular expression),
        or the view still takes in the lines (a big log, a part a turn)."""
        return self._search_timer.isActive() or self._regex_search.running \
            or self._loading is not None

    def _regex_done(self, result) -> None:
        if result.key == self.search_key() and result.version == self._version:
            self._result = result
            self._render(keep_end=True)

    def _apply_search(self) -> None:
        self._search_timer.start()

    #: Characters the view takes in one GUI turn: a full log (2000 lines
    #: of 1000 characters) is set in parts, never 2 MB at once.
    LOAD_CHARS = 50_000

    def _set_shown(self, shown: list[str]) -> None:
        """The lines shown (:attr:`_shown`, the one list F3, the marks and
        Save go by) - the view catches up with it, a part of
        :data:`LOAD_CHARS` a GUI turn: :attr:`_in_view` is what it holds,
        always the first lines of :attr:`_shown`. A Follow tick drops the
        lines that scrolled off and the view appends only what it lacks; a
        read arriving while the view still takes in a long text loses
        nothing (the view only ever compares with what it really holds)."""
        if shown == self._shown:
            return
        self.view.setExtraSelections([])  # laid out again for every change otherwise
        old_shown = self._shown or []
        self._shown = list(shown)
        if self._goto is not None:
            self._goto = self._map_goto(self._goto, old_shown, self._shown)
        held = self._in_view
        cut = self._overlap(held, self._shown)
        if cut is not None and held:
            if cut:
                # One jump to the first line kept: moving block by block laid
                # out every line passed (4-5 ms a line of CJK or emoji - a
                # Follow tick of a busy log held the window for 1.1-1.7 s).
                doc = self.view.document()
                top = QTextCursor(doc)
                top.setPosition(doc.findBlockByNumber(cut).position(),
                                QTextCursor.MoveMode.KeepAnchor)
                top.removeSelectedText()
                self._in_view = held[cut:]
            # The new lines from the next GUI turn on: the cut was this one's.
            self._catch_up(take=bool(not cut))
            return
        if self._restore is None:
            cursor = self.view.textCursor()
            old_block = cursor.block()
            if cursor.hasSelection() or cursor.position():
                self._restore = (old_block.text(), old_block.blockNumber(),
                                 cursor.positionInBlock(), cursor.anchor() - old_block.position())
        self.view.setPlainText("")
        self._in_view = []
        self._catch_up()

    def _map_goto(self, goto, old: list[str], new: list[str]):
        """F3's waiting target (*goto*: number, begin, end, its line's text,
        the mode) in the new lines shown: by how many lines a Follow tick
        dropped, else its line's text nearest its old place; None when it
        is gone."""
        number, begin, end, text, mode = goto
        cut = self._overlap(old, new)
        if cut is not None and 0 <= number - cut < len(new) and new[number - cut] == text:
            return (number - cut, begin, end, text, mode)
        same = [n for n, line in enumerate(new) if line == text]
        if not same:
            return None
        guess = number - (cut or 0)
        return (min(same, key=lambda n: abs(n - guess)), begin, end, text, mode)

    @staticmethod
    def _overlap(old: list[str], new: list[str]) -> int | None:
        """How many of *old*'s first lines *new* dropped, when *new* is
        *old* without them and with lines appended (a Follow tick); None
        when it is not."""
        if not old or not new:
            return None
        start = 0
        for _try in range(64):
            try:
                at = old.index(new[0], start)
            except ValueError:
                return None
            keep = len(old) - at
            if keep <= len(new) and old[at:] == new[:keep]:
                return at
            start = at + 1
        return None

    def _next_part(self) -> list[str]:
        """The lines of :attr:`_shown` the view takes in next: as many as
        :attr:`_part_size` bytes of UTF-8 (a CJK or emoji character costs the
        layout several times a Latin one), at least one line."""
        shown, have = self._shown or [], len(self._in_view)
        part, size = [], 0
        for line in shown[have:]:
            part.append(line)
            size += len(line.encode("utf-8", "surrogatepass")) + 1
            if size >= self._part_size:
                break
        return part

    #: The GUI-turn budget of one part (seconds): a part that took longer
    #: halves the next one, a quick one doubles it (up to LOAD_CHARS).
    PART_BUDGET_S = 0.05

    def _take(self, part: list[str]) -> None:
        started = time.monotonic()
        shown = [_view_line(line) for line in part]
        if not self._in_view:
            self.view.setPlainText("\n".join(shown))
        elif self.view.document().isEmpty():
            # The view holds one empty line: an append to an empty document
            # adds no line, so the empty one would be lost (one line off).
            self.view.setPlainText("\n".join([_view_line(ln) for ln in self._in_view] + shown))
        else:
            # A cursor that ends at the document's end - F3's selection on the
            # last line the view holds so far - would be carried along by the
            # append to the last line taken in: it stays where it was.
            doc = self.view.document()
            cursor = self.view.textCursor()
            kept = (cursor.anchor(), cursor.position())
            at_end = doc.characterCount() - 1 in kept
            self.view.appendPlainText("\n".join(shown))
            if at_end and not self._keep_end:
                back = QTextCursor(doc)
                back.setPosition(kept[0])
                back.setPosition(kept[1], QTextCursor.MoveMode.KeepAnchor)
                self.view.setTextCursor(back)
        self._in_view = self._in_view + part
        took = time.monotonic() - started
        # The next part from what a byte of these lines cost: at once up when
        # it cost more, slowly down when less (one append of the same lines
        # varies tenfold; crafted bidi lines cost 4-5 times a CJK byte).
        size = sum(len(line.encode("utf-8", "surrogatepass")) + 1 for line in part)
        cost = took / max(1, size)
        if self._byte_cost is None or cost > self._byte_cost:
            self._byte_cost = cost
        else:
            self._byte_cost = 0.75 * self._byte_cost + 0.25 * cost
        self._part_size = int(min(self.LOAD_CHARS,
                                  max(1_000, self.PART_BUDGET_S / max(self._byte_cost, 1e-9))))

    def _catch_up(self, *, take: bool = True) -> None:
        """One part into the view now (*take*), the next ones in later GUI
        turns, until it holds all of :attr:`_shown`; then the cursor, the
        end and the marks."""
        part = self._next_part() if take else []
        if part:
            self._take(part)
        if self._goto is not None and self._goto[0] < len(self._in_view):
            goto, self._goto = self._goto, None
            # As F3 itself (find_next): the reload's own cursor and end no
            # longer apply - a Follow tick since may have asked for the end.
            self._restore = None
            self._keep_end = False
            self._go_to(*goto[:3])
        if len(self._in_view) < len(self._shown or []):
            if self._loading is None:
                self._loading = True
                # No repaint per part: laying out the visible lines of a CJK
                # or emoji log again after every part doubled each GUI turn -
                # but one every PAINT_EVERY_S (_load_turn), never a blank view.
                viewport = self.view.viewport()
                if viewport.updatesEnabled():
                    viewport.setUpdatesEnabled(False)
                    self._painted_at = time.monotonic()
                QTimer.singleShot(0, self._load_turn)
            return
        self._loading = None
        self.view.viewport().setUpdatesEnabled(True)
        restore, self._restore = self._restore, None
        if restore is not None:
            self._restore_cursor(restore)
        if self._keep_end:
            bar = self.view.verticalScrollBar()
            bar.setValue(bar.maximum())
        self._mark_timer.start()

    #: Seconds between two paints of the view while it takes a log in.
    PAINT_EVERY_S = 0.25

    def _load_turn(self) -> None:
        if time.monotonic() - self._painted_at >= self.PAINT_EVERY_S:
            # Show what the view holds now: updates on, a paint, the next part
            # a moment later (the paint comes first).
            self._painted_at = time.monotonic()
            viewport = self.view.viewport()
            viewport.setUpdatesEnabled(True)
            viewport.update()
            QTimer.singleShot(30, self._load_turn_after_paint)
            return
        self._loading = None
        self._catch_up()

    def _load_turn_after_paint(self) -> None:
        self._painted_at = time.monotonic()
        self._loading = None
        self._catch_up()

    def _go_to(self, number: int, begin: int, end: int) -> None:
        """Select columns *begin*..*end* of line *number* (in the view)."""
        block = self.view.document().findBlockByNumber(number)
        if not block.isValid():
            return
        end = end if end > begin else max(1, len(block.text()))
        cursor = QTextCursor(block)
        cursor.setPosition(block.position() + min(begin, block.length() - 1))
        cursor.setPosition(block.position() + min(max(end, begin + 1), block.length() - 1),
                           QTextCursor.MoveMode.KeepAnchor)
        self.view.setTextCursor(cursor)
        self.view.centerCursor()

    def _restore_cursor(self, remember) -> None:
        old_text, old_number, column, anchor_column = remember
        same = [n for n, line in enumerate(self._shown or []) if line == old_text]
        if not same:
            return
        number = min(same, key=lambda n: abs(n - old_number))
        block = self.view.document().findBlockByNumber(number)
        restored = QTextCursor(block)
        restored.setPosition(block.position() + max(0, min(anchor_column, block.length() - 1)))
        restored.setPosition(block.position() + max(0, min(column, block.length() - 1)),
                             QTextCursor.MoveMode.KeepAnchor)
        self.view.setTextCursor(restored)

    def _render(self, *, keep_end: bool) -> None:
        from core.i18n import format_count, tr_n

        bar = self.view.verticalScrollBar()
        at_end = bar.value() >= bar.maximum() - 2
        self._keep_end = keep_end and at_end
        result = self.search_result()
        if result == "pending":
            # A regular expression runs: what is shown - the last filter's
            # lines, its count, its marks - stays until the answer (Only and
            # Hide flashed every line meanwhile).
            if self._shown is None:
                self._set_shown(self._lines)
            last = self._result
            if last is None or last.key != self.search_key():
                self.hits.setText(tr("Searching…"))
            return
        valid = result is not None and not result.error
        mode = self.search_mode.currentData()
        self._shown_for = (result.key, result.version, mode) if valid else None
        if self._goto is not None and (self._goto[4] != mode or not valid):
            self._goto = None  # another mode's (or no search's) line numbers
        if valid and mode == "only":
            shown = [self._lines[n] for n in result.matched]
        elif valid and mode == "hide":
            skip = set(result.matched)
            shown = [line for n, line in enumerate(self._lines) if n not in skip]
        else:
            shown = self._lines
        self._set_shown(shown)
        if result is None:
            self.hits.setText("")
        elif result.too_slow:
            self.hits.setText(tr("The pattern takes too long on these lines; make it simpler"))
        elif result.failed:
            self.hits.setText(tr("The search failed: {error}").format(error=result.error))
        elif result.error:
            self.hits.setText(tr("Not a regular expression: {error}").format(error=result.error))
        else:
            self.hits.setText(tr_n(len(result.matched), "{count} matching line",
                                   "{count} matching lines",
                                   count=format_count(len(result.matched))))
        if keep_end and at_end:
            bar.setValue(bar.maximum())
        self._mark_window()
        if valid and mode != "find":
            self.note.setText(tr_n(self._count, "{shown} of {count} line shown",
                                   "{shown} of {count} lines shown",
                                   shown=format_count(len(shown)),
                                   count=format_count(self._count)))
        else:
            self.note.setText(tr_n(self._count, "{count} line", "{count} lines",
                                   count=format_count(self._count)))

    def _mark_window(self) -> None:
        """Mark the hits on the lines around the visible ones (all of them
        laid out cost a quarter of a second a render)."""
        import bisect

        from PyQt6.QtCore import QPoint

        from ui import logcat_search as LS

        if self._loading is not None:
            return  # marked once the view has all its lines
        result = self.search_result(start=False)
        if result == "pending":
            return  # the last marks stay until the answer
        if result is None or result.error or self.search_mode.currentData() != "find":
            self.view.setExtraSelections([])
            return
        top = self.view.cursorForPosition(QPoint(0, 0)).blockNumber()
        bottom = self.view.cursorForPosition(QPoint(0, self.view.viewport().height() - 1)).blockNumber()
        low, high = max(0, top - LS.MARK_WINDOW), bottom + LS.MARK_WINDOW
        fmt = QTextCharFormat()
        fmt.setBackground(QColor(255, 196, 0, 110))
        if result.whole_lines:
            fmt.setProperty(QTextCharFormat.Property.FullWidthSelection, True)
        doc = self.view.document()
        marks = []
        matched = result.matched
        for n in matched[bisect.bisect_left(matched, low):bisect.bisect_right(matched, high)]:
            block = doc.findBlockByNumber(n)
            if not block.isValid():
                break
            places = [(0, max(1, len(block.text())))] if result.whole_lines else result.places(n)
            if len(marks) >= LS.MAX_MARKS:
                break
            for begin, end in places[:LS.MAX_MARKS - len(marks)]:
                sel = QTextEdit.ExtraSelection()
                cursor = QTextCursor(block)
                cursor.setPosition(block.position() + min(begin, block.length() - 1))
                cursor.setPosition(block.position() + min(end, block.length() - 1),
                                   QTextCursor.MoveMode.KeepAnchor)
                sel.cursor = cursor
                sel.format = fmt
                marks.append(sel)
        self.view.setExtraSelections(marks)

    def find_next(self, *, backward: bool) -> bool:
        """Move to the next (or previous) line that matches, wrapping round;
        False when nothing matches, or when the lines shown were not made
        from the answer at hand in this mode (a mode switch, a search still
        running): nothing to go by then. A line the view has not taken in
        yet is gone to when it arrives (no long load in one GUI turn)."""
        import bisect

        result = self.search_result(start=False)
        if result == "pending":
            # A Follow tick's re-search runs: the view still shows the lines
            # the last answer was made for - go by it meanwhile.
            result = self._result
        mode = self.search_mode.currentData()
        if result is None or result.error \
                or self._shown_for != (result.key, result.version, mode):
            return False
        count = len(self._shown or [])
        if mode == "hide" or count == 0 or not result.matched:
            return False
        numbers = list(range(count)) if mode == "only" else result.matched
        if self._goto is not None:
            here = self._goto[0]
        else:
            current = self.view.textCursor().block()
            here = current.blockNumber() if current.isValid() else (count if backward else -1)
        if backward:
            at = bisect.bisect_left(numbers, here) - 1
            number = numbers[at] if at >= 0 else numbers[-1]
        else:
            at = bisect.bisect_right(numbers, here)
            number = numbers[at] if at < len(numbers) else numbers[0]
        if number >= count or (mode == "only" and number >= len(result.matched)):
            return False
        line = result.matched[number] if mode == "only" else number
        places = None if result.whole_lines else result.places(line)
        begin, end = places[0] if places else (0, 0)
        # F3 moves the cursor: the reload's own cursor and end no longer apply.
        self._restore = None
        self._keep_end = False
        if number < len(self._in_view):
            self._goto = None
            self._go_to(number, begin, end)
        else:
            self._goto = (number, begin, end, self._shown[number], mode)
        return True

    def save(self) -> None:
        path, _filter = QFileDialog.getSaveFileName(self, tr("Save Log"), "logcat.txt",
                                                    tr("Text files (*.txt)"))
        if not path:
            return
        try:
            # (what is shown: with a search that keeps or hides lines, the
            # lines kept)
            with open(path, "w", encoding="utf-8") as fh:
                # The lines shown - all of them, also while the view still
                # takes a long log in.
                fh.write("\n".join(self._shown if self._shown is not None else self._lines)
                         + "\n")
        except OSError as exc:
            self.note.setText(_error_text(exc))
            return
        self.note.setText(tr("Saved as {path}.").format(path=path))


# ---------------------------------------------------------------------------
# Screenshot
# ---------------------------------------------------------------------------

class ScreenshotTab(_Tab):
    def __init__(self, window) -> None:
        super().__init__(window)
        top = QHBoxLayout()
        self.take_button = QPushButton(tr("Take Screenshot"), self)
        self.take_button.clicked.connect(lambda _checked=False: self.take())
        top.addWidget(self.take_button)
        self.save_button = QPushButton(tr("Save…"), self)
        self.save_button.setEnabled(False)
        self.save_button.clicked.connect(lambda _checked=False: self.save())
        top.addWidget(self.save_button)
        top.addStretch(1)
        self.layout_.addLayout(top)
        self.image = QLabel(tr("No screenshot yet."), self)
        self.image.setAlignment(Qt.AlignmentFlag.AlignCenter)
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setWidget(self.image)
        self.layout_.addWidget(scroll, 1)
        self.finish_layout()
        self.png = b""

    def take(self) -> None:
        self.run(lambda tools: tools.screenshot(), self._show)

    def _show(self, out) -> None:
        pixmap = QPixmap()
        if not pixmap.loadFromData(out["png"], "PNG"):
            self.note.setText(tr("The device sent no image that can be shown."))
            return
        self.png = out["png"]
        target = self.image.parentWidget().size() if self.image.parentWidget() else self.image.size()
        if pixmap.height() > max(200, target.height()):
            pixmap = pixmap.scaledToHeight(max(200, target.height()),
                                           Qt.TransformationMode.SmoothTransformation)
        self.image.setPixmap(pixmap)
        self.save_button.setEnabled(True)
        self.note.setText(tr("{width} × {height} pixels").format(width=out["width"],
                                                                height=out["height"]))

    def save(self) -> None:
        if not self.png:
            return
        path, _filter = QFileDialog.getSaveFileName(self, tr("Save Screenshot"), "screenshot.png",
                                                    tr("PNG images (*.png)"))
        if not path:
            return
        try:
            with open(path, "wb") as fh:
                fh.write(self.png)
        except OSError as exc:
            self.note.setText(_error_text(exc))
            return
        self.note.setText(tr("Saved as {path}.").format(path=path))


# ---------------------------------------------------------------------------
# The window
# ---------------------------------------------------------------------------

class AndroidDeviceWindow(QDialog):
    """The Android Device window of one ADB connection (not modal)."""

    def __init__(self, backend, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        from ui.close_corner import add_close_corner
        from ui.icon_provider import set_window_icon

        self.backend = backend
        self.countdown_s = COUNTDOWN_S
        self.setModal(False)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        set_window_icon(self, "android")
        name = getattr(getattr(backend, "_axross_profile", None), "name", "") or \
            getattr(backend, "name", "") or "ADB"
        from ui.android_hub import backend_serial

        serial = backend_serial(backend)
        if serial and serial not in name:
            # Two phones of one model (profiles named after it) told apart.
            name = f"{name} ({serial})"
        self.setWindowTitle(tr("Android Device – {name}").format(name=name))
        layout = QVBoxLayout(self)
        self.tabs = QTabWidget(self)
        self.info_tab = InfoTab(self)
        self.apps_tab = AppsTab(self)
        self.sms_tab = SmsTab(self)
        self.logcat_tab = LogcatTab(self)
        self.screenshot_tab = ScreenshotTab(self)
        from ui.android_boot import BootTab  # bootloader lock, restarts into fastboot

        self.boot_tab = BootTab(self)
        for tab, label in ((self.info_tab, "Info"), (self.apps_tab, "Apps"), (self.sms_tab, "SMS"),
                           (self.logcat_tab, "Logcat"), (self.screenshot_tab, "Screenshot"),
                           (self.boot_tab, "Boot && Unlock")):
            self.tabs.addTab(tab, tr(label))
        layout.addWidget(self.tabs)
        self._loaded: set[int] = set()
        self.tabs.currentChanged.connect(self._first_look)
        if not _changes_allowed():
            for button in (self.info_tab.reboot_button, *(
                    self.apps_tab.buttons[k] for k in ("start", "stop", "uninstall", "install")),
                    self.sms_tab.write_button, self.sms_tab.send_button):
                button.setEnabled(False)
                button.setToolTip(tr("The paranoid security mode turns changes on a device off."))
        self.resize(860, 600)
        add_close_corner(self)
        self._first_look(0)

    def _first_look(self, index: int) -> None:
        """A tab reads the device the first time it is shown (Info, Apps);
        SMS, the log and the screen only when asked."""
        if index in self._loaded:
            return
        self._loaded.add(index)
        tab = self.tabs.widget(index)
        if tab is self.info_tab:
            tab.refresh()
        elif tab is self.apps_tab:
            tab.refresh()

    def show_tab(self, name: str) -> bool:
        """Show the tab *name* (``info``, ``apps``, ``sms``, ``logcat``,
        ``screenshot``, ``boot``); False when there is none of that name."""
        tab = getattr(self, f"{name}_tab", None)
        if not isinstance(tab, QWidget) or self.tabs.indexOf(tab) < 0:
            return False
        self.tabs.setCurrentWidget(tab)
        return True

    def jobs(self) -> list[ScanJob]:
        return [self.tabs.widget(i).job for i in range(self.tabs.count())]

    def done(self, result: int) -> None:  # noqa: D102 - stop the jobs with the window
        for job in self.jobs():
            job.abandon()
        self.logcat_tab.timer.stop()
        self.logcat_tab._regex_search.stop()
        super().done(result)

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt override
        for job in self.jobs():
            job.abandon()
        self.logcat_tab.timer.stop()
        self.logcat_tab._regex_search.stop()
        super().closeEvent(event)


__all__ = ["AndroidDeviceWindow", "CountdownDialog", "is_android", "open_for"]
