"""The Android Devices window: every Android phone this computer sees -
the ADB connections open in axross, the phones the adb server (or USB)
names, the phones in fastboot - and the tools for the one chosen.

Opened from Tools > Android Device… (Ctrl+Alt+A) and the toolbar's Android
button when the active pane is not a phone (on a phone's pane those open its
Android Device window), and from the Android Device window's Boot & Unlock
tab. The list is read on a worker thread every few seconds (never while a
command runs on a phone); the right side shows:

* an open ADB connection: Open Device Window, Boot & Unlock;
* a phone the adb server names but no pane has: Connect…, Reboot, and
  Sideload in recovery's sideload mode (ui.fastboot_panel.AdbToolPanel);
* a phone in fastboot / fastbootd: ui.fastboot_panel.FastbootPanel;
* nothing: how to connect a phone (USB debugging, MTP, fastboot, Wi-Fi)
  and where the platform tools are, or that they are missing.
"""

from __future__ import annotations

import logging
import weakref
from dataclasses import dataclass, field

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core import fastboot as F
from core.i18n import format_count, tr, tr_n
from ui.scan_job import ScanJob
from ui.screen_fit import fit_size

log = logging.getLogger(__name__)

#: Milliseconds between two looks at the phones attached.
REFRESH_MS = 3000

_HUBS: "weakref.WeakValueDictionary[int, AndroidDevicesWindow]" = weakref.WeakValueDictionary()


def adb_discover():
    """The adb server's phones (all states), or the USB ones (core.adb_server)."""
    from core.adb_server import discover

    return discover(timeout=1.5)


def backend_serial(backend) -> str:
    """The serial (or ``host:port``) an ADB connection reaches, '' when it
    takes the first phone on USB."""
    if getattr(backend, "_usb", False):
        return getattr(backend, "_usb_serial", "") or ""
    host, port = getattr(backend, "_host", ""), getattr(backend, "_port", 0)
    return f"{host}:{port}" if host and port else ""


def backend_name(backend) -> str:
    return getattr(getattr(backend, "_axross_profile", None), "name", "") or \
        getattr(backend, "name", "") or "ADB"


def window_connections(window) -> list:
    """The ADB connections of *window*'s panes, each once."""
    from ui.android_device import is_android

    found, seen = [], set()
    for pane in list(getattr(window, "_panes", []) or []):
        backend = getattr(pane, "_backend", None)
        if backend is not None and id(backend) not in seen and is_android(backend):
            seen.add(id(backend))
            found.append(backend)
    return found


@dataclass
class Row:
    key: tuple
    kind: str  # "connection", "adb", "fastboot"
    serial: str
    name: str
    state: str
    backend: object = field(default=None, repr=False)
    transport: str = ""  # fastboot: usb:1-2, …
    duplicate: bool = False  # another phone answers with this serial

    @property
    def mode_text(self) -> str:
        if self.kind == "connection":
            return tr("open in axross") + (f" ({self.state})" if self.state else "")
        if self.kind == "fastboot":
            if self.duplicate:
                return tr("{state} – two phones with this serial").format(state=self.state)
            return self.state
        return f"ADB: {self.state}"


def _cell(text: str) -> QTableWidgetItem:
    item = QTableWidgetItem(text)
    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
    return item


class AndroidDevicesWindow(QDialog):
    """The phones and the tools for the one chosen (not modal)."""

    COLUMNS = ("Phone", "Serial number", "Mode")

    def __init__(self, parent: QWidget | None = None, *, connections=None, connect=None,
                 prefer: tuple | None = None) -> None:
        super().__init__(parent)
        from ui.close_corner import add_close_corner
        from ui.icon_provider import set_window_icon
        from ui.plain_text import set_plain

        self.setModal(False)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        set_window_icon(self, "android")
        self.setWindowTitle(tr("Android Devices"))
        # Looked up in the first scan, on its worker (_scanned): shutil.which
        # stats every PATH folder, and one on a dead NFS or sshfs mount held
        # the window 6 s while it opened (final release review 1, P2-M3).
        self.fastboot_binary: str | None = None
        self.adb_binary: str | None = None
        self.tools_known = False
        if connections is None:
            import weakref as _weakref

            from PyQt6 import sip

            owner = _weakref.ref(parent) if parent is not None else (lambda: None)

            def connections():
                window = owner()
                return [] if window is None or sip.isdeleted(window) else \
                    window_connections(window)
        self._connections = connections
        self._connect = connect
        self._prefer = prefer
        self.rows: list[Row] = []
        #: The serials fastboot listed, each as often as it was listed.
        self.fastboot_serials: tuple[str, ...] = ()
        self._adb_source = ""
        self.panels: dict[tuple, QWidget] = {}
        self.scans = 0
        self._scan_note = ""

        layout = QVBoxLayout(self)
        top = QHBoxLayout()
        self.tools_label = set_plain(QLabel(self), self._tools_text())
        self.tools_label.setWordWrap(True)
        self.tools_label.setProperty("role", "muted")
        top.addWidget(self.tools_label, 1)
        self.refresh_button = QPushButton(tr("Refresh"), self)
        self.refresh_button.clicked.connect(lambda _checked=False: self.refresh())
        top.addWidget(self.refresh_button)
        layout.addLayout(top)
        split = QSplitter(Qt.Orientation.Horizontal, self)
        self.table = QTableWidget(0, len(self.COLUMNS), split)
        self.table.setHorizontalHeaderLabels([tr(c) for c in self.COLUMNS])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.itemSelectionChanged.connect(self._selected)
        self.table.doubleClicked.connect(lambda _index: self._activate())
        self.stack = QStackedWidget(split)
        self.help_page = self._help_page()
        self.stack.addWidget(self.help_page)
        split.addWidget(self.table)
        split.addWidget(self.stack)
        split.setStretchFactor(0, 2)
        split.setStretchFactor(1, 5)
        layout.addWidget(split, 1)
        self.note = set_plain(QLabel(self), "")
        self.note.setWordWrap(True)
        self.note.setProperty("role", "muted")
        layout.addWidget(self.note)

        self.scan_job = ScanJob(self, formatter=lambda _s: tr("Looking for phones…"))
        self.scan_job.finished.connect(self._scanned)
        self.timer = QTimer(self)
        self.timer.setInterval(REFRESH_MS)
        self.timer.timeout.connect(self._tick)  # a bound method: gone with the window
        # At most the screen (a 1024x600 netbook: it stood past the bottom).
        self.resize(fit_size((1000, 640), parent))
        add_close_corner(self)
        self.refresh()
        self.timer.start()

    # -- texts -------------------------------------------------------------------
    def _tools_text(self) -> str:
        if not self.tools_known:
            return tr("Looking for the platform tools (fastboot, adb)…")
        parts = [tr("fastboot: {path}").format(path=self.fastboot_binary) if self.fastboot_binary
                 else tr("fastboot is not installed – phones in fastboot are not shown"),
                 tr("adb: {path}").format(path=self.adb_binary) if self.adb_binary
                 else tr("adb (platform tools) is not installed – no sideload")]
        return " · ".join(parts)

    def _help_page(self) -> QWidget:
        from ui.plain_text import set_plain

        page = QScrollArea(self)
        page.setWidgetResizable(True)
        inner = QWidget(page)
        box = QVBoxLayout(inner)
        self.help_title = set_plain(QLabel(inner), tr("Choose a phone in the list."))
        font = self.help_title.font()
        font.setBold(True)
        self.help_title.setFont(font)
        self.help_title.setWordWrap(True)
        box.addWidget(self.help_title)
        self.help_text = set_plain(QLabel(inner), help_text())
        self.help_text.setWordWrap(True)
        self.help_text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        box.addWidget(self.help_text)
        row = QHBoxLayout()
        self.connect_button = QPushButton(tr("Connect over ADB…"), inner)
        self.connect_button.setToolTip(tr("The Connection Manager, with an ADB connection"))
        self.connect_button.clicked.connect(lambda _checked=False: self.connect_adb(""))
        row.addWidget(self.connect_button)
        row.addStretch(1)
        box.addLayout(row)
        box.addStretch(1)
        page.setWidget(inner)
        return page

    # -- the list ----------------------------------------------------------------
    def busy(self) -> bool:
        return any(getattr(p, "busy", lambda: False)() for p in self.panels.values())

    def snapshot(self) -> tuple[str, ...]:
        """The phones in fastboot the list shows, each serial as often as it
        is listed (a change needs them unchanged)."""
        return self.fastboot_serials

    def adb_server_running(self) -> bool:
        """Whether the last look found an adb server (not the USB devices)."""
        return self._adb_source == "server"

    def refresh(self, *, quiet: bool = False) -> bool:
        """Look at the phones again (on a worker); not while a command runs
        on one of them (quiet) or while the last look still runs."""
        if self.scan_job.running or (quiet and self.busy()):
            return False
        known, binary = self.tools_known, self.fastboot_binary

        def work(cancel, _progress):
            tools = None
            if not known:
                tools = (F.find_tool("fastboot"), F.find_tool("adb"))
                if cancel():
                    return None, [], "", tools
            fastboot_binary = binary if known else tools[0]
            try:
                adb = adb_discover()
            except Exception as exc:  # noqa: BLE001 - shown as a note, the list goes on
                log.debug("ADB device list: %s", exc)
                adb = None
            fastboot, error = [], ""
            if fastboot_binary:
                try:
                    fastboot = F.list_devices(fastboot_binary, cancelled=cancel)
                except F.ToolError as exc:
                    error = str(exc)
            return adb, fastboot, error, tools

        return self.scan_job.start(work)

    def _tick(self) -> None:
        from PyQt6 import sip

        if sip.isdeleted(self) or sip.isdeleted(self.scan_job) or not self.isVisible():
            return
        self.refresh(quiet=True)

    def refresh_soon(self) -> None:
        """A phone restarts: look again shortly (and the timer goes on)."""
        once = QTimer(self)  # a child: gone with the window, never fires after it
        once.setSingleShot(True)
        once.timeout.connect(self._tick)
        once.timeout.connect(once.deleteLater)
        once.start(1200)

    def _scanned(self, kind: str, value, cancelled: bool) -> None:
        if cancelled:
            return
        if kind == "error":
            self.note.setText(tr("The phones could not be listed: {why}").format(why=str(value)))
            return
        self.scans += 1
        adb, fastboot, error, tools = value
        if tools is not None and not self.tools_known:
            self.fastboot_binary, self.adb_binary = tools
            self.tools_known = True
            self.tools_label.setText(self._tools_text())
        rows: list[Row] = []
        by_serial: dict[str, Row] = {}
        for backend in list(self._connections() or []):
            serial = backend_serial(backend)
            row = Row(("connection", id(backend)), "connection", serial, backend_name(backend), "",
                      backend)
            rows.append(row)
            if serial:
                by_serial[serial] = row
        notes = []
        for dev in getattr(adb, "devices", ()) or ():
            if dev.serial in by_serial:
                by_serial[dev.serial].state = dev.state
                continue
            name = dev.model.replace("_", " ") if dev.model else dev.product or tr("Android phone")
            rows.append(Row(("adb", dev.serial), "adb", dev.serial, name, dev.state))
        if adb is not None and getattr(adb, "source", "") == "none" and getattr(adb, "note", ""):
            notes.append(tr("ADB: {why}").format(why=adb.note))
        for n, dev in enumerate(fastboot):
            if dev.duplicate:
                # Two phones, one serial: -s SERIAL reaches whichever fastboot
                # finds first, so neither is offered - a row each, explained.
                rows.append(Row(("fastboot-duplicate", dev.serial, dev.transport or n), "fastboot",
                                dev.serial, tr("Phone in fastboot"), dev.state,
                                transport=dev.transport, duplicate=True))
                continue
            panel = self.panels.get(("fastboot", dev.serial))
            name = tr("Phone in fastboot")
            if panel is not None and getattr(panel, "summary", None) and panel.summary.product \
                    and panel.loaded:
                name = panel.summary.product
            rows.append(Row(("fastboot", dev.serial), "fastboot", dev.serial, name, dev.state,
                            transport=dev.transport))
        if error:
            notes.append(tr("fastboot: {why}").format(why=error))
        self.fastboot_serials = tuple(sorted(d.serial for d in fastboot))
        self._adb_source = getattr(adb, "source", "") if adb is not None else ""
        self._scan_note = " ".join(notes)
        self._set_rows(rows)

    def _set_rows(self, rows: list[Row]) -> None:
        current = self.current_row()
        keep = current.key if current is not None else None
        self.rows = rows
        self.table.blockSignals(True)
        self.table.setRowCount(len(rows))
        for n, row in enumerate(rows):
            self.table.setItem(n, 0, _cell(row.name))
            self.table.setItem(n, 1, _cell(row.serial or "–"))
            self.table.setItem(n, 2, _cell(row.mode_text))
        self.table.blockSignals(False)
        keys = [r.key for r in rows]
        from ui.fastboot_panel import FastbootPanel

        for key, panel in self.panels.items():
            row = next((r for r in rows if r.key == key), None)
            if isinstance(panel, FastbootPanel):
                panel.set_present(row is not None, row.transport if row is not None else None,
                                  row.state if row is not None else None)
                # A phone replugged or restarted is read again as soon as it
                # answers; until then its changes stay off.
                if row is not None and not panel.loaded and not panel.busy() \
                        and (panel.variables or self.stack.currentWidget() is panel):
                    panel.refresh()
            else:
                panel.set_present(row is not None)
            if row is not None and hasattr(panel, "set_state") and row.kind == "adb":
                panel.set_state(row.state, row.name)
        wanted = None
        if keep in keys:
            wanted = keep
        elif self._prefer in keys:
            wanted = self._prefer
            self._prefer = None
        elif keep is None and len(rows) == 1:
            wanted = rows[0].key
        if wanted is not None:
            self.table.blockSignals(True)
            self.table.selectRow(keys.index(wanted))
            self.table.blockSignals(False)
        elif keep is not None:
            self.table.clearSelection()
        self._selected()
        if not rows:
            self.help_title.setText(tr("No Android phone found."))
        else:
            self.help_title.setText(tr("Choose a phone in the list."))
        count = tr_n(len(rows), "{count} phone", "{count} phones",
                     count=format_count(len(rows))) if rows else ""
        self.note.setText(" ".join(t for t in (count, self._scan_note) if t))

    def current_row(self) -> Row | None:
        selected = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not selected:
            return None
        index = selected[0].row()
        return self.rows[index] if 0 <= index < len(self.rows) else None

    def select(self, key: tuple) -> bool:
        keys = [r.key for r in self.rows]
        if key not in keys:
            self._prefer = key
            return False
        self.table.selectRow(keys.index(key))
        return True

    # -- the right side ------------------------------------------------------------
    def _selected(self) -> None:
        row = self.current_row()
        if row is None:
            self.stack.setCurrentWidget(self.help_page)
            return
        panel = self.panels.get(row.key)
        if panel is None:
            panel = self._make_panel(row)
            if panel is None:
                self.stack.setCurrentWidget(self.help_page)
                return
            self.panels[row.key] = panel
            self.stack.addWidget(panel)
        self.stack.setCurrentWidget(panel)
        from ui.fastboot_panel import FastbootPanel

        if isinstance(panel, FastbootPanel) and not panel.loaded and not panel.busy():
            panel.refresh()

    def _make_panel(self, row: Row) -> QWidget | None:
        from ui.fastboot_panel import AdbToolPanel, FastbootPanel

        if row.kind == "connection":
            return ConnectionPage(self, row)
        if row.kind == "adb":
            return AdbToolPanel(self, row.serial, row.state, row.name)
        if row.kind == "fastboot":
            if row.duplicate:
                return HelpPage(self, tr("Two phones in fastboot answer with the serial {serial} "
                                         "(cheap phones often share one). fastboot would reach "
                                         "whichever it finds first, so neither is offered: "
                                         "unplug all but one, and the one left shows here.")
                                .format(serial=row.serial))
            if row.state not in ("fastboot", "fastbootd"):
                return HelpPage(self, tr("This phone is in fastboot, but this computer may not "
                                         "open it ({state}). On Linux a udev rule for Android "
                                         "phones gives you access (the android-udev rules "
                                         "package, or 51-android.rules); plug the phone in "
                                         "again after installing it.").format(state=row.state))
            panel = FastbootPanel(self, row.serial)
            # Where and how it was listed: another USB port or mode later is
            # another phone (or this one changed) - read again then.
            panel.transport, panel.mode_listed = row.transport, row.state
            return panel
        return None

    def panel_read(self, panel) -> None:
        """A fastboot panel has read its phone: its product names the row."""
        for n, row in enumerate(self.rows):
            if row.key == ("fastboot", panel.serial) and panel.summary.product:
                row.name = panel.summary.product
                self.table.setItem(n, 0, _cell(row.name))

    def _activate(self) -> None:
        row = self.current_row()
        if row is not None and row.kind == "connection":
            self.open_device(row.backend)

    def open_device(self, backend, tab: str = "") -> None:
        from ui.android_device import open_for

        open_for(backend, self.parent(), tab=tab) if tab else open_for(backend, self.parent())

    def connect_adb(self, serial: str) -> None:
        """Connect… : the Connection Manager with an ADB connection to *serial*."""
        if self._connect is not None:
            self._connect(serial)
            return
        window = self.parent()
        opener = getattr(window, "_on_connect", None)
        if opener is None:
            self.note.setText(tr("Open the Connection Manager and choose ADB."))
            return
        from core.profiles import ConnectionProfile

        if serial and ":" in serial and serial.rsplit(":", 1)[1].isdigit():
            host, port = serial.rsplit(":", 1)
            profile = ConnectionProfile(name=f"Android {serial}", protocol="adb", host=host,
                                        port=int(port), adb_mode="tcp")
        else:
            profile = ConnectionProfile(name=f"Android {serial}" if serial else "Android",
                                        protocol="adb", adb_mode="usb", adb_usb_serial=serial,
                                        port=5555)
        opener(profile=profile)

    # -- closing -----------------------------------------------------------------
    def jobs(self) -> list[ScanJob]:
        return [self.scan_job] + [p.job for p in self.panels.values() if hasattr(p, "job")]

    def _stop(self) -> None:
        self.timer.stop()
        for job in self.jobs():
            job.abandon()

    def _may_close(self) -> bool:
        """Whether the window may close: a change writing to a phone (a
        flash, an erase, a lock …) is ended with it, so that is asked
        first, Keep Waiting the default; a read just ends."""
        if getattr(self, "_stop_confirmed", False):
            return True
        writing = [p for p in self.panels.values()
                   if getattr(p, "writing", False) and p.busy()]
        if not writing:
            return True
        from ui import fastboot_panel

        self._stop_confirmed = fastboot_panel.confirm_stop(self)
        return self._stop_confirmed

    def done(self, result: int) -> None:  # noqa: D102 - stop the jobs with the window
        if not self._may_close():
            return
        self._stop()
        super().done(result)

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt override
        if not self._may_close():
            event.ignore()
            return
        self._stop()
        super().closeEvent(event)


def help_text() -> str:
    return "\n\n".join((
        tr("Over USB: switch on USB debugging on the phone – Settings ▸ About phone, tap “Build "
           "number” seven times; then Settings ▸ System ▸ Developer options ▸ USB debugging. Plug "
           "the phone in and allow this computer on its screen. It shows here; Connect… opens it "
           "as a pane."),
        tr("A phone connected for file transfer (MTP) shows its files but not these tools: "
           "switch on USB debugging as above."),
        tr("Over Wi-Fi: Developer options ▸ Wireless debugging, then the Connection Manager's "
           "ADB connection (pairing code)."),
        tr("In fastboot: from a connected phone, Android Device ▸ Boot & Unlock ▸ Reboot into "
           "the bootloader – or switch the phone off and hold Volume Down and Power."),
        tr("Unlocking the bootloader needs “OEM unlocking” in the developer options first, and "
           "it erases all data on the phone."),
    ))


class HelpPage(QWidget):
    """A page with one explanation."""

    def __init__(self, hub, text: str) -> None:
        super().__init__(hub)
        from ui.plain_text import set_plain

        layout = QVBoxLayout(self)
        label = set_plain(QLabel(self), text)
        label.setWordWrap(True)
        layout.addWidget(label)
        layout.addStretch(1)

    def set_present(self, _present: bool) -> None:
        pass


class ConnectionPage(QWidget):
    """An ADB connection open in a pane: its Android Device window."""

    def __init__(self, hub, row: Row) -> None:
        super().__init__(hub)
        from ui.plain_text import set_plain

        self.hub = hub
        self.backend = row.backend
        layout = QVBoxLayout(self)
        title = set_plain(QLabel(self), tr("{name} – connected over ADB").format(name=row.name))
        font = title.font()
        font.setBold(True)
        title.setFont(font)
        layout.addWidget(title)
        text = set_plain(QLabel(self), tr("Its Android Device window shows the phone, its apps, "
                                          "SMS, log and screen; Boot & Unlock shows the "
                                          "bootloader lock and restarts it into the bootloader, "
                                          "fastbootd, recovery or sideload."))
        text.setWordWrap(True)
        layout.addWidget(text)
        row_ = QHBoxLayout()
        self.open_button = QPushButton(tr("Open Device Window"), self)
        self.open_button.clicked.connect(lambda _checked=False: hub.open_device(self.backend))
        row_.addWidget(self.open_button)
        self.boot_button = QPushButton(tr("Boot && Unlock…"), self)
        self.boot_button.clicked.connect(lambda _checked=False: hub.open_device(self.backend, "boot"))
        row_.addWidget(self.boot_button)
        row_.addStretch(1)
        layout.addLayout(row_)
        layout.addStretch(1)

    def set_present(self, _present: bool) -> None:
        pass


def writing_panels() -> list:
    """The panels of every open Android Devices window whose change writes
    to a phone now (a flash, an erase, a lock …)."""
    from PyQt6 import sip

    found = []
    for hub in list(_HUBS.values()):
        if hub is None or sip.isdeleted(hub):
            continue
        found += [p for p in hub.panels.values()
                  if getattr(p, "writing", False) and p.busy()]
    return found


def may_quit(parent=None) -> bool:
    """Whether axross may quit (the main window's close): while a change
    writes to a phone that is asked first, Keep Waiting the default; on a
    yes the change is left to finish on its own (:func:`close_all`) -
    never ended mid-write."""
    writing = writing_panels()
    if not writing:
        return True
    from ui import fastboot_panel

    waiting = sum(1 for p in writing if not p.change_started())
    if waiting:
        return fastboot_panel.confirm_quit(parent, waiting)
    return fastboot_panel.confirm_quit(parent)


def close_all() -> None:
    """axross quits (after every question): each Android Devices window
    closes - its reads end, a change that writes is left to finish on its
    own (asked in :func:`may_quit`) - so none outlives its jobs."""
    from PyQt6 import sip

    for panel in writing_panels():
        panel.leave_for_quit()  # a running change finishes; one in its checks never starts
    for hub in list(_HUBS.values()):
        if hub is not None and not sip.isdeleted(hub):
            hub._stop_confirmed = True
            hub.close()


_REPORTS: set = set()


def report_left_changes(parent=None) -> list:
    """At start: how the changes ended that axross left to finish on its own
    when it quit last (or that ran when it ended) - said once, then the
    journal goes; one still without an end is said again next time (after
    a day it is dropped). The changes said."""
    from PyQt6.QtWidgets import QMessageBox

    from ui.plain_text import plain_message

    said, texts = [], []
    for change in F.left_changes():
        who = change.phone or change.serial
        if change.broken:
            # A journal a full disk left unreadable: said once, then gone.
            texts.append(tr("The journal of a change could not be read (a full disk?); how it "
                            "ended is not known."))
            F.forget_left_change(change)
        elif change.status is None:
            if change.age > 24 * 3600:
                F.forget_left_change(change)
                continue
            texts.append(tr("{command} on {phone} (started {started}) has not ended yet – it may "
                            "still run; do not unplug the phone.").format(
                                command=change.command, phone=who, started=change.started))
        elif change.ok:
            texts.append(tr("{command} on {phone} finished.").format(
                command=change.command, phone=who))
            F.forget_left_change(change)
        else:
            texts.append(tr("{command} on {phone} failed: {why}").format(
                command=change.command, phone=who, why=change.last or change.status))
            F.forget_left_change(change)
        said.append(change)
    if texts:
        box = plain_message(parent, QMessageBox.Icon.Information,
                            tr("Changes Left to Finish"),
                            tr("While axross was closed:") + "\n\n" + "\n".join(texts))
        box.setModal(False)
        box.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        # Kept until it closes: a box without a parent was gone at once.
        _REPORTS.add(box)
        box.finished.connect(lambda _r, b=box: _REPORTS.discard(b))
        box.show()
    return said


def open_hub(parent: QWidget | None = None, *, prefer: tuple | None = None,
             **kw) -> AndroidDevicesWindow:
    """The Android Devices window of *parent* (one per window), made or raised."""
    from PyQt6 import sip

    hub = _HUBS.get(id(parent))
    if hub is None or sip.isdeleted(hub):
        hub = AndroidDevicesWindow(parent, prefer=prefer, **kw)
        _HUBS[id(parent)] = hub
    else:
        if prefer is not None:
            hub.select(prefer)
        hub.refresh()
    hub.show()
    hub.raise_()
    hub.activateWindow()
    return hub


__all__ = ["AndroidDevicesWindow", "backend_serial", "help_text", "open_hub", "window_connections"]
