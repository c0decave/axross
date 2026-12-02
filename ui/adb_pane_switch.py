"""The header of an ADB pane: which phone it shows, and a right click to
switch it to another one.

With several Android phones connected, the header names the pane's phone
(``ADB: Pixel 7 (1A2B3C…) · USB``, :func:`header_name`), and a right click
on it lists every phone the adb server (or USB) and fastboot see - model,
serial, USB or TCP - the pane's own checked. Choosing one connects to it
by its serial, as a USB connection does (ui.main_window), and the pane
shows its files - in the same folder where that phone has it, else at its
start folder; the old connection is given back as closing a pane gives it
back. *Open in a New Pane* opens a phone beside, *Refresh Device List*
looks again. A phone that cannot be opened (not allowed yet, offline, in
fastboot) is listed greyed out with the reason.

The list is read on a worker thread with a time-out (ui.scan_job.ScanJob)
and filled into the open menu when it arrives; the last list (a few
seconds old at most) is shown at once meanwhile. Nothing here waits on
the GUI thread. Panes of other backends keep their header menu as it is.
"""

from __future__ import annotations

import dataclasses
import logging
import threading
import time
from collections import Counter
from dataclasses import dataclass

from PyQt6.QtCore import QObject, QPoint
from PyQt6.QtGui import QAction
from PyQt6.QtWidgets import QApplication, QMenu

from core.adb_labels import phone_label, short_serial  # noqa: F401 - in core: core never imports ui
from core.i18n import tr

log = logging.getLogger(__name__)

#: Seconds a device list is shown without looking again.
CACHE_SECONDS = 5.0
#: Seconds the adb server (or USB) and fastboot may take to list phones.
LIST_TIMEOUT = 3.0

_CACHE: dict = {"at": 0.0, "rows": None}
_CACHE_LOCK = threading.Lock()


@dataclass(frozen=True)
class Phone:
    """One phone of the list."""

    serial: str
    model: str = ""
    transport: str = "USB"  # USB or TCP
    state: str = "device"
    usable: bool = True
    reason: str = ""

    def label(self) -> str:
        return phone_label(self.model, self.serial, self.transport)


def labels(rows) -> dict[str, str]:
    """The label of each phone of *rows* by serial: two that would read the
    same (one model, serials alike at both ends) get their full serials."""
    shown = {row.serial: row.label() for row in rows}
    seen = Counter(shown.values())
    for row in rows:
        if seen[shown[row.serial]] > 1:
            shown[row.serial] = phone_label(row.model, row.serial, row.transport, full=True)
    return shown


def tooltip(row) -> str:
    """The full serial, and why the phone cannot be opened where it cannot."""
    return f"{row.serial} – {row.reason}" if row.reason else row.serial


def is_adb(backend) -> bool:
    from ui.android_device import is_android

    return is_android(backend)


def header_name(backend) -> str:
    """The name a pane's header shows: an ADB pane names its phone
    (:attr:`core.adb_client.AdbSession.display_name`), any other its
    backend's name."""
    if is_adb(backend):
        shown = getattr(backend, "display_name", "")
        if isinstance(shown, str) and shown:
            return shown
    return backend.name


def header_tooltip(backend) -> str:
    text = tr("Drag to rearrange pane")
    if is_adb(backend):
        serial = current_serial(backend)
        if serial:
            # The header shortens a long serial: two phones of one batch can
            # share its head and tail - the tooltip names it in full.
            text += "\n" + tr("Serial: {serial}").format(serial=serial)
        text += "\n" + tr("Right-click to switch device")
    return text


def _reason(state: str) -> str:
    return {
        "unauthorized": tr("unauthorized – accept the USB debugging prompt on the phone"),
        "authorizing": tr("unauthorized – accept the USB debugging prompt on the phone"),
        "offline": tr("offline – unplug the phone and plug it in again"),
        "no permissions": tr("no permission for its USB device – a udev rule is missing"),
        "fastboot": tr("in fastboot – restart it into Android to see its files"),
        "fastbootd": tr("in fastboot – restart it into Android to see its files"),
        "recovery": tr("in recovery – restart it into Android to see its files"),
        "sideload": tr("waiting for a sideload – restart it into Android to see its files"),
    }.get(state, tr("not ready ({state})").format(state=state))


def list_phones(cancelled=None) -> list[Phone]:
    """Every phone the adb server (or USB) and fastboot see, now."""
    from core.adb_server import discover

    rows: list[Phone] = []
    try:
        found = discover(timeout=min(1.5, LIST_TIMEOUT))
    except Exception as exc:  # noqa: BLE001 - the fastboot ones are listed still
        log.debug("ADB device list: %s", exc)
        found = None
    for device in getattr(found, "devices", ()) or ():
        transport = "TCP" if (":" in device.serial and not device.usb) else "USB"
        usable = device.state == "device"
        rows.append(Phone(device.serial, device.model, transport, device.state, usable,
                          "" if usable else _reason(device.state)))
    try:
        from core import fastboot as F

        binary = F.find_tool("fastboot")
        if binary:
            for device in F.list_devices(binary, cancelled=cancelled, timeout=LIST_TIMEOUT):
                if not any(row.serial == device.serial for row in rows):
                    rows.append(Phone(device.serial, "", "USB", device.state or "fastboot", False,
                                      _reason(device.state or "fastboot")))
    except Exception as exc:  # noqa: BLE001 - no fastboot tool: ADB only
        log.debug("fastboot device list: %s", exc)
    with _CACHE_LOCK:
        _CACHE.update(at=time.monotonic(), rows=list(rows))
    return rows


def cached_phones() -> list[Phone] | None:
    with _CACHE_LOCK:
        if _CACHE["rows"] is not None and time.monotonic() - _CACHE["at"] < CACHE_SECONDS:
            return list(_CACHE["rows"])
    return None


def forget_list() -> None:
    with _CACHE_LOCK:
        _CACHE.update(at=0.0, rows=None)


def current_serial(backend) -> str:
    from ui.android_hub import backend_serial

    return backend_serial(backend)


# --------------------------------------------------------------------------
# The menu
# --------------------------------------------------------------------------


class DeviceMenu(QObject):
    """The phones of the header menu *menu* of *pane*: filled from the last
    list at once and from a new one when it arrives (the menu may be open)."""

    def __init__(self, pane, menu: QMenu, pos: QPoint | None = None) -> None:
        super().__init__(menu)
        from ui.scan_job import ScanJob

        self.pane = pane
        self.menu = menu
        self.pos = pos
        self.actions: list[QAction] = []
        menu.setToolTipsVisible(True)
        self.title = menu.addSection(tr("Android phones"))
        self.anchor = menu.addSeparator()
        self.more = QMenu(tr("Open in a New Pane"), menu)
        menu.insertMenu(self.anchor, self.more)
        refresh = QAction(tr("Refresh Device List"), menu)
        refresh.triggered.connect(self.refresh)
        menu.insertAction(self.anchor, refresh)
        self.job = ScanJob(self)
        self.job.finished.connect(self._listed)
        menu.destroyed.connect(self.job.abandon)
        rows = cached_phones()
        self._fill(rows if rows is not None else None)
        if rows is None:
            self.job.start(lambda cancel, _progress: list_phones(cancel))

    def refresh(self) -> None:
        """Look again; the menu opens again with the new list."""
        forget_list()
        window = self.pane.window()
        pane, pos = self.pane, self.pos
        job = _Relist(pane, pos)
        job.setParent(window)

    def _listed(self, kind: str, value, cancelled: bool) -> None:
        if cancelled:
            return
        self._fill(value if kind == "done" else [], error=value if kind == "error" else None)

    def _fill(self, rows, *, error=None) -> None:
        for action in self.actions:
            self.menu.removeAction(action)
        self.actions = []
        self.more.clear()
        if rows is None:
            self._add(QAction(tr("Looking for phones…"), self.menu), enabled=False)
            self.more.setEnabled(False)
            return
        if error is not None or not rows:
            text = tr("No phone found") if error is None else tr("The phones could not be listed")
            self._add(QAction(text, self.menu), enabled=False)
            self.more.setEnabled(False)
            return
        mine = current_serial(self.pane.backend)
        names = labels(rows)
        for row in rows:
            action = QAction(names[row.serial], self.menu)
            action.setCheckable(True)
            action.setChecked(row.serial == mine)
            action.setToolTip(tooltip(row))
            action.triggered.connect(lambda _c=False, row=row: switch_pane(self.pane, row))
            self._add(action, enabled=row.usable)
            opener = self.more.addAction(names[row.serial])
            opener.setEnabled(row.usable)
            opener.setToolTip(tooltip(row))
            opener.triggered.connect(lambda _c=False, row=row: switch_pane(self.pane, row,
                                                                          new_pane=True))
        self.more.setEnabled(any(row.usable for row in rows))

    def _add(self, action: QAction, *, enabled: bool) -> None:
        action.setEnabled(enabled)
        self.menu.insertAction(self.more.menuAction(), action)
        self.actions.append(action)


class _Relist(QObject):
    """Refresh Device List: a new list, then the header menu again."""

    def __init__(self, pane, pos) -> None:
        super().__init__()
        from ui.scan_job import ScanJob

        self.pane, self.pos = pane, pos
        self.job = ScanJob(self)
        self.job.finished.connect(self._again)
        self.job.start(lambda cancel, _progress: list_phones(cancel))

    def _again(self, _kind, _value, cancelled: bool) -> None:
        try:
            header = getattr(self.pane, "_header_label", None)
            if not cancelled and header is not None and header.isVisible():
                menu = QMenu(header)
                add_device_menu(self.pane, menu, self.pos)
                menu.popup(self.pos or header.mapToGlobal(header.rect().bottomLeft()))
                menu.aboutToHide.connect(menu.deleteLater)
        finally:
            self.deleteLater()


def add_device_menu(pane, menu: QMenu, pos: QPoint | None = None) -> bool:
    """The phones into the header menu *menu* of *pane* - False (nothing
    added) for a pane that shows no phone."""
    if not is_adb(getattr(pane, "backend", None)):
        return False
    DeviceMenu(pane, menu, pos)
    return True


# --------------------------------------------------------------------------
# Switching
# --------------------------------------------------------------------------


def _main_window(pane):
    window = pane.window()
    if hasattr(window, "_pane_profiles"):
        return window
    for widget in QApplication.topLevelWidgets():
        if hasattr(widget, "_pane_profiles") and pane in getattr(widget, "_panes", ()):
            return widget
    return None


def profile_for(row: Phone, old=None):
    """The connection profile of the phone *row* (the pane's old ADB profile
    with its settings, else a new one)."""
    from core.profiles import ConnectionProfile

    name = f"Android {row.label()}"
    if row.transport == "TCP" and row.serial.rsplit(":", 1)[-1].isdigit():
        host, port = row.serial.rsplit(":", 1)
        fields = dict(name=name, protocol="adb", adb_mode="tcp", host=host, port=int(port),
                      adb_usb_serial="")
    else:
        fields = dict(name=name, protocol="adb", adb_mode="usb", adb_usb_serial=row.serial)
    if old is not None and getattr(old, "protocol", "") == "adb":
        if fields["adb_mode"] == "usb":
            fields.setdefault("port", old.port)
        return dataclasses.replace(old, **fields)
    fields.setdefault("port", 5555)
    return ConnectionProfile(**fields)


def switch_pane(pane, row: Phone, *, new_pane: bool = False) -> bool:
    """Switch *pane* to the phone *row* (or open it in a new pane): the
    connect runs off the GUI thread; the pane changes when it is made.
    False when nothing was started (the pane's own phone, no main window)."""
    window = _main_window(pane)
    if window is None or not row.usable:
        return False
    if not new_pane and row.serial == current_serial(pane.backend):
        return False
    old_profile = window._pane_profiles.get(pane)
    profile = profile_for(row, old_profile)
    path = pane.current_path

    def connected(session) -> None:
        if new_pane or pane not in window._panes:
            window._add_connected_pane(session, profile, "", "", new_pane=True)
            return
        _show_on(window, pane, session, profile, path)

    def failed(exc) -> None:
        from core.user_errors import describe

        window.statusBar().showMessage(
            tr("Could not open {phone}: {why}").format(phone=row.label(), why=describe(exc)), 10000)

    window._run_connect_async(profile, "", "", connected, failed)
    return True


def _show_on(window, pane, session, profile, path: str) -> None:
    """*pane* shows *session* (in *path* where the phone has it); the old
    connection's reference is given back."""
    from ui.scan_job import ScanJob

    job = ScanJob(pane)

    def landed(kind: str, value, _cancelled: bool) -> None:
        job.deleteLater()
        if pane not in window._panes:
            window._release_pane_connection(profile, session)
            return
        old_profile = window._pane_profiles.get(pane)
        old_backend = pane.backend
        window._pane_profiles[pane] = profile
        pane.profile_name = profile.name
        pane.set_backend(session, path if kind == "done" and value else None)
        refresh = getattr(window, "_refresh_proxy_indicator", None)
        if refresh is not None:
            refresh(pane)
        if old_profile is not None and old_backend is not session:
            window._release_pane_connection(old_profile, old_backend)

    job.finished.connect(landed)
    job.start(lambda _cancel, _progress: bool(path) and session.is_dir(path))
