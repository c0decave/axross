"""Install on ▸ - the right-click submenu of APK files (ui.file_pane).

On one or more selected ``.apk`` files (split bundles - .apks, .xapk,
.apkm - are not taken: core.adb_device.install_app installs one APK), a
first-level submenu lists every Android phone attached: the ADB
connections open in axross, the phones the adb server (or USB) names, by
model and serial ("Pixel 8 (35A1B2…) · USB"), and - greyed out - the phones in
fastboot, which install no app. "All connected devices" installs on each
when there are two or more; with none a greyed entry says how to connect
one.

The list is the ADB panes' header menu's (ui.adb_pane_switch.list_phones:
the adb server or USB, and fastboot), read when the submenu opens on a
worker thread with its time-outs (:class:`DeviceWatch`; the last list is
shown at once), so the menu never waits. Installing asks first - the files, the phones, replace
existing (``-r``) and allow downgrade (``-d``), the production gate of a
production profile - then runs in the background in a window of its own
that is not modal (:class:`InstallNotice`): an APK on another connection
(SFTP, SMB, a phone…) is fetched into a private spool file first, with
progress and Stop, and removed afterwards; each phone's result is its
row, Android's refusal in words (core.adb_device.install_refusal) where
it says no. The install is core.adb_device.AndroidTools.install_app, as
in the Android Device window's Install APK….
"""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass, field

from PyQt6.QtCore import QObject, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QLabel,
    QMessageBox,
    QProgressBar,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from core.i18n import tr
from ui.scan_job import BusyStrip, ScanJob

log = logging.getLogger(__name__)

#: The file names taken.
APK_SUFFIXES = (".apk",)
#: Seconds a device list is fresh: a submenu opened again within them
#: does not look again.
FRESH_S = 3.0
#: The adb key for a phone no pane has open (None: the usual one,
#: ~/.android/adbkey, as an ADB connection uses).
KEY_PATH: str | None = None
#: Bytes read at a time when an APK is fetched from another connection.
CHUNK = 1024 * 1024


def is_apk(name: str) -> bool:
    return name.lower().endswith(APK_SUFFIXES)


@dataclass(frozen=True)
class Target:
    """A phone an APK may go to."""

    key: tuple
    label: str
    serial: str
    state: str  # "device", "unauthorized", "offline", "fastboot", ...
    backend: object = field(default=None, compare=False, hash=False, repr=False)
    reason: str = ""  # why it takes no app (the device list's words)

    @property
    def installable(self) -> bool:
        return self.state == "device"


def _escape(text: str) -> str:
    return text.replace("&", "&&")


def targets_from(phones, connections) -> list[Target]:
    """The targets of *phones* (ui.adb_pane_switch.Phone rows: the adb
    server's / USB and fastboot's) and the ADB sessions *connections* open
    in axross, a phone that is both listed once - as the open session."""
    from ui import adb_pane_switch as S
    from ui import android_hub as H

    phones = list(phones or ())
    names = S.labels(phones)  # two of one model and batch told apart
    targets: list[Target] = []
    seen: set[str] = set()
    for backend in connections:
        serial = H.backend_serial(backend)
        name = H.backend_name(backend)
        label = f"{name} ({serial})" if serial and serial not in name else name
        targets.append(Target(("connection", id(backend)), label, serial, "device", backend))
        if serial:
            seen.add(serial)
    for phone in phones:
        if phone.serial in seen:
            continue
        state = phone.state if phone.usable else (phone.state or "offline")
        targets.append(Target(("adb", phone.serial), names[phone.serial], phone.serial,
                              "device" if phone.usable else state, reason=phone.reason))
    return targets


def enumerate_targets(connections, cancelled=None) -> list[Target]:
    """The phones attached, now (off the GUI thread: the device list of the
    ADB panes' header menu, ui.adb_pane_switch.list_phones, with its
    time-outs)."""
    from ui.adb_pane_switch import list_phones

    return targets_from(list_phones(cancelled), connections)


class DeviceWatch(QObject):
    """The last device list and a look for a new one on a worker thread
    (one at a time); :attr:`changed` when a look is done."""

    changed = pyqtSignal()

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        from core.thread_relay import GuiCall

        self.targets: list[Target] = []
        self.stamp = 0.0
        self.looking = False
        self._deliver = GuiCall(self._done)

    def refresh(self, connections, *, force: bool = False) -> bool:
        """Look again unless a look runs or the list is fresh; True when
        one started."""
        if self.looking or (not force and self.stamp and time.monotonic() - self.stamp < FRESH_S):
            return False
        from ui.adb_pane_switch import cached_phones

        self.looking = True
        connections = list(connections)
        cached = cached_phones()  # the header menu's last list, a few seconds old at most
        if cached is not None and not self.stamp:
            self.targets = targets_from(cached, connections)

        def run() -> None:
            try:
                targets = enumerate_targets(connections)
            except Exception as exc:  # noqa: BLE001 - the menu says none
                log.warning("Install on: the device list failed: %s", exc)
                targets = []
            self._deliver(targets)

        threading.Thread(target=run, name="apk-install-devices", daemon=True).start()
        return True

    def _done(self, targets: list) -> None:
        self.targets = targets
        self.stamp = time.monotonic()
        self.looking = False
        self.changed.emit()


_WATCH: DeviceWatch | None = None


def watch() -> DeviceWatch:
    """The device watch of this process."""
    global _WATCH
    from PyQt6 import sip
    from PyQt6.QtWidgets import QApplication

    if _WATCH is None or sip.isdeleted(_WATCH):
        _WATCH = DeviceWatch(QApplication.instance())
    return _WATCH


def _connections(pane) -> list:
    from ui.android_hub import window_connections

    try:
        return window_connections(pane.window())
    except Exception:  # noqa: BLE001 - a pane outside a window: its own backend only
        return []


# ---------------------------------------------------------------------------
# The submenu
# ---------------------------------------------------------------------------

class _Filler(QObject):
    """Refills its menu when the device list changes while it is open (a
    child of the menu: gone with it, and so is the connection)."""

    def __init__(self, menu, pane, sources) -> None:
        super().__init__(menu)
        self.menu = menu
        self.pane = pane
        self.sources = sources
        watch().changed.connect(self.refill)

    def refill(self) -> None:
        fill_menu(self.menu, self.pane, self.sources, watch())


def build_menu(pane, submenu, files):
    """The Install on submenu for the selected *files* of *pane* (FileItems),
    None unless every one is an APK."""
    sources = []
    for item in files:
        path = pane._safe_item_path(item, warn=False)
        if path is None or not is_apk(getattr(item, "name", "") or path):
            return None
        sources.append((item.name, path))
    if not sources:
        return None
    from ui.icon_provider import icon

    sub = submenu(tr("Install on"))
    sub.setToolTipsVisible(True)
    sub.menuAction().setIcon(icon("android"))
    sub.menuAction().setProperty("axIcon", "android")
    sub.menuAction().setProperty("axCommand", "install-on")
    sub.menuAction().setToolTip(tr("Install the APK on an Android phone attached to this computer"))
    _Filler(sub, pane, sources)

    def opening() -> None:
        watch().refresh(_connections(pane))
        fill_menu(sub, pane, sources, watch())

    sub.aboutToShow.connect(opening)
    fill_menu(sub, pane, sources, watch())  # never empty: attach() keeps it
    return sub


def fill_menu(menu, pane, sources, devices: DeviceWatch) -> None:
    menu.clear()
    targets = devices.targets
    ready = [t for t in targets if t.installable]
    for target in targets:
        action = menu.addAction(_escape(target.label))
        action.setProperty("axTarget", target.key)
        action.setToolTip(target.serial)  # the full serial, whatever the label shows
        if target.installable:
            action.triggered.connect(lambda _checked=False, t=target: start_install(pane, sources, [t]))
            continue
        action.setEnabled(False)
        if target.state in ("fastboot", "fastbootd"):
            why = tr("in bootloader – no app install")
        else:
            why = target.reason or tr("The phone is {state} – no app install").format(
                state=target.state)
        action.setToolTip(f"{target.serial} – {why}" if target.serial else why)
    if len(ready) >= 2:
        menu.addSeparator()
        every = menu.addAction(tr("All connected devices"))
        every.setProperty("axTarget", ("all",))
        every.triggered.connect(lambda _checked=False: start_install(pane, sources, ready))
    if devices.looking:
        if targets:
            menu.addSeparator()
        busy = menu.addAction(tr("Looking for devices…"))
        busy.setEnabled(False)
    elif not targets:
        none = menu.addAction(tr("No Android device connected"))
        none.setEnabled(False)
        none.setToolTip(tr("Switch on USB debugging on the phone (Settings ▸ About phone: tap "
                           "“Build number” seven times; then Developer options ▸ USB debugging), "
                           "plug it in and allow this computer on its screen."))


# ---------------------------------------------------------------------------
# Asking, then installing
# ---------------------------------------------------------------------------

def _changes_allowed() -> bool:
    from core.security_mode import current_policy

    return bool(current_policy().allow_remote_exec)


class InstallConfirm(QDialog):
    """The files, the phones, replace (-r) and allow downgrade (-d)."""

    def __init__(self, parent, names: list[str], targets: list[Target]) -> None:
        super().__init__(parent)
        from ui.close_corner import add_close_corner
        from ui.icon_provider import set_window_icon
        from ui.plain_text import set_plain

        set_window_icon(self, "android")
        self.setWindowTitle(tr("Install APK"))
        layout = QVBoxLayout(self)
        text = tr("Install {files} on {phones}?").format(
            files=", ".join(names), phones=", ".join(t.label for t in targets))
        label = set_plain(QLabel(self), text)
        label.setWordWrap(True)
        layout.addWidget(label)
        self.replace = QCheckBox(tr("Replace an installed app of that package (-r)"), self)
        self.replace.setChecked(True)
        layout.addWidget(self.replace)
        self.downgrade = QCheckBox(tr("Allow a downgrade to an older version (-d)"), self)
        layout.addWidget(self.downgrade)
        buttons = QDialogButtonBox(self)
        self.go = buttons.addButton(tr("Install"), QDialogButtonBox.ButtonRole.AcceptRole)
        buttons.addButton(QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        add_close_corner(self)

    def options(self) -> dict:
        return {"replace": self.replace.isChecked(), "allow_downgrade": self.downgrade.isChecked()}


def ask(parent, names: list[str], targets: list[Target]) -> dict | None:
    """The install options, None when the user said no."""
    dialog = InstallConfirm(parent, names, targets)
    try:
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return None
        return dialog.options()
    finally:
        dialog.deleteLater()


def start_install(pane, sources, targets: list[Target]):
    """Ask, then install *sources* ((name, path) on the pane's backend) on
    *targets* in an :class:`InstallNotice`; None when not asked to."""
    parent = pane.window() if hasattr(pane, "window") else None
    if not _changes_allowed():
        QMessageBox.information(parent, tr("Install APK"),
                                tr("The paranoid security mode turns changes on a device off."))
        return None
    options = ask(parent, [n for n, _p in sources], targets)
    if options is None:
        return None
    from ui.production_gate import confirm_production

    for target in targets:
        if target.backend is not None and not confirm_production(
                parent, target.backend,
                tr("install {name}").format(name=", ".join(n for n, _p in sources))):
            return None
    notice = InstallNotice(parent, pane._backend, sources, targets, options)
    notice.show()
    notice.start()
    return notice


def is_local(backend) -> bool:
    """Whether *backend*'s paths are this computer's files."""
    from core.local_fs import LocalFS
    from ui.android_device import is_android

    return isinstance(backend, LocalFS) and not is_android(backend)


def fetch(backend, path: str, cancel, progress, name: str) -> str:
    """The file *path* of *backend* in a private spool file (0600); its
    path. The caller removes it."""
    from core import adb_device as A
    from core.read_spool import new_named_spool, remove_quietly

    size = getattr(backend.stat(path), "size", 0) or 0
    if size > A.MAX_APK_BYTES:
        raise ValueError(tr("{name} is larger than an APK may be.").format(name=name))
    spool = new_named_spool(size or None, tag="apk", suffix=".apk", delete=False)
    done = 0
    try:
        with spool, backend.open_read(path) as source:
            while True:
                if cancel():
                    raise InterruptedError("stopped")
                chunk = source.read(CHUNK)
                if not chunk:
                    break
                done += len(chunk)
                if done > A.MAX_APK_BYTES:
                    raise ValueError(tr("{name} is larger than an APK may be.").format(name=name))
                spool.write(chunk)
                progress(int(done * 100 / size) if size else -1, 0,
                         tr("Fetching {name}…").format(name=name))
    except BaseException:
        remove_quietly(spool.name)
        raise
    return spool.name


def install_one(target: Target, local: str, options: dict, cancel, *, temp: bool) -> str:
    """Install the local APK *local* on *target*; Android's answer."""
    from core import adb_device as A

    args = {"replace": options.get("replace", True),
            "allow_downgrade": options.get("allow_downgrade", False)}
    # A spool file has no .apk name of the user's: handed over open.
    source = open(local, "rb") if temp else os.path.realpath(local)  # noqa: SIM115 - install_app closes it
    session = None
    try:
        shell = target.backend
        if shell is None:
            from core.adb_client import AdbSession

            session = AdbSession(usb=True, usb_serial=target.serial, adb_key_path=KEY_PATH)
            shell = session
        result = A.AndroidTools(shell, cancelled=cancel).install_app(args, source, one_name=False)
        return result.get("output", "") or "Success"
    finally:
        if temp and not getattr(source, "closed", True):
            source.close()
        if session is not None:
            try:
                session.close()
            except Exception:  # noqa: BLE001 - the install's answer counts
                log.debug("Install on: closing the session of %s failed", target.serial)


class InstallNotice(QDialog):
    """The install's progress and each phone's result (not modal)."""

    COLUMNS = ("File", "Phone", "Result")

    def __init__(self, parent, backend, sources, targets: list[Target], options: dict) -> None:
        super().__init__(parent)
        from ui.close_corner import add_close_corner
        from ui.icon_provider import set_window_icon

        self.setModal(False)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        set_window_icon(self, "android")
        self.setWindowTitle(tr("Install APK"))
        self.backend = backend
        self.sources = list(sources)
        self.targets = list(targets)
        self.options = dict(options)
        self.results: list[tuple[str, str, bool, str]] = []  # the worker appends
        self.finished_ok: bool | None = None
        layout = QVBoxLayout(self)
        self.table = QTableWidget(len(self.sources) * len(self.targets), len(self.COLUMNS), self)
        self.table.setHorizontalHeaderLabels([tr(c) for c in self.COLUMNS])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setVisible(False)
        row = 0
        for name, _path in self.sources:
            for target in self.targets:
                for col, text in enumerate((name, target.label, tr("waiting"))):
                    item = QTableWidgetItem(text)
                    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                    self.table.setItem(row, col, item)
                row += 1
        layout.addWidget(self.table, 1)
        self.progress = QProgressBar(self)
        self.progress.setRange(0, 100)
        self.progress.setVisible(False)
        layout.addWidget(self.progress)
        self.note = QLabel("", self)
        self.note.setWordWrap(True)
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.note)
        self.job = ScanJob(self, formatter=self._format)
        self.strip = BusyStrip(self.job, self, cancel_text=tr("Stop"))
        self.job.finished.connect(self._finished)
        layout.addWidget(self.strip)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close, self)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.resize(640, 300)
        add_close_corner(self)

    def _show_results(self) -> None:
        for index, (_name, _label, ok, text) in enumerate(list(self.results)):
            item = self.table.item(index, 2)
            if item is not None:
                item.setText(tr("installed") if ok else text)
                item.setToolTip(text)

    def _format(self, state: dict) -> str:
        self._show_results()
        percent = state.get("scanned", -1)
        if isinstance(percent, int) and 0 <= percent <= 100:
            self.progress.setVisible(True)
            self.progress.setValue(percent)
        return state.get("path") or tr("Installing…")

    def start(self) -> bool:
        backend, sources, targets, options = self.backend, self.sources, self.targets, self.options
        results = self.results
        local_files = is_local(backend)

        def work(cancel, progress):
            from core import adb_device as A
            from core.read_spool import remove_quietly
            from core.user_errors import describe

            for name, path in sources:
                temp = None
                try:
                    try:
                        local = path if local_files else fetch(backend, path, cancel, progress, name)
                    except InterruptedError:
                        raise
                    except Exception as exc:  # noqa: BLE001 - this file's rows say why
                        text = str(exc) if isinstance(exc, ValueError) else describe(exc)
                        results.extend((name, t.label, False, text) for t in targets)
                        continue
                    temp = None if local_files else local
                    for target in targets:
                        if cancel():
                            raise InterruptedError("stopped")
                        progress(-1, 0, tr("Installing {name} on {phone}…").format(
                            name=name, phone=target.label))
                        try:
                            out = install_one(target, local, options, cancel, temp=temp is not None)
                            results.append((name, target.label, True, out))
                        except InterruptedError:
                            raise
                        except (A.DeviceRefused, ValueError) as exc:
                            results.append((name, target.label, False, str(exc)))
                        except Exception as exc:  # noqa: BLE001 - one phone's failure is its row
                            results.append((name, target.label, False, describe(exc)))
                finally:
                    if temp is not None:
                        remove_quietly(temp)
            return list(results)

        return self.job.start(work)

    def _finished(self, kind: str, value, cancelled: bool) -> None:
        self.progress.setVisible(False)
        self._show_results()
        if cancelled:
            self.note.setText(tr("Stopped. The phones not yet done have not got the app."))
            self.finished_ok = False
            return
        if kind == "error":
            from core.user_errors import describe

            self.note.setText(describe(value))
            self.finished_ok = False
            return
        good = sum(1 for r in self.results if r[2])
        self.finished_ok = good == len(self.results)
        self.note.setText(tr("Installed on {good} of {count}.").format(good=good,
                                                                       count=len(self.results)))

    def done(self, result: int) -> None:  # noqa: D102 - stop the job with the window
        self.job.abandon()
        super().done(result)

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt override
        self.job.abandon()
        super().closeEvent(event)


__all__ = ["DeviceWatch", "InstallConfirm", "InstallNotice", "Target", "build_menu",
           "enumerate_targets", "fill_menu", "is_apk", "start_install", "targets_from", "watch"]
