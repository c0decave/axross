"""File > Virtual Machines…: the running VMs of this computer and of every host axross has an SSH
session to, and a way into each one - *Files* (a file pane) or *Shell* (a terminal pane).

Everything that can wait - looking for the VMs, the ladder (core.vm.access), the keyring - runs on
a worker thread of its own, with a time limit and Cancel; the dialog only shows what the worker posts
(core.thread_relay.GuiCall). A result that arrives after the dialog was closed or after another
Refresh is dropped, never shown. The guest login is asked here, with *Remember for this VM* (the system
keyring, core.vm.settings); the password never goes anywhere but the hypervisor's tool, by the
route its own module documents (core.vm.guestchannel).
"""

from __future__ import annotations

import logging
import threading

from PyQt6.QtCore import QTimer, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QIcon, QPainter, QPixmap
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QDialog,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from core.i18n import tr, tr_n
from core.security_mode import is_paranoid
from core.thread_relay import GuiCall
from core.vm.model import HYPERVISOR_LABELS, OS_LABELS, VmRecord, clean
from ui.close_corner import add_close_corner
from ui.elided_label import WrapAnywhereLabel
from ui.icon_provider import set_window_icon

log = logging.getLogger(__name__)

#: Colour and letter of each hypervisor's badge.
_BADGES = {"virtualbox": ("#1c6fb5", "V"), "vmware": ("#6b7280", "W"), "libvirt": ("#c2410c", "K"),
           "hyperv": ("#0f766e", "H")}

COLUMNS = ("Computer", "Hypervisor", "Virtual machine", "Guest", "Address", "State", "Guest tools")


def hypervisor_icon(hypervisor: str) -> QIcon:
    """A small round badge with the hypervisor's letter (drawn, no font or image file needed)."""
    colour, letter = _BADGES.get(hypervisor, ("#555555", "?"))
    pixmap = QPixmap(32, 32)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    try:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setBrush(QColor(colour))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(1, 1, 30, 30)
        painter.setPen(QColor("white"))
        font = QFont()
        font.setBold(True)
        font.setPixelSize(18)
        painter.setFont(font)
        painter.drawText(pixmap.rect(), Qt.AlignmentFlag.AlignCenter, letter)
    finally:
        painter.end()
    return QIcon(pixmap)


class VmDialog(QDialog):
    """The list of running VMs with *Files* and *Shell*."""

    #: A VM was opened: (AccessResult, VmAccess, "files" | "shell"). The window places the pane.
    opened = pyqtSignal(object, object, str)
    #: The person wants an ordinary SSH connection to a VM instead: (name, address, user).
    ssh_requested = pyqtSignal(str, str, str)

    def __init__(self, parent=None, *, hosts_provider=None, host_key_prompt=None, manager=None,
                 access_class=None, discover=None) -> None:
        super().__init__(parent)
        self._hosts_provider = hosts_provider or self._default_hosts
        self._host_key_prompt = host_key_prompt
        self._manager = manager
        self._access_class = access_class
        self._discover = discover
        self._vms: list[VmRecord] = []
        self._hosts: dict[str, object] = {}
        self._settings: dict[str, dict] = {}
        self._token = 0
        self._busy = False
        self._cancel = threading.Event()
        #: Paranoid security mode: the other computers the person clicked "Look on" for.
        self._asked_hosts: set[str] = set()
        self._threads: list[threading.Thread] = []
        self._post_listed = GuiCall(self._bridge_listed)
        self._post_progress = GuiCall(self._bridge_progress)
        self._post_opened = GuiCall(self._bridge_opened)
        self._post_failed = GuiCall(self._bridge_failed)
        self._post_stored = GuiCall(self._bridge_stored)
        self._post_remembered = GuiCall(self._bridge_remembered)
        self._build()

    # -- UI --------------------------------------------------------------------------------------
    def _build(self) -> None:
        self.setWindowTitle(tr("Virtual Machines"))
        set_window_icon(self, "server")
        self.resize(900, 560)
        root = QVBoxLayout(self)
        add_close_corner(self, self._close_now)

        intro = QLabel(tr("Running virtual machines on this computer and on every host you have an SSH "
                          "session to. Pick one, then open its files or a shell."))
        intro.setWordWrap(True)
        intro.setProperty("role", "muted")
        root.addWidget(intro)

        top = QHBoxLayout()
        self._refresh_btn = QPushButton(tr("Refresh"))
        self._refresh_btn.setObjectName("axVmRefresh")
        self._refresh_btn.clicked.connect(self.refresh)
        top.addWidget(self._refresh_btn)
        self._summary = QLabel("")
        self._summary.setProperty("role", "muted")
        top.addWidget(self._summary, 1)
        root.addLayout(top)
        #: One button per computer that was not asked (paranoid security mode).
        self._ask_hosts = QVBoxLayout()
        root.addLayout(self._ask_hosts)

        self._table = QTableWidget(0, len(COLUMNS))
        self._table.setObjectName("axVmTable")
        self._table.setHorizontalHeaderLabels([tr(c) for c in COLUMNS])
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.verticalHeader().setVisible(False)
        header = self._table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        self._table.setColumnWidth(0, 110)
        self._table.setColumnWidth(1, 150)
        self._table.setColumnWidth(2, 230)
        self._table.itemSelectionChanged.connect(self._selection_changed)
        self._table.doubleClicked.connect(lambda _i: self.start("files"))
        root.addWidget(self._table, 1)

        login = QGroupBox(tr("Guest login"))
        grid = QVBoxLayout(login)
        row = QHBoxLayout()
        self._user = QLineEdit()
        self._user.setObjectName("axVmUser")
        self._user.setPlaceholderText(tr("User name in the virtual machine"))
        self._password = QLineEdit()
        self._password.setObjectName("axVmPassword")
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._password.setPlaceholderText(tr("Password (empty: SSH keys or the remembered one)"))
        row.addWidget(self._user)
        row.addWidget(self._password)
        grid.addLayout(row)
        self._remember = QCheckBox(tr("Remember for this VM (in the system keyring)"))
        self._remember.setObjectName("axVmRemember")
        keep = QHBoxLayout()
        keep.addWidget(self._remember, 1)
        self._forget_btn = QPushButton(tr("Forget password"))
        self._forget_btn.setObjectName("axVmForget")
        self._forget_btn.clicked.connect(self.forget_password)
        keep.addWidget(self._forget_btn)
        grid.addLayout(keep)
        self._snapshot = QCheckBox(tr("Take a snapshot of this VM before the first write"))
        self._snapshot.setObjectName("axVmSnapshot")
        self._snapshot.setToolTip(tr("A safety net, off by default: before axross changes anything in the VM it "
                                     "takes a snapshot named axross-<date>. axross never starts, stops or "
                                     "pauses a VM."))
        self._snapshot.toggled.connect(self._snapshot_toggled)
        grid.addWidget(self._snapshot)
        self._note = WrapAnywhereLabel("")
        self._note.setProperty("role", "muted")
        grid.addWidget(self._note)
        root.addWidget(login)

        self._log = QPlainTextEdit()
        self._log.setObjectName("axVmLog")
        self._log.setReadOnly(True)
        self._log.setMaximumHeight(110)
        self._log.setPlaceholderText(tr("What axross does to get in is shown here."))
        root.addWidget(self._log)

        busy = QHBoxLayout()
        self._status = QLabel("")
        self._status.setObjectName("axVmStatus")
        busy.addWidget(self._status, 1)
        self._bar = QProgressBar()
        self._bar.setRange(0, 0)
        self._bar.setMaximumWidth(160)
        self._bar.hide()
        busy.addWidget(self._bar)
        self._cancel_btn = QPushButton(tr("Cancel"))
        self._cancel_btn.setObjectName("axVmCancel")
        self._cancel_btn.clicked.connect(self.cancel)
        self._cancel_btn.hide()
        busy.addWidget(self._cancel_btn)
        root.addLayout(busy)

        buttons = QHBoxLayout()
        self._ssh_btn = QPushButton(tr("Connect with SSH…"))
        self._ssh_btn.setObjectName("axVmSsh")
        self._ssh_btn.clicked.connect(self._ask_ssh)
        self._ssh_btn.hide()
        buttons.addWidget(self._ssh_btn)
        buttons.addStretch(1)
        self._files_btn = QPushButton(tr("Files"))
        self._files_btn.setObjectName("axVmFiles")
        self._files_btn.clicked.connect(lambda: self.start("files"))
        self._shell_btn = QPushButton(tr("Shell"))
        self._shell_btn.setObjectName("axVmShell")
        self._shell_btn.clicked.connect(lambda: self.start("shell"))
        close = QPushButton(tr("Close"))
        close.clicked.connect(self._close_now)
        for button in (self._files_btn, self._shell_btn, close):
            buttons.addWidget(button)
        root.addLayout(buttons)
        self._update_buttons()

    # -- helpers ---------------------------------------------------------------------------------
    @staticmethod
    def _default_hosts():
        from core.vm import service

        return service.hosts_for(())

    def _spawn(self, target) -> None:
        self._threads = [t for t in self._threads if t.is_alive()]
        thread = threading.Thread(target=target, name="vm-access", daemon=True)
        self._threads.append(thread)
        thread.start()

    def wait_idle(self, seconds: float = 20.0) -> bool:
        """Wait (here) for the workers - tests, scripts."""
        import time

        from PyQt6.QtWidgets import QApplication

        end = time.monotonic() + seconds
        while time.monotonic() < end:
            QApplication.processEvents()
            if not self._busy and not any(t.is_alive() for t in self._threads):
                QApplication.processEvents()
                return True
            time.sleep(0.01)
        return False

    @property
    def selected_vm(self) -> VmRecord | None:
        row = self._table.currentRow()
        if row < 0 or row >= len(self._vms) or not self._table.selectionModel().hasSelection():
            return None
        return self._vms[row]

    def _set_busy(self, busy: bool, text: str = "") -> None:
        self._busy = busy
        self._bar.setVisible(busy)
        self._cancel_btn.setVisible(busy)
        self._status.setText(text)
        self._update_buttons()

    def _update_buttons(self) -> None:
        vm = self.selected_vm
        ok = vm is not None and not self._busy
        self._files_btn.setEnabled(ok)
        self._shell_btn.setEnabled(ok)
        self._refresh_btn.setEnabled(not self._busy)
        self._ssh_btn.setVisible(vm is not None and bool(self._ssh_address(vm)))
        self._ssh_btn.setEnabled(ok)
        # passwords are kept for this computer's VMs only (core.vm.settings)
        self._remember.setEnabled(vm is None or vm.host == "local")
        self._forget_btn.setEnabled(ok and vm.host == "local" and bool(self._settings.get(vm.key, {}).get("remembered")))

    @staticmethod
    def _ssh_address(vm: VmRecord) -> str:
        from core.vm import access

        return access.ssh_address(vm)

    def _ask_ssh(self) -> None:
        vm = self.selected_vm
        if vm is not None:
            self.ssh_requested.emit(vm.name, self._ssh_address(vm), self._user.text().strip())

    # -- listing ---------------------------------------------------------------------------------
    def refresh(self) -> None:
        """Look for the running VMs again (on a worker)."""
        if self._busy:
            return
        self._token += 1
        token = self._token
        self._cancel = threading.Event()
        cancel = self._cancel
        try:
            hosts = list(self._hosts_provider())
        except Exception as exc:  # noqa: BLE001
            self._status.setText(clean(str(exc), 200))
            return
        waiting = []
        if is_paranoid():  # no command goes to another computer without a click for it
            waiting = [h.label for h in hosts if h.is_remote and h.label not in self._asked_hosts]
            hosts = [h for h in hosts if h.label not in waiting]
        self._offer_hosts(waiting)
        self._hosts = {h.label: h for h in hosts}
        self._set_busy(True, tr("Looking for virtual machines…"))
        self._summary.setText("")
        discover = self._discover

        def work() -> None:
            from core.vm import service, settings

            try:
                reports = (discover or service.discover_all)(hosts, cancel=cancel)
                vms = [v for r in reports for v in r.vms]
                stored = {v.key: settings.load(v) for v in vms}
            except Exception as exc:  # noqa: BLE001 - said in the dialog
                self._post_failed(token, f"{type(exc).__name__}: {clean(str(exc), 200)}", [])
                return
            self._post_listed(token, (reports, stored))

        self._spawn(work)

    def _offer_hosts(self, labels: list[str]) -> None:
        while self._ask_hosts.count():
            button = self._ask_hosts.takeAt(0).widget()
            button.hide()
            button.deleteLater()
        for label in labels:
            button = QPushButton(tr("Look on {host} (paranoid mode: only when you click)").format(
                host=clean(label, 60)).replace("&", "&&"))
            button.setObjectName("axVmAskHost")
            button.clicked.connect(lambda _checked=False, name=label: self._ask_host(name))
            self._ask_hosts.addWidget(button)

    def _ask_host(self, label: str) -> None:
        if not self._busy:
            self._asked_hosts.add(label)
            self.refresh()

    def hideEvent(self, event) -> None:  # noqa: N802 - Qt
        if not event.spontaneous():  # closed: the next opening asks for every computer again
            self._asked_hosts.clear()
        super().hideEvent(event)

    def _bridge_listed(self, token: int, payload) -> None:
        if token != self._token or self._cancel.is_set():
            return
        reports, stored = payload
        from core.vm import service

        self._settings = stored
        self._vms = [v for r in reports for v in r.vms]
        self._fill()
        problems = service.problems(reports)
        count = len(self._vms)
        text = tr_n(count, "{n} running virtual machine", "{n} running virtual machines")
        if problems:
            text += " – " + "; ".join(problems)
        self._summary.setText(clean(text, 600))
        self._summary.setToolTip("\n".join(problems))
        self._set_busy(False, "")

    def _fill(self) -> None:
        from core.vm import service

        self._table.setRowCount(len(self._vms))
        for row, vm in enumerate(self._vms):
            cells = (service.host_name(vm.host), HYPERVISOR_LABELS.get(vm.hypervisor, vm.hypervisor), vm.name,
                     OS_LABELS.get(vm.guest_os, "?") + (f" ({vm.os_detail})" if vm.os_detail and vm.guest_os else ""),
                     ", ".join(vm.ips) or "-", tr("running") if vm.state.lower() == "running" else vm.state,
                     {"ok": tr("ready"), "missing": tr("missing"), "unknown": tr("unknown")}.get(vm.tools, vm.tools))
            for col, text in enumerate(cells):
                item = QTableWidgetItem(clean(text, 200))
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                if col == 1:
                    item.setIcon(hypervisor_icon(vm.hypervisor))
                self._table.setItem(row, col, item)
        if self._vms:
            self._table.selectRow(0)
        self._selection_changed()

    def _selection_changed(self) -> None:
        vm = self.selected_vm
        self._update_buttons()
        if vm is None:
            self._note.setText("")
            return
        stored = self._settings.get(vm.key, {})
        self._user.setText(stored.get("user", ""))
        self._password.clear()
        self._remember.setChecked(False)
        self._snapshot.blockSignals(True)
        self._snapshot.setChecked(bool(stored.get("snapshot_before_write")))
        self._snapshot.blockSignals(False)
        self._show_note(vm)
        self._update_buttons()

    def _show_note(self, vm: VmRecord) -> None:
        notes = [self.note_for(vm)]
        remembered = self._settings.get(vm.key, {}).get("remembered", "")
        if remembered and vm.host == "local":
            notes.append(tr("A password is remembered for {user}.").format(user=clean(remembered, 60)))
        self._note.setText(" ".join(n for n in notes if n))

    def forget_password(self) -> None:
        """Take the selected VM's password out of the keyring (on a worker)."""
        vm = self.selected_vm
        if vm is None:
            return
        if not self._settings.get(vm.key, {}).get("remembered", ""):
            return
        self._settings[vm.key]["remembered"] = ""
        self._show_note(vm)
        self._update_buttons()

        def work() -> None:
            from core.vm import settings

            try:
                if not settings.forget_all(vm):
                    self._post_stored(self._token, tr("The password could not be forgotten."))
            except OSError as exc:
                self._post_stored(self._token, tr("The setting could not be saved: {error}").format(error=exc.strerror or exc))

        self._spawn(work)

    @staticmethod
    def note_for(vm: VmRecord) -> str:
        """What the person should know about this VM's login before using it."""
        notes = []
        if vm.hypervisor == "vmware":
            from core.vm.guestchannel_vmware import VmwareGuestChannel

            notes.append(tr("VMware: ") + tr(VmwareGuestChannel.argv_password_note))
        if vm.hypervisor == "libvirt":
            notes.append(tr("QEMU/KVM: the guest channel (the qemu-guest-agent) needs no login; the login is "
                            "used for SSH only."))
        if vm.hypervisor == "hyperv":
            notes.append(tr("Hyper-V: needs a Windows host and Hyper-V Administrator rights; PowerShell Direct "
                            "reaches Windows guests."))
        if vm.guest_os == "bsd":
            notes.append(tr("BSD guests are reached over the network only."))
        if vm.host != "local":
            from core.vm import access

            notes.append(tr("This VM runs on another computer: only the direct network way is tried from here."))
            hint = access.remote_hint(vm)
            if hint:
                notes.append(hint)
            notes.append(tr("Passwords are not remembered for VMs of another computer."))
        return " ".join(notes)

    def _snapshot_toggled(self, on: bool) -> None:
        vm = self.selected_vm
        if vm is None:
            return
        self._settings.setdefault(vm.key, {})["snapshot_before_write"] = bool(on)
        key = vm.key

        def work() -> None:
            from core.vm import settings

            try:
                settings.put(key, snapshot_before_write=bool(on))
            except OSError as exc:
                self._post_stored(self._token, tr("The setting could not be saved: {error}").format(error=exc.strerror or exc))

        self._spawn(work)

    # -- opening ---------------------------------------------------------------------------------
    def start(self, want: str) -> None:
        """Run the ladder for the selected VM; *want* is "files" or "shell"."""
        vm = self.selected_vm
        if vm is None or self._busy:
            return
        user = self._user.text().strip()
        password = self._password.text()
        needs_login = vm.hypervisor != "libvirt"
        if needs_login and not user and vm.guest_os != "bsd":
            self._status.setText(tr("Enter the user name of the virtual machine first."))
            self._user.setFocus()
            return
        remember = self._remember.isChecked()
        snapshot = self._snapshot.isChecked()
        host = self._hosts.get(vm.host)
        if host is None:
            self._status.setText(tr("The host of this VM is no longer open."))
            return
        self._token += 1
        token = self._token
        self._cancel = threading.Event()
        cancel = self._cancel
        self._log.clear()
        self._set_busy(True, tr("Opening {name}…").format(name=clean(vm.name, 60)))
        access_class = self._access_class
        prompt = self._host_key_prompt
        manager = self._manager
        post_progress = self._post_progress
        bridge = None
        if prompt is not None:
            from core.connect_worker import HostKeyPrompt

            bridge = HostKeyPrompt(self)
            bridge.set_prompt(prompt)
            bridge.request.connect(bridge.handle_request, Qt.ConnectionType.QueuedConnection)

        def work() -> None:
            from core.vm import access, settings
            from core.vm.guestchannel import GuestCredentials
            from core.vm.hostexec import VmCancelled

            opening = None
            try:
                secret = password
                if not secret and user:
                    secret = settings.remembered_password(vm, user) or ""   # the keyring: off the GUI thread
                creds = GuestCredentials(user, secret, remember) if user else None
                connector = access.Connector(manager, bridge.ask if bridge is not None else None)
                opening = (access_class or access.VmAccess)(
                    vm, host, creds=creds, connector=connector, progress=lambda text: post_progress(token, text),
                    cancel=cancel, snapshot_before_write=snapshot)
                for note in access.recover(opening.journal):
                    post_progress(token, note)
                result = opening.open(want)
                if cancel.is_set():
                    access.drop_connection(opening, result)
                    opening.release()
                    raise VmCancelled()
                note = ""
                if user:
                    try:
                        settings.put(vm.key, user=user)
                        if remember and password and vm.host == "local":
                            if settings.remember_password(vm, user, password):
                                settings.put(vm.key, remembered=user)
                                self._post_remembered(token, vm.key, user)
                            else:
                                note = tr("The password could not be remembered: no usable system keyring.")
                    except OSError as exc:
                        note = tr("The login could not be remembered: {error}").format(error=exc.strerror or exc)
                if note:
                    post_progress(token, note)
                self._post_opened(token, result, opening, want)
            except VmCancelled:
                self._post_failed(token, tr("Cancelled."), list(opening.log) if opening else [])
            except Exception as exc:  # noqa: BLE001 - said in the dialog
                log.info("VM access failed: %s", type(exc).__name__)
                self._post_failed(token, clean(str(exc), 900) or type(exc).__name__,
                                  list(opening.log) if opening else [])

        self._spawn(work)

    def cancel(self) -> None:
        self._cancel.set()
        self._status.setText(tr("Cancelling…"))

    def _close_now(self) -> None:
        self._cancel.set()
        self.hide()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt
        self._cancel.set()
        super().closeEvent(event)

    # -- results (GUI thread) -------------------------------------------------------------------------
    def _bridge_progress(self, token: int, text: str) -> None:
        if token != self._token:
            return
        self._log.appendPlainText(clean(text, 400))
        self._status.setText(clean(text, 160))

    def _bridge_remembered(self, token: int, key: str, user: str) -> None:
        if token == self._token:
            self._settings.setdefault(key, {})["remembered"] = user

    def _bridge_stored(self, token: int, text: str) -> None:
        self._status.setText(clean(text, 200))

    def _bridge_failed(self, token: int, message: str, lines) -> None:
        if token != self._token:
            return
        if lines and not self._log.toPlainText():
            self._log.setPlainText("\n".join(clean(x, 400) for x in lines))
        self._set_busy(False, message)
        self._status.setToolTip(message)

    def _bridge_opened(self, token: int, result, access, want: str) -> None:
        if token != self._token or self._cancel.is_set():
            # Late or cancelled: whatever the ladder changed is taken back at once.
            self._release_in_background(access, result)
            return
        self._set_busy(False, tr("Opened: {route}").format(route=clean(result.description, 200)))
        self.opened.emit(result, access, want)

    @staticmethod
    def _release_in_background(access, result) -> None:
        def work() -> None:
            from core.vm.access import drop_connection

            try:
                drop_connection(access, result)
            finally:
                access.release()

        threading.Thread(target=work, name="vm-undo", daemon=True).start()


class VmQuitNote(QDialog):
    """Shown while a quitting axross takes back what it changed on virtual machines: the
    window stays responsive, "Quit now" leaves the rest to the journal (the next start)."""

    def __init__(self, done: threading.Event, on_finish) -> None:
        super().__init__(None)
        self._done = done
        self._on_finish = on_finish
        self._finished_once = False
        self.setWindowTitle(tr("Quitting"))
        set_window_icon(self, "server")
        layout = QVBoxLayout(self)
        label = QLabel(tr("Taking back what axross changed on virtual machines. If you quit now, port "
                          "forwards and shared folders are removed at the next start; a started "
                          "sshd keeps running, and the next start only tells you."))
        label.setWordWrap(True)
        layout.addWidget(label)
        self.quit_button = QPushButton(tr("Quit now"))
        self.quit_button.setObjectName("axVmQuitNow")
        self.quit_button.clicked.connect(self.accept)
        layout.addWidget(self.quit_button, 0, Qt.AlignmentFlag.AlignRight)
        self.finished.connect(lambda _code: self._finish())  # the button, Esc, the close box
        add_close_corner(self)  # as Esc: quits now
        self._timer = QTimer(self)
        self._timer.setInterval(100)
        self._timer.timeout.connect(lambda: self._done.is_set() and self.accept())
        self._timer.start()

    def _finish(self) -> None:
        if self._finished_once:
            return
        self._finished_once = True
        self._timer.stop()
        self._on_finish()
