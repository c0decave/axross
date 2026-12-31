"""The two account stores of Fetch App: Google Play (apkeep) and the App Store (ipatool).

Everything that waits runs off the GUI thread (``ui.background_task``); the questions
that need the user in the middle of such work - the 2FA code, "get the licence of this
free app?", "download the tool?" - are asked by :class:`Asker`: the worker thread posts
the question and waits on a queue (polling Cancel), the GUI thread shows the dialog.
The dialog functions (``ask_*``) are module-level so a test can answer them.

Secrets: a password or a token typed here is read from its field, the field is cleared
at once, and it travels only as an argument to the worker; it is never put in a label,
a log, a setting or a tooltip.
"""

from __future__ import annotations

import logging
import queue
import threading
from pathlib import Path

from PyQt6 import sip
from PyQt6.QtCore import QObject, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QVBoxLayout,
    QWidget,
)

from core.fetch_app import appstore, exttool, play, privacy, store_settings, tool_pins
from core.fetch_app.model import Cancelled, FetchError
from core.fetch_app.releases import SignerChanged, SignerUnknown
from core.i18n import tr, tr_n
from ui import background_task
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon
from ui.plain_text import as_written

log = logging.getLogger(__name__)

SOURCE_GOOGLE, SOURCE_APPLE = 2, 3
#: Seconds a question to the user (2FA code, licence, "add to library") stays open before it
#: counts as "no" and its dialog closes.
DIALOG_TIMEOUT = 180.0
#: The dialogs open right now (so Cancel, a timeout or closing the window can close them).
_open_dialogs: list = []


def _exec(dlg):
    """dlg.exec(), registered so :func:`close_open_dialogs` can reject it."""
    _open_dialogs.append(dlg)
    try:
        return dlg.exec()
    finally:
        if dlg in _open_dialogs:
            _open_dialogs.remove(dlg)


def close_open_dialogs() -> int:
    """Reject every question dialog that is open (GUI thread); how many were."""
    n = 0
    for dlg in list(_open_dialogs):
        try:
            if not sip.isdeleted(dlg):
                dlg.reject()
                n += 1
        except RuntimeError:
            pass
    return n


def google_guide() -> str:
    return tr(
        "How to get the token: open https://accounts.google.com/EmbeddedSetup in a normal browser, "
        "log in with the separate account (accept the terms if they appear), open the browser's "
        "developer tools, tab Network, pick the last request to accounts.google.com, tab Cookies, "
        "and copy the value of the cookie 'oauth_token' (it starts with oauth2_4/). Paste it here: "
        "axross trades it once for a long-lived token and keeps only that token in your system "
        "keyring. Or paste an AAS token (aas_et/...) you already have. Your password is never "
        "asked for.")


# -- the dialogs (module-level: a test answers them) -------------------------------------------------------
def ask_risk(parent, store: str) -> bool:
    """The account-risk text; True when the user ticked the box and pressed Enable."""
    dlg = QDialog(parent)
    dlg.setObjectName("axFetchRiskDialog")
    dlg.setWindowTitle(tr("Google Play account risk") if store == "google"
                       else tr("App Store account risk (experimental)"))
    set_window_icon(dlg, "shield")
    lay = QVBoxLayout(dlg)
    add_close_corner(dlg)
    text = QLabel(as_written(tr(store_settings.risk_text(store))))
    text.setWordWrap(True)
    lay.addWidget(text)
    box = QCheckBox(tr(store_settings.RISK_CHECKBOX), dlg)
    box.setObjectName("axFetchRiskAck")
    lay.addWidget(box)
    buttons = QDialogButtonBox(dlg)
    enable = buttons.addButton(tr("Enable"), QDialogButtonBox.ButtonRole.AcceptRole)
    enable.setEnabled(False)
    buttons.addButton(QDialogButtonBox.StandardButton.Cancel)
    box.toggled.connect(enable.setEnabled)
    buttons.accepted.connect(dlg.accept)
    buttons.rejected.connect(dlg.reject)
    lay.addWidget(buttons)
    return _exec(dlg) == QDialog.DialogCode.Accepted and box.isChecked()


def ask_google_account(parent) -> tuple[str, str, bool] | None:
    """(address, token, is_oauth_cookie) or None."""
    dlg = QDialog(parent)
    dlg.setObjectName("axFetchGoogleLogin")
    dlg.setWindowTitle(tr("Sign in to Google Play"))
    set_window_icon(dlg, "download")
    lay = QVBoxLayout(dlg)
    add_close_corner(dlg)
    guide = QLabel(as_written(google_guide()))
    guide.setWordWrap(True)
    lay.addWidget(guide)
    note = play.argv_exposure_note()
    shown = QLabel(as_written(tr(note) if note else tr(
        "For a few seconds the one-time cookie is on the command line of the apkeep process; "
        "on this computer no other user can read it.")), dlg)
    shown.setObjectName("axFetchArgvNote")
    shown.setWordWrap(True)
    lay.addWidget(shown)
    form = QFormLayout()
    email = QLineEdit(dlg)
    email.setPlaceholderText(tr("the separate Google account's address"))
    token = QLineEdit(dlg)
    token.setEchoMode(QLineEdit.EchoMode.Password)
    form.addRow(tr("Account &address:"), email)
    cookie = QRadioButton(tr("The oauth_token cookie (oauth2_4/...)"), dlg)
    cookie.setChecked(True)
    aas = QRadioButton(tr("An AAS token (aas_et/...)"), dlg)
    form.addRow(cookie)
    form.addRow(aas)
    form.addRow(tr("&Token:"), token)
    lay.addLayout(form)
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel, dlg)
    buttons.accepted.connect(dlg.accept)
    buttons.rejected.connect(dlg.reject)
    lay.addWidget(buttons)
    if _exec(dlg) != QDialog.DialogCode.Accepted:
        return None
    value = token.text().strip()
    token.setText("")
    return email.text().strip(), value, cookie.isChecked()


def ask_apple_login(parent) -> tuple[str, str] | None:
    dlg = QDialog(parent)
    dlg.setObjectName("axFetchAppleLogin")
    dlg.setWindowTitle(tr("Sign in to the App Store"))
    set_window_icon(dlg, "download")
    lay = QVBoxLayout(dlg)
    add_close_corner(dlg)
    note = QLabel(as_written(tr(
        "Use the separate account. The Apple ID and the password are typed to the tool once "
        "and are not stored by axross; the login ends when axross ends (you sign in again next "
        "time). EXPERIMENTAL: this login has not been verified against Apple yet. "
        "On macOS the tool keeps the login in your login keychain until you sign out or axross "
        "ends (after a crash: until the next start). The first login downloads a large Apple "
        "data file and can take a few minutes.")))
    note.setWordWrap(True)
    lay.addWidget(note)
    form = QFormLayout()
    ident = QLineEdit(dlg)
    password = QLineEdit(dlg)
    password.setEchoMode(QLineEdit.EchoMode.Password)
    form.addRow(tr("&Apple ID:"), ident)
    form.addRow(tr("&Password:"), password)
    lay.addLayout(form)
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel, dlg)
    buttons.accepted.connect(dlg.accept)
    buttons.rejected.connect(dlg.reject)
    lay.addWidget(buttons)
    if _exec(dlg) != QDialog.DialogCode.Accepted:
        return None
    result = (ident.text().strip(), password.text())
    password.setText("")
    return result


def ask_code(parent, wrong: bool) -> str | None:
    dlg = QDialog(parent)
    dlg.setObjectName("axFetchCodeDialog")
    dlg.setWindowTitle(tr("Two-factor code"))
    set_window_icon(dlg, "download")
    lay = QVBoxLayout(dlg)
    add_close_corner(dlg)
    label = QLabel(as_written((tr("That code was wrong or expired. ") if wrong else "")
                              + tr("Enter the 6-digit code Apple sent to your devices:")))
    label.setWordWrap(True)
    lay.addWidget(label)
    code = QLineEdit(dlg)
    code.setMaxLength(12)
    lay.addWidget(code)
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel, dlg)
    buttons.accepted.connect(dlg.accept)
    buttons.rejected.connect(dlg.reject)
    lay.addWidget(buttons)
    if _exec(dlg) != QDialog.DialogCode.Accepted:
        return None
    return code.text().strip() or None


def ask_tool_download(parent, info: exttool.ToolDownload) -> bool:
    box = QMessageBox(parent)
    box.setObjectName("axFetchToolDownload")
    box.setIcon(QMessageBox.Icon.Question)
    box.setWindowTitle(tr("Download {name}").format(name=info.name))
    box.setText(as_written(tr(
        "axross does not ship {name}. Download version {version} ({licence} licence, {mib} MiB) "
        "from its official GitHub release and check it against the SHA-256 pinned in axross?")
        .format(name=info.name, version=info.version, licence=info.licence, mib=max(1, info.size >> 20))))
    box.setInformativeText(as_written(f"{info.url}\nSHA-256 {info.sha256}"))
    box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
    box.setDefaultButton(QMessageBox.StandardButton.No)
    return _exec(box) == QMessageBox.StandardButton.Yes


def _yes_no(parent, name: str, title: str, text: str) -> bool:
    box = QMessageBox(parent)
    box.setObjectName(name)
    box.setIcon(QMessageBox.Icon.Question)
    box.setWindowTitle(title)
    box.setText(as_written(text))
    box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
    box.setDefaultButton(QMessageBox.StandardButton.No)
    return _exec(box) == QMessageBox.StandardButton.Yes


def ask_purchase(parent, app: appstore.AppleApp) -> bool:
    return _yes_no(parent, "axFetchPurchase", tr("Get the licence"),
                   tr("{name} is free, but this account has no licence for it yet. Get the free "
                      "licence now (an entry in this account's purchases)?").format(name=app.name))


def ask_acquire(parent, package: str) -> bool:
    """Before an app's first fetch from Google Play: a free app is added to the library."""
    return _yes_no(parent, "axFetchAcquire", tr("Add to the Google library?"),
                   tr(play.acquire_question(package)))


# -- asking from a worker thread ------------------------------------------------------------------------------
class Asker(QObject):
    """Questions from a worker thread to the GUI thread: the worker waits on a
    queue (polling Cancel and a timeout), the dialog is shown on the GUI thread. When the
    user cancels the fetch, or nobody answers within *timeout*, the open dialog is closed
    and the answer is "no"."""

    request = pyqtSignal(object)
    close_request = pyqtSignal()

    def __init__(self, owner: QWidget) -> None:
        super().__init__(owner)
        self._owner = owner
        self.request.connect(self._handle, Qt.ConnectionType.QueuedConnection)
        self.close_request.connect(close_open_dialogs, Qt.ConnectionType.QueuedConnection)

    def ask(self, func, cancel: threading.Event, *args, timeout: float | None = None):
        import time

        limit = DIALOG_TIMEOUT if timeout is None else timeout
        reply: queue.Queue = queue.Queue(1)
        self.request.emit((func, args, cancel, reply))
        deadline = time.monotonic() + limit
        while True:
            try:
                return reply.get(timeout=0.1)
            except queue.Empty:
                if cancel.is_set() or time.monotonic() > deadline:
                    self.close_request.emit()           # the dialog on the GUI thread goes away
                    return None

    def _handle(self, req) -> None:
        func, args, cancel, reply = req
        if cancel.is_set() or sip.isdeleted(self._owner):
            reply.put(None)
            return
        try:
            reply.put(func(self._owner, *args))
        except Exception:                    # a broken dialog must not leave the worker waiting
            log.exception("fetch app: a question could not be asked")
            reply.put(None)


def ask_signer_first(parent, exc) -> bool:
    """First use of a Google Play app's signer: the fingerprint is shown; True = pin it."""
    answer = QMessageBox.warning(
        parent, tr("First use of this signer"),
        as_written(tr("This is the first fetch of this app. Its APK is signed ({schemes}) with a "
                      "certificate whose SHA-256 fingerprint is:\n\n{fingerprint}\n\nGoogle Play "
                      "does not vouch for it per user; compare it with a fingerprint you can "
                      "check elsewhere (the developer's page). Pin it for this app?").format(
                          schemes=exc.schemes, fingerprint=exc.fingerprint.upper())),
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No)
    return answer == QMessageBox.StandardButton.Yes


def ask_signer_changed(parent, exc) -> bool:
    """The signer of a pinned Google Play app changed; True = trust the new one (re-pin)."""
    answer = QMessageBox.warning(
        parent, tr("Signer changed"),
        as_written(str(exc) + "\n\n" + tr("Download it anyway and pin the new signer?")),
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No)
    return answer == QMessageBox.StandardButton.Yes


# -- the account box and the store sources of the dialog ------------------------------------------------------------
class StoreController(QObject):
    """The part of the Fetch App dialog that is about the two account stores."""

    def __init__(self, dialog) -> None:
        super().__init__(dialog)
        self.d = dialog
        store_settings.mark_gui_thread()          # this thread never waits for the keyring
        threading.Thread(target=store_settings.warm, daemon=True).start()
        self.cfg = store_settings.load()
        self.asker = Asker(dialog)
        self.google_account: bool | None = None       # None = being looked up
        self.apple_apps: list[appstore.AppleApp] = []
        self.box = QWidget(dialog)
        self.box.setObjectName("axFetchStoreBox")
        lay = QVBoxLayout(self.box)
        lay.setContentsMargins(0, 0, 0, 0)
        self.banner = QLabel(self.box)
        self.banner.setObjectName("axFetchRiskBanner")
        self.banner.setWordWrap(True)
        self.banner.setText(as_written(tr(
            "Account store: breaks the store's terms; the account may be suspended. Use a "
            "separate account. Paid apps are not bought; free apps are added to that account's "
            "library. The App Store login is experimental (not verified against Apple yet).")))
        lay.addWidget(self.banner)
        self.info = QLabel(self.box)
        self.info.setObjectName("axFetchStoreInfo")
        self.info.setWordWrap(True)
        lay.addWidget(self.info)
        row = QHBoxLayout()
        self.enable_button = QPushButton(tr("Turn on…"), self.box)
        self.enable_button.setObjectName("axFetchEnable")
        self.enable_button.clicked.connect(self.toggle_enabled)
        self.tool_button = QPushButton(tr("Install tool…"), self.box)
        self.tool_button.setObjectName("axFetchInstallTool")
        self.tool_button.clicked.connect(self.install_tool)
        self.sign_in_button = QPushButton(tr("Sign in…"), self.box)
        self.sign_in_button.setObjectName("axFetchSignIn")
        self.sign_in_button.clicked.connect(self.sign_in)
        self.sign_out_button = QPushButton(tr("Sign out"), self.box)
        self.sign_out_button.setObjectName("axFetchSignOut")
        self.sign_out_button.clicked.connect(self.sign_out)
        for b in (self.enable_button, self.tool_button, self.sign_in_button, self.sign_out_button):
            row.addWidget(b)
        row.addStretch(1)
        lay.addLayout(row)
        self.box.setVisible(False)
        self.pending: object | None = None

    # -- state
    @property
    def index(self) -> int:
        return self.d.source.currentIndex()

    @property
    def store(self) -> str:
        return "google" if self.index == SOURCE_GOOGLE else "apple"

    def pin(self):
        return tool_pins.APKEEP if self.store == "google" else tool_pins.IPATOOL

    def active(self) -> bool:
        return self.index in (SOURCE_GOOGLE, SOURCE_APPLE)

    def source_changed(self) -> None:
        self.box.setVisible(self.active())
        if not self.active():
            return
        self.cfg = store_settings.load()
        if self.store == "google" and self.google_account is None:
            self._look_up_google()
        if self.store == "apple" and appstore.supported():
            threading.Thread(target=appstore.sweep_stale, daemon=True).start()   # a crashed run's leftovers
        self.refresh()

    def _look_up_google(self) -> None:
        def work():
            return play.signed_in()

        def then(result) -> None:
            self.google_account = bool(result)
            self.refresh()

        background_task.keyring_task(self.d, work, then, text=tr("Looking for the stored Google token…"),
                                     failed=lambda _e: then(False))

    def refresh(self) -> None:
        if not self.active():
            return
        flags = self.cfg.flags(self.store)
        st = exttool.status(self.pin())
        apple_off = self.store == "apple" and not appstore.supported()
        lines = []
        if apple_off:
            lines.append(appstore.NOT_ON_WINDOWS)
        elif not st.supported:
            lines.append(st.detail)
        else:
            lines.append(tr("{name} {version} ({licence}): {state}.").format(
                name=st.name, version=st.version, licence=st.licence,
                state=tr("installed") if st.installed else tr("not installed")))
        on = flags.enabled and flags.acknowledged(self.store)
        lines.append(tr("This store is on.") if on else tr("This store is off."))
        if self.store == "google":
            lines.append(tr("Token: {state}.").format(
                state=tr("stored (system keyring or this session)") if self.google_account
                else tr("looking…") if self.google_account is None else tr("not signed in")))
        else:
            lines.append(tr("Signed in for this session (experimental).") if appstore.session().signed_in
                         else tr("Not signed in (the login lasts for this session only; "
                                 "experimental, not verified against Apple yet)."))
        self.info.setText(as_written(" ".join(lines)))
        self.enable_button.setText(tr("Turn off") if on else tr("Turn on…"))
        busy = self.d._busy
        self.enable_button.setEnabled(not busy and not apple_off)
        self.tool_button.setEnabled(not busy and st.supported and not st.installed and not apple_off)
        signed = bool(self.google_account) if self.store == "google" else appstore.session().signed_in
        self.sign_in_button.setEnabled(not busy and not signed and on and not apple_off)
        self.sign_out_button.setEnabled(not busy and signed)

    # -- turning on, the tool
    def toggle_enabled(self) -> None:
        flags = self.cfg.flags(self.store)
        if flags.enabled and flags.acknowledged(self.store):
            flags.enabled = False
            self._save()
        else:
            self.ensure_ready()
        self.refresh()

    def ensure_ready(self) -> bool:
        """True when the store is on and its risk text acknowledged (asked if not)."""
        flags = self.cfg.flags(self.store)
        if flags.enabled and flags.acknowledged(self.store):
            return True
        if not ask_risk(self.d, self.store):
            return False
        flags.enabled = True
        self.cfg.acknowledge(self.store)
        self._save()
        self.refresh()
        return True

    def _save(self) -> None:
        try:
            store_settings.save(self.cfg)
        except FetchError as exc:
            QMessageBox.warning(self.d, tr("Fetch App"), as_written(str(exc)))

    def install_tool(self, then=None) -> None:
        pin = self.pin()
        if not exttool.status(pin).supported:
            self.d.status.setText(as_written(exttool.status(pin).detail))
            return
        try:
            info = exttool.download_info(pin)
        except FetchError as exc:
            self.d.status.setText(as_written(str(exc)))
            return
        if not ask_tool_download(self.d, info):
            return
        opener = self.d._opener

        def work(cancel):
            return exttool.install(pin, confirm=lambda _i: True, opener=opener, cancel=cancel,
                                   progress=self.d._set_progress)

        def finished(_path) -> None:
            self.refresh()
            self.d.status.setText(as_written(tr("{name} {version} is installed and verified.")
                                             .format(name=pin.name, version=pin.version)))
            if callable(then):
                then()

        self.d._run(tr("Downloading {name} {version} and checking its SHA-256…")
                    .format(name=pin.name, version=pin.version), work, finished)

    # -- accounts
    def sign_in(self, then=None) -> None:
        if not self.ensure_ready():
            return
        if self.store == "google":
            self._sign_in_google(then)
        else:
            self._sign_in_apple(then)

    def _sign_in_google(self, then) -> None:
        # the tool is installed and verified BEFORE the one-time cookie is asked for, so the
        # exchange starts the moment the cookie is entered (F4)
        if exttool.status(tool_pins.APKEEP).supported and not exttool.status(tool_pins.APKEEP).installed:
            self.install_tool(lambda: self._sign_in_google(then))
            return
        got = ask_google_account(self.d)
        if got is None:
            return
        email, token, is_cookie = got

        def work(cancel):
            privacy.install_log_scrubber()
            privacy.register(email, token)
            aas = play.exchange_oauth_token(email, token, cancel=cancel) if is_cookie else token
            return play.sign_in(email, aas)

        def finished(where) -> None:
            self.google_account = True
            self.refresh()
            self.d.status.setText(as_written(
                tr("Signed in. The token is kept in the system keyring.") if where == "keyring"
                else tr("Signed in for this session only (no usable keyring: the token is in memory).")))
            if callable(then):
                then()

        self.d._run(tr("Signing in…"), work, finished)

    def _sign_in_apple(self, then) -> None:
        if not appstore.supported():
            self.d.status.setText(as_written(appstore.NOT_ON_WINDOWS))
            return
        if not exttool.status(tool_pins.IPATOOL).installed:
            self.install_tool(lambda: self._sign_in_apple(then))
            return
        got = ask_apple_login(self.d)
        if got is None:
            return
        email, password = got
        asker = self.asker

        def work(cancel):
            appstore.session().login(email, password, lambda wrong: asker.ask(ask_code, cancel, wrong),
                                     cancel=cancel)

        def finished(_r) -> None:
            self.refresh()
            self.d.status.setText(as_written(tr("Signed in to the App Store for this session.")))
            if callable(then):
                then()

        self.d._run(tr("Signing in to the App Store (the first login can take a few minutes)…"),
                    work, finished)

    def sign_out(self) -> None:
        if self.store == "google":
            def finished(_r) -> None:
                self.google_account = False
                self.refresh()
                self.d.status.setText(as_written(tr("The Google token is deleted.")))

            background_task.keyring_task(self.d, play.sign_out, finished, text=tr("Deleting the token…"),
                                         write=True)
        else:
            def work(cancel):
                appstore.end_session()
                appstore.sweep_stale()

            def finished(_r) -> None:
                self.refresh()
                self.d.status.setText(as_written(tr("Signed out; the private session folder is wiped.")))

            self.d._run(tr("Signing out…"), work, finished)

    # -- search / list / download (called by the dialog)
    def search(self, text: str) -> None:
        d = self.d
        d.apps.clear()
        d.versions.clear()
        if not self.ensure_ready():
            return
        if self.store == "google":
            try:
                package = play.check_package(text)
            except FetchError as exc:
                d.status.setText(as_written(str(exc)))
                return
            from PyQt6.QtWidgets import QListWidgetItem

            item = QListWidgetItem(as_written(package))
            item.setData(Qt.ItemDataRole.UserRole, package)
            d.apps.addItem(item)
            d.apps.setCurrentRow(0)
            self.app_chosen(item)
            return
        if not appstore.supported():
            d.status.setText(as_written(appstore.NOT_ON_WINDOWS))
            return
        if not appstore.session().signed_in:
            self.sign_in(lambda: self.search(text))
            return
        platform = self.cfg.apple_options.platform

        def work(cancel):
            return appstore.session().search(text, platform, 15, cancel=cancel)

        self.d._run(tr("Searching the App Store…"), work, self._show_apple)

    def _show_apple(self, apps) -> None:
        from PyQt6.QtWidgets import QListWidgetItem

        d = self.d
        self.apple_apps = list(apps)
        d.apps.clear()
        for i, app in enumerate(self.apple_apps):
            price = tr("free") if app.free else tr("paid: not downloaded")
            item = QListWidgetItem(as_written(f"{app.name}  –  {app.bundle_id}  ({price})"))
            item.setData(Qt.ItemDataRole.UserRole, i)
            d.apps.addItem(item)
        d.status.setText(as_written(tr_n(len(apps), "{n} app found.", "{n} apps found.")))
        if apps:
            d.apps.setCurrentRow(0)

    def app_chosen(self, current) -> None:
        from PyQt6.QtWidgets import QListWidgetItem

        d = self.d
        d.versions.clear()
        if current is None:
            return
        if self.store == "google":
            label = tr("latest  –  Google Play offers no older versions")
        else:
            i = current.data(Qt.ItemDataRole.UserRole)
            if not isinstance(i, int) or not 0 <= i < len(self.apple_apps):
                return
            app = self.apple_apps[i]
            label = (tr("version {v}  –  latest").format(v=app.version) if app.free
                     else tr("version {v}  –  paid app: axross does not buy apps").format(v=app.version))
        item = QListWidgetItem(as_written(label))
        item.setData(Qt.ItemDataRole.UserRole, 0)
        d.versions.addItem(item)
        d.versions.setCurrentRow(0)
        d._update_buttons()

    def can_download(self) -> bool:
        if self.store == "google":
            return True
        item = self.d.apps.currentItem()
        i = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        return isinstance(i, int) and 0 <= i < len(self.apple_apps) and self.apple_apps[i].free

    def download(self) -> None:
        d = self.d
        if d._busy or not self.ensure_ready():
            return
        pin = self.pin()
        if not exttool.status(pin).supported or (self.store == "apple" and not appstore.supported()):
            d.status.setText(as_written(exttool.status(pin).detail if self.store == "google"
                                        else appstore.NOT_ON_WINDOWS))
            return
        if not exttool.status(pin).installed:
            self.install_tool(self.download)
            return
        dest = d.dest.text().strip()
        if not dest:
            return
        d.settings.output_dir = dest
        analyse_after = d.analyse_after.isChecked()
        if self.store == "google":
            self._download_google(dest, analyse_after)
        else:
            self._download_apple(dest)

    def _download_google(self, dest: str, analyse_after: bool, *, accept_signer: str = "",
                         acquired: bool = False) -> None:
        d = self.d
        package = d.apps.currentItem().data(Qt.ItemDataRole.UserRole)
        if not self.google_account:
            self.sign_in(self.download)
            return
        cfg = store_settings.load()
        asker = self.asker

        self._google_try = (package, dest, analyse_after)

        def confirm(p):
            ok = bool(asker.ask(ask_acquire, cancel_box[0], p))
            self._google_acquired = ok
            return ok

        cancel_box = [None]
        if not acquired:
            self._google_acquired = False

        def work(cancel):
            cancel_box[0] = cancel
            folder = play.fetch(package, dest, cfg=cfg, cancel=cancel, progress=d._set_progress,
                                confirm_acquire=confirm, pins=d.settings,
                                accept_signer=accept_signer, acquired=acquired)
            return folder, d._maybe_analyse(folder, analyse_after, cancel)

        d._run(tr("Downloading from Google Play and verifying…"), work, d._downloaded)

    def _download_apple(self, dest: str) -> None:
        d = self.d
        i = d.apps.currentItem().data(Qt.ItemDataRole.UserRole)
        app = self.apple_apps[i]
        platform = self.cfg.apple_options.platform
        asker = self.asker
        if not appstore.session().signed_in:
            self.sign_in(self.download)
            return

        def work(cancel):
            folder = appstore.session().download(
                app, dest, platform=platform, cancel=cancel, progress=d._set_progress,
                confirm_purchase=lambda a: bool(asker.ask(ask_purchase, cancel, a)))
            return folder, None

        d._run(tr("Downloading from the App Store (the IPA stays encrypted)…"), work, self._apple_done)

    def _apple_done(self, result) -> None:
        folder, _none = result
        d = self.d
        d.last_folder = Path(folder)
        d.status.setText(as_written(tr("Done: {folder}. The IPA was analysed, not decrypted; "
                                       "the report is in analysis.json and analysis.md.")
                                    .format(folder=folder)))
        d.fetched.emit(str(folder))
        self.refresh()

    def failure(self, exc: BaseException) -> bool:
        """The dialog's error path for the store sources; True when handled here."""
        if not self.active():
            return False
        if isinstance(exc, appstore.SessionExpired):
            self.refresh()
        if self.store == "google" and isinstance(exc, SignerUnknown | SignerChanged):
            package, dest, analyse = getattr(self, "_google_try", ("", "", False))
            ask = ask_signer_first if isinstance(exc, SignerUnknown) else ask_signer_changed
            self.d.status.setText(as_written(
                tr("Not fetched yet: the signer is not pinned.") if isinstance(exc, SignerUnknown)
                else tr("Failed: {why}").format(why=str(exc))))
            if package and ask(self.d, exc) and exc.fingerprint:
                # (exactly the fingerprint that was shown; the acquisition was confirmed)
                self._download_google(dest, analyse, accept_signer=exc.fingerprint,
                                      acquired=getattr(self, "_google_acquired", False))
            return True
        if isinstance(exc, Cancelled):
            self.d.status.setText(tr("Cancelled."))
            self.refresh()
            return True
        log.info("fetch app: %s", privacy.scrub(str(exc)))
        self.d.status.setText(as_written(tr("Failed: {why}").format(
            why=privacy.scrub(str(exc)) or type(exc).__name__)))
        self.refresh()
        return True

    def close(self) -> None:
        close_open_dialogs()
