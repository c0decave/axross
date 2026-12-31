"""The Messages window: a phone's SMS and MMS, its conversations and its
contacts - read, written and sent - over USB (ADB, with the companion app)
or Bluetooth (MAP and PBAP).

Opened from Tools > Messages…, from the Android Device window's SMS tab
and from the Bluetooth panel (a phone). **One window per phone**: a window
is bound to one phone for its life - an ADB serial or a Bluetooth address
(core.messages_transport.PhoneTarget.key) - and two windows for two phones
share nothing. The phone picker at the top lists every phone connected now
(the ADB connections of the main window, the paired Bluetooth phones);
choosing another one opens (or raises) that phone's window.

* **Left:** *Conversations* - name or number, photo or initials, the last
  message, its time, the unread count - filtered by the search field as
  one types; Enter searches the messages on the phone. *Contacts* - the
  address book; Enter or a double-click writes to the contact.
* **Right:** the chat: bubbles (received left, sent right), the day, the
  time, the delivery state (sending …, sent ✓, delivered ✓✓, failed ⚠),
  an MMS's pictures inline. Older messages are read as one scrolls up -
  a 100,000-message conversation is read a page at a time. Below: the
  text, the part counter (GSM-7 / UCS-2), the SIM and Send.
* **The state line** above the lists: which way the phone is reached, and
  what it needs - the companion app not installed (*Install Companion…*),
  permissions not granted (*Grant Permissions*, *Open the App on the
  Phone*), read-only (a production profile, the paranoid security mode,
  ADB without the companion).

**Never a frozen window.** Every phone request runs on the window's worker
threads (:class:`Worker`) and comes back through core.thread_relay; Stop
cancels what runs; a slow phone (seconds per answer over Bluetooth) is
only slow. The tests measure the GUI thread's heartbeat while a 100,000-
message conversation is scrolled and while a slow companion answers.

**Sending is the user's.** Only Send (or Ctrl+Enter) sends; more than one
recipient asks first; a production profile and the paranoid security mode
read only. Without the companion over ADB, Send opens the phone's SMS app
with the text (a person taps Send there).

**Personal data.** Nothing of a message or a number is logged; exports and
backups are written readable by their owner only (0600); a desktop
notification names the sender, the text only when the setting says so.
"""

from __future__ import annotations

import collections
import contextlib
import itertools
import logging
import os
import threading
import time
import uuid
import weakref
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeout

from PyQt6 import sip
from PyQt6.QtCore import QAbstractListModel, QModelIndex, QObject, QPoint, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListView,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from core import messages_model as M
from core import messages_outbox as MO
from core import messages_settings as MS
from core import messages_transport as MT
from core.i18n import format_count, tr, tr_n
from core.thread_relay import GuiCall
from ui import messages_views as V
from ui.messages_compose import ComposeBox

log = logging.getLogger(__name__)

STATE_NAME = "messages"
#: Messages read per page (a conversation, as one scrolls up).
PAGE = 200
#: Milliseconds between two looks for new messages where the phone tells
#: none by itself (Bluetooth without event reports).
POLL_MS = 60_000
#: Milliseconds after a "changed" event before the list is read again.
CHANGED_MS = 1200
#: The worker lane of sends (Worker): never behind photos and thumbnails.
SEND_LANE = "send"
#: Pictures are decoded one at a time in a lane of their own: a big one
#: never holds the phone's requests back, and never three at once (N-H6).
IMAGE_LANE = "image"
#: Milliseconds new messages are gathered before the list takes them, and
#: the least seconds between two desktop notifications (M8).
INCOMING_MS = 120
#: The companion's APK is checked again before its token is given when the
#: last check is older than this (s).
REVERIFY_S = 30.0
#: New messages taken in one turn at most.
INCOMING_BATCH = 400
#: How often an automatic companion update looks whether the window is
#: idle (ms): it never interrupts a send, a read or what is being typed.
COMPANION_IDLE_MS = 3000
NOTIFY_GAP_S = 5.0
#: The longest side a contact photo is decoded at.
PHOTO_SIDE = 256

#: One window per phone (PhoneTarget.key).
_WINDOWS: "weakref.WeakValueDictionary[str, MessagesWindow]" = weakref.WeakValueDictionary()


# ---------------------------------------------------------------------------
# Opening
# ---------------------------------------------------------------------------


def window_for(key: str) -> "MessagesWindow | None":
    window = _WINDOWS.get(key)
    if window is None or sip.isdeleted(window):
        return None
    return window


def open_messages(parent: QWidget | None = None, *, target: MT.PhoneTarget | None = None,
                  phones=None, transport_factory=None) -> "MessagesWindow":
    """The Messages window of *target* (made or raised), or a window with
    only the phone picker when no phone is named. *phones(cancel)* lists the
    phones the picker offers (default: :func:`default_phones` of *parent*'s
    main window)."""
    if target is not None:
        window = window_for(target.key)
        if window is not None:
            window.show()
            window.raise_()
            window.activateWindow()
            return window
    window = MessagesWindow(target, parent=parent, phones=phones or default_phones(parent),
                            transport_factory=transport_factory)
    window.show()
    window.raise_()
    window.activateWindow()
    return window


def open_for_adb(session, parent: QWidget | None = None) -> "MessagesWindow":
    """The window of the phone an ADB session (a pane's backend) reaches."""
    from core import messages_adb as MA

    target = MT.PhoneTarget("adb", f"adb:{MA.session_serial(session)}",
                            MA.session_serial(session), handle=session,
                            production=MA.session_production(session))
    return open_messages(parent, target=target)


def open_for_bluetooth(address: str, name: str = "", path: str = "",
                       parent: QWidget | None = None) -> "MessagesWindow":
    target = MT.PhoneTarget("bluetooth", f"bt:{address.upper()}",
                            f"{name or address} · " + tr("Bluetooth") + f" {address.upper()}",
                            handle=path)
    return open_messages(parent, target=target)


def _main_window(widget: QWidget | None):
    while widget is not None:
        if hasattr(widget, "_connection_manager"):
            return widget
        widget = widget.parentWidget()
    for top in QApplication.topLevelWidgets():
        if hasattr(top, "_connection_manager"):
            return top
    return None


def default_phones(parent: QWidget | None):
    """The phones of the picker: the main window's ADB connections (each
    asked for its model), then the paired Bluetooth phones."""
    main = _main_window(parent)

    def phones(cancel) -> list[MT.PhoneTarget]:
        from core import messages_adb as MA
        from ui.android_device import is_android

        out: list[MT.PhoneTarget] = []
        manager = getattr(main, "_connection_manager", None)
        seen = set()
        for session in (manager.active_sessions() if manager is not None else []):
            if not is_android(session) or cancel():
                continue
            target = MA.describe(session, cancel)
            if target.key not in seen:
                seen.add(target.key)
                out.append(target)
        try:
            from core import messages_bluetooth as MB

            out.extend(MB.list_phones(cancel=cancel))
        except Exception as exc:  # noqa: BLE001 - no Bluetooth here is no error
            log.info("Messages: no Bluetooth phones listed (%s)", type(exc).__name__)
        return out

    return phones


# ---------------------------------------------------------------------------
# Workers
# ---------------------------------------------------------------------------


class Worker(QObject):
    """The window's phone requests, off the GUI thread, each with its own
    cancel; results come back on the GUI thread (``done(value)`` /
    ``failed(exc)``), not at all once the window closed or the request was
    replaced (*key*: a newer request with the same key drops the older one's
    answer).

    Sends run in a lane of their own (:data:`SEND_LANE`): a slow phone's
    photos or thumbnails never queue in front of one. A request whose cancel
    is set before it started never runs (Stop, the window closed): a stopped
    send never reaches the phone. A send's answer is always reported, also
    after Stop (*always_report*): the window must learn whether it went."""

    busy_changed = pyqtSignal(bool, str)

    def __init__(self, parent=None, threads: int = 3) -> None:
        super().__init__(parent)
        self._pools = {"": ThreadPoolExecutor(max_workers=threads, thread_name_prefix="messages"),
                       SEND_LANE: ThreadPoolExecutor(max_workers=1,
                                                     thread_name_prefix="messages-send"),
                       IMAGE_LANE: ThreadPoolExecutor(max_workers=1,
                                                      thread_name_prefix="messages-image")}
        self._ids = itertools.count(1)
        self._jobs: dict[int, tuple] = {}
        #: the idents of the jobs that are not quiet
        self._visible: set[int] = set()
        self._keys: dict[str, int] = {}
        # (results queue up here and are handed on in slices of REPORT_SLICE_S
        # a turn: a burst of thousands of answers never holds the window - N5-L2)
        self._done: collections.deque = collections.deque()
        self._drain_due = False
        self._drain_call = GuiCall(self._drain)
        self._shut = False
        self._lock = threading.Lock()

    def _shown(self):
        """The jobs the busy line shows (quiet ones - thousands of status
        questions - never cost a look here: N3-L9)."""
        jobs = self._jobs
        return [jobs[i] for i in list(self._visible) if i in jobs]

    @property
    def busy(self) -> bool:
        return any(not job[2].is_set() for job in self._shown())

    def label(self) -> str:
        shown = [(i, job[4]) for i, job in ((i, self._jobs.get(i)) for i in list(self._visible))
                 if job is not None and job[4] and not job[2].is_set()]
        return max(shown)[1] if shown else ""

    def run(self, work, done=None, failed=None, *, key: str = "", label: str = "",
            quiet: bool = False, lane: str = "", always_report: bool = False) -> int:
        """Run ``work(cancel)``; *quiet* jobs (photos, thumbnails) do not
        show in the busy line."""
        if self._shut:
            return 0
        ident = next(self._ids)
        cancel = threading.Event()
        if key:
            old = self._keys.get(key)
            if old in self._jobs:
                self._jobs[old][2].set()
                if not self._jobs[old][5]:
                    del self._jobs[old]
            self._keys[key] = ident
        self._jobs[ident] = (done, failed, cancel, not quiet, label, always_report)
        if not quiet:
            self._visible.add(ident)
        self.busy_changed.emit(self.busy, self.label())

        def task() -> None:
            if cancel.is_set():
                # (stopped before it began: it never ran - nothing reached the phone)
                self._report(ident, False, MT.Cancelled(tr("Stopped before it began.")))
                return
            try:
                value = work(cancel.is_set)
            except BaseException as exc:  # noqa: BLE001 - handed to the GUI thread
                self._report(ident, False, exc)
                return
            self._report(ident, True, value)

        try:
            self._pools[lane].submit(task)
        except RuntimeError:
            self._jobs.pop(ident, None)
            return 0
        return ident

    def _report(self, ident: int, ok: bool, value) -> None:
        """A job's result, from its thread: queued for the GUI thread."""
        with self._lock:
            self._done.append((ident, ok, value))
            if self._drain_due:
                return
            self._drain_due = True
        self._drain_call()

    def _drain(self) -> None:
        """The queued results handed on for REPORT_SLICE_S at most; the rest
        at the next turn (timers, input and painting go between)."""
        with self._lock:
            self._drain_due = False
        end = time.monotonic() + REPORT_SLICE_S
        while True:
            with self._lock:
                if not self._done:
                    return
                item = self._done.popleft()
                # (the next slice posted before this result is handed on: a
                # callback that shows a modal box runs a loop of its own, in
                # which the results behind it go on - N6-L3)
                follow = bool(self._done) and not self._drain_due
                if follow:
                    self._drain_due = True
            if follow:
                QTimer.singleShot(SLICE_PAUSE_MS, self._drain)
            self._finished(*item)
            if time.monotonic() >= end:
                return

    def _finished(self, ident: int, ok: bool, value) -> None:
        job = self._jobs.pop(ident, None)
        self._visible.discard(ident)
        for key, owner in list(self._keys.items()):
            if owner == ident:
                del self._keys[key]
        self.busy_changed.emit(self.busy, self.label())
        if job is None or self._shut:
            return
        done, failed, cancel, _shown, _label, always = job
        if cancel.is_set() and not always:
            return
        try:
            if ok:
                if done is not None:
                    done(value)
            elif failed is not None:
                failed(value)
            elif not isinstance(value, (MT.Cancelled, InterruptedError)):
                log.info("Messages: a request failed (%s)", type(value).__name__)
        except Exception:  # noqa: BLE001 - a slot never raises
            log.exception("Messages: handling a phone's answer failed")

    def cancel_all(self) -> None:
        """Stop everything: what has not begun never runs; what runs is told
        to stop. Answers are dropped - a send's still comes (always_report)."""
        for ident, job in list(self._jobs.items()):
            job[2].set()
            if not job[5]:
                del self._jobs[ident]
        self._keys.clear()
        self.busy_changed.emit(self.busy, self.label())

    def shutdown(self, then=None) -> None:
        """Cancel everything - what waits for a thread never starts - and run
        *then()* on a thread of its own (closing the transport: it may take a
        moment)."""
        self.cancel_all()
        self._shut = True
        for pool in self._pools.values():
            pool.shutdown(wait=False, cancel_futures=True)
        if then is not None:
            threading.Thread(target=then, name="messages-close", daemon=True).start()


#: How often a send the phone still checks ("pending") is asked again,
#: and the pause between (s).
ASK_PENDING_TRIES = 15
ASK_PENDING_S = 2.0
#: "The phone never got it" twice, this far apart, before it is believed:
#: a frame still on its way in the old connection may yet arrive (N-L5).
NOT_FOUND_TRIES = 2
NOT_FOUND_GAP_S = 3.0
#: A conversation shows the bubbles of this many open sends at most (the
#: newest; the others are asked about all the same - N3-L9).
MAX_SEND_BUBBLES = 50
#: ... and this many bubbles of sends that were not sent and wait for the user.
MAX_KEPT_BUBBLES = 500
#: The worker's results are handed to the GUI thread for this long a turn.
REPORT_SLICE_S = 0.008
#: Between two slices of work (results, bubbles) the window answers: ms.
SLICE_PAUSE_MS = 4
#: Send bubbles put in the chat in one turn at most (N5-L2).
BUBBLE_BATCH = 15
class NotNoted(MT.NotSent):
    """A send's file could not be written: it did not go (N3-M2, N4-M2)."""


#: Open sends asked about in one turn at most.
ASK_BATCH = 100
#: The reason of a queued send the window closed on (kept: "not sent").
CLOSED_REASON = "window-closed"
#: A send the phone has handed on but not yet reported is asked again after.
ASK_OPEN_S = 30.0


def _bubble_id(ref: str, index: int) -> str:
    return f"pending:{ref}:{index}"


def _bubble_of(ident: str) -> tuple[str, int] | None:
    """(client_ref, recipient index) of a send's bubble id."""
    if not ident.startswith("pending:"):
        return None
    ref, _, index = ident[len("pending:"):].rpartition(":")
    return (ref, int(index)) if ref and index.isdigit() else None


class ConnectNeeds(MT.MessagesError):
    """The phone can be reached, but the companion needs something first:
    *stage* ``not-installed`` or ``needs-permissions``; *state* is the
    core.messages_companion.CompanionState."""

    def __init__(self, stage: str, state, text: str = "") -> None:
        super().__init__(text or stage)
        self.stage = stage
        self.state = state


def default_transport(target: MT.PhoneTarget, cancel, *, fallback: bool = False) -> MT.Transport:
    """The transport of *target*, opened (blocking): over ADB the companion -
    started when it is installed but not running; ConnectNeeds when it is
    not installed or lacks permissions (the window says so and offers the
    way); *fallback* the shell's read-only way. Over Bluetooth MAP / PBAP."""
    if target.kind == "bluetooth":
        from core import messages_bluetooth as MB

        address = target.key.split(":", 1)[1]
        transport = MB.MapTransport(address, name=target.label.split(" · ")[0])
        _read_only(transport, target)
        transport.open(cancel)
        return transport
    from axross._version import __version__
    from core import messages_adb as MA
    from core import messages_companion as MC

    session = target.handle
    if fallback:
        transport = MA.ShellTransport(session)
        _read_only(transport, target)
        transport.open(cancel)
        return transport
    state = MC.probe(session, cancel)
    if not state.installed:
        raise ConnectNeeds("not-installed", state)
    # the app under the companion's name must be the companion (its pinned
    # APK, or signed with its key) before it is started or spoken to (H7)
    MC.verify(session, state, cancel)
    verified = [time.monotonic(), MC.apk_path(session, state, cancel)]

    def start_service(token: str) -> None:
        # the token goes only to the companion: checked again when the last
        # check is older than a moment - the reconnect loop gives it hours
        # later, after the app may have been replaced (N-L8) - and right
        # before each token whether the APK still lies where it was checked
        # (a new install moves it: N3-L8)
        path = MC.apk_path(session, state)
        if time.monotonic() - verified[0] > REVERIFY_S or path != verified[1]:
            MC.verify(session, state)
            verified[0], verified[1] = time.monotonic(), path
        MC.start_service(session, state.package, token=token, version_code=state.version_code)

    transport = MA.CompanionTransport(session, client_version=__version__,
                                      start_service=start_service)
    _read_only(transport, target)
    try:
        transport.open(cancel)
    except MT.MessagesError as exc:
        exc.companion_state = state   # (the window offers the update - N3-L7)
        raise
    if state.missing and not transport.can("read"):
        transport.close()
        raise ConnectNeeds("needs-permissions", state)
    transport.companion_state = state
    return transport


def _describe(target: MT.PhoneTarget, cancel) -> MT.PhoneTarget:
    from core import messages_adb as MA

    return MA.describe(target.handle, cancel)


def read_only_reason(target: MT.PhoneTarget) -> str:
    """Why *target* is only read here ("" when it may be changed)."""
    from core.security_mode import current_policy

    if target.production:
        return tr("This phone's connection profile is marked as production: messages are only "
                  "read.")
    if not current_policy().allow_remote_exec:
        return tr("The paranoid security mode turns changes on a device off: messages are only "
                  "read.")
    return ""


def _read_only(transport: MT.Transport, target: MT.PhoneTarget) -> None:
    reason = read_only_reason(target)
    if reason:
        transport.set_read_only(reason)


# ---------------------------------------------------------------------------
# Desktop notifications
# ---------------------------------------------------------------------------


class Notifier:
    """A desktop notification (org.freedesktop.Notifications on the session
    bus, asynchronously; nothing where there is none)."""

    def __init__(self, bus=None) -> None:
        self._bus = bus
        self.sent: list[tuple[str, str]] = []

    def notify(self, summary: str, body: str) -> None:
        import html

        # a server with body-markup reads <a> and <img>: a message's text is
        # escaped, never markup (L4)
        summary, body = html.escape(summary, quote=False), html.escape(body, quote=False)
        self.sent.append((summary, body))
        try:
            from PyQt6.QtCore import QVariant
            from PyQt6.QtDBus import QDBusConnection, QDBusMessage

            bus = self._bus if self._bus is not None else QDBusConnection.sessionBus()
            if not bus.isConnected():
                return
            msg = QDBusMessage.createMethodCall("org.freedesktop.Notifications",
                                                "/org/freedesktop/Notifications",
                                                "org.freedesktop.Notifications", "Notify")
            replaces = QVariant(0)
            from PyQt6.QtCore import QMetaType

            replaces.convert(QMetaType(QMetaType.Type.UInt.value))
            timeout = QVariant(-1)
            msg.setArguments(["axross", replaces, "mail-message-new", summary, body, [], {},
                              timeout])
            bus.asyncCall(msg, 5000)
        except Exception as exc:  # noqa: BLE001 - a notification is a nicety
            log.debug("Messages: no desktop notification (%s)", type(exc).__name__)


# ---------------------------------------------------------------------------
# Small widgets
# ---------------------------------------------------------------------------


class Banner(QFrame):
    """What the phone needs, with up to three ways (buttons)."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("axMessagesBanner")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setAccessibleName(tr("Phone state"))
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 6, 10, 6)
        self.text = QLabel("", self)
        self.text.setTextFormat(Qt.TextFormat.PlainText)
        self.text.setWordWrap(True)
        self.text.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        layout.addWidget(self.text, 1)
        self.buttons: list[QPushButton] = []
        for _ in range(4):
            button = QPushButton(self)
            button.hide()
            layout.addWidget(button)
            self.buttons.append(button)
        self._slots: list = [None] * len(self.buttons)
        for n, button in enumerate(self.buttons):
            button.clicked.connect(lambda _c=False, n=n: self._clicked(n))
        self.hide()

    def show_state(self, text: str, actions=(), *, kind: str = "info") -> None:
        self.text.setText(text)
        self.setProperty("kind", kind)
        self.style().unpolish(self)
        self.style().polish(self)
        for n, button in enumerate(self.buttons):
            if n < len(actions):
                label, slot = actions[n]
                button.setText(label)
                button.show()
                self._slots[n] = slot
            else:
                button.hide()
                self._slots[n] = None
        self.setVisible(bool(text))

    def _clicked(self, n: int) -> None:
        slot = self._slots[n]
        if slot is not None:
            slot()


class BusyLine(QWidget):
    """The window's busy line: what runs, an indeterminate bar, Stop."""

    def __init__(self, worker: Worker, parent=None) -> None:
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(8, 2, 8, 4)
        self.note = QLabel("", self)
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        self.note.setProperty("role", "muted")
        self.note.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.note.setAccessibleName(tr("Status"))
        layout.addWidget(self.note, 1)
        self.bar = QProgressBar(self)
        self.bar.setRange(0, 0)
        self.bar.setMaximumWidth(120)
        self.bar.setMaximumHeight(10)
        self.bar.setTextVisible(False)
        self.bar.hide()
        layout.addWidget(self.bar)
        self.stop = QPushButton(tr("Stop"), self)
        self.stop.setToolTip(tr("Stop what the phone is asked now"))
        self.stop.hide()
        self.stop.clicked.connect(lambda _c=False: worker.cancel_all())
        layout.addWidget(self.stop)
        self._text = ""
        worker.busy_changed.connect(self._busy)

    def _busy(self, busy: bool, label: str) -> None:
        self.bar.setVisible(busy)
        self.stop.setVisible(busy)
        self.note.setText(label if busy and label else self._text)

    def say(self, text: str) -> None:
        self._text = text
        if not self.bar.isVisible():
            self.note.setText(text)


class ChatView(QListView):
    """The bubbles: scrolled to the bottom (the newest) when a conversation
    opens, the page before the oldest asked for at the top."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setResizeMode(QListView.ResizeMode.Adjust)
        # One pass: a page put above keeps what is shown where it was (the
        # scroll bar's new length is known at once); the bubbles' sizes are
        # cached, so thousands of rows lay out in milliseconds.
        self.setLayoutMode(QListView.LayoutMode.SinglePass)
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setWordWrap(True)
        self.setUniformItemSizes(False)
        self.setSpacing(0)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.verticalScrollBar().setSingleStep(24)
        self.verticalScrollBar().valueChanged.connect(self._scrolled)

    def _scrolled(self, value: int) -> None:
        model = self.model()
        if isinstance(model, V.ChatModel) and value <= self.verticalScrollBar().singleStep() * 2:
            model.fetch_older_page()

    def keep_position(self, change):
        """Run *change* (rows put above) and keep what is shown where it is:
        the scroll bar moves by the height the new rows took."""
        bar = self.verticalScrollBar()
        before_max, before_value = bar.maximum(), bar.value()
        self.setUpdatesEnabled(False)
        try:
            result = change()
            self.executeDelayedItemsLayout()
            bar.setValue(before_value + (bar.maximum() - before_max))
        finally:
            self.setUpdatesEnabled(True)
        return result

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(event)
        delegate = self.itemDelegate()
        if isinstance(delegate, V.BubbleDelegate):
            self.scheduleDelayedItemsLayout()


# ---------------------------------------------------------------------------
# The window
# ---------------------------------------------------------------------------


class MessagesWindow(QDialog):
    """One phone's messages (see the module)."""

    def __init__(self, target: MT.PhoneTarget | None = None, *, parent: QWidget | None = None,
                 phones=None, transport_factory=None, notifier: Notifier | None = None) -> None:
        super().__init__(parent)
        from ui import viewer_window as VW
        from ui.close_corner import add_close_corner
        from ui.icon_provider import set_window_icon

        self.setModal(False)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        set_window_icon(self, "chat")
        self.target: MT.PhoneTarget | None = None
        self.transport: MT.Transport | None = None
        self.book = M.ContactBook()
        self.sims: list[M.Sim] = []
        self.thread: M.Thread | None = None
        self.new_message = False
        self.stage = "choose"
        self._phones = phones or (lambda cancel: [])
        self._factory = transport_factory or default_transport
        self.notifier = notifier or Notifier()
        #: client_ref -> the send (core.messages_outbox.Sent): one identity
        #: from the moment Send is pressed; its bubbles are pending:<ref>:<i>
        self._sends: dict[str, MO.Sent] = {}
        #: the phone's outbox (on disk): the sends whose end is not known
        self.outbox: MO.Outbox | None = None
        #: client_ref -> how often it was asked while the phone said pending
        self._asked: dict[str, int] = {}
        self._notice_due = False
        #: dialogs open now that show names (re-texted when the mode changes)
        self._dialogs: weakref.WeakSet = weakref.WeakSet()
        #: refs asked about now (one question per send at a time)
        self._asking: set[str] = set()
        #: ref -> when the phone first said it never got it (monotonic)
        self._not_found_at: dict[str, float] = {}
        #: sends whose work began (the send lane) / that may no longer begin
        self._send_gate = threading.Lock()
        self._begun: set[str] = set()
        self._closed_refs: set[str] = set()
        #: sends this window queued whose work has not begun (N4-M1: only
        #: these become "not sent" when it closes)
        self._queued: set[str] = set()
        #: sends of this window whose work did not end yet: never asked about
        #: meanwhile (their own answer comes)
        self._inflight: set[str] = set()
        self._noted_call = GuiCall(self._noted)
        #: refs whose bubbles are on their way to the chat (_add_bubbles),
        #: the bubbles themselves, oldest first, and their conversation
        self._bubbles_due: set[str] = set()
        self._bubble_queue: list = []
        self._bubble_thread = ""
        self._bubbles_running = False
        #: the outbox's problems the user dismissed (N4-L4)
        self._problems_seen: set[str] = set()
        self._photo_asked: set[str] = set()
        self._thumb_asked: set[str] = set()
        self._closing = False
        self._found: list[M.Message] = []
        #: a verified companion release newer than the phone's
        #: (core.messages_companion_update.Verified), offered or waiting
        #: for an idle window (auto mode); what to say after the update; the
        #: versions an automatic update failed for (not tried again)
        self.companion_update = None
        self._companion_notice: tuple[str, str] | None = None
        self._companion_failed: set[str] = set()
        self.worker = Worker(self)
        self._event = GuiCall(self._on_event)
        self._changed_timer = QTimer(self)
        self._changed_timer.setSingleShot(True)
        self._changed_timer.setInterval(CHANGED_MS)
        self._changed_timer.timeout.connect(lambda: self.reload_threads(quiet=True))
        #: new messages of this turn (taken together: _take_incoming)
        self._incoming: list[M.Message] = []
        self._incoming_timer = QTimer(self)
        self._incoming_timer.setSingleShot(True)
        self._incoming_timer.setInterval(INCOMING_MS)
        self._incoming_timer.timeout.connect(self._take_incoming)
        self._notify_pending: list[M.Message] = []
        self._notified_at = -NOTIFY_GAP_S
        self._notify_timer = QTimer(self)
        self._notify_timer.setSingleShot(True)
        self._notify_timer.timeout.connect(self._notify)
        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(POLL_MS)
        self._poll_timer.timeout.connect(self._poll)
        self._companion_timer = QTimer(self)
        self._companion_timer.setSingleShot(True)
        self._companion_timer.setInterval(COMPANION_IDLE_MS)
        self._companion_timer.timeout.connect(self._auto_update_tick)
        self._build()
        self.setMinimumSize(560, 420)
        VW.allow_maximize(self)
        VW.DEFAULT_SIZES.setdefault(STATE_NAME, (1080, 720))
        VW.restore_window_state(self, STATE_NAME)
        add_close_corner(self, self.reject)
        VW.install_window_keys(self, fullscreen=False)
        if MS.private():
            self.set_private(True, everywhere=False)
        self._title()
        self.refresh_phones()
        if target is not None:
            self.bind(target)
        else:
            self.banner.show_state(tr("Choose a phone above: an ADB connection (open one in a "
                                      "pane first) or a paired Bluetooth phone."))

    # -- building -----------------------------------------------------------

    def _build(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 0)
        layout.setSpacing(4)
        top = QHBoxLayout()
        top.setSpacing(6)
        phone_label = QLabel(tr("&Phone:"), self)
        self.phone_box = QComboBox(self)
        self.phone_box.setAccessibleName(tr("Phone"))
        self.phone_box.setToolTip(tr("The phone of this window; another one opens in a window of "
                                     "its own"))
        self.phone_box.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        self.phone_box.setMinimumContentsLength(24)
        phone_label.setBuddy(self.phone_box)
        self.phone_box.activated.connect(self._phone_chosen)
        top.addWidget(phone_label)
        top.addWidget(self.phone_box)
        self.phones_button = QToolButton(self)
        self.phones_button.setText(tr("Look Again"))
        self.phones_button.setToolTip(tr("List the connected phones again"))
        self.phones_button.clicked.connect(lambda _c=False: self.refresh_phones())
        top.addWidget(self.phones_button)
        self.badge = QLabel("", self)
        self.badge.setObjectName("axMessagesBadge")
        self.badge.setTextFormat(Qt.TextFormat.PlainText)
        self.badge.setAccessibleName(tr("Connection"))
        top.addWidget(self.badge)
        top.addStretch(1)
        self.new_button = QPushButton(tr("&New Message"), self)
        self.new_button.setObjectName("axMessagesNew")
        self.new_button.setToolTip(tr("Write to one or several recipients (Ctrl+N)"))
        self.new_button.clicked.connect(lambda _c=False: self.start_new_message())
        top.addWidget(self.new_button)
        self.menu_button = QToolButton(self)
        self.menu_button.setText(tr("&Messages"))
        self.menu_button.setAccessibleName(tr("More commands"))
        self.menu_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.menu = QMenu(self.menu_button)
        self.act_refresh = self.menu.addAction(tr("Read Again"), lambda: self.reload_threads())
        self.act_refresh.setShortcut(QKeySequence("F5"))
        self.menu.addSeparator()
        self.act_export = self.menu.addAction(tr("Export…"), self.export)
        self.act_export.setShortcut(QKeySequence("Ctrl+E"))
        self.act_backup = self.menu.addAction(tr("Back Up All Messages…"), self.backup)
        self.act_restore = self.menu.addAction(tr("Restore a Backup to the Phone…"), self.restore)
        self.menu.addSeparator()
        self.act_install = self.menu.addAction(tr("Install or Update the Companion App…"),
                                               self.install_companion)
        self.act_companion_check = self.menu.addAction(
            tr("Check for Companion Updates"), lambda: self.check_companion_update(manual=True))
        self.act_companion_update = self.menu.addAction(tr("Update the Companion App…"),
                                                        lambda: self.update_companion())
        self.act_companion_update.setVisible(False)
        self.act_companion_auto = self.menu.addAction(tr("Update the Companion Automatically"))
        self.act_companion_auto.setCheckable(True)
        self.act_companion_auto.setChecked(MS.companion_auto_update())
        self.act_companion_auto.setToolTip(tr(
            "A verified newer companion release is installed by itself when the phone connects, "
            "once nothing runs in the window"))
        self.act_companion_auto.toggled.connect(self._companion_auto_toggled)
        self.act_grant = self.menu.addAction(tr("Grant the Companion's Permissions"),
                                             self.grant_permissions)
        self.act_open_app = self.menu.addAction(tr("Open the Companion App on the Phone"),
                                                self.open_companion_app)
        self.act_fallback = self.menu.addAction(tr("Read Without the Companion App"),
                                                lambda: self.connect(fallback=True))
        self.menu.addSeparator()
        self.act_notify = self.menu.addAction(tr("Notify of New Messages"))
        self.act_notify.setCheckable(True)
        self.act_notify.setChecked(MS.notify())
        self.act_notify.toggled.connect(self._notify_toggled)
        self.act_notify_text = self.menu.addAction(tr("Show the Text in Notifications"))
        self.act_notify_text.setCheckable(True)
        self.act_notify_text.setChecked(MS.notify_text())
        self.act_notify_text.toggled.connect(self._notify_text_toggled)
        self.menu.addSeparator()
        # (anonymous-safe screenshots and screen shares: L12)
        self.act_private = self.menu.addAction(tr("Hide Names, Numbers and Texts"))
        self.act_private.setCheckable(True)
        self.act_private.setShortcut(QKeySequence("Ctrl+Shift+P"))
        self.act_private.setShortcutContext(Qt.ShortcutContext.WindowShortcut)
        self.act_private.setToolTip(tr("Presentation mode: everyone shown as \"Contact 1\", "
                                       "no photos, texts as dots – for screenshots and screen "
                                       "shares"))
        self.act_private.toggled.connect(self.set_private)
        self.addAction(self.act_private)
        for action in (self.act_refresh, self.act_export):
            action.setShortcutContext(Qt.ShortcutContext.WindowShortcut)
            self.addAction(action)
        self.menu_button.setMenu(self.menu)
        top.addWidget(self.menu_button)
        layout.addLayout(top)

        self.banner = Banner(self)
        layout.addWidget(self.banner)

        self.splitter = QSplitter(Qt.Orientation.Horizontal, self)
        left = QWidget(self.splitter)
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(4)
        self.search = QLineEdit(left)
        self.search.setPlaceholderText(tr("Search (Ctrl+F); Enter searches the messages"))
        self.search.setClearButtonEnabled(True)
        self.search.setAccessibleName(tr("Search conversations and contacts"))
        self.search.textChanged.connect(self._filter)
        self.search.returnPressed.connect(self.search_messages)
        left_layout.addWidget(self.search)
        self.tabs = QTabWidget(left)
        self.tabs.setDocumentMode(True)
        self.thread_stack = QStackedWidget(self.tabs)
        self.threads_model = V.ThreadModel(self)
        self.threads_model.want_photo = self._want_photo
        self.thread_list = QListView(self.thread_stack)
        self.thread_list.setModel(self.threads_model)
        self.thread_list.setItemDelegate(V.ThreadDelegate(self.thread_list))
        self.thread_list.setUniformItemSizes(True)
        self.thread_list.setAccessibleName(tr("Conversations"))
        self.thread_list.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.thread_list.selectionModel().currentChanged.connect(self._thread_current)
        self.thread_list.activated.connect(lambda _i: self.compose.text.setFocus())
        self.thread_list.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.thread_list.customContextMenuRequested.connect(self._thread_menu)
        self.thread_stack.addWidget(self.thread_list)
        self.found_list = QListView(self.thread_stack)
        self.found_model = _FoundModel(self)
        self.found_list.setModel(self.found_model)
        self.found_list.setAccessibleName(tr("Messages found"))
        self.found_list.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.found_list.activated.connect(self._found_activated)
        self.thread_stack.addWidget(self.found_list)
        self.tabs.addTab(self.thread_stack, tr("&Conversations"))
        self.contacts_model = V.ContactModel(self)
        self.contacts_model.want_photo = self._want_photo
        self.contact_list = QListView(self.tabs)
        self.contact_list.setModel(self.contacts_model)
        self.contact_list.setItemDelegate(V.ContactDelegate(self.contact_list))
        self.contact_list.setUniformItemSizes(True)
        self.contact_list.setAccessibleName(tr("Contacts"))
        self.contact_list.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.contact_list.activated.connect(self._contact_activated)
        self.tabs.addTab(self.contact_list, tr("Con&tacts"))
        left_layout.addWidget(self.tabs, 1)
        self.list_note = QLabel("", left)
        self.list_note.setTextFormat(Qt.TextFormat.PlainText)
        self.list_note.setWordWrap(True)
        self.list_note.setProperty("role", "muted")
        left_layout.addWidget(self.list_note)
        left.setMinimumWidth(240)
        self.splitter.addWidget(left)

        right = QWidget(self.splitter)
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)
        head = QHBoxLayout()
        head.setContentsMargins(10, 4, 10, 4)
        head.setSpacing(12)
        self.chat_title = QLabel("", right)
        self.chat_title.setTextFormat(Qt.TextFormat.PlainText)
        self.chat_title.setObjectName("axMessagesChatTitle")
        font = self.chat_title.font()
        font.setBold(True)
        font.setPointSizeF(font.pointSizeF() * 1.12)
        self.chat_title.setFont(font)
        head.addWidget(self.chat_title)
        self.chat_detail = QLabel("", right)
        self.chat_detail.setTextFormat(Qt.TextFormat.PlainText)
        self.chat_detail.setProperty("role", "muted")
        head.addWidget(self.chat_detail, 1)
        right_layout.addLayout(head)
        line = QFrame(right)
        line.setFrameShape(QFrame.Shape.HLine)
        line.setFrameShadow(QFrame.Shadow.Sunken)
        right_layout.addWidget(line)
        self.chat_model = V.ChatModel(self)
        self.chat_model.fetch_older = self._fetch_older
        self.chat_model.want_thumb = self._want_thumb
        self.chat = ChatView(right)
        self.chat.setModel(self.chat_model)
        self.chat.setItemDelegate(V.BubbleDelegate(self.chat))
        self.chat.setAccessibleName(tr("Messages of the conversation"))
        self.chat.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.chat.customContextMenuRequested.connect(self._chat_menu)
        self.chat.doubleClicked.connect(self._bubble_activated)
        right_layout.addWidget(self.chat, 1)
        self.chat_empty = QLabel(tr("Choose a conversation, or write a new message."), right)
        self.chat_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.chat_empty.setWordWrap(True)
        self.chat_empty.setTextFormat(Qt.TextFormat.PlainText)
        self.chat_empty.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Expanding)
        self.chat_empty.setProperty("role", "muted")
        right_layout.addWidget(self.chat_empty)
        self.send_banner = Banner(right)
        self.send_banner.setAccessibleName(tr("Sends not confirmed"))
        right_layout.addWidget(self.send_banner)
        self.compose = ComposeBox(right)
        self.compose.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        self.compose.send_clicked.connect(self.send)
        right_layout.addWidget(self.compose)
        self.read_only_note = QLabel("", right)
        self.read_only_note.setTextFormat(Qt.TextFormat.PlainText)
        self.read_only_note.setWordWrap(True)
        self.read_only_note.setProperty("role", "muted")
        self.read_only_note.setContentsMargins(10, 4, 10, 6)
        self.read_only_note.hide()
        right_layout.addWidget(self.read_only_note)
        self.splitter.addWidget(right)
        self.splitter.setStretchFactor(0, 0)
        self.splitter.setStretchFactor(1, 1)
        self.splitter.setSizes([330, 750])
        layout.addWidget(self.splitter, 1)
        self.busy = BusyLine(self.worker, self)
        layout.addWidget(self.busy)
        self._show_chat(False)
        self._enable()

        QShortcut(QKeySequence("Ctrl+F"), self, self._focus_search)
        QShortcut(QKeySequence("Ctrl+N"), self, self.start_new_message)
        QShortcut(QKeySequence("Ctrl+1"), self, lambda: self._tab(0))
        QShortcut(QKeySequence("Ctrl+2"), self, lambda: self._tab(1))
        QShortcut(QKeySequence("Ctrl+L"), self, lambda: self.compose.text.setFocus())
        QShortcut(QKeySequence(QKeySequence.StandardKey.Delete), self.chat, self.delete_selected,
                  context=Qt.ShortcutContext.WidgetShortcut)
        self.setTabOrder(self.phone_box, self.search)
        self.setTabOrder(self.search, self.tabs)
        self.setTabOrder(self.tabs, self.thread_list)
        self.setTabOrder(self.thread_list, self.chat)
        self.setTabOrder(self.chat, self.compose.recipients)
        self.setTabOrder(self.compose.recipients, self.compose.text)
        self.setTabOrder(self.compose.text, self.compose.sim)
        self.setTabOrder(self.compose.sim, self.compose.send_button)
        # No default button: Enter in the search or the recipients must never
        # press one (Send above all) - QDialog would.
        for button in self.findChildren(QPushButton):
            button.setAutoDefault(False)
            button.setDefault(False)
        self._style()

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt override
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            event.accept()   # (QDialog would press a default button)
            return
        super().keyPressEvent(event)

    def _style(self) -> None:
        from PyQt6.QtGui import QPalette

        pal = self.palette()
        base = pal.color(QPalette.ColorRole.Window)
        accent = pal.color(QPalette.ColorRole.Highlight)
        text = pal.color(QPalette.ColorRole.WindowText)
        info = V.mix(base, accent, 0.14).name()
        warn = V.mix(base, accent.__class__(214, 140, 20), 0.22).name()
        line = V.mix(base, text, 0.18).name()
        fill, ink = V.accent(pal)
        sheet = (
            f"QFrame#axMessagesBanner {{ background: {info}; border: 1px solid {line}; "
            "border-radius: 6px; }"
            f"QFrame#axMessagesBanner[kind=\"warn\"] {{ background: {warn}; }}"
            f"QLabel#axMessagesBadge {{ padding: 2px 8px; border: 1px solid {line}; "
            "border-radius: 9px; }"
            f"QWidget#axMessagesCompose {{ border-top: 1px solid {line}; }}"
            f"QPushButton#axMessagesSend:enabled, QPushButton#axMessagesNew:enabled {{ "
            f"background: {fill.name()}; color: {ink.name()}; border-color: {fill.name()}; }}")
        if sheet != getattr(self, "_sheet", None):
            # (a style sheet of its own changes the palette: set once per palette)
            self._sheet = sheet
            self.setStyleSheet(sheet)

    def changeEvent(self, event) -> None:  # noqa: N802 - Qt override
        from PyQt6.QtCore import QEvent

        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and hasattr(self, "banner") and \
                not getattr(self, "_styling", False):
            self._styling = True
            try:
                self._style()
            finally:
                self._styling = False

    def _title(self) -> None:
        if self.target is None or self.threads_model.privacy.on:
            self.setWindowTitle(tr("Messages"))
        else:
            self.setWindowTitle(tr("Messages – {phone}").format(phone=self.target.label))

    def _focus_search(self) -> None:
        self.search.setFocus()
        self.search.selectAll()

    def _tab(self, index: int) -> None:
        self.tabs.setCurrentIndex(index)
        (self.thread_list if index == 0 else self.contact_list).setFocus()

    def _show_chat(self, shown: bool) -> None:
        self.chat.setVisible(shown)
        self.chat_empty.setText(
            tr("Name the recipients in To: contacts by name, or numbers; several separated by "
               "commas. Each gets the message as an SMS of its own.") if self.new_message else
            tr("Choose a conversation, or write a new message."))
        self.chat_empty.setVisible(not shown)

    # -- capabilities -------------------------------------------------------

    def can(self, capability: str) -> bool:
        return self.transport is not None and self.transport.can(capability)

    def _enable(self) -> None:
        reading = self.can("read")
        sending = self.can("send") or self.can("compose")
        self.new_button.setEnabled(sending)
        self.act_refresh.setEnabled(self.transport is not None)
        self.act_export.setEnabled(reading)
        self.act_backup.setEnabled(reading)
        self.act_restore.setEnabled(self.can("restore"))
        adb = self.target is not None and self.target.kind == "adb"
        changes = adb and not (self.target is not None and read_only_reason(self.target))
        for action in (self.act_install, self.act_grant, self.act_open_app):
            action.setVisible(adb)
            action.setEnabled(changes)
        self.act_fallback.setVisible(adb)
        for action in (self.act_companion_check, self.act_companion_auto):
            action.setVisible(adb)
        self.act_companion_update.setVisible(adb and self.companion_update is not None)
        self.act_companion_update.setEnabled(changes)
        self.compose.setVisible(sending and (self.thread is not None or self.new_message))
        reason = self.transport.read_only_reason if self.transport is not None else ""
        if self.transport is not None and not sending and (self.thread is not None or self.new_message):
            self.read_only_note.setText(reason or tr("This connection cannot send messages."))
            self.read_only_note.show()
        elif reason and self.thread is not None:
            self.read_only_note.setText(reason)
            self.read_only_note.show()
        else:
            self.read_only_note.hide()
        self.compose.send_button.setText(tr("&Send") if self.can("send") else tr("Open on the &Phone"))
        self.compose.send_button.setToolTip(
            tr("Send the message (Ctrl+Enter)") if self.can("send") else
            tr("Open the phone's SMS app with this text; tap Send on the phone"))
        self.compose.set_sims(self.sims if self.can("sims") else [])
        self.compose._changed()

    def _badge(self) -> None:
        if self.transport is None:
            self.badge.setText(tr("not connected") if self.target is not None else "")
            return
        if self.transport.read_only_reason:
            self.badge.setText(tr("reads only"))
        elif self.transport.kind == "bluetooth":
            self.badge.setText(tr("Bluetooth"))
        elif self.can("send"):
            self.badge.setText(tr("companion connected"))
        else:
            self.badge.setText(tr("reads only"))
        self.badge.setToolTip(self.transport.description)

    # -- phones ---------------------------------------------------------------

    def refresh_phones(self) -> None:
        self.worker.run(lambda cancel: self._phones(cancel), self._phones_listed,
                        lambda _e: self._phones_listed([]), key="phones",
                        label=tr("Looking for phones…"))

    def _phones_listed(self, phones: list[MT.PhoneTarget]) -> None:
        self.phone_box.clear()
        if self.target is None:
            self.phone_box.addItem(tr("Choose a phone…"), None)
        keys = set()
        if self.target is not None:
            self.phone_box.addItem(self.target.label, self.target)
            keys.add(self.target.key)
        for phone in phones:
            if phone.key in keys:
                continue
            keys.add(phone.key)
            self.phone_box.addItem(phone.label, phone)
            if phone.detail:
                self.phone_box.setItemData(self.phone_box.count() - 1, phone.detail,
                                           Qt.ItemDataRole.ToolTipRole)
        self.phone_box.setCurrentIndex(0)
        if self.target is None and not phones:
            self.banner.show_state(tr("No phone is connected. Open an ADB connection in a pane "
                                      "(USB or the network), or pair a phone in Tools ▸ Devices ▸ Bluetooth, "
                                      "then Look Again."), kind="warn")

    def _phone_chosen(self, index: int) -> None:
        target = self.phone_box.itemData(index)
        if not isinstance(target, MT.PhoneTarget):
            return
        if self.target is None:
            self.bind(target)
            return
        if target.key != self.target.key:
            self.phone_box.setCurrentIndex(0)
            open_messages(self.parentWidget(), target=target, phones=self._phones,
                          transport_factory=self._factory if self._factory is not default_transport
                          else None)

    def bind(self, target: MT.PhoneTarget) -> None:
        """Bind the window to *target* (once; another phone gets a window of
        its own) and connect."""
        if self.target is not None:
            raise RuntimeError("a Messages window is bound to one phone")
        existing = window_for(target.key)
        if existing is not None and existing is not self:
            existing.show()
            existing.raise_()
            self.close()
            return
        self.target = target
        _WINDOWS[target.key] = self
        self._title()
        self._phones_listed([self.phone_box.itemData(i) for i in range(self.phone_box.count())
                             if isinstance(self.phone_box.itemData(i), MT.PhoneTarget)])
        if target.kind == "adb" and " · " not in target.label and \
                callable(getattr(target.handle, "exec", None)):
            # opened from a pane: the title names the model too (two phones of
            # one kind are told apart by the serial beside it)
            self.worker.run(lambda cancel: _describe(target, cancel), self._described, quiet=True,
                            key="describe")
        self.connect()

    def _described(self, target: MT.PhoneTarget) -> None:
        if self.target is None or target.handle is not self.target.handle:
            return
        from dataclasses import replace

        if target.key != self.target.key:
            # the phone's own serial: the same phone over USB and over the
            # network is one window (L11)
            other = window_for(target.key)
            if other is not None and other is not self:
                other.show()
                other.raise_()
                other.activateWindow()
                self.close()
                return
            if _WINDOWS.get(self.target.key) is self:
                del _WINDOWS[self.target.key]
            _WINDOWS[target.key] = self
        arrived = bool(target.device) and target.device != self.target.device
        self.target = replace(self.target, key=target.key, label=target.label,
                              detail=target.detail, device=target.device or self.target.device)
        if arrived:
            # (the phone's device id came after the connect - a window opened
            # from an ADB pane: its sends note it, and what an earlier install
            # of the companion left is adopted now - N5-L3)
            for job in self._sends.values():
                if not job.device:   # (this phone's: its store, its window)
                    job.device = target.device
                    job.phone = self.target.key
                    self._save(job)
            if self.transport is not None and self.stage == "connected":
                self._load_outbox(self.transport)
        self._title()
        self.phone_box.setItemText(0, self.target.label)
        self.phone_box.setItemData(0, self.target)

    # -- connecting -----------------------------------------------------------

    def connect(self, *, fallback: bool = False) -> None:
        if self.target is None:
            return
        if self.transport is not None:
            old, self.transport = self.transport, None
            old.set_event_sink(None)
            self.worker.run(lambda _cancel: old.close(), quiet=True)
        self.stage = "connecting"
        self._poll_timer.stop()
        self.banner.show_state(tr("Connecting to {phone}…").format(phone=self.target.label))
        target, factory = self.target, self._factory

        def work(cancel):
            if factory is default_transport:
                return factory(target, cancel, fallback=fallback)
            return factory(target, cancel) if not fallback else factory(target, cancel, fallback=True)

        self.worker.run(work, self._connected, self._connect_failed, key="connect",
                        label=tr("Connecting…"))

    def _connected(self, transport: MT.Transport) -> None:
        if self._closing:
            self.worker.run(lambda _c: transport.close(), quiet=True)
            return
        self.transport = transport
        self.stage = "connected"
        transport.set_event_sink(lambda event: self._event(event))
        note = getattr(transport, "note", "")
        state = getattr(transport, "companion_state", None)
        if transport.read_only_reason:
            self.banner.show_state(transport.read_only_reason, kind="info")
        elif state is not None and state.missing:
            self._needs_permissions(state, connected=True)
        elif transport.kind == "adb" and not transport.can("send") and transport.can("compose"):
            self.banner.show_state(note or tr("Without the companion app the messages are only "
                                              "read."), [
                (tr("Install Companion…"), self.install_companion)], kind="info")
        elif note:
            self.banner.show_state(note, kind="info")
        elif not self._old_companion_note() and not self._default_app_note():
            self.banner.show_state("")
        self.busy.say(transport.description)
        self._badge()
        self._enable()
        if transport.can("read"):
            self.reload_threads()
        if transport.can("contacts"):
            self.worker.run(lambda cancel: _read_book(transport.contacts, cancel),
                            self._contacts_read, self._contacts_failed, key="contacts",
                            label=tr("Reading the contacts…"))
        else:
            self.contacts_model.set_contacts([])
            self.list_note.setText("" if transport.can("read") else
                                   tr("This connection cannot read the messages."))
        if transport.can("sims"):
            self.worker.run(lambda cancel: transport.sims(cancel), self._sims_read, quiet=True,
                            key="sims")
        if transport.kind == "bluetooth" and hasattr(transport, "poll"):
            self._poll_timer.start()
        if transport.can("send") or self._sends:
            self._load_outbox(transport)
            QTimer.singleShot(int(ASK_PENDING_S * 1000), self._ask_open_sends)
        if self._companion_notice:
            text, kind = self._companion_notice
            self.banner.show_state(text, kind=kind)
            self._companion_notice = None
        self._companion_connected(transport)
        log.info("Messages: connected (%s)", transport.kind)

    def _connect_failed(self, exc: BaseException) -> None:
        if isinstance(exc, ConnectNeeds):
            if exc.stage == "not-installed":
                self.stage = "companion-missing"
                actions = [(tr("Install Companion…"), self.install_companion),
                           (tr("Read Without It"), lambda: self.connect(fallback=True))]
                if self.target is not None and read_only_reason(self.target):
                    actions = actions[1:]
                self.banner.show_state(tr(
                    "The companion app is not installed on this phone. It lets axross send, "
                    "learn of new messages at once and read contacts and MMS; without it the "
                    "messages are only read."), actions, kind="warn")
            else:
                self._needs_permissions(exc.state, connected=False)
            self.badge.setText(tr("companion missing") if exc.stage == "not-installed"
                               else tr("needs permissions"))
            self._enable()
            return
        self.stage = "error"
        text = _error_text(exc)
        actions = [(tr("Try Again"), self.connect)]
        if self.target is not None and self.target.kind == "bluetooth":
            actions.append((tr("Open Bluetooth"), self._open_bluetooth))
        elif self.target is not None:
            from core import messages_companion as MC

            state = getattr(exc, "companion_state", None)
            if state is not None and MC.older_than_pin(state) and \
                    not read_only_reason(self.target):
                actions.insert(0, (tr("Update Companion…"), self.install_companion))
                text += "\n" + tr("The companion app on the phone ({old}) is older than the one "
                                  "this axross brings ({new}).").format(
                                      old=state.version, new=MC.COMPANION_VERSION)
            actions.append((tr("Read Without the Companion"), lambda: self.connect(fallback=True)))
        self.banner.show_state(text, actions[:3], kind="warn")
        self.badge.setText(tr("not connected"))
        self._enable()

    def _needs_permissions(self, state, *, connected: bool) -> None:
        self.stage = "companion-permissions" if not connected else "connected"
        names = ", ".join(state.missing)
        actions = []
        if self.target is not None and not read_only_reason(self.target):
            actions.append((tr("Grant Permissions"), self.grant_permissions))
            actions.append((tr("Open the App on the Phone"), self.open_companion_app))
        if not connected:
            actions.append((tr("Read Without It"), lambda: self.connect(fallback=True)))
        self.banner.show_state(tr("The companion app needs permissions on the phone: {names}. "
                                  "Grant them here (over ADB), or in the app on the phone.")
                               .format(names=names), actions, kind="warn")

    def _open_bluetooth(self) -> None:
        main = _main_window(self)
        action = getattr(main, "_bluetooth_action", None)
        if action is not None:
            action.trigger()

    # -- the companion ---------------------------------------------------------

    def _session(self):
        if self.target is None or self.target.kind != "adb":
            return None
        return self.target.handle

    def install_companion(self) -> None:
        session = self._session()
        if session is None or not self._change_allowed(tr("Install Companion")):
            return
        from core import messages_companion as MC

        local = MC.local_apk()
        if local:
            question = tr(
                "Install the companion app on {phone}?\n\nThe APK is your own: {where} (the "
                "setting messages_companion_apk, for development) – it is not checked against "
                "the release axross is pinned to. Android asks no question for an install over "
                "ADB; the app's permissions are granted next.").format(
                    phone=self.target.label, where=local)
        else:
            question = tr(
                "Install the companion app {version} on {phone}?\n\nThe APK is the companion "
                "release this axross is pinned to ({where}); its SHA-256 must be the one built "
                "into axross, and the release's checksums must agree. Android asks no question "
                "for an install over ADB; the app's permissions are granted next.").format(
                    version=MC.COMPANION_VERSION, phone=self.target.label,
                    where=f"https://github.com/{MC.REPOSITORY}/releases/tag/"
                          f"v{MC.COMPANION_VERSION}")
        if QMessageBox.question(self, tr("Install Companion"), question,
                                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return

        def work(cancel):
            path, where = MC.find_apk(cancel)
            MC.install(session, path, cancel, where=where)
            state = MC.probe(session, cancel)
            refused = MC.grant(session, state, cancel)   # (checks the installed app first)
            return MC.probe(session, cancel), refused

        self.worker.run(work, self._installed, self._install_failed, key="install",
                        label=tr("Installing the companion app…"))

    def _installed(self, result) -> None:
        state, refused = result
        bad = [name for name, why in refused.items() if why]
        if bad:
            self._needs_permissions(state, connected=False)
            return
        self.busy.say(tr("The companion app {version} is installed.").format(version=state.version))
        self.connect()

    def _install_failed(self, exc: BaseException) -> None:
        self.banner.show_state(tr("The companion app was not installed: {reason}").format(
            reason=_error_text(exc)), [(tr("Try Again"), self.install_companion)], kind="warn")

    # -- companion updates from GitHub (core.messages_companion_update) --------

    def _companion_state(self):
        """The companion on the phone as the connection found it (None
        without one)."""
        from core import messages_companion as MC

        transport = self.transport
        state = getattr(transport, "companion_state", None)
        if state is not None:
            return state
        hello = getattr(transport, "hello", None)
        if hello is not None and getattr(hello, "app_version", ""):
            return MC.CompanionState(True, version=hello.app_version)
        return None

    def _companion_connected(self, transport) -> None:
        """A phone's companion connected: the cache (and, once a day where
        the update check may run, GitHub) is asked for a newer companion."""
        self.companion_update = None
        if transport.kind != "adb" or transport.read_only_reason or self._session() is None or \
                self._companion_state() is None:
            self._enable()
            return
        self.check_companion_update(manual=False)

    def check_companion_update(self, manual: bool = True) -> None:
        """*manual* (the menu): GitHub is asked now; else the automatic
        check - at most once a day, and only after a yes to the question
        about background connections (core.messages_companion_update.
        auto_check_allowed, core.background_net). The verified cache is
        looked at either way. Off the GUI thread."""
        from core import messages_companion_update as CU

        if manual:
            self._look_for_companion(online=True, manual=True)
            return
        allowed, why = CU.auto_check_allowed()
        if not allowed:
            log.info("Messages: no automatic companion update check: %s", why)
            from core import background_app
            from core import self_update as SU

            gate = background_app.gate()
            if not SU.blocked_reason() and gate.policy("companion_check") == "never":
                gate.request("companion_check", lambda: None, window=self)  # (the refusal logged)
            self._look_for_companion(online=False, manual=False)
            return
        from core import background_app

        started: list[bool] = []

        def go() -> None:
            started.append(True)
            if not sip.isdeleted(self) and not self._closing:
                self._look_for_companion(online=True, manual=False)

        background_app.gate().request("companion_check", go, window=self)
        if not started:  # not answered (yet), or no: what is here already is looked at
            self._look_for_companion(online=False, manual=False)

    def _look_for_companion(self, *, online: bool, manual: bool) -> None:
        import contextlib

        from core import background_app
        from core import messages_companion_update as CU

        state = self._companion_state()
        installed = state.version if state is not None else ""
        logged = contextlib.nullcontext if manual else \
            (lambda: background_app.gate().session("companion_check"))

        def work(cancel):
            message, failed = "", False
            if online:
                try:
                    with logged():
                        message = CU.check(cancel=cancel, installed=installed).message
                except CU.CompanionUpdateError as exc:
                    message, failed = str(exc), True
            return CU.newest_cached(), message, failed

        self.worker.run(work, lambda result: self._companion_update_known(*result, manual=manual),
                        key="companion-check", quiet=not manual,
                        label=tr("Looking for a companion update…"))

    def _companion_update_known(self, release, message: str, failed: bool, *,
                                manual: bool) -> None:
        from core import messages_companion as MC
        from core import messages_companion_update as CU

        if message:
            log.info("Messages: companion update check: %s", message)
            try:
                CU.record_check(message)
            except (OSError, ValueError) as exc:
                log.warning("Messages: the companion check was not stored: %s", exc)
        state = self._companion_state()
        installed = state.version if state is not None else ""
        newer = release is not None and state is not None and \
            CU.is_newer(release.version, installed)
        self.companion_update = release if newer else None
        self._enable()
        if newer:
            if MS.companion_auto_update() and release.version not in self._companion_failed:
                log.info("Messages: companion %s waits for an idle window", release.version)
                self._companion_timer.start(0 if self._companion_idle() else COMPANION_IDLE_MS)
                return
            if manual or not self.banner.text.text():
                self.banner.show_state(
                    tr("Update available: companion {old} → {new}.").format(
                        old=installed, new=release.version),
                    [(tr("Update Companion…"), self.update_companion)], kind="info")
            return
        if manual:
            if failed:
                self.banner.show_state(tr("The companion update check failed: {reason}").format(
                    reason=message), [(tr("Try Again"), self.check_companion_update)],
                    kind="warn")
            elif state is not None and MC.older_than_pin(state) and self.target is not None \
                    and not read_only_reason(self.target):
                # (never "up to date" for a phone older than the companion this axross brings)
                self.banner.show_state(tr("The companion app on the phone ({old}) is older than the "
                                          "one this axross brings ({new}).").format(
                                              old=installed, new=MC.COMPANION_VERSION),
                                       [(tr("Update Companion…"), self.install_companion)],
                                       kind="info")
            elif state is not None and not MC.older_than_pin(state):
                self.banner.show_state(tr("The companion app {version} is up to date. {detail}")
                                       .format(version=installed, detail=message).strip(),
                                       kind="info")
            else:
                self.banner.show_state(message, kind="info")

    def _companion_auto_toggled(self, on: bool) -> None:
        try:
            MS.set_companion_auto_update(bool(on))
        except (OSError, ValueError) as exc:
            log.warning("Messages: the setting was not stored: %s", exc)
        if on and self.companion_update is not None:
            self._companion_timer.start()

    def _companion_idle(self) -> bool:
        """Nothing runs that an update would interrupt: connected, no request
        of the window under way, no send that has not ended, nothing typed,
        no dialog open."""
        if self._closing or self.stage != "connected" or self.transport is None:
            return False
        if self.worker.busy or self._inflight or self._queued or self._asking:
            return False
        if any(job.open and not job.forgotten for job in self._sends.values()):
            return False
        if self.compose.text.toPlainText().strip():
            return False
        return QApplication.activeModalWidget() is None

    def _auto_update_tick(self) -> None:
        """Auto mode: the waiting update starts once the window is idle."""
        release = self.companion_update
        if release is None or self._closing or not MS.companion_auto_update() or \
                release.version in self._companion_failed:
            return
        if self.target is None or read_only_reason(self.target):
            return
        if not self._companion_idle():
            self._companion_timer.start(COMPANION_IDLE_MS)
            return
        self._start_companion_update(auto=True)

    def update_companion(self) -> None:
        """Install the verified newer companion (after a question)."""
        release, state, session = self.companion_update, self._companion_state(), self._session()
        if release is None or state is None or session is None or \
                not self._change_allowed(tr("Update Companion")):
            return
        question = tr(
            "Update the companion app on {phone} from {old} to {new}?\n\nThe release's "
            "SHA256SUMS is signed with the companion release key, the APK is the one it lists and "
            "is signed with the companion's certificate. The messages stay on the phone; the "
            "window connects again after the update.").format(
                phone=self.target.label, old=state.version, new=release.version)
        if QMessageBox.question(self, tr("Update Companion"), question,
                                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        self._start_companion_update(auto=False)

    def _start_companion_update(self, *, auto: bool) -> None:
        """Check first, with the connection still open (the phone's app, its
        certificate, the versions); only then is it closed and the APK
        installed."""
        from core import messages_companion_update as CU

        release, state, session = self.companion_update, self._companion_state(), self._session()
        if release is None or state is None or session is None or \
                self.stage == "updating-companion":
            return
        self.worker.run(lambda cancel: CU.prepare_update(session, state, release, cancel),
                        lambda _v: self._companion_prepared(release, state, auto),
                        lambda exc: self._companion_update_failed(exc, release, auto, False),
                        key="companion-update", label=tr("Checking the companion update…"))

    def _companion_prepared(self, release, state, auto: bool) -> None:
        from core import messages_companion_update as CU

        if self._closing or self.companion_update is not release:
            return
        if auto and not self._companion_idle():
            self._companion_timer.start(COMPANION_IDLE_MS)   # (something began meanwhile)
            return
        if self.target is None or read_only_reason(self.target):
            # (the paranoid mode or a production profile came on while it was checked)
            if not auto:
                self._change_allowed(tr("Update Companion"))
            return
        session = self._session()
        old, self.transport = self.transport, None
        if old is not None:
            old.set_event_sink(None)
        self.stage = "updating-companion"
        self._poll_timer.stop()
        self.banner.show_state(tr("Updating the companion app to {version}…").format(
            version=release.version))
        self._enable()

        def work(cancel):
            if old is not None:
                old.close()
            return CU.install_update(session, state, release, cancel)

        self.worker.run(work, lambda result: self._companion_updated(result, state, release, auto),
                        lambda exc: self._companion_update_failed(exc, release, auto, True),
                        key="companion-update",
                        label=tr("Installing the companion app {version}…").format(
                            version=release.version))

    def _companion_updated(self, result, before, release, auto: bool) -> None:
        state, refused = result
        self.companion_update = None
        text = (tr("The companion app was updated automatically: {old} → {new}.") if auto else
                tr("The companion app was updated: {old} → {new}.")).format(
                    old=before.version, new=release.version)
        self.busy.say(text)
        if [name for name, why in refused.items() if why]:
            self._needs_permissions(state, connected=False)
            return
        self._companion_notice = (text, "info")
        self.connect()

    def _companion_update_failed(self, exc: BaseException, release, auto: bool,
                                 closed: bool) -> None:
        from core import messages_companion_update as CU

        if auto:
            self._companion_failed.add(release.version)
        if isinstance(exc, CU.ReinstallNeeded):
            text = str(exc)
        else:
            text = tr("The companion app was not updated: {reason}").format(
                reason=_error_text(exc))
        log.warning("Messages: the companion update to %s failed (%s)", release.version,
                    type(exc).__name__)
        if closed and not self._closing:
            self._companion_notice = (text, "warn")
            self.connect()
            return
        self.banner.show_state(text, kind="warn")

    def grant_permissions(self) -> None:
        session = self._session()
        if session is None or not self._change_allowed(tr("Grant Permissions")):
            return
        from core import messages_companion as MC

        def work(cancel):
            state = MC.probe(session, cancel)
            refused = MC.grant(session, state, cancel)
            return MC.probe(session, cancel), refused

        def done(result) -> None:
            state, refused = result
            if state.missing:
                self.banner.show_state(tr("The phone refused to grant {names} over ADB; grant them "
                                          "in the app on the phone.").format(
                    names=", ".join(state.missing)),
                    [(tr("Open the App on the Phone"), self.open_companion_app)], kind="warn")
                return
            self.connect()

        self.worker.run(work, done, self._install_failed, key="grant",
                        label=tr("Granting permissions…"))

    def open_default_apps(self) -> None:
        session = self._session()
        if session is None:
            return
        from core import messages_companion as MC

        self.worker.run(lambda cancel: MC.open_default_apps(session, cancel),
                        lambda _v: self.busy.say(tr("The default apps settings are open on the "
                                                    "phone: choose the SMS app there, then Check "
                                                    "Again.")),
                        lambda exc: self.busy.say(_error_text(exc)), key="default-apps")

    def open_companion_app(self) -> None:
        session = self._session()
        if session is None:
            return
        from core import messages_companion as MC

        package = getattr(getattr(self.transport, "companion_state", None), "package", MC.PACKAGE)
        self.worker.run(lambda cancel: MC.open_app(session, package, cancel),
                        lambda _v: self.busy.say(tr("The companion app is open on the phone.")),
                        lambda exc: self.busy.say(_error_text(exc)), key="open-app")

    # -- conversations -------------------------------------------------------------

    def reload_threads(self, *, quiet: bool = False) -> None:
        transport = self.transport
        if transport is None or not transport.can("read"):
            return
        self.list_note.setText("" if quiet else tr("Reading the conversations…"))

        def progress(count: int) -> None:
            pass

        def work(cancel):
            threads = transport.threads(cancel, progress)
            return threads, V.address_index(threads)   # (made here, not on the GUI thread)

        self.worker.run(work, self._threads_read, self._threads_failed, key="threads",
                        quiet=quiet, label=tr("Reading the conversations…"))

    def _threads_read(self, threads) -> None:
        keys = None
        if isinstance(threads, tuple):
            threads, keys = threads
        current = self.thread.id if self.thread is not None else None
        self.threads_model.set_threads(threads, keys)
        unread = sum(t.unread for t in threads)
        self.list_note.setText(tr_n(len(threads), "{count} conversation", "{count} conversations",
                                    count=format_count(len(threads)))
                               + (" · " + tr_n(unread, "{count} unread", "{count} unread",
                                               count=format_count(unread)) if unread else "")
                               + self._cut_note("listing_note", "list_note"))
        if current is not None:
            row = self.threads_model.row_of(current)
            if row >= 0:
                self.thread_list.selectionModel().blockSignals(True)
                self.thread_list.setCurrentIndex(self.threads_model.index(row))
                self.thread_list.selectionModel().blockSignals(False)
                fresh = self.threads_model.thread_at(row)
                if fresh is not None:
                    self.thread = fresh

    @contextlib.contextmanager
    def _current_kept(self):
        """The conversation list reset in the block: the open conversation
        is its current row again after it, without a reload (the contacts
        that arrive after a selection, a filter typed)."""
        yield
        if self.thread is None:
            return
        row = self.threads_model.row_of(self.thread.id)
        if row >= 0:
            self.thread_list.selectionModel().blockSignals(True)
            self.thread_list.setCurrentIndex(self.threads_model.index(row))
            self.thread_list.selectionModel().blockSignals(False)

    def _threads_failed(self, exc: BaseException) -> None:
        self.list_note.setText(_error_text(exc))

    def _contacts_read(self, contacts) -> None:
        """The contacts, as _read_book made them on the worker (the book and
        the sorted list: 100,000 contacts never freeze the window - N-M5)."""
        if isinstance(contacts, tuple):
            ordered, book = contacts
        else:
            ordered, book = _read_book(lambda _cancel: contacts, never_cancel)
        self.book = book
        with self._current_kept():   # (a reset: the open conversation stays the current row)
            self.threads_model.set_book(self.book)
        self.chat_model.book = self.book
        self.compose.recipients.set_book(self.book)
        self.contacts_model.set_contacts(ordered, ordered=True)
        note = self._cut_note("contacts_note")
        if note:
            self.busy.say(note.strip())
        # (photos that came with the contacts - PBAP's - are decoded when a
        # row shows them, on a worker: _want_photo; never here, all at once)

    def _cut_note(self, *names: str) -> str:
        """What the transport could not read whole (a listing past Bluetooth's
        limits, a phone that pages for ever) - said beside the counts."""
        for name in names:
            note = getattr(self.transport, name, "") if self.transport is not None else ""
            if note:
                return "\n" + note
        return ""

    def _contacts_failed(self, exc: BaseException) -> None:
        self.busy.say(tr("The contacts could not be read: {reason}").format(reason=_error_text(exc)))

    def _sims_read(self, sims: list[M.Sim]) -> None:
        self.sims = sims
        self.compose.set_sims(sims if self.can("sims") else [])

    def _want_photo(self, contact: M.Contact) -> None:
        """A contact's photo, fetched (when it did not come with the contact)
        and decoded on a worker; the GUI thread only makes it a pixmap."""
        transport = self.transport
        if transport is None or contact.id in self._photo_asked or \
                not (contact.photo or transport.can("photos")):
            return
        self._photo_asked.add(contact.id)

        def done(image) -> None:
            self.threads_model.set_photo_image(contact.id, image)
            self.contacts_model.photos[contact.id] = self.threads_model.photos.get(contact.id)
            self.contacts_model.repaint()

        self._fetch_image(lambda cancel: contact.photo or transport.contact_photo(contact, cancel),
                          PHOTO_SIDE, done)

    def _fetch_image(self, fetch, side: int, done) -> None:
        """*fetch(cancel)*'s bytes read on a worker, then decoded in the image
        lane (one at a time); *done(image or None)* on the GUI thread."""
        def fetched(data) -> None:
            if not data:
                done(None)
                return
            self.worker.run(lambda cancel: V.decode_image(data, side, cancel), done,
                            lambda _e: done(None), quiet=True, lane=IMAGE_LANE)

        self.worker.run(fetch, fetched, lambda _e: done(None), quiet=True)

    def _filter(self, text: str) -> None:
        with self._current_kept():
            self.threads_model.set_filter(text)
        self.contacts_model.set_filter(text)
        if self.thread_stack.currentIndex() != 0:
            self.thread_stack.setCurrentIndex(0)

    def search_messages(self) -> None:
        query = self.search.text().strip()
        transport = self.transport
        if not query or transport is None:
            return
        if not transport.can("search"):
            self.list_note.setText(tr("This connection cannot search the messages on the phone; "
                                      "the list is filtered by name, number and last message."))
            return

        def done(found: list[M.Message]) -> None:
            self.found_model.set_found(found, self.threads_model)
            self.thread_stack.setCurrentIndex(1)
            self.tabs.setCurrentIndex(0)
            self.list_note.setText(tr_n(len(found), "{count} message found", "{count} messages found",
                                        count=format_count(len(found))))
            self.found_list.setFocus()

        self.worker.run(lambda cancel: transport.search(query, 200, cancel), done,
                        lambda exc: self.list_note.setText(_error_text(exc)), key="search",
                        label=tr("Searching the phone…"))

    def _found_activated(self, index: QModelIndex) -> None:
        message = self.found_model.message_at(index.row())
        if message is None:
            return
        row = self.threads_model.row_of(message.thread_id)
        self.thread_stack.setCurrentIndex(0)
        if row < 0:
            self.search.clear()
            row = self.threads_model.row_of(message.thread_id)
        if row >= 0:
            self.thread_list.setCurrentIndex(self.threads_model.index(row))

    def _contact_activated(self, index: QModelIndex) -> None:
        contact = self.contacts_model.contact_at(index.row())
        if contact is None or not contact.numbers:
            return
        thread = self.threads_model.find_by_addresses([contact.first_number])
        if thread is not None:
            self.tabs.setCurrentIndex(0)
            row = self.threads_model.row_of(thread.id)
            if row < 0:
                self.search.clear()
                row = self.threads_model.row_of(thread.id)
            self.thread_list.setCurrentIndex(self.threads_model.index(row))
            self.compose.text.setFocus()
            return
        self.start_new_message(f"{contact.name} <{contact.first_number}>")

    # -- one conversation -----------------------------------------------------------

    def _thread_current(self, current: QModelIndex, _previous=None) -> None:
        thread = self.threads_model.thread_at(current.row())
        if thread is not None:
            self.open_thread(thread)

    def open_thread(self, thread: M.Thread) -> None:
        transport = self.transport
        self.new_message = False
        self.thread = thread
        self.compose.set_new(False)
        self.chat_model.reset(thread)
        self._bubbles_due.clear()
        self._bubble_queue.clear()
        self._thumb_asked.clear()   # (the model's thumbnails went with the reset)
        self.chat_title.setText(self.threads_model.name(thread))
        count = tr_n(thread.count, "{count} message", "{count} messages", count=format_count(thread.count)) \
            if thread.count >= 0 else ""
        numbers = "" if self.threads_model.privacy.on else ", ".join(thread.addresses)
        self.chat_detail.setText("  ".join(v for v in (numbers, count) if v))
        self._show_chat(True)
        self._enable()
        if transport is None or not transport.can("read"):
            return
        self.worker.run(lambda cancel: transport.messages(thread, None, PAGE, cancel),
                        lambda page, t=thread: self._first_page(t, page), self._chat_failed,
                        key="chat", label=tr("Reading the conversation…"))
        if thread.unread and transport.can("mark_read"):
            self.worker.run(lambda cancel: _mark_thread(transport, thread, True, cancel),
                            lambda _v, t=thread: self._marked(t), lambda _e: None, quiet=True)

    def _marked(self, thread: M.Thread) -> None:
        from dataclasses import replace

        self.threads_model.update_thread(replace(thread, unread=0))

    def _first_page(self, thread: M.Thread, page: M.Page) -> None:
        if self.thread is None or thread.id != self.thread.id:
            return
        self.chat_model.set_first_page(page)
        # the sends of this conversation that did not end stand on (N-L14)
        self._show_bubbles_of(list(self._sends.values()), thread)
        self._to_bottom()
        self._complete(page.items)
        if self.chat_model.can_fetch_older():
            QTimer.singleShot(50, self._fill_view)

    def _to_bottom(self) -> None:
        """Scrolled to the newest message - once the (batched) layout has
        placed every row, and again after the thumbnails' sizes arrived."""
        self.chat.doItemsLayout()
        self.chat.scrollToBottom()
        QTimer.singleShot(60, self.chat.scrollToBottom)

    def _fill_view(self) -> None:
        """Ask for older pages until the view is filled (a short first page)."""
        if self.chat.verticalScrollBar().maximum() == 0:
            self.chat_model.fetch_older_page()

    def _fetch_older(self, cursor) -> None:
        transport, thread = self.transport, self.thread
        if transport is None or thread is None:
            self.chat_model.loading = False
            return
        self.worker.run(lambda cancel: transport.messages(thread, cursor, PAGE, cancel),
                        lambda page, t=thread: self._older_page(t, page),
                        lambda exc: self._older_failed(exc), key="older",
                        label=tr("Reading older messages…"))

    def _older_page(self, thread: M.Thread, page: M.Page) -> None:
        if self.thread is None or thread.id != self.thread.id:
            return
        added = self.chat.keep_position(lambda: self.chat_model.add_older(page))
        if added:
            self._complete(page.items)

    def _older_failed(self, exc: BaseException) -> None:
        self.chat_model.loading = False
        self.busy.say(_error_text(exc))

    def _chat_failed(self, exc: BaseException) -> None:
        self.chat_model.loading = False
        self.busy.say(tr("The conversation could not be read: {reason}").format(
            reason=_error_text(exc)))

    def _complete(self, messages) -> None:
        """The whole text of messages the listing gave only the start of
        (Bluetooth MAP), one after the other on a worker."""
        transport = self.transport
        wanted = [m for m in messages if not m.complete]
        if transport is None or not wanted:
            return
        report = GuiCall(self._completed)

        def work(cancel):
            for message in wanted:
                if cancel():
                    return
                try:
                    report(message.id, transport.message(message, cancel))
                except MT.MessagesError as exc:
                    log.info("Messages: a message could not be read whole (%s)",
                             type(exc).__name__)

        self.worker.run(work, quiet=True, key=f"complete:{wanted[0].id}")

    def _completed(self, old_id: str, message: M.Message) -> None:
        self.chat_model.replace(message, old_id)

    def _want_thumb(self, message: M.Message, attachment: M.Attachment) -> None:
        transport = self.transport
        key = V.thumb_key(message, attachment)
        if transport is None or key in self._thumb_asked:
            return
        self._thumb_asked.add(key)
        if not attachment.data and not transport.can("mms"):
            return
        self._fetch_image(lambda cancel: attachment.data or transport.attachment_data(
                              message, attachment, cancel, V.MAX_IMAGE_BYTES),
                          V.THUMB * 2, lambda image: self.chat_model.set_thumb_image(key, image))

    # -- writing ---------------------------------------------------------------------

    def start_new_message(self, recipients: str = "") -> None:
        if not (self.can("send") or self.can("compose")):
            return
        self.new_message = True
        self.thread = None
        self.thread_list.clearSelection()
        self.chat_model.reset(None)
        self.chat_title.setText(tr("New Message"))
        self.chat_detail.setText("")
        self._show_chat(False)
        self.compose.set_new(True)
        self.compose.recipients.setText(recipients + (", " if recipients else ""))
        self._enable()
        (self.compose.text if recipients else self.compose.recipients).setFocus()

    def _resolve(self, entries: list[str]) -> tuple[list[str], list[str]]:
        """(numbers, what is no number) of the recipient field's entries: a
        contact's name counts as its first number."""
        numbers, bad = [], []
        for entry in entries:
            if M.is_number(entry):
                numbers.append(M.plain_number(entry))
                continue
            hits = [c for c in self.book.contacts if c.name.casefold() == entry.casefold() and c.numbers]
            if len(hits) == 1:
                numbers.append(M.plain_number(hits[0].first_number))
            else:
                bad.append(entry)
        return numbers, bad

    def send(self) -> None:
        transport = self.transport
        if transport is None or not self._change_allowed(tr("New Message")):
            return
        text = self.compose.message()
        if not text.strip():
            return
        if self.new_message:
            numbers, bad = self._resolve(self.compose.recipients.recipients())
            if bad:
                QMessageBox.warning(self, tr("New Message"), tr(
                    "These are no phone numbers and no contact's name: {names}").format(
                        names=", ".join(bad)))
                return
        else:
            numbers = [M.plain_number(a) for a in (self.thread.addresses if self.thread else ())]
        numbers = list(dict.fromkeys(numbers))
        if not numbers:
            QMessageBox.information(self, tr("New Message"), tr("Name at least one recipient."))
            self.compose.recipients.setFocus()
            return
        if not transport.can("send"):
            self._compose_on_phone(numbers, text)
            return
        sim = self.compose.chosen_sim()
        self._send_now(tuple(numbers), text, sim)

    def _change_allowed(self, title: str) -> bool:
        """Whether a change may be made now - read again at every change, not
        only at connect: the paranoid security mode switched on, or the
        profile marked production, while the window was open, turns the
        transport read-only here and the change is refused (M2)."""
        if self.target is None:
            return False
        reason = read_only_reason(self.target)
        if not reason:
            return True
        transport = self.transport
        if transport is not None and transport.read_only_reason != reason:
            transport.set_read_only(reason)
            self._badge()
            self._enable()
        QMessageBox.information(self, title, reason)
        return False

    def _who(self, number: str) -> str:
        """*number*'s contact name - or its stand-in in the presentation mode."""
        privacy = self.threads_model.privacy
        if privacy.on:
            return privacy.person(M.number_key(number)) if number else tr("(no number)")
        return self.book.name_of(number) if number else tr("(no number)")

    def _confirm_recipients(self, numbers) -> bool:
        """The question every send to more than one recipient asks - a new
        message, a reply in a group, Send Again alike (H3)."""
        if len(numbers) <= 1:
            return True
        private = self.threads_model.privacy.on
        names = "\n".join(f"• {self._who(n)}" + (f" ({n})" if self.book.lookup(n) and not private
                                                 else "") for n in numbers[:20])
        more = "\n…" if len(numbers) > 20 else ""
        return QMessageBox.question(self, tr("Send to Several"), tr(
            "Send this message to {n} recipients? Each gets it as an SMS of its own.\n\n"
            "{names}{more}").format(n=len(numbers), names=names, more=more),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes

    def _send_now(self, numbers: tuple[str, ...], text: str, sim, *,
                  job: "MO.Sent | None" = None, replaces: str = "") -> None:
        """Send *text* to *numbers* - after the checks every send passes (the
        read-only state now, the transport's limits, the several-recipients
        question): a new message, a reply and Send Again take this one way.

        One send is one identity for its whole life (core.messages_outbox):
        its client_ref is made here, when the user commits to it, and the
        send's file is written here, on the GUI side, before the send is
        queued - a send waiting behind a slow one is on disk too (N3-M2).
        *job* is a send tried again under its own ref (the phone refuses one
        ref twice); *replaces* the id of a bubble the new send takes the
        place of. The compose box is cleared only once the bubbles stand and
        the send is on disk (N-H4, N3-L3)."""
        transport = self.transport
        if transport is None or not self._change_allowed(tr("Send")):
            return
        try:
            M.check_send(list(numbers), text)
        except M.SendRefused as exc:
            QMessageBox.information(self, tr("Not Sent"), str(exc))
            return
        if not self._confirm_recipients(numbers):
            return
        outbox = self._outbox_for(transport)
        thread = self.thread if not self.new_message else None
        again = job is not None
        if job is None:
            job = MO.Sent(uuid.uuid4().hex, tuple(numbers), text, sim, M.now_ms(),
                          thread_id=thread.id if thread is not None else "",
                          via=transport.kind, states=["pending"] * len(numbers))
        else:
            job.states = ["pending"] * len(job.numbers)
            job.reasons = [""] * len(job.numbers)
            job.not_found = 0
            job.forgotten = False
            job.keep = False
        # what the phone will be asked by - known before the send goes, so a
        # crash before its answer is still asked about rightly (N3-L2)
        job.store = getattr(transport, "store", "") or job.store
        job.floor = getattr(transport, "send_floor", 0) or job.floor
        job.phone = self.target.key if self.target is not None else job.phone
        job.device = getattr(self.target, "device", "") or job.device
        ref = job.ref
        # how it is noted: the send's file is written on the outbox's writer
        # thread - never the GUI's (N4-M2); the send's work waits for it
        # before anything goes (a send not on disk does not go, N3-M2)
        mode = "again" if again else "replaces" if replaces else "compose"
        noted = None
        if outbox is not None:
            outbox.put(job)
            noted = outbox.note(ref)   # (written, and leased: this process sends it - N5-L5)
        self._sends[ref] = job
        self._asked.pop(ref, None)
        if replaces:
            self.chat_model.remove(replaces)
        self._show_bubbles(job)
        if self.new_message:
            self._show_chat(True)
        self._to_bottom()
        if mode == "compose":
            if noted is None:
                self.compose.clear_text()
            else:
                # (cleared once the file stands - N3-L3; nothing typed meanwhile)
                self.compose.set_noting(True)
        if noted is not None:
            noted.add_done_callback(lambda f, j=job, m=mode: self._noted_call(j, f, m))
        with self._send_gate:
            self._queued.add(ref)
            self._inflight.add(ref)
        self._send_notice()
        new_message = self.new_message
        numbers, text, sim = job.numbers, job.text, job.sim

        def work(cancel):
            try:
                if noted is not None:
                    while True:   # (bounded: the writer waits LOCK_WAIT_S at most)
                        try:
                            noted.result(0.1)
                            break
                        except FuturesTimeout:
                            if cancel():
                                raise MT.Cancelled(tr("Stopped before it was sent: nothing "
                                                      "was sent.")) from None
                        except Exception as exc:  # noqa: BLE001 - not on disk: it does not go
                            raise NotNoted(str(exc)) from None
                with self._send_gate:
                    if ref in self._closed_refs:
                        # (the window closed before it began: kept as "not sent")
                        raise MT.Cancelled(tr("Stopped before it was sent: nothing was sent."))
                    self._queued.discard(ref)
                    self._begun.add(ref)
                return transport.send(numbers, text, sim, cancel, client_ref=ref)
            finally:
                if outbox is not None:
                    outbox.release(ref)   # (its end is this process's answer now)

        def done(result: M.SendResult) -> None:
            self._inflight.discard(ref)
            job.store = result.store or job.store
            job.floor = result.floor or job.floor
            states = list(result.states) or ["pending"] * len(job.numbers)
            for n, state in enumerate(states[:len(job.numbers)]):
                if job.states[n] in ("pending", "unknown"):
                    # (a status event may have come before this answer: kept)
                    self._set_send_state(job, state or "pending", n,
                                         tr("the phone did not take it") if state == "failed"
                                         else "")
            self._save(job)
            if result.duplicate:
                # the phone had this ref: it was not sent twice - its state is asked
                self._ask_send(job)
            if any(s == "unknown" for s in job.states):
                QTimer.singleShot(int(ASK_PENDING_S * 1000), lambda: self._ask_send(job))
            self.busy.say(result.note if result.note and transport.kind == "bluetooth" else
                          tr_n(len(numbers), "Handed to the phone for {n} recipient.",
                               "Handed to the phone for {n} recipients."))
            if new_message and self.new_message:
                self._after_new(numbers)

        def uncertain(states, store: str = "", floor: int = 0, text: str = "") -> None:
            job.store = store or job.store
            job.floor = floor or job.floor
            states = list(states) or ["unknown"] * len(job.numbers)
            for n, state in enumerate(states[:len(job.numbers)]):
                if job.states[n] not in ("pending", "unknown"):
                    continue
                if state == "unsent":
                    self._not_sent(job, n, tr("stopped before it went"))
                else:
                    self._set_send_state(job, state, n)
            self._save(job)
            if text:
                self.busy.say(text)
            if any(s == "unknown" for s in job.states):
                # asked at once when the link is up, else after the reconnect (N-L12)
                QTimer.singleShot(int(ASK_PENDING_S * 1000), lambda: self._ask_send(job))
            if new_message and self.new_message and any(s != "unsent" for s in job.states):
                self._after_new(numbers)
            self._send_notice()

        def failed(exc: BaseException) -> None:
            self._inflight.discard(ref)
            if isinstance(exc, NotNoted):
                return   # (said by _noted: nothing went)
            if isinstance(exc, MT.SendUncertain):
                uncertain(exc.states, exc.store, exc.floor, _error_text(exc))
                return
            if isinstance(exc, (MT.Cancelled, InterruptedError)) and ref not in self._begun:
                # stopped before it began: nothing was sent
                self._stopped_before(job)
                return
            if isinstance(exc, (MT.NotSent, MT.Cancelled, InterruptedError, MT.ReadOnly,
                                MT.Unsupported)):
                # proven not sent: the phone refused it, or it never left
                for n in range(len(job.numbers)):
                    if job.states[n] in ("pending", "unknown"):
                        self._not_sent(job, n, _error_text(exc))
                self._save(job)
                self._send_notice()
                QMessageBox.warning(self, tr("Not Sent"), tr("The message was not sent: {reason}")
                                    .format(reason=_error_text(exc)))
                return
            # anything else - of any class - after the send was handed on:
            # it may have gone (N3-M1)
            log.info("Messages: a send ended unclear (%s)", type(exc).__name__)
            uncertain((), text=tr("The message may have been sent: its answer was lost. axross "
                                  "asks the phone once it answers again."))

        self.worker.run(work, done, failed, label=tr("Sending…"), lane=SEND_LANE,
                        always_report=True)

    def _stopped_before(self, job: "MO.Sent") -> None:
        """*job* was stopped before it began: nothing was sent. The text
        comes back when the box is empty - its bubbles go - else the bubbles
        keep it, "not sent"."""
        ref, outbox = job.ref, self.outbox
        noting = getattr(self.compose, "_noting", False) and self.compose.message() == job.text
        if noting:
            # stopped while it was being noted: its text is still in the box -
            # it goes, nothing is kept (N5-L1)
            for n in range(len(job.numbers)):
                self.chat_model.remove(_bubble_id(ref, n))
            self._sends.pop(ref, None)
            if outbox is not None:
                outbox.forget(ref)
            self.compose.set_noting(False)
            if self.new_message:
                self._show_chat(bool(self.chat_model.items))
        elif not self.compose.text.toPlainText().strip():
            for n in range(len(job.numbers)):
                self.chat_model.remove(_bubble_id(ref, n))
            self._sends.pop(ref, None)
            if outbox is not None:
                outbox.forget(ref)
            self.compose.text.setPlainText(job.text)
            if self.new_message:
                self._show_chat(bool(self.chat_model.items))
        else:
            for n in range(len(job.numbers)):
                self._not_sent(job, n, tr("stopped before it went"))
            self._save(job)
        self.busy.say(tr("Stopped: nothing was sent."))
        self._send_notice()

    def _noted(self, job: "MO.Sent", future, mode: str) -> None:
        """The send's file stands - or could not be written: then it does
        not go (its work sees the same and stops), its text stays in the
        compose box, and the user is told why (N4-M2)."""
        if self._closing or sip.isdeleted(self):
            return
        exc = future.exception()
        if mode == "compose":
            self.compose.set_noting(False)
        if self._sends.get(job.ref) is not job:
            return   # (stopped while it was noted: forgotten, its text in the box - N5-L1)
        if exc is None:
            if mode == "compose" and self.compose.message() == job.text:
                self.compose.clear_text()
            return
        reason = (tr("another axross is using this phone's outbox – close it, or wait until it "
                     "lets go") if isinstance(exc, MO.OutboxBusy) else type(exc).__name__)
        log.warning("Messages: a send could not be noted (%s)", type(exc).__name__)
        if mode == "compose":
            # (nothing went and nothing is kept: the text is still in the box)
            for n in range(len(job.numbers)):
                self.chat_model.remove(_bubble_id(job.ref, n))
            self._sends.pop(job.ref, None)
            if self.outbox is not None:
                # (forgotten, not only taken back from memory: a flush already
                # on its way would write it once the lock is free - N5-L1)
                self.outbox.forget(job.ref)
            if self.new_message:
                self._show_chat(bool(self.chat_model.items))
        else:
            # (tried again, or sent as a new one: its bubble stays, not sent)
            for n in range(len(job.numbers)):
                if job.states[n] == "pending":
                    self._not_sent(job, n, tr("not noted"))
            self._save(job)
        self._send_notice()
        QMessageBox.warning(self, tr("Not Sent"), tr(
            "Not sent: axross could not note the message first ({kind}).").format(kind=reason))

    def _not_sent(self, job: "MO.Sent", index: int, reason: str) -> None:
        """Recipient *index* of *job* did not go: "not sent", and kept - on
        disk and in its conversation - until the user deals with it (Send
        Again, Forget), wherever it is shown or not (N4-M3)."""
        self._set_send_state(job, "unsent", index, reason)
        job.dealt[index] = False
        job.keep = True
        self._mark_threads_soon()

    def _keep_queued(self) -> None:
        """The window closes: sends still queued - not begun - can no longer
        go, so they stay in the outbox as "not sent" (written now), and the
        next window of the phone shows them with Send Again (N3-M2)."""
        with self._send_gate:
            # only what this window queued and never began - a send loaded
            # from the outbox (an earlier window, run or process) keeps its
            # state, whatever it is (N4-M1)
            queued = [j for j in self._sends.values()
                      if j.ref in self._queued and j.ref not in self._begun
                      and any(s == "pending" for s in j.states)]
            self._closed_refs.update(j.ref for j in queued)
        if not queued or self.outbox is None:
            return
        for job in queued:
            self.outbox.release_soon(job.ref)   # (it will not be sent by this window)
            for n in range(len(job.numbers)):
                if job.states[n] == "pending":
                    job.states[n] = "unsent"
                    job.reasons[n] = CLOSED_REASON
                    job.dealt[n] = False
            # (kept on disk though it ended: the user has not seen it end)
            job.keep = True
            self.outbox.put(job)   # (written by _shut's close: the writer thread)

    def _outbox_for(self, transport) -> "MO.Outbox | None":
        """The outbox of *transport*'s phone - made at once (nothing read
        here; _load_outbox reads it on a worker). The sends still open move
        along when the key changed (a new store) and are written."""
        key = getattr(transport, "outbox_key", "")
        if not key:
            return None
        if self.outbox is None or self.outbox.key != key:
            fresh = MO.Outbox(key)
            moved = False
            for job in self._sends.values():
                if job.open and fresh.get(job.ref) is None:
                    fresh.put(job, touch=False)
                    moved = True
            self.outbox = fresh
            if moved:
                fresh.save_soon()
        return self.outbox

    def _load_outbox(self, transport) -> None:
        """After a connect: the sends of an earlier run of axross (or of the
        connection before, or under an older key of this phone) that did not
        end are read on a worker, then shown again and asked for."""
        outbox = self._outbox_for(transport)
        if outbox is None:
            return
        phone = self.target.key if self.target is not None else ""
        device = getattr(self.target, "device", "") if self.target is not None else ""

        def work(cancel):
            outbox.load()
            outbox.adopt(phone, device)
            return outbox

        self.worker.run(work, self._outbox_loaded, lambda exc: self.busy.say(_error_text(exc)),
                        quiet=True, key="outbox")

    def _outbox_loaded(self, outbox: "MO.Outbox") -> None:
        if outbox is not self.outbox:
            return
        fresh = [job for job in outbox.entries() if job.ref not in self._sends]
        newest = max((job.created_ms for job in outbox.entries()), default=0)
        for job in fresh:
            if newest - job.created_ms > MO.KEEP_DAYS * 86_400_000:
                job.forgotten = True   # (too old for the phone to tell)
            self._sends[job.ref] = job
        if self.thread is not None:
            self._show_bubbles_of(fresh, self.thread)
        self._send_notice()
        QTimer.singleShot(int(ASK_PENDING_S * 1000), self._ask_open_sends)

    def _save(self, job: "MO.Sent") -> None:
        if self.outbox is not None:
            self.outbox.put(job)
            self.outbox.save_soon()

    def _job_in_thread(self, job: "MO.Sent", thread: M.Thread, keys=None) -> bool:
        """Whether *job* is a send of *thread* (*keys*: the thread's number
        keys, when the caller asks for many sends)."""
        if job.thread_id and job.thread_id == thread.id:
            return True
        if keys is None:
            keys = frozenset(M.number_key(a) for a in thread.addresses)
        return bool(keys) and len(job.numbers) == len(keys) and \
            frozenset(M.number_key(n) for n in job.numbers) == keys

    def _show_bubbles_of(self, jobs, thread: M.Thread) -> None:
        """The bubbles of the sends of *thread* among *jobs*: MAX_SEND_BUBBLES
        bubbles of open ones, MAX_KEPT_BUBBLES of "not sent" ones (a room of
        their own: they never wait behind open ones to be seen - N4-M3) - the
        rest still asked about, counted in the notice, and shown as these are
        dealt with (_refill_bubbles). Put in BUBBLE_BATCH a turn, the newest
        first: however many and however long, a turn lays out a few (N3-L9,
        N5-L2)."""
        keys = frozenset(M.number_key(a) for a in thread.addresses)
        mine = [job for job in jobs
                if (job.open or job.keep) and self._job_in_thread(job, thread, keys)]
        mine.sort(key=lambda j: j.created_ms)
        shown = self._shown_send_refs() | self._bubbles_due
        room = {True: MAX_KEPT_BUBBLES, False: MAX_SEND_BUBBLES}
        for ref in shown:   # (the rooms count bubbles, not sends: a send has up to 10)
            job = self._sends.get(ref)
            if job is not None:
                room[job.not_sent > 0] -= sum(1 for d in job.dealt if not d)
        bubbles = []   # ((date, ref, recipient)): the bubble is made when it goes in
        for job in reversed(mine):
            waiting = job.not_sent > 0
            if room[waiting] <= 0 or job.ref in shown:
                continue
            if not job.thread_id:
                job.thread_id = thread.id
            more = [(job.created_ms, job.ref, n) for n in range(len(job.numbers))
                    if not job.dealt[n]]
            if more:
                bubbles += more
                room[waiting] -= len(more)
        if bubbles:
            if self._bubble_thread != thread.id:
                self._bubble_queue.clear()
                self._bubble_thread = thread.id
            self._bubbles_due.update(ref for _d, ref, _n in bubbles)
            self._bubble_queue.extend(bubbles)
            self._bubble_queue.sort()
            if not self._bubbles_running:
                self._add_bubbles()

    def _add_bubbles(self) -> None:
        """BUBBLE_BATCH of the queued bubbles now - the newest, the ones the
        view shows at its bottom -, the rest after a pause: one queue, one
        batch a turn, however many asked (N5-L2)."""
        self._bubbles_running = False
        queue = self._bubble_queue
        if self._closing or sip.isdeleted(self) or self.thread is None or \
                self.thread.id != self._bubble_thread:
            queue.clear()
            self._bubbles_due.clear()
            return
        batch, queue[:] = queue[-BUBBLE_BATCH:], queue[:-BUBBLE_BATCH]
        bar = self.chat.verticalScrollBar()
        bottom = bar.value() >= bar.maximum() - 80
        # (made now, of the send as it is now: a state that changed while it
        # waited in the queue is shown - N6-L2; a send gone or dealt with is not)
        messages = []
        for _date, ref, n in batch:
            self._bubbles_due.discard(ref)
            job = self._sends.get(ref)
            if job is not None and n < len(job.numbers) and not job.dealt[n]:
                messages.append(self._bubble(job, n))
        self.chat_model.add_many(messages, reset=False)
        if bottom:
            self.chat.scrollToBottom()
        if queue:   # (after a pause: a zero timer may run in the same pass as this one)
            self._bubbles_running = True
            QTimer.singleShot(SLICE_PAUSE_MS, self._add_bubbles)

    def _shown_send_refs(self) -> set[str]:   # (bubbles of a send of several: one ref)
        return {place[0] for place in (_bubble_of(m.id) for m in self.chat_model.items
                                       if m.id.startswith("pending:")) if place}

    def _refill_bubbles(self) -> None:
        """A send bubble went (dealt with): one beyond the cap takes its place."""
        if self.thread is not None:
            self._show_bubbles_of(list(self._sends.values()), self.thread)

    def _show_bubbles(self, job: "MO.Sent") -> None:
        """The bubbles of *job* in the chat - one per recipient, its state."""
        for n, number in enumerate(job.numbers):
            self.chat_model.add_newest(self._bubble(job, n))

    def _bubble(self, job: "MO.Sent", n: int) -> M.Message:
        state = job.states[n]
        status = {"unsent": "failed"}.get(state, state)
        box = {"sent": "sent", "delivered": "sent", "failed": "failed",
               "unsent": "failed"}.get(state, "outbox")
        return M.Message(_bubble_id(job.ref, n), job.thread_id or
                         (self.thread.id if self.thread is not None else ""),
                         (job.numbers[n],), job.text, job.created_ms or M.now_ms(), box, True,
                         status, sim=job.sim)

    def _set_send_state(self, job: "MO.Sent", status: str, index: int | None = None,
                        reason: str = "") -> None:
        """*status* for recipient *index* of *job* (every one when None):
        its bubble shows it, the outbox keeps it."""
        if status not in MO.STATES:
            status = "unknown"
        for n in range(len(job.numbers)):
            if index is not None and n != index:
                continue
            if job.states[n] in ("delivered",) and status == "sent":
                continue   # (never back)
            job.states[n] = status
            job.reasons[n] = reason[:200]
            ident = _bubble_id(job.ref, n)
            if self.chat_model.message_by_id(ident) is not None:
                self.chat_model.replace(self._bubble(job, n))
        if status == "failed" and reason:
            self.busy.say(tr("A message was not sent ({reason}); right-click it to send it "
                             "again.").format(reason=reason))

    def _status_event(self, event: M.Event) -> None:
        """A send's status, by its ident ``<client_ref>:<i>`` - never by a
        send id alone (N-M1)."""
        ref, _, index = (event.ident or "").rpartition(":")
        job = self._sends.get(ref)
        if job is None or not index.isdigit() or int(index) >= len(job.numbers):
            return
        reason = event.detail or (tr("the network refused it") if event.status == "failed" else "")
        self._set_send_state(job, event.status, int(index), reason)
        self._save(job)
        self._send_notice()

    def _can_ask(self, job: "MO.Sent") -> bool:
        transport = self.transport
        return (transport is not None and hasattr(transport, "send_status")
                and transport.kind == job.via)

    def _ask_send(self, job: "MO.Sent") -> None:
        """Ask the phone what became of *job* (sms.status by its client_ref):
        after a lost answer, a duplicate, a reconnect, a restart of axross.
        One question per send at a time, however many reasons ask (N3-L4).
        "Not found" is believed only on the companion's clock-free proof
        (core.messages_adb.CompanionTransport.not_found_proves), and only
        when said twice at least NOT_FOUND_GAP_S apart (N-L5, N3-L4); else
        the send stays "may have been sent". While the phone says "pending"
        it is asked again - more and more slowly, never given up (N3-L5)."""
        if job.ended or self._sends.get(job.ref) is not job or job.ref in self._asking or \
                job.ref in self._inflight:
            return   # (a send of this window on its way: its own answer comes)
        transport = self.transport
        if not self._can_ask(job):
            if transport is not None and transport.kind == job.via == "bluetooth":
                # Bluetooth cannot tell: the user decides (N-L10) - a push an
                # earlier window left "pending" may have gone: "?" (N4-M1)
                job.forgotten = True
                for n in range(len(job.numbers)):
                    if job.states[n] == "pending":
                        self._set_send_state(job, "unknown", n)
                self._save(job)
                self._send_notice()
            return
        self._asking.add(job.ref)

        def again(seconds: float) -> None:
            QTimer.singleShot(int(seconds * 1000), lambda: self._ask_send(job))

        def done(states) -> None:
            self._asking.discard(job.ref)
            if self._sends.get(job.ref) is not job:
                return
            if states == "pending":
                tries = self._asked.get(job.ref, 0) + 1
                self._asked[job.ref] = tries
                again(ASK_PENDING_S if tries < ASK_PENDING_TRIES else
                      min(ASK_OPEN_S, ASK_PENDING_S * 2 ** min(8, tries - ASK_PENDING_TRIES + 1)))
                return
            self._asked.pop(job.ref, None)
            if states == "unknown":
                job.forgotten = True
                for n in range(len(job.numbers)):
                    if job.states[n] not in MO.FINAL:
                        self._set_send_state(job, "unknown", n)
                self._save(job)
                self.busy.say(tr("The phone can no longer tell whether this message went: it may "
                                 "have been sent. Look on the phone before you send it again."))
                self._send_notice()
                return
            if states is None:
                now = time.monotonic()
                first = self._not_found_at.get(job.ref)
                if first is None or job.not_found < 1:
                    self._not_found_at[job.ref] = now
                    job.not_found = 1
                    self._save(job)
                    again(NOT_FOUND_GAP_S)
                    return
                if now - first < NOT_FOUND_GAP_S:
                    again(NOT_FOUND_GAP_S - (now - first) + 0.05)   # (too soon: not counted)
                    return
                job.not_found += 1
                if job.not_found < NOT_FOUND_TRIES:
                    self._save(job)
                    again(NOT_FOUND_GAP_S)
                    return
                for n in range(len(job.numbers)):
                    if job.states[n] not in MO.FINAL:
                        self._not_sent(job, n, tr("the phone never got it"))
                self._save(job)
                self.busy.say(tr("The phone never got the message: it was not sent. Right-click "
                                 "it to send it again."))
                self._send_notice()
                return
            job.not_found = 0
            self._not_found_at.pop(job.ref, None)
            for ident, status, reason in states:
                _ref, _, index = ident.rpartition(":")
                if index.isdigit() and int(index) < len(job.numbers):
                    self._set_send_state(job, status, int(index), reason)
            self._save(job)
            self._send_notice()
            if any(s == "pending" for s in job.states):
                # (its reports went to an earlier connection: asked again later)
                again(ASK_OPEN_S)

        def failed(exc) -> None:
            self._asking.discard(job.ref)
            self.busy.say(_error_text(exc))

        outbox = self.outbox

        def ask(cancel):
            answer = transport.send_status(job.ref, cancel, store=job.store, floor=job.floor)
            if answer is None and outbox is not None and outbox.leased_elsewhere(job.ref):
                # another live axross noted it and will send it: the phone's
                # "never got it" only means "not yet" (N5-L5)
                return "pending"
            return answer

        self.worker.run(ask, done, failed, quiet=True, key=f"status:{job.ref}",
                        always_report=True)

    def _ask_open_sends(self) -> None:
        """After a (re)connect: the sends not ended (their events went to the
        old connection, or to an earlier run of axross) are asked for."""
        jobs = [job for job in self._sends.values() if job.open]
        self._ask_some(jobs)

    def _ask_some(self, jobs) -> None:
        """*jobs* asked for ASK_BATCH a turn (thousands never in one go - N3-L9)."""
        if self._closing:
            return
        for job in jobs[:ASK_BATCH]:
            self._ask_send(job)
        if len(jobs) > ASK_BATCH:
            QTimer.singleShot(0, lambda rest=jobs[ASK_BATCH:]: self._ask_some(rest))

    def _send_notice(self) -> None:
        """The notice, made at the next turn - once however many sends
        changed in this one (N3-L9)."""
        if not self._notice_due:
            self._notice_due = True
            QTimer.singleShot(0, self._send_notice_now)

    def _send_notice_now(self) -> None:
        """A lasting notice beside the bubbles, never only in the status line
        (N-H4): the saved sends that could not be read - until the user
        dismisses it (N4-L4) -, the sends that were not sent and wait for
        the user, wherever they are (N4-M3), and the ones that may have gone
        and the phone has not told yet."""
        self._notice_due = False
        if self._closing or sip.isdeleted(self):
            return
        parts, actions = [], []
        problems = [p for p in (self.outbox.problems if self.outbox is not None else [])
                    if p not in self._problems_seen]
        if problems:
            parts.append(tr_n(
                len(problems),
                "{n} saved send could not be read; it is kept aside in {folder} (ending in "
                ".corrupt) – look on the phone whether it went.",
                "{n} saved sends could not be read; they are kept aside in {folder} (ending in "
                ".corrupt) – look on the phone whether they went.", folder=str(self.outbox.dir)))
            actions += [(tr("Open Folder"), self._open_outbox_folder),
                        (tr("Dismiss"), self._dismiss_problems)]
        waiting = [j for j in self._sends.values() if j.not_sent]
        if waiting:
            count = sum(j.not_sent for j in waiting)
            closed = all(j.reasons[n] == CLOSED_REASON for j in waiting
                         for n in range(len(j.numbers)) if j.states[n] == "unsent"
                         and not j.dealt[n])
            parts.append(tr_n(
                count, "{n} message was not sent: the window was closed before it went. "
                "Right-click it to send it again.",
                "{n} messages were not sent: the window was closed before they went. "
                "Right-click them to send them again.") if closed else tr_n(
                count, "{n} message was not sent. Right-click it to send it again.",
                "{n} messages were not sent. Right-click them to send them again."))
            shown = self._shown_send_refs()
            if any(j.ref not in shown for j in waiting):
                actions.append((tr("Show"), self._show_not_sent))
        unclear = [j for j in self._sends.values() if any(s == "unknown" for s in j.states)]
        if unclear:
            count = sum(j.states.count("unknown") for j in unclear)
            forgotten = any(j.forgotten for j in unclear)
            parts.append(tr_n(count, "{n} message may have been sent, and the phone cannot tell. "
                              "Look on the phone before you send it again.",
                              "{n} messages may have been sent, and the phone cannot tell. Look "
                              "on the phone before you send them again.") if forgotten else
                         tr_n(count, "{n} message may have been sent – axross asks the phone.",
                              "{n} messages may have been sent – axross asks the phone."))
            if not forgotten and any(self._can_ask(j) for j in unclear):
                actions.append((tr("Ask the Phone"), self._ask_open_sends))
        self.send_banner.show_state("\n".join(parts), actions[:len(self.send_banner.buttons)],
                                    kind="warn")
        self._mark_threads_soon()

    def _open_outbox_folder(self) -> None:
        from core.desktop_open import open_url

        if self.outbox is not None:
            open_url(str(self.outbox.dir))  # (the host's opener, a clean environment)

    def _dismiss_problems(self) -> None:
        """The user saw that saved sends could not be read: not said again -
        here, nor by the next window (the files stay, as .corrupt.seen)."""
        if self.outbox is None:
            return
        self._problems_seen.update(self.outbox.problems)
        self.outbox.dismiss_problems()
        self._send_notice()

    def _show_not_sent(self) -> None:
        """Show: the conversation of the first "not sent" send not on screen
        - or, when the phone has none for its recipients, a new message to
        them with its bubbles (N4-M3)."""
        shown = self._shown_send_refs()
        waiting = sorted((j for j in self._sends.values() if j.not_sent and j.ref not in shown),
                         key=lambda j: j.created_ms)
        if not waiting:
            return
        job = waiting[0]
        if self.search.text() and not any(self._job_in_thread(job, t)
                                          for t in self.threads_model.shown) and \
                any(self._job_in_thread(job, t) for t in self.threads_model.threads):
            self.search.clear()   # (the list was filtered: its conversation shown again - N5-L6)
        for row, thread in enumerate(self.threads_model.shown):
            if self._job_in_thread(job, thread):
                self.thread_list.setCurrentIndex(self.threads_model.index(row))
                return
        if self.threads_model.thread_by_id(job.thread_id) is None:
            self.start_new_message(", ".join(job.numbers))
            for n in range(len(job.numbers)):
                if not job.dealt[n]:
                    self.chat_model.add_newest(self._bubble(job, n))
            self._show_chat(True)

    def _mark_threads_soon(self) -> None:
        """The conversation list marks the conversations with a "not sent"
        send waiting for the user (N4-M3) - at the next turn."""
        if not getattr(self, "_marks_due", False):
            self._marks_due = True
            QTimer.singleShot(0, self._mark_threads)

    def _mark_threads(self) -> None:
        self._marks_due = False
        if self._closing or sip.isdeleted(self):
            return
        waiting = [j for j in self._sends.values() if j.not_sent]
        if waiting and self.thread is not None:
            self._refill_bubbles()   # (one that turned "not sent" off the cap is shown)
        ids = {j.thread_id for j in waiting if j.thread_id}
        keys = {frozenset(M.number_key(n) for n in j.numbers) for j in waiting if not j.thread_id}
        if keys:
            for thread in self.threads_model.threads:
                if frozenset(M.number_key(a) for a in thread.addresses) in keys:
                    ids.add(thread.id)
        self.threads_model.set_not_sent(ids)

    def send_again(self, message: M.Message, *, as_new: bool = False) -> None:
        """Send Again of a bubble. A send that may have gone is asked for
        first (Ask the Phone); one whose end the phone confirmed - it never
        got it, it was stopped before it went - goes again under its own
        client_ref (the phone refuses one ref twice); a recipient the
        network refused, or *as_new* (the phone can no longer tell, after a
        question), is a new send of its own. An MMS is not sent again (its
        attachments would be lost)."""
        if message.kind == "mms":
            return
        place = _bubble_of(message.id)
        job = self._sends.get(place[0]) if place else None
        state = job.states[place[1]] if job is not None and place[1] < len(job.numbers) else ""
        if job is not None and state in ("unknown", "pending") and not as_new:
            if self._can_ask(job) and not job.forgotten:
                self._ask_send(job)
                return
            as_new = True   # (the phone cannot tell: only after the question)
        if as_new and QMessageBox.question(
                self, tr("Send as a New Message"), tr(
                    "This message may have been sent already, and the phone cannot tell. Send it "
                    "again as a new message anyway? Look on the phone first: it may arrive "
                    "twice."),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        if job is not None and not as_new and state == "unsent" and \
                all(s == "unsent" for s in job.states) and self._can_resend(job):
            self._send_now(job.numbers, job.text, job.sim, job=job)
            return
        if job is not None:
            # (only this bubble's recipient, as a send of its own)
            self._forget_bubble(job, place[1])
        self._send_now(tuple(message.addresses), message.body, message.sim,
                       replaces=message.id)

    def _can_resend(self, job: "MO.Sent") -> bool:
        transport = self.transport
        return transport is not None and transport.kind == job.via

    def _forget_bubble(self, job: "MO.Sent", index: int) -> None:
        """Recipient *index* of *job* leaves it: its bubble is gone, the send
        ends for it."""
        self.chat_model.remove(_bubble_id(job.ref, index))
        if job.states[index] not in MO.FINAL:
            job.states[index] = "unsent"
        self._unkeep(job, index)
        if job.ended and not job.keep:
            self._sends.pop(job.ref, None)
        self._save(job)
        self._send_notice()
        self._refill_bubbles()

    def _unkeep(self, job: "MO.Sent", index: int) -> None:
        """Recipient *index* of a kept send was dealt with (sent again,
        forgotten): the send stays on disk only while another is not."""
        if job.reasons[index] == CLOSED_REASON:
            job.reasons[index] = ""
        job.dealt[index] = True
        job.keep = job.not_sent > 0
        self._mark_threads_soon()

    def forget_send(self, message: M.Message) -> None:
        """Forget This Message: a send that may have gone is no longer asked
        for (the user looked on the phone)."""
        place = _bubble_of(message.id)
        job = self._sends.get(place[0]) if place else None
        if job is None:
            return
        if job.states[place[1]] not in MO.FINAL:
            job.states[place[1]] = "unsent"
        self._unkeep(job, place[1])
        self.chat_model.remove(message.id)
        if job.ended and not job.keep:
            self._sends.pop(job.ref, None)
        self._save(job)
        self._send_notice()
        self._refill_bubbles()

    def _after_new(self, numbers) -> None:
        """After a new message: its conversation is opened once the phone
        lists it."""
        self.new_message = False
        self.compose.set_new(False)
        wanted = {M.number_key(n) for n in numbers}

        def found(threads: list[M.Thread]) -> None:
            self._threads_read(threads)
            for thread in threads:
                if {M.number_key(a) for a in thread.addresses} == wanted or (
                        len(numbers) == 1 and M.number_key(numbers[0]) in
                        {M.number_key(a) for a in thread.addresses}):
                    row = self.threads_model.row_of(thread.id)
                    if row >= 0:
                        self.thread_list.setCurrentIndex(self.threads_model.index(row))
                    return
            self._show_chat(False)
            self._enable()

        transport = self.transport
        if transport is not None and transport.can("read"):
            QTimer.singleShot(400, lambda: self.worker.run(
                lambda cancel: transport.threads(cancel), found, self._threads_failed,
                key="threads", label=tr("Reading the conversations…")))

    def _compose_on_phone(self, numbers: list[str], text: str) -> None:
        transport = self.transport
        if len(numbers) != 1:
            QMessageBox.information(self, tr("Open on the Phone"), tr(
                "Without the companion app the phone's SMS app is opened for one recipient at "
                "a time."))
            return
        if QMessageBox.question(self, tr("Open on the Phone"), tr(
                "Open the phone's SMS app with this text to {who}? axross does not send it "
                "without the companion app: tap Send on the phone.").format(
                    who=self._who(numbers[0])),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        self.worker.run(lambda cancel: transport.compose(numbers[0], text, cancel),
                        lambda note: (self.busy.say(note), self.compose.clear_text()),
                        lambda exc: QMessageBox.warning(self, tr("Open on the Phone"), _error_text(exc)),
                        label=tr("Opening the SMS app on the phone…"))

    # -- events ------------------------------------------------------------------------

    def _on_event(self, event: M.Event) -> None:
        if self._closing or sip.isdeleted(self):
            return
        if event.kind == "received" and event.message is not None:
            self._received(event.message)
        elif event.kind == "status":
            self._status_event(event)
        elif event.kind == "changed":
            self._changed_timer.start()
        elif event.kind == "state":
            words = {"reconnecting": tr("The connection broke; connecting again…"),
                     "connected": tr("Connected again."),
                     "lost": tr("The connection to the phone is lost.")}
            text = words.get(event.detail)
            if text:
                self.busy.say(text)
            if event.detail == "connected":
                self._enable()
                self.reload_threads(quiet=True)
                self._ask_open_sends()
                if not self._default_app_note() and self.banner.property("kind") == "warn" \
                        and self.stage == "connected" and not (
                            self.transport is not None and self.transport.read_only_reason):
                    self.banner.show_state("")
            elif event.detail == "impostor":
                self.banner.show_state(tr(
                    "Something else answers on the companion's socket on the phone: it could not "
                    "prove it is the companion axross started. Nothing was sent to it. Close "
                    "other apps on the phone, or restart the phone, and connect again."),
                    [(tr("Connect Again"), self.connect)], kind="warn")
            elif event.detail == "lost":
                self.banner.show_state(text, [(tr("Connect Again"), self.connect)], kind="warn")

    def _received(self, message: M.Message) -> None:
        """A new message: queued, and the queue taken in one go at the next
        turn - a burst of hundreds is one sort of the list and one
        notification, not hundreds (M8)."""
        self._incoming.append(message)
        if not self._incoming_timer.isActive():
            self._incoming_timer.start()

    def _take_incoming(self) -> None:
        from dataclasses import replace

        # at most INCOMING_BATCH a turn - a burst of thousands is taken in
        # turns, the GUI answering between (N-H7)
        batch, self._incoming = self._incoming[:INCOMING_BATCH], self._incoming[INCOMING_BATCH:]
        if self._incoming:
            QTimer.singleShot(0, self._take_incoming)
        if not batch:
            return
        model = self.threads_model
        fresh: dict[str, M.Thread] = {}
        by_keys: dict[frozenset, str] = {}
        notify: list[M.Message] = []
        active = self.isActiveWindow()
        for message in batch:
            keys = frozenset(M.number_key(a) for a in message.addresses)
            tid = message.thread_id
            thread = (fresh.get(tid) or model.thread_by_id(tid) if tid else None) or \
                fresh.get(by_keys.get(keys, "\x00")) or model.find_by_keys(keys)
            showing = self.thread is not None and thread is not None and thread.id == self.thread.id
            if showing:
                self.chat_model.add_newest(message)
            if thread is not None:
                unread = thread.unread + (0 if showing and active else 1)
                thread = replace(thread, snippet=M.clean(message.body, 200),
                                 date_ms=max(thread.date_ms, message.date_ms), unread=unread,
                                 count=thread.count + 1 if thread.count >= 0 else -1)
                if showing:
                    self.thread = thread
            else:
                thread = M.Thread(tid or M.thread_id_for(message.addresses), message.addresses,
                                  M.clean(message.body, 200), message.date_ms, 1, 1,
                                  message.kind == "mms")
            fresh[thread.id] = thread
            by_keys.setdefault(keys, thread.id)
            if not (showing and active):
                notify.append(message)
        self.threads_model.update_threads(list(fresh.values()))
        bar = self.chat.verticalScrollBar()
        if self.thread is not None and bar.value() >= bar.maximum() - 80:
            QTimer.singleShot(0, self.chat.scrollToBottom)
        if notify and MS.notify():
            self._notify_pending.extend(notify)
            if not self._notify_timer.isActive():
                wait = max(0.0, self._notified_at + NOTIFY_GAP_S - time.monotonic())
                self._notify_timer.start(int(wait * 1000))

    def _notify(self) -> None:
        """One desktop notification for what came since the last one, at most
        one each NOTIFY_GAP_S: a sender's message, or "N new messages"."""
        messages, self._notify_pending = self._notify_pending, []
        if not messages or not MS.notify():
            return
        self._notified_at = time.monotonic()
        if len(messages) == 1:
            message = messages[0]
            if self.threads_model.privacy.on:
                # (a notification shows over every window, and some desktops
                # keep it: nothing of who or what - N-M4)
                self.notifier.notify(tr("New message"), tr("Open the Messages window to read it."))
                return
            who = self._who(message.address)
            body = M.clean(message.body, 200) if MS.notify_text() else \
                tr("Open the Messages window to read it.")
            self.notifier.notify(tr("New message from {who}").format(who=who), body)
            return
        if self.threads_model.privacy.on:
            self.notifier.notify(tr_n(len(messages), "{count} new message", "{count} new messages",
                                      count=format_count(len(messages))),
                                 tr("Open the Messages window to read them."))
            return
        senders = list(dict.fromkeys(self._who(m.address) for m in messages))
        shown = ", ".join(senders[:3]) + (" …" if len(senders) > 3 else "")
        self.notifier.notify(tr_n(len(messages), "{count} new message", "{count} new messages",
                                  count=format_count(len(messages))),
                             tr("From {names}").format(names=shown))

    def _poll(self) -> None:
        """Bluetooth without event reports (obexd without MNS, a phone that
        sends none): a look for new messages every minute."""
        transport = self.transport
        if transport is None or not hasattr(transport, "poll") or \
                getattr(transport, "event_reports", 0):
            return
        self.worker.run(lambda cancel: transport.poll(cancel), quiet=True, key="poll")

    # -- menus ----------------------------------------------------------------------------

    def _thread_menu(self, pos: QPoint) -> None:
        thread = self.threads_model.thread_at(self.thread_list.indexAt(pos).row())
        if thread is None:
            return
        menu = QMenu(self)
        read = menu.addAction(tr("Mark Read"), lambda: self._mark(thread, True))
        unread = menu.addAction(tr("Mark Unread"), lambda: self._mark(thread, False))
        for action in (read, unread):
            action.setEnabled(self.can("mark_read") or self._default_app_blocks("mark_read"))
        menu.addAction(tr("Export Conversation…"), lambda: self.export(thread))
        delete = menu.addAction(tr("Delete Conversation…"), lambda: self.delete_thread(thread))
        delete.setEnabled(self.can("delete") or self._default_app_blocks("delete"))
        menu.exec(self.thread_list.viewport().mapToGlobal(pos))

    def _default_app_note(self) -> bool:
        """While the companion holds the default SMS role, say so - MMS and
        chat messages are lost meanwhile, and Android lets no app give the
        role back by itself (N-L9). Whether it was shown."""
        hello = getattr(self.transport, "hello", None)
        if hello is None or not hello.default_sms_app:
            return False
        texts, actions = [tr(
            "The companion app is the phone's default SMS app now: MMS that arrive are not "
            "received and chat messages (RCS) stop while it is. Make your own messaging app the "
            "default again when you are done.")], [
            (tr("Open Default Apps on the Phone"), self.open_default_apps)]
        older = self._older_companion()
        if older:
            # (both said: the one never hides the other - N3-L7)
            texts.append(older)
            actions.append((tr("Update Companion…"), self.install_companion))
        self.banner.show_state("\n".join(texts), actions, kind="warn")
        return True

    def _old_companion_note(self) -> bool:
        """An older companion than the one this axross brings (an earlier
        pinned release): it speaks to it, and offers the update - the older
        one cannot tell after a restart whether a message went. Whether it
        was shown."""
        from core import messages_companion as MC

        hello = getattr(self.transport, "hello", None)
        if hello is None or not hello.app_version or self.transport.read_only_reason:
            return False

        def version(text):
            return tuple(int(p) if p.isdigit() else 0 for p in text.split(".")[:3])

        if version(hello.app_version) >= version(MC.COMPANION_VERSION):
            return False
        if hello.default_sms_app:
            return self._default_app_note()
        self.banner.show_state(self._older_companion(),
                               [(tr("Update Companion…"), self.install_companion)], kind="info")
        return True

    def _older_companion(self) -> str:
        from core import messages_companion as MC

        hello = getattr(self.transport, "hello", None)
        if hello is None or not hello.app_version or self.transport.read_only_reason:
            return ""
        state = MC.CompanionState(True, version=hello.app_version)
        if not MC.older_than_pin(state):
            return ""
        return tr("The companion app on the phone ({old}) is older than the one this axross "
                  "brings ({new}). Update it: the older one cannot always tell whether a message "
                  "went.").format(old=hello.app_version, new=MC.COMPANION_VERSION)

    def _default_app_blocks(self, capability: str) -> bool:
        """Whether *capability* (mark_read, delete) is missing only because
        the companion is not the default SMS app (it says so when asked)."""
        transport = self.transport
        hello = getattr(transport, "hello", None)
        need = {"mark_read": "message.mark_read", "delete": "message.delete"}.get(capability)
        return (hello is not None and need is not None and not hello.default_sms_app
                and need in hello.capabilities and self.can("read")
                and not transport.read_only_reason)

    def _explain_default_app(self, title: str) -> None:
        """What making the companion the default SMS app means - asked when
        the user wants what needs it, not shown all the time (M9): incoming
        MMS are lost and chat messages stop while it is the default."""
        box = QMessageBox(QMessageBox.Icon.Information, title, tr(
            "Android lets only the default SMS app change messages, so this needs the companion "
            "as the phone's default SMS app (only a tap on the phone makes it so).\n\n"
            "While the companion is the default SMS app, MMS that arrive are not received and "
            "chat messages (RCS) stop. Make your own messaging app the default again right "
            "after.\n\nOpen the phone's Default apps settings now?"), parent=self)
        open_button = box.addButton(tr("Open Default Apps on the Phone"),
                                    QMessageBox.ButtonRole.AcceptRole)
        again = box.addButton(tr("Check Again"), QMessageBox.ButtonRole.ActionRole)
        box.addButton(QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(QMessageBox.StandardButton.Cancel)
        box.exec()
        if box.clickedButton() is open_button:
            self.open_default_apps()
        elif box.clickedButton() is again:
            self.connect()

    def _mark(self, thread: M.Thread, read: bool) -> None:
        transport = self.transport
        if transport is None or not self._change_allowed(tr("Mark Read")):
            return
        if not self.can("mark_read"):
            if self._default_app_blocks("mark_read"):
                self._explain_default_app(tr("Mark Read"))
            return
        from dataclasses import replace

        self.worker.run(lambda cancel: _mark_thread(transport, thread, read, cancel),
                        lambda _v: self.threads_model.update_thread(
                            replace(thread, unread=0 if read else max(1, thread.unread))),
                        lambda exc: self.busy.say(_error_text(exc)))

    def _selected_messages(self) -> list[M.Message]:
        rows = sorted({i.row() for i in self.chat.selectionModel().selectedIndexes()})
        return [m for m in (self.chat_model.message_at(r) for r in rows) if m is not None]

    def _chat_menu(self, pos: QPoint) -> None:
        index = self.chat.indexAt(pos)
        message = self.chat_model.message_at(index.row())
        if message is None:
            return
        menu = QMenu(self)
        copy = menu.addAction(tr("Copy Text"),
                              lambda: QApplication.clipboard().setText(message.body))
        if self.threads_model.privacy.on:
            # (a clipboard manager shows what is copied: not in this mode - N3-L6)
            copy.setEnabled(False)
            copy.setToolTip(tr("Not in the presentation mode"))
        if message.attachments:
            menu.addAction(tr("Save Attachments…"), lambda: self.save_attachments(message))
        place = _bubble_of(message.id)
        job = self._sends.get(place[0]) if place else None
        if message.outgoing and message.kind != "mms" and self.can("send"):
            if job is not None and place[1] < len(job.numbers):
                state = job.states[place[1]]
                if state in ("unknown", "pending"):
                    if self._can_ask(job) and not job.forgotten:
                        menu.addAction(tr("Ask the Phone"), lambda: self._ask_send(job))
                    else:
                        menu.addAction(tr("Send as a New Message…"),
                                       lambda: self.send_again(message, as_new=True))
                elif state in ("unsent", "failed"):
                    menu.addAction(tr("Send Again"), lambda: self.send_again(message))
                if state in ("unknown", "unsent", "failed"):
                    menu.addAction(tr("Forget This Message"), lambda: self.forget_send(message))
            elif job is None and message.status == "failed" and \
                    not message.id.startswith("pending:"):
                menu.addAction(tr("Send Again"), lambda: self.send_again(message))
        delete = menu.addAction(tr("Delete…"), self.delete_selected)
        delete.setEnabled((self.can("delete") or self._default_app_blocks("delete"))
                          and not message.id.startswith("pending:"))
        menu.exec(self.chat.viewport().mapToGlobal(pos))

    def _bubble_activated(self, index: QModelIndex) -> None:
        message = self.chat_model.message_at(index.row())
        if message is not None and message.attachments:
            self.save_attachments(message)

    def delete_selected(self) -> None:
        transport = self.transport
        messages = [m for m in self._selected_messages() if not m.id.startswith("pending:")]
        if transport is None or not messages or \
                not self._change_allowed(tr("Delete Messages")):
            return
        if not self.can("delete"):
            if self._default_app_blocks("delete"):
                self._explain_default_app(tr("Delete Messages"))
            return
        if QMessageBox.question(self, tr("Delete Messages"), tr_n(
                len(messages), "Delete {n} message on the phone? It cannot be taken back.",
                "Delete {n} messages on the phone? They cannot be taken back."),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return

        def done(_v) -> None:
            for message in messages:
                self.chat_model.remove(message.id)
            self.reload_threads(quiet=True)

        self.worker.run(lambda cancel: transport.delete(tuple(messages), cancel), done,
                        lambda exc: QMessageBox.warning(self, tr("Delete Messages"), _error_text(exc)),
                        label=tr("Deleting…"))

    def delete_thread(self, thread: M.Thread) -> None:
        transport = self.transport
        if transport is None or not self._change_allowed(tr("Delete Conversation")):
            return
        if not self.can("delete"):
            if self._default_app_blocks("delete"):
                self._explain_default_app(tr("Delete Conversation"))
            return
        if QMessageBox.question(self, tr("Delete Conversation"), tr(
                "Delete the whole conversation with {name} on the phone? It cannot be taken back.")
                .format(name=self.threads_model.name(thread)),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return

        def work(cancel):
            if hasattr(transport, "delete_thread"):
                return transport.delete_thread(thread, cancel)
            messages, cursor = [], None
            while True:
                page = transport.messages(thread, cursor, 500, cancel)
                messages.extend(page.items)
                if page.cursor is None:
                    break
                cursor = page.cursor
            transport.delete(tuple(messages), cancel)

        def done(_v) -> None:
            if self.thread is not None and self.thread.id == thread.id:
                self.thread = None
                self.chat_model.reset(None)
                self._show_chat(False)
            self.reload_threads()

        self.worker.run(work, done, lambda exc: QMessageBox.warning(
            self, tr("Delete Conversation"), _error_text(exc)), label=tr("Deleting…"))

    # -- attachments, export, backup -------------------------------------------------------

    def save_attachments(self, message: M.Message) -> None:
        transport = self.transport
        parts = [a for a in message.attachments if not a.text]
        if transport is None or not parts:
            return
        folder = QFileDialog.getExistingDirectory(self, tr("Save Attachments"))
        if not folder:
            return

        def work(cancel):
            saved = []
            for n, att in enumerate(parts):
                data = transport.attachment_data(message, att, cancel)
                name = _safe_name(att.name or f"attachment-{n + 1}{_suffix(att.mime)}")
                path = _free_name(folder, name)
                with M.private_file(path, binary=True) as handle:
                    handle.write(data)
                saved.append(path)
            return saved

        self.worker.run(work, lambda saved: self.busy.say(tr_n(
            len(saved), "{n} attachment saved in {folder} (readable only by you).",
            "{n} attachments saved in {folder} (readable only by you).",
            folder=folder)), lambda exc: QMessageBox.warning(self, tr("Save Attachments"),
                                                             _error_text(exc)),
            label=tr("Saving attachments…"))

    def export(self, thread: M.Thread | None = None) -> None:
        transport = self.transport
        if transport is None or not transport.can("read"):
            return
        dialog = ExportDialog(self, thread or self.thread, self.threads_model)
        self._dialogs.add(dialog)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        kind = dialog.kind()
        threads = [dialog.thread] if dialog.only_one() and dialog.thread is not None else \
            list(self.threads_model.threads)
        name = (self.threads_model.name(threads[0]) if len(threads) == 1 else tr("messages"))
        path, _filter = QFileDialog.getSaveFileName(
            self, tr("Export Messages"), _safe_name(name) + M.EXPORT_SUFFIX[kind],
            {"text": tr("Text (*.txt)"), "html": tr("HTML (*.html)"), "csv": tr("CSV (*.csv)")}[kind])
        if not path:
            return
        book, labels = self.book, _labels()

        def work(cancel):
            def conversations():
                for thread_ in threads:
                    items, cursor = [], None
                    while True:
                        if cancel():
                            raise MT.Cancelled(tr("Stopped."))
                        page = transport.messages(thread_, cursor, 500, cancel)
                        items.extend(page.items)
                        if page.cursor is None:
                            break
                        cursor = page.cursor
                    complete = [transport.message(m, cancel) if not m.complete else m for m in items]
                    yield thread_, list(reversed(complete))

            with M.private_file(path) as out:
                return M.EXPORTERS[kind](out, conversations(), book, labels)

        self.worker.run(work, lambda n: self.busy.say(tr_n(
            n, "{count} message exported to {path} (readable only by you).",
            "{count} messages exported to {path} (readable only by you).", count=format_count(n), path=path)),
            lambda exc: QMessageBox.warning(self, tr("Export Messages"), _error_text(exc)),
            key="export", label=tr("Exporting…"))

    def backup(self) -> None:
        transport = self.transport
        if transport is None or not transport.can("read"):
            return
        from datetime import date

        path, _filter = QFileDialog.getSaveFileName(
            self, tr("Back Up All Messages"), f"messages-{date.today().isoformat()}.axross-sms.jsonl",
            tr("Messages backup (*.jsonl)"))
        if not path:
            return
        hello = getattr(transport, "hello", None)
        # the header names the phone as the companion's hello does (its android
        # object); over Bluetooth by the picker's name
        device = dict(hello.android) if hello is not None and hello.android else \
            {"label": self.target.label if self.target else ""}
        app_version = getattr(hello, "app_version", "")
        report = GuiCall(self._backup_progress)

        def work(cancel):
            with M.private_file(path) as out:
                writer = M.BackupWriter(out, device=device, app_version=app_version,
                                        transport=transport.kind)
                count = transport.backup(writer, cancel, lambda done, total: report(done, total))
                writer.close()
                return count

        self.worker.run(work, lambda n: self.busy.say(tr_n(
            n, "{count} message backed up to {path} (readable only by you).",
            "{count} messages backed up to {path} (readable only by you).", count=format_count(n), path=path)),
            lambda exc: QMessageBox.warning(self, tr("Back Up All Messages"), _error_text(exc)),
            key="backup", label=tr("Backing up…"))

    def _backup_progress(self, done: int, total: int) -> None:
        self.busy.note.setText(tr("Backing up: {done} of {total} messages").format(
            done=format_count(done), total=format_count(total)))

    def restore(self) -> None:
        transport = self.transport
        if transport is None or not transport.can("restore") or \
                not self._change_allowed(tr("Restore a Backup")):
            return
        path, _filter = QFileDialog.getOpenFileName(self, tr("Restore a Backup"), "",
                                                    tr("Messages backup (*.jsonl);;All files (*)"))
        if not path:
            return

        def check(cancel):
            # (counted line by line: a backup of gigabytes never sits in memory)
            count = 0
            for item in M.backup_items(path):
                count += item.get("kind") == "sms"
                if cancel():
                    raise MT.Cancelled(tr("Stopped."))
            return count

        def checked(sms: int) -> None:
            if not self._change_allowed(tr("Restore a Backup")):
                return
            if QMessageBox.question(self, tr("Restore a Backup"), tr(
                    "Write {n} SMS from {file} into the phone's messages? The phone asks too: tap "
                    "Restore there – the companion app becomes the default SMS app for it. While "
                    "it is, MMS that arrive are not received and chat messages (RCS) stop: make "
                    "your own messaging app the default again right after (the phone reminds "
                    "you). MMS of the backup are not restored.").format(
                        n=format_count(sms), file=os.path.basename(path)),
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
                return
            self.busy.say(tr("Waiting for the phone: tap Restore there."))
            self.worker.run(lambda cancel: transport.restore(path, cancel, source=os.path.basename(path)),
                            lambda n: (self.busy.say(tr_n(n, "{count} message restored.",
                                                          "{count} messages restored.", count=format_count(n))),
                                       self.reload_threads()),
                            lambda exc: QMessageBox.warning(self, tr("Restore a Backup"), _error_text(exc)),
                            key="restore", label=tr("Restoring…"))

        self.worker.run(check, checked, lambda exc: QMessageBox.warning(
            self, tr("Restore a Backup"), _error_text(exc)), label=tr("Reading the backup…"))

    # -- settings -------------------------------------------------------------------------

    def set_private(self, on: bool, *, everywhere: bool = True) -> None:
        """Presentation mode on or off (see Privacy) - in every Messages
        window, and kept in the settings until it is switched off: a window
        opened during a talk hides too (N-M4)."""
        on = bool(on)
        privacy = self.threads_model.privacy
        changed = privacy.on != on
        privacy.on = on
        self.chat_model.privacy = privacy
        self.contacts_model.privacy = privacy
        self.found_model.privacy = privacy
        self.compose.set_private(on)
        for dialog in list(self._dialogs):
            if not sip.isdeleted(dialog) and hasattr(dialog, "retext"):
                dialog.retext()
        if self.act_private.isChecked() != on:
            self.act_private.setChecked(on)
        if everywhere and changed:
            try:
                MS.set_private(on)
            except (OSError, ValueError):
                pass
            for other in list(_WINDOWS.values()):
                if other is not self and not sip.isdeleted(other):
                    other.set_private(on, everywhere=False)
        self.found_model.layoutChanged.emit()
        for model in (self.threads_model, self.contacts_model):
            model.beginResetModel()
            model.endResetModel()
        self.chat_model.sizes.clear()
        self.chat.itemDelegate()._sizes.clear()
        self.chat.itemDelegate()._statics.clear()
        self.chat.doItemsLayout()
        self.chat.viewport().update()
        self._title()
        if self.thread is not None:
            self.chat_title.setText(self.threads_model.name(self.thread))
            self.chat_detail.setText("" if on else ", ".join(self.thread.addresses))
        for row in range(self.phone_box.count()):
            target = self.phone_box.itemData(row)
            if isinstance(target, MT.PhoneTarget):
                self.phone_box.setItemText(row, tr("Phone {n}").format(n=row + 1) if on
                                           else target.label)

    def _notify_toggled(self, on: bool) -> None:
        MS.set_notify(bool(on))
        self.act_notify_text.setEnabled(bool(on))

    def _notify_text_toggled(self, on: bool) -> None:
        MS.set_notify_text(bool(on))

    # -- closing ----------------------------------------------------------------------------

    def _shut(self) -> None:
        if self._closing:
            return
        self._closing = True
        from ui import viewer_window as VW

        VW.save_window_state(self, STATE_NAME)
        self._poll_timer.stop()
        self._changed_timer.stop()
        self._incoming_timer.stop()
        self._notify_timer.stop()
        self._companion_timer.stop()
        self.worker.cancel_all()
        self._keep_queued()
        if self.outbox is not None:
            # (what changed - also in the last SAVE_GAP_S - written now, on
            # the writer thread, which axross waits for when it ends: N4-M1)
            self.outbox.close()
        transport, self.transport = self.transport, None
        if transport is not None:
            transport.set_event_sink(None)
        self.worker.shutdown((lambda: transport.close()) if transport is not None else None)
        if self.target is not None and _WINDOWS.get(self.target.key) is self:
            del _WINDOWS[self.target.key]

    def done(self, result: int) -> None:  # noqa: D102 - stop the work with the window
        self._shut()
        super().done(result)

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt override
        self._shut()
        super().closeEvent(event)


def never_cancel() -> bool:
    return False


def _read_book(read, cancel) -> tuple[list[M.Contact], M.ContactBook]:
    """(the contacts sorted by name, their book) - on a worker."""
    contacts = read(cancel)
    ordered = sorted(contacts, key=lambda c: M.search_key(c.name))
    return ordered, M.ContactBook(contacts)


def _mark_thread(transport: MT.Transport, thread: M.Thread, read: bool, cancel) -> None:
    if hasattr(transport, "mark_thread_read"):
        transport.mark_thread_read(thread, read, cancel)
        return
    messages, cursor = [], None
    while True:
        page = transport.messages(thread, cursor, 500, cancel)
        messages.extend(m for m in page.items if m.read != read and not m.outgoing)
        if page.cursor is None:
            break
        cursor = page.cursor
    if messages:
        transport.mark_read(tuple(messages), read, cancel)


class _FoundModel(QAbstractListModel):
    """The messages a search on the phone found."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.found: list[M.Message] = []
        self.names: dict[str, str] = {}
        self.threads: V.ThreadModel | None = None
        self.privacy = V.Privacy()

    def set_found(self, found: list[M.Message], threads: V.ThreadModel) -> None:
        self.beginResetModel()
        self.found = list(found)
        self.threads = threads
        self.names = {}
        self.endResetModel()

    def _name(self, message: M.Message) -> str:
        """Its conversation's name - asked when shown, so the presentation
        mode covers it (ThreadModel.name)."""
        threads = self.threads
        if threads is None:
            return ""
        thread = threads.thread_by_id(message.thread_id)
        if thread is not None:
            return threads.name(thread)
        if self.privacy.on:
            return ", ".join(self.privacy.person(M.number_key(a)) for a in message.addresses)
        return threads.book.names(message.addresses)

    def message_at(self, row: int) -> M.Message | None:
        return self.found[row] if 0 <= row < len(self.found) else None

    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802 - Qt override
        return 0 if parent.isValid() else len(self.found)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        message = self.message_at(index.row())
        if message is None:
            return None
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.AccessibleTextRole):
            body = M.clean(message.body, 160)
            return f"{self._name(message)} · {V.short_time(message.date_ms)}\n" + \
                (V.Privacy.text(body) if self.privacy.on else body)
        return None


class ExportDialog(QDialog):
    """What to export and how: this conversation or all, text / HTML / CSV."""

    def __init__(self, parent, thread: M.Thread | None, threads: V.ThreadModel) -> None:
        super().__init__(parent)
        from ui.close_corner import add_close_corner
        from ui.icon_provider import set_window_icon

        self.thread = thread
        self.threads = threads
        self.setWindowTitle(tr("Export Messages"))
        set_window_icon(self, "chat")
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.one = QRadioButton(self)
        self.retext()
        self.all = QRadioButton(tr_n(len(threads.threads), "All {count} conversation",
                                     "All {count} conversations", count=format_count(len(threads.threads))), self)
        (self.one if thread is not None else self.all).setChecked(True)
        self.one.setEnabled(thread is not None)
        form.addRow(tr("Export:"), self.one)
        form.addRow("", self.all)
        self.format = QComboBox(self)
        for key, label in (("text", "Text"), ("html", "HTML page"), ("csv", "CSV table")):
            self.format.addItem(tr(label), key)
        self.format.setAccessibleName(tr("Format"))
        form.addRow(tr("&Format:"), self.format)
        layout.addLayout(form)
        note = QLabel(tr("The file is readable only by you. Messages are personal: keep it "
                         "safe."), self)
        note.setWordWrap(True)
        note.setProperty("role", "muted")
        layout.addWidget(note)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                                   | QDialogButtonBox.StandardButton.Cancel, self)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        add_close_corner(self)

    def retext(self) -> None:
        """The conversation's name as the presentation mode shows it now (it
        may change while the dialog is open - N3-L6)."""
        thread = self.thread
        self.one.setText(tr("This conversation: {name}").format(
            name=self.threads.name(thread)) if thread is not None else tr("This conversation"))

    def kind(self) -> str:
        return self.format.currentData()

    def only_one(self) -> bool:
        return self.one.isChecked()


def _labels() -> M.ExportLabels:
    return M.ExportLabels(
        me=tr("Me"), conversation=tr("Conversation with {name}"),
        exported=tr("Exported by axross on {date}"), attachment=tr("Attachment"),
        columns=(tr("Conversation"), tr("Date"), tr("Direction"), tr("Number"), tr("Name"),
                 tr("Text"), tr("State"), tr("Kind"), tr("Attachments")),
        incoming=tr("received"), outgoing=tr("sent"),
        status_names={"pending": tr("sending"), "sent": tr("sent"), "delivered": tr("delivered"),
                      "failed": tr("failed")})


def _safe_name(name: str) -> str:
    keep = "".join(ch if ch.isalnum() or ch in " ._-+()" else "_" for ch in M.clean(name, 80))
    return keep.strip(" .") or "messages"


def _suffix(mime: str) -> str:
    import mimetypes

    return mimetypes.guess_extension(mime or "") or ""


def _free_name(folder: str, name: str) -> str:
    base, ext = os.path.splitext(name)
    path = os.path.join(folder, name)
    n = 2
    while os.path.lexists(path):
        path = os.path.join(folder, f"{base} ({n}){ext}")
        n += 1
    return path


def _error_text(exc: BaseException) -> str:
    if isinstance(exc, (MT.MessagesError, ValueError)) and str(exc):
        return str(exc)
    try:
        from core.messages_companion import CompanionInstallError

        if isinstance(exc, CompanionInstallError):
            return str(exc)
    except ImportError:
        pass
    from core.user_errors import describe

    return describe(exc)


__all__ = ["ConnectNeeds", "ExportDialog", "MessagesWindow", "Notifier", "Worker",
           "default_phones", "default_transport", "open_for_adb", "open_for_bluetooth",
           "open_messages", "read_only_reason", "window_for"]
