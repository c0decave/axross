"""Inline terminal pane — embeds a shell session as a splitter pane."""

from __future__ import annotations

import logging
import os
import time
from typing import TYPE_CHECKING

from PyQt6 import sip
from PyQt6.QtCore import QCoreApplication, QEvent, QObject, QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from core import shell_history as SH
from core.i18n import tr
from ui.pane_drag import DraggableHeader, PaneDropZones
from ui.terminal_widget import (
    POLL_BUSY_INTERVAL_MS,
    POLL_INTERVAL_MS,
    LocalTerminalSession,
    SSHTerminalSession,
    TerminalEmulator,
    drain_output,
    feed_left,
)

if TYPE_CHECKING:
    import paramiko

    from core.connection_manager import ConnectionManager
    from core.profiles import ConnectionProfile

log = logging.getLogger(__name__)


#: _get_transport's answer while the pane connects in the background.
CONNECTING = object()

#: How often (at most) the title asks a local shell which folder it is in:
#: on output only, so an idle shell costs nothing.
CWD_REFRESH_S = 1.0


class _TerminalTitle(DraggableHeader):
    """The pane's title - shell, folder, history mode - fitted to the room
    it has: the folder gives way first (cut at its start, so the last
    folders stay readable), then the rest is cut at its end. A long path
    never widens the pane: the label asks for no width of its own, and the
    whole title is its tooltip's first line."""

    SEP = "  ·  "

    def __init__(self, pane: QWidget) -> None:
        super().__init__(pane)
        self._parts: tuple[str, str, str] = ("", "", "")
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        # A folder is the server's: shown as written, never as markup.
        self.setTextFormat(Qt.TextFormat.PlainText)

    def set_parts(self, shell: str, folder: str, mode: str) -> None:
        """Shell, folder and mode; a control or bidi character in a name
        is shown as the file pane shows it, a line break as a space."""
        from ui.plain_text import one_line

        self._parts = (one_line(shell), one_line(folder), mode)
        self._fit()

    def full_text(self) -> str:
        return self.SEP.join(p for p in self._parts if p)

    def minimumSizeHint(self) -> QSize:  # noqa: N802 - Qt override
        return QSize(0, super().minimumSizeHint().height())

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(event)
        self._fit()

    def _fit(self) -> None:
        full = self.full_text()
        width = self.width()
        text = full
        metrics = self.fontMetrics()
        if width > 0 and metrics.horizontalAdvance(full) > width:
            # Narrow: the history mode goes first (the tooltip keeps it),
            # then the folder is cut at its start, then the shell's name
            # at its end.
            shell, folder, _mode = self._parts
            text = self.SEP.join(p for p in (shell, folder) if p)
            if metrics.horizontalAdvance(text) > width and folder:
                # The folder keeps at least half the room (its last
                # folders), the shell's name what is left.
                sep = metrics.horizontalAdvance(self.SEP)
                room = max(width - metrics.horizontalAdvance(shell) - sep, (width - sep) // 2)
                short = metrics.elidedText(folder, Qt.TextElideMode.ElideLeft, room)
                name_room = width - sep - metrics.horizontalAdvance(short)
                name = metrics.elidedText(shell, Qt.TextElideMode.ElideRight, name_room)
                text = name + self.SEP + short
            if metrics.horizontalAdvance(text) > width:
                text = metrics.elidedText(text, Qt.TextElideMode.ElideRight, width)
        if text != self.text():
            self.setText(text)


def _release_later(manager, profile) -> None:
    """Give a connection back that came after its pane went (on a thread:
    a close may wait for the server)."""
    import threading

    def release() -> None:
        try:
            manager.release(profile)
        except Exception:  # noqa: BLE001 - only a clean-up
            log.debug("releasing a late connection failed", exc_info=True)

    threading.Thread(target=release, name="release-late", daemon=True).start()


def _send_to_workspace_hook(pane: QWidget):
    """The terminal screen's context_menu_hook: a separator and Send to
    Workspace ▸ for *pane*, held weakly (the terminal is the pane's child,
    a strong reference would tie them in a cycle)."""
    import weakref

    from ui.workspaces import add_send_to_workspace_menu

    ref = weakref.ref(pane)

    def hook(menu) -> None:
        target = ref()
        if target is None or sip.isdeleted(target):
            return
        menu.addSeparator()
        if add_send_to_workspace_menu(target, menu) is None:
            menu.removeAction(menu.actions()[-1])  # no lone separator at the end

    return hook


_PIN_KEY_EVENTS = (QEvent.Type.KeyPress, QEvent.Type.ShortcutOverride)


class _PinKeyFilter(QObject):
    """The application-wide half of a pin: a key goes to the focus widget,
    not to the window, so a filter on the window alone saw only the keys
    the focus widget left alone. This one hands the pane the keys of every
    widget in its pinned window (TerminalPaneWidget._pin_takes)."""

    def __init__(self, pane: "TerminalPaneWidget") -> None:
        super().__init__(pane)
        self._pane = pane

    def eventFilter(self, obj, event) -> bool:  # noqa: N802 - Qt override
        if event.type() not in _PIN_KEY_EVENTS:
            return False
        pane = self._pane
        if sip.isdeleted(pane) or not pane._pin_takes(obj):
            return False
        return pane._pinned_key(event)


class TerminalPaneWidget(QWidget):
    """Terminal session embedded as a pane in the main splitter."""

    close_requested = pyqtSignal()
    pane_focused = pyqtSignal()
    #: Whether the shell came up (once per start: an SSH shell opens in the
    #: background - N4-H2 - so is_running right after the start says only
    #: that it is starting).
    shell_started = pyqtSignal(bool)
    #: "Bookmark this Terminal": the main window makes a terminal bookmark.
    bookmark_requested = pyqtSignal()
    #: A pane was dropped here: dragged pane id, this pane, zone
    #: ("left"/"right"/"top"/"bottom") - as FilePaneWidget.pane_drop_requested.
    pane_drop_requested = pyqtSignal(str, object, str)

    def __init__(
        self,
        transport: paramiko.Transport | None = None,
        label: str = "Local Shell",
        profile: ConnectionProfile | None = None,
        connection_manager: ConnectionManager | None = None,
        parent: QWidget | None = None,
        cwd: str | None = None,
    ):
        super().__init__(parent)
        self._transport = transport
        self._label_text = tr(label) if label == "Local Shell" else label
        self._profile = profile
        # Folder the shell starts in: a local shell is started there, a
        # remote one is sent a ``cd`` there. None: the application's folder
        # (local) or the login folder (remote).
        self._cwd = cwd
        self._connection_manager = connection_manager
        #: A connect in the background (_connect_async), and whether the pane
        #: closed meanwhile.
        self._connecting = False
        self._connect_task = None
        self._closed = False
        self._start_told = False
        self._session: LocalTerminalSession | SSHTerminalSession | None = None
        # ConnectionManager references this pane holds; shutdown gives
        # back exactly these, never one it did not take.
        self._refs = 0
        #: The history mode and its label as shown in the title ("" before a start).
        self._mode = ""
        self._mode_label = ""
        #: The folder the title shows, and when a local shell was last asked.
        self._shown_folder = cwd or ""
        self._cwd_checked = 0.0
        self._cwd_dirty = False
        #: The window the pin's key filter is installed on (see _pin_to).
        self._pin_window = None
        #: The application filter that brings the keys of the window's
        #: other widgets (made when first pinned).
        self._pin_app_filter: _PinKeyFilter | None = None

        self._setup_ui()
        self._start_session()

    @property
    def session_label(self) -> str:
        return self._label_text

    @property
    def profile(self) -> ConnectionProfile | None:
        return self._profile

    @property
    def is_running(self) -> bool:
        """A shell session is open in this pane."""
        return self._session is not None and self._session.is_active

    @property
    def holds_session(self) -> bool:
        """This pane holds a reference on its profile's connection (given
        back by :meth:`shutdown`)."""
        return self._refs > 0

    @property
    def is_local(self) -> bool:
        """A local shell: neither a profile nor a transport behind it."""
        return self._profile is None and self._transport is None

    @property
    def transport(self):
        """The SSH transport the shell runs on (None for a local shell, or
        a profile terminal that has not connected yet)."""
        return self._transport

    @property
    def shown_folder(self) -> str:
        """The folder the title shows: where a local shell is now (as of
        its last output), where a remote one was sent; "" when unknown."""
        return self._shown_folder

    def title_text(self) -> str:
        """The whole title - shell, folder, history mode - before cutting."""
        return self._title.full_text()

    def focus_terminal(self) -> None:
        """Give the keyboard to the shell (a pane just opened)."""
        self._terminal.setFocus(Qt.FocusReason.OtherFocusReason)

    @property
    def start_directory(self) -> str | None:
        """The folder the shell was started in (local) or sent to (remote)."""
        return self._cwd

    def working_directory(self) -> str | None:
        """The folder a local shell is in now, when that is cheap to know:
        its /proc entry on Linux, else the folder it was started in. None
        for a remote shell, or when neither is known."""
        if not self.is_local:
            return None
        session = self._session
        pid = getattr(session, "_pid", None)
        if session is not None and session.is_active and pid:
            try:
                return os.readlink(f"/proc/{pid}/cwd")
            except OSError:
                pass
        return self._cwd

    def _setup_ui(self) -> None:
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        # Pane drags only (ui/pane_drag.py): a text drop is the terminal
        # widget's, which takes it before it gets here.
        self.setAcceptDrops(True)
        self.setMinimumWidth(220)
        self.setMinimumHeight(150)

        # Border frame (like file panes)
        self._border_frame = QFrame(self)
        self._border_frame.setFrameShape(QFrame.Shape.Box)
        self._border_frame.setLineWidth(2)
        self._border_frame.setObjectName("axPaneBorder")
        self._border_frame.setStyleSheet(
            "QFrame#axPaneBorder { border: 2px solid #569cd6; border-radius: 4px; }"
        )

        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(0, 0, 0, 0)
        outer_layout.setSpacing(0)
        outer_layout.addWidget(self._border_frame)

        inner_layout = QVBoxLayout(self._border_frame)
        inner_layout.setContentsMargins(2, 2, 2, 2)
        inner_layout.setSpacing(2)

        # Header bar
        header = QHBoxLayout()
        header.setSpacing(4)

        # The drag handle, as a file pane's header: drag it onto another
        # pane (or a workspace tab) to move this pane there.
        # Shell, folder and history mode (a remote shell's host is in its
        # label), fitted to a narrow pane by _TerminalTitle.
        self._title = _TerminalTitle(self)
        self._title.setCursor(Qt.CursorShape.OpenHandCursor)
        font = QFont()
        font.setBold(True)
        self._title.setFont(font)
        self._refresh_title()
        header.addWidget(self._title, 1)

        header.addStretch()

        self._btn_bookmark = QPushButton("\u2606")  # ☆, as the file pane's button
        self._btn_bookmark.setFixedSize(22, 22)
        self._btn_bookmark.setToolTip(tr("Bookmark this Terminal"))
        self._btn_bookmark.clicked.connect(lambda _checked=False: self.bookmark_requested.emit())
        header.addWidget(self._btn_bookmark)

        # Send to Workspace ▸ (ui/workspaces.py): filled by the window.
        self._btn_workspace = QPushButton("\u21c4")  # ⇄
        self._btn_workspace.setFixedSize(22, 22)
        self._btn_workspace.setToolTip(tr("Send to Workspace"))
        self._btn_workspace.setMenu(self.workspace_menu())
        header.addWidget(self._btn_workspace)

        self._btn_pin = QPushButton()
        from ui.icon_provider import icon

        self._btn_pin.setIcon(icon("pin"))
        self._btn_pin.setFixedSize(22, 22)
        self._btn_pin.setCheckable(True)
        self._btn_pin.setToolTip(tr("Pin: capture all keyboard input (Ctrl+Shift+P)"))
        self._btn_pin.toggled.connect(self._toggle_pin)
        header.addWidget(self._btn_pin)

        # An icon, as the other header buttons: the word took the room the
        # title needs for its folder in a narrow pane.
        btn_restart = QPushButton()
        btn_restart.setIcon(icon("refresh"))
        btn_restart.setFixedSize(22, 22)
        btn_restart.setToolTip(tr("Restart the shell: a fresh one, in the folder it started in"))
        btn_restart.setAccessibleName(tr("Restart"))
        btn_restart.clicked.connect(self._restart_session)
        header.addWidget(btn_restart)

        btn_close = QPushButton("\u2715")  # ✕
        btn_close.setFixedSize(22, 22)
        btn_close.setToolTip(tr("Close terminal pane"))
        btn_close.clicked.connect(self.close_requested.emit)
        header.addWidget(btn_close)

        inner_layout.addLayout(header)

        # Terminal emulator
        # Honour per-profile terminal_theme (set on ConnectionProfile
        # under the SCRIPTING-DOC-PANE feature). Empty string falls
        # back to the dock default; TerminalEmulator clamps unknown
        # names to "Dark".
        theme_name = ""
        if self._profile is not None:
            theme_name = getattr(self._profile, "terminal_theme", "") or ""
        from ui.terminal_widget import DEFAULT_TERMINAL_THEME

        self._terminal = TerminalEmulator(
            theme=theme_name or DEFAULT_TERMINAL_THEME,
        )
        self._terminal.data_ready.connect(self._on_input)
        # The screen's right-click menu ends with Send to Workspace ▸; a
        # weak reference: the terminal is this pane's child.
        self._terminal.context_menu_hook = _send_to_workspace_hook(self)
        self._terminal.grid_resized.connect(self._on_grid_resized)
        inner_layout.addWidget(self._terminal, stretch=1)

        # Drop zones for a dragged pane, drawn over the terminal
        self._pane_drop = PaneDropZones(self)
        self._drop_overlay = self._pane_drop.overlay

        # Poll timer
        self._read_timer = QTimer(self)
        self._read_timer.setInterval(POLL_INTERVAL_MS)
        self._read_timer.timeout.connect(self._poll_output)

    def _get_transport(self):
        """Get an active transport, reconnecting via ConnectionManager if needed."""
        if self._transport is not None and self._transport.is_active():
            self._hold_live_session()
            return self._transport

        if self._profile and self._connection_manager:
            session = self._connection_manager.get_session(self._profile)
            if session is not None:
                if not getattr(session, "transport", None):
                    # Live, but not a shell-capable backend: connecting
                    # again would only hand back the same session.
                    return None
                self._transport = session.transport
                self._hold_live_session()
                return self._transport

            # The session this pane held is gone; give its reference
            # back before connect() takes a new one.
            self._release_refs()
            self._connect_async()
            return CONNECTING

        return None

    def _connect_async(self) -> None:
        """Connect the profile in the background - its stored password read
        on the keyring worker (a busy note with Cancel), the handshake on a
        connect worker - and start the shell when it is there. The window
        takes input all the while: connect_off_gui held every key, click
        and Quit for the whole connect, 10 s and more against a dead host
        (release review 0.15.186, N4-H2). A pane closed meanwhile gives a
        late connection back."""
        if self._connecting:
            return
        from PyQt6 import sip

        from core.connect_worker import run_connect
        from ui import background_task

        self._connecting = True
        profile, manager = self._profile, self._connection_manager
        log.info("Terminal pane reconnecting to %s", self._label_text)
        self._terminal.message("\n--- " + tr("Connecting to {name}…").format(
            name=self._label_text) + " ---\n")

        def gone() -> bool:
            return sip.isdeleted(self) or self._closed

        def ok(session) -> None:
            self._connecting = False
            if gone():
                _release_later(manager, profile)  # (not wanted any more)
                return
            self._refs += 1
            transport = getattr(session, "transport", None)
            if not transport:
                self._release_refs()
                self._terminal.message("\n--- " + tr("No active connection. Connect to the "
                                                      "host first.") + " ---\n")
                return
            self._transport = transport
            self._start_session()

        def bad(exc) -> None:
            self._connecting = False
            log.error("Terminal pane reconnect failed: %s", exc)
            if not gone():
                self._tell_started(False)
                from core.user_errors import describe

                self._terminal.message("\n--- " + tr("Could not connect: {error}").format(
                    error=describe(exc)) + " ---\n")

        def connect_with(password) -> None:
            if gone():
                self._connecting = False
                return
            self._connect_task = run_connect(
                manager, profile, password=password or "", on_success=ok, on_failure=bad)

        def cancelled() -> None:
            self._connecting = False
            if not gone():
                self._terminal.message("\n--- " + tr("Not connected: cancelled.") + " ---\n")

        def read_password() -> str:
            return (profile.get_password() or "") if getattr(profile, "store_password", False) \
                else ""

        background_task.keyring_task(
            self, read_password, connect_with, failed=lambda exc: connect_with(""),
            on_cancel=cancelled,
            text=tr("Reading the saved connection {name} (the keyring may ask to be "
                    "unlocked)…").format(name=self._label_text),
            title=tr("Saved Connection"))

    def _hold_live_session(self) -> None:
        """Take one reference on the live session the profile holds, so
        it stays open while this pane uses its transport."""
        if self._refs or not (self._profile and self._connection_manager):
            return
        if self._connection_manager.acquire(self._profile):
            self._refs = 1

    def _release_refs(self) -> None:
        while self._refs > 0:
            self._refs -= 1
            try:
                self._connection_manager.release(self._profile)
            except Exception:  # noqa: BLE001 - a dead session must not block a close
                log.debug("Terminal pane: releasing %s failed", self._label_text, exc_info=True)

    def _start_session(self) -> None:
        if self._session and self._session.is_active:
            return

        try:
            if self._profile is not None or self._transport is not None:
                transport = self._get_transport()
                if transport is CONNECTING:
                    return  # (the shell starts once the connection is there)
                if transport is None:
                    self._terminal.message(
                        "\n--- " + tr("No active connection. Connect to the host first.") + " ---\n"
                    )
                    self._tell_started(False)
                    return
                # The shell history mode: the profile's, else the Shell History
                # choice of the start menu, else Settings > Terminal's
                # remote default (core.shell_history).
                rows, cols = self._terminal.grid_size()
                mode = SH.mode_for(self._profile, remote=True)
                self._session = SSHTerminalSession(
                    transport,
                    suppress_history=mode != SH.FULL,
                    initial_dir=self._cwd,
                    rows=rows,
                    cols=cols,
                )
            else:
                mode = SH.mode_for(None, remote=False)
                self._session = LocalTerminalSession(cwd=self._cwd)
            # (an attribute, read as the shell starts: tests stand in their own sessions)
            self._session.history_mode = mode
            self._show_history_mode(mode)
            self._start_told = False
            self._session.start()
            # The shell's idea of the screen is the widget's.
            self._session.resize(*self._terminal.grid_size())
            self._read_timer.start()
            log.info("Terminal pane started: %s", self._label_text)
        except Exception as e:
            log.error("Failed to start terminal pane: %s", e)
            self._terminal.message("\n--- " + tr("Error: {error}").format(error=e) + " ---\n")
            self._tell_started(False)

    def _show_history_mode(self, mode: str) -> None:
        """The title row says the shell's history mode (its tooltip, too)."""
        self._mode = mode
        self._mode_label = tr(SH.LABELS.get(mode, mode))
        self._refresh_title()

    def _refresh_title(self) -> None:
        """█ shell  ·  folder  ·  History: mode - the folder and the mode
        once known; the tooltip carries the whole of it and what the mode
        means."""
        mode = tr("History: {mode}").format(mode=self._mode_label) if self._mode_label else ""
        folder = self._shown_folder
        if folder and self.is_local:
            home = os.path.expanduser("~")
            if home not in ("", "/") and (folder == home or folder.startswith(home + os.sep)):
                folder = "~" + folder[len(home):]
        self._title.set_parts(f"\u2588 {self._label_text}",  # █ block char
                              folder, mode)
        tip = [self._title.full_text()]
        if self._mode_label:
            tip.append(tr("Shell history: {mode} – {meaning}").format(
                mode=self._mode_label,
                meaning=tr(SH.TIPS.get(self._mode, ""))))
        tip.append(tr("Drag to move the pane"))
        from ui.plain_text import plain_tooltip

        self._title.setToolTip(plain_tooltip("\n".join(tip)))

    def _follow_local_folder(self, printed: bool) -> None:
        """A local shell that printed something may have changed folder:
        the title follows (/proc, at most once a second - a check put off
        by that limit runs on a later poll, so the prompt after a ``cd``
        is never missed)."""
        if not self.is_local:
            return
        self._cwd_dirty = self._cwd_dirty or printed
        now = time.monotonic()
        if not self._cwd_dirty or now - self._cwd_checked < CWD_REFRESH_S:
            return
        self._cwd_dirty = False
        self._cwd_checked = now
        folder = self.working_directory() or ""
        if folder and folder != self._shown_folder:
            self._shown_folder = folder
            self._refresh_title()

    def _tell_started(self, ok: bool) -> None:
        if not self._start_told:
            self._start_told = True
            self.shell_started.emit(ok)

    def _restart_session(self) -> None:
        if self._session:
            self._session.close()
            self._session = None
        self._terminal.clear()
        self._start_session()

    def _pin_to(self, window) -> None:
        """Move the pin's key filter to *window* (None: no window at all).

        The filter sits on the window it was installed on, not on this
        pane: removing it from ``self.window()`` after the pane moved to
        another window (a detach, a move to another workspace) left it on
        the old one, whose keys then went on to this terminal for good."""
        old = self._pin_window
        if old is window:
            return
        self._pin_window = None
        if old is not None and not sip.isdeleted(old):
            old.removeEventFilter(self)
            try:
                old.destroyed.disconnect(self._pin_window_destroyed)
            except TypeError:  # not connected
                pass
        app = QCoreApplication.instance()
        if window is not None:
            window.installEventFilter(self)
            window.destroyed.connect(self._pin_window_destroyed)
            self._pin_window = window
            if self._pin_app_filter is None:
                self._pin_app_filter = _PinKeyFilter(self)
            if app is not None:
                app.installEventFilter(self._pin_app_filter)
        elif self._pin_app_filter is not None and app is not None:
            app.removeEventFilter(self._pin_app_filter)

    def _pin_takes(self, obj) -> bool:
        """True for a widget of the pinned window whose keys the pin takes:
        not the terminal itself nor its own widgets (the search bar), which
        get their keys as unpinned; not a widget of another window."""
        window = self._pin_window
        if window is None or obj is window or not isinstance(obj, QWidget):
            return False  # the window itself: its own filter (eventFilter)
        if sip.isdeleted(obj) or obj.window() is not window or window is not self.window():
            return False
        terminal = self._terminal
        if sip.isdeleted(terminal):
            return False
        return obj is not terminal and not terminal.isAncestorOf(obj)

    def _pin_window_destroyed(self, *_args) -> None:
        # The window went (a detached workspace came back as a tab): the
        # pin goes on in the window this pane is in now - once the window
        # is fully gone, which may take this pane with it (application end).
        self._pin_window = None
        QTimer.singleShot(0, lambda: self._repin_after_window_loss())

    def _repin_after_window_loss(self) -> None:
        if sip.isdeleted(self) or not self.is_pinned or self._pin_window is not None:
            return
        self._pin_to(self.window())

    def _toggle_pin(self, pinned: bool) -> None:
        """Pin/unpin: when pinned, intercept ALL keyboard input for the terminal."""
        if pinned:
            self._pin_to(self.window())
            self._terminal.setFocus()
            self._border_frame.setStyleSheet(
                "QFrame#axPaneBorder { border: 2px solid #e5c07b; border-radius: 4px; }"
            )
            log.info("Terminal pane pinned: %s", self._label_text)
        else:
            self._pin_to(None)
            self._border_frame.setStyleSheet(
                "QFrame#axPaneBorder { border: 2px solid #569cd6; border-radius: 4px; }"
            )
            log.info("Terminal pane unpinned: %s", self._label_text)

    @property
    def is_pinned(self) -> bool:
        return self._btn_pin.isChecked()

    def eventFilter(self, obj, event: QEvent) -> bool:
        """When pinned, intercept key events and shortcut events from the whole window."""
        window = self.window()
        if obj is not window:
            # This pane moved to another window while pinned: the old
            # window's keys are its own again, the pin goes with the pane.
            # (Not while it is lifted out of a layout and is its own window.)
            if obj is self._pin_window and window is not self:
                self._pin_to(window if self.is_pinned else None)
            return False
        if event.type() not in _PIN_KEY_EVENTS:
            return False
        return self._pinned_key(event)

    def _pinned_key(self, event) -> bool:
        """A key of the pinned window: to the terminal, except Ctrl+Shift+P
        (unpin). True when the event is taken."""
        etype = event.type()

        if etype == QEvent.Type.ShortcutOverride:
            # Accept all shortcut overrides so Qt doesn't trigger app shortcuts
            key_event = event
            # Let Ctrl+Shift+P through to toggle pin off
            if (
                key_event.modifiers()
                == (Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier)
                and key_event.key() == Qt.Key.Key_P
            ):
                return False
            event.accept()
            return True

        if etype == QEvent.Type.KeyPress:
            key_event = event
            # Let Ctrl+Shift+P through to toggle pin off
            if (
                key_event.modifiers()
                == (Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier)
                and key_event.key() == Qt.Key.Key_P
            ):
                self._btn_pin.setChecked(False)
                return True
            # Forward everything else to the terminal emulator
            self._terminal.keyPressEvent(key_event)
            return True

        return False

    def workspace_menu(self):
        """The header button's menu: the window's other workspaces."""
        from PyQt6.QtWidgets import QMenu

        menu = getattr(self, "_workspace_menu", None)
        if menu is None:
            menu = QMenu(self)
            menu.aboutToShow.connect(self._fill_workspace_menu)
            self._workspace_menu = menu
        return menu

    def _fill_workspace_menu(self) -> None:
        filler = getattr(self.window(), "fill_move_menu_for", None)
        self._workspace_menu.clear()
        if filler is None:
            self._workspace_menu.addAction(tr("No workspaces here")).setEnabled(False)
            return
        filler(self, self._workspace_menu)

    def run_command(self, argv: list[str]) -> bool:
        """Type *argv*, quoted for a POSIX shell, into this local shell and
        press Enter - for interactive tools (TestDisk, PhotoRec). False for
        a remote shell or one that did not start."""
        import shlex

        if not self.is_local or not argv:
            return False
        self._start_session()
        if not (self._session and self._session.is_active):
            return False
        self._session.write((shlex.join(argv) + "\n").encode("utf-8"))
        return True

    def _on_input(self, data: bytes) -> None:
        if self._session and self._session.is_active:
            self._session.write(data)

    def _on_grid_resized(self, rows: int, cols: int) -> None:
        if self._session and self._session.is_active:
            self._session.resize(rows, cols)

    def _poll_output(self) -> None:
        if not self._session:
            return
        if not self._session.is_active:
            feed_left(self._session, lambda data: self._terminal.feed_bytes(data, render=False))
            self._session.close()
            self._session = None
            self._read_timer.stop()
            self._terminal.message("\n--- " + tr("Session ended") + " ---\n")
            self._tell_started(False)
            return

        # Everything the shell wrote, drawn once; a flood: again at once.
        taken, more = drain_output(
            self._session, lambda data: self._terminal.feed_bytes(data, render=False))
        if taken:
            self._terminal.render()
        self._follow_local_folder(bool(taken))
        session = self._session
        if session is not None and session.is_active and not getattr(session, "_starting", False) \
                and getattr(session, "_start_error", None) is None:
            self._tell_started(True)
        self._read_timer.setInterval(POLL_BUSY_INTERVAL_MS if more else POLL_INTERVAL_MS)

    def deleteLater(self) -> None:  # noqa: N802 - Qt override
        """Its Python side kept until Qt has deleted it (ui.qt_lifetime)."""
        from ui.qt_lifetime import keep_until_destroyed

        keep_until_destroyed(self)
        super().deleteLater()

    def shutdown(self) -> None:
        self._closed = True  # (a connect still running gives its connection back)
        if self._btn_pin.isChecked():
            self._btn_pin.setChecked(False)
        self._read_timer.stop()
        if self._session:
            self._session.close()
            self._session = None
        self._release_refs()

    # -- a dragged pane dropped here ------------------------------------------------

    def dragEnterEvent(self, event) -> None:  # noqa: N802 - Qt override
        if not self._pane_drop.enter(event):
            event.ignore()

    def dragMoveEvent(self, event) -> None:  # noqa: N802 - Qt override
        if not self._pane_drop.move(event):
            event.ignore()

    def dragLeaveEvent(self, event) -> None:  # noqa: N802 - Qt override
        self._pane_drop.leave()
        super().dragLeaveEvent(event)

    def dropEvent(self, event) -> None:  # noqa: N802 - Qt override
        pane_drop = self._pane_drop.drop(event)
        if pane_drop is None:
            event.ignore()
            return
        source_id, zone = pane_drop
        self.pane_drop_requested.emit(source_id, self, zone)
        log.info("Pane drop: zone=%s onto terminal %s", zone, self._label_text)

    def mousePressEvent(self, event):
        self.pane_focused.emit()
        super().mousePressEvent(event)

    def focusInEvent(self, event):
        self.pane_focused.emit()
        super().focusInEvent(event)
