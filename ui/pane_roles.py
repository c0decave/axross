"""The source and the target pane change only by the user's hand.

The source (the active pane) and the target change through what the user
does: a click into a pane, the pointer moved into one and resting there
(Edit > Settings > General > Activate a pane), Tab, the keyboard commands,
◎ in a pane's header. Not through what the window or the desktop does by
itself - which is how the roles changed "after a while of not using
axross" (the user):

* The window getting the focus back - from another program, a dialog, a
  menu, a locked screen - hands the keyboard to the widget that had it
  (``ActiveWindowFocusReason``, ``PopupFocusReason``). That widget may sit
  in a pane that is not the source: hover activation does not move the
  keyboard out of a text field. Its pane became the source.
* Qt moves the keyboard on when the focused widget is hidden - a pane
  closed or sent to another workspace, a terminal closed - with a Tab
  reason but without a Tab key. The pane it lands in became the source.
* The pointer "enters" a pane without moving: the desktop reports an enter
  when the screen is unlocked, a window or notification above goes away,
  a grab ends. The pane under the resting pointer became the source half
  a second later - also in a window the user was not working in.

So a focus counts only when :func:`user_focus` says so, and the hover
activation only for a pointer moved into the pane while its window is
active, by a user at work (:func:`hover_may_start`): input in an axross
window within IDLE_SECONDS before. A pointer that entered otherwise arms
the pane at its first move when the user was at work then; after an idle
time only crossing into a pane again does.

The clock watches the windows the panes are shown in (their QWindow, which
gets every key press and pointer move before a widget does), not the whole
application: a Python filter on every event of the program costs time on
each of them.
"""

from __future__ import annotations

import logging
import time
import weakref

from PyQt6 import sip
from PyQt6.QtCore import QEvent, QObject, Qt

log = logging.getLogger(__name__)

#: A pane entered this soon after a pointer move in its window was crossed
#: into by the moving pointer.
MOTION_SECONDS = 0.15
#: A Tab focus this soon after a Tab key press came from that key.
KEY_SECONDS = 0.5
#: Without input in the window for this long the user is not at work in it:
#: a pointer that "enters" a pane then does not arm the hover activation.
IDLE_SECONDS = 5.0
#: A key pressed this recently in a shell: the user is typing there, and
#: hovering a pane does not take the keyboard out of it.
TYPING_SECONDS = 1.0

_NOT_USER = (
    Qt.FocusReason.ActiveWindowFocusReason,
    Qt.FocusReason.PopupFocusReason,
    Qt.FocusReason.MenuBarFocusReason,
)
_TAB_REASONS = (Qt.FocusReason.TabFocusReason, Qt.FocusReason.BacktabFocusReason)
_TAB_KEYS = (Qt.Key.Key_Tab, Qt.Key.Key_Backtab)


class _InputClock(QObject):
    """When the user last moved the pointer, pressed a key (a shortcut's
    too) or a button in any watched axross window - one clock for all of
    them; and the panes whose hover waits for a pointer move."""

    def __init__(self) -> None:
        super().__init__()
        self.last_input = float("-inf")
        self.last_motion = float("-inf")
        self.last_key = None
        self.last_key_at = float("-inf")
        self._windows: weakref.WeakSet = weakref.WeakSet()
        #: pane -> whether the user was at work when it was entered
        self._waiting: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()

    # -- what the user did ----------------------------------------------------

    def note_motion(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        self.last_motion = self.last_input = now
        if self._waiting:
            self._arm_waiting()

    def note_key(self, key, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        self.last_input = self.last_key_at = now
        self.last_key = key

    def note_press(self, now: float | None = None) -> None:
        self.last_input = time.monotonic() if now is None else now

    def eventFilter(self, obj, event) -> bool:  # noqa: N802 - Qt override
        kind = event.type()
        if kind == QEvent.Type.MouseMove:
            if event.spontaneous():
                self.note_motion()
        elif kind in (QEvent.Type.KeyPress, QEvent.Type.ShortcutOverride):
            # (a key that triggers a shortcut - F5, Ctrl+... - never comes as a
            # KeyPress: Qt's shortcut map takes it; its ShortcutOverride does)
            if event.spontaneous():
                self.note_key(event.key())
        elif kind in (QEvent.Type.MouseButtonPress, QEvent.Type.Wheel):
            if event.spontaneous():
                self.note_press()
        return False

    # -- the windows watched --------------------------------------------------

    def watch(self, widget) -> None:
        """Watch the window *widget* is shown in (idempotent)."""
        try:
            handle = widget.window().windowHandle()
        except RuntimeError:  # deleted meanwhile
            return
        if handle is None or handle in self._windows:
            return
        handle.installEventFilter(self)
        self._windows.add(handle)

    # -- hover waiting for a move ---------------------------------------------

    def wait_for_motion(self, pane, at_work: bool) -> None:
        self._waiting[pane] = at_work

    def forget(self, pane) -> None:
        self._waiting.pop(pane, None)

    def waiting(self, pane) -> bool:
        return pane in self._waiting

    def _arm_waiting(self) -> None:
        for pane, at_work in list(self._waiting.items()):
            if sip.isdeleted(pane):
                self._waiting.pop(pane, None)
                continue
            if not pane.underMouse() or not window_active(pane):
                # (entered before its window became active - focus follows
                # the mouse, raise on hover, from a detached axross window:
                # the first move once the window is active counts)
                continue
            self._waiting.pop(pane, None)
            if at_work:
                pane.start_hover_timer()
            else:
                log.debug("Hover activation: a pane entered without the user at work "
                          "stays as it is until the pointer crosses into it again")


_CLOCK: _InputClock | None = None


def clock() -> _InputClock:
    global _CLOCK
    if _CLOCK is None or sip.isdeleted(_CLOCK):
        _CLOCK = _InputClock()
    return _CLOCK


def watch(widget) -> None:
    clock().watch(widget)


def window_active(widget) -> bool:
    """Whether *widget*'s window is the one the user works in."""
    try:
        return widget.window().isActiveWindow()
    except RuntimeError:
        return False


def user_focus(reason: Qt.FocusReason) -> bool:
    """Whether a focus with *reason* is the user's choice of a pane: not
    the window getting the focus back, a menu or popup closing, nor Qt
    moving the keyboard on from a hidden widget (a Tab focus without a
    Tab key)."""
    if reason in _NOT_USER:
        return False
    if reason in _TAB_REASONS:
        c = clock()
        return c.last_key in _TAB_KEYS and time.monotonic() - c.last_key_at <= KEY_SECONDS
    return True


def hover_may_start(pane) -> str:
    """What a pointer entering *pane* does to the hover activation:
    ``"start"`` (it moved into it in the active window), ``"wait"`` (start
    at its first move: the user was at work - input in any watched axross
    window within IDLE_SECONDS), ``"idle"`` (the user was not: only
    crossing into it again starts it) or ``"inactive"`` (its window is not
    the active one yet: start at the first move once it is - focus follows
    the mouse, a window raised on hover, a pointer from a detached axross
    window). A window deactivated while the screen was locked and active
    again when the pointer has moved counts as the last case."""
    if not window_active(pane):
        return "inactive"
    c = clock()
    now = time.monotonic()
    if now - c.last_motion <= MOTION_SECONDS:
        return "start"
    return "wait" if now - c.last_input <= IDLE_SECONDS else "idle"


def keyboard_may_follow(target) -> bool:
    """Whether hover activation of *target* (a file or terminal pane) takes
    the keyboard: only from another pane's file list or another shell's
    screen - never out of a text field (a path bar, a filter, a dialog)."""
    from PyQt6.QtWidgets import QAbstractItemView, QApplication

    from ui.file_pane import FilePaneWidget
    from ui.terminal_pane import TerminalPaneWidget
    from ui.terminal_widget import TerminalEmulator

    focused = QApplication.focusWidget()
    if focused is None or focused is target or target.isAncestorOf(focused):
        return False
    owner = focused.parentWidget()
    while owner is not None and not isinstance(owner, (FilePaneWidget, TerminalPaneWidget)):
        owner = owner.parentWidget()
    # Never from a widget being typed in, whichever it is: the rest of what
    # the user types - Up and Enter meant for a file list, a command's Enter
    # or Delete - would go to the pane the pointer drifted onto (a remote
    # shell then ran its last command; release review 2 of 0.15.189, M1).
    if time.monotonic() - clock().last_key_at <= TYPING_SECONDS:
        return False
    if isinstance(owner, FilePaneWidget):
        return isinstance(focused, QAbstractItemView) or isinstance(
            focused.parentWidget(), QAbstractItemView)
    if isinstance(owner, TerminalPaneWidget):
        return isinstance(focused, TerminalEmulator)
    return False
