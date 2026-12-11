"""Terminal widget — interactive SSH shell or local terminal in a dock."""

from __future__ import annotations

import atexit
import codecs
import logging
import math
import os
import select
import signal
import struct
import sys
import threading
import time
import weakref
from itertools import chain, islice
from pathlib import Path
from typing import TYPE_CHECKING

from PyQt6.QtCore import QCoreApplication, QEvent, QSocketNotifier, Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtGui import (
    QColor,
    QDragLeaveEvent,
    QFont,
    QFontMetricsF,
    QKeyEvent,
    QKeySequence,
    QTextCharFormat,
    QTextCursor,
    QTextLayout,
)
from PyQt6.QtWidgets import (
    QComboBox,
    QDockWidget,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core import shell_history as SH
from core import shell_start as TS
from core import vt_screen as VT
from core.i18n import tr
from core.vt_screen import DEFAULT_SCROLLBACK, MAX_ROWS, VTScreen
from ui.pane_drag import PANE_MIME_TYPE
from ui.icon_provider import set_window_icon

if TYPE_CHECKING:
    import paramiko

log = logging.getLogger(__name__)

#: Smallest grid the widget reports to the pty: shells misbehave below it.
MIN_GRID_COLS = 20
MIN_GRID_ROWS = 5


#: A terminal's output poll: every POLL_INTERVAL_MS while the shell is
#: quiet, at once again (POLL_BUSY_INTERVAL_MS) while it has more output
#: than one poll took in. One poll reads in pieces of OUTPUT_READ_BYTES,
#: never waiting, and stops after OUTPUT_POLL_BUDGET_S: a flood stays in
#: the pty (the writer waits) and the window keeps answering in between.
POLL_INTERVAL_MS = 50
POLL_BUSY_INTERVAL_MS = 0
OUTPUT_READ_BYTES = 16 * 1024
OUTPUT_POLL_BUDGET_S = 0.025
#: What is read is fed to the screen in pieces of at most OUTPUT_FEED_BYTES
#: (plain output: ~8 % more CPU than whole 16 KiB pieces),
#: smaller (down to OUTPUT_FEED_MIN_BYTES) while a piece takes more than a
#: quarter of the poll's budget, and what the budget has no room for waits
#: for the next poll. An erase or a scroll of the whole screen costs rows x
#: cols for 4 to 6 bytes: 16 KiB of ``ESC[999S`` at once held the window
#: 0.5 s at 250 x 70 and 12 s at the largest grid (release review 0.15.187 F2).
OUTPUT_FEED_BYTES = 256
OUTPUT_FEED_MIN_BYTES = 64

#: Input for a local shell that the pty does not take at once (a paste
#: while the shell is busy) waits in a queue of at most this many bytes;
#: it goes out whenever the pty takes more, PTY_WRITE_CHUNK at a time.
#: The window never waits for the shell to read.
PTY_WRITE_QUEUE_CAP = 16 * 1024 * 1024
PTY_WRITE_CHUNK = 64 * 1024

#: Per session: what a poll read but had no time to feed, and the size of
#: the pieces it was fed in.
_FEED_LEFT: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_FEED_PIECE: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


def _next_piece(piece: int, fed: int, took: float, budget: float) -> int:
    """The size of the next piece after *fed* bytes took *took* seconds."""
    target = budget / 4
    if took > target:
        return max(OUTPUT_FEED_MIN_BYTES, min(piece, int(fed * target / took)))
    if took < target / 4 and fed >= piece:
        return min(OUTPUT_FEED_BYTES, piece * 2)
    return piece


def drain_output(session, feed, *, budget_s: float | None = None) -> tuple[int, bool]:
    """Hand what *session* has ready to *feed* (bytes), piece by piece,
    without waiting: until nothing is ready or *budget_s* (default
    OUTPUT_POLL_BUDGET_S) is spent. Returns (bytes fed, more may be
    waiting). A session without ``read_ready`` (an extension's own, an
    older one) is read with ``read()``. What was read is fed in pieces
    (OUTPUT_FEED_BYTES); what the budget leaves is fed first next time."""
    budget = OUTPUT_POLL_BUDGET_S if budget_s is None else budget_s
    ready = getattr(session, "read_ready", None)
    read = (lambda: ready(OUTPUT_READ_BYTES)) if callable(ready) else session.read
    try:
        data = _FEED_LEFT.pop(session, b"")
        piece = _FEED_PIECE.get(session, OUTPUT_FEED_BYTES)
        keep = True
    except TypeError:  # (a session that cannot be a weak key: fed whole)
        data, piece, keep = b"", OUTPUT_FEED_BYTES, False
    taken = 0
    deadline = time.perf_counter() + budget
    while True:
        if not data:
            data = read()
            if not data:
                if keep:
                    _FEED_PIECE[session] = piece
                return taken, False
        if keep:
            part, data = data[:piece], data[piece:]
        else:
            part, data = data, b""
        started = time.perf_counter()
        feed(part)
        now = time.perf_counter()
        taken += len(part)
        piece = _next_piece(piece, len(part), now - started, budget)
        if now >= deadline:
            if keep:
                if data:
                    _FEED_LEFT[session] = data
                _FEED_PIECE[session] = piece
            return taken, True


def feed_left(session, feed) -> int:
    """Feed what an earlier poll of *session* read and had no time for (a
    session that ended: its last output is shown before it is closed)."""
    try:
        data = _FEED_LEFT.pop(session, b"")
    except TypeError:
        return 0
    if data:
        feed(data)
    return len(data)


# OpSec: what a freshly started shell keeps of its history - Off, Session
# only or Full (core.shell_history, docs/OPSEC.md). The Off script is what
# every remote shell got before 0.15.186; telnet's automation shell
# (core.telnet_client._setup_prompt) keeps sending its own, Off.
_SHELL_HISTORY_SUPPRESSION_SCRIPT = SH.script(SH.OFF)


# Terminal colour themes — keys go to setStyleSheet on the
# TerminalEmulator. Add new themes here and they appear in the
# "Theme" menu automatically.
TERMINAL_THEMES: dict[str, dict[str, str]] = {
    "Dark": {"bg": "#1e1e1e", "fg": "#d4d4d4", "sel": "#264f78"},
    "Solarized-Dark": {"bg": "#002b36", "fg": "#93a1a1", "sel": "#073642"},
    "Solarized-Light": {"bg": "#fdf6e3", "fg": "#586e75", "sel": "#eee8d5"},
    "Hacker": {"bg": "#000000", "fg": "#00ff00", "sel": "#005500"},
    "Amber": {"bg": "#1a0f00", "fg": "#ffb000", "sel": "#553c00"},
    "Light": {"bg": "#ffffff", "fg": "#000000", "sel": "#cce4ff"},
}
DEFAULT_TERMINAL_THEME = "Dark"

#: The 16 colours of a shell's ``ls``, prompt and ``git diff`` (SGR 30-37,
#: 90-97 and their backgrounds): the Tango palette of GNOME Terminal, VTE
#: and many others - readable on a dark and a light background.
TERMINAL_PALETTE_16 = (
    "#2e3436", "#cc0000", "#4e9a06", "#c4a000", "#3465a4", "#75507b", "#06989a", "#d3d7cf",
    "#555753", "#ef2929", "#8ae234", "#fce94f", "#729fcf", "#ad7fa8", "#34e2e2", "#eeeeec",
)


def palette_rgb(index: int) -> tuple[int, int, int]:
    """Colour *index* (0-255) of the xterm 256-colour palette: the 16 above,
    the 6 x 6 x 6 cube (16-231), the 24 greys (232-255)."""
    index = max(0, min(255, int(index)))
    if index < 16:
        value = int(TERMINAL_PALETTE_16[index][1:], 16)
        return value >> 16, (value >> 8) & 0xFF, value & 0xFF
    if index < 232:
        index -= 16
        levels = (0, 95, 135, 175, 215, 255)
        return levels[index // 36], levels[(index // 6) % 6], levels[index % 6]
    grey = 8 + 10 * (index - 232)
    return grey, grey, grey


def colour_rgb(colour: int, *, bold: bool = False) -> tuple[int, int, int] | None:
    """The RGB of a cell colour (core.vt_screen): None for the default; bold
    makes the 8 basic colours bright (xterm's boldColors)."""
    if not colour:
        return None
    if colour & VT.TRUECOLOR:
        return (colour >> 16) & 0xFF, (colour >> 8) & 0xFF, colour & 0xFF
    index = colour - 1
    if bold and index < 8:
        index += 8
    return palette_rgb(index)

# Per-zoom step in points. Ctrl+= grows the font, Ctrl+- shrinks,
# Ctrl+0 resets. Caps below stop the user from accidentally
# zooming the widget into uselessness.
FONT_ZOOM_STEP = 1
FONT_MIN_PT = 6
FONT_MAX_PT = 28
FONT_DEFAULT_PT = 10

#: Output is drawn at most once per RENDER_INTERVAL_MS (about 60 times a
#: second), and after a drawing that took longer, not before the same time
#: again has passed: a flood leaves the window at least half of its time.
#: The first drawing after a quiet spell is at once (an echo, a prompt).
RENDER_INTERVAL_MS = 16
#: From this many new lines on, one drawing sets the whole text anew:
#: QPlainTextEdit inserts thousands of lines (and drops as many from the
#: top) slower than it lays out a fresh document.
RENDER_REPLACE_LINES = 2000
#: A drawing gives at most this many colour runs of the scrollback their
#: formats (the newest lines first); older lines get theirs when they are
#: scrolled into view. 5000 lines of 128 runs at once were ~0.4 s of the
#: window's CPU, and a host forces such a drawing per frame by leaving the
#: alternate screen (release review 0.15.187 F1).
PAINT_RUNS_AT_ONCE = 4096


def on_macos() -> bool:
    return sys.platform == "darwin"


def _shell_ctrl() -> Qt.KeyboardModifier:
    """The modifier of the key labelled Ctrl / Control. Qt reports it as
    MetaModifier on macOS, where ControlModifier is Command."""
    return Qt.KeyboardModifier.MetaModifier if on_macos() else Qt.KeyboardModifier.ControlModifier


def _app_modifiers() -> Qt.KeyboardModifier:
    """Alt and the platform's command key (Command on macOS, Super
    elsewhere): their combinations belong to the application."""
    command = (
        Qt.KeyboardModifier.ControlModifier if on_macos() else Qt.KeyboardModifier.MetaModifier
    )
    return Qt.KeyboardModifier.AltModifier | command


def _is_copy_or_paste(event: QKeyEvent) -> bool:
    return event.matches(QKeySequence.StandardKey.Copy) or event.matches(
        QKeySequence.StandardKey.Paste
    )

# What a key sends to the host, as xterm sends it.
_CURSOR_KEYS: dict[int, bytes] = {
    Qt.Key.Key_Up: b"\x1b[A",
    Qt.Key.Key_Down: b"\x1b[B",
    Qt.Key.Key_Right: b"\x1b[C",
    Qt.Key.Key_Left: b"\x1b[D",
    Qt.Key.Key_Home: b"\x1b[H",
    Qt.Key.Key_End: b"\x1b[F",
}
#: The cursor keys while the host asked for application mode (?1h).
_CURSOR_KEYS_APPLICATION: dict[int, bytes] = {
    key: b"\x1bO" + seq[2:] for key, seq in _CURSOR_KEYS.items()
}
_EDIT_KEYS: dict[int, bytes] = {
    Qt.Key.Key_Delete: b"\x1b[3~",
    Qt.Key.Key_PageUp: b"\x1b[5~",
    Qt.Key.Key_PageDown: b"\x1b[6~",
    # CR, as a terminal's Enter key sends it: the pty turns it into a
    # line end for a cooked read (ICRNL), a raw read (fzf, nano, a curses
    # menu) takes it as Enter - LF would be Ctrl+J there.
    Qt.Key.Key_Return: b"\r",
    Qt.Key.Key_Enter: b"\r",
    Qt.Key.Key_Backspace: b"\x7f",
    Qt.Key.Key_Tab: b"\t",
    Qt.Key.Key_Escape: b"\x1b",
}
#: The editing keys xterm sends as CSI <n> ~, by <n>: with a modifier
#: they become CSI <n> ; <modifier> ~.
_TILDE_KEYS: dict[int, int] = {
    Qt.Key.Key_Delete: 3,
    Qt.Key.Key_PageUp: 5,
    Qt.Key.Key_PageDown: 6,
}
_FUNCTION_KEYS: dict[int, bytes] = {
    Qt.Key.Key_F1: b"\x1bOP",
    Qt.Key.Key_F2: b"\x1bOQ",
    Qt.Key.Key_F3: b"\x1bOR",
    Qt.Key.Key_F4: b"\x1bOS",
    Qt.Key.Key_F5: b"\x1b[15~",
    Qt.Key.Key_F6: b"\x1b[17~",
    Qt.Key.Key_F7: b"\x1b[18~",
    Qt.Key.Key_F8: b"\x1b[19~",
    Qt.Key.Key_F9: b"\x1b[20~",
    Qt.Key.Key_F10: b"\x1b[21~",
    Qt.Key.Key_F11: b"\x1b[23~",
    Qt.Key.Key_F12: b"\x1b[24~",
}


def _answer(session, data: bytes) -> None:
    """*data*, the terminal's own answer, to *session*: as an answer where
    the session tells answers from typing (a remote shell's login), else as
    input."""
    answer = getattr(session, "answer", None)
    (answer if callable(answer) else session.write)(data)


def cursor_rest(terminal: "TerminalEmulator") -> str:
    """The text of *terminal*'s cursor line from the cursor on: Apply now
    refuses unless it is blank."""
    try:
        return terminal.screen.cursor_rest()
    except Exception:  # noqa: BLE001 - not known: Apply now refuses
        log.debug("terminal: no cursor line", exc_info=True)
        return "?"


def program_in_front(session) -> bool | None:
    """*session*'s ``program_in_front()`` (a local pty), else None - not
    known (a remote shell, none): see TerminalEmulator.program_in_front."""
    ask = getattr(session, "program_in_front", None)
    if not callable(ask):
        return None
    try:
        return ask()
    except Exception:  # noqa: BLE001 - not known
        return None


def cursor_line(terminal: "TerminalEmulator") -> str:
    """The text of *terminal*'s cursor line up to the cursor: what Apply now
    checks for a shell's prompt."""
    try:
        return terminal.screen.cursor_text()
    except Exception:  # noqa: BLE001 - no line: Apply now refuses
        log.debug("terminal: no cursor line", exc_info=True)
        return ""


class TerminalEmulator(QPlainTextEdit):
    """Terminal widget: shows a :class:`core.vt_screen.VTScreen`.

    Output goes into the screen (``feed_bytes`` / ``append_output``), the
    widget shows its scrollback and its rows and puts the caret on its
    cursor. The grid is as large as the widget: ``grid_resized(rows,
    cols)`` tells the owner, which passes it on to the pty. Supports live
    font-size zoom (Ctrl+=, Ctrl+-, Ctrl+0) and a pluggable theme (see
    :data:`TERMINAL_THEMES`).
    """

    data_ready = pyqtSignal(bytes)
    #: The terminal's own answers to the host (a cursor report) when
    #: :attr:`answers_apart` is set - else they go out on ``data_ready``. A
    #: remote shell's automatic login must not take them for typing.
    answer_ready = pyqtSignal(bytes)
    answers_apart = False
    #: The grid changed size (rows, cols): the pty must follow.
    grid_resized = pyqtSignal(int, int)

    def __init__(self, parent: QWidget | None = None, theme: str = DEFAULT_TERMINAL_THEME):
        super().__init__(parent)
        font = QFont("Monospace", FONT_DEFAULT_PT)
        font.setStyleHint(QFont.StyleHint.Monospace)
        self.setFont(font)
        self.setReadOnly(False)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setUndoRedoEnabled(False)

        # Styling — picked from the theme map; fall back to "Dark"
        # if a profile referenced a theme we no longer ship.
        self._theme_name = theme if theme in TERMINAL_THEMES else DEFAULT_TERMINAL_THEME
        self._apply_theme(self._theme_name)

        # Search-in-scrollback overlay (built lazily on first Ctrl+Shift+F)
        self._search_bar = None
        # Qt drops blocks from the top past this: the screen's scrollback
        # plus its rows always fit.
        self.setMaximumBlockCount(DEFAULT_SCROLLBACK + MAX_ROWS + 1)
        #: Colours as in the shell (core.shell_start), and Alt+letter as Meta:
        #: Settings > Terminal (apply_terminal_settings).
        self._colours = TS.shell_colours()
        self._alt_meta = TS.alt_is_meta()
        #: The text format of each cell attribute shown (the theme's).
        self._formats: dict[int, QTextCharFormat] = {}
        #: The block after the scrollback's lines as of the last drawing, and
        #: whether that drawing left older lines without their colours
        #: (PAINT_RUNS_AT_ONCE): those are coloured when scrolled into view.
        self._history_end = 0
        self._history_lazy = False
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._screen = VTScreen(80, 24)
        # What the document shows: which screen, how much of its
        # scrollback, how many screen rows at the end, which mode.
        self._shown: tuple | None = None
        # The document is a view of the screen: an edit that _render did not
        # make (a drag that moves the selection out, a cut) is drawn over.
        self._rendering = False
        self._redraw_timer = QTimer(self)
        self._redraw_timer.setSingleShot(True)
        self._redraw_timer.setInterval(0)
        self._redraw_timer.timeout.connect(lambda: self._render(full=True))
        # Output drawings at most every RENDER_INTERVAL_MS (request_render).
        self._render_pending = False
        self._render_ready_at = 0.0
        self._frame_timer = QTimer(self)
        self._frame_timer.setSingleShot(True)
        self._frame_timer.timeout.connect(self.flush_render)
        self.document().contentsChange.connect(self._on_contents_change)
        self.verticalScrollBar().valueChanged.connect(self._paint_visible)
        from ui.terminal_display import apply_default

        apply_default(self)  # (Display > Use for New Shells)
        self._render(full=True)

    @property
    def screen(self) -> VTScreen:
        return self._screen

    def attach_screen(self, screen: VTScreen) -> None:
        """Show *screen* (a dock tab's) from now on, at this widget's size."""
        self._screen = screen
        rows, cols = self.grid_size()
        screen.resize(cols, rows)
        self._render(full=True)

    def grid_size(self) -> tuple[int, int]:
        """(rows, cols) of text that fit into the visible area."""
        metrics = QFontMetricsF(self.font())
        margin = 2 * self.document().documentMargin()
        viewport = self.viewport()
        cell_w = max(1.0, metrics.horizontalAdvance("M"))
        # QPlainTextEdit lays each line out on whole pixels (16 px for a
        # 15.1 px font): rows of the font's spacing made the grid two rows
        # taller than the view - the shell's last rows hidden, a scrollbar
        # on a screen with nothing to scroll (the user: "scroll up and down
        # do not work cleanly"). From the font, never from a line of text:
        # a first line in another script (Devanagari, an emoji) is laid out
        # in another font, of another height.
        cell_h = max(1.0, math.ceil(metrics.lineSpacing()))
        cols = int((viewport.width() - margin) // cell_w)
        rows = int((viewport.height() - margin) // cell_h)
        return max(MIN_GRID_ROWS, rows), max(MIN_GRID_COLS, cols)

    def _update_grid(self) -> None:
        rows, cols = self.grid_size()
        if (rows, cols) != (self._screen.rows, self._screen.cols):
            self._screen.resize(cols, rows)
            self._render(full=True)
            self.grid_resized.emit(rows, cols)

    def resizeEvent(self, event):  # noqa: N802 — Qt
        """Re-pin the search bar to the top-right corner whenever the
        emulator resizes — without this, dragging the dock wider while
        the bar is open leaves it glued to the OLD right edge."""
        super().resizeEvent(event)
        self._update_grid()
        if self._search_bar is not None and self._search_bar.isVisible():
            self._search_bar._reposition()  # noqa: SLF001

    # ------------------------------------------------------------------
    # Theme + font zoom
    # ------------------------------------------------------------------

    def _apply_theme(self, name: str) -> None:
        """Swap the colour theme. ``name`` falls back to "Dark" when
        unknown so a stale profile reference can't blank the widget."""
        spec = TERMINAL_THEMES.get(name) or TERMINAL_THEMES[DEFAULT_TERMINAL_THEME]
        self._theme_name = name if name in TERMINAL_THEMES else DEFAULT_TERMINAL_THEME
        self.setStyleSheet(
            f"QPlainTextEdit {{ background-color: {spec['bg']}; "
            f"color: {spec['fg']}; "
            f"selection-background-color: {spec['sel']}; }}"
        )
        # Reverse video and dim are made of the theme's colours.
        self._formats = {}

    def set_theme(self, name: str) -> None:
        """Public theme-switch entry point used by the dock toolbar
        and by :meth:`_TerminalTab` profile-restore logic."""
        self._apply_theme(name)
        if self._shown is not None:
            self._render(full=True)

    @property
    def shows_colours(self) -> bool:
        """The shell's colours are shown (Settings > Terminal)."""
        return self._colours

    def apply_terminal_settings(self) -> None:
        """Take Settings > Terminal's switches (colours, Alt as Meta) now."""
        colours, self._alt_meta = TS.shell_colours(), TS.alt_is_meta()
        if colours != self._colours:
            self._colours = colours
            self._render(full=True)

    def char_format(self, attr: int) -> QTextCharFormat:
        """The text format of a cell attribute (core.vt_screen) in this
        theme: its colours (bold: the bright ones of the 8 basic colours),
        reverse video, dim, hidden, bold, italic, underline, strike-through."""
        fmt = self._formats.get(attr)
        if fmt is not None:
            return fmt
        spec = TERMINAL_THEMES[self._theme_name]
        flags = VT.attr_flags(attr)
        bold = bool(flags & VT.BOLD)
        fg = colour_rgb(VT.attr_fg(attr), bold=bold)
        bg = colour_rgb(VT.attr_bg(attr))
        if flags & VT.REVERSE:
            theme_fg, theme_bg = (QColor(spec[k]) for k in ("fg", "bg"))
            fg, bg = (bg or (theme_bg.red(), theme_bg.green(), theme_bg.blue()),
                      fg or (theme_fg.red(), theme_fg.green(), theme_fg.blue()))
        if flags & VT.DIM:
            base = fg or QColor(spec["fg"]).getRgb()[:3]
            ground = bg or QColor(spec["bg"]).getRgb()[:3]
            fg = tuple((a + b) // 2 for a, b in zip(base, ground))
        if flags & VT.HIDDEN:
            fg = bg or QColor(spec["bg"]).getRgb()[:3]
        fmt = QTextCharFormat()
        if fg is not None:
            fmt.setForeground(QColor(*fg))
        if bg is not None:
            fmt.setBackground(QColor(*bg))
        if bold:
            fmt.setFontWeight(QFont.Weight.Bold)
        if flags & VT.ITALIC:
            fmt.setFontItalic(True)
        if flags & VT.UNDERLINE:
            fmt.setFontUnderline(True)
        if flags & VT.STRIKE:
            fmt.setFontStrikeOut(True)
        if len(self._formats) > 4096:
            self._formats.clear()  # (a host cycling through 24-bit colours)
        self._formats[attr] = fmt
        return fmt

    @property
    def theme_name(self) -> str:
        return self._theme_name

    def zoom_font(self, delta_pt: int) -> None:
        """Adjust the terminal font size by ``delta_pt`` points. Bounds
        below stop runaway Ctrl+= from making the widget unreadable."""
        font = self.font()
        new_pt = max(FONT_MIN_PT, min(FONT_MAX_PT, font.pointSize() + delta_pt))
        if new_pt == font.pointSize():
            return
        font.setPointSize(new_pt)
        self.setFont(font)
        self._update_grid()

    def reset_font(self) -> None:
        font = self.font()
        font.setPointSize(FONT_DEFAULT_PT)
        self.setFont(font)
        self._update_grid()

    # ------------------------------------------------------------------
    # Search in scrollback (Ctrl+F)
    # ------------------------------------------------------------------

    def _toggle_search_bar(self) -> None:
        """Lazily build a small in-pane search bar. Re-pressing Ctrl+F
        toggles its visibility; Esc inside the bar dismisses it."""
        if self._search_bar is None:
            self._search_bar = _TerminalSearchBar(self, self)
        if self._search_bar.isVisible():
            self._search_bar.hide()
            self.setFocus()
        else:
            self._search_bar.show()
            self._search_bar.focus_input()

    def feed_bytes(self, data: bytes, *, render: bool = True) -> None:
        """Output of the host as it arrived: a UTF-8 character split
        between two reads is decoded whole. *render* as in append_output."""
        self.append_output(self._decoder.decode(data), render=render)

    def append_output(self, text: str, *, render: bool = True) -> None:
        """Interpret *text* (decoded host output) and show the result -
        with *render* False only on the screen, until render(): a poll that
        took several pieces draws once. Answers the host asked for (a
        cursor report) go out at once - on ``answer_ready`` with
        :attr:`answers_apart`, else on ``data_ready`` like typed input."""
        self._screen.feed(text)
        replies = self._screen.take_replies()
        if replies:
            (self.answer_ready if self.answers_apart else self.data_ready).emit(replies)
        if render:
            self.request_render()

    def render(self) -> None:
        """Show what the screen took in since the last drawing (at most
        RENDER_INTERVAL_MS after it, see :meth:`request_render`)."""
        self.request_render()

    def request_render(self) -> None:
        """Draw the screen now, or - within RENDER_INTERVAL_MS of the last
        output drawing (or as long as that one took) - once when that time
        is over: a flood is drawn about 60 times a second, not once per
        piece. Reading the text (toPlainText, textCursor, find) draws
        what is pending first."""
        if self._frame_timer.isActive():
            self._render_pending = True
            return
        wait = self._render_ready_at - time.monotonic()
        if wait > 0:
            self._render_pending = True
            self._frame_timer.start(max(1, int(wait * 1000 + 0.999)))
            return
        self._throttled_render()

    def flush_render(self) -> None:
        """Draw a pending output drawing now (nothing when none is)."""
        self._frame_timer.stop()
        if self._render_pending:
            self._throttled_render()

    def _throttled_render(self) -> None:
        started = time.monotonic()
        self._render()
        ended = time.monotonic()
        self._render_ready_at = ended + max(RENDER_INTERVAL_MS / 1000, ended - started)

    # Python callers see the drawn screen, never one a pending drawing lags.
    def toPlainText(self) -> str:  # noqa: N802 - Qt name
        self.flush_render()
        return super().toPlainText()

    def textCursor(self) -> QTextCursor:  # noqa: N802 - Qt name
        self.flush_render()
        return super().textCursor()

    def find(self, *args) -> bool:  # noqa: D102 - Qt's, after a pending drawing
        self.flush_render()
        return super().find(*args)

    def message(self, text: str) -> None:
        """A note of axross itself ("--- Session ended ---"): each line
        break starts a fresh line, whatever the cursor did before."""
        self.append_output(text.replace("\r\n", "\n").replace("\n", "\r\n"))

    def _on_contents_change(self, _position: int, _removed: int, _added: int) -> None:
        if not self._rendering:
            self._redraw_timer.start()

    # ------------------------------------------------------------------
    # Paste, drops, input methods: input for the host, never an edit
    # ------------------------------------------------------------------

    @staticmethod
    def _has_plain_text(source) -> bool:
        # Not hasText(): in Qt 6 it is also true for URLs alone (files
        # dragged from a pane), and their text is a file:// URL.
        if source is None:
            return False
        if source.hasFormat(PANE_MIME_TYPE):
            # A dragged pane is never input for the host, whatever else the
            # drag carries; the terminal pane around this widget takes it.
            return False
        return any(fmt.split(";")[0].strip() == "text/plain" for fmt in source.formats())

    def canInsertFromMimeData(self, source) -> bool:  # noqa: N802 - Qt override
        return self._has_plain_text(source)

    def insertFromMimeData(self, source) -> None:  # noqa: N802 - Qt override
        """Paste (context menu, Ctrl+Shift+V, a middle click) and a text
        drop end here: the text goes to the host like typed input."""
        if self._has_plain_text(source):
            text = source.text()
            if text:
                self.data_ready.emit(self._paste_bytes(text))

    def _paste_bytes(self, text: str) -> bytes:
        """*text* as a paste goes to the host: between ESC[200~ and
        ESC[201~ while it asked for bracketed paste (the shell then inserts
        it as one edit instead of running each line). The markers inside
        the text are dropped: a pasted ESC[201~ would end the paste early
        and the rest would run as typed."""
        if not self._screen.bracketed_paste:
            return text.encode("utf-8")
        while "\x1b[200~" in text or "\x1b[201~" in text:
            text = text.replace("\x1b[200~", "").replace("\x1b[201~", "")
        return b"\x1b[200~" + text.encode("utf-8") + b"\x1b[201~"

    def dropEvent(self, event) -> None:  # noqa: N802 - Qt override
        # Not QPlainTextEdit's drop: it moves the caret to the drop point
        # and, for a move within the widget, deletes the selection.
        mime = event.mimeData()
        if not self.canInsertFromMimeData(mime):
            event.ignore()
            return
        self.insertFromMimeData(mime)
        event.setDropAction(Qt.DropAction.CopyAction)
        event.accept()
        super().dragLeaveEvent(QDragLeaveEvent())  # clears the drop marker

    def inputMethodEvent(self, event) -> None:  # noqa: N802 - Qt override
        text = event.commitString()
        if text:
            self.data_ready.emit(text.encode("utf-8"))
        event.accept()

    #: Called with the right-click menu after its own entries - the pane
    #: holding this terminal adds Send to Workspace (ui.terminal_pane).
    context_menu_hook = None

    def _context_menu(self) -> QMenu:
        """Copy, Paste (to the host) and Select All - no Cut, Delete, Undo:
        the screen belongs to the host - then what context_menu_hook adds;
        Send to Workspace ▸ right after Select All (ui.menu_order)."""
        menu = QMenu(self)
        copy = menu.addAction(tr("Copy"))
        copy.setEnabled(self.textCursor().hasSelection())
        copy.triggered.connect(self.copy)
        paste = menu.addAction(tr("Paste"))
        paste.setEnabled(self.canPaste())
        paste.triggered.connect(self.paste)
        menu.addSeparator()
        select_all = menu.addAction(tr("Select All"))
        select_all.triggered.connect(self.selectAll)
        menu.addSeparator()
        # What the next shell started keeps of its history (this one keeps
        # what it was started with: its title / status says which).
        from ui.shell_history_menu import add_history_menu

        add_history_menu(menu)
        hook = self.context_menu_hook
        if hook is not None:
            hook(menu)
        from ui import menu_order

        return menu_order.install(menu, lead=3)

    def contextMenuEvent(self, event) -> None:  # noqa: N802 - Qt override
        menu = self._context_menu()
        menu.exec(event.globalPos())
        menu.deleteLater()

    # -- the caret is the shell's cursor ---------------------------------------
    # A click put Qt's text cursor - the caret drawn - where the mouse was;
    # only the next output (after a key) put it back on the shell's cursor.

    def place_caret(self) -> None:
        """Draw the caret on the screen's cursor (as _render leaves it) -
        not where a click put Qt's text cursor. A selection stays."""
        if self.textCursor().hasSelection() or self._shown is None:
            return
        screen = self._screen
        row, col = screen.cursor
        doc = self.document()
        rows = self._shown[3]
        block = doc.findBlockByNumber(doc.blockCount() - rows + row)
        if not block.isValid():
            return
        prefix = "".join(screen._grid[row][:col])  # noqa: SLF001 - text left of the cursor
        units = len(prefix.encode("utf-16-le", "surrogatepass")) // 2
        caret = QTextCursor(block)
        caret.setPosition(block.position() + min(units, max(0, block.length() - 1)))
        # (setTextCursor scrolls to the caret: a view scrolled back to read
        # stays where it is - a click, the focus, a hover moving in)
        bar = self.verticalScrollBar()
        value = bar.value()
        self.setTextCursor(caret)
        bar.setValue(value)

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt override
        # Shift+click extends from where the last click was (the caret went
        # back to the shell's cursor after it), as in a text field.
        anchor = getattr(self, "_click_anchor", None)
        if (event.button() == Qt.MouseButton.LeftButton and anchor is not None
                and event.modifiers() & Qt.KeyboardModifier.ShiftModifier):
            cursor = QTextCursor(self.document())
            cursor.setPosition(min(anchor, max(0, self.document().characterCount() - 1)))
            bar = self.verticalScrollBar()
            value = bar.value()
            self.setTextCursor(cursor)
            bar.setValue(value)
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().mouseReleaseEvent(event)
        if not self.textCursor().hasSelection():
            self._click_anchor = self.cursorForPosition(event.position().toPoint()).position()
        self.place_caret()  # a click without a drag: the caret back on the cursor

    def focusInEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().focusInEvent(event)
        self.place_caret()

    # -- scrolling (tests/test_shell_scroll.py) ---------------------------------
    # The view stays where the user scrolled back while output comes; a key
    # typed for the shell brings it to the bottom. Shift+PageUp / PageDown /
    # Home / End scroll the scrollback. On the alternate screen the wheel
    # sends Up / Down (xterm's alternateScroll); to a program that asked for
    # the mouse (?1000 ...) it sends wheel events - Shift+wheel scrolls.

    def _scrolled_back_line(self) -> int | None:
        """The line at the top of the view, counted from the first line the
        shell ever scrolled off, when the view is scrolled back on the
        normal screen; None when it is at the bottom (it follows)."""
        shown = self._shown
        bar = self.verticalScrollBar()
        if shown is None or shown[2] or bar.value() >= bar.maximum():
            return None
        history = self.document().blockCount() - shown[3]
        return shown[1] - history + bar.value()

    def _keep_view(self, line: int) -> None:
        """Put *line* (see _scrolled_back_line) at the top of the view again
        - the oldest line kept when it went with a full scrollback."""
        history = self.document().blockCount() - self._shown[3]
        first = self._screen.scrolled_total - history
        bar = self.verticalScrollBar()
        bar.setValue(max(0, min(bar.maximum(), line - first)))

    def scroll_to_bottom(self) -> None:
        bar = self.verticalScrollBar()
        bar.setValue(bar.maximum())

    def _scroll_key(self, key: int, mods) -> bool:
        """Shift+PageUp / PageDown / Home / End on the normal screen: the
        scrollback moves (a page is the rows less one); True when taken."""
        if mods != Qt.KeyboardModifier.ShiftModifier or self._screen.alternate:
            return False
        bar = self.verticalScrollBar()
        page = max(1, self._screen.rows - 1)
        moves = {
            Qt.Key.Key_PageUp: lambda: bar.setValue(bar.value() - page),
            Qt.Key.Key_PageDown: lambda: bar.setValue(bar.value() + page),
            Qt.Key.Key_Home: lambda: bar.setValue(0),
            Qt.Key.Key_End: lambda: bar.setValue(bar.maximum()),
        }
        move = moves.get(key)
        if move is None:
            return False
        move()
        return True

    #: Who is in front of the shell this widget shows, asked on every wheel
    #: event: a callable answering True (a program the shell started - less,
    #: vim, htop), False (the shell itself, at its prompt) or None (not
    #: known: a remote shell); set by the terminal's owner from its session's
    #: ``program_in_front()`` (a local pty: its foreground process group).
    program_in_front = None

    def _wheel_to_host(self) -> str:
        """Where the wheel goes: "report" (mouse reports to the host) or ""
        (this view's scrollback). Output can switch the mouse or the
        alternate screen on behind a shell's back (``cat`` of a hostile
        file): the wheel would then type at the prompt. So rules that need
        no guess at prompts:

        * on the main screen the wheel always scrolls here;
        * mouse reports only when the program asked for the mouse while its
          alternate screen was already shown (a later write than the one
          that switched it on: vim, htop - core.vt_screen.VTScreen.
          mouse_for_program), and never while a local shell is itself in
          front (its pty's foreground process group);
        * never Up / Down keys - not for ?1007 (alternate scroll) either:
          output can always split the screen switch and the mode across
          reads (pieces of OUTPUT_FEED_BYTES, padding, a slow server), and
          with ssh, su or a nested shell in front of a local pty Up keys
          recalled a command at the prompt (0.15.189's confirmation
          review). Hardly a program asks for ?1007; less, man and a vim
          without the mouse scroll this view."""
        screen = self._screen
        if not screen.alternate:
            return ""
        ask = self.program_in_front
        try:
            front = ask() if callable(ask) else None
        except Exception:  # noqa: BLE001 - not known: as a remote shell
            log.debug("terminal: who is in front not known", exc_info=True)
            front = None
        if front is False:
            return ""
        return "report" if screen.mouse_for_program else ""

    def wheelEvent(self, event) -> None:  # noqa: N802 - Qt override
        shift = bool(event.modifiers() & Qt.KeyboardModifier.ShiftModifier)
        target = "" if shift else self._wheel_to_host()
        if not target:
            if shift:  # (Qt pages with Shift: a line step, as without it)
                self._scroll_wheel_lines(event)
                return
            super().wheelEvent(event)
            return
        notches = self._wheel_notches(event)
        if not notches:
            return
        self.data_ready.emit(self._wheel_report(notches, event.position().toPoint(),
                                                event.modifiers()))
        event.accept()

    def _wheel_notches(self, event) -> int:
        """Whole notches of *event* (+ up), the rest of a touchpad's small
        steps kept for the next."""
        self._wheel_rest = getattr(self, "_wheel_rest", 0) + event.angleDelta().y()
        notches = int(self._wheel_rest / 120)
        self._wheel_rest -= notches * 120
        return notches

    def _scroll_wheel_lines(self, event) -> None:
        notches = self._wheel_notches(event)
        bar = self.verticalScrollBar()
        bar.setValue(bar.value() - notches * _wheel_lines())
        event.accept()

    def _wheel_report(self, notches: int, pos, mods=Qt.KeyboardModifier.NoModifier) -> bytes:
        """Wheel events for a host that asked for the mouse: button 64 (up)
        or 65 (down) per notch at the cell under the pointer, +16 with Ctrl
        and +8 with Alt (xterm) - SGR form with ?1006, else ESC [ M and
        three bytes (cells up to 223). Only the wheel is reported: a click
        still selects text here."""
        rows = self._shown[3] if self._shown is not None else self._screen.rows
        cursor = self.cursorForPosition(pos)
        doc = self.document()
        row = cursor.blockNumber() - (doc.blockCount() - rows) + 1
        row = max(1, min(self._screen.rows, row))
        # The cell under the pointer by its place (a row's empty cells hold
        # no text a text cursor could stand on).
        cell_w = max(1.0, QFontMetricsF(self.font()).horizontalAdvance("M"))
        x = pos.x() - self.document().documentMargin() + self.horizontalScrollBar().value()
        col = max(1, min(self._screen.cols, int(x // cell_w) + 1))
        button = 64 if notches > 0 else 65
        if mods & Qt.KeyboardModifier.ControlModifier:
            button += 16
        if mods & Qt.KeyboardModifier.AltModifier:
            button += 8
        if self._screen.mouse_sgr:
            one = b"\x1b[<%d;%d;%dM" % (button, col, row)
        else:
            one = b"\x1b[M" + bytes([32 + button, 32 + min(col, 223), 32 + min(row, 223)])
        return one * abs(notches)

    def clear(self) -> None:  # noqa: D102 - Qt override: the screen goes too
        self._screen.feed("\x1b[H\x1b[2J\x1b[3J")
        self._render(full=True)

    def reset(self) -> None:
        """A fresh screen for a new shell (Restart): RIS - every mode the
        last program left on goes (alternate screen, mouse reporting,
        application cursor keys, bracketed paste) - and nothing kept."""
        self._screen.feed("\x1bc")
        self.clear()

    def reset_modes(self) -> None:
        """The shell ended or reconnects: the modes its programs left on go
        (the wheel would write mouse reports or Up keys into the next
        shell's prompt), the text stays (core.vt_screen.reset_modes)."""
        self._screen.reset_modes()
        self._render(full=True)

    def _render(self, full: bool = False) -> None:
        """Bring the document up to the screen: new scrollback lines are
        added above the rows, the rows replaced; a different screen, a
        mode switch or lost lines draw everything again."""
        screen = self._screen
        if self._colours:
            lines, row_runs = screen.rows_with_attrs()
        else:
            lines, row_runs = [line.rstrip() for line in screen.screen_lines()], None
        row, col = screen.cursor
        prefix = "".join(screen._grid[row][:col])  # noqa: SLF001 - text left of the cursor
        if len(lines[row]) < len(prefix):
            lines[row] = lines[row].ljust(len(prefix))
        alternate = screen.alternate
        shown = self._shown
        doc = self.document()
        # Scrolled back: the same lines stay in view while output comes
        # (_keep_view); at the bottom the view follows the cursor.
        anchor = self._scrolled_back_line()
        # Every edit below is the screen's own: not one to draw over.
        self._rendering = True
        try:
            if (
                full
                or shown is None
                or shown[0] is not screen
                or shown[2] != alternate
                or not 0 <= screen.scrolled_total - shown[1] <= len(screen.scrollback)
                or doc.blockCount() < shown[3]
                or screen.scrolled_total - shown[1] >= RENDER_REPLACE_LINES
            ):
                history = () if alternate else screen.scrollback
                self._history_lazy = False  # (every block is new)
                self.setPlainText("\n".join(chain(history, lines)))
                painted = len(history)
            else:
                new = screen.scrolled_total - shown[1]
                # The last *new* lines of the scrollback, without copying
                # all of it (a deque of up to DEFAULT_SCROLLBACK lines).
                added = list(islice(reversed(screen.scrollback), new))[::-1] if new else []
                cursor = QTextCursor(doc.findBlockByNumber(doc.blockCount() - shown[3]))
                cursor.movePosition(QTextCursor.MoveOperation.End, QTextCursor.MoveMode.KeepAnchor)
                cursor.insertText("\n".join(added + lines))
                painted = len(added)
            if row_runs is not None:
                self._paint(screen, lines, row_runs, painted)
        finally:
            self._rendering = False
            # Whatever asked for it, the document shows the screen now.
            self._render_pending = False
            self._frame_timer.stop()
        self._shown = (screen, screen.scrolled_total, alternate, len(lines))
        block = doc.findBlockByNumber(doc.blockCount() - len(lines) + row)
        caret = QTextCursor(block)
        # QTextCursor counts UTF-16 units: an emoji or a Nerd Font icon from
        # the supplementary planes is two, one Python character.
        units = len(prefix.encode("utf-16-le", "surrogatepass")) // 2
        caret.setPosition(block.position() + min(units, max(0, block.length() - 1)))
        self.setTextCursor(caret)
        if anchor is None or alternate:
            # The rows whole at the bottom (ensureCursorVisible alone left
            # the last one half under the edge), the cursor in view.
            self.scroll_to_bottom()
            self.ensureCursorVisible()
        else:
            self._keep_view(anchor)

    def _paint(self, screen: VTScreen, lines: list[str], row_runs: list, history: int) -> None:
        """Give the blocks just drawn their colours: the last ``len(lines)``
        blocks are the screen's rows (*row_runs*), the *history* blocks
        before them the newest lines of the scrollback - the newest
        PAINT_RUNS_AT_ONCE runs of them now, the older ones when they are
        scrolled into view (:meth:`_paint_visible`). A block of the
        screen's rows that has none loses what it had (the document may
        keep a block it replaced)."""
        doc = self.document()
        total = doc.blockCount()
        rows = len(lines)
        history = max(0, min(history, len(screen.scrollback), total - rows))
        first = total - rows - history
        self._history_end = total - rows
        lowest = None
        if history:
            budget = PAINT_RUNS_AT_ONCE
            number = total - rows
            # The newest lines first, taken from the end of the deques.
            for text, runs in zip(islice(reversed(screen.scrollback), history),
                                  islice(reversed(screen.scrollback_attrs), history)):
                number -= 1
                if runs and budget <= 0:
                    self._history_lazy = True
                    runs = None
                    if number != first:
                        continue
                if runs or number == first:  # (the first may be a block the edit kept)
                    if self._set_block_formats(doc.findBlockByNumber(number), text, runs,
                                               clear=number == first):
                        lowest = number
                    if runs:
                        budget -= len(runs)
        block = doc.findBlockByNumber(total - rows)
        for text, runs in zip(lines, row_runs):
            if not block.isValid():
                break
            if self._set_block_formats(block, text, runs, clear=True) and lowest is None:
                lowest = block.blockNumber()
            block = block.next()
        if lowest is not None:
            start = doc.findBlockByNumber(lowest).position()
            doc.markContentsDirty(start, doc.characterCount() - start)
        # (The lines left plain are coloured by _paint_visible when the view
        # moves to them - ensureCursorVisible after the drawing, a scroll.)

    def _paint_visible(self, *_args) -> None:
        """Colour the scrollback lines in view that a drawing left plain
        (PAINT_RUNS_AT_ONCE). A block is matched to its scrollback line by
        its place before the screen's rows - counting the lines scrolled
        since that drawing - and by its text: one that does not match
        stays plain."""
        if not self._history_lazy or self._rendering or not self._colours:
            return
        shown, screen = self._shown, self._screen
        if shown is None or shown[0] is not screen or shown[2] or screen.alternate:
            return
        end = self._history_end
        lag = screen.scrolled_total - shown[1]
        if lag < 0:
            return
        doc = self.document()
        height = self.viewport().height()
        offset = self.contentOffset()
        count = len(screen.scrollback)
        block = self.firstVisibleBlock()
        low = high = None
        while block.isValid() and block.blockNumber() < end:
            if self.blockBoundingGeometry(block).translated(offset).top() > height:
                break
            back = end - block.blockNumber() + lag  # 1: the newest line
            if back <= count:
                runs = screen.scrollback_attrs[-back]
                if runs and not block.layout().formats():
                    text = screen.scrollback[-back]
                    if block.text() == text and self._set_block_formats(block, text, runs):
                        low = block.position() if low is None else low
                        high = block.position() + block.length()
            block = block.next()
        if low is not None:
            doc.markContentsDirty(low, high - low)

    def _set_block_formats(self, block, text: str, runs, *, clear: bool = False) -> bool:
        """Set *runs* (character offsets of *text*) on *block*; True when
        something changed."""
        layout = block.layout()
        if not runs:
            if clear and layout.formats():
                layout.setFormats([])
                return True
            return False
        if not text.isascii() and any(ord(ch) > 0xFFFF for ch in text):
            # Qt counts UTF-16 units: a character past the BMP is two.
            units = [0]
            for ch in text:
                units.append(units[-1] + (2 if ord(ch) > 0xFFFF else 1))
            limit = len(text)
            runs = [(units[min(a, limit)], units[min(b, limit)], attr) for a, b, attr in runs]
        ranges = []
        for start, end, attr in runs:
            if end <= start:
                continue
            item = QTextLayout.FormatRange()
            item.start = start
            item.length = end - start
            item.format = self.char_format(attr)
            ranges.append(item)
        layout.setFormats(ranges)
        return True

    @staticmethod
    def _is_own_key(key: int, mods: Qt.KeyboardModifier) -> bool:
        """The terminal's own zoom (Ctrl+= / Ctrl+- / Ctrl+0) and find
        (Ctrl+Shift+F) keys: never sent to the host."""
        if not mods & Qt.KeyboardModifier.ControlModifier:
            return False
        if key in (Qt.Key.Key_Plus, Qt.Key.Key_Equal, Qt.Key.Key_Minus, Qt.Key.Key_0):
            return True
        return key == Qt.Key.Key_F and bool(mods & Qt.KeyboardModifier.ShiftModifier)

    def _claims_key(self, event: QKeyEvent) -> bool:
        """True when *event* is input for the host and must not trigger an
        application shortcut: Ctrl+letter, unmodified function, cursor and
        editing keys, text typed with or without Shift, and Ctrl+Shift+V
        (paste). Ctrl+Shift+letter, Alt / Meta combinations, modified
        function keys and the terminal's own zoom / find keys stay with
        the application - its shortcut fires when it has one."""
        key = event.key()
        mods = event.modifiers() & ~Qt.KeyboardModifier.KeypadModifier
        ctrl = _shell_ctrl()
        shift = Qt.KeyboardModifier.ShiftModifier
        if on_macos() and mods & Qt.KeyboardModifier.ControlModifier:
            # Command: only Copy and Paste are the terminal's own.
            return _is_copy_or_paste(event)
        if self._alt_is_meta_key(event, key, mods):
            return True  # Alt+B, Alt+F, Alt+.: the shell's Meta keys
        if mods & _app_modifiers():
            return False
        if self._is_own_key(key, mods):
            return False
        if key == Qt.Key.Key_Backtab:
            return True  # Shift+Tab: the shell's (completion menus, back tab)
        if (key in _CURSOR_KEYS or key in _TILDE_KEYS) and not mods & ~(ctrl | shift):
            return True  # Ctrl / Shift + cursor and editing keys: word moves, selections
        if mods == ctrl and key in (Qt.Key.Key_Space, Qt.Key.Key_At):
            return True  # NUL (set-mark)
        if mods == ctrl | shift:
            return key == Qt.Key.Key_V
        if mods == ctrl:
            return Qt.Key.Key_A <= key <= Qt.Key.Key_Z
        if mods == Qt.KeyboardModifier.NoModifier and (
            key in _FUNCTION_KEYS or key in _CURSOR_KEYS or key in _EDIT_KEYS
        ):
            return True
        return bool(event.text()) and key not in _FUNCTION_KEYS

    def _alt_is_meta_key(self, event: QKeyEvent, key: int, mods) -> bool:
        """Alt (with or without Shift) and a key that types a character, while
        Settings > Terminal sends Alt+letter to the shell: not a cursor,
        editing or function key (Alt+Left / Right are the window's Back and
        Forward), not with Ctrl (AltGr on Windows) or the command key."""
        if not self._alt_meta or not mods & Qt.KeyboardModifier.AltModifier:
            return False
        if mods & ~(Qt.KeyboardModifier.AltModifier | Qt.KeyboardModifier.ShiftModifier):
            return False
        if key in _CURSOR_KEYS or key in _EDIT_KEYS or key in _FUNCTION_KEYS or key in _TILDE_KEYS:
            return False
        text = event.text()
        return bool(text) and text.isprintable()

    def event(self, event: QEvent) -> bool:  # noqa: D102 - Qt override
        # Qt offers every key to the focus widget as a ShortcutOverride
        # before it looks for an application shortcut: accepting it here
        # makes Ctrl+W, Ctrl+Q, F6, ... a keyPressEvent of the terminal.
        if event.type() == QEvent.Type.ShortcutOverride and self._claims_key(event):
            event.accept()
            return True
        return super().event(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        key = event.key()
        mods = event.modifiers()
        text = event.text()
        if self._scroll_key(key, mods & ~Qt.KeyboardModifier.KeypadModifier):
            return

        # Font-zoom shortcuts BEFORE the Ctrl+letter forwarder below,
        # otherwise Ctrl+= / Ctrl+- get sent as ASCII to the remote
        # shell and never reach us.
        if key == Qt.Key.Key_V and mods == _shell_ctrl() | Qt.KeyboardModifier.ShiftModifier:
            self.paste()  # through insertFromMimeData: to the host
            return
        if on_macos() and mods & Qt.KeyboardModifier.ControlModifier:
            # Command+C / Command+V: the macOS copy and paste.
            if event.matches(QKeySequence.StandardKey.Copy):
                self.copy()
                return
            if event.matches(QKeySequence.StandardKey.Paste):
                self.paste()
                return
        if mods & Qt.KeyboardModifier.ControlModifier:
            if key in (Qt.Key.Key_Plus, Qt.Key.Key_Equal):
                self.zoom_font(+FONT_ZOOM_STEP)
                return
            if key == Qt.Key.Key_Minus:
                self.zoom_font(-FONT_ZOOM_STEP)
                return
            if key == Qt.Key.Key_0:
                self.reset_font()
                return
            # Search-in-scrollback: bind to Ctrl+SHIFT+F so the
            # bare Ctrl+F still reaches the remote shell where vim,
            # less, fzf, tmux all use it. Plain Ctrl+F falls through
            # to the Ctrl+letter forwarder below as 0x06.
            if key == Qt.Key.Key_F and (mods & Qt.KeyboardModifier.ShiftModifier):
                self._toggle_search_bar()
                return

        if on_macos() and mods & Qt.KeyboardModifier.ControlModifier:
            return  # any other Command key is no input for the host
        data = self._key_bytes(key, mods & ~Qt.KeyboardModifier.KeypadModifier, text)
        if data:
            self.scroll_to_bottom()  # typing for the shell: back to the prompt
            self.data_ready.emit(data)

    def _key_bytes(self, key: int, mods: Qt.KeyboardModifier, text: str) -> bytes:
        """What xterm sends for *key* with *mods* (and Qt's *text* for it)."""
        ctrl = bool(mods & _shell_ctrl())
        alt = bool(mods & Qt.KeyboardModifier.AltModifier)
        shift = bool(mods & Qt.KeyboardModifier.ShiftModifier)
        esc = b"\x1b" if alt else b""
        # xterm's modifier parameter: 1 + Shift 1 + Alt 2 + Ctrl 4.
        modifier = 1 + shift + 2 * alt + 4 * ctrl

        if ctrl and alt and text and text.isprintable():
            # Windows reports AltGr as Ctrl+Alt: AltGr+Q is "@" on a German
            # keyboard - the character typed, not a control key.
            return text.encode("utf-8")
        # Ctrl+<letter> (with Alt: ESC first) → the control character
        if ctrl and not shift and Qt.Key.Key_A <= key <= Qt.Key.Key_Z:
            return esc + bytes([key - Qt.Key.Key_A + 1])  # Ctrl+A=0x01 .. Ctrl+Z=0x1a
        if ctrl and key in (Qt.Key.Key_Space, Qt.Key.Key_At):
            return esc + b"\x00"

        # Cursor and editing keys
        if key in _CURSOR_KEYS:
            if modifier > 1:  # CSI 1 ; m X in either cursor key mode
                return b"\x1b[1;%d%s" % (modifier, _CURSOR_KEYS[key][-1:])
            table = (
                _CURSOR_KEYS_APPLICATION
                if self._screen.application_cursor_keys
                else _CURSOR_KEYS
            )
            return table[key]
        if key in _TILDE_KEYS and modifier > 1:
            return b"\x1b[%d;%d~" % (_TILDE_KEYS[key], modifier)
        if key == Qt.Key.Key_Backtab:
            return b"\x1b[Z"
        if key in _EDIT_KEYS:
            return (b"" if key in _TILDE_KEYS else esc) + _EDIT_KEYS[key]

        # Function keys, unmodified: a modified one is the application's.
        if key in _FUNCTION_KEYS:
            return b"" if mods else _FUNCTION_KEYS[key]

        # Regular text; Alt+key as ESC + key (the shell's Meta: Alt+B a
        # word back, Alt+. the last argument). Not on macOS, where Option
        # types characters ("@", "|" on a German keyboard).
        if not text:
            return b""
        if alt and not ctrl and not on_macos():
            return b"\x1b" + text.encode("utf-8")
        return text.encode("utf-8")


def _wheel_lines() -> int:
    """Lines a wheel notch moves (the desktop's setting, Qt's 3 by default)."""
    from PyQt6.QtWidgets import QApplication

    return max(1, QApplication.wheelScrollLines())


def refresh_terminal_settings() -> None:
    """Settings > Terminal was saved: every open terminal takes its colours
    and Alt key switches now (a shell started already keeps its TERM)."""
    from PyQt6.QtWidgets import QApplication

    if QApplication.instance() is None:
        return
    for widget in QApplication.allWidgets():
        if isinstance(widget, TerminalEmulator):
            widget.apply_terminal_settings()


#: After the hangup (the master closed): how long a local shell has to save
#: its history and end before SIGTERM, and then before SIGKILL (s). Waited
#: on a reaper thread, never on the GUI thread (release review P2-M1).
SHELL_HANGUP_GRACE_S = 2.0
SHELL_TERM_GRACE_S = 1.0
#: At exit: how long the shells still being reaped get, all together, before
#: the rest are killed (the window is gone by then).
SHELL_EXIT_GRACE_S = 1.0

_reaping_lock = threading.Lock()
#: The local shells closed but not reaped yet (pid).
_reaping: set[int] = set()


def _child_fd_limit() -> int:
    """One above the highest fd a forked shell may have inherited: what
    the child closes before exec (worked out in the parent)."""
    try:
        limit = int(os.sysconf("SC_OPEN_MAX"))
    except (AttributeError, ValueError, OSError):
        limit = 0
    if limit <= 0:
        limit = 1024
    if not sys.platform.startswith("linux"):
        # (no close_range there: closerange closes one fd after the other)
        limit = min(limit, 65536)
    return limit


def _ended(pid: int, within: float) -> bool:
    """Wait up to *within* seconds for child *pid* to end and reap it. True
    when it is gone (or not ours to wait for)."""
    deadline = time.monotonic() + within
    pause = 0.005
    while True:
        try:
            done, _status = os.waitpid(pid, os.WNOHANG)
        except (OSError, ChildProcessError):
            return True
        if done:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(pause)
        pause = min(pause * 2, 0.05)


def _reap_shell(pid: int) -> None:
    """The reaper thread of a closed local shell: its master is closed, so
    it got the hangup - a shell saves its history then and ends. One that
    does not gets SIGTERM, then SIGKILL; the final wait blocks this thread
    only (a shell stuck in the kernel ends when the kernel lets it)."""
    try:
        if _ended(pid, SHELL_HANGUP_GRACE_S):
            return
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        if _ended(pid, SHELL_TERM_GRACE_S):
            return
        log.info("Local terminal: shell %d ignored the hangup and SIGTERM; killing it", pid)
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            os.waitpid(pid, 0)
        except (OSError, ChildProcessError):
            pass
    finally:
        with _reaping_lock:
            _reaping.discard(pid)


def _reap_in_background(pid: int) -> None:
    with _reaping_lock:
        _reaping.add(pid)
    try:
        threading.Thread(target=_reap_shell, args=(pid,), name=f"axross-shell-reaper-{pid}",
                         daemon=True).start()
    except RuntimeError as exc:  # no thread to be had (interpreter ending)
        log.debug("Local terminal: no reaper thread for %d: %s", pid, exc)
        with _reaping_lock:
            _reaping.discard(pid)
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def end_unreaped_shells() -> None:
    """At exit: the reaper threads die with the interpreter, and a shell
    that ignores the hangup would outlive axross. The shells still being
    reaped get SHELL_EXIT_GRACE_S, all together; the rest are killed."""
    deadline = time.monotonic() + SHELL_EXIT_GRACE_S
    while True:
        with _reaping_lock:
            left = set(_reaping)
        if not left:
            return
        if time.monotonic() >= deadline:
            break
        time.sleep(0.02)
    for pid in left:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


atexit.register(end_unreaped_shells)


def _runnable(shell: str) -> bool:
    return os.path.isabs(shell) and os.path.isfile(shell) and os.access(shell, os.X_OK)


def local_shell() -> str:
    """The shell a local terminal starts, as a terminal emulator picks it:
    $SHELL when it names a program that can be run, else the user's login
    shell from /etc/passwd (axross started without $SHELL - from
    a service, a container, some launchers - got /bin/sh, often dash, which
    has no line editing: Up and Ctrl+R did nothing), else /bin/sh."""
    shell = os.environ.get("SHELL") or ""
    if _runnable(shell):
        return shell
    login = _passwd_shell()
    if _runnable(login) and os.path.basename(login) not in ("nologin", "false"):
        return login
    return "/bin/sh"


def _passwd_shell(path: str = "/etc/passwd") -> str:
    """The user's login shell in the local password file ("" when unknown).
    The file, not getpwuid: NSS may ask a directory server, and this runs
    on the window's thread (a user only in LDAP gets /bin/sh, as before)."""
    getuid = getattr(os, "getuid", None)
    if getuid is None:
        return ""
    uid = str(getuid())
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                fields = line.rstrip("\n").split(":")
                if len(fields) >= 7 and fields[2] == uid:
                    return fields[6]
    except OSError:
        pass
    return ""


class LocalTerminalSession:
    """A local shell session using pty, optionally started in *cwd*.

    The shell enters *cwd* itself, after the fork: the GUI thread never
    asks the filesystem about it (a folder on a dead hard network mount
    never answers). A folder it cannot enter - gone, or not a folder -
    makes it start in the home folder, with a line saying so."""

    def __init__(self, cwd: str | None = None, history: str | None = None):
        self._cwd = cwd
        #: What the shell keeps of its history (core.shell_history); None:
        #: the stored default, taken when the shell starts.
        self.history_mode = history
        #: Its start files read, and TERM / COLORTERM for colours
        #: (core.shell_start); None: Settings > Terminal's, taken at the start.
        self.login: bool | None = None
        self.colours: bool | None = None
        # Taken now, in the parent: a fork must not look anything up.
        self._fallback_cwd = str(Path.home())
        self._master_fd: int | None = None
        self._pid: int | None = None
        self._running = False
        # Windows: a winpty.PtyProcess (ConPTY) in place of the pty pair.
        self._winpty = None
        # Its writer: pywinpty's write waits while the console's input pipe
        # is full, so the queue goes out on a thread of its own; the lock
        # guards _pending between it and the GUI thread.
        self._winpty_cond = threading.Condition()
        self._winpty_writer: threading.Thread | None = None
        # Input the pty has not taken yet, and the notifier that says when
        # it takes more (made on the GUI thread when first needed).
        self._pending = bytearray()
        self._write_notifier: QSocketNotifier | None = None

    def program_in_front(self) -> bool | None:
        """Whether a program the shell started has the terminal now (the
        pty's foreground process group is not the shell's own): the wheel
        may go to it (TerminalEmulator.program_in_front). None when not
        known (not running, ConPTY)."""
        fd, pid = self._master_fd, self._pid
        if fd is None or pid is None or os.name != "posix":
            return None
        try:
            return os.tcgetpgrp(fd) != pid
        except OSError:
            return None

    @property
    def is_active(self) -> bool:
        return self._running

    def start(self) -> None:
        """Start a local shell."""
        try:
            import pty
        except ImportError:  # Windows has no pty module
            self._start_winpty()
            return
        from core.subprocess_env import clean_child_env

        # Everything the child needs is worked out here, in the parent: a
        # fork must not look anything up.
        shell = local_shell()
        self._take_start_settings()
        # A frozen bundle points LD_LIBRARY_PATH at its own
        # extraction directory, and the shell would resolve
        # libreadline against ours — "symbol lookup error:
        # undefined symbol: rl_trim_arg_from_keyseq".
        env = TS.local_env(clean_child_env(), colours=self.colours, login=self.login)
        argv = TS.local_argv(shell, self.login)
        folders = (self._cwd, self._fallback_cwd) if self._cwd else ()
        max_fd = _child_fd_limit()
        pid, master_fd = pty.fork()
        if pid == 0:
            # The child must never come back into the parent's Python code:
            # that would run a second, hidden copy of the application.
            # Whatever fails here - execve included - ends it.
            try:
                self._exec_shell(shell, env, folders, max_fd, argv)
            except BaseException:
                pass
            os._exit(127)
        # Never handed on: forkpty's master is inheritable, and every shell
        # started later held the masters of all those before it - closing
        # one of them hung up nothing (release review P2-M1). The child
        # closes everything above stdio as well (_exec_shell).
        os.set_inheritable(master_fd, False)
        # Non-blocking: a write the pty cannot take now is queued, never
        # waited for (write()).
        os.set_blocking(master_fd, False)
        self._pid = pid
        self._master_fd = master_fd
        self._running = True
        log.info("Local terminal started (PID %d, %s, %s, TERM=%s)", pid, shell,
                 "start files read" if self.login else "no start files", env["TERM"])
        self._send_history_script(shell)

    def _take_start_settings(self) -> None:
        """Settings > Terminal's switches for what was not set on this session."""
        if self.login is None:
            self.login = TS.login_shell()
        if self.colours is None:
            self.colours = TS.shell_colours()

    def _send_history_script(self, shell: str) -> None:
        """Type the history mode's script for *shell* (nothing for Full): it
        waits in the pty until the shell has read its start files."""
        if self.history_mode is None:
            self.history_mode = SH.default_mode(remote=False)
        script = SH.script(self.history_mode, shell)
        if script:
            self.write(script)
        log.info("Local terminal: shell history %s", self.history_mode)

    @staticmethod
    def _exec_shell(shell: str, env: dict, folders: tuple, max_fd: int = 0,
                    argv: list | None = None) -> None:
        """In the forked child: close every fd above stdio (below *max_fd*),
        enter the first folder of *folders* that works and replace the
        process with *shell* (*argv*: its arguments, argv[0] first). Returns
        only by raising."""
        # The shell gets its terminal (0, 1, 2) and nothing else of ours:
        # not the other shells' pty masters - it could read and write their
        # terminals, and kept them from hanging up when closed (P2-M1) -
        # nor any other file, socket or pipe axross holds.
        if max_fd > 3:
            os.closerange(3, max_fd)
        # Without a folder the shell starts where axross runs, as always.
        for index, folder in enumerate(folders):
            try:
                os.chdir(folder)
                env["PWD"] = folder
                break
            except OSError as exc:
                try:
                    os.write(2, f"axross: cannot enter {folder}: {exc}\r\n".encode())
                except OSError:
                    pass
                if index:
                    break
        try:
            os.execve(shell, argv or [shell], env)
        except OSError as exc:
            try:
                os.write(2, f"axross: cannot start {shell}: {exc}\r\n".encode())
            except OSError:
                pass
            raise

    def _start_winpty(self) -> None:
        """Start ``COMSPEC`` in a ConPTY through pywinpty (Windows)."""
        try:
            from winpty import PtyProcess
        except ImportError as exc:
            raise OSError(
                "A local terminal needs a POSIX pty or, on Windows, pywinpty (pip install pywinpty)"
            ) from exc
        from core.subprocess_env import clean_child_env

        shell = os.environ.get("COMSPEC", "cmd.exe")
        # ConPTY takes the folder up front and refuses one that is gone; one
        # that does not answer in time (a hung network drive, P2-M2) is not
        # waited for: home instead.
        from core.terminal_here import local_folder_state

        ok = bool(self._cwd) and local_folder_state(self._cwd) is True
        cwd = self._cwd if ok else self._fallback_cwd
        self._take_start_settings()
        self._winpty = PtyProcess.spawn(
            TS.local_argv(shell, self.login, macos=False), cwd=cwd or None,
            env=TS.local_env(clean_child_env(), colours=self.colours, login=self.login)
        )
        self._pid = getattr(self._winpty, "pid", None)
        self._running = True
        log.info("Local terminal started (ConPTY, PID %s)", self._pid)
        # cmd.exe keeps its history in memory only (doskey): nothing to send;
        # PowerShell's PSReadLine saves a file unless told otherwise.
        if SH.shell_kind(shell) == "powershell":
            self._send_history_script(shell)
        elif self.history_mode is None:
            self.history_mode = SH.default_mode(remote=False)

    def write(self, data: bytes) -> None:
        if self._winpty is not None:
            self._write_winpty(data)
            return
        if self._master_fd is None:
            return
        room = max(0, PTY_WRITE_QUEUE_CAP - len(self._pending))
        if len(data) > room:
            log.warning(
                "Local terminal: the shell is not reading; %d bytes of input dropped",
                len(data) - room,
            )
            data = data[:room]
        self._pending += data
        self._flush_pending()

    def _write_winpty(self, data: bytes) -> None:
        """Queue *data* for the ConPTY and return at once: the writer
        thread hands it to pywinpty, whose write waits while the shell
        does not read (a paste into a busy ``cmd``). Bounded like the
        pty's queue (PTY_WRITE_QUEUE_CAP)."""
        with self._winpty_cond:
            proc = self._winpty
            if proc is None:
                return
            room = max(0, PTY_WRITE_QUEUE_CAP - len(self._pending))
            if len(data) > room:
                log.warning(
                    "Local terminal: the shell is not reading; %d bytes of input dropped",
                    len(data) - room,
                )
                data = data[:room]
            if not data:
                return
            self._pending += data
            if self._winpty_writer is None:
                self._winpty_writer = threading.Thread(
                    target=self._winpty_write_loop,
                    args=(proc,),
                    name="axross-conpty-writer",
                    daemon=True,
                )
                self._winpty_writer.start()
            self._winpty_cond.notify()

    def _winpty_write_loop(self, proc) -> None:
        """The ConPTY's writer thread: the queue in order, PTY_WRITE_CHUNK
        at a time, as text (a UTF-8 character split between two writes is
        decoded whole). Ends when the session closes or the shell is gone."""
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        cond = self._winpty_cond
        while True:
            with cond:
                while not self._pending and self._winpty is proc:
                    cond.wait()
                if self._winpty is not proc:
                    return
                chunk = bytes(self._pending[:PTY_WRITE_CHUNK])
                del self._pending[:len(chunk)]
            text = decoder.decode(chunk)
            if not text:
                continue
            try:
                proc.write(text)
            except Exception as exc:  # noqa: BLE001 - the shell is gone
                log.debug("Local terminal write ended: %s", exc)
                with cond:
                    if self._winpty is proc:
                        self._pending.clear()
                        self._winpty_writer = None
                return

    def pending_input(self) -> int:
        """Bytes of input still waiting for the pty."""
        return len(self._pending)

    def _flush_pending(self) -> None:
        """Hand the pty as much of the queued input as it takes now."""
        fd = self._master_fd
        while self._pending and fd is not None:
            try:
                written = os.write(fd, bytes(self._pending[:PTY_WRITE_CHUNK]))
            except BlockingIOError:
                break
            except OSError as exc:  # the shell is gone
                log.debug("Local terminal write ended: %s", exc)
                self._pending.clear()
                break
            if not written:
                break
            del self._pending[:written]
        self._watch_writable(bool(self._pending) and fd is not None)

    def _watch_writable(self, on: bool) -> None:
        notifier = self._write_notifier
        if notifier is None:
            if not on:
                return
            # Only where an event loop runs it: the GUI thread. Elsewhere
            # the next write or output poll drains the queue.
            app = QCoreApplication.instance()
            if app is None or QThread.currentThread() != app.thread():
                return
            notifier = QSocketNotifier(self._master_fd, QSocketNotifier.Type.Write)
            notifier.activated.connect(lambda *_args: self._flush_pending())
            self._write_notifier = notifier
        notifier.setEnabled(on)

    def read(self, size: int = 4096) -> bytes:
        """The shell's output, waiting up to 50 ms for some; b"" if none."""
        return self._read(size, 0.05)

    def read_ready(self, size: int = OUTPUT_READ_BYTES) -> bytes:
        """The shell's output that is there now, without waiting; b"" if none."""
        return self._read(size, 0)

    def _read(self, size: int, timeout: float) -> bytes:
        if self._winpty is not None:
            return self._read_winpty(size, timeout)
        if self._master_fd is None:
            return b""
        if self._pending:
            self._flush_pending()
        try:
            r, _, _ = select.select([self._master_fd], [], [], timeout)
            if r:
                return os.read(self._master_fd, size)
        except BlockingIOError:
            pass  # select said ready, the read found nothing after all
        except OSError as e:
            self._running = False
            log.debug("Local terminal read ended: %s", e)
        return b""

    def _read_winpty(self, size: int, timeout: float = 0.05) -> bytes:
        # fileno() is a socket that pywinpty's reader thread feeds; select
        # waits on sockets on Windows too, so the read never blocks.
        try:
            r, _, _ = select.select([self._winpty.fileno()], [], [], timeout)
            if r:
                return self._winpty.read(size).encode("utf-8")
        except (EOFError, OSError, ValueError) as e:
            self._running = False
            log.debug("Local terminal read ended: %s", e)
        return b""

    def resize(self, rows: int, cols: int) -> None:
        if self._winpty is not None:
            self._winpty.setwinsize(rows, cols)
            return
        if self._master_fd is not None:
            winsize = struct.pack("HHHH", rows, cols, 0, 0)
            import fcntl
            import termios

            fcntl.ioctl(self._master_fd, termios.TIOCSWINSZ, winsize)

    def close(self) -> None:
        # Closing the master pty hangs up the shell's terminal: the shell
        # gets SIGHUP, saves its history and ends - no one else holds the
        # master (start(), P2-M1). A reaper thread waits for that, sends
        # SIGTERM to a shell that stays, then SIGKILL, and reaps it (a
        # child never left <defunct>). Nothing here waits: closing a pane,
        # or quitting with ten of them, used to sleep 0.5 s per shell on
        # the GUI thread and wait for a SIGKILLed one without a limit.
        self._running = False
        self._pending.clear()
        if self._write_notifier is not None:
            # Before the fd closes: a notifier on a closed fd fires on
            # whatever gets that number next.
            self._write_notifier.setEnabled(False)
            self._write_notifier.deleteLater()
            self._write_notifier = None
        if self._winpty is not None:
            with self._winpty_cond:
                # The writer sees the session gone and ends; one waiting in
                # pywinpty's write is freed by the close below.
                proc, self._winpty, self._pid = self._winpty, None, None
                self._pending.clear()
                self._winpty_writer = None
                self._winpty_cond.notify_all()
            try:
                proc.close(force=True)
            except (OSError, EOFError):
                pass
            log.info("Local terminal closed")
            return
        if self._master_fd is not None:
            try:
                os.close(self._master_fd)
            except OSError:
                pass
            self._master_fd = None
        pid = self._pid
        self._pid = None
        if pid is not None:
            _reap_in_background(pid)
        log.info("Local terminal closed")


class SSHTerminalSession:
    """An SSH shell session using paramiko channel."""

    _notice = b""  # (see __init__)

    def __init__(
        self,
        transport: paramiko.Transport,
        suppress_history: bool = True,
        initial_dir: str | None = None,
        *,
        rows: int = 40,
        cols: int = 120,
        history: str | None = None,
    ):
        self._transport = transport
        # The pty size the shell starts with; resize() follows the widget.
        self._size = (int(rows), int(cols))
        # Remote folder to cd into once the shell is up (Open Terminal Here).
        self._initial_dir = initial_dir
        self._channel: paramiko.Channel | None = None
        self._running = False
        # True while start() waits for the server (ui.off_gui): the
        # session counts as active then - the dock's and the pane's read
        # timers run during that wait and closed a session they saw
        # without a channel yet, leaving the new shell orphaned.
        self._starting = False
        self._closed_while_starting = False
        # What the remote shell keeps of its history (core.shell_history):
        # *history* when given, else the older flag - True (the default
        # argument) means the stored default, False the shell's own (Full).
        if history is not None and SH.valid(history):
            self.history_mode = history
        else:
            self.history_mode = None if suppress_history else SH.FULL
        self._suppress_history = self.history_mode != SH.FULL
        #: The server's login shell with its start files, and TERM / COLORTERM
        #: for colours (core.shell_start); None: Settings > Terminal's, taken
        #: at the start.
        self.login: bool | None = None
        self.colours: bool | None = None
        # Input the channel has not taken yet (its send window is shut: the
        # remote does not read); it goes out on the next write or poll.
        self._pending = bytearray()
        #: The shell being opened (start()): its channel or error, when there.
        self._start_box: dict | None = None
        self._start_error: BaseException | None = None
        self._started_size = self._size
        #: A line for the terminal from the start itself (a cd not sent).
        self._notice = b""

    @property
    def is_active(self) -> bool:
        if self._starting or self._start_error is not None:
            return True  # (the error is read once: read() hands it out)
        return self._running and self._channel is not None and not self._channel.closed

    def start(self) -> None:
        """Open the shell - on a thread of its own, and return at once.

        Three round trips (the channel, the pty, the shell): Start, Open
        Terminal Here and a restored terminal froze the window for them, a
        slow server for its whole timeout; then (run_off_gui) every key and
        click was held as long (release review 0.15.186, N4-H2). Now the
        session counts as active while it starts; typed input waits in its
        queue; the first :meth:`read` after the shell is up takes it over
        on the GUI thread (or hands out why it could not be opened)."""
        rows, cols = self._size
        transport = self._transport
        box: dict = {}
        self._start_box = box
        self._starting = True
        self._closed_while_starting = False
        if self.login is None:
            self.login = TS.login_shell()
        if self.colours is None:
            self.colours = TS.shell_colours()
        from core.terminal_here import windows_server

        # TERM goes in the pty request, COLORTERM as an env request (taken
        # where the server's AcceptEnv lists it, as ssh's SendEnv); the login
        # shell as ``ssh host`` opens it, or the user's shell without its
        # start files (core.shell_start).
        term = TS.term(self.colours)
        env = TS.remote_env(self.colours)
        command = TS.remote_command(self.login, windows=windows_server(transport))
        log.info("SSH terminal: TERM=%s, %s", term,
                 "login shell" if command is None else "shell without start files")

        def open_shell() -> None:
            try:
                channel = transport.open_session()
                try:
                    channel.get_pty(term=term, width=cols, height=rows)
                    for name, value in env.items():
                        try:
                            channel.set_environment_variable(name, value)
                        except Exception as exc:  # noqa: BLE001 - the server's choice
                            log.debug("SSH terminal: %s not sent: %s", name, exc)
                    if command is None:
                        channel.invoke_shell()
                    else:
                        channel.exec_command(command)
                except BaseException:
                    channel.close()  # not left open on the server
                    raise
                box["channel"] = channel
                if self._closed_while_starting or box.get("closed"):
                    # Closed while it started: closed here, on the server too -
                    # nobody reads this session any more (a pane's close stops
                    # its reads: the shell stayed open, N5-L2).
                    channel.close()
            except BaseException as exc:  # noqa: BLE001 - said in the terminal
                box["error"] = exc

        try:
            threading.Thread(target=open_shell, name="ssh-shell", daemon=True).start()
        except RuntimeError as exc:
            box["error"] = exc

    def wait_started(self, seconds: float = 10.0) -> bool:
        """Wait (here) until the shell is open or failed - for tests and
        callers off the GUI thread; True when it runs."""
        end = time.monotonic() + seconds
        while self._starting and time.monotonic() < end:
            if self._take_started() is None:
                time.sleep(0.01)
        return self._running

    def _take_started(self):
        """The started shell taken over (GUI thread): None while it is still
        being opened, else what read() hands out first (b"" or the error)."""
        box = self._start_box
        if box is None or ("channel" not in box and "error" not in box):
            return None
        self._start_box = None
        self._starting = False
        if "error" in box:
            self._running = False
            self._pending.clear()
            log.error("SSH terminal: the shell could not be opened: %s", box["error"])
            if self._closed_while_starting:
                self._closed_while_starting = False
                return b""
            self._start_error = box["error"]
            return b""
        channel = box["channel"]
        if self._closed_while_starting or self._channel is not None:
            # closed while it started: the shell is not wanted any more
            channel.close()
            self._closed_while_starting = False
            return b""
        self._channel = channel
        self._running = True
        if self._size != self._started_size:
            self.resize(*self._size)
        self._after_start()
        if self._pending:
            self._flush_pending()
        return b""

    def _after_start(self) -> None:
        # OpSec: the history mode right after the shell starts, before the
        # user types: Off and Session only keep anything typed out of
        # ~/.bash_history and zsh's file (core.shell_history, the POSIX
        # variant - the remote shell is not known). Full sends nothing.
        # See docs/OPSEC.md.
        if self.history_mode is None:
            self.history_mode = SH.default_mode(remote=True)
        script = SH.script(self.history_mode)
        if script:
            try:
                self._channel.sendall(script)
            except Exception as exc:  # noqa: BLE001 — defensive
                log.debug("SSH terminal: history script send failed: %s", exc)
        log.info("SSH terminal: shell history %s", self.history_mode)
        if self._initial_dir:
            from core.terminal_here import remote_cd_command, windows_server

            try:
                self._channel.sendall(remote_cd_command(
                    self._initial_dir, windows=windows_server(self._transport)))
            except ValueError as exc:
                log.warning("SSH terminal: not changing folder: %s", exc)
                # Said in the terminal too: the shell starts in the login
                # folder, not where the user asked for it.
                from core.i18n import tr

                self._notice += ("\r\n--- " + tr(
                    "The shell stays in the login folder: the folder's name cannot be "
                    "sent to it safely.") + " ---\r\n").encode("utf-8", "replace")
            except Exception as exc:  # noqa: BLE001 — defensive, like the line above
                log.debug("SSH terminal: cd send failed: %s", exc)
        log.info("SSH terminal session started")

    def write(self, data: bytes) -> None:
        """Send *data* without waiting: ``sendall`` waits for the channel's
        send window, which a remote that does not read (or a dead link)
        keeps shut - the window froze on a paste. What the channel does not
        take now waits in a bounded queue (PTY_WRITE_QUEUE_CAP)."""
        if not self._starting and (self._channel is None or self._channel.closed):
            return
        room = max(0, PTY_WRITE_QUEUE_CAP - len(self._pending))
        if len(data) > room:
            log.warning(
                "SSH terminal: the remote is not reading; %d bytes of input dropped",
                len(data) - room,
            )
            data = data[:room]
        self._pending += data
        if self._channel is not None:  # (while the shell starts it waits in the queue)
            self._flush_pending()

    def pending_input(self) -> int:
        """Bytes of input still waiting for the channel."""
        return len(self._pending)

    def _flush_pending(self) -> None:
        """Hand the channel as much of the queued input as its send window
        takes now; ``send`` waits only while the window is shut, and
        ``send_ready`` says it is not."""
        channel = self._channel
        while self._pending:
            if channel is None or channel.closed:
                self._pending.clear()
                return
            try:
                if not channel.send_ready():
                    return
                sent = channel.send(bytes(self._pending[:PTY_WRITE_CHUNK]))
            except Exception as exc:  # noqa: BLE001 - the channel is gone
                log.debug("SSH terminal write ended: %s", exc)
                self._pending.clear()
                return
            if not sent:
                return
            del self._pending[:sent]

    def read(self, size: int = 4096) -> bytes:
        if self._starting:
            self._take_started()
            if self._starting:
                return b""
        if self._start_error is not None:
            error, self._start_error = self._start_error, None
            from core.i18n import tr

            return ("\r\n--- " + tr("The shell could not be opened: {error}").format(error=error)
                    + " ---\r\n").encode("utf-8", "replace")
        if self._notice:
            notice, self._notice = self._notice, b""
            return notice
        if self._channel is None or self._channel.closed:
            self._running = False
            return b""
        if self._pending:
            self._flush_pending()
        try:
            if self._channel.recv_ready():
                return self._channel.recv(size)
        except Exception as e:
            self._running = False
            log.debug("SSH terminal read ended: %s", e)
        return b""

    def read_ready(self, size: int = OUTPUT_READ_BYTES) -> bytes:
        """read() never waits: what the channel has now; b"" if none."""
        return self.read(size)

    def resize(self, rows: int, cols: int) -> None:
        self._size = (int(rows), int(cols))
        if self._channel is not None and not self._channel.closed:
            try:
                self._channel.resize_pty(width=cols, height=rows)
            except Exception as e:
                log.debug("Could not resize SSH terminal: %s", e)

    def close(self) -> None:
        self._running = False
        self._pending.clear()
        if self._starting:
            # Stop or a closed tab while the shell is being opened: the
            # opening thread closes the channel when it arrives - or here,
            # when it is there already (either way it is closed on the server).
            self._closed_while_starting = True
            box = self._start_box
            if box is not None:
                box["closed"] = True
                channel = box.get("channel")
                if channel is not None:
                    try:
                        channel.close()
                    except Exception as e:  # noqa: BLE001 - only a clean-up
                        log.debug("Could not close the arriving SSH channel: %s", e)
        if self._channel is not None:
            try:
                self._channel.close()
            except Exception as e:
                log.debug("Could not close SSH terminal channel cleanly: %s", e)
            self._channel = None
        log.info("SSH terminal session closed")


class _TerminalSearchBar(QWidget):
    """Tiny in-pane search overlay for terminal scrollback. Triggered
    by Ctrl+F inside :class:`TerminalEmulator`. Esc closes it; Enter
    finds the next match; Shift+Enter finds the previous match."""

    def __init__(self, terminal: "TerminalEmulator", parent: QWidget):
        # Parent is the TerminalEmulator so the bar sits visually
        # over its top-right corner.
        super().__init__(parent)
        self._terminal = terminal
        self.setFixedHeight(28)
        self.setStyleSheet(
            "QWidget { background: rgba(40, 40, 40, 230); "
            "border-radius: 4px; padding: 2px; }"
            "QLineEdit { background: #2a2a2a; color: #e0e0e0; "
            "border: 1px solid #555; padding: 2px 4px; }"
            "QLabel { color: #e0e0e0; padding: 0 6px; }"
            "QPushButton { background: #444; color: #e0e0e0; "
            "border: 1px solid #555; padding: 2px 8px; }"
            "QPushButton:pressed { background: #666; }"
        )
        layout = QHBoxLayout(self)
        layout.setContentsMargins(2, 2, 2, 2)
        layout.setSpacing(4)
        self._input = QLineEdit()
        self._input.setPlaceholderText(tr("Find in scrollback (Esc to close)"))
        self._input.returnPressed.connect(self._find_next)
        layout.addWidget(self._input, stretch=1)
        prev_btn = QPushButton(tr("Prev"))
        prev_btn.clicked.connect(self._find_prev)
        layout.addWidget(prev_btn)
        next_btn = QPushButton(tr("Next"))
        next_btn.clicked.connect(self._find_next)
        layout.addWidget(next_btn)
        close_btn = QPushButton("×")
        close_btn.setFixedWidth(28)
        close_btn.clicked.connect(self.hide)
        layout.addWidget(close_btn)
        self.hide()
        self._reposition()

    def focus_input(self) -> None:
        self._input.setFocus()
        self._input.selectAll()

    def _reposition(self) -> None:
        # Pin to top-right of the parent (the TerminalEmulator).
        parent = self.parent()
        if parent is None:
            return
        margin = 4
        self.adjustSize()
        self.move(parent.width() - self.width() - margin, margin)

    def showEvent(self, event):  # noqa: N802 — Qt
        self._reposition()
        super().showEvent(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:  # noqa: N802 — Qt
        if event.key() == Qt.Key.Key_Escape:
            self.hide()
            self._terminal.setFocus()
            return
        super().keyPressEvent(event)

    def _find_next(self) -> None:
        needle = self._input.text()
        if not needle:
            return
        if not self._terminal.find(needle):
            # Wrap to top.
            cur = self._terminal.textCursor()
            cur.movePosition(QTextCursor.MoveOperation.Start)
            self._terminal.setTextCursor(cur)
            self._terminal.find(needle)

    def _find_prev(self) -> None:
        from PyQt6.QtGui import QTextDocument

        needle = self._input.text()
        if not needle:
            return
        if not self._terminal.find(
            needle,
            QTextDocument.FindFlag.FindBackward,
        ):
            cur = self._terminal.textCursor()
            cur.movePosition(QTextCursor.MoveOperation.End)
            self._terminal.setTextCursor(cur)
            self._terminal.find(
                needle,
                QTextDocument.FindFlag.FindBackward,
            )


def _transport_alive(transport) -> bool:
    """True for an SSH transport that still carries its connection."""
    is_active = getattr(transport, "is_active", None)
    if not callable(is_active):
        return False
    try:
        return bool(is_active())
    except Exception:  # noqa: BLE001 - a broken transport is a dead one
        return False


class _TerminalTab:
    """Holds state for one terminal session: the session and its screen."""

    def __init__(self, cwd: str | None = None, remote_dir: str | None = None):
        self.session: LocalTerminalSession | SSHTerminalSession | None = None
        # What the tab shows, its output's only copy (the scrollback is
        # bounded); output of a tab in the background goes here too, so
        # switching back shows the screen as the host left it.
        self.screen = VTScreen(80, 24)
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        # Folder a (re)started session begins in: local, or remote via cd.
        self.cwd = cwd
        self.remote_dir = remote_dir
        #: A Telnet / rlogin / ADB / WinRM entry (core.remote_shell): its
        #: saved connection and the ConnectionManager its shell holds a
        #: reference of while it runs (*held*), as a Terminal Pane does.
        self.profile = None
        self.manager = None
        self.held = False
        #: The history mode / start folder could not be applied - said once.
        self.warned = False


class TerminalDock(QDockWidget):
    """Dockable terminal panel with local and SSH shell support."""

    # Fires whenever a terminal session produces new output. The
    # MainWindow uses this to highlight the dock's tab when the
    # user is looking at a different dock — background shell output
    # shouldn't stay invisible.
    activity = pyqtSignal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(tr("Terminal"), parent)
        set_window_icon(self, "terminal")
        self.setAllowedAreas(
            Qt.DockWidgetArea.BottomDockWidgetArea | Qt.DockWidgetArea.TopDockWidgetArea
        )
        # Map combo-box index key to tab state
        self._tabs: dict[str, _TerminalTab] = {}
        self._active_key: str | None = None
        # Extra "Open Terminal Here" SSH entries -> the session name they
        # belong to, so remove_ssh_session takes them down as well.
        self._ssh_extra: dict[str, str] = {}
        #: The saved connection of each SSH session name (None: none): its
        #: own shell history choice wins, as in a Terminal Pane.
        self._ssh_profiles: dict[str, object] = {}
        #: The Telnet / rlogin / ADB / WinRM entries (label -> opener): kept
        #: apart from the SSH names - an SSH pane to the same user@host going
        #: away never stops one of these.
        self._remote_tabs: dict[str, object] = {}
        self._setup_ui()

    def _setup_ui(self) -> None:
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(2)

        # Toolbar
        toolbar = QHBoxLayout()

        self._session_combo = QComboBox()
        # The shown text is also the session key (_current_key): one
        # language per run, so the translated text is a stable key.
        self._session_combo.addItem(tr("Local Shell"))
        self._session_combo.setMinimumWidth(200)
        self._session_combo.currentIndexChanged.connect(self._on_session_switched)
        toolbar.addWidget(QLabel(tr("Session:")))
        toolbar.addWidget(self._session_combo)

        self._btn_start = QPushButton(tr("Start"))
        self._btn_start.clicked.connect(self._start_session)
        toolbar.addWidget(self._btn_start)

        self._btn_stop = QPushButton(tr("Stop"))
        self._btn_stop.setEnabled(False)
        self._btn_stop.clicked.connect(self._stop_session)
        toolbar.addWidget(self._btn_stop)

        self._btn_clear = QPushButton(tr("Clear"))
        self._btn_clear.clicked.connect(self._clear_output)
        toolbar.addWidget(self._btn_clear)

        # "+" — spawn a brand-new local sub-shell tab. Adds an entry
        # to the session combo with a unique label so the user can
        # juggle multiple local shells without losing the original.
        self._btn_new = QPushButton(tr("+ Local"))
        self._btn_new.setToolTip(tr("Spawn a fresh local sub-shell as a new session entry."))
        self._btn_new.clicked.connect(self._spawn_local_subshell)
        toolbar.addWidget(self._btn_new)

        # Theme picker — drives _terminal.set_theme(). Persists per-
        # dock for the running session (not per-profile yet).
        from PyQt6.QtWidgets import QComboBox as _QCb

        self._theme_combo = _QCb()
        for theme_name in TERMINAL_THEMES:
            self._theme_combo.addItem(theme_name)
        self._theme_combo.setCurrentText(DEFAULT_TERMINAL_THEME)
        self._theme_combo.currentTextChanged.connect(self._on_theme_changed)
        toolbar.addWidget(QLabel(tr("Theme:")))
        toolbar.addWidget(self._theme_combo)

        # What the next shell keeps of its history (core.shell_history): shows
        # the mode the shell of the chosen entry would get; choosing one is
        # the start menu's choice (it wins over Settings > Terminal).
        self._history_combo = _QCb()
        self._history_combo.setAccessibleName(tr("Shell history"))
        for mode in SH.MODES:
            self._history_combo.addItem(tr(SH.LABELS[mode]), mode)
            self._history_combo.setItemData(self._history_combo.count() - 1,
                                            tr(SH.TIPS[mode]), Qt.ItemDataRole.ToolTipRole)
        self._history_combo.setCurrentIndex(SH.MODES.index(self._shown_history_mode()))
        self._history_combo.setToolTip(tr("Shell history of the next shell started here "
                                          "(Settings ▸ Terminal sets the defaults)"))
        self._history_combo.currentIndexChanged.connect(self._history_chosen)
        toolbar.addWidget(QLabel(tr("History:")))
        toolbar.addWidget(self._history_combo)

        toolbar.addStretch()

        # Apply now: a remote shell whose prompt was not recognised gets its
        # history mode and start folder only when the user asks.
        self._btn_apply = QPushButton(tr("Apply now"))
        self._btn_apply.setToolTip(tr(
            "Send this shell its history mode and start folder now – only at an empty "
            "prompt ending in $, # or %; nothing is typed for you otherwise."))
        self._btn_apply.clicked.connect(self._apply_start_lines)
        self._btn_apply.hide()
        toolbar.addWidget(self._btn_apply)

        self._status_label = QLabel(tr("Disconnected"))
        toolbar.addWidget(self._status_label)

        layout.addLayout(toolbar)

        # Terminal emulator
        self._terminal = TerminalEmulator()
        self._terminal.data_ready.connect(self._on_input)
        self._terminal.answers_apart = True
        self._terminal.answer_ready.connect(self._on_answer)
        self._terminal.grid_resized.connect(self._on_grid_resized)
        self._terminal.program_in_front = self._program_in_front
        layout.addWidget(self._terminal, stretch=1)

        # In a scroll area (ui.dock_frame): the bottom area sits beside the
        # right dock column, and the row of controls above would otherwise
        # make every window with a right dock at least that row wide plus
        # the column. With room the terminal fills the dock as before.
        from ui.dock_frame import framed

        self.setWidget(framed(container, self))

        # Read timer — polls ALL active sessions for output
        self._read_timer = QTimer(self)
        self._read_timer.setInterval(POLL_INTERVAL_MS)
        self._read_timer.timeout.connect(self._poll_output)

    def _current_key(self) -> str:
        return self._session_combo.currentText()

    def _get_or_create_tab(self, key: str) -> _TerminalTab:
        if key not in self._tabs:
            self._tabs[key] = _TerminalTab()
            if key == self._current_key():
                self._terminal.attach_screen(self._tabs[key].screen)
        return self._tabs[key]

    def _on_grid_resized(self, rows: int, cols: int) -> None:
        tab = self._tabs.get(self._current_key())
        if tab is not None and tab.session is not None and tab.session.is_active:
            tab.session.resize(rows, cols)

    def add_ssh_session(self, name: str, transport, profile=None) -> None:
        """Register an SSH transport as a terminal option (*profile*: its
        saved connection, whose shell history choice its shells take).

        An entry of the same name is re-pointed (and its running shell
        restarted) only when its own transport is gone - a reconnect. One
        whose transport is still alive belongs to another connection: the
        new transport gets an entry of its own instead of taking over a
        running shell on a different machine."""
        label = f"SSH: {name}"
        if profile is not None or name not in self._ssh_profiles:
            self._ssh_profiles[name] = profile
        for i in range(self._session_combo.count()):
            if self._session_combo.itemText(i) == label:
                current = self._session_combo.itemData(i)
                if current is transport:
                    return  # already registered
                if _transport_alive(current):
                    extra = self._unique_label(label)
                    self._ssh_extra[extra] = name
                    self._session_combo.addItem(extra, userData=transport)
                    log.info("Registered SSH terminal option: %s", extra)
                    return
                self._session_combo.setItemData(i, transport)
                tab = self._tabs.get(label)
                if tab and isinstance(tab.session, SSHTerminalSession):
                    was_active = tab.session.is_active
                    tab.session.close()
                    tab.session = None
                    if was_active:
                        try:
                            # The pty the widget shows, as _start_session
                            # opens it - not the 40x120 default.
                            rows, cols = self._terminal.grid_size()
                            session = SSHTerminalSession(
                                transport, initial_dir=tab.remote_dir, rows=rows, cols=cols
                            )
                            session.history_mode = self._remote_history_mode(label)
                            session.start()
                            tab.session = session
                            self._read_timer.start()
                            if self._active_key == label:
                                self._btn_start.setEnabled(False)
                                self._btn_stop.setEnabled(True)
                                self._status_label.setText(tr("Connected: {name}").format(name=label))
                            log.info(
                                "Restarted SSH terminal session for %s after transport update", name
                            )
                        except Exception as e:
                            log.error("Failed to restart SSH terminal for %s: %s", name, e)
                            if self._active_key == label:
                                self._btn_start.setEnabled(True)
                                self._btn_stop.setEnabled(False)
                                self._status_label.setText(tr("Disconnected"))
                                self._terminal.message(
                                    "\n--- " + tr("Reconnect failed: {error}").format(error=e)
                                    + " ---\n")
                for j in range(self._session_combo.count()):
                    if self._ssh_extra.get(
                        self._session_combo.itemText(j)
                    ) == name and not _transport_alive(self._session_combo.itemData(j)):
                        self._session_combo.setItemData(j, transport)
                log.debug("Updated SSH terminal option: %s", label)
                return
        self._session_combo.addItem(label, userData=transport)
        log.info("Registered SSH terminal option: %s", label)

    def remove_ssh_session(self, name: str) -> None:
        """Remove an SSH terminal option, and the folder entries opened on it."""
        labels = [f"SSH: {name}"] + [
            lbl for lbl, owner in self._ssh_extra.items() if owner == name
        ]
        self._ssh_profiles.pop(name, None)
        for label in labels:
            self._ssh_extra.pop(label, None)
            for i in range(self._session_combo.count()):
                if self._session_combo.itemText(i) == label:
                    # Stop session if active
                    tab = self._tabs.get(label)
                    if tab and tab.session:
                        tab.session.close()
                        tab.session = None
                    if tab:
                        self._release_tab(tab)
                    self._tabs.pop(label, None)
                    if self._active_key == label:
                        self._active_key = None
                    self._session_combo.removeItem(i)
                    break

    def _on_session_switched(self, _index: int) -> None:
        """User switched session in combo box — show that session's buffer."""
        key = self._current_key()
        if key == self._active_key:
            return

        self._active_key = key
        tab = self._get_or_create_tab(key)

        # Every tab keeps its own screen; the widget shows the selected one
        # at its own size, and that session's pty follows.
        self._terminal.attach_screen(tab.screen)
        if tab.session is not None and tab.session.is_active:
            tab.session.resize(*self._terminal.grid_size())

        # Update button states
        has_active_session = tab.session is not None and tab.session.is_active
        self._btn_apply.setVisible(
            bool(getattr(tab.session, "start_lines_dropped", False)) and has_active_session)
        self.refresh_history_choice()
        self._btn_start.setEnabled(not has_active_session)
        self._btn_stop.setEnabled(has_active_session)
        self._status_label.setText(key if has_active_session else tr("Disconnected"))

    def refresh_history_choice(self) -> None:
        """Show the mode of the current entry (another menu may have changed it)."""
        index = SH.MODES.index(self._shown_history_mode())
        if self._history_combo.currentIndex() != index:
            self._history_combo.blockSignals(True)
            self._history_combo.setCurrentIndex(index)
            self._history_combo.blockSignals(False)

    def _current_is_remote(self) -> bool:
        """True when the entry shown is an SSH transport (a local one has none)."""
        return self._session_combo.currentData() is not None

    def _shown_history_mode(self) -> str:
        return SH.default_mode(remote=self._current_is_remote())

    def history_mode(self, remote: bool = False) -> str:
        """The history mode the next shell of this panel starts with."""
        return SH.default_mode(remote=remote)

    def _remote_history_mode(self, label: str) -> str:
        """The history mode of an SSH shell of entry *label*: its saved
        connection's own choice first (core.shell_history.mode_for), as
        the docs say and a Terminal Pane does - the panel took the default
        for every connection, a profile set to Off got Session only."""
        tab = self._tabs.get(label)
        if label in self._remote_tabs and tab is not None:
            return SH.mode_for(tab.profile, remote=True)
        name = self._ssh_extra.get(label) or label.removeprefix("SSH: ")
        return SH.mode_for(self._ssh_profiles.get(name), remote=True)

    def _history_chosen(self, _index: int) -> None:
        mode = self._history_combo.currentData()
        if SH.valid(mode) and mode != self._shown_history_mode():
            try:
                SH.set_override(mode)
            except OSError as exc:  # (a full disk: not saved)
                log.warning("Shell history choice not saved: %s", exc)

    def _show_history(self, session) -> None:
        mode = getattr(session, "history_mode", None)
        if not SH.valid(mode):
            return
        label = tr(SH.LABELS[mode])
        shown = tr("History: {mode}").format(mode=label)
        self._status_label.setText(self._status_label.text() + "  ·  " + shown)
        self._status_label.setToolTip(tr("Shell history: {mode} – {meaning}").format(
            mode=label, meaning=tr(SH.TIPS[mode])))

    def _start_session(self) -> None:
        key = self._current_key()
        tab = self._get_or_create_tab(key)

        if tab.session and tab.session.is_active:
            return  # Already running
        # A new shell in this tab: nothing of the old program's modes (the
        # alternate screen, the mouse, bracketed paste, a scroll region).
        tab.screen.reset_modes()

        idx = self._session_combo.currentIndex()
        transport = self._session_combo.itemData(idx)

        if transport is not None:
            # SSH session - or a Telnet / rlogin / ADB / WinRM one
            # (core.remote_shell), its own connection opened in the background
            from core import remote_shell as RS

            try:
                rows, cols = self._terminal.grid_size()
                if RS.is_opener(transport):
                    mode = transport.fixed_history or self._remote_history_mode(key)
                    tab.session = transport.session(
                        rows=rows, cols=cols, initial_dir=tab.remote_dir, history=mode)
                    self._hold_tab(tab)
                else:
                    tab.session = SSHTerminalSession(
                        transport, initial_dir=tab.remote_dir, rows=rows, cols=cols
                    )
                    tab.session.history_mode = self._remote_history_mode(key)
                tab.session.start()
                self._status_label.setText(tr("Connected: {name}").format(name=key))
            except Exception as e:
                log.error("Failed to start SSH terminal: %s", e)
                self._terminal.message("\n--- " + tr("Error: {error}").format(error=e) + " ---\n")
                return
        else:
            # Local shell
            session = LocalTerminalSession(cwd=tab.cwd)
            session.history_mode = self.history_mode(remote=False)
            try:
                session.start()
                session.resize(*self._terminal.grid_size())
            except Exception as e:  # noqa: BLE001 - no pty, no shell: said here
                # It went to the application's error dialog, and the entry
                # kept a session that never ran.
                log.error("Failed to start local terminal: %s", e)
                try:
                    session.close()
                except Exception:  # noqa: BLE001 - half-made: best effort
                    log.debug("closing a local terminal that did not start", exc_info=True)
                tab.session = None
                self._terminal.message("\n--- " + tr("Error: {error}").format(error=e) + " ---\n")
                return
            tab.session = session
            self._status_label.setText(tr("Local Shell"))

        self._active_key = key
        self._btn_start.setEnabled(False)
        self._btn_stop.setEnabled(True)
        self._read_timer.start()
        self._terminal.setFocus()
        self._show_history(tab.session)

    def _warn_start_lines_dropped(self, key: str, tab: "_TerminalTab") -> None:
        """A remote shell whose prompt was not recognised: its history mode
        and start folder were not applied - the panel's status line and the
        window's status bar say so (the terminal itself already does)."""
        tab.warned = True
        text = tr("{name}: the shell's history mode and start folder were not "
                  "applied – see the terminal.").format(name=key)
        if key == self._current_key():
            self._status_label.setText(text)
            self._btn_apply.show()
        status = getattr(self.window(), "statusBar", None)
        if callable(status) and self.window() is not self:
            try:
                status().showMessage(text, 15000)
            except Exception:  # noqa: BLE001 - the status line says it
                log.debug("status bar message failed", exc_info=True)

    def _apply_start_lines(self) -> None:
        """Apply now: the current entry's shell gets its history mode and
        start folder - the user chose the moment."""
        tab = self._tabs.get(self._current_key())
        apply = getattr(getattr(tab, "session", None), "apply_start_lines", None)
        if not callable(apply):
            return
        refused = apply(cursor_line(self._terminal), cursor_rest(self._terminal))
        if refused:
            self._status_label.setText(refused)
            return
        tab.warned = False  # (a line not confirmed either is said again)
        self._btn_apply.hide()
        self._status_label.setText(tr("Connected: {name}").format(name=self._current_key()))
        self._terminal.setFocus()

    def _hold_tab(self, tab: "_TerminalTab") -> None:
        """A remote shell's own reference on its saved connection: the
        connection stays open while the shell runs, even when its file pane
        closes (as a Terminal Pane's does)."""
        if tab.held or tab.profile is None or tab.manager is None:
            return
        try:
            tab.held = bool(tab.manager.acquire(tab.profile))
        except Exception:  # noqa: BLE001 - no reference: the shell runs anyway
            log.debug("Terminal dock: no reference on the connection", exc_info=True)

    @staticmethod
    def _release_tab(tab: "_TerminalTab") -> None:
        """Give the reference back (on a thread: the last one disconnects,
        which is a goodbye on the network for these protocols)."""
        if not tab.held:
            return
        tab.held = False
        from ui.terminal_pane import _release_later

        _release_later(tab.manager, tab.profile)

    def _stop_session(self) -> None:
        key = self._current_key()
        tab = self._tabs.get(key)
        if tab and tab.session:
            tab.session.close()
            tab.session = None
        if tab:
            self._release_tab(tab)
        self._btn_start.setEnabled(True)
        self._btn_stop.setEnabled(False)
        self._status_label.setText(tr("Disconnected"))
        self._terminal.message("\n--- " + tr("Session ended") + " ---\n")

    def _on_input(self, data: bytes) -> None:
        key = self._current_key()
        tab = self._tabs.get(key)
        if tab and tab.session and tab.session.is_active:
            tab.session.write(data)

    def _program_in_front(self) -> bool | None:
        """(TerminalEmulator.program_in_front) the shown tab's session's answer."""
        tab = self._tabs.get(self._current_key())
        return program_in_front(tab.session if tab is not None else None)

    def _on_answer(self, data: bytes) -> None:
        """The terminal's own answer (a cursor report): not typing."""
        tab = self._tabs.get(self._current_key())
        if tab and tab.session and tab.session.is_active:
            _answer(tab.session, data)

    def _poll_output(self) -> None:
        any_active = False
        more = False
        for key, tab in list(self._tabs.items()):
            if not tab.session:
                continue
            if not tab.session.is_active:
                shown = key == self._current_key() and self._terminal.screen is tab.screen
                feed_left(tab.session,
                          lambda data, tab=tab, shown=shown: self._take_output(tab, data, shown))
                tab.session.close()
                tab.session = None
                self._release_tab(tab)
                # (no wheel into a dead shell as mouse reports or Up keys, no
                # paste markers, scroll region or colours for the next one)
                tab.screen.reset_modes()
                if key == self._current_key():
                    self._btn_start.setEnabled(True)
                    self._btn_stop.setEnabled(False)
                    self._status_label.setText(tr("Disconnected"))
                    self._terminal.message("\n--- " + tr("Session ended") + " ---\n")
                else:
                    tab.screen.feed("\r\n--- Session ended ---\r\n")
                log.info("Terminal session ended: %s", key)
                continue
            any_active = True
            # The visible tab's screen is the widget's: it answers the host
            # itself and draws once below; a background tab's screen only
            # takes the text and its answers go out here.
            shown = key == self._current_key() and self._terminal.screen is tab.screen
            taken, waiting = drain_output(
                tab.session, lambda data, tab=tab, shown=shown: self._take_output(tab, data, shown))
            more = more or waiting
            if getattr(tab.session, "start_lines_dropped", False) and not tab.warned:
                self._warn_start_lines_dropped(key, tab)
            if taken:
                if shown:
                    self._terminal.render()
                # Any session producing output — raised or not — counts
                # as activity so the dock's tab gets highlighted when
                # the user is looking at Log or Transfers.
                self.activity.emit()

        if not any_active:
            self._read_timer.stop()
        else:
            self._read_timer.setInterval(POLL_BUSY_INTERVAL_MS if more else POLL_INTERVAL_MS)

    def _take_output(self, tab: "_TerminalTab", data: bytes, shown: bool) -> None:
        """One piece of *tab*'s output: onto its screen. The screen keeps a
        bounded scrollback (core.vt_screen.DEFAULT_SCROLLBACK lines), so a
        flooding host cannot fill the memory."""
        text = tab.decoder.decode(data)
        if shown:
            self._terminal.append_output(text, render=False)
        else:
            tab.screen.feed(text)
            replies = tab.screen.take_replies()
            if replies:
                _answer(tab.session, replies)

    def _clear_output(self) -> None:
        self._terminal.clear()

    def shutdown(self) -> None:
        self._read_timer.stop()
        for tab in self._tabs.values():
            if tab.session:
                tab.session.close()
                tab.session = None
            self._release_tab(tab)
        self._tabs.clear()

    # ------------------------------------------------------------------
    # New-shell + theme handlers
    # ------------------------------------------------------------------

    def _spawn_local_subshell(self) -> None:
        """Add a fresh "Local Shell #N" entry to the session combo,
        switch to it, AND start the underlying LocalTerminalSession
        immediately. The earlier version only added the combo entry
        and waited for the user to hit Start, which surprised people
        who expected the new tab to be live straight away."""
        # Find the next unused index. We start at #1 so the first
        # extra subshell reads naturally as "Local Shell 1".
        idx = 1
        while True:
            label = tr("Local Shell {n}").format(n=idx)
            existing = [self._session_combo.itemText(i) for i in range(self._session_combo.count())]
            if label not in existing:
                break
            idx += 1
        self._session_combo.addItem(label)
        self._session_combo.setCurrentText(label)
        # Switching the combo wires up the tab; kicking _start_session
        # is what the user expects when they click "+ Local". If start
        # raises (no PTY available, etc.), we surface it via the
        # status label rather than letting the click silently no-op.
        try:
            self._start_session()
        except Exception as exc:  # noqa: BLE001 — UI-level catch
            log.error("Spawn local sub-shell failed: %s", exc)
            self._status_label.setText(tr("Spawn failed: {error}").format(error=exc))
        log.info("Terminal dock: spawned %s", label)

    # ------------------------------------------------------------------
    # Open Terminal Here
    # ------------------------------------------------------------------

    def _unique_label(self, base: str) -> str:
        existing = {self._session_combo.itemText(i) for i in range(self._session_combo.count())}
        if base not in existing:
            return base
        n = 2
        while f"{base} #{n}" in existing:
            n += 1
        return f"{base} #{n}"

    def _open_tab(self, label: str, tab: _TerminalTab, transport=None) -> str:
        """Add *tab* as a new combo entry, switch to it and start it."""
        self._tabs[label] = tab
        self._session_combo.addItem(label, userData=transport)
        self._session_combo.setCurrentText(label)
        try:
            self._start_session()
        except Exception as exc:  # noqa: BLE001 — UI-level catch, like + Local
            log.error("Terminal dock: starting %s failed: %s", label, exc)
            self._status_label.setText(tr("Start failed: {error}").format(error=exc))
        return label

    def open_local_shell_at(self, directory: str) -> str | None:
        """Open a fresh local shell whose working folder is *directory*.

        Returns the new entry's label, or None (with the reason in the
        status line) when the folder no longer exists.
        """
        from core.terminal_here import local_folder_state

        folder = os.path.abspath(directory)
        # (asked on a worker, briefly: a folder on a hung mount froze the
        # window here - P2-M2; one that does not answer in time is left to
        # the shell, which starts at home with a line when it cannot enter it)
        if local_folder_state(folder) is False:
            self._status_label.setText(tr("{folder} is no longer a folder").format(folder=folder))
            log.warning("Terminal dock: %s is no longer a folder", folder)
            return None
        name = os.path.basename(folder.rstrip(os.sep)) or folder
        label = self._unique_label(tr("Local Shell: {name}").format(name=name))
        log.info("Terminal dock: local shell in %s", folder)
        return self._open_tab(label, _TerminalTab(cwd=folder))

    def open_ssh_shell_at(self, name: str, transport, directory: str) -> str | None:
        """Open a fresh shell on *transport* (SSH session *name*) and cd to
        *directory*. Returns the label, or None when the folder name holds
        a control character that cannot be sent to a remote tty - or when
        there is no *transport* (a link that went down): an entry without
        one is a local shell, and what was meant for the server ran here."""
        from core.terminal_here import remote_cd_command

        if transport is None:
            self._status_label.setText(
                tr("The SSH connection of this pane is not active; reconnect first."))
            log.warning("Terminal dock: no transport for the SSH shell on %s", name)
            return None
        try:
            remote_cd_command(directory)
        except ValueError as exc:
            self._status_label.setText(str(exc))
            log.warning("Terminal dock: %s", exc)
            return None
        label = self._unique_label(f"SSH: {name} @ {directory}")
        self._ssh_extra[label] = name
        log.info("Terminal dock: SSH shell on %s in %s", name, directory)
        return self._open_tab(label, _TerminalTab(remote_dir=directory), transport)

    def open_remote_shell_at(self, name: str, opener, directory: str | None, *,
                             profile=None, manager=None) -> str | None:
        """Open a fresh Telnet / rlogin / ADB / WinRM shell (*opener*:
        core.remote_shell) on connection *name*, sent to *directory* where the
        protocol has folders. Returns the label, or None - the reason in the
        status line - when the connection is closed or the folder's name
        cannot be sent. The entry says "[unencrypted]" for a cleartext
        connection (how it is protected in its tooltip) and holds a
        reference on *profile*'s connection in *manager* while it runs."""
        if opener is None or not opener.is_active():
            self._status_label.setText(tr("The connection of this pane is closed; reconnect "
                                          "first."))
            return None
        folder = directory if directory and opener.takes_folder else None
        if folder:
            problem = opener.folder_problem(folder)
            if problem:
                self._status_label.setText(problem)
                log.warning("Terminal dock: %s", problem)
                return None
        where = f" @ {folder}" if folder else ""
        marker = f" [{tr('unencrypted')}]" if opener.unencrypted() else ""
        label = self._unique_label(f"{opener.title()}: {name}{where}{marker}")
        self._remote_tabs[label] = opener
        tab = _TerminalTab(remote_dir=folder)
        tab.profile, tab.manager = profile, manager
        log.info("Terminal dock: %s shell on %s", opener.kind, name)
        label = self._open_tab(label, tab, opener)
        info = opener.security()
        index = self._session_combo.findText(label)
        if index >= 0:
            tip = tr(info.title) + " – " + tr(info.summary)
            if getattr(opener, "preview", False):
                tip += "\n" + tr("Preview: this terminal has not been tried against a real "
                                 "server yet.")
            self._session_combo.setItemData(index, tip, Qt.ItemDataRole.ToolTipRole)
        return label

    def _on_theme_changed(self, theme_name: str) -> None:
        """Live-swap the terminal's colour theme. Affects the visible
        widget for every tab (we only have one TerminalEmulator
        instance — output buffers are per-tab, the widget isn't)."""
        if hasattr(self, "_terminal"):
            self._terminal.set_theme(theme_name)
