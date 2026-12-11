"""A VT100 / xterm screen for the terminal widget: text in, lines out.

The terminal widget used to strip every escape sequence and every
carriage return and append what was left. That works for a plain
``cmd | less``-free bash, and nowhere else: zsh's PROMPT_SP writes "%",
fills the line with blanks and returns with "\\r", line editors redraw
with cursor moves, pagers and editors use the alternate screen.

``VTScreen`` keeps what a terminal keeps - a grid of ``rows`` x ``cols``
cells, a cursor, a scroll region, the alternate screen and a bounded
scrollback - and understands the control functions that shells, pagers,
editors and ``top`` actually send:

* C0: BS, HT, LF / VT / FF, CR, BEL (ignored); C1 controls are dropped.
* ESC: 7 / 8 (save / restore cursor), D (index), E (next line),
  M (reverse index), c (reset), charset designations (ignored).
* CSI: cursor moves A B C D E F G H f d, erase J K X, insert / delete
  @ P L M, scroll S T, region r, save / restore s u, modes h l
  (?1049 / ?1047 / ?47 alternate screen, ?1 cursor keys mode, ?7
  autowrap, ?2004 bracketed paste, ?9 / ?1000 / ?1002 / ?1003 mouse
  reporting and ?1006 its SGR form - for the wheel), device status n
  (the cursor report goes to ``take_replies``); SGR m sets the
  attributes of the cells written after it (below).
* OSC, DCS, PM and APC strings are consumed and dropped, however long
  (an ``imgcat`` picture, a sixel), up to BEL, ESC \\ or a CAN / SUB.
* A C0 control inside a CSI sequence is executed and the sequence goes
  on; ESC inside a sequence or a string starts a new one (xterm).
* A character written over one half of a wide character erases the
  other half as well; so do an erase, an insert or a delete that starts
  or ends inside one, and a resize that cuts through one. A wide
  character does not fit a screen one column wide and is not printed.

**Attributes** (SGR): the 8 + 8 colours (30-37, 90-97, 40-47, 100-107),
the 256 colours (38;5;n) and 24-bit colours (38;2;r;g;b, also in the
colon form 38:2::r:g:b), bold, dim, italic, underline, blink, reverse,
hidden, strike-through, and their resets. Every cell has one (an int, 0
the default; :func:`attr_fg` / :func:`attr_bg` / :data:`BOLD` ... take it
apart) in a grid beside the text grid; an erase, a scroll or an insert
gives the new blank cells the current background (xterm's "background
colour erase", which the xterm-256color terminfo says it has). ESC 7 / 8
and the alternate screen (?1049) save and restore them with the cursor. A
line pushed into the scrollback keeps its attributes as runs
(``scrollback_attrs``, beside ``scrollback``: None for a line in the
default colours); :meth:`VTScreen.rows_with_attrs` gives the rows with
theirs.

Pure Python, no Qt: the widget renders ``scrollback`` + ``screen_lines()``
(with the attributes: ``scrollback_attrs`` + ``rows_with_attrs()``)
and puts its caret on ``cursor``. Every count and size is clamped, so a
hostile host cannot make a parameter allocate or loop beyond the grid.
"""

from __future__ import annotations

import re
import unicodedata
from collections import deque
from functools import lru_cache
from itertools import groupby

#: Lines kept above the screen.
DEFAULT_SCROLLBACK = 5000
#: Largest grid accepted by resize() - a stray huge size must not allocate.
MAX_COLS = 1000
MAX_ROWS = 500
#: More CSI parameters than this are ignored.
_MAX_PARAMS = 32

_GROUND, _ESC, _ESC_INTER, _CSI, _STRING, _STRING_ESC = range(6)

#: CSI finals that move the cursor (A B C D E F G ` H f d a, r homes, u
#: restores) or edit the screen (J K X P @ L M): they end a pending wrap.
_ENDS_PENDING_WRAP = frozenset("ABCDEFG`HfdaruJKXP@LM")

#: Printable ASCII characters: one cell each, nothing to interpret -
#: written a row at a time (VTScreen._print_run).
_ASCII_RUN = re.compile(r"[\x20-\x7e]+")
#: Lines of printable ASCII, each ended by CR LF: what ``cat``, ``ls`` or
#: ``yes`` send - written a block at a time (VTScreen._print_lines).
_ASCII_LINES = re.compile(r"(?:[\x20-\x7e]*\r\n)+")
#: What follows CSI up to its final byte: parameters and intermediates.
_CSI_PARAMS = re.compile(r"[\x20-\x3f]*")
#: The end of an OSC / DCS / PM / APC string: BEL, the ESC of ESC \, or
#: CAN / SUB, which abort it.
_STRING_END = re.compile(r"[\x07\x18\x1a\x1b]")
#: CSI parameters made of decimal numbers and ";" only - the usual kind.
_PLAIN_PARAMS = re.compile(r"[0-9;]*")

# -- attributes ------------------------------------------------------------------------------
#
# A cell's attribute is an int: the foreground colour in bits 0-24, the
# background in bits 25-49, the flags from bit 50 on. A colour is 0 (the
# terminal's default), 1 + n for the palette colour n (0-255), or
# TRUECOLOR | 0xRRGGBB.

_COLOUR_BITS = 25
_COLOUR_MASK = (1 << _COLOUR_BITS) - 1
#: A 24-bit colour (the low 24 bits are 0xRRGGBB).
TRUECOLOR = 1 << 24
_BG_SHIFT = _COLOUR_BITS
_FLAG_SHIFT = 2 * _COLOUR_BITS
_FG_MASK = _COLOUR_MASK
_BG_MASK = _COLOUR_MASK << _BG_SHIFT

BOLD = 1
DIM = 2
ITALIC = 4
UNDERLINE = 8
BLINK = 16
REVERSE = 32
HIDDEN = 64
STRIKE = 128

#: SGR n: the flag it sets, and the SGR that clears it.
_SGR_SET = {1: BOLD, 2: DIM, 3: ITALIC, 4: UNDERLINE, 5: BLINK, 6: BLINK, 7: REVERSE,
            8: HIDDEN, 9: STRIKE, 21: UNDERLINE}
_SGR_CLEAR = {22: BOLD | DIM, 23: ITALIC, 24: UNDERLINE, 25: BLINK, 27: REVERSE, 28: HIDDEN,
              29: STRIKE}


def attr_fg(attr: int) -> int:
    """The foreground colour of *attr*: 0 default, 1 + n palette, TRUECOLOR | rgb."""
    return attr & _FG_MASK


def attr_bg(attr: int) -> int:
    return (attr >> _BG_SHIFT) & _COLOUR_MASK


def attr_flags(attr: int) -> int:
    return attr >> _FLAG_SHIFT


def make_attr(fg: int = 0, bg: int = 0, flags: int = 0) -> int:
    return (fg & _FG_MASK) | ((bg & _COLOUR_MASK) << _BG_SHIFT) | (flags << _FLAG_SHIFT)


def _byte(text: str) -> int | None:
    """A colour index or component: 0-255, empty 0; None past 255 (xterm
    ignores such a colour rather than clamping it)."""
    if not text.isdigit():
        return 0
    value = int(text)
    return value if value <= 255 else None


def _extended_colour(values: list[str]) -> tuple[int | None, int]:
    """The colour of the parameters after 38 / 48 / 58: ``5;n`` or
    ``2;r;g;b`` (the colon form may have a colour space id first:
    ``2::r:g:b``). Returns (colour or None, parameters used); a value past
    255 makes it None, as in xterm."""
    if not values:
        return None, 0
    if values[0] == "5":
        if len(values) < 2:
            return None, len(values)
        index = _byte(values[1])
        return (None if index is None else 1 + index), 2
    if values[0] == "2":
        if len(values) < 4:
            return None, len(values)
        r, g, b = (_byte(v) for v in values[1:4])
        if r is None or g is None or b is None:
            return None, 4
        return TRUECOLOR | (r << 16) | (g << 8) | b, 4
    return None, 1


#: _sgr's results: a listing sets the same few attributes over and over.
_SGR_CACHE: dict[tuple[int, str], int] = {}
_SGR_CACHE_MAX = 4096


def _sgr(attr: int, raw: str) -> int:
    """*attr* after ``CSI raw m``."""
    key = (attr, raw)
    found = _SGR_CACHE.get(key)
    if found is None:
        if len(_SGR_CACHE) >= _SGR_CACHE_MAX:
            _SGR_CACHE.clear()
        found = _SGR_CACHE[key] = _sgr_parse(attr, raw)
    return found


def _sgr_parse(attr: int, raw: str) -> int:
    if not raw:
        return 0
    parts = raw.split(";")[:_MAX_PARAMS]
    i, count = 0, len(parts)
    while i < count:
        part = parts[i]
        i += 1
        if ":" in part:  # 38:2::r:g:b, 38:5:n, 4:3 (an underline style)
            sub = part.split(":")
            code = int(sub[0]) if sub[0].isdigit() else -1
            if code in (38, 48):
                values = sub[1:]
                if values and values[0] == "2" and len(values) >= 5:
                    values = ["2"] + values[2:5]  # (the colour space id)
                colour, _used = _extended_colour(values)
                if colour is not None:
                    attr = _set_colour(attr, colour, code == 48)
            elif code == 4:
                flags = attr_flags(attr)
                flags = flags & ~UNDERLINE if sub[1:2] == ["0"] else flags | UNDERLINE
                attr = (attr & (_FG_MASK | _BG_MASK)) | (flags << _FLAG_SHIFT)
            continue
        n = min(int(part), 99999) if part.isdigit() else 0
        if n == 0:
            attr = 0
        elif 30 <= n <= 37:
            attr = _set_colour(attr, 1 + n - 30, False)
        elif 40 <= n <= 47:
            attr = _set_colour(attr, 1 + n - 40, True)
        elif 90 <= n <= 97:
            attr = _set_colour(attr, 1 + 8 + n - 90, False)
        elif 100 <= n <= 107:
            attr = _set_colour(attr, 1 + 8 + n - 100, True)
        elif n == 39:
            attr &= ~_FG_MASK
        elif n == 49:
            attr &= ~_BG_MASK
        elif n in (38, 48, 58):
            colour, used = _extended_colour(parts[i:])
            i += used
            if colour is not None and n != 58:  # (58: the underline colour)
                attr = _set_colour(attr, colour, n == 48)
        elif n in _SGR_SET:
            attr |= _SGR_SET[n] << _FLAG_SHIFT
        elif n in _SGR_CLEAR:
            attr &= ~(_SGR_CLEAR[n] << _FLAG_SHIFT)
    return attr


def _set_colour(attr: int, colour: int, background: bool) -> int:
    if background:
        return (attr & ~_BG_MASK) | (colour << _BG_SHIFT)
    return (attr & ~_FG_MASK) | colour


#: Attribute runs a scrollback line keeps: a host that gives every cell a
#: colour of its own must not make the 5000 lines of scrollback hold a
#: million runs. (The rest of such a line is kept without colours.)
MAX_SCROLLBACK_RUNS = 128


def _line_text(cells: list[str], attrs: list[int]) -> tuple[str, tuple | None]:
    """A row as the scrollback keeps it: its text without the blanks at the
    end, and the attribute runs of that text (at most MAX_SCROLLBACK_RUNS)."""
    full = "".join(cells)
    text = full.rstrip()
    if not any(attrs):
        return text, None
    runs = _runs(attrs, cells, len(cells) - (len(full) - len(text)))
    if runs is not None and len(runs) > MAX_SCROLLBACK_RUNS:
        runs = runs[:MAX_SCROLLBACK_RUNS]
    return text, runs


def _runs(attrs: list[int], cells: list[str], stop: int):
    """The attribute runs of a row, in characters of its text (a wide
    character's second cell is no character): ((start, end, attr), ...)
    for the attributes other than 0 among the first *stop* cells, or None
    when there are none."""
    if stop <= 0:
        return None
    if stop < len(attrs):
        attrs = attrs[:stop]
    if not any(attrs):
        return None
    if "" in cells[:stop]:
        # A character's offset: the cells before it, less the second halves.
        offsets, at = [], 0
        for cell in cells[:stop]:
            offsets.append(at)
            at += 1 if cell else 0
        offsets.append(at)
    else:
        offsets = None
    out = []
    start = 0
    for value, group in groupby(attrs):
        end = start + len(list(group))
        if value:
            out.append((start, end, value))
        start = end
    if offsets is not None:
        out = [(offsets[a], offsets[b], v) for a, b, v in out if offsets[b] > offsets[a]]
    return tuple(out) or None


@lru_cache(maxsize=4096)
def _width(ch: str) -> int:
    """Columns *ch* takes: 0 for combining marks, 2 for wide, else 1."""
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def _erase_split_wide(line: list[str], start: int, stop: int) -> None:
    """Cells *start* to *stop* (exclusive) of *line* are about to be written:
    a wide character only one half of which is among them goes as a whole -
    its other half becomes a blank, as xterm does. (Its right half is the
    empty cell after it.)"""
    if 0 < start < len(line) and line[start] == "" and _width(line[start - 1]) == 2:
        line[start - 1] = " "
    if stop < len(line) and line[stop] == "":
        line[stop] = " "


def _blank_cells(line: list[str], start: int, stop: int) -> None:
    """Cells *start* to *stop* (exclusive) of *line* become blanks; a wide
    character with one half among them goes whole (erase, CSI K / X)."""
    stop = min(stop, len(line))
    if start >= stop:
        return
    _erase_split_wide(line, start, stop)
    line[start:stop] = [" "] * (stop - start)


def _close_right_edge(line: list[str]) -> None:
    """A wide character in the last cell of *line* lost its right half
    (a resize, CSI @ pushed it over the edge): it goes as a whole."""
    if line and line[-1] and _width(line[-1]) == 2:
        line[-1] = " "


class VTScreen:
    """The screen state of one terminal session."""

    def __init__(
        self, cols: int = 80, rows: int = 24, *, scrollback: int = DEFAULT_SCROLLBACK
    ) -> None:
        self.cols = max(1, min(int(cols), MAX_COLS))
        self.rows = max(1, min(int(rows), MAX_ROWS))
        self.scrollback: deque[str] = deque(maxlen=max(0, int(scrollback)))
        #: The attribute runs of each scrollback line (None: the default
        #: colours) - always as long as ``scrollback``.
        self.scrollback_attrs: deque = deque(maxlen=self.scrollback.maxlen)
        #: Lines ever pushed into the scrollback (keeps counting past maxlen).
        self.scrolled_total = 0
        self._replies = bytearray()
        self._state = _GROUND
        self._params = ""
        self._string_len = 0
        self._reset()

    # -- state -----------------------------------------------------------------

    def _reset(self) -> None:
        self._grid = self._blank_grid()
        #: The attribute of each cell of _grid (0: the default colours).
        self._agrid = [[0] * self.cols for _ in range(self.rows)]
        #: The attribute the next character is written with (SGR).
        self._attr = 0
        self._main: tuple | None = None  # saved main screen while the alternate is shown
        # ... its attributes and the attribute of its cursor
        self._main_attrs: tuple | None = None
        self._saved_attr = 0  # (ESC 7)
        self._row = 0
        self._col = 0
        self._wrap_pending = False
        self._top = 0
        self._bottom = self.rows - 1
        self._autowrap = True
        self._saved = (0, 0)
        # DECCKM (?1h): cursor keys send ESC O A instead of ESC [ A.
        self._app_cursor_keys = False
        # ?2004h: the host wants a paste wrapped in ESC[200~ ... ESC[201~.
        self._bracketed_paste = False
        # ?9 / ?1000 / ?1002 / ?1003: the host wants mouse events (the
        # widget sends it the wheel); ?1006: in the SGR form.
        self._mouse_tracking = 0
        self._mouse_sgr = False
        # ?1007: the host wants the wheel as Up / Down on the alternate screen.
        self._alt_scroll = False
        # Whether the wheel may go to the host (mouse_for_program): a count
        # of feed() calls, the one the alternate screen was switched on in,
        # and whether the mouse was switched on while it was shown, in a
        # later feed. A
        # program draws its screen first and asks for the mouse in a later
        # write (vim, htop); output that switches both on in one go is taken
        # for what it may be - a ``cat`` of a hostile file.
        self._feeds = getattr(self, "_feeds", 0)  # (counts on through ESC c)
        self._alt_feed = 0
        self._mouse_trusted = False

    def _blank_line(self) -> list[str]:
        return [" "] * self.cols

    def _blank_grid(self) -> list[list[str]]:
        return [self._blank_line() for _ in range(self.rows)]

    @property
    def cursor(self) -> tuple[int, int]:
        """(row, column) of the cursor on the screen, both from 0."""
        return self._row, self._col

    @property
    def alternate(self) -> bool:
        """True while the alternate screen (pager, editor) is shown."""
        return self._main is not None

    def cursor_text(self) -> str:
        """The cursor's row up to the cursor (a prompt and what is typed
        after it)."""
        return "".join(self._grid[self._row][:self._col])

    def cursor_rest(self) -> str:
        """The cursor's row from the cursor on (what is typed after the
        cursor, a right prompt; blanks when the cursor is at the line's end)."""
        return "".join(self._grid[self._row][self._col:])

    def screen_lines(self) -> list[str]:
        """The visible rows as text, each ``cols`` cells wide (a wide
        character's second cell is not repeated)."""
        return ["".join(line) for line in self._grid]

    @property
    def attr(self) -> int:
        """The attribute the next character is written with."""
        return self._attr

    def cell_attrs(self, row: int) -> list[int]:
        """The attribute of each cell of screen row *row* (a copy)."""
        return list(self._agrid[row])

    def rows_with_attrs(self) -> tuple[list[str], list]:
        """The visible rows as the widget shows them, and their attribute
        runs (see ``scrollback_attrs``). A row ends after its last
        character - or after its last cell with a background colour or in
        reverse video (a status line, a selection bar)."""
        lines, runs = [], []
        visible = _BG_MASK | (REVERSE << _FLAG_SHIFT)
        for cells, attrs in zip(self._grid, self._agrid):
            full = "".join(cells)
            text = full.rstrip()
            stop = len(cells) - (len(full) - len(text))  # the cells of the text
            tail = attrs[stop:]
            if any(tail) and any(a & visible for a in tail):
                last = stop + max(i for i, a in enumerate(tail) if a & visible) + 1
                text = "".join(cells[:last])
                stop = last
            lines.append(text)
            runs.append(_runs(attrs, cells, stop))
        return lines, runs

    def _erase_attr(self) -> int:
        """The attribute of a cell an erase or a scroll blanks: the current
        background (xterm's background colour erase)."""
        return self._attr & _BG_MASK

    @property
    def application_cursor_keys(self) -> bool:
        """True while the host asked for cursor keys in application mode
        (``CSI ? 1 h``, what curses sends for ``keypad(TRUE)``): the keys
        must go out as ``ESC O A`` instead of ``ESC [ A``."""
        return self._app_cursor_keys

    @property
    def bracketed_paste(self) -> bool:
        """True while the host asked for bracketed paste (``CSI ? 2004 h``,
        what bash 5.1+, zsh and fish send with their prompt): a paste must
        go out between ``ESC [ 200 ~`` and ``ESC [ 201 ~``."""
        return self._bracketed_paste

    def reset_modes(self) -> None:
        """What a program switched on, off again - its shell gone or a new
        one started on this screen: the alternate screen (the main one comes
        back), mouse reporting, application cursor keys, bracketed paste,
        a scroll region, autowrap off and the colours and attributes (SGR).
        The text stays."""
        self._private_mode(1049, False)
        self._mouse_tracking = 0
        self._mouse_sgr = False
        self._alt_scroll = False
        self._mouse_trusted = False
        self._app_cursor_keys = False
        self._bracketed_paste = False
        self._top, self._bottom = 0, self.rows - 1
        self._autowrap = True
        self._wrap_pending = False
        self._attr = 0

    @property
    def mouse_tracking(self) -> int:
        """The mouse reporting the host asked for: 9 (X10), 1000 (normal),
        1002 (button motion), 1003 (any motion); 0 for none. The widget
        sends it the wheel as buttons 64 / 65 (xterm)."""
        return self._mouse_tracking

    @property
    def mouse_sgr(self) -> bool:
        """True while the host asked for SGR mouse reports (``CSI ? 1006 h``):
        ``ESC [ < b ; col ; row M`` instead of ``ESC [ M`` and three bytes."""
        return self._mouse_sgr

    @property
    def alternate_scroll(self) -> bool:
        """True while the host asked for the wheel as Up / Down on the
        alternate screen (``CSI ? 1007 h``, xterm's alternateScroll)."""
        return self._alt_scroll

    @property
    def mouse_for_program(self) -> bool:
        """Whether wheel reports may go to the host: the alternate screen is
        shown and the mouse was asked for while it was, in a later feed()
        than the one that switched it on (a program's own: vim, htop). Never
        on the main screen - the shell's prompt is there."""
        return self._main is not None and bool(self._mouse_tracking) and self._mouse_trusted

    def take_replies(self) -> bytes:
        """Answers the host asked for (cursor reports); empty when none."""
        out = bytes(self._replies)
        self._replies.clear()
        return out

    def resize(self, cols: int, rows: int) -> None:
        """New grid size. Text is kept (cut at the right edge); rows of the
        shell's screen that no longer fit above its cursor go to the
        scrollback, also while the alternate screen is shown. Every cursor
        - the live one, the shell's one saved by the alternate screen and
        the one saved by ESC 7 / CSI s - moves with its text and stays on
        the grid."""
        cols = max(1, min(int(cols), MAX_COLS))
        rows = max(1, min(int(rows), MAX_ROWS))
        if (cols, rows) == (self.cols, self.rows):
            return

        def fit(
            grid: list[list[str]], agrid: list[list[int]], row: int, keep_scrollback: bool
        ) -> tuple[list[list[str]], list[list[int]], int]:
            """*grid* and its attributes *agrid* at the new size and how many
            rows left it at the top; blank rows below the cursor *row* go
            first."""
            grid = [(line + [" "] * cols)[:cols] for line in grid]
            agrid = [(line + [0] * cols)[:cols] for line in agrid]
            for line in grid:
                _close_right_edge(line)
            while len(grid) > rows and not "".join(grid[-1]).strip() and len(grid) - 1 > row:
                grid.pop()
                agrid.pop()
            dropped = max(0, len(grid) - rows)
            for top, atop in zip(grid[:dropped], agrid[:dropped]):
                if keep_scrollback:
                    self._push_scrollback(top, atop)
            del grid[:dropped]
            del agrid[:dropped]
            while len(grid) < rows:
                grid.append([" "] * cols)
                agrid.append([0] * cols)
            return grid, agrid, dropped

        def clamp(row: int, col: int) -> tuple[int, int]:
            return max(0, min(row, rows - 1)), max(0, min(col, cols - 1))

        if self._main is not None:
            saved_grid, (saved_row, saved_col) = self._main
            saved_agrid, saved_attr = self._main_attrs
            saved_grid, saved_agrid, dropped = fit(saved_grid, saved_agrid, saved_row, True)
            self._main = (saved_grid, clamp(saved_row - dropped, saved_col))
            self._main_attrs = (saved_agrid, saved_attr)
        self._grid, self._agrid, dropped = fit(
            self._grid, self._agrid, self._row, self._main is None)
        self.cols, self.rows = cols, rows
        self._row, self._col = clamp(self._row - dropped, self._col)
        self._saved = clamp(self._saved[0] - dropped, self._saved[1])
        self._wrap_pending = False
        self._top, self._bottom = 0, rows - 1

    # -- input -----------------------------------------------------------------

    def feed(self, text: str) -> None:
        """Interpret *text* (decoded output of the host)."""
        self._feeds += 1
        self._feed(text)

    def _feed(self, text: str) -> None:
        # What a flood of output is made of - a run of plain text, CR, LF,
        # a CSI sequence, an OSC string - is taken in one step here; each
        # changes the screen exactly as one character at a time would.
        i, end = 0, len(text)
        while i < end:
            state = self._state
            if state == _GROUND:
                ch = text[i]
                # At the start of the bottom row of the shell's screen whole
                # lines of plain text go in as a block.
                if (
                    not self._col
                    and self._row == self._bottom == self.rows - 1
                    and not self._top
                    and self._main is None
                    and not self._wrap_pending
                    and (" " <= ch <= "~" or ch == "\r")
                ):
                    lines = _ASCII_LINES.match(text, i)
                    if lines:
                        self._print_lines(lines.group())
                        i = lines.end()
                        continue
                if " " <= ch <= "~":
                    j = _ASCII_RUN.match(text, i).end()
                    col = self._col
                    if col + (j - i) < self.cols and not self._wrap_pending:
                        # Fits on the row: no wrap, no scroll, just the cells.
                        line = self._grid[self._row]
                        if line[col] == "" or line[col + j - i] == "":
                            _erase_split_wide(line, col, col + j - i)
                        line[col:col + j - i] = text[i:j]
                        self._agrid[self._row][col:col + j - i] = [self._attr] * (j - i)
                        self._col = col + j - i
                    else:
                        self._print_run(text[i:j])
                    i = j
                    continue
                i += 1
                if ch == "\r":
                    self._col = 0
                    self._wrap_pending = False
                elif ch == "\n":
                    self._linefeed()
                elif ch == "\x1b":
                    self._state = _ESC
                else:
                    code = ord(ch)
                    if code >= 0x20 and code != 0x7F and not 0x80 <= code <= 0x9F:
                        self._print(ch)
                    else:
                        self._control(ch)
            elif state == _CSI:
                # Parameters and intermediates (the first 4 * _MAX_PARAMS are
                # kept), then the final byte; a control character aborts.
                j = _CSI_PARAMS.match(text, i).end()
                if j > i:
                    if len(self._params) < 4 * _MAX_PARAMS:
                        self._params = (self._params + text[i:j])[:4 * _MAX_PARAMS]
                    i = j
                    if i == end:
                        break
                ch = text[i]
                i += 1
                if "@" <= ch <= "~":
                    self._state = _GROUND
                    self._csi(ch, self._params)
                elif ch < " ":
                    # A control inside: ESC starts a new sequence, CAN / SUB
                    # abort this one, the others run and it goes on.
                    if ch == "\x1b":
                        self._state = _ESC
                    elif ch in "\x18\x1a":
                        self._state = _GROUND
                    else:
                        self._control(ch)
                else:  # anything else ends it
                    self._state = _GROUND
            elif state == _ESC:
                self._escape(text[i])
                i += 1
            elif state == _ESC_INTER:
                # ESC ( B, ESC % G, ...: one final byte after the intermediates.
                if not 0x20 <= ord(text[i]) <= 0x2F:
                    self._state = _GROUND
                i += 1
            elif state == _STRING:
                # Dropped up to BEL, ESC or CAN / SUB, however long: nothing
                # of it is kept (a picture is megabytes of base64).
                found = _STRING_END.search(text, i)
                stop = found.start() if found else end
                self._string_len += stop - i
                i = stop
                if i < end:
                    self._state = _STRING_ESC if text[i] == "\x1b" else _GROUND
                    i += 1
            elif text[i] == "\\":  # _STRING_ESC: ESC \ ends the string
                self._state = _GROUND
                i += 1
            else:  # any other character: the ESC began a new sequence
                self._state = _ESC

    def _control(self, ch: str) -> None:
        if ch == "\r":
            self._col = 0
            self._wrap_pending = False
        elif ch in "\n\x0b\x0c":
            self._linefeed()
        elif ch == "\x08":
            if self._col > 0:
                self._col -= 1
            self._wrap_pending = False
        elif ch == "\t":
            self._col = min(self.cols - 1, (self._col // 8 + 1) * 8)
            self._wrap_pending = False
        # BEL, NUL, SO / SI, DEL and C1: nothing to show.

    def _escape(self, ch: str) -> None:
        self._state = _GROUND
        if ch == "[":
            self._state = _CSI
            self._params = ""
        elif ch in "]P^_X":
            self._state = _STRING
            self._string_len = 0
        elif 0x20 <= ord(ch) <= 0x2F:
            self._state = _ESC_INTER
        elif ch == "7":
            self._saved = (self._row, self._col)
            self._saved_attr = self._attr
        elif ch == "8":
            self._row, self._col = self._saved
            self._attr = self._saved_attr
            self._wrap_pending = False
        elif ch == "D":
            self._linefeed()
        elif ch == "E":
            self._col = 0
            self._linefeed()
        elif ch == "M":
            self._reverse_index()
        elif ch == "c":
            self._reset()
        # ESC = / ESC > (keypad modes) and the rest: ignored.

    # -- printing --------------------------------------------------------------

    def _print(self, ch: str) -> None:
        width = _width(ch)
        if width == 0 or width > self.cols:
            return  # a wide character does not fit a screen one column wide
        if self._wrap_pending:
            self._col = 0
            self._linefeed()
            self._wrap_pending = False
        if width == 2 and self._col == self.cols - 1:
            if not self._autowrap:
                return
            line = self._grid[self._row]
            _erase_split_wide(line, self._col, self._col + 1)
            line[self._col] = " "
            self._col = 0
            self._linefeed()
        line = self._grid[self._row]
        _erase_split_wide(line, self._col, self._col + width)
        line[self._col] = ch
        attrs = self._agrid[self._row]
        attrs[self._col] = self._attr
        if width == 2:
            line[self._col + 1] = ""
            attrs[self._col + 1] = self._attr
        last = self._col + width - 1
        if last >= self.cols - 1:
            self._col = self.cols - 1
            self._wrap_pending = self._autowrap
        else:
            self._col = last + 1

    def _print_run(self, run: str) -> None:
        """``_print`` of every character of *run* (printable ASCII: one cell
        each), a row at a time: the same cells, cursor, wraps and scrolls."""
        cols = self.cols
        i, end = 0, len(run)
        while i < end:
            if self._wrap_pending:
                self._col = 0
                self._linefeed()
            line = self._grid[self._row]
            col = self._col
            take = min(cols - col, end - i)
            _erase_split_wide(line, col, col + take)
            line[col:col + take] = run[i:i + take]
            self._agrid[self._row][col:col + take] = [self._attr] * take
            i += take
            if col + take < cols:
                self._col = col + take
                continue
            self._col = cols - 1
            self._wrap_pending = self._autowrap
            if not self._autowrap and i < end:
                line[cols - 1] = run[-1]  # each further character overwrites the last cell
                return

    def _print_lines(self, block: str) -> None:
        """``_print_run``, CR and LF of every line of *block* (printable
        ASCII, each line ended by CR LF) from the start of the bottom row
        of the shell's screen, the scroll region the whole screen: a line
        fills one row or wraps into more, each row scrolls the top one into
        the scrollback. Only the rows still on the screen at the end are
        made; the rows that pass through go to the scrollback as text."""
        cols, rows, grid = self.cols, self.rows, self._grid
        lines = block.split("\r\n")
        del lines[-1]  # after the last CR LF
        if max(map(len, lines)) > cols:
            if self._autowrap:  # a row each cols characters ("" is one row too)
                lines = [line[k:k + cols] for line in lines
                         for k in range(0, len(line), cols) or (0,)]
            else:  # each character past the row overwrites its last cell
                lines = [line if len(line) <= cols else line[:cols - 1] + line[-1]
                         for line in lines]
        count = len(lines)
        first = lines[0]
        attr = self._attr
        agrid = self._agrid
        _erase_split_wide(grid[-1], 0, len(first))
        grid[-1][:len(first)] = first  # over what the bottom row holds
        agrid[-1][:len(first)] = [attr] * len(first)
        # What leaves the screen: its own rows, then the rows after the first.
        passing = max(1, count - rows + 1)  # lines[1:passing] leave as well
        if self.scrollback.maxlen:
            leaving = [_line_text(row, arow) for row, arow in zip(grid[:count], agrid[:count])]
            self.scrollback.extend(text for text, _runs_ in leaving)
            self.scrollback_attrs.extend(runs for _text, runs in leaving)
            passed = [line.rstrip() for line in lines[1:passing]]
            self.scrollback.extend(passed)
            self.scrollback_attrs.extend(
                ((0, len(text), attr),) if attr and text else None for text in passed)
        self.scrolled_total += count
        grid[:] = (grid[count:]
                   + [list(line.ljust(cols)) for line in lines[passing:]]
                   + [[" "] * cols])
        blank = attr & _BG_MASK  # (a line scrolled in is erased first)
        agrid[:] = (agrid[count:]
                    + [[attr] * len(line) + [blank] * (cols - len(line))
                       for line in lines[passing:]]
                    + [[blank] * cols])

    def _push_scrollback(self, line: list[str], attrs: list[int]) -> None:
        if self.scrollback.maxlen:
            text, runs = _line_text(line, attrs)
            self.scrollback.append(text)
            self.scrollback_attrs.append(runs)
        self.scrolled_total += 1

    def _scroll_up(self, count: int = 1) -> None:
        count = max(1, min(count, self._bottom - self._top + 1))
        blank = self._erase_attr()
        for _ in range(count):
            top = self._grid.pop(self._top)
            atop = self._agrid.pop(self._top)
            if self._top == 0 and self._main is None:
                self._push_scrollback(top, atop)
            self._grid.insert(self._bottom, self._blank_line())
            self._agrid.insert(self._bottom, [blank] * self.cols)

    def _scroll_down(self, count: int = 1) -> None:
        count = max(1, min(count, self._bottom - self._top + 1))
        blank = self._erase_attr()
        for _ in range(count):
            self._grid.pop(self._bottom)
            self._agrid.pop(self._bottom)
            self._grid.insert(self._top, self._blank_line())
            self._agrid.insert(self._top, [blank] * self.cols)

    def _linefeed(self) -> None:
        self._wrap_pending = False
        row = self._row
        if row == self._bottom:
            # _scroll_up(1) - a step of every line of an output flood - inline.
            grid, top = self._grid, self._top
            line = grid.pop(top)
            attrs = self._agrid.pop(top)
            if top == 0 and self._main is None:
                if self.scrollback.maxlen:
                    text, runs = _line_text(line, attrs)
                    self.scrollback.append(text)
                    self.scrollback_attrs.append(runs)
                self.scrolled_total += 1
            grid.insert(row, [" "] * self.cols)
            self._agrid.insert(row, [self._attr & _BG_MASK] * self.cols)
        elif row < self.rows - 1:
            self._row = row + 1

    def _reverse_index(self) -> None:
        self._wrap_pending = False
        if self._row == self._top:
            self._scroll_down()
        elif self._row > 0:
            self._row -= 1

    # -- CSI -------------------------------------------------------------------

    def _csi(self, final: str, raw: str) -> None:
        if final == "m":
            # SGR: no wrap ends. CSI > ... m and the like are other functions.
            if raw[:1] not in ("?", ">", "=", "<"):
                self._attr = _sgr(self._attr, raw)
            return
        private = raw[:1] in ("?", ">", "=", "<")
        body = raw[1:] if private else raw
        if _PLAIN_PARAMS.fullmatch(body):  # the usual "12;40"
            params = [min(int(part), 99999) if part else 0
                      for part in body.split(";")[:_MAX_PARAMS]]
        else:
            body = "".join(c for c in body if c.isdigit() or c in ";:")
            params = []
            for part in body.split(";")[:_MAX_PARAMS]:
                part = part.split(":")[0]
                params.append(min(int(part), 99999) if part.isdigit() else 0)

        def arg(i: int = 0, default: int = 1) -> int:
            value = params[i] if i < len(params) else 0
            return value if value else default

        if private:
            if final in "hl" and raw[:1] == "?":
                for mode in params:
                    self._private_mode(mode, final == "h")
            return

        # Only a cursor move or an edit of the screen ends a pending wrap;
        # SGR, modes, save and reports leave it, as xterm does.
        if final in _ENDS_PENDING_WRAP:
            self._wrap_pending = False
        rows, cols = self.rows, self.cols
        if final == "A":
            self._row = max(self._top if self._row >= self._top else 0, self._row - arg())
        elif final == "B":
            self._row = min(
                self._bottom if self._row <= self._bottom else rows - 1, self._row + arg()
            )
        elif final in "Ca":
            self._col = min(cols - 1, self._col + arg())
        elif final == "D":
            self._col = max(0, self._col - arg())
        elif final == "E":
            self._row = min(rows - 1, self._row + arg())
            self._col = 0
        elif final == "F":
            self._row = max(0, self._row - arg())
            self._col = 0
        elif final in "G`":
            self._col = min(cols - 1, arg() - 1)
        elif final in "Hf":
            self._row = min(rows - 1, arg(0) - 1)
            self._col = min(cols - 1, arg(1) - 1)
        elif final == "d":
            self._row = min(rows - 1, arg() - 1)
        elif final == "J":
            self._erase_display(arg(0, 0))
        elif final == "K":
            self._erase_line(arg(0, 0))
        elif final == "X":
            n = arg()
            _blank_cells(self._grid[self._row], self._col, self._col + n)
            self._blank_attrs(self._row, self._col, self._col + n)
        elif final == "P":
            line = self._grid[self._row]
            attrs = self._agrid[self._row]
            n = min(arg(), cols - self._col)
            _erase_split_wide(line, self._col, self._col + n)
            del line[self._col:self._col + n]
            line.extend([" "] * n)
            del attrs[self._col:self._col + n]
            attrs.extend([self._erase_attr()] * n)
        elif final == "@":
            line = self._grid[self._row]
            attrs = self._agrid[self._row]
            n = min(arg(), cols - self._col)
            _erase_split_wide(line, self._col, self._col)
            line[self._col:self._col] = [" "] * n
            del line[cols:]
            attrs[self._col:self._col] = [self._erase_attr()] * n
            del attrs[cols:]
            _close_right_edge(line)
        elif final == "L":
            if self._top <= self._row <= self._bottom:
                blank = self._erase_attr()
                for _ in range(min(arg(), self._bottom - self._row + 1)):
                    self._grid.pop(self._bottom)
                    self._grid.insert(self._row, self._blank_line())
                    self._agrid.pop(self._bottom)
                    self._agrid.insert(self._row, [blank] * cols)
                self._col = 0
        elif final == "M":
            if self._top <= self._row <= self._bottom:
                blank = self._erase_attr()
                for _ in range(min(arg(), self._bottom - self._row + 1)):
                    self._grid.pop(self._row)
                    self._grid.insert(self._bottom, self._blank_line())
                    self._agrid.pop(self._row)
                    self._agrid.insert(self._bottom, [blank] * cols)
                self._col = 0
        elif final == "S":
            self._scroll_up(arg())
        elif final == "T":
            self._scroll_down(arg())
        elif final == "r":
            top = arg(0) - 1
            bottom = (params[1] if len(params) > 1 and params[1] else rows) - 1
            top, bottom = max(0, top), min(rows - 1, bottom)
            if top < bottom:
                self._top, self._bottom = top, bottom
                self._row, self._col = 0, 0
        elif final == "s":
            self._saved = (self._row, self._col)
        elif final == "u":
            self._row, self._col = self._saved
        elif final == "n":
            if arg(0, 0) == 6:
                self._replies += f"\x1b[{self._row + 1};{self._col + 1}R".encode()
            elif arg(0, 0) == 5:
                self._replies += b"\x1b[0n"
        # Everything else: accepted, nothing to change.

    def _asked_on_own_screen(self) -> bool:
        """A wheel mode asked for now is a program's own: the alternate
        screen is shown and was switched on in an earlier feed()."""
        return self._main is not None and self._feeds > self._alt_feed

    def _private_mode(self, mode: int, on: bool) -> None:
        if mode in (1049, 1047, 47):
            if on and self._main is None:
                self._alt_feed = self._feeds
                # (modes asked for before it - on the shell's screen - are
                # no program's of this screen)
                self._mouse_trusted = False
                self._main = (self._grid, (self._row, self._col))
                self._main_attrs = (self._agrid, self._attr)
                self._grid = self._blank_grid()
                self._agrid = [[0] * self.cols for _ in range(self.rows)]
                self._top, self._bottom = 0, self.rows - 1
            elif not on and self._main is not None:
                self._grid, (self._row, self._col) = self._main
                self._agrid, self._attr = self._main_attrs
                self._main = None
                self._main_attrs = None
                self._top, self._bottom = 0, self.rows - 1
                # (the program that asked for the mouse is gone with its
                # screen: reports at the shell's prompt would be typed junk)
                self._mouse_tracking = 0
                self._mouse_sgr = False
                self._alt_scroll = False
                self._mouse_trusted = False
            self._wrap_pending = False
        elif mode == 1:
            self._app_cursor_keys = on
        elif mode == 2004:
            self._bracketed_paste = on
        elif mode in (9, 1000, 1002, 1003):
            if on:
                self._mouse_tracking = mode
                self._mouse_trusted = self._asked_on_own_screen()
            elif self._mouse_tracking == mode:
                self._mouse_tracking = 0
                self._mouse_trusted = False
        elif mode == 1006:
            self._mouse_sgr = on
        elif mode == 1007:
            self._alt_scroll = on  # (kept as a mode; the wheel sends no keys for it)
        elif mode == 7:
            self._autowrap = on
            if not on:
                self._wrap_pending = False

    def _erase_line(self, how: int) -> None:
        line = self._grid[self._row]
        if how == 0:
            start, end = self._col, self.cols
        elif how == 1:
            start, end = 0, self._col + 1
        else:
            start, end = 0, self.cols
        _blank_cells(line, start, end)
        self._blank_attrs(self._row, start, end)

    def _blank_attrs(self, row: int, start: int, stop: int) -> None:
        """Cells *start* to *stop* (exclusive) of *row* were blanked: they
        take the current background. (A wide character with one half among
        them went whole: its other half is a blank of its old attribute.)"""
        attrs = self._agrid[row]
        stop = min(stop, len(attrs))
        if start < stop:
            attrs[start:stop] = [self._erase_attr()] * (stop - start)

    def _erase_display(self, how: int) -> None:
        if how == 0:
            self._erase_line(0)
            rows = range(self._row + 1, self.rows)
        elif how == 1:
            self._erase_line(1)
            rows = range(0, self._row)
        else:
            rows = range(self.rows)
            if how == 3:
                self.scrollback.clear()
                self.scrollback_attrs.clear()
        blank = self._erase_attr()
        for r in rows:
            self._grid[r] = self._blank_line()
            self._agrid[r] = [blank] * self.cols


# -- what a character does, one at a time ---------------------------------------------------------

#: :meth:`VTTokenizer.kind` answers: a character drawn into a cell; a control
#: that moves the cursor (CR, LF, VT, FF, TAB, ESC D / E / M / c / 8); BS;
#: anything that draws nothing (a sequence, a string, NUL, BEL, SO / SI,
#: DEL, C1, a combining mark).
DRAWN, MOVES, BACKSPACE, INVISIBLE = range(4)

_MOVING_CONTROLS = frozenset("\r\n\x0b\x0c\t")
_MOVING_ESCAPES = frozenset("DEMc8")


class VTTokenizer:
    """VTScreen's parser states (:meth:`VTScreen.feed`), one character at a
    time, and what each character does on the screen - for whoever must
    know what the terminal draws without drawing it (core.remote_shell's
    Redactor). Kept in step with ``feed`` by
    tests/test_vt_tokenizer_matches_the_screen.py, which runs both over
    random streams and compares their states after every character."""

    __slots__ = ("state",)

    def __init__(self) -> None:
        self.state = _GROUND

    def kind(self, ch: str) -> int:
        state = self.state
        if state == _GROUND:
            if ch == "\x1b":
                self.state = _ESC
                return INVISIBLE
            code = ord(ch)
            if code >= 0x20 and code != 0x7F and not 0x80 <= code <= 0x9F:
                return DRAWN if _width(ch) else INVISIBLE
            return _control_kind(ch)
        if state == _CSI:
            code = ord(ch)
            if 0x20 <= code <= 0x3F:
                return INVISIBLE  # parameters, intermediates
            if 0x40 <= code <= 0x7E:
                self.state = _GROUND
                return INVISIBLE
            if code < 0x20:
                if ch == "\x1b":
                    self.state = _ESC
                elif ch in "\x18\x1a":
                    self.state = _GROUND
                else:
                    return _control_kind(ch)  # (run inside it; the CSI goes on)
                return INVISIBLE
            self.state = _GROUND  # anything else ends it
            return INVISIBLE
        if state == _ESC:
            self.state = _GROUND
            if ch == "[":
                self.state = _CSI
            elif ch in "]P^_X":
                self.state = _STRING
            elif 0x20 <= ord(ch) <= 0x2F:
                self.state = _ESC_INTER
            elif ch in _MOVING_ESCAPES:
                return MOVES
            return INVISIBLE
        if state == _ESC_INTER:
            if not 0x20 <= ord(ch) <= 0x2F:
                self.state = _GROUND
            return INVISIBLE
        if state == _STRING:
            if ch in "\x07\x18\x1a":
                self.state = _GROUND
            elif ch == "\x1b":
                self.state = _STRING_ESC
            return INVISIBLE
        # _STRING_ESC: ESC \ ends the string; anything else: the ESC began a
        # new sequence, and this character is its first.
        if ch == "\\":
            self.state = _GROUND
            return INVISIBLE
        self.state = _ESC
        return self.kind(ch)

    @property
    def ground(self) -> bool:
        return self.state == _GROUND


def _control_kind(ch: str) -> int:
    if ch == "\x08":
        return BACKSPACE
    if ch in _MOVING_CONTROLS:
        return MOVES
    return INVISIBLE  # (NUL, BEL, SO / SI, DEL, C1, the other C0)


__all__ = [
    "BACKSPACE", "BLINK", "BOLD", "DEFAULT_SCROLLBACK", "DIM", "DRAWN", "HIDDEN", "INVISIBLE",
    "ITALIC", "MAX_COLS", "MAX_ROWS", "MOVES", "REVERSE", "STRIKE", "TRUECOLOR", "UNDERLINE",
    "VTScreen", "VTTokenizer", "attr_bg", "attr_fg", "attr_flags", "make_attr",
]
