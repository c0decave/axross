"""Release review 0.15.187 of the terminal's colours and of how a shell
starts (review-0.15.187-1): attacks on the colour renderer, the shell start
and the other changes since 0.15.186.

* F1 (Medium): a full drawing (the alternate screen left, a resize, a
  theme, 2000 lines at once) gave every scrollback line its colour runs at
  once: 5000 lines of 128 runs were 640 000 format ranges, ~0.4 s of the
  window's CPU (1.1-1.4 s wall under load) - and a host sends
  ``ESC[?1049h ESC[?1049l`` (16 bytes) for one such drawing every frame.
  Now a drawing colours the newest PAINT_RUNS_AT_ONCE runs; older lines
  are coloured when scrolled into view.
* F2 (Medium): one poll fed a whole 16 KiB piece to the screen; an erase
  or scroll of the whole screen costs rows x cols per 4-6 bytes
  (``ESC[999S``: 0.5 s per 16 KiB at 250 x 70, 12 s at the largest grid;
  the cell attributes of 0.15.187 doubled it). Now the output is fed in
  pieces that shrink while they are slow (at most OUTPUT_FEED_BYTES), and
  what the poll's time had no room for waits for the next poll.
* F3 (Low): ``38;5;n`` past 255 and a 24-bit component past 255 set a
  clamped colour; xterm ignores them.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets")
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import vt_screen as VT  # noqa: E402
from core.vt_screen import VTScreen  # noqa: E402

APP = QApplication.instance() or QApplication([])
E = b"\x1b"


@pytest.fixture
def settings(monkeypatch):
    """settings.json in memory (colours on: the default)."""
    from core import open_limits as OL

    store: dict = {}
    monkeypatch.setattr(OL, "read_setting", lambda key, default=None: store.get(key, default))
    monkeypatch.setattr(OL, "write_setting", lambda key, value: store.__setitem__(key, value))
    return store


def _coloured_scrollback(term, lines=5100):
    """Fill *term*'s scrollback with lines of 128+ colour runs each."""
    cols = term.screen.cols
    line = b"".join(b"\x1b[38;5;%dm#" % (j % 256) for j in range(cols - 1)) + b"\r\n"
    for _ in range(0, lines, 200):
        term.feed_bytes(line * 200, render=False)
    term._render()


def _runs_in_document(term) -> int:
    doc = term.document()
    block, count = doc.firstBlock(), 0
    while block.isValid():
        count += len(block.layout().formats())
        block = block.next()
    return count


def _term(width=1300, height=700):
    from ui.terminal_widget import TerminalEmulator

    term = TerminalEmulator()
    term.resize(width, height)
    term.show()
    APP.processEvents()
    return term


# ============================================================================
# F1: a full drawing does not colour the whole scrollback at once
# ============================================================================


def test_attack_leaving_the_alternate_screen_does_not_colour_5000_lines_at_once(settings):
    term = _term()
    assert term.screen.cols > 129  # lines of more than 128 runs
    _coloured_scrollback(term)
    assert len(term.screen.scrollback) == 5000
    # the host: ESC[?1049h ESC[?1049l - a full drawing per frame
    term.feed_bytes(b"\x1b[?1049h")
    term.flush_render()
    term.feed_bytes(b"\x1b[?1049l")
    started = time.thread_time()
    term.flush_render()
    took = time.thread_time() - started
    # 640 000 runs before; now the newest PAINT_RUNS_AT_ONCE (+ the screen's rows)
    assert _runs_in_document(term) <= 4096 + term.screen.cols * term.screen.rows + 128
    assert took < 0.25, took  # measured: 0.42 s before, ~0.01 s after
    term.deleteLater()


def test_attack_two_thousand_coloured_lines_in_one_drawing_stay_bounded(settings):
    term = _term()
    _coloured_scrollback(term, lines=300)
    before = _runs_in_document(term)
    cols = term.screen.cols
    line = b"".join(b"\x1b[48;5;%dm " % (j % 256) for j in range(cols - 1)) + b"\x1b[0mx\r\n"
    shown = term.screen.scrolled_total
    term.feed_bytes(line * 1999, render=False)  # the incremental path (< RENDER_REPLACE_LINES)
    assert term.screen.scrolled_total - shown == 1999
    term._render()
    assert _runs_in_document(term) - before <= 4096 + term.screen.cols * term.screen.rows + 128
    term.deleteLater()


def test_happy_lines_scrolled_into_view_get_their_colours(settings):
    term = _term()
    _coloured_scrollback(term)
    term._render(full=True)
    doc = term.document()
    first = doc.firstBlock()
    assert first.text().startswith("#") and first.layout().formats() == []  # not yet
    term.verticalScrollBar().setValue(0)
    APP.processEvents()
    ranges = first.layout().formats()
    assert len(ranges) == 128
    # the colour of each run is the line's own: 38;5;n -> palette n
    from ui.terminal_widget import palette_rgb

    for n, item in enumerate(ranges[:20]):
        assert (item.start, item.length) == (n, 1)
        assert item.format.foreground().color().getRgb()[:3] == palette_rgb(n % 256)
    # a line further down, scrolled to, as well
    bar = term.verticalScrollBar()
    bar.setValue(bar.maximum() // 2)
    APP.processEvents()
    block = term.firstVisibleBlock()
    assert block.blockNumber() > 0 and len(block.layout().formats()) == 128
    term.deleteLater()


def test_edge_a_line_scrolled_into_view_after_more_output_gets_its_own_colours(settings):
    term = _term()
    for i in range(3000):
        term.feed_bytes(b"\x1b[3%dmline %d\x1b[0m\r\n" % (1 + i % 7, i), render=False)
    term._render(full=True)
    # more output, not drawn yet: the document lags the scrollback
    term.feed_bytes(b"\x1b[31mlater\x1b[0m\r\n" * 3, render=False)
    term._render_pending = False
    term._frame_timer.stop()
    term.verticalScrollBar().setValue(0)
    APP.processEvents()
    block = term.firstVisibleBlock()
    for _ in range(5):
        text = block.text()
        number = int(text.split()[1])
        (item,) = block.layout().formats()
        from ui.terminal_widget import palette_rgb

        assert item.format.foreground().color().getRgb()[:3] == palette_rgb(1 + number % 7), text
        block = block.next()
    term.deleteLater()


def test_happy_a_small_scrollback_is_coloured_at_once_as_before(settings):
    term = _term(700, 300)
    for i in range(200):
        term.feed_bytes(b"\x1b[32mline %d\x1b[0m\r\n" % i, render=False)
    term._render(full=True)
    doc = term.document()
    assert doc.firstBlock().text() == "line 0" and len(doc.firstBlock().layout().formats()) == 1
    term.deleteLater()


# ============================================================================
# F2: a hostile flood is fed in pieces the poll's time has room for
# ============================================================================


class _Session:
    def __init__(self, pieces):
        self.pieces = list(pieces)

    def read_ready(self, size=16384):
        return self.pieces.pop(0) if self.pieces else b""


def test_attack_a_full_screen_scroll_flood_keeps_each_poll_short(settings):
    from ui.terminal_widget import OUTPUT_FEED_BYTES, drain_output

    screen = VTScreen(250, 70)
    data = b"\x1b[999S" * 10000  # 60 kB
    session = _Session([data[i:i + 16384] for i in range(0, len(data), 16384)])
    fed = []

    def feed(piece):
        fed.append(len(piece))
        screen.feed(piece.decode())

    worst, total = 0.0, 0
    for _ in range(5000):
        started = time.thread_time()
        taken, more = drain_output(session, feed)
        worst = max(worst, time.thread_time() - started)
        total += taken
        if not more:
            break
    assert total == len(data)  # nothing lost, nothing twice
    assert max(fed) <= OUTPUT_FEED_BYTES
    # 16 KiB at once took 0.5 s here (12 s at the largest grid)
    assert worst < 0.25, worst
    assert screen.scrolled_total == 10000 * 70


def test_happy_plain_output_still_goes_in_large_pieces_and_in_order(settings):
    from ui.terminal_widget import drain_output

    data = b"".join(b"line %d\r\n" % i for i in range(20000))
    session = _Session([data[i:i + 16384] for i in range(0, len(data), 16384)])
    got = []
    for _ in range(1000):
        _taken, more = drain_output(session, got.append, budget_s=0.001)
        if not more:
            break
    assert b"".join(got) == data


def test_sad_what_a_poll_has_no_time_for_waits_for_the_next_poll():
    from ui.terminal_widget import drain_output

    session = _Session([b"a" * 5000, b"b" * 10])
    got = []
    taken, more = drain_output(session, got.append, budget_s=0.0)
    assert more and taken == sum(map(len, got)) and taken < 5000
    while more:
        taken, more = drain_output(session, got.append, budget_s=0.0)
    assert b"".join(got) == b"a" * 5000 + b"b" * 10


def test_edge_a_slow_feed_gets_smaller_pieces():
    from ui.terminal_widget import OUTPUT_FEED_MIN_BYTES, drain_output

    session = _Session([b"x" * 16384] * 4)  # (more than 20 polls take)
    sizes = []

    def slow(piece):
        sizes.append(len(piece))
        end = time.perf_counter() + 0.02
        while time.perf_counter() < end:
            pass

    for _ in range(20):  # (each piece takes 20 ms: more than a quarter of 40 ms)
        drain_output(session, slow, budget_s=0.04)
    assert sizes[-1] == OUTPUT_FEED_MIN_BYTES and sizes[0] > sizes[-1]


# ============================================================================
# F3: colours xterm does not take
# ============================================================================


@pytest.mark.parametrize("sgr", [
    "38;5;256", "38;5;999999", "38;2;256;0;0", "38;2;0;0;300", "38:5:300", "38:2::1:2:999",
])
def test_sad_a_colour_out_of_range_is_ignored_as_xterm_does(sgr):
    screen = VTScreen(20, 2)
    screen.feed("\x1b[32m\x1b[" + sgr + "mX")
    assert VT.attr_fg(screen.cell_attrs(0)[0]) == 1 + 2  # still green


def test_happy_the_largest_colours_are_taken():
    screen = VTScreen(20, 2)
    screen.feed("\x1b[38;5;255;48;2;255;255;255mX")
    attr = screen.cell_attrs(0)[0]
    assert VT.attr_fg(attr) == 256 and VT.attr_bg(attr) == VT.TRUECOLOR | 0xFFFFFF


# ============================================================================
# Attacks that found nothing - kept as regression tests
# ============================================================================


@pytest.mark.parametrize("junk", [
    "\x1b]0;evil title\x07", "\x1b]2;evil\x1b\\", "\x1b]52;c;ZXZpbA==\x07",
    "\x1b]8;;https://evil.example/\x07link\x1b]8;;\x07", "\x1bP$qm\x1b\\", "\x1b[21t", "\x1b[14t",
    "\x1b]10;?\x07", "\x1b]4;1;?\x07", "\x1b[>c", "\x1b[c", "\x1bZ", "\x1b]1337;File=:QQ==\x07",
])
def test_attack_osc_dcs_and_reports_do_nothing_but_draw(settings, junk):
    """No title, clipboard write (OSC 52), hyperlink, colour or window
    report: nothing is answered and only the plain text is drawn."""
    from ui.terminal_widget import TerminalEmulator

    term = TerminalEmulator()
    sent = []
    term.data_ready.connect(sent.append)
    title = term.window().windowTitle()
    clip = QApplication.clipboard().text()
    term.feed_bytes(("A" + junk + "B").encode())
    term.flush_render()
    assert sent == []
    assert term.toPlainText().splitlines()[0].rstrip() in ("AB", "AlinkB")
    assert term.window().windowTitle() == title and QApplication.clipboard().text() == clip
    term.deleteLater()


def test_attack_hostile_sgr_never_raises_and_stays_bounded():
    screen = VTScreen(80, 24)
    for seq in ("\x1b[" + ";".join(["38;2"] * 5000) + "mX", "\x1b[" + "9" * 100000 + "mX",
                "\x1b[38:2:" + "1" * 10000 + "mX", "\x1b[" + ":" * 10000 + "mX",
                "\x1b[38;5mX", "\x1b[48;2;1mX", "\x1b[38;2;1;2;3;4;5;6;7mX",
                "\x1b]" + "x" * 1_000_000, "\x07\x1b[31mY"):
        screen.feed(seq)
    assert VT.attr_fg(screen.attr) == 2  # the last one's red


def _passwd(tmp_path, text):
    path = tmp_path / "passwd"
    path.write_bytes(text)
    return str(path)


@pytest.mark.skipif(not hasattr(os, "getuid"), reason="POSIX user ids")
@pytest.mark.parametrize("content", [
    b"+::::::\n+@netgroup::::::/bin/evil\n-baduser:::::\n",           # NIS compat entries
    b"",                                                              # no line at all
    b"root:x:0:0::/root\n",                                           # six fields
    b"\xff\xfe\x00garbage\n:::::::\n#comment:x:%d:0::/:/bin/sh\n",   # binary, a comment
])
def test_attack_odd_password_files_give_no_shell_of_someone_else(tmp_path, content):
    from ui.terminal_widget import _passwd_shell

    uid = os.getuid()
    content = content.replace(b"%d", str(uid + 1).encode())
    assert _passwd_shell(_passwd(tmp_path, content)) == ""


@pytest.mark.skipif(not hasattr(os, "getuid"), reason="POSIX user ids")
def test_edge_the_first_line_of_the_user_wins_and_a_stray_cr_runs_no_shell(tmp_path, monkeypatch):
    from ui import terminal_widget as TW

    uid = os.getuid()
    path = _passwd(tmp_path, b"+::::::\nme:x:%d:0::/h:/bin/sh\r\nother:x:%d:0::/h:/bin/zsh\n"
                   % (uid, uid))
    assert TW._passwd_shell(path) == "/bin/sh"  # (the first line of the user; CR LF read as a line end)
    monkeypatch.delenv("SHELL", raising=False)
    monkeypatch.setattr(TW, "_passwd_shell", lambda: "/bin/zsh\r")
    assert TW.local_shell() == "/bin/sh"  # a name with a CR is not run: the fallback is


def test_attack_a_huge_password_file_is_read_quickly(tmp_path):
    from ui.terminal_widget import _passwd_shell

    lines = b"".join(b"u%d:x:%d:100::/home/u%d:/bin/bash\n" % (i, 10_000_000 + i, i)
                     for i in range(200_000))
    started = time.thread_time()
    assert _passwd_shell(_passwd(tmp_path, lines)) == ""
    assert time.thread_time() - started < 2.0


def test_attack_the_clean_environment_keeps_no_secret():
    from core import shell_start as TS

    base = {"HOME": "/h", "PATH": "/bin", "AWS_SECRET_ACCESS_KEY": "s", "SSH_AUTH_SOCK": "/s",
            "GITHUB_TOKEN": "t", "BASH_ENV": "/evil", "ENV": "/evil", "PROMPT_COMMAND": "x",
            "LD_PRELOAD": "/evil.so", "PYTHONPATH": "/p", "http_proxy": "http://p",
            "LC_ALL": "C.UTF-8", "COLORTERM": "x"}
    env = TS.local_env(base, colours=False, login=False)
    assert env == {"HOME": "/h", "PATH": "/bin", "LC_ALL": "C.UTF-8", "TERM": "xterm"}


def test_attack_the_ssh_env_requests_are_colorterm_only():
    from core import shell_start as TS

    assert TS.remote_env(True) == {"COLORTERM": "truecolor"}
    assert TS.remote_env(False) == {}


# -- Telnet / SCP: a setlocale warning ------------------------------------------


@pytest.mark.parametrize(("answer", "kind"), [
    ("ls: cannot access '/s/warning: setlocale: x': No such file or directory", OSError),
    ("bash: warning: setlocale: LC_ALL: cannot change locale (de_DE.UTF-8): No such file or "
     "directory\nls: cannot access '/s/x': Permission denied", PermissionError),
    ("bash: warning: setlocale: LC_ALL: cannot change locale (de_DE.UTF-8): No such file or "
     "directory\nls: cannot access '/s/x': No such file or directory", FileNotFoundError),
    ("bash: warning: setlocale: LC_ALL: cannot change locale (de_DE.UTF-8): No such file or "
     "directory", OSError),
    ("ls: Zugriff auf '/s/x' nicht möglich: Datei oder Verzeichnis nicht gefunden", OSError),
])
def test_attack_a_locale_warning_never_makes_a_refusal_not_found(answer, kind):
    from core.exec_util import ls_error

    err = ls_error("probe", answer)
    assert type(err) is kind
    assert not (kind is not FileNotFoundError and isinstance(err, FileNotFoundError))
