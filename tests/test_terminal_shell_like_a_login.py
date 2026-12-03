"""A terminal's shell behaves as one opened normally (0.15.187).

Asked for (in German): "we have shell support, but by default cursor
up/down and Ctrl-R still do not work, and the colours are not the shell's
colours as when connecting normally. Make it the default, switchable in
Settings."

What was found:

* A remote shell got Session only by default (0.15.186): ``history -c``
  dropped the history the shell had loaded, so Up and Ctrl+R knew none of
  the commands of earlier logins - as ``ssh host`` would. Now Full is the
  default for remote shells too (core.shell_history).
* The terminal ignored every SGR sequence (core.vt_screen: "the widget
  shows text, not colours") and sent ``TERM=xterm``: no colours at all, and
  Debian's ~/.bashrc, which colours its prompt only for ``*-256color``,
  showed a plain one. Now ``TERM=xterm-256color`` and
  ``COLORTERM=truecolor`` (remote: the pty request and an env request), and
  the widget draws the 16 / 256 / 24-bit colours, bold, italic, underline,
  reverse video, with the current background on erased cells.
* Alt+F opened the File menu instead of moving a word forward in the shell.
* Started without $SHELL (a service, a container, some launchers), a local
  terminal ran /bin/sh - dash, without line editing: Up and Ctrl+R did
  nothing. Now the login shell of /etc/passwd comes first.

Each is a switch of Settings > Terminal (core.shell_start), on by default:
"Start shells like a normal login", "Colours as in my shell", "Alt+letter
goes to the shell"; off gives the old behaviour (and for the first: no
start files at all, a clean environment).
"""

from __future__ import annotations

import os
import shutil
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets")
from PyQt6.QtCore import QEvent, Qt  # noqa: E402
from PyQt6.QtGui import QKeyEvent  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import shell_history as SH  # noqa: E402
from core import shell_start as TS  # noqa: E402
from core import vt_screen as VT  # noqa: E402
from core.vt_screen import VTScreen  # noqa: E402

M = Qt.KeyboardModifier
NONE, SHIFT, CTRL, ALT = M.NoModifier, M.ShiftModifier, M.ControlModifier, M.AltModifier
BASH = shutil.which("bash")
ZSH = shutil.which("zsh")
DASH = shutil.which("dash")
POSIX_PTY = sys.platform != "win32"


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def settings(monkeypatch):
    """settings.json in memory."""
    from core import open_limits as OL

    store: dict = {}
    monkeypatch.setattr(OL, "read_setting", lambda key, default=None: store.get(key, default))
    monkeypatch.setattr(OL, "write_setting", lambda key, value: store.__setitem__(key, value))
    return store


# ============================================================================
# A real local shell behind the widget, typed at through key events
# ============================================================================


class Harness:
    """A TerminalEmulator wired to a session, as the pane wires them."""

    def __init__(self, app, session, width=900, height=420):
        from ui.terminal_widget import TerminalEmulator

        self.app = app
        self.session = session
        self.term = TerminalEmulator()
        self.term.resize(width, height)
        self.term.show()
        self.term.data_ready.connect(session.write)
        self.app.processEvents()
        rows, cols = self.term.grid_size()
        session.resize(rows, cols)

    def pump(self, seconds=0.2):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            data = self.session.read()
            if data:
                self.term.feed_bytes(data)
            else:
                time.sleep(0.01)
            self.app.processEvents()
        self.term.flush_render()

    def until(self, predicate, seconds=10.0):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.pump(0.05)
            if predicate():
                return True
        return False

    def screen_text(self):
        return "\n".join(line.rstrip() for line in self.term.screen.screen_lines())

    def all_text(self):
        return "\n".join(list(self.term.screen.scrollback) + [self.screen_text()])

    def key(self, key, mods=NONE, text=""):
        """A key as Qt delivers it: ShortcutOverride first, then the press."""
        override = QKeyEvent(QEvent.Type.ShortcutOverride, key, mods, text)
        override.ignore()
        self.term.event(override)
        assert override.isAccepted(), ("the window would take", key, mods)
        QTest.keyClick(self.term, key, mods)
        self.app.processEvents()

    def type(self, text):
        QTest.keyClicks(self.term, text)
        self.app.processEvents()

    def enter(self):
        self.key(Qt.Key.Key_Return, NONE, "\r")

    def prompt(self, mark="$ "):
        """The prompt is there: it ends in *mark* (bash's own prompt, without
        start files, ends in "$" or, for root, "#")."""
        marks = (mark.rstrip(), "#") if mark.rstrip() == "$" else (mark.rstrip(),)
        return self.until(lambda: self.screen_text().rstrip().endswith(marks))

    def close(self):
        self.session.close()
        self.term.deleteLater()
        self.app.processEvents()


def _home(tmp_path, rc_name=".bashrc", rc=None, history=".bash_history"):
    home = tmp_path / "home"
    home.mkdir()
    (home / rc_name).write_text(rc if rc is not None else (
        "HISTSIZE=500\nHISTFILE=$HOME/.bash_history\nPS1='$ '\n"
        "export FROM_RC=rc-was-read\nalias ll='ls -l'\n"))
    if history:
        (home / history).write_text("echo from-an-earlier-session\n")
    return home


def _local(app, monkeypatch, home, shell, mode, *, login=True, colours=True):
    from ui.terminal_widget import LocalTerminalSession

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("SHELL", shell)
    monkeypatch.setenv("AXROSS_TEST_PRIVATE", "secret-of-the-environment")
    session = LocalTerminalSession(cwd=str(home), history=mode)
    session.login, session.colours = login, colours
    session.start()
    return Harness(app, session)


def _last_line(h):
    lines = [line for line in h.screen_text().split("\n") if line.strip()]
    return lines[-1] if lines else ""


def _recall_and_search(h, earlier: str):
    """Type a command, then: Up brings it back; Ctrl+R finds it; Ctrl+R
    finds *earlier* (a command of an earlier session) or not. Returns
    (up line, Ctrl+R line, Ctrl+R line for *earlier*)."""
    h.type("echo mark-$((40+2))")
    h.enter()
    assert h.until(lambda: "mark-42" in h.screen_text())
    h.pump(0.3)
    h.key(Qt.Key.Key_Up)
    h.pump(0.4)
    up = _last_line(h)
    h.key(Qt.Key.Key_C, CTRL, "\x03")
    h.pump(0.3)
    h.key(Qt.Key.Key_R, CTRL, "\x12")
    h.type("mark-")
    h.pump(0.4)
    found = _last_line(h)
    h.key(Qt.Key.Key_C, CTRL, "\x03")
    h.pump(0.3)
    h.key(Qt.Key.Key_R, CTRL, "\x12")
    h.type(earlier)
    h.pump(0.4)
    found_earlier = _last_line(h)
    h.key(Qt.Key.Key_C, CTRL, "\x03")
    h.pump(0.3)
    return up, found, found_earlier


needs_bash = pytest.mark.skipif(BASH is None or not POSIX_PTY, reason="needs bash and a pty")


@needs_bash
@pytest.mark.parametrize("mode", [SH.FULL, SH.SESSION])
def test_happy_bash_up_and_ctrl_r_recall_in_full_and_session_only(app, monkeypatch, tmp_path,
                                                                   mode):
    home = _home(tmp_path)
    h = _local(app, monkeypatch, home, BASH, mode)
    try:
        assert h.prompt()
        up, found, found_earlier = _recall_and_search(h, "earlier-sess")
        assert up.endswith("echo mark-$((40+2))"), up
        assert "reverse-i-search" in found and "echo mark-$((40+2))" in found, found
        if mode == SH.FULL:  # the shell's own history: earlier sessions too
            assert "echo from-an-earlier-session" in found_earlier, found_earlier
        else:  # this session only
            assert "failed reverse-i-search" in found_earlier, found_earlier
        h.type("exit")
        h.enter()
        h.until(lambda: not h.session.is_active, 5)
    finally:
        h.close()
    written = (home / ".bash_history").read_text()
    if mode == SH.SESSION:
        assert written == "echo from-an-earlier-session\n"  # nothing written to disk
    else:
        assert "mark-$((40+2))" in written


@needs_bash
def test_sad_bash_off_recalls_nothing(app, monkeypatch, tmp_path):
    home = _home(tmp_path)
    h = _local(app, monkeypatch, home, BASH, SH.OFF)
    try:
        assert h.prompt()
        up, found, found_earlier = _recall_and_search(h, "earlier-sess")
        assert "mark" not in up, up
        assert "failed reverse-i-search" in found, found
        assert "failed reverse-i-search" in found_earlier, found_earlier
    finally:
        h.close()
    assert (home / ".bash_history").read_text() == "echo from-an-earlier-session\n"


@pytest.mark.skipif(ZSH is None or not POSIX_PTY, reason="needs zsh and a pty")
@pytest.mark.parametrize("mode", [SH.FULL, SH.SESSION, SH.OFF])
def test_happy_zsh_up_and_ctrl_r_follow_the_mode(app, monkeypatch, tmp_path, mode):
    home = _home(tmp_path, ".zshrc",
                 "HISTFILE=$HOME/.zsh_history\nHISTSIZE=500\nSAVEHIST=500\nPS1='$ '\n"
                 "bindkey -e\nexport FROM_RC=rc-was-read\n", ".zsh_history")
    h = _local(app, monkeypatch, home, ZSH, mode)
    try:
        assert h.prompt()
        up, found, _earlier = _recall_and_search(h, "earlier-sess")
        if mode == SH.OFF:
            assert "mark" not in up, up
        else:
            assert up.endswith("echo mark-$((40+2))"), up
            assert "echo mark-$((40+2))" in found, found
    finally:
        h.close()


@pytest.mark.skipif(DASH is None or not POSIX_PTY, reason="needs dash and a pty")
@pytest.mark.parametrize("mode", [SH.FULL, SH.SESSION, SH.OFF])
def test_edge_sh_dash_starts_and_takes_each_mode_without_an_error(app, monkeypatch, tmp_path,
                                                                    mode):
    """dash has no line editing (Debian builds it without libedit): there is
    nothing for Up to recall in any mode. Each mode's script runs in it
    without an error, and TERM / COLORTERM are there."""
    home = _home(tmp_path, ".shrc", "PS1='$ '\nFROM_RC=rc-was-read\n", None)
    monkeypatch.setenv("ENV", str(home / ".shrc"))
    h = _local(app, monkeypatch, home, DASH, mode)
    try:
        assert h.prompt()
        h.type("echo T=$TERM C=$COLORTERM R=$FROM_RC")
        h.enter()
        assert h.until(lambda: "T=xterm-256color C=truecolor R=rc-was-read" in h.all_text()), \
            h.all_text()[-800:]
        assert "not found" not in h.all_text() and "Syntax error" not in h.all_text()
    finally:
        h.close()


# -- TERM, COLORTERM, the start files ---------------------------------------------------------


@needs_bash
@pytest.mark.parametrize("colours", [True, False])
def test_happy_tput_colors_and_colorterm_follow_the_colours_switch(app, monkeypatch, tmp_path,
                                                                    colours):
    if shutil.which("tput") is None:
        pytest.skip("needs tput")
    home = _home(tmp_path)
    h = _local(app, monkeypatch, home, BASH, SH.FULL, colours=colours)
    try:
        assert h.prompt()
        h.type('echo "T=$TERM N=$(tput colors) C=[$COLORTERM]"')
        h.enter()
        expected = ("T=xterm-256color N=256 C=[truecolor]" if colours
                    else "T=xterm N=8 C=[]")
        assert h.until(lambda: expected in h.all_text()), h.all_text()[-800:]
    finally:
        h.close()


@needs_bash
@pytest.mark.parametrize("login", [True, False])
def test_happy_the_start_files_are_read_or_not(app, monkeypatch, tmp_path, login):
    """On: ~/.bashrc is read (its alias, its variable, its prompt) and the
    environment is axross's. Off: no start file, a clean environment."""
    home = _home(tmp_path)
    h = _local(app, monkeypatch, home, BASH, SH.FULL, login=login)
    try:
        assert h.prompt()
        h.type('echo "R=[$FROM_RC] A=[$(alias ll 2>/dev/null)] P=[$AXROSS_TEST_PRIVATE]"')
        h.enter()
        if login:
            expected = "R=[rc-was-read] A=[alias ll='ls -l'] P=[secret-of-the-environment]"
        else:
            expected = "R=[] A=[] P=[]"
        assert h.until(lambda: expected in h.all_text()), h.all_text()[-800:]
    finally:
        h.close()


@needs_bash
def test_happy_debian_s_bashrc_colours_its_prompt_and_the_widget_shows_it(app, monkeypatch,
                                                                          tmp_path):
    """The prompt of Debian's ~/.bashrc is coloured only for *-256color: it
    is now, and the widget draws its green user@host."""
    rc = ("PS1='\\[\\033[01;32m\\]user@host\\[\\033[00m\\]:\\[\\033[01;34m\\]\\w\\[\\033[00m\\]\\$ '\n")
    debian = Path("/etc/skel/.bashrc")
    home = _home(tmp_path, ".bashrc", debian.read_text() if debian.exists() else
                 'case "$TERM" in xterm-color|*-256color) color_prompt=yes;; esac\n'
                 'if [ "$color_prompt" = yes ]; then ' + rc.strip() + "\nelse PS1='$ '\nfi\n")
    h = _local(app, monkeypatch, home, BASH, SH.FULL)
    try:
        assert h.prompt()
        screen = h.term.screen
        row = screen.cursor[0]
        attrs = screen.cell_attrs(row)
        green = [a for a in attrs if VT.attr_fg(a) == 1 + 2]  # SGR 32: palette 2
        assert green and all(VT.attr_flags(a) & VT.BOLD for a in green)
        block = h.term.document().findBlockByNumber(h.term.document().blockCount()
                                                    - screen.rows + row)
        colours = {r.format.foreground().color().name() for r in block.layout().formats()}
        assert "#8ae234" in colours  # bold green: the bright one (Tango)
    finally:
        h.close()


# -- keys ---------------------------------------------------------------------------------------


@needs_bash
def test_happy_editing_keys_tab_and_signals_reach_bash(app, monkeypatch, tmp_path):
    """Home / End, Ctrl+A / Ctrl+E, Alt+B / Alt+F, Tab completion, Ctrl+C,
    Ctrl+Z and Ctrl+D all do what they do in a terminal."""
    home = _home(tmp_path)
    (home / "unique-completion-target.txt").write_text("x")
    h = _local(app, monkeypatch, home, BASH, SH.FULL)
    h.term._alt_meta = True
    try:
        assert h.prompt()
        # Ctrl+A: to the start, type "echo ", Ctrl+E: to the end.
        h.type("one two")
        h.key(Qt.Key.Key_A, CTRL, "\x01")
        h.type("echo ")
        h.key(Qt.Key.Key_E, CTRL, "\x05")
        h.type(" three")
        h.enter()
        assert h.until(lambda: "one two three" in h.screen_text().split("\n")[-2:][0]
                       or "\none two three" in h.screen_text())
        # Home / End
        h.type("b c")
        h.key(Qt.Key.Key_Home)
        h.type("echo a ")
        h.key(Qt.Key.Key_End)
        h.type(" d")
        h.enter()
        assert h.until(lambda: "\na b c d" in h.screen_text())
        # Alt+B: a word back; Alt+F: a word on
        h.type("echo X Z")
        h.key(Qt.Key.Key_B, ALT, "b")
        h.type("Y ")
        h.key(Qt.Key.Key_F, ALT, "f")
        h.type(" W")
        h.enter()
        assert h.until(lambda: "\nX Y Z W" in h.screen_text()), h.screen_text()
        # Tab completion
        h.type("cat unique-compl")
        h.key(Qt.Key.Key_Tab, NONE, "\t")
        h.pump(0.3)
        assert "unique-completion-target.txt" in _last_line(h)
        h.key(Qt.Key.Key_C, CTRL, "\x03")
        # Ctrl+C stops a command, Ctrl+Z suspends one
        h.type("sleep 30")
        h.enter()
        h.pump(0.3)
        h.key(Qt.Key.Key_C, CTRL, "\x03")
        assert h.prompt()
        h.type("sleep 31")
        h.enter()
        h.pump(0.3)
        h.key(Qt.Key.Key_Z, CTRL, "\x1a")
        assert h.until(lambda: "Stopped" in h.screen_text())
        h.type("kill %1")
        h.enter()
        h.pump(0.3)
        # Ctrl+D on an empty line ends the shell
        h.key(Qt.Key.Key_D, CTRL, "\x04")
        assert h.until(lambda: not h.session.is_active or "exit" in _last_line(h), 5)
    finally:
        h.close()


@pytest.mark.parametrize(("key", "normal", "application"), [
    (Qt.Key.Key_Up, b"\x1b[A", b"\x1bOA"),
    (Qt.Key.Key_Down, b"\x1b[B", b"\x1bOB"),
    (Qt.Key.Key_Right, b"\x1b[C", b"\x1bOC"),
    (Qt.Key.Key_Left, b"\x1b[D", b"\x1bOD"),
    (Qt.Key.Key_Home, b"\x1b[H", b"\x1bOH"),
    (Qt.Key.Key_End, b"\x1b[F", b"\x1bOF"),
])
def test_happy_cursor_keys_in_both_cursor_key_modes(app, key, normal, application):
    from ui.terminal_widget import TerminalEmulator

    term = TerminalEmulator()
    sent: list[bytes] = []
    term.data_ready.connect(sent.append)
    QTest.keyClick(term, key)
    term.feed_bytes(b"\x1b[?1h")  # what readline / vim / less send (DECCKM)
    QTest.keyClick(term, key)
    term.feed_bytes(b"\x1b[?1l")
    QTest.keyClick(term, key)
    assert sent == [normal, application, normal]
    term.deleteLater()


@pytest.mark.parametrize(("key", "mods", "text", "expected"), [
    (Qt.Key.Key_R, CTRL, "\x12", b"\x12"),
    (Qt.Key.Key_A, CTRL, "\x01", b"\x01"),
    (Qt.Key.Key_E, CTRL, "\x05", b"\x05"),
    (Qt.Key.Key_C, CTRL, "\x03", b"\x03"),
    (Qt.Key.Key_Z, CTRL, "\x1a", b"\x1a"),
    (Qt.Key.Key_D, CTRL, "\x04", b"\x04"),
    (Qt.Key.Key_Tab, NONE, "\t", b"\t"),
    (Qt.Key.Key_B, ALT, "b", b"\x1bb"),
    (Qt.Key.Key_F, ALT, "f", b"\x1bf"),
    (Qt.Key.Key_Period, ALT, ".", b"\x1b."),
])
def test_happy_shell_keys_send_what_xterm_sends_and_are_claimed(app, settings, key, mods, text,
                                                                expected):
    from ui.terminal_widget import TerminalEmulator

    if mods & ALT and sys.platform == "darwin":
        pytest.skip("Option types characters on macOS")
    term = TerminalEmulator()
    sent: list[bytes] = []
    term.data_ready.connect(sent.append)
    override = QKeyEvent(QEvent.Type.ShortcutOverride, key, mods, text)
    override.ignore()
    term.event(override)
    assert override.isAccepted()  # no window shortcut takes it
    QTest.keyClick(term, key, mods)
    assert sent == [expected]
    term.deleteLater()


def test_sad_alt_keys_belong_to_the_window_when_switched_off(app, settings):
    from ui.terminal_widget import TerminalEmulator

    TS.set_flags(alt_meta=False)
    term = TerminalEmulator()
    override = QKeyEvent(QEvent.Type.ShortcutOverride, Qt.Key.Key_F, ALT, "f")
    override.ignore()
    term.event(override)
    assert not override.isAccepted()
    # Alt+Left / Right (Back / Forward) stay the window's either way.
    TS.set_flags(alt_meta=True)
    term.apply_terminal_settings()
    left = QKeyEvent(QEvent.Type.ShortcutOverride, Qt.Key.Key_Left, ALT, "")
    left.ignore()
    term.event(left)
    assert not left.isAccepted()
    term.deleteLater()


# ============================================================================
# The remote path: the SSH test server with a real login shell
# ============================================================================


@pytest.fixture
def ssh_shell(tmp_path):
    paramiko = pytest.importorskip("paramiko")
    from tests.ssh_shell_testkit import PASSWORD, USER, SshShellServer

    if BASH is None or not POSIX_PTY or shutil.which("setsid") is None:
        pytest.skip("needs bash, setsid and a pty")
    home = tmp_path / "remote-home"
    home.mkdir()
    (home / ".profile").write_text(". \"$HOME/.bashrc\"\n")
    (home / ".bashrc").write_text("PS1='$ '\nHISTFILE=$HOME/.bash_history\nHISTSIZE=500\n"
                                  "export FROM_RC=rc-was-read\n")
    (home / ".bash_history").write_text("echo from-an-earlier-login\n")
    server = SshShellServer(str(home), shell=BASH, env={
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "LC_ALL": "C",
        "USER": USER})
    transports = []

    def connect():
        t = paramiko.Transport(("127.0.0.1", server.port))
        t.start_client(timeout=10)
        t.auth_password(USER, PASSWORD)
        transports.append(t)
        return t

    yield server, connect, home
    for t in transports:
        t.close()
    server.close()


def _remote(app, connect, mode=None, *, login=True, colours=True):
    from ui.terminal_widget import SSHTerminalSession

    session = SSHTerminalSession(connect(), rows=24, cols=100, history=mode)
    session.login, session.colours = login, colours
    session.start()
    assert session.wait_started(10)
    return Harness(app, session)


def test_happy_ssh_shell_term_colorterm_and_history_of_earlier_logins(app, settings, ssh_shell):
    """The default: TERM=xterm-256color in the pty request, COLORTERM as an
    env request, the login shell with its start files, its own history
    (Full): Up recalls, Ctrl+R finds this login's and an earlier one's."""
    server, connect, home = ssh_shell
    h = _remote(app, connect)
    try:
        assert h.prompt()
        assert h.session.history_mode == SH.FULL
        assert server.pty_requests[-1][0] == "xterm-256color"
        assert ("COLORTERM", "truecolor") in server.env_requests
        assert server.shells and not server.commands  # a shell request, no exec
        h.type('echo "T=$TERM C=$COLORTERM R=$FROM_RC N=$(tput colors)"')
        h.enter()
        assert h.until(lambda: "T=xterm-256color C=truecolor R=rc-was-read N=256"
                       in h.all_text()), h.all_text()[-800:]
        up, found, found_earlier = _recall_and_search(h, "earlier-log")
        assert up.endswith("echo mark-$((40+2))"), up
        assert "echo mark-$((40+2))" in found, found
        assert "echo from-an-earlier-login" in found_earlier, found_earlier
    finally:
        h.close()


def test_happy_ssh_shell_session_only_keeps_this_login_s_history(app, settings, ssh_shell):
    _server, connect, home = ssh_shell
    h = _remote(app, connect, SH.SESSION)
    try:
        assert h.prompt()
        up, found, found_earlier = _recall_and_search(h, "earlier-log")
        assert up.endswith("echo mark-$((40+2))"), up
        assert "echo mark-$((40+2))" in found, found
        assert "failed reverse-i-search" in found_earlier, found_earlier
    finally:
        h.close()
    time.sleep(0.3)
    assert (home / ".bash_history").read_text() == "echo from-an-earlier-login\n"


def test_sad_ssh_shell_without_start_files_and_colours(app, settings, ssh_shell):
    """Both switches off: TERM=xterm, no env request, and the shell is
    started by an exec without its start files."""
    server, connect, _home = ssh_shell
    h = _remote(app, connect, SH.FULL, login=False, colours=False)
    try:
        assert h.until(lambda: "$" in h.screen_text() or "#" in h.screen_text())
        assert server.pty_requests[-1][0] == "xterm"
        assert not server.env_requests
        assert server.commands == [TS.REMOTE_NO_RC_COMMAND.encode()]
        h.type('echo "R=[$FROM_RC] T=$TERM"')
        h.enter()
        assert h.until(lambda: "R=[] T=xterm" in h.all_text()), h.all_text()[-800:]
    finally:
        h.close()


def test_edge_a_windows_server_gets_its_shell_also_without_start_files():
    assert TS.remote_command(False, windows=True) is None
    assert TS.remote_command(True) is None
    assert TS.remote_command(False) == TS.REMOTE_NO_RC_COMMAND


# ============================================================================
# Full-screen programs: alternate screen, colours
# ============================================================================


@needs_bash
@pytest.mark.skipif(shutil.which("vim") is None, reason="needs vim")
def test_happy_vim_draws_on_the_alternate_screen_in_colour_and_gives_the_screen_back(
        app, monkeypatch, tmp_path):
    home = _home(tmp_path)
    (home / ".vimrc").write_text("syntax on\nset nocompatible\n")
    (home / "t.sh").write_text("#!/bin/sh\necho 'hello'  # a comment\n")
    h = _local(app, monkeypatch, home, BASH, SH.FULL)
    try:
        assert h.prompt()
        h.type("echo before-vim")
        h.enter()
        assert h.until(lambda: "\nbefore-vim" in h.screen_text())
        h.type("vim -u ~/.vimrc -N t.sh")
        h.enter()
        assert h.until(lambda: h.term.screen.alternate and "a comment" in h.screen_text())
        h.pump(0.5)
        screen = h.term.screen
        coloured = {a for r in range(screen.rows) for a in screen.cell_attrs(r) if a}
        assert coloured, "vim drew no colours"
        assert screen.application_cursor_keys  # (keypad mode: ESC O A)
        h.type(":q!")
        h.enter()
        assert h.until(lambda: not h.term.screen.alternate)
        assert h.until(lambda: "before-vim" in h.screen_text())
    finally:
        h.close()


@needs_bash
@pytest.mark.skipif(shutil.which("top") is None, reason="needs top")
def test_happy_top_draws_in_reverse_video_and_quits(app, monkeypatch, tmp_path):
    home = _home(tmp_path)
    h = _local(app, monkeypatch, home, BASH, SH.FULL)
    try:
        assert h.prompt()
        h.type("top -d 1")
        h.enter()
        assert h.until(lambda: "PID" in h.screen_text() and "Tasks" in h.screen_text())
        h.pump(0.3)
        screen = h.term.screen
        header = next(r for r, line in enumerate(screen.screen_lines()) if "PID" in line)
        assert any(VT.attr_flags(a) & VT.REVERSE for a in screen.cell_attrs(header))
        lines, runs = screen.rows_with_attrs()
        assert runs[header]  # its column header in reverse video
        h.type("q")
        assert h.prompt()
    finally:
        h.close()


# ============================================================================
# The screen's attributes (core.vt_screen)
# ============================================================================


def _cell(screen, row, col):
    return screen.cell_attrs(row)[col]


@pytest.mark.parametrize(("sgr", "fg", "bg", "flags"), [
    ("31", 1 + 1, 0, 0),
    ("1;32", 1 + 2, 0, VT.BOLD),
    ("94", 1 + 12, 0, 0),
    ("41", 0, 1 + 1, 0),
    ("105", 0, 1 + 13, 0),
    ("38;5;208", 1 + 208, 0, 0),
    ("48;5;17", 0, 1 + 17, 0),
    ("38;2;10;20;30", VT.TRUECOLOR | 0x0A141E, 0, 0),
    ("38:2::10:20:30", VT.TRUECOLOR | 0x0A141E, 0, 0),
    ("38:5:99", 1 + 99, 0, 0),
    ("48;2;255;0;0", 0, VT.TRUECOLOR | 0xFF0000, 0),
    ("2;3;4;5;7;8;9", 0, 0, VT.DIM | VT.ITALIC | VT.UNDERLINE | VT.BLINK | VT.REVERSE
     | VT.HIDDEN | VT.STRIKE),
    ("1;31;22", 1 + 1, 0, 0),
    ("31;39", 0, 0, 0),
    ("41;49", 0, 0, 0),
    ("7;27", 0, 0, 0),
    ("4:3", 0, 0, VT.UNDERLINE),
    ("38;5;999", 0, 0, 0),  # (past 255: ignored, as xterm - review 0.15.187 F3)
    ("38;2;1", 0, 0, 0),  # (incomplete: nothing)
])
def test_happy_sgr_sets_the_attributes_of_what_follows(sgr, fg, bg, flags):
    screen = VTScreen(20, 3)
    screen.feed(f"a\x1b[{sgr}mb\x1b[0mc")
    assert _cell(screen, 0, 0) == 0 and _cell(screen, 0, 2) == 0
    attr = _cell(screen, 0, 1)
    assert (VT.attr_fg(attr), VT.attr_bg(attr), VT.attr_flags(attr)) == (fg, bg, flags)


def test_happy_an_erase_takes_the_current_background_and_reset_clears_it():
    screen = VTScreen(10, 3)
    screen.feed("\x1b[44mab\x1b[K\r\n\x1b[0mcd\x1b[K")
    assert all(VT.attr_bg(a) == 1 + 4 for a in screen.cell_attrs(0))  # (bce)
    assert screen.cell_attrs(1) == [0] * 10
    screen.feed("\x1b[42m\x1b[2J")
    assert all(VT.attr_bg(a) == 1 + 2 for r in range(3) for a in screen.cell_attrs(r))
    screen.feed("\x1bc")
    assert screen.attr == 0 and all(screen.cell_attrs(r) == [0] * 10 for r in range(3))


def test_happy_the_alternate_screen_and_esc_7_8_keep_the_attributes():
    screen = VTScreen(10, 3)
    screen.feed("\x1b[31mred\x1b[?1049h\x1b[32mgreen")
    assert _cell(screen, 0, 0) == 0 and VT.attr_fg(_cell(screen, 0, 3)) == 1 + 2
    screen.feed("\x1b[?1049l")
    assert VT.attr_fg(_cell(screen, 0, 0)) == 1 + 1 and VT.attr_fg(screen.attr) == 1 + 1
    screen.feed("\x1b[33m\x1b7\x1b[0m\x1b8x")
    assert VT.attr_fg(_cell(screen, 0, 3)) == 1 + 3


def test_happy_the_scrollback_keeps_its_colours_as_runs():
    screen = VTScreen(20, 2, scrollback=10)
    screen.feed("plain\r\n\x1b[31mred\x1b[0m and \x1b[1;34mblue\x1b[0m\r\n\r\n\r\n")
    assert list(screen.scrollback)[:2] == ["plain", "red and blue"]
    runs = list(screen.scrollback_attrs)[:2]
    assert runs[0] is None
    assert [(a, b) for a, b, _attr in runs[1]] == [(0, 3), (8, 12)]
    screen.feed("\x1b[3J")
    assert not screen.scrollback and not screen.scrollback_attrs


def test_edge_runs_count_characters_not_cells_with_wide_characters():
    screen = VTScreen(20, 2)
    screen.feed("你好\x1b[31mx\x1b[0m")
    lines, runs = screen.rows_with_attrs()
    assert lines[0] == "你好x"
    ((start, end, _attr),) = runs[0]
    assert lines[0][start:end] == "x"


def test_edge_a_status_line_in_reverse_video_keeps_its_trailing_cells():
    screen = VTScreen(12, 2)
    screen.feed("\x1b[7mstatus      \x1b[0m")
    lines, runs = screen.rows_with_attrs()
    assert lines[0] == "status      " and runs[0][0][:2] == (0, 12)
    assert lines[1] == "" and runs[1] is None


def test_sad_hostile_sgr_parameters_stay_bounded():
    screen = VTScreen(10, 2)
    screen.feed("\x1b[" + ";".join(["38;2;999;999;999"] * 100) + "mx")
    screen.feed("\x1b[" + "9" * 500 + "my")
    screen.feed("\x1b[>4;2mz")  # (xterm's modifyOtherKeys: not an SGR)
    assert screen.screen_lines()[0].startswith("xyz")
    assert VT.attr_fg(_cell(screen, 0, 0)) == 0  # (past 255: ignored, as xterm)


def test_edge_resizing_keeps_the_attributes_beside_the_text():
    screen = VTScreen(10, 4, scrollback=10)
    screen.feed("\x1b[31ma\r\n\x1b[32mb\r\n\x1b[33mc\r\n\x1b[34md")
    screen.resize(5, 2)
    lines, runs = screen.rows_with_attrs()
    assert lines == ["c", "d"]
    assert [VT.attr_fg(r[0][2]) for r in runs] == [1 + 3, 1 + 4]
    assert [VT.attr_fg(r[0][2]) for r in screen.scrollback_attrs] == [1 + 1, 1 + 2]


# ============================================================================
# The widget draws them
# ============================================================================


def _block_formats(term, number):
    block = term.document().findBlockByNumber(number)
    return [(r.start, r.length, r.format) for r in block.layout().formats()]


def test_happy_the_widget_draws_the_colours_and_clears_them_when_a_row_changes(app, settings):
    from ui.terminal_widget import TerminalEmulator

    term = TerminalEmulator()
    term.resize(600, 300)
    term.feed_bytes(b"\x1b[31mred\x1b[0m plain \x1b[48;5;21mbg\x1b[0m")
    term.flush_render()
    (red, blue) = _block_formats(term, 0)
    assert red[:2] == (0, 3) and red[2].foreground().color().name() == "#cc0000"
    assert blue[:2] == (10, 2) and blue[2].background().color().name() == "#0000ff"
    term.feed_bytes(b"\r\x1b[2Kno colours now")
    term.flush_render()
    assert term.document().findBlockByNumber(0).text() == "no colours now"
    assert _block_formats(term, 0) == []
    term.deleteLater()


def test_happy_scrolled_lines_keep_their_colours_in_the_document(app, settings):
    from ui.terminal_widget import TerminalEmulator

    term = TerminalEmulator()
    term.resize(600, 200)
    rows = term.screen.rows
    term.feed_bytes(b"".join(b"\x1b[32mline %d\x1b[0m\r\n" % i for i in range(rows * 3)))
    term.flush_render()
    doc = term.document()
    assert doc.findBlockByNumber(0).text() == "line 0"
    ((start, length, fmt),) = _block_formats(term, 0)
    assert (start, length) == (0, 6) and fmt.foreground().color().name() == "#4e9a06"
    # incremental drawing after more output
    term.feed_bytes(b"\x1b[35mmore\x1b[0m\r\n")
    term.flush_render()
    numbers = [n for n in range(doc.blockCount()) if doc.findBlockByNumber(n).text() == "more"]
    ((_s, _l, fmt),) = _block_formats(term, numbers[0])
    assert fmt.foreground().color().name() == "#75507b"
    term.deleteLater()


def test_sad_colours_switched_off_show_plain_text_as_before(app, settings):
    from ui.terminal_widget import TerminalEmulator

    TS.set_flags(colours=False)
    term = TerminalEmulator()
    assert not term.shows_colours
    term.feed_bytes(b"\x1b[31mred\x1b[0m")
    term.flush_render()
    assert term.toPlainText().startswith("red") and _block_formats(term, 0) == []
    TS.set_flags(colours=True)
    from ui.terminal_widget import refresh_terminal_settings

    refresh_terminal_settings()  # (Settings > Terminal saved)
    assert term.shows_colours
    assert _block_formats(term, 0)[0][2].foreground().color().name() == "#cc0000"
    term.deleteLater()


def test_happy_reverse_video_uses_the_theme_s_colours(app, settings):
    from ui.terminal_widget import TERMINAL_THEMES, TerminalEmulator

    term = TerminalEmulator(theme="Light")
    fmt = term.char_format(VT.make_attr(flags=VT.REVERSE))
    assert fmt.foreground().color().name() == TERMINAL_THEMES["Light"]["bg"]
    assert fmt.background().color().name() == TERMINAL_THEMES["Light"]["fg"]
    term.set_theme("Dark")
    fmt = term.char_format(VT.make_attr(flags=VT.REVERSE))
    assert fmt.background().color().name() == TERMINAL_THEMES["Dark"]["fg"]
    term.deleteLater()


def test_happy_the_256_colour_palette_is_xterm_s():
    from ui.terminal_widget import palette_rgb

    assert palette_rgb(16) == (0, 0, 0) and palette_rgb(231) == (255, 255, 255)
    assert palette_rgb(196) == (255, 0, 0) and palette_rgb(232) == (8, 8, 8)
    assert palette_rgb(255) == (238, 238, 238) and palette_rgb(1) == (0xCC, 0, 0)


def test_edge_a_colour_flood_is_drawn_within_a_time_budget(app, settings):
    """No freeze: 20 000 lines of ``ls --color`` output (2 MB) - parsed and
    drawn throttled - and one full drawing of the whole coloured scrollback
    stay within a CPU-time budget (measured: ~0.25 s and ~0.02 s)."""
    from ui.terminal_widget import TerminalEmulator

    term = TerminalEmulator()
    term.resize(900, 400)
    data = b"".join(b"\x1b[0m\x1b[01;34mdir_%d\x1b[0m  \x1b[01;32mexe_%d\x1b[0m  "
                    b"\x1b[30;42mtmp\x1b[0m file\r\n" % (i, i) for i in range(20000))
    started = time.thread_time()
    for i in range(0, len(data), 16384):
        term.feed_bytes(data[i:i + 16384])
    term.flush_render()
    flood = time.thread_time() - started
    started = time.thread_time()
    term._render(full=True)
    full = time.thread_time() - started
    assert flood < 5.0, flood
    assert full < 1.0, full
    assert term.document().blockCount() > 5000
    term.deleteLater()


# ============================================================================
# How a local shell is started (core.shell_start)
# ============================================================================


@pytest.mark.parametrize(("shell", "login", "macos", "argv"), [
    ("/bin/bash", True, False, ["/bin/bash"]),
    ("/bin/zsh", True, True, ["-zsh"]),
    ("/bin/bash", False, False, ["/bin/bash", "--noprofile", "--norc"]),
    ("/usr/bin/zsh", False, False, ["/usr/bin/zsh", "-f"]),
    ("/usr/bin/fish", False, False, ["/usr/bin/fish", "--no-config"]),
    ("/bin/dash", False, False, ["/bin/dash"]),
    ("/opt/microsoft/pwsh", False, False, ["/opt/microsoft/pwsh", "-NoProfile"]),
])
def test_happy_the_argv_of_a_local_shell(shell, login, macos, argv):
    assert TS.local_argv(shell, login, macos=macos) == argv


def test_happy_the_environment_of_a_local_shell():
    base = {"HOME": "/h", "PATH": "/bin", "LC_TIME": "de_DE.UTF-8", "TOKEN": "t",
            "ENV": "/x", "BASH_ENV": "/y", "COLORTERM": "old", "TERM": "dumb"}
    on = TS.local_env(base, colours=True, login=True)
    assert on["TERM"] == "xterm-256color" and on["COLORTERM"] == "truecolor"
    assert on["TOKEN"] == "t" and on["BASH_ENV"] == "/y"
    off = TS.local_env(base, colours=False, login=False)
    assert off == {"HOME": "/h", "PATH": "/bin", "LC_TIME": "de_DE.UTF-8", "TERM": "xterm"}
    assert base["TERM"] == "dumb"  # (not changed)


def test_happy_without_shell_the_login_shell_of_the_password_database_starts(monkeypatch):
    """$SHELL unset (a service, a container): not /bin/sh (dash: no line
    editing, Up does nothing) but the user's login shell."""
    from ui import terminal_widget as TW

    if BASH is None:
        pytest.skip("needs bash")
    monkeypatch.delenv("SHELL", raising=False)
    monkeypatch.setattr(TW, "_passwd_shell", lambda: BASH)
    assert TW.local_shell() == BASH
    monkeypatch.setattr(TW, "_passwd_shell", lambda: "/usr/sbin/nologin")
    assert TW.local_shell() == "/bin/sh"


def test_happy_the_switches_default_on_and_hand_edits_read_as_on(settings):
    assert TS.login_shell() and TS.shell_colours()
    assert TS.alt_is_meta() is (sys.platform != "darwin")
    settings.update({TS.SETTING_LOGIN: "no", TS.SETTING_COLOURS: 0, TS.SETTING_ALT_META: None})
    assert TS.login_shell() and TS.shell_colours()
    TS.set_flags(login=False, colours=False, alt_meta=False)
    assert not TS.login_shell() and not TS.shell_colours() and not TS.alt_is_meta()
    assert settings[TS.SETTING_LOGIN] is False


def test_sad_a_line_of_a_thousand_colours_keeps_a_bounded_number_of_runs():
    """A host that colours every cell differently: the scrollback keeps at
    most MAX_SCROLLBACK_RUNS runs a line (5000 lines must not hold millions)."""
    screen = VTScreen(1000, 2, scrollback=50)
    line = "".join(f"\x1b[38;5;{i % 256}m\x1b[48;2;{i % 256};1;2mx" for i in range(1000))
    for _ in range(10):
        screen.feed(line + "\x1b[0m\r\n")
    assert len(screen.scrollback) >= 8
    assert all(len(runs) == VT.MAX_SCROLLBACK_RUNS for runs in screen.scrollback_attrs if runs)


_TOKENS = ["hello", "x" * 30, "\r\n", "\n", "\r", "\x1b[31m", "\x1b[1;42m", "\x1b[0m", "\x1b[m",
           "\x1b[38;5;200m", "\x1b[48;2;1;2;3m", "\x1b[7m", "\x1b[K", "\x1b[2J", "\x1b[3J", "\x1b[H",
           "\x1b[5;3H", "\x1b[2P", "\x1b[3@", "\x1b[2L", "\x1b[2M", "\x1b[S", "\x1b[T", "\x1b[2;5r",
           "\x1b[r", "\x1b[?1049h", "\x1b[?1049l", "\x1b7", "\x1b8", "\x1b[4X", "中文", "é", "\t",
           "\x08", "\x1b[?7l", "\x1b[?7h", "\x1bM", "\x1bD", "\x1bc", "ab\r\ncd\r\nef\r\n" * 3,
           "\x1b[38:2::9:8:7m", "\x1b[1J", "\x1b[J"]


@pytest.mark.parametrize("seed", range(0, 300, 3))
def test_edge_the_fast_paths_give_the_attributes_one_character_at_a_time_gives(seed):
    """A flood goes in as runs and blocks (core.vt_screen's fast paths): the
    cells' attributes, the scrollback's runs and the saved screen are those
    of the same text fed one character at a time - and stay grid-shaped."""
    import random

    rnd = random.Random(seed)
    text = "".join(rnd.choice(_TOKENS) for _ in range(rnd.randint(5, 200)))
    cols, rows = rnd.randint(3, 30), rnd.randint(2, 10)
    whole, single = VTScreen(cols, rows, scrollback=40), VTScreen(cols, rows, scrollback=40)
    whole.feed(text)
    for ch in text:
        single.feed(ch)

    def state(s):
        return (s._grid, s._agrid, list(s.scrollback), list(s.scrollback_attrs), s.cursor,
                s.attr, s._main, s._main_attrs)

    assert state(whole) == state(single), repr(text)
    for s in (whole, single):
        assert len(s._agrid) == s.rows and all(len(r) == s.cols for r in s._agrid)
        assert len(s.scrollback) == len(s.scrollback_attrs)
    whole.resize(rnd.randint(2, 40), rnd.randint(2, 12))
    assert len(whole._agrid) == whole.rows and all(len(r) == whole.cols for r in whole._agrid)
    lines, runs = whole.rows_with_attrs()
    assert len(lines) == len(runs) == whole.rows


def test_edge_the_login_shell_is_read_from_the_password_file_not_through_nss(tmp_path):
    """The window's thread never asks NSS (a directory server may not answer):
    the local password file is read."""
    from ui import terminal_widget as TW

    if not hasattr(os, "getuid"):
        pytest.skip("POSIX only")
    passwd = tmp_path / "passwd"
    passwd.write_text(f"other:x:{os.getuid() + 1}:1::/x:/bin/false\n"
                      f"me:x:{os.getuid()}:{os.getgid()}:Me:/home/me:/usr/bin/zsh\n")
    assert TW._passwd_shell(str(passwd)) == "/usr/bin/zsh"
    assert TW._passwd_shell(str(tmp_path / "missing")) == ""
