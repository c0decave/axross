"""The fifth confirmation (review 5 of the remote terminals, findings
R6-*): Apply now never adds to the user's own unfinished line, keys typed
ahead never become the password, the start lines go as two lines (the
folder and the marker after the history file is gone; csh runs none of
it), and the mutation survivors.

* R6-M1: a half-typed line ending in $ # % (``touch FLAG #``, ``echo
  100%``, ``kill %``), the cursor moved to the line's start, text after the
  cursor - Apply now refuses; a real bash proves no FLAG is created;
* R6-L1: keys typed after the user name went out, before the password
  prompt was answered, are dropped and said - never sent into it; a
  password prompt on the screen when the keys' second is up is answered;
* R6-L2/L3: the history line, then ``cd`` and a marker printed only once
  HISTFILE is /dev/null; Full: just the cd, no marker; csh/tcsh runs
  nothing (real shells where installed: zsh INC_APPEND/SHARE_HISTORY,
  ksh93, tcsh; bash without ignorespace);
* R6-L5: posix_prompt's banner rule, the full quiet before the start line,
  the leading blank, a marker split over two reads, rlogin at a ``>``
  prompt with keys typed, cursor reports in the pane, the panel and its
  background tabs.

Real shells other than bash and sh are looked up on PATH and in
$AXROSS_TEST_SHELLS (a directory); missing ones are skipped.
"""
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest  # noqa: E402

from core import remote_shell as RS  # noqa: E402
from core import shell_history as SH  # noqa: E402
from core import telnet_client as TC  # noqa: E402
from tests.test_remote_terminals import Screen, until  # noqa: E402
from tests.test_remote_terminals_review1 import PASSWORD, serve, telnet_backend  # noqa: E402
from tests.test_remote_terminals_review5 import _bare_session, _rec  # noqa: E402

posix_only = pytest.mark.skipif(os.name != "posix", reason="pty")


def _shell(name):
    extra = os.environ.get("AXROSS_TEST_SHELLS", "")
    if extra and os.access(os.path.join(extra, name), os.X_OK):
        return os.path.join(extra, name)
    return shutil.which(name)


def _session(script, history=SH.OFF, folder="/srv"):
    listener, got = serve(script)
    backend = telnet_backend(listener.getsockname()[1])
    s = RS.opener_for(backend).session(history=history, initial_dir=folder)
    s._backend_ref = backend  # (held: openers hold their backend weakly)
    s.start()
    return s, Screen(s), got


# -- R6-M1: Apply now and the user's unfinished line ---------------------------------------------


@pytest.mark.parametrize("typed", [b"touch FLAG #", b"touch FLAG; echo 100%", b"kill %",
                                   b"mysql -uroot -pS3cret$"])
def test_m1_a_half_typed_line_ending_like_a_prompt_is_refused(typed):
    s = _bare_session()
    s.write(typed)
    s._pending.clear()  # (sent to the shell meanwhile: it is on the screen now)
    line = "box$ " + typed.decode()
    assert "empty prompt" in s.apply_start_lines(line, "")
    assert s.start_lines_dropped and not s._pending


@pytest.mark.parametrize("move", [b"\x01", b"\x1b[H", b"\x1bOH", b"\x1b[D"])
def test_m1_the_cursor_moved_back_into_the_line_is_refused(move):
    s = _bare_session()
    s.write(b"; touch FLAG")
    s.write(move)
    s._pending.clear()
    assert "empty prompt" in s.apply_start_lines("box$ ", "; touch FLAG")


def test_m1_text_after_the_cursor_is_refused_on_its_own():
    s = _bare_session()  # (nothing typed through this session: a right prompt, a redraw)
    assert "empty prompt" in s.apply_start_lines("box$ ", "; touch FLAG   ")
    assert s.apply_start_lines("box$ ", "      ") == ""


@pytest.mark.parametrize("end", [b"\r", b"\n", b"\x03", b"\x15"])
def test_m1_enter_ctrl_c_or_ctrl_u_end_the_line(end):
    s = _bare_session()
    s.write(b"touch FLAG #")
    s.write(end)
    s._pending.clear()
    assert s.apply_start_lines("box$ ", "") == ""


def test_m1_a_line_ended_in_the_middle_of_a_paste_is_still_open():
    s = _bare_session()
    s.write(b"ls\rtouch FLAG #")
    s._pending.clear()
    assert "empty prompt" in s.apply_start_lines("box$ touch FLAG #", "")


@posix_only
def test_m1_real_bash_runs_no_half_typed_command(tmp_path):
    """A .profile question: not a shell prompt - nothing sent, Apply now is
    offered; the user answers it. Then types ``touch FLAG #`` (no Enter),
    then moves to the line's start (and Ctrl+U there kills nothing): Apply
    now refuses each, and no FLAG appears; after Ctrl+K and Ctrl+U it
    applies, at an empty prompt."""
    from tests.telnet_pty_server import PtyTelnetServer

    bash = shutil.which("bash")
    if not bash:
        pytest.skip("no bash")
    sh = tmp_path / "loginsh"
    sh.write_text(f"#!/bin/sh\nprintf 'Project? '\nread p\nPS1='box$ ' exec {bash} --norc -i\n")
    sh.chmod(0o755)
    work = tmp_path / "work"
    work.mkdir()
    with PtyTelnetServer(username="alice", password=PASSWORD, shell=str(sh), cwd=str(work),
                         env={"PS1": "box$ ", "HISTFILE": str(tmp_path / "hist")}) as srv:
        backend = telnet_backend(srv.port)
        s = RS.opener_for(backend).session(history=SH.OFF, initial_dir=str(work))
        s.start()
        screen = Screen(s)
        from core.vt_screen import VTScreen

        try:
            # ("Project? " is no shell prompt: nothing sent, Apply now offered)
            assert until(lambda: s.start_lines_dropped, 15), screen.text
            s.write(b"axross\r")
            assert screen.wait(lambda t: t.rstrip().endswith("box$"), 10), screen.text

            def cursor():
                v = VTScreen(200, 40)
                v.feed(screen.text)
                return v.cursor_text(), v.cursor_rest()

            s.write(b"touch FLAG #")
            assert screen.wait("touch FLAG #", 5)
            assert "empty prompt" in s.apply_start_lines(*cursor())
            s.write(b"\x01")  # (Ctrl+A: the cursor at the line's start)
            time.sleep(0.5)
            assert "empty prompt" in s.apply_start_lines(*cursor())
            time.sleep(1.0)
            assert not (work / "FLAG").exists()
            s.write(b"\x15")  # (Ctrl+U at the line's start: kills nothing)
            time.sleep(0.5)
            # (the keys say "ended", the screen still shows the text after
            # the cursor: refused all the same)
            assert "empty prompt" in s.apply_start_lines(*cursor()), cursor()
            s.write(b"\x0b")  # (Ctrl+K: the rest killed)
            s.write(b"\x15")
            time.sleep(0.5)
            assert s.apply_start_lines(*cursor()) == "", cursor()
            assert until(lambda: s._confirm_until is None, RS.START_CONFIRM_S + 2)
            assert not s.start_lines_dropped
            time.sleep(0.5)
            assert not (work / "FLAG").exists()
        finally:
            screen.stop()
            s.close()


# -- R6-L1: keys typed ahead never become the password ---------------------------------------------


def _timed_read(script, start):
    def read(wait):
        time.sleep(min(wait, 0.02))
        if script and time.monotonic() - start >= script[0][0]:
            return script.pop(0)[1]
        return ""
    return read


@pytest.mark.parametrize("delay", [0.5, 0.9, 0.95, 1.05, 1.15, 1.25, 1.4, 2.0])
def test_l1_a_password_prompt_around_the_keys_second_is_answered_or_handed_over(delay):
    """The user typed when the user name went out; the password prompt
    comes *delay* later. On the screen by the keys' second: answered with
    the stored password, even when not yet quiet then. Later: handed over
    at stage "user" - where the terminal drops the keys (they never answer
    the password prompt)."""
    start = time.monotonic()
    script = [(0.0, "login: ")]
    sent = []
    key = {}

    def send(line):
        sent.append(line)
        now = time.monotonic() - start
        if line == "alice":
            key["at"] = time.monotonic()
            script.append((now + delay, "Password: "))
        else:
            script.append((now + 0.05, "\r\nalice@box:~$ "))

    state = {}
    result = TC.login_dialogue(_timed_read(script, start), send, "alice", "pw", timeout=20,
                               shell_after_user=False, hand_over_after=2.5, verdict_timeout=10,
                               first_key=lambda: key.get("at"), state=state)
    if delay < TC.KEYS_WAIT_S:
        assert sent == ["alice", "pw"] and result is True, (sent, state)
    else:
        assert (sent == ["alice", "pw"] and result is True) or \
            (sent == ["alice"] and result is False and state["stage"] == "user"), (sent, state)


def test_l1_a_password_prompt_too_late_hands_over_and_says_where():
    start = time.monotonic()
    script = [(0.0, "login: ")]
    key = {}

    def send(line):
        key["at"] = time.monotonic()
        script.append((time.monotonic() - start + 5.0, "Password: "))

    state = {}
    started = time.monotonic()
    assert TC.login_dialogue(_timed_read(script, start), send, "alice", "pw", timeout=20,
                             shell_after_user=False, first_key=lambda: key.get("at"),
                             state=state) is False
    assert time.monotonic() - started < 3
    assert state["stage"] == "user"


def test_l1_keys_typed_before_a_late_password_prompt_are_dropped_and_said():
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        time.sleep(2.5)  # (a slow PAM lookup)
        conn.sendall(b"Password: ")
        _rec(conn, log, 4)

    s, screen, _ = _session(script)
    try:
        assert screen.wait("login: ", 10)
        time.sleep(0.5)
        s.write(b"ls\r")
        assert screen.wait("was not sent", 10), screen.text
        assert screen.wait("Password: ", 10)
        time.sleep(1.0)
        assert not any(b"ls" in c for _, c in log)  # (never at the password prompt)
        s.write(b"typed-at-the-prompt\r")
        assert until(lambda: any(b"typed-at-the-prompt" in c for _, c in log), 5)
    finally:
        screen.stop(); s.close()


def test_l1_keys_typed_before_any_login_prompt_go_out():
    """Nothing sent yet (no prompt): the keys are the user's own login."""
    log = []

    def script(conn, line, got):
        time.sleep(2.0)
        conn.sendall(b"login: ")
        _rec(conn, log, 4)

    s, screen, _ = _session(script)
    try:
        time.sleep(0.3)
        s.write(b"alice\r")
        assert until(lambda: any(b"alice" in c for _, c in log), 8)
        assert "was not sent" not in screen.text
    finally:
        screen.stop(); s.close()


@posix_only
@pytest.mark.parametrize("delay", ["0", "0.7"])  # (quiet there first; the keys' second first)
def test_l1_rlogin_keys_typed_ahead_of_its_password_prompt_are_dropped(delay, tmp_path,
                                                                       monkeypatch):
    import stat
    import textwrap

    from tests.test_remote_terminals import _rsh

    bindir = tmp_path / "bin"
    bindir.mkdir()
    program = bindir / "rlogin"
    program.write_text(textwrap.dedent("""\
        #!/bin/sh
        sleep {delay}
        printf 'Password: '
        read pw
        echo "GOT:$pw"
        sleep 5
        """).format(delay=delay))
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    backend = _rsh()
    s = RS.RloginOpener(backend).session(history=SH.OFF, initial_dir=str(tmp_path))
    s.start()
    screen = Screen(s)
    try:
        s.write(b"ls\r")
        assert screen.wait("was not sent", 10), screen.text
        time.sleep(1.0)
        assert "GOT:" not in screen.text
    finally:
        screen.stop(); s.close()


# -- R6-L2/L3: two lines, the marker only once the history mode holds -----------------------------


def _lines(mode, folder="/srv/a b"):
    from core.terminal_here import remote_cd_command

    s = _bare_session()
    out = s._start_line(RS._enter(SH.script(mode) + remote_cd_command(folder)))
    return out, s._marker


@pytest.mark.parametrize("mode", [SH.OFF, SH.SESSION])
def test_l3_the_history_line_then_cd_and_a_guarded_marker(mode):
    out, marker = _lines(mode)
    first, second, rest = out.split(b"\r")
    assert rest == b""
    assert first.startswith(RS._START_GUARD) and second.startswith(RS._START_GUARD)
    assert out.startswith(b" ")  # (ignorespace)
    assert b"HISTFILE=/dev/null" in first and b"cd --" not in first and b"axross-ok" not in first
    assert b"cd -- '/srv/a b'" in second
    assert b'[ "${HISTFILE-}" = /dev/null ] && printf' in second
    assert marker and marker[7:-1] in second  # (the token)


def test_l3_full_sends_just_the_cd_and_no_marker():
    out, marker = _lines(SH.FULL)
    assert out == RS._START_GUARD + b"cd -- '/srv/a b'\r" and marker == b""


def test_l3_full_without_a_folder_sends_nothing():
    s = _bare_session()
    assert s._start_line(RS._enter(SH.script(SH.FULL))) == b"" and s._marker == b""


def test_l3_a_full_start_line_is_not_waited_for():
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nalice@box:~$ ")
        _rec(conn, log, RS.START_CONFIRM_S + 3)

    s, screen, _ = _session(script, history=SH.FULL)
    try:
        assert until(lambda: any(b"cd -- /srv" in c for _, c in log), 10)
        time.sleep(RS.START_CONFIRM_S + 1)
        assert not s.start_lines_dropped and s._confirm_until is None
        assert not any(b"axross-ok" in c for _, c in log)
    finally:
        screen.stop(); s.close()


def _real_shell_run(argv, env, folder, mode, tmp_path, extra_keys=()):
    """A real shell behind the Telnet pty server, the terminal's start
    lines, then a secret, then exit. (output, session)."""
    from tests.telnet_pty_server import PtyTelnetServer

    wrapper = tmp_path / "shellwrap"
    wrapper.write_text("#!/bin/sh\nexec " + " ".join(f"'{a}'" for a in argv) + "\n")
    wrapper.chmod(0o755)
    with PtyTelnetServer(username="alice", password=PASSWORD, shell=str(wrapper),
                         cwd=str(tmp_path), env=env) as srv:
        backend = telnet_backend(srv.port)
        s = RS.opener_for(backend).session(history=mode, initial_dir=str(folder))
        s.start()
        screen = Screen(s)
        try:
            assert until(lambda: not s._starting, 15), screen.text
            until(lambda: s._confirm_until is None, RS.START_CONFIRM_S + 3)
            for k in (*extra_keys, b"echo TOPSECRET_42\r", b"pwd\r"):
                s.write(k)
                time.sleep(0.5)
            text = screen.text
            dropped = s.start_lines_dropped
            s.write(b"exit\r")
            until(lambda: not s.is_active, 5)
            return text, dropped
        finally:
            screen.stop()
            s.close()


@posix_only
@pytest.mark.parametrize("option", ["INC_APPEND_HISTORY", "SHARE_HISTORY"])
@pytest.mark.parametrize("mode", [SH.OFF, SH.SESSION])
def test_l3_zsh_writing_line_by_line_keeps_no_folder_and_no_marker(option, mode, tmp_path):
    zsh = _shell("zsh")
    if not zsh:
        pytest.skip("no zsh")
    folder = tmp_path / "secret project"
    folder.mkdir()
    hist = tmp_path / ".zsh_history"
    env = {"HISTFILE": str(hist), "SAVEHIST": "500", "HISTSIZE": "500", "PS1": "box$ "}
    modules = os.path.join(os.path.dirname(zsh), "..", "usr", "lib", "x86_64-linux-gnu", "zsh")
    if os.path.isdir(modules):  # (a zsh unpacked beside the tests: its modules)
        env["MODULE_PATH"] = os.path.join(modules, sorted(os.listdir(modules))[-1])
    text, dropped = _real_shell_run([zsh, "-f", "-i", "-o", option], env, folder, mode,
                                    tmp_path)
    assert not dropped, text
    assert str(folder) in text  # (pwd: the cd ran)
    content = hist.read_text(errors="replace") if hist.exists() else ""
    assert "secret project" not in content and "axross-ok" not in content, content
    assert "TOPSECRET_42" not in content


@posix_only
@pytest.mark.parametrize("mode", [SH.OFF, SH.SESSION])
def test_l3_ksh93_keeps_no_marker_and_no_secret(mode, tmp_path):
    ksh = _shell("ksh93")
    if not ksh:
        pytest.skip("no ksh93")
    folder = tmp_path / "start dir"
    folder.mkdir()
    hist = tmp_path / ".sh_history"
    env = {"HISTFILE": str(hist), "HISTSIZE": "500", "PS1": "box$ "}
    text, dropped = _real_shell_run([ksh, "-i"], env, folder, mode, tmp_path)
    assert not dropped, text
    assert str(folder) in text
    content = hist.read_text(errors="replace") if hist.exists() else ""
    assert "TOPSECRET_42" not in content and "axross-ok" not in content, content


@posix_only
def test_l3_bash_without_ignorespace_on_full_gets_no_marker_in_its_history(tmp_path):
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("no bash")
    folder = tmp_path / "start dir"
    folder.mkdir()
    hist = tmp_path / ".bash_history"
    env = {"HISTFILE": str(hist), "HISTSIZE": "500", "HISTFILESIZE": "500",
           "HISTCONTROL": "ignoredups", "PS1": "box$ ", "PROMPT_COMMAND": "history -a"}
    text, dropped = _real_shell_run([bash, "--norc", "--noprofile", "-i"], env, folder,
                                    SH.FULL, tmp_path)
    assert not dropped and str(folder) in text, text
    content = hist.read_text(errors="replace")
    assert "axross-ok" not in content and "printf" not in content, content
    assert "TOPSECRET_42" in content  # (Full: the shell's own history)


@posix_only
@pytest.mark.parametrize("mode", [SH.OFF, SH.SESSION])
def test_l2_tcsh_runs_nothing_and_the_terminal_warns(mode, tmp_path):
    tcsh = _shell("tcsh")
    if not tcsh:
        pytest.skip("no tcsh")
    folder = tmp_path / "start dir"
    folder.mkdir()
    env = {"HOME": str(tmp_path), "PS1": "box% "}
    text, dropped = _real_shell_run([tcsh, "-f", "-i"], env, folder, mode, tmp_path)
    assert dropped, text
    assert "Command not found" not in text  # (no command of the lines ran)
    assert "did not confirm its start line" in text
    assert str(folder) not in text.split("pwd", 1)[-1]  # (no cd)


@posix_only
@pytest.mark.parametrize("name", ["dash", "bash", "mksh", "busybox"])
def test_l3_posix_shells_take_both_lines(name, tmp_path):
    exe = _shell(name)
    if not exe:
        pytest.skip(f"no {name}")
    argv = [exe, "ash", "-i"] if name == "busybox" else [exe, "-i"]
    folder = tmp_path / "start dir"
    folder.mkdir()
    env = {"PS1": "box$ ", "HISTFILE": str(tmp_path / ".hist")}
    text, dropped = _real_shell_run(argv, env, folder, SH.OFF, tmp_path)
    assert not dropped and str(folder) in text, text


# -- R6-L5: the survivors ---------------------------------------------------------------------------


@pytest.mark.parametrize("line", ["##########", "# Authorized access only #", "", "   ",
                                  "#### WARNING ####"])
def test_l5_banners_are_no_posix_prompt(line):
    assert TC.posix_prompt(line) is False


def test_l5_a_dollar_followed_by_more_text_within_the_quiet_is_no_verdict():
    """After the password: ``$ `` then text 0.15 s later (a message of the
    day, a .profile question) - not taken for the shell's prompt: the full
    quiet, not a part of it."""
    start = time.monotonic()
    script = [(0.0, "login: ")]

    def send(line):
        now = time.monotonic() - start
        if line == "alice":
            script.append((now + 0.05, "Password: "))
        else:
            script.append((now + 0.05, "\r\nYour balance: 5 $ "))
            script.append((now + 0.05 + TC.LOGIN_QUIET_S / 2, "\r\nProject? "))

    result = TC.login_dialogue(_timed_read(script, start), send, "alice", "pw", timeout=20,
                               shell_after_user=False, hand_over_after=2.5, verdict_timeout=10)
    assert result is False


def test_l5_the_marker_split_over_two_reads_confirms():
    s = _bare_session()
    s._dropped_lines = b""
    s.start_lines_dropped = False
    s._start_line(RS._enter(SH.script(SH.OFF)))
    marker = s._marker
    s._confirm_until = time.monotonic() + 5
    s._check_confirmed(b"output " + marker[:7])
    assert s._confirm_until is not None
    s._check_confirmed(marker[7:] + b"box$ ")
    assert s._confirm_until is None and not s.start_lines_dropped


@posix_only
def test_l5_rlogin_at_a_menu_prompt_with_keys_typed_gets_nothing(tmp_path, monkeypatch):
    import stat
    import textwrap

    from tests.test_remote_terminals import _rsh

    bindir = tmp_path / "bin"
    bindir.mkdir()
    program = bindir / "rlogin"
    program.write_text(textwrap.dedent("""\
        #!/bin/sh
        sleep 0.6
        printf 'router> '
        while read l; do echo "got:[$l]"; printf 'router> '; done
        """))
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    backend = _rsh()
    s = RS.RloginOpener(backend).session(history=SH.OFF, initial_dir=str(tmp_path))
    s.start()
    screen = Screen(s)
    try:
        time.sleep(0.2)
        s.write(b"show version\r")
        assert screen.wait("got:[show version]", 10), screen.text
        assert until(lambda: s.start_lines_dropped, 5)
        time.sleep(1.0)
        assert "HISTFILE" not in screen.text
    finally:
        screen.stop(); s.close()


# -- cursor reports in the pane, the panel and its background tabs --------------------------------


def _cpr_server():
    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nLast login: x\r\n\x1b[6n")
        time.sleep(0.6)
        conn.sendall(b"alice@box:~$ ")
        _rec(conn, log, 10)

    listener, _got = serve(script)
    return telnet_backend(listener.getsockname()[1]), log


def _plain_server():
    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nalice@box:~$ ")
        _rec(conn, [], 10)

    listener, _got = serve(script)
    return telnet_backend(listener.getsockname()[1])


def _app():
    pytest.importorskip("PyQt6.QtWidgets")
    from PyQt6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


@pytest.mark.parametrize("background", [False, True])
def test_l5_the_panels_cursor_reports_are_no_typing(background):
    app = _app()  # noqa: F841 - kept for the test
    from ui.terminal_widget import TerminalDock

    backend, log = _cpr_server()
    other = _plain_server()
    dock = TerminalDock()
    try:
        profile = type("Prof", (), {"shell_history": SH.OFF})()
        label = dock.open_remote_shell_at("cpr", RS.opener_for(backend), "/srv",
                                          profile=profile)
        if background:
            dock.open_remote_shell_at("other", RS.opener_for(other), "/srv", profile=profile)
            combo = dock._session_combo
            combo.setCurrentIndex(combo.findText("other"))
            assert dock._current_key() != label
        session = dock._tabs[label].session

        def answered():
            dock._poll_output()
            return any(b"R" in c and b"\x1b[" in c for _, c in log)

        assert until(answered, 15), log
        assert session._first_key_at is None
        assert until(lambda: any(b"HISTFILE" in c for _, c in log), 10)
        assert not session.start_lines_dropped
    finally:
        dock.shutdown()
        dock.deleteLater()


def test_l5_the_panes_cursor_reports_are_no_typing(monkeypatch):
    _app()
    from pathlib import Path
    from unittest import mock

    from tests.test_terminal_panes_open_here import _destroy, _make_window
    from tests.test_terminal_panes_open_here import until as until_qt

    backend, log = _cpr_server()
    home = Path(tempfile.mkdtemp(prefix="axross-r6-"))
    from ui import main_window as MW

    monkeypatch.setattr(MW.MainWindow, "_SESSION_FILE", home / "session.json")
    with mock.patch("pathlib.Path.home", return_value=home):
        window = _make_window(home)
        try:
            pane = type("P", (), {"backend": backend})()
            with mock.patch.object(SH, "mode_for", return_value=SH.OFF):
                term = window._open_terminal_pane_at(pane, "/srv", beside=window._active_pane)
            assert until_qt(lambda: any(b"R" in c and b"\x1b[" in c for _, c in log), 15), log
            assert term._session._first_key_at is None
            assert until_qt(lambda: any(b"HISTFILE" in c for _, c in log), 10)
            assert not term.start_warning
        finally:
            _destroy(window)
            shutil.rmtree(home, ignore_errors=True)


def _right_prompt_server(log):
    """An unknown prompt first (nothing sent, Apply now offered); after
    Enter a $ prompt with text right of the cursor (a right prompt)."""
    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\n" + "➜  ~ ".encode())
        conn.settimeout(15)
        while b"\r" not in conn.recv(1):
            pass
        conn.sendall(b"\r\nalice@box:~$ RIGHT\x1b[5D")
        _rec(conn, log, 10)

    listener, _got = serve(script)
    return telnet_backend(listener.getsockname()[1])


def test_l5_the_panels_apply_now_sees_text_right_of_the_cursor():
    app = _app()  # noqa: F841 - kept for the test
    from ui.terminal_widget import TerminalDock

    log = []
    backend = _right_prompt_server(log)
    dock = TerminalDock()
    try:
        profile = type("Prof", (), {"shell_history": SH.OFF})()
        label = dock.open_remote_shell_at("rp", RS.opener_for(backend), "/srv", profile=profile)

        def warned():
            dock._poll_output()
            return dock._tabs[label].warned

        assert until(warned, 15)
        dock._on_input(b"\r")

        def at_prompt():
            dock._poll_output()
            return dock._terminal.screen.cursor_text().endswith("$ ")

        assert until(at_prompt, 10)
        dock._btn_apply.click()
        assert "empty prompt" in dock._status_label.text()
        time.sleep(0.5)
        assert not any(b"HISTFILE" in c for _, c in log)
    finally:
        dock.shutdown()
        dock.deleteLater()


def test_l5_the_panes_apply_now_sees_text_right_of_the_cursor(monkeypatch):
    _app()
    from pathlib import Path
    from unittest import mock

    from tests.test_terminal_panes_open_here import _destroy, _make_window
    from tests.test_terminal_panes_open_here import until as until_qt
    from ui.terminal_widget import cursor_line

    log = []
    backend = _right_prompt_server(log)
    home = Path(tempfile.mkdtemp(prefix="axross-r6-"))
    from ui import main_window as MW

    monkeypatch.setattr(MW.MainWindow, "_SESSION_FILE", home / "session.json")
    with mock.patch("pathlib.Path.home", return_value=home):
        window = _make_window(home)
        try:
            pane = type("P", (), {"backend": backend})()
            with mock.patch.object(SH, "mode_for", return_value=SH.OFF):
                term = window._open_terminal_pane_at(pane, "/srv", beside=window._active_pane)
            assert until_qt(lambda: term.start_warning != "", 15)
            term._on_input(b"\r")
            assert until_qt(lambda: cursor_line(term._terminal).endswith("$ "), 10)
            term._btn_apply.click()
            assert term.start_warning and term._btn_apply.isVisibleTo(term)
            until_qt(lambda: False, 0.5)
            assert not any(b"HISTFILE" in c for _, c in log)
        finally:
            _destroy(window)
            shutil.rmtree(home, ignore_errors=True)


def test_l1_a_password_prompt_that_never_goes_quiet_holds_keys_boundedly_and_drops_them():
    """A line password prompt first (no user name), then the server keeps
    sending blanks after it: never quiet, never answered. The keys wait at
    most KEYS_WAIT_S + KEYS_PROMPT_GRACE_S; at the hand-over they would
    answer that password prompt - dropped and said."""
    log = []

    def script(conn, line, got):
        conn.sendall(b"Password: ")
        conn.settimeout(0.05)
        end = time.monotonic() + 8
        while time.monotonic() < end:
            conn.sendall(b" ")
            try:
                c = conn.recv(4096)
                if c:
                    log.append((time.monotonic(), c))
            except OSError:
                pass

    s, screen, _ = _session(script)
    try:
        assert screen.wait("Password: ", 10)
        typed = time.monotonic()
        s.write(b"ls\r")
        assert until(lambda: not s._starting, 10)
        took = time.monotonic() - typed
        assert took < TC.KEYS_WAIT_S + TC.KEYS_PROMPT_GRACE_S + 1.0, took
        assert screen.wait("was not sent", 5), screen.text
        time.sleep(0.5)
        assert not any(b"ls" in c for _, c in log)
    finally:
        screen.stop(); s.close()
