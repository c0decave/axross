"""Review 2 of the 0.15.189 release candidate: the findings fixed before the
release (M1, hover and typing, is in tests/test_shell_pane_review.py; M2,
SFTP under a channel cap, in tests/test_sftp_channel_limit.py).

* L1: the wheel goes to the host only when a program, not the shell, is in
  front: a local pty is asked (its foreground process group); for a remote
  shell the alternate screen and a wheel mode must both have been switched
  on after the prompt last showed (?2004h), and no prompt sign may be left
  of the cursor - at oh-my-zsh, starship, fish, a right prompt or a
  half-typed command a hostile ``ESC[?1049h`` turns the wheel into nothing.
"""
import os
import sys
import time

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest  # noqa: E402

_APPS: list = []  # (the QApplication made here, kept for the run)

from tests.test_release_0189_review1 import term  # noqa: E402,F401 - the fixture
from tests.test_remote_terminals import until  # noqa: E402

PROMPTS = [
    b"user@box:~$ ls -l",            # a command half typed at a $ prompt
    "➜  ~ ".encode(),           # oh-my-zsh's default theme
    "❯ ".encode(),              # starship / pure
    b"user@box ~> ",                  # fish
    b"$ \x1b[50C12:34",               # zsh with a right prompt
]


# -- L1: a remote shell (nothing to ask): the output's rule ------------------------------------------


@pytest.mark.parametrize("prompt", PROMPTS)
@pytest.mark.parametrize("modes", [b"\x1b[?1049h", b"\x1b[?1049h\x1b[?1000h\x1b[?1006h",
                                   b"\x1b[?1049h\x1b[?1007h"])
def test_l1_hostile_alt_screen_at_common_prompts_gets_no_wheel(term, modes, prompt):  # noqa: F811
    from tests.test_shell_scroll import feed, wheel

    feed(term, modes + prompt)
    wheel(term, +1)
    wheel(term, -1)
    assert term.sent == [], term.sent


def test_l1_modes_switched_on_before_the_prompt_showed_give_no_wheel(term):  # noqa: F811
    """``cat`` printed the modes; then the shell's prompt asked for
    bracketed paste (bash 5.1+, zsh, fish) - with a prompt of no known sign."""
    from tests.test_shell_scroll import feed, wheel

    feed(term, b"\x1b[?2004l\x1b[?1049h\x1b[?1000h\x1b[?1006h\x1b[?2004hbox: ")
    wheel(term, +1)
    assert term.sent == []


def test_l1_a_program_started_after_the_prompt_gets_the_wheel(term):  # noqa: F811
    """htop over SSH: the prompt (?2004h), Enter (?2004l), then htop's
    alternate screen and mouse: its wheel events."""
    from tests.test_shell_scroll import feed, wheel

    feed(term, b"\x1b[?2004huser@box:~$ ")
    feed(term, b"\x1b[?2004l\r\n\x1b[?1049h\x1b[1;1H  PID USER")
    feed(term, b"\x1b[?1000h\x1b[?1006h")  # (htop asks for the mouse after its first draw)
    wheel(term, +1)
    assert term.sent and term.sent[0].startswith(b"\x1b[<64;")


def test_l1_alternate_scroll_on_a_remote_shell_never_gives_arrows(term):  # noqa: F811
    """(review 5: arrows only where a local pty says a program is in front)"""
    from tests.test_shell_scroll import feed, wheel

    feed(term, b"\x1b[?2004huser@box:~$ \x1b[?2004l\r\n\x1b[?1049h\x1b[1;1Htext")
    feed(term, b"\x1b[?1007h")
    wheel(term, +1)
    assert term.sent == []


def test_l1_the_alternate_screen_alone_gives_a_remote_program_no_wheel(term):  # noqa: F811
    """(no mouse, no ?1007: nothing asked for - the wheel stays here)"""
    from tests.test_shell_scroll import feed, wheel

    feed(term, b"\x1b[?2004l\x1b[?1049h\x1b[1;1Htext")
    wheel(term, +1)
    assert term.sent == []


# -- L1: a local shell: its pty is asked -----------------------------------------------------------


@pytest.mark.parametrize("modes", [b"\x1b[?1049h", b"\x1b[?1049h\x1b[?1000h\x1b[?1006h"])
def test_l1_the_shell_itself_in_front_never_gets_the_wheel(term, modes):  # noqa: F811
    from tests.test_shell_scroll import feed, wheel

    term.program_in_front = lambda: False
    feed(term, modes + b"\x1b[1;1Htext")  # (no prompt sign: the pty decides)
    wheel(term, +1)
    assert term.sent == []


def test_l1_a_local_program_in_front_gets_the_wheel(term):  # noqa: F811
    from tests.test_shell_scroll import APP, feed, wheel

    term.program_in_front = lambda: True
    feed(term, b"\x1b[?1049huser@box:~$ a program is showing this")
    wheel(term, +1)
    assert term.sent == []  # (it asked for nothing - review 5)
    feed(term, b"\x1b[?1007h")
    wheel(term, +1)
    assert term.sent == []  # (?1007: no Up / Down - the confirmation review)
    feed(term, b"\x1b[?1000h\x1b[?1006h")
    wheel(term, +1)
    assert term.sent and term.sent[0].startswith(b"\x1b[<64;")
    assert APP is not None


@pytest.mark.skipif(os.name != "posix", reason="pty")
def test_l1_a_local_pty_says_who_is_in_front():
    import shutil

    from PyQt6.QtWidgets import QApplication

    from ui.terminal_widget import LocalTerminalSession

    _APPS.append(QApplication.instance() or QApplication([]))  # (kept: a dropped one aborts)
    if shutil.which("sh") is None:
        pytest.skip("no sh")
    session = LocalTerminalSession()
    session.start()
    try:
        end = time.monotonic() + 10
        while time.monotonic() < end and session.program_in_front() is not False:
            time.sleep(0.05)
        assert session.program_in_front() is False  # (the shell at its prompt)
        session.write(b"sleep 5\r")
        end = time.monotonic() + 10
        while time.monotonic() < end and session.program_in_front() is not True:
            time.sleep(0.05)
        assert session.program_in_front() is True  # (sleep in front)
    finally:
        session.close()


# -- L2: notices between the password and the prompt -----------------------------------------------


def _telnet(script):
    from core import shell_history as SH
    from tests.test_remote_terminals_review6 import _session

    return _session(script, history=SH.FULL, folder=None)


def test_l2_a_password_typed_again_during_a_notice_never_reaches_the_shell():
    from tests.test_remote_terminals_review1 import PASSWORD
    from tests.test_remote_terminals_review5 import _rec

    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nChecking credentials...\r\n")
        time.sleep(2.5)
        conn.sendall(b"\r\nalice@box:~$ ")
        _rec(conn, log, 6)

    s, screen, _ = _telnet(script)
    try:
        assert screen.wait("Checking credentials", 10)
        assert screen.wait("(password sent automatically)", 10), screen.text
        s.write(PASSWORD.encode() + b"\r")
        assert screen.wait("alice@box:~$", 10), screen.text
        assert "Not sent" in screen.text  # (the key gate's notice: review 3, M2)
        time.sleep(1.0)
        assert b"".join(c for _, c in log) == b"", log
    finally:
        screen.stop(); s.close()


@pytest.mark.parametrize("question", [b"\r\nVerification code: ", b"\r\nDuo passcode:",
                                      b"\r\nContinue anyway? [y/n] "])
def test_l2_an_answer_to_a_second_prompt_goes_out(question):
    """A real question after the password (a second factor, [y/n]) takes
    what is typed once it shows - also after a notice before it, whose
    keys are dropped."""
    from tests.test_remote_terminals_review5 import _rec

    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nPushed a login request to your device...\r\n")
        time.sleep(2.0)
        conn.sendall(question)
        _rec(conn, log, 6)

    s, screen, _ = _telnet(script)
    try:
        assert screen.wait("Pushed a login request", 10)
        time.sleep(0.3)
        s.write(b"hunter2\r")  # (typed while the server checked: dropped)
        assert screen.wait(question.decode().strip(), 10), screen.text
        time.sleep(0.7)  # (review 5: a question that stood still half a second)
        s.write(b"123456\r")
        assert until(lambda: any(b"123456" in c for _, c in log), 8), screen.text
        sent = b"".join(c for _, c in log)
        assert b"hunter2" not in sent, sent
    finally:
        screen.stop(); s.close()


def test_l2_input_prompt_shown():
    from core.telnet_client import input_prompt_shown

    for text in ("\r\nVerification code: ", "x\r\nContinue? [y/n] ", "\r\nuser@box:~$ ",
                 "\r\nPassword: ", "\r\nEnter PIN> ", "Last login: x\r\n\u279c  ~ "):
        assert input_prompt_shown(text), text
    for text in ("", "\r\n", "\r\nChecking credentials...\r\n", "Last login: today\r\n",
                 "\r\nPushed a login request to your device...\r\n\r\n"):
        assert not input_prompt_shown(text), text


# -- L3: two connections to one server are one namespace for "two writers on one path" -------------


class _Profile:
    def __init__(self, host):
        self.host = host


class _Remote:
    """A stand-in session: a profile's host, and the peer of its socket."""

    transfer_concurrency = 3

    def __init__(self, host, peer=None):
        self._profile = _Profile(host)
        if peer is not None:
            self._transport = type("T", (), {"getpeername": lambda _self: (peer, 22)})()


def _upload(dest, path="/srv/www/index.html"):
    from core.local_fs import LocalFS
    from core.transfer_worker import TransferJob

    return TransferJob(source_path="/tmp/one", dest_path=path, source_backend=LocalFS(),
                       dest_backend=dest)


@pytest.mark.parametrize("first, second", [
    (_Remote("nas.example"), _Remote("nas.example")),           # two profiles, one host
    (_Remote("NAS.example"), _Remote("nas.example")),           # in another case
    (_Remote("nas", "192.0.2.5"), _Remote("192.0.2.5", "192.0.2.5")),  # a name and its address
])
def test_l3_two_connections_to_one_server_never_write_one_path_at_once(first, second):
    from core import transfer_pool as TP
    from tests.test_scheduler_local_namespace import _take_now

    one, two = _upload(first), _upload(second)
    sched = TP.JobScheduler(4)
    sched.put_many([one, two])
    assert sched.take(0, lambda: False)[0] is one
    assert _take_now(sched, 1) is None  # (waits for the first writer)
    sched.done(one)
    assert sched.take(1, lambda: False)[0] is two


def test_l3_other_servers_and_other_paths_still_run_side_by_side():
    from core import transfer_pool as TP
    from tests.test_scheduler_local_namespace import _take_now

    a, b = _Remote("nas.example"), _Remote("web.example")
    jobs = [_upload(a), _upload(b), _upload(a, "/srv/www/other.html")]
    sched = TP.JobScheduler(4)
    sched.put_many(jobs)
    taken = [sched.take(0, lambda: False), _take_now(sched, 1), _take_now(sched, 2)]
    assert [t[0] if t else None for t in taken] == jobs


# -- L4: the release notes are the CHANGELOG's section; one release date ---------------------------

_ROOT = __import__("pathlib").Path(__file__).resolve().parent.parent


def _section(text, version):
    import re

    start = re.search(rf"^## {re.escape(version)} - (\d{{4}}-\d{{2}}-\d{{2}})$", text, re.M)
    end = text.find("\n## ", start.end())
    return start.group(1), text[start.end(): end if end >= 0 else len(text)]


def _entries(body, start="\n- **"):
    """The section's entries (from *start*: its first entry, or the notes'
    first heading, after their "In short" list), headings and line breaks
    left out."""
    import re

    body = body[body.index(start):]
    body = re.sub(r"^### .*$", "", body, flags=re.M)
    return " ".join(body.split())


def test_l4_the_release_notes_carry_every_changelog_entry_of_0_15_189():
    from axross._version import __version__

    changelog = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    notes = (_ROOT / "docs" / "releases" / f"RELEASE-NOTES-{__version__}.md").read_text(
        encoding="utf-8")
    day, ours = _section(changelog, __version__)
    notes_day, theirs = _section(notes, __version__)
    assert day == notes_day
    assert _entries(ours) == _entries(theirs, "\n### ")


def test_l4_one_release_date_everywhere():
    import re

    from axross._version import __version__

    day, _ = _section((_ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), __version__)
    meta = (_ROOT / "packaging" / "linux" / "io.github.c0decave.axross.metainfo.xml").read_text(
        encoding="utf-8")
    assert re.search(rf'<release version="{re.escape(__version__)}" date="{day}"', meta)
    headless = (_ROOT / "scripts" / "standalone_repo" / "axross-headless-mcp"
                / "CHANGELOG.md").read_text(encoding="utf-8")
    assert _section(headless, __version__)[0] == day


def test_l4_the_summary_says_where_the_menu_entries_are():
    """(the menu starts with Open and Open With: the three are among its
    first five entries - ui/menu_order.py; 0.15.189's own section, whatever
    the current version)"""
    _, ours = _section((_ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), "0.15.189")
    intro = " ".join(ours[: ours.index("\n- **")].split())
    assert "starts with *New Folder*" not in intro
    assert "among its first five entries" in intro
