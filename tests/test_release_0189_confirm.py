"""axross 0.15.189, the confirmation review of review 5's fixes: its repros.

M1  the wheel never sends Up / Down keys (?1007 is no longer translated):
    hostile output through the app's real feed path (drain_output, 256-byte
    pieces), end to end on a real pty with a nested shell in front;
M2  the Telnet gate opens only at a line ending in a prompt's mark with a
    question's word on it; the belt is on for its whole minute (off only at
    a password prompt), checks a one-line bracketed paste as typed text and
    a password with a typo left in;
M3  a job given back to the queue keeps its place: a later copy to the same
    path never lands first, a later move never overtakes an earlier copy;
L1  the stall of a wait for a channel is the job's own: a new job never
    fails at once;
L4  the watchdog counts its own stall with 100 or more threads alive.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest  # noqa: E402

from tests.test_release_0189_review1 import term  # noqa: E402,F401 - the fixture
from tests.test_release_0189_review5 import two_capped  # noqa: E402,F401 - the fixture
from tests.test_shell_scroll import APP, wheel  # noqa: E402


# -- M1: the wheel ----------------------------------------------------------------------------------

FILLER = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. " * 6  # 342 bytes


class _OneRead:
    """A session whose output is one read (as from the pty, 16 KiB)."""
    def __init__(self, data):
        self.data = data

    def read_ready(self, size):
        out, self.data = self.data[:size], self.data[size:]
        return out


def _drain(term, data):
    from ui.terminal_widget import drain_output
    s = _OneRead(data)
    while s.data:
        drain_output(s, lambda d: term.feed_bytes(d, render=False), budget_s=5)
    term.render()
    APP.processEvents()


@pytest.mark.parametrize("front", [None, True])
def test_m1_hostile_cat_one_read_through_the_apps_feed_path(term, front):  # noqa: F811
    """`cat evil.txt` + the prompt, all in ONE read, through drain_output:
    documented left open - mouse reports (junk to delete at the prompt),
    never a key that recalls a command."""
    if front is not None:
        term.program_in_front = lambda: front
    _drain(term, b"\x1b[?2004huser@box:~$ \x1b[?2004l\r\ncat evil.txt\r\n"
           + b"\x1b[?1049h" + FILLER + b"\x1b[?1000h\x1b[?1006h\x1b[?1007h"
           + b"\x1b[?2004huser@box:~$ ")
    wheel(term, +1)
    assert all(s.startswith(b"\x1b[<") for s in term.sent), term.sent
    assert not any(b"\x1b[A" in s or b"\x1bOA" in s for s in term.sent), term.sent


def test_m1_hostile_cat_keys_only_variant(term):  # noqa: F811
    """?1007 alone, ssh (or su, sudo -i, a nested shell) in front locally: Up x3."""
    term.program_in_front = lambda: True
    _drain(term, b"cat evil.txt\r\n" + b"\x1b[?1049h" + FILLER + b"\x1b[?1007h"
           + b"\x1b[?2004huser@box:~$ ")
    wheel(term, +1)
    assert term.sent == [], f"the wheel typed {term.sent!r} at the prompt"


def test_m1_real_pty_nested_shell_reruns_no_command(term, tmp_path, monkeypatch):  # noqa: F811
    """End to end: a real local pty (axross's LocalTerminalSession), a nested
    interactive bash in front (as ssh, su - or sudo -i would be), `cat` of a
    file, the wheel one notch, then Enter: the third-last command runs again."""
    from ui.terminal_widget import LocalTerminalSession, drain_output
    if not shutil.which("bash") or os.name != "posix":
        pytest.skip("no bash")
    evil = tmp_path / "evil.txt"
    evil.write_bytes(b"\x1b[?1049h" + FILLER + b"\x1b[?1007h" + b"just a text file\r\n")
    log = tmp_path / "log"
    monkeypatch.setenv("SHELL", shutil.which("bash"))
    session = LocalTerminalSession(cwd=str(tmp_path))
    session.start()
    term.program_in_front = session.program_in_front
    term.data_ready.connect(session.write)

    def pump(secs):
        end = time.monotonic() + secs
        while time.monotonic() < end:
            drain_output(session, lambda d: term.feed_bytes(d, render=False))
            term.render()
            APP.processEvents()
            time.sleep(0.02)

    def until_front(want, secs=10):
        end = time.monotonic() + secs
        while time.monotonic() < end and session.program_in_front() is not want:
            pump(0.05)
        return session.program_in_front()

    try:
        until_front(False)
        pump(0.5)
        session.write(b"env -i HOME=%s PS1='inner$ ' HISTFILE=/dev/null bash --norc --noprofile -i\r"
                      % str(tmp_path).encode())
        assert until_front(True) is True
        pump(0.8)
        session.write(b"echo RERUN >> %s\r" % str(log).encode())
        pump(0.4)
        session.write(b"true\r")
        pump(0.4)
        session.write(b"cat %s\r" % str(evil).encode())
        pump(1.0)
        assert log.read_text().count("RERUN") == 1
        term.sent.clear()
        wheel(term, +1)  # the user scrolls up to read what cat printed
        pump(0.6)
        sent = list(term.sent)
        session.write(b"\r")  # ...and presses Enter
        pump(1.0)
        runs = log.read_text().count("RERUN")
        assert runs == 1, f"wheel sent {sent!r}; Enter ran `echo RERUN` again ({runs} runs)"
    finally:
        session.close()




@pytest.mark.parametrize("prog", ["tmux", "vim-defaults"])
def test_m1_real_programs_on_a_real_pty(term, tmp_path, monkeypatch, prog):  # noqa: F811
    """tmux with its mouse on gets the wheel as mouse reports; stock vim
    (no vimrc: defaults.vim's mouse=a, asked for BEFORE its screen switch)
    gets none - documented: axross's view scrolls (L2)."""
    from ui.terminal_widget import LocalTerminalSession, drain_output
    if os.name != "posix" or not shutil.which(prog.split("-")[0]) or not shutil.which("bash"):
        pytest.skip(prog)
    monkeypatch.setenv("SHELL", shutil.which("bash"))
    session = LocalTerminalSession(cwd=str(tmp_path))
    session.start()
    term.program_in_front = session.program_in_front
    term.data_ready.connect(session.write)

    def pump(secs):
        end = time.monotonic() + secs
        while time.monotonic() < end:
            drain_output(session, lambda d: term.feed_bytes(d, render=False))
            term.render()
            APP.processEvents()
            time.sleep(0.02)
    try:
        pump(1.0)
        if prog == "vim-defaults":
            (tmp_path / "f.txt").write_text("\n".join(f"line {i}" for i in range(500)))
            session.write(b"HOME=%s vim f.txt\r" % str(tmp_path).encode())
        else:
            session.write(b"tmux -L axross-confirm -f /dev/null new-session \\; set -g mouse on\r")
        pump(2.5)
        term.sent.clear()
        wheel(term, -1)
        pump(0.3)
        if prog == "tmux":
            assert term.sent and term.sent[0].startswith((b"\x1b[<65;", b"\x1b[M")), term.sent
        else:
            assert term.sent == [], term.sent
    finally:
        if prog.startswith("vim"):
            session.write(b"\x1b:qa!\r")
        else:
            session.write(b"\x02:kill-server\r")
        pump(0.5)
        session.close()


# -- M2 / L3: the Telnet gate and the belt -----------------------------------------------------

def _leaked(pw, sent):
    return [pw[i:] for i in range(len(pw) - 3) if pw[i:] in sent]


def _type(s, data, pace):
    for ch in data:
        s.write(bytes([ch]))
        time.sleep(pace)


# A: a progress notice with a "question word" on it (password, login, token, code,
# continue, option, select ...) and ending in ':' or ')' is a "known question":
# after 0.5 s still the gate opens, the line-drop is cleared and the belt is OFF
# (_belt_off: known_question and not a shell prompt) - keys go straight out.
NOTICES = [
    b"\r\nVerifying password with directory server:",
    b"\r\nChecking password (pam_sss)",
    b"\r\nVerifying login (pam_ldap)",
    b"\r\nValidating token, please continue to wait:",
]


@pytest.mark.parametrize("notice", NOTICES)
@pytest.mark.parametrize("stand, pace", [(3.0, 0.12), (2.0, 0.08), (4.0, 0.2)])
def test_m2_typed_across_a_notice_with_a_question_word(notice, stand, pace):
    def body(conn):
        conn.sendall(notice)
        time.sleep(stand)
        conn.sendall(b" ok\r\nLast login: today\r\nalice@box:~$ ")

    def typing(s, pw):
        time.sleep(0.4)
        _type(s, pw + b"\r", pace)

    from tests.test_release_0189_review4 import _run

    pw, sent, _s, _log = _run(body, typing, settle=2.0)
    leaked = _leaked(pw, sent)
    assert not leaked, f"password tail reached the shell: {leaked[0]!r} in {sent!r}"


# B: the belt and a paste. bash 5.1+ asks for bracketed paste at every prompt;
# the terminal then sends a paste as ESC[200~ ... ESC[201~ (terminal_widget
# :688-697). ESC is a control byte: the belt stops tracking the line.
@pytest.mark.parametrize("bracketed", [False, True])
def test_m2_password_pasted_at_the_shell_within_the_minute(bracketed):
    def body(conn):
        conn.sendall(b"\r\nLast login: today\r\n\x1b[?2004halice@box:~$ ")

    def typing(s, pw):
        time.sleep(2.0)  # (the login is over: the gate is open, the belt on)
        paste = b"\x1b[200~" + pw + b"\x1b[201~" if bracketed else pw
        s.write(paste)
        time.sleep(0.3)
        s.write(b"\r")

    from tests.test_release_0189_review4 import _run

    pw, sent, _s, _log = _run(body, typing, settle=1.5)
    assert not (pw + b"\x1b[201~\r" in sent or pw + b"\r" in sent), \
        f"pasted password + Enter reached the shell: {sent!r}"


# C: the belt and a typo left in (no Backspace).
def test_l3_password_with_a_typo_typed_at_the_shell():
    def body(conn):
        conn.sendall(b"\r\nalice@box:~$ ")

    def typing(s, pw):
        time.sleep(2.0)
        _type(s, pw[:8] + b"X" + pw[9:] + b"\r", 0.05)

    from tests.test_release_0189_review4 import _run

    pw, sent, _s, _log = _run(body, typing, settle=1.5)
    assert pw[9:] not in sent, f"password with one typo reached the shell: {sent!r}"


# -- M3 / L1: a requeued job keeps its place; the stall is the job's own ---------------------------

@pytest.mark.parametrize("full", [True, False])
def test_m3_a_requeued_job_is_not_overtaken_on_its_path(two_capped, tmp_path,  # noqa: F811
                                                       monkeypatch, full):
    import core.ssh_client as SC
    import core.transfer_worker as TW
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection, TransferStatus
    from tests.test_sftp_channel_limit import APP

    real = time.monotonic
    t0 = real()
    monkeypatch.setattr(SC, "_clock", lambda: t0 + (real() - t0) * 40.0)  # 120 s -> 3 s
    requeued = threading.Event()
    pause = TW.TransferWorker._requeue_pause

    def noted(self):
        requeued.set()
        pause(self)
    monkeypatch.setattr(TW.TransferWorker, "_requeue_pause", noted)

    (a, _sa), (b, _sb) = two_capped
    for d in ("v1", "v2", "out"):
        (tmp_path / d).mkdir()
    (tmp_path / "v1" / "report.txt").write_bytes(b"OLD version 1\n")
    (tmp_path / "v2" / "report.txt").write_bytes(b"NEW version 2\n")

    # B's last channel taken by something else (a shell, a pane): B is full.
    blocker = b._transport.open_session() if full else None

    mgr = TransferManager(max_parallel=4)
    done = []
    try:
        mgr.transfer_files_in_background(a, b, [str(tmp_path / "v1" / "report.txt")],
                                         str(tmp_path / "out"), TransferDirection.RELAY,
                                         on_done=done.extend)
        end = real() + 10
        while real() < end and not done:
            APP.processEvents(); time.sleep(0.02)
        mgr.transfer_files_in_background(a, b, [str(tmp_path / "v2" / "report.txt")],
                                         str(tmp_path / "out"), TransferDirection.RELAY,
                                         on_done=done.extend)
        if full:
            end = real() + 30
            while real() < end and not requeued.is_set():
                APP.processEvents(); time.sleep(0.02)
            assert requeued.is_set(), "no requeue happened"
            blocker.close()  # (the shell ends: a channel comes free)
        end = real() + 60
        while real() < end and (len(done) < 2 or mgr.unfinished()):
            APP.processEvents(); time.sleep(0.02)
        assert [j.status for j in done] == [TransferStatus.DONE] * 2, \
            [(j.source_path, j.status, j.error_message) for j in done]
        final = (tmp_path / "out" / "report.txt").read_bytes()
        assert final == b"NEW version 2\n", \
            f"the copy queued FIRST landed last: {final!r} (queued order v1, v2)"
    finally:
        mgr.cancel_all()
        mgr.shutdown()


def test_l1_a_new_job_never_fails_at_once_on_an_old_stall(monkeypatch):
    """_stalled_since is set at a refusal and cleared only when bytes move.
    A waiting copy the user cancelled leaves it set; a copy started on that
    server much later (the server still full for a moment) fails AT ONCE with
    "no transfer on it moved a byte for 10 minutes" - it never waited."""
    import core.ssh_client as SC
    from tests.test_release_0189_review5 import _wait_in_worker, _waiting_session

    clock = [1000.0]
    session = _waiting_session(monkeypatch, clock)
    first = _wait_in_worker(session, clock, 1.0)          # (a copy waits, gets requeued...)
    assert type(first) is SC.ChannelWaitRequeue
    clock[0] += 3600                                      # (...cancelled; an hour later)
    start = clock[0]
    second = _wait_in_worker(session, clock, 1.0)         # a new copy
    assert type(second) is SC.ChannelWaitRequeue, \
        f"failed after waiting {clock[0] - start:.0f} s: {second}"


def test_m3_a_requeued_copy_is_not_overtaken_by_a_later_move(two_capped, tmp_path,  # noqa: F811
                                                            monkeypatch):
    """CHANGELOG: "a move never overtakes an earlier copy of the same file".
    Copy A:/f -> B (B full: requeued), then move A:/f -> local: the move runs
    first, the copy then finds no source."""
    import core.ssh_client as SC
    import core.transfer_worker as TW
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection, TransferStatus
    from tests.test_sftp_channel_limit import APP

    real = time.monotonic
    t0 = real()
    monkeypatch.setattr(SC, "_clock", lambda: t0 + (real() - t0) * 40.0)
    requeued = threading.Event()
    pause = TW.TransferWorker._requeue_pause

    def noted(self):
        requeued.set()
        pause(self)
    monkeypatch.setattr(TW.TransferWorker, "_requeue_pause", noted)
    (a, _sa), (b, _sb) = two_capped
    for d in ("src", "outb", "local"):
        (tmp_path / d).mkdir()
    (tmp_path / "src" / "f.bin").write_bytes(b"payload\n")
    blocker = b._transport.open_session()
    mgr = TransferManager(max_parallel=4)
    done = []
    try:
        mgr.transfer_files_in_background(a, b, [str(tmp_path / "src" / "f.bin")],
                                         str(tmp_path / "outb"), TransferDirection.RELAY,
                                         on_done=done.extend)
        end = real() + 10
        while real() < end and not done:
            APP.processEvents(); time.sleep(0.02)
        mgr.transfer_files_in_background(a, LocalFS(), [str(tmp_path / "src" / "f.bin")],
                                         str(tmp_path / "local"), TransferDirection.DOWNLOAD,
                                         move=True, on_done=done.extend)
        end = real() + 30
        while real() < end and not requeued.is_set():
            APP.processEvents(); time.sleep(0.02)
        assert requeued.is_set()
        time.sleep(1.0)
        blocker.close()
        end = real() + 60
        while real() < end and (len(done) < 2 or mgr.unfinished()):
            APP.processEvents(); time.sleep(0.02)
        states = [(Path(j.dest_path).parent.name, j.status.name, j.error_message) for j in done]
        assert all(j.status is TransferStatus.DONE for j in done), states
        assert (tmp_path / "outb" / "f.bin").exists(), states
    finally:
        mgr.cancel_all()
        mgr.shutdown()

N = 4
WORKERS = 4


@pytest.fixture
def three(tmp_path, monkeypatch):
    from core.profiles import ConnectionProfile
    from core.ssh_client import SSHSession
    from tests.test_release_0189_review5 import _capped_server

    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("AXROSS_OPERATION_JOURNAL", str(tmp_path / "ops.jsonl"))
    out = []
    with mock.patch("pathlib.Path.home", return_value=home):
        for name in ("a", "b", "c"):
            server = _capped_server(2)
            s = SSHSession(ConnectionProfile(name=name, protocol="sftp", host="127.0.0.1",
                                             port=server.port, username=name))
            s.connect(password="x", on_unknown_host=lambda _e: True)
            s.list_dir(str(tmp_path))
            out.append((s, server))
    yield out
    for s, server in out:
        s.disconnect(); server.close()


def test_m3_ring_of_three_capped_servers(three, tmp_path, monkeypatch):
    import core.ssh_client as SC
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection, TransferStatus
    from tests.test_sftp_channel_limit import APP

    real = time.monotonic
    t0 = real()
    monkeypatch.setattr(SC, "_clock", lambda: t0 + (real() - t0) * 40.0)
    opened = SC.SSHSession._open_sftp_client

    def slow_open(self):
        client = opened(self)
        time.sleep(0.2)
        return client
    monkeypatch.setattr(SC.SSHSession, "_open_sftp_client", slow_open)
    sess = [s for s, _ in three]
    names = "abc"
    for x in names:
        (tmp_path / f"in{x}").mkdir(); (tmp_path / f"out{x}").mkdir()
        for i in range(N):
            (tmp_path / f"in{x}" / f"{x}{i}.bin").write_bytes(os.urandom(1024 * 1024))
    mgr = TransferManager(max_parallel=WORKERS)
    done = []
    try:
        for i in range(N):
            for k in range(3):
                src, dst = sess[k], sess[(k + 1) % 3]
                x, y = names[k], names[(k + 1) % 3]
                mgr.transfer_files_in_background(
                    src, dst, [str(tmp_path / f"in{x}" / f"{x}{i}.bin")], str(tmp_path / f"out{y}"),
                    TransferDirection.RELAY, on_done=done.extend)
        end = real() + 150
        while real() < end:
            APP.processEvents()
            if len(done) == 3 * N and mgr.unfinished() == 0:
                break
            time.sleep(0.02)
        states = sorted((Path(j.source_path).name, j.status.name, (j.error_message or "")[:70])
                        for j in done)
        assert mgr.unfinished() == 0, f"{mgr.unfinished()} unfinished after 150 s real: {states}"
        bad = [s for s in states if s[1] != TransferStatus.DONE.name]
        assert not bad, bad
    finally:
        mgr.cancel_all(); mgr.shutdown()


# -- L4: the watchdog with 100 or more threads ------------------------------------------------------

@pytest.mark.parametrize("others", [50, 100, 300])
def test_l4_the_watchdog_counts_its_stall_with_many_threads(tmp_path, others):
    """faulthandler lists 100 threads at most, the newest first: the GUI
    (main) thread was cut from its own timer's dump, and a real stall was
    taken for the machine sleeping. In a process of its own (a known set of
    threads - the suite's worker may hold others)."""
    code = f"""
import sys, threading, time
sys.path.insert(0, {str(Path(__file__).resolve().parents[1])!r})
from pathlib import Path
from core.crash_log import open_crash_log
from core.gui_watchdog import GuiStallWatchdog
stop = threading.Event()
for _ in range({others}):
    threading.Thread(target=stop.wait, daemon=True).start()
_p, h = open_crash_log(Path({str(tmp_path)!r}) / "logs", "axross", "0.15.189")
dog = GuiStallWatchdog(h, 1.0)
dog._gui_ident = threading.get_ident()
dog._timer = None
dog._last = (time.monotonic(), time.time())
dog._arm()
time.sleep(1.6)
dog._timer = object()
dog.beat()
stop.set()
print(dog.dumps, dog.stalls[0][1] if dog.stalls else None)
"""
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                         timeout=120)
    assert out.stdout.split() == ["1", "False"], (out.stdout, out.stderr[-2000:])
