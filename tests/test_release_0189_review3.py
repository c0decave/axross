"""Review 3 of the 0.15.189 release candidate: the findings fixed before the
release, each the reviewer's repro.

* M1: ssh (telnet, sudo -i, a REPL) in front of a LOCAL shell: hostile output
  at the remote prompt no longer turns the wheel into keys - a program in
  front counts only with modes switched on after the last prompt mark;
* L3: remote vim with the mouse keeps the wheel on a line holding "# ", "$ "
  or "> " (the prompt-sign check is for streams without prompt marks only);
* M2/L2: Telnet - after the password the login sent itself, keys go out only
  once the server's output has stood still ANSWER_QUIET_S with a line asking
  for input: a dot spinner, a split TCP segment and a message of the day never
  count; a 2FA code typed at its prompt goes out, also after a stray key;
* M3: an SFTP worker that goes on to another server's job lets go of its
  channel on the capped one; the lowered limit rises again;
* L1: Cancel ends the wait for a refused channel at once;
* L4: a session closed during that wait fails the job with a clear message.
"""
from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import paramiko  # noqa: E402
import pytest  # noqa: E402

from tests.test_release_0189_review1 import term  # noqa: E402,F401 - the fixture
from tests.test_remote_terminals import until  # noqa: E402
from tests.test_sftp_channel_limit import APP, _open_channels, capped  # noqa: E402,F401


# -- M1: a program in front of a local shell, another shell's prompt behind it -----------------------


@pytest.mark.parametrize("modes", [b"\x1b[?1000h", b"\x1b[?1000h\x1b[?1006h", b"\x1b[?1049h",
                                   b"\x1b[?1049h\x1b[?1007h"])
def test_m1_ssh_in_a_local_terminal_hostile_modes_at_the_remote_prompt(term, modes):  # noqa: F811
    from tests.test_shell_scroll import feed, wheel

    term.program_in_front = lambda: True  # ssh is the pty's foreground group
    feed(term, b"\x1b[?2004hme@remote:~$ cat evil.txt\r\n" + modes + b"\x1b[?2004hme@remote:~$ ")
    wheel(term, +1)
    assert term.sent == [], term.sent


def test_m1_a_program_started_after_the_prompt_still_gets_the_wheel(term):  # noqa: F811
    """vim over ssh in a local terminal (or locally): its modes come after
    the prompt mark - the wheel is its."""
    from tests.test_shell_scroll import feed, wheel

    term.program_in_front = lambda: True
    feed(term, b"\x1b[?2004hme@remote:~$ \x1b[?2004l\r\n\x1b[?1049h"
               b"\x1b[1;1Hx = 1  # a comment")
    feed(term, b"\x1b[?1000h\x1b[?1006h")  # (vim asks for the mouse in a later write)
    wheel(term, +1)
    assert term.sent and term.sent[0].startswith(b"\x1b[<64;")


def test_m1_a_local_program_without_prompt_marks_keeps_the_wheel(term):  # noqa: F811
    """(a shell without bracketed paste - dash: a program on the alternate
    screen that asks for ?1007 - review 5: plain less asks for nothing and
    the wheel scrolls axross's view)"""
    from tests.test_shell_scroll import APP as SA, feed, wheel

    term.program_in_front = lambda: True
    feed(term, b"$ less x\r\n\x1b[?1049h\x1b[1;1Hpage")
    wheel(term, +1)
    assert term.sent == []
    feed(term, b"\x1b[?1007h")
    wheel(term, +1)
    assert term.sent == []  # (no Up / Down for ?1007: the confirmation review)
    assert SA is not None


# -- L3: remote vim with a prompt sign on its line ------------------------------------------------------


@pytest.mark.parametrize("line", [b"x = 1  # note", b"echo $ HOME", b"> quoted text", b"plain code"])
def test_l3_remote_vim_keeps_the_wheel(term, line):  # noqa: F811
    from tests.test_shell_scroll import feed, wheel

    feed(term, b"\x1b[?2004huser@box:~$ \x1b[?2004l\r\n\x1b[?1049h\x1b[?2004h")
    feed(term, b"\x1b[?1000h\x1b[?1006h\x1b[1;1H" + line)  # (vim 9.0: the mouse later)
    wheel(term, +1)
    assert term.sent, "vim got no wheel"


# -- M2 / L2: the Telnet key gate after the password ---------------------------------------------------


def _telnet(script):
    from tests.test_release_0189_review2 import _telnet as open_telnet

    return open_telnet(script)


def _after_login(conn, line, body):
    conn.sendall(b"login: "); line()
    conn.sendall(b"Password: "); line()
    body()


def _password_gets_no_further(script_body, wait_for: str, settle: float = 1.5):
    from tests.test_remote_terminals_review1 import PASSWORD
    from tests.test_remote_terminals_review5 import _rec

    log = []

    def script(conn, line, got):
        _after_login(conn, line, lambda: script_body(conn))
        _rec(conn, log, 8)

    s, screen, _ = _telnet(script)
    try:
        assert screen.wait("Password: ", 10)
        time.sleep(0.6)
        s.write(PASSWORD.encode() + b"\r")  # (typed again while the server checks)
        assert screen.wait(wait_for, 15), screen.text
        time.sleep(settle)
        sent = b"".join(c for _, c in log)
        assert PASSWORD.encode() not in sent, sent
        return s, screen, log
    except BaseException:
        screen.stop(); s.close()
        raise


def test_m2_a_dot_spinner_is_no_question():
    def body(conn):
        conn.sendall(b"\r\nChecking credentials")
        for _ in range(4):
            time.sleep(0.3)
            conn.sendall(b".")
        conn.sendall(b"\r\n")
        time.sleep(2.0)
        conn.sendall(b"\r\nalice@box:~$ ")

    s, screen, _log = _password_gets_no_further(body, "alice@box:~$")
    screen.stop(); s.close()


def test_m2_a_notice_split_over_two_segments_is_no_question():
    def body(conn):
        conn.sendall(b"\r\nChecking cred")  # (one TCP segment, then a pause)
        time.sleep(0.8)
        conn.sendall(b"entials, please wait\r\n")
        time.sleep(1.5)
        conn.sendall(b"\r\nalice@box:~$ ")

    s, screen, _log = _password_gets_no_further(body, "alice@box:~$")
    screen.stop(); s.close()


def test_m2_a_message_of_the_day_is_no_question_then_the_prompt_takes_keys():
    def body(conn):
        conn.sendall(b"\r\nWelcome to Ubuntu\r\n")
        time.sleep(0.8)
        conn.sendall(b" * Documentation:  https://help.example\r\n")
        time.sleep(0.8)
        conn.sendall(b"Last login: today\r\nalice@box:~$ ")

    s, screen, log = _password_gets_no_further(body, "alice@box:~$", settle=0.8)
    try:
        s.write(b"ls\r")
        assert until(lambda: any(b"ls" in c for _, c in log), 5), screen.text
    finally:
        screen.stop(); s.close()


@pytest.mark.parametrize("question", [b"\r\nVerification code: ", b"\r\nContinue? [y/n] ",
                                      b"\r\nPasscode or option (1-1): "])
def test_m2_a_second_prompt_takes_its_answer(question):
    from tests.test_remote_terminals_review5 import _rec

    log = []

    def script(conn, line, got):
        _after_login(conn, line, lambda: (time.sleep(1.0), conn.sendall(question)))
        _rec(conn, log, 8)

    s, screen, _ = _telnet(script)
    try:
        assert screen.wait(question.decode().strip(), 10), screen.text
        time.sleep(0.8)
        s.write(b"123456\r")
        assert until(lambda: any(b"123456" in c for _, c in log), 6), screen.text
    finally:
        screen.stop(); s.close()


@pytest.mark.parametrize("early", [b"1", b" "])
def test_l2_a_stray_key_before_the_prompt_does_not_swallow_the_otp(early):
    from tests.test_remote_terminals_review5 import _rec

    log = []

    def script(conn, line, got):
        def body():
            conn.sendall(b"\r\n")
            time.sleep(2.0)
            conn.sendall(b"Verification code: ")
        _after_login(conn, line, body)
        _rec(conn, log, 8)

    s, screen, _ = _telnet(script)
    try:
        time.sleep(1.0)
        s.write(early)  # (while the server checks: dropped)
        assert screen.wait("Verification code:", 10), screen.text
        time.sleep(0.8)
        s.write(b"123456\r")
        assert until(lambda: any(b"123456" in c for _, c in log), 6), screen.text
        sent = b"".join(c for _, c in log)
        assert sent.replace(b"\x00", b"") == b"123456\r", sent  # (the stray key not with it)
    finally:
        screen.stop(); s.close()


# -- M3: a worker on another server's job lets go of its channel; the limit recovers ---------------------


class _SlowStats(dict):
    def get(self, key, default=None):
        if key == "fail_reads_at":
            time.sleep(0.3)
        return super().get(key, default)


def _session(port, home):
    from core.profiles import ConnectionProfile
    from core.ssh_client import SSHSession

    with mock.patch("pathlib.Path.home", return_value=home):
        s = SSHSession(ConnectionProfile(name="t%d" % port, protocol="sftp", host="127.0.0.1",
                                         port=port, username="u"))
        s.connect(password="x", on_unknown_host=lambda _e: True)
    return s


@pytest.fixture
def two(tmp_path, monkeypatch):
    from tests import sftp_testkit as K
    from tests.test_sftp_channel_limit import CAP

    class Capped(K._Auth):
        t = None

        def check_channel_request(self, kind, chanid):
            if self.t is not None and _open_channels(self.t) >= CAP:
                return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
            return super().check_channel_request(kind, chanid)

    class CappedServer(K.SftpServer):
        def _serve(self):
            while True:
                try:
                    conn, _ = self._sock.accept()
                except OSError:
                    return
                t = paramiko.Transport(conn)
                t.add_server_key(K._host_key())
                t.set_subsystem_handler("sftp", K._BytesPathSftpServer, K._Sftp, root=self.root,
                                        stats=self.stats, resolve_links=False)
                auth = Capped(self)
                auth.t = t
                t.start_server(server=auth)
                self._transports.append(t)

    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("AXROSS_OPERATION_JOURNAL", str(tmp_path / "ops.jsonl"))
    capped_server = CappedServer("/")
    slow = K.SftpServer("/")
    slow.stats = _SlowStats()
    s1 = _session(capped_server.port, home)
    s2 = _session(slow.port, home)
    yield s1, s2, capped_server
    s1.disconnect(); s2.disconnect(); capped_server.close(); slow.close()


def test_m3_a_mixed_queue_at_the_real_wait_loses_no_job_and_the_limit_recovers(two, tmp_path,
                                                                               monkeypatch):
    import core.ssh_client as SC
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection, TransferStatus

    assert SC.CHANNEL_WAIT_S == 120.0  # (the real default path)
    monkeypatch.setattr(SC, "CHANNEL_RECOVER_S", 1.0)  # (time compressed: a probe a second)
    s1, s2, capped_server = two
    s1.list_dir(str(tmp_path))
    s2.list_dir(str(tmp_path))
    xs = tmp_path / "xs"; xs.mkdir()
    for i in range(3):
        (xs / f"x{i}.bin").write_bytes(os.urandom(4 * 1024 * 1024))
    ss = tmp_path / "ss"; ss.mkdir()
    for i in range(6):
        (ss / f"s{i}.bin").write_bytes(os.urandom(8 * 1024 * 1024))
    dst = tmp_path / "dst"; dst.mkdir()
    lowest = []
    real_open = SC.SSHSession._open_channel_waiting

    def spy(self, thread_id):
        try:
            return real_open(self, thread_id)
        finally:
            if self is s1 and self._channel_cap is not None:
                lowest.append(self._channel_cap)

    monkeypatch.setattr(SC.SSHSession, "_open_channel_waiting", spy)
    mgr = TransferManager(max_parallel=4)
    done = {}
    try:
        mgr.transfer_files_in_background(s1, LocalFS(), [str(ss)], str(dst),
                                         TransferDirection.DOWNLOAD,
                                         on_done=lambda jobs: done.setdefault("s", jobs))
        assert until(lambda: (APP.processEvents(), "s" in done)[1], 10)
        mgr.transfer_files_in_background(s2, LocalFS(), [str(xs)], str(dst),
                                         TransferDirection.DOWNLOAD,
                                         on_done=lambda jobs: done.setdefault("x", jobs))
        started = time.monotonic()
        end = started + 100
        while time.monotonic() < end:
            APP.processEvents()
            if "x" in done and mgr.unfinished() == 0:
                break
            time.sleep(0.01)
        took = time.monotonic() - started
        jobs = done["s"] + done["x"]
        bad = [(Path(j.source_path).name, (j.error_message or "")[:90]) for j in jobs
               if j.status is not TransferStatus.DONE]
        assert not bad, bad
        assert took < 60, took
        # The limit is the server's real room again (browsing + 2 of 3), not 1.
        assert s1.transfer_concurrency >= 2
        assert s1._channel_cap in (None, 2), s1._channel_cap
    finally:
        mgr.shutdown()


def test_m3_a_lowered_limit_is_tried_one_higher_after_a_while(monkeypatch):
    import core.ssh_client as SC

    session = SC.SSHSession.__new__(SC.SSHSession)
    session._channel_cap = 1
    session._refused_at = time.monotonic()
    assert session.transfer_concurrency == 1
    monkeypatch.setattr(SC, "CHANNEL_RECOVER_S", 0.0)
    assert session.transfer_concurrency == 2


# -- L1: Cancel ends the wait; L4: a session closed during it ----------------------------------------------


@pytest.mark.parametrize("move", [False, True])
def test_l1_cancel_ends_the_wait_for_a_channel_at_once(capped, tmp_path, move):  # noqa: F811
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection, TransferStatus

    session, server = capped
    session.list_dir(str(tmp_path))  # (1 of 3)
    extra = [session.open_sftp_channel() for _ in range(2)]  # (3 of 3: shells, panes)
    src = tmp_path / "src"; src.mkdir()
    (src / "a.bin").write_bytes(os.urandom(256 * 1024))
    dst = tmp_path / "dst"; dst.mkdir()
    mgr = TransferManager(max_parallel=4)
    done = {}
    try:
        mgr.transfer_files_in_background(session, LocalFS(), [str(src / "a.bin")], str(dst),
                                         TransferDirection.DOWNLOAD, move=move,
                                         on_done=lambda jobs: done.setdefault("jobs", jobs))
        end = time.monotonic() + 3
        while time.monotonic() < end:
            APP.processEvents(); time.sleep(0.01)
        assert mgr.unfinished()  # (waiting for a channel)
        started = time.monotonic()
        mgr.cancel_all()
        assert until(lambda: (APP.processEvents(), not mgr.unfinished())[1], 10)
        assert time.monotonic() - started < 1.0
        # (the copy's walk itself waits for a channel to ask what the source
        # is - confirmation 2, F3: Cancel All ends that wait, and no job is
        # left; a job already queued ends cancelled)
        jobs = done.get("jobs") or []
        assert all(j.status is TransferStatus.CANCELLED for j in jobs), jobs
    finally:
        for client in extra:
            client.close()
        mgr.shutdown()


def test_l4_a_session_closed_during_the_wait_says_so(capped, tmp_path):  # noqa: F811
    from core import transfer_hooks

    session, server = capped
    session.list_dir(str(tmp_path))
    extra = [session.open_sftp_channel() for _ in range(2)]
    got = {}

    def worker():
        transfer_hooks.mark_worker_thread()
        try:
            session.list_dir(str(tmp_path))
        except Exception as exc:  # noqa: BLE001 - what the job would say
            got["error"] = exc

    thread = threading.Thread(target=worker)
    thread.start()
    time.sleep(1.0)
    session.disconnect()  # (the server still full: the wait ends by the disconnect)
    thread.join(10)
    del extra
    assert not thread.is_alive()
    assert isinstance(got.get("error"), OSError), got
    assert "closed while this transfer waited" in str(got["error"]), got
