"""axross 0.15.189, the second confirmation review: its repros.

F1  a small copy's source is never read ahead past an earlier job that
    writes it (JobScheduler.upcoming);
F2  a bracketed paste with line breaks: each line is checked by the belt;
F3  a folder copied from a server at its channel limit is walked once a
    channel comes free (the walk waits as a worker does); still refused,
    its job says so instead of failing as a file;
F6  the belt runs at other programs' secret prompts too (documented);
F7  a code typed right at its prompt is held until the prompt stood still,
    then sent whole.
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
import pytest  # noqa: E402


# -- F1 / F3: SFTP -----------------------------------------------------------------------------------

def _wait(APP, cond, secs):
    end = time.monotonic() + secs
    while time.monotonic() < end and not cond():
        APP.processEvents()
        time.sleep(0.02)


def _session(tmp_path, monkeypatch, cap):
    from core.profiles import ConnectionProfile
    from core.ssh_client import SSHSession
    from tests.test_release_0189_review5 import _capped_server

    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AXROSS_OPERATION_JOURNAL", str(tmp_path / "ops.jsonl"))
    server = _capped_server(cap)
    with mock.patch("pathlib.Path.home", return_value=home):
        s = SSHSession(ConnectionProfile(name="a", protocol="sftp", host="127.0.0.1",
                                         port=server.port, username="a"))
        s.connect(password="x", on_unknown_host=lambda _e: True)
        s.list_dir(str(tmp_path))  # (the browsing channel)
    return s, server


@pytest.mark.parametrize("parallel", [1, 2, 4])
def test_f1_no_read_ahead_before_an_earlier_write_of_the_same_file(tmp_path, monkeypatch, parallel):
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection, TransferStatus
    from tests.test_sftp_channel_limit import APP

    a, server = _session(tmp_path, monkeypatch, 10)
    srv, new, out0, backup, slow = (tmp_path / d for d in ("srv", "new", "out0", "backup", "slow"))
    for d in (srv, new, out0, backup, slow, srv / "data", srv / "xdir"):
        d.mkdir()
    bigs = min(parallel, 3)  # (SFTP carries 3 jobs at once: A is full)
    for i in range(bigs):
        (slow / f"big{i}.bin").write_bytes(b"b" * 200_000)  # (no small file: _process_job)
    # (timing aid only: the big uploads run until everything below is queued -
    # a long upload in real use)
    import core.transfer_worker as TW
    queued = threading.Event()
    real_process = TW.TransferWorker._process_job

    def busy(self, job):
        if job.filename.startswith("big"):
            queued.wait(30)
        return real_process(self, job)
    monkeypatch.setattr(TW.TransferWorker, "_process_job", busy)
    (srv / "xdir" / "x.txt").write_bytes(b"x\n")
    (srv / "data" / "f.txt").write_bytes(b"OLD content\n")
    (new / "f.txt").write_bytes(b"NEW content\n")

    mgr = TransferManager(max_parallel=parallel)
    done = []
    local = LocalFS()
    try:
        # 0. busy: big upload(s) to A
        mgr.transfer_files_in_background(local, a, [str(slow / f"big{i}.bin") for i in range(bigs)],
                                         str(srv), TransferDirection.UPLOAD, on_done=done.extend)
        _wait(APP, lambda: len(done) >= bigs, 10)
        # 1. a small folder download from A (its worker reads ahead A's small sources)
        mgr.transfer_files_in_background(a, local, [str(srv / "xdir")], str(out0),
                                         TransferDirection.DOWNLOAD, on_done=done.extend)
        _wait(APP, lambda: len(done) >= bigs + 1, 10)
        # 2. upload the NEW f.txt to A:/srv/data (replaces OLD; no plan: overwrite)
        mgr.transfer_files_in_background(local, a, [str(new / "f.txt")], str(srv / "data"),
                                         TransferDirection.UPLOAD, on_done=done.extend)
        _wait(APP, lambda: len(done) >= bigs + 2, 10)
        # 3. then download the folder A:/srv/data (f.txt) to backup/ - queued after 2.
        mgr.transfer_files_in_background(a, local, [str(srv / "data")], str(backup),
                                         TransferDirection.DOWNLOAD, on_done=done.extend)
        _wait(APP, lambda: len(done) >= bigs + 3, 10)
        assert all(j.status is not TransferStatus.DONE for j in done[:bigs])
        queued.set()
        _wait(APP, lambda: not mgr.unfinished(), 120)
        states = [(j.filename, j.status.name, j.error_message) for j in done]
        assert all(j.status is TransferStatus.DONE for j in done), states
        assert (srv / "data" / "f.txt").read_bytes() == b"NEW content\n", states
        got = (backup / "data" / "f.txt").read_bytes()
        assert got == b"NEW content\n", \
            f"queued AFTER the upload of NEW, the download landed {got!r} (read ahead before it)"
    finally:
        mgr.cancel_all()
        mgr.shutdown()
        a.disconnect()
        server.close()


def test_f3_a_folder_from_a_full_server_is_walked_once_a_channel_frees(tmp_path, monkeypatch):
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection, TransferStatus
    from tests.test_sftp_channel_limit import APP

    a, server = _session(tmp_path, monkeypatch, 2)  # browsing channel + one more
    src, out = tmp_path / "src", tmp_path / "out"
    (src / "folder").mkdir(parents=True)
    out.mkdir()
    for i in range(3):
        (src / "folder" / f"f{i}.txt").write_bytes(b"data %d\n" % i)
    blocker = a._transport.open_session()  # (a terminal on that server: it is full)
    mgr = TransferManager(max_parallel=2)
    done = []
    try:
        mgr.transfer_files_in_background(a, LocalFS(), [str(src / "folder")], str(out),
                                         TransferDirection.DOWNLOAD, on_done=done.extend)
        _wait(APP, lambda: bool(done), 10)
        time.sleep(1.0)
        blocker.close()  # (the terminal ends: a channel is free again)
        _wait(APP, lambda: not mgr.unfinished(), 60)
        states = [(j.filename, j.status.name, j.error_message) for j in done]
        assert sorted(j.filename for j in done) == ["f0.txt", "f1.txt", "f2.txt"] \
            and all(j.status is TransferStatus.DONE for j in done), \
            f"the folder was queued as one file job: {states}"
    finally:
        mgr.cancel_all()
        mgr.shutdown()
        a.disconnect()
        server.close()


def test_f3_a_folder_from_a_server_that_stays_full_says_so(tmp_path, monkeypatch):
    """No channel comes free within the wait (the channel clock runs 40x):
    the folder is queued as a file - the single-file fallback stays, it
    lets a selected file be copied from a full server - and its job fails
    saying why, not with a bare "Failure"."""
    import core.ssh_client as SC
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection, TransferStatus
    from tests.test_sftp_channel_limit import APP

    real = time.monotonic
    t0 = real()
    monkeypatch.setattr(SC, "_clock", lambda: t0 + (real() - t0) * 40.0)
    a, server = _session(tmp_path, monkeypatch, 2)
    src, out = tmp_path / "src", tmp_path / "out"
    (src / "folder").mkdir(parents=True)
    out.mkdir()
    (src / "folder" / "f0.txt").write_bytes(b"data\n")
    blocker = a._transport.open_session()  # (a terminal that stays open)
    mgr = TransferManager(max_parallel=2)
    done = []
    try:
        mgr.transfer_files_in_background(a, LocalFS(), [str(src / "folder")], str(out),
                                         TransferDirection.DOWNLOAD, on_done=done.extend)
        _wait(APP, lambda: bool(done), 30)
        blocker.close()  # (now a channel comes free: the job runs and finds a folder)
        _wait(APP, lambda: not mgr.unfinished(), 60)
        assert len(done) == 1 and done[0].status is TransferStatus.ERROR, \
            [(j.filename, j.status, j.error_message) for j in done]
        assert "this is a folder" in done[0].error_message
        assert "no more channels" in done[0].error_message
    finally:
        mgr.cancel_all()
        mgr.shutdown()
        a.disconnect()
        server.close()


# -- F2 / F6 / F7: Telnet ---------------------------------------------------------------------------

def _leak4(pw, sent):
    return [pw[i:i + 4] for i in range(len(pw) - 3) if pw[i:i + 4] in sent]


def _type(s, data, pace):
    for ch in data:
        s.write(bytes([ch]))
        time.sleep(pace)


# A: a bracketed paste of the password WITH its line end (a line copied with
# triple-click / from a file), or a paste of several lines with the password on
# one. bash 5.1+ asks for bracketed paste at every prompt (ESC[?2004h).
# _belt_filter strips the marks only when the paste has no CR/LF; otherwise ESC
# is a control byte and the line is no longer tracked. Real bash 5.2 then runs
# the line at the user's Enter and keeps it in ~/.bash_history
# (c2_bash_paste.py).
@pytest.mark.parametrize("paste", [
    b"\x1b[200~PW\n\x1b[201~",          # one line + its line end
    b"\x1b[200~PW\r\n\x1b[201~",        # the same from a CRLF file
    b"\x1b[200~PW\nexit\x1b[201~",      # two lines, the password first
])
def test_f2_a_bracketed_paste_with_a_line_end_at_the_shell(paste):
    from tests.test_release_0189_review4 import _run

    def body(conn):
        conn.sendall(b"\r\nLast login: today\r\n\x1b[?2004halice@box:~$ ")

    def typing(s, pw):
        time.sleep(2.0)  # (the login is over: the gate is open, the belt on)
        s.write(paste.replace(b"PW", pw))
        time.sleep(0.3)
        s.write(b"\r")

    pw, sent, _s, _log = _run(body, typing, settle=1.5)
    assert pw not in sent, f"pasted password reached the shell: {sent!r}"


# D: a verification code typed as soon as its prompt shows. The keys of the
# prompt's first half second are dropped (it has not stood still yet); then the
# gate opens at the question and clears the line-drop - the REST of the code
# goes out with Enter: a wrong code is submitted (an OTP lock-out counts it).
@pytest.mark.parametrize("start", [0.0, 0.1, 0.4])
@pytest.mark.parametrize("pace", [0.03, 0.1, 0.2])
def test_f7_a_code_typed_at_once_at_its_prompt_goes_out_whole(start, pace):
    from tests.test_release_0189_review2 import _telnet
    from tests.test_remote_terminals_review5 import _rec

    log = []

    def script(conn, line, got):
        conn.sendall(b"login: "); line()
        conn.sendall(b"Password: "); line()
        conn.sendall(b"\r\nVerification code: ")
        _rec(conn, log, 6)

    s, screen, _ = _telnet(script)
    try:
        assert screen.wait("Verification code:", 10), screen.text
        time.sleep(start)
        _type(s, b"123456\r", pace)
        time.sleep(1.5)
        sent = b"".join(c for _, c in log).replace(b"\x00", b"")
        assert sent == b"123456\r", f"the server got {sent!r} for the code 123456"
    finally:
        screen.stop(); s.close()


# E: within the minute, a secret equal to the login password typed at a prompt
# that is not a "password:" prompt (ssh's key passphrase, git's https prompt):
# dropped, said as "that line was the password".
@pytest.mark.parametrize("prompt", [
    b"Enter passphrase for key '~/.ssh/id_ed25519': ",
    b"Password for 'https://alice@git.example.org': ",
])
def test_f6_documented_a_secret_equal_to_the_password_at_another_prompt_is_dropped(prompt):
    """Documented (CHANGELOG, USAGE): within the minute the belt drops a
    secret equal to the login password at a prompt that is no "password:"
    one - the terminal says so; typed again after the minute it goes."""
    from tests.test_release_0189_review4 import _run

    def body(conn):
        conn.sendall(b"\r\nalice@box:~$ ")
        time.sleep(1.5)
        conn.sendall(b"git pull\r\n" + prompt)

    def typing(s, pw):
        time.sleep(3.0)  # (after the second prompt)
        _type(s, pw + b"\r", 0.03)

    pw, sent, _s, _log = _run(body, typing, settle=1.5)
    assert pw not in sent, sent


def test_f7_keys_held_at_a_line_that_turns_out_a_notice_are_dropped(monkeypatch):
    """Held at a question-shaped line; the server writes on and the line
    asks nothing any more: the held keys are dropped (and said), as keys
    before an answer are - never sent."""
    from tests.test_release_0189_review5 import _gate

    channel, clock = _gate(monkeypatch)
    dropped = []
    channel.on_dropped = dropped.append
    channel.on_keys = lambda keys: pytest.fail(f"sent {keys!r}")
    channel._gate_saw(b"\r\nVerifying password with directory server:")
    clock[0] += 0.1
    assert channel.gate_filter(b"hunter") == (b"", 0, False)  # (held)
    channel._gate_saw(b" ok\r\nStill checking")
    clock[0] += 1.0
    channel.gate_tick()
    assert dropped == [6]
    assert channel.gate_filter(b"2\r") == (b"", 2, False)


def test_f7_a_code_held_goes_out_by_the_tick_alone(monkeypatch):
    """Typed at once and then nothing more: the reader's tick sends it once
    the question stood still."""
    from tests.test_release_0189_review5 import _gate

    channel, clock = _gate(monkeypatch)
    sent = []
    channel.on_keys = sent.append
    channel._gate_saw(b"\r\nVerification code: ")
    assert channel.gate_filter(b"123456\r") == (b"", 0, False)
    channel.gate_tick()
    assert sent == []  # (not settled yet)
    clock[0] += 0.6
    channel.gate_tick()
    assert sent == [b"123456\r"]


@pytest.mark.parametrize("n", [1, 4])
def test_n1_a_selection_on_a_full_server_waits_once_at_most(tmp_path, monkeypatch, n):
    """(the final check, N1) Selected files on a server that stays full:
    the walk waits for a channel once for the whole selection, not
    CHANNEL_WAIT_S per path - then every job is queued (the workers'
    10-minute stall rule applies to them)."""
    import core.ssh_client as SC
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection
    from tests.test_sftp_channel_limit import APP

    real = time.monotonic
    t0 = real()
    monkeypatch.setattr(SC, "_clock", lambda: t0 + (real() - t0) * 40.0)
    a, server = _session(tmp_path, monkeypatch, 2)
    src, out = tmp_path / "src", tmp_path / "out"
    src.mkdir()
    out.mkdir()
    paths = []
    for i in range(n):
        p = src / f"f{i}.txt"
        p.write_bytes(b"x")
        paths.append(str(p))
    blocker = a._transport.open_session()  # (a terminal that stays open)
    mgr = TransferManager(max_parallel=2)
    done = []
    try:
        started = real()
        mgr.transfer_files_in_background(a, LocalFS(), paths, str(out),
                                         TransferDirection.DOWNLOAD, on_done=done.extend)
        _wait(APP, lambda: bool(done), 120)
        took = (real() - started) * 40.0  # (on the channel clock)
        assert len(done) == n
        assert took < SC.CHANNEL_WAIT_S + 10, f"{n} selected files: {took:.0f} s before queued"
    finally:
        blocker.close()
        mgr.cancel_all()
        mgr.shutdown()
        a.disconnect()
        server.close()
