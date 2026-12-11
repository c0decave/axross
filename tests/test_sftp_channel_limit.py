"""Parallel SFTP transfers on a server that caps the channels per
connection (OpenSSH MaxSessions) - release review 2 of 0.15.189, M2.

Before: with 4 workers and room for 3 channels (the browsing one and 2),
4 of 6 downloads failed with "the server refused to open another channel",
and every worker kept its channel for good (new shells and panes on the host
then failed). Now a refused channel lowers the session's concurrency to the
channels the workers hold, the refused worker waits for one to be let go and
goes on, and an idle worker lets go of its channel.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from unittest import mock

import paramiko
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PyQt6.QtWidgets import QApplication  # noqa: E402

APP = QApplication.instance() or QApplication([])
CAP = 3  # (the browsing channel and 2 more)


def _open_channels(t):
    return sum(1 for c in list(t._channels.values()) if not c.closed)


@pytest.fixture
def capped(tmp_path, monkeypatch):
    from tests import sftp_testkit as K

    class Capped(K._Auth):
        t = None

        def check_channel_request(self, kind, chanid):
            if self.t is not None and _open_channels(self.t) >= CAP:
                return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
            return super().check_channel_request(kind, chanid)

    class Server(K.SftpServer):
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
    from core.profiles import ConnectionProfile
    from core.ssh_client import SSHSession

    with mock.patch("pathlib.Path.home", return_value=home):
        server = Server("/")
        session = SSHSession(ConnectionProfile(
            name="t", protocol="sftp", host="127.0.0.1", port=server.port, username="u"))
        session.connect(password="x", on_unknown_host=lambda _e: True)
    yield session, server
    session.disconnect()
    server.close()


@pytest.mark.parametrize("parallel", [1, 4])
def test_six_downloads_all_arrive_under_a_three_channel_cap(capped, tmp_path, parallel):
    from core.local_fs import LocalFS
    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferDirection, TransferStatus

    session, server = capped
    session.list_dir(str(tmp_path))  # the browsing channel (GUI thread)
    src = tmp_path / "src"
    src.mkdir()
    for i in range(6):
        (src / f"big{i}.bin").write_bytes(os.urandom(3 * 1024 * 1024))
    dst = tmp_path / "dst"
    dst.mkdir()
    mgr = TransferManager(max_parallel=parallel)
    done = {}
    mgr.transfer_files_in_background(session, LocalFS(), [str(src)], str(dst),
                                     TransferDirection.DOWNLOAD,
                                     on_done=lambda jobs: done.setdefault("jobs", jobs))
    end = time.monotonic() + 120
    while time.monotonic() < end:
        APP.processEvents()
        if done.get("jobs") is not None and mgr.unfinished() == 0:
            break
        time.sleep(0.01)
    jobs = done["jobs"]
    bad = [(Path(j.source_path).name, j.error_message[:90]) for j in jobs
           if j.status is not TransferStatus.DONE]
    t = server._transports[0]
    assert not bad, bad
    assert all((dst / "src" / f"big{i}.bin").read_bytes() == (src / f"big{i}.bin").read_bytes()
               for i in range(6))
    # Idle workers hold no channel: only the browsing one stays open.
    end = time.monotonic() + 10
    while time.monotonic() < end and _open_channels(t) > 1:
        APP.processEvents()
        time.sleep(0.05)
    assert _open_channels(t) == 1
    if parallel > 1:
        assert session.transfer_concurrency == CAP - 1  # (lowered to what the workers held)
    mgr.shutdown()


def test_a_refused_channel_off_a_transfer_worker_is_said_at_once(capped):
    """A thread that is no transfer worker (the GUI thread browsing, an MCP
    call) never waits for a channel: the refusal comes at once, as before."""
    import threading

    from core.ssh_client import ChannelRefused

    session, server = capped
    session.list_dir("/")  # (1 of 3)
    extra = [session.open_sftp_channel() for _ in range(2)]  # (3 of 3)
    got = {}

    def browse():
        started = time.monotonic()
        try:
            session.list_dir("/")
        except ChannelRefused as exc:
            got["error"] = exc
        got["took"] = time.monotonic() - started

    thread = threading.Thread(target=browse)
    thread.start()
    thread.join(30)
    assert "refused to open another channel" in str(got.get("error")), got
    assert got["took"] < 5
    for client in extra:
        client.close()
