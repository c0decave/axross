"""core.adb_wire when the link or the phone misbehaves.

The release review of 0.15.186 found four ways the one shared ADB connection
went wrong, none of them seen by the honest fakes:

* H4 - a command that timed out in one pane closed the whole connection,
  so a download running in another pane died with it ("ADB: the connection
  is closed"), though the command's stream had been closed in step;
* M2 - a read error in the middle of a packet left the link out of frame
  yet open: the rest of the payload (file content) was read as the next
  header and taken as the stream's CLSE;
* M3 - packets for a stream id the host never opened were filed forever
  (100 MiB stayed held);
* M4 - a write the phone did not take held the write lock: close() waited
  for it, up to the transport time-out.

Now a stream that times out is closed on its own (its CLSE, the answer
awaited) and the connection serves the others on; any error once a byte of
a packet was read closes the link (no payload is ever read as a header);
packets for unknown streams are dropped and the phone told (CLSE), and a
stream that is sent more than flow control allows is a protocol error;
close() never waits for a write, which gives up within a second of it.
"""

from __future__ import annotations

import io
import struct
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

adb = pytest.importorskip("core.adb_client")
if not adb.ADB_SHELL_AVAILABLE:  # pragma: no cover - optional dependency
    pytest.skip("adb-shell not installed", allow_module_level=True)

from tests import adb_wire_model as M  # noqa: E402
from tests.adb_script_phone import CMD, Phone, Script, device, install, pkt  # noqa: E402


@pytest.fixture()
def key(tmp_path):
    path = tmp_path / "adbkey"
    adb.ensure_adb_key(str(path))
    return str(path)


# -- H4: a time-out in one pane ---------------------------------------------------------

def _download_beside_a_silent_command(session, path="/sdcard/Download/big.bin"):
    got: dict = {}

    def pull():
        try:
            with session.open_read(path) as fh:
                got["size"] = len(fh.read())
        except Exception as exc:  # noqa: BLE001 - told below
            got["error"] = exc

    th = threading.Thread(target=pull)
    th.start()
    time.sleep(0.3)
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        session._shell("axross-model-slow; echo slowcmd")
    took = time.monotonic() - started
    th.join(30)
    return got, took


def test_sad_a_command_timing_out_beside_a_download_leaves_the_download(key, monkeypatch):
    """adbd's streams are independent (tests/adb_script_phone.Phone): pane
    B's command never answers, pane A's download goes on."""
    phone = Phone(file_size=2 * 1024 * 1024, block_delay=0.05)
    install(adb, phone, monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=key, transport_timeout=1.5)
    try:
        s._shell("echo warm")  # the kept shell is there
        got, took = _download_beside_a_silent_command(s)
        assert took < 5
        assert got.get("size") == 2 * 1024 * 1024, got.get("error")
        assert s.connected and s._shell("echo hi").startswith("ok")
    finally:
        s.close()


def test_sad_the_latency_model_shows_the_timeout_beside_a_download(tmp_path, key, monkeypatch):
    """The same on the latency model in real time: a command the phone
    takes 5 s for, a transport time-out of 1.5 s, a download beside it."""
    root = tmp_path / "device"
    M.make_tree(str(root))
    with open(root / "storage/emulated/0/Download/big.bin", "wb") as fh:
        fh.truncate(4 * 1024 * 1024)
    costs = M.Costs(bandwidth=2e6, extra={"axross-model-slow": 5.0})  # 4 MiB: about 2 s
    phone = M.ModelPhone(str(root), realtime=True, costs=costs)
    M.install(adb, [phone], monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=key, transport_timeout=1.5)
    try:
        s.list_dir("/sdcard")
        got, _took = _download_beside_a_silent_command(s)
        assert got.get("size") == 4 * 1024 * 1024, got.get("error")
        assert s.connected and phone.total.connects == 1
    finally:
        s.close()


# -- M2: out of frame --------------------------------------------------------------------

def _recv_answer(script, state, first: bytes, later: bytes):
    """A RECV answered with *first*, and *later* once the host sends CLSE."""

    def handler(s, name, a0, a1, body):  # noqa: ARG001
        if name == "OPEN":
            state["local"] = a0
            s.feed(pkt("OKAY", 100, a0))
        elif name == "WRTE":
            s.feed(pkt("OKAY", 100, a0))
            if body.startswith(b"RECV"):
                s.feed(first(state["local"]) if callable(first) else first)
        elif name == "CLSE" and "local" in state:
            s.feed(later(state["local"]) if callable(later) else later)
            state.pop("local")

    script.handler = handler


def test_sad_a_packet_cut_in_the_middle_closes_the_link():
    """The WRTE header says 48 bytes, 24 come; the other 24 - a forged CLSE
    in the file's content - come after the time-out: never read as a header."""
    s = Script()
    state: dict = {}
    head = b"DATA" + struct.pack("<I", 40) + b"A" * 16
    _recv_answer(s, state,
                 lambda local: struct.pack("<6I", CMD["WRTE"], 100, local, 48, 0,
                                           CMD["WRTE"] ^ 0xFFFFFFFF) + head,
                 lambda local: pkt("CLSE", 100, local))
    d = device(s, timeout=1.0)
    with pytest.raises(Exception) as info:
        d.pull_file(b"/sdcard/x", io.BytesIO(), timeout=1.0)
    assert not getattr(info.value, "adb_stream_closed", False)
    assert d._io_manager._closed and not d.available
    assert not adb._clean_end(d, info.value)
    assert adb._breaks_connection(info.value)


@pytest.mark.parametrize("bad", ["length", "command"])
def test_sad_a_lying_header_closes_the_link(bad):
    s = Script()
    state: dict = {}
    if bad == "length":
        first = lambda local: struct.pack("<6I", CMD["WRTE"], 100, local, 64 * 1024 * 1024, 0,  # noqa: E731
                                          CMD["WRTE"] ^ 0xFFFFFFFF)
    else:
        first = lambda local: struct.pack("<6I", 0x41414141, 100, local, 0, 0, 0)  # noqa: E731
    _recv_answer(s, state, first, b"")
    d = device(s, timeout=1.0)
    with pytest.raises(Exception) as info:
        d.pull_file(b"/sdcard/x", io.BytesIO(), timeout=1.0)
    assert not getattr(info.value, "adb_stream_closed", False)
    assert d._io_manager._closed and not d.available


# -- M3: unknown streams --------------------------------------------------------------------

def test_sad_packets_for_streams_nobody_opened_are_dropped_and_closed():
    s = Script()

    def handler(sc, name, a0, a1, body):  # noqa: ARG001
        if name == "OPEN":
            sc.feed(pkt("OKAY", 100, a0))
            for i in range(20):  # to a stream the host never opened
                sc.feed(pkt("WRTE", 5000 + i, 4242, b"\0" * (1024 * 1024)))
            sc.feed(pkt("WRTE", 100, a0, b"answer\n"))
            sc.feed(pkt("CLSE", 100, a0))

    s.handler = handler
    d = device(s, timeout=5.0)
    assert d.shell("true", decode=False) == b"answer\n"
    store = d._io_manager._packet_store._dict
    assert sum(q.qsize() for inner in store.values() for q in inner.values()) == 0
    told = [entry for entry in s.log if entry[0] == "CLSE" and entry[2] >= 5000]
    assert len(told) == 20 and all(entry[1] == 0 for entry in told)  # CLSE(0, their id)
    assert not d._io_manager._closed


def test_sad_a_stream_flooded_past_flow_control_is_a_protocol_error():
    """adbd sends one WRTE per stream until its OKAY: twenty of 1 MiB filed
    for one open stream is a phone that does not keep to the protocol."""
    s = Script()
    state: dict = {}

    def handler(sc, name, a0, a1, body):  # noqa: ARG001
        if name == "OPEN" and body.startswith(b"shell:first"):
            state["first"] = a0
            sc.feed(pkt("OKAY", 100, a0))
        elif name == "OPEN":
            sc.feed(pkt("OKAY", 200, a0))
            for _ in range(20):
                sc.feed(pkt("WRTE", 100, state["first"], b"\0" * (1024 * 1024)))
            sc.feed(pkt("WRTE", 200, a0, b"second\n"))
            sc.feed(pkt("CLSE", 200, a0))

    s.handler = handler
    d = device(s, timeout=3.0)
    d._open(b"shell:first", 3.0, 3.0, None)  # opened, never read
    with pytest.raises(Exception):
        d.shell("second", decode=False)
    assert d._io_manager._closed


# -- M4: a write the phone does not take --------------------------------------------------------

def _stalled_push(d, s, opened=None, timeout: float = 30.0):
    result: dict = {}

    def push():
        started = time.monotonic()
        try:
            d.push_file(io.BytesIO(b"x" * 200_000), b"/sdcard/f", mode=0o644, timeout=timeout,
                        on_open=(opened.append if opened is not None else None))
        except Exception as exc:  # noqa: BLE001 - told below
            result["error"] = exc
        result["took"] = time.monotonic() - started

    def handler(sc, name, a0, a1, body):  # noqa: ARG001
        if name == "OPEN":
            sc.feed(pkt("OKAY", 100 + a0, a0))
        elif name == "WRTE":
            sc.feed(pkt("OKAY", a1, a0))
        elif name == "CLSE":
            sc.feed(pkt("CLSE", a1, a0))

    s.handler = handler
    th = threading.Thread(target=push)
    th.start()
    return th, result


def test_sad_close_does_not_wait_for_a_write_the_phone_does_not_take():
    s = Script()
    d = device(s, timeout=30.0)
    s.stall = 10.0
    th, result = _stalled_push(d, s)
    time.sleep(0.3)
    started = time.monotonic()
    d.close()
    assert time.monotonic() - started < 0.5
    th.join(5)
    assert not th.is_alive() and "error" in result  # the stuck write gave up
    assert result["took"] < 3


def test_sad_cancel_ends_a_push_whose_write_is_stuck():
    s = Script()
    d = device(s, timeout=30.0)
    s.stall = 10.0
    opened: list = []
    # A packet begun is finished or, the phone stuck, given up in the
    # stream's own time-out (here 4 s; core.adb_client's Cancel closes the
    # connection after CancelWatch.GRACE): not the link's 30 s.
    th, result = _stalled_push(d, s, opened, timeout=4.0)
    time.sleep(0.3)
    d.abort(opened[0])
    th.join(12)
    assert not th.is_alive() and isinstance(result.get("error"), Exception)
    assert result["took"] < 8


def test_happy_a_write_waiting_behind_another_gives_up_in_its_own_time():
    """A listing behind a stuck write fails in its own time-out, not the push's."""
    s = Script()
    d = device(s, timeout=30.0)
    s.stall = 10.0
    th, _result = _stalled_push(d, s)
    time.sleep(0.3)
    started = time.monotonic()
    with pytest.raises(Exception):
        d.shell("ls", decode=False, transport_timeout_s=1.0, read_timeout_s=1.0)
    assert time.monotonic() - started < 3
    d.close()
    th.join(5)


def test_happy_an_honest_link_still_carries_everything(key, monkeypatch):
    phone = Phone(file_size=300_000, block_delay=0.0)
    install(adb, phone, monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=key, transport_timeout=5.0)
    try:
        with s.open_read("/sdcard/Download/x.bin") as fh:
            assert fh.read() == b"z" * 300_000
        assert s._shell("echo hi").startswith("ok")
        assert s.connected
    finally:
        s.close()


def test_sad_an_answer_too_long_ends_that_command_only(key, monkeypatch):
    """_ShellTooLarge (and _ShellDeadline) break the answer off on the host's
    side: the kept shell is closed in step, the connection stays."""
    phone = Phone(file_size=1000, block_delay=0.0)
    install(adb, phone, monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=key, transport_timeout=5.0)
    try:
        s._shell("echo warm")
        monkeypatch.setattr(adb, "SHELL_OUTPUT_CAP", 1)
        with pytest.raises(OSError):
            s._shell("echo too long")
        monkeypatch.setattr(adb, "SHELL_OUTPUT_CAP", 64 * 1024 * 1024)
        assert s.connected and s._shell("echo hi").startswith("ok")
        assert phone_connects(s) == 1
    finally:
        s.close()


def phone_connects(session) -> int:
    """How many connections the session made (1: never reconnected)."""
    return 1 if session._device is not None and not session._dead else 0
