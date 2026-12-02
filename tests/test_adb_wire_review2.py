"""core.adb_wire and the ADB session after the second release review of
0.15.186 (each test failed before its fix):

* N2 - over USB a write the phone took more than a second to accept closed
  the link for every pane: adb_shell's UsbWriteFailedError carries the
  libusb error in its arguments, not in ``usb_error``, so the resume after
  a partial write never ran. Tested with adb_shell's own UsbTransport and
  python-libusb1's own USBErrorTimeout;
* M-2 - a stream closing in step (2 s time-outs) became the reader while
  another stream's big packet was on its way on a slow link, and its 2 s
  cut that packet: the other pane's transfer died. The rest of a packet is
  read under the link's time-out now, never the reading stream's;
* L5 - a phone that refuses ``shell:sh`` failed every command for good, one
  whose ``shell:sh`` never runs its input cost every command a time-out:
  both fall back to a shell: stream per command;
* L-5 - Cancel of a push whose phone was slow to take a packet closed the
  link for every pane: the packet in flight is finished (the link stays in
  frame) and only a link that stays stuck for its time-out is closed;
* L4 - stat_many read a FAIL answer as stat data;
* L-6 - AdbSession.close() during a reconnect left the new connection open;
* L1 - "any phone" through the adb server took the one ready phone without
  asking while another one waited for "Allow USB debugging?".
"""

from __future__ import annotations

import errno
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

from adb_shell import exceptions  # noqa: E402

from core import adb_wire  # noqa: E402
from tests.adb_script_phone import (  # noqa: E402
    Phone,
    Script,
    SlowLinkPhone,
    device,
    install,
    pkt,
    real_usb_transport,
)


@pytest.fixture()
def key(tmp_path):
    path = tmp_path / "adbkey"
    adb.ensure_adb_key(str(path))
    return str(path)


def _push_phone(script: Script) -> None:
    def handler(sc, name, a0, a1, body):  # noqa: ARG001
        if name == "OPEN":
            sc.feed(pkt("OKAY", 100 + a0, a0))
        elif name == "WRTE":
            sc.feed(pkt("OKAY", a1, a0))
            if body[-8:-4] == b"DONE":
                sc.feed(pkt("WRTE", a1, a0, b"OKAY\0\0\0\0"))
        elif name == "CLSE":
            sc.feed(pkt("CLSE", a1, a0))

    script.handler = handler


# -- N2 ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("take", [0, 512 * 64])
def test_sad_a_usb_write_slow_to_be_taken_resumes(monkeypatch, take):
    """adb_shell's real UsbTransport: the first big write times out after
    1.5 s having sent nothing / 32 KiB; the push resumes from there."""
    phone = Script()
    _push_phone(phone)
    transport, module = real_usb_transport(phone, monkeypatch, stall_once=1.5, take=take)
    d = device(transport, timeout=30.0)
    d.push_file(io.BytesIO(b"x" * 300_000), b"/sdcard/f", mode=0o644, timeout=30.0)
    assert not d._io_manager.out_of_step and d.available
    sent = sum(len(entry[3]) for entry in phone.log if entry[0] == "WRTE")
    assert sent > 0


def test_happy_the_usb_errors_are_read_as_adb_shell_and_libusb_make_them():
    import usb1

    timeout = usb1.USBErrorTimeout(usb1.libusb1.LIBUSB_ERROR_TIMEOUT)
    timeout.transferred = 4096
    timeout.received = b"abc"
    write = exceptions.UsbWriteFailedError("Could not send data", timeout)
    read = exceptions.UsbReadFailedError("Could not receive data", timeout)
    assert adb_wire.FastIOManager._written_before(write) == 4096
    assert adb_wire._usb_timeout(read) is timeout
    other = exceptions.UsbWriteFailedError("gone", usb1.USBErrorNoDevice(usb1.libusb1.LIBUSB_ERROR_NO_DEVICE))
    assert adb_wire.FastIOManager._written_before(other) is None


# -- M-2 -----------------------------------------------------------------------------------------

def _drain_beside_a_slow_pull():
    """B closes in step (2 s) and becomes the reader while A's next 1 MiB
    packet takes about 2.6 s on the link."""
    phone = SlowLinkPhone(rate=400_000, file_size=3 * 1024 * 1024)
    d = device(phone, timeout=30.0)
    b = d._open(b"shell:find / -name x", 30, 30, None)  # B's command: no answer yet
    phone.slow = True
    sink_paused = threading.Event()
    result: dict = {}

    class Sink:
        def __init__(self) -> None:
            self.n = 0
            self.first = True

        def write(self, data):
            self.n += len(data)
            if self.first and self.n >= 1024 * 1024 - 65536:
                self.first = False  # the end of the first WRTE: busy for a moment
                sink_paused.set()
                time.sleep(0.5)

    def pull():
        sink = Sink()
        try:
            d.pull_file(b"/sdcard/big.bin", sink, timeout=30.0)
            result["size"] = sink.n
        except Exception as exc:  # noqa: BLE001 - told below
            result["error"] = exc

    th = threading.Thread(target=pull)
    th.start()
    assert sink_paused.wait(60)
    drained = adb_wire._drain(d, b)
    th.join(60)
    return drained, result, d


def test_sad_a_reader_with_a_short_time_out_reads_another_streams_slow_packet_whole():
    """The mechanism of M-2, without the race: stream Y (closing in step,
    1 s) is the only reader while stream X's 300 KB packet takes 2 s on the
    link. The rest of a packet is the link's to bring (its 30 s), so X's
    packet is filed whole and nothing is out of step - before, Y's 1 s cut
    it and the link closed for every stream."""
    for _run in range(3):
        s = Script()
        s.handler = lambda sc, name, a0, a1, body: sc.feed(pkt("OKAY", 200 + a0, a0)) \
            if name == "OPEN" else None
        d = device(s, timeout=30.0)
        x = d._open(b"sync:", 30.0, 30.0, None)
        y = d._open(b"sync:", 30.0, 30.0, None)
        y.transport_timeout_s = y.read_timeout_s = 1.0
        packet = pkt("WRTE", x.remote_id, x.local_id, b"z" * 300_000)

        def trickle():
            for start in range(0, len(packet), 15_000):
                s.feed(packet[start:start + 15_000])
                time.sleep(0.1)  # 2 s in all
            s.feed(pkt("CLSE", y.remote_id, y.local_id))

        threading.Thread(target=trickle, daemon=True).start()
        try:  # Y's own time-out may end its wait: its stream's, not the link's
            d._io_manager.read([b"CLSE"], y, allow_zeros=True)
        except exceptions.AdbTimeoutError:
            pass
        assert not d._io_manager.out_of_step and d.available
        cmd, _a0, _a1, data = d._io_manager.read([b"WRTE"], x)
        assert cmd == b"WRTE" and len(data) == 300_000


def test_sad_a_stream_closing_beside_a_slow_pull_leaves_the_pull():
    for _run in range(2):
        drained, result, d = _drain_beside_a_slow_pull()
        assert result.get("size") == 3 * 1024 * 1024, result.get("error")
        assert drained and not d._io_manager.out_of_step and d.available
        d.close()


# -- L5 -----------------------------------------------------------------------------------------

class _NoKeptShell(Phone):
    mode = "refuse"

    def _on(self, s, name, a0, a1, body):
        if name == "OPEN" and body == b"shell:sh\0":
            if self.mode == "refuse":
                self.feed(pkt("CLSE", 0, a0))
                return
            self.streams[a0] = {"mine": 1000 + a0, "kind": b"dead", "okay": None, "buf": b""}
            self.feed(pkt("OKAY", 1000 + a0, a0))
            return
        st = self.streams.get(a0)
        if st is not None and st["kind"] == b"dead":
            if name == "WRTE":
                self.feed(pkt("OKAY", st["mine"], a0))  # takes the line, never runs it
            elif name == "CLSE":
                self.feed(pkt("CLSE", st["mine"], a0))
            return
        return super()._on(s, name, a0, a1, body)


@pytest.mark.parametrize("mode", ["refuse", "dead"])
def test_sad_a_phone_without_a_working_kept_shell_gets_a_shell_per_command(key, monkeypatch, mode):
    phone = _NoKeptShell(file_size=10, block_delay=0)
    phone.mode = mode
    install(adb, phone, monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=key, transport_timeout=1.5)
    try:
        answers = []
        for _ in range(3):
            try:
                answers.append(s._shell("echo hi").strip())
            except OSError:
                answers.append(None)
        # At most the first command fails (a shell:sh that never answers
        # costs it its time-out); then one shell: stream per command.
        assert answers[1:] == ["one-shot", "one-shot"]
        if mode == "refuse":
            assert answers[0] == "one-shot"
        assert s._device.kept_off and s.connected
    finally:
        s.close()


# -- L-5 ----------------------------------------------------------------------------------------

def _cancelled_push(script, d, *, cancel_after: float = 0.3, timeout: float = 4.0):
    result: dict = {}
    opened: list = []

    def push():
        started = time.monotonic()
        try:
            d.push_file(io.BytesIO(b"x" * 200_000), b"/sdcard/f", mode=0o644, timeout=timeout,
                        on_open=opened.append)
            result["done"] = True
        except Exception as exc:  # noqa: BLE001 - told below
            result["error"] = exc
        result["took"] = time.monotonic() - started

    th = threading.Thread(target=push)
    th.start()
    time.sleep(cancel_after)
    d.abort(opened[0])
    th.join(15)
    assert not th.is_alive()
    return result


def test_sad_cancel_of_a_push_the_phone_is_slow_to_take_ends_that_stream_only():
    s = Script()
    _push_phone(s)
    d = device(s, timeout=30.0)
    s.stall_until = time.monotonic() + 4.5  # busy for a while, then it takes the data
    result = _cancelled_push(s, d, timeout=10.0)
    assert isinstance(result.get("error"), InterruptedError) or result.get("done")
    assert not d._io_manager.out_of_step and d.available
    info = d._open(b"sync:", 3.0, 3.0, None)  # another stream still opens and closes
    d._clse(info)
    assert d.available


def test_sad_cancel_of_a_push_whose_phone_stays_stuck_closes_the_link_in_its_time():
    s = Script()
    _push_phone(s)
    d = device(s, timeout=30.0)
    s.stall = 60.0  # never takes the payload: the link is stuck for every stream
    result = _cancelled_push(s, d)
    assert isinstance(result.get("error"), Exception)
    assert result["took"] < 8  # the push's own 4 s time-out, not the 30 s of the link
    assert d._io_manager.out_of_step and not d.available


# -- L4 -----------------------------------------------------------------------------------------

def test_sad_a_fail_answer_to_lst2_is_no_stat():
    s = Script()

    def handler(sc, name, a0, a1, body):  # noqa: ARG001
        if name == "OPEN":
            sc.feed(pkt("OKAY", 100, a0))
        elif name == "WRTE":
            sc.feed(pkt("OKAY", 100, a0))
            good = struct.pack("<4sIQQIIIIQqqq", b"LST2", 0, 1, 2, 0o100644, 1, 0, 0, 4096, 0, 0, 0)
            sc.feed(pkt("WRTE", 100, a0, b"FAIL" + struct.pack("<I", 68) + b"x" * 68 + good))
            sc.feed(pkt("CLSE", 100, a0))
        elif name == "CLSE":
            sc.feed(pkt("CLSE", 100, a0))

    s.handler = handler
    d = device(s)
    answers = d.stat_many([b"/a", b"/b"])
    # The FAIL ends the sync service: both are errors, neither is stat data.
    assert answers == [(errno.EIO, 0, 0, 0), (errno.EIO, 0, 0, 0)]
    assert d.available


# -- L-6 ----------------------------------------------------------------------------------------

def test_sad_close_during_a_reconnect_leaves_no_connection_open(key, monkeypatch):
    phones: list = []

    class SlowHello(Phone):
        delay = 0.0

        def bulk_write(self, data, timeout):
            if data[:4] == b"CNXN" and self.delay:
                time.sleep(self.delay)
            return super().bulk_write(data, timeout)

    def candidates(_timeout):
        phone = SlowHello(file_size=1000, block_delay=0)
        phone.delay = 1.0 if phones else 0.0
        phones.append(phone)
        return [phone]

    monkeypatch.setattr(adb, "_usb_candidates", candidates)
    monkeypatch.setattr(adb.AdbSession, "_server_device", lambda self: None)
    s = adb.AdbSession(usb=True, adb_key_path=key, transport_timeout=3.0)
    assert s._shell("echo hi").strip() == "ok"
    s._dead = True  # the link was lost; the reconnect takes 1 s
    done: dict = {}

    def command():
        try:
            done["answer"] = s._shell("echo again")
        except OSError as exc:
            done["error"] = exc

    th = threading.Thread(target=command)
    th.start()
    time.sleep(0.3)
    s.close()
    th.join(10)
    assert "error" in done
    assert all(phone.closed for phone in phones)


# -- L1 -----------------------------------------------------------------------------------------

def test_sad_any_phone_at_the_adb_server_asks_when_another_waits_for_its_allow():
    from core import adb_server as S

    address = S.server_address()
    ready = S.ServerDevice("OLD111", "device", usb="1-1", model="Pixel_7")
    waiting = S.ServerDevice("NEW222", "unauthorized", usb="1-2")
    with pytest.raises(S.AdbServerError) as info:
        S.choose_device([ready, waiting], "", usb_only=True, address=address)
    assert info.value.kind == "several"
    assert [d.serial for d in info.value.devices] == ["OLD111", "NEW222"]
    with pytest.raises(S.AdbServerError) as info:
        S.choose_device([S.ServerDevice("A", "offline", usb="1-1"),
                         S.ServerDevice("B", "unauthorized", usb="1-2")], "", usb_only=True,
                        address=address)
    assert info.value.kind == "several"
    alone = S.choose_device([waiting], "", usb_only=True, address=address)
    assert alone.serial == "NEW222"  # one phone: its state says why it cannot be used
    assert S.choose_device([ready], "", usb_only=True, address=address).serial == "OLD111"


# -- L-4 ----------------------------------------------------------------------------------------

def test_happy_the_header_tooltip_names_the_whole_serial(key, monkeypatch):
    """Two serials that share head and tail shorten alike in the header
    (35161FDH2100AB and 35161FDH2000AB): the tooltip has the whole one."""
    from ui import adb_pane_switch as SW

    phone = Phone(file_size=10, block_delay=0)
    phone.serial_number = "35161FDH2100AB"
    install(adb, phone, monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=key, transport_timeout=5.0)
    try:
        assert "…" in SW.header_name(s)
        assert "35161FDH2100AB" in SW.header_tooltip(s)
    finally:
        s.close()
