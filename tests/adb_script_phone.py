"""A scripted phone on an in-memory ADB link, for the broken-link tests of
core.adb_wire (tests/test_adb_wire_broken_link.py).

:class:`Script` is a transport: what the host writes is parsed into
packets and handed to :attr:`Script.handler`; what the phone sends is fed
with :meth:`Script.feed` (raw bytes: a test can cut a packet in two, send a
length that lies, a command that does not exist). :class:`Phone` answers
like adbd with independent streams - a shell answer at once, a RECV
streamed block by block in a thread of its own, each block waiting for its
OKAY - and a command holding a word of :attr:`Phone.slow` never answers;
:func:`install` plugs it into core.adb_client as the only phone on USB.
"""

from __future__ import annotations

import re
import struct
import threading
import time

from adb_shell import exceptions
from adb_shell.transport.base_transport import BaseTransport

CMD = {n: struct.unpack("<I", n.encode())[0] for n in ("CNXN", "AUTH", "OPEN", "OKAY", "CLSE", "WRTE")}
NAME = {v: k for k, v in CMD.items()}


def pkt(cmd: str, a0: int, a1: int, data: bytes = b"") -> bytes:
    c = CMD[cmd]
    return struct.pack("<6I", c, a0, a1, len(data), 0, c ^ 0xFFFFFFFF) + data


class Script(BaseTransport):
    """See the module docstring."""

    def __init__(self, banner: bytes = b"device::ro.product.model=X;features=shell_v2,stat_v2") -> None:
        self.rx = bytearray()
        self.cv = threading.Condition()
        self.tx = bytearray()
        self.banner = banner
        self.log: list[tuple] = []
        self.closed = False
        self.handler = None
        #: Seconds each write of more than 1000 bytes is stuck (a phone that
        #: does not take the data): it waits up to its time-out and writes
        #: nothing, as a USB bulk write that times out.
        self.stall = 0.0
        #: Until this time.monotonic() writes of more than 1000 bytes are
        #: stuck as with :attr:`stall` (a phone busy for a while, then fine).
        self.stall_until = 0.0

    def connect(self, transport_timeout_s):  # noqa: ARG002
        self.closed = False

    def close(self):
        self.closed = True
        with self.cv:
            self.cv.notify_all()

    def feed(self, data: bytes) -> None:
        with self.cv:
            self.rx += data
            self.cv.notify_all()

    def bulk_read(self, numbytes, transport_timeout_s):
        end = time.monotonic() + (transport_timeout_s or 30)
        with self.cv:
            while not self.rx:
                if self.closed:
                    raise ConnectionResetError("script: closed")
                left = end - time.monotonic()
                if left <= 0:
                    raise exceptions.TcpTimeoutException("script: nothing to read")
                self.cv.wait(left)
            out = bytes(self.rx[:numbytes])
            del self.rx[:numbytes]
            return out

    def bulk_write(self, data, transport_timeout_s):
        if self.closed:
            raise ConnectionResetError("script: closed")
        if self.stall and len(data) > 1000:
            time.sleep(min(self.stall, transport_timeout_s or 30))
            raise exceptions.TcpTimeoutException("script: the phone takes no data")
        busy = self.stall_until - time.monotonic()
        if busy > 0 and len(data) > 1000:
            wait = min(busy, transport_timeout_s or 30)
            time.sleep(wait)
            if wait < busy:
                raise exceptions.TcpTimeoutException("script: the phone takes no data yet")
        self.tx += data
        while len(self.tx) >= 24:
            cmd, a0, a1, length, _check, _magic = struct.unpack("<6I", self.tx[:24])
            if len(self.tx) < 24 + length:
                break
            body = bytes(self.tx[24:24 + length])
            del self.tx[:24 + length]
            name = NAME.get(cmd, hex(cmd))
            self.log.append((name, a0, a1, body[:60]))
            if name == "CNXN":
                self.feed(pkt("CNXN", 0x01000001, 1024 * 1024, self.banner))
            elif self.handler is not None:
                self.handler(self, name, a0, a1, body)
        return len(data)


def device(script: Script, timeout: float = 3.0):
    from core import adb_wire

    dev = adb_wire.FastAdbDevice(script, default_transport_timeout_s=timeout)
    dev.connect(rsa_keys=None, transport_timeout_s=timeout, read_timeout_s=timeout,
                auth_timeout_s=timeout)
    return dev


class Phone(Script):
    """adbd with independent streams (see the module docstring)."""

    def __init__(self, file_size: int = 2 * 1024 * 1024, block_delay: float = 0.05,
                 slow=(b"slowcmd",)) -> None:
        super().__init__(b"device::ro.product.model=Pixel_7;features=shell_v2,stat_v2")
        self.serial_number = "PHONE0001"
        self.port_path = [1, 1]
        self._device = None
        self.file_size, self.block_delay, self.slow = file_size, block_delay, slow
        self.streams: dict[int, dict] = {}
        self.handler = self._on

    def _on(self, s, name, a0, a1, body):  # noqa: ARG002
        if name == "OPEN":
            mine = 1000 + a0
            self.streams[a0] = {"mine": mine, "kind": body.split(b":")[0],
                                "okay": threading.Event(), "buf": b""}
            self.feed(pkt("OKAY", mine, a0))
            if body.startswith(b"shell:") and body != b"shell:sh\0":
                self.feed(pkt("WRTE", mine, a0, b"one-shot\n"))
                self.feed(pkt("CLSE", mine, a0))
            return
        st = self.streams.get(a0)
        if st is None:
            return
        if name == "OKAY":
            st["okay"].set()
            return
        if name == "CLSE":
            st["closed"] = True
            st["okay"].set()
            self.feed(pkt("CLSE", st["mine"], a0))
            return
        if name != "WRTE":
            return
        self.feed(pkt("OKAY", st["mine"], a0))
        if st["kind"] == b"shell":
            m = re.search(rb"AXSH ([0-9a-f]{32})", body)
            if m and not any(w in body for w in self.slow):
                self.feed(pkt("WRTE", st["mine"], a0, b"ok\nAXSH" + m.group(1) + b"\n"))
            return
        st["buf"] += body
        while len(st["buf"]) >= 8:
            sid, length = struct.unpack("<4sI", st["buf"][:8])
            if len(st["buf"]) < 8 + length:
                break
            st["buf"] = st["buf"][8 + length:]
            if sid in (b"STA2", b"LST2"):
                self.feed(pkt("WRTE", st["mine"], a0, struct.pack(
                    "<4sIQQIIIIQqqq", sid, 0, 1, 2, 0o100644, 1, 0, 0, self.file_size, 0, 0, 0)))
            elif sid == b"RECV":
                threading.Thread(target=self._send_file, args=(a0, st), daemon=True).start()

    def _send_file(self, a0, st):
        left = self.file_size
        while left > 0 and not st.get("closed"):
            n = min(65536, left)
            left -= n
            st["okay"].clear()
            self.feed(pkt("WRTE", st["mine"], a0, b"DATA" + struct.pack("<I", n) + b"z" * n))
            if not st["okay"].wait(10):
                return
            time.sleep(self.block_delay)
        if not st.get("closed"):
            self.feed(pkt("WRTE", st["mine"], a0, b"DONE\0\0\0\0"))


def install(adb_module, phone: Phone, monkeypatch) -> None:
    monkeypatch.setattr(adb_module, "_usb_candidates", lambda timeout: [phone])
    monkeypatch.setattr(adb_module.AdbSession, "_server_device", lambda self: None)


class SlowLinkPhone(Script):
    """A phone on a slow, ordered link: what it sends reaches the host at
    *rate* bytes/s through one queue (a slow Wi-Fi link, a USB phone slow to
    hand over a big packet). A RECV is answered with WRTEs of *wrte* bytes,
    each after the OKAY of the one before, as adbd does; a shell answers
    nothing. :attr:`slow` False sends at once (the handshake)."""

    def __init__(self, rate: int = 400_000, file_size: int = 3 * 1024 * 1024,
                 wrte: int = 1024 * 1024) -> None:
        import collections

        super().__init__(b"device::ro.product.model=Slow;features=shell_v2,stat_v2")
        self.rate, self.file_size, self.wrte = rate, file_size, wrte
        self.q = collections.deque()
        self.qcv = threading.Condition()
        self.streams: dict[int, dict] = {}
        self.handler = self._on
        self.slow = False
        threading.Thread(target=self._pump, daemon=True).start()

    def send(self, data: bytes) -> None:
        with self.qcv:
            self.q.append(data)
            self.qcv.notify_all()

    def _pump(self) -> None:
        while True:
            with self.qcv:
                while not self.q:
                    self.qcv.wait()
                data = self.q.popleft()
            if not self.slow or len(data) < 4096:
                self.feed(data)
                continue
            step = max(1, self.rate // 50)
            for i in range(0, len(data), step):
                self.feed(data[i:i + step])
                time.sleep(step / self.rate)

    def _on(self, s, name, a0, a1, body):  # noqa: ARG002
        if name == "OPEN":
            mine = 1000 + a0
            self.streams[a0] = {"mine": mine, "kind": body.split(b":")[0],
                                "okay": threading.Event(), "buf": b""}
            self.send(pkt("OKAY", mine, a0))
            return
        st = self.streams.get(a0)
        if st is None:
            return
        if name == "OKAY":
            st["okay"].set()
            return
        if name == "CLSE":
            st["closed"] = True
            st["okay"].set()
            self.send(pkt("CLSE", st["mine"], a0))
            return
        if name != "WRTE":
            return
        self.send(pkt("OKAY", st["mine"], a0))
        if st["kind"] != b"sync":
            return
        st["buf"] += body
        while len(st["buf"]) >= 8:
            sid, length = struct.unpack("<4sI", st["buf"][:8])
            if len(st["buf"]) < 8 + length:
                break
            st["buf"] = st["buf"][8 + length:]
            if sid == b"RECV":
                threading.Thread(target=self._send_file, args=(a0, st), daemon=True).start()

    def _send_file(self, a0, st) -> None:
        stream = bytearray()
        left = self.file_size
        while left:
            n = min(65536, left)
            left -= n
            stream += b"DATA" + struct.pack("<I", n) + b"z" * n
        stream += b"DONE\0\0\0\0"
        for i in range(0, len(stream), self.wrte):
            if st.get("closed"):
                return
            st["okay"].clear()
            self.send(pkt("WRTE", st["mine"], a0, bytes(stream[i:i + self.wrte])))
            if not st["okay"].wait(30):
                return


def real_usb_transport(script: Script, monkeypatch, stall_once: float = 0.0, take: int = 0):
    """adb_shell's own UsbTransport (its real bulk_read / bulk_write and their
    real exceptions: UsbWriteFailedError, UsbReadFailedError) over a libusb
    handle that answers from *script* and raises python-libusb1's real
    USBErrorTimeout (with ``transferred``) - once, for the first big write,
    after *stall_once* seconds, having sent *take* bytes of it. The module
    is loaded afresh with usb1's context left out (no libusb here)."""
    import importlib.util
    import sys

    import usb1

    import adb_shell.transport as package

    monkeypatch.setattr(usb1, "USBContext", lambda *a, **k: _NoContext(), raising=False)
    path = package.__path__[0] + "/usb_transport.py"
    spec = importlib.util.spec_from_file_location("adb_shell.transport._usb_under_test", path)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)

    class Handle:
        def __init__(self) -> None:
            self.stalled = False

        def bulkWrite(self, endpoint, data, timeout=0):  # noqa: N802 - libusb1's name
            data = bytes(data)
            if stall_once and len(data) > 100_000 and not self.stalled:
                self.stalled = True
                time.sleep(min(stall_once, timeout / 1000))
                if take:
                    script.bulk_write(data[:take], 1)
                error = usb1.USBErrorTimeout(usb1.libusb1.LIBUSB_ERROR_TIMEOUT)
                error.transferred = take
                raise error
            return script.bulk_write(data, 1)

        def bulkRead(self, endpoint, length, timeout=0):  # noqa: N802
            try:
                return bytearray(script.bulk_read(length, timeout / 1000))
            except exceptions.TcpTimeoutException:
                error = usb1.USBErrorTimeout(usb1.libusb1.LIBUSB_ERROR_TIMEOUT)
                error.transferred = 0
                error.received = b""
                raise error

    transport = module.UsbTransport.__new__(module.UsbTransport)
    transport._transport = Handle()
    transport._write_endpoint, transport._read_endpoint = 1, 0x81
    transport._default_transport_timeout_s = 30
    transport._usb_info = "test"
    transport._device = None
    transport.close = lambda: None
    transport.connect = lambda timeout: None
    monkeypatch.setattr(module.UsbTransport, "usb_info", property(lambda self: "test"))
    return transport, module


class _NoContext:
    def open(self):
        return self

    def getDeviceIterator(self, **_kw):  # noqa: N802
        return iter(())
