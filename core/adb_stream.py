"""A two-way byte stream to a service on an Android phone over ADB - what
``adb forward tcp:N localabstract:NAME`` gives the console, without a TCP
port: core.messages_adb reaches the companion app's abstract socket
(``localabstract:axross-companion``) this way.

:func:`open_stream` takes an open core.adb_client.AdbSession (bound to one
phone, by its serial) and a destination; the session's own
``open_stream`` calls it (the one hook in core.adb_client). The stream is
made the way the session reaches its phone:

* **through the adb server** (USB, and TCP to its port): a connection of
  its own to the server, ``host:transport:<serial>`` then the service -
  the server multiplexes, nothing else of the session waits for it;
* **TCP to the phone's adbd**: a second ADB connection of its own (no
  prompt: the key is known - else AdbNeedsApproval);
* **libusb directly** (no adb server): one program owns a USB device, so
  the stream is one more ADB stream on the session's own connection;
  adb_shell's packet store hands each stream its packets.

Only the shell user's connection reaches the companion (it checks the
peer's uid): another app on the phone cannot.

Reading: :meth:`Stream.read` returns what arrived (at most *n* bytes),
``b""`` when the phone closed the stream, and raises TimeoutError when
nothing came within its time-out - the caller's heartbeat. Writing is
acknowledged packet by packet (ADB's OKAY) and bounded in time.

Personal data passes here (messages, contacts): nothing is logged but
sizes, and adb_shell's own packet dumps (``bulk_read`` / ``bulk_write`` at
DEBUG) are dropped from its log once a stream was opened.
"""

from __future__ import annotations

import collections
import logging
import re
import threading
import time

log = logging.getLogger(__name__)

#: Seconds a stream's opening may take.
OPEN_TIMEOUT = 15.0
#: Seconds the phone may take to acknowledge one written packet.
WRITE_TIMEOUT = 30.0
#: The most bytes waiting unread before the stream stops acknowledging
#: (the phone then waits: ADB's flow control).
READ_BUFFER = 8 * 1024 * 1024


class StreamClosed(ConnectionResetError):
    """The stream ended (the phone closed it, the connection broke)."""


class _NoPacketDumps(logging.Filter):
    """Drops adb_shell's raw packet dumps: they carry what is sent."""

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.msg if isinstance(record.msg, str) else ""
        return not msg.startswith(("bulk_read(", "bulk_write("))


_FILTERED: list[bool] = []


def _quiet_adb_shell() -> None:
    if not _FILTERED:
        logging.getLogger("adb_shell.adb_device").addFilter(_NoPacketDumps())
        _FILTERED.append(True)


# (at import: core.messages_adb imports this module, so the dumps are dropped
# before the first command of the Messages window, not only once a stream
# was opened - the shell's ``content query`` answers carry message text)
_quiet_adb_shell()


class Stream:
    """The interface of a stream (see the module)."""

    closed = False

    def read(self, n: int, timeout: float) -> bytes:  # pragma: no cover - interface
        raise NotImplementedError

    def write(self, data: bytes) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - interface
        raise NotImplementedError


class ServerStream(Stream):
    """The service through the adb server: a raw socket after the host
    protocol's two OKAYs."""

    def __init__(self, device, conn) -> None:
        self._device = device
        self._conn = conn
        self._lock = threading.Lock()
        # One time-out on the socket, set once and never changed: a write may
        # wait WRITE_TIMEOUT for the phone to take its data; a read waits by
        # select() for its own (short) time. (Both changing one socket's
        # time-out let a read's 0.5 s cut a big write short.)
        self._sock = conn.sock
        self._sock.settimeout(WRITE_TIMEOUT)

    def read(self, n: int, timeout: float) -> bytes:
        import select

        if self.closed:
            raise StreamClosed("the stream is closed")
        try:
            ready, _w, _x = select.select([self._sock], [], [], max(0.0, float(timeout)))
            if not ready:
                raise TimeoutError("nothing arrived in time")
            data = self._sock.recv(max(1, n))
        except TimeoutError:
            raise
        except (OSError, ValueError) as exc:
            self.close()
            raise StreamClosed(f"the stream broke ({type(exc).__name__})") from exc
        if not data:
            self.close()
        return data

    def write(self, data: bytes) -> None:
        if self.closed:
            raise StreamClosed("the stream is closed")
        with self._lock:
            try:
                self._sock.sendall(bytes(data))
            except (OSError, ValueError) as exc:
                self.close()
                raise StreamClosed(f"the stream broke ({type(exc).__name__})") from exc

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self._device._release(self._conn)
        except Exception:  # noqa: BLE001 - closing never fails
            log.debug("closing an adb server stream failed", exc_info=True)


class PacketStream(Stream):
    """The service as an ADB stream (OPEN / WRTE / OKAY / CLSE) on an
    adb_shell device. One pump thread reads the stream's packets - data,
    acknowledgements, the close - so a write waiting for its OKAY never
    takes the phone's data from the reader. *own*: the device is this
    stream's alone (closed with it)."""

    def __init__(self, device, destination: bytes, *, own: bool,
                 transport_timeout: float = 10.0, open_timeout: float = OPEN_TIMEOUT) -> None:
        from adb_shell import constants  # type: ignore[import-not-found]

        self._c = constants
        self._device = device
        self._own = own
        self._buffer: collections.deque[bytes] = collections.deque()
        self._buffered = 0
        self._cond = threading.Condition()
        self._acks = 0
        self._eof = False
        self._error: BaseException | None = None
        self._write_lock = threading.Lock()
        try:
            self._info = self._open(destination, transport_timeout, open_timeout)
        except Exception as exc:
            if own:
                _close_device(device)
            raise _open_error(exc) from exc
        # The pump waits for packets in rounds (a round that sees none is no
        # error). On core.adb_wire's multiplexed device one thread at a time
        # reads the link for every stream and writing has a lock of its own,
        # so the pump may wait long on the link itself; on adb_shell's own
        # device a read holds the link's only lock, so it waits briefly.
        self._info.read_timeout_s = 1.0
        self._info.transport_timeout_s = 300.0 if getattr(device, "multiplexed", False) else 1.0
        self._chunk = max(1024, int(getattr(device, "max_chunk_size", 4096) or 4096))
        self._thread = threading.Thread(target=self._pump, name="adb-stream", daemon=True)
        self._thread.start()

    def _open(self, destination: bytes, transport_timeout: float, open_timeout: float):
        """adb_shell's ``AdbDevice._open``, but a CLSE for the OPEN (nothing
        listens there) is a refusal at once, not a wait for an OKAY."""
        from adb_shell.adb_message import AdbMessage  # type: ignore[import-not-found]
        from adb_shell.hidden_helpers import _AdbTransactionInfo  # type: ignore[import-not-found]

        device, c = self._device, self._c
        with device._local_id_lock:
            device._local_id += 1
            if device._local_id == 2 ** 32:
                device._local_id = 1
            info = _AdbTransactionInfo(device._local_id, None, transport_timeout, open_timeout,
                                       None)
        device._io_manager.send(AdbMessage(c.OPEN, info.local_id, 0, destination + b"\0"), info)
        cmd, remote, _arg1, _data = device._io_manager.read([c.OKAY, c.CLSE], info)
        if cmd == c.CLSE:
            raise ConnectionRefusedError("nothing listens there on the phone")
        info.remote_id = remote
        return info

    # -- the pump ----------------------------------------------------------
    def _pump(self) -> None:
        c = self._c
        io = self._device._io_manager
        try:
            while not self.closed:
                with self._cond:
                    while self._buffered > READ_BUFFER and not self.closed:
                        self._cond.wait(0.5)
                try:
                    cmd, _a0, _a1, data = io.read([c.WRTE, c.OKAY, c.CLSE], self._info)
                except Exception as exc:  # noqa: BLE001 - a quiet round is no error
                    if _quiet_round(exc) and not self.closed:
                        continue
                    raise
                if cmd == c.WRTE:
                    from adb_shell.adb_message import AdbMessage  # type: ignore

                    io.send(AdbMessage(c.OKAY, self._info.local_id, self._info.remote_id),
                            self._info)
                    with self._cond:
                        self._buffer.append(bytes(data))
                        self._buffered += len(data)
                        self._cond.notify_all()
                elif cmd == c.OKAY:
                    with self._cond:
                        self._acks += 1
                        self._cond.notify_all()
                elif cmd == c.CLSE:
                    with self._cond:
                        self._eof = True
                        self._cond.notify_all()
                    self._send_close()
                    return
        except BaseException as exc:  # noqa: BLE001 - told to the reader
            with self._cond:
                self._error = exc
                self._eof = True
                self._cond.notify_all()
        finally:
            if self._own:
                _close_device(self._device)

    def _send_close(self) -> None:
        from adb_shell.adb_message import AdbMessage  # type: ignore

        try:
            self._device._io_manager.send(
                AdbMessage(self._c.CLSE, self._info.local_id, self._info.remote_id), self._info)
        except Exception:  # noqa: BLE001 - the stream ends anyway
            pass

    # -- the interface -----------------------------------------------------
    def read(self, n: int, timeout: float) -> bytes:
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._cond:
            while not self._buffer:
                if self._eof or self.closed:
                    if self._error is not None and not self.closed:
                        raise StreamClosed(f"the stream broke ({type(self._error).__name__})")
                    return b""
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError("nothing arrived in time")
                self._cond.wait(left)
            head = self._buffer.popleft()
            if len(head) > n:
                self._buffer.appendleft(head[n:])
                head = head[:n]
            self._buffered -= len(head)
            self._cond.notify_all()
            return head

    def write(self, data: bytes) -> None:
        from adb_shell.adb_message import AdbMessage  # type: ignore

        data = bytes(data)
        with self._write_lock:
            for start in range(0, len(data), self._chunk):
                if self.closed or self._eof:
                    raise StreamClosed("the stream is closed")
                with self._cond:
                    acks = self._acks
                try:
                    self._device._io_manager.send(
                        AdbMessage(self._c.WRTE, self._info.local_id, self._info.remote_id,
                                   data[start:start + self._chunk]), self._info)
                except Exception as exc:
                    self.close()
                    raise StreamClosed(f"the stream broke ({type(exc).__name__})") from exc
                deadline = time.monotonic() + WRITE_TIMEOUT
                with self._cond:
                    while self._acks == acks:
                        if self._eof or self.closed:
                            raise StreamClosed("the phone closed the stream")
                        left = deadline - time.monotonic()
                        if left <= 0:
                            raise TimeoutError("the phone did not take the data in time")
                        self._cond.wait(left)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        with self._cond:
            self._cond.notify_all()
        if not self._eof:
            self._send_close()
        if self._own:
            _close_device(self._device)


def _quiet_round(exc: BaseException) -> bool:
    """Whether *exc* is a read that saw nothing in its time (adb_shell's
    AdbTimeoutError, the TCP / USB transports' time-outs)."""
    name = type(exc).__name__
    if name in ("AdbTimeoutError", "TcpTimeoutException") or isinstance(exc, TimeoutError):
        return True
    return name == "UsbReadFailedError" and "timeout" in str(exc).lower()


def _close_device(device) -> None:
    try:
        device.close()
    except Exception:  # noqa: BLE001 - closing never fails
        pass


def _open_error(exc: BaseException) -> OSError:
    """The phone refused the stream (nothing listens there: a CLSE for the
    OPEN) or did not answer."""
    name = type(exc).__name__
    if name in ("AdbTimeoutError", "TcpTimeoutException") or isinstance(exc, TimeoutError):
        return TimeoutError("the phone did not open the stream in time")
    if isinstance(exc, ConnectionRefusedError):
        return exc
    return ConnectionRefusedError(f"the phone refused the stream ({name})")


def open_stream(session, destination: str, *, timeout: float | None = None) -> Stream:
    """A :class:`Stream` to *destination* (``localabstract:NAME``,
    ``tcp:PORT``) on the phone of *session*. ConnectionRefusedError when
    nothing listens there, TimeoutError when the phone does not answer,
    OSError when the session is closed."""
    if not isinstance(destination, str) or not destination.isascii() or \
            not destination.replace(":", "").replace("-", "").replace("_", "").replace(".", "").isalnum():
        raise ValueError("an ADB stream's destination such as localabstract:name")
    return _open_service(session, destination.encode(), timeout)


#: A terminal type as adbd takes it in ``TERM=``.
_TERM_RE = re.compile(r"[A-Za-z0-9._+-]{1,64}")


def open_shell(session, *, term: str = "xterm-256color", v2: bool = True,
               timeout: float | None = None) -> Stream:
    """An interactive shell on the phone of *session*, in a pty: the shell
    protocol (``shell,v2,TERM=<term>,pty:`` - packets for stdin, stdout,
    stderr, the exit code and window sizes, core.remote_shell) or, with
    *v2* False, the old ``shell:`` (raw bytes, no window size). A phone
    without shell v2 refuses the first: ConnectionRefusedError."""
    if not isinstance(term, str) or not _TERM_RE.fullmatch(term):
        raise ValueError("a terminal type such as xterm-256color")
    service = f"shell,v2,TERM={term},pty:" if v2 else "shell:"
    return _open_service(session, service.encode("ascii"), timeout)


def _open_service(session, service: bytes, timeout: float | None) -> Stream:
    _quiet_adb_shell()
    wait = float(timeout or OPEN_TIMEOUT)
    if session.__dict__.get("_closed"):
        raise OSError("the ADB session is closed")
    device = session.__dict__.get("_device")
    if session.__dict__.get("_server_mode") and hasattr(device, "_service"):
        try:
            conn = device._service(service, wait)
        except OSError as exc:
            detail = getattr(exc, "detail", "") or str(exc)
            if "closed" in detail.lower() or "refused" in detail.lower() or \
                    "failed" in str(getattr(exc, "kind", "")):
                raise ConnectionRefusedError("the phone refused the stream") from exc
            raise
        log.debug("ADB stream opened through the adb server")
        return ServerStream(device, conn)
    if session.__dict__.get("_usb"):
        # libusb: the session's own connection (one program per USB device).
        with session._conn_lock:
            device = session._main()
        log.debug("ADB stream opened on the session's USB connection")
        return PacketStream(device, service, own=False, open_timeout=wait)
    device = session._open_device(interactive=False)
    log.debug("ADB stream opened on a connection of its own")
    return PacketStream(device, service, own=True, open_timeout=wait)


__all__ = ["OPEN_TIMEOUT", "PacketStream", "ServerStream", "Stream", "StreamClosed",
           "open_shell", "open_stream"]
