"""The ADB wire for core.adb_client: adb_shell's AdbDevice, made fast and
safe to share between threads - in subclasses, never by changing
adb_shell (pinned in build/requirements-bundle.txt).

What adb_shell 0.4 does that cost time on a USB cable, and what this
module does instead:

* It announces protocol version 0x01000000, so a phone computes a byte sum
  of every packet and adb_shell checks it in Python (about 2 ms per MiB).
  Here the host announces 0x01000001 (as the adb tool since Android 9):
  a phone that speaks it skips the sums, an older one gets them as before
  (the version is the lower of the two).
* One lock guarded the USB/TCP link for reading and writing, held across a
  blocking read: a pull in one thread and a listing in another took turns
  per packet, and a reader waiting for a slow answer kept the other stream
  from sending its OKAY. Here one thread at a time reads (a "leader"),
  files what is for other streams and wakes them; writing has a lock of its
  own. So one connection carries a transfer and the commands of other
  panes at once - over USB there is only one connection.
* A packet's payload was copied twice and the sync receive buffer sliced
  for every message; debug logging formatted every packet.
* A refused service (an ``exec:`` an old phone lacks) was waited for until
  the read time-out; here it is an error at once.

What it adds:

* the phone's banner and features (``shell_v2``, ``stat_v2``) from its
  CNXN answer;
* :meth:`FastAdbDevice.stat2`: the sync STA2 / LST2 of Android 8+ (64-bit
  size, the mode, the time) without a shell command;
* :meth:`FastAdbDevice.pull_file`: a pull that can ask the size first
  (for a progress bar, in the same sync stream) and stop after a number of
  bytes (the head of a picture for its thumbnail);
* :meth:`FastAdbDevice.pull_many` / :meth:`FastAdbDevice.push_many`:
  several files in one sync stream, the requests pipelined;
* :class:`KeptShell`: one ``sh`` reading command lines from its stdin
  (Android 7+), so a short command costs no fork of a new shell by adbd
  (see the class for its protocol and limits);
* :meth:`FastIOManager.abort`: Cancel of one stream (its reads end at once
  and its CLSE is sent), leaving the connection to the other streams.
"""

from __future__ import annotations

import contextlib
import errno
import logging
import secrets
import socket
import stat
import struct
import threading
import time

from adb_shell import constants, exceptions
from adb_shell.adb_device import AdbDevice, _AdbIOManager
from adb_shell.adb_message import AdbMessage, unpack
from adb_shell.hidden_helpers import _AdbTransactionInfo
from adb_shell.transport.tcp_transport import TcpTransport

log = logging.getLogger(__name__)

#: The protocol version the host announces: 0x01000001 lets the phone skip
#: the payload checksums (adb's A_VERSION_SKIP_CHECKSUM, Android 9).
VERSION = 0x01000001
VERSION_SKIP_CHECKSUM = 0x01000001
#: The most payload one packet may carry, as announced (the phone answers
#: the smaller of this and its own: 1 MiB since Android 9, 256 KiB on 7-8,
#: 4 KiB before).
MAX_ADB_DATA = 1024 * 1024
#: The most data one sync DATA message carries (sync v1).
SYNC_DATA_MAX = 64 * 1024
#: The most answer bytes a sync stream keeps while it waits for the phone
#: to take its requests (pipelined batches of small files: a few MiB).
SYNC_KEPT_MAX = 64 * 1024 * 1024
#: The most a FAIL message of the sync service may hold.
SYNC_FAIL_MAX = 64 * 1024

_STAT2 = struct.Struct("<IQQIIIIQqqq")  # after the id: error, dev, ino, mode, nlink, uid, gid, size, a/m/ctime


class ServiceRefused(exceptions.AdbCommandFailureException):
    """The phone answered an OPEN with CLSE: it has no such service."""


class StreamAborted(InterruptedError):
    """The stream was aborted (:meth:`FastIOManager.abort`)."""


class KeptShellEnded(exceptions.AdbCommandFailureException):
    """The kept shell ended before the command's end mark (it is dropped;
    the next command starts a new one)."""


def _usb_timeout(exc: BaseException):
    """python-libusb1's USBErrorTimeout behind *exc* (it carries what a bulk
    transfer that timed out moved: ``transferred``, ``received``), or None.
    adb_shell wraps it as UsbReadFailedError (``usb_error`` and the second
    argument) and UsbWriteFailedError (the second argument only)."""
    seen = 0
    candidates = [exc]
    while candidates and seen < 12:
        error = candidates.pop(0)
        seen += 1
        if error is None:
            continue
        if any(cls.__name__ == "USBErrorTimeout" for cls in type(error).__mro__):
            return error
        candidates.append(getattr(error, "usb_error", None))
        candidates.extend(arg for arg in getattr(error, "args", ()) if isinstance(arg, BaseException))
        candidates.extend((error.__cause__, error.__context__))
    return None


class _HeadDone(Exception):
    """A pull got the bytes it asked for."""


# --------------------------------------------------------------------------
# The I/O manager
# --------------------------------------------------------------------------


class FastIOManager(_AdbIOManager):
    """adb_shell's _AdbIOManager with one reader at a time and a separate
    write lock (see the module docstring)."""

    def __init__(self, transport) -> None:
        super().__init__(transport)
        self._cond = threading.Condition(self._store_lock)
        self._write_lock = threading.Lock()
        self._reading = False
        self._writing = False
        self._closed = False
        self._close_pending = False
        #: The link went out of frame (a packet cut or that does not add up).
        self.out_of_step = False
        self._aborted: set[int] = set()
        self._aborted_at: dict[int, float] = {}
        #: The host's stream ids that are open (an OPEN sent, no CLSE seen):
        #: packets for any other id are dropped and the phone told (CLSE).
        self._open_ids: set[int] = set()
        #: Bytes filed per open stream (flow control keeps it at one WRTE).
        self._filed: dict[int, int] = {}
        #: The payload size agreed with the phone (0 before the handshake).
        self._maxdata_seen = 0
        self.version = constants.VERSION
        self.checksums = True
        self.banner = b""
        self.features: frozenset[str] = frozenset()
        #: The transport takes a header and its payload in one write (TCP:
        #: one segment, no Nagle wait for the second; USB wants two).
        self._one_write = bool(getattr(transport, "one_write", False))

    # -- life cycle ----------------------------------------------------------
    def close(self) -> None:
        """Close the link - at once: a read or a write running in another
        thread notices within WAIT_SLICE and the last of them closes the
        transport (closing a USB handle under a running transfer is not
        safe); close() itself never waits for them."""
        with self._cond:
            self._closed = True
            self._cond.notify_all()
            busy = self._reading or self._writing
            if busy:
                self._close_pending = True
        wake = getattr(self._transport, "wake", None)
        if busy and wake is not None:
            try:
                wake()  # TCP: shutdown() ends a read or write that waits at once
            except OSError:
                pass
        if busy:
            return
        with self._cond:
            self._packet_store.clear_all()
            self._filed.clear()
        try:
            self._transport.close()
        except Exception as exc:  # noqa: BLE001 - a dead link may refuse its close
            log.debug("ADB transport close raised: %s", exc)

    def _out_of_step(self, exc: BaseException) -> None:
        """The link is out of frame (or the phone broke the protocol): no
        byte that follows can be trusted to start a packet - close it for
        every stream, never read on."""
        log.warning("ADB: the link is out of step (%s: %s); closed", type(exc).__name__, exc)
        self.out_of_step = True
        try:
            exc.adb_out_of_step = True
        except AttributeError:
            pass
        with self._cond:
            self._closed = True
            self._close_pending = True
            self._cond.notify_all()

    def connect(self, banner, rsa_keys, auth_timeout_s, auth_callback, adb_info):
        """adb_shell's handshake, announcing :data:`VERSION`; keeps the
        phone's version, banner and features."""
        with self._write_lock:
            with self._cond:  # not held over the handshake's I/O
                self._closed = False
                self._close_pending = False
                self.out_of_step = False
                self._aborted.clear()
                self._open_ids.clear()
                self._filed.clear()
                self._packet_store.clear_all()
            self._transport.close()
            self.checksums = True
            self._transport.connect(adb_info.transport_timeout_s)
            msg = AdbMessage(constants.CNXN, VERSION, MAX_ADB_DATA, b"host::%s\0" % banner)
            self._send(msg, adb_info)
            cmd, arg0, maxdata, data = self._read_expected_packet_from_device(
                [constants.AUTH, constants.CNXN], adb_info)
            if cmd == constants.AUTH:
                if not rsa_keys:
                    self._transport.close()
                    raise exceptions.DeviceAuthError("Device authentication required, no keys available.")
                for rsa_key in rsa_keys:
                    if arg0 != constants.AUTH_TOKEN:
                        self._transport.close()
                        raise exceptions.InvalidResponseError(
                            f"Unknown AUTH response: {arg0} {maxdata} {data[:64]!r}")
                    signed = rsa_key.Sign(data)
                    self._send(AdbMessage(constants.AUTH, constants.AUTH_SIGNATURE, 0, signed), adb_info)
                    cmd, arg0, maxdata, data = self._read_expected_packet_from_device(
                        [constants.CNXN, constants.AUTH], adb_info)
                    if cmd == constants.CNXN:
                        break
                else:
                    pubkey = rsa_keys[0].GetPublicKey()
                    if not isinstance(pubkey, (bytes, bytearray)):
                        pubkey = bytearray(pubkey, "utf-8")
                    if auth_callback is not None:
                        auth_callback(self)
                    self._send(AdbMessage(constants.AUTH, constants.AUTH_RSAPUBLICKEY, 0,
                                          bytes(pubkey) + b"\0"), adb_info)
                    adb_info.transport_timeout_s = auth_timeout_s
                    cmd, arg0, maxdata, data = self._read_expected_packet_from_device(
                        [constants.CNXN], adb_info)
            self._connected(arg0, data)
            self._maxdata_seen = int(maxdata or 0)
            return True, maxdata

    def _connected(self, version: int, banner: bytes) -> None:
        self.version = min(int(version), VERSION)
        self.checksums = self.version < VERSION_SKIP_CHECKSUM
        self.banner = bytes(banner[:4096])
        features = b""
        for part in self.banner.split(b";"):
            if part.startswith(b"features="):
                features = part[len(b"features="):]
        self.features = frozenset(f for f in features.decode("ascii", "replace").split(",") if f)

    # -- sending ---------------------------------------------------------------
    #: The most bytes one bulk write carries (a whole packet: a write that
    #: times out after WAIT_SLICE hands over what it sent, and the next one
    #: goes on from there - between them a write looks whether the link was
    #: closed or its stream aborted).
    WRITE_SLICE = MAX_ADB_DATA + 24

    def send(self, msg, adb_info) -> None:
        """Write the packet *msg*: waiting for another stream's write at most
        this stream's time-out, each bulk write at most WAIT_SLICE."""
        timeout = float(adb_info.transport_timeout_s or constants.DEFAULT_READ_TIMEOUT_S)
        if self._closed:
            raise ConnectionResetError("ADB: the connection is closed")
        if not self._write_lock.acquire(timeout=timeout):
            raise exceptions.AdbTimeoutError(
                f"ADB: another stream's write held the link for {timeout:.0f} s")
        try:
            with self._cond:
                if self._closed:
                    raise ConnectionResetError("ADB: the connection is closed")
                self._writing = True
                if msg.command == constants.ID_TO_WIRE[constants.OPEN]:
                    self._open_ids.add(msg.arg0)
            self._send(msg, adb_info)
        finally:
            with self._cond:
                self._writing = False
                pending = self._close_pending
            self._write_lock.release()
            if pending:
                self._finish_close()

    def _send(self, msg, adb_info) -> None:
        data = msg.data
        check = (sum(data) & 0xFFFFFFFF) if (self.checksums and data) else 0
        header = struct.pack(constants.MESSAGE_FORMAT, msg.command, msg.arg0, msg.arg1, len(data),
                             check, msg.magic)
        if not getattr(adb_info, "local_id", None) and not self._writing:
            # The handshake (connect): the transport is this thread's alone.
            timeout = adb_info.transport_timeout_s
            if data and self._one_write:
                self._transport.bulk_write(header + bytes(data), timeout)
                return
            self._transport.bulk_write(header, timeout)
            if data:
                self._transport.bulk_write(data, timeout)
            return
        sent = [0]
        try:
            if data and self._one_write:
                self._write_all(header + bytes(data), adb_info, sent)
            else:
                self._write_all(header, adb_info, sent)
                if data:
                    self._write_all(bytes(data), adb_info, sent)
        except BaseException as exc:
            if sent[0]:
                # Part of the packet went out: the phone reads the next bytes
                # as its rest - every stream is out of frame.
                self._out_of_step(exc)
            raise

    def _write_all(self, data: bytes, adb_info, sent: list) -> None:
        """*data* in bulk writes of WRITE_SLICE, each waiting WAIT_SLICE at
        most: a close, or an abort before the packet began, ends the write in
        between; *sent* counts the bytes that went out."""
        timeout = float(adb_info.transport_timeout_s or constants.DEFAULT_READ_TIMEOUT_S)
        deadline = time.monotonic() + timeout
        mine = getattr(adb_info, "local_id", None)
        view = memoryview(data)
        pos = 0
        while pos < len(view):
            if self._closed:
                raise ConnectionResetError("ADB: the connection is closed")
            if mine is not None and mine in self._aborted and not sent[0]:
                # Cancel before a byte of this packet went out: the stream
                # ends, the link stays in frame. A packet begun is finished
                # (a phone slow to take it, then fine); one the phone does
                # not take within the stream's time-out leaves the link out
                # of step - it is stuck for every stream then.
                raise StreamAborted(f"ADB stream {mine} aborted")
            left = deadline - time.monotonic()
            if left <= 0:
                raise exceptions.AdbTimeoutError(
                    f"ADB: the phone took {pos} of {len(view)} bytes in {timeout:.0f} s")
            piece = bytes(view[pos:pos + self.WRITE_SLICE])
            try:
                done = self._transport.bulk_write(piece, min(self.WAIT_SLICE, left))
            except Exception as exc:
                done = self._written_before(exc)
                if done is None:
                    raise
            if done is None:  # a transport that does not say: all of it
                done = len(piece)
            pos += int(done)
            sent[0] += int(done)

    @staticmethod
    def _written_before(exc: BaseException):
        """Bytes a bulk write that timed out had sent (0 for TCP), None for
        any other error."""
        if type(exc).__name__ == "TcpTimeoutException":
            return 0
        usb = _usb_timeout(exc)
        if usb is not None:
            return int(getattr(usb, "transferred", 0) or 0)
        return None

    # -- reading ---------------------------------------------------------------
    def _read_bytes_from_device(self, length, adb_info):
        timeout = adb_info.transport_timeout_s
        first = self._transport.bulk_read(length, timeout)
        if len(first) == length:
            return bytes(first)
        start = time.time()
        data = bytearray(first)
        while len(data) < length:
            more = self._transport.bulk_read(length - len(data), timeout)
            data += more
            if len(data) < length and time.time() - start > adb_info.read_timeout_s:
                raise exceptions.AdbTimeoutError(
                    f"Timeout: read {len(data)} of {length} bytes (transport_timeout_s = "
                    f"{timeout}, read_timeout_s = {adb_info.read_timeout_s})")
        return bytes(data)

    #: Seconds of one wait of the reader for the next header: it looks in
    #: between whether the connection was closed or its own stream aborted
    #: (closing a USB handle under a running transfer is not safe, so the
    #: close waits for the reader to come out).
    WAIT_SLICE = 1.0

    def _read_some(self, n: int, timeout):
        """Up to *n* bytes within *timeout*; b"" when none came (a quiet
        wait; USB hands over what a timed-out transfer received)."""
        try:
            return self._transport.bulk_read(n, timeout)
        except Exception as exc:
            if type(exc).__name__ == "TcpTimeoutException":
                return b""
            usb = _usb_timeout(exc)
            if usb is not None:
                return bytes(getattr(usb, "received", b"") or b"")
            raise

    def _read_header(self, adb_info, progress: list | None = None) -> bytes:
        """The next packet header, waited for in slices (WAIT_SLICE) up to
        the transport time-out; *progress* gets the bytes read so far."""
        total = adb_info.transport_timeout_s
        deadline = None if not total else time.monotonic() + float(total)
        buf = b""
        progress = progress if progress is not None else [0]
        mine = adb_info.local_id
        while len(buf) < constants.MESSAGE_SIZE:
            if not buf:
                if self._closed:
                    raise ConnectionResetError("ADB: the connection is closed")
                if (mine is not None and mine in self._aborted
                        and not getattr(adb_info, "closing", False)):
                    raise StreamAborted(f"ADB stream {mine} aborted")
            if deadline is None:
                wait = self.WAIT_SLICE
            else:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise exceptions.AdbTimeoutError(
                        f"Timeout: read {len(buf)} of {constants.MESSAGE_SIZE} bytes "
                        f"(transport_timeout_s = {total})")
                wait = min(self.WAIT_SLICE, left) if not buf else left
            got = self._read_some(constants.MESSAGE_SIZE - len(buf), wait)
            if got and not buf:
                # A packet has begun: its rest is the link's to bring, under
                # the link's time-out - not the reading stream's (a stream
                # closing in step reads with 2 s, others' packets with it).
                deadline = time.monotonic() + self._link_timeout(adb_info)
            buf += got
            progress[0] = len(buf)
        return buf

    #: Seconds the rest of a packet that has begun may take (at least): the
    #: connection's transport time-out (FastAdbDevice sets it).
    link_timeout = constants.DEFAULT_READ_TIMEOUT_S

    def _link_timeout(self, adb_info) -> float:
        own = float(adb_info.transport_timeout_s or 0)
        return max(own, float(self.link_timeout or 0))

    def _read_packet_from_device(self, adb_info):
        """One packet. Any error once a byte of it was read - a time-out in
        the middle, a command that does not exist, a length over the limit,
        a wrong sum - puts the link out of step (:meth:`_out_of_step`): its
        next bytes would be the rest of this packet, never read as a header."""
        progress = [0]
        try:
            return self._read_one_packet(adb_info, progress)
        except BaseException as exc:
            framing = isinstance(exc, (exceptions.InvalidCommandError,
                                       exceptions.InvalidResponseError,
                                       exceptions.InvalidChecksumError))
            if (progress[0] or framing) and not isinstance(exc, GeneratorExit):
                self._out_of_step(exc)
            raise

    def _read_one_packet(self, adb_info, progress: list):
        msg = self._read_header(adb_info, progress)
        cmd, arg0, arg1, data_length, data_checksum = unpack(msg)
        command = constants.WIRE_TO_ID.get(cmd)
        if not command:
            raise exceptions.InvalidCommandError(
                f"Unknown command: {cmd} (arg0 = {arg0}, arg1 = {arg1}, msg = {msg!r})")
        if data_length == 0:
            return command, arg0, arg1, b""
        if data_length > MAX_ADB_DATA or (self._maxdata_seen and data_length > self._maxdata_seen):
            raise exceptions.InvalidResponseError(f"a packet of {data_length} bytes (at most {MAX_ADB_DATA})")
        rest = self._link_timeout(adb_info)
        data = self._read_bytes_from_device(
            data_length, _AdbTransactionInfo(adb_info.local_id, adb_info.remote_id, rest, rest, None))
        if self.checksums and data_checksum and (sum(data) & 0xFFFFFFFF) != data_checksum:
            raise exceptions.InvalidChecksumError(
                f"Received checksum {sum(data) & 0xFFFFFFFF} != {data_checksum}")
        return command, arg0, arg1, data

    def _take(self, expected_cmds, adb_info, allow_zeros):
        """A filed packet for *adb_info* that is expected (others of its
        stream are dropped, as adb_shell does); ``_store_lock`` held."""
        store = self._packet_store
        find = store.find_allow_zeros if allow_zeros else store.find
        found = find(adb_info.remote_id, adb_info.local_id)
        while found:
            cmd, arg0, arg1, data = store.get(found[0], found[1])
            left = self._filed.get(arg1, 0) - len(data) - 24
            if left > 0:
                self._filed[arg1] = left
            else:
                self._filed.pop(arg1, None)
            if cmd in expected_cmds:
                return cmd, arg0, arg1, data
            found = find(adb_info.remote_id, adb_info.local_id)
        return None

    def read(self, expected_cmds, adb_info, allow_zeros=False):
        """The next packet of *expected_cmds* for the stream *adb_info*:
        from the store, or read from the link by whichever waiting thread
        is the reader; packets of other streams are filed for them."""
        deadline = time.monotonic() + float(adb_info.read_timeout_s or constants.DEFAULT_READ_TIMEOUT_S)
        mine = adb_info.local_id
        # Every read of an aborted stream ends but the wait for its CLSE.
        abortable = list(expected_cmds) != [constants.CLSE]
        adb_info.closing = not abortable
        while True:
            with self._cond:
                while True:
                    hit = self._take(expected_cmds, adb_info, allow_zeros)
                    if hit is not None:
                        return hit
                    if abortable and mine in self._aborted:
                        raise StreamAborted(f"ADB stream {mine} aborted")
                    if self._closed:
                        raise ConnectionResetError("ADB: the connection is closed")
                    if not self._reading:
                        self._reading = True
                        break
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise exceptions.AdbTimeoutError(
                            f"Never got one of the expected responses: {expected_cmds} "
                            f"(read_timeout_s = {adb_info.read_timeout_s})")
                    self._cond.wait(min(left, 1.0))
            try:
                cmd, arg0, arg1, data = self._read_packet_from_device(adb_info)
            except BaseException:
                self._leader_done()
                raise
            tell = flood = False
            with self._cond:
                self._reading = False
                if not adb_info.args_match(arg0, arg1, allow_zeros):
                    hit = None
                    if arg1 not in self._open_ids:
                        # No stream of the host has that id (never opened, or
                        # closed): dropped, and the phone told, as adb does.
                        tell = cmd in (constants.WRTE, constants.OKAY)
                    else:
                        filed = self._filed.get(arg1, 0) + len(data) + 24
                        if filed > self.FILED_MAX:
                            flood = True
                        else:
                            self._filed[arg1] = filed
                            self._packet_store.put(arg0, arg1, cmd, data)
                            if cmd == constants.CLSE:
                                self._open_ids.discard(arg1)
                else:
                    if cmd == constants.CLSE:
                        self._packet_store.clear(arg0, arg1)
                        self._open_ids.discard(arg1)
                        self._filed.pop(arg1, None)
                    hit = (cmd, arg0, arg1, data) if cmd in expected_cmds else None
                self._cond.notify_all()
                pending = self._close_pending
            if flood:
                exc = exceptions.InvalidResponseError(
                    f"ADB: the phone sent stream {arg1} more than flow control allows")
                self._out_of_step(exc)
                self._finish_close()
                raise exc
            if tell:
                self._tell_unknown(arg0)
            if pending:
                self._finish_close()
                raise ConnectionResetError("ADB: the connection is closed")
            if hit is not None:
                return hit
            if time.monotonic() > deadline:
                raise exceptions.AdbTimeoutError(
                    f"Never got one of the expected responses: {expected_cmds} "
                    f"(read_timeout_s = {adb_info.read_timeout_s})")

    #: The most bytes filed for one open stream that nobody reads yet: the
    #: phone sends one WRTE until its OKAY, so a few packets at most.
    FILED_MAX = 4 * 1024 * 1024 + 4096

    def _tell_unknown(self, remote: int) -> None:
        """CLSE for a stream of the phone the host has no stream for."""
        try:
            info = _AdbTransactionInfo(None, remote, 1.0, 1.0, None)
            self.send(AdbMessage(constants.CLSE, 0, remote), info)
        except Exception as exc:  # noqa: BLE001 - the phone hears of it on the next packet
            log.debug("ADB: CLSE for an unknown stream failed: %s", exc)

    def _leader_done(self) -> None:
        with self._cond:
            self._reading = False
            self._cond.notify_all()
            pending = self._close_pending
        if pending:
            self._finish_close()

    def _finish_close(self) -> None:
        with self._cond:
            if not self._close_pending or self._reading or self._writing:
                return
            self._close_pending = False
            self._packet_store.clear_all()
            self._filed.clear()
        try:
            self._transport.close()
        except Exception as exc:  # noqa: BLE001 - a dead link may refuse its close
            log.debug("ADB transport close raised: %s", exc)

    def abort(self, local_id: int) -> None:
        """End the reads of the stream *local_id* (Cancel of a transfer):
        they raise :class:`StreamAborted`; its CLSE still goes through."""
        with self._cond:
            self._aborted.add(local_id)
            self._aborted_at.setdefault(local_id, time.monotonic())
            self._cond.notify_all()

    def drop_id(self, local_id: int) -> None:
        """The host has no stream *local_id* (any more)."""
        with self._cond:
            self._open_ids.discard(local_id)
            self._filed.pop(local_id, None)

    def forget(self, local_id: int) -> None:
        with self._cond:
            self._aborted.discard(local_id)
            self._aborted_at.pop(local_id, None)


# --------------------------------------------------------------------------
# The device
# --------------------------------------------------------------------------


class _Sync:
    """One ``sync:`` stream of a :class:`FastAdbDevice`: requests buffered
    up to a WRTE of the phone's payload size, answers read as a byte
    stream."""

    def __init__(self, device: "FastAdbDevice", adb_info) -> None:
        self.device = device
        self.info = adb_info
        self.out = bytearray()
        self.buf = bytearray()
        self.pos = 0
        self.limit = max(1024, device._maxdata - 64)
        #: Bytes the phone sent on this stream.
        self.received = 0
        #: Past this many received bytes a WRTE is not acknowledged: the
        #: reader has what it wants and closes (no further WRTE is sent).
        self.ack_limit: int | None = None

    def request(self, sid: bytes, data: bytes = b"", size: int | None = None) -> None:
        msg = sid + struct.pack("<I", len(data) if size is None else size) + data
        if len(self.out) + len(msg) > self.limit:
            self.flush()
        while len(msg) > self.limit:  # a payload bigger than one WRTE (old phones: 4 KiB)
            self.out += msg[:self.limit]
            msg = msg[self.limit:]
            self.flush()
        self.out += msg

    def flush(self) -> None:
        if not self.out:
            return
        dev = self.device
        dev._io_manager.send(AdbMessage(constants.WRTE, self.info.local_id, self.info.remote_id,
                                        bytes(self.out)), self.info)
        self.out.clear()
        # The phone may answer earlier requests before it acknowledges this
        # WRTE (pipelined requests): its WRTEs are kept, never dropped.
        while True:
            cmd, data = dev._read_until([constants.OKAY, constants.WRTE, constants.CLSE], self.info)
            if cmd == constants.OKAY:
                return
            if cmd == constants.CLSE:
                self.info.closed = True
                raise exceptions.AdbCommandFailureException("ADB sync: the phone ended the stream")
            if len(self.buf) - self.pos + len(data) > SYNC_KEPT_MAX:
                raise exceptions.InvalidResponseError(
                    "ADB sync: more answer than the requests sent ask for, before the phone took them")
            self.buf += data

    def read(self, n: int) -> bytes:
        if self.out:
            self.flush()
        while len(self.buf) - self.pos < n:
            if self.pos:
                del self.buf[:self.pos]
                self.pos = 0
            cmd, _a0, _a1, data = self.device._io_manager.read([constants.WRTE, constants.CLSE],
                                                               self.info, allow_zeros=True)
            if cmd == constants.CLSE:
                self.info.closed = True
                raise exceptions.AdbCommandFailureException("ADB sync: the phone ended the stream")
            self.received += len(data)
            if self.ack_limit is None or self.received < self.ack_limit:
                self.device._okay(self.info)
            self.buf += data
        out = bytes(self.buf[self.pos:self.pos + n])
        self.pos += n
        return out

    def header(self) -> tuple[bytes, int]:
        sid, length = struct.unpack("<4sI", self.read(8))
        return sid, length

    def fail_text(self, length: int) -> str:
        if length > SYNC_FAIL_MAX:
            raise exceptions.InvalidResponseError(f"ADB sync: a FAIL of {length} bytes")
        return self.read(length).decode("utf-8", "replace")

    def close(self) -> None:
        if getattr(self.info, "closed", False):
            return
        self.info.closed = True
        self.device._clse(self.info)


class FastAdbDevice(AdbDevice):
    """adb_shell's AdbDevice on a :class:`FastIOManager` (see the module)."""

    def __init__(self, transport, default_transport_timeout_s=None, banner=None) -> None:
        super().__init__(transport, default_transport_timeout_s, banner)
        self._io_manager = FastIOManager(transport)
        if default_transport_timeout_s:
            self._io_manager.link_timeout = float(default_transport_timeout_s)
        self._kept_idle: list[KeptShell] = []
        self._kept_count = 0
        self._kept_lock = threading.Lock()

    # -- what the phone is ------------------------------------------------------
    @property
    def features(self) -> frozenset[str]:
        return self._io_manager.features

    @property
    def protocol_version(self) -> int:
        return self._io_manager.version

    @property
    def maxdata(self) -> int:
        return self._maxdata

    #: Streams of this device may run in several threads at once.
    multiplexed = True

    @property
    def available(self) -> bool:
        """Connected, and the link neither closed nor out of step."""
        return bool(self._available) and not self._io_manager._closed

    def close(self) -> None:
        with self._kept_lock:
            self._kept_idle.clear()
            self._kept_count = 0
        super().close()

    # -- streams -----------------------------------------------------------------
    def _open(self, destination, transport_timeout_s, read_timeout_s, timeout_s):
        """adb_shell's OPEN, with a refusal (CLSE) an error at once."""
        with self._local_id_lock:
            self._local_id += 1
            if self._local_id == 2**32:
                self._local_id = 1
            adb_info = _AdbTransactionInfo(self._local_id, None,
                                           self._get_transport_timeout_s(transport_timeout_s),
                                           read_timeout_s, timeout_s)
        self._io_manager.send(AdbMessage(constants.OPEN, adb_info.local_id, 0, destination + b"\0"),
                              adb_info)
        try:
            cmd, remote, _arg1, _data = self._io_manager.read([constants.OKAY, constants.CLSE],
                                                              adb_info, allow_zeros=True)
        except BaseException:
            # No stream: a late OKAY is a packet for an unknown id then.
            self._io_manager.drop_id(adb_info.local_id)
            raise
        if cmd == constants.CLSE:
            self._io_manager.drop_id(adb_info.local_id)
            raise ServiceRefused(f"ADB: the phone refused {destination[:40]!r}")
        adb_info.remote_id = remote
        return adb_info

    def _read_until(self, expected_cmds, adb_info):
        cmd, _a0, _a1, data = self._io_manager.read(expected_cmds, adb_info, allow_zeros=True)
        if cmd == constants.WRTE:
            self._okay(adb_info)
        return cmd, data

    def _filesync_read_buffered(self, size, adb_info, filesync_info):
        """adb_shell's, without slicing the whole buffer per message."""
        buf = filesync_info.recv_buffer
        pos = getattr(filesync_info, "pos", 0)
        while len(buf) - pos < size:
            if pos:
                del buf[:pos]
                pos = 0
            _cmd, data = self._read_until([constants.WRTE], adb_info)
            buf += data
        out = bytes(buf[pos:pos + size])
        filesync_info.pos = pos + size
        return bytearray(out)

    def abort(self, adb_info) -> None:
        """Cancel the stream *adb_info* (its reads end; see FastIOManager.abort)."""
        self._io_manager.abort(adb_info.local_id)

    def _sync(self, timeout: float, on_open=None) -> _Sync:
        info = self._open(b"sync:", timeout, timeout, None)
        if on_open is not None:
            on_open(info)
        return _Sync(self, info)

    def _end(self, sync: _Sync) -> None:
        try:
            sync.close()
        finally:
            self._io_manager.forget(sync.info.local_id)

    @contextlib.contextmanager
    def _closing(self, sync: _Sync):
        """The body's sync stream, closed at its end (CLSE, the phone's
        answer awaited). An exception of the body after which the stream
        closed properly gets ``adb_stream_closed`` True: the connection is
        in step and serves its other streams on (a sink that refused more
        bytes, Cancel, a FAIL)."""
        try:
            yield sync
        except BaseException as exc:
            try:
                self._end(sync)
            except Exception:  # noqa: BLE001 - the link itself is broken: the body's error counts
                raise exc from None
            _mark_closed(exc, not self._io_manager._closed)
            raise
        self._end(sync)

    # -- stat ----------------------------------------------------------------------
    def stat2(self, device_path: bytes, *, follow: bool = False, timeout: float = 30.0):
        """``(errno, mode, size, mtime)`` of *device_path* by the sync
        STA2 (*follow*) / LST2 request - None when the phone has no
        ``stat_v2`` (before Android 8)."""
        if "stat_v2" not in self.features:
            return None
        with self._closing(self._sync(timeout)) as sync:
            return self._stat2_on(sync, device_path, follow)

    def _stat2_on(self, sync: _Sync, device_path: bytes, follow: bool):
        sid = b"STA2" if follow else b"LST2"
        sync.request(sid, device_path)
        got = sync.read(4 + _STAT2.size)
        if got[:4] != sid:
            raise exceptions.InvalidResponseError(f"ADB sync: {got[:4]!r} for {sid!r}")
        err, _dev, _ino, mode, _nlink, _uid, _gid, size, _atime, mtime, _ctime = _STAT2.unpack(got[4:])
        return err, mode, size, mtime

    def stat_many(self, paths: list[bytes], *, follow: bool = False, timeout: float = 30.0,
                  on_open=None) -> list:
        """``(errno, mode, size, mtime)`` of each path (lstat; *follow*:
        stat), the requests pipelined in one sync stream; with no
        ``stat_v2`` the v1 STAT (it follows links, a 32-bit size, and errno
        ENOENT for mode 0)."""
        with self._closing(self._sync(timeout, on_open)) as sync:
            v2 = "stat_v2" in self.features
            for path in paths:
                sync.request((b"STA2" if follow else b"LST2") if v2 else b"STAT", path)
            want = (b"STA2" if follow else b"LST2") if v2 else b"STAT"
            out = []
            for _path in paths:
                sid = sync.read(4)
                if sid == b"FAIL":
                    # adbd refused (a path over its limit) and ends its sync
                    # service: this one and every one after it are errors.
                    (length,) = struct.unpack("<I", sync.read(4))
                    log.info("ADB stat: the phone refused: %s", sync.fail_text(length)[:200])
                    out.extend([(errno.EIO, 0, 0, 0)] * (len(paths) - len(out)))
                    return out  # its CLSE (and the phone's) by _closing
                if sid != want:
                    raise exceptions.InvalidResponseError(f"ADB sync: {sid!r} for {want!r}")
                if v2:
                    err, _d, _i, mode, _n, _u, _g, size, _a, mtime, _c = _STAT2.unpack(
                        sync.read(_STAT2.size))
                else:
                    mode, size, mtime = struct.unpack("<3I", sync.read(12))
                    err = 0 if mode else errno.ENOENT
                out.append((err, mode, size, mtime))
            return out

    # -- pull ------------------------------------------------------------------------
    def pull_file(self, device_path: bytes, sink, *, timeout: float = 30.0, on_stat=None,
                  limit: int | None = None, on_open=None) -> int:
        """Write *device_path* into *sink* (``write(bytes)``); the bytes
        written. *on_stat(mode, size)*: first the size (STA2, Android 8+;
        not called without it) - it may raise to refuse. *limit*: stop
        after that many bytes (the head of the file). *on_open(adb_info)*:
        the stream, for :meth:`abort`."""
        done = 0
        with self._closing(self._sync(timeout, on_open)) as sync:
            if on_stat is not None and "stat_v2" in self.features:
                err, mode, size, _mtime = self._stat2_on(sync, device_path, True)
                if not err:
                    on_stat(mode, size)
            sync.request(b"RECV", device_path)
            if limit is not None:
                # The WRTE that brings the last wanted byte is the last one.
                unread = len(sync.buf) - sync.pos
                sync.ack_limit = sync.received - unread + limit + 8 * (limit // 4096 + 2)
            while True:
                sid, length = sync.header()
                if sid == b"DATA":
                    if length > SYNC_DATA_MAX:
                        raise exceptions.InvalidResponseError(f"ADB sync: a DATA block of {length} bytes")
                    data = sync.read(length)
                    if limit is not None and done + len(data) >= limit:
                        sink.write(data[:limit - done])
                        done = limit
                        break
                    sink.write(data)
                    done += len(data)
                elif sid == b"DONE":
                    break
                elif sid == b"FAIL":
                    raise exceptions.AdbCommandFailureException(f"Command failed: {sync.fail_text(length)}")
                else:
                    raise exceptions.InvalidResponseError(f"ADB sync: {sid!r} in a RECV")
        return done

    def pull_many(self, entries: list[tuple[bytes, int]], *, timeout: float = 30.0,
                  on_open=None) -> dict:
        """The contents of small files ``{path: bytes}``: each ``(path, at
        most)`` asked for with RECV, the requests pipelined in one sync
        stream. A file that fails ends the phone's sync service: what
        follows is asked again in a new stream; a file over its bound ends
        the batch (it is left out, as every file not read in full)."""
        out: dict[bytes, bytes] = {}
        todo = list(entries)
        while todo:
            sync = self._sync(timeout, on_open)
            ended = False
            try:
                for path, _most in todo:
                    sync.request(b"RECV", path)
                while todo:
                    path, most = todo[0]
                    data = bytearray()
                    failed = False
                    while True:
                        sid, length = sync.header()
                        if sid == b"DATA":
                            if length > SYNC_DATA_MAX:
                                raise exceptions.InvalidResponseError("ADB sync: a DATA block too big")
                            data += sync.read(length)
                            if len(data) > most:
                                return out  # grew since its listing: the rest on its own
                        elif sid == b"DONE":
                            break
                        elif sid == b"FAIL":
                            sync.fail_text(length)
                            failed = True
                            break
                        else:
                            raise exceptions.InvalidResponseError(f"ADB sync: {sid!r} in a RECV")
                    todo.pop(0)
                    if failed:
                        ended = True  # adbd ends the service after a FAIL
                        break
                    out[path] = bytes(data)
            finally:
                if ended:
                    sync.info.closed = True  # the phone closes it; drained below
                    try:
                        self._read_until([constants.CLSE], sync.info)
                    except Exception:  # noqa: BLE001 - it went already
                        pass
                    self._io_manager.forget(sync.info.local_id)
                    self._clse_quietly(sync.info)
                else:
                    self._end(sync)
        return out

    def _clse_quietly(self, adb_info) -> None:
        try:
            self._io_manager.send(AdbMessage(constants.CLSE, adb_info.local_id, adb_info.remote_id),
                                  adb_info)
        except Exception:  # noqa: BLE001
            pass

    # -- push --------------------------------------------------------------------------
    def push_file(self, source, device_path: bytes, *, mode: int, mtime: int = 0,
                  timeout: float = 30.0, on_open=None) -> None:
        """Send the open file *source* (``read(n)``) to *device_path* with
        *mode*; the phone stamps it with *mtime* (0: now)."""
        with self._closing(self._sync(timeout, on_open)) as sync:
            self._send_on(sync, source, device_path, mode, mtime)
            self._push_answer(sync)

    def _send_on(self, sync: _Sync, source, device_path: bytes, mode: int, mtime: int) -> None:
        sync.request(b"SEND", device_path + b",%d" % int(mode))
        chunk = min(SYNC_DATA_MAX, max(1024, self._maxdata // 2))
        while True:
            data = source.read(chunk)
            if not data:
                break
            sync.request(b"DATA", data)
        sync.request(b"DONE", size=int(mtime or time.time()) & 0xFFFFFFFF)

    @staticmethod
    def _push_answer(sync: _Sync) -> None:
        sid, length = sync.header()
        if sid == b"OKAY":
            return
        if sid == b"FAIL":
            raise exceptions.PushFailedError(sync.fail_text(length))
        raise exceptions.InvalidResponseError(f"ADB sync: {sid!r} after a SEND")

    def push_many(self, items: list[tuple[bytes, bytes, int]], *, timeout: float = 30.0,
                  on_open=None) -> list:
        """Send small files ``(device_path, data, mode)`` pipelined in one
        sync stream; per item None (written) or the error. After a FAIL the
        phone ends the stream: the files after it go in a new one."""
        import io

        results: list = [None] * len(items)
        start = 0
        while start < len(items):
            sync = self._sync(timeout, on_open)
            ended = False
            try:
                for path, data, mode in items[start:]:
                    self._send_on(sync, io.BytesIO(data), path, mode, 0)
                sync.flush()
                while start < len(items):
                    i = start
                    start += 1
                    try:
                        self._push_answer(sync)
                    except exceptions.PushFailedError as exc:
                        results[i] = exc
                        ended = True
                        break
            finally:
                if ended:
                    sync.info.closed = True
                    try:
                        self._read_until([constants.CLSE], sync.info)
                    except Exception:  # noqa: BLE001
                        pass
                    self._clse_quietly(sync.info)
                    self._io_manager.forget(sync.info.local_id)
                else:
                    self._end(sync)
        return results

    # -- shells --------------------------------------------------------------------------
    #: The most kept shells of one connection (each is one idle ``sh``).
    KEPT_MAX = 4
    #: Kept shells do not work on this phone (its ``shell:`` reads no stdin).
    kept_off = False
    #: Kept shells that could not start (their probe did not answer); at
    #: KEPT_FAILURES_MAX they are off for the connection.
    _kept_failures = 0
    KEPT_FAILURES_MAX = 2

    @contextlib.contextmanager
    def kept_shell(self, timeout: float):
        """An idle kept shell of this connection for one command, started
        when none is idle (at most :attr:`KEPT_MAX`) - None when the phone
        has none (``shell_v2``: Android 7+, whose ``shell:`` runs without a
        terminal), they are off, all are busy, or one cannot start."""
        shell = None
        start = False
        if "shell_v2" in self.features and not self.kept_off:
            with self._kept_lock:
                while self._kept_idle and shell is None:
                    candidate = self._kept_idle.pop()
                    if candidate.alive:
                        shell = candidate
                    else:
                        self._kept_count -= 1
                if shell is None and self._kept_count < self.KEPT_MAX:
                    self._kept_count += 1
                    start = True
        if start:
            try:
                shell = KeptShell(self, timeout)
            except Exception as exc:
                with self._kept_lock:
                    self._kept_count -= 1
                if getattr(exc, "adb_out_of_step", False) or not self.available:
                    raise
                # This command takes a shell: stream of its own. The phone
                # refuses shell:sh, or its shell ends at once: never again on
                # this connection; a probe that did not answer (a phone busy
                # right after its boot) is tried again with a later command,
                # and only a second such failure turns kept shells off.
                refused = isinstance(exc, (ServiceRefused, KeptShellEnded))
                with self._kept_lock:
                    self._kept_failures += 1
                    off = refused or self._kept_failures >= self.KEPT_FAILURES_MAX
                    if off:
                        self.kept_off = True
                log.info("ADB: no kept shell (%s: %s)%s", type(exc).__name__, exc,
                         "; a shell per command from now on" if off else "; tried again later")
                shell = None
        try:
            yield shell
        finally:
            if shell is not None:
                with self._kept_lock:
                    if shell.alive and self._available:
                        self._kept_idle.append(shell)
                    else:
                        self._kept_count -= 1


class KeptShell:
    """One ``sh`` on the phone that reads command lines from its stdin
    (``shell:sh``, no terminal: Android 7+).

    Each command goes as one line ``( COMMAND ) </dev/null 2>&1; printf
    '%s%s\\n' AXSH TAG`` and its answer is what comes before ``AXSH<TAG>``
    and a line feed at the end of the stream: TAG is 128 random bits, new
    for every command, so no file name or text can end an answer early, and
    the end mark is not in the line itself (an echo of it would not match).
    The subshell keeps ``cd``, variables and ``exit`` of a command from the
    next one; stdin is /dev/null, so a command never reads the next line.

    Not for any command: a command that leaves a job in the background
    writing to its output would write into the next answer, and a line
    with an unbalanced quote would swallow the end mark. axross's own
    commands (built with shlex.quote) and ``sh -c QUOTED`` lines with
    ``| cat`` after them (core.adb_client) are safe; anything else takes
    a fresh ``shell:`` stream. A command that does not end in time, or a
    shell that ends, drops the kept shell (the next one starts anew)."""

    def __init__(self, device: FastAdbDevice, timeout: float) -> None:
        self.device = device
        self.info = device._open(b"shell:sh", timeout, timeout, None)
        self.alive = True
        self.busy = threading.Lock()
        #: Commands this shell finished.
        self.completed = 0
        # One empty command first: a shell:sh that takes its input and never
        # runs it fails here (and the device gives up on kept shells),
        # never a command of the caller's.
        wait = min(float(timeout or 5.0), self.PROBE_TIMEOUT)
        deadline = time.monotonic() + wait
        try:
            # The deadline is wall clock, looked at on every packet (run()
            # yields one per packet): a phone that trickles its answer a byte
            # at a time is a probe that did not answer, too.
            for _chunk in self.run(b"true", timeout=wait):
                if time.monotonic() > deadline:
                    raise exceptions.AdbTimeoutError(
                        f"ADB kept shell: its first command did not end within {wait:.0f} s")
        except BaseException:
            self.close()
            raise

    #: Seconds the first, empty command of a new kept shell may take.
    PROBE_TIMEOUT = 5.0

    #: The shell's stream was closed in step after the last command broke
    #: off (its CLSE answered): the connection is fine for the others.
    drained = False

    def close(self, *, drain: bool = True) -> None:
        """End the shell: CLSE, and (*drain*) the phone's CLSE awaited, its
        last packets read meanwhile so none is left filed."""
        if not self.alive:
            return
        self.alive = False
        if drain:
            self.drained = _drain(self.device, self.info)
        else:
            self.device._clse_quietly(self.info)

    def run(self, command: bytes, *, timeout: float):
        """The answer of *command*, chunk by chunk (a generator). Leaving it
        before its end drops this shell."""
        if not self.busy.acquire(blocking=False):
            raise RuntimeError("ADB kept shell: two commands at once")
        finished = False
        held = b""
        answered = False
        try:
            self.info.transport_timeout_s = timeout
            self.info.read_timeout_s = timeout
            tag = secrets.token_hex(16).encode()
            mark = b"AXSH" + tag + b"\n"
            line = b"( " + command + b" ) </dev/null 2>&1; printf '%s%s\\n' AXSH " + tag + b"\n"
            dev = self.device
            limit = max(1024, dev._maxdata)
            early: list[tuple[bytes, bytes]] = []
            early_bytes = 0
            for start in range(0, len(line), limit):
                dev._io_manager.send(AdbMessage(constants.WRTE, self.info.local_id,
                                                self.info.remote_id, line[start:start + limit]),
                                     self.info)
                while True:  # an answer before the OKAY is kept
                    cmd, data = dev._read_until([constants.OKAY, constants.WRTE, constants.CLSE],
                                                self.info)
                    if cmd == constants.OKAY:
                        break
                    early.append((cmd, data))
                    early_bytes += len(data)
                    if early_bytes > EARLY_MAX:
                        raise exceptions.InvalidResponseError(
                            "ADB kept shell: an answer of more than 8 MiB before its line was taken")
                    if cmd == constants.CLSE:
                        break
                if early and early[-1][0] == constants.CLSE:
                    break
            held = b""
            answered = False
            while True:
                if early:
                    cmd, data = early.pop(0)
                else:
                    cmd, data = dev._read_until([constants.WRTE, constants.CLSE], self.info)
                if cmd == constants.CLSE:
                    self.alive = False
                    self.device._clse_quietly(self.info)
                    ended = KeptShellEnded("ADB: the kept shell ended before the command did")
                    # Its first command, and not a byte of answer: the shell
                    # never read it (a phone whose shell: has no stdin).
                    ended.never_ran = self.completed == 0 and not held and not answered
                    raise ended
                held += data
                if held.endswith(mark):
                    out = held[:-len(mark)]
                    finished = True
                    self.completed += 1
                    if out:
                        yield out
                    return
                keep = len(mark) - 1
                if len(held) > keep:
                    answered = True
                    yield held[:-keep]
                    held = held[-keep:]
                else:
                    # Nothing to hand on yet (the end mark may be on its way):
                    # the caller still sees every packet, so its deadline
                    # holds against a phone that trickles a byte at a time.
                    yield b""
        except BaseException as exc:
            if not finished and self.alive:
                self.close()
                _mark_closed(exc, self.drained)
            raise
        finally:
            self.busy.release()


class ShellStream:
    """One ``shell:`` stream of its own (a command of the user's, or a phone
    without kept shells). Broken off - a time-out, an answer too long, the
    caller leaving - it is closed in step (CLSE, the phone's answer
    awaited) and :attr:`drained` says so: the connection is fine for the
    other streams."""

    def __init__(self, device: FastAdbDevice, command: bytes, timeout: float) -> None:
        self.device = device
        self.info = device._open(b"shell:" + command, timeout, timeout, None)
        self.drained = False
        self._ended = False

    def run(self):
        dev = self.device
        try:
            while True:
                cmd, data = dev._read_until([constants.WRTE, constants.CLSE], self.info)
                if cmd == constants.CLSE:
                    self._ended = True
                    dev._clse_quietly(self.info)
                    return
                yield data
        except BaseException as exc:
            if not self._ended:
                self._ended = True
                self.drained = _drain(dev, self.info)
                _mark_closed(exc, self.drained)
            raise


#: The most answer bytes a kept shell keeps before the phone took its line.
EARLY_MAX = 8 * 1024 * 1024


#: Seconds a stream's close waits for the phone's CLSE at most.
DRAIN_MAX_S = 8.0


def _drain(device: FastAdbDevice, info) -> bool:
    """CLSE for the stream *info* and the phone's CLSE awaited (2 s of
    silence at most), what comes meanwhile dropped: True when it closed in
    step."""
    io = device._io_manager
    if io._closed:
        return False
    # 2 s of silence end the wait (a dead link); while the link brings
    # packets - another stream's big one ahead of the phone's CLSE on a slow
    # link - it may take the link's time-out.
    info.transport_timeout_s = 2.0
    # ... but at most DRAIN_MAX_S in all: a phone that trickles packets and
    # never answers our CLSE held a 3 s command for the link's 30 s (a packet
    # begun is still read to its end under the link's time-out).
    info.read_timeout_s = min(DRAIN_MAX_S, max(2.0, float(io.link_timeout or 0)))
    try:
        device._clse(info)
    except Exception as exc:  # noqa: BLE001 - the link is gone or out of step
        log.debug("ADB: closing stream %s in step failed: %s", info.local_id, exc)
        return False
    finally:
        io.forget(info.local_id)
    return not io._closed


def _mark_closed(exc: BaseException, drained: bool) -> None:
    """The stream of *exc* was closed in step: core.adb_client keeps the
    connection for the other streams (not for a link out of step)."""
    if drained and not isinstance(exc, GeneratorExit) and not getattr(exc, "adb_out_of_step", False):
        try:
            exc.adb_stream_closed = True
        except AttributeError:
            pass


# --------------------------------------------------------------------------
# Transports
# --------------------------------------------------------------------------


class ClosedAwareTcpTransport(TcpTransport):
    """adb_shell's TcpTransport, except that a connection the device closed
    is a ConnectionResetError at once (``recv()`` returning b"" made
    adb_shell loop until its read time-out at full CPU), TCP_NODELAY, one
    write per packet, :meth:`wake`, and an optional address family."""

    one_write = True

    def __init__(self, host, port, address_family=None, lost=ConnectionResetError) -> None:
        super().__init__(host, port)
        self._family = address_family
        self._lost = lost

    def connect(self, transport_timeout_s):
        family = {"ipv4": socket.AF_INET, "ipv6": socket.AF_INET6}.get(self._family or "")
        if family is None:
            super().connect(transport_timeout_s)
        else:
            import adb_shell.transport.tcp_transport as module

            last: OSError | None = None
            for *_rest, address in socket.getaddrinfo(self._host, self._port, family, socket.SOCK_STREAM):
                try:
                    self._connection = module.socket.create_connection(address[:2],
                                                                       timeout=transport_timeout_s)
                    break
                except OSError as exc:
                    last = exc
            else:
                raise last or OSError(f"no {self._family} address for {self._host}")
            if transport_timeout_s:
                self._connection.setblocking(False)
        try:
            self._connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except (OSError, AttributeError):
            pass

    def bulk_read(self, numbytes, transport_timeout_s):
        if self._connection is None:
            raise self._lost(f"the connection to {self._host}:{self._port} is closed")
        data = super().bulk_read(numbytes, transport_timeout_s)
        if numbytes and not data:
            raise self._lost(f"the device {self._host}:{self._port} closed the connection")
        return data

    def bulk_write(self, data, transport_timeout_s):
        if self._connection is None:
            raise self._lost(f"the connection to {self._host}:{self._port} is closed")
        return super().bulk_write(data, transport_timeout_s)

    def wake(self) -> None:
        """End a read that waits (another thread closes the connection)."""
        conn = self._connection
        if conn is not None:
            conn.shutdown(socket.SHUT_RDWR)


def mode_is_regular(mode: int) -> bool:
    return stat.S_ISREG(mode)


__all__ = ["ClosedAwareTcpTransport", "FastAdbDevice", "FastIOManager", "KeptShell", "ServiceRefused",
           "StreamAborted", "KeptShellEnded", "VERSION", "MAX_ADB_DATA", "SYNC_DATA_MAX",
           "mode_is_regular"]
