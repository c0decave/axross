"""The companion protocol's client: axross's end of the connection to
axross-android-companion on the phone (its docs/PROTOCOL.md, version 2, is
the definition this follows).

* **Frames** (section 2): ``u32 BE length`` (the kind byte and the payload,
  1 .. 16 MiB), a kind byte - ``0x01`` a JSON object, ``0x02`` a blob chunk
  (``u32 BE blob id``, ``u8 flags`` with bit 0 LAST, data). A blob comes
  complete before the JSON that refers to it as ``{"blob", "size",
  "mime"}``. A length out of bounds or an unknown kind breaks the stream.
* **Requests / responses / events** (section 3): ``{"id", "method",
  "params"}`` -> ``{"id", "ok", "result" | "error"}``; ``{"event",
  "data"}``. Up to 8 in flight (more wait here, never ``busy``).
* **Handshake** (section 4): ``hello`` first, with the versions spoken, a
  fresh client nonce and the id of the token axross started the service
  with (``am start-foreground-service ... --es token``: only the shell can,
  the service is guarded by DUMP). The companion proves it knows the token
  (an HMAC-SHA256 over both nonces); an answer without that proof is not
  the companion - another app holding its socket name - and nothing is
  sent to it (:class:`CompanionImpostor`). Then ``auth`` proves axross
  knows it too. The answer's capabilities, limits and permissions are kept
  (:attr:`CompanionClient.hello`).
* **Time-outs**: every request has one (:class:`CompanionTimeout`); a
  ``ping`` every :data:`KEEPALIVE` seconds of quiet finds a dead link.
* **Reconnect**: a broken stream fails the requests in flight with
  :class:`ConnectionLost`, then **one** reconnect loop (never two) connects
  again with a growing pause (``state`` events: ``reconnecting``, and
  ``connected`` only after a whole handshake), says ``hello`` and
  subscribes again - until :meth:`CompanionClient.close`. A stream that
  dies during a handshake fails that handshake; it starts no loop of its
  own.
* **Was it sent?** Every exception out of a request says whether the
  request was written (``written``): a request cancelled or refused before
  that never reached the phone; one whose answer was lost may have done
  its work there (a send: core.messages_adb asks ``sms.status``).

The stream comes from a factory (core.adb_stream through the ADB session:
``localabstract:axross-companion``); the tests pass a socket pair to a
fake companion (tests/fake_companion.py).

What passes here is personal data. Nothing is logged but method names,
error codes, sizes and counts; an error's ``message`` (the companion's, for
people) is kept, the request's parameters never.
"""

from __future__ import annotations

import hashlib
import hmac
import itertools
import json
import logging
import re
import secrets
import struct
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

log = logging.getLogger(__name__)

PROTOCOL_VERSIONS = (2,)
SOCKET_NAME = "axross-companion"
DESTINATION = f"localabstract:{SOCKET_NAME}"

KIND_JSON = 0x01
KIND_BLOB = 0x02
FLAG_LAST = 0x01
MAX_FRAME = 16 * 1024 * 1024
#: The most a JSON frame from us may hold (the companion's max_request_json).
MAX_REQUEST_JSON = 4 * 1024 * 1024
#: One blob from the companion at most, and all incomplete and unclaimed
#: blobs together.
MAX_BLOB = 64 * 1024 * 1024
MAX_BLOBS = 160 * 1024 * 1024
MAX_IN_FLIGHT = 8

#: Seconds: a request's default time-out, the handshake's, a quiet link's
#: keep-alive ping, and the longest pause between two reconnects.
REQUEST_TIMEOUT = 30.0
HELLO_TIMEOUT = 10.0
KEEPALIVE = 20.0
MAX_BACKOFF = 15.0
#: Seconds one read waits before the reader looks whether it should stop.
READ_POLL = 0.5


class CompanionError(OSError):
    """The companion answered a request with an error: *code* is the
    protocol's (``permission_denied``, ``not_default_sms_app``, ...),
    *message* its text for people (never message text or numbers)."""

    def __init__(self, code: str, message: str = "", data: dict | None = None) -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.message = message
        self.data = data or {}


class ConnectionLost(ConnectionResetError):
    """The stream to the companion broke (the request may or may not have
    been done)."""


class CompanionTimeout(TimeoutError):
    """No answer within the request's time."""


class ProtocolError(ConnectionError):
    """The companion broke the framing (the stream is dropped)."""


class CompanionImpostor(OSError):
    """What answers on the companion's socket could not prove it knows the
    token axross started the companion with: another app holds the socket
    name. Nothing is sent to it, and the client does not connect again."""


class RequestCancelled(InterruptedError):
    """The caller stopped the request; ``written`` says whether it had gone
    to the phone already."""


_HEX64 = re.compile(r"[0-9a-f]{64}")
AUTH_LABEL = "axross-companion-2"


def new_token() -> str:
    """A token for the companion's service: 32 random bytes as hex."""
    return secrets.token_hex(32)


def token_id(token: str) -> str:
    """The name of *token* the hello carries (it does not tell the token)."""
    return hashlib.sha256(token.encode("ascii")).hexdigest()[:32]


def proof(token: str, side: str, first: str, second: str) -> str:
    """HMAC-SHA256 with *token* over ``axross-companion-2 SIDE FIRST SECOND``."""
    message = f"{AUTH_LABEL} {side} {first} {second}".encode("ascii")
    return hmac.new(token.encode("ascii"), message, hashlib.sha256).hexdigest()


def _written(exc: BaseException, written: bool) -> BaseException:
    try:
        exc.written = written  # type: ignore[attr-defined]
    except AttributeError:
        pass
    return exc


@dataclass
class Hello:
    protocol: int
    app_version: str
    app_version_code: int
    package: str
    android: dict
    capabilities: frozenset
    limits: dict
    permissions: dict
    default_sms_app: bool
    #: Protocol 2's revision (companion 0.1.2: 1; 0 before).
    revision: int = 0
    #: The companion's store of sends (``sends.store``, revision 1): it
    #: names the sends the companion remembers for *sends_keep_ms* across
    #: its runs - "" when it keeps none (a "not found" proves nothing then).
    sends_store: str = ""
    sends_keep_ms: int = 0
    #: revision 2: the id the next accepted send gets, and the highest id
    #: the store ever dropped (expiry, its cap) - a clock-free proof that a
    #: send of this session, if accepted, is still known (N3-M3); -1 unknown.
    sends_next_id: int = -1
    sends_dropped_through: int = -1


@dataclass
class _Pending:
    event: threading.Event = field(default_factory=threading.Event)
    reply: dict | None = None
    error: BaseException | None = None


_HEX32 = re.compile(r"[0-9a-f]{32}")


def _sends_of(raw) -> dict:
    """hello's ``sends`` (revision 1): the store's id and how long it keeps
    a send - both or nothing."""
    if not isinstance(raw, dict):
        return {}
    store, keep = raw.get("store"), raw.get("keep_ms")
    if not (isinstance(store, str) and _HEX32.fullmatch(store) and type(keep) is int and keep > 0):
        return {}
    out = {"sends_store": store, "sends_keep_ms": keep}
    nxt, dropped = raw.get("next_id"), raw.get("dropped_through")
    if type(nxt) is int and type(dropped) is int and nxt >= 1 and 0 <= dropped < 2 ** 63:
        out.update(sends_next_id=nxt, sends_dropped_through=dropped)
    return out


def encode_json(obj: dict) -> bytes:
    payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return struct.pack(">IB", len(payload) + 1, KIND_JSON) + payload


def encode_blob(blob: int, data: bytes, *, last: bool = True) -> bytes:
    body = struct.pack(">IB", blob, FLAG_LAST if last else 0) + bytes(data)
    return struct.pack(">IB", len(body) + 1, KIND_BLOB) + body


class FrameReader:
    """Frames out of a byte stream: feed bytes, take ``(kind, payload)``."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, data: bytes) -> None:
        self._buf += data

    def frames(self):
        while len(self._buf) >= 5:
            length, kind = struct.unpack_from(">IB", self._buf)
            if not 1 <= length <= MAX_FRAME:
                raise ProtocolError(f"a frame of {length} bytes")
            if kind not in (KIND_JSON, KIND_BLOB):
                raise ProtocolError(f"a frame of the unknown kind {kind}")
            if len(self._buf) < 4 + length:
                return
            payload = bytes(self._buf[5:4 + length])
            del self._buf[:4 + length]
            yield kind, payload


def parse_blob(payload: bytes) -> tuple[int, int, bytes]:
    """``(blob id, flags, data)`` of a blob chunk's payload; ProtocolError
    for one shorter than its header, an id 0, or flags other than LAST."""
    if len(payload) < 5:
        raise ProtocolError("a blob chunk without its header")
    blob, flags = struct.unpack_from(">IB", payload)
    if blob < 1 or flags & ~FLAG_LAST:
        raise ProtocolError("a blob chunk with a bad id or flags")
    return blob, flags, payload[5:]


def _depth_ok(value, depth: int = 0) -> bool:
    if depth > 40:
        return False
    if isinstance(value, dict):
        return all(_depth_ok(v, depth + 1) for v in value.values())
    if isinstance(value, list):
        return all(_depth_ok(v, depth + 1) for v in value)
    return True


class CompanionClient:
    """One connection to the companion of one phone (see the module).

    *open_stream()* gives a new stream (core.adb_stream.Stream: ``read(n,
    timeout)``, ``write(data)``, ``close()``); *on_event(name, data)* is
    called on the reader thread for every event and for the client's own
    ``state`` changes (``{"state": "reconnecting" | "connected" | "lost"}``).
    *events* are subscribed after every hello."""

    def __init__(self, open_stream: Callable[[], object], *, token: str = "",
                 client_version: str = "",
                 on_event: Callable[[str, dict], None] | None = None,
                 events: tuple[str, ...] = (), reconnect: bool = True,
                 request_timeout: float = REQUEST_TIMEOUT, keepalive: float = KEEPALIVE) -> None:
        if not _HEX64.fullmatch(token or ""):
            raise ValueError("the companion's token: 64 lowercase hex characters")
        self._token = token
        self._open_stream = open_stream
        self._client_version = client_version
        self._on_event = on_event
        self._events = tuple(events)
        self._reconnect = reconnect
        self.request_timeout = request_timeout
        self.keepalive = keepalive
        self.hello: Hello | None = None
        self._stream = None
        self._generation = 0
        self._ids = itertools.count(1)
        self._pending: dict[int, _Pending] = {}
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(MAX_IN_FLIGHT)
        self._blobs: dict[int, bytearray] = {}
        self._done_blobs: dict[int, bytes] = {}
        self._blob_bytes = 0
        self._closed = threading.Event()
        self._connected = threading.Event()
        self._last_heard = time.monotonic()
        self._reader: threading.Thread | None = None
        self._ever_connected = False
        #: A reconnect loop runs (one at a time).
        self._reconnecting = False
        #: The error code the last handshake ended with ("" after a good one):
        #: ``unknown_token`` tells the stream's opener to give the token again.
        self.last_error = ""

    # -- life ---------------------------------------------------------------

    @property
    def connected(self) -> bool:
        return self._connected.is_set() and not self._closed.is_set()

    def connect(self, timeout: float = HELLO_TIMEOUT) -> Hello:
        """Open the stream and say hello (blocking). ConnectionRefusedError
        when nothing listens (the companion is not running), CompanionError
        ``unsupported_protocol`` for a companion too new or too old."""
        if self._closed.is_set():
            raise ConnectionLost("the connection is closed")
        self._attach(self._open_stream())
        try:
            return self._handshake(timeout)
        except BaseException:
            self._drop_stream()
            raise

    def _attach(self, stream) -> None:
        self._drop_stream()   # (an earlier one is closed, never left to its reader)
        with self._lock:
            self._stream = stream
            self._generation += 1
            generation = self._generation
            self._blobs.clear()
            self._done_blobs.clear()
            self._blob_bytes = 0
        self._last_heard = time.monotonic()
        self._reader = threading.Thread(target=self._read_loop, args=(stream, generation),
                                        name="companion-reader", daemon=True)
        self._reader.start()

    def _handshake(self, timeout: float) -> Hello:
        generation = self._generation
        nonce = secrets.token_hex(32)
        result = self._request_now("hello", {"protocols": list(PROTOCOL_VERSIONS), "client": "axross",
                                             "client_version": self._client_version[:64],
                                             "client_nonce": nonce,
                                             "token_id": token_id(self._token)}, timeout)
        version = result.get("protocol")
        if type(version) is not int or version not in PROTOCOL_VERSIONS:
            raise CompanionError("unsupported_protocol", "the companion chose a version not spoken here")
        auth = result.get("auth") if isinstance(result.get("auth"), dict) else {}
        theirs = auth.get("companion_nonce")
        shown = auth.get("proof")
        if not (isinstance(theirs, str) and _HEX64.fullmatch(theirs) and isinstance(shown, str)
                and _HEX64.fullmatch(shown)   # (compare_digest raises on non-ASCII text)
                and hmac.compare_digest(shown, proof(self._token, "companion", nonce, theirs))):
            log.warning("companion: what answers on its socket did not prove the token")
            self._drop_stream()
            raise CompanionImpostor("what answers on the companion's socket did not prove it "
                                    "knows axross's token")
        self._request_now("auth", {"proof": proof(self._token, "client", theirs, nonce)}, timeout)
        caps = result.get("capabilities")
        self.hello = Hello(
            protocol=result["protocol"],
            app_version=str(result.get("app_version") or "")[:64],
            app_version_code=result.get("app_version_code") if type(result.get("app_version_code"))
            is int else 0,
            package=str(result.get("package") or "")[:200],
            android=result.get("android") if isinstance(result.get("android"), dict) else {},
            capabilities=frozenset(c for c in caps if isinstance(c, str)) if isinstance(caps, list)
            else frozenset(),
            limits=result.get("limits") if isinstance(result.get("limits"), dict) else {},
            permissions={k: v is True for k, v in (result.get("permissions") or {}).items()}
            if isinstance(result.get("permissions"), dict) else {},
            default_sms_app=result.get("default_sms_app") is True,
            revision=result.get("revision") if type(result.get("revision")) is int else 0,
            **_sends_of(result.get("sends")))
        if self._events and "subscribe" in self.hello.capabilities:
            self._request_now("subscribe", {"events": list(self._events)}, timeout)
        with self._lock:
            if self._stream is None or generation != self._generation:
                # (it broke right after the answer: the reader has said so)
                raise ConnectionLost("the stream broke during the handshake")
            self._connected.set()
        self._ever_connected = True
        log.info("companion connected (protocol %d, app %s)", self.hello.protocol,
                 self.hello.app_version)
        return self.hello

    def close(self) -> None:
        """Stop for good: the stream closed, every waiting request fails."""
        self._closed.set()
        self._connected.clear()
        self._drop_stream()
        self._fail_pending(ConnectionLost("the connection was closed"))

    def _drop_stream(self) -> None:
        with self._lock:
            stream, self._stream = self._stream, None
            self._generation += 1
        if stream is not None:
            try:
                stream.close()
            except Exception:  # noqa: BLE001 - closing never fails
                pass

    def _fail_pending(self, error: BaseException) -> None:
        with self._lock:
            pending, self._pending = self._pending, {}
        for entry in pending.values():
            if entry.event.is_set():
                continue   # answered before the stream broke: the answer stands
            entry.error = error
            entry.event.set()

    # -- writing ------------------------------------------------------------

    def _write(self, data: bytes) -> None:
        """*data* to the companion. A ConnectionLost says ``written``: False
        only when nothing was handed to the stream (none was there); a write
        that failed half-way, or after its bytes went (adb's CLSE beat its
        OKAY, no OKAY in time), may have reached the phone (N-H2)."""
        with self._lock:
            stream, generation = self._stream, self._generation
        if stream is None:
            raise _written(ConnectionLost("not connected to the companion"), False)
        with self._write_lock:
            with self._lock:
                gone = self._stream is not stream
            if gone:
                raise _written(ConnectionLost("the stream broke before the write"), False)
            try:
                stream.write(data)
                return
            except (OSError, ValueError) as exc:
                error = ConnectionLost(f"the stream broke ({type(exc).__name__})")
                cause = exc
        # (a write that failed broke the stream: no next request goes to it
        # while its reader has not noticed yet)
        self._lost(error, generation)
        raise _written(error, True) from cause

    def send_blob(self, blob: int, data: bytes, chunk: int = 1024 * 1024) -> None:
        """A blob to the companion (none of version 1's methods takes one)."""
        data = bytes(data)
        for start in range(0, max(1, len(data)), chunk):
            piece = data[start:start + chunk]
            self._write(encode_blob(blob, piece, last=start + chunk >= len(data)))

    # -- requests -----------------------------------------------------------

    def request(self, method: str, params: dict | None = None, timeout: float | None = None,
                cancel: Callable[[], bool] | None = None) -> dict:
        """The ``result`` of *method* (blocking): CompanionError for an
        error answer, CompanionTimeout, ConnectionLost. While a reconnect
        runs, the request waits for it (within its time-out)."""
        wait = self.request_timeout if timeout is None else timeout
        deadline = time.monotonic() + wait
        while not self._connected.is_set():
            if self._closed.is_set():
                raise _written(ConnectionLost("the connection is closed"), False)
            left = deadline - time.monotonic()
            if left <= 0:
                raise _written(CompanionTimeout(f"{method}: the companion is not connected"), False)
            if cancel is not None and cancel():
                raise _written(RequestCancelled("cancelled"), False)
            self._connected.wait(min(left, 0.2))
        return self._request_now(method, params, max(0.1, deadline - time.monotonic()), cancel)

    def _request_now(self, method: str, params, timeout: float,
                     cancel: Callable[[], bool] | None = None) -> dict:
        deadline = time.monotonic() + timeout
        if not self._slots.acquire(timeout=timeout):
            raise _written(CompanionTimeout(f"{method}: too many requests waiting"), False)
        try:
            ident = next(self._ids) % 2147483647 or next(self._ids)
            data = encode_json({"id": ident, "method": method, "params": params or {}})
            if len(data) - 5 > MAX_REQUEST_JSON:
                raise CompanionError("too_large", "the request is larger than the companion takes")
            entry = _Pending()
            if cancel is not None and cancel():
                # (stopped before it went: it never reaches the phone)
                raise _written(RequestCancelled("cancelled"), False)
            with self._lock:
                self._pending[ident] = entry
            try:
                self._write(data)   # (its ConnectionLost says whether anything went)
                while not entry.event.wait(min(READ_POLL, max(0.0, deadline - time.monotonic()))):
                    if time.monotonic() >= deadline:
                        raise _written(CompanionTimeout(f"{method}: no answer within "
                                                        f"{timeout:.0f} s"), True)
                    if cancel is not None and cancel():
                        raise _written(RequestCancelled("cancelled after it was sent"), True)
            finally:
                with self._lock:
                    self._pending.pop(ident, None)
            if entry.error is not None:
                raise _written(entry.error, True)
            reply = entry.reply or {}
            if reply.get("ok") is True:
                result = reply.get("result")
                return result if isinstance(result, dict) else {}
            error = reply.get("error") if isinstance(reply.get("error"), dict) else {}
            code = error.get("code") if isinstance(error.get("code"), str) else "internal"
            message = error.get("message") if isinstance(error.get("message"), str) else ""
            data_ = error.get("data") if isinstance(error.get("data"), dict) else {}
            log.info("companion: %s answered %s", method, code[:40])
            raise CompanionError(code[:60], message[:300], data_)
        finally:
            self._slots.release()

    def take_blob(self, ref, *, max_bytes: int = MAX_BLOB) -> bytes:
        """The data of the blob *ref* (``{"blob", "size", "mime"}``) - it
        came before the answer that names it; ProtocolError when it did not
        or its size is not *size*."""
        if not isinstance(ref, dict) or type(ref.get("blob")) is not int:
            raise ProtocolError("the answer names no blob")
        with self._lock:
            data = self._done_blobs.pop(ref["blob"], None)
            if data is not None:
                self._blob_bytes -= len(data)
        if data is None:
            raise ProtocolError("the blob the answer names did not come")
        if ref.get("size") != len(data):
            raise ProtocolError("the blob's size is not the one the answer says")
        if len(data) > max_bytes:
            raise ProtocolError("the blob is larger than asked for")
        return data

    # -- reading ------------------------------------------------------------

    def _read_loop(self, stream, generation: int) -> None:
        reader = FrameReader()
        error: BaseException | None = None
        try:
            while not self._closed.is_set() and generation == self._generation:
                try:
                    chunk = stream.read(256 * 1024, READ_POLL)
                except TimeoutError:
                    self._quiet(generation)
                    continue
                if not chunk:
                    error = ConnectionLost("the companion closed the connection")
                    break
                self._last_heard = time.monotonic()
                reader.feed(chunk)
                for kind, payload in reader.frames():
                    if kind == KIND_JSON:
                        self._json(payload)
                    else:
                        self._blob(payload)
        except ProtocolError as exc:
            log.warning("companion: the stream broke its framing (%s)", exc)
            error = exc
        except Exception as exc:  # noqa: BLE001 - a broken stream, whatever broke it
            error = ConnectionLost(f"the stream broke ({type(exc).__name__})")
        if self._closed.is_set() or generation != self._generation:
            return
        self._lost(error or ConnectionLost("the stream ended"), generation)

    def _broke(self, error: BaseException, generation: int) -> bool:
        """The stream of *generation* broke: dropped, its requests failed.
        True when it was the connection in use (then a reconnect is due);
        False for a stale one or one in its handshake (whoever runs that
        handshake sees its hello fail and decides)."""
        with self._lock:
            if generation != self._generation:
                return False
            was_connected = self._connected.is_set()
            self._connected.clear()
        self._drop_stream()
        self._fail_pending(error if isinstance(error, ConnectionError) else
                           ConnectionLost(str(error)))
        return was_connected

    def _quiet(self, generation: int) -> None:
        """No byte for a while: a ping (off this thread) finds a dead link."""
        if not self._connected.is_set() or self.keepalive <= 0:
            return
        if time.monotonic() - self._last_heard < self.keepalive:
            return
        self._last_heard = time.monotonic()

        def ping() -> None:
            try:
                self._request_now("ping", {}, min(self.request_timeout, 15.0))
            except (CompanionTimeout, ConnectionLost):
                if generation == self._generation and not self._closed.is_set():
                    log.info("companion: no answer to a ping; connecting again")
                    self._lost(ConnectionLost("no answer to a ping"), generation)
            except Exception:  # noqa: BLE001 - an error answer is an answer
                pass

        threading.Thread(target=ping, name="companion-ping", daemon=True).start()

    def _json(self, payload: bytes) -> None:
        try:
            obj = json.loads(payload.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise ProtocolError("a JSON frame that is no JSON") from exc
        if not isinstance(obj, dict) or not _depth_ok(obj):
            raise ProtocolError("a JSON frame that is no object")
        if "event" in obj:
            name = obj.get("event")
            data = obj.get("data") if isinstance(obj.get("data"), dict) else {}
            if isinstance(name, str):
                if name == "session.closing":
                    log.info("companion: closing the session (%s)",
                             str(data.get("reason", ""))[:40])
                self._tell(name, data)
            return
        ident = obj.get("id")
        with self._lock:
            entry = self._pending.get(ident) if type(ident) is int else None
        if entry is None:
            if ident is None and obj.get("ok") is False:
                code = (obj.get("error") or {}).get("code") if isinstance(obj.get("error"), dict) \
                    else None
                log.warning("companion: refused a request it could not read (%s)", str(code)[:40])
            return
        if entry.event.is_set():
            return   # a second answer to one id: the first stands
        entry.reply = obj
        entry.event.set()

    def _blob(self, payload: bytes) -> None:
        blob, flags, data = parse_blob(payload)
        with self._lock:
            if blob in self._done_blobs:
                raise ProtocolError("a blob id used again before it was claimed")
            part = self._blobs.setdefault(blob, bytearray())
            part += data
            self._blob_bytes += len(data)
            if len(part) > MAX_BLOB:
                raise ProtocolError("a blob larger than 64 MiB")
            while self._blob_bytes > MAX_BLOBS and self._done_blobs:
                # the oldest blobs nobody claimed go first
                oldest = next(iter(self._done_blobs))
                self._blob_bytes -= len(self._done_blobs.pop(oldest))
            if self._blob_bytes > MAX_BLOBS:
                raise ProtocolError("more blob data than the client keeps")
            if flags & FLAG_LAST:
                self._done_blobs[blob] = bytes(self._blobs.pop(blob))

    def blob_data(self, blob: int) -> bytes | None:
        """A complete blob by id (for events that name blobs: a backup's
        MMS parts); None when it did not come."""
        with self._lock:
            data = self._done_blobs.pop(blob, None)
            if data is not None:
                self._blob_bytes -= len(data)
            return data

    def _tell(self, name: str, data: dict) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event(name, data)
        except Exception:  # noqa: BLE001 - a listener's fault is not the stream's
            log.exception("companion: handling the event %s failed", name[:40])

    # -- reconnecting -------------------------------------------------------

    def _lost(self, error: BaseException, generation: int) -> None:
        """The connection in use (of *generation*) broke: one reconnect loop
        takes over - never a second while one runs."""
        if not self._broke(error, generation) or self._closed.is_set():
            return
        if not self._reconnect or not self._ever_connected:
            self._tell("state", {"state": "lost"})
            return
        with self._lock:
            if self._reconnecting:
                return
            self._reconnecting = True
        self._tell("state", {"state": "reconnecting"})
        threading.Thread(target=self._reconnect_loop, name="companion-reconnect",
                         daemon=True).start()

    @property
    def reconnecting(self) -> bool:
        return self._reconnecting

    def _reconnect_loop(self) -> None:
        pause = 0.5
        try:
            while not self._closed.is_set():
                if self._closed.wait(pause):
                    return
                pause = min(pause * 2, MAX_BACKOFF)
                try:
                    stream = self._open_stream()
                except CompanionImpostor:
                    # (the opener found that what is there is not the companion)
                    self._tell("state", {"state": "impostor"})
                    return
                except Exception as exc:  # noqa: BLE001 - tried again
                    log.info("companion: reconnect failed (%s); again in %.0f s",
                             type(exc).__name__, pause)
                    continue
                if self._closed.is_set():
                    stream.close()
                    return
                self._attach(stream)
                try:
                    self._handshake(HELLO_TIMEOUT)
                except CompanionImpostor:
                    self._drop_stream()
                    self._tell("state", {"state": "impostor"})
                    return
                except Exception as exc:  # noqa: BLE001 - tried again
                    log.info("companion: hello after a reconnect failed (%s)", type(exc).__name__)
                    self.last_error = str(getattr(exc, "code", ""))[:40]
                    self._drop_stream()
                    continue
                self.last_error = ""
                self._tell("state", {"state": "connected"})
                return
        finally:
            with self._lock:
                self._reconnecting = False


__all__ = ["CompanionClient", "CompanionError", "CompanionImpostor", "CompanionTimeout",
           "ConnectionLost", "DESTINATION", "FrameReader", "Hello", "PROTOCOL_VERSIONS",
           "ProtocolError", "RequestCancelled", "SOCKET_NAME", "encode_blob", "encode_json",
           "new_token", "parse_blob", "proof", "token_id"]
