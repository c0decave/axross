"""A fake axross-android-companion for the Messages tests: the companion
protocol (its docs/PROTOCOL.md, version 2) spoken by a phone of plain Python
data.

:class:`FakePhone` is the phone - its SMS / MMS store, contacts, SIMs,
permissions, whether the companion is the default SMS app - and
:meth:`FakePhone.serve(conn)` one session on a connection: an
:class:`tests.fake_adbd.AbstractConn` (``FakeAdbd.abstract["axross-companion"]
= phone.serve``, through the fake adbd or the fake adb server) or a socket
(:func:`socket_conn`). It answers every method of version 1 and sends the
events (``sms.sent`` / ``sms.delivered`` to the sending session,
``message.received`` / ``messages.changed`` to the subscribed ones,
``backup.*``, ``session.closing``).

Big histories cost nothing: :meth:`FakePhone.add_big_thread` makes a thread
of N messages computed from their position, never stored.

Version 2's handshake: the phone knows the tokens it was started with
(:meth:`FakePhone.start_service`, as ``am start-foreground-service --es
token`` tells the real one); ``hello`` proves the token, ``auth`` checks
axross's proof; a ``client_ref`` makes a second ``sms.send`` a duplicate.

The timing of a real phone, for the races the window must survive:
requests are answered **concurrently** and out of order
(:attr:`FakePhone.concurrent`), a method may be slow while others are fast
(:attr:`FakePhone.method_delay`), a send's events may come right behind its
answer (:attr:`FakePhone.event_gap` 0), the phone may accept a connection and
close it at once (:attr:`FakePhone.close_on_accept`), fail the handshake
(:attr:`FakePhone.handshake`: ``close_after_hello``, ``impostor``,
``unknown_token``), or do a send and lose the link before it answers
(:attr:`FakePhone.drop_before_answer`).

Revision 1 (companion 0.1.2, :attr:`FakePhone.revision`): the phone keeps
its sends (``client_ref``, ids, states) across restarts of its service in a
store whose id ``hello`` names (``sends.store``); events carry the
``client_ref``; send ids never start again at 1; ``sms.status`` of a send
still being checked (:attr:`FakePhone.send_check_delay`) answers
``pending``; ``backup.export`` takes a ``window`` and ``backup.ack``.
Revision 0 is 0.1.1: a restart forgets every send and counts ids from 1.
Revision 5 (companion 0.3.0, the default - the release axross pins) adds
what axross ignores: the capabilities of methods it never asks for
(:data:`REVISION5_CAPABILITIES`), the call log's permission READ_CALL_LOG
in ``permissions`` - not granted, axross never grants it - MMS with their
``m_type``, and threads that are not in Android's threads table
(:meth:`FakePhone.add_orphan`: ``"orphan": true``, read as any thread) or
whose recipients come from their messages (``"recipients_from"``).
:meth:`FakePhone.wipe_store` is the app's data cleared.

Steering for the tests: :attr:`FakePhone.delay` (seconds before every
answer: a slow phone), :attr:`FakePhone.refuse_hello`,
:meth:`FakePhone.receive` (a new SMS arrives), :meth:`FakePhone.drop_sessions`
(the connection breaks), :attr:`FakePhone.requests` (what was asked),
:attr:`FakePhone.restore_answer` (what the phone's user taps).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import socket
import struct
import threading
import time

from core.messages_companion import COMPANION_VERSION as PINNED_VERSION

_maj, _min, _pat = (int(x) for x in PINNED_VERSION.split("."))
PINNED_CODE = _maj * 10000 + _min * 100 + _pat if _maj else _min * 100 + _pat
from dataclasses import dataclass, field

KIND_JSON, KIND_BLOB = 0x01, 0x02
PACKAGE = "io.github.c0decave.axross.companion"
PERMISSIONS = ("READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "READ_PHONE_STATE",
               "POST_NOTIFICATIONS")
#: Revision 5's permission that axross neither needs nor grants.
CALL_LOG = "READ_CALL_LOG"
CAPABILITIES = ["contacts", "contacts.photo", "threads", "messages", "messages.search",
                "message.mark_read", "message.delete", "sms.send", "sms.status", "mms.parts",
                "mms.part_data", "subscribe", "subscriptions", "backup.export", "backup.restore"]
#: Revision 5's capabilities (companion 0.3.0) of methods axross never asks for.
REVISION5_CAPABILITIES = ["telephony.info", "messages.stats", "chats", "calls.list"]
LIMITS = {"max_frame": 16777216, "max_request_json": 4194304, "max_blob_in": 8388608,
          "max_blobs_pending": 33554432, "max_blob_out": 67108864, "max_in_flight": 8,
          "max_recipients": 10, "max_text_chars": 5000, "max_parts": 30, "sends_per_minute": 20,
          "sends_per_hour": 100, "max_page": 500}
NEEDS = {"contacts.list": "READ_CONTACTS", "contacts.photo": "READ_CONTACTS",
         "threads.list": "READ_SMS", "messages.list": "READ_SMS", "messages.search": "READ_SMS",
         "message.get": "READ_SMS", "message.mark_read": "READ_SMS", "message.delete": "READ_SMS",
         "sms.send": "SEND_SMS", "mms.parts": "READ_SMS", "mms.part_data": "READ_SMS",
         "subscriptions.list": "READ_PHONE_STATE", "backup.export": "READ_SMS",
         "backup.restore.begin": "READ_SMS"}
BASE_DATE = 1_764_150_000_000


class SocketConn:
    """A socket as the conn :meth:`FakePhone.serve` takes."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.closed = False

    def recv(self, n: int, timeout: float | None = None) -> bytes:
        self.sock.settimeout(timeout)
        try:
            return self.sock.recv(n)
        except socket.timeout as exc:
            raise TimeoutError from exc
        except OSError:
            return b""

    def sendall(self, data: bytes) -> None:
        self.sock.sendall(data)

    def close(self) -> None:
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


class SocketStream:
    """The client's end of a socket pair, as core.adb_stream.Stream."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.closed = False

    def read(self, n: int, timeout: float) -> bytes:
        self.sock.settimeout(timeout)
        try:
            return self.sock.recv(n)
        except socket.timeout as exc:
            raise TimeoutError("nothing arrived") from exc
        except OSError:
            return b""

    def write(self, data: bytes) -> None:
        self.sock.settimeout(30)
        self.sock.sendall(data)

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.sock.close()


def frame_json(obj: dict) -> bytes:
    payload = json.dumps(obj).encode()
    return struct.pack(">IB", len(payload) + 1, KIND_JSON) + payload


def frame_blob(blob: int, data: bytes, last: bool = True) -> bytes:
    body = struct.pack(">IB", blob, 1 if last else 0) + data
    return struct.pack(">IB", len(body) + 1, KIND_BLOB) + body


@dataclass
class Session:
    conn: object
    lock: threading.Lock = field(default_factory=threading.Lock)
    hello: bool = False
    authed: bool = False
    token: str = ""
    client_nonce: str = ""
    companion_nonce: str = ""
    subscribed: set = field(default_factory=set)
    blob_ids: int = 0
    open: bool = True

    def send(self, obj: dict) -> None:
        """A frame to the client; a link that broke drops it (the phone goes
        on with what it does - a send it took is sent)."""
        with self.lock:
            if self.open:
                try:
                    self.conn.sendall(frame_json(obj))
                except OSError:
                    self.open = False

    def send_blob(self, data: bytes, chunk: int = 256 * 1024) -> int:
        with self.lock:
            self.blob_ids += 1
            blob = self.blob_ids
            pieces = [data[i:i + chunk] for i in range(0, len(data), chunk)] or [b""]
            for n, piece in enumerate(pieces):
                self.conn.sendall(frame_blob(blob, piece, n == len(pieces) - 1))
            return blob


class FakePhone:
    def __init__(self, *, model: str = "Pixel 7", serial: str = "FAKE0001") -> None:
        self.model = model
        self.serial = serial
        self.permissions = {p: True for p in PERMISSIONS}
        self.permissions[CALL_LOG] = False   # (revision 5; axross never grants it)
        self.default_sms_app = False
        self.capabilities = list(CAPABILITIES)
        self.subscriptions = [
            {"sub_id": 1, "slot_index": 0, "display_name": "SIM 1", "carrier_name": "Telekom",
             "country_iso": "de", "is_default_sms": True},
            {"sub_id": 2, "slot_index": 1, "display_name": "SIM 2", "carrier_name": "Vodafone",
             "country_iso": "de", "is_default_sms": False}]
        self.contacts: list[dict] = []
        self.photos: dict[int, bytes] = {}
        self.threads: dict[int, dict] = {}
        #: thread id -> stored messages (sms and mms dicts)
        self.messages: dict[int, list[dict]] = {}
        #: thread id -> (count, address): a thread computed from positions
        self.big: dict[int, tuple[int, str]] = {}
        self.parts: dict[int, dict] = {}     # part id -> {"mime", "name", "data", "text"}
        self.delay = 0.0
        #: method -> seconds before its answer (a slow photo beside fast others)
        self.method_delay: dict[str, float] = {}
        #: answer requests each on a thread of its own, in any order
        self.concurrent = True
        #: seconds between a send's answer and its events (0: right behind it)
        self.event_gap = 0.05
        self.close_on_accept = False
        #: "", "close_after_hello", "impostor", "unknown_token"
        self.handshake = ""
        #: methods whose request is done and then the link dropped unanswered
        self.drop_before_answer: set[str] = set()
        #: methods whose request is lost with the link before the phone acts (once each)
        self.lose_before_doing: set[str] = set()
        #: methods whose request is answered after a broken frame (once each)
        self.garble_on: set[str] = set()
        #: the tokens the service was started with (the newest 8)
        self.tokens: list[str] = []
        #: client_ref -> the send's result
        self.send_refs: dict[str, dict] = {}
        #: send_id -> [state per recipient]
        self.send_states: dict[int, list[str]] = {}
        self.accepted = 0
        self.refuse_hello = False
        self.restore_answer = "approved"
        self.deliver = True
        self.fail_send = ""
        self.requests: list[tuple[str, dict]] = []
        self.sent: list[dict] = []
        self.restored: list[dict] = []
        self.sessions: list[Session] = []
        self._lock = threading.Lock()
        self._local = threading.local()
        self._next_id = 1000
        self._send_ids = 0
        #: protocol 2's revision: 1 (0.1.2) keeps sends across restarts; 5 is 0.3.0
        self.revision = 5
        #: the highest send id the store ever dropped (revision 2)
        self.dropped_through = 0
        self.store = secrets.token_hex(16)
        self.keep_ms = 86_400_000
        #: seconds an sms.send is checked before it is accepted (N-L5)
        self.send_check_delay = 0.0
        #: refs of sends being checked now
        self.checking: set[str] = set()
        #: refuse the next send whose check ends (code), "" for none
        self.refuse_after_check = ""
        #: export_id -> the highest acked seq (backup.ack)
        self.acked: dict[int, int] = {}

    # -- the phone's data ----------------------------------------------------
    def _new_id(self) -> int:
        with self._lock:
            self._next_id += 1
            return self._next_id

    def add_contact(self, name: str, *numbers: str, photo: bytes = b"") -> int:
        ident = len(self.contacts) + 1
        self.contacts.append({"id": ident, "lookup_key": f"k{ident}", "name": name,
                              "starred": False, "has_photo": bool(photo),
                              "numbers": [{"number": n, "normalized": n, "type": "mobile",
                                           "label": None} for n in numbers]})
        if photo:
            self.photos[ident] = photo
        return ident

    def thread_for(self, address: str) -> int:
        # (an index by address: a burst of thousands of new numbers costs the
        # test's own GUI-thread loop no scan per message - N4-L6)
        index = self.__dict__.setdefault("_thread_of", {})
        tid = index.get(address)
        if tid is not None and self.threads.get(tid, {}).get("address") == address:
            return tid
        for tid, thread in self.threads.items():
            if thread["address"] == address:
                index[address] = tid
                return tid
        tid = len(self.threads) + 1
        self.threads[tid] = {"address": address}
        self.messages[tid] = []
        index[address] = tid
        return tid

    def add_sms(self, address: str, body: str, *, box: str = "inbox", date: int | None = None,
                read: bool = True, sub_id: int = 1, status: str = "none") -> dict:
        tid = self.thread_for(address)
        msg = {"kind": "sms", "id": self._new_id(), "thread_id": tid, "address": address,
               "date": date if date is not None else BASE_DATE + len(self.messages[tid]) * 60_000,
               "date_sent": 0, "box": box, "read": read, "seen": True, "status": status,
               "body": body, "sub_id": sub_id, "locked": False, "error_code": 0}
        self.messages[tid].append(msg)
        return msg

    def add_mms(self, address: str, text: str, parts: list[tuple[str, str, bytes]], *,
                box: str = "inbox", date: int | None = None) -> dict:
        tid = self.thread_for(address)
        attachments = []
        for mime, name, data in parts:
            part_id = self._new_id()
            self.parts[part_id] = {"mime": mime, "name": name, "data": data}
            attachments.append({"part_id": part_id, "mime": mime, "name": name})
        msg = {"kind": "mms", "id": self._new_id(), "thread_id": tid,
               "date": date if date is not None else BASE_DATE + len(self.messages[tid]) * 60_000,
               "date_sent": 0, "box": box, "read": True, "seen": True, "subject": None,
               "addresses": [{"address": address, "role": "from" if box == "inbox" else "to"}],
               "text": text, "attachments": attachments, "sub_id": 1, "locked": False}
        if self.revision >= 5:
            msg["m_type"] = 132 if box == "inbox" else 128
        self.messages[tid].append(msg)
        return msg

    def add_orphan(self, address: str, text: str, *, recipients_from: bool = True) -> int:
        """Revision 5: a thread of messages whose thread id names no thread
        of Android's threads table (an app wrote its own), its recipient
        taken from its newest message; its id."""
        tid = self.thread_for(address)
        self.threads[tid]["orphan"] = True
        if recipients_from:
            self.threads[tid]["recipients_from"] = "messages"
        self.add_sms(address, text)
        return tid

    def add_big_thread(self, address: str, count: int) -> int:
        tid = self.thread_for(address)
        self.big[tid] = (count, address)
        return tid

    def _big_message(self, tid: int, position: int) -> dict:
        """The message *position* places from the newest of a big thread."""
        _count, address = self.big[tid]
        out = position % 3 == 0
        return {"kind": "sms", "id": 10_000_000 * tid + (self.big[tid][0] - position),
                "thread_id": tid, "address": address, "date": BASE_DATE - position * 60_000,
                "date_sent": 0, "box": "sent" if out else "inbox", "read": True, "seen": True,
                "status": "complete" if out else "none",
                "body": f"Message number {self.big[tid][0] - position} of the long talk",
                "sub_id": 1, "locked": False, "error_code": 0}

    def thread_messages(self, tid: int) -> list[dict]:
        """A thread's stored messages, newest first (not a big one's)."""
        return sorted(self.messages.get(tid, []), key=lambda m: (m["date"], m["kind"] == "sms",
                                                                 m["id"]), reverse=True)

    def all_messages(self) -> list[dict]:
        out = []
        for tid in self.threads:
            if tid in self.big:
                out.extend(self._big_message(tid, i) for i in range(self.big[tid][0]))
            out.extend(self.messages.get(tid, []))
        return out

    # -- what a test makes happen ---------------------------------------------
    def receive(self, address: str, body: str) -> dict:
        msg = self.add_sms(address, body, read=False, date=int(time.time() * 1000))
        for session in list(self.sessions):
            if "message.received" in session.subscribed:
                session.send({"event": "message.received", "data": {"message": msg}})
        return msg

    def start_service(self, token: str) -> None:
        """``am start-foreground-service ... --es token TOKEN``."""
        if re.fullmatch(r"[0-9a-f]{64}", token or ""):
            if token in self.tokens:
                self.tokens.remove(token)
            self.tokens.append(token)
            del self.tokens[:-8]

    def restart_service(self) -> None:
        """The service stopped and started again (Android stopped it): its
        tokens are gone, and - before revision 1 - its memory of sends, and
        its send ids count from 1 again (0.1.1, N-M1)."""
        self.tokens.clear()
        if self.revision < 1:
            self.send_refs.clear()
            self.send_states.clear()
            with self._lock:
                self._send_ids = 0
        self.drop_sessions()

    def wipe_store(self) -> None:
        """The app's data cleared (or the app installed anew): a new store of
        sends, the old ones forgotten."""
        self.store = secrets.token_hex(16)
        self.send_refs.clear()
        self.send_states.clear()
        self.dropped_through = 0
        self.restart_service()

    def drop_sessions(self) -> None:
        for session in list(self.sessions):
            session.open = False
            try:
                session.conn.close()
            except OSError:
                pass

    # -- one session -------------------------------------------------------------
    def serve(self, conn) -> None:
        self.accepted += 1
        if self.close_on_accept:
            conn.close()
            return
        session = Session(conn)
        self.sessions.append(session)
        buf = bytearray()
        try:
            while session.open:
                try:
                    data = conn.recv(256 * 1024, 1.0)
                except TimeoutError:
                    continue
                if not data:
                    break
                buf += data
                while len(buf) >= 5:
                    length, kind = struct.unpack_from(">IB", buf)
                    if not 1 <= length <= 16 * 1024 * 1024 or kind not in (1, 2):
                        session.send({"event": "session.closing", "data": {"reason": "protocol_error"}})
                        return
                    if len(buf) < 4 + length:
                        break
                    payload = bytes(buf[5:4 + length])
                    del buf[:4 + length]
                    if kind == KIND_JSON:
                        self._dispatch(session, payload)
        except OSError:
            pass
        finally:
            session.open = False
            if session in self.sessions:
                self.sessions.remove(session)
            try:
                conn.close()
            except OSError:
                pass

    def _dispatch(self, session: Session, payload: bytes) -> None:
        """The handshake in order; after it, each request on a thread of its
        own when :attr:`concurrent` (answers then come in any order)."""
        if self.concurrent and session.authed:
            threading.Thread(target=self._request, args=(session, payload), daemon=True).start()
        else:
            self._request(session, payload)

    def _request(self, session: Session, payload: bytes) -> None:
        try:
            req = json.loads(payload)
        except ValueError:
            session.send({"id": None, "ok": False, "error": {"code": "bad_request", "message": "no JSON"}})
            return
        ident, method = req.get("id"), req.get("method")
        params = req.get("params") or {}
        self._local.ident = ident
        self.requests.append((method, params))
        if method in self.lose_before_doing:
            # (the link breaks as the request arrives: the phone never does it)
            self.lose_before_doing.discard(method)
            self.drop_sessions()
            return
        if method in self.garble_on:
            # (a frame of an unknown kind: the client's framing breaks while
            # this request is on its way - the phone goes on with it)
            self.garble_on.discard(method)
            with session.lock:
                try:
                    session.conn.sendall(b"\x00\x00\x00\x02\x07\x00")
                except OSError:
                    pass
        if self.delay:
            time.sleep(self.delay)
        if self.method_delay.get(method):
            time.sleep(self.method_delay[method])

        def ok(result: dict) -> None:
            session.send({"id": ident, "ok": True, "result": result})

        def fail(code: str, message: str = "", **data) -> None:
            session.send({"id": ident, "ok": False, "error": {"code": code, "message": message,
                                                              "data": data}})

        if not session.authed and method not in ("hello", "auth"):
            fail("handshake_required", "say hello and auth first")
            session.open = False
            return
        refused = check(method, params)
        if refused is not None and not (method == "hello" and refused[0] == "bad_request"
                                        and self.refuse_hello):
            code, field = refused
            fail(code, "the request's parameters are refused", **({"field": field} if field else {}))
            return
        needs = NEEDS.get(method)
        if needs and not self.permissions.get(needs):
            fail("permission_denied", f"{needs} is not granted", permission=needs)
            return
        handler = getattr(self, "m_" + str(method).replace(".", "_"), None)
        if handler is None:
            fail("unknown_method", "no such method")
            return
        try:
            handler(session, params, ok, fail)
        except KeyError as exc:
            fail("bad_request", "a parameter is missing", field=str(exc))

    # -- methods -------------------------------------------------------------------
    def m_hello(self, session, params, ok, fail):
        if self.refuse_hello or 2 not in params.get("protocols", []):
            fail("unsupported_protocol", "no common version", supported=[2])
            session.open = False
            return
        if session.hello:
            fail("bad_request", "a second hello")
            return
        token = next((t for t in reversed(self.tokens) if token_id(t) == params["token_id"]), None)
        if token is None or self.handshake == "unknown_token":
            fail("unknown_token", "start the service with a token first")
            session.open = False
            session.conn.close()
            return
        session.hello = True
        session.token = token
        session.client_nonce = params["client_nonce"]
        session.companion_nonce = secrets.token_hex(32)
        mac = proof(token, "companion", session.client_nonce, session.companion_nonce)
        if self.handshake == "impostor":
            mac = proof(secrets.token_hex(32), "companion", session.client_nonce,
                        session.companion_nonce)
        hello = {"protocol": 2, "app": "axross-android-companion",
                 # (the newest revision is the release axross pins: a phone
                 # with it gets no "update the companion" banner)
                 "app_version": {0: "0.1.1", 1: "0.1.2"}.get(self.revision, PINNED_VERSION),
                 "app_version_code": {0: 101, 1: 102}.get(self.revision, PINNED_CODE),
                 "package": PACKAGE,
                 "android": {"sdk_int": 34, "release": "14", "manufacturer": "Google",
                             "model": self.model},
                 "capabilities": self.capabilities + (["sms.refs", "backup.ack"]
                                                      if self.revision else [])
                 + (["sms.dropped"] if self.revision >= 2 else [])
                 + (REVISION5_CAPABILITIES if self.revision >= 5 else []),
                 "limits": LIMITS,
                 "default_sms_app": self.default_sms_app, "permissions": dict(self.permissions),
                 "auth": {"companion_nonce": session.companion_nonce, "proof": mac}}
        if self.revision:
            hello["revision"] = self.revision
            hello["sends"] = self._sends_info()
        ok(hello)
        if self.handshake == "close_after_hello":
            session.open = False
            session.conn.close()

    def m_auth(self, session, params, ok, fail):
        if not session.hello or session.authed:
            fail("bad_request", "auth comes once, after hello")
            return
        want = proof(session.token, "client", session.companion_nonce, session.client_nonce)
        if not hmac.compare_digest(want, params["proof"]):
            fail("auth_failed", "the proof is wrong")
            session.open = False
            session.conn.close()
            return
        session.authed = True
        ok({})

    def m_ping(self, session, params, ok, fail):
        ok({"time": int(time.time() * 1000)})

    def _sends_info(self) -> dict:
        info = {"store": self.store, "keep_ms": self.keep_ms}
        if self.revision >= 2:
            with self._lock:
                info.update(next_id=self._send_ids + 1, dropped_through=self.dropped_through)
        return info

    def drop_sends(self, refs=None) -> None:
        """The store drops sends (expiry - a clock jumped forward -, its
        cap): *refs* or all; revision 2 counts them in dropped_through."""
        for ref in list(self.send_refs) if refs is None else list(refs):
            found = self.send_refs.pop(ref, None)
            if found is not None:
                self.send_states.pop(found["send_id"], None)
                self.dropped_through = max(self.dropped_through, found["send_id"])

    def m_status(self, session, params, ok, fail):
        result = {"default_sms_app": self.default_sms_app,
                  "default_sms_package": "com.google.android.apps.messaging",
                  "permissions": dict(self.permissions), "subscribed": sorted(session.subscribed),
                  "sessions": len(self.sessions)}
        if self.revision >= 2:
            result["sends"] = self._sends_info()
        ok(result)

    def m_subscriptions_list(self, session, params, ok, fail):
        ok({"subscriptions": self.subscriptions, "default_sms_sub_id": 1})

    def m_subscribe(self, session, params, ok, fail):
        events = params["events"]
        if any(e not in ("message.received", "messages.changed") for e in events):
            fail("bad_request", "unknown event", field="events")
            return
        session.subscribed |= set(events)
        ok({"events": sorted(session.subscribed)})

    def m_unsubscribe(self, session, params, ok, fail):
        session.subscribed -= set(params.get("events") or session.subscribed)
        ok({"events": sorted(session.subscribed)})

    def m_contacts_list(self, session, params, ok, fail):
        offset, limit = params.get("offset", 0), params.get("limit", 500)
        if not 1 <= limit <= 1000:
            fail("bad_request", "limit", field="limit")
            return
        contacts = sorted(self.contacts, key=lambda c: c["name"])
        page = contacts[offset:offset + limit]
        ok({"contacts": page, "total": len(contacts),
            "next_offset": offset + limit if offset + limit < len(contacts) else None})

    def m_contacts_photo(self, session, params, ok, fail):
        data = self.photos.get(params["contact_id"])
        if data is None:
            fail("not_found", "no photo")
            return
        blob = session.send_blob(data)
        ok({"contact_id": params["contact_id"], "photo": {"blob": blob, "size": len(data),
                                                           "mime": "image/png"}})

    def _thread_obj(self, tid: int) -> dict:
        thread = self.threads[tid]
        if tid in self.big:
            newest = self._big_message(tid, 0)
            count, unread = self.big[tid][0] + len(self.messages[tid]), 0
        else:
            msgs = self.thread_messages(tid)
            newest = msgs[0] if msgs else {"date": 0, "body": ""}
            count = len(msgs)
            unread = sum(1 for m in msgs if not m["read"] and m["box"] == "inbox")
        contact = next((c for c in self.contacts if any(n["number"] == thread["address"]
                                                         for n in c["numbers"])), None)
        obj = {"id": tid, "date": newest["date"], "message_count": count, "unread_count": unread,
               "snippet": newest.get("body") or newest.get("text"), "read": unread == 0,
               "has_attachment": any(m["kind"] == "mms" for m in self.messages[tid]),
               "error": False, "archived": False,
               "recipients": [{"address": thread["address"],
                               "contact_id": contact["id"] if contact else None,
                               "name": contact["name"] if contact else None}]}
        if self.revision >= 5:
            if thread.get("orphan"):
                obj["orphan"] = True
            if thread.get("recipients_from"):
                obj["recipients_from"] = thread["recipients_from"]
        return obj

    def m_threads_list(self, session, params, ok, fail):
        offset, limit = params.get("offset", 0), params.get("limit", 200)
        if not 1 <= limit <= 1000:
            fail("bad_request", "limit", field="limit")
            return
        threads = sorted((self._thread_obj(t) for t in self.threads), key=lambda t: t["date"],
                         reverse=True)
        ok({"threads": threads[offset:offset + limit],
            "next_offset": offset + limit if offset + limit < len(threads) else None})

    def m_messages_list(self, session, params, ok, fail):
        tid, limit, before = params["thread_id"], params.get("limit", 100), params.get("before")
        if not 1 <= limit <= 500:
            fail("bad_request", "limit", field="limit")
            return
        if tid not in self.threads:
            fail("not_found", "no such thread")
            return
        if tid in self.big:
            count = self.big[tid][0]
            start = 0 if before is None else (BASE_DATE - before["date"]) // 60_000 + 1
            page = [self._big_message(tid, i) for i in range(start, min(count, start + limit))]
            nxt = None if start + limit >= count else {"date": page[-1]["date"], "kind": "sms",
                                                       "id": page[-1]["id"]}
            ok({"messages": page, "next": nxt})
            return
        msgs = self.thread_messages(tid)
        if before is not None:
            key = (before["date"], before["kind"] == "sms", before["id"])
            msgs = [m for m in msgs if (m["date"], m["kind"] == "sms", m["id"]) < key]
        page = msgs[:limit]
        nxt = {"date": page[-1]["date"], "kind": page[-1]["kind"], "id": page[-1]["id"]} \
            if len(msgs) > limit else None
        ok({"messages": page, "next": nxt})

    def m_messages_search(self, session, params, ok, fail):
        query = params["query"]
        if not 1 <= len(query) <= 200:
            fail("bad_request", "query", field="query")
            return
        found = [m for m in self.all_messages()
                 if query.lower() in (m.get("body") or m.get("text") or "").lower()]
        found.sort(key=lambda m: m["date"], reverse=True)
        ok({"messages": found[:params.get("limit", 100)], "next": None})

    def _find(self, kind, ident):
        for msgs in self.messages.values():
            for m in msgs:
                if m["kind"] == kind and m["id"] == ident:
                    return m
        return None

    def m_message_get(self, session, params, ok, fail):
        m = self._find(params["kind"], params["id"])
        if m is None:
            fail("not_found", "no such message")
        else:
            ok({"message": m})

    def m_message_mark_read(self, session, params, ok, fail):
        if not self.default_sms_app:
            fail("not_default_sms_app", "only the default SMS app may write",
                 default_sms_package="com.google.android.apps.messaging")
            return
        targets = self.messages.get(params["thread_id"], []) if "thread_id" in params else \
            [m for m in [self._find(params["kind"], params["id"])] if m]
        for m in targets:
            m["read"] = params.get("read", True)
        ok({"updated": len(targets)})
        self._changed()

    def m_message_delete(self, session, params, ok, fail):
        if not self.default_sms_app:
            fail("not_default_sms_app", "only the default SMS app may write")
            return
        n = 0
        for tid, msgs in self.messages.items():
            keep = [m for m in msgs if not (m["kind"] == params.get("kind") and m["id"] == params.get("id"))
                    and not params.get("thread_id") == tid]
            n += len(msgs) - len(keep)
            self.messages[tid] = keep
        ok({"deleted": n})
        self._changed()

    def _changed(self) -> None:
        for session in list(self.sessions):
            if "messages.changed" in session.subscribed:
                session.send({"event": "messages.changed", "data": {}})

    def m_sms_send(self, session, params, ok, fail):
        recipients, text = params["recipients"], params["text"]
        ref = params.get("client_ref")
        if self.revision and ref is not None:
            while ref in self.checking:   # (a second one waits for the first)
                time.sleep(0.01)
        if ref is not None and ref in self.send_refs:
            ok(dict(self.send_refs[ref], duplicate=True))
            return
        if self.revision and ref is not None and self.send_check_delay:
            self.checking.add(ref)
            try:
                time.sleep(self.send_check_delay)
                if self.refuse_after_check:
                    code, self.refuse_after_check = self.refuse_after_check, ""
                    fail(code, "refused after its check", retry_after_ms=1000)
                    return
            finally:
                self.checking.discard(ref)
        if len(recipients) > 10:
            fail("too_many_recipients", "too many", max=10)
            return
        if not 1 <= len(text) <= 5000:
            fail("too_large", "text too long", max=5000)
            return
        sub = params.get("sub_id", -1)
        if sub not in (-1, *(s["sub_id"] for s in self.subscriptions)):
            fail("no_subscription", "no such SIM")
            return
        with self._lock:
            self._send_ids += 1
            send_id = self._send_ids
        normal = ["".join(ch for ch in r if ch.isdigit() or ch == "+") for r in recipients]
        self.sent.append({"send_id": send_id, "recipients": normal, "text": text, "sub_id": sub,
                          "client_ref": ref})
        result = {"send_id": send_id, "recipients": [{"index": i, "address": a, "parts": 1}
                                                     for i, a in enumerate(normal)]}
        if ref is not None:
            result["client_ref"] = ref
            self.send_refs[ref] = result
        states = self.send_states[send_id] = ["sending"] * len(normal)
        named = {"client_ref": ref} if self.revision and ref is not None else {}

        def events(send=session.send):
            if self.event_gap:
                time.sleep(self.event_gap)
            for index, address in enumerate(normal):
                if self.fail_send:
                    states[index] = "failed"
                    send({"event": "sms.failed", "data": {
                        "send_id": send_id, "index": index, "address": address,
                        "reason": self.fail_send, "result_code": 1, **named}})
                    continue
                self.add_sms(address, text, box="sent", date=int(time.time() * 1000),
                             sub_id=sub if sub != -1 else 1)
                states[index] = "sent"
                send({"event": "sms.sent", "data": {"send_id": send_id, "index": index,
                                                    "address": address, **named}})
                if self.deliver and params.get("delivery_report", True):
                    if self.event_gap:
                        time.sleep(0.02)
                    states[index] = "delivered"
                    send({"event": "sms.delivered", "data": {
                        "send_id": send_id, "index": index, "address": address,
                        "status": "complete", **named}})

        if "sms.send" in self.drop_before_answer:
            # the phone sends it - and the link breaks before its answer and
            # its reports leave (they go nowhere)
            self.drop_sessions()
            events()
            return
        if self.event_gap:
            ok(dict(result, duplicate=False))
            threading.Thread(target=events, daemon=True).start()
        else:
            with session.lock:   # the answer and its events back to back, nothing between
                def raw(obj, conn=session.conn):
                    try:
                        conn.sendall(frame_json(obj))
                    except OSError:
                        pass
                raw({"id": self._current_id(), "ok": True, "result": dict(result, duplicate=False)})
                events(raw)

    def _current_id(self):
        return getattr(self._local, "ident", None)

    def m_sms_status(self, session, params, ok, fail):
        if self.revision and params.get("client_ref") in self.checking:
            ok({"client_ref": params["client_ref"], "send_id": None, "recipients": [],
                "pending": True, "store": self.store})
            return
        if "client_ref" in params:
            found = self.send_refs.get(params["client_ref"])
            if found is None:
                if self.revision >= 2:
                    fail("not_found", "no such send", store=self.store,
                         dropped_through=self.dropped_through)
                else:
                    fail("not_found", "no such send")
                return
            send_id = found["send_id"]
        else:
            send_id = params["send_id"]
        states = self.send_states.get(send_id)
        if states is None:
            fail("not_found", "no such send")
            return
        sent = next(s for s in self.sent if s["send_id"] == send_id)
        result = {"send_id": send_id, "recipients": [
            {"index": i, "address": a, "state": states[i],
             "reason": self.fail_send if states[i] == "failed" else None}
            for i, a in enumerate(sent["recipients"])]}
        if sent.get("client_ref"):
            result["client_ref"] = sent["client_ref"]
        if self.revision:
            result["store"] = self.store
        ok(result)

    def m_mms_parts(self, session, params, ok, fail):
        m = self._find("mms", params["id"])
        if m is None:
            fail("not_found", "no such MMS")
            return
        parts = [{"part_id": a["part_id"], "mime": a["mime"], "name": a["name"], "content_id": None,
                  "charset": None, "text": None, "has_data": True} for a in m["attachments"]]
        ok({"message_id": m["id"], "parts": parts})

    def m_mms_part_data(self, session, params, ok, fail):
        part = self.parts.get(params["part_id"])
        if part is None:
            fail("not_found", "no such part")
            return
        blob = session.send_blob(part["data"])
        ok({"part_id": params["part_id"], "data": {"blob": blob, "size": len(part["data"]),
                                                   "mime": part["mime"]}})

    def m_backup_export(self, session, params, ok, fail):
        items = sorted(self.all_messages(), key=lambda m: m["date"])
        sms = [m for m in items if m["kind"] == "sms"]
        mms = [m for m in items if m["kind"] == "mms"]
        ok({"export_id": 1, "sms_count": len(sms), "mms_count": len(mms)})

        window = params.get("window") if self.revision else None
        self.acked[1] = -1

        def wait_window(seq):
            # (revision 1: at most *window* items events unacked - the export
            # waits, the session reads on)
            while window and seq - self.acked.get(1, -1) > window and session.open:
                time.sleep(0.005)

        def stream():
            seq = 0
            blobs = 0
            for start in range(0, len(sms), 500):
                wait_window(seq)
                session.send({"event": "backup.items", "data": {"export_id": 1, "seq": seq,
                                                                "items": sms[start:start + 500]}})
                seq += 1
            for m in mms:
                item = dict(m)
                parts = []
                for a in m["attachments"]:
                    data = self.parts[a["part_id"]]["data"]
                    part = {"part_id": a["part_id"], "mime": a["mime"], "name": a["name"],
                            "content_id": None, "charset": None, "text": None, "has_data": True}
                    if params.get("include_mms_data", True):
                        blob = session.send_blob(data)
                        blobs += 1
                        part["data"] = {"blob": blob, "size": len(data), "mime": a["mime"]}
                    parts.append(part)
                item["parts"] = parts
                wait_window(seq)
                session.send({"event": "backup.items", "data": {"export_id": 1, "seq": seq,
                                                                "items": [item]}})
                seq += 1
            session.send({"event": "backup.done", "data": {"export_id": 1, "sms": len(sms),
                                                           "mms": len(mms), "blobs": blobs}})

        threading.Thread(target=stream, daemon=True).start()

    def m_backup_cancel(self, session, params, ok, fail):
        ok({})

    def m_backup_ack(self, session, params, ok, fail):
        if not self.revision:
            fail("unknown_method", "no such method")
            return
        if params["export_id"] not in self.acked:
            fail("not_found", "no such export")
            return
        self.acked[params["export_id"]] = max(self.acked[params["export_id"]], params["seq"])
        ok({})

    def m_backup_restore_begin(self, session, params, ok, fail):
        ok({"restore_id": 1, "state": "waiting_for_user"})

        def answer():
            time.sleep(0.05)
            session.send({"event": "backup.restore.state", "data": {"restore_id": 1,
                                                                    "state": self.restore_answer}})
            if self.restore_answer == "approved":
                self.default_sms_app = True

        threading.Thread(target=answer, daemon=True).start()

    def m_backup_restore_chunk(self, session, params, ok, fail):
        if not self.default_sms_app:
            fail("not_default_sms_app", "not the default")
            return
        items = params["items"]
        sms = [i for i in items if i.get("kind") == "sms"]
        # (kept short: a test of the client's memory counts the fake's too)
        self.restored.extend({k: v for k, v in i.items() if k != "body"} for i in sms)
        ok({"inserted": len(sms), "skipped": 0, "rejected": len(items) - len(sms)})

    def m_backup_restore_end(self, session, params, ok, fail):
        ok({"inserted": len(self.restored), "skipped": 0, "rejected": 0,
            "previous_default_sms_package": "com.google.android.apps.messaging"})


def token_id(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()[:32]


def proof(token: str, side: str, first: str, second: str) -> str:
    message = f"axross-companion-2 {side} {first} {second}".encode("ascii")
    return hmac.new(token.encode("ascii"), message, hashlib.sha256).hexdigest()


_EVENTS = ("message.received", "messages.changed")
_METHODS = {"hello", "auth", "ping", "status", "subscriptions.list", "contacts.list", "contacts.photo",
            "threads.list", "messages.list", "messages.search", "message.get",
            "message.mark_read", "message.delete", "sms.send", "sms.status", "mms.parts",
            "mms.part_data", "mms.send", "subscribe", "unsubscribe", "backup.export",
            "backup.cancel", "backup.ack", "backup.restore.begin", "backup.restore.chunk",
            "backup.restore.end"}
_STRIP = str.maketrans("", "", " -()./")


def _int(value, low=1, high=2 ** 63 - 1) -> bool:
    return type(value) is int and low <= value <= high


def _cursor(value) -> bool:
    return isinstance(value, dict) and _int(value.get("date"), 0) and \
        value.get("kind") in ("sms", "mms") and _int(value.get("id"))


def check(method: str, params: dict) -> tuple[str, str] | None:
    """The companion's check of a request's parameters (docs/PROTOCOL.md,
    section 7, as the companion's fixtures/requests.json says it):
    ``(code, field)`` of the refusal, None when the request passes."""
    p = params if isinstance(params, dict) else {}

    def bad(field: str = "") -> tuple[str, str]:
        return "bad_request", field

    def optional(name, test) -> bool:
        return name not in p or test(p[name])

    if method not in _METHODS:
        return "unknown_method", ""
    if method == "mms.send":
        return "not_implemented", ""
    if method == "hello":
        protocols = p.get("protocols")
        if not isinstance(protocols, list) or not 1 <= len(protocols) <= 16 or \
                not all(type(v) is int for v in protocols):
            return bad("protocols")
        if 2 not in protocols:
            return "unsupported_protocol", ""
        for name in ("client", "client_version"):
            if not optional(name, lambda v: isinstance(v, str) and len(v) <= 64):
                return bad(name)
        if not (isinstance(p.get("client_nonce"), str)
                and re.fullmatch(r"[0-9a-f]{64}", p["client_nonce"])):
            return bad("client_nonce")
        if not (isinstance(p.get("token_id"), str)
                and re.fullmatch(r"[0-9a-f]{32}", p["token_id"])):
            return bad("token_id")
    elif method == "auth":
        if not (isinstance(p.get("proof"), str) and re.fullmatch(r"[0-9a-f]{64}", p["proof"])):
            return bad("proof")
    elif method in ("contacts.list", "threads.list"):
        if not optional("offset", lambda v: _int(v, 0)):
            return bad("offset")
        if not optional("limit", lambda v: _int(v, 1, 1000)):
            return bad("limit")
    elif method == "contacts.photo":
        if not _int(p.get("contact_id")):
            return bad("contact_id")
        if not optional("size", lambda v: v in ("thumb", "full")):
            return bad("size")
    elif method in ("messages.list", "messages.search"):
        search = method == "messages.search"
        if search and not (isinstance(p.get("query"), str) and 1 <= len(p["query"]) <= 200):
            return bad("query")
        if not search and not _int(p.get("thread_id")):
            return bad("thread_id")
        if search and not optional("thread_id", _int):
            return bad("thread_id")
        if not optional("limit", lambda v: _int(v, 1, 200 if search else 500)):
            return bad("limit")
        if not optional("before", _cursor):
            return bad("before")
    elif method == "message.get":
        if p.get("kind") not in ("sms", "mms"):
            return bad("kind")
        if not _int(p.get("id")):
            return bad("id")
    elif method in ("message.mark_read", "message.delete"):
        one = "kind" in p or "id" in p
        if one == ("thread_id" in p):
            return bad()
        if one and (p.get("kind") not in ("sms", "mms") or not _int(p.get("id"))):
            return bad("kind" if p.get("kind") not in ("sms", "mms") else "id")
        if not one and not _int(p.get("thread_id")):
            return bad("thread_id")
        if not optional("read", lambda v: type(v) is bool):
            return bad("read")
    elif method == "sms.send":
        recipients = p.get("recipients")
        if not isinstance(recipients, list) or not recipients:
            return bad("recipients")
        if len(recipients) > LIMITS["max_recipients"]:
            return "too_many_recipients", ""
        seen = set()
        for value in recipients:
            if not isinstance(value, str) or len(value) > 64:
                return bad("recipients")
            number = value.translate(_STRIP)
            if not re.fullmatch(r"\+?[0-9]{3,20}", number) or number in seen:
                return bad("recipients")
            seen.add(number)
        text = p.get("text")
        if not isinstance(text, str) or not text or "\x00" in text or \
                any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
            return bad("text")
        if sum(2 if ord(ch) > 0xFFFF else 1 for ch in text) > LIMITS["max_text_chars"]:
            return "too_large", ""
        if not optional("sub_id", lambda v: _int(v, -1)):
            return bad("sub_id")
        if not optional("delivery_report", lambda v: type(v) is bool):
            return bad("delivery_report")
        if not optional("client_ref", lambda v: isinstance(v, str)
                        and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", v)):
            return bad("client_ref")
    elif method in ("sms.status",):
        if "send_id" in p and "client_ref" in p:
            return bad("client_ref")
        if "send_id" not in p and "client_ref" not in p:
            return bad("send_id")
        if "send_id" in p and not _int(p.get("send_id")):
            return bad("send_id")
        if "client_ref" in p and not (isinstance(p["client_ref"], str)
                                      and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", p["client_ref"])):
            return bad("client_ref")
    elif method == "mms.parts":
        if not _int(p.get("id")):
            return bad("id")
    elif method == "mms.part_data":
        if not _int(p.get("part_id")):
            return bad("part_id")
    elif method == "subscribe":
        events = p.get("events")
        if not isinstance(events, list) or not events or any(e not in _EVENTS for e in events):
            return bad("events")
    elif method == "unsubscribe":
        if not optional("events", lambda v: isinstance(v, list) and all(e in _EVENTS for e in v)):
            return bad("events")
    elif method == "backup.export":
        if not optional("thread_id", _int):
            return bad("thread_id")
        if not optional("window", lambda v: _int(v, 1, 64)):
            return bad("window")
        for name in ("include_mms", "include_mms_data"):
            if not optional(name, lambda v: type(v) is bool):
                return bad(name)
    elif method in ("backup.cancel",):
        if not _int(p.get("export_id")):
            return bad("export_id")
    elif method == "backup.ack":
        if not _int(p.get("export_id")):
            return bad("export_id")
        if not _int(p.get("seq"), 0, 2 ** 31):
            return bad("seq")
    elif method == "backup.restore.begin":
        if not _int(p.get("sms_count"), 1, 1_000_000):
            return bad("sms_count")
        if not optional("source", lambda v: isinstance(v, str) and len(v) <= 100):
            return bad("source")
    elif method == "backup.restore.chunk":
        items = p.get("items")
        if not _int(p.get("restore_id")):
            return bad("restore_id")
        if not isinstance(items, list) or not 1 <= len(items) <= 500 or \
                not all(isinstance(i, dict) for i in items):
            return bad("items")
    elif method == "backup.restore.end":
        if not _int(p.get("restore_id")):
            return bad("restore_id")
    return None


def socket_conn() -> tuple[SocketStream, SocketConn]:
    """(the client's stream, the phone's conn) of a fresh socket pair."""
    a, b = socket.socketpair()
    return SocketStream(a), SocketConn(b)


def serve_pair(phone: FakePhone) -> SocketStream:
    """A client stream to *phone*, served on a thread of its own."""
    client, server = socket_conn()
    threading.Thread(target=phone.serve, args=(server,), daemon=True).start()
    return client


__all__ = ["FakePhone", "PACKAGE", "SocketConn", "SocketStream", "check", "frame_blob", "frame_json",
           "serve_pair", "socket_conn"]
