"""Messages over ADB: the companion app's transport, and the shell's without
it - each bound to one ADB session (one phone, by its serial).

* :class:`CompanionTransport` speaks the companion protocol
  (core.messages_protocol) over ``localabstract:axross-companion``, which
  the session opens (``AdbSession.open_stream``, core.adb_stream). What it
  can do follows the companion's hello: its capabilities, the runtime
  permissions granted on the phone, and whether it is the default SMS app
  (only that one may mark read, delete and restore - Android's rule).
* :class:`ShellTransport` is the way without the companion, read-only:
  the SMS store through ``content query`` as the shell (core.adb_device;
  the shell may read it on some builds only), and "send" opens the phone's
  SMS app with number and text - a person at the phone taps Send.

:func:`describe` makes the phone picker's entry of a session: its model
and serial, so two phones - also two of the same model - are told apart.
"""

from __future__ import annotations

import hashlib
import json
import logging
import queue
import re
import threading
import time
import uuid
from collections.abc import Callable

from core import adb_device as A
from core import adb_stream  # noqa: F401 - drops adb_shell's packet dumps from its log
from core import messages_model as M
from core import messages_protocol as P
from core.i18n import tr
from core.messages_transport import (
    Cancelled,
    MessagesError,
    NotSent,
    PhoneTarget,
    SendUncertain,
    Transport,
    Unsupported,
    never,
)

log = logging.getLogger(__name__)

#: Seconds a restore waits for the phone's user to tap Restore.
RESTORE_WAIT = 330.0
#: Seconds a backup may be quiet (no items) before it is given up.
BACKUP_QUIET = 120.0
#: ``unknown_token`` answers in a row, each right after the token was given,
#: before axross says something else holds the companion's socket (N-L2).
MAX_TOKEN_REFUSALS = 3
#: backup.items events on their way at most (backup.export's window).
BACKUP_WINDOW = 8
_REF = re.compile(r"[A-Za-z0-9_-]{1,64}")
#: The largest contact photo taken (a "thumb" is far smaller; some phones
#: keep the camera's picture).
MAX_PHOTO_BYTES = 16 * 1024 * 1024
#: The most conversations and contacts read (a phone that pages for ever is
#: stopped there, with a note).
MAX_LISTED = 200_000
#: A restore chunk's JSON at most (the companion takes 4 MiB a request).
RESTORE_CHUNK_BYTES = 3 * 1024 * 1024


# ---------------------------------------------------------------------------
# Which phone a session is
# ---------------------------------------------------------------------------


def session_serial(session) -> str:
    """The serial of the phone *session* is bound to (the adb server's, the
    one asked for over USB) or its TCP address."""
    for value in (getattr(session, "serial", None),
                  getattr(session.__dict__.get("_device"), "serial", None),
                  session.__dict__.get("_usb_serial")):
        if isinstance(value, str) and value:
            return value
    host, port = session.__dict__.get("_host"), session.__dict__.get("_port")
    if host:
        return f"{host}:{port}"
    return str(getattr(session, "name", "") or "ADB")


def session_production(session) -> bool:
    return bool(getattr(getattr(session, "_axross_profile", None), "production", False))


def describe(session, cancel: Callable[[], bool] = never) -> PhoneTarget:
    """The picker's entry of *session* (blocking: asks the phone its model
    and its own serial number). Its key is ``adb:<the phone's serial>``
    (``ro.serialno``): one phone over USB and over the network is one phone
    with one window, whatever its two ADB serials (a USB serial, an
    address); the ADB serial when the phone does not tell its own."""
    serial = session_serial(session)
    model = hardware = device = ""
    try:
        tools = A.AndroidTools(session, cancelled=cancel, deadline=time.monotonic() + 15)
        props = tools.getprops(["ro.product.manufacturer", "ro.product.model", "ro.serialno"])
        model = " ".join(v for v in (props.get("ro.product.manufacturer", ""),
                                     props.get("ro.product.model", "")) if v).strip()
        found = props.get("ro.serialno", "").strip()
        hardware = found if re.fullmatch(r"[A-Za-z0-9._:-]{4,64}", found) and \
            not placeholder_serial(found) else ""
        device = device_id(tools)
    except (OSError, ValueError, InterruptedError) as exc:
        log.info("Messages: the phone's model could not be read (%s)", type(exc).__name__)
    nick = getattr(getattr(session, "_axross_profile", None), "name", "") or ""
    usb = bool(session.__dict__.get("_usb"))
    how = tr("USB") if usb else tr("ADB over the network")
    label = " · ".join(v for v in (nick or model or tr("Android phone"), serial, how) if v)
    detail = model if nick and model else ""
    # (the model is part of the key: two phones of two kinds never share a
    # window, whatever serial their builds tell - N-M2)
    key = f"adb:{hardware}@{_key_part(model)}" if hardware else \
        f"adb:{serial}#{id(session):x}" if placeholder_serial(serial) else f"adb:{serial}"
    return PhoneTarget("adb", key, M.clean(label), M.clean(detail),
                       session, session_production(session), device)


def device_id(tools) -> str:
    """The phone's own id - ``settings get secure android_id``, made on its
    first start, so two phones of one model and serial differ - hashed
    (it is never kept or shown as it is); "" when it does not tell."""
    try:
        _status, out = tools.run("settings", "get", "secure", "android_id")
    except (OSError, ValueError, InterruptedError, AttributeError) as exc:
        log.info("Messages: the phone's device id could not be read (%s)", type(exc).__name__)
        return ""
    value = (out or "").strip()
    if not re.fullmatch(r"[0-9A-Fa-f]{8,64}", value):
        return ""
    return hashlib.sha256(b"axross-messages-device:" + value.lower().encode("ascii")).hexdigest()[:32]


#: Serial numbers many builds tell, so they name no one phone (MediaTek's
#: and others' defaults): they never key a window (N-M2).
PLACEHOLDER_SERIALS = frozenset({
    "0123456789abcdef", "0123456789", "123456789", "1234567890", "1234567890abcdef",
    "unknown", "null", "none", "default", "serial", "serialno", "android", "emulator",
    "abcdef0123456789", "fedcba9876543210", "0000", "00000000", "0000000000000000",
})


def placeholder_serial(serial: str) -> bool:
    """Whether *serial* is no phone's own (empty, a known default, one
    repeated character)."""
    plain = (serial or "").strip().casefold()
    return not plain or plain in PLACEHOLDER_SERIALS or len(set(plain)) == 1


def _key_part(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (text or "").casefold()).strip("-")[:60] or "phone"


# ---------------------------------------------------------------------------
# Companion
# ---------------------------------------------------------------------------

#: Protocol error codes -> what the window says.
_ERRORS = {
    "permission_denied": "The companion app lacks a permission on the phone ({permission}); "
                         "grant it in the app or with Grant Permissions.",
    "not_default_sms_app": "Only the phone's default SMS app may change messages (Android's "
                           "rule); make the companion the default SMS app to do this.",
    "rate_limited": "The companion's sending limit is reached (20 messages a minute, 100 an "
                    "hour); try again in {retry} s.",
    "too_many_recipients": "Too many recipients for one send (at most {max}).",
    "too_large": "The text is too long for one send.",
    "no_subscription": "That SIM is not active on the phone.",
    "not_found": "The phone has no such message any more.",
    "busy": "The phone is busy with another request; try again.",
    "user_denied": "The phone's user said no.",
    "not_implemented": "This companion app cannot do that yet.",
}


def companion_error(exc: BaseException) -> MessagesError:
    """A MessagesError the window can show for *exc* (never data)."""
    if isinstance(exc, MessagesError):
        return exc
    if isinstance(exc, P.CompanionError):
        text = _ERRORS.get(exc.code)
        if text is not None:
            retry = exc.data.get("retry_after_ms")
            fields = {"permission": str(exc.data.get("permission", "?"))[:40],
                      "max": str(exc.data.get("max", "?"))[:10],
                      "retry": str(max(1, retry // 1000)) if type(retry) is int else "60"}
            err = MessagesError(tr(text).format(**fields))
        else:
            err = MessagesError(tr("The companion app refused: {code}").format(code=exc.code[:60]))
        err.code = exc.code  # type: ignore[attr-defined]
        return err
    if isinstance(exc, P.CompanionTimeout):
        return MessagesError(tr("The phone did not answer in time."))
    if isinstance(exc, (P.ConnectionLost, ConnectionError)):
        return MessagesError(tr("The connection to the companion app broke."))
    if isinstance(exc, InterruptedError):
        return Cancelled(tr("Stopped."))
    return MessagesError(tr("The phone could not do it ({kind}).").format(kind=type(exc).__name__))


#: What a send takes (core.messages_model.check_send, shared with Bluetooth).
MAX_RECIPIENTS = M.SEND_RECIPIENTS
MAX_TEXT_UNITS = M.SEND_TEXT_UNITS
MAX_PARTS = M.SEND_PARTS
check_send = M.check_send


def _id_of(ident: str) -> tuple[str, int]:
    kind, _, own = ident.partition(":")
    if kind not in ("sms", "mms") or not own.isdigit():
        raise ValueError("not a companion message id")
    return kind, int(own)


class CompanionTransport(Transport):
    """The companion app over the ADB session *session* (see the module).
    *open_stream* replaces the session's stream (the tests)."""

    kind = "adb"
    EVENTS = ("message.received", "messages.changed")

    def __init__(self, session, *, client_version: str = "", open_stream=None,
                 request_timeout: float = P.REQUEST_TIMEOUT, start_service=None) -> None:
        super().__init__()
        self.session = session
        self.serial = session_serial(session) if session is not None else ""
        self._open_stream = open_stream or (lambda: session.open_stream(P.DESTINATION))
        #: start_service(token): ``am start-foreground-service ... --es token`` -
        #: the service learns the token this transport proves itself with.
        self._start_service = start_service
        #: This transport's token: 32 random bytes, never logged, kept in memory.
        self.token = P.new_token()
        #: How often the token was given to the service (the first connect;
        #: again when nothing listened or it said ``unknown_token``).
        self.tokens_given = 0
        #: ``unknown_token`` answers in a row right after the token was given:
        #: at MAX_TOKEN_REFUSALS something else holds the socket (N-L2).
        self._refused_in_row = 0
        #: send_id -> client_ref of this service run's sends (for events of a
        #: companion that does not name the ref; cleared with a new run).
        self._refs: dict[int, str] = {}
        #: send_id -> its status events that came before its answer named
        #: the ref (a companion of 0.1.1 sends them right behind it)
        self._unmatched: dict[int, list] = {}
        self._refs_lock = threading.Lock()
        self._backup: queue.Queue | None = None
        self._restore: queue.Queue | None = None
        self.list_note = ""
        self.contacts_note = ""
        self.client = P.CompanionClient(self._stream, token=self.token,
                                        client_version=client_version,
                                        on_event=self._event, events=self.EVENTS,
                                        request_timeout=request_timeout)
        self.hello: P.Hello | None = None
        self.note = ""

    def _give_token(self) -> None:
        from core import messages_companion as MC

        try:
            self._start_service(self.token)
        except MC.CompanionNotTrusted as exc:
            # (checked again before the token goes: the app was replaced)
            raise P.CompanionImpostor(str(exc)) from exc
        self.tokens_given += 1
        with self._refs_lock:   # (a new run of the service may count send ids anew)
            self._refs.clear()
            self._unmatched.clear()

    @property
    def store(self) -> str:
        """The companion's store of sends now (hello's ``sends.store``; ""
        when it keeps none)."""
        hello = self.client.hello or self.hello
        return hello.sends_store if hello is not None else ""

    @property
    def send_floor(self) -> int:
        """The companion's next send id as this connection's hello said
        (revision 2; 0 unknown): a send over it, if accepted, has at least
        that id."""
        hello = self.client.hello or self.hello
        return hello.sends_next_id if hello is not None and hello.sends_next_id >= 1 else 0

    @property
    def outbox_key(self) -> str:
        """Whose outbox (core.messages_outbox) this transport's sends are
        kept in: the companion's store - it is the phone's, kept across the
        companion's runs - or the ADB serial without one."""
        return f"companion:{self.store}" if self.store else f"adb:{self.serial}"

    def _stream(self):
        """A stream to the companion. Its service is told this transport's
        token at the first connect, and again when it stopped (nothing
        listens: that starts it) or no longer knows the token (the last
        hello said ``unknown_token``): it keeps tokens in memory only. A
        service that says ``unknown_token`` again and again right after it
        was given the token is not the companion's (N-L2)."""
        if self._start_service is not None and self.client.last_error == "unknown_token":
            self._refused_in_row += 1
            if self._refused_in_row >= MAX_TOKEN_REFUSALS:
                log.warning("Messages: the companion's socket refuses every token given to it")
                raise P.CompanionImpostor("what answers on the companion's socket never knows "
                                          "the token given to the companion")
        if self._start_service is not None and (
                self.tokens_given == 0 or self.client.last_error == "unknown_token"):
            self._give_token()
        try:
            return self._open_stream()
        except ConnectionRefusedError:
            if self._start_service is None:
                raise
            self._give_token()
            time.sleep(1.0)   # (the service was just started: its socket follows)
            return self._open_stream()

    # -- life ---------------------------------------------------------------

    def open(self, cancel=never) -> None:
        try:
            try:
                self.hello = self.client.connect()
            except P.CompanionError as exc:
                if exc.code != "unknown_token" or self._start_service is None:
                    raise
                # (another start of the service pushed the token out: given
                # again, tried once more)
                self._give_token()
                try:
                    self.hello = self.client.connect()
                except P.CompanionError as again:
                    if again.code == "unknown_token":
                        raise P.CompanionImpostor("the companion's socket refused the token "
                                                  "right after it was given") from again
                    raise
            self._refused_in_row = 0
        except ConnectionRefusedError as exc:
            raise CompanionMissing(tr("The companion app is not running on the phone.")) from exc
        except P.CompanionImpostor as exc:
            err = MessagesError(tr(
                "Something else answers on the companion's socket on the phone: it could not "
                "prove it is the companion axross started. Nothing was sent to it. Close other "
                "apps on the phone, or restart the phone, and connect again."))
            err.code = "impostor"  # type: ignore[attr-defined]
            raise err from exc
        except P.CompanionError as exc:
            if exc.code == "unsupported_protocol":
                raise MessagesError(tr("The companion app on the phone speaks another protocol "
                                       "version; update it (Install Companion…).")) from exc
            raise companion_error(exc) from exc
        except (OSError, P.ProtocolError) as exc:
            raise companion_error(exc) from exc
        self._capabilities_from(self.hello)

    def _capabilities_from(self, hello: P.Hello) -> None:
        caps, perms = hello.capabilities, hello.permissions
        have = set()
        reading = {"threads", "messages"} <= caps and perms.get("READ_SMS", False)
        if reading:
            have.add("read")
            if "messages.search" in caps:
                have.add("search")
            if {"mms.parts", "mms.part_data"} <= caps:
                have.add("mms")
            if "backup.export" in caps:
                have.add("backup")
            if "backup.restore" in caps:
                # (the restore itself asks the phone's user, and makes the
                # companion the default SMS app for it)
                have.add("restore")
            if hello.default_sms_app:
                have |= {c for c, need in (("mark_read", "message.mark_read"),
                                           ("delete", "message.delete")) if need in caps}
        if "contacts" in caps and perms.get("READ_CONTACTS", False):
            have.add("contacts")
            if "contacts.photo" in caps:
                have.add("photos")
        if "sms.send" in caps and perms.get("SEND_SMS", False):
            have.add("send")
        if "subscribe" in caps and perms.get("RECEIVE_SMS", True) and reading:
            have.add("events")
        if "subscriptions" in caps and perms.get("READ_PHONE_STATE", False):
            have.add("sims")
        if self.session is not None:
            have.add("compose")
        from core import messages_companion as MC

        # (only what axross uses and grants: a permission of a method it
        # never asks for - companion 0.3.0's READ_CALL_LOG - is no reason
        # to warn, and Grant Permissions would never grant it)
        missing = [p for p, ok in sorted(perms.items()) if not ok and p in MC.PERMISSIONS]
        notes = []
        if missing:
            notes.append(tr("Not granted on the phone: {names}").format(names=", ".join(missing)))
        self.note = "; ".join(notes)
        self.missing_permissions = tuple(missing)
        self.capabilities = frozenset(have)
        if self.read_only_reason:
            self.set_read_only(self.read_only_reason)
        model = M.clean(hello.android.get("model", ""))
        self.description = tr("Companion app {version} over ADB ({serial})").format(
            version=hello.app_version or "?", serial=self.serial or model)

    def close(self) -> None:
        self.client.close()

    def _call(self, method: str, params: dict | None = None, timeout: float | None = None,
              cancel=never) -> dict:
        try:
            return self.client.request(method, params, timeout, cancel)
        except Exception as exc:  # noqa: BLE001 - said in the window's words
            raise companion_error(exc) from exc

    # -- events -------------------------------------------------------------

    def _event(self, name: str, data: dict) -> None:
        if name == "state":
            state = data.get("state", "")
            if state == "connected" and self.client.hello is not None:
                self._refused_in_row = 0
                self._capabilities_from(self.client.hello)
            self.emit(M.Event("state", detail=state))
        elif name == "message.received":
            try:
                message = M.from_wire(data.get("message"))
            except ValueError:
                return
            self.emit(M.Event("received", message=message, thread_id=message.thread_id))
        elif name == "messages.changed":
            self.emit(M.Event("changed"))
        elif name in ("sms.sent", "sms.failed", "sms.delivered"):
            send_id, index = data.get("send_id"), data.get("index")
            if type(send_id) is not int or type(index) is not int:
                return
            # by the send's client_ref - never by its send id alone: a new run
            # of the companion may count send ids anew (N-M1)
            ref = data.get("client_ref")
            if not (isinstance(ref, str) and _REF.fullmatch(ref)):
                with self._refs_lock:
                    ref = self._refs.get(send_id)
                    if not ref:
                        # (before its answer was taken: kept until it is)
                        if len(self._unmatched) < 64:
                            self._unmatched.setdefault(send_id, []).append((name, data))
                        return
            status = {"sms.sent": "sent", "sms.failed": "failed"}.get(name)
            if name == "sms.delivered":
                status = {"complete": "delivered", "failed": "failed"}.get(data.get("status"), "")
                if not status:
                    return
            detail = str(data.get("reason") or "")[:40] if name == "sms.failed" else ""
            self.emit(M.Event("status", ident=f"{ref}:{index}", status=status, detail=detail))
        elif name.startswith("backup.restore"):
            if self._restore is not None:
                self._restore.put((name, data))
        elif name.startswith("backup."):
            target = self._backup
            if target is None:
                return
            blobs = {}
            if name == "backup.items":
                for item in data.get("items") or []:
                    for part in (item.get("parts") or []) if isinstance(item, dict) else []:
                        ref = part.get("data") if isinstance(part, dict) else None
                        if isinstance(ref, dict) and type(ref.get("blob")) is int:
                            got = self.client.blob_data(ref["blob"])
                            if got is not None:
                                blobs[ref["blob"]] = got
            # (the reader never blocks for good: while the backup reads, a full
            # queue holds the export back - the protocol's flow control; once
            # it ended, what still comes is dropped)
            while self._backup is target and not self.client._closed.is_set():
                try:
                    target.put((name, data, blobs), timeout=0.2)
                    return
                except queue.Full:
                    continue
        elif name == "session.closing":
            reason = str(data.get("reason", ""))[:40]
            self.emit(M.Event("closing", detail=reason))

    # -- reading ------------------------------------------------------------

    def threads(self, cancel=never, progress=None) -> list[M.Thread]:
        self.need("read")
        out: list[M.Thread] = []
        offset = 0
        while True:
            if cancel():
                raise Cancelled(tr("Stopped."))
            result = self._call("threads.list", {"offset": offset, "limit": 1000}, cancel=cancel)
            for raw in result.get("threads") or []:
                thread = _thread_of(raw)
                if thread is not None:
                    out.append(thread)
            if progress is not None:
                progress(len(out))
            nxt = result.get("next_offset")
            if type(nxt) is not int or nxt <= offset:
                return out
            if len(out) >= MAX_LISTED:
                self.list_note = tr("Only the first {n} conversations are listed.").format(
                    n=MAX_LISTED)
                return out
            offset = nxt

    def messages(self, thread, cursor=None, limit=100, cancel=never) -> M.Page:
        self.need("read")
        if not thread.id.isdigit():
            raise ValueError("not a companion thread")
        params = {"thread_id": int(thread.id), "limit": max(1, min(500, int(limit)))}
        if isinstance(cursor, dict):
            params["before"] = cursor
        result = self._call("messages.list", params, cancel=cancel)
        items = []
        for raw in result.get("messages") or []:
            try:
                items.append(M.from_wire(raw))
            except ValueError:
                continue
        nxt = result.get("next")
        return M.Page(tuple(items), nxt if isinstance(nxt, dict) else None, thread.count)

    def search(self, query, limit=200, cancel=never) -> list[M.Message]:
        self.need("search")
        query = query.strip()[:200]
        if not query:
            return []
        result = self._call("messages.search", {"query": query, "limit": max(1, min(200, limit))},
                            cancel=cancel)
        out = []
        for raw in result.get("messages") or []:
            try:
                out.append(M.from_wire(raw))
            except ValueError:
                continue
        return out

    def contacts(self, cancel=never) -> list[M.Contact]:
        self.need("contacts")
        out: list[M.Contact] = []
        offset = 0
        while True:
            if cancel():
                raise Cancelled(tr("Stopped."))
            result = self._call("contacts.list", {"offset": offset, "limit": 1000}, cancel=cancel)
            for raw in result.get("contacts") or []:
                contact = _contact_of(raw)
                if contact is not None:
                    out.append(contact)
            nxt = result.get("next_offset")
            if type(nxt) is not int or nxt <= offset:
                return out
            if len(out) >= MAX_LISTED:
                self.contacts_note = tr("Only the first {n} contacts are read.").format(
                    n=MAX_LISTED)
                return out
            offset = nxt

    def contact_photo(self, contact, cancel=never) -> bytes:
        if not self.can("photos") or not contact.has_photo or not contact.id.isdigit():
            return b""
        try:
            result = self.client.request("contacts.photo", {"contact_id": int(contact.id),
                                                            "size": "thumb"}, None, cancel)
            return self.client.take_blob(result.get("photo"), max_bytes=MAX_PHOTO_BYTES)
        except P.CompanionError as exc:
            if exc.code == "not_found":
                return b""
            raise companion_error(exc) from exc
        except Exception as exc:  # noqa: BLE001
            raise companion_error(exc) from exc

    def attachment_data(self, message, attachment, cancel=never, max_bytes=64 * 1024 * 1024) -> bytes:
        if attachment.data:
            return attachment.data
        self.need("mms")
        if not attachment.id.isdigit():
            raise ValueError("not a companion part")
        try:
            result = self.client.request("mms.part_data", {"part_id": int(attachment.id)},
                                         120.0, cancel)
            return self.client.take_blob(result.get("data"), max_bytes=max_bytes)
        except Exception as exc:  # noqa: BLE001
            raise companion_error(exc) from exc

    def sims(self, cancel=never) -> list[M.Sim]:
        if not self.can("sims"):
            return []
        result = self._call("subscriptions.list", {}, cancel=cancel)
        out = []
        for raw in result.get("subscriptions") or []:
            if not isinstance(raw, dict) or type(raw.get("sub_id")) is not int:
                continue
            name = M.clean(raw.get("display_name")) or tr("SIM {n}").format(
                n=(raw.get("slot_index") or 0) + 1)
            carrier = M.clean(raw.get("carrier_name"))
            label = f"{name} ({carrier})" if carrier and carrier != name else name
            out.append(M.Sim(raw["sub_id"], label))
        default = result.get("default_sms_sub_id")
        out.sort(key=lambda s: (s.slot != default, s.slot))
        return out

    # -- changes ------------------------------------------------------------

    @property
    def limits(self) -> dict:
        return self.hello.limits if self.hello is not None else {}

    def send(self, recipients, text, sim=None, cancel=never, *,
             client_ref: str | None = None) -> M.SendResult:
        """One sms.send of *text* to *recipients* (at most the companion's
        max_recipients - more are refused, not split: its rate limit counts
        each) under *client_ref*, the send's one identity (core.messages_outbox:
        made when the user pressed Send, kept by every retry - the companion
        refuses one ref twice, and says ``duplicate``). The ident of
        recipient *i* is ``<client_ref>:<i>``; its status events carry it.

        Only an error the companion answered, or a request that never left
        (stopped before it was written, no stream at all), means "not
        sent" (:class:`NotSent`, or Cancelled for a stop). Every other
        failure once the request was handed on - of any class: a write that
        failed, a lost or late answer, a stream whose framing broke, a stop
        while it was on its way, a fault of this code - is
        :class:`SendUncertain` (N-H2, N3-M1): the default is "may have been
        sent", and only proof makes it "not sent"."""
        self.need("send")
        text = M.normalise_text(text)
        limits = self.limits
        try:
            numbers = check_send(list(recipients), text,
                                 max_recipients=_limit(limits, "max_recipients", MAX_RECIPIENTS),
                                 max_units=_limit(limits, "max_text_chars", MAX_TEXT_UNITS),
                                 max_parts=_limit(limits, "max_parts", MAX_PARTS))
        except M.SendRefused as exc:
            raise NotSent(str(exc)) from None
        ref = client_ref or uuid.uuid4().hex
        if not _REF.fullmatch(ref):
            raise ValueError("a client_ref of 1 to 64 letters, digits, - and _")
        params = {"recipients": numbers, "text": text, "delivery_report": True,
                  "client_ref": ref}
        if sim is not None:
            params["sub_id"] = int(sim)
        store, floor = self.store, self.send_floor
        idents = tuple(f"{ref}:{n}" for n in range(len(numbers)))
        try:
            result = self.client.request("sms.send", params, 60.0, cancel)
        except P.CompanionError as exc:
            # (an answer: the phone refused it - or the request was refused
            # here before it was written)
            raise NotSent(str(companion_error(exc))) from exc
        except BaseException as exc:  # noqa: BLE001 - "not sent" only on proof
            if getattr(exc, "written", None) is False:
                if isinstance(exc, P.RequestCancelled):
                    raise Cancelled(tr("Stopped before it was sent: nothing was sent.")) from None
                raise NotSent(tr("Not sent: there was no connection to the companion app.")
                              ) from None
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            log.info("Messages: a send's end is not known (%s); it may have been sent",
                     type(exc).__name__)
            raise SendUncertain(tr("The message may have been sent: its answer was lost. "
                                   "axross asks the phone once it answers again."), ref, store,
                                idents=idents, floor=floor) from None
        send_id = result.get("send_id")
        if type(send_id) is not int:
            raise SendUncertain(tr("The companion app gave no send id: the message may have "
                                   "been sent."), ref, store, idents=idents, floor=floor)
        with self._refs_lock:
            self._refs[send_id] = ref
            early = self._unmatched.pop(send_id, [])
        for name, data in early:
            self._event(name, data)
        duplicate = result.get("duplicate") is True
        log.info("Messages: a send to %d recipient(s) was handed to the phone%s", len(numbers),
                 " (it had it already: not sent again)" if duplicate else "")
        return M.SendResult(idents, ref=ref, duplicate=duplicate, store=store, floor=floor,
                            states=("pending",) * len(idents))

    def send_status(self, ref: str, cancel=never, *, store: str = "", floor: int = 0,
                    sent_ms: int = 0) -> list[tuple[str, str, str]] | str | None:
        """What became of the send *ref* (its client_ref), as the phone has
        it: ``[(ident, status, reason)]`` - status pending, sent, delivered,
        failed or unknown; ``"pending"`` while the companion still checks
        it; ``None`` when it never got it: it was not sent. That last answer
        is believed only on the companion's own, clock-free proof
        (:meth:`not_found_proves`): else it is ``"unknown"`` - it may have
        been sent. (*sent_ms* is no longer looked at: the phone forgets by
        its own clock, which this computer cannot see - N3-M3.)"""
        try:
            result = self.client.request("sms.status", {"client_ref": ref}, None, cancel)
        except P.CompanionError as exc:
            if exc.code == "not_found":
                return None if self.not_found_proves(store, floor, exc.data) else "unknown"
            raise companion_error(exc) from exc
        except Exception as exc:  # noqa: BLE001
            raise companion_error(exc) from exc
        if result.get("pending") is True:
            return "pending"
        out = []
        for entry in result.get("recipients") or []:
            if not isinstance(entry, dict) or type(entry.get("index")) is not int:
                continue
            state = {"sending": "pending", "sent": "sent", "delivered": "delivered",
                     "failed": "failed", "delivery_failed": "failed",
                     "unknown": "unknown"}.get(entry.get("state"), "unknown")
            out.append((f"{ref}:{entry['index']}", state, str(entry.get("reason") or "")[:40]))
        if type(result.get("send_id")) is int:
            self._refs[result["send_id"]] = ref
        return out

    @staticmethod
    def not_found_proves(store: str, floor: int, data: dict | None) -> bool:
        """Whether "the companion has no send of that ref" means "it was not
        sent", for a send that went to *store* over a connection whose hello
        said the next send id was *floor*. Protocol 2's revision 2 says in
        the answer the highest send id its store ever dropped
        (``dropped_through``) and which store answers: if the send had been
        accepted it would have an id of at least *floor*, so with nothing at
        or past *floor* dropped, by the same store, it was never accepted.
        No clock takes part - the phone's may jump (N3-M3). Anything less
        (an older companion, another store, no floor) proves nothing."""
        data = data if isinstance(data, dict) else {}
        dropped, answered = data.get("dropped_through"), data.get("store")
        return (bool(store) and answered == store and type(floor) is int and floor >= 1
                and type(dropped) is int and 0 <= dropped < floor)

    def compose(self, recipient, text, cancel=never) -> str:
        return _compose(self.session, recipient, text, cancel)

    def mark_read(self, messages, read, cancel=never) -> None:
        self.need("mark_read")
        for message in messages:
            kind, ident = _id_of(message.id)
            self._call("message.mark_read", {"kind": kind, "id": ident, "read": bool(read)},
                       cancel=cancel)

    def mark_thread_read(self, thread: M.Thread, read: bool = True, cancel=never) -> None:
        self.need("mark_read")
        self._call("message.mark_read", {"thread_id": int(thread.id), "read": bool(read)},
                   cancel=cancel)

    def delete_thread(self, thread: M.Thread, cancel=never) -> None:
        """The whole conversation, in one request (message.delete by thread_id)."""
        self.need("delete")
        self._call("message.delete", {"thread_id": int(thread.id)}, timeout=120.0, cancel=cancel)

    def delete(self, messages, cancel=never) -> None:
        self.need("delete")
        for message in messages:
            kind, ident = _id_of(message.id)
            self._call("message.delete", {"kind": kind, "id": ident}, cancel=cancel)

    # -- backup -------------------------------------------------------------

    def backup(self, writer, cancel=never, progress=None) -> int:
        """Every message into *writer*. With a companion that takes acks
        (``backup.ack``, revision 1) at most :data:`BACKUP_WINDOW` events are
        on their way, each acked once written: a slow writer slows only the
        export, and the reader reads on - other requests are answered
        meanwhile (N-L4). Without, a full queue holds the reader back (the
        stream's own flow control)."""
        self.need("backup")
        hello = self.client.hello or self.hello
        acking = hello is not None and "backup.ack" in hello.capabilities
        self._backup = queue.Queue() if acking else queue.Queue(maxsize=16)
        export_id = None
        try:
            params = {"include_mms": True, "include_mms_data": True}
            if acking:
                params["window"] = BACKUP_WINDOW
            result = self._call("backup.export", params, cancel=cancel)
            export_id = result.get("export_id")
            total = (result.get("sms_count") or 0) + (result.get("mms_count") or 0)
            done = 0
            quiet_since = time.monotonic()
            while True:
                if cancel():
                    raise Cancelled(tr("Stopped."))
                try:
                    name, data, blobs = self._backup.get(timeout=0.5)
                except queue.Empty:
                    if time.monotonic() - quiet_since > BACKUP_QUIET:
                        raise MessagesError(tr("The phone stopped sending the backup."))
                    if not self.client.connected:
                        raise MessagesError(tr("The connection to the companion app broke."))
                    continue
                quiet_since = time.monotonic()
                if data.get("export_id") != export_id:
                    continue
                if name == "backup.items":
                    for item in data.get("items") or []:
                        if isinstance(item, dict):
                            writer.wire(item, blobs)
                            done += 1
                    if acking and type(data.get("seq")) is int:
                        self._call("backup.ack", {"export_id": export_id, "seq": data["seq"]},
                                   timeout=30.0, cancel=cancel)
                    if progress is not None:
                        progress(done, total)
                elif name == "backup.done":
                    return done
                elif name == "backup.failed":
                    raise companion_error(P.CompanionError(str(data.get("code") or "internal")))
        except BaseException:
            ended, self._backup = self._backup, None   # the reader stops waiting at once
            _drain(ended)
            if export_id is not None:
                # (asked, not waited for: the export may be ending already)
                threading.Thread(target=self._cancel_export, args=(export_id,),
                                 name="companion-backup-cancel", daemon=True).start()
            raise
        finally:
            ended, self._backup = self._backup, None
            _drain(ended)

    def _cancel_export(self, export_id) -> None:
        try:
            self.client.request("backup.cancel", {"export_id": export_id}, 10.0)
        except Exception:  # noqa: BLE001 - stopping anyway
            pass

    def restore(self, items, cancel=never, progress=None, *, source: str = "") -> int:
        """The SMS of a backup written back to the phone - after its user
        approved it there. *items* is the backup's path (read twice, line by
        line: counted, then sent - never all in memory) or an iterable of
        message objects. Chunks are at most 500 items and
        :data:`RESTORE_CHUNK_BYTES` of JSON; a stop after the approval still
        ends the restore on the phone (it reminds its user to give the
        default SMS app back). Returns the messages inserted."""
        self.need("restore")

        def stream():
            source_items = M.backup_items(items) if isinstance(items, str) else items
            for item in source_items:
                if isinstance(item, dict) and item.get("kind") == "sms":
                    yield {k: v for k, v in item.items() if k != "parts"}

        total = 0
        for _item in stream():
            total += 1
            if total % 5000 == 0 and cancel():
                raise Cancelled(tr("Stopped."))
        if not total:
            raise MessagesError(tr("The backup holds no SMS to restore."))
        self._restore = queue.Queue()
        restore_id = None
        approved = False
        try:
            begun = self._call("backup.restore.begin", {"sms_count": min(total, 1_000_000),
                                                        "source": M.clean(source, 100)},
                               cancel=cancel)
            restore_id = begun.get("restore_id")
            deadline = time.monotonic() + RESTORE_WAIT
            while True:
                if cancel():
                    raise Cancelled(tr("Stopped."))
                if time.monotonic() > deadline:
                    raise MessagesError(tr("Nobody answered on the phone."))
                try:
                    _name, data = self._restore.get(timeout=0.5)
                except queue.Empty:
                    continue
                if data.get("restore_id") != restore_id:
                    continue
                state = data.get("state")
                if state == "approved":
                    approved = True
                    break
                raise MessagesError({
                    "denied": tr("The phone's user said no."),
                    "not_default_sms_app": tr("The companion app did not become the default SMS "
                                              "app, so Android does not let it write messages."),
                    "expired": tr("Nobody answered on the phone."),
                }.get(state, tr("The restore was refused on the phone.")))
            inserted = done = size = 0
            chunk: list[dict] = []
            for item in stream():
                encoded = len(json.dumps(item, ensure_ascii=False).encode("utf-8")) + 1
                if chunk and (len(chunk) >= 500 or size + encoded > RESTORE_CHUNK_BYTES):
                    inserted += self._restore_chunk(restore_id, chunk, cancel)
                    done += len(chunk)
                    if progress is not None:
                        progress(done, total)
                    chunk, size = [], 0
                chunk.append(item)
                size += encoded
            if chunk:
                inserted += self._restore_chunk(restore_id, chunk, cancel)
                done += len(chunk)
                if progress is not None:
                    progress(done, total)
            return inserted
        finally:
            self._restore = None
            if approved and restore_id is not None:
                try:
                    self.client.request("backup.restore.end", {"restore_id": restore_id}, 30.0)
                except Exception:  # noqa: BLE001 - ended as far as it can be
                    log.info("Messages: the restore's end was not answered")

    def _restore_chunk(self, restore_id, chunk: list[dict], cancel) -> int:
        if cancel():
            raise Cancelled(tr("Stopped."))
        result = self._call("backup.restore.chunk", {"restore_id": restore_id, "items": chunk},
                            timeout=120.0, cancel=cancel)
        return int(result.get("inserted") or 0)


def _limit(limits: dict, name: str, default: int) -> int:
    value = limits.get(name)
    return value if type(value) is int and value > 0 else default


def _drain(target) -> None:
    if target is None:
        return
    while True:
        try:
            target.get_nowait()
        except queue.Empty:
            return


class CompanionMissing(MessagesError):
    """Nothing listens on the companion's socket: not installed or not running."""


def _thread_of(raw) -> M.Thread | None:
    if not isinstance(raw, dict) or type(raw.get("id")) is not int:
        return None
    recipients = [r for r in raw.get("recipients") or [] if isinstance(r, dict)]
    addresses = tuple(M.clean(r.get("address"), M.NUMBER_CAP) for r in recipients if r.get("address"))
    names = tuple(M.clean(r.get("name")) if r.get("name") else "" for r in recipients
                  if r.get("address"))
    return M.Thread(str(raw["id"]), addresses, M.clean(raw.get("snippet"), 200),
                    raw.get("date") if type(raw.get("date")) is int else 0,
                    raw.get("unread_count") if type(raw.get("unread_count")) is int else 0,
                    raw.get("message_count") if type(raw.get("message_count")) is int else -1,
                    raw.get("has_attachment") is True, names if any(names) else ())


_LABELS = {"mobile": "mobile", "home": "home", "work": "work", "main": "main", "other": "other"}


def _contact_of(raw) -> M.Contact | None:
    if not isinstance(raw, dict) or type(raw.get("id")) is not int:
        return None
    numbers = []
    for entry in raw.get("numbers") or []:
        if not isinstance(entry, dict) or not entry.get("number"):
            continue
        kind = entry.get("type") if isinstance(entry.get("type"), str) else ""
        label = M.clean(entry.get("label"), 40) if kind == "custom" else _LABELS.get(kind, M.clean(kind, 20))
        numbers.append((M.clean(entry.get("number"), M.NUMBER_CAP), label))
    return M.Contact(str(raw["id"]), M.clean(raw.get("name")), tuple(numbers),
                     raw.get("has_photo") is True)


def _compose(session, recipient: str, text: str, cancel) -> str:
    if session is None:
        raise Unsupported(tr("This connection cannot open the phone's SMS app."))
    number = M.plain_number(recipient)
    try:
        A.AndroidTools(session, cancelled=cancel).compose_sms({"number": number, "text": text})
    except (A.DeviceRefused, ValueError) as exc:
        raise MessagesError(tr("The phone's SMS app could not be opened ({reason}).").format(
            reason=type(exc).__name__)) from exc
    return tr("The SMS app is open on the phone with the text; nothing has been sent. Tap Send "
              "on the phone.")


# ---------------------------------------------------------------------------
# The shell (no companion)
# ---------------------------------------------------------------------------

_INDEX_ROW = re.compile(r"Row: [0-9]+ _id=([0-9]{1,12}), thread_id=([0-9]{0,12}|NULL), "
                        r"address=(.*?), date=([0-9]{1,15}|NULL), read=([0-9]|NULL), "
                        r"type=([0-9]|NULL)")


class ShellTransport(Transport):
    """The SMS store as the shell sees it (read-only), and compose."""

    kind = "adb"

    def __init__(self, session) -> None:
        super().__init__()
        self.session = session
        self.serial = session_serial(session)
        self.capabilities = frozenset({"compose"})
        self.description = tr("ADB without the companion app ({serial}): reading only").format(
            serial=self.serial)
        self._index: M.ThreadIndex | None = None
        self._headers: dict[str, M.Message] = {}
        self.note = ""

    def _tools(self, cancel) -> A.AndroidTools:
        return A.AndroidTools(self.session, cancelled=cancel)

    def open(self, cancel=never) -> None:
        tools = self._tools(cancel)
        try:
            _status, out = tools.run("content", "query", "--uri", "content://sms", "--projection",
                                     "_id", "--where", "_id=0", cap=64 * 1024)
        except (OSError, ValueError) as exc:
            raise MessagesError(tr("The phone did not answer ({kind}).").format(
                kind=type(exc).__name__)) from exc
        if tools._content_refusal(out, "reading the SMS store") is None:
            self.capabilities = frozenset({"read", "compose"})
            self.note = tr("Without the companion app the messages are only read, and Send opens "
                           "the phone's SMS app.")
        else:
            self.note = tr("Android does not let the shell read the SMS store on this phone; "
                           "install the companion app to read and send.")
        if self.read_only_reason:
            self.set_read_only(self.read_only_reason)

    def threads(self, cancel=never, progress=None) -> list[M.Thread]:
        self.need("read")
        tools = self._tools(cancel)
        _status, out = tools.run("content", "query", "--uri", "content://sms", "--projection",
                                 "_id:thread_id:address:date:read:type", "--sort", "date DESC",
                                 cap=64 * 1024 * 1024, timeout=180.0)
        refused = tools._content_refusal(out, "reading the SMS store")
        if refused is not None:
            raise MessagesError(tr("Android refused to read the SMS store."))
        index = M.ThreadIndex()
        headers: dict[str, M.Message] = {}
        for n, line in enumerate(out.replace("\r", "").split("\n")):
            match = _INDEX_ROW.fullmatch(line.strip())
            if match is None:
                continue
            ident, thread, address, date, read, kind = match.groups()
            box = A.SMS_TYPES.get(int(kind)) if kind.isdigit() else None
            address = M.clean(address, M.NUMBER_CAP) if address != "NULL" else ""
            message = M.Message(
                id=f"sms:{ident}", thread_id=thread if thread.isdigit() else
                M.thread_id_for([address]), addresses=(address,) if address else (), body="",
                date_ms=int(date) if date.isdigit() else 0, box=box if box in M.BOXES else "inbox",
                read=read != "0", status="sent" if box == "sent" else "", complete=False)
            headers[message.id] = message
            index.add(message)
            if n % 5000 == 0 and cancel():
                raise Cancelled(tr("Stopped."))
        self._index, self._headers = index, headers
        threads = index.threads()
        # the newest messages' text for the list (one query each, the first ones)
        out_threads = []
        for n, thread in enumerate(threads):
            if n < 40 and not cancel():
                members = index.members(thread.id)
                row = tools.read_sms(int(members[0][4:]), 200) if members else None
                if row is not None:
                    thread = M.Thread(thread.id, thread.addresses, M.clean(row.get("body"), 200),
                                      thread.date_ms, thread.unread, thread.count, thread.has_mms)
            out_threads.append(thread)
        if progress is not None:
            progress(len(out_threads))
        return out_threads

    def messages(self, thread, cursor=None, limit=50, cancel=never) -> M.Page:
        self.need("read")
        if self._index is None:
            self.threads(cancel)
        members = self._index.members(thread.id)
        start = cursor if isinstance(cursor, int) else 0
        page = members[start:start + max(1, min(50, int(limit)))]
        tools = self._tools(cancel)
        items = []
        for ident in page:
            if cancel():
                raise Cancelled(tr("Stopped."))
            head = self._headers[ident]
            row = tools.read_sms(int(ident[4:]), A.SMS_BODY_MAX)
            body = M.clean(row.get("body"), M.BODY_CAP, lines=True) if row else ""
            items.append(M.Message(head.id, head.thread_id, head.addresses, body, head.date_ms,
                                   head.box, head.read, head.status, "sms"))
        end = start + len(page)
        return M.Page(tuple(items), end if end < len(members) else None, len(members))

    def compose(self, recipient, text, cancel=never) -> str:
        self.need("compose")
        return _compose(self.session, recipient, text, cancel)


__all__ = ["CompanionMissing", "CompanionTransport", "SendUncertain", "ShellTransport",
           "companion_error", "placeholder_serial",
           "describe", "session_production", "session_serial"]
