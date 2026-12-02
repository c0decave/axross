"""A fake BlueZ OBEX daemon (``org.bluez.obex``) for the Messages tests: MAP
and PBAP of made-up phones, on a private D-Bus.

Run as ``python tests/fake_obexd.py`` with ``DBUS_SESSION_BUS_ADDRESS``
pointing at a private bus (tests/obexd_testkit.py starts it beside the fake
``org.bluez`` of tests/fake_bluez.py). It speaks D-Bus through jeepney, not
QtDBus, for the reason tests/fake_bluez.py gives: a fake that does not
share the client's D-Bus library catches its marshalling mistakes.

What it serves, modelled on obexd of BlueZ 5 (``doc/org.bluez.obex.*``):

* ``/org/bluez/obex`` - org.bluez.obex.Client1 (CreateSession with a
  ``Target`` of map or pbap, RemoveSession);
* ``/org/bluez/obex/client/sessionN`` - org.bluez.obex.Session1
  (Destination, Target) and org.bluez.obex.MessageAccess1 (SetFolder,
  ListFolders, ListFilterFields, ListMessages with every filter field
  type-checked, UpdateInbox, PushMessage) or
  org.bluez.obex.PhonebookAccess1 (Select, GetSize, PullAll, List);
* ``.../messageHANDLE`` - org.bluez.obex.Message1 (Get, and Read / Deleted
  through Properties.Set), made when a listing names it (announced with
  InterfacesAdded, as obexd does) or when the phone reports a new message
  (``new_message``: only Folder and Type, as an MNS report gives);
* ``.../transferN`` - org.bluez.obex.Transfer1: queued, active, complete
  (or error) with PropertiesChanged; the object goes a moment after it
  ended, as obexd's does;
* ``/`` - org.freedesktop.DBus.ObjectManager (GetManagedObjects,
  InterfacesAdded, InterfacesRemoved); Properties Get / GetAll / Set.

A phone's messages are made cheaply: ``generate`` describes *count*
messages by a formula (100,000 cost a list of ints), ``add_message`` adds
real ones - also without a time (``"timestamp": None``: no ``Timestamp``
in the listing, as a draft often has none; listed first, never by a
``PeriodEnd``) or as an MMS of many tiny MIME parts (``tiny_parts``).
Contacts likewise: ``generate_contacts`` (more than 65,535 of them -
``GetSize`` then says 65,535, it is a uint16 as in obexd) and
``add_photo_contact`` (a big photo, folded as phones fold it).
A transfer can end as obexd's can when the client is slow: its object
gone without a status (``vanish_next``); hang on the wire until the client
cancels it (``hang_next``: Transfer1.Cancel ends it with "error"); or go
slowly, its ``Transferred`` growing step by step (``slow_next``).
Signatures of incoming calls are checked as obexd checks them: a wrong one
is org.freedesktop.DBus.Error.InvalidArgs, a filter value of the wrong type
org.bluez.obex.Error.InvalidArguments.

Tests steer it through ``org.axross.test.FakeObexd.Command(s) -> s`` on
``/org/axross/test`` (see :meth:`FakeObexd.command`).
"""

from __future__ import annotations

import base64
import bisect
import hashlib
import json
import os
import sys
import time
from itertools import count

from jeepney import DBusAddress, HeaderFields, MessageType, new_error, new_method_return, new_signal
from jeepney.bus_messages import message_bus
from jeepney.io.blocking import open_dbus_connection

SERVICE = "org.bluez.obex"
OM = "org.freedesktop.DBus.ObjectManager"
PROPS = "org.freedesktop.DBus.Properties"
CLIENT = "org.bluez.obex.Client1"
SESSION = "org.bluez.obex.Session1"
MAP = "org.bluez.obex.MessageAccess1"
MESSAGE = "org.bluez.obex.Message1"
TRANSFER = "org.bluez.obex.Transfer1"
PBAP = "org.bluez.obex.PhonebookAccess1"
CONTROL = "org.axross.test.FakeObexd"
CONTROL_PATH = "/org/axross/test"
CLIENT_PATH = "/org/bluez/obex"
FAILED = "org.bluez.obex.Error.Failed"
INVALID = "org.bluez.obex.Error.InvalidArguments"

TARGETS = {"map": "00001132-0000-1000-8000-00805f9b34fb",
           "pbap": "0000112f-0000-1000-8000-00805f9b34fb"}
#: ListMessages filter fields and their D-Bus types (obexd's map.c).
LIST_FILTER = {"Offset": "q", "MaxCount": "q", "SubjectLength": "y", "Fields": "as",
               "Types": "as", "PeriodBegin": "s", "PeriodEnd": "s", "Read": "b",
               "Recipient": "s", "Sender": "s", "Priority": "b"}
FOLDER_FILTER = {"Offset": "q", "MaxCount": "q"}
PULL_FILTER = {"Format": "s", "Order": "s", "Offset": "q", "MaxCount": "q", "Fields": "as",
               "FilterAll": "b"}
PUSH_ARGS = {"Transparent": "b", "Retry": "b", "Charset": "s"}
FIELD_NAMES = ("subject", "timestamp", "sender", "sender-address", "recipient",
               "recipient-address", "type", "size", "reception-status", "text",
               "attachment-size", "priority", "read", "sent", "protected", "replyto")
#: listing field -> Message1 property and its type
FIELD_PROPS = {"subject": ("Subject", "s"), "timestamp": ("Timestamp", "s"),
               "sender": ("Sender", "s"), "sender-address": ("SenderAddress", "s"),
               "recipient": ("Recipient", "s"), "recipient-address": ("RecipientAddress", "s"),
               "type": ("Type", "s"), "size": ("Size", "u"), "reception-status": ("Status", "s"),
               "text": ("Text", "b"), "attachment-size": ("AttachmentSize", "u"),
               "priority": ("Priority", "b"), "read": ("Read", "b"), "sent": ("Sent", "b"),
               "protected": ("Protected", "b"), "replyto": ("ReplyTo", "s")}
MESSAGE_TYPES = {"Folder": "s", "Subject": "s", "Timestamp": "s", "Sender": "s",
                 "SenderAddress": "s", "ReplyTo": "s", "Recipient": "s", "RecipientAddress": "s",
                 "Type": "s", "Size": "u", "Status": "s", "AttachmentSize": "u", "Text": "b",
                 "Priority": "b", "Read": "b", "Sent": "b", "Protected": "b"}
FOLDERS = ("inbox", "outbox", "sent", "deleted", "draft")
GEN_BASE_MS = 1_790_000_000_000   # 2026-09-21: the newest generated message
#: The sort time of a message without a timestamp: before every dated one.
UNDATED = 2 ** 62
UINT16 = 65535


def map_time(ms: int) -> str:
    return time.strftime("%Y%m%dT%H%M%S", time.localtime(ms / 1000))


def gen_number(thread: int) -> str:
    return f"+1555555{thread:04d}"


def bmessage(entry: dict) -> bytes:
    """The bMessage obexd hands a client for *entry* (an SMS or an MMS)."""
    kind = "MMS" if entry["type"] == "mms" else "SMS_GSM"
    if kind == "MMS":
        boundary = "axrossboundary"
        parts = [f"--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{entry['body']}\r\n"]
        tiny = f"--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\nx\r\n"
        parts.extend([tiny] * int(entry.get("tiny_parts", 0)))
        for part in entry.get("parts", []):
            parts.append(f"--{boundary}\r\nContent-Type: {part['mime']}; name=\"{part['name']}\"\r\n"
                         f"Content-Disposition: attachment; filename=\"{part['name']}\"\r\n"
                         f"Content-Transfer-Encoding: base64\r\n\r\n{part['b64']}\r\n")
        content = (f"Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\nMIME-Version: 1.0\r\n"
                   "\r\n" + "".join(parts) + f"--{boundary}--").encode()
    else:
        content = entry["body"].replace("\n", "\r\n").encode()
    msg = b"BEGIN:MSG\r\n" + content + b"\r\nEND:MSG\r\n"
    other = entry["sender_address"] or entry["recipient_address"]
    head = ["BEGIN:BMSG", "VERSION:1.0", "STATUS:" + ("READ" if entry["read"] else "UNREAD"),
            "TYPE:" + kind, "FOLDER:telecom/msg/" + entry["folder"],
            "BEGIN:VCARD", "VERSION:2.1", "N:" + entry.get("sender", ""),
            "TEL:" + entry["sender_address"], "END:VCARD",
            "BEGIN:BENV", "BEGIN:VCARD", "VERSION:2.1", "N:", "TEL:" + other, "END:VCARD",
            "BEGIN:BBODY", "CHARSET:UTF-8", f"LENGTH:{len(msg)}"]
    return ("\r\n".join(head) + "\r\n").encode() + msg + b"END:BBODY\r\nEND:BENV\r\nEND:BMSG\r\n"


class Phone:
    """A made-up phone's MAP and PBAP data."""

    def __init__(self, address: str, spec: dict) -> None:
        self.address = address
        self.map = spec.get("map", True)
        self.pbap = spec.get("pbap", True)
        self.refuse = spec.get("refuse")             # {"name":..., "text":...}
        self.pbap_refuse = spec.get("pbap_refuse")
        self.delay = float(spec.get("delay", 0))
        self.mns = spec.get("mns", True)
        #: what ListMessages does with a PeriodEnd: "heed", "refuse", "ignore"
        self.period = spec.get("period", "heed")
        #: handle -> explicit message entry
        self.explicit: dict[str, dict] = {}
        #: folder -> sorted [(-timestamp_ms, key)]; key an int (generated) or handle
        self.order: dict[str, list] = {f: [] for f in FOLDERS}
        self.gen = None
        self.handles = count(0x1_0000_0000)   # (above every generated one's handle)
        self.seq = count()
        self.deleted = 0
        self.contacts: list[str] = []      # vCard texts
        self.gen_contacts = 0              # and that many made by a formula after them
        self.pushed: list[dict] = []
        self.fail_next = 0
        self.fail_mode = ""
        #: the next PushMessage takes the push, then answers this D-Bus error
        #: (a bus link that dropped while the call was on its way)
        self.push_error = ""
        self.vanish_next = 0
        self.vanish_mode = "silent"
        #: the next pushes hang (active) until Transfer1.Cancel - after
        #: hang_skip pushes that go as usual
        self.hang_next = 0
        self.hang_skip = 0
        #: the next transfers (push, Get, PullAll) go slowly: (count, steps, step_s)
        self.slow_next = (0, 0, 0.0)

    def generate(self, total: int, threads: int, long_every: int = 0) -> None:
        self.gen = {"count": total, "threads": max(1, threads), "long": long_every}
        for folder in FOLDERS:
            self.order[folder] = [o for o in self.order[folder] if not isinstance(o[2], int)]
        for i in range(total):
            folder = "sent" if i % 3 == 0 else "inbox"
            self.order[folder].append((-(GEN_BASE_MS - i * 60_000), next(self.seq), i))
        for folder in FOLDERS:
            self.order[folder].sort()

    def gen_entry(self, i: int) -> dict:
        thread = i % self.gen["threads"]
        folder = "sent" if i % 3 == 0 else "inbox"
        body = f"Generated message {i} in thread {thread}"
        if self.gen["long"] and i % self.gen["long"] == 0:
            body = body + " " + ("long text " * 40) + "the end"
        number = gen_number(thread)
        return {"handle": f"{i:016x}", "folder": folder, "type": "sms-gsm", "body": body,
                "timestamp": GEN_BASE_MS - i * 60_000, "read": i >= 10 or folder == "sent",
                "sender": "" if folder == "sent" else f"Thread {thread}",
                "sender_address": "" if folder == "sent" else number,
                "recipient": f"Thread {thread}" if folder == "sent" else "",
                "recipient_address": number if folder == "sent" else "", "deleted": False}

    def add(self, entry: dict) -> dict:
        handle = entry.get("handle") or f"{next(self.handles):016x}"
        full = {"handle": handle, "folder": "inbox", "type": "sms-gsm", "body": "",
                "timestamp": int(time.time() * 1000), "read": False, "sender": "",
                "sender_address": "", "recipient": "", "recipient_address": "",
                "deleted": False, "parts": []}
        full.update(entry)
        full["handle"] = handle
        self.explicit[handle] = full
        when = UNDATED if full["timestamp"] is None else full["timestamp"]
        bisect.insort(self.order[full["folder"]], (-when, next(self.seq), handle))
        return full

    def contact_count(self) -> int:
        return len(self.contacts) + self.gen_contacts

    def cards(self, offset: int, count: int) -> list[str]:
        """The vCards *offset* to *offset* + *count* (explicit, then made)."""
        out = self.contacts[offset:offset + count]
        first = max(0, offset - len(self.contacts))
        last = min(self.gen_contacts, offset + count - len(self.contacts))
        out.extend(f"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Made {i}\r\nTEL;TYPE=CELL:+1666{i:07d}\r\n"
                   "END:VCARD\r\n" for i in range(first, last))
        return out

    def entry(self, key) -> dict:
        if isinstance(key, int):
            handle = f"{key:016x}"
            if handle in self.explicit:      # a generated one changed (read, deleted)
                return self.explicit[handle]
            return self.gen_entry(key)
        return self.explicit[key]

    def by_handle(self, handle: str) -> dict | None:
        if handle in self.explicit:
            return self.explicit[handle]
        if self.gen is not None:
            try:
                i = int(handle, 16)
            except ValueError:
                return None
            if 0 <= i < self.gen["count"] and handle == f"{i:016x}":
                return self.gen_entry(i)
        return None

    def change(self, handle: str, **changes) -> dict:
        entry = dict(self.by_handle(handle))
        entry.update(changes)
        self.explicit[handle] = entry
        return entry


def _check_dict(values: dict, types: dict) -> str:
    """"" when every key of *values* (jeepney: (sig, value)) is known and of
    its type, else the error text."""
    for key, (sig, _value) in values.items():
        want = types.get(key)
        if want is None:
            return f"unknown filter field {key}"
        if sig != want:
            return f"{key} must be '{want}', got '{sig}'"
    return ""


def _parse_time(text: str) -> int:
    try:
        return int(time.mktime(time.strptime(text[:15], "%Y%m%dT%H%M%S")) * 1000)
    except ValueError:
        return -1


class FakeObexd:
    def __init__(self) -> None:
        self.conn = open_dbus_connection(bus="SESSION")
        self.phones: dict[str, Phone] = {}
        #: session path -> {"phone", "target", "folder", "pb", "messages": set}
        self.sessions: dict[str, dict] = {}
        #: transfer path -> {"status", "session", ...}
        self.transfers: dict[str, dict] = {}
        self.session_ids = count(1)
        self.transfer_ids = count(1)
        self.calls: list[dict] = []
        self.timers: list[tuple[float, object]] = []
        #: transfers the client cancelled
        self.cancelled: list[str] = []
        self.linger = 0.5
        self.transfer_delay = 0.02
        self.announce = True
        self.running = True

    # -- plumbing -----------------------------------------------------------------------

    def emit(self, path, interface, member, signature, body) -> None:
        self.conn.send(new_signal(DBusAddress(path, interface=interface), member, signature, body))

    def reply(self, msg, signature=None, body=()) -> None:
        self.conn.send(new_method_return(msg, signature, body))

    def error(self, msg, name: str, text: str = "") -> None:
        self.conn.send(new_error(msg, name, "s", (text or name.rsplit(".", 1)[-1],)))

    def later(self, seconds: float, callback) -> None:
        self.timers.append((time.monotonic() + seconds, callback))

    def changed(self, path, interface, props: dict) -> None:
        self.emit(path, PROPS, "PropertiesChanged", "sa{sv}as", (interface, props, []))

    def run(self) -> None:
        self.conn.send_and_get_reply(message_bus.RequestName(SERVICE))
        print("ready", flush=True)
        while self.running:
            now = time.monotonic()
            due = [t for t in self.timers if t[0] <= now]
            self.timers = [t for t in self.timers if t[0] > now]
            for _when, callback in due:
                callback()
            wait = min((t[0] for t in self.timers), default=now + 0.2) - time.monotonic()
            try:
                msg = self.conn.receive(timeout=max(0.0, min(wait, 0.2)))
            except TimeoutError:
                continue
            if msg.header.message_type != MessageType.method_call:
                continue
            try:
                self.dispatch(msg)
            except Exception as exc:  # noqa: BLE001 - a broken test command, said back
                self.error(msg, "org.freedesktop.DBus.Error.Failed", f"fake: {exc!r}")

    def dispatch(self, msg) -> None:
        fields = msg.header.fields
        path = fields.get(HeaderFields.path)
        interface = fields.get(HeaderFields.interface)
        member = fields.get(HeaderFields.member)
        signature = fields.get(HeaderFields.signature, "")
        if interface != CONTROL:
            self.calls.append({"path": path, "interface": interface, "member": member,
                               "signature": signature, "body": _jsonable(msg.body)})
        handler = getattr(self, f"on_{(interface or '').replace('.', '_')}_{member}", None)
        if handler is None:
            self.error(msg, "org.freedesktop.DBus.Error.UnknownMethod",
                       f"no method {interface}.{member} at {path}")
            return
        expected = getattr(handler, "signature", None)
        if expected is not None and signature != expected:
            self.error(msg, "org.freedesktop.DBus.Error.InvalidArgs",
                       f"{member} wants ({expected}), got ({signature})")
            return
        handler(msg, path, *msg.body)

    # -- objects -----------------------------------------------------------------------

    def session_of(self, path: str) -> dict | None:
        base = "/".join(path.split("/")[:6])
        return self.sessions.get(base)

    def message_of(self, path: str):
        session = self.session_of(path)
        leaf = path.rsplit("/", 1)[-1]
        if session is None or not leaf.startswith("message") or path not in session["messages"]:
            return None, None
        entry = session["phone"].by_handle(leaf[len("message"):])
        if entry is None or entry.get("deleted"):
            return None, None
        return session, entry

    def message_props(self, entry: dict, fields=None) -> dict:
        props = {"Folder": ("s", "/telecom/msg/" + entry["folder"]),
                 "Subject": ("s", entry["body"][:255]),
                 "Timestamp": ("s", map_time(entry["timestamp"] or 0)),
                 "Sender": ("s", entry["sender"]), "SenderAddress": ("s", entry["sender_address"]),
                 "Recipient": ("s", entry["recipient"]),
                 "RecipientAddress": ("s", entry["recipient_address"]),
                 "Type": ("s", entry["type"]), "Size": ("u", len(entry["body"].encode())),
                 "Status": ("s", "complete"), "Text": ("b", True),
                 "AttachmentSize": ("u", sum(len(p["b64"]) * 3 // 4 for p in entry.get("parts", []))),
                 "Priority": ("b", False), "Read": ("b", bool(entry["read"])),
                 "Sent": ("b", entry["folder"] == "sent"), "Protected": ("b", False)}
        if entry["timestamp"] is None:
            del props["Timestamp"]   # (obexd sets no property the listing lacks)
        if fields:
            wanted = {FIELD_PROPS[f][0] for f in fields if f in FIELD_PROPS} | {"Folder", "Type"}
            props = {k: v for k, v in props.items() if k in wanted}
        return props

    def message_path(self, session_path: str, entry: dict) -> str:
        return f"{session_path}/message{entry['handle']}"

    def register(self, session_path: str, entry: dict, props: dict) -> str:
        path = self.message_path(session_path, entry)
        session = self.sessions[session_path]
        if path not in session["messages"]:
            session["messages"].add(path)
            if self.announce:
                self.emit("/", OM, "InterfacesAdded", "oa{sa{sv}}", (path, {MESSAGE: props}))
        return path

    def new_transfer(self, session_path: str, *, write=None, fail=False, name="",
                     vanish: str = "", hang: bool = False, slow=(0, 0.0), size: int = 1000) -> str:
        """A transfer: queued, active, then complete (error when *fail*),
        its object gone :attr:`linger` seconds later. *vanish* ends it as a
        client can see obexd's end when its GUI thread is slow: the object
        goes at once with no status said ("silent"), or the status
        (error) comes only after it went ("late_error"). *hang*: it stays
        active (its bytes written to the phone, the phone's answer not
        come) until Transfer1.Cancel. *slow* (steps, seconds): it goes in
        that many steps, ``Transferred`` growing at each."""
        path = f"{session_path}/transfer{next(self.transfer_ids)}"
        self.transfers[path] = {"status": "queued", "session": session_path, "name": name,
                                "size": size, "transferred": 0, "write": write}
        self.emit("/", OM, "InterfacesAdded", "oa{sa{sv}}",
                  (path, {TRANSFER: {"Status": ("s", "queued"), "Name": ("s", name)}}))
        steps, step_s = slow

        def active():
            if path not in self.transfers:
                return   # (cancelled while queued)
            if fail == "queued":
                # (refused before a byte went: it never becomes active)
                self.transfers[path]["status"] = "error"
                self.changed(path, TRANSFER, {"Status": ("s", "error")})
                self.later(self.linger, gone)
                return
            self.transfers[path]["status"] = "active"
            self.changed(path, TRANSFER, {"Status": ("s", "active")})
            if hang:
                self.transfers[path]["transferred"] = size   # (out; no answer comes)
                return
            if steps:
                self.later(step_s, lambda: step(1))
                return
            self.later(self.transfer_delay, finish)

        def step(n):
            if path not in self.transfers or self.transfers[path]["status"] != "active":
                return
            done = size * n // (steps + 1)
            self.transfers[path]["transferred"] = done
            self.changed(path, TRANSFER, {"Transferred": ("t", done)})
            self.later(step_s, (lambda: step(n + 1)) if n < steps else finish)

        def finish():
            if path not in self.transfers or self.transfers[path]["status"] != "active":
                return   # (cancelled)
            self.transfers[path]["transferred"] = size   # (its bytes went to the phone)
            ok = not fail and vanish != "late_error"
            if ok and write is not None:
                try:
                    write()
                except OSError:
                    ok = False
            status = "complete" if ok else "error"
            if vanish:
                gone()
                if vanish == "late_error":
                    self.later(0.3, lambda: self.changed(path, TRANSFER, {"Status": ("s", "error")}))
                return
            self.transfers[path]["status"] = status
            self.changed(path, TRANSFER, {"Status": ("s", status)})
            self.later(self.linger, gone)

        def gone():
            if self.transfers.pop(path, None) is not None:
                self.emit("/", OM, "InterfacesRemoved", "oas", (path, [TRANSFER]))

        self.later(max(self.transfer_delay, 0.3) if fail == "queued" else self.transfer_delay,
                   active)
        return path

    # -- ObjectManager / Properties -------------------------------------------------------

    def on_org_freedesktop_DBus_ObjectManager_GetManagedObjects(self, msg, path):
        objects = {CLIENT_PATH: {CLIENT: {}}}
        for spath, session in self.sessions.items():
            iface = MAP if session["target"] == "map" else PBAP
            objects[spath] = {SESSION: {"Destination": ("s", session["phone"].address),
                                        "Target": ("s", TARGETS[session["target"]])}, iface: {}}
        self.reply(msg, "a{oa{sa{sv}}}", (objects,))

    def _props_of(self, path: str, interface: str):
        if interface == TRANSFER and path in self.transfers:
            transfer = self.transfers[path]
            return {"Status": ("s", transfer["status"]), "Name": ("s", transfer["name"]),
                    "Size": ("t", transfer["size"]), "Transferred": ("t", transfer["transferred"])}
        if interface == MESSAGE:
            _session, entry = self.message_of(path)
            return self.message_props(entry) if entry is not None else None
        if interface == SESSION and path in self.sessions:
            s = self.sessions[path]
            return {"Destination": ("s", s["phone"].address), "Target": ("s", TARGETS[s["target"]])}
        return None

    def on_org_freedesktop_DBus_Properties_Get(self, msg, path, interface, name):
        props = self._props_of(path, interface)
        if props is None:
            self.error(msg, "org.freedesktop.DBus.Error.UnknownObject", f"no object {path}")
        elif name not in props:
            self.error(msg, "org.freedesktop.DBus.Error.InvalidArgs", f"no property {name}")
        else:
            self.reply(msg, "v", (props[name],))
    on_org_freedesktop_DBus_Properties_Get.signature = "ss"

    def on_org_freedesktop_DBus_Properties_GetAll(self, msg, path, interface):
        props = self._props_of(path, interface)
        if props is None:
            self.error(msg, "org.freedesktop.DBus.Error.UnknownObject", f"no object {path}")
        else:
            self.reply(msg, "a{sv}", (props,))
    on_org_freedesktop_DBus_Properties_GetAll.signature = "s"

    def on_org_freedesktop_DBus_Properties_Set(self, msg, path, interface, name, value):
        session, entry = self.message_of(path)
        if interface != MESSAGE or entry is None:
            self.error(msg, "org.freedesktop.DBus.Error.UnknownObject", f"no object {path}")
            return
        sig, val = value
        if name not in ("Read", "Deleted"):
            self.error(msg, "org.freedesktop.DBus.Error.PropertyReadOnly", name)
            return
        if sig != "b":
            self.error(msg, "org.freedesktop.DBus.Error.InvalidArgs", f"{name} must be 'b'")
            return
        phone = session["phone"]
        if name == "Read":
            phone.change(entry["handle"], read=bool(val))
            self.reply(msg)
            self.changed(path, MESSAGE, {"Read": ("b", bool(val))})
        else:
            if val:
                phone.change(entry["handle"], deleted=True)
                phone.deleted += 1
                session["messages"].discard(path)
            self.reply(msg)
            if val:
                self.emit("/", OM, "InterfacesRemoved", "oas", (path, [MESSAGE]))
    on_org_freedesktop_DBus_Properties_Set.signature = "ssv"

    # -- Transfer1 ----------------------------------------------------------------------

    def on_org_bluez_obex_Transfer1_Cancel(self, msg, path):
        transfer = self.transfers.get(path)
        if transfer is None:
            self.error(msg, "org.freedesktop.DBus.Error.UnknownObject", f"no object {path}")
            return
        if transfer["status"] not in ("queued", "active"):
            self.error(msg, "org.bluez.obex.Error.NotInProgress", "Not in progress")
            return
        transfer["status"] = "error"
        self.cancelled.append(path)
        if transfer.get("hang") and transfer.get("write") is not None:
            transfer["write"]()   # (its bytes had reached the phone)
        self.reply(msg)
        self.changed(path, TRANSFER, {"Status": ("s", "error")})

        def gone():
            if self.transfers.pop(path, None) is not None:
                self.emit("/", OM, "InterfacesRemoved", "oas", (path, [TRANSFER]))
        self.later(self.linger, gone)
    on_org_bluez_obex_Transfer1_Cancel.signature = ""

    # -- Client1 ------------------------------------------------------------------------

    def on_org_bluez_obex_Client1_CreateSession(self, msg, path, destination, args):
        if path != CLIENT_PATH:
            self.error(msg, "org.freedesktop.DBus.Error.UnknownObject", path)
            return
        bad = _check_dict(args, {"Target": "s", "Source": "s", "Channel": "y", "PSM": "q"})
        if bad:
            self.error(msg, INVALID, bad)
            return
        target = args.get("Target", ("s", ""))[1].lower()
        if target not in TARGETS:
            self.error(msg, INVALID, "Invalid target")
            return
        phone = self.phones.get(destination.upper())
        if phone is None:
            self.later(0.05, lambda: self.error(msg, FAILED, "Host is down"))
            return
        refuse = phone.refuse if target == "map" else phone.pbap_refuse
        if refuse:
            self.later(phone.delay, lambda: self.error(msg, refuse.get("name", FAILED),
                                                       refuse.get("text", "")))
            return
        if (target == "map" and not phone.map) or (target == "pbap" and not phone.pbap):
            self.later(phone.delay, lambda: self.error(msg, FAILED,
                                                       "Unable to find service record"))
            return
        spath = f"{CLIENT_PATH}/client/session{next(self.session_ids)}"
        self.sessions[spath] = {"phone": phone, "target": target, "folder": [], "pb": None,
                                "messages": set()}
        iface = MAP if target == "map" else PBAP

        def done():
            self.emit("/", OM, "InterfacesAdded", "oa{sa{sv}}", (spath, {
                SESSION: {"Destination": ("s", phone.address), "Target": ("s", TARGETS[target])},
                iface: {}}))
            self.reply(msg, "o", (spath,))
        self.later(phone.delay, done)
    on_org_bluez_obex_Client1_CreateSession.signature = "sa{sv}"

    def on_org_bluez_obex_Client1_RemoveSession(self, msg, path, session):
        if self.sessions.pop(session, None) is None:
            self.error(msg, INVALID, "Invalid session")
            return
        self.reply(msg)
        self.emit("/", OM, "InterfacesRemoved", "oas", (session, [SESSION]))
    on_org_bluez_obex_Client1_RemoveSession.signature = "o"

    # -- MessageAccess1 -------------------------------------------------------------------

    def _map_session(self, msg, path):
        session = self.sessions.get(path)
        if session is None or session["target"] != "map":
            self.error(msg, "org.freedesktop.DBus.Error.UnknownObject", f"no MAP session {path}")
            return None
        return session

    def on_org_bluez_obex_MessageAccess1_SetFolder(self, msg, path, name):
        session = self._map_session(msg, path)
        if session is None:
            return
        parts = [p for p in name.split("/") if p]
        folder = [] if name.startswith("/") else list(session["folder"])
        for part in parts:
            if part == "..":
                if folder:
                    folder.pop()
            else:
                folder.append(part)
        valid = (folder[:2] == ["telecom", "msg"][:len(folder[:2])] and len(folder) <= 3 and
                 (len(folder) < 3 or folder[2] in FOLDERS))
        if not valid:
            self.error(msg, FAILED, "Not Found")
            return
        session["folder"] = folder
        self.reply(msg)
    on_org_bluez_obex_MessageAccess1_SetFolder.signature = "s"

    def on_org_bluez_obex_MessageAccess1_ListFolders(self, msg, path, flt):
        session = self._map_session(msg, path)
        if session is None:
            return
        bad = _check_dict(flt, FOLDER_FILTER)
        if bad:
            self.error(msg, INVALID, bad)
            return
        names = list(FOLDERS) if session["folder"] == ["telecom", "msg"] else []
        self.reply(msg, "aa{sv}", ([{"Name": ("s", n)} for n in names],))
    on_org_bluez_obex_MessageAccess1_ListFolders.signature = "a{sv}"

    def on_org_bluez_obex_MessageAccess1_ListFilterFields(self, msg, path):
        if self._map_session(msg, path) is not None:
            self.reply(msg, "as", (list(FIELD_NAMES),))

    def on_org_bluez_obex_MessageAccess1_UpdateInbox(self, msg, path):
        if self._map_session(msg, path) is not None:
            self.reply(msg)

    def on_org_bluez_obex_MessageAccess1_ListMessages(self, msg, path, folder, flt):
        session = self._map_session(msg, path)
        if session is None:
            return
        bad = _check_dict(flt, LIST_FILTER)
        if bad:
            self.error(msg, INVALID, bad)
            return
        if session["folder"] != ["telecom", "msg"] or folder not in FOLDERS:
            self.error(msg, FAILED, "Not Found")
            return
        values = {k: v for k, (_s, v) in flt.items()}
        fields = values.get("Fields")
        for name in fields or ():
            if name not in FIELD_NAMES:
                self.error(msg, INVALID, f"unknown field {name}")
                return
        offset, max_count = values.get("Offset", 0), values.get("MaxCount", 1024)
        subject_length = values.get("SubjectLength", 255)
        phone = session["phone"]
        order = phone.order[folder]
        start = 0
        if values.get("PeriodEnd") and phone.period == "refuse":
            self.error(msg, "org.bluez.obex.Error.NotImplemented", "PeriodEnd")
            return
        if values.get("PeriodEnd") and phone.period == "heed":
            end = _parse_time(values["PeriodEnd"])
            if end < 0:
                self.error(msg, INVALID, "bad PeriodEnd")
                return
            start = bisect.bisect_right(order, (-end, float("inf")))  # timestamp < end
        out = {}
        index = start
        skipped = 0
        if "Read" not in values and not phone.deleted:
            index, skipped = start + offset, offset  # (nothing to filter: straight to the page)
        while index < len(order) and len(out) < max_count:
            entry = phone.entry(order[index][2])
            index += 1
            if entry.get("deleted"):
                continue
            if "Read" in values and bool(entry["read"]) != values["Read"]:
                continue
            if skipped < offset:
                skipped += 1
                continue
            props = self.message_props(entry, fields)
            if "Subject" in props:
                props["Subject"] = ("s", entry["body"][:subject_length])
            spath = self.register(path, entry, props)
            out[spath] = props
        self.reply(msg, "a{oa{sv}}", (out,))
    on_org_bluez_obex_MessageAccess1_ListMessages.signature = "sa{sv}"

    def on_org_bluez_obex_MessageAccess1_PushMessage(self, msg, path, source, folder, args):
        session = self._map_session(msg, path)
        if session is None:
            return
        bad = _check_dict(args, PUSH_ARGS)
        if bad:
            self.error(msg, INVALID, bad)
            return
        if not os.path.isabs(source) or not os.path.isfile(source):
            self.error(msg, INVALID, "Invalid file")
            return
        with open(source, "rb") as handle:
            data = handle.read()
        phone = session["phone"]
        fail = phone.fail_next > 0
        if fail:
            phone.fail_next -= 1
            fail = phone.fail_mode or True
        vanish = phone.vanish_mode if phone.vanish_next > 0 else ""
        if vanish:
            phone.vanish_next -= 1
        hang = phone.hang_next > 0 and phone.hang_skip <= 0
        if phone.hang_next > 0 and phone.hang_skip > 0:
            phone.hang_skip -= 1
        elif hang:
            phone.hang_next -= 1
        record = {"folder": folder, "args": {k: v for k, (_s, v) in args.items()},
                  "bmessage": data.decode("utf-8", "replace"), "mode": os.stat(source).st_mode & 0o777}
        transfer = self.new_transfer(path, fail=fail, name=os.path.basename(source), vanish=vanish,
                                     write=(lambda: phone.pushed.append(record)), hang=hang,
                                     slow=self.take_slow(phone), size=len(data))
        self.transfers[transfer]["hang"] = hang
        if phone.push_error:
            name, phone.push_error = phone.push_error, ""
            self.error(msg, name, "the link went")
            return
        self.reply(msg, "oa{sv}", (transfer, {"Status": ("s", "queued")}))
    on_org_bluez_obex_MessageAccess1_PushMessage.signature = "ssa{sv}"

    # -- Message1 -------------------------------------------------------------------------

    def on_org_bluez_obex_Message1_Get(self, msg, path, target, attachment):
        session, entry = self.message_of(path)
        if entry is None:
            self.error(msg, "org.freedesktop.DBus.Error.UnknownObject", f"no object {path}")
            return
        if not os.path.isabs(target):
            self.error(msg, INVALID, "Invalid file")
            return
        phone = session["phone"]
        fail = phone.fail_next > 0
        if fail:
            phone.fail_next -= 1
        data = bmessage(entry)

        def write():
            with open(target, "wb") as handle:
                handle.write(data)
        transfer = self.new_transfer(session_path_of(path), write=write, fail=fail,
                                     name=os.path.basename(target), slow=self.take_slow(phone),
                                     size=len(data))
        self.reply(msg, "oa{sv}", (transfer, {"Status": ("s", "queued")}))
    on_org_bluez_obex_Message1_Get.signature = "sb"

    # -- PhonebookAccess1 -----------------------------------------------------------------

    def _pb_session(self, msg, path):
        session = self.sessions.get(path)
        if session is None or session["target"] != "pbap":
            self.error(msg, "org.freedesktop.DBus.Error.UnknownObject", f"no PBAP session {path}")
            return None
        return session

    def on_org_bluez_obex_PhonebookAccess1_Select(self, msg, path, location, phonebook):
        session = self._pb_session(msg, path)
        if session is None:
            return
        if location.lower() not in ("int", "internal", "sim1", "sim2") or \
                phonebook.lower() not in ("pb", "ich", "och", "mch", "cch", "spd", "fav"):
            self.error(msg, INVALID, "Invalid phonebook")
            return
        session["pb"] = (location, phonebook)
        self.reply(msg)
    on_org_bluez_obex_PhonebookAccess1_Select.signature = "ss"

    def on_org_bluez_obex_PhonebookAccess1_GetSize(self, msg, path):
        session = self._pb_session(msg, path)
        if session is None:
            return
        if session["pb"] is None:
            self.error(msg, "org.bluez.obex.Error.Forbidden", "Call Select first")
            return
        self.reply(msg, "q", (min(session["phone"].contact_count(), UINT16),))

    def on_org_bluez_obex_PhonebookAccess1_PullAll(self, msg, path, target, flt):
        session = self._pb_session(msg, path)
        if session is None:
            return
        bad = _check_dict(flt, PULL_FILTER)
        if bad:
            self.error(msg, INVALID, bad)
            return
        if session["pb"] is None:
            self.error(msg, "org.bluez.obex.Error.Forbidden", "Call Select first")
            return
        values = {k: v for k, (_s, v) in flt.items()}
        if values.get("Format", "vcard21").lower() not in ("vcard21", "vcard30"):
            self.error(msg, INVALID, "Invalid format")
            return
        offset, max_count = values.get("Offset", 0), values.get("MaxCount", 65535)
        cards = session["phone"].cards(offset, max_count)

        def write():
            with open(target, "wb") as handle:
                handle.write("".join(cards).encode("utf-8"))
        transfer = self.new_transfer(path, write=write, name=os.path.basename(target),
                                     slow=self.take_slow(session["phone"]))
        self.reply(msg, "oa{sv}", (transfer, {"Status": ("s", "queued")}))
    on_org_bluez_obex_PhonebookAccess1_PullAll.signature = "sa{sv}"

    @staticmethod
    def take_slow(phone) -> tuple[int, float]:
        count, steps, step_s = phone.slow_next
        if count <= 0:
            return 0, 0.0
        phone.slow_next = (count - 1, steps, step_s)
        return steps, step_s

    def on_org_bluez_obex_PhonebookAccess1_List(self, msg, path, flt):
        session = self._pb_session(msg, path)
        if session is None:
            return
        self.reply(msg, "a(ss)", ([(f"{i}.vcf", "") for i in
                                    range(min(session["phone"].contact_count(), UINT16))],))
    on_org_bluez_obex_PhonebookAccess1_List.signature = "a{sv}"

    # -- control ------------------------------------------------------------------------

    def on_org_axross_test_FakeObexd_Command(self, msg, path, text):
        self.reply(msg, "s", (json.dumps(self.command(json.loads(text))),))
    on_org_axross_test_FakeObexd_Command.signature = "s"

    def command(self, cmd: dict):
        """One test command:

        * ``add_phone`` address, map, pbap, refuse, pbap_refuse, delay, mns,
          period ("heed", "refuse" or "ignore" a ListMessages PeriodEnd)
        * ``generate`` address, count, threads, long_every
        * ``add_message`` address, entry (folder, body, timestamp, sender_address,
          recipient_address, read, type, parts)
        * ``new_message`` address, entry - a message the phone reports (MNS):
          its object appears in every MAP session of the phone with Folder and Type
        * ``phone_read`` address, handle, read - the phone's user read it
        * ``add_contacts`` address, vcards (texts)
        * ``generate_contacts`` address, count - that many more, made by a formula
        * ``add_photo_contact`` address, name, number, photo_bytes, fold - a card
          with a random photo of *photo_bytes*, base64 folded every *fold*
          characters; returns the photo's SHA-256
        * ``fail_next`` address, count
        * ``vanish_next`` address, count, mode ("silent", "late_error") - the
          next pushes' transfers end without a status (new_transfer)
        * ``hang_next`` address, count, skip - the next pushes (after *skip*
          that go as usual) stay on the wire until the client cancels them
          (their message then reached the phone)
        * ``slow_next`` address, count, steps, step_s - the next transfers go
          in *steps* steps of *step_s* seconds, ``Transferred`` growing
        * ``foreign_transfer`` path, status - another application's transfer
          (not of the client's sessions) tells a status
        * ``cancelled`` - the transfers the client cancelled
        * ``pushed`` address; ``calls``; ``clear_calls``; ``sessions``; ``settings``
          (linger, transfer_delay, announce); ``quit``
        """
        op = cmd["op"]
        address = cmd.get("address", "").upper()
        if op == "add_phone":
            self.phones[address] = Phone(address, cmd)
            return True
        phone = self.phones.get(address)
        if op == "generate":
            phone.generate(int(cmd["count"]), int(cmd.get("threads", 50)),
                           int(cmd.get("long_every", 0)))
            return True
        if op == "add_message":
            return phone.add(cmd["entry"])["handle"]
        if op == "new_message":
            entry = phone.add(cmd["entry"])
            for spath, session in self.sessions.items():
                if session["phone"] is phone and session["target"] == "map":
                    mpath = self.message_path(spath, entry)
                    session["messages"].add(mpath)
                    self.emit("/", OM, "InterfacesAdded", "oa{sa{sv}}", (mpath, {MESSAGE: {
                        "Folder": ("s", "/telecom/msg/" + entry["folder"]),
                        "Type": ("s", entry["type"])}}))
            return entry["handle"]
        if op == "phone_read":
            phone.change(cmd["handle"], read=bool(cmd["read"]))
            for spath, session in self.sessions.items():
                mpath = f"{spath}/message{cmd['handle']}"
                if session["phone"] is phone and mpath in session["messages"]:
                    self.changed(mpath, MESSAGE, {"Read": ("b", bool(cmd["read"]))})
            return True
        if op == "add_contacts":
            phone.contacts.extend(cmd["vcards"])
            return len(phone.contacts)
        if op == "generate_contacts":
            phone.gen_contacts += int(cmd["count"])
            return phone.contact_count()
        if op == "add_photo_contact":
            photo = os.urandom(int(cmd["photo_bytes"]))
            blob = base64.b64encode(photo).decode()
            fold = int(cmd.get("fold", 74))
            folded = "\r\n ".join(blob[i:i + fold] for i in range(0, len(blob), fold))
            phone.contacts.append(f"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:{cmd['name']}\r\n"
                                  f"TEL;TYPE=CELL:{cmd['number']}\r\n"
                                  f"PHOTO;ENCODING=b;TYPE=JPEG:{folded}\r\nEND:VCARD\r\n")
            return hashlib.sha256(photo).hexdigest()
        if op == "push_error":
            phone.push_error = str(cmd.get("name", ""))
            return True
        if op == "fail_next":
            phone.fail_next = int(cmd.get("count", 1))
            phone.fail_mode = cmd.get("mode", "")     # "queued": before a byte went
            return True
        if op == "vanish_next":
            phone.vanish_next = int(cmd.get("count", 1))
            phone.vanish_mode = str(cmd.get("mode", "silent"))
            return True
        if op == "hang_next":
            phone.hang_next = int(cmd.get("count", 1))
            phone.hang_skip = int(cmd.get("skip", 0))
            return True
        if op == "slow_next":
            phone.slow_next = (int(cmd.get("count", 1)), int(cmd["steps"]), float(cmd["step_s"]))
            return True
        if op == "foreign_transfer":
            self.changed(cmd["path"], TRANSFER, {"Status": ("s", cmd.get("status", "complete"))})
            return True
        if op == "cancelled":
            return self.cancelled
        if op == "pushed":
            return phone.pushed
        if op == "entry":
            return phone.by_handle(cmd["handle"])
        if op == "calls":
            return self.calls
        if op == "clear_calls":
            self.calls = []
            return True
        if op == "sessions":
            return {p: {"address": s["phone"].address, "target": s["target"]}
                    for p, s in self.sessions.items()}
        if op == "settings":
            self.linger = float(cmd.get("linger", self.linger))
            self.transfer_delay = float(cmd.get("transfer_delay", self.transfer_delay))
            self.announce = bool(cmd.get("announce", self.announce))
            return True
        if op == "quit":
            self.running = False
            return True
        raise ValueError(f"unknown op {op!r}")


def session_path_of(path: str) -> str:
    return "/".join(path.split("/")[:6])


def _jsonable(value):
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (bytes, bytearray)):
        return list(value)
    return value


def main() -> int:
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        print("DBUS_SESSION_BUS_ADDRESS is not set", file=sys.stderr)
        return 2
    FakeObexd().run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
