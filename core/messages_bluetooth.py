"""Messages over Bluetooth: a phone's SMS / MMS through MAP (Message Access
Profile) and its contacts through PBAP (Phone Book Access Profile) - by
BlueZ's OBEX daemon, no app on the phone.

BlueZ splits Bluetooth in two: ``bluetoothd`` (pairing, the devices) on the
**system** D-Bus as ``org.bluez`` (core.bluetooth), and ``obexd`` - the OBEX
profiles, MAP and PBAP among them - on the user's **session** D-Bus as
``org.bluez.obex``. This module speaks to both with PyQt6.QtDBus, as the
Bluetooth panel does, but with *blocking* calls: every method of
:class:`MapTransport` runs on a worker thread of the Messages window
(core.messages_transport), so a phone that takes seconds never holds the
window. What obexd tells without being asked (signals) is received by a
small QObject living in the GUI thread, which only queues it; a thread of
the transport does the rest.

**What it does, by obexd's D-Bus API** (BlueZ ``doc/org.bluez.obex.*.rst``):

* ``Client1.CreateSession(address, {"Target": "map"})`` - the phone asks
  its user to allow "message access" for this computer the first time
  (hence the long time-out); ``MessageAccess1.SetFolder("telecom/msg")``;
  ``ListFolders`` names the folders (inbox, sent, outbox, draft, deleted).
* the conversations: MAP has none. ``ListMessages(folder, filter)`` of
  inbox, sent, outbox and draft, a page of :data:`PAGE` at a time with
  ``Offset`` / ``MaxCount`` (both ``q``, uint16: MAP cannot count past
  65,535, so a larger folder goes on by ``PeriodEnd`` - the oldest time
  seen - and drops what it saw twice), grouped by the other party
  (core.messages_model.ThreadIndex). An SMS's text comes as the listing's
  ``Subject`` (its first :data:`SUBJECT_LENGTH` characters); a longer one,
  and every MMS, is fetched with ``Message1.Get(file, attachment=True)``
  as a bMessage when it is shown.
* sending: ``PushMessage(file, "outbox", {"Charset": "utf8"})`` of a
  bMessage (:func:`build_bmessage`) - one per recipient, each named
  ``<client_ref>:<i>``. obexd reports the transfer, not the network: "sent"
  means the phone took the message. MAP has no delivery report. A Stop
  after the first push began is a SendUncertain that says, per recipient,
  what went (:meth:`MapTransport.send`).
* read / unread and delete: the ``Read`` and ``Deleted`` properties of a
  ``Message1`` (Properties.Set).
* new messages: obexd's MAP client registers for the phone's event reports
  (MNS) when it is built with them; a ``NewMessage`` report then makes it
  add a ``Message1`` object - an ``InterfacesAdded`` on ``/`` - and a read
  state changed on the phone is a ``PropertiesChanged``. obexd announces
  every message object it makes that way, also those of a listing - so the
  listing's are not "new": the transport stops listening while it lists,
  and drops what it already knows - and after a listing it looks at the
  inbox's newest :data:`POLL_COUNT`, for what the phone reported
  meanwhile. Where no report arrives (obexd without MNS, a phone that
  sends none) the window calls :meth:`MapTransport.poll` every minute:
  ``UpdateInbox`` and the newest few of the inbox.
* contacts: ``CreateSession(address, {"Target": "pbap"})``,
  ``PhonebookAccess1.Select("int", "pb")``, ``PullAll(file, {"Format":
  "vcard30"})`` in pages of :data:`PBAP_PAGE`, read by :func:`parse_vcards`
  (vCard 2.1 and 3.0: quoted-printable names, folded base64 photos).

Every file obexd writes or reads (a bMessage, a phone book) lies in a
private folder of this transport (mode 0700, in ``$XDG_RUNTIME_DIR`` when
there is one, else in ``axross/messages-bt`` of the user's cache folder -
never /tmp) and is deleted as soon as it is read; what a crash left there is
deleted at the next start.

What MAP and PBAP cannot count past (their uint16 offsets) is said, not
hidden: :attr:`MapTransport.listing_note` and
:attr:`MapTransport.contacts_note`. A send is held to the companion's limits
(core.messages_model.check_send).

**What is verified, and how.** Everything above is driven in the tests
against a fake ``org.bluez.obex`` (tests/fake_obexd.py) beside a fake
``org.bluez`` on a private bus, which checks the call signatures as obexd
does. It follows BlueZ 5.x's documented API (``CreateSession`` with
``Target``, ``MessageAccess1`` since 5.0, ``PushMessage``'s ``Charset``,
``Message1.Read`` writable since 5.27, ``Deleted`` since 5.29 - older obexd
lacks those and says so as an error). Not verified here, and only to be
learned with a real phone and obexd: which phones send MNS event reports
(most Android ones do once message access is allowed), what an MNS-made
message object carries (obexd fills its properties from the event report:
only the folder and the type for MAP 1.0 reports, so the transport lists the
inbox's newest to learn the rest), and the error texts of a real obexd.

Messages and contacts are personal data: nothing of a text, a name or a
number goes into a log line or an exception's text - only D-Bus error names
and counts.
"""

from __future__ import annotations

import base64
import email
import email.policy
import logging
import os
import queue
import quopri
import re
import secrets
import shutil
import stat
import tempfile
import threading
import time
import weakref
from collections import OrderedDict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone

from PyQt6.QtCore import QCoreApplication, QMetaType, QObject, QVariant, pyqtSlot
from PyQt6.QtDBus import QDBus, QDBusConnection, QDBusMessage, QDBusVariant

from core import bluetooth as BT
from core import messages_model as M
from core import xdg_dirs
from core.i18n import tr
from core.messages_transport import (
    Cancel,
    Cancelled,
    MessagesError,
    NotSent,
    PhoneTarget,
    SendUncertain,
    Transport,
    Unsupported,
    never,
)
from core.posix_compat import effective_uid

log = logging.getLogger(__name__)

OBEX = "org.bluez.obex"
CLIENT_PATH = "/org/bluez/obex"
CLIENT = "org.bluez.obex.Client1"
SESSION = "org.bluez.obex.Session1"
MAP = "org.bluez.obex.MessageAccess1"
MESSAGE = "org.bluez.obex.Message1"
TRANSFER = "org.bluez.obex.Transfer1"
PBAP = "org.bluez.obex.PhonebookAccess1"
OBJECT_MANAGER = "org.freedesktop.DBus.ObjectManager"
PROPERTIES = "org.freedesktop.DBus.Properties"
BLUEZ = "org.bluez"
DEVICE = "org.bluez.Device1"

#: Service UUIDs: MAP's Message Access Server (on the phone) and profile,
#: PBAP's Phone Book Server and profile.
MAS_UUID = "00001132-0000-1000-8000-00805f9b34fb"
MAP_UUID = "00001134-0000-1000-8000-00805f9b34fb"
PSE_UUID = "0000112f-0000-1000-8000-00805f9b34fb"
PBAP_UUID = "00001130-0000-1000-8000-00805f9b34fb"
PHONE_UUIDS = frozenset({MAS_UUID, MAP_UUID, PSE_UUID, PBAP_UUID})

#: Milliseconds a call may take: an ordinary one, a session (the phone asks
#: its user to allow access), a listing page.
CALL_MS = 30_000
SESSION_MS = 120_000
LIST_MS = 60_000
#: Seconds a transfer (a bMessage, a phone book page) may go without any
#: progress (its status or its bytes transferred), and may take at most.
TRANSFER_IDLE_S = 120.0
TRANSFER_MAX_S = 3600.0
#: Messages per ListMessages page, characters of the subject asked for.
PAGE = 1024
SUBJECT_LENGTH = 255
#: MAP's offset is a uint16.
MAX_OFFSET = 65535
#: The folders conversations are built from, and their box.
FOLDERS = {"inbox": "inbox", "sent": "sent", "outbox": "outbox", "draft": "draft"}
#: The listing fields asked for (obexd's ListFilterFields names).
FIELDS = ("subject", "timestamp", "sender", "sender-address", "recipient", "recipient-address",
          "type", "size", "read", "sent", "attachment-size")
#: Contacts per PullAll page; the most contacts read.
PBAP_PAGE = 1000
MAX_CONTACTS = 100_000
#: The largest bMessage or phone-book page read, a photo kept, MIME parts read.
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_PHOTO_BYTES = 4 * 1024 * 1024
MAX_PARTS = 100
#: The largest MIME body (an MMS's) handed to the e-mail parser, and the
#: most MIME boundary lines it gets (parts and the multiparts holding them):
#: what lies beyond is cut before parsing.
MAX_MIME_BYTES = 16 * 1024 * 1024
MAX_MIME_DELIMITERS = 2 * MAX_PARTS
#: One MIME header (with its folded lines) is cut to this many bytes and
#: this many parameters, and a part keeps at most this many headers, before
#: the e-mail parser sees it: its header parser is quadratic in them.
MAX_HEADER_BYTES = 4096
MAX_HEADER_PARAMS = 32
MAX_HEADERS = 64
#: The most messages one listing keeps (a phone that never stops paging).
MAX_MESSAGES = 500_000
#: Seconds a push whose transfer object went waits for its status signal.
STATUS_GRACE_S = 1.0
#: Seconds after which a work file of an earlier run is stale (a transfer's
#: file is written to while it runs, and none goes TRANSFER_IDLE_S without).
STALE_S = 600.0
#: Nesting of BEGIN:...END: blocks a bMessage may have.
MAX_DEPTH = 12
#: New messages looked at by poll() (and after a listing).
POLL_COUNT = 50
#: How far back a listing past MAP's offset goes again from the oldest time
#: seen: PeriodEnd has no zone, and a phone may read it in another one than
#: this computer's; what is listed twice is dropped.
OVERLAP_MS = 24 * 3600 * 1000
#: Opened MMS whose attachment data is kept (the newest), and their bytes:
#: an older one's data is fetched again when it is asked for.
MAX_KEPT_MMS = 16
MAX_KEPT_BYTES = 32 * 1024 * 1024
#: Transfer states kept from signals (our own sessions' transfers only),
#: and finished transfers whose late signals are dropped.
MAX_TRANSFER_STATES = 64

_ADDRESS_RE = re.compile(r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}")
#: The names of the work folder and files this module makes (MapTransport._file,
#: core.messages_model.private_file's temporary file).
_WORKDIR_PREFIX = "axross-messages-bt-"
_OWN_FILE_RE = re.compile(r"[0-9a-f]{16}\.(?:bmsg|vcf)|\.axross-messages-[A-Za-z0-9_]+\.part")
_TIMESTAMP_RE = re.compile(
    r"\s*([0-9]{4})([0-9]{2})([0-9]{2})T([0-9]{2})([0-9]{2})([0-9]{2})(Z|[+-][0-9]{2}:?[0-9]{2})?\s*")


def _stopped() -> Cancelled:
    return Cancelled(tr("Stopped."))


# ---------------------------------------------------------------------------
# D-Bus
# ---------------------------------------------------------------------------


class _TransferStalled(MessagesError):
    """A transfer that made no progress for TRANSFER_IDLE_S (or took
    TRANSFER_MAX_S): cancelled. A push's message may have gone."""


class _ObexdGone(Exception):
    """obexd was not there to take a push (it did not go)."""


def _unknown_text() -> str:
    return tr("The Bluetooth transfer ended without saying whether the phone took the message.")


class DBusFailed(Exception):
    """A D-Bus error reply: *name* and the service's *text* (never shown
    as it is: core.messages_transport.MessagesError carries the sentence)."""

    def __init__(self, name: str, text: str = "") -> None:
        super().__init__(name)
        self.name = name or ""
        self.text = text or ""


def _u16(value: int) -> QVariant:
    variant = QVariant(int(value))
    variant.convert(QMetaType(QMetaType.Type.UShort.value))
    return variant


def _u8(value: int) -> QVariant:
    variant = QVariant(int(value))
    variant.convert(QMetaType(QMetaType.Type.UChar.value))
    return variant


def _strings(values) -> QVariant:
    variant = QVariant([str(v) for v in values])
    variant.convert(QMetaType(QMetaType.Type.QStringList.value))
    return variant


def call(bus: QDBusConnection, service: str, path: str, interface: str, member: str,
         args=(), timeout_ms: int = CALL_MS) -> list:
    """A blocking D-Bus call (from a worker thread); its reply's arguments
    as plain Python (core.bluetooth.normalise), DBusFailed for an error."""
    msg = QDBusMessage.createMethodCall(service, path, interface, member)
    if args:
        msg.setArguments(list(args))
    reply = bus.call(msg, QDBus.CallMode.Block, int(timeout_ms))
    if reply.type() == QDBusMessage.MessageType.ErrorMessage:
        raise DBusFailed(reply.errorName(), reply.errorMessage())
    return [BT.normalise(a) for a in reply.arguments()]


DISCONNECTED = "org.freedesktop.DBus.Error.Disconnected"
_NO_SERVICE = frozenset({"org.freedesktop.DBus.Error.ServiceUnknown",
                         "org.freedesktop.DBus.Error.NameHasNoOwner", DISCONNECTED})
_TIMEOUTS = frozenset({"org.freedesktop.DBus.Error.NoReply", "org.freedesktop.DBus.Error.Timeout",
                       "org.freedesktop.DBus.Error.TimedOut"})


def no_obexd_text() -> str:
    return tr("Bluetooth messages need BlueZ's OBEX service (obexd, in the package bluez-obexd "
              "or bluez); start it or install it.")


def explain(exc: DBusFailed, what: str, *, profile: str = "map") -> MessagesError:
    """*exc* (a failed call to do *what*) as a sentence for the user."""
    name, low = exc.name, exc.text.lower()
    if name in _NO_SERVICE or name.startswith("org.freedesktop.DBus.Error.Spawn"):
        return MessagesError(no_obexd_text())
    if name in _TIMEOUTS or "timed out" in low or "timeout" in low:
        return MessagesError(tr("The phone did not answer in time over Bluetooth ({what}). Keep "
                                "it near, unlocked, and try again.").format(what=what))
    if "service record" in low or "not supported" in low or "unable to find" in low \
            or name.endswith(("NotSupported", "NotAvailable")):
        if profile == "pbap":
            return MessagesError(tr("The phone does not share its contacts over Bluetooth "
                                    "(PBAP). Allow \"Contacts\" access for this computer in the "
                                    "phone's Bluetooth settings."))
        return MessagesError(tr("The phone offers no message access over Bluetooth (MAP). In the "
                                "phone's Bluetooth settings, open this computer's entry and allow "
                                "\"Messages\" (or \"Message access\"), then try again."))
    if name.endswith(("Forbidden", "NotAuthorized", "Refused", "PermissionDenied")) \
            or "forbidden" in low or "refused" in low or "unauthorized" in low or "denied" in low:
        return MessagesError(tr("The phone refused message access. Allow it on the phone (a "
                                "question appears there), or allow \"Messages\" for this "
                                "computer in the phone's Bluetooth settings."))
    if "host is down" in low or "no route" in low or "connection" in low or "not connected" in low:
        return MessagesError(tr("The phone does not answer over Bluetooth: switch Bluetooth on at "
                                "the phone, keep it near and try again."))
    short = name.rsplit(".", 1)[-1] or tr("unknown error")
    return MessagesError(tr("Bluetooth: {what} failed ({error}).").format(what=what, error=short))


# ---------------------------------------------------------------------------
# Pure helpers: timestamps, bMessages, vCards
# ---------------------------------------------------------------------------


def parse_map_timestamp(text) -> int:
    """MAP's ``YYYYMMDDTHHMMSS`` (the phone's local time, so this computer's
    when no zone follows; ``Z`` or ``+hhmm`` when one does) in milliseconds
    since 1970; 0 for anything else."""
    match = _TIMESTAMP_RE.fullmatch(str(text or ""))
    if match is None:
        return 0
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    zone = match.group(7)
    try:
        if zone is None:
            when = datetime(year, month, day, hour, minute, second).astimezone()
        elif zone == "Z":
            when = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
        else:
            digits = zone.replace(":", "")
            offset = timedelta(hours=int(digits[1:3]), minutes=int(digits[3:5]))
            when = datetime(year, month, day, hour, minute, second,
                            tzinfo=timezone(offset if digits[0] == "+" else -offset))
    except (ValueError, OverflowError):
        return 0
    return int(when.timestamp() * 1000)


def map_timestamp(date_ms: int) -> str:
    """*date_ms* as MAP writes a time (local, no zone)."""
    return datetime.fromtimestamp(date_ms / 1000).strftime("%Y%m%dT%H%M%S")


def build_bmessage(recipient: str, text: str, *, folder: str = "telecom/msg/outbox") -> bytes:
    """The bMessage (MAP 1.2, 3.1.3) that sends *text* to *recipient* as an
    SMS: CRLF line ends, the text UTF-8, ``LENGTH`` the bytes from
    ``BEGIN:MSG`` to ``END:MSG`` and its line end. A line of the text that
    would read as the end of the message (``END:MSG``, also ``BEGIN:MSG``)
    gets a blank in front - the one change made to a text."""
    if not M.is_number(recipient):
        raise ValueError("not a phone number")
    number = M.plain_number(recipient)
    body = M.normalise_text(text)
    lines = [(" " + line) if line.lstrip().upper().startswith(("END:MSG", "BEGIN:MSG")) else line
             for line in body.split("\n")]
    content = "\r\n".join(lines).encode("utf-8")
    msg = b"BEGIN:MSG\r\n" + content + b"\r\nEND:MSG\r\n"
    head = ["BEGIN:BMSG", "VERSION:1.0", "STATUS:READ", "TYPE:SMS_GSM", "FOLDER:" + folder,
            "BEGIN:BENV", "BEGIN:VCARD", "VERSION:2.1", "N:", "TEL:" + number, "END:VCARD",
            "BEGIN:BBODY", "CHARSET:UTF-8", f"LENGTH:{len(msg)}"]
    return ("\r\n".join(head) + "\r\n").encode("ascii") + msg + \
        b"END:BBODY\r\nEND:BENV\r\nEND:BMSG\r\n"


@dataclass
class BMessage:
    """A bMessage as :func:`parse_bmessage` read it."""

    status: str = ""
    type: str = ""
    folder: str = ""
    originators: list[tuple[str, str]] = field(default_factory=list)
    recipients: list[tuple[str, str]] = field(default_factory=list)
    charset: str = ""
    encoding: str = ""
    text: str = ""
    attachments: list[M.Attachment] = field(default_factory=list)
    #: The text was in a form this cannot read (a native GSM PDU).
    undecoded: bool = False
    #: The message's content ended before END:MSG (a cut file).
    truncated: bool = False


def _vcard_party(props: dict) -> tuple[str, str]:
    name = props.get("FN") or " ".join(p for p in (props.get("N") or "").split(";") if p)
    number = props.get("TEL") or props.get("EMAIL") or ""
    return M.clean(name), M.clean(number, M.NUMBER_CAP)


def _split_prop(line: str) -> tuple[str, str]:
    key, sep, value = line.partition(":")
    if not sep:
        return "", ""
    return key.split(";", 1)[0].strip().upper(), value


#: An END:MSG line (blanks around it allowed), searched in the upper-cased
#: bMessage from the line end before it: a content may have millions of
#: lines, and a search costs no Python loop over them.
_END_MSG_RE = re.compile(rb"\n[ \t\r\x0b\x0c]*END:MSG[ \t\r\x0b\x0c]*(?=\n|\Z)")


def parse_bmessage(data: bytes, cancel: Cancel = never, *, message_id: str = "") -> BMessage:
    """*data* (a bMessage from ``Message1.Get``) read as untrusted: blocks
    nested at most :data:`MAX_DEPTH` deep, ``LENGTH`` not trusted (the
    content ends at its ``END:MSG`` line), the text cleaned
    (core.messages_model.clean), an MMS's or e-mail's MIME parts read into
    attachments (:func:`_read_mime`: at most :data:`MAX_PARTS`, of a MIME
    body cut to :data:`MAX_MIME_BYTES`, each header bounded). An
    attachment's id is ``<message_id>#<n>`` (*n* its place in the MIME
    walk): unique over every message of the phone. ValueError for what is
    no bMessage at all; Cancelled when *cancel* tells so."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("a bMessage is bytes")
    text = bytes(data[:MAX_FILE_BYTES]).replace(b"\r\n", b"\n")
    if text.split(b"\n", 1)[0].strip().upper() != b"BEGIN:BMSG":
        raise ValueError("not a bMessage")
    if cancel():
        raise _stopped()
    upper_text = text.upper()
    out = BMessage()
    stack: list[str] = []
    vcard: dict | None = None
    in_benv = 0
    body_seen = False
    content: list[bytes] = []
    pos, size, read = 0, len(text), 0
    while pos <= size:   # line by line (the last one, after a final LF, empty)
        read += 1
        if not read & 0xFFFF and cancel():
            raise _stopped()
        stop = text.find(b"\n", pos)
        stop = size if stop < 0 else stop
        raw = text[pos:stop]
        pos = stop + 1
        line = raw.decode("utf-8", "replace").strip()
        upper = line.upper()
        if upper.startswith("BEGIN:"):
            block = upper[6:]
            if block == "MSG":
                # the content: every line to END:MSG is text, not structure -
                # found by a search, not a loop over its million lines
                # (pos > 0: the BEGIN:MSG line's LF is at pos - 1)
                end = _END_MSG_RE.search(upper_text, pos - 1) if pos <= size else None
                ended = end is not None
                if ended:
                    chunk = text[pos:max(pos, end.start())]
                    pos = end.end() + 1
                else:
                    chunk = text[pos:]
                    pos = size + 1
                if not body_seen:
                    content.append(chunk)
                out.truncated = out.truncated or not ended
                continue
            if len(stack) >= MAX_DEPTH:
                raise ValueError("a bMessage nested too deep")
            stack.append(block)
            if block == "VCARD":
                vcard = {}
            elif block == "BENV":
                in_benv += 1
            continue
        if upper.startswith("END:"):
            block = upper[4:]
            if block in stack:
                while stack and stack[-1] != block:
                    stack.pop()
                stack.pop()
            if block == "VCARD" and vcard is not None:
                (out.recipients if in_benv else out.originators).append(_vcard_party(vcard))
                vcard = None
            elif block == "BENV":
                in_benv = max(0, in_benv - 1)
            elif block == "BBODY":
                body_seen = body_seen or bool(content)
            continue
        key, value = _split_prop(line)
        if not key:
            continue
        if vcard is not None and stack[-1:] == ["VCARD"]:
            if key in ("FN", "N", "TEL", "EMAIL") and key not in vcard:
                vcard[key] = value.strip()
        elif stack[-1:] == ["BMSG"] and len([b for b in stack if b == "BMSG"]) == 1:
            if key == "STATUS":
                out.status = value.strip().upper()[:20]
            elif key == "TYPE":
                out.type = value.strip().upper()[:20]
            elif key == "FOLDER":
                out.folder = M.clean(value.strip(), 100)
        elif stack[-1:] == ["BBODY"] and not body_seen:
            if key == "CHARSET":
                out.charset = value.strip().upper()[:20]
            elif key == "ENCODING":
                out.encoding = value.strip().upper()[:20]
    if not stack and not content and not out.type:
        raise ValueError("an empty bMessage")
    raw_content = b"\n".join(content)
    if out.type in ("MMS", "EMAIL", "IM"):
        _read_mime(raw_content, out, cancel, message_id)
    elif out.charset in ("", "UTF-8", "UTF8"):
        # (no more than BODY_CAP characters are kept: no more bytes decoded)
        out.text = M.clean(raw_content[:M.BODY_CAP * 4].decode("utf-8", "replace"), M.BODY_CAP,
                           lines=True)
    else:
        out.undecoded = True
    return out


#: Where a line starts with "--": every MIME boundary line does (the e-mail
#: parser also breaks lines at a lone CR).
_DELIMITER_RE = re.compile(rb"(?:^|(?<=\r))--", re.MULTILINE)


def _bound_mime(raw: bytes) -> tuple[bytes, bool]:
    """*raw* (a MIME message, LF line ends) cut before the e-mail parser
    sees it: to :data:`MAX_MIME_BYTES`, and before its line number
    :data:`MAX_MIME_DELIMITERS` + 1 that starts with ``--`` - the parser
    makes an object of every part, so a phone's 1.4 million tiny parts
    would cost minutes and a gigabyte. Every boundary line starts so, and
    only rarely another line does: the count bounds the parts. Returns the
    bytes to parse and whether they were cut."""
    cut = len(raw) > MAX_MIME_BYTES
    if cut:
        raw = raw[:MAX_MIME_BYTES]
        last = raw.rfind(b"\n--")
        if last > 0:
            raw = raw[:last + 1]   # (the part the cap cut through goes whole)
    for seen, match in enumerate(_DELIMITER_RE.finditer(raw), 1):
        if seen > MAX_MIME_DELIMITERS:
            raw, cut = raw[:match.start()], True
            break
    raw, headers_cut = _bound_headers(raw)
    return raw, cut or headers_cut


#: Where one header (its folded lines with it) ends: at a line end that no
#: blank or tab follows.
_HEADER_END_RE = re.compile(rb"\n(?![ \t])")
_BOUNDARY_RE = re.compile(rb'boundary[ \t\n]*=[ \t\n]*(?:"([^"\n]{1,200})"|([^\s;"]{1,200}))',
                          re.IGNORECASE)


def _bound_header(header: bytes) -> tuple[bytes, bool]:
    """One header (LF line ends, folded lines with it, its line end last)
    cut to :data:`MAX_HEADER_BYTES` and before its parameter number
    :data:`MAX_HEADER_PARAMS` + 1 (RFC 2231's ``filename*0..n`` pieces are
    parameters too). The e-mail parser's cost grows with the square of
    them: 20,000 parameters cost it 14 s."""
    cut = False
    if len(header) > MAX_HEADER_BYTES:
        header, cut = header[:MAX_HEADER_BYTES], True
    if header.count(b";") > MAX_HEADER_PARAMS:
        at = -1
        for _ in range(MAX_HEADER_PARAMS + 1):
            at = header.find(b";", at + 1)
        header, cut = header[:at], True
    if cut:
        header = header.rstrip(b"\n") + b"\n"
    return header, cut


def _bound_headers(raw: bytes) -> tuple[bytes, bool]:
    """Every header block of *raw* (a MIME message, LF line ends, its
    boundary lines already bounded): the message's own at the start and
    that after each boundary line of a boundary its multiparts declare -
    each header bounded (:func:`_bound_header`), at most
    :data:`MAX_HEADERS` of them a block. Only the headers are looked at
    one by one (a C search finds where each ends), never a body's lines."""
    pieces: list[bytes] = []
    copied = 0      # raw[:copied] is in pieces (as it was, or bounded)
    looked = 0      # raw[:looked] was looked at
    cut = False
    boundaries: set[bytes] = set()

    def block(start: int) -> None:
        nonlocal copied, looked, cut
        if raw[start:start + 1] == b"\n":
            looked = start
            return   # (a part without headers)
        end = raw.find(b"\n\n", start)
        end = len(raw) if end < 0 else end + 1
        looked = end
        kept: list[bytes] = []
        changed = False
        pos = start
        while pos < end:
            if len(kept) >= MAX_HEADERS:
                changed = True
                break
            match = _HEADER_END_RE.search(raw, pos, end)
            stop = match.end() if match is not None else end
            header, was_cut = _bound_header(raw[pos:stop])
            changed = changed or was_cut
            kept.append(header)
            if header[:13].lower() == b"content-type:":
                found = _BOUNDARY_RE.search(header)
                if found is not None:
                    boundaries.add((found.group(1) or found.group(2)).strip())
            pos = stop
        if changed:
            cut = True
            pieces.append(raw[copied:start])
            pieces.append(b"".join(kept))
            copied = end

    block(0)
    for match in _DELIMITER_RE.finditer(raw):
        line_start = match.start()
        if line_start < looked:
            continue   # (a header line that starts with "--")
        line_end = raw.find(b"\n", line_start)
        if line_end < 0:
            break
        name = raw[line_start + 2:line_end].rstrip(b" \t\r")
        if name.endswith(b"--") or name not in boundaries:
            continue   # (a closing delimiter, or a line of a body)
        block(line_end + 1)
    if not cut:
        return raw, False
    pieces.append(raw[copied:])
    return b"".join(pieces), True


def _read_mime(raw: bytes, out: BMessage, cancel: Cancel = never, message_id: str = "") -> None:
    """The MIME body of an MMS (or e-mail) into *out*'s text and
    attachments: bounded first (:func:`_bound_mime`), the parts walked one
    by one up to :data:`MAX_PARTS` attachments, *cancel* asked between
    them. An attachment's id is ``<message_id>#<n>``."""
    raw, cut = _bound_mime(raw)
    out.truncated = out.truncated or cut
    if cancel():
        raise _stopped()
    try:
        parsed = email.message_from_bytes(raw.replace(b"\n", b"\r\n"), policy=email.policy.default)
    except Exception:  # noqa: BLE001 - a broken MIME message is no text
        out.text = M.clean(raw.decode("utf-8", "replace"), M.BODY_CAP, lines=True)
        return
    texts: list[str] = []
    text_size = 0
    total = 0
    parts = parsed.walk() if parsed.is_multipart() else iter([parsed])
    for index, part in enumerate(parts):
        if cancel():
            raise _stopped()
        if index >= MAX_MIME_DELIMITERS or len(out.attachments) >= MAX_PARTS:
            out.truncated = True
            break
        if part.is_multipart():
            continue
        mime = (part.get_content_type() or "application/octet-stream").lower()
        if mime == "application/smil":
            continue
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:  # noqa: BLE001 - a part that does not decode is skipped
            continue
        if mime == "text/plain" and not part.get_filename():
            if text_size > M.BODY_CAP * 4:
                continue
            charset = part.get_content_charset() or "utf-8"
            try:
                texts.append(payload.decode(charset, "replace"))
            except LookupError:
                texts.append(payload.decode("utf-8", "replace"))
            text_size += len(texts[-1])
            continue
        if len(out.attachments) >= MAX_PARTS or total + len(payload) > MAX_FILE_BYTES:
            continue
        total += len(payload)
        name = M.clean(part.get_filename() or "", 120)
        out.attachments.append(M.Attachment(id=f"{message_id}#{index}", mime=M.clean(mime, 100),
                                            name=name, size=len(payload), data=payload))
    if not texts and not parsed.is_multipart() and parsed.get_content_maintype() == "text":
        try:
            texts.append(parsed.get_content())
        except Exception:  # noqa: BLE001
            pass
    out.text = M.clean("\n".join(texts), M.BODY_CAP, lines=True)


# -- vCards -----------------------------------------------------------------

#: The properties a contact is made of (the rest is not parsed), and the
#: most numbers one keeps.
_VCARD_WORDS = frozenset({b"BEGIN", b"END", b"FN", b"N", b"TEL", b"PHOTO"})
MAX_NUMBERS = 50
_LABELS = {"CELL": "mobile", "MOBILE": "mobile", "HOME": "home", "WORK": "work", "MAIN": "main",
           "FAX": "fax", "PAGER": "pager", "OTHER": "other"}


#: Where a logical vCard line (LF line ends) ends: at a line end that no
#: blank or tab follows (a continuation starts with one) - of a
#: quoted-printable property also not after a soft break (``=``).
_LINE_END_RE = re.compile(rb"\n(?![ \t])")
_QP_LINE_END_RE = re.compile(rb"(?<!=)\n(?![ \t])")
#: Logical lines between two looks at *cancel* (also inside one card).
_CANCEL_LINES = 4096


def _unfold(chunk: bytes, qp: bool) -> bytes:
    """A logical line's pieces joined: every line end in it starts a
    continuation - its blank or tab goes with it - or, of a
    quoted-printable value, is a soft break (``=`` and line end go, a
    blank after them stays)."""
    if qp:
        chunk = chunk.replace(b"=\n", b"")
    return chunk.replace(b"\n ", b"").replace(b"\n\t", b"")


def _vcard_lines(data: bytes, cancel: Cancel = never) -> Iterator[bytes]:
    """Logical lines, one at a time: folded lines (a continuation starts
    with a blank or a tab) unfolded, quoted-printable soft breaks joined.
    Linear in *data*, and C-fast per line: a logical line's end is found by
    one search, its pieces joined by bytes.replace (a phone's folded 4 MiB
    photo is some 75,000 pieces; a hostile page millions of 1-byte ones).
    *cancel* is asked every :data:`_CANCEL_LINES` lines (Cancelled)."""
    text = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    size = len(text)
    pos = lines = 0
    ends = _LINE_END_RE.finditer(text)
    while pos <= size:
        lines += 1
        if not lines % _CANCEL_LINES and cancel():
            raise _stopped()
        end = next(ends, None)
        end = size if end is None else end.start()
        chunk = text[pos:end]
        qp = False
        if chunk.endswith(b"=") or b"=\n" in chunk:
            colon = chunk.find(b":", 0, 8192)
            head = chunk[:colon if colon >= 0 else 8192]
            qp = b"QUOTED-PRINTABLE" in _unfold(head, False).upper()
            if qp:
                match = _QP_LINE_END_RE.search(text, pos)
                end = size if match is None else match.start()
                chunk = text[pos:end]
                ends = _LINE_END_RE.finditer(text, end + 1)   # (on after it)
        yield _unfold(chunk, qp) if b"\n" in chunk else chunk
        pos = end + 1


def _params(text: str) -> tuple[str, dict[str, list[str]]]:
    parts = text.split(";")
    name = parts[0].split(".", 1)[-1].strip().upper()  # "item1.TEL" -> TEL
    params: dict[str, list[str]] = {}
    for part in parts[1:]:
        key, sep, value = part.partition("=")
        if sep:
            params.setdefault(key.strip().upper(), []).extend(
                v.strip().strip('"').upper() for v in value.split(","))
        else:  # vCard 2.1: a bare type (TEL;CELL) or encoding (PHOTO;BASE64)
            word = key.strip().upper()
            if word in ("BASE64", "B", "QUOTED-PRINTABLE", "8BIT"):
                params.setdefault("ENCODING", []).append(word)
            else:
                params.setdefault("TYPE", []).append(word)
    return name, params


def _unescape(text: str) -> str:
    return re.sub(r"\\([\\,;nN])", lambda m: "\n" if m.group(1) in "nN" else m.group(1), text)


def _value(raw: bytes, params: dict) -> str:
    encoding = (params.get("ENCODING") or [""])[0]
    charset = (params.get("CHARSET") or ["UTF-8"])[0]
    if encoding == "QUOTED-PRINTABLE":
        raw = quopri.decodestring(raw)
    try:
        return raw.decode(charset, "replace")
    except LookupError:
        return raw.decode("utf-8", "replace")


def parse_vcards(data: bytes, *, first_id: int = 0, cancel: Cancel = never) -> list[M.Contact]:
    """The contacts of a phone book (vCard 2.1 / 3.0, as PBAP's PullAll
    writes them): name (FN, else N), numbers with their labels, the photo
    when it is inline base64 (never one by address: nothing is fetched).
    A card without a number is left out (nobody to write to); ids are
    ``pbap:<n>`` counted from *first_id* over every card. *cancel* is asked
    at every card and every :data:`_CANCEL_LINES` lines of one (Cancelled).
    At most :data:`MAX_CONTACTS` are read."""
    contacts: list[M.Contact] = []
    card: dict | None = None
    index = first_id - 1
    for line in _vcard_lines(bytes(data[:MAX_FILE_BYTES]), cancel):
        head, sep, raw_value = line.partition(b":")
        if not sep:
            continue
        head = head[:1000]
        word = head.split(b";", 1)[0].split(b".", 1)[-1].strip().upper()
        if word not in _VCARD_WORDS or (word == b"TEL" and card is not None
                                        and len(card["tels"]) >= MAX_NUMBERS):
            continue   # (nothing read of it: no cost per line beyond the search)
        name, params = _params(head.decode("utf-8", "replace"))
        if name == "BEGIN" and raw_value.strip().upper() == b"VCARD":
            if len(contacts) >= MAX_CONTACTS:
                break
            if cancel():
                raise _stopped()
            card = {"fn": "", "n": "", "tels": [], "photo": b""}
            index += 1
            continue
        if card is None:
            continue
        if name == "END" and raw_value.strip().upper() == b"VCARD":
            if card["tels"] and len(contacts) < MAX_CONTACTS:
                shown = card["fn"] or card["n"]
                contacts.append(M.Contact(id=f"pbap:{index}", name=M.clean(shown),
                                          numbers=tuple(card["tels"][:MAX_NUMBERS]),
                                          has_photo=bool(card["photo"]), photo=card["photo"]))
            card = None
            continue
        if name == "FN":
            card["fn"] = _unescape(_value(raw_value, params)).strip()
        elif name == "N" and not card["n"]:
            parts = [_unescape(p).strip() for p in _value(raw_value, params).split(";")]
            parts += [""] * (5 - len(parts))
            last, first, middle, prefix, suffix = parts[:5]
            card["n"] = " ".join(p for p in (prefix, first, middle, last, suffix) if p)
        elif name == "TEL":
            number = M.clean(_value(raw_value, params).strip(), M.NUMBER_CAP)
            if number.lower().startswith("tel:"):
                number = number[4:]
            if number:
                types = params.get("TYPE", [])
                label = next((_LABELS[t] for t in types if t in _LABELS), "")
                card["tels"].append((number, label))
        elif name == "PHOTO" and not card["photo"]:
            encoding = (params.get("ENCODING") or [""])[0]
            if encoding in ("B", "BASE64"):
                if len(raw_value) > MAX_PHOTO_BYTES * 2:   # (base64 is 4/3, folding adds 3 %)
                    continue
                blob = re.sub(rb"\s+", b"", raw_value)
                try:
                    photo = base64.b64decode(blob, validate=True)
                except ValueError:
                    photo = b""
                if len(photo) <= MAX_PHOTO_BYTES:
                    card["photo"] = photo
            elif raw_value[:5].lower() == b"data:" and b";base64," in raw_value[:80]:
                try:
                    photo = base64.b64decode(raw_value.split(b",", 1)[1].strip(), validate=True)
                except ValueError:
                    photo = b""
                if len(photo) <= MAX_PHOTO_BYTES:
                    card["photo"] = photo
    return contacts


# ---------------------------------------------------------------------------
# The phones
# ---------------------------------------------------------------------------


def _is_phone(props: dict) -> bool:
    icon = str(props.get("Icon") or "")
    major = (int(props.get("Class") or 0) >> 8) & 0x1F
    uuids = {str(u).lower() for u in props.get("UUIDs") or ()}
    return icon == "phone" or major == 2 or bool(uuids & PHONE_UUIDS)


def _devices(bus: QDBusConnection) -> dict[str, dict]:
    """BlueZ's devices: path -> Device1 properties; DBusFailed when BlueZ
    cannot be asked."""
    (objects,) = call(bus, BLUEZ, "/", OBJECT_MANAGER, "GetManagedObjects", (), CALL_MS)
    out = {}
    for path, interfaces in (objects or {}).items():
        props = interfaces.get(DEVICE) if isinstance(interfaces, dict) else None
        if isinstance(props, dict):
            out[str(path)] = props
    return out


def list_phones(system_bus: QDBusConnection | None = None, cancel: Cancel = never
                ) -> list[PhoneTarget]:
    """The paired phones BlueZ knows - one picker entry each, told apart by
    their Bluetooth address (two of the same model too). Empty when BlueZ
    is not there (no bluetoothd, no system bus): the picker then shows the
    ADB phones only. Blocking: call it from a worker."""
    bus = system_bus if system_bus is not None else QDBusConnection.systemBus()
    if not bus.isConnected():
        return []
    try:
        devices = _devices(bus)
    except DBusFailed as exc:
        log.info("Bluetooth phones: BlueZ cannot be asked (%s)", exc.name)
        return []
    phones = []
    for path, props in sorted(devices.items()):
        if cancel():
            break
        address = str(props.get("Address") or "").upper()
        if not _ADDRESS_RE.fullmatch(address) or not _is_phone(props):
            continue
        if not (props.get("Paired") or props.get("Bonded")):
            continue
        alias = BT.device_text(props.get("Alias") or props.get("Name") or address)
        uuids = {str(u).lower() for u in props.get("UUIDs") or ()}
        notes = [tr("connected") if props.get("Connected") else tr("paired")]
        if uuids and MAS_UUID not in uuids:
            notes.append(tr("offers no message access (MAP)"))
        phones.append(PhoneTarget(
            kind="bluetooth", key=f"bt:{address}",
            label=tr("{name} · Bluetooth {address}").format(name=alias, address=address),
            detail=", ".join(notes), handle=path))
    return phones


# ---------------------------------------------------------------------------
# The transport
# ---------------------------------------------------------------------------


class _Listener(QObject):
    """obexd's signals, received in the GUI thread and only queued: the
    transport's event thread does the rest."""

    def __init__(self, transport: "MapTransport") -> None:
        super().__init__()
        self._transport = weakref.ref(transport)

    def _put(self, item) -> None:
        transport = self._transport()
        if transport is not None:
            transport._queue_signal(item)

    @pyqtSlot(QDBusMessage)
    def added(self, msg: QDBusMessage) -> None:
        try:
            args = msg.arguments()
            if len(args) >= 2:
                self._put(("added", BT.normalise(args[0]), args[1]))
        except Exception:  # noqa: BLE001 - a slot never raises
            log.exception("reading an obexd InterfacesAdded failed")

    @pyqtSlot(QDBusMessage)
    def removed(self, msg: QDBusMessage) -> None:
        try:
            args = [BT.normalise(a) for a in msg.arguments()]
            if len(args) >= 2:
                self._put(("removed", args[0], args[1]))
        except Exception:  # noqa: BLE001
            log.exception("reading an obexd InterfacesRemoved failed")

    @pyqtSlot(QDBusMessage)
    def changed(self, msg: QDBusMessage) -> None:
        try:
            args = msg.arguments()
            if len(args) >= 2:
                self._put(("changed", msg.path(), str(args[0]), args[1]))
        except Exception:  # noqa: BLE001
            log.exception("reading an obexd PropertiesChanged failed")


def _split_addresses(value) -> tuple[str, ...]:
    text = M.clean(value, 2000)
    parts = [p.strip() for p in re.split(r"[;,]", text) if p.strip()]
    return tuple(M.clean(p, M.NUMBER_CAP) for p in parts[: M.MAX_RECIPIENTS])


def _workdir_base() -> str:
    """Where the work folders go: ``$XDG_RUNTIME_DIR`` (the user's, a tmpfs
    gone at log-out) when there is one, else ``axross/messages-bt`` in the
    user's cache folder (mode 0700) - never the shared /tmp, where a crash
    would leave bMessages and phone books for anyone to find."""
    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
    if runtime and os.path.isabs(runtime) and os.path.isdir(runtime) and os.access(runtime, os.W_OK):
        try:
            if os.stat(runtime).st_uid == effective_uid():
                return runtime
        except OSError:
            pass
    base = os.path.join(str(xdg_dirs.base_dir("XDG_CACHE_HOME")), "axross", "messages-bt")
    os.makedirs(base, mode=0o700, exist_ok=True)
    os.chmod(base, 0o700)
    return base


def _clean_stale(folder: str, *, max_age: float = STALE_S, now: float | None = None) -> int:
    """Files of earlier runs that a crash left in *folder* - its work
    folders (``axross-messages-bt-*``) and, in *folder* itself, the files
    this module names (:data:`_OWN_FILE_RE`) - deleted when older than
    *max_age* seconds; a work folder that is then empty goes too. Nothing
    else is touched. Returns how many files went."""
    now = time.time() if now is None else now
    removed = 0

    def sweep(path: str) -> bool:
        """The stale own files of *path* deleted; True when none is left."""
        nonlocal removed
        empty = True
        try:
            entries = list(os.scandir(path))
        except OSError:
            return False
        for entry in entries:
            if not _OWN_FILE_RE.fullmatch(entry.name):
                empty = False
                continue
            try:
                st = entry.stat(follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode) or now - st.st_mtime < max_age:
                    empty = False
                    continue
                os.unlink(entry.path)
                removed += 1
            except OSError:
                empty = False
        return empty

    sweep(folder)
    try:
        entries = list(os.scandir(folder))
    except OSError:
        return removed
    for entry in entries:
        if not entry.name.startswith(_WORKDIR_PREFIX) or not entry.is_dir(follow_symlinks=False):
            continue
        try:
            st = entry.stat(follow_symlinks=False)
            if st.st_uid != effective_uid() or now - st.st_mtime < max_age:
                continue
        except OSError:
            continue
        if sweep(entry.path):
            try:
                os.rmdir(entry.path)
            except OSError:
                pass
    if removed:
        log.info("Bluetooth messages: %d stale work files of an earlier run deleted", removed)
    return removed


class MapTransport(Transport):
    """One phone over Bluetooth (by its address): its messages by MAP, its
    contacts by PBAP. See the module."""

    kind = "bluetooth"

    def __init__(self, address: str, *, name: str = "", session_bus: QDBusConnection | None = None,
                 system_bus: QDBusConnection | None = None, workdir: str | None = None) -> None:
        super().__init__()
        address = (address or "").strip().upper()
        if not _ADDRESS_RE.fullmatch(address):
            raise ValueError("not a Bluetooth address")
        self.address = address
        self.name = BT.device_text(name) or address
        self._session_bus = session_bus
        self._system_bus = system_bus
        self._wanted_workdir = workdir
        self.workdir = ""
        self._own_workdir = False
        self.capabilities = frozenset()
        self.description = tr("Bluetooth (MAP) · {name}").format(name=self.name)
        #: Why the contacts cannot be read, or that only part of them could
        #: ("" when all could).
        self.contacts_note = ""
        #: That the last listing (threads) could not read every message:
        #: a sentence for the window ("" when it read them all).
        self.listing_note = ""
        self.map_session = ""
        self.pbap_session = ""
        self.folders: tuple[str, ...] = ()
        #: Event reports (MNS) that arrived: the window polls while this is 0.
        self.event_reports = 0
        self._lock = threading.RLock()
        #: Listings running (the event thread waits for them), and those of
        #: them that stopped InterfacesAdded (_Quiet).
        self._listing = 0
        self._deaf = 0
        self._listing_done = threading.Condition(self._lock)
        self._index = M.ThreadIndex()
        self._messages: dict[str, M.Message] = {}
        self._listed = False
        #: Opened MMS whose attachment data is kept: id -> bytes (_keep_data).
        self._kept: OrderedDict[str, int] = OrderedDict()
        #: The ends obexd's signals told of our own transfers, and the
        #: transfers we are done with (their late signals are dropped).
        self._transfers: OrderedDict[str, str] = OrderedDict()
        self._finished: OrderedDict[str, None] = OrderedDict()
        #: our transfers a signal said began (active, bytes transferred)
        self._went: set[str] = set()
        self._transfer_lock = threading.Lock()
        self._signals: queue.Queue = queue.Queue()
        self._listener: _Listener | None = None
        self._subscribed = False
        self._events_thread: threading.Thread | None = None
        self._closed = False

    # -- buses --------------------------------------------------------------

    @property
    def bus(self) -> QDBusConnection:
        if self._session_bus is None:
            self._session_bus = QDBusConnection.sessionBus()
        return self._session_bus

    def _call(self, path: str, interface: str, member: str, args=(), timeout_ms: int = CALL_MS):
        return call(self.bus, OBEX, path, interface, member, args, timeout_ms)

    # -- life ---------------------------------------------------------------

    def open(self, cancel: Cancel = never) -> None:
        if not self.bus.isConnected():
            raise MessagesError(no_obexd_text())
        self._check_device()
        self._make_workdir()
        try:
            (session,) = self._call(CLIENT_PATH, CLIENT, "CreateSession",
                                    [self.address, {"Target": "map"}], SESSION_MS)
        except DBusFailed as exc:
            log.info("Bluetooth messages: MAP session refused (%s)", exc.name)
            raise explain(exc, tr("opening message access")) from None
        self.map_session = str(session)
        try:
            self._call(self.map_session, MAP, "SetFolder", ["telecom/msg"])
            try:
                (folders,) = self._call(self.map_session, MAP, "ListFolders", [{}])
                names = {str(f.get("Name", "")).lower() for f in folders or () if isinstance(f, dict)}
            except DBusFailed:
                names = set()
            self.folders = tuple(f for f in FOLDERS if not names or f in names)
        except DBusFailed as exc:
            self.close()
            raise explain(exc, tr("opening the message folders")) from None
        if cancel():
            self.close()
            raise _stopped()
        capabilities = {"read", "search", "send", "mark_read", "delete", "events", "mms"}
        try:
            (pbap,) = self._call(CLIENT_PATH, CLIENT, "CreateSession",
                                 [self.address, {"Target": "pbap"}], SESSION_MS)
            self.pbap_session = str(pbap)
            self._call(self.pbap_session, PBAP, "Select", ["int", "pb"])
            capabilities |= {"contacts", "photos"}
        except DBusFailed as exc:
            log.info("Bluetooth messages: no phone book (%s)", exc.name)
            self.contacts_note = str(explain(exc, tr("opening the contacts"), profile="pbap"))
            if self.pbap_session:
                self._remove_session(self.pbap_session)
                self.pbap_session = ""
        self.capabilities = frozenset(capabilities)
        if self.read_only_reason:
            self.set_read_only(self.read_only_reason)
        self._listen()
        if self._listener is None:
            self.capabilities -= {"events"}   # (no Qt application: no signals arrive)
        log.info("Bluetooth messages: connected (folders %d, contacts %s)", len(self.folders),
                 "yes" if self.pbap_session else "no")

    def _check_device(self) -> None:
        """Paired, and offering MAP when BlueZ knows its services - said
        before obexd tries (a phone not paired fails there after a long
        wait). Skipped when BlueZ cannot be asked."""
        bus = self._system_bus if self._system_bus is not None else QDBusConnection.systemBus()
        if not bus.isConnected():
            return
        try:
            devices = _devices(bus)
        except DBusFailed as exc:
            log.info("Bluetooth messages: BlueZ not asked (%s)", exc.name)
            return
        props = next((p for p in devices.values()
                      if str(p.get("Address") or "").upper() == self.address), None)
        if props is None or not (props.get("Paired") or props.get("Bonded")):
            raise MessagesError(tr("The phone is not paired with this computer: pair it first "
                                   "(Tools ▸ Devices ▸ Bluetooth), then open its messages again."))
        uuids = {str(u).lower() for u in props.get("UUIDs") or ()}
        if uuids and MAS_UUID not in uuids:
            raise MessagesError(tr("The phone offers no message access over Bluetooth (MAP). In "
                                   "the phone's Bluetooth settings, open this computer's entry and "
                                   "allow \"Messages\" (or \"Message access\"), then try again."))

    def _make_workdir(self) -> None:
        """The private work folder (0700): the one asked for, else a new one
        in :func:`_workdir_base` - after what earlier runs left there is
        deleted (:func:`_clean_stale`)."""
        if self.workdir:
            return
        if self._wanted_workdir:
            os.makedirs(self._wanted_workdir, mode=0o700, exist_ok=True)
            os.chmod(self._wanted_workdir, 0o700)
            _clean_stale(self._wanted_workdir)
            self.workdir = self._wanted_workdir
        else:
            base = _workdir_base()
            _clean_stale(base)
            self.workdir = tempfile.mkdtemp(prefix=_WORKDIR_PREFIX, dir=base)
            self._own_workdir = True

    def _file(self, suffix: str) -> str:
        """A new file's name in the work folder (made again, 0700, if another
        run's clean-up took it while it stood empty)."""
        if not os.path.isdir(self.workdir):
            os.makedirs(self.workdir, mode=0o700, exist_ok=True)
        return os.path.join(self.workdir, secrets.token_hex(8) + suffix)

    def _remove_session(self, session: str) -> None:
        try:
            self._call(CLIENT_PATH, CLIENT, "RemoveSession", [_object_path(session)], 10_000)
        except DBusFailed as exc:
            log.debug("Bluetooth messages: RemoveSession: %s", exc.name)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._unlisten()
            self._signals.put(None)
            for session in (self.map_session, self.pbap_session):
                if session:
                    self._remove_session(session)
            self.map_session = self.pbap_session = ""
            if self.workdir:
                if self._own_workdir:
                    shutil.rmtree(self.workdir, ignore_errors=True)
                else:
                    for name in os.listdir(self.workdir):
                        try:
                            os.unlink(os.path.join(self.workdir, name))
                        except OSError:
                            pass
        except Exception:  # noqa: BLE001 - closing never raises
            log.exception("closing the Bluetooth messages failed")

    # -- signals ------------------------------------------------------------

    def _listen(self) -> None:
        app = QCoreApplication.instance()
        if app is None:
            return
        listener = _Listener(self)
        listener.moveToThread(app.thread())
        self._listener = listener
        self.bus.connect(OBEX, "", PROPERTIES, "PropertiesChanged", listener.changed)
        self.bus.connect(OBEX, "/", OBJECT_MANAGER, "InterfacesRemoved", listener.removed)
        self._subscribe_added(True)
        self._events_thread = threading.Thread(target=self._events_loop, daemon=True,
                                               name="axross-messages-bt-events")
        self._events_thread.start()

    def _subscribe_added(self, on: bool) -> None:
        """InterfacesAdded on and off: obexd announces each object it makes,
        a listing's 100,000 messages too - not listened to while listing."""
        listener = self._listener
        if listener is None or on == self._subscribed:
            return
        method = self.bus.connect if on else self.bus.disconnect
        method(OBEX, "/", OBJECT_MANAGER, "InterfacesAdded", listener.added)
        self._subscribed = on

    def _unlisten(self) -> None:
        listener, self._listener = self._listener, None
        if listener is None:
            return
        if self._subscribed:
            self.bus.disconnect(OBEX, "/", OBJECT_MANAGER, "InterfacesAdded", listener.added)
            self._subscribed = False
        self.bus.disconnect(OBEX, "", PROPERTIES, "PropertiesChanged", listener.changed)
        self.bus.disconnect(OBEX, "/", OBJECT_MANAGER, "InterfacesRemoved", listener.removed)
        listener.deleteLater()

    class _Quiet:
        """A listing: the event thread waits until it is done, so what obexd
        announced of it is known when the announcements are read. *deaf*
        (a listing of thousands) also stops InterfacesAdded while it runs -
        and a message reported meanwhile is then not heard: the listing is
        followed by a look at the inbox's newest (MapTransport.threads)."""

        def __init__(self, transport: "MapTransport", *, deaf: bool = True) -> None:
            self.t = transport
            self.deaf = deaf

        def __enter__(self):
            with self.t._lock:
                self.t._listing += 1
                if self.deaf:
                    self.t._deaf += 1
                    if self.t._deaf == 1:
                        self.t._subscribe_added(False)

        def __exit__(self, *_exc):
            with self.t._lock:
                if self.deaf:
                    self.t._deaf -= 1
                    if self.t._deaf == 0 and not self.t._closed:
                        self.t._subscribe_added(True)
                self.t._listing -= 1
                if self.t._listing == 0:
                    self.t._listing_done.notify_all()

    def _queue_signal(self, item) -> None:
        """(GUI thread) a signal: a transfer's state is noted at once, the
        rest goes to the event thread."""
        if item[0] == "changed" and item[2] == TRANSFER:
            path = str(item[1])
            if not self._our_transfer(path):
                return   # (another application's transfer)
            props = BT.normalise(item[3])
            if isinstance(props, dict) and (props.get("Status") == "active" or (
                    isinstance(props.get("Transferred"), int) and props["Transferred"] > 0)):
                with self._transfer_lock:
                    if path not in self._finished and len(self._went) < MAX_TRANSFER_STATES:
                        self._went.add(path)   # (it began: an "error" later is no proof)
            if isinstance(props, dict) and "Status" in props:
                with self._transfer_lock:
                    if path in self._finished:
                        return
                    self._transfers[path] = str(props["Status"])
                    self._transfers.move_to_end(path)
                    while len(self._transfers) > MAX_TRANSFER_STATES:
                        self._transfers.popitem(last=False)
            return
        path = str(item[1])
        if not self.map_session or not path.startswith(self.map_session + "/"):
            return
        self._signals.put(item)

    def _events_loop(self) -> None:
        while True:
            item = self._signals.get()
            if item is None or self._closed:
                return
            try:
                self._handle_signal(item)
            except DBusFailed as exc:
                log.info("Bluetooth messages: an event could not be read (%s)", exc.name)
            except Exception:  # noqa: BLE001 - the thread goes on
                log.exception("handling a Bluetooth messages event failed")

    def _handle_signal(self, item) -> None:
        kind, path = item[0], str(item[1])
        with self._lock:
            while self._listing and not self._closed:
                self._listing_done.wait(1.0)
            known = self._messages.get(path)
        if kind == "added":
            interfaces = BT.normalise(item[2])
            if not isinstance(interfaces, dict) or MESSAGE not in interfaces or known is not None:
                return
            self.event_reports += 1
            props = interfaces.get(MESSAGE) or {}
            message = self._new_message(path, props if isinstance(props, dict) else {})
            if message is None:
                return
            with self._lock:
                self._messages[message.id] = message
                self._reindex()
            if message.box == "inbox":
                self.emit(M.Event("received", message=message, thread_id=message.thread_id))
            else:
                self.emit(M.Event("changed", thread_id=message.thread_id))
        elif kind == "removed":
            if known is None or MESSAGE not in (item[2] or ()):
                return
            with self._lock:
                self._messages.pop(path, None)
                self._kept.pop(path, None)
                self._reindex()
            self.emit(M.Event("changed", thread_id=known.thread_id))
        elif kind == "changed" and item[2] == MESSAGE and known is not None:
            props = BT.normalise(item[3]) or {}
            updated = known
            if "Read" in props:
                updated = replace(updated, read=bool(props["Read"]))
            if "Folder" in props:
                box = FOLDERS.get(str(props["Folder"]).rstrip("/").rsplit("/", 1)[-1].lower())
                if box:
                    updated = replace(updated, box=box)
            with self._lock:
                self._messages[path] = updated
                self._reindex()
            self.event_reports += 1
            self.emit(M.Event("changed", thread_id=known.thread_id))

    def _new_message(self, path: str, props: dict) -> M.Message | None:
        """A message an event report announced: its properties - obexd may
        have only its folder and type - completed from the inbox's newest."""
        if "Timestamp" not in props:
            try:
                (got,) = self._call(path, PROPERTIES, "GetAll", [MESSAGE])
                if isinstance(got, dict):
                    props = {**got, **props}
            except DBusFailed:
                pass
        folder = str(props.get("Folder") or "inbox").rstrip("/").rsplit("/", 1)[-1].lower()
        box = FOLDERS.get(folder, "inbox")
        if not props.get("Timestamp") and not props.get("SenderAddress") and box in self.folders:
            with self._Quiet(self):
                (listing,) = self._call(self.map_session, MAP, "ListMessages",
                                        [folder, self._filter(0, 20)], LIST_MS)
            found = (listing or {}).get(path)
            if isinstance(found, dict):
                props = {**props, **found}
        return self._message_of(path, props, box)

    # -- listing ------------------------------------------------------------

    @staticmethod
    def _filter(offset: int, count: int, *, period_end: str = "") -> dict:
        flt = {"Offset": _u16(offset), "MaxCount": _u16(count), "SubjectLength": _u8(SUBJECT_LENGTH),
               "Fields": _strings(FIELDS)}
        if period_end:
            flt["PeriodEnd"] = period_end
        return flt

    def _message_of(self, path: str, props: dict, box: str) -> M.Message | None:
        kind = str(props.get("Type") or "").lower()
        if kind == "email":
            return None
        outgoing = box in M.OUTGOING_BOXES
        if outgoing:
            addresses = _split_addresses(props.get("RecipientAddress") or props.get("Recipient"))
        else:
            addresses = _split_addresses(props.get("SenderAddress") or props.get("Sender"))
        subject = M.clean(props.get("Subject"), M.BODY_CAP, lines=True)
        size = props.get("Size")
        size = size if isinstance(size, int) and not isinstance(size, bool) else -1
        mms = kind == "mms"
        complete = not mms and (len(subject) < SUBJECT_LENGTH or
                                (size >= 0 and size <= len(subject.encode("utf-8"))))
        status = {"outbox": "pending", "sent": "sent"}.get(box, "")
        return M.Message(
            id=path, thread_id=M.thread_id_for(addresses), addresses=addresses,
            body=subject, date_ms=parse_map_timestamp(props.get("Timestamp")), box=box,
            read=bool(props.get("Read", True)) if not outgoing else True, status=status,
            kind="mms" if mms else "sms", complete=complete,
            subject=subject if mms else "")

    def _list_folder(self, folder: str, seen: dict, cancel: Cancel, progress) -> bool:
        """The messages of *folder* into *seen*. MAP's ``Offset`` is a
        uint16: past 65,535 the listing goes on by ``PeriodEnd`` - before the
        oldest time seen (over the messages with a time: a draft often has
        none) - and drops what it saw twice. Returns False when the folder
        could not be read whole: no time to go on from, a phone that refuses
        ``PeriodEnd`` or ignores it, more than a page in one second,
        :data:`MAX_MESSAGES` reached."""
        box = FOLDERS[folder]
        offset = 0
        period_end = ""
        last_oldest = None
        while True:
            if cancel():
                raise _stopped()
            if len(seen) >= MAX_MESSAGES:
                log.info("Bluetooth messages: listing %s stopped at %d messages", folder, len(seen))
                return False
            count = min(PAGE, MAX_OFFSET - offset) if offset < MAX_OFFSET else 0
            if count <= 0:
                # MAP counts to 65,535: on from the oldest second seen
                oldest = min((m.date_ms for m in seen.values() if m.box == box and m.date_ms > 0),
                             default=0)
                if oldest <= 0 or (last_oldest is not None and oldest >= last_oldest):
                    log.info("Bluetooth messages: listing %s cannot go past %d messages (%s)",
                             folder, len(seen), "no time" if oldest <= 0 else "stuck")
                    return False
                last_oldest = oldest
                # (a day more: PeriodEnd has no zone - the phone may read it
                # in its own; the overlap is dropped as seen twice)
                period_end = map_timestamp(oldest + 1000 + OVERLAP_MS)
                offset, count = 0, PAGE
            try:
                (listing,) = self._call(self.map_session, MAP, "ListMessages",
                                        [folder, self._filter(offset, count, period_end=period_end)],
                                        LIST_MS)
            except DBusFailed as exc:
                log.info("Bluetooth messages: listing %s failed (%s)", folder, exc.name)
                if period_end:
                    return False  # (what the first 65,535 gave is kept)
                raise explain(exc, tr("listing the messages")) from None
            listing = listing or {}
            new = 0
            for path, props in listing.items():
                path = str(path)
                if path in seen or not isinstance(props, dict):
                    continue
                message = self._message_of(path, props, box)
                if message is not None:
                    seen[path] = message
                    new += 1
            if progress is not None:
                progress(len(seen))
            if len(listing) < count:
                return True
            if period_end and new == 0:
                # a page of the overlap - or of a phone that does not heed
                # PeriodEnd: messages far newer than it (a phone that lists
                # the same ever again stops at the offset: "stuck" above)
                dates = [seen[str(p)].date_ms for p in listing if str(p) in seen]
                page_oldest = min((d for d in dates if d > 0), default=0)
                if page_oldest <= 0 or page_oldest > last_oldest + 2 * OVERLAP_MS:
                    log.info("Bluetooth messages: listing %s found nothing new past %d messages",
                             folder, len(seen))
                    return False
            offset += len(listing)

    def threads(self, cancel: Cancel = never, progress: Callable[[int], None] | None = None
                ) -> list[M.Thread]:
        """Every message of the folders, by conversation. obexd's
        InterfacesAdded is not listened to while it lists (it announces
        each message it lists): what the phone reports meanwhile is caught
        after - by a look at the inbox's newest :data:`POLL_COUNT`, told as
        ``received``."""
        self.need("read")
        seen: dict[str, M.Message] = {}
        notes = []
        with self._Quiet(self, deaf=False):
            with self._Quiet(self):
                for folder in self.folders:
                    if not self._list_folder(folder, seen, cancel, progress):
                        count = sum(1 for m in seen.values() if m.box == FOLDERS[folder])
                        notes.append(self._cut_note(folder).format(n=count))
                self.listing_note = " ".join(notes)
                with self._lock:
                    self._messages = seen
                    self._kept.clear()
                    self._listed = True
                    self._reindex()
            # listening again (the event thread still waits): what came
            # while it was deaf is in the inbox's newest
            fresh = self._newest_inbox(cancel)
            with self._lock:
                threads = self._index.threads()
        log.info("Bluetooth messages: %d messages in %d conversations", len(seen), len(threads))
        for message in fresh:
            self.emit(M.Event("received", message=message, thread_id=message.thread_id))
        return threads

    def _newest_inbox(self, cancel: Cancel = never) -> list[M.Message]:
        """After a listing: the inbox's newest :data:`POLL_COUNT` that it
        did not have (they came while it ran), taken in - oldest first.
        Nothing when it cannot be asked (the listing stands)."""
        if "inbox" not in self.folders or cancel():
            return []
        try:
            (listing,) = self._call(self.map_session, MAP, "ListMessages",
                                    ["inbox", self._filter(0, POLL_COUNT)], LIST_MS)
        except DBusFailed as exc:
            log.info("Bluetooth messages: the inbox's newest not read after a listing (%s)",
                     exc.name)
            return []
        return self._take_new(listing)

    def _take_new(self, listing) -> list[M.Message]:
        """The inbox messages of *listing* not known yet, taken in; oldest
        first."""
        fresh = []
        with self._lock:
            for path, props in (listing or {}).items():
                path = str(path)
                if path in self._messages or not isinstance(props, dict):
                    continue
                message = self._message_of(path, props, "inbox")
                if message is not None:
                    self._messages[path] = message
                    fresh.append(message)
            if fresh:
                self._reindex()
        fresh.sort(key=lambda m: m.date_ms)
        return fresh

    @staticmethod
    def _cut_note(folder: str) -> str:
        """The sentence that only the newest {n} of *folder* were read."""
        if folder == "sent":
            return tr("Only the newest {n} messages of the sent messages could be read over "
                      "Bluetooth.")
        if folder == "outbox":
            return tr("Only the newest {n} messages of the outbox could be read over Bluetooth.")
        if folder == "draft":
            return tr("Only the newest {n} messages of the drafts could be read over Bluetooth.")
        return tr("Only the newest {n} messages of the inbox could be read over Bluetooth.")

    def _reindex(self) -> None:
        index = M.ThreadIndex()
        for message in self._messages.values():
            index.add(message)
        self._index = index

    def _ensure_listed(self, cancel: Cancel) -> None:
        if not self._listed:
            self.threads(cancel)

    def messages(self, thread: M.Thread, cursor=None, limit: int = 100,
                 cancel: Cancel = never) -> M.Page:
        self.need("read")
        self._ensure_listed(cancel)
        offset = cursor if isinstance(cursor, int) and cursor > 0 else 0
        with self._lock:
            ids = self._index.members(thread.id)
            items = tuple(self._messages[i] for i in ids[offset:offset + limit]
                          if i in self._messages)
        following = offset + limit
        return M.Page(items, following if following < len(ids) else None, len(ids))

    def _told(self, transfer: str, wait: float = 0.0) -> str | None:
        """The end ("complete", "error") the signals told of *transfer*,
        waited for up to *wait* seconds (the GUI thread may not have queued
        it yet); None when none came."""
        deadline = time.monotonic() + wait
        while True:
            with self._transfer_lock:
                told = self._transfers.pop(transfer, None)
            if told in ("complete", "error"):
                return told
            if time.monotonic() >= deadline or self._listener is None:
                return None
            time.sleep(0.01)

    def _our_transfer(self, path: str) -> bool:
        """*path* is a transfer of this transport's sessions (obexd's
        transfers lie under their session's path)."""
        return any(session and path.startswith(session + "/")
                   for session in (self.map_session, self.pbap_session))

    def _finish_transfer(self, transfer: str) -> None:
        """Done with *transfer*: what its signals told goes, and what they
        tell later is dropped."""
        with self._transfer_lock:
            self._transfers.pop(transfer, None)
            self._went.discard(transfer)
            self._finished[transfer] = None
            self._finished.move_to_end(transfer)
            while len(self._finished) > MAX_TRANSFER_STATES:
                self._finished.popitem(last=False)

    def _wait_transfer(self, transfer: str, cancel: Cancel, *, target: str = "") -> str:
        """The transfer's end: "complete", "error" or - a push only -
        "unknown". obexd drops a finished transfer's object: then the status
        the signals told counts (waited for :data:`STATUS_GRACE_S`); without
        one, a Get whose file is there is complete, and a push is unknown -
        the phone may have taken it. A transfer may go
        :data:`TRANSFER_IDLE_S` without progress (its status or its bytes
        transferred changing), and take :data:`TRANSFER_MAX_S` in all: then
        it is cancelled (_TransferStalled). Cancelled when *cancel* tells
        so (the transfer is cancelled first)."""
        with self._transfer_lock:
            self._finished.pop(transfer, None)
        try:
            return self._watch_transfer(transfer, cancel, target)
        finally:
            self._finish_transfer(transfer)

    def _cancel_transfer(self, transfer: str) -> None:
        try:
            self._call(transfer, TRANSFER, "Cancel")
        except DBusFailed:
            pass

    def _watch_transfer(self, transfer: str, cancel: Cancel, target: str) -> str:
        began = idle_since = time.monotonic()
        progress = None
        # (a push that ends "error" is no proof the phone did not take it:
        # OBEX's last PUT may have reached it and only its answer been lost.
        # Only a push seen queued with no byte gone, never active, failed -
        # any other "error" is "unknown", N3-M4)
        went = False

        def ended(status: str, moved=None) -> str:
            """*status* as told - an "error" of a push "failed" only when
            obexd's own count says no byte went (and none was seen go)."""
            if status != "error" or target:
                return status
            with self._transfer_lock:
                began_ = went or transfer in self._went
            if moved is None:
                try:
                    (final,) = self._call(transfer, PROPERTIES, "GetAll", [TRANSFER], 10_000)
                    moved = final.get("Transferred") if isinstance(final, dict) else None
                except DBusFailed:
                    moved = None
            if began_ or not isinstance(moved, int) or moved > 0:
                log.info("Bluetooth messages: a push ended in error after it may have gone")
                return "unknown"
            return status

        while True:
            with self._transfer_lock:
                told = self._transfers.pop(transfer, None)
                went = went or transfer in self._went
            if told == "active":
                went = True
            if told in ("complete", "error"):
                return ended(told)
            try:
                (props,) = self._call(transfer, PROPERTIES, "GetAll", [TRANSFER], 10_000)
            except DBusFailed as exc:
                if exc.name != "org.freedesktop.DBus.Error.UnknownObject":
                    raise
                told = self._told(transfer, STATUS_GRACE_S)
                if told is not None:
                    return ended(told)
                if target:
                    return "complete" if os.path.exists(target) else "error"
                log.info("Bluetooth messages: a push ended without a status")
                return "unknown"
            props = props if isinstance(props, dict) else {}
            status = str(props.get("Status") or "")
            moved = props.get("Transferred")
            if status == "active" or (isinstance(moved, int) and moved > 0):
                went = True
            if status in ("complete", "error"):
                return ended(status, moved)
            now = time.monotonic()
            seen = (status, props.get("Transferred"))
            if seen != progress:
                progress, idle_since = seen, now
            if cancel():
                self._cancel_transfer(transfer)
                raise _stopped()
            if now - idle_since > TRANSFER_IDLE_S or now - began > TRANSFER_MAX_S:
                self._cancel_transfer(transfer)
                log.info("Bluetooth messages: a transfer stalled (%s)",
                         "no progress" if now - idle_since > TRANSFER_IDLE_S else "too long")
                raise _TransferStalled(tr("The Bluetooth transfer did not finish in time."))
            time.sleep(0.03)

    def _fetch(self, path: str, cancel: Cancel) -> bytes:
        """The bMessage of *path*, read and deleted."""
        target = self._file(".bmsg")
        try:
            try:
                transfer, _props = self._call(path, MESSAGE, "Get", [target, True], CALL_MS)
            except DBusFailed as exc:
                raise explain(exc, tr("reading a message")) from None
            if self._wait_transfer(str(transfer), cancel, target=target) != "complete":
                raise MessagesError(tr("The phone could not hand over the message (the Bluetooth "
                                       "transfer failed)."))
            with open(target, "rb") as handle:
                return handle.read(MAX_FILE_BYTES + 1)[:MAX_FILE_BYTES]
        finally:
            try:
                os.unlink(target)
            except OSError:
                pass

    def message(self, message: M.Message, cancel: Cancel = never) -> M.Message:
        if message.complete and message.kind != "mms":
            return message
        self.need("read")
        self._own(message)
        try:
            parsed = parse_bmessage(self._fetch(message.id, cancel), cancel, message_id=message.id)
        except ValueError:
            raise MessagesError(tr("The phone sent a message this cannot read.")) from None
        body = parsed.text or message.body
        whole = replace(message, body=body, attachments=tuple(parsed.attachments), complete=True)
        with self._lock:
            if message.id in self._messages:
                self._messages[message.id] = whole
                self._keep_data(whole)
        return whole

    def _keep_data(self, whole: M.Message) -> None:
        """(under the lock) *whole*'s attachment data is kept - and of the
        opened MMS before it only the newest :data:`MAX_KEPT_MMS`, of
        :data:`MAX_KEPT_BYTES` together: an older one keeps its attachments'
        names and sizes, its data is fetched again when it is asked for."""
        self._kept.pop(whole.id, None)
        size = sum(len(a.data) for a in whole.attachments)
        if size:
            self._kept[whole.id] = size
        total = sum(self._kept.values())
        while self._kept and (len(self._kept) > MAX_KEPT_MMS or total > MAX_KEPT_BYTES):
            old_id, old_size = self._kept.popitem(last=False)
            total -= old_size
            old = self._messages.get(old_id)
            if old is not None and old.attachments:
                self._messages[old_id] = replace(old, attachments=tuple(
                    replace(a, data=b"") for a in old.attachments))

    def attachment_data(self, message: M.Message, attachment: M.Attachment,
                        cancel: Cancel = never, max_bytes: int = 64 * 1024 * 1024) -> bytes:
        """The data of *attachment* (its id ``<message id>#<n>``: of this
        message only) - as it came, kept, or fetched again."""
        if attachment.data:
            return attachment.data[:max_bytes]
        with self._lock:
            kept = self._messages.get(message.id)
        for part in kept.attachments if kept is not None else ():
            if part.id == attachment.id and part.data:
                return part.data[:max_bytes]
        whole = self.message(replace(message, complete=False), cancel)
        for part in whole.attachments:
            if part.id == attachment.id:
                return part.data[:max_bytes]
        raise MessagesError(tr("The phone no longer has this attachment."))

    def search(self, query: str, limit: int = 200, cancel: Cancel = never) -> list[M.Message]:
        self.need("search")
        self._ensure_listed(cancel)
        with self._lock:
            found = [m for m in self._messages.values() if M.matches(m, query)]
        found.sort(key=lambda m: m.date_ms, reverse=True)
        return found[:limit]

    def _own(self, message: M.Message) -> None:
        """*message* is one of this phone's (its object lies in our session)."""
        if not self.map_session or not message.id.startswith(self.map_session + "/"):
            raise MessagesError(tr("This message is not on this phone's connection any more; "
                                   "reload the conversation."))

    # -- changes ------------------------------------------------------------

    def send(self, recipients: tuple[str, ...], text: str, sim: int | None = None,
             cancel: Cancel = never, *, client_ref: str = "") -> M.SendResult:
        """One push (a bMessage) per recipient, one after the other. The
        ident of recipient *i* (of the checked list) is ``<client_ref>:<i>``
        - its status events and the result name it so (never obexd's
        transfer path: obexd counts those from 1 again after a restart).

        Stopped before the first push: Cancelled, nothing was sent. Stopped
        (or obexd gone) after a push began: SendUncertain, with every
        recipient's state - ``sent``, ``failed``, ``unknown`` (the push on
        its way when Stop came: the phone may have it) or ``unsent``."""
        self.need("send")
        if sim is not None:
            raise Unsupported(tr("A SIM cannot be chosen over Bluetooth: the phone sends with its "
                                 "default one."))
        text = M.normalise_text(text) if isinstance(text, str) else text
        try:
            numbers = M.check_send(tuple(r for r in recipients or ()
                                         if not (isinstance(r, str) and not r.strip())), text)
        except M.SendRefused as exc:
            raise NotSent(str(exc)) from None
        ref = str(client_ref or "") or secrets.token_hex(8)
        idents = tuple(f"{ref}:{i}" for i in range(len(numbers)))
        states: list[str] = []
        messages = []
        for index, number in enumerate(numbers):
            if cancel():
                if not states:
                    raise Cancelled(tr("Stopped before it was sent: nothing was sent."))
                raise self._uncertain(tr("Stopped during the send."), ref, idents, states)
            try:
                status, detail = self._push(number, text, cancel)
            except Cancelled:
                # Stop while the push was on its way: the phone may have it
                log.info("Bluetooth messages: stopped during push %d of %d", index + 1,
                         len(numbers))
                raise self._uncertain(tr("Stopped during the send."), ref, idents,
                                      states + ["unknown"]) from None
            except _ObexdGone:
                if not states:
                    raise NotSent(no_obexd_text()) from None
                raise self._uncertain(no_obexd_text(), ref, idents, states) from None
            except Exception as exc:  # noqa: BLE001 - "not sent" only on proof (N3-M1)
                log.info("Bluetooth messages: push %d of %d ended unclear (%s)", index + 1,
                         len(numbers), type(exc).__name__)
                raise self._uncertain(_unknown_text(), ref, idents,
                                      states + ["unknown"]) from None
            states.append(status)
            ident = idents[index]
            box = {"sent": "sent", "unknown": "outbox"}.get(status, "failed")
            messages.append(M.Message(
                id=ident, thread_id=M.thread_id_for((number,)), addresses=(number,), body=text,
                date_ms=M.now_ms(), box=box, status=status))
            self.emit(M.Event("status", ident=ident, status=status,
                              thread_id=M.thread_id_for((number,)), detail=detail))
        failed, unknown = states.count("failed"), states.count("unknown")
        log.info("Bluetooth messages: %d sent, %d failed, %d unknown",
                 len(numbers) - failed - unknown, failed, unknown)
        notes = []
        if failed:
            notes.append(tr("{failed} of {count} could not be sent.").format(
                failed=failed, count=len(numbers)))
        if unknown:
            notes.append(tr("{unknown} of {count} may have been sent – check on the phone.").format(
                unknown=unknown, count=len(numbers)))
        note = " ".join(notes) or tr("Sent to the phone. Bluetooth tells no delivery report.")
        return M.SendResult(idents, tuple(messages), note, ref=ref, states=tuple(states))

    @staticmethod
    def _uncertain(head: str, ref: str, idents: tuple[str, ...], states: list[str]
                   ) -> SendUncertain:
        """The SendUncertain of a send that ended after a push began:
        *states* those of the recipients so far, the rest ``unsent``; its
        text *head* and what became of how many."""
        states = list(states) + ["unsent"] * (len(idents) - len(states))
        count = len(idents)
        parts = [head]
        sent, failed = states.count("sent"), states.count("failed")
        unknown, unsent = states.count("unknown"), states.count("unsent")
        if sent:
            parts.append(tr("Handed to the phone: {n} of {count}.").format(n=sent, count=count))
        if failed:
            parts.append(tr("{failed} of {count} could not be sent.").format(
                failed=failed, count=count))
        if unknown:
            parts.append(tr("{unknown} of {count} may have been sent – check on the phone."
                            ).format(unknown=unknown, count=count))
        if unsent:
            parts.append(tr("Not sent: {n} of {count}.").format(n=unsent, count=count))
        log.info("Bluetooth messages: a send ended early (%d sent, %d failed, %d unknown, "
                 "%d not sent)", sent, failed, unknown, unsent)
        return SendUncertain(" ".join(parts), ref, idents=idents, states=tuple(states))

    def _push(self, number: str, text: str, cancel: Cancel) -> tuple[str, str]:
        """One bMessage pushed: its state ("sent", "failed", "unknown") and
        the detail to show. Cancelled when stopped while it was on its way
        (the transfer is cancelled; the phone may have it); _ObexdGone when
        obexd was not there to take it (it did not go)."""
        source = self._file(".bmsg")
        try:
            with M.private_file(source, binary=True) as handle:
                handle.write(build_bmessage(number, text))
            linked = self.bus.isConnected()
            try:
                transfer, _props = self._call(self.map_session, MAP, "PushMessage",
                                              [source, "outbox", {"Charset": "utf8"}], CALL_MS)
            except DBusFailed as exc:
                log.info("Bluetooth messages: a push failed (%s)", exc.name)
                if exc.name == DISCONNECTED and linked:
                    # (the bus link dropped while the call was on its way:
                    # obexd may have queued the push - N4-L5)
                    return "unknown", _unknown_text()
                if exc.name in _NO_SERVICE:
                    raise _ObexdGone() from None
                if exc.name in _TIMEOUTS:   # (obexd may have begun it)
                    return "unknown", _unknown_text()
                return "failed", str(explain(exc, tr("sending")))
            # from here the message is on its way
            try:
                state = self._wait_transfer(str(transfer), cancel)
            except (_TransferStalled, DBusFailed) as exc:
                log.info("Bluetooth messages: a push's end is unknown (%s)",
                         exc.name if isinstance(exc, DBusFailed) else "stalled")
                return "unknown", _unknown_text()
            if state == "complete":
                return "sent", ""
            if state == "unknown":
                return "unknown", _unknown_text()
            return "failed", tr("The phone did not take the message (the Bluetooth transfer "
                                "failed).")
        finally:
            try:
                os.unlink(source)
            except OSError:
                pass

    def _set(self, message: M.Message, name: str, value: bool) -> None:
        self._own(message)
        try:
            self._call(message.id, PROPERTIES, "Set", [MESSAGE, name, QDBusVariant(bool(value))])
        except DBusFailed as exc:
            if exc.name.endswith(("UnknownProperty", "PropertyReadOnly", "NotSupported")):
                raise Unsupported(tr("This BlueZ cannot change that over Bluetooth (obexd too old)."
                                     )) from None
            raise explain(exc, tr("changing a message")) from None

    def mark_read(self, messages: tuple[M.Message, ...], read: bool,
                  cancel: Cancel = never) -> None:
        self.need("mark_read")
        for message in messages:
            if cancel():
                raise _stopped()
            self._set(message, "Read", read)
            with self._lock:
                if message.id in self._messages:
                    self._messages[message.id] = replace(self._messages[message.id], read=read)
        with self._lock:
            self._reindex()

    def delete(self, messages: tuple[M.Message, ...], cancel: Cancel = never) -> None:
        self.need("delete")
        for message in messages:
            if cancel():
                raise _stopped()
            self._set(message, "Deleted", True)
            with self._lock:
                self._messages.pop(message.id, None)
                self._kept.pop(message.id, None)
        with self._lock:
            self._reindex()

    def poll(self, cancel: Cancel = never) -> int:
        """For a phone that sends no event reports: ``UpdateInbox`` and the
        inbox's newest :data:`POLL_COUNT`; every one not known yet is told
        as ``received``. Returns how many."""
        self.need("read")
        if "inbox" not in self.folders:
            return 0
        try:
            self._call(self.map_session, MAP, "UpdateInbox")
        except DBusFailed as exc:
            log.debug("Bluetooth messages: UpdateInbox: %s", exc.name)
        # (listening on: a few announcements, and a report that comes
        # meanwhile is not lost; the event thread waits until it is done)
        with self._Quiet(self, deaf=False):
            try:
                (listing,) = self._call(self.map_session, MAP, "ListMessages",
                                        ["inbox", self._filter(0, POLL_COUNT)], LIST_MS)
            except DBusFailed as exc:
                raise explain(exc, tr("looking for new messages")) from None
            fresh = self._take_new(listing)
        for message in fresh:
            self.emit(M.Event("received", message=message, thread_id=message.thread_id))
        return len(fresh)

    # -- contacts -----------------------------------------------------------

    def contacts(self, cancel: Cancel = never) -> list[M.Contact]:
        """The phone book, in pages of :data:`PBAP_PAGE`. PBAP's ``Offset``
        (and ``GetSize``) is a uint16, and obexd has no other way to page:
        past 65,535 contacts - or past :data:`MAX_CONTACTS` - the reading
        stops and :attr:`contacts_note` says that only part was read."""
        self.need("contacts")
        try:
            (size,) = self._call(self.pbap_session, PBAP, "GetSize")
        except DBusFailed:
            size = 0
        size = size if isinstance(size, int) and size > 0 else 0
        out: list[M.Contact] = []
        offset = 0
        cut = False
        while True:
            if cancel():
                raise _stopped()
            target = self._file(".vcf")
            flt = {"Format": "vcard30"}
            paged = size > PBAP_PAGE
            if paged:
                flt.update({"Offset": _u16(offset), "MaxCount": _u16(PBAP_PAGE)})
            try:
                try:
                    transfer, _props = self._call(self.pbap_session, PBAP, "PullAll",
                                                  [target, flt], CALL_MS)
                except DBusFailed as exc:
                    raise explain(exc, tr("reading the contacts"), profile="pbap") from None
                if self._wait_transfer(str(transfer), cancel, target=target) != "complete":
                    raise MessagesError(tr("The phone could not hand over its contacts (the "
                                           "Bluetooth transfer failed)."))
                with open(target, "rb") as handle:
                    data = handle.read(MAX_FILE_BYTES + 1)
            finally:
                try:
                    os.unlink(target)
                except OSError:
                    pass
            cards = data[:MAX_FILE_BYTES].upper().count(b"BEGIN:VCARD")
            cut = cut or len(data) > MAX_FILE_BYTES or cards > MAX_CONTACTS
            out.extend(parse_vcards(data[:MAX_FILE_BYTES], first_id=offset, cancel=cancel))
            if len(out) >= MAX_CONTACTS:
                cut = cut or len(out) > MAX_CONTACTS or (paged and cards >= PBAP_PAGE)
                break
            offset += PBAP_PAGE
            if not paged or cards < PBAP_PAGE:
                break  # (the phone has no more)
            if offset > MAX_OFFSET:
                # the next offset does not fit a uint16 - and GetSize stops at
                # 65,535 too: a full last page means there are more
                cut = True
                break
            if offset >= size and size < MAX_OFFSET:
                break
        out = out[:MAX_CONTACTS]
        if cut:
            log.info("Bluetooth messages: only %d contacts could be read", len(out))
            self.contacts_note = tr("Only the first {n} contacts could be read over Bluetooth "
                                    "(the phone has more).").format(n=len(out))
        else:
            log.info("Bluetooth messages: %d contacts", len(out))
            self.contacts_note = ""
        return out

    def contact_photo(self, contact: M.Contact, cancel: Cancel = never) -> bytes:
        return contact.photo


def _object_path(path: str):
    from PyQt6.QtDBus import QDBusObjectPath

    return QDBusObjectPath(path)


__all__ = ["BMessage", "DBusFailed", "MapTransport", "build_bmessage", "call", "explain",
           "list_phones", "map_timestamp", "no_obexd_text", "parse_bmessage",
           "parse_map_timestamp", "parse_vcards"]
