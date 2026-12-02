"""Messages: what a phone's SMS / MMS, its conversations and its contacts are
in axross - one shape for every transport (the companion app over ADB, the
ADB shell without it, Bluetooth MAP / PBAP).

Everything here is plain data and pure functions, imported by the
transports (core.messages_adb, core.messages_bluetooth), the window
(ui.messages_window) and the tests:

* :class:`Contact`, :class:`Attachment`, :class:`Message`,
  :class:`Thread`, :class:`Sim`, :class:`Page`, :class:`Event` - frozen
  dataclasses; ids are strings a transport chose (an SMS row ``sms:12``, a
  MAP handle), never parsed by anyone else;
* :func:`number_key` - a phone number as it is matched to a contact
  (Android's loose rule: the last digits);
* :func:`segments` - how many SMS parts a text takes: GSM-7 (160 a part,
  153 when split; the extension table's characters count twice) or UCS-2
  (70, 67 when split; a character outside the BMP counts twice), as the
  phone's SmsManager counts them;
* the exports (:func:`export_text`, :func:`export_csv`,
  :func:`export_html`) and the backup (:class:`BackupWriter`,
  :func:`read_backup`), written as private files (mode 0600) by
  :func:`private_file`.

Messages and contacts are personal data: nothing in this module logs, and
nothing of a message's text or a number ever goes into a log line or an
exception text (the tests read every log record of a session).
"""

from __future__ import annotations

import csv
import functools
import html
import json
import os
import re
import tempfile
import time
import unicodedata
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

from core.i18n import tr

# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------

#: The longest text one send takes (Android's SmsManager splits it; carriers
#: reassemble at most 255 parts, most phones far fewer).
MAX_TEXT = 5000
#: The most recipients of one send.
MAX_RECIPIENTS = 10
#: The longest name, number, body kept of a value a phone sent.
NAME_CAP = 200
NUMBER_CAP = 64
BODY_CAP = 100_000
#: Boxes a message can be in (Android's Telephony.Sms types, MAP folders).
BOXES = ("inbox", "sent", "outbox", "draft", "failed", "queued")
OUTGOING_BOXES = frozenset({"sent", "outbox", "failed", "queued", "draft"})
#: Delivery states of an outgoing message.
STATUSES = ("", "pending", "sent", "delivered", "failed", "unknown")

#: What a transport can do (Transport.capabilities).
CAPABILITIES = frozenset({
    "read",        # threads and messages
    "contacts",    # the address book
    "photos",      # contact photos
    "send",        # send an SMS
    "send_mms",    # send an MMS
    "mms",         # MMS parts shown and saved
    "mark_read",   # mark read / unread
    "delete",      # delete a message
    "events",      # a new message is told at once
    "search",      # search on the phone
    "sims",        # the SIM slots and a choice of one per send
    "backup",      # a full backup read from the phone
    "restore",     # a backup written back (the companion, asking on the phone)
    "compose",     # the phone's own SMS app opened with number and text
})

#: Dropped from what a phone sends: controls, the bidirectional overrides
#: and isolates, invisible characters. Zero-width joiners and variation
#: selectors stay - emoji are made of them.
_CONTROL_RE = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u061c\u200b\u200e\u200f\u2028-\u202e"
    "\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb\U000e0000-\U000e007f]")


def clean(value, cap: int = NAME_CAP, *, lines: bool = False) -> str:
    """*value* as text that may be shown: control, bidi and invisible
    characters dropped (line feeds and tabs kept with *lines*, else blanks),
    at most *cap* characters. A phone's data is untrusted: a right-to-left
    override in a name would reorder the window's text around it."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", "replace")
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    if not lines:
        text = text.replace("\n", " ").replace("\t", " ")
    text = _CONTROL_RE.sub("", text)
    return text[:cap]


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Contact:
    id: str
    name: str
    #: (number, label) pairs; the label is the phone's ("mobile", "work", "").
    numbers: tuple[tuple[str, str], ...] = ()
    has_photo: bool = False
    #: The photo itself when the transport had it at hand (PBAP's vCard).
    photo: bytes = b""

    @property
    def first_number(self) -> str:
        return self.numbers[0][0] if self.numbers else ""


@dataclass(frozen=True)
class Attachment:
    #: The transport's id of the part (companion: the part id; MAP: index).
    id: str
    mime: str
    name: str = ""
    size: int = -1
    #: A text part's text (shown in the bubble, not as a file).
    text: str = ""
    #: The data itself when the transport already has it (MAP's bMessage).
    data: bytes = b""

    @property
    def is_image(self) -> bool:
        return self.mime.lower().startswith("image/")

    @property
    def is_text(self) -> bool:
        return self.mime.lower() in ("text/plain", "application/smil") or bool(self.text)


@dataclass(frozen=True)
class Message:
    id: str
    thread_id: str
    #: The other party: the sender of a received message, the recipients of
    #: a sent one.
    addresses: tuple[str, ...]
    body: str
    date_ms: int
    box: str = "inbox"
    read: bool = True
    status: str = ""
    kind: str = "sms"
    sim: int | None = None
    attachments: tuple[Attachment, ...] = ()
    #: False when *body* is only the start (MAP's listing subject): the
    #: whole text is fetched when the message is shown (Transport.message).
    complete: bool = True
    subject: str = ""

    @property
    def outgoing(self) -> bool:
        return self.box in OUTGOING_BOXES

    @property
    def address(self) -> str:
        return self.addresses[0] if self.addresses else ""


@dataclass(frozen=True)
class Thread:
    id: str
    addresses: tuple[str, ...]
    snippet: str = ""
    date_ms: int = 0
    unread: int = 0
    #: Messages in the conversation; -1 when the transport does not know.
    count: int = -1
    has_mms: bool = False
    #: The parties' names when the transport knows them (the companion).
    names: tuple[str, ...] = ()


@dataclass(frozen=True)
class Sim:
    #: The slot (0, 1) or the subscription id the companion names.
    slot: int
    label: str
    number: str = ""


@dataclass(frozen=True)
class Page:
    """Some of a list: *items* and the cursor of what follows (None at the
    end). Messages come newest first."""

    items: tuple
    cursor: object = None
    total: int = -1


@dataclass(frozen=True)
class Event:
    """What a transport tells without being asked:

    * ``received`` - *message* arrived;
    * ``status`` - the send *ident* is now *status* (sent, delivered,
      failed; *detail* says why it failed);
    * ``changed`` - messages changed on the phone (read, deleted, moved):
      reload what is shown (*thread_id* when only one);
    * ``state`` - the connection changed: *detail* is the new state
      (``connected``, ``reconnecting``, ``lost``).
    """

    kind: str
    message: Message | None = None
    ident: str = ""
    status: str = ""
    thread_id: str = ""
    detail: str = ""


@dataclass(frozen=True)
class SendResult:
    """One send: an id per recipient (Event ``status`` names them)."""

    idents: tuple[str, ...]
    #: The messages as the phone stored them (to show at once), when known.
    messages: tuple[Message, ...] = ()
    note: str = ""
    #: The send's client_ref (the companion refuses it twice), "" without.
    ref: str = ""
    #: The phone had that ref already: nothing was sent again (ask its state).
    duplicate: bool = False
    #: The companion's store of sends it went to (hello's ``sends.store``),
    #: "" when unknown: a later "not found" counts only against that store.
    store: str = ""
    #: The companion's next send id when the send went (hello's
    #: ``sends.next_id``, revision 2; 0 unknown): the send's id is at least it.
    floor: int = 0
    #: Per recipient, in the order of *idents*: the state now (``pending``
    #: on its way, ``sent``, ``failed``, ``unknown``); empty: all pending.
    states: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Numbers
# ---------------------------------------------------------------------------

#: Digits Android's loose comparison looks at (PhoneNumberUtils: 7, the
#: Contacts provider's MIN_MATCH); more avoid false matches of short codes.
MATCH_DIGITS = 9
_NUMBER_RE = re.compile(r"\+?[0-9*#][0-9*#\- ().]{0,40}")


def number_key(number: str) -> str:
    """The key *number* is matched by: its last :data:`MATCH_DIGITS`
    digits (``+49 30 1234567`` and ``030 1234567`` meet), a shorter number
    as it is, a sender name (``Bank``) in lower case. (Remembered for the
    numbers seen last: a burst asks for the same ones again and again.)"""
    if not isinstance(number, str) or len(number) > 4 * NUMBER_CAP:
        return _number_key(number)
    return _number_key_cached(number)


@functools.lru_cache(maxsize=65536)
def _number_key_cached(number: str) -> str:
    return _number_key(number)


def _number_key(number) -> str:
    text = clean(number, NUMBER_CAP).strip()
    digits = "".join(ch for ch in text if ch.isascii() and ch.isdigit())
    if not digits or (any(ch.isalpha() for ch in text) and len(digits) < 3):
        return text.casefold()
    return digits[-MATCH_DIGITS:]


def is_number(text: str) -> bool:
    """Whether *text* can be sent to: digits, a leading +, blanks and the
    usual separators."""
    text = (text or "").strip()
    return bool(_NUMBER_RE.fullmatch(text)) and sum(ch.isdigit() for ch in text) >= 2


def plain_number(text: str) -> str:
    """*text* as the phone dials it: a leading + and the digits, * and #."""
    text = (text or "").strip()
    head = "+" if text.startswith("+") else ""
    return head + "".join(ch for ch in text if ch.isascii() and (ch.isdigit() or ch in "*#"))


class ContactBook:
    """Contacts by number key: the name a thread or a bubble shows."""

    def __init__(self, contacts: Iterable[Contact] = ()) -> None:
        self.contacts: list[Contact] = []
        self._by_key: dict[str, Contact] = {}
        self._by_id: dict[str, Contact] = {}
        self.extend(contacts)

    def extend(self, contacts: Iterable[Contact]) -> None:
        for contact in contacts:
            self.contacts.append(contact)
            self._by_id[contact.id] = contact
            for number, _label in contact.numbers:
                self._by_key.setdefault(number_key(number), contact)

    def __len__(self) -> int:
        return len(self.contacts)

    def by_id(self, ident: str) -> Contact | None:
        return self._by_id.get(ident)

    def lookup(self, number: str) -> Contact | None:
        return self._by_key.get(number_key(number)) if number else None

    def name_of(self, number: str) -> str:
        """The contact's name for *number*, else the number itself."""
        contact = self.lookup(number)
        return contact.name if contact is not None and contact.name else number

    def names(self, addresses: Iterable[str]) -> str:
        return ", ".join(self.name_of(a) for a in addresses)

    def complete(self, prefix: str, limit: int = 20) -> list[tuple[str, str]]:
        """(name, number) of the contacts whose name or number starts a word
        with *prefix* - the recipient field's completion."""
        prefix = prefix.strip().casefold()
        if not prefix:
            return []
        digits = "".join(ch for ch in prefix if ch.isdigit())
        out: list[tuple[str, str]] = []
        for contact in self.contacts:
            words = contact.name.casefold().split()
            name_hit = contact.name.casefold().startswith(prefix) or any(
                w.startswith(prefix) for w in words)
            for number, _label in contact.numbers:
                number_digits = "".join(ch for ch in number if ch.isdigit())
                if name_hit or (len(digits) >= 2 and digits in number_digits):
                    out.append((contact.name, number))
                    if len(out) >= limit:
                        return out
        return out


# ---------------------------------------------------------------------------
# Segments (GSM 03.38 / 3GPP TS 23.038)
# ---------------------------------------------------------------------------

GSM_BASIC = ("@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
             "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà")
#: The extension table: an escape and the character, two septets each.
GSM_EXTENSION = "\f^{}\\[~]|€"
_GSM_BASIC = frozenset(GSM_BASIC) - {"\x1b"}
_GSM_EXT = frozenset(GSM_EXTENSION)


@dataclass(frozen=True)
class SegmentInfo:
    encoding: str          # "GSM-7" or "UCS-2"
    segments: int          # parts the text takes (0 for an empty text)
    units: int             # septets (GSM-7) or UTF-16 code units (UCS-2)
    per_segment: int       # what one part holds in this encoding and count
    left: int              # what still fits into the last part
    #: Characters that forced UCS-2 (the first few), for the counter's tooltip.
    wide: tuple[str, ...] = ()


def _pack(costs: list[int], single: int, multi: int) -> tuple[int, int, int]:
    """(segments, units, left) for characters costing *costs* units: one
    part of *single*, else parts of *multi* where no character is split
    (an escape and its character, a surrogate pair stay together)."""
    total = sum(costs)
    if total == 0:
        return 0, 0, single
    if total <= single:
        return 1, total, single - total
    parts, used = 1, 0
    for cost in costs:
        if used + cost > multi:
            parts += 1
            used = 0
        used += cost
    return parts, total, multi - used


def segments(text: str) -> SegmentInfo:
    """How the phone sends *text*: GSM-7 when every character is in the GSM
    alphabet (the extension table's ``€ [ ] { } \\ ^ ~ |`` and form feed
    count two septets), else UCS-2 (UTF-16 code units: an emoji counts two).
    One part takes 160 septets / 70 units; a longer text goes in parts of
    153 / 67 (the rest is the header that joins them)."""
    text = text or ""
    wide = []
    for ch in text:
        if ch not in _GSM_BASIC and ch not in _GSM_EXT:
            if ch not in wide:
                wide.append(ch)
            if len(wide) >= 5:
                break
    if not wide:
        costs = [2 if ch in _GSM_EXT else 1 for ch in text]
        parts, units, left = _pack(costs, 160, 153)
        return SegmentInfo("GSM-7", parts, units, 160 if parts <= 1 else 153, left)
    units = sum(2 if ord(ch) > 0xFFFF else 1 for ch in text)
    if units <= 70:
        return SegmentInfo("UCS-2", 1, units, 70, 70 - units, tuple(wide))
    starts = _ucs2_fragments(text, units, 67)
    last = units - starts[-1]
    return SegmentInfo("UCS-2", len(starts), units, 67, 67 - last, tuple(wide))


def _is_regional(code: int) -> bool:
    return 0x1F1E6 <= code <= 0x1F1FF


def grapheme_boundaries(text: str) -> list[int]:
    """The grapheme cluster boundaries of *text*, as UTF-16 positions (the
    unit Android counts in): Qt's (Unicode's) rules where PyQt6 is there,
    else an approximation - a base character with its combining marks,
    joiners, variation selectors, emoji modifiers and tags, flags in pairs."""
    try:
        from PyQt6.QtCore import QTextBoundaryFinder

        finder = QTextBoundaryFinder(QTextBoundaryFinder.BoundaryType.Grapheme, text)
        out = [0]
        while True:
            at = finder.toNextBoundary()
            if at < 0:
                return out
            out.append(at)
    except ImportError:
        pass
    out, pos, prev, regional_run = [0], 0, None, 0
    for ch in text:
        code = ord(ch)
        width = 2 if code > 0xFFFF else 1
        joined = prev is not None and (
            unicodedata.combining(ch) or unicodedata.category(ch) in ("Mn", "Me", "Mc")
            or code in (0x200D, 0xFE0E, 0xFE0F) or 0x1F3FB <= code <= 0x1F3FF
            or 0xE0020 <= code <= 0xE007F or prev == 0x200D
            or (_is_regional(code) and regional_run % 2 == 1))
        regional_run = regional_run + 1 if _is_regional(code) else 0
        if not joined and pos:
            out.append(pos)
        pos += width
        prev = code
    out.append(pos)
    return out


def _ucs2_fragments(text: str, units: int, limit: int) -> list[int]:
    """Where each part of a UCS-2 text starts, as Android's
    SmsMessage.fragmentText cuts (findNextUnicodePosition): *limit* units a
    part, the cut moved back to the last grapheme boundary - never inside a
    flag, an emoji sequence or a letter with its marks - and forward over
    whole flags; within a surrogate pair at least not."""
    import bisect

    bounds = grapheme_boundaries(text)
    utf16 = text.encode("utf-16-le")

    def unit(at: int) -> int:
        return int.from_bytes(utf16[2 * at:2 * at + 2], "little")

    def code_at(at: int) -> int:
        high = unit(at)
        if 0xD800 <= high <= 0xDBFF and at + 1 < units:
            return 0x10000 + ((high - 0xD800) << 10) + (unit(at + 1) - 0xDC00)
        return high

    starts, pos = [], 0
    bound_set = set(bounds)
    while pos < units:
        starts.append(pos)
        nxt = min(pos + limit, units)
        if nxt < units and nxt not in bound_set:
            brk = bounds[bisect.bisect_left(bounds, nxt) - 1]
            while brk + 4 <= nxt and _is_regional(code_at(brk)) and _is_regional(code_at(brk + 2)):
                brk += 4
            if brk > pos:
                nxt = brk
            elif 0xD800 <= unit(nxt - 1) <= 0xDBFF:
                nxt -= 1
        pos = nxt
    return starts


class SendRefused(ValueError):
    """A send this transport will not make (check_send); the text says why,
    for people, without the message's text or a number."""


#: What one send takes - the companion's limits (its hello says them too),
#: held for every transport (Bluetooth MAP too).
SEND_RECIPIENTS = 10
SEND_TEXT_UNITS = 5000
SEND_PARTS = 30
_NUMBER_STRIP = str.maketrans("", "", " -()./")


def check_send(recipients, text: str, *, max_recipients: int = SEND_RECIPIENTS,
               max_units: int = SEND_TEXT_UNITS, max_parts: int | None = SEND_PARTS) -> list[str]:
    """The recipients as the companion takes them (spaces, ``-``, ``(``,
    ``)``, ``.``, ``/`` removed; a ``+`` and 3 to 20 digits), after the
    companion's own checks of an sms.send (its docs/PROTOCOL.md, section 7):
    1 to *max_recipients* of them, none twice; a text of 1 to *max_units*
    UTF-16 units without NUL; and - what the phone itself refuses - at most
    *max_parts* parts (core.messages_model.segments). SendRefused says
    what is wrong, never with the text or a number in it."""
    if not recipients:
        raise SendRefused(tr("Name at least one recipient."))
    if len(recipients) > max_recipients:
        raise SendRefused(tr("Too many recipients for one send (at most {max}).").format(
            max=max_recipients))
    out: list[str] = []
    for value in recipients:
        number = value.translate(_NUMBER_STRIP) if isinstance(value, str) and len(value) <= 64 else ""
        if not re.fullmatch(r"\+?[0-9]{3,20}", number):
            raise SendRefused(tr("Every recipient must be a phone number of 3 to 20 digits "
                                   "(no service code, no name)."))
        if number in out:
            raise SendRefused(tr("A recipient is named twice."))
        out.append(number)
    if not isinstance(text, str) or not text.strip() or "\x00" in text or \
            any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        raise SendRefused(tr("The text is empty or holds a character that cannot be sent."))
    if sum(2 if ord(ch) > 0xFFFF else 1 for ch in text) > max_units:
        raise SendRefused(tr("The text is longer than {n} characters.").format(n=max_units))
    if max_parts is not None and segments(text).segments > max_parts:
        raise SendRefused(tr("The text takes more than {n} SMS parts; shorten it.").format(
            n=max_parts))
    return out


# ---------------------------------------------------------------------------
# Dates
# ---------------------------------------------------------------------------


def local_time(date_ms: int) -> datetime | None:
    if not isinstance(date_ms, int) or date_ms <= 0 or date_ms > 32503680000000:
        return None
    return datetime.fromtimestamp(date_ms / 1000, tz=timezone.utc).astimezone()


def iso(date_ms: int) -> str:
    when = local_time(date_ms)
    return when.isoformat(timespec="seconds") if when is not None else ""


def now_ms() -> int:
    return int(time.time() * 1000)


# ---------------------------------------------------------------------------
# Building threads from messages (MAP and the ADB shell have no threads)
# ---------------------------------------------------------------------------


def thread_id_for(addresses: Iterable[str]) -> str:
    """A thread id from the other parties: their number keys, sorted."""
    keys = sorted({number_key(a) for a in addresses if a})
    return "t:" + ",".join(keys) if keys else "t:"


class ThreadIndex:
    """Messages' headers grouped into conversations, newest first - for the
    transports that list messages by folder (MAP) or by row (the shell)."""

    def __init__(self) -> None:
        self._threads: dict[str, dict] = {}
        self._members: dict[str, list[tuple[int, str]]] = {}
        self._sorted: dict[str, list[str]] = {}

    def add(self, message: Message) -> None:
        entry = self._threads.get(message.thread_id)
        if entry is None:
            entry = self._threads[message.thread_id] = {
                "addresses": message.addresses, "snippet": "", "date": 0, "unread": 0,
                "count": 0, "mms": False}
            self._members[message.thread_id] = []
        entry["count"] += 1
        if not message.read and not message.outgoing:
            entry["unread"] += 1
        if message.kind == "mms":
            entry["mms"] = True
        if message.date_ms >= entry["date"]:
            entry["date"] = message.date_ms
            entry["snippet"] = clean(message.body or message.subject, 200)
            if message.addresses:
                entry["addresses"] = message.addresses
        self._members[message.thread_id].append((message.date_ms, message.id))
        self._sorted.pop(message.thread_id, None)

    def threads(self) -> list[Thread]:
        out = [Thread(tid, e["addresses"], e["snippet"], e["date"], e["unread"], e["count"],
                      e["mms"]) for tid, e in self._threads.items()]
        out.sort(key=lambda t: t.date_ms, reverse=True)
        return out

    def members(self, thread_id: str) -> list[str]:
        """The ids of a thread's messages, newest first."""
        hit = self._sorted.get(thread_id)
        if hit is None:
            members = sorted(self._members.get(thread_id, ()), reverse=True)
            hit = self._sorted[thread_id] = [ident for _date, ident in members]
        return hit

    def __len__(self) -> int:
        return len(self._threads)


# ---------------------------------------------------------------------------
# Private files
# ---------------------------------------------------------------------------


@contextmanager
def private_file(path: str, *, binary: bool = False):
    """A new file at *path* readable by its owner only (mode 0600), written
    to a temporary file beside it and moved there when the block ends
    without an error - a reader never sees half of it, and a failed export
    leaves no file behind. The temporary file is made 0600 from its first
    byte (``O_EXCL``), whatever the umask."""
    folder = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".axross-messages-", suffix=".part", dir=folder)
    try:
        from core.posix_compat import fchmod_private

        fchmod_private(fd)
        handle = os.fdopen(fd, "wb" if binary else "w", **({} if binary else
                                                             {"encoding": "utf-8", "newline": ""}))
    except BaseException:
        os.close(fd)
        os.unlink(tmp)
        raise
    try:
        with handle:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
        try:   # (the rename itself durable too)
            dir_fd = os.open(folder, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

EXPORT_FORMATS = ("text", "html", "csv")


@dataclass
class ExportLabels:
    """The words of an export, in the window's language (ui passes tr()'d)."""

    me: str = "Me"
    conversation: str = "Conversation with {name}"
    exported: str = "Exported by axross on {date}"
    attachment: str = "Attachment"
    columns: tuple[str, ...] = ("Conversation", "Date", "Direction", "Number", "Name", "Text",
                                "Status", "Kind", "Attachments")
    incoming: str = "received"
    outgoing: str = "sent"
    status_names: dict = field(default_factory=dict)


def _who(message: Message, book: ContactBook, labels: ExportLabels) -> str:
    if message.outgoing:
        return labels.me
    return book.name_of(message.address)


def _attachment_names(message: Message) -> list[str]:
    return [a.name or a.mime for a in message.attachments if not a.text]


def export_text(out, conversations: Iterable[tuple[Thread, Iterable[Message]]],
                book: ContactBook, labels: ExportLabels | None = None) -> int:
    """Write *conversations* (each a thread and its messages, oldest first)
    as plain text to the text file *out*; returns the messages written."""
    labels = labels or ExportLabels()
    written = 0
    out.write(labels.exported.format(date=iso(now_ms())) + "\n")
    for thread, messages in conversations:
        title = labels.conversation.format(name=book.names(thread.addresses))
        numbers = ", ".join(thread.addresses)
        out.write("\n" + title + (f" ({numbers})" if numbers and numbers != book.names(
            thread.addresses) else "") + "\n" + "=" * min(60, len(title)) + "\n")
        for message in messages:
            when = iso(message.date_ms).replace("T", " ")[:19]
            body = clean(message.body, BODY_CAP, lines=True)
            out.write(f"{when}  {_who(message, book, labels)}: {body}\n")
            for name in _attachment_names(message):
                out.write(f"    [{labels.attachment}: {clean(name)}]\n")
            written += 1
    return written


def _csv_safe(text: str) -> str:
    """A cell a spreadsheet does not run: a leading = + - @ (a formula)
    gets a quote in front."""
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def export_csv(out, conversations, book: ContactBook, labels: ExportLabels | None = None) -> int:
    labels = labels or ExportLabels()
    writer = csv.writer(out)
    writer.writerow(labels.columns)
    written = 0
    for thread, messages in conversations:
        title = book.names(thread.addresses)
        for message in messages:
            writer.writerow([_csv_safe(v) for v in (
                title, iso(message.date_ms),
                labels.outgoing if message.outgoing else labels.incoming,
                ", ".join(message.addresses), book.names(message.addresses),
                clean(message.body, BODY_CAP, lines=True),
                labels.status_names.get(message.status, message.status), message.kind,
                "; ".join(clean(n) for n in _attachment_names(message)))])
            written += 1
    return written


_HTML_STYLE = """
body{font-family:system-ui,sans-serif;max-width:46em;margin:2em auto;padding:0 1em;
background:#f4f5f7;color:#1d2433}
h1{font-size:1.1em;margin:2em 0 .8em;border-bottom:1px solid #c9ced8;padding-bottom:.3em}
.m{display:flex;margin:.25em 0}.m.o{justify-content:flex-end}
.b{max-width:75%;padding:.45em .75em;border-radius:1em;background:#fff;
box-shadow:0 1px 1px rgba(0,0,0,.08);white-space:pre-wrap;overflow-wrap:anywhere}
.o .b{background:#2563eb;color:#fff}.t{font-size:.75em;opacity:.7;margin-top:.2em}
.a{font-size:.85em;font-style:italic}.n{color:#5b6475;font-size:.85em}
@media (prefers-color-scheme:dark){body{background:#151821;color:#e4e7ee}
.b{background:#262b38}.o .b{background:#1d4ed8}h1{border-color:#394054}.n{color:#9aa3b5}}
"""


def export_html(out, conversations, book: ContactBook, labels: ExportLabels | None = None) -> int:
    """A standalone HTML page (no script, no outside resource): every
    value escaped, so a message cannot add markup."""
    labels = labels or ExportLabels()
    esc = html.escape
    out.write("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">"
              "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
              "style-src 'unsafe-inline'\">"
              f"<title>{esc(labels.exported.format(date=iso(now_ms())[:10]))}</title>"
              f"<style>{_HTML_STYLE}</style></head><body>\n")
    out.write(f"<p class=\"n\">{esc(labels.exported.format(date=iso(now_ms())))}</p>\n")
    written = 0
    for thread, messages in conversations:
        out.write(f"<h1>{esc(labels.conversation.format(name=book.names(thread.addresses)))}"
                  f" <span class=\"n\">{esc(', '.join(thread.addresses))}</span></h1>\n")
        for message in messages:
            side = " o" if message.outgoing else ""
            body = esc(clean(message.body, BODY_CAP, lines=True))
            extra = "".join(f"<div class=\"a\">[{esc(labels.attachment)}: {esc(clean(n))}]</div>"
                            for n in _attachment_names(message))
            when = esc(iso(message.date_ms).replace("T", " ")[:16])
            status = labels.status_names.get(message.status, "") if message.outgoing else ""
            who = "" if message.outgoing or len(thread.addresses) < 2 else \
                f"<b>{esc(_who(message, book, labels))}</b><br>"
            out.write(f"<div class=\"m{side}\"><div class=\"b\">{who}{body}{extra}"
                      f"<div class=\"t\">{when}{(' · ' + esc(status)) if status else ''}"
                      "</div></div></div>\n")
            written += 1
    out.write("</body></html>\n")
    return written


EXPORTERS: dict[str, Callable] = {"text": export_text, "html": export_html, "csv": export_csv}
EXPORT_SUFFIX = {"text": ".txt", "html": ".html", "csv": ".csv"}


# ---------------------------------------------------------------------------
# The wire shape of a message (the companion protocol, docs/PROTOCOL.md of
# axross-android-companion, section 6) - also the backup's
# ---------------------------------------------------------------------------

_WIRE_STATUS = {"complete": "delivered", "pending": "pending", "failed": "failed"}
_STATUS_WIRE = {"delivered": "complete", "pending": "pending", "failed": "failed"}


def _int(value, default: int = 0) -> int:
    return value if type(value) is int else default


def _status_of(box: str, wire_status) -> str:
    """The delivery state of a message from its box and the provider's
    delivery status (the companion's ``status``)."""
    if box not in OUTGOING_BOXES or box == "draft":
        return ""
    if box == "failed":
        return "failed"
    if box in ("outbox", "queued"):
        return "pending"
    return _WIRE_STATUS.get(wire_status, "sent")


def from_wire(raw, *, attachment_data: dict[str, bytes] | None = None) -> Message:
    """A companion Message object (``kind`` sms or mms) as a
    :class:`Message`; ValueError for one that is not. *attachment_data*:
    MMS part data by part id (a backup's)."""
    if not isinstance(raw, dict) or raw.get("kind") not in ("sms", "mms"):
        raise ValueError("not a message object")
    kind = raw["kind"]
    ident = raw.get("id")
    if type(ident) is not int:
        raise ValueError("a message without an id")
    box = raw.get("box") if raw.get("box") in BOXES else "inbox"
    sub = raw.get("sub_id")
    sim = sub if type(sub) is int and sub >= 0 else None
    if kind == "sms":
        address = clean(raw.get("address"), NUMBER_CAP)
        return Message(
            id=f"sms:{ident}", thread_id=str(_int(raw.get("thread_id"))),
            addresses=(address,) if address else (), body=clean(raw.get("body"), BODY_CAP, lines=True),
            date_ms=_int(raw.get("date")), box=box, read=raw.get("read") is not False,
            status=_status_of(box, raw.get("status")), kind="sms", sim=sim)
    roles = ("to", "cc", "bcc") if box in OUTGOING_BOXES else ("from",)
    addresses = tuple(clean(a.get("address"), NUMBER_CAP) for a in (raw.get("addresses") or [])
                      if isinstance(a, dict) and a.get("role") in roles and a.get("address"))
    parts = raw.get("parts") if isinstance(raw.get("parts"), list) else raw.get("attachments")
    attachments = []
    data_of = attachment_data or {}
    for part in (parts or [])[:100]:
        if not isinstance(part, dict) or type(part.get("part_id")) is not int:
            continue
        mime = clean(part.get("mime"), 100) or "application/octet-stream"
        if mime.lower() in ("text/plain", "application/smil") and "parts" in raw:
            continue  # (the text is the message's)
        data = data_of.get(str(part["part_id"]), b"")
        blob = part.get("data")
        if not data and isinstance(blob, dict) and isinstance(blob.get("base64"), str):
            import base64

            try:
                data = base64.b64decode(blob["base64"], validate=True)
            except ValueError:
                data = b""
        attachments.append(Attachment(str(part["part_id"]), mime, clean(part.get("name")),
                                      len(data) if data else _int(part.get("size"), -1), data=data))
    return Message(
        id=f"mms:{ident}", thread_id=str(_int(raw.get("thread_id"))), addresses=addresses,
        body=clean(raw.get("text"), BODY_CAP, lines=True), date_ms=_int(raw.get("date")), box=box,
        read=raw.get("read") is not False, status=_status_of(box, None) if box != "sent" else "sent",
        kind="mms", sim=sim, attachments=tuple(attachments), subject=clean(raw.get("subject")))


def to_wire(message: Message, number: int, *, with_data: bool = True) -> dict:
    """*message* as a companion Message object (what a backup holds): *number*
    is its id when the transport's id is not the companion's."""
    kind, _, own = message.id.partition(":")
    ident = int(own) if kind in ("sms", "mms") and own.isdigit() else number
    thread = int(message.thread_id) if message.thread_id.isdigit() else 0
    common = {"id": ident, "thread_id": thread, "date": message.date_ms, "date_sent": 0,
              "box": message.box, "read": message.read, "seen": True,
              "sub_id": message.sim if message.sim is not None else -1, "locked": False}
    if message.kind != "mms":
        return {"kind": "sms", **common, "address": message.address,
                "status": _STATUS_WIRE.get(message.status, "none"), "body": message.body,
                "error_code": 0}
    import base64

    role = "to" if message.outgoing else "from"
    parts = []
    for n, att in enumerate(message.attachments):
        part = {"part_id": int(att.id) if att.id.isdigit() else n + 1, "mime": att.mime,
                "name": att.name or None, "content_id": None, "charset": None, "text": None,
                "has_data": bool(att.data)}
        if with_data and att.data:
            part["data"] = {"base64": base64.b64encode(att.data).decode("ascii"), "mime": att.mime}
        parts.append(part)
    return {"kind": "mms", **common, "subject": message.subject or None,
            "addresses": [{"address": a, "role": role} for a in message.addresses],
            "text": message.body, "parts": parts}


# ---------------------------------------------------------------------------
# Backup (the companion protocol's "backup file"; docs/USAGE.md, "Messages
# backup format")
# ---------------------------------------------------------------------------

#: JSON Lines: a header line, then one companion Message object per line.
BACKUP_FORMAT = "axross-sms-backup"
BACKUP_VERSION = 1
#: The largest backup read back (a restore), and its longest line.
MAX_BACKUP_BYTES = 4 * 1024 ** 3
MAX_BACKUP_LINE = 96 * 1024 * 1024


class BackupError(ValueError):
    """A file that is not an axross messages backup, or a broken one."""


class BackupWriter:
    """A backup written as it is read from the phone, one line a message,
    so 100,000 of them never sit in memory at once. *out*: a text file
    (a :func:`private_file`). :meth:`wire` takes a companion Message object
    as ``backup.items`` carries it (its MMS blobs given as *blobs*),
    :meth:`message` a :class:`Message` of any transport."""

    def __init__(self, out, *, device: dict | None = None, app_version: str = "",
                 transport: str = "") -> None:
        self.out = out
        self.count = 0
        head = {"format": BACKUP_FORMAT, "version": BACKUP_VERSION, "created": now_ms(),
                "device": {str(k): clean(v) if isinstance(v, str) else v
                           for k, v in (device or {}).items()},
                "app_version": clean(app_version, 64)}
        if transport:
            head["transport"] = transport
        self.out.write(json.dumps(head, ensure_ascii=False) + "\n")

    def wire(self, item: dict, blobs: dict[int, bytes] | None = None) -> None:
        import base64

        item = dict(item)
        if item.get("kind") == "mms" and isinstance(item.get("parts"), list):
            parts = []
            for part in item["parts"]:
                part = dict(part) if isinstance(part, dict) else part
                ref = part.get("data") if isinstance(part, dict) else None
                if isinstance(ref, dict) and type(ref.get("blob")) is int:
                    data = (blobs or {}).get(ref["blob"], b"")
                    part["data"] = {"base64": base64.b64encode(data).decode("ascii"),
                                    "mime": ref.get("mime") or part.get("mime")}
                parts.append(part)
            item["parts"] = parts
        self.out.write(json.dumps(item, ensure_ascii=False) + "\n")
        self.count += 1

    def message(self, message: Message) -> None:
        self.out.write(json.dumps(to_wire(message, self.count + 1), ensure_ascii=False) + "\n")
        self.count += 1

    def contact(self, _contact: Contact) -> None:
        """Contacts are not part of the format (it holds messages)."""

    def close(self) -> None:
        self.out.flush()

    def __enter__(self) -> "BackupWriter":
        return self

    def __exit__(self, kind, _value, _tb) -> None:
        if kind is None:
            self.close()


def read_backup_header(path: str) -> dict:
    """The header line of a backup (BackupError when the file is none)."""
    with open(path, "rb") as handle:
        line = handle.readline(1024 * 1024)
    try:
        head = json.loads(line)
    except (ValueError, RecursionError):
        raise BackupError(tr("The file is not an axross messages backup (no header line).")) from None
    if not isinstance(head, dict) or head.get("format") != BACKUP_FORMAT:
        raise BackupError(tr("The file is not an axross messages backup."))
    if head.get("version") != BACKUP_VERSION:
        raise BackupError(tr("This backup's version is not known here."))
    return head


def backup_items(path: str) -> Iterator[dict]:
    """The message objects of a backup, line by line (each checked: a line
    that is no message object is BackupError, naming its line number - never
    its content)."""
    if os.path.getsize(path) > MAX_BACKUP_BYTES:
        raise BackupError(tr("The file is larger than a backup can be."))
    read_backup_header(path)
    with open(path, "rb") as handle:
        handle.readline(1024 * 1024)
        number = 1
        while True:
            line = handle.readline(MAX_BACKUP_LINE + 1)
            number += 1
            if not line:
                return
            if len(line) > MAX_BACKUP_LINE:
                raise BackupError(tr("Line {n} of the backup is too long.").format(n=number))
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                from_wire(item)
            except (ValueError, RecursionError):
                raise BackupError(tr("Line {n} of the backup is no message.").format(n=number)) from None
            yield item


def read_backup(path: str) -> tuple[dict, list[Message]]:
    """(the header, the messages) of a backup - every line checked first."""
    head = read_backup_header(path)
    return head, [from_wire(item) for item in backup_items(path)]


def with_status(message: Message, status: str) -> Message:
    return replace(message, status=status)


def normalise_text(text: str) -> str:
    """A text to send: NFC (the phone counts what it gets), line ends as LF."""
    return unicodedata.normalize("NFC", (text or "").replace("\r\n", "\n").replace("\r", "\n"))


def search_key(text: str) -> str:
    return unicodedata.normalize("NFKD", text or "").casefold()


def matches(message: Message, query: str) -> bool:
    """Whether *message*'s text or subject holds *query* (case and accents
    ignored)."""
    key = "".join(ch for ch in search_key(query) if not unicodedata.combining(ch))
    if not key:
        return False
    for value in (message.body, message.subject):
        hay = "".join(ch for ch in search_key(value) if not unicodedata.combining(ch))
        if key in hay:
            return True
    return False


__all__ = [
    "Attachment", "BACKUP_FORMAT", "BOXES", "BackupError", "BackupWriter", "CAPABILITIES",
    "Contact", "backup_items", "from_wire", "read_backup_header", "to_wire",
    "ContactBook", "EXPORTERS", "EXPORT_FORMATS", "EXPORT_SUFFIX", "Event", "ExportLabels",
    "MAX_RECIPIENTS", "MAX_TEXT", "Message", "Page", "STATUSES", "SegmentInfo", "SendResult",
    "Sim", "Thread", "ThreadIndex", "clean", "export_csv", "export_html", "export_text", "iso",
    "is_number", "local_time", "matches", "normalise_text",
    "now_ms", "number_key", "plain_number", "private_file", "read_backup", "search_key",
    "segments", "thread_id_for",
]
