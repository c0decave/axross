"""Messages: the transport interface - what the window asks of a phone,
whichever way it is reached.

A :class:`Transport` is bound to **one** phone (an ADB connection's serial,
a Bluetooth address) for its whole life; two windows for two phones hold
two transports and share nothing. Its methods block and are called from
worker threads only (ui.messages_window's worker): a phone over Bluetooth
takes seconds per request. Each takes ``cancel`` (a callable that turns
true when the user stopped, or the window closed) where it can run long.

Three implementations:

* core.messages_adb.CompanionTransport - the companion app over ADB
  (everything: send, events, MMS, contacts with photos, backup, restore);
* core.messages_adb.ShellTransport - ADB without the companion: read-only
  through ``content query`` (core.adb_device), "send" opens the phone's SMS
  app with number and text (a person taps Send);
* core.messages_bluetooth.MapTransport - Bluetooth MAP (messages, push =
  send, event reports) and PBAP (contacts) through BlueZ's obexd.

What one can do is its :attr:`Transport.capabilities` (names of
core.messages_model.CAPABILITIES); the window offers only those, and a
call of anything else raises :class:`Unsupported`. A *read-only* transport
(a production profile, the paranoid security mode) keeps "read" and drops
every change - :func:`read_only_capabilities`.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass

from core import messages_model as M
from core.i18n import tr

Cancel = Callable[[], bool]
EventSink = Callable[[M.Event], None]

#: Capabilities that change the phone (dropped for a read-only transport).
CHANGES = frozenset({"send", "send_mms", "mark_read", "delete", "restore", "compose"})


#: What each capability's refusal says (Transport.need).
_CANNOT = {
    "read": "This connection cannot read messages.",
    "contacts": "This connection cannot read the contacts.",
    "search": "This connection cannot search.",
    "send": "This connection cannot send.",
    "compose": "This connection cannot open the phone's SMS app.",
    "mark_read": "This connection cannot mark messages read.",
    "delete": "This connection cannot delete messages.",
    "restore": "This connection cannot restore a backup.",
    "mms": "This connection cannot read MMS parts.",
    "backup": "This connection cannot read the messages for a backup.",
}


def never() -> bool:
    return False


class MessagesError(OSError):
    """A phone could not do what was asked; the text says why, for people.
    It never holds a message's text or a number."""


class Unsupported(MessagesError):
    """The transport cannot do this (no capability)."""


class Cancelled(MessagesError):
    """The user stopped it."""


class ReadOnly(MessagesError):
    """A change on a read-only transport (production profile, paranoid mode)."""


class NotSent(MessagesError):
    """A send that did not go - proven: the phone answered with a refusal,
    or it was refused before any byte of it was handed on (the checks, no
    stream at all). The only error of a send that means "not sent": every
    other one, of any class, is "may have been sent" (N3-M1)."""


#: Per-recipient states of a send whose end is not clear (SendUncertain.states).
UNCERTAIN_STATES = ("sent", "failed", "unknown", "unsent")


class SendUncertain(MessagesError):
    """A send that reached the phone in part or whole, whose end is not
    clear: the link broke after the request was handed over, its answer was
    lost, the user stopped it while it was on its way. Never "not sent".

    *ref* is the send's client_ref (one send keeps it for its whole life:
    a retry under it is refused twice by the companion); *store* names the
    companion's store of sends it went to ("" when unknown), so a later
    sms.status "not found" counts only against that same store.
    *idents* and *states* are per recipient, in the order sent: ``sent``
    (done), ``failed`` (the phone refused it), ``unknown`` (on its way, may
    have gone) or ``unsent`` (not begun: it did not go). Empty: every
    recipient ``unknown``."""

    def __init__(self, text: str, ref: str, store: str = "", *, idents=(),
                 states=(), floor: int = 0) -> None:
        super().__init__(text)
        self.ref = ref
        self.store = store
        #: the companion's next send id when the send went (revision 2)
        self.floor = floor
        self.idents = tuple(idents)
        self.states = tuple(states)


@dataclass(frozen=True)
class PhoneTarget:
    """A phone the window can be bound to - one entry of the phone picker.

    *key* tells phones apart, also two of the same model: ``adb:<serial>``,
    ``bt:<address>``. *label* is what the picker shows (model, serial or
    nickname, transport)."""

    kind: str           # "adb" or "bluetooth"
    key: str
    label: str
    detail: str = ""
    #: The ADB session (core.adb_client.AdbSession) or the BlueZ device path.
    handle: object = None
    #: The connection profile's production flag (ADB): reads only.
    production: bool = False
    #: The phone's own device id, hashed ("" when unknown): two phones that
    #: tell the same model and serial never share their open sends (N4-L2).
    device: str = ""


def read_only_capabilities(capabilities) -> frozenset:
    return frozenset(capabilities) - CHANGES


class Transport:
    """The base: every method raises :class:`Unsupported`; a transport
    overrides what it can do and names it in :attr:`capabilities`."""

    #: Shown in the window's state line ("Companion app 1.2 over USB").
    description = ""
    #: core.messages_model.CAPABILITIES names.
    capabilities: frozenset = frozenset()
    #: "adb" or "bluetooth".
    kind = ""

    def __init__(self) -> None:
        self._sink: EventSink | None = None
        self._sink_lock = threading.Lock()
        self.read_only_reason = ""

    # -- life ---------------------------------------------------------------

    def open(self, cancel: Cancel = never) -> None:
        """Connect (blocking); MessagesError when the phone cannot be used."""

    def close(self) -> None:
        """Let the phone go; never raises."""

    def set_read_only(self, reason: str) -> None:
        """Keep reading only: *reason* says why (shown in the window)."""
        self.read_only_reason = reason
        self.capabilities = read_only_capabilities(self.capabilities)

    def can(self, capability: str) -> bool:
        return capability in self.capabilities

    def need(self, capability: str) -> None:
        if capability in CHANGES and self.read_only_reason:
            raise ReadOnly(self.read_only_reason)
        if capability not in self.capabilities:
            raise Unsupported(_CANNOT.get(capability) and tr(_CANNOT[capability])
                              or tr("This connection cannot do that."))

    # -- events -------------------------------------------------------------

    def set_event_sink(self, sink: EventSink | None) -> None:
        """*sink(event)* is called from a worker thread for every
        :class:`core.messages_model.Event`; None stops it."""
        with self._sink_lock:
            self._sink = sink

    def emit(self, event: M.Event) -> None:
        with self._sink_lock:
            sink = self._sink
        if sink is not None:
            sink(event)

    # -- reading ------------------------------------------------------------

    def threads(self, cancel: Cancel = never, progress: Callable[[int], None] | None = None
                ) -> list[M.Thread]:
        """Every conversation, newest first."""
        raise Unsupported(tr("This connection cannot list conversations."))

    def messages(self, thread: M.Thread, cursor=None, limit: int = 100,
                 cancel: Cancel = never) -> M.Page:
        """A page of *thread*'s messages, newest first; *cursor* is the
        page's from before (None: the newest)."""
        raise Unsupported(tr("This connection cannot read messages."))

    def message(self, message: M.Message, cancel: Cancel = never) -> M.Message:
        """*message* complete (its whole text, its parts), when the listing
        gave only its start (``complete`` false)."""
        return message

    def search(self, query: str, limit: int = 200, cancel: Cancel = never) -> list[M.Message]:
        raise Unsupported(tr("This connection cannot search."))

    def contacts(self, cancel: Cancel = never) -> list[M.Contact]:
        raise Unsupported(tr("This connection cannot read the contacts."))

    def contact_photo(self, contact: M.Contact, cancel: Cancel = never) -> bytes:
        return contact.photo

    def attachment_data(self, message: M.Message, attachment: M.Attachment,
                        cancel: Cancel = never, max_bytes: int = 64 * 1024 * 1024) -> bytes:
        if attachment.data:
            return attachment.data
        raise Unsupported(tr("This connection cannot read MMS parts."))

    def sims(self, cancel: Cancel = never) -> list[M.Sim]:
        return []

    # -- changes ------------------------------------------------------------

    #: Whose outbox (core.messages_outbox) this transport's sends are kept in.
    @property
    def outbox_key(self) -> str:
        address = getattr(self, "address", "") or getattr(self, "serial", "")
        return f"{self.kind}:{address}"

    def send(self, recipients: tuple[str, ...], text: str, sim: int | None = None,
             cancel: Cancel = never, *, client_ref: str = "") -> M.SendResult:
        """One send of *text* to *recipients* under *client_ref*, the send's
        one identity (core.messages_outbox): the ident of recipient *i* is
        ``<client_ref>:<i>``, and its status events carry it. A send whose
        end is not clear raises :class:`SendUncertain`, never "not sent"."""
        raise Unsupported(tr("This connection cannot send."))

    def compose(self, recipient: str, text: str, cancel: Cancel = never) -> str:
        """Open the phone's SMS app with *recipient* and *text*; nothing is
        sent. Returns the note to show."""
        raise Unsupported(tr("This connection cannot open the phone's SMS app."))

    def mark_read(self, messages: tuple[M.Message, ...], read: bool,
                  cancel: Cancel = never) -> None:
        raise Unsupported(tr("This connection cannot mark messages read."))

    def delete(self, messages: tuple[M.Message, ...], cancel: Cancel = never) -> None:
        raise Unsupported(tr("This connection cannot delete messages."))

    # -- backup -------------------------------------------------------------

    def backup(self, writer: M.BackupWriter, cancel: Cancel = never,
               progress: Callable[[int, int], None] | None = None) -> int:
        """Every contact and message into *writer*; returns the messages
        written. The default reads them through threads() / messages()."""
        self.need("read")
        if self.can("contacts"):
            for contact in self.contacts(cancel):
                writer.contact(contact)
        threads = self.threads(cancel)
        total = sum(max(0, t.count) for t in threads)
        done = 0
        for thread in threads:
            cursor = None
            while True:
                if cancel():
                    raise Cancelled(tr("Stopped."))
                page = self.messages(thread, cursor, 500, cancel)
                for message in page.items:
                    writer.message(message)
                    done += 1
                if progress is not None:
                    progress(done, total)
                if page.cursor is None:
                    break
                cursor = page.cursor
        return done

    def restore(self, messages, cancel: Cancel = never,
                progress: Callable[[int, int], None] | None = None) -> int:
        raise Unsupported(tr("This connection cannot restore a backup."))


__all__ = ["CHANGES", "Cancelled", "MessagesError", "NotSent", "PhoneTarget", "ReadOnly",
           "SendUncertain", "Transport", "UNCERTAIN_STATES", "Unsupported", "never",
           "read_only_capabilities"]
