"""core.messages_bluetooth: a phone's messages by MAP and its contacts by PBAP,
through BlueZ's obexd - against a fake ``org.bluez.obex`` (tests/fake_obexd.py)
and a fake ``org.bluez`` (tests/fake_bluez.py) on one private bus, never the
host's.

The transport makes blocking QtDBus calls (it runs on the Messages window's
workers); the tests call it from the test's thread and run the Qt event loop
only where signals must arrive (event reports, a transfer's end). Every test
also checks that no message text and no number reached a log record.
"""

from __future__ import annotations

import base64
import logging
import os
import re
import stat
import sys
import threading
import time
from itertools import count
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtDBus", reason="PyQt6.QtDBus is missing")

from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import messages_bluetooth as MB  # noqa: E402
from core import messages_model as M  # noqa: E402
from core import i18n  # noqa: E402
from core.messages_transport import (  # noqa: E402
    Cancelled,
    MessagesError,
    ReadOnly,
    SendUncertain,
    Unsupported,
)
from obexd_testkit import FakeObexdBus, wait_until  # noqa: E402

APP = QApplication.instance() or QApplication([])

#: What must never be in a log record: the fake's numbers and texts.
PRIVATE = re.compile(r"5555|Generated message|Hallo|Secret|Alice|Bob|Kaffee")
_addresses = count(0x10)
TINY_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")


@pytest.fixture(autouse=True)
def no_private_logs(caplog):
    caplog.set_level(logging.DEBUG)
    yield
    leaked = [r.getMessage() for r in caplog.records
              if PRIVATE.search(r.getMessage() + (r.exc_text or ""))]
    assert leaked == []


@pytest.fixture(scope="module")
def bus():
    fake = FakeObexdBus()
    fake.command("add_adapter", props={"Powered": True})
    yield fake
    fake.close()


@pytest.fixture
def workdir(tmp_path):
    return str(tmp_path / "bt-work")


def new_address() -> str:
    n = next(_addresses)
    return f"AA:BB:CC:00:{n >> 8:02X}:{n & 0xFF:02X}"


def phone(bus, *, paired=True, uuids=(MB.MAS_UUID, MB.PSE_UUID), alias="Pixel 8", icon="phone",
          **spec) -> str:
    address = new_address()
    bus.command("add_device", address=address, props={
        "Paired": paired, "Bonded": paired, "Icon": icon, "Alias": alias, "UUIDs": list(uuids),
        "Class": 0x5a020c})
    bus.obex("add_phone", address=address, **spec)
    return address


def transport(bus, address, workdir=None, **kw) -> MB.MapTransport:
    return MB.MapTransport(address, name="Pixel 8", session_bus=bus.qt_connection(),
                           system_bus=bus.qt_connection(), workdir=workdir, **kw)


@pytest.fixture
def opened(bus, workdir):
    made = []

    def make(address=None, **spec):
        address = address or phone(bus, **spec)
        t = transport(bus, address, workdir)
        t.open()
        made.append(t)
        return t, address
    yield make
    for t in made:
        t.close()


class Events(list):
    def __call__(self, event):
        self.append(event)

    def kinds(self, kind):
        return [e for e in self if e.kind == kind]


def vcard30(name, number, photo=None) -> str:
    lines = ["BEGIN:VCARD", "VERSION:3.0", f"FN:{name}", f"N:{name.split()[-1]};{name.split()[0]};;;",
             f"TEL;TYPE=CELL:{number}"]
    if photo is not None:
        blob = base64.b64encode(photo).decode()
        lines.append("PHOTO;ENCODING=b;TYPE=PNG:" + blob[:40])
        lines += [" " + blob[i:i + 40] for i in range(40, len(blob), 40)]
    return "\r\n".join(lines + ["END:VCARD"]) + "\r\n"


# ---------------------------------------------------------------------------
# The phones
# ---------------------------------------------------------------------------


def test_happy_paired_phones_are_listed_and_two_of_one_model_told_apart(bus):
    first = phone(bus, alias="Pixel 8")
    second = phone(bus, alias="Pixel 8")
    unpaired = phone(bus, paired=False, alias="Stranger")
    headset = phone(bus, icon="audio-headset", uuids=(), alias="Headset")
    bus.command("set", path=f"/org/bluez/hci0/dev_{headset.replace(':', '_')}",
                iface="org.bluez.Device1", props={"Class": 0x240404})
    phones = {p.key: p for p in MB.list_phones(bus.qt_connection())}
    assert f"bt:{first}" in phones and f"bt:{second}" in phones
    assert f"bt:{unpaired}" not in phones and f"bt:{headset}" not in phones
    assert phones[f"bt:{first}"].label != phones[f"bt:{second}"].label
    assert first in phones[f"bt:{first}"].label and "Pixel 8" in phones[f"bt:{first}"].label
    assert phones[f"bt:{first}"].kind == "bluetooth"
    assert phones[f"bt:{first}"].handle.endswith(first.replace(":", "_"))


def test_edge_a_phone_without_map_is_listed_with_a_note(bus):
    address = phone(bus, uuids=(MB.PSE_UUID,))
    entry = next(p for p in MB.list_phones(bus.qt_connection()) if p.key == f"bt:{address}")
    assert "MAP" in entry.detail


# ---------------------------------------------------------------------------
# Open, list, read
# ---------------------------------------------------------------------------


def test_happy_open_takes_message_access_and_the_phone_book(bus, opened):
    t, address = opened()
    assert {"read", "send", "mark_read", "delete", "events", "contacts", "photos"} <= t.capabilities
    assert not {"sims", "compose", "restore"} & t.capabilities
    assert t.folders == ("inbox", "sent", "outbox", "draft")
    sessions = bus.obex("sessions")
    assert {s["target"] for s in sessions.values() if s["address"] == address} == {"map", "pbap"}
    set_folder = [c for c in bus.obex_calls("SetFolder") if c["path"] == t.map_session]
    assert set_folder[-1]["body"] == ["telecom/msg"]
    t.close()
    assert not any(s["address"] == address for s in bus.obex("sessions").values())


def test_happy_threads_over_3000_messages_come_page_by_page(bus, opened):
    t, address = opened()
    bus.obex("generate", address=address, count=3000, threads=30, long_every=7)
    bus.obex("clear_calls")
    pages = []
    threads = t.threads(progress=pages.append)
    assert len(threads) == 30
    assert sum(th.count for th in threads) == 3000
    assert [th.date_ms for th in threads] == sorted((th.date_ms for th in threads), reverse=True)
    lists = [c for c in bus.obex_calls("ListMessages") if c["path"] == t.map_session]
    # (the last: the inbox's newest, for what came while it listed - N-M7)
    catch_up = lists.pop()
    assert catch_up["body"][0] == "inbox"
    assert catch_up["body"][1]["MaxCount"] == ["q", MB.POLL_COUNT]
    assert catch_up["body"][1]["Offset"] == ["q", 0]
    inbox = [c for c in lists if c["body"][0] == "inbox"]
    assert len(inbox) == 2 and all(c["body"][1]["MaxCount"] == ["q", 1024] for c in lists)
    assert inbox[1]["body"][1]["Offset"] == ["q", 1024]
    assert lists[0]["body"][1]["SubjectLength"] == ["y", 255]
    assert pages and pages[-1] == 3000
    # the newest ten of the inbox are unread
    assert sum(th.unread for th in threads) == sum(1 for i in range(10) if i % 3)
    page = t.messages(threads[0], None, 40)
    assert page.total == 100 and len(page.items) == 40 and page.cursor == 40
    assert [m.date_ms for m in page.items] == sorted((m.date_ms for m in page.items), reverse=True)
    last = t.messages(threads[0], 80, 40)
    assert len(last.items) == 20 and last.cursor is None
    sent = [m for m in page.items if m.outgoing]
    assert sent and all(m.box == "sent" and m.status == "sent" for m in sent)
    assert all(m.addresses == threads[0].addresses for m in page.items)


@pytest.mark.timeout(120)
def test_edge_100000_messages_go_past_maps_65535_offset(bus, opened):
    t, address = opened()
    bus.obex("settings", announce=False)
    try:
        bus.obex("generate", address=address, count=100_000, threads=40)
        # a draft-like message without a time among the first 65,535 (M4)
        bus.obex("add_message", address=address, entry={
            "folder": "inbox", "body": "Hallo ohne Zeit", "sender_address": "+15555550199",
            "timestamp": None})
        bus.obex("clear_calls")
        began = time.monotonic()
        threads = t.threads()
        took = time.monotonic() - began
    finally:
        bus.obex("settings", announce=True)
    assert sum(th.count for th in threads) == 100_001
    assert len({m for m in t._messages}) == 100_001
    assert t.listing_note == ""
    lists = [c for c in bus.obex_calls("ListMessages") if c["path"] == t.map_session]
    assert any("PeriodEnd" in c["body"][1] for c in lists)  # the inbox holds 66,667
    assert all(c["body"][1]["Offset"][1] <= 65535 for c in lists)
    assert took < 90, took
    assert threads[-1].count == 1 and threads[-1].date_ms == 0   # the one without a time
    page = t.messages(threads[-2], None, 100)
    assert len(page.items) == 100 and page.total == 2500


def test_happy_a_long_text_is_fetched_whole_and_the_file_goes(bus, opened, workdir):
    t, address = opened()
    bus.obex("generate", address=address, count=30, threads=3, long_every=7)
    t.threads()
    short = next(m for m in t._messages.values() if m.complete)
    assert t.message(short) is short  # nothing fetched
    long = next(m for m in t._messages.values() if not m.complete)
    whole = t.message(long)
    assert whole.complete and whole.body.endswith("the end") and len(whole.body) > 255
    assert os.listdir(workdir) == []
    assert stat.S_IMODE(os.stat(workdir).st_mode) == 0o700
    gets = [c for c in bus.obex_calls("Get") if c["interface"] == MB.MESSAGE]
    assert gets[-1]["body"][1] is True and gets[-1]["body"][0].startswith(workdir + os.sep)


def test_happy_an_mms_shows_its_text_and_pictures(bus, opened):
    t, address = opened()
    bus.obex("add_message", address=address, entry={
        "folder": "inbox", "type": "mms", "body": "Kaffee?", "sender_address": "+15555550101",
        "timestamp": 1_790_000_100_000, "parts": [
            {"mime": "image/png", "name": "photo.png", "b64": base64.b64encode(TINY_PNG).decode()}]})
    t.threads()
    mms = next(m for m in t._messages.values() if m.kind == "mms")
    assert not mms.complete
    whole = t.message(mms)
    assert whole.body == "Kaffee?"
    assert [(a.mime, a.name, a.data) for a in whole.attachments] == [
        ("image/png", "photo.png", TINY_PNG)]
    assert t.attachment_data(whole, whole.attachments[0]) == TINY_PNG


def test_happy_search_finds_by_text_ignoring_case_and_accents(bus, opened):
    t, address = opened()
    bus.obex("add_message", address=address, entry={
        "folder": "inbox", "body": "Café um drei?", "sender_address": "+15555550102",
        "timestamp": 1_790_000_200_000})
    bus.obex("add_message", address=address, entry={
        "folder": "sent", "body": "Nein, danke", "recipient_address": "+15555550102",
        "timestamp": 1_790_000_300_000})
    found = t.search("CAFE")
    assert [m.body for m in found] == ["Café um drei?"]


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------


def test_happy_send_pushes_a_byte_exact_bmessage_and_tells_sent(bus, opened):
    t, address = opened()
    events = Events()
    t.set_event_sink(events)
    text = "Hallo €\nEND:MSG is a line\n😀"
    result = t.send(("+1 555 555 0110",), text)
    (pushed,) = bus.obex("pushed", address=address)
    expected = MB.build_bmessage("+15555550110", text)
    assert pushed["bmessage"].encode() == expected
    assert pushed["folder"] == "outbox" and pushed["args"] == {"Charset": "utf8"}
    assert pushed["mode"] == 0o600
    block = expected[expected.index(b"BEGIN:MSG"):expected.index(b"END:BBODY")]
    assert f"LENGTH:{len(block)}".encode() in expected
    assert b"\r\n END:MSG is a line\r\n" in expected
    assert b"TEL:+15555550110\r\n" in expected
    assert [e.status for e in events.kinds("status")] == ["sent"]
    assert result.idents == (events[0].ident,)
    assert result.messages[0].status == "sent" and result.messages[0].body == text


def test_happy_two_recipients_are_two_pushes(bus, opened):
    t, address = opened()
    events = Events()
    t.set_event_sink(events)
    result = t.send(("+15555550111", "+15555550112"), "Secret plan")
    pushed = bus.obex("pushed", address=address)
    assert len(pushed) == 2 and len(result.idents) == 2
    assert "TEL:+15555550111" in pushed[0]["bmessage"] and "TEL:+15555550112" in pushed[1]["bmessage"]
    assert len(set(result.idents)) == 2
    assert [e.status for e in events.kinds("status")] == ["sent", "sent"]


def test_sad_a_transfer_refused_while_queued_is_a_failed_message(bus, opened):
    t, address = opened()
    events = Events()
    t.set_event_sink(events)
    bus.obex("fail_next", address=address, count=1, mode="queued")
    result = t.send(("+15555550113", "+15555550114"), "Secret two")
    assert [m.status for m in result.messages] == ["failed", "sent"]
    assert [e.status for e in events.kinds("status")] == ["failed", "sent"]
    assert events.kinds("status")[0].detail
    assert "1 of 2" in result.note


def test_sad_a_transfer_that_fails_after_it_went_active_may_have_been_sent(bus, opened):
    """N3-M4: obexd's "error" after the push went is no proof the phone did
    not take it - "?", and Send Again asks first (the window)."""
    t, address = opened()
    bus.obex("fail_next", address=address, count=1)
    result = t.send(("+15555550113", "+15555550114"), "Secret two")
    assert [m.status for m in result.messages] == ["unknown", "sent"]
    assert "may have been sent" in result.note


def test_sad_send_checks_what_it_is_given(bus, opened):
    t, address = opened()
    with pytest.raises(MessagesError):
        t.send(("Bank",), "Hallo")
    with pytest.raises(MessagesError):
        t.send(("+15555550115",), "   ")
    with pytest.raises(MessagesError):
        t.send(("+15555550115",), "x" * (M.MAX_TEXT + 1))
    with pytest.raises(MessagesError):
        t.send((), "Hallo")
    with pytest.raises(Unsupported):
        t.send(("+15555550115",), "Hallo", sim=1)
    assert bus.obex("pushed", address=address) == []


def test_sad_a_read_only_transport_sends_nothing(bus, workdir):
    address = phone(bus)
    t = transport(bus, address, workdir)
    t.set_read_only("production profile")
    t.open()
    try:
        assert "send" not in t.capabilities and "read" in t.capabilities
        with pytest.raises(ReadOnly):
            t.send(("+15555550116",), "Hallo")
        assert bus.obex("pushed", address=address) == []
    finally:
        t.close()


# ---------------------------------------------------------------------------
# Changes
# ---------------------------------------------------------------------------


def test_happy_mark_read_and_delete_change_the_phone(bus, opened):
    t, address = opened()
    handle = bus.obex("add_message", address=address, entry={
        "folder": "inbox", "body": "Hallo Alice", "sender_address": "+15555550120",
        "timestamp": 1_790_000_400_000, "read": False})
    other = bus.obex("add_message", address=address, entry={
        "folder": "inbox", "body": "Hallo Bob", "sender_address": "+15555550120",
        "timestamp": 1_790_000_500_000, "read": False})
    (thread,) = t.threads()
    assert thread.unread == 2
    first = next(m for m in t._messages.values() if m.id.endswith(handle))
    t.mark_read((first,), True)
    assert bus.obex("entry", address=address, handle=handle)["read"] is True
    assert t.threads()[0].unread == 1
    t.delete((first,))
    assert bus.obex("entry", address=address, handle=handle)["deleted"] is True
    (thread,) = t.threads()
    assert thread.count == 1 and t.messages(thread).items[0].id.endswith(other)


def test_sad_a_message_of_another_session_is_not_changed(bus, opened):
    t, _address = opened()
    stranger = M.Message(id="/org/bluez/obex/client/session999/message1", thread_id="t:",
                         addresses=(), body="", date_ms=0)
    with pytest.raises(MessagesError):
        t.mark_read((stranger,), True)


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------


def test_happy_a_reported_new_message_arrives_as_received(bus, opened):
    t, address = opened()
    bus.obex("generate", address=address, count=60, threads=3)
    events = Events()
    t.set_event_sink(events)
    t.threads()  # obexd announces every listed message: none of them is new
    assert wait_until(lambda: False, 0.3) is False
    assert events.kinds("received") == []
    handle = bus.obex("new_message", address=address, entry={
        "folder": "inbox", "body": "Hallo, neu hier", "sender_address": "+15555550130",
        "timestamp": 1_791_000_000_000})
    assert wait_until(lambda: events.kinds("received"), 5)
    (event,) = events.kinds("received")
    assert event.message.id.endswith(handle)
    assert event.message.body == "Hallo, neu hier"
    assert event.message.addresses == ("+15555550130",)
    assert t.event_reports >= 1
    assert any(th.id == event.thread_id for th in t._index.threads())


def test_happy_read_on_the_phone_is_a_change(bus, opened):
    t, address = opened()
    handle = bus.obex("add_message", address=address, entry={
        "folder": "inbox", "body": "Hallo", "sender_address": "+15555550131",
        "timestamp": 1_790_000_600_000, "read": False})
    t.threads()
    events = Events()
    t.set_event_sink(events)
    bus.obex("phone_read", address=address, handle=handle, read=True)
    assert wait_until(lambda: events.kinds("changed"), 5)
    assert t._index.threads()[0].unread == 0


def test_happy_poll_finds_what_no_report_told(bus, opened):
    t, address = opened()
    t.threads()
    events = Events()
    t.set_event_sink(events)
    bus.obex("add_message", address=address, entry={
        "folder": "inbox", "body": "Hallo ohne Bericht", "sender_address": "+15555550132",
        "timestamp": 1_791_000_100_000})
    assert t.poll() == 1
    assert [e.message.body for e in events.kinds("received")] == ["Hallo ohne Bericht"]
    assert t.poll() == 0
    assert any(c["member"] == "UpdateInbox" for c in bus.obex_calls())


# ---------------------------------------------------------------------------
# Contacts
# ---------------------------------------------------------------------------


def test_happy_contacts_come_by_pbap_with_their_photos(bus, opened):
    t, address = opened()
    card21 = ("BEGIN:VCARD\r\nVERSION:2.1\r\nN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:"
              "M=C3=BCller;J=C3=BCrgen;;;\r\nTEL;CELL;PREF:+15555550141\r\nTEL;WORK:+15555550142\r\n"
              "PHOTO;ENCODING=BASE64;PNG:" + base64.b64encode(TINY_PNG).decode()[:30] + "\r\n "
              + base64.b64encode(TINY_PNG).decode()[30:] + "\r\n\r\nEND:VCARD\r\n")
    bus.obex("add_contacts", address=address, vcards=[
        vcard30("Alice Example", "+15555550140", TINY_PNG), card21,
        "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Nobody\r\nEND:VCARD\r\n"])
    contacts = t.contacts()
    assert [c.name for c in contacts] == ["Alice Example", "Jürgen Müller"]
    assert contacts[0].numbers == (("+15555550140", "mobile"),) and contacts[0].photo == TINY_PNG
    assert contacts[1].numbers == (("+15555550141", "mobile"), ("+15555550142", "work"))
    assert contacts[1].photo == TINY_PNG and contacts[1].has_photo
    assert t.contact_photo(contacts[0]) == TINY_PNG
    pulls = [c for c in bus.obex_calls("PullAll")]
    assert pulls[-1]["body"][1] == {"Format": ["s", "vcard30"]}


def test_sad_no_phone_book_keeps_the_messages(bus, opened):
    t, _address = opened(pbap=False)
    assert "read" in t.capabilities and "contacts" not in t.capabilities
    assert "PBAP" in t.contacts_note
    with pytest.raises(Unsupported):
        t.contacts()


# ---------------------------------------------------------------------------
# What goes wrong, said plainly
# ---------------------------------------------------------------------------


def _open_error(bus, address, workdir) -> str:
    t = transport(bus, address, workdir)
    try:
        with pytest.raises(MessagesError) as caught:
            t.open()
        return str(caught.value)
    finally:
        t.close()


def test_sad_a_phone_not_paired_is_told_to_pair_first(bus, workdir):
    address = phone(bus, paired=False)
    assert "pair it first" in _open_error(bus, address, workdir)
    assert not [c for c in bus.obex_calls("CreateSession") if c["body"][0] == address]


def test_sad_a_phone_without_map_is_told_how_to_allow_it(bus, workdir):
    address = phone(bus, uuids=(MB.PSE_UUID,))
    assert "allow \"Messages\"" in _open_error(bus, address, workdir)
    unknown = phone(bus, uuids=(), map=False)  # BlueZ knows no services: obexd says it
    assert "(MAP)" in _open_error(bus, unknown, workdir)


def test_sad_a_refusal_and_a_phone_out_of_reach_are_said(bus, workdir):
    refused = phone(bus, refuse={"name": "org.bluez.obex.Error.Forbidden", "text": "Forbidden"})
    assert "refused message access" in _open_error(bus, refused, workdir)
    away = new_address()
    bus.command("add_device", address=away, props={"Paired": True, "Icon": "phone"})
    assert "does not answer over Bluetooth" in _open_error(bus, away, workdir)


def test_sad_no_obexd_and_no_bluez_are_said():
    lone = FakeObexdBus()
    try:
        lone.kill_fake()
        assert MB.list_phones(lone.qt_connection()) == []
        lone.kill_obexd()
        t = MB.MapTransport("AA:BB:CC:DD:EE:99", session_bus=lone.qt_connection(),
                            system_bus=lone.qt_connection())
        with pytest.raises(MessagesError) as caught:
            t.open()
        assert "obexd" in str(caught.value)
        t.close()
    finally:
        lone.close()


def test_sad_a_bad_address_is_refused():
    with pytest.raises(ValueError):
        MB.MapTransport("not-an-address")


# ---------------------------------------------------------------------------
# Two phones
# ---------------------------------------------------------------------------


def test_happy_two_phones_at_once_share_nothing(bus, tmp_path):
    first, second = phone(bus, alias="Pixel 8"), phone(bus, alias="Pixel 8")
    bus.obex("add_message", address=first, entry={
        "folder": "inbox", "body": "Hallo eins", "sender_address": "+15555550151",
        "timestamp": 1_790_000_700_000})
    bus.obex("add_message", address=second, entry={
        "folder": "inbox", "body": "Hallo zwei", "sender_address": "+15555550152",
        "timestamp": 1_790_000_700_000})
    a = transport(bus, first, str(tmp_path / "a"))
    b = transport(bus, second, str(tmp_path / "b"))
    events_a, events_b = Events(), Events()
    a.set_event_sink(events_a)
    b.set_event_sink(events_b)
    done = []

    def open_and_list(t):
        t.open()
        done.append(t.threads())
    workers = [threading.Thread(target=open_and_list, args=(t,)) for t in (a, b)]
    for w in workers:
        w.start()
    try:
        assert wait_until(lambda: len(done) == 2, 20)
        assert a.map_session != b.map_session and a.workdir != b.workdir
        assert [m.body for m in a._messages.values()] == ["Hallo eins"]
        assert [m.body for m in b._messages.values()] == ["Hallo zwei"]
        b.send(("+15555550152",), "Hallo zurück")
        assert bus.obex("pushed", address=first) == []
        assert len(bus.obex("pushed", address=second)) == 1
        bus.obex("new_message", address=first, entry={
            "folder": "inbox", "body": "Hallo nur eins", "sender_address": "+15555550151",
            "timestamp": 1_791_000_200_000})
        assert wait_until(lambda: events_a.kinds("received"), 5)
        assert wait_until(lambda: False, 0.3) is False
        assert events_b.kinds("received") == []
    finally:
        for w in workers:
            w.join(10)
        a.close()
        b.close()


def test_edge_the_work_folder_is_private_and_goes_with_the_transport(bus, tmp_path, monkeypatch):
    runtime = tmp_path / "run"
    runtime.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    address = phone(bus)
    t = MB.MapTransport(address, session_bus=bus.qt_connection(), system_bus=bus.qt_connection())
    t.open()
    folder = t.workdir
    assert os.path.dirname(folder) == str(runtime)
    assert stat.S_IMODE(os.stat(folder).st_mode) == 0o700
    t.send(("+15555550160",), "Hallo")
    assert os.listdir(folder) == []
    t.close()
    assert not os.path.exists(folder)


# ---------------------------------------------------------------------------
# bMessages, vCards, times: hostile input
# ---------------------------------------------------------------------------


def test_happy_a_built_bmessage_reads_back():
    data = MB.build_bmessage("+15555550170", "Zeile eins\nZeile zwei €")
    parsed = MB.parse_bmessage(data)
    assert parsed.type == "SMS_GSM" and parsed.recipients == [("", "+15555550170")]
    assert parsed.text == "Zeile eins\nZeile zwei €" and not parsed.truncated
    assert data.count(b"\r\n") == data.count(b"\n")  # CRLF everywhere


def test_sad_build_refuses_what_is_no_number():
    with pytest.raises(ValueError):
        MB.build_bmessage("Bank", "x")


def _wrap(body: bytes, *, length: int | None = None, end: bool = True, kind=b"SMS_GSM") -> bytes:
    msg = b"BEGIN:MSG\r\n" + body + (b"\r\nEND:MSG\r\n" if end else b"\r\n")
    length = len(msg) if length is None else length
    return (b"BEGIN:BMSG\r\nVERSION:1.0\r\nSTATUS:UNREAD\r\nTYPE:" + kind + b"\r\n"
            b"FOLDER:telecom/msg/inbox\r\nBEGIN:VCARD\r\nVERSION:2.1\r\nN:Alice\r\n"
            b"TEL:+15555550171\r\nEND:VCARD\r\nBEGIN:BENV\r\nBEGIN:BBODY\r\nCHARSET:UTF-8\r\n"
            b"LENGTH:" + str(length).encode() + b"\r\n" + msg + b"END:BBODY\r\nEND:BENV\r\nEND:BMSG\r\n")


def test_edge_a_bmessage_lies_and_is_not_believed():
    huge = MB.parse_bmessage(_wrap(b"Hallo", length=10 ** 12))
    assert huge.text == "Hallo" and huge.originators == [("Alice", "+15555550171")]
    cut = MB.parse_bmessage(_wrap(b"Hallo und dann nichts", end=False))
    assert cut.truncated and cut.text.startswith("Hallo und dann nichts")
    tricky = MB.parse_bmessage(_wrap(b"BEGIN:VCARD\r\nTEL:+19999\r\nEND:VCARD\r\n\xe2\x80\xaeevil"))
    assert tricky.text == "BEGIN:VCARD\nTEL:+19999\nEND:VCARD\nevil"  # text, not structure; bidi gone
    assert tricky.recipients == []
    deep = b"BEGIN:BMSG\r\n" + b"BEGIN:BENV\r\n" * 40
    with pytest.raises(ValueError):
        MB.parse_bmessage(deep)
    with pytest.raises(ValueError):
        MB.parse_bmessage(b"GET / HTTP/1.1\r\n")
    native = MB.parse_bmessage(_wrap(b"0011000B91", kind=b"SMS_GSM").replace(b"CHARSET:UTF-8",
                                                                             b"CHARSET:NATIVE"))
    assert native.undecoded and native.text == ""


def test_edge_vcards_that_lie():
    bad_photo = ("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\r\nTEL:+15555550180\r\n"
                 "PHOTO;ENCODING=b:!!!not base64!!!\r\nEND:VCARD\r\n")
    url_photo = ("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\u202e\r\nTEL;TYPE=HOME:tel:+15555550181\r\n"
                 "PHOTO;VALUE=uri:https://example.invalid/p.jpg\r\nEND:VCARD\r\n")
    no_end = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Half\r\nTEL:+15555550182\r\n"
    contacts = MB.parse_vcards((bad_photo + url_photo + no_end).encode())
    assert [(c.name, c.numbers, c.photo) for c in contacts] == [
        ("Bob", (("+15555550180", ""),), b""), ("Bob", (("+15555550181", "home"),), b"")]
    assert [c.id for c in contacts] == ["pbap:0", "pbap:1"]


def test_happy_map_times_with_and_without_a_zone():
    utc = MB.parse_map_timestamp("20261126T101500Z")
    assert utc == 1795688100000
    assert MB.parse_map_timestamp("20261126T111500+0100") == utc
    assert MB.parse_map_timestamp("20261126T111500+01:00") == utc
    local = MB.parse_map_timestamp("20261126T101500")
    assert MB.map_timestamp(local) == "20261126T101500"
    for bad in ("", "yesterday", "20261326T101500", None, "2026112T101500"):
        assert MB.parse_map_timestamp(bad) == 0


def test_happy_errors_are_sentences_without_the_services_text():
    secret = MB.DBusFailed("org.example.Weird", "+15555550190 said something")
    text = str(MB.explain(secret, "testing"))
    assert "Weird" in text and "5555" not in text
    assert "obexd" in str(MB.explain(MB.DBusFailed("org.freedesktop.DBus.Error.ServiceUnknown"), "x"))
    assert "in time" in str(MB.explain(MB.DBusFailed("org.freedesktop.DBus.Error.NoReply"), "x"))


# ---------------------------------------------------------------------------
# Release review 0.15.186 (Messages): the Bluetooth findings
# ---------------------------------------------------------------------------


class Pushes:
    """A MapTransport whose pushes are only recorded (no obexd): for the
    send checks, as repro r18 does."""

    @staticmethod
    def make(workdir) -> MB.MapTransport:
        t = MB.MapTransport("00:11:22:33:44:55", workdir=workdir)
        t._make_workdir()
        t.map_session = "/org/bluez/obex/client/session0"
        t.capabilities = frozenset({"send"})
        t.pushed = []

        def fake_call(path, interface, member, args=(), timeout_ms=0):
            if member == "RemoveSession":
                return []
            assert member == "PushMessage"
            with open(args[0], "rb") as handle:
                t.pushed.append(handle.read())
            return [f"/org/bluez/obex/client/session0/transfer{len(t.pushed)}", {}]
        t._call = fake_call
        t._wait_transfer = lambda transfer, cancel, target="": "complete"
        return t


# -- M3: the companion's send limits hold over Bluetooth too -------------------


@pytest.mark.parametrize("recipients, text, why", [
    (tuple(f"+4915112{n:06d}" for n in range(11)), "Hallo", "recipients"),
    (("+15555550201",), ("Ü" + "a" * 98 + "\n") * 50, "SMS parts"),   # 5000 characters, 75 parts
    (("+15555550201",), "😀" * 2600, "longer than"),                   # 2600 characters, 5200 units
    (("*21#",), "Hallo", "service code"),
    (("+15555550201", "+1 555 555 0201"), "Hallo", "twice"),
    (("12",), "Hallo", "3 to 20 digits"),
])
def test_sad_send_holds_the_companions_limits(workdir, recipients, text, why):
    t = Pushes.make(workdir)
    try:
        with pytest.raises(MessagesError) as caught:
            t.send(recipients, text)
        assert why in str(caught.value)
        assert "5555" not in str(caught.value) and "4915" not in str(caught.value)
        assert t.pushed == []
    finally:
        t.close()


def test_happy_send_pushes_to_ten_recipients_by_their_normalised_numbers(workdir):
    t = Pushes.make(workdir)
    try:
        recipients = ("+1 (555) 555-0210",) + tuple(f"+4915112{n:06d}" for n in range(9))
        result = t.send(recipients, "Hallo")
        assert len(t.pushed) == 10 and len(result.idents) == 10
        assert b"TEL:+15555550210\r\n" in t.pushed[0]
        assert result.messages[0].addresses == ("+15555550210",)
    finally:
        t.close()


# -- M4: listing past MAP's 65,535 offset, and PBAP's ---------------------------


@pytest.fixture
def small_offset(monkeypatch):
    """MAP's uint16 offset limit as 1000 (pages of 250): the paging past it
    in a second, not in the 40 s of the 100,000-message test."""
    monkeypatch.setattr(MB, "MAX_OFFSET", 1000)
    monkeypatch.setattr(MB, "PAGE", 250)


def test_edge_a_message_without_a_time_does_not_stop_the_listing_past_the_offset(
        bus, opened, small_offset):
    t, address = opened()
    bus.obex("generate", address=address, count=1800, threads=6)   # inbox 1200, sent 600
    bus.obex("add_message", address=address, entry={
        "folder": "inbox", "body": "Entwurf", "sender_address": "+15555550220", "timestamp": None})
    threads = t.threads()
    assert sum(th.count for th in threads) == 1801
    assert t.listing_note == ""
    lists = [c for c in bus.obex_calls("ListMessages") if c["path"] == t.map_session]
    assert any("PeriodEnd" in c["body"][1] for c in lists)
    assert all(c["body"][1]["Offset"][1] <= 1000 for c in lists)


@pytest.mark.parametrize("period", ["refuse", "ignore"])
def test_sad_a_listing_that_cannot_go_on_stops_and_says_so(bus, opened, small_offset, period):
    t, address = opened(period=period)
    bus.obex("generate", address=address, count=1800, threads=6)   # inbox 1200, sent 600
    bus.obex("clear_calls")
    threads = t.threads()
    assert sum(th.count for th in threads) == 1600   # the inbox's newest 1000, all 600 sent
    assert "Only the newest 1000 messages of the inbox" in t.listing_note
    assert "sent" not in t.listing_note
    lists = [c for c in bus.obex_calls("ListMessages") if c["path"] == t.map_session]
    assert len(lists) < 20   # (no loop)


def test_sad_a_folder_where_no_message_has_a_time_stops_and_says_so(bus, opened, small_offset):
    t, address = opened()
    for n in range(1100):
        bus.obex("add_message", address=address, entry={
            "folder": "draft", "body": f"Entwurf {n}", "recipient_address": "+15555550221",
            "timestamp": None})
    threads = t.threads()
    assert sum(th.count for th in threads) == 1000
    assert "of the drafts" in t.listing_note


@pytest.mark.timeout(60)
def test_edge_more_than_65535_contacts_are_read_to_pbaps_limit_and_said(bus, opened, monkeypatch):
    monkeypatch.setattr(MB, "PBAP_PAGE", 8192)   # (9 pages instead of 66)
    t, address = opened()
    bus.obex("generate_contacts", address=address, count=70_000)
    contacts = t.contacts()
    assert len(contacts) == 65_536
    assert "65536" in t.contacts_note and "more" in t.contacts_note
    pulls = [c for c in bus.obex_calls("PullAll") if c["path"] == t.pbap_session]
    assert all(c["body"][1]["Offset"][1] <= 65535 for c in pulls)
    assert len({c["body"][1]["Offset"][1] for c in pulls}) == len(pulls) == 8


def test_happy_a_phone_book_read_whole_has_no_note(bus, opened, monkeypatch):
    monkeypatch.setattr(MB, "PBAP_PAGE", 1000)
    t, address = opened()
    bus.obex("generate_contacts", address=address, count=2500)
    contacts = t.contacts()
    assert len(contacts) == 2500 and t.contacts_note == ""
    assert [c.id for c in contacts[998:1002]] == ["pbap:998", "pbap:999", "pbap:1000", "pbap:1001"]


# -- M5: unfolding a vCard is linear ---------------------------------------------


def _photo_card(photo: bytes, fold: int = 74) -> bytes:
    blob = base64.b64encode(photo).decode()
    folded = "\r\n ".join(blob[i:i + fold] for i in range(0, len(blob), fold))
    return ("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ada\r\nTEL;TYPE=CELL:+15555550230\r\n"
            f"PHOTO;ENCODING=b;TYPE=JPEG:{folded}\r\nEND:VCARD\r\n").encode()


def test_edge_a_big_folded_photo_unfolds_in_linear_time(bus, opened):
    t, address = opened()
    digest = bus.obex("add_photo_contact", address=address, name="Ada", number="+15555550230",
                      photo_bytes=MB.MAX_PHOTO_BYTES)
    began = time.monotonic()
    (contact,) = t.contacts()
    took = time.monotonic() - began
    import hashlib

    assert hashlib.sha256(contact.photo).hexdigest() == digest
    assert took < 5, took   # (quadratic: some 25 s)
    photo = os.urandom(2 * 1024 * 1024)
    began = time.monotonic()
    (parsed,) = MB.parse_vcards(_photo_card(photo, fold=40))
    assert parsed.photo == photo
    assert time.monotonic() - began < 2


def test_edge_unfolding_keeps_quoted_printable_soft_breaks_and_empty_lines():
    card = (b"BEGIN:VCARD\r\nVERSION:2.1\r\nN;ENCODING=QUOTED-PRINTABLE;CHARSET=UTF-8:M=C3=BC=\r\n"
            b"ller;J=\r\n=C3=BCrgen;;;\r\nTEL;CELL:\r\n +15555550231\r\n\r\nEND:VCARD\r\n")
    (contact,) = MB.parse_vcards(card)
    assert contact.name == "Jürgen Müller" and contact.numbers == (("+15555550231", "mobile"),)
    assert list(MB._vcard_lines(b"A:1\r\n 2\r\n\tb\r\nC:3")) == [b"A:12b", b"C:3"]


def test_sad_reading_contacts_stops_between_cards_when_cancelled():
    from core.messages_transport import Cancelled

    cards = b"".join(_photo_card(TINY_PNG) for _ in range(50))
    asked = []

    def cancel():
        asked.append(1)
        return len(asked) > 3
    with pytest.raises(Cancelled):
        MB.parse_vcards(cards, cancel=cancel)
    assert len(asked) == 4


# -- M6: the bMessage MIME work is bounded -----------------------------------------


def _mms(parts: str, *, boundary: str = "b") -> bytes:
    mime = (f"Content-Type: multipart/mixed; boundary={boundary}\r\n\r\n--{boundary}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n\r\nHallo MMS\r\n{parts}--{boundary}--\r\n")
    return _wrap(mime.encode(), kind=b"MMS")


def _tiny_parts(count: int, boundary: str = "b") -> str:
    return f"--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\nx\r\n" * count


def test_edge_an_mms_of_20000_tiny_parts_is_cut_before_parsing(bus, opened):
    t, address = opened()
    bus.obex("add_message", address=address, entry={
        "folder": "inbox", "type": "mms", "body": "Kaffee?", "sender_address": "+15555550240",
        "timestamp": 1_790_000_800_000, "tiny_parts": 20_000})
    t.threads()
    mms = next(m for m in t._messages.values() if m.kind == "mms")
    began = time.monotonic()
    whole = t.message(mms)
    took = time.monotonic() - began
    assert whole.body == "Kaffee?"
    assert 0 < len(whole.attachments) <= MB.MAX_PARTS
    assert took < 3, took   # (parsed whole: some 12 s)
    began = time.monotonic()
    parsed = MB.parse_bmessage(_mms(_tiny_parts(80_000)))
    assert time.monotonic() - began < 2
    assert parsed.truncated and parsed.text == "Hallo MMS"
    assert len(parsed.attachments) == MB.MAX_PARTS


def test_edge_an_mms_within_the_limits_is_read_whole():
    parsed = MB.parse_bmessage(_mms(_tiny_parts(5)))
    assert not parsed.truncated and parsed.text == "Hallo MMS" and len(parsed.attachments) == 5


def test_edge_a_mime_body_over_the_size_cap_is_cut(monkeypatch):
    monkeypatch.setattr(MB, "MAX_MIME_BYTES", 4096)
    big = "".join(f"--b\r\nContent-Type: image/png; name=p{n}.png\r\n"
                  f"Content-Transfer-Encoding: base64\r\n\r\n{base64.b64encode(TINY_PNG).decode()}\r\n"
                  for n in range(60))
    parsed = MB.parse_bmessage(_mms(big))
    assert parsed.truncated and parsed.text == "Hallo MMS"
    assert 0 < len(parsed.attachments) < 60
    assert all(a.data == TINY_PNG for a in parsed.attachments)


def test_sad_reading_an_mms_stops_when_cancelled():
    from core.messages_transport import Cancelled

    data = _mms(_tiny_parts(150))
    asked = []

    def cancel():
        asked.append(1)
        return len(asked) > 5
    with pytest.raises(Cancelled):
        MB.parse_bmessage(data, cancel)
    assert len(asked) == 6
    with pytest.raises(Cancelled):
        MB.parse_bmessage(data, lambda: True)


# -- L5: a push that vanished without a status is "unknown" ----------------------


def test_sad_a_push_whose_transfer_vanished_without_a_status_is_unknown(bus, opened):
    t, address = opened()
    events = Events()
    t.set_event_sink(events)
    bus.obex("vanish_next", address=address, count=1, mode="silent")
    began = time.monotonic()
    result = t.send(("+15555550250", "+15555550251"), "Hallo")
    assert time.monotonic() - began < 5
    assert [e.status for e in events.kinds("status")] == ["unknown", "sent"]
    assert events.kinds("status")[0].detail
    assert [m.status for m in result.messages] == ["unknown", "sent"]
    assert result.messages[0].box != "sent"
    assert "may have been sent" in result.note and "1 of 2" in result.note


def test_sad_an_error_told_after_the_transfer_went_may_have_been_sent(bus, opened):
    """N3-M4: OBEX's last PUT may have reached the phone and only its answer
    been lost - an "error" after the push went is "?", never "failed"."""
    t, address = opened()
    bus.obex("vanish_next", address=address, count=1, mode="late_error")
    done = []
    worker = threading.Thread(target=lambda: done.append(t.send(("+15555550252",), "Hallo")))
    worker.start()
    try:
        assert wait_until(lambda: done, 10)   # (the Qt loop runs: the signal arrives)
    finally:
        worker.join(10)
    assert [m.status for m in done[0].messages] == ["unknown"]
    assert "may have been sent" in done[0].note


# -- L10: no work folder in /tmp, and no leftovers ---------------------------------


def test_edge_without_a_runtime_dir_the_work_folder_is_private_in_the_cache(
        bus, tmp_path, monkeypatch):
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    base = tmp_path / "cache" / "axross" / "messages-bt"
    base.mkdir(parents=True)
    old = time.time() - 3600

    def leftover(relative: str, when: float = old) -> Path:
        path = base / relative
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"BEGIN:BMSG")
        os.utime(path, (when, when))
        return path
    stale = leftover("axross-messages-bt-crashed/0123456789abcdef.bmsg")
    stale_part = leftover("axross-messages-bt-crashed/.axross-messages-k2j4h5g6.part")
    stray = leftover(".axross-messages-a1b2c3d4.part")
    fresh = leftover("axross-messages-bt-running/fedcba9876543210.vcf", time.time())
    foreign = leftover("axross-messages-bt-other/notes.txt")
    mine_elsewhere = leftover("0123456789abcdef.txt")
    for path in (stale, fresh, foreign):
        os.utime(path.parent, (old, old))
    t = MB.MapTransport(phone(bus), session_bus=bus.qt_connection(), system_bus=bus.qt_connection())
    t.open()
    try:
        assert os.path.dirname(t.workdir) == str(base)
        assert stat.S_IMODE(os.stat(base).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(t.workdir).st_mode) == 0o700
        assert not stale.exists() and not stale_part.exists() and not stale.parent.exists()
        assert not stray.exists()
        assert fresh.exists() and foreign.exists() and mine_elsewhere.exists()
        t.send(("+15555550260",), "Hallo")
        assert os.listdir(t.workdir) == []
    finally:
        t.close()
    assert not os.path.exists(t.workdir)


# ---------------------------------------------------------------------------
# Release review 2 of 0.15.186 (Messages): the Bluetooth findings
# ---------------------------------------------------------------------------


def _send_in_worker(t, *args, **kw):
    """t.send on a worker (as the window runs it); the test's thread runs
    the Qt loop meanwhile."""
    out: dict = {}

    def run():
        try:
            out["result"] = t.send(*args, **kw)
        except BaseException as exc:  # noqa: BLE001 - handed to the test
            out["error"] = exc
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    return worker, out


# -- N-H8: a Stop in the middle of a send tells what went ------------------------


def test_happy_send_names_each_recipient_by_the_client_ref(bus, opened):
    t, address = opened()
    events = Events()
    t.set_event_sink(events)
    bus.obex("fail_next", address=address, count=1, mode="queued")
    result = t.send(("+15555550301", "+15555550302"), "Hallo", client_ref="c0ffee42")
    assert result.ref == "c0ffee42"
    assert result.idents == ("c0ffee42:0", "c0ffee42:1")
    assert result.states == ("failed", "sent") and result.store == ""
    assert [(e.ident, e.status) for e in events.kinds("status")] == [
        ("c0ffee42:0", "failed"), ("c0ffee42:1", "sent")]
    assert [m.id for m in result.messages] == list(result.idents)
    made = t.send(("+15555550303",), "Hallo")   # (no ref given: one is made)
    assert re.fullmatch(r"[0-9a-f]{16}", made.ref) and made.idents == (made.ref + ":0",)


def test_sad_stop_before_the_first_push_sends_nothing(bus, opened):
    t, address = opened()
    bus.obex("clear_calls")
    with pytest.raises(Cancelled) as caught:
        t.send(("+15555550304", "+15555550305"), "Hallo", None, lambda: True, client_ref="r1")
    assert not isinstance(caught.value, SendUncertain)
    assert str(caught.value) == "Stopped before it was sent: nothing was sent."
    assert bus.obex_calls("PushMessage") == [] and bus.obex("pushed", address=address) == []


def test_sad_stop_while_the_second_push_is_on_the_wire_tells_what_went(bus, opened):
    t, address = opened()
    events = Events()
    t.set_event_sink(events)
    bus.obex("clear_calls")
    # push 1 completes; push 2 is written to the phone and its answer never
    # comes - until Stop cancels it; push 3 is never begun
    bus.obex("hang_next", address=address, count=1, skip=1)
    stop = threading.Event()
    worker, out = _send_in_worker(t, ("+15555550306", "+15555550307", "+15555550308"),
                                  "Secret meeting", None, stop.is_set, client_ref="ref42")
    assert wait_until(lambda: len(bus.obex_calls("PushMessage")) == 2, 10)
    assert wait_until(lambda: False, 0.4) is False
    assert worker.is_alive() and out == {}   # (push 2 hangs on the wire)
    stopped = time.monotonic()
    stop.set()
    assert wait_until(lambda: not worker.is_alive(), 10)
    assert time.monotonic() - stopped < 2
    error = out["error"]
    assert isinstance(error, SendUncertain), error
    assert error.ref == "ref42"
    assert error.idents == ("ref42:0", "ref42:1", "ref42:2")
    assert error.states == ("sent", "unknown", "unsent")
    text = str(error)
    assert "nothing was sent" not in text
    assert "Stopped during the send." in text and "Handed to the phone: 1 of 3." in text
    assert "1 of 3 may have been sent" in text and "Not sent: 1 of 3." in text
    assert len(bus.obex_calls("PushMessage")) == 2
    assert len(bus.obex("pushed", address=address)) == 2   # (push 2 reached the phone)
    assert len(bus.obex("cancelled")) >= 1
    assert [(e.ident, e.status) for e in events.kinds("status")] == [("ref42:0", "sent")]


def test_sad_stop_between_two_pushes_leaves_the_rest_unsent(bus, opened):
    t, _address = opened()
    stop = threading.Event()
    t.set_event_sink(lambda event: stop.set() if event.kind == "status" else None)
    with pytest.raises(SendUncertain) as caught:
        t.send(("+15555550309", "+15555550310", "+15555550311"), "Hallo", None, stop.is_set,
               client_ref="r2")
    assert caught.value.states == ("sent", "unsent", "unsent")
    assert caught.value.idents == ("r2:0", "r2:1", "r2:2")
    assert "Handed to the phone: 1 of 3." in str(caught.value)
    assert "Not sent: 2 of 3." in str(caught.value)
    assert "may have been sent" not in str(caught.value)


def test_sad_obexd_gone_after_a_push_is_uncertain_not_an_error(workdir):
    t = Pushes.make(workdir)
    plain = t._call
    gone_after = [1]   # (obexd is gone after that many pushes)

    def call(path, interface, member, args=(), timeout_ms=0):
        if member == "PushMessage" and len(t.pushed) >= gone_after[0]:
            raise MB.DBusFailed("org.freedesktop.DBus.Error.ServiceUnknown")
        return plain(path, interface, member, args, timeout_ms)
    t._call = call
    try:
        with pytest.raises(SendUncertain) as caught:
            t.send(("+15555550312", "+15555550313"), "Hallo", client_ref="r3")
        assert caught.value.states == ("sent", "unsent")
        assert "obexd" in str(caught.value) and "Handed to the phone: 1 of 2." in str(caught.value)
        gone_after[0] = 0
        with pytest.raises(MessagesError) as first:   # (before any push: nothing went)
            t.send(("+15555550314",), "Hallo", client_ref="r4")
        assert not isinstance(first.value, SendUncertain)
    finally:
        t.close()


def test_sad_a_push_whose_call_timed_out_may_have_gone(workdir):
    t = Pushes.make(workdir)
    plain = t._call

    def call(path, interface, member, args=(), timeout_ms=0):
        if member == "PushMessage" and not t.pushed:
            t.pushed.append(b"?")
            raise MB.DBusFailed("org.freedesktop.DBus.Error.NoReply")
        return plain(path, interface, member, args, timeout_ms)
    t._call = call
    try:
        result = t.send(("+15555550315", "+15555550316"), "Hallo", client_ref="r5")
        assert result.states == ("unknown", "sent")
    finally:
        t.close()


# -- N-H9: an attachment's id is its message's ----------------------------------


def _png(tag: bytes) -> bytes:
    return TINY_PNG + b"\0" + tag   # (a different picture: other bytes)


def _add_mms(bus, address, picture: bytes, number: str, when: int) -> None:
    bus.obex("add_message", address=address, entry={
        "folder": "inbox", "type": "mms", "body": "Bild", "sender_address": number,
        "timestamp": when, "parts": [
            {"mime": "image/png", "name": "p.png", "b64": base64.b64encode(picture).decode()}]})


def test_sad_two_mms_in_two_chats_never_share_an_attachment_id(bus, opened):
    t, address = opened()
    red, blue = _png(b"red"), _png(b"blue")
    _add_mms(bus, address, red, "+15555550320", 1_790_000_900_000)
    _add_mms(bus, address, blue, "+15555550321", 1_790_000_800_000)
    t.threads()
    ada, ben = sorted((m for m in t._messages.values() if m.kind == "mms"),
                      key=lambda m: -m.date_ms)
    assert ada.thread_id != ben.thread_id
    ada_whole, ben_whole = t.message(ada), t.message(ben)
    (ada_pic,), (ben_pic,) = ada_whole.attachments, ben_whole.attachments
    assert ada_pic.id != ben_pic.id
    assert ada_pic.id.startswith(ada.id + "#") and ben_pic.id.startswith(ben.id + "#")
    assert ada_pic.data == red and ben_pic.data == blue
    # by id alone (no data at hand, as the window asks for a thumbnail)
    assert t.attachment_data(ben_whole, replace_data(ben_pic)) == blue
    assert t.attachment_data(ada_whole, replace_data(ada_pic)) == red
    with pytest.raises(MessagesError):   # (Ben's id is no part of Ada's message)
        t.attachment_data(ada_whole, replace_data(ben_pic))
    parsed = MB.parse_bmessage(_mms(_tiny_parts(2)), message_id="/s/message7")
    assert [a.id for a in parsed.attachments] == ["/s/message7#2", "/s/message7#3"]


def replace_data(attachment):
    from dataclasses import replace

    return replace(attachment, data=b"")


# -- N-M6: one MIME header is bounded --------------------------------------------


def _one_part(headers: str) -> bytes:
    return _wrap(("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n" + headers +
                  "\r\n\r\nxyz\r\n--b--\r\n").encode(), kind=b"MMS")


@pytest.mark.parametrize("headers", [
    "Content-Type: image/png" + "; a=b" * 20_000,
    "Content-Type: image/png\r\nContent-Disposition: attachment" +
    "".join(f"; filename*{i}=a" for i in range(20_000)),
    "Content-Type: image/png;\r\n " + "\r\n ".join(["a=b;"] * 20_000),
    "Content-Type: image/png" + "\r\nX-A: b" * 20_000,
    "Content-Type: image/png; name=\"" + "a" * 200_000 + "\"",
], ids=["parameters", "rfc2231-pieces", "folded", "header-lines", "long-value"])
def test_edge_one_mime_header_bomb_costs_no_time(headers):
    began = time.monotonic()
    parsed = MB.parse_bmessage(_one_part(headers))
    assert time.monotonic() - began < 1.5   # (20,000 parameters: 14 s before)
    (part,) = parsed.attachments
    assert part.mime == "image/png" and part.data == b"xyz"
    assert parsed.truncated


def test_edge_mime_headers_within_the_bounds_are_left_as_they_are():
    raw = (b"Content-Type: multipart/mixed; boundary=\"q\"\n\n--q\nContent-Type: image/png\n"
           b"Content-Disposition: attachment; filename*0=\"pho\"; filename*1=\"to.png\"\n\n"
           b"xyz\n--q--\n")
    assert MB._bound_headers(raw) == (raw, False)
    parsed = MB.parse_bmessage(_wrap(raw.replace(b"\n", b"\r\n"), kind=b"MMS"))
    assert [(a.name, a.data) for a in parsed.attachments] == [("photo.png", b"xyz")]
    assert not parsed.truncated
    # a body line that only looks like a boundary is no header block
    body = b"Content-Type: text/plain\n\n--q\n" + b"x" * 10_000 + b"\n"
    assert MB._bound_headers(body) == (body, False)


# -- N-M7: what the phone reports during a listing is not lost ------------------


def test_sad_a_message_reported_during_a_listing_arrives_as_received(
        bus, opened, monkeypatch):
    monkeypatch.setattr(MB, "PAGE", 250)
    t, address = opened()
    bus.obex("generate", address=address, count=2000, threads=10)   # inbox 1333: 6 pages
    events = Events()
    t.set_event_sink(events)
    plain = t._call
    lists = []
    handle = []

    def call(path, interface, member, args=(), timeout_ms=0):
        reply = plain(path, interface, member, args, timeout_ms)
        if member == "ListMessages":
            lists.append(1)
            if len(lists) == 3:   # (the phone reports a new one while page 3 is read)
                handle.append(bus.obex("new_message", address=address, entry={
                    "folder": "inbox", "body": "Hallo, waehrenddessen",
                    "timestamp": 1_791_000_000_000, "sender_address": "+15555550330"}))
        return reply
    t._call = call
    t.threads()
    assert handle and len(lists) > 3
    assert wait_until(lambda: False, 0.5) is False   # (queued announcements are read)
    (event,) = events.kinds("received")
    assert event.message.id.endswith("message" + handle[0])
    assert event.message.body == "Hallo, waehrenddessen"
    assert event.message.id in t._messages
    assert any(th.id == event.thread_id for th in t._index.threads())
    assert t.poll() == 0


def test_sad_a_message_reported_during_a_poll_is_not_lost(bus, opened):
    t, address = opened()
    t.threads()
    events = Events()
    t.set_event_sink(events)
    plain = t._call

    def call(path, interface, member, args=(), timeout_ms=0):
        reply = plain(path, interface, member, args, timeout_ms)
        if member == "ListMessages":   # (after the poll's listing was read)
            bus.obex("new_message", address=address, entry={
                "folder": "inbox", "body": "Hallo im Poll", "timestamp": 1_791_000_100_000,
                "sender_address": "+15555550331"})
        return reply
    t._call = call
    assert t.poll() == 0
    t._call = plain
    assert wait_until(lambda: events.kinds("received"), 5)
    assert [e.message.body for e in events.kinds("received")] == ["Hallo im Poll"]


# -- N-L6: past MAP's offset in another time zone ----------------------------------


class _ZonedPhone(MB.MapTransport):
    """A phone that writes its times with a zone (UTC, "Z") and reads a
    PeriodEnd without one as its own local time - two hours ahead of this
    computer's. Messages *step* seconds apart."""

    BASE = 1_764_150_000

    def __init__(self, count: int, step: int = 600, heed: bool = True) -> None:
        super().__init__("00:11:22:33:44:56")
        self.map_session = "/org/bluez/obex/client/session0"
        self.folders = ("inbox",)
        self.capabilities = frozenset({"read"})
        self.count, self.step, self.heed = count, step, heed
        self.lists = 0

    def _call(self, path, interface, member, args=(), timeout_ms=0):
        _folder, flt = args
        self.lists += 1
        offset, count = int(flt["Offset"].value()), int(flt["MaxCount"].value())
        end = flt.get("PeriodEnd")
        limit = (time.mktime(time.strptime(end, "%Y%m%dT%H%M%S")) - 7200
                 if end and self.heed else None)
        rows = [i for i in range(self.count) if limit is None or self.BASE - i * self.step < limit]
        return [{f"{self.map_session}/message{i}": {
            "Subject": f"m{i}", "SenderAddress": "+4915112340001", "Type": "sms-gsm", "Read": True,
            "Timestamp": time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.BASE - i * self.step))}
            for i in rows[offset:offset + count]}]


def test_sad_paging_past_the_offset_loses_nothing_when_the_zones_differ(small_offset):
    phone = _ZonedPhone(1500)
    seen: dict = {}
    assert phone._list_folder("inbox", seen, lambda: False, None) is True
    assert len(seen) == 1500   # (two hours of messages were lost before: 1489)
    ignoring = _ZonedPhone(1500, step=3600, heed=False)   # (a phone that ignores PeriodEnd)
    seen = {}
    assert ignoring._list_folder("inbox", seen, lambda: False, None) is False
    assert len(seen) == 1000 and ignoring.lists <= 6


# -- N-L7: vCard unfolding is cheap, and a big card can be stopped -------------------


def test_edge_a_card_of_a_million_folds_unfolds_fast():
    head = b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:A\r\nTEL:+15555550340\r\n"
    data = head + b"X-A" + b"\r\n x" * (1 << 20) + b"\r\nEND:VCARD\r\n"
    began = time.monotonic()
    (contact,) = MB.parse_vcards(data)
    assert time.monotonic() - began < 1.0   # (some 7 s before: 4 KiB upper() a line)
    assert contact.numbers == (("+15555550340", ""),)
    qp = b"BEGIN:VCARD\r\n" + b"NOTE;ENCODING=QUOTED-PRINTABLE:" + b"a=\r\n" * (1 << 20) + \
        b"b\r\nTEL:+15555550341\r\nEND:VCARD\r\n"
    began = time.monotonic()
    (contact,) = MB.parse_vcards(qp)
    assert time.monotonic() - began < 1.0
    assert contact.numbers == (("+15555550341", ""),)


def test_edge_unfolding_keeps_a_blank_after_a_soft_break():
    lines = list(MB._vcard_lines(b"FN;ENCODING=QUOTED-PRINTABLE:J=C3=BC=\r\n rgen\r\nC:3"))
    assert lines == [b"FN;ENCODING=QUOTED-PRINTABLE:J=C3=BC rgen", b"C:3"]
    assert list(MB._vcard_lines(b"N;QUOTED-PRINTABLE:a=\r\n\r\nB:1\r\n")) == [
        b"N;QUOTED-PRINTABLE:a", b"B:1", b""]


def test_sad_reading_one_huge_card_stops_when_cancelled():
    card = (b"BEGIN:VCARD\r\nFN:A\r\n" + b"TEL:+15555550342\r\n" * 200_000 + b"END:VCARD\r\n")
    asked = []

    def cancel():
        asked.append(1)
        return len(asked) > 1
    with pytest.raises(Cancelled):
        MB.parse_vcards(card, cancel=cancel)
    assert len(asked) == 2   # (at BEGIN:VCARD, then inside the card)
    (contact,) = MB.parse_vcards(card)
    assert len(contact.numbers) == MB.MAX_NUMBERS


# -- N-L13: an idle deadline, our own transfers only, a bounded MMS cache --------


def test_edge_a_slow_transfer_that_moves_is_not_cut(bus, opened, monkeypatch):
    monkeypatch.setattr(MB, "TRANSFER_IDLE_S", 0.4)
    t, address = opened()
    bus.obex("add_message", address=address, entry={
        "folder": "inbox", "body": "Lang " * 80, "sender_address": "+15555550350",
        "timestamp": 1_790_001_000_000})
    t.threads()
    (message,) = [m for m in t._messages.values() if not m.complete]
    bus.obex("slow_next", address=address, count=1, steps=6, step_s=0.2)   # (1.4 s in all)
    began = time.monotonic()
    whole = t.message(message)
    assert time.monotonic() - began > 1.0
    assert whole.complete and whole.body.startswith("Lang Lang")
    monkeypatch.setattr(MB, "TRANSFER_MAX_S", 0.5)   # (the cap still holds)
    bus.obex("slow_next", address=address, count=1, steps=6, step_s=0.2)
    with pytest.raises(MessagesError) as caught:
        t.message(message)
    assert "did not finish in time" in str(caught.value)


def test_sad_a_push_that_stalls_is_unknown_and_the_send_goes_on(bus, opened, monkeypatch):
    monkeypatch.setattr(MB, "TRANSFER_IDLE_S", 0.4)
    t, address = opened()
    bus.obex("hang_next", address=address, count=1)
    began = time.monotonic()
    result = t.send(("+15555550351", "+15555550352"), "Hallo", client_ref="r6")
    assert time.monotonic() - began < 5
    assert result.states == ("unknown", "sent")
    assert "may have been sent" in result.note
    assert len(bus.obex("cancelled")) >= 1


def test_edge_only_our_own_transfers_are_kept_and_not_after_they_ended(bus, opened):
    t, address = opened()
    t.send(("+15555550353", "+15555550354"), "Hallo")
    bus.obex("foreign_transfer", path="/org/bluez/obex/client/session999/transfer7",
             status="complete")
    assert wait_until(lambda: False, 0.8) is False   # (every late signal is read)
    assert dict(t._transfers) == {}
    assert len(t._finished) <= MB.MAX_TRANSFER_STATES


def test_edge_opened_mms_keep_their_data_only_up_to_a_bound(bus, opened, monkeypatch):
    monkeypatch.setattr(MB, "MAX_KEPT_MMS", 2)
    t, address = opened()
    pictures = [_png(bytes([65 + n])) for n in range(3)]
    for n, picture in enumerate(pictures):
        _add_mms(bus, address, picture, f"+1555555036{n}", 1_790_002_000_000 - n * 1000)
    t.threads()
    mms = sorted((m for m in t._messages.values() if m.kind == "mms"), key=lambda m: -m.date_ms)
    wholes = [t.message(m) for m in mms]
    kept = [t._messages[m.id].attachments[0].data for m in mms]
    assert kept == [b"", pictures[1], pictures[2]]
    bus.obex("clear_calls")
    assert t.attachment_data(mms[2], replace_data(wholes[2].attachments[0])) == pictures[2]
    assert bus.obex_calls("Get") == []   # (kept: not fetched again)
    assert t.attachment_data(mms[0], replace_data(wholes[0].attachments[0])) == pictures[0]
    assert len(bus.obex_calls("Get")) == 1
    monkeypatch.setattr(MB, "MAX_KEPT_BYTES", 1)   # (by bytes too)
    t.message(mms[1])
    assert all(not m.attachments or not m.attachments[0].data
               for m in t._messages.values() if m.kind == "mms")


# -- L11: a stop is said in the user's language ----------------------------------


def test_sad_a_stop_says_so_in_the_users_language(bus, opened):
    t, _address = opened()
    i18n.install("de")
    try:
        for stop in (lambda: MB.parse_vcards(_photo_card(TINY_PNG), cancel=lambda: True),
                     lambda: MB.parse_bmessage(_mms(_tiny_parts(2)), lambda: True),
                     lambda: t.threads(lambda: True)):
            with pytest.raises(Cancelled) as caught:
                stop()
            assert str(caught.value) == "Angehalten."
        text = str(MB.MapTransport._uncertain(
            i18n.tr("Stopped during the send."), "r", ("r:0", "r:1", "r:2"), ["sent", "unknown"]))
    finally:
        i18n.install("en")
    assert text == ("Während des Sendens angehalten. An das Telefon übergeben: 1 von 3. "
                    "1 von 3 wurden vielleicht gesendet – prüfe es auf dem Telefon. "
                    "Nicht gesendet: 1 von 3.")
    assert 'Cancelled("' not in Path(MB.__file__).read_text(encoding="utf-8")


# -- N-H6: no picture is decoded here --------------------------------------------


def test_edge_photos_and_pictures_pass_as_bytes_never_decoded_here():
    svg = b"<svg xmlns='http://www.w3.org/2000/svg' width='99999' height='99999'/>"
    card = ("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ada\r\nTEL:+15555550370\r\n"
            "PHOTO;ENCODING=b;TYPE=PNG:" + base64.b64encode(svg).decode() + "\r\nEND:VCARD\r\n")
    (contact,) = MB.parse_vcards(card.encode())
    assert contact.photo == svg   # (its declared PNG is not passed on: the window sniffs)
    assert not hasattr(contact, "mime")
    source = Path(MB.__file__).read_text(encoding="utf-8")
    assert "QtGui" not in source and "QImage" not in source and "QPixmap" not in source


def test_sad_a_bus_link_dropped_during_the_push_call_may_have_been_sent(bus, opened):
    """N4-L5: QtDBus fails a call that was on its way with Disconnected when
    the bus link drops - obexd may have queued the push: "?", not "not sent"."""
    t, address = opened()
    bus.obex("push_error", address=address, name="org.freedesktop.DBus.Error.Disconnected")
    result = t.send(("+15555550113",), "Secret one")
    assert [m.status for m in result.messages] == ["unknown"]
    assert "may have been sent" in result.note
