"""Messages, the core: the data model (parts, numbers, exports, the backup
format), the companion protocol's client, the ADB stream to the companion,
the companion and shell transports, and installing the companion - against
tests/fake_companion.py (the protocol of axross-android-companion's
docs/PROTOCOL.md), tests/fake_adbd.py and tests/fake_adb_server.py.

No test reaches a network or a phone. Every message text and number of the
fakes is fictional; a fixture reads every log record of the test and fails
it when a text or a number of a message was logged.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import os
import socket
import stat
import struct
import sys
import threading
import time
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import messages_model as M  # noqa: E402
from core import messages_protocol as P  # noqa: E402
from core import messages_transport as MT  # noqa: E402
from tests.fake_companion import FakePhone, SocketConn, SocketStream, frame_blob, frame_json, serve_pair  # noqa: E402

ADA = "+4915112340001"
BEN = "+4917612340002"
SECRET = "The door code is 4711, keep it to yourself"


@pytest.fixture(autouse=True)
def no_personal_data_logged(caplog):
    """Nothing of a message or a number reaches a log record."""
    caplog.set_level(logging.DEBUG)
    yield
    for record in caplog.records:
        text = record.getMessage() + " ".join(str(a) for a in (record.args or ()))
        for needle in (ADA, BEN, "15112340001", "door code", "Hello Ada", "Picnic"):
            assert needle not in text, f"{needle!r} was logged: {record.name}"


def phone_with_data() -> FakePhone:
    phone = FakePhone()
    phone.add_contact("Ada Lindqvist", ADA, photo=b"\x89PNG-ada")
    phone.add_contact("Ben Okafor", BEN)
    phone.add_sms(ADA, "Hello Ada")
    phone.add_sms(ADA, SECRET, box="sent", status="complete")
    phone.add_mms(ADA, "Picnic photo", [("image/png", "lake.png", b"PNG" * 100)])
    phone.add_sms(BEN, "Invoice paid", box="failed")
    return phone


def companion(phone: FakePhone, **kw):
    from core import messages_adb as MA

    kw.setdefault("start_service", phone.start_service)
    transport = MA.CompanionTransport(None, open_stream=lambda: serve_pair(phone), **kw)
    transport.open()
    return transport


def client_for(phone: FakePhone, **kw) -> P.CompanionClient:
    """A protocol client to *phone*, whose service was started with its token."""
    token = P.new_token()
    phone.start_service(token)
    return P.CompanionClient(lambda: serve_pair(phone), token=token, **kw)


def wait_for(predicate, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


# ---------------------------------------------------------------------------
# The model
# ---------------------------------------------------------------------------


def test_happy_gsm7_parts_are_160_then_153():
    assert M.segments("").segments == 0
    one = M.segments("a" * 160)
    assert (one.encoding, one.segments, one.left) == ("GSM-7", 1, 0)
    two = M.segments("a" * 161)
    assert (two.segments, two.per_segment, two.left) == (2, 153, 153 * 2 - 161)
    assert M.segments("a" * 306).segments == 2 and M.segments("a" * 307).segments == 3


def test_happy_extension_characters_count_twice():
    info = M.segments("€" * 80)
    assert info.encoding == "GSM-7" and info.units == 160 and info.segments == 1
    assert M.segments("€" * 81).segments == 2


def test_edge_an_escape_is_never_split_between_parts():
    # 152 plain septets and a euro (2): the euro goes to the second part whole
    info = M.segments("a" * 152 + "€" + "b" * 10)
    assert info.segments == 2 and info.units == 164
    assert info.left == 153 - 12


def test_happy_ucs2_parts_are_70_then_67_and_an_emoji_counts_twice():
    assert M.segments("Привет").encoding == "UCS-2"
    assert M.segments("ж" * 70).segments == 1 and M.segments("ж" * 71).segments == 2
    info = M.segments("😀" * 35)
    assert info.units == 70 and info.segments == 1 and info.wide == ("😀",)
    # a surrogate pair is not split: 66 units then the pair goes on
    assert M.segments("ж" * 66 + "😀" + "ж" * 5).segments == 2


def test_happy_numbers_match_with_and_without_the_country_code():
    assert M.number_key("+49 30 1234567") == M.number_key("030 1234567")
    assert M.number_key("Bank") == "bank"
    book = M.ContactBook([M.Contact("1", "Ada", (("+49 151 12340001", "mobile"),))])
    assert book.name_of("015112340001") == "Ada" and book.name_of("+4930999") == "+4930999"
    assert book.complete("ad") == [("Ada", "+49 151 12340001")]
    assert book.complete("1234") == [("Ada", "+49 151 12340001")]


def test_sad_a_name_cannot_reorder_the_window_but_emoji_stay():
    assert M.clean("Ada\u202eevil") == "Adaevil"
    family = "\U0001F468\u200d\U0001F469\u200d\U0001F467"
    assert M.clean(family) == family
    assert M.clean("line\nbreak") == "line break" and M.clean("a\nb", lines=True) == "a\nb"


def _conversation():
    thread = M.Thread("7", (ADA,), "x", 1)
    return [(thread, [M.Message("sms:1", "7", (ADA,), "<script>alert(1)</script>", 1_764_000_000_000),
                      M.Message("sms:2", "7", (ADA,), "=HYPERLINK(\"x\")", 1_764_000_060_000, "sent",
                                status="delivered")])]


def test_happy_exports_are_escaped_and_private(tmp_path):
    book = M.ContactBook([M.Contact("1", "Ada", ((ADA, ""),))])
    for kind in M.EXPORT_FORMATS:
        path = str(tmp_path / f"out{M.EXPORT_SUFFIX[kind]}")
        with M.private_file(path) as out:
            assert M.EXPORTERS[kind](out, _conversation(), book) == 2
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        text = Path(path).read_text(encoding="utf-8")
        assert "Ada" in text
        if kind == "html":
            assert "<script>" not in text and "&lt;script&gt;" in text
            assert "Content-Security-Policy" in text
        if kind == "csv":
            assert "'=HYPERLINK" in text   # no formula in a spreadsheet


def test_sad_a_failed_export_leaves_no_file(tmp_path):
    path = tmp_path / "half.txt"
    with pytest.raises(RuntimeError):
        with M.private_file(str(path)) as out:
            out.write("begun")
            raise RuntimeError("the phone went away")
    assert not path.exists() and not list(tmp_path.iterdir())


def test_happy_the_backup_is_the_protocols_json_lines(tmp_path):
    path = str(tmp_path / "b.jsonl")
    with M.private_file(path) as out:
        writer = M.BackupWriter(out, device={"model": "Pixel 7"}, app_version="0.1.0")
        writer.message(M.Message("sms:5", "3", (ADA,), "Hello Ada", 1_764_000_000_000, "sent",
                                 status="delivered"))
        writer.wire({"kind": "mms", "id": 9, "thread_id": 3, "date": 1_764_000_000_001,
                     "box": "inbox", "read": True, "addresses": [{"address": ADA, "role": "from"}],
                     "text": "pic", "parts": [{"part_id": 4, "mime": "image/png", "name": "a.png",
                                               "data": {"blob": 2, "size": 3, "mime": "image/png"}}]},
                    {2: b"PNG"})
        writer.close()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    lines = Path(path).read_text().splitlines()
    head = json.loads(lines[0])
    assert head["format"] == "axross-sms-backup" and head["version"] == 1
    assert json.loads(lines[1])["status"] == "complete"
    assert json.loads(lines[2])["parts"][0]["data"] == {"base64": base64.b64encode(b"PNG").decode(),
                                                         "mime": "image/png"}
    _head, messages = M.read_backup(path)
    assert [m.kind for m in messages] == ["sms", "mms"]
    assert messages[0].status == "delivered" and messages[1].attachments[0].data == b"PNG"


def test_sad_a_broken_backup_names_the_line_not_its_content(tmp_path):
    path = tmp_path / "b.jsonl"
    path.write_text(json.dumps({"format": "axross-sms-backup", "version": 1}) + "\n"
                    + json.dumps({"kind": "sms", "id": 1, "box": "inbox", "body": "ok"}) + "\n"
                    + "{\"secret\": \"" + SECRET + "\"\n")
    with pytest.raises(M.BackupError) as err:
        list(M.backup_items(str(path)))
    assert "Line 3" in str(err.value) and "door" not in str(err.value)
    other = tmp_path / "other.json"
    other.write_text("{\"format\": \"something else\"}\n")
    with pytest.raises(M.BackupError):
        M.read_backup_header(str(other))


def test_edge_the_thread_index_groups_and_orders():
    index = M.ThreadIndex()
    for n in range(5):
        index.add(M.Message(f"m{n}", "t1", (ADA,), f"text {n}", 1000 + n, read=n != 4))
    index.add(M.Message("x", "t2", (BEN,), "late", 5000, "sent"))
    threads = index.threads()
    assert [t.id for t in threads] == ["t2", "t1"]
    assert threads[1].unread == 1 and threads[1].count == 5 and threads[1].snippet == "text 4"
    assert index.members("t1")[0] == "m4"


# ---------------------------------------------------------------------------
# The protocol client
# ---------------------------------------------------------------------------


def test_happy_hello_then_pipelined_requests():
    phone = phone_with_data()
    client = client_for(phone, client_version="0.15.186")
    hello = client.connect()
    assert hello.protocol == 2 and "sms.send" in hello.capabilities
    assert phone.requests[0][1]["protocols"] == [2]
    assert [m for m, _p in phone.requests[:2]] == ["hello", "auth"]
    results = []
    threads = [threading.Thread(target=lambda: results.append(client.request("ping")))
               for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert len(results) == 20 and all("time" in r for r in results)
    client.close()


def test_sad_an_error_answer_keeps_its_code_and_not_the_request():
    phone = phone_with_data()
    phone.permissions["READ_SMS"] = False
    client = client_for(phone)
    client.connect()
    with pytest.raises(P.CompanionError) as err:
        client.request("threads.list", {"limit": 5})
    assert err.value.code == "permission_denied" and err.value.data["permission"] == "READ_SMS"
    client.close()


def test_sad_a_slow_companion_times_out_the_request_not_the_client():
    phone = phone_with_data()
    client = client_for(phone, request_timeout=0.3)
    client.connect()
    phone.delay = 0.8
    with pytest.raises(P.CompanionTimeout):
        client.request("ping")
    phone.delay = 0
    time.sleep(0.9)  # the late answer arrives and is dropped
    assert "time" in client.request("ping", timeout=5)
    client.close()


RAW_TOKEN = "cd" * 32


def _raw_companion(script):
    """A client stream to a fake that answers hello and then sends *script(conn)*."""
    client, server = socket.socketpair()
    conn = SocketConn(server)

    def read_one() -> dict:
        data = b""
        while len(data) < 5 or len(data) < 4 + struct.unpack(">I", data[:4])[0]:
            data += conn.recv(65536, 5)
        return json.loads(data[5:])

    def serve():
        hello = read_one()
        nonce = "ab" * 32
        conn.sendall(frame_json({"id": hello["id"], "ok": True, "result": {
            "protocol": 2, "capabilities": ["threads"],
            "auth": {"companion_nonce": nonce,
                     "proof": P.proof(RAW_TOKEN, "companion", hello["params"]["client_nonce"],
                                      nonce)}}}))
        auth = read_one()
        conn.sendall(frame_json({"id": auth["id"], "ok": True, "result": {}}))
        script(conn)
        time.sleep(5)   # (open until the test is done with it)

    threading.Thread(target=serve, daemon=True).start()
    return SocketStream(client)


@pytest.mark.parametrize("bad", [struct.pack(">IB", 17 * 1024 * 1024, 1),
                                 struct.pack(">IB", 3, 9) + b"xy",
                                 struct.pack(">IB", 4, 1) + b"[1]",
                                 struct.pack(">IB", 4, 1) + b"{x:"])
def test_sad_a_broken_frame_drops_the_stream(bad):
    states = []
    client = P.CompanionClient(token=RAW_TOKEN, open_stream=lambda: _raw_companion(lambda conn: (time.sleep(0.2),
                                                                     conn.sendall(bad))),
                               on_event=lambda name, data: states.append(data.get("state")),
                               reconnect=False)
    client.connect()
    assert wait_for(lambda: "lost" in states)
    assert not client.connected
    client.close()


def test_edge_a_blob_in_chunks_and_a_wrong_size():
    def script(conn):
        conn.sendall(frame_blob(7, b"abc", last=False) + frame_blob(7, b"def", last=True)
                     + frame_blob(8, b"xyz"))

    client = P.CompanionClient(token=RAW_TOKEN, open_stream=lambda: _raw_companion(script), reconnect=False)
    client.connect()
    assert wait_for(lambda: 8 in client._done_blobs, 3)
    assert client.take_blob({"blob": 7, "size": 6, "mime": "x"}) == b"abcdef"
    with pytest.raises(P.ProtocolError):
        client.take_blob({"blob": 8, "size": 5, "mime": "x"})
    with pytest.raises(P.ProtocolError):
        client.take_blob({"blob": 7, "size": 6, "mime": "x"})   # taken already
    client.close()


def test_happy_a_broken_connection_reconnects_and_subscribes_again():
    phone = phone_with_data()
    states = []
    client = client_for(phone, events=("message.received",),
                        on_event=lambda name, data: states.append((name, data)))
    client.connect()
    phone.drop_sessions()
    assert wait_for(lambda: ("state", {"state": "connected"}) in states, 10)
    assert [m for m, _p in phone.requests].count("subscribe") == 2
    phone.receive(ADA, "Hello Ada")
    assert wait_for(lambda: any(n == "message.received" for n, _d in states))
    client.close()


def test_sad_nothing_listening_is_connection_refused():
    def refuse():
        raise ConnectionRefusedError("nothing there")

    client = P.CompanionClient(refuse, token=P.new_token())
    with pytest.raises(ConnectionRefusedError):
        client.connect()


def test_sad_an_unknown_protocol_version_is_said():
    phone = phone_with_data()
    phone.refuse_hello = True
    client = client_for(phone, reconnect=False)
    with pytest.raises(P.CompanionError) as err:
        client.connect()
    assert err.value.code == "unsupported_protocol"


# ---------------------------------------------------------------------------
# The companion transport
# ---------------------------------------------------------------------------


def test_happy_capabilities_follow_the_hello():
    phone = phone_with_data()
    transport = companion(phone)
    assert {"read", "send", "contacts", "photos", "mms", "events", "sims", "search",
            "backup"} <= transport.capabilities
    assert "delete" not in transport.capabilities and "mark_read" not in transport.capabilities
    assert "restore" in transport.capabilities   # (the restore asks for the default itself)
    transport.close()
    phone.default_sms_app = True
    phone.permissions["SEND_SMS"] = False
    transport = companion(phone)
    assert {"delete", "mark_read", "restore"} <= transport.capabilities
    assert "send" not in transport.capabilities and "SEND_SMS" in transport.note
    transport.close()


def test_happy_threads_messages_contacts_parts():
    phone = phone_with_data()
    transport = companion(phone)
    threads = transport.threads()
    ada = next(t for t in threads if t.addresses == (ADA,))
    assert ada.count == 3 and ada.names == ("Ada Lindqvist",) and ada.has_mms
    page = transport.messages(ada)
    assert [m.kind for m in page.items] == ["mms", "sms", "sms"]
    assert page.items[1].status == "delivered" and page.items[1].outgoing
    mms = page.items[0]
    assert transport.attachment_data(mms, mms.attachments[0]) == b"PNG" * 100
    contacts = transport.contacts()
    assert [c.name for c in contacts] == ["Ada Lindqvist", "Ben Okafor"]
    assert transport.contact_photo(contacts[0]) == b"\x89PNG-ada"
    assert transport.contact_photo(contacts[1]) == b""
    assert [s.slot for s in transport.sims()] == [1, 2]
    assert [m.body for m in transport.search("hello")] == ["Hello Ada"]
    failed = next(t for t in threads if t.addresses == (BEN,))
    assert transport.messages(failed).items[0].status == "failed"
    transport.close()


def test_happy_send_to_two_with_states_and_the_sim():
    phone = phone_with_data()
    transport = companion(phone)
    events = []
    transport.set_event_sink(events.append)
    result = transport.send((ADA, "+49 176 1234 0002"), "Picnic on Sunday?", sim=2,
                            client_ref="picnic")
    assert result.idents == ("picnic:0", "picnic:1") and result.store == phone.store
    assert result.states == ("pending", "pending")
    assert phone.sent[0]["recipients"] == [ADA, BEN] and phone.sent[0]["sub_id"] == 2
    assert wait_for(lambda: sum(e.status == "delivered" for e in events) == 2)
    assert {e.ident for e in events if e.status == "sent"} == {"picnic:0", "picnic:1"}
    phone.fail_send = "no_service"
    transport.send((ADA,), "Picnic again")
    assert wait_for(lambda: any(e.status == "failed" and e.detail == "no_service" for e in events))
    transport.close()


def test_sad_more_recipients_than_the_companion_takes_are_refused_not_split():
    phone = phone_with_data()
    transport = companion(phone)
    with pytest.raises(MT.MessagesError) as err:
        transport.send(tuple(f"+4915112340{n:03d}" for n in range(11)), "Picnic")
    assert "at most 10" in str(err.value) and phone.sent == []
    with pytest.raises(MT.MessagesError) as err:
        transport.send((ADA,), "a" * 5000)   # 33 parts: the phone takes 30
    assert "30" in str(err.value) and phone.sent == []
    transport.close()


def test_sad_send_refuses_what_is_no_number_and_twice_the_same():
    transport = companion(phone_with_data())
    with pytest.raises(MT.MessagesError):
        transport.send(("Ada",), "x")
    with pytest.raises(MT.MessagesError):
        transport.send((ADA, ADA.replace("+49", "+49 ")), "x")
    with pytest.raises(MT.MessagesError):
        transport.send((ADA,), "x" * (M.MAX_TEXT + 1))
    transport.close()


def test_sad_read_only_refuses_every_change():
    transport = companion(phone_with_data())
    transport.set_read_only("production")
    assert "send" not in transport.capabilities and "read" in transport.capabilities
    with pytest.raises(MT.ReadOnly):
        transport.send((ADA,), "x")
    transport.close()


def test_happy_a_received_message_is_told():
    phone = phone_with_data()
    transport = companion(phone)
    events = []
    transport.set_event_sink(events.append)
    phone.receive(BEN, "Picnic is on")
    assert wait_for(lambda: any(e.kind == "received" for e in events))
    event = next(e for e in events if e.kind == "received")
    assert event.message.addresses == (BEN,) and not event.message.read
    transport.close()


def test_happy_backup_streams_sms_and_mms_with_their_data(tmp_path):
    phone = phone_with_data()
    transport = companion(phone)
    path = str(tmp_path / "backup.jsonl")
    seen = []
    with M.private_file(path) as out:
        writer = M.BackupWriter(out, device={"model": "Pixel 7"})
        count = transport.backup(writer, progress=lambda done, total: seen.append((done, total)))
    assert count == 4 and seen[-1] == (4, 4)
    _head, messages = M.read_backup(path)
    mms = next(m for m in messages if m.kind == "mms")
    assert mms.attachments[0].data == b"PNG" * 100
    transport.close()


def test_happy_restore_waits_for_the_phone_and_sends_sms_only(tmp_path):
    phone = phone_with_data()
    phone.default_sms_app = True
    transport = companion(phone)
    items = [M.to_wire(M.Message(f"sms:{n}", "1", (ADA,), f"old {n}", 1_700_000_000_000 + n),
                       n) for n in range(1, 1203)]
    items.append({"kind": "mms", "id": 5, "box": "inbox"})
    assert transport.restore(items, source="b.jsonl") == 1202
    assert len(phone.restored) == 1202
    phone.restore_answer = "denied"
    with pytest.raises(MT.MessagesError) as err:
        transport.restore(items)
    assert "said no" in str(err.value)
    transport.close()


def test_happy_as_the_default_sms_app_a_conversation_is_deleted_in_one_request():
    phone = phone_with_data()
    phone.default_sms_app = True
    transport = companion(phone)
    thread = next(t for t in transport.threads() if t.addresses == (ADA,))
    transport.delete_thread(thread)
    assert ("message.delete", {"thread_id": int(thread.id)}) in phone.requests
    assert all(t.addresses != (ADA,) or t.count == 0 for t in transport.threads())
    transport.close()


def test_sad_mark_read_without_being_the_default_sms_app():
    from core import messages_adb as MA

    phone = phone_with_data()
    transport = companion(phone)
    transport.capabilities = transport.capabilities | {"mark_read"}
    thread = transport.threads()[0]
    with pytest.raises(MT.MessagesError) as err:
        transport.mark_read(transport.messages(thread).items[:1], True)
    assert getattr(err.value, "code", "") == "not_default_sms_app"
    assert isinstance(MA.companion_error(P.CompanionTimeout("x")), MT.MessagesError)
    transport.close()


# ---------------------------------------------------------------------------
# Over ADB: the stream, two phones
# ---------------------------------------------------------------------------

adb = pytest.importorskip("core.adb_client")


@pytest.fixture()
def no_adb_server(monkeypatch, tmp_path):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    monkeypatch.setenv("ADB_SERVER_SOCKET", f"tcp:127.0.0.1:{port}")


def _adbd(tmp_path, name, phone):
    from tests.fake_adbd import FakeAdbd, make_device_tree

    root = str(tmp_path / name)
    make_device_tree(root)
    device = FakeAdbd(root)
    if phone is not None:
        device.abstract["axross-companion"] = phone.serve
    return device


def test_happy_two_phones_at_once_over_tcp_share_nothing(tmp_path, no_adb_server):
    from core import messages_adb as MA

    if not adb.ADB_SHELL_AVAILABLE:
        pytest.skip("adb-shell missing")
    one, two = phone_with_data(), FakePhone(model="Pixel 7")
    two.add_sms(BEN, "Only on the second phone")
    d1, d2 = _adbd(tmp_path, "one", one), _adbd(tmp_path, "two", two)
    sessions = [adb.AdbSession("127.0.0.1", d.port, adb_key_path=str(tmp_path / "key"),
                               transport_timeout=2) for d in (d1, d2)]
    try:
        transports = [MA.CompanionTransport(s, start_service=p.start_service)
                      for s, p in zip(sessions, (one, two))]
        for t in transports:
            t.open()
        assert transports[0].serial != transports[1].serial
        first = [t.addresses for t in transports[0].threads()]
        second = [t.addresses for t in transports[1].threads()]
        assert (ADA,) in first and second == [(BEN,)]
        time.sleep(2.5)   # quiet for longer than the session's transport time-out
        assert transports[1].messages(transports[1].threads()[0]).items[0].body == \
            "Only on the second phone"
        assert sessions[0].exec("echo hi").stdout.strip() == b"hi"   # the shell beside the stream
        for t in transports:
            t.close()
    finally:
        for s in sessions:
            s.close()
        d1.stop()
        d2.stop()


def test_sad_no_companion_listening_is_said_over_tcp_and_the_server(tmp_path, monkeypatch):
    from core import messages_adb as MA
    from tests.fake_adb_server import FakeAdbServer

    if not adb.ADB_SHELL_AVAILABLE:
        pytest.skip("adb-shell missing")
    device = _adbd(tmp_path, "dev", None)
    server = FakeAdbServer([("SERIAL1", "device", device, "usb:1-1 model:Pixel_7")])
    for key, value in server.env.items():
        monkeypatch.setenv(key, value)
    try:
        session = adb.AdbSession(usb=True, usb_serial="SERIAL1", adb_key_path=str(tmp_path / "k"))
        assert session._server_mode
        with pytest.raises(MA.CompanionMissing):
            MA.CompanionTransport(session).open()
        phone = phone_with_data()
        device.abstract["axross-companion"] = phone.serve
        transport = MA.CompanionTransport(session, start_service=phone.start_service)
        transport.open()
        assert transport.serial == "SERIAL1" and transport.threads()
        transport.close()
        session.close()
        monkeypatch.setenv("ADB_SERVER_SOCKET", "tcp:127.0.0.1:1")
        device.abstract.clear()
        direct = adb.AdbSession("127.0.0.1", device.port, adb_key_path=str(tmp_path / "k"))
        with pytest.raises(MA.CompanionMissing):
            MA.CompanionTransport(direct).open()
        direct.close()
    finally:
        server.stop()
        device.stop()


def test_happy_the_service_is_started_when_it_stopped(tmp_path, no_adb_server):
    from core import messages_adb as MA

    if not adb.ADB_SHELL_AVAILABLE:
        pytest.skip("adb-shell missing")
    phone = phone_with_data()
    device = _adbd(tmp_path, "dev", None)
    started = []

    def start(token):
        started.append(True)
        phone.start_service(token)
        device.abstract["axross-companion"] = phone.serve

    session = adb.AdbSession("127.0.0.1", device.port, adb_key_path=str(tmp_path / "k"))
    try:
        transport = MA.CompanionTransport(session, start_service=start)
        transport.open()
        assert started and transport.can("read")
        transport.close()
    finally:
        session.close()
        device.stop()


# ---------------------------------------------------------------------------
# The shell, without the companion
# ---------------------------------------------------------------------------

from tests.test_adb_device import FakeShell, IDENTITY  # noqa: E402

INDEX = ("Row: 0 _id=12, thread_id=3, address=+4915112340001, date=1764150000000, read=0, type=1\n"
         "Row: 1 _id=11, thread_id=3, address=+4915112340001, date=1764140000000, read=1, type=2\n"
         "Row: 2 _id=10, thread_id=4, address=Bank, Inc., date=1764130000000, read=1, type=1\n")


def _row(ident, thread, address, body, kind=1):
    return (f"Row: 0 _id={ident}, thread_id={thread}, date=1764150000000, date_sent=0, read=1, "
            f"type={kind}, address={address}, body={body}\n")


def shell_rules():
    return [IDENTITY,
            (r"--projection _id --where _id=0", "No result found.\n"),
            (r"--projection _id:thread_id:address:date:read:type", INDEX),
            (r"--where _id=12 ", _row(12, 3, ADA, "Hello Ada")),
            (r"--where _id=11 ", _row(11, 3, ADA, SECRET, 2)),
            (r"--where _id=10 ", _row(10, 4, "Bank, Inc.", "Your statement")),
            (r"am start", "Status: ok\n")]


def test_happy_the_shell_reads_conversations_and_opens_the_sms_app():
    from core import messages_adb as MA

    shell = FakeShell(shell_rules())
    transport = MA.ShellTransport(shell)
    transport.open()
    assert transport.capabilities == {"read", "compose"}
    threads = transport.threads()
    assert [t.id for t in threads] == ["3", "4"]
    assert threads[0].unread == 1 and threads[0].snippet == "Hello Ada"
    assert threads[1].addresses == ("Bank, Inc.",)
    page = transport.messages(threads[0])
    assert [m.body for m in page.items] == ["Hello Ada", SECRET] and page.cursor is None
    assert page.items[1].outgoing
    note = transport.compose(ADA, "Picnic?")
    assert "nothing has been sent" in note
    assert any("SENDTO" in c and "sms:+4915112340001" in c for c in shell.commands)
    with pytest.raises(MT.Unsupported):
        transport.send((ADA,), "x")


def test_sad_the_shell_may_not_read_the_store():
    from core import messages_adb as MA

    shell = FakeShell([(r"content query", "Error while accessing provider:sms\n"
                                          "java.lang.SecurityException: Permission Denial: READ_SMS\n")])
    transport = MA.ShellTransport(shell)
    transport.open()
    assert transport.capabilities == {"compose"} and "companion" in transport.note


# ---------------------------------------------------------------------------
# Installing the companion
# ---------------------------------------------------------------------------

from core import messages_companion as MC  # noqa: E402

COMPANION_DUMPSYS = """Packages:
  Package [io.github.c0decave.axross.companion] (1a2b):
    userId=10300
    versionCode=100 minSdk=26 targetSdk=34
    versionName=0.1.0
    requested permissions:
      android.permission.READ_SMS
    install permissions:
      android.permission.INTERNET: granted=true
    User 0: ceDataInode=1 installed=true
      runtime permissions:
        android.permission.READ_SMS: granted=true, flags=[ USER_SET ]
        android.permission.SEND_SMS: granted=false, flags=[ ]
        android.permission.RECEIVE_SMS: granted=true, flags=[ ]
        android.permission.READ_CONTACTS: granted=true, flags=[ ]
        android.permission.READ_PHONE_STATE: granted=true, flags=[ ]
        android.permission.POST_NOTIFICATIONS: granted=false, flags=[ ]
"""


def companion_rules(installed=True, sdk="34"):
    from tests.test_adb_device import getprops

    rules = [(r"getprop ro\.build\.version\.sdk", getprops({"ro.build.version.sdk": sdk}))]
    if installed:
        rules += [(r"^pm path io\.github\.c0decave\.axross\.companion$",
                   "package:/data/app/x/base.apk\n"),
                  (r"^dumpsys package io\.github\.c0decave\.axross\.companion$", COMPANION_DUMPSYS),
                  (r"pm list packages -d$", ""),
                  (r"^sha256sum ", f"{MC.COMPANION_APK_SHA256}  /data/app/x/base.apk\n")]
    rules += [(r"^pm path", ""), (r"^pm grant", ""), (r"am start-foreground-service", "Starting service\n")]
    return rules


def test_happy_the_companion_states():
    assert MC.probe(FakeShell(companion_rules(installed=False))).stage == "not-installed"
    state = MC.probe(FakeShell(companion_rules()))
    assert state.stage == "needs-permissions" and state.version == "0.1.0"
    assert state.missing == ("SEND_SMS", "POST_NOTIFICATIONS")
    old = MC.probe(FakeShell(companion_rules(sdk="30")))
    assert old.missing == ("SEND_SMS",)   # no POST_NOTIFICATIONS before Android 13
    assert MC.CompanionState(True, granted={p: True for p in MC.PERMISSIONS}, sdk=34).stage == "ready"


def test_happy_grant_and_start_say_the_right_commands():
    shell = FakeShell(companion_rules())
    state = MC.probe(shell)
    assert MC.grant(shell, state) == {"SEND_SMS": "", "POST_NOTIFICATIONS": ""}
    assert any(c.endswith("pm grant io.github.c0decave.axross.companion android.permission.SEND_SMS")
               for c in shell.commands)
    MC.start_service(shell)
    assert any("start-foreground-service -n io.github.c0decave.axross.companion/"
               "io.github.c0decave.axross.companion.CompanionService" in c for c in shell.commands)


def test_sad_a_refused_service_start_goes_through_the_shell_start_activity():
    shell = FakeShell([(r"start-foreground-service", "Error: Requires permission DUMP\n"),
                       (r"am start -n", "Starting: Intent { cmp=... }\n")])
    MC.start_service(shell, MC.DEBUG_PACKAGE)
    assert any(c.startswith("am start -n io.github.c0decave.axross.companion.debug/"
                            "io.github.c0decave.axross.companion.ShellStartActivity")
               for c in shell.commands)
    # (never the launcher's activity: any app may start that one - N-L3)
    assert not any("MainActivity" in c for c in shell.commands)
    refused = FakeShell([(r"am start", "Error: Activity not started\n")])
    with pytest.raises(MC.CompanionInstallError):
        MC.start_service(refused)


def _apk(path: Path, manifest: bool = True) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml" if manifest else "other.txt", b"\x03\x00manifest")
        archive.writestr("classes.dex", b"dex\n035\x00")
    return path


def test_sad_what_is_no_apk_is_not_installed(tmp_path):
    good = _apk(tmp_path / "c.apk")
    assert MC.check_apk(str(good)) == hashlib.sha256(good.read_bytes()).hexdigest()
    with pytest.raises(MC.CompanionInstallError):
        MC.check_apk(str(_apk(tmp_path / "d.apk", manifest=False)))
    (tmp_path / "e.apk").write_bytes(b"not a zip")
    with pytest.raises(MC.CompanionInstallError):
        MC.check_apk(str(tmp_path / "e.apk"))


class _Opener:
    """A urllib opener answering from a dict of URL -> bytes."""

    def __init__(self, answers):
        self.answers = answers
        self.asked = []

    def open(self, request, timeout=None):
        url = request.full_url
        self.asked.append(url)
        body = self.answers[url]
        response = io.BytesIO(body)
        response.headers = {"Content-Length": str(len(body))}
        response.__enter__ = lambda *a: response
        response.__exit__ = lambda *a: None
        return _Response(body)


class _Response(io.BytesIO):
    def __init__(self, body):
        super().__init__(body)
        self.headers = {"Content-Length": str(len(body))}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return None


def _release(apk: bytes, *, sums: str | None, digest: str | None):
    tag = f"v{MC.COMPANION_VERSION}"
    name = f"axross-android-companion-{MC.COMPANION_VERSION}.apk"
    base = f"https://github.com/c0decave/axross-android-companion/releases/download/{tag}/"
    assets = [{"name": name, "size": len(apk), "browser_download_url": base + name,
               **({"digest": "sha256:" + digest} if digest else {})}]
    answers = {base + name: apk}
    if sums is not None:
        assets.append({"name": "SHA256SUMS", "size": len(sums), "browser_download_url": base + "SHA256SUMS"})
        answers[base + "SHA256SUMS"] = sums.encode()
    answers[MC.RELEASE_URL] = json.dumps({"tag_name": tag, "assets": assets}).encode()
    return _Opener(answers)


@pytest.fixture()
def cache(tmp_path, monkeypatch):
    monkeypatch.setattr(MC, "cache_dir", lambda: tmp_path / "cache")
    return tmp_path / "cache"


@pytest.fixture()
def pin_to(monkeypatch):
    """Pin the fake APK the tests build (the real pin is the release's)."""
    def pin(apk: bytes) -> None:
        monkeypatch.setattr(MC, "COMPANION_APK_SHA256", hashlib.sha256(apk).hexdigest())
    return pin


def test_happy_the_pinned_release_is_asked_by_its_tag_never_latest():
    assert MC.RELEASE_URL.endswith(f"/releases/tags/v{MC.COMPANION_VERSION}")
    assert "latest" not in MC.RELEASE_URL
    assert len(MC.COMPANION_APK_SHA256) == 64 and int(MC.COMPANION_APK_SHA256, 16) >= 0


def test_sad_an_apk_other_than_the_pinned_one_is_refused(tmp_path, cache):
    """SHA256SUMS and GitHub agree on a different APK (a replaced release):
    the pin built into axross refuses it."""
    apk = _apk(tmp_path / "src.apk").read_bytes()
    digest = hashlib.sha256(apk).hexdigest()
    assert digest != MC.COMPANION_APK_SHA256
    with pytest.raises(MC.CompanionInstallError) as err:
        MC.download(opener=_release(apk, sums=f"{digest}  axross-android-companion-" + MC.COMPANION_VERSION + ".apk\n",
                                    digest=digest))
    assert "disagree" in str(err.value)
    assert not [p for p in cache.iterdir() if p.suffix == ".apk"] if cache.exists() else True


def test_happy_the_release_apk_is_downloaded_and_checked(tmp_path, cache, pin_to):
    apk = _apk(tmp_path / "src.apk").read_bytes()
    pin_to(apk)
    digest = hashlib.sha256(apk).hexdigest()
    opener = _release(apk, sums=f"{digest}  axross-android-companion-" + MC.COMPANION_VERSION + ".apk\n", digest=digest)
    path, release = MC.download(opener=opener)
    assert release.version == MC.COMPANION_VERSION and Path(path).read_bytes() == apk
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(cache).st_mode) == 0o700
    assert all(u.startswith("https://") for u in opener.asked)


@pytest.mark.parametrize("sums_ok,digest_ok,why", [(False, None, "disagree"),
                                                   (None, None, "no checksum"),
                                                   (True, False, "disagree")])
def test_sad_a_wrong_or_missing_checksum_is_refused(tmp_path, cache, pin_to, sums_ok, digest_ok,
                                                    why):
    apk = _apk(tmp_path / "src.apk").read_bytes()
    pin_to(apk)
    good = hashlib.sha256(apk).hexdigest()
    bad = hashlib.sha256(b"other").hexdigest()
    sums = None if sums_ok is None else f"{good if sums_ok else bad}  axross-android-companion-" + MC.COMPANION_VERSION + ".apk\n"
    digest = None if digest_ok is None else (good if digest_ok else bad)
    with pytest.raises(MC.CompanionInstallError) as err:
        MC.download(opener=_release(apk, sums=sums, digest=digest))
    assert why in str(err.value)
    assert not [p for p in cache.iterdir() if p.suffix == ".apk"] if cache.exists() else True


def test_sad_bytes_unlike_every_checksum_are_refused(tmp_path, cache, pin_to):
    """The pin, SHA256SUMS and GitHub agree, the bytes served do not."""
    apk = _apk(tmp_path / "src.apk").read_bytes()
    pin_to(apk)
    digest = hashlib.sha256(apk).hexdigest()
    opener = _release(apk, sums=f"{digest}  axross-android-companion-" + MC.COMPANION_VERSION + ".apk\n", digest=digest)
    url = next(u for u in opener.answers if u.endswith(".apk"))
    opener.answers[url] = apk[:-1] + bytes([apk[-1] ^ 1])
    with pytest.raises(MC.CompanionInstallError) as err:
        MC.download(opener=opener)
    assert "checksum is wrong" in str(err.value)
    assert not [p for p in cache.iterdir() if p.suffix == ".apk"] if cache.exists() else True


def test_happy_a_local_apk_setting_wins(tmp_path, monkeypatch):
    apk = _apk(tmp_path / "dev.apk")
    monkeypatch.setattr(MC, "local_apk", lambda: str(apk))
    assert MC.find_apk() == (str(apk), "setting")
