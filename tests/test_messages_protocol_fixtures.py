"""axross's companion client against the companion's own protocol fixtures.

axross-android-companion defines the protocol (its docs/PROTOCOL.md) and
ships what programs check against it: frames as bytes and scripted sessions
(its protocol/fixtures, read by the companion's JVM tests too). A copy lies
in tests/data/companion_protocol - copied again when the protocol changes,
so a change on either side fails here first.

* every frame case decodes to its object or blob, every broken one makes
  the reader give up (core.messages_protocol.FrameReader / parse_blob);
* every request check (fixtures/requests.json) is answered by the fake
  companion as by the real one, and axross refuses an sms.send before it
  goes out exactly where the companion would (core.messages_adb.check_send);
* each session that a client can take part in (backup, browse, restore,
  send, subscribe) is replayed: a scripted companion answers exactly what
  the fixture's companion sends - its blobs before the JSON that names
  them, its events after - while core.messages_protocol.CompanionClient
  asks what the fixture's client asks. The client must hand back the
  phone's answers, raise the error codes, tell the events in order and
  give the blobs' bytes.
"""

from __future__ import annotations

import json
import socket
import struct
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import messages_protocol as P  # noqa: E402
from tests.fake_companion import SocketConn, SocketStream  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "companion_protocol"
FRAMES = json.loads((DATA / "frames.json").read_text(encoding="utf-8"))["frames"]
REQUESTS = json.loads((DATA / "requests.json").read_text(encoding="utf-8"))["cases"]
REPLAYED = ("backup", "browse", "restore", "send", "send_duplicate", "subscribe",
            # revision 1 (companion 0.1.2)
            "hello_revision", "send_events_ref", "send_duplicate_across_runs",
            "status_earlier_run", "backup_window", "backup_ack_errors",
            # revision 2 (companion 0.1.3)
            "status_dropped_clock_jump", "status_dropped_before_session",
            # revision 5 (companion 0.3.0): a method axross does not ask for,
            # replayed as any request
            "telephony")
#: The methods of revisions 3 to 5 (companion 0.2.0 to 0.3.0) axross never
#: asks for - the screen stream and input (axross-android-buddy's), the
#: radio's state, the message counts, the chat copy, the call log: additions
#: a client of revision 2 ignores (the companion's docs/PROTOCOL.md, section
#: 10). The fake companion does not model them, so their request checks are
#: not compared; that axross sends none of them is checked below.
NOT_ASKED = frozenset({
    "screen.prepare", "screen.start", "screen.stop", "screen.keyframe",               # revision 3
    "input.tap", "input.long_press", "input.swipe", "input.global", "input.text",
    "clipboard.set",
    "telephony.info", "messages.stats", "chats.list", "chats.clear", "calls.list",    # revision 5
})
CHECKED = [c for c in REQUESTS if c["method"] not in NOT_ASKED]
#: Sessions whose client pipelines its requests (answers come out of order).
PIPELINED = ("status_not_found", "status_pending")


@pytest.mark.parametrize("case", FRAMES, ids=[f["name"] for f in FRAMES])
def test_happy_every_frame_of_the_fixtures_decodes_or_breaks(case):
    reader = P.FrameReader()
    reader.feed(bytes.fromhex(case["hex"]))
    if "error" in case:
        with pytest.raises(P.ProtocolError):
            for kind, payload in reader.frames():
                if kind == P.KIND_BLOB:
                    P.parse_blob(payload)
                else:
                    json.loads(payload)
            # a frame cut off by the end of the stream: the reader holds
            # an incomplete one, which the client takes as a broken stream
            if reader._buf:
                raise P.ProtocolError("the stream ended inside a frame")
        return
    frames = list(reader.frames())
    assert len(frames) == 1 and not reader._buf
    kind, payload = frames[0]
    if case["kind"] == "json":
        assert kind == P.KIND_JSON and json.loads(payload.decode("utf-8")) == case["json"]
        # what the client writes decodes to the same object
        again = P.FrameReader()
        again.feed(P.encode_json(case["json"]))
        assert json.loads(next(again.frames())[1]) == case["json"]
    else:
        blob, flags, data = P.parse_blob(payload)
        assert kind == P.KIND_BLOB and blob == case["blob"]
        assert bool(flags & P.FLAG_LAST) == case["last"] and data == bytes.fromhex(case["data_hex"])


def _replace_ids(value, ids: dict):
    if isinstance(value, dict):
        return {k: (ids.get(v, v) if k == "id" and isinstance(v, int) else _replace_ids(v, ids))
                for k, v in value.items()}
    if isinstance(value, list):
        return [_replace_ids(v, ids) for v in value]
    return value


def _frame_json(obj) -> bytes:
    payload = json.dumps(obj).encode()
    return struct.pack(">IB", len(payload) + 1, 1) + payload


def _frame_blob(blob: int, data: bytes) -> bytes:
    body = struct.pack(">IB", blob, 1) + data
    return struct.pack(">IB", len(body) + 1, 2) + body


class Replay:
    """The fixture's companion: for each client frame, the companion frames
    the fixture has after it (ids mapped to the client's, "=phone" filled
    with the phone's answer for that method)."""

    def __init__(self, session: dict) -> None:
        self.session = session
        self.answers = {m: list(a) for m, a in session["phone"].get("answers", {}).items()}
        self.received: list[dict] = []
        self.errors: list[str] = []
        client, server = socket.socketpair()
        self.stream = SocketStream(client)
        self.conn = SocketConn(server)
        threading.Thread(target=self._run, daemon=True).start()

    def _read(self) -> dict:
        buf = b""
        while len(buf) < 5:
            buf += self.conn.recv(5 - len(buf), 10)
        length = struct.unpack(">I", buf[:4])[0]
        payload = buf[5:]
        while len(payload) < length - 1:
            payload += self.conn.recv(length - 1 - len(payload), 10)
        return json.loads(payload)

    def _run(self) -> None:
        ids: dict[int, int] = {}
        methods: dict[int, str] = {}      # (an answer's method by its id: pipelined)
        method = None
        token = self.session["phone"]["token"]
        client_nonce = companion_nonce = ""
        try:
            for step in self.session["steps"]:
                kind, value = next(iter(step.items()))
                if kind == "client":
                    got = self._read()
                    self.received.append(got)
                    if got.get("method") != value.get("method"):
                        self.errors.append(f"asked {got.get('method')} for {value.get('method')}")
                    ids[value["id"]] = got["id"]
                    method = methods[value["id"]] = value["method"]
                    if method == "hello":
                        client_nonce = got["params"]["client_nonce"]
                        if got["params"]["token_id"] != P.token_id(token):
                            self.errors.append("the hello names another token")
                    elif method == "auth" and got["params"]["proof"] != P.proof(
                            token, "client", companion_nonce, client_nonce):
                        self.errors.append("the client's proof is wrong")
                elif kind == "companion":
                    frame = _replace_ids(value, ids)
                    auth = (frame.get("result") or {}).get("auth") \
                        if isinstance(frame.get("result"), dict) else None
                    if isinstance(auth, dict):
                        # the companion's proof, made from the token as the real one does
                        companion_nonce = P.new_token()
                        frame["result"] = dict(frame["result"], auth={
                            "companion_nonce": companion_nonce,
                            "proof": P.proof(token, "companion", client_nonce, companion_nonce)})
                    if frame.get("result") == "=phone":
                        queue = self.answers[methods.get(value.get("id"), method)]
                        while "result" not in queue[0]:
                            queue.pop(0)    # (an error answer the fixture writes out itself)
                        answer = queue.pop(0)
                        result = dict(answer["result"])
                        blob = answer.get("blob")
                        if blob:
                            data = bytes.fromhex(blob["hex"])
                            self.conn.sendall(_frame_blob(1000 + len(self.received), data))
                            result[blob["key"]] = {"blob": 1000 + len(self.received),
                                                   "size": len(data), "mime": blob["mime"]}
                        frame["result"] = result
                    self.conn.sendall(_frame_json(frame))
                elif kind == "companion_blob":
                    self.conn.sendall(_frame_blob(value["blob"], bytes.fromhex(value["hex"])))
                elif kind == "companion_closes":
                    self.conn.close()
                    return
        except Exception as exc:  # noqa: BLE001 - said by the test
            self.errors.append(f"{type(exc).__name__}: {exc}")


@pytest.mark.parametrize("name", REPLAYED)
def test_happy_the_client_takes_part_in_the_fixture_sessions(name):
    session = json.loads((DATA / "sessions" / f"{name}.json").read_text(encoding="utf-8"))
    replay = Replay(session)
    events: list[tuple[str, dict]] = []
    client = P.CompanionClient(lambda: replay.stream, token=session["phone"]["token"],
                               client_version="0.15.186",
                               on_event=lambda n, d: events.append((n, d)), reconnect=False)
    hello = client.connect()
    assert hello.protocol == 2 and hello.package == "io.github.c0decave.axross.companion"
    steps = session["steps"]
    expected_events = []
    blobs_named: list[dict] = []
    for n, step in enumerate(steps):
        if "companion" in step and "event" in step["companion"]:
            expected_events.append(step["companion"]["event"])
        if "client" not in step or step["client"]["method"] in ("hello", "auth"):
            continue
        request = step["client"]
        answer = next((s["companion"] for s in steps[n + 1:] if "companion" in s
                       and s["companion"].get("id") == request["id"]), None)
        try:
            result = client.request(request["method"], request.get("params"), timeout=10)
        except P.CompanionError as exc:
            assert answer is not None and answer.get("ok") is False, request["method"]
            assert exc.code == answer["error"]["code"]
            continue
        assert answer is not None and answer.get("ok") is True, request["method"]
        for value in result.values():
            if isinstance(value, dict) and "blob" in value:
                blobs_named.append(value)
        for item in result.get("parts", []) or []:
            if isinstance(item, dict) and isinstance(item.get("data"), dict):
                blobs_named.append(item["data"])
    for ref in blobs_named:
        data = client.take_blob(ref)
        assert len(data) == ref["size"]
    import time

    deadline = time.monotonic() + 5
    while len(events) < len(expected_events) and time.monotonic() < deadline:
        time.sleep(0.01)
    assert [n for n, _d in events] == expected_events
    assert replay.errors == []
    client.close()


@pytest.mark.parametrize("name", PIPELINED)
def test_happy_the_client_takes_part_in_the_pipelined_fixture_sessions(name):
    """Requests in flight together, as the fixture's client sends them: each
    is answered as the companion answers it, in the companion's order."""
    import time

    session = json.loads((DATA / "sessions" / f"{name}.json").read_text(encoding="utf-8"))
    replay = Replay(session)
    client = P.CompanionClient(lambda: replay.stream, token=session["phone"]["token"],
                               client_version="0.15.186", reconnect=False)
    hello = client.connect()
    assert hello.revision == 2 and hello.sends_store and hello.sends_keep_ms == 86_400_000
    assert hello.sends_next_id >= 1 and 0 <= hello.sends_dropped_through < hello.sends_next_id
    steps = session["steps"]
    outcomes: dict[int, object] = {}
    threads = []
    for n, step in enumerate(steps):
        if "client" not in step or step["client"]["method"] in ("hello", "auth"):
            continue
        request = step["client"]
        seen = len(replay.received)

        def ask(request=request):
            try:
                outcomes[request["id"]] = client.request(request["method"],
                                                         request.get("params"), timeout=10)
            except P.CompanionError as exc:
                outcomes[request["id"]] = exc
        thread = threading.Thread(target=ask, daemon=True)
        thread.start()
        threads.append(thread)
        deadline = time.monotonic() + 5
        while len(replay.received) <= seen and time.monotonic() < deadline:
            time.sleep(0.005)       # (written before the next one, in the fixture's order)
        if not any("client" in s for s in steps[n + 1:n + 2]):
            for earlier in threads:
                earlier.join(10)
    for thread in threads:
        thread.join(10)
    for step in steps:
        answer = step.get("companion")
        if not answer or answer.get("id") in (None, 1, 2):
            continue
        got = outcomes.get(answer["id"])
        if answer.get("ok"):
            assert isinstance(got, dict), (answer["id"], got)
            if isinstance(answer.get("result"), dict):
                assert got.get("pending") is answer["result"].get("pending") or \
                    "pending" not in answer["result"]
        else:
            assert isinstance(got, P.CompanionError) and got.code == answer["error"]["code"]
    assert replay.errors == []
    client.close()


def test_happy_the_store_is_told_and_a_not_found_is_believed_only_on_proof():
    from core import messages_adb as MA
    from core import messages_model as M

    session = json.loads((DATA / "sessions" / "hello_revision.json").read_text(encoding="utf-8"))
    replay = Replay(session)
    transport = MA.CompanionTransport(None, open_stream=lambda: replay.stream)
    transport.client = P.CompanionClient(lambda: replay.stream, token=session["phone"]["token"],
                                         reconnect=False)
    transport.hello = transport.client.connect()
    store = session["phone"]["hello"]["sends"]["store"]
    assert transport.store == store and transport.outbox_key == f"companion:{store}"
    proves = transport.not_found_proves
    assert proves(store, 50, {"store": store, "dropped_through": 49})
    assert not proves(store, 50, {"store": store, "dropped_through": 50})     # it may be dropped
    assert not proves(store, 50, {"store": "0" * 32, "dropped_through": 0})   # another store
    assert not proves("0" * 32, 50, {"store": store, "dropped_through": 0})
    assert not proves(store, 0, {"store": store, "dropped_through": 0})       # no floor
    assert not proves(store, 50, {})                                          # revision 1
    transport.client.close()


def test_happy_axross_asks_for_no_method_it_does_not_check():
    """Every method axross's companion client sends is one whose request
    checks the fake companion answers as the real one; the methods left out
    (NOT_ASKED) are never sent by axross."""
    import re

    root = Path(__file__).resolve().parent.parent / "core"
    sent = set()
    for path in root.glob("messages_*.py"):
        sent |= set(re.findall(r'(?:_call|request|_request_now)\(\s*"([a-z_.]+)"',
                               path.read_text(encoding="utf-8")))
    assert sent and "threads.list" in sent and "sms.send" in sent
    assert not sent & NOT_ASKED
    assert sent <= {c["method"] for c in CHECKED}
    assert NOT_ASKED <= {c["method"] for c in REQUESTS}   # (the fixtures' own names)


@pytest.mark.parametrize("case", CHECKED, ids=[c["name"] for c in CHECKED])
def test_happy_the_fake_companion_checks_requests_as_the_companion(case):
    from tests.fake_companion import check

    got = check(case["method"], case["params"])
    if case["expect"] == "ok":
        assert got is None
    else:
        assert got is not None and got[0] == case["expect"]
        if "field" in case:
            assert got[1] == case["field"]


SENDS = [c for c in REQUESTS if c["method"] == "sms.send"]


@pytest.mark.parametrize("case", SENDS, ids=[c["name"] for c in SENDS])
def test_happy_axross_refuses_a_send_where_the_companion_would(case):
    from core import messages_adb as MA
    from core.messages_model import SendRefused as MessagesError

    params = case["params"]
    # (axross makes every client_ref itself - a UUID: never a malformed one)
    refused = case["expect"] != "ok" and case.get("field") not in ("sub_id", "delivery_report",
                                                                   "client_ref")
    recipients, text = params.get("recipients"), params.get("text")
    if not isinstance(recipients, list) or not isinstance(text, str):
        assert refused   # (axross never builds such a request)
        return
    try:
        MA.check_send(recipients, text, max_parts=None)
    except MessagesError as exc:
        assert refused, f"refused what the companion takes: {exc}"
        for value in recipients:
            assert str(value) not in str(exc) or not str(value).strip()
        return
    assert not refused, "sent what the companion refuses"


def test_sad_a_token_the_fixtures_companion_does_not_know_is_refused():
    # (the companion's unknown_token.json, renamed: *_token.json is ignored here)
    session = json.loads((DATA / "sessions" / "token_unknown.json").read_text(encoding="utf-8"))
    replay = Replay(session)
    client = P.CompanionClient(lambda: replay.stream, token=session["phone"]["token"],
                               reconnect=False)
    with pytest.raises(P.CompanionError) as err:
        client.connect()
    assert err.value.code == "unknown_token"
    client.close()


def test_sad_a_companion_without_the_proof_is_an_impostor():
    session = json.loads((DATA / "sessions" / "send.json").read_text(encoding="utf-8"))
    replay = Replay(session)
    client = P.CompanionClient(lambda: replay.stream, token=P.new_token(), reconnect=False)
    with pytest.raises(P.CompanionImpostor):
        client.connect()
    assert [r.get("method") for r in replay.received] == ["hello"]   # no auth went out
    client.close()


@pytest.mark.parametrize("name, proves", [("status_dropped_clock_jump", False),
                                          ("status_dropped_before_session", True)])
def test_happy_a_not_found_proves_not_sent_only_below_the_sessions_floor(name, proves):
    """N3-M3, on the companion's own fixtures: after its clock jumped, its
    not_found names a dropped id at or past the session's floor - "unknown";
    a send dropped before the session leaves the floor above it - "not sent"."""
    from core import messages_adb as MA

    session = json.loads((DATA / "sessions" / f"{name}.json").read_text(encoding="utf-8"))
    sends = session["phone"]["hello"]["sends"]
    floor, store = sends["next_id"], sends["store"]
    data = next(s["companion"]["error"]["data"] for s in session["steps"]
                if "companion" in s and isinstance(s["companion"].get("error"), dict)
                and s["companion"]["error"].get("code") == "not_found")
    assert MA.CompanionTransport.not_found_proves(store, floor, data) is proves
