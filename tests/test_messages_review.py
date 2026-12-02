"""Messages: what the release review of 0.15.186 found (H1-H8, M1-M9, L1-L12 of
its report), each held by a test that failed before its fix.

The fake companion (tests/fake_companion.py) plays the timing of a real phone
here: answers concurrently and out of order, a slow method beside fast ones,
a send's events right behind its answer, a connection accepted and closed at
once, a handshake that fails or is an impostor's, a send done and its answer
lost.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import struct
import sys
import threading
import time
import tracemalloc
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets")

from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from core import messages_adb as MA  # noqa: E402
from core import messages_companion as MC  # noqa: E402
from core import messages_model as M  # noqa: E402
from core import messages_protocol as P  # noqa: E402
from core import messages_transport as MT  # noqa: E402
from tests.fake_companion import FakePhone, serve_pair  # noqa: E402
from ui import messages_window as W  # noqa: E402

APP = QApplication.instance() or QApplication([])
ADA = "+4915112340001"
BEN = "+4917612340002"
CLEO = "+4916012340003"
TARGET = MT.PhoneTarget("adb", "adb:REVIEW", "Review phone")


def pump(seconds: float = 0.05) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        time.sleep(0.005)
    APP.processEvents()


def wait_for(condition, seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if condition():
            return True
        time.sleep(0.01)
    APP.processEvents()
    return bool(condition())


def make_phone() -> FakePhone:
    phone = FakePhone()
    phone.add_contact("Ada Lindqvist", ADA, photo=b"x")
    phone.add_contact("Ben Okafor", BEN, photo=b"y")
    phone.add_sms(ADA, "Hello Ada")
    phone.add_sms(BEN, "Invoice paid")
    return phone


def transport_for(phone: FakePhone, **kw) -> MA.CompanionTransport:
    transport = MA.CompanionTransport(None, open_stream=lambda: serve_pair(phone),
                                      start_service=phone.start_service, **kw)
    transport.open()
    return transport


class Notes(W.Notifier):
    def notify(self, summary, body):
        self.sent.append((summary, body))


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch, caplog):
    from core import open_limits as OL

    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    caplog.set_level(logging.DEBUG)
    # (what earlier tests of this worker left - windows, thousands of sends -
    # collected now, never inside a test's measure: a full collection of it
    # was a "turn" of 0.23 s in the suite, 0.03 s alone)
    from tests import markdown_heartbeat as HB

    HB.settle_collector()
    yield
    for window in list(W._WINDOWS.values()):
        window.close()
    pump(0.05)
    for record in caplog.records:
        text = record.getMessage()
        for needle in (ADA, BEN, CLEO, "Hello Ada", "please do not send", "Picnic"):
            assert needle not in text, f"{needle!r} was logged by {record.name}"


def open_window(phone: FakePhone, target=TARGET) -> W.MessagesWindow:
    def factory(target_, cancel, fallback=False):
        transport = MA.CompanionTransport(None, open_stream=lambda: serve_pair(phone),
                                          start_service=phone.start_service)
        reason = W.read_only_reason(target_)
        if reason:
            transport.set_read_only(reason)
        transport.open(cancel)
        return transport

    window = W.MessagesWindow(target, phones=lambda cancel: [target], transport_factory=factory,
                              notifier=Notes())
    window.resize(1000, 700)
    window.show()
    assert wait_for(lambda: window.stage == "connected" and window.threads_model.rowCount() >= 2)
    wait_for(lambda: len(window.book.contacts) >= len(phone.contacts), 5)   # (they may follow)
    return window


def select(window, address):
    row = next(n for n, t in enumerate(window.threads_model.shown) if t.addresses == (address,))
    window.thread_list.setCurrentIndex(window.threads_model.index(row))
    assert wait_for(lambda: window.chat_model.rowCount() > 0)


def bubble_states(window):
    return [m.status for m in window.chat_model.items if m.id.startswith("pending:")]


@pytest.fixture()
def answers(monkeypatch):
    asked = []

    def question(_parent, title, text, *_a, **_k):
        asked.append((title, text))
        return QMessageBox.StandardButton.Yes

    monkeypatch.setattr(QMessageBox, "question", staticmethod(question))
    monkeypatch.setattr(QMessageBox, "warning", staticmethod(lambda *a, **k: asked.append(a[1:3])))
    monkeypatch.setattr(QMessageBox, "information",
                        staticmethod(lambda *a, **k: asked.append(a[1:3])))
    return asked


# ---------------------------------------------------------------------------
# H1 - a stopped send never goes out; photos never queue in front of a send
# ---------------------------------------------------------------------------

def test_sad_h1_a_send_stopped_before_it_began_never_reaches_the_phone(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    phone.method_delay["sms.send"] = 1.0
    window.compose.text.setPlainText("first")
    window.send()
    assert wait_for(lambda: any(m == "sms.send" for m, _p in phone.requests), 5)
    window.compose.text.setPlainText("please do not send this")
    window.send()                     # waits behind the first in the send lane
    window.worker.cancel_all()        # Stop
    window.close()                    # and the window closed
    pump(2.5)
    texts = [s["text"] for s in phone.sent]
    assert "please do not send this" not in texts


def test_sad_h1_a_request_cancelled_before_it_is_written_is_not_written():
    phone = make_phone()
    transport = transport_for(phone)
    before = len(phone.requests)
    with pytest.raises(MT.Cancelled):
        transport.send((ADA,), "please do not send this", cancel=lambda: True)
    pump(0.3)
    assert len(phone.requests) == before and phone.sent == []
    transport.close()


def test_edge_h1_stop_while_on_the_wire_says_it_may_have_gone(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    phone.method_delay["sms.send"] = 0.8
    window.compose.text.setPlainText("Picnic?")
    window.send()
    assert wait_for(lambda: any(m == "sms.send" for m, _p in phone.requests), 5)
    window.worker.cancel_all()
    assert wait_for(lambda: bubble_states(window) and bubble_states(window)[0] != "pending", 5)
    assert bubble_states(window) == ["unknown"]     # never "sending…" for ever


def test_happy_h1_slow_photos_never_hold_a_send_back(answers):
    phone = make_phone()
    window = open_window(phone)
    phone.method_delay["contacts.photo"] = 3.0
    for contact in window.book.contacts:
        window._want_photo(contact)
    window.worker.run(lambda cancel: time.sleep(2.5), quiet=True)
    window.worker.run(lambda cancel: time.sleep(2.5), quiet=True)
    select(window, ADA)
    window.compose.text.setPlainText("Picnic now")
    started = time.monotonic()
    window.send()
    assert wait_for(lambda: phone.sent, 10)
    assert time.monotonic() - started < 2.0


# ---------------------------------------------------------------------------
# H2 - a lost answer is "may have been sent", asked for, never sent twice
# ---------------------------------------------------------------------------

def test_sad_h2_a_lost_answer_is_uncertain_and_its_ref_is_not_sent_twice():
    phone = make_phone()
    transport = transport_for(phone)
    phone.drop_before_answer.add("sms.send")
    with pytest.raises(MA.SendUncertain) as err:
        transport.send((ADA,), "Picnic once")
    ref = err.value.ref
    assert len(phone.sent) == 1
    phone.drop_before_answer.clear()
    assert wait_for(lambda: transport.client.connected, 10)
    states = transport.send_status(ref)
    assert states and states[0][1] in ("sent", "delivered")
    again = transport.send((ADA,), "Picnic once", client_ref=ref)
    assert again.duplicate and len(phone.sent) == 1
    assert transport.send_status("never-sent-ref", store=phone.store,
                                 floor=transport.send_floor) is None
    transport.close()


def test_sad_h2_a_companion_that_lost_its_store_forgot_the_send_and_says_unknown():
    phone = make_phone()
    transport = transport_for(phone)
    phone.drop_before_answer.add("sms.send")
    with pytest.raises(MA.SendUncertain) as err:
        transport.send((ADA,), "Picnic once")
    phone.drop_before_answer.clear()
    phone.wipe_store()             # its app data cleared: its sends forgotten
    assert wait_for(lambda: transport.client.connected, 20)
    assert transport.tokens_given == 2          # the token given again
    # not_found now cannot mean "not sent": another store
    assert transport.send_status(err.value.ref, store=err.value.store,
                                 floor=err.value.floor) == "unknown"
    # a send the store at hand never got is "not sent"
    assert transport.send_status("never-sent", store=phone.store,
                                 floor=transport.send_floor) is None
    transport.close()


def test_happy_h8_a_token_pushed_out_is_given_once_more():
    phone = make_phone()
    pushes = []

    def start(token):
        pushes.append(token)
        phone.start_service(token)
        if len(pushes) == 1:
            phone.tokens.clear()         # (another start of the service pushed it out)

    transport = MA.CompanionTransport(None, open_stream=lambda: serve_pair(phone),
                                      start_service=start)
    transport.open()
    assert len(pushes) == 2 and transport.can("read")
    transport.close()


def test_happy_h2_the_window_asks_the_phone_after_a_lost_answer(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    phone.drop_before_answer.add("sms.send")
    window.compose.text.setPlainText("Picnic once")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["unknown"], 10)
    assert not any("not sent" in str(a).lower() for a in answers)
    phone.drop_before_answer.clear()
    assert wait_for(lambda: bubble_states(window) in (["sent"], ["delivered"]), 15)
    assert any(m == "sms.status" for m, _p in phone.requests)
    assert len(phone.sent) == 1


def test_sad_h2_send_again_of_a_forgotten_send_asks_first(monkeypatch):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    asked = []
    monkeypatch.setattr(QMessageBox, "warning", staticmethod(lambda *a, **k: None))
    monkeypatch.setattr(QMessageBox, "question", staticmethod(
        lambda *a, **k: asked.append(a[2]) or QMessageBox.StandardButton.No))
    phone.drop_before_answer.add("sms.send")
    window.compose.text.setPlainText("Picnic once")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["unknown"], 10)
    phone.drop_before_answer.clear()
    phone.wipe_store()
    assert wait_for(lambda: any(j.forgotten for j in window._sends.values()), 20)
    assert bubble_states(window) == ["unknown"]          # never "not sent"
    bubble = next(m for m in window.chat_model.items if m.id.startswith("pending:"))
    window.send_again(bubble)
    pump(0.3)
    assert asked and "may have been sent" in asked[-1] and len(phone.sent) == 1


# ---------------------------------------------------------------------------
# H3 - Send Again asks as every send to several does, never for an MMS
# ---------------------------------------------------------------------------

def test_sad_h3_send_again_to_several_asks_and_no_means_nothing_goes(monkeypatch):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    asked = []
    monkeypatch.setattr(QMessageBox, "question", staticmethod(
        lambda *a, **k: asked.append(a[2]) or QMessageBox.StandardButton.No))
    group = M.Message("sms:99", window.thread.id, (ADA, BEN, CLEO), "Picnic", M.now_ms(),
                      "failed", True, "failed")
    window.send_again(group)
    pump(0.3)
    assert asked and "3 recipients" in asked[0] and phone.sent == []
    mms = M.Message("mms:98", window.thread.id, (ADA, BEN), "pic", M.now_ms(), "failed", True,
                    "failed", kind="mms", attachments=(M.Attachment("1", "image/png"),))
    window.send_again(mms)
    pump(0.2)
    assert phone.sent == [] and len(asked) == 1


# ---------------------------------------------------------------------------
# H4 - one reconnect loop, "connected" only after a whole handshake
# ---------------------------------------------------------------------------

def _loops() -> int:
    return sum(1 for t in threading.enumerate() if t.name == "companion-reconnect")


def test_sad_h4_a_companion_that_closes_at_once_never_multiplies_the_loops():
    phone = make_phone()
    states = []
    token = P.new_token()
    phone.start_service(token)
    client = P.CompanionClient(lambda: serve_pair(phone), token=token,
                               on_event=lambda n, d: states.append(d.get("state")))
    client.connect()
    phone.close_on_accept = True
    phone.drop_sessions()
    most = 0
    end = time.monotonic() + 4
    while time.monotonic() < end:
        most = max(most, _loops())
        time.sleep(0.05)
    assert most <= 1 and not client.connected
    phone.close_on_accept = False
    assert wait_for(lambda: client.connected, 20)
    assert client.request("ping", {}, 5)["time"] > 0
    assert _loops() == 0
    client.close()


def test_sad_h4_a_handshake_that_breaks_is_not_connected():
    phone = make_phone()
    token = P.new_token()
    phone.start_service(token)
    phone.handshake = "close_after_hello"
    client = P.CompanionClient(lambda: serve_pair(phone), token=token, reconnect=False)
    with pytest.raises(OSError):
        client.connect()
    assert not client.connected and _loops() == 0
    client.close()


# ---------------------------------------------------------------------------
# H5 - a stopped backup leaves a working connection
# ---------------------------------------------------------------------------

def test_sad_h5_a_stopped_backup_does_not_wedge_the_reader(tmp_path):
    phone = make_phone()
    for n in range(20000):
        phone.add_sms(ADA, f"old {n}", date=1_700_000_000_000 + n)
    transport = transport_for(phone)
    written = []

    class SlowWriter:
        def wire(self, item, blobs=None):
            written.append(1)
            time.sleep(0.002)

    stop = threading.Event()
    threading.Timer(0.5, stop.set).start()
    with pytest.raises(MT.Cancelled):
        transport.backup(SlowWriter(), cancel=stop.is_set)
    started = time.monotonic()
    assert transport.client.request("ping", {}, 5)["time"] > 0
    assert time.monotonic() - started < 2.0
    assert transport.threads()
    transport.close()


# ---------------------------------------------------------------------------
# H7 - only the companion is trusted: its pinned APK or its signing key
# ---------------------------------------------------------------------------

class ImpostorShell:
    """A phone where an app named like the companion is installed: the
    shell's answers, and its base.apk for pull_stream."""

    def __init__(self, apk: Path, *, package=MC.PACKAGE, sha="0" * 64):
        from tests.test_adb_device import FakeShell
        from tests.test_messages_core import COMPANION_DUMPSYS, companion_rules

        dumpsys = COMPANION_DUMPSYS.replace(MC.PACKAGE, package)
        rules = [(rf"^pm path {package.replace('.', '[.]')}$", "package:/data/app/x/base.apk\n"),
                 (rf"^dumpsys package {package.replace('.', '[.]')}$", dumpsys),
                 (r"^sha256sum ", f"{sha}  /data/app/x/base.apk\n")] + companion_rules(False)
        self.fake = FakeShell(rules)
        self.apk = apk
        self.commands = self.fake.commands

    def exec(self, *a, **k):
        return self.fake.exec(*a, **k)

    def pull_stream(self, remote, sink, max_bytes):
        sink.write(self.apk.read_bytes())


def test_sad_h7_an_impostor_gets_no_permission(tmp_path, monkeypatch):
    shell = ImpostorShell(tmp_path / "i.apk")
    state = MC.probe(shell)
    assert state.installed
    with pytest.raises(MC.CompanionNotTrusted):
        MC.grant(shell, state)
    assert not any("pm grant" in c for c in shell.commands)


def test_sad_h7_the_debug_package_counts_only_with_its_setting(tmp_path, monkeypatch):
    shell = ImpostorShell(tmp_path / "x.apk", package=MC.DEBUG_PACKAGE)
    assert not MC.probe(shell).installed
    monkeypatch.setattr(MC, "debug_allowed", lambda: True)
    assert MC.probe(shell).installed


def test_happy_h7_the_companion_is_known_by_its_pinned_apk(tmp_path, monkeypatch):
    pinned = ImpostorShell(tmp_path / "unused.apk", sha=MC.COMPANION_APK_SHA256)
    assert MC.verify(pinned, MC.probe(pinned)) == MC.COMPANION_APK_SHA256


def test_sad_l8_the_cached_release_apk_is_checked_against_the_pin_again(tmp_path):
    from tests.test_messages_core import _apk

    apk = _apk(tmp_path / "other.apk")
    with pytest.raises(MC.CompanionInstallError):
        MC.install(object(), str(apk), where="release")


# ---------------------------------------------------------------------------
# H8 - what answers on the socket must prove the token
# ---------------------------------------------------------------------------

def test_sad_h8_an_impostor_on_the_socket_gets_nothing():
    phone = make_phone()
    phone.handshake = "impostor"
    transport = MA.CompanionTransport(None, open_stream=lambda: serve_pair(phone),
                                      start_service=phone.start_service)
    with pytest.raises(MT.MessagesError) as err:
        transport.open()
    assert getattr(err.value, "code", "") == "impostor"
    assert [m for m, _p in phone.requests] == ["hello"]   # no auth, no request after it
    transport.close()


def test_sad_h8_a_token_the_service_was_never_told_is_refused():
    phone = make_phone()
    client = P.CompanionClient(lambda: serve_pair(phone), token=P.new_token(), reconnect=False)
    with pytest.raises(P.CompanionError) as err:
        client.connect()
    assert err.value.code == "unknown_token"
    client.close()


def test_happy_h8_the_token_goes_with_the_service_start():
    from tests.test_adb_device import FakeShell

    shell = FakeShell([(r"am start-foreground-service", "Starting service\n")])
    token = P.new_token()
    MC.start_service(shell, token=token)
    assert any(c.endswith(f"--es token {token}") for c in shell.commands)


# ---------------------------------------------------------------------------
# M1 - a status right behind the answer is applied
# ---------------------------------------------------------------------------

def test_sad_m1_a_failure_right_behind_the_answer_is_shown(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    phone.event_gap = 0
    phone.fail_send = "radio_off"
    for n in range(5):
        window.compose.text.setPlainText(f"Picnic {n}")
        window.send()
    assert wait_for(lambda: len(phone.sent) == 5 and bubble_states(window) == ["failed"] * 5, 10)


# ---------------------------------------------------------------------------
# M2 - the paranoid mode switched on with the window open
# ---------------------------------------------------------------------------

def test_sad_m2_read_only_is_read_at_every_send(answers, monkeypatch):
    from dataclasses import replace

    from core import security_mode

    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    paranoid = replace(security_mode.current_policy(), allow_remote_exec=False)
    monkeypatch.setattr(security_mode, "current_policy", lambda: paranoid)
    window.compose.text.setPlainText("Picnic")
    window.send()
    pump(0.3)
    assert phone.sent == [] and not window.can("send")
    assert any("paranoid" in str(a) for a in answers)


# ---------------------------------------------------------------------------
# M7 - a restore never holds the backup in memory; L7 its ends
# ---------------------------------------------------------------------------

def _backup(path: Path, sms: int, mms: int, mms_bytes: int) -> None:
    import base64

    with open(path, "w", encoding="utf-8") as out:
        out.write(json.dumps({"format": "axross-sms-backup", "version": 1}) + "\n")
        for n in range(sms):
            out.write(json.dumps({"kind": "sms", "id": n + 1, "thread_id": 1, "address": ADA,
                                  "date": 1_700_000_000_000 + n, "box": "inbox",
                                  "body": "x" * 7000}) + "\n")
        blob = base64.b64encode(b"\x00" * mms_bytes).decode()
        for n in range(mms):
            out.write(json.dumps({"kind": "mms", "id": 900000 + n, "thread_id": 1,
                                  "date": 1_700_000_000_000, "box": "inbox", "text": "",
                                  "parts": [{"part_id": 1, "mime": "image/png",
                                             "data": {"base64": blob, "mime": "image/png"}}]})
                      + "\n")


def test_edge_m7_a_restore_streams_the_backup_in_byte_bounded_chunks(tmp_path):
    phone = make_phone()
    transport = transport_for(phone)

    def peak_of(path) -> int:
        tracemalloc.start()
        inserted = transport.restore(str(path), source=path.name)
        _now, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert inserted == 3000
        return peak

    small, big = tmp_path / "small.jsonl", tmp_path / "big.jsonl"
    _backup(small, 3000, 0, 0)
    _backup(big, 3000, 80, 1024 * 1024)       # the same SMS, and 80 MiB of MMS beside them
    assert big.stat().st_size > small.stat().st_size + 100 * 1024 * 1024
    first, second = peak_of(small), peak_of(big)
    # what is held does not grow with the file: a chunk and a line, never the backup
    assert second < first + 8 * 1024 * 1024, (first, second)
    chunks = [p for m, p in phone.requests if m == "backup.restore.chunk"]
    assert all(len(json.dumps(c).encode()) < 4 * 1024 * 1024 for c in chunks)
    assert len(chunks) > 2 * (3000 // 500)     # (long SMS: cut by bytes, not only by 500)
    transport.close()


def test_sad_l7_a_restore_stopped_after_the_yes_is_ended_on_the_phone(tmp_path):
    phone = make_phone()
    path = tmp_path / "b.jsonl"
    _backup(path, 2000, 0, 0)
    transport = transport_for(phone)
    phone.method_delay["backup.restore.chunk"] = 0.3
    stop = threading.Event()

    def stop_after_the_first_chunk():   # (after the yes, whatever the machine's speed)
        end = time.monotonic() + 30
        while time.monotonic() < end and \
                not any(m == "backup.restore.chunk" for m, _p in phone.requests):
            time.sleep(0.01)
        stop.set()

    threading.Thread(target=stop_after_the_first_chunk, daemon=True).start()
    with pytest.raises(MT.Cancelled):
        transport.restore(str(path), stop.is_set)
    assert any(m == "backup.restore.end" for m, _p in phone.requests)
    transport.close()


# ---------------------------------------------------------------------------
# M8 - a burst of new messages: one update, one notification
# ---------------------------------------------------------------------------

def test_edge_m8_a_burst_is_one_list_update_and_one_notification():
    from tests import markdown_heartbeat as HB

    phone = make_phone()
    window = open_window(phone)
    resets = []
    window.threads_model.modelReset.connect(lambda: resets.append(1))
    beat = HB.Heartbeat()

    def burst():
        for n in range(2000):
            phone.receive(f"+49151000{n:05d}", f"burst {n}")

    # (the phone sends from a thread of its own, as a real one does from
    # another device: the turn measured is the window's, not the fake's own
    # 2,000 encodes and writes on the GUI thread - 88 of its 92 ms, N4-L6)
    sender = threading.Thread(target=burst, daemon=True)
    sender.start()
    assert wait_for(lambda: window.threads_model.rowCount() >= 2002, 20)
    assert wait_for(lambda: not sender.is_alive(), 5)
    pump(0.5)
    turn, gap = beat.stop()
    HB.assert_turn(turn, "a burst of 2000 messages")
    # (on a busy machine the first of the burst may come alone: told by
    # name, the rest in one more notification at most NOTIFY_GAP_S later)
    assert wait_for(lambda: any("new messages" in s[0] for s in window.notifier.sent),
                    W.NOTIFY_GAP_S + 2)
    assert len(window.notifier.sent) <= 2
    assert len(resets) < 40


# ---------------------------------------------------------------------------
# M9 - the default SMS app: asked for when needed, and the MMS said
# ---------------------------------------------------------------------------

def test_sad_m9_the_default_sms_app_is_explained_when_needed_with_the_mms_warning(monkeypatch):
    phone = make_phone()
    window = open_window(phone)
    assert not window.banner.isVisible()        # no permanent banner
    shown = []
    monkeypatch.setattr(QMessageBox, "exec", lambda self: shown.append(self.text()) or 0)
    window.delete_thread(window.threads_model.threads[0])
    assert shown and "MMS" in shown[0] and "default" in shown[0]


# ---------------------------------------------------------------------------
# Lows
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("cluster,count,parts", [("\U0001F1E9\U0001F1EA", 495, 31),
                                                 ("ạ́", 669, 31),
                                                 ("\U0001F468‍\U0001F469‍\U0001F467"
                                                  "‍\U0001F466", 181, 31)])
def test_edge_l1_parts_are_cut_where_android_cuts(cluster, count, parts):
    assert M.segments(cluster * count).segments == parts


def test_sad_l2_a_protocol_that_is_no_integer_and_a_second_answer():
    for bad in (True, 2.0, "2"):
        client = P.CompanionClient(lambda: None, token=P.new_token())
        client._request_now = lambda *a, bad=bad, **k: {"protocol": bad}
        with pytest.raises(P.CompanionError):
            client._handshake(1.0)
    client = P.CompanionClient(lambda: None, token=P.new_token())
    entry = P._Pending()
    client._pending[5] = entry
    client._json(json.dumps({"id": 5, "ok": True, "result": {"n": 1}}).encode())
    client._json(json.dumps({"id": 5, "ok": True, "result": {"n": 2}}).encode())
    assert entry.reply["result"] == {"n": 1}


def test_happy_l3_adb_shells_packet_dumps_are_dropped_from_the_start():
    import importlib

    from core import adb_stream

    importlib.reload(MA)
    names = [type(f).__name__ for f in logging.getLogger("adb_shell.adb_device").filters]
    assert "_NoPacketDumps" in names
    record = logging.LogRecord("adb_shell.adb_device", logging.DEBUG, "", 0,
                               "bulk_read(%d): %.1000r", (5, b"body=secret"), None)
    assert not adb_stream._NoPacketDumps().filter(record)


def test_sad_l4_a_notification_carries_no_markup():
    notes = W.Notifier(bus=False)
    notes.notify("New message from <b>Ada</b>", '<a href="x">click</a><img src=y>')
    summary, body = notes.sent[-1]
    assert "<" not in summary + body and "&lt;a href" in body


def test_sad_l6_a_companion_that_pages_for_ever_is_stopped(monkeypatch):
    phone = make_phone()
    for n in range(30):
        phone.add_sms(f"+4915100000{n:02d}", f"t {n}")
    transport = transport_for(phone)
    monkeypatch.setattr(MA, "MAX_LISTED", 10)
    original = phone.m_threads_list

    def small_pages(session, params, ok, fail):
        params = dict(params, limit=5)
        original(session, params, ok, fail)

    phone.m_threads_list = small_pages
    threads = transport.threads()
    assert len(threads) == 10 and "first 10" in transport.list_note
    transport.close()


def test_edge_l9_a_read_never_shortens_the_writes_time_out():
    from core import adb_stream

    a, b = socket.socketpair()

    class Conn:
        sock = a

    class Device:
        def _release(self, conn):
            conn.sock.close()

    stream = adb_stream.ServerStream(Device(), Conn())
    with pytest.raises(TimeoutError):
        stream.read(10, 0.05)
    assert a.gettimeout() == adb_stream.WRITE_TIMEOUT
    stream.write(b"x" * 10)
    assert b.recv(10) == b"x" * 10
    stream.close()
    b.close()


def test_happy_l11_one_phone_over_usb_and_the_network_is_one_window():
    from tests.test_adb_device import FakeShell, getprops

    props = {"ro.product.manufacturer": "Google", "ro.product.model": "Pixel 7",
             "ro.serialno": "HW12345678"}

    class Session:
        def __init__(self, serial):
            self.serial = serial
            self.fake = FakeShell([(r"getprop", getprops(props))])

        def exec(self, *a, **k):
            return self.fake.exec(*a, **k)

    usb, wifi = MA.describe(Session("1A2B3C")), MA.describe(Session("192.168.0.9:5555"))
    assert usb.key == wifi.key == "adb:HW12345678@google-pixel-7"


def test_happy_l12_presentation_mode_hides_names_numbers_and_texts():
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    window.set_private(True)
    from PyQt6.QtCore import Qt

    names = [window.threads_model.data(window.threads_model.index(r))
             for r in range(window.threads_model.rowCount())]
    assert all(n.startswith("Contact ") for n in names)
    shown = window.chat_model.data(window.chat_model.index(0), Qt.ItemDataRole.DisplayRole)
    assert "Hello" not in shown and set(shown) == {"•"}
    assert ADA not in window.chat_detail.text() and "Review phone" not in window.windowTitle()
    window.set_private(False)
    assert "Ada Lindqvist" in [window.threads_model.data(window.threads_model.index(r))
                               for r in range(window.threads_model.rowCount())]
