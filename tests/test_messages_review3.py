"""Messages: the third release review's findings (review-0.15.186-messages-3),
each a test that fails without its fix (N3-M1 ... N3-L9)."""

from __future__ import annotations

import json
import os
import threading
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtGui import QPalette  # noqa: E402
from PyQt6.QtWidgets import QMenu, QMessageBox  # noqa: E402

from core import messages_adb as MA  # noqa: E402
from core import messages_companion as MC  # noqa: E402
from core import messages_model as M  # noqa: E402
from core import messages_outbox as MO  # noqa: E402
from core import messages_transport as MT  # noqa: E402
from tests import fake_companion as FC  # noqa: E402
from tests.test_messages_review import (  # noqa: E402,F401 - the shared fixtures
    ADA, APP, BEN, TARGET, Notes, answers, bubble_states, isolated, make_phone, pump, select,
    transport_for, wait_for)
from tests.test_messages_review2 import (  # noqa: E402
    HalfwayTransport, menu_of, open_window, pending_bubbles, trigger)
from ui import messages_window as W  # noqa: E402


def garble(phone):
    """The next sms.send is answered after a broken frame (see the fake)."""
    phone.garble_on.add("sms.send")


def warnings_of(asked):
    return [str(a) for a in asked if "Not Sent" in str(a)]


# ---------------------------------------------------------------------------
# N3-M1 - any failure after the send was handed on is "?", never "not sent"
# ---------------------------------------------------------------------------

def test_sad_n3m1_a_framing_break_during_a_send_is_uncertain():
    phone = make_phone()
    phone.method_delay["sms.send"] = 0.5
    transport = transport_for(phone)
    garble(phone)
    with pytest.raises(MT.SendUncertain) as err:
        transport.send((ADA,), "Framing probe", client_ref="framing-probe")
    assert err.value.ref == "framing-probe"
    assert wait_for(lambda: len(phone.sent) == 1, 5)
    transport.close()


def test_sad_n3m1_the_window_keeps_a_framing_break_as_may_have_been_sent(answers):
    phone = make_phone()
    phone.method_delay["sms.send"] = 0.5
    window = open_window(phone)
    select(window, ADA)
    garble(phone)
    window.compose.text.setPlainText("Framing probe")
    window.send()
    assert wait_for(lambda: bubble_states(window) and bubble_states(window)[0] != "pending", 10)
    assert not warnings_of(answers)
    ref = next(iter(window._sends))
    assert (window.outbox.dir / f"{ref}.json").exists() or \
        bubble_states(window) in (["sent"], ["delivered"])
    assert wait_for(lambda: bubble_states(window) in (["sent"], ["delivered"]), 20)
    assert len(phone.sent) == 1


class OddTransport(HalfwayTransport):
    """A send that fails with an error of a class nobody expected."""

    def send(self, recipients, text, sim=None, cancel=MT.never, *, client_ref=""):
        self.sends.append((tuple(recipients), text, client_ref))
        raise RuntimeError("a fault after the request went")


def test_sad_n3m1_an_unexpected_error_class_is_may_have_been_sent(answers):
    from tests.test_messages_review2 import _bt_window

    window = _bt_window(OddTransport())
    window.thread_list.setCurrentIndex(window.threads_model.index(
        window.threads_model.row_of("t-ada")))
    pump(0.2)
    window.compose.text.setPlainText("Odd")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["unknown"], 5)
    assert not warnings_of(answers)


def test_sad_n3m1_on_0_1_1_send_again_after_a_framing_break_asks_first(answers):
    phone = make_phone()
    phone.revision = 0
    phone.method_delay["sms.send"] = 0.5
    window = open_window(phone)
    select(window, ADA)
    garble(phone)
    window.compose.text.setPlainText("Framing probe")
    window.send()
    assert wait_for(lambda: len(phone.sent) == 1, 10)
    phone.restart_service()                 # 0.1.1 forgets its sends
    assert wait_for(lambda: any(j.forgotten for j in window._sends.values()), 25)
    bubble = pending_bubbles(window)[0]
    texts = menu_of(window, bubble)
    assert "Send Again" not in texts and "Send as a New Message…" in texts
    answers.clear()
    original = QMessageBox.__dict__["question"]  # (the descriptor, as for QMenu.exec)
    QMessageBox.question = staticmethod(lambda *a, **k: answers.append(a[1:3]) or
                                        QMessageBox.StandardButton.No)
    try:
        trigger(window, bubble, "Send as a New Message…")
    finally:
        QMessageBox.question = original
    pump(0.5)
    assert any("may arrive twice" in str(a) for a in answers) and len(phone.sent) == 1


# ---------------------------------------------------------------------------
# N3-M2 - a queued send is on disk at Send, and a close keeps it
# ---------------------------------------------------------------------------

def test_sad_n3m2_a_queued_send_survives_the_window_closing(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    phone.method_delay["sms.send"] = 3.0
    window.compose.text.setPlainText("A: the slow one")
    window.send()
    assert wait_for(lambda: any(m == "sms.send" for m, _p in phone.requests), 5)
    window.compose.text.setPlainText("B: queued behind it")
    window.send()
    refs = list(window._sends)
    folder = window.outbox.dir
    # on disk at once (the writer thread's: N4-M2), long before A's answer
    assert wait_for(lambda: all((folder / f"{ref}.json").exists() for ref in refs), 2)
    window.close()
    pump(4.0)
    assert [s["text"] for s in phone.sent] == ["A: the slow one"]
    phone.method_delay.pop("sms.send")
    again = open_window(phone)
    select(again, ADA)
    assert wait_for(lambda: any(m.body == "B: queued behind it" for m in pending_bubbles(again)),
                    10)
    b = next(m for m in pending_bubbles(again) if m.body == "B: queued behind it")
    assert b.status == "failed"                      # "not sent": it never went
    assert "Send Again" in menu_of(again, b)
    assert wait_for(lambda: "not sent" in again.send_banner.text.text(), 5)
    trigger(again, b, "Send Again")
    assert wait_for(lambda: [s["text"] for s in phone.sent] ==
                    ["A: the slow one", "B: queued behind it"], 10)


def test_sad_n3l3_the_compose_box_is_cleared_only_once_the_send_is_on_disk(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    seen = []
    original = window.compose.clear_text

    def clear_text():
        seen.append([p.name for p in window.outbox.dir.glob("*.json")])
        original()

    window.compose.clear_text = clear_text
    window.compose.text.setPlainText("Disk first")
    window.send()
    assert wait_for(lambda: seen, 10)
    assert len(seen[0]) == 1 and not window.compose.text.isReadOnly()


def test_sad_n3l2_a_crash_before_the_answer_still_knows_the_store_and_floor(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    phone.method_delay["sms.send"] = 3.0
    window.compose.text.setPlainText("Before the crash")
    window.send()
    ref = next(iter(window._sends))
    assert wait_for(lambda: (window.outbox.dir / f"{ref}.json").exists(), 2)
    raw = json.loads((window.outbox.dir / f"{ref}.json").read_text())
    assert raw["store"] == phone.store and raw["floor"] == window.transport.send_floor >= 1


# ---------------------------------------------------------------------------
# N3-M3 - "not found" is believed by the phone's own, clock-free proof only
# ---------------------------------------------------------------------------

def test_sad_n3m3_a_send_the_phone_dropped_after_a_clock_jump_is_unknown():
    phone = make_phone()
    transport = transport_for(phone)
    phone.drop_before_answer.add("sms.send")
    with pytest.raises(MT.SendUncertain) as err:
        transport.send((ADA,), "Picnic once")
    phone.drop_before_answer.clear()
    assert wait_for(lambda: transport.client.connected, 15)
    phone.drop_sends()               # (its clock jumped 26 h: the store expired it)
    assert transport.send_status(err.value.ref, store=err.value.store,
                                 floor=err.value.floor) == "unknown"
    transport.close()


def test_happy_n3m3_a_send_never_accepted_is_not_sent_whatever_the_clocks():
    phone = make_phone()
    earlier = transport_for(phone)
    earlier.send((ADA,), "an older one", client_ref="older")
    earlier.close()
    phone.drop_sends(["older"])      # an older send dropped: below the next session's floor
    transport = transport_for(phone)
    floor = transport.send_floor
    assert phone.dropped_through < floor
    assert transport.send_status("never-sent", store=phone.store, floor=floor) is None
    transport.close()


def test_sad_n3m3_a_companion_without_the_proof_never_says_not_sent():
    phone = make_phone()
    phone.revision = 1                       # 0.1.2: no dropped_through
    transport = transport_for(phone)
    assert transport.send_status("never-sent", store=phone.store,
                                 floor=transport.send_floor) == "unknown"
    transport.close()


def test_sad_n3m3_the_window_never_offers_send_again_after_a_clock_jump(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    phone.method_delay["sms.status"] = 3.0
    phone.drop_before_answer.add("sms.send")
    window.compose.text.setPlainText("Picnic once")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["unknown"], 10)
    phone.drop_before_answer.clear()
    phone.drop_sends()
    phone.method_delay.pop("sms.status")
    assert wait_for(lambda: any(j.forgotten for j in window._sends.values()), 25)
    assert bubble_states(window) == ["unknown"]
    assert "Send Again" not in menu_of(window, pending_bubbles(window)[0])
    assert len(phone.sent) == 1


def test_happy_n3m3_against_the_pinned_companion_a_lost_send_is_not_sent_by_its_proof(answers):
    """The pinned companion (revision 2 since 0.1.3; 0.3.0 is revision 5)
    gives the clock-free proof:
    a send the phone never got is "not sent" after two not_founds, Send Again
    sends it under its own id, once - and no update is offered."""
    phone = make_phone()
    window = open_window(phone)
    assert window.transport.client.hello.app_version == MC.COMPANION_VERSION
    assert window.transport.client.hello.revision >= 2
    assert "older" not in window.banner.text.text()
    select(window, ADA)
    phone.lose_before_doing.add("sms.send")
    window.compose.text.setPlainText("Never got it")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["failed"], 30)
    job = next(iter(window._sends.values()))
    assert not job.forgotten and not phone.sent
    bubble = pending_bubbles(window)[0]
    assert "Send Again" in menu_of(window, bubble)
    window.send_again(bubble)
    assert wait_for(lambda: len(phone.sent) == 1 and bubble_states(window) == ["delivered"], 15)
    assert phone.sent[0]["client_ref"] == job.ref       # (under its own id)


# ---------------------------------------------------------------------------
# N3-M4 - Bluetooth: an "error" after the push went is "?" (the window side)
# ---------------------------------------------------------------------------

class ErrorAfterItWent(HalfwayTransport):
    def send(self, recipients, text, sim=None, cancel=MT.never, *, client_ref=""):
        self.sends.append((tuple(recipients), text, client_ref))
        idents = tuple(f"{client_ref}:{n}" for n in range(len(recipients)))
        return M.SendResult(idents, (), "1 of 1 may have been sent – check on the phone.",
                            ref=client_ref, states=("unknown",) * len(idents))


def test_sad_n3m4_a_bluetooth_push_ended_in_error_asks_before_it_is_sent_again(answers):
    from tests.test_messages_review2 import _bt_window

    transport = ErrorAfterItWent()
    window = _bt_window(transport)
    window.thread_list.setCurrentIndex(window.threads_model.index(
        window.threads_model.row_of("t-ada")))
    pump(0.2)
    window.compose.text.setPlainText("Pushed")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["unknown"], 5)
    bubble = pending_bubbles(window)[0]
    texts = menu_of(window, bubble)
    assert "Send Again" not in texts and "Send as a New Message…" in texts
    answers.clear()
    original = QMessageBox.__dict__["question"]  # (the descriptor, as for QMenu.exec)
    QMessageBox.question = staticmethod(lambda *a, **k: answers.append(a[1:3]) or
                                        QMessageBox.StandardButton.No)
    try:
        trigger(window, bubble, "Send as a New Message…")
    finally:
        QMessageBox.question = original
    pump(0.3)
    assert answers and len(transport.sends) == 1


# ---------------------------------------------------------------------------
# N3-M5 - the outbox: two processes, a torn file, the computer's clock
# ---------------------------------------------------------------------------

def _sent(ref, states=("unknown",), **kw):
    return MO.Sent(ref, (ADA,), f"text of {ref}", None, kw.pop("created_ms", M.now_ms()),
                   via="adb", states=list(states), **kw)


def test_sad_n3m5_two_processes_never_overwrite_each_others_sends(tmp_path):
    folder = tmp_path / "phone"
    a, b = MO.Outbox("k", path=folder), MO.Outbox("k", path=folder)
    a.put(_sent("send-of-process-A"))
    a.flush()
    b.put(_sent("send-of-process-B"))
    b.flush()
    a.put(_sent("another-of-A"))
    a.flush()
    seen = MO.Outbox("k", path=folder)
    seen.load()
    assert sorted(s.ref for s in seen.entries()) == ["another-of-A", "send-of-process-A",
                                                     "send-of-process-B"]


def test_sad_n3m5_the_newer_state_wins_across_processes(tmp_path):
    folder = tmp_path / "phone"
    a, b = MO.Outbox("k", path=folder), MO.Outbox("k", path=folder)
    old = _sent("shared")
    a.put(old)
    a.flush()
    b.load()
    told = b.get("shared")
    told.states = ["sent"]
    told.forgotten = False
    b.put(told)
    b.flush()
    stale = a.get("shared")
    stale.not_found = 1                         # (A changed its older copy...)
    a.put(stale, touch=False)                   # (...without a newer stamp)
    a.write("shared")
    assert not (folder / "shared.json").exists() or \
        json.loads((folder / "shared.json").read_text())["states"] == ["sent"]


def test_sad_n3m5_a_real_second_process_keeps_both(tmp_path):
    import subprocess
    import sys

    folder = tmp_path / "phone"
    mine = MO.Outbox("k", path=folder)
    mine.put(_sent("mine"))
    mine.flush()
    code = ("import sys; sys.path.insert(0, %r)\n"
            "from core import messages_outbox as MO\n"
            "box = MO.Outbox('k', path=__import__('pathlib').Path(%r))\n"
            "box.load()\n"
            "box.put(MO.Sent('theirs', ('+4915112340001',), 't', None, 1, states=['unknown']))\n"
            "box.flush()\n") % (os.getcwd(), str(folder))
    subprocess.run([sys.executable, "-c", code], check=True, timeout=60)
    mine.put(_sent("mine-again"))
    mine.flush()
    seen = MO.Outbox("k", path=folder)
    seen.load()
    assert sorted(s.ref for s in seen.entries()) == ["mine", "mine-again", "theirs"]


def test_sad_n3m5_a_torn_file_is_kept_aside_and_said(tmp_path):
    folder = tmp_path / "phone"
    box = MO.Outbox("k", path=folder)
    box.put(_sent("good"))
    box.flush()
    (folder / "torn.json").write_text('{"ref": "torn", "numbers": ["+49')
    again = MO.Outbox("k", path=folder)
    again.load()
    assert [s.ref for s in again.entries()] == ["good"]
    assert again.problems == ["torn.json"]
    assert (folder / "torn.json.corrupt").read_text().startswith('{"ref": "torn"')


def test_sad_n3m5_a_torn_file_is_said_in_the_window(answers):
    phone = make_phone()
    window = open_window(phone)
    folder = window.outbox.dir
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "torn.json").write_text("{garbage")
    window.close()
    pump(0.2)
    again = open_window(phone)
    assert wait_for(lambda: "could not be read" in again.send_banner.text.text(), 10)
    assert (folder / "torn.json.corrupt").exists()


def test_sad_n3m5_the_computers_clock_never_drops_an_open_send(tmp_path, monkeypatch):
    folder = tmp_path / "phone"
    box = MO.Outbox("k", path=folder)
    box.put(_sent("open-one", created_ms=M.now_ms() - 3 * 86_400_000))
    box.flush()
    monkeypatch.setattr(M, "now_ms", lambda: int(time.time() * 1000) + 8 * 86_400_000)
    monkeypatch.setattr(time, "time", lambda: 1e10)
    again = MO.Outbox("k", path=folder)
    again.load()
    assert [s.ref for s in again.entries()] == ["open-one"]
    assert not again.stale(again.get("open-one"))       # (by the sends' own times)


def test_happy_n3m5_staleness_is_told_by_the_sends_own_times(tmp_path):
    box = MO.Outbox("k", path=tmp_path / "phone")
    now = M.now_ms()
    box.put(_sent("old", created_ms=now - 9 * 86_400_000))
    box.put(_sent("new", created_ms=now))
    assert box.stale(box.get("old")) and not box.stale(box.get("new"))


# ---------------------------------------------------------------------------
# N3-L1 - leftovers: .part files, sends under an old key of the phone
# ---------------------------------------------------------------------------

def test_sad_n3l1_crash_leftovers_are_removed_and_old_keys_adopted(tmp_path, monkeypatch):
    from core import open_limits as OL

    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    old = MO.Outbox("adb:SERIAL")
    old.put(_sent("from-0-1-1", phone="adb:REVIEW", device="dev-1"))
    old.put(_sent("another-phone", phone="adb:OTHER", device="dev-2"))
    old.flush()
    part = old.dir / ".axross-messages-x.part"
    part.write_text("half a text")
    os.utime(part, (time.time() - 600, time.time() - 600))
    new = MO.Outbox("companion:" + "b" * 32)
    new.load()
    assert new.adopt("adb:REVIEW", "dev-1") == 1
    assert [s.ref for s in new.entries()] == ["from-0-1-1"]
    left = MO.Outbox("adb:SERIAL")
    left.load()
    assert not part.exists()
    assert [s.ref for s in left.entries()] == ["another-phone"]


# ---------------------------------------------------------------------------
# N3-L4 / N3-L5 - one question at a time, spaced; pending asked on and on
# ---------------------------------------------------------------------------

def test_sad_n3l4_two_not_founds_closer_than_the_gap_do_not_count(answers, monkeypatch):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    asked = []

    def status(*a, **k):
        asked.append(time.monotonic())
        return None

    window.transport.send_status = status
    phone.drop_before_answer.add("sms.send")
    window.compose.text.setPlainText("Picnic once")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["unknown"], 10)
    job = next(iter(window._sends.values()))
    for _ in range(5):                        # (several reasons ask at once)
        window._ask_send(job)
    assert wait_for(lambda: bubble_states(window) == ["failed"], 15)
    first = window._sends[job.ref] if job.ref in window._sends else job
    assert first.states == ["unsent"]
    counted = [t for t in asked]
    assert counted[-1] - counted[0] >= W.NOT_FOUND_GAP_S - 0.05


def test_sad_n3l5_pending_is_asked_on_after_many_tries(answers, monkeypatch):
    monkeypatch.setattr(W, "ASK_PENDING_S", 0.02)
    monkeypatch.setattr(W, "ASK_PENDING_TRIES", 3)
    monkeypatch.setattr(W, "ASK_OPEN_S", 0.2)
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    calls = []

    def status(ref, cancel, **k):
        calls.append(1)
        return "pending" if len(calls) < 12 else [(f"{ref}:0", "delivered", "")]

    window.transport.send_status = status      # (every question answered here)
    phone.drop_before_answer.add("sms.send")
    window.compose.text.setPlainText("Slowly checked")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["delivered"], 20)
    assert len(calls) >= 12


# ---------------------------------------------------------------------------
# N3-L6 - presentation mode: open dialogs, Copy Text, the draft
# ---------------------------------------------------------------------------

def test_sad_n3l6_presentation_mode_covers_dialogs_copy_and_the_draft(answers, monkeypatch):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    dialog = W.ExportDialog(window, window.thread, window.threads_model)
    window._dialogs.add(dialog)
    assert "Ada" in dialog.one.text()
    window.compose.text.setPlainText("a secret draft 😀")
    window.set_private(True)
    assert "Ada" not in dialog.one.text()
    message = window.chat_model.items[0]
    seen = {}
    original = QMenu.__dict__["exec"]  # (the descriptor: see test_messages_review2.menu_of)
    QMenu.exec = lambda menu, *a, **k: seen.update(
        {a.text(): a.isEnabled() for a in menu.actions()})
    try:
        row = window.chat_model.items.index(message)
        window._chat_menu(window.chat.visualRect(window.chat_model.index(row)).center())
    finally:
        QMenu.exec = original
    assert seen.get("Copy Text") is False
    text_colour = window.compose.text.palette().color(QPalette.ColorRole.Text)
    assert text_colour.alpha() == 0
    assert "😀" not in window.compose.counter.toolTip()
    window.set_private(False)
    assert window.compose.text.palette().color(QPalette.ColorRole.Text).alpha() > 0
    dialog.close()


# ---------------------------------------------------------------------------
# N3-L7 - a 0.1.1 phone: its own start, the update offered on an error
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("code, activity", [(101, "MainActivity --ez listen true"),
                                            (102, "ShellStartActivity")])
def test_sad_n3l7_a_refused_service_start_takes_the_versions_own_way(code, activity):
    from tests.test_adb_device import FakeShell

    shell = FakeShell([(r"start-foreground-service", "Error: Requires permission DUMP\n"),
                       (r"am start -n", "Starting: Intent { cmp=... }\n")])
    MC.start_service(shell, MC.PACKAGE, token="a" * 64, version_code=code)
    assert any(activity in c for c in shell.commands if c.startswith("am start -n"))


def test_sad_n3l7_a_connect_error_offers_the_update_of_an_older_companion(answers):
    state = MC.CompanionState(True, version="0.1.1", version_code=101)
    error = MT.MessagesError("The phone did not start the companion's service.")
    error.companion_state = state

    def factory(target, cancel, fallback=False):
        raise error

    window = W.MessagesWindow(TARGET, phones=lambda c: [TARGET], transport_factory=factory,
                              notifier=Notes())
    window.show()
    assert wait_for(lambda: window.stage == "error", 10)
    labels = [b.text() for b in window.banner.buttons if b.isVisibleTo(window.banner)]
    assert "Update Companion…" in labels and "older" in window.banner.text.text()


def test_sad_n3l7_the_default_app_note_never_hides_the_older_companion(answers, monkeypatch):
    phone = make_phone()
    phone.revision = 1                      # 0.1.2
    phone.default_sms_app = True
    monkeypatch.setattr(MC, "COMPANION_VERSION", "0.1.3")
    window = open_window(phone)
    text = window.banner.text.text()
    assert "default SMS app now" in text and "older" in text


# ---------------------------------------------------------------------------
# N3-L8 - a replaced APK is checked again before its token, at once
# ---------------------------------------------------------------------------

def test_sad_n3l8_a_moved_apk_is_verified_again_before_the_token(monkeypatch):
    checks, paths = [], ["/data/app/a/base.apk"]

    class Session:
        def open_stream(self, destination):
            raise ConnectionRefusedError

    state = MC.CompanionState(installed=True)
    monkeypatch.setattr(MC, "probe", lambda session, cancel=None: state)
    monkeypatch.setattr(MC, "verify", lambda *a, **k: checks.append(1))
    monkeypatch.setattr(MC, "apk_path", lambda *a, **k: paths[-1])

    def start(*a, **k):
        paths.append("/data/app/b/base.apk")    # (installed anew after the first start)

    monkeypatch.setattr(MC, "start_service", start)
    target = MT.PhoneTarget("adb", "adb:X", "X", handle=Session())
    with pytest.raises(Exception):
        W.default_transport(target, lambda: False)
    assert len(checks) >= 2           # (within REVERIFY_S: the moved APK alone asked again)


# ---------------------------------------------------------------------------
# N3-L9 - 2,000 open sends never freeze the window
# ---------------------------------------------------------------------------

def test_edge_n3l9_two_thousand_open_sends_open_without_a_freeze(answers):
    from tests import markdown_heartbeat as HB

    phone = make_phone()
    first = open_window(phone)
    folder = first.outbox.dir
    first.close()
    pump(0.2)
    box = MO.Outbox("x", path=folder)
    now = M.now_ms()
    for n in range(2000):
        box.put(MO.Sent(f"open-{n:04d}", (ADA,), "x" * 4500, None, now - n, via="adb",
                        store=phone.store, floor=1, phone=TARGET.key, states=["unknown"]))
    box.flush()
    phone.method_delay["sms.status"] = 0.2
    beat = HB.Heartbeat()
    window = open_window(phone)
    select(window, ADA)
    assert wait_for(lambda: len(pending_bubbles(window)) >= W.MAX_SEND_BUBBLES, 30)
    assert len(window._sends) == 2000         # (every one asked about)
    pump(1.0)
    turn, _gap = beat.stop()
    HB.assert_turn(turn, "2,000 open sends")
