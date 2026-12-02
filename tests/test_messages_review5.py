"""Messages: the fifth release review's findings (review-0.15.186-messages-5),
each a test that fails without its fix (N5-L1 ... N5-L6; N5-L7 is the test
helpers' own race, tests/test_messages_review2.py's _menu_on)."""

from __future__ import annotations

import fcntl
import os
import subprocess
import sys
import textwrap
import time
from dataclasses import replace
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from core import messages_model as M  # noqa: E402
from core import messages_outbox as MO  # noqa: E402
from core import messages_transport as MT  # noqa: E402
from tests import markdown_heartbeat as HB  # noqa: E402
from tests.test_messages_review import (  # noqa: E402,F401 - the shared fixtures
    ADA, APP, BEN, TARGET, Notes, answers, bubble_states, isolated, make_phone, pump, select,
    wait_for)
from tests.test_messages_review2 import open_window, pending_bubbles, trigger  # noqa: E402
from tests.test_messages_review4 import _holder, on_disk, open_sends, press, warnings_of  # noqa: E402
from ui import messages_window as W  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def held(folder: Path) -> int:
    """The outbox's lock taken on another descriptor - as another axross."""
    folder.mkdir(parents=True, exist_ok=True)
    fd = os.open(folder / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def let_go(fd: int) -> None:
    fcntl.flock(fd, fcntl.LOCK_UN)
    os.close(fd)


# ---------------------------------------------------------------------------
# N5-L1 - a send that was not noted leaves nothing on disk
# ---------------------------------------------------------------------------

def test_sad_n5l1_a_note_that_failed_is_never_written_by_a_later_flush(answers, monkeypatch):
    monkeypatch.setattr(MO, "LOCK_WAIT_S", 1.5)
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    window.compose.text.setPlainText("warm-up")
    window.send()
    assert wait_for(lambda: len(phone.sent) == 1, 10)
    pump(1.0)
    fd = held(window.outbox.dir)
    started = time.monotonic()
    window.compose.text.setPlainText("Noted too late")
    window.send()
    other = MO.Sent("other-send", (BEN,), "another open send", None, M.now_ms(), via="adb",
                    store=phone.store, states=["pending"])
    window._sends[other.ref] = other
    # another send changes just before the note gives up (a status report)
    assert wait_for(lambda: time.monotonic() - started > MO.LOCK_WAIT_S - 0.3, 10)
    window._set_send_state(other, "pending", 0)
    window._save(other)
    assert wait_for(lambda: warnings_of(answers), 10)
    pump(0.5)
    let_go(fd)
    pump(3.0)
    assert window.compose.message() == "Noted too late"
    assert not any(r["text"] == "Noted too late" for r in on_disk(window).values())
    window.send()                                    # the user sends it from the box
    assert wait_for(lambda: len(phone.sent) == 2, 10)
    pump(1.0)
    window.close()
    pump(0.5)
    again = open_window(phone)
    select(again, ADA)
    pump(5.0)                                        # (two answers 3 s apart, were it there)
    assert not any(m.status == "failed" for m in pending_bubbles(again))
    assert [s["text"] for s in phone.sent].count("Noted too late") == 1


def test_sad_n5l1_a_send_stopped_while_it_is_noted_leaves_nothing(answers, monkeypatch):
    monkeypatch.setattr(MO, "LOCK_WAIT_S", 3.0)
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    assert wait_for(lambda: window.outbox is not None, 5)
    fd = held(window.outbox.dir)
    try:
        window.compose.text.setPlainText("Stopped while noted")
        window.send()
        pump(0.3)
        window.worker.cancel_all()                   # Stop
        pump(0.5)
    finally:
        let_go(fd)
    pump(1.5)
    assert window.compose.message() == "Stopped while noted"       # the text is back
    assert not pending_bubbles(window)
    assert not any(r["text"] == "Stopped while noted" for r in on_disk(window).values())
    assert not phone.sent
    window.close()
    pump(0.5)
    again = open_window(phone)
    select(again, ADA)
    pump(4.0)
    assert not pending_bubbles(again)


# ---------------------------------------------------------------------------
# N5-L2 - many long kept sends: bubbles put in by batches, never one long turn
# ---------------------------------------------------------------------------

def test_edge_n5l2_many_long_sends_proven_not_sent_and_reselected_never_freeze(answers):
    phone = make_phone()
    count, length = 600, 4500      # (test_edge_n3l9's texts; past the kept room of 500)
    box = MO.Outbox(f"companion:{phone.store}")
    now = M.now_ms()
    for n in range(count):
        box.put(MO.Sent(f"left-{n:04d}", (ADA,), f"{n:04d} " + "x" * length, None,
                        now - 100_000 + n, via="adb", store=phone.store, floor=1,
                        phone=TARGET.key, states=["unknown"]))
    box.flush()
    budget = HB.TURN * HB.machine_factor()
    beat = HB.Heartbeat()                # the proofs come inside the measure
    window = open_window(phone)
    select(window, ADA)
    assert wait_for(lambda: sum(1 for j in window._sends.values() if j.states == ["unsent"])
                    == count, 60)
    assert wait_for(lambda: len(pending_bubbles(window)) >= W.MAX_KEPT_BUBBLES, 20)
    pump(0.5)
    turn, _gap = beat.stop()
    print(f"\nN5-L2 proofs: turn {turn * 1000:.0f} ms (budget {budget * 1000:.0f})")
    HB.assert_turn(turn, "600 long sends proven not sent")
    assert turn < 0.6 * budget, f"proofs: a {turn * 1000:.0f} ms turn (headroom wanted)"
    beat = HB.Heartbeat()
    select(window, BEN)
    select(window, ADA)
    assert wait_for(lambda: len(pending_bubbles(window)) >= W.MAX_KEPT_BUBBLES, 20)
    pump(0.5)
    turn, _gap = beat.stop()
    print(f"N5-L2 reselect: turn {turn * 1000:.0f} ms")
    HB.assert_turn(turn, "a conversation of 500 long kept sends reselected")
    assert turn < 0.6 * budget, f"reselect: a {turn * 1000:.0f} ms turn (headroom wanted)"
    assert window.chat.verticalScrollBar().value() >= window.chat.verticalScrollBar().maximum() - 80


# ---------------------------------------------------------------------------
# N5-L3 - a window opened from an ADB pane learns the device id and adopts by it
# ---------------------------------------------------------------------------

class PaneSession:
    """What a pane hands the window: an ADB session (exec is all it looks for)."""

    def exec(self, *a, **k):  # pragma: no cover - never called (describe is stood in for)
        raise OSError("not here")


def test_sad_n5l3_a_pane_window_adopts_after_the_companions_data_was_cleared(answers,
                                                                           monkeypatch):
    session = PaneSession()
    target = MT.PhoneTarget("adb", TARGET.key, "0123456789", handle=session)

    def describe(target_, cancel):
        time.sleep(0.3)                   # (after the connect, as from a real phone)
        return replace(target_, label="Pixel · 0123456789 · USB", device="dev-pane")

    monkeypatch.setattr(W, "_describe", describe)
    phone = make_phone()
    window = open_window(phone, target)
    assert wait_for(lambda: window.target.device == "dev-pane", 5)
    select(window, ADA)
    phone.drop_before_answer.add("sms.send")
    window.compose.text.setPlainText("Before the data clear")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["unknown"], 10)
    assert wait_for(lambda: any(r["device"] == "dev-pane" for r in on_disk(window).values()), 5)
    window.close()
    pump(0.5)
    phone.drop_before_answer.clear()
    phone.wipe_store()                    # a new store: a new outbox key
    again = open_window(phone, replace(target))
    select(again, ADA)
    assert wait_for(lambda: any(m.body == "Before the data clear"
                                for m in pending_bubbles(again)), 10)


# ---------------------------------------------------------------------------
# N5-L4 - one stalled lock holder costs one wait, not one a send
# ---------------------------------------------------------------------------

def test_sad_n5l4_send_behind_changed_sends_and_a_stalled_holder_says_so_in_one_wait(
        answers, monkeypatch):
    monkeypatch.setattr(MO, "LOCK_WAIT_S", 1.5)
    phone = make_phone()
    box = open_sends(phone, 5, states=("pending",))
    window = open_window(phone)
    select(window, ADA)
    assert wait_for(lambda: len(window._sends) >= 5, 10)
    child = _holder(box.dir / ".lock")
    try:
        for job in list(window._sends.values())[:5]:
            window._set_send_state(job, "unknown", 0)
            window._save(job)
        pump(MO.SAVE_GAP_S + 0.1)               # (the flush of the 5 is on its way)
        started = time.monotonic()
        window.compose.text.setPlainText("Behind the flush")
        window.send()
        assert wait_for(lambda: warnings_of(answers), 15)
        waited = time.monotonic() - started
        assert waited <= MO.LOCK_WAIT_S + 1.0, f"the warning came after {waited:.1f} s"
        assert not any(s["text"] == "Behind the flush" for s in phone.sent)
    finally:
        child.kill()
        child.wait()


QUITTER = textwrap.dedent('''
    import os, sys, time
    sys.path.insert(0, {root!r})
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from pathlib import Path
    from core import open_limits as OL
    OL.SETTINGS_PATH = Path({settings!r})
    from core import messages_outbox as MO
    MO.LOCK_WAIT_S = 1.0
    from tests.test_messages_review import make_phone, wait_for, pump
    from tests.test_messages_review2 import open_window
    from tests.test_messages_review4 import _holder, open_sends
    phone = make_phone()
    box = open_sends(phone, 5, states=("pending",))
    window = open_window(phone)
    assert wait_for(lambda: len(window._sends) >= 5, 10)
    child = _holder(box.dir / ".lock")
    for job in list(window._sends.values())[:5]:
        window._set_send_state(job, "unknown", 0)
        window._save(job)
    window.close()
    started = time.monotonic()
    import atexit
    atexit.register(lambda: (print("ended after %.2f" % (time.monotonic() - started), flush=True),
                             child.kill()))
''')


def test_sad_n5l4_quitting_never_waits_a_lock_wait_for_each_changed_send():
    from core import open_limits as OL

    child = subprocess.run(
        [sys.executable, "-c", QUITTER.format(root=str(ROOT), settings=str(OL.SETTINGS_PATH))],
        capture_output=True, text=True, timeout=120, cwd=str(ROOT))
    assert "ended after" in child.stdout, child.stderr[-2000:]
    waited = float(child.stdout.split("ended after ")[1].split()[0])
    assert waited <= 1.0 + 0.8, f"quitting waited {waited:.1f} s for a held lock"


# ---------------------------------------------------------------------------
# N5-L5 - only the process that will send a send may prove it "not sent"
# ---------------------------------------------------------------------------

def test_sad_n5l5_a_second_process_never_proves_a_queued_send_not_sent(answers):
    phone = make_phone()
    phone.method_delay["sms.send"] = 8.0
    first = open_window(phone)
    select(first, ADA)
    first.compose.text.setPlainText("X1: the slow one")
    first.send()
    assert wait_for(lambda: any(m == "sms.send" for m, _p in phone.requests), 5)
    first.compose.text.setPlainText("X2: queued behind it")
    first.send()
    queued = next(j for j in first._sends.values() if j.text.startswith("X2"))
    assert wait_for(lambda: queued.ref in on_disk(first), 3)
    # another axross on the same phone (its own outbox object, its own lock file descriptors)
    other_target = MT.PhoneTarget("adb", "adb:ANOTHER-PROCESS", "Another axross")
    second = open_window(phone, other_target)
    assert wait_for(lambda: queued.ref in second._sends, 10)
    pump(6.0)                                         # (two "not found" 3 s apart, were it free)
    job = second._sends[queued.ref]
    assert "unsent" not in job.states, job.states
    phone.method_delay.pop("sms.send")
    assert wait_for(lambda: any(s["text"].startswith("X2") for s in phone.sent), 15)


def test_happy_n5l5_a_killed_process_leaves_no_lease_behind(tmp_path):
    box = MO.Outbox("k", path=tmp_path / "phone")
    box.put(MO.Sent("r1", (ADA,), "t", states=["pending"]))
    box.note("r1").result(5)
    other = MO.Outbox("k", path=tmp_path / "phone")
    assert other.leased_elsewhere("r1")
    box.release("r1")
    assert not other.leased_elsewhere("r1")
    # a lease file a killed process left (no flock on it) is no lease
    (tmp_path / "phone" / "r2.lease").write_text("")
    assert not other.leased_elsewhere("r2")


# ---------------------------------------------------------------------------
# N5-L6 - Show finds the conversation also when the list is filtered
# ---------------------------------------------------------------------------

def test_sad_n5l6_show_clears_the_filter_to_reach_the_conversation(answers):
    phone = make_phone()
    open_sends(phone, 1)
    window = open_window(phone)
    select(window, BEN)
    assert wait_for(lambda: any(j.states == ["unsent"] for j in window._sends.values()), 25)
    ada = next(t for t in window.threads_model.threads if t.addresses == (ADA,))
    next(iter(window._sends.values())).thread_id = ada.id
    window.search.setText("Ben")
    pump(0.3)
    assert all(t.id != ada.id for t in window.threads_model.shown)
    press(window, "Show")
    assert wait_for(lambda: window.thread is not None and window.thread.id == ada.id, 5)
    assert wait_for(lambda: bubble_states(window) == ["failed"], 5)


def test_happy_n5l7_the_menu_helper_opens_the_menu_of_its_bubble_while_the_list_moves(
        answers, monkeypatch):
    from tests import test_messages_review2 as R2

    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    window.compose.text.setPlainText("Mine")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["delivered"], 10)
    bubble = pending_bubbles(window)[0]
    first = window.chat_model.items[0]
    plain_pump = R2.pump

    def pump_while_one_comes(seconds=0.05):
        # (a message put above while the helper waits: every row below moves)
        window.chat_model.add_newest(replace(first, id="sms:older", body="An older one",
                                             date_ms=first.date_ms - 60_000))
        plain_pump(seconds)

    monkeypatch.setattr(R2, "pump", pump_while_one_comes)
    APP.clipboard().clear()
    trigger(window, bubble, "Copy Text")
    assert APP.clipboard().text() == "Mine"


def test_sad_n5l7_contacts_that_arrive_after_a_selection_keep_it(answers):
    """The contacts' answer may come after a conversation was chosen (answers
    are handed on in slices now): the list is reset by it, and the open
    conversation must stay its current row, without a reload - the race
    behind test_sad_nl11's rare failure."""
    phone = make_phone()
    window = open_window(phone)
    select(window, BEN)
    opened = window.thread
    reloads = []
    window.chat_model.modelReset.connect(lambda: reloads.append(1))
    window._contacts_read(list(window.book.contacts))
    current = window.threads_model.thread_at(window.thread_list.currentIndex().row())
    assert current is not None and current.id == opened.id and not reloads
