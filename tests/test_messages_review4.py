"""Messages: the fourth release review's findings (review-0.15.186-messages-4),
each a test that fails without its fix (N4-M1 ... N4-L6)."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtGui import QImage  # noqa: E402

from core import messages_model as M  # noqa: E402
from core import messages_outbox as MO  # noqa: E402
from core import messages_transport as MT  # noqa: E402
from tests import markdown_heartbeat as HB  # noqa: E402
from tests.test_messages_review import (  # noqa: E402,F401 - the shared fixtures
    ADA, APP, BEN, TARGET, Notes, answers, bubble_states, isolated, make_phone, pump, select,
    wait_for)
from tests.test_messages_review2 import (  # noqa: E402
    HalfwayTransport, menu_of, open_window, pending_bubbles, trigger)
from ui import messages_window as W  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def on_disk(window_or_dir) -> dict[str, dict]:
    folder = getattr(window_or_dir, "outbox", None)
    folder = folder.dir if folder is not None else Path(window_or_dir)
    return {p.stem: json.loads(p.read_text()) for p in folder.glob("*.json")}


def warnings_of(asked):
    return [str(a) for a in asked if "Not Sent" in str(a)]


def banner_actions(window) -> list[str]:
    return [b.text() for b in window.send_banner.buttons if b.isVisibleTo(window.send_banner)]


def press(window, label: str) -> None:
    for n, button in enumerate(window.send_banner.buttons):
        if button.isVisibleTo(window.send_banner) and button.text() == label:
            window.send_banner._clicked(n)
            return
    raise AssertionError(f"no {label!r} in {banner_actions(window)}")


def open_sends(phone, count: int, *, address: str = ADA, states=("unknown",)) -> MO.Outbox:
    """*count* sends an earlier run of axross left open for *address*, on
    disk under *phone*'s store - the phone never got them (it proves it)."""
    box = MO.Outbox(f"companion:{phone.store}")
    now = M.now_ms()
    for n in range(count):
        box.put(MO.Sent(f"left-{n:03d}", (address,), f"Left over {n}", None, now - 1000 + n,
                        via="adb", store=phone.store, floor=1, phone=TARGET.key,
                        states=list(states)))
    box.flush()
    return box


# ---------------------------------------------------------------------------
# N4-M1 - only a send this window queued and never began becomes "not sent"
# ---------------------------------------------------------------------------

def test_sad_n4m1_a_loaded_pending_send_keeps_its_state_when_the_window_closes(answers):
    phone = make_phone()
    phone.event_gap = 3600          # the phone keeps it "sending": no report comes
    first = open_window(phone)
    select(first, ADA)
    first.compose.text.setPlainText("Pending on the phone")
    first.send()
    assert wait_for(lambda: len(phone.sent) == 1 and bubble_states(first) == ["pending"], 10)
    first.close()
    pump(0.5)
    second = open_window(phone)
    select(second, ADA)
    assert wait_for(lambda: bubble_states(second) == ["pending"], 10)
    pump(2.5)                       # (asked: the phone says it is still sending)
    second.close()
    pump(0.5)
    (raw,) = on_disk(second).values()
    assert raw["states"] == ["pending"] and not raw["keep"]
    assert W.CLOSED_REASON not in raw["reasons"]
    third = open_window(phone)
    select(third, ADA)
    assert wait_for(lambda: bubble_states(third) == ["pending"], 10)
    phone.drop_sends()               # (the store forgot it: a day later)
    texts = menu_of(third, pending_bubbles(third)[0])
    assert "Send Again" not in texts                 # (it may have gone: asked, never resent)
    trigger(third, pending_bubbles(third)[0], "Ask the Phone")
    pump(2.0)
    assert len(phone.sent) == 1      # never twice
    assert "not sent" not in third.send_banner.text.text()


QUITTER = textwrap.dedent('''
    import os, sys, time
    sys.path.insert(0, {root!r})
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from pathlib import Path
    from core import open_limits as OL
    OL.SETTINGS_PATH = Path({settings!r})
    from core import messages_outbox as MO
    MO.SAVE_GAP_S = 5.0     # (only a write at the close itself is in time)
    from tests.test_messages_review import ADA, make_phone, wait_for, pump, select, bubble_states
    from tests.test_messages_review2 import open_window
    phone = make_phone()
    phone.event_gap = 3600
    window = open_window(phone)
    select(window, ADA)
    window.compose.text.setPlainText("Changed at the last moment")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["pending"], 10)
    pump(1.0)
    job = next(iter(window._sends.values()))
    window._set_send_state(job, "unknown", 0)     # (an answer lost, within SAVE_GAP_S)
    window._save(job)
    print(job.ref, window.outbox.dir, flush=True)
    window.close()
    started = time.monotonic()
    import atexit
    atexit.register(lambda: print("ended after %.2f" % (time.monotonic() - started), flush=True))
''')


def test_sad_n4m1_what_changed_just_before_quitting_is_on_disk_and_quit_is_not_held():
    from core import open_limits as OL

    child = subprocess.run(
        [sys.executable, "-c", QUITTER.format(root=str(ROOT), settings=str(OL.SETTINGS_PATH))],
        capture_output=True, text=True, timeout=60, cwd=str(ROOT))
    lines = child.stdout.split()
    assert len(lines) >= 2, child.stderr[-2000:]
    ref, folder = lines[0], Path(lines[1])
    assert on_disk(folder)[ref]["states"] == ["unknown"]     # (written before the end)
    # (the writer, no daemon, was waited for - and ended at once: atexit
    # runs after Python joined such threads)
    waited = float(child.stdout.split("ended after ")[1].split()[0])
    assert waited < 1.0, f"quitting waited {waited:.2f} s for the outbox"


class SlowPush(HalfwayTransport):
    """A Bluetooth push that went to the phone and whose end never comes
    while the window is open (the window closes on it)."""

    def __init__(self, gate: threading.Event):
        super().__init__()
        self.gate = gate

    def send(self, recipients, text, sim=None, cancel=MT.never, *, client_ref=""):
        self.sends.append((tuple(recipients), text, client_ref))
        while not self.gate.wait(0.05):
            if cancel():
                break
        idents = tuple(f"{client_ref}:{n}" for n in range(len(recipients)))
        raise MT.SendUncertain("may have gone", client_ref, idents=idents,
                               states=("unknown",) * len(recipients))


def test_sad_n4m1_a_bluetooth_push_cut_by_a_close_is_never_sent_twice_without_a_question(
        answers):
    from tests.test_messages_review2 import _bt_window

    gate = threading.Event()
    windows = []

    def window_on(transport):
        window = _bt_window(transport)
        window.thread_list.setCurrentIndex(window.threads_model.index(
            window.threads_model.row_of("t-ada")))
        pump(0.2)
        windows.append(window)
        return window

    first = SlowPush(gate)
    one = window_on(first)
    one.compose.text.setPlainText("Pushed")
    one.send()
    assert wait_for(lambda: first.sends, 5)
    one.close()
    pump(0.5)
    gate.set()
    two = window_on(HalfwayTransport())
    assert wait_for(lambda: bubble_states(two) == ["unknown"], 5)    # "?": it may have gone
    two.close()
    pump(0.5)
    third = HalfwayTransport()
    three = window_on(third)
    assert wait_for(lambda: bubble_states(three) == ["unknown"], 5)
    texts = menu_of(three, pending_bubbles(three)[0])
    assert "Send Again" in texts or "Send as a New Message…" in texts
    answers.clear()
    trigger(three, pending_bubbles(three)[0],
            "Send Again" if "Send Again" in texts else "Send as a New Message…")
    pump(0.5)
    assert any("Send as a New Message" in str(a) for a in answers)   # asked first


CHILD = textwrap.dedent('''
    import os, sys, time
    sys.path.insert(0, {root!r})
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from pathlib import Path
    from core import open_limits as OL
    OL.SETTINGS_PATH = Path({settings!r})
    from tests.test_messages_review import make_phone, wait_for, pump
    from tests.test_messages_review2 import open_window
    phone = make_phone()
    phone.store = {store!r}                       # the same phone's store: the same outbox
    phone.method_delay["sms.status"] = 60.0       # it cannot tell meanwhile
    window = open_window(phone)
    assert wait_for(lambda: {ref!r} in window._sends, 10)
    pump(0.3)
    window.close()
    pump(0.5)
    print("closed", flush=True)
''')


def test_sad_n4m1_a_second_process_never_marks_anothers_send_not_sent(answers, tmp_path):
    from core import open_limits as OL

    phone = make_phone()
    phone.method_delay["sms.send"] = 6.0          # A's send is on its way all along
    window = open_window(phone)
    select(window, ADA)
    window.compose.text.setPlainText("On its way in A")
    window.send()
    ref = next(iter(window._sends))
    assert wait_for(lambda: ref in on_disk(window), 3)
    child = subprocess.run(
        [sys.executable, "-c", CHILD.format(root=str(ROOT), settings=str(OL.SETTINGS_PATH),
                                            store=phone.store, ref=ref)],
        capture_output=True, text=True, timeout=60, cwd=str(ROOT))
    assert "closed" in child.stdout, child.stderr[-2000:]
    raw = on_disk(window)[ref]
    assert raw["states"] == ["pending"] and not raw["keep"]          # B left it as it was
    assert wait_for(lambda: bubble_states(window) in (["sent"], ["delivered"]), 15)
    assert len(phone.sent) == 1


# ---------------------------------------------------------------------------
# N4-M2 - Send never waits for the outbox on the GUI thread
# ---------------------------------------------------------------------------

HOLDER = textwrap.dedent('''
    import fcntl, os, sys, time
    fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    print("held", flush=True)
    time.sleep(3600)
''')


def _holder(lock: Path) -> subprocess.Popen:
    child = subprocess.Popen([sys.executable, "-I", "-c", HOLDER, str(lock)],
                             stdout=subprocess.PIPE, text=True)
    assert child.stdout.readline().strip() == "held"
    os.kill(child.pid, signal.SIGSTOP)           # (stopped with the lock: Ctrl+Z, a debugger)
    return child


def test_sad_n4m2_send_while_another_stopped_process_holds_the_lock_never_freezes(
        answers, monkeypatch):
    monkeypatch.setattr(MO, "LOCK_WAIT_S", 1.5)
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    assert wait_for(lambda: window.outbox is not None, 5)
    window.outbox.dir.mkdir(parents=True, exist_ok=True)
    child = _holder(window.outbox.dir / ".lock")
    try:
        pump(0.05)
        beat = HB.Heartbeat()
        window.compose.text.setPlainText("While the lock is held")
        window.send()
        pump(0.5)
        # waiting for the note: nothing went, the text stays, no second Send
        assert phone.sent == [] and window.compose.text.isReadOnly()
        assert not window.compose.send_button.isEnabled()
        assert wait_for(lambda: warnings_of(answers), 5)
        pump(0.2)
        turn, gap = beat.stop()
        HB.assert_turn(turn, "Send while another axross holds the outbox's lock")
        HB.assert_responsive(gap, "Send while another axross holds the outbox's lock")
        assert "another axross is using this phone's outbox" in warnings_of(answers)[0]
        pump(0.3)
        assert phone.sent == [] and not pending_bubbles(window)
        assert window.compose.text.toPlainText() == "While the lock is held"
        assert not window.compose.text.isReadOnly()
    finally:
        child.kill()
        child.wait()
    # the lock let go: the same text goes, once
    window.send()
    assert wait_for(lambda: len(phone.sent) == 1, 10)
    assert wait_for(lambda: window.compose.text.toPlainText() == "", 5)


def test_sad_n4m2_the_send_waits_for_its_note_before_it_goes(answers, monkeypatch):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    assert wait_for(lambda: window.outbox is not None, 5)
    window.outbox.dir.mkdir(parents=True, exist_ok=True)
    child = _holder(window.outbox.dir / ".lock")
    try:
        window.compose.text.setPlainText("Noted first")
        window.send()
        pump(1.0)
        assert phone.sent == []                      # not on disk: it does not go
        assert not on_disk(window)
    finally:
        os.kill(child.pid, signal.SIGCONT)
        child.kill()
        child.wait()
    assert wait_for(lambda: len(phone.sent) == 1, 10)
    assert not warnings_of(answers)


def test_sad_n4m2_send_while_2000_sends_are_read_never_freezes(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    box = open_sends(phone, 0)
    now = M.now_ms()
    for n in range(2000):
        box.put(MO.Sent(f"other-{n:04d}", (BEN,), "x" * 2000, None, now - n, via="adb",
                        store="cd" * 16, floor=1, phone="another", states=["unknown"]))
    box.flush()
    loader = threading.Thread(target=MO.Outbox(box.key).load)
    pump(0.05)
    beat = HB.Heartbeat()
    loader.start()
    pump(0.05)                                   # (the read under way)
    window.compose.text.setPlainText("Sent during a load")
    window.send()
    assert wait_for(lambda: len(phone.sent) == 1, 15)
    assert wait_for(lambda: not loader.is_alive(), 30)
    pump(0.2)
    turn, gap = beat.stop()
    print(f"\nN4-M2 load: turn {turn * 1000:.0f} ms gap {gap * 1000:.0f} ms raw "
          f"{beat.raw * 1000:.0f} ms blocked {beat.blocked * 1000:.0f} ms")
    HB.assert_turn(turn, "Send while 2,000 sends are read")
    HB.assert_responsive(gap, "Send while 2,000 sends are read")


# ---------------------------------------------------------------------------
# N4-M3 - a send proven "not sent" is never lost, wherever it is
# ---------------------------------------------------------------------------

def test_sad_n4m3_a_send_proven_not_sent_off_screen_is_kept_marked_and_shown(answers):
    phone = make_phone()
    open_sends(phone, 1)
    window = open_window(phone)
    select(window, BEN)                              # another conversation on screen
    assert wait_for(lambda: any(j.states == ["unsent"] for j in window._sends.values()), 25)
    pump(0.8)
    raw = on_disk(window)["left-000"]                # never deleted
    assert raw["states"] == ["unsent"] and raw["keep"]
    ada = next(t for t in window.threads_model.threads if t.addresses == (ADA,))
    assert ada.id in window.threads_model.not_sent   # its conversation says so
    assert "1 message was not sent" in window.send_banner.text.text()
    press(window, "Show")
    assert wait_for(lambda: window.thread is not None and window.thread.id == ada.id, 5)
    assert wait_for(lambda: bubble_states(window) == ["failed"], 5)
    bubble = pending_bubbles(window)[0]
    assert bubble.body == "Left over 0" and "Send Again" in menu_of(window, bubble)
    # it stays until the user acts - also in the next window
    window.close()
    pump(0.5)
    again = open_window(phone)
    select(again, ADA)
    assert wait_for(lambda: bubble_states(again) == ["failed"], 10)
    trigger(again, pending_bubbles(again)[0], "Send Again")
    assert wait_for(lambda: len(phone.sent) == 1, 10)
    assert wait_for(lambda: again.threads_model.not_sent == frozenset(), 5)


def test_sad_n4m3_sends_beyond_the_bubble_cap_proven_not_sent_are_kept(answers):
    phone = make_phone()
    count = W.MAX_SEND_BUBBLES + 10
    open_sends(phone, count)
    window = open_window(phone)
    select(window, ADA)
    assert wait_for(lambda: sum(1 for j in window._sends.values() if j.states == ["unsent"])
                    == count, 40)
    pump(0.8)
    assert len(on_disk(window)) == count                     # none lost
    assert f"{count} messages were not sent" in window.send_banner.text.text()
    # every one shown: beyond the cap of open ones, not one waits unseen
    assert wait_for(lambda: len(pending_bubbles(window)) == count, 5)
    window.forget_send(pending_bubbles(window)[0])
    pump(0.3)
    assert len(pending_bubbles(window)) == count - 1
    select(window, BEN)
    select(window, ADA)                                      # reselected: all still there
    assert wait_for(lambda: len(pending_bubbles(window)) == count - 1, 5)
    pump(0.8)
    assert len(on_disk(window)) == count - 1
    assert f"{count - 1} messages were not sent" in window.send_banner.text.text()


# ---------------------------------------------------------------------------
# Lows
# ---------------------------------------------------------------------------

def test_sad_n4l1_adopt_never_touches_another_phones_unreadable_file():
    other = MO.Outbox("companion:" + "ab" * 16)
    other.put(MO.Sent("theirs", (ADA,), "theirs", None, 1, via="adb", store="ab" * 16,
                      phone="adb:OTHER", device="dev-o", states=["unknown"]))
    other.flush()
    (other.dir / "torn.json").write_text('{"ref": "torn", "te')
    mine = MO.Outbox("companion:" + "cd" * 16)
    mine.put(MO.Sent("own", (ADA,), "own", None, 1, via="adb", store="cd" * 16,
                     phone="adb:MINE", states=["unknown"]))
    mine.flush()
    assert mine.adopt("adb:MINE", "dev-m") == 0
    assert (other.dir / "torn.json").exists() and (other.dir / "theirs.json").exists()
    assert not list(other.dir.glob("*.corrupt"))
    assert not mine.problems
    again = MO.Outbox(other.key)
    again.load()                                     # its own window says so
    assert [s.ref for s in again.entries()] == ["theirs"] and again.problems == ["torn.json"]


def test_sad_n4l2_a_phone_of_the_same_key_but_another_device_adopts_nothing():
    old = MO.Outbox("companion:" + "ab" * 16)
    old.put(MO.Sent("a-send", (ADA,), "A's", None, 1, via="adb", store="ab" * 16,
                    phone="adb:SAME@model", device="device-a", states=["unknown"]))
    old.put(MO.Sent("b-send", (ADA,), "B's own, before", None, 2, via="adb", store="ab" * 16,
                    phone="adb:SAME@model", device="device-b", states=["unknown"]))
    old.flush()
    new = MO.Outbox("companion:" + "cd" * 16)
    assert new.adopt("adb:SAME@model", "") == 0              # (unknown: refused)
    assert new.adopt("adb:SAME@model", "device-b") == 1
    assert [s.ref for s in new.entries()] == ["b-send"]
    left = MO.Outbox(old.key)
    left.load()
    assert [s.ref for s in left.entries()] == ["a-send"]     # A's stays A's


def test_happy_n4l2_the_device_id_is_read_hashed_and_checked():
    from core import messages_adb as MA

    class Tools:
        def __init__(self, out):
            self.out = out

        def run(self, *argv, **_k):
            assert argv == ("settings", "get", "secure", "android_id")
            return 0, self.out

    one, two = MA.device_id(Tools("9774d56d682e549c\n")), MA.device_id(Tools("1234abcd5678ef90"))
    assert one and two and one != two and "9774d56d682e549c" not in one
    assert MA.device_id(Tools("null")) == "" and MA.device_id(Tools("")) == ""


def test_sad_n4l2_the_window_notes_the_device_and_adopts_by_it(answers):
    phone = make_phone()
    target = MT.PhoneTarget("adb", TARGET.key, TARGET.label, device="device-b")
    old = MO.Outbox("companion:" + "ab" * 16)
    old.put(MO.Sent("a-send", (ADA,), "Another phone's", None, M.now_ms(), via="adb",
                    store="ab" * 16, phone=TARGET.key, device="device-a", states=["unknown"]))
    old.flush()
    window = open_window(phone, target)
    select(window, ADA)
    window.compose.text.setPlainText("Mine")
    window.send()
    assert wait_for(lambda: on_disk(window) and all(r["device"] == "device-b"
                                                    for r in on_disk(window).values()), 5)
    pump(1.0)
    assert "a-send" not in window._sends and not any(
        m.body == "Another phone's" for m in pending_bubbles(window))


THEMES = ("modern", "classic")


@pytest.mark.parametrize("theme", THEMES)
def test_sad_n4l3_presentation_mode_hides_the_draft_under_axross_own_themes(answers, theme):
    from ui import themes as TH

    def changed(a, b) -> int:
        a = a.toImage().convertToFormat(QImage.Format.Format_RGB32)
        b = b.toImage().convertToFormat(QImage.Format.Format_RGB32)
        return sum(1 for y in range(0, min(a.height(), b.height()), 2)
                   for x in range(0, min(a.width(), b.width()), 2) if a.pixel(x, y) != b.pixel(x, y))

    phone = make_phone()
    APP.setStyleSheet(TH.stylesheet_for(theme, "dark"))
    try:
        window = open_window(phone)
        select(window, ADA)
        edit = window.compose.text
        edit.setCursorWidth(0)
        window.set_private(True)
        pump(0.1)
        empty = edit.viewport().grab()
        edit.setPlainText("Secret draft to Ada, meet at 9")
        pump(0.1)
        assert changed(empty, edit.viewport().grab()) == 0
        edit.selectAll()
        pump(0.1)
        assert changed(empty, edit.viewport().grab()) == 0
        window.set_private(False)
        pump(0.1)
        assert changed(empty, edit.viewport().grab()) > 0     # (the check sees a draft)
    finally:
        APP.setStyleSheet("")


def test_sad_n4l4_the_unreadable_send_warning_stays_until_it_is_dismissed(answers):
    phone = make_phone()
    box = open_sends(phone, 0)
    box.dir.mkdir(parents=True, exist_ok=True)
    (box.dir / "torn.json").write_text('{"ref": "torn", "te')
    window = open_window(phone)
    select(window, ADA)
    assert wait_for(lambda: "could not be read" in window.send_banner.text.text(), 5)
    window.compose.text.setPlainText("A send that ends")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["delivered"], 10)
    pump(0.5)
    assert "could not be read" in window.send_banner.text.text()       # not overwritten
    window.close()                               # (the next window says it too)
    pump(0.3)
    window = open_window(phone)
    assert wait_for(lambda: "could not be read" in window.send_banner.text.text(), 5)
    press(window, "Dismiss")
    pump(0.5)
    assert "could not be read" not in window.send_banner.text.text()
    assert (box.dir / "torn.json.corrupt.seen").exists()
    window.close()
    pump(0.3)
    window = open_window(phone)
    pump(1.0)
    assert "could not be read" not in window.send_banner.text.text()
