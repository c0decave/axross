"""Messages: the sixth release review's lows (review-0.15.186-messages-6),
each a test that fails without its fix (N6-L1 ... N6-L4)."""

from __future__ import annotations

import fcntl
import os
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QEventLoop, QTimer  # noqa: E402

from core import messages_model as M  # noqa: E402
from core import messages_outbox as MO  # noqa: E402
from tests.test_messages_review import (  # noqa: E402,F401 - the shared fixtures
    ADA, APP, BEN, TARGET, Notes, answers, bubble_states, isolated, make_phone, pump, select,
    wait_for)
from tests.test_messages_review2 import open_window, pending_bubbles  # noqa: E402
from tests.test_messages_review5 import held, let_go  # noqa: E402
from ui import messages_window as W  # noqa: E402


# ---------------------------------------------------------------------------
# N6-L1 - a send stopped while it was noted keeps no lease
# ---------------------------------------------------------------------------

def test_sad_n6l1_a_send_stopped_while_noted_keeps_no_lease_once_the_lock_is_free(
        answers, monkeypatch):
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
        window.worker.cancel_all()                   # Stop, inside the note
        pump(0.3)
    finally:
        let_go(fd)                                   # the lock comes free: the note goes on
    pump(1.5)
    assert window.compose.message() == "Stopped while noted" and not phone.sent
    assert not window.outbox._leases                 # no descriptor kept
    assert not list(window.outbox.dir.glob("*.lease"))
    other = MO.Outbox(window.outbox.key)
    assert not any(other.leased_elsewhere(p.stem) for p in window.outbox.dir.glob("*.json"))


# ---------------------------------------------------------------------------
# N6-L2 - a bubble that waited in the queue shows its send as it is now
# ---------------------------------------------------------------------------

def test_sad_n6l2_a_queued_bubble_shows_the_state_its_send_has_when_it_goes_in(
        answers, monkeypatch):
    monkeypatch.setattr(W, "SLICE_PAUSE_MS", 400)    # (the queue goes in slowly)
    phone = make_phone()
    box = MO.Outbox(f"companion:{phone.store}")
    now = M.now_ms()
    for n in range(W.MAX_SEND_BUBBLES):
        # (another store's: the phone cannot answer for them - only the test changes them)
        box.put(MO.Sent(f"open-{n:03d}", (ADA,), f"Open {n}", None, now - 1000 + n, via="adb",
                        store="ff" * 16, floor=1, phone=TARGET.key, states=["pending"]))
    box.flush()
    window = open_window(phone)
    select(window, ADA)
    assert wait_for(lambda: len(window._sends) >= W.MAX_SEND_BUBBLES, 10)
    # (the conversation's first page in: its reset would take bubbles of
    # sends the phone itself does not have - these are the outbox's only)
    assert wait_for(lambda: not window.chat_model.loading, 10)
    assert wait_for(lambda: window._bubble_queue, 5)          # some still wait
    for job in list(window._sends.values()):                  # the phone's answers come
        window._set_send_state(job, "failed", 0, "the network refused it")
    assert wait_for(lambda: len(pending_bubbles(window)) == W.MAX_SEND_BUBBLES, 30), (
        len(pending_bubbles(window)), len(window._bubble_queue), len(window._bubbles_due),
        window._bubbles_running, sorted(set(j.states[0] for j in window._sends.values())))
    shown = {m.id: m.status for m in pending_bubbles(window)}
    assert set(shown.values()) == {"failed"}, sorted(set(shown.values()))


# ---------------------------------------------------------------------------
# N6-L3 - results keep coming while a result's callback shows a modal box
# ---------------------------------------------------------------------------

def test_sad_n6l3_results_reach_the_window_while_a_callback_shows_a_box(answers):
    phone = make_phone()
    window = open_window(phone)
    pump(0.3)
    arrived = []
    started = time.monotonic()

    def modal(_value):
        loop = QEventLoop()                          # (what a QMessageBox.exec runs)
        QTimer.singleShot(1500, loop.quit)
        loop.exec()

    window.worker.run(lambda cancel: None, modal, quiet=True)
    window.worker.run(lambda cancel: time.sleep(0.3) or "late", lambda v: arrived.append(
        (v, time.monotonic() - started)), quiet=True, lane=W.IMAGE_LANE)
    assert wait_for(lambda: arrived, 5)
    assert arrived[0][1] < 1.2, f"handed on after {arrived[0][1]:.2f} s (behind the box)"


# ---------------------------------------------------------------------------
# N6-L4 - a lease taken while another process sweeps is still a lease
# ---------------------------------------------------------------------------

def _between_open_and_lock(ref: str, action):
    """fcntl.flock that runs *action* once, just before the lease of *ref*
    is locked (between its open and its lock)."""
    real = fcntl.flock

    def flock(fd, op):
        if op == fcntl.LOCK_EX | fcntl.LOCK_NB and not flock.done and \
                os.readlink(f"/proc/self/fd/{fd}").endswith(f"{ref}.lease"):
            flock.done = True
            action()
        return real(fd, op)

    flock.done = False
    return flock


def test_sad_n6l4_a_sweep_between_the_open_and_the_lock_never_undoes_a_lease(monkeypatch):
    key = "companion:" + "ab" * 16
    a, b = MO.Outbox(key), MO.Outbox(key)            # (two processes: flock is per open file)
    a.put(MO.Sent("x-ref", (ADA,), "X", None, M.now_ms(), via="adb", states=["pending"]))
    a.write("x-ref")

    def sweep():
        with b._locked():
            b._sweep()                               # (B's load, at that moment)

    real = fcntl.flock
    monkeypatch.setattr(fcntl, "flock", _between_open_and_lock("x-ref", sweep))
    a.lease("x-ref")
    monkeypatch.setattr(fcntl, "flock", real)        # (only this: the fixture's patches stay)
    assert "x-ref" in a._leases and (a.dir / "x-ref.lease").exists()
    assert MO.Outbox(key).leased_elsewhere("x-ref")  # a third process sees it held
    a.release("x-ref")
    assert not MO.Outbox(key).leased_elsewhere("x-ref")


def test_happy_n6l4_a_sweep_still_removes_a_lease_nobody_holds(tmp_path):
    box = MO.Outbox("k", path=tmp_path / "phone")
    box.dir.mkdir(parents=True)
    (box.dir / "dead.lease").write_text("")          # (a killed process's)
    with box._locked():
        box._sweep()
    assert not (box.dir / "dead.lease").exists()
