"""The Messages window never holds the GUI thread: a heartbeat on it
(tests/markdown_heartbeat.py) while

* a conversation of 100,000 messages is opened and scrolled up page after
  page (only what is scrolled to is read: the model never holds the whole
  thread), the window resized (every loaded bubble laid out again) and a
  new message arrives;
* a slow companion takes a second for every answer, while the user types,
  searches, switches conversations and closes the window.

A turn over the gate fails the test in every job (tests/conftest.py); a gap
over its budget is measured again before it fails.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets")

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import messages_adb as MA  # noqa: E402
from core import messages_transport as MT  # noqa: E402
from tests import markdown_heartbeat as HB  # noqa: E402
from tests.fake_companion import FakePhone, serve_pair  # noqa: E402
from ui import messages_window as W  # noqa: E402

APP = QApplication.instance() or QApplication([])
BIG = 100_000
TARGET = MT.PhoneTarget("adb", "adb:HEARTBEAT", "Heartbeat phone")
MEASURED: dict[str, tuple[float, float]] = {}


def pump(seconds: float = 0.05) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        time.sleep(0.003)


def wait_for(condition, seconds: float = 20.0) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if condition():
            return
        time.sleep(0.005)
    assert condition(), "the window never got there"


class Beat:
    """A heartbeat over a block; its turn and gap are judged when it ends."""

    def __init__(self, label: str) -> None:
        self.label = label

    def __enter__(self) -> "Beat":
        pump(0.02)
        self.heartbeat = HB.Heartbeat()
        return self

    def __exit__(self, kind, error, trace) -> None:
        turn, gap = self.heartbeat.stop()
        MEASURED[self.label] = (turn, gap)
        print(f"\nMESSAGES-HEARTBEAT {self.label}: longest turn {turn * 1000:.0f} ms, "
              f"longest gap {gap * 1000:.0f} ms")
        if kind is None:
            HB.assert_turn(turn, self.label)
            HB.assert_responsive(gap, self.label)


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    from core import open_limits as OL

    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    HB.settle_collector()
    yield
    for window in list(W._WINDOWS.values()):
        window.close()
    pump(0.1)


def window_on(phone: FakePhone) -> W.MessagesWindow:
    def factory(target, cancel, fallback=False):
        transport = MA.CompanionTransport(None, open_stream=lambda: serve_pair(phone),
                                          request_timeout=60, start_service=phone.start_service)
        transport.open(cancel)
        return transport

    window = W.MessagesWindow(TARGET, phones=lambda cancel: [TARGET], transport_factory=factory,
                              notifier=W.Notifier(bus=False))
    window.resize(1000, 700)
    window.show()
    return window


def test_edge_a_conversation_of_100000_messages_is_read_as_far_as_it_is_scrolled():
    phone = FakePhone()
    tid = phone.add_big_thread("+4915112340001", BIG)
    phone.add_sms("+4917612340002", "a short one")
    with Beat("open the window"):
        window = window_on(phone)
        wait_for(lambda: window.threads_model.rowCount() == 2)
    big = next(t for t in window.threads_model.threads if t.id == str(tid))
    assert big.count == BIG
    with Beat("open the 100k conversation"):
        window.thread_list.setCurrentIndex(window.threads_model.index(window.threads_model.row_of(big.id)))
        wait_for(lambda: window.chat_model.rowCount() == W.PAGE)
    bar = window.chat.verticalScrollBar()
    with Beat("scroll up through 15 pages"):
        for page in range(2, 17):
            bar.setValue(0)
            wait_for(lambda page=page: window.chat_model.rowCount() >= page * W.PAGE)
            pump(0.02)
    loaded = window.chat_model.rowCount()
    assert 16 * W.PAGE <= loaded < 20 * W.PAGE          # read as far as scrolled, no further
    assert window.chat_model.items[0].body.endswith(f"{BIG - loaded + 1} of the long talk")
    with Beat("resize with 3200 bubbles"):
        for width in (700, 1200, 900):
            window.resize(width, 700)
            pump(0.15)
    with Beat("a new message arrives"):
        phone.receive("+4915112340001", "new one at the end")
        wait_for(lambda: window.threads_model.shown[0].snippet == "new one at the end")
    with Beat("close"):
        window.close()
        pump(0.2)


def test_edge_a_slow_companion_never_holds_the_window():
    phone = FakePhone()
    for n in range(30):
        phone.add_sms(f"+49151123400{n:02d}", f"text {n}")
    phone.add_contact("Ada Lindqvist", "+4915112340001")
    phone.delay = 1.0
    with Beat("connect to a slow companion"):
        window = window_on(phone)
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:   # the user types meanwhile
            QTest.keyClicks(window.search, "a")
            pump(0.05)
            window.search.clear()
        wait_for(lambda: window.threads_model.rowCount() == 30, 30)
    with Beat("switch conversations while each answer takes a second"):
        for row in (0, 5, 9, 3):
            window.thread_list.setCurrentIndex(window.threads_model.index(row))
            pump(0.1)
            QTest.keyClicks(window.compose.text, "typing ")
            pump(0.1)
        wait_for(lambda: window.chat_model.rowCount() == 1, 30)
        assert window.thread.id == window.threads_model.thread_at(3).id
    with Beat("stop and close while the phone still answers"):
        window.search_messages()
        window.worker.cancel_all()
        window.close()
        pump(0.3)
    from PyQt6 import sip

    assert sip.isdeleted(window) or not window.isVisible()


def _camera_jpeg(width: int, height: int, seed: int) -> bytes:
    """A JPEG like a camera's: full size, a noisy picture (some MiB)."""
    import random

    from PyQt6.QtCore import QBuffer, QIODevice
    from PyQt6.QtGui import QColor, QImage, QPainter

    rng = random.Random(seed)
    tile = QImage(256, 256, QImage.Format.Format_RGB32)
    tile.fill(QColor(rng.randrange(256), rng.randrange(256), rng.randrange(256)))
    painter = QPainter(tile)
    for _ in range(1200):
        painter.fillRect(rng.randrange(256), rng.randrange(256), 3, 3,
                         QColor(rng.randrange(256), rng.randrange(256), rng.randrange(256)))
    painter.end()
    image = QImage(width, height, QImage.Format.Format_RGB32)
    painter = QPainter(image)
    painter.drawTiledPixmap(0, 0, width, height, __import__("PyQt6.QtGui", fromlist=["QPixmap"])
                            .QPixmap.fromImage(tile))
    painter.end()
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "JPEG", 90)
    return bytes(buffer.data())


def test_edge_camera_photos_and_mms_pictures_are_decoded_off_the_gui_thread():
    """H6: contact photos and MMS pictures as phones send them - camera JPEGs
    of 4000 x 3000, and one PNG of 7000 x 7000 (too many pixels: not decoded
    at all) - decoded on workers; the window answers throughout."""
    from PyQt6.QtCore import QBuffer, QIODevice
    from PyQt6.QtGui import QImage

    phone = FakePhone()
    photos = [_camera_jpeg(3000, 3000, n) for n in range(7)]
    huge = QImage(7000, 7000, QImage.Format.Format_RGB32)
    huge.fill(0x336699)
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    huge.save(buffer, "PNG")
    photos.append(bytes(buffer.data()))
    for n, photo in enumerate(photos):
        phone.add_contact(f"Person {n}", f"+49151000000{n:02d}", photo=photo)
        phone.add_sms(f"+49151000000{n:02d}", f"hello {n}")
    pictures = [("image/jpeg", f"IMG_{n}.jpg", _camera_jpeg(4000, 3000, 100 + n)) for n in range(6)]
    for n in range(6):
        phone.add_mms("+4915100000000", f"picture {n}", [pictures[n]])
    with Beat("contact photos and camera pictures"):
        window = window_on(phone)
        wait_for(lambda: window.threads_model.rowCount() == 8 and len(window.book) == 8, 30)
        # (a row asks for its photo when it is painted)
        wait_for(lambda: window.thread_list.viewport().grab() is not None
                 and len(window.threads_model.photos) >= 8, 60)
        row = window.threads_model.row_of(next(t.id for t in window.threads_model.threads
                                               if t.addresses == ("+4915100000000",)))
        window.thread_list.setCurrentIndex(window.threads_model.index(row))
        # (a bubble asks for its picture when it is painted: scrolled through)
        bar = window.chat.verticalScrollBar()
        wait_for(lambda: bar.setValue((bar.value() + 150) % (bar.maximum() + 1)) is None
                 and window.chat.viewport().grab() is not None
                 and len(window.chat_model.thumbs) >= 6, 60)
        pump(0.3)
    decoded = [p for p in window.threads_model.photos.values() if not p.isNull()]
    assert len(decoded) == 7                     # (the 49-megapixel PNG: initials instead)
    assert all(max(p.width(), p.height()) <= W.PHOTO_SIDE for p in decoded)
    window.close()
