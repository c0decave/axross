"""The media viewer on a system where QtMultimedia cannot load.

A build or distro without PyQt6.QtMultimedia (or one whose libpulse is
missing) must still open pictures and PDFs. The first version of the video
transport bar imported QtMultimedia while it was built, so ``MediaViewer()``
raised ModuleNotFoundError there and nothing opened at all. The bar is now
made only when video is supported, and imports QtMultimedia only where a
player exists.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import media_collect as MC  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from tests.media_testkit import requires_qtpdf, write_image, write_pdf  # noqa: E402
from ui import media_viewer as MV  # noqa: E402
from ui import video_controls as VC  # noqa: E402

APP = QApplication.instance() or QApplication([])


@pytest.fixture
def no_multimedia(monkeypatch):
    """Every import of QtMultimedia fails, as on a build without it."""
    monkeypatch.setitem(sys.modules, "PyQt6.QtMultimedia", None)
    monkeypatch.setitem(sys.modules, "PyQt6.QtMultimediaWidgets", None)
    monkeypatch.setattr(MV, "_video_ok", None)
    yield
    MV._video_ok = None


def _wait(cond, seconds: float = 10.0) -> bool:
    import time

    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if cond():
            return True
        time.sleep(0.005)
    return cond()


def test_happy_the_viewer_is_made_and_shown_without_qtmultimedia(no_multimedia):
    assert MV.video_supported() is False
    v = MV.MediaViewer(LocalFS())
    v.resize(700, 500)
    v.show()
    assert v.video_controls is None
    v.shutdown()
    v.close()


def test_happy_a_picture_opens_without_qtmultimedia(no_multimedia, tmp_path):
    img = write_image(tmp_path / "a.png")
    v = MV.MediaViewer(LocalFS())
    v.resize(700, 500)
    v.show()
    v.set_items([MC.MediaItem(str(img), "a.png", "", MC.IMAGE, img.stat().st_size, 0.0)])
    assert _wait(lambda: v.mode == "image")
    # the viewer's own keys and bars all work with no video bar behind them
    for key in (Qt.Key.Key_Plus, Qt.Key.Key_F, Qt.Key.Key_Space, Qt.Key.Key_I, Qt.Key.Key_I):
        QTest.keyClick(v, key)
    v.start_slideshow()
    v.stop_slideshow()
    v.hide()
    v.show()
    assert all(b.isVisible() for b in v._picture_buttons)
    v.shutdown()
    v.close()


@requires_qtpdf
def test_happy_a_pdf_opens_without_qtmultimedia(no_multimedia, tmp_path):
    pdf = write_pdf(tmp_path / "d.pdf", pages=2)
    v = MV.MediaViewer(LocalFS())
    v.resize(700, 500)
    v.show()
    v.set_items([MC.MediaItem(str(pdf), "d.pdf", "", MC.PDF, pdf.stat().st_size, 0.0)])
    assert _wait(lambda: v.mode == "pdf")
    QTest.keyClick(v, Qt.Key.Key_Down)
    v.shutdown()
    v.close()


def test_sad_a_video_without_qtmultimedia_says_why_and_the_viewer_goes_on(no_multimedia, tmp_path):
    clip = tmp_path / "c.mp4"
    clip.write_bytes(b"\x00" * 64)
    img = write_image(tmp_path / "a.png")
    v = MV.MediaViewer(LocalFS())
    v.resize(700, 500)
    v.show()
    v.set_items([MC.MediaItem(str(clip), "c.mp4", "", MC.VIDEO, 64, 0.0),
                 MC.MediaItem(str(img), "a.png", "", MC.IMAGE, img.stat().st_size, 0.0)])
    assert _wait(lambda: v.mode == "placeholder")
    assert "QtMultimedia" in v.placeholder_text()
    QTest.keyClick(v, Qt.Key.Key_PageDown)
    assert _wait(lambda: v.mode == "image")
    v.shutdown()
    v.close()


def test_happy_the_bar_alone_is_made_and_released_without_qtmultimedia(no_multimedia):
    bar = VC.VideoControls()
    bar.new_media()
    bar.set_slideshow(True)
    bar.set_slideshow(False)
    assert not bar.looping() and bar.state_text() == ""
    bar.release()
