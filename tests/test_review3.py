"""The third release review's findings outside the page drawing (0.15.186):
N3-M1 (Quick Connect read every profile's secrets on the GUI thread) and
the lows N3-L1 to N3-L9. The page drawing itself (N3-C1, N3-C2) is in
tests/test_html_safe_bounded.py and test_markdown_preview_off_gui_thread.py.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import QApplication, QMessageBox, QPushButton, QWidget  # noqa: E402

import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does

APP = QApplication.instance() or QApplication([])
DEJAVU = Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")
#: The child the font tests start instead of the real one: it only waits.
SLEEPER = "import time  # axross-review3-sleeper\ntime.sleep(60)\n"


def pump(until, seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until():
            return True
        time.sleep(0.01)
    return until()


def sleepers() -> int:
    """How many SLEEPER children run now."""
    count = 0
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                if b"axross-review3-sleeper" in fh.read():
                    count += 1
        except OSError:
            continue
    return count


@pytest.fixture
def no_boxes(monkeypatch):
    said = []
    for kind in ("information", "warning"):
        monkeypatch.setattr(QMessageBox, kind, lambda *a, **k: said.append(a[2]))
    return said


# -- N3-L1: Cancel ends the font child; two at most -------------------------------------------


@pytest.mark.skipif(not DEJAVU.exists() or not Path("/proc").is_dir(), reason="needs a font, /proc")
def test_sad_cancel_ends_the_font_drawing_child_and_two_run_at_most(monkeypatch, no_boxes):
    from core import font_worker
    from ui import background_task as BT
    from ui import font_viewer as FV

    monkeypatch.setattr(font_worker, "_CHILD_SOURCE", SLEEPER)
    tasks = [FV.open_font_preview(None, str(DEJAVU), "DejaVuSans.ttf") for _ in range(5)]
    assert pump(lambda: sleepers() >= 2, 10)
    pump(lambda: False, 0.5)
    assert sleepers() <= font_worker.MAX_CHILDREN, "more drawing children than allowed"
    for task in tasks:
        task.cancel()
    assert pump(lambda: sleepers() == 0, 5), f"{sleepers()} children left after Cancel"
    assert not [t for t in tasks if t in BT.RUNNING]


# -- N3-L2, N3-L6, N3-L8: the busy note --------------------------------------------------------


def test_sad_a_task_whose_owner_goes_is_cancelled_and_dropped():
    from PyQt6 import sip

    from ui import background_task as BT

    owner = QWidget()
    release = threading.Event()
    cancelled = []
    task = BT.start(owner, lambda: (release.wait(10), b"x" * 1000)[1], lambda r: pytest.fail("then"),
                    text="t", on_cancel=lambda: cancelled.append(1))
    sip.delete(owner)
    assert pump(lambda: task not in BT.RUNNING, 3), "a task of a deleted owner stays listed"
    release.set()
    pump(lambda: False, 0.2)
    assert cancelled == [1] and task.cancelled and task.state["result"] is None


def test_sad_a_cancel_from_code_on_the_busy_note_cancels():
    from ui import background_task as BT

    release = threading.Event()
    done = []
    task = BT.start(None, lambda: release.wait(10), done.append, text="t")
    assert pump(lambda: task.dialog is not None, 3)
    task.dialog.cancel()  # (QProgressDialog.cancel(): no canceled signal)
    assert pump(lambda: task.cancelled, 2)
    release.set()
    pump(lambda: False, 0.3)
    assert done == []


def test_happy_the_busy_note_does_not_take_the_focus():
    from PyQt6.QtCore import Qt

    from ui import background_task as BT

    release = threading.Event()
    task = BT.start(None, lambda: release.wait(10), lambda r: None, text="t")
    try:
        assert pump(lambda: task.dialog is not None, 3)
        assert task.dialog.testAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
    finally:
        task.cancel()
        release.set()


# -- N3-L3, N3-L9: the font's refusal in words, the palette read on the GUI thread ------------


def test_sad_a_refused_font_is_said_in_the_users_language_and_options_are_read_on_the_gui_thread(
        tmp_path, monkeypatch, no_boxes):
    pytest.importorskip("fontTools")
    from tests.test_font_preview_never_shadows_ui import build_font
    from ui import font_viewer as FV

    path = build_font(tmp_path, "f.ttf", upm=16, coord=8, ascent=32767, descent=-32768)
    threads = []
    real = QApplication.palette

    def palette(*a):
        threads.append(threading.current_thread() is threading.main_thread())
        return real(*a)

    monkeypatch.setattr(QApplication, "palette", staticmethod(palette))
    FV.open_font_preview(None, str(path), "f.ttf")
    assert pump(lambda: no_boxes, 30)
    assert "line height is out of all proportion" in no_boxes[0]
    assert "cannot be shown as a font" in no_boxes[0] and "could not be read as a font: it" not in no_boxes[0]
    assert threads and all(threads), "the palette was read off the GUI thread"
    from core import font_worker

    assert FV.refusal_text(font_worker.FontRefused("not_a_font")) == "it is no font Qt can read"


# -- N3-L4: the Qt variable stays axross's ----------------------------------------------------


def test_sad_the_2x_switch_does_not_reach_programs_started_for_the_user(monkeypatch):
    from core import qt_start
    from core.subprocess_env import clean_child_env, worker_env

    monkeypatch.delenv("QT_HIGHDPI_DISABLE_2X_IMAGE_LOADING", raising=False)
    monkeypatch.setattr(qt_start, "_SET_BY_AXROSS", set())
    qt_start.qt_argv(["axross"])
    assert os.environ["QT_HIGHDPI_DISABLE_2X_IMAGE_LOADING"] == "1"
    assert "QT_HIGHDPI_DISABLE_2X_IMAGE_LOADING" not in clean_child_env()
    assert worker_env().get("QT_HIGHDPI_DISABLE_2X_IMAGE_LOADING") == "1"  # (axross's own children)
    # a user's own setting is the user's: handed on
    monkeypatch.setattr(qt_start, "_SET_BY_AXROSS", set())
    monkeypatch.setenv("QT_HIGHDPI_DISABLE_2X_IMAGE_LOADING", "1")
    qt_start.qt_argv(["axross"])
    assert clean_child_env().get("QT_HIGHDPI_DISABLE_2X_IMAGE_LOADING") == "1"


# -- N3-L5: hung paths each in a folder of their own -------------------------------------------


def test_sad_a_missing_path_after_hung_ones_in_folders_of_their_own_is_said(monkeypatch):
    import main

    real = os.path.lexists

    def hung(path):
        if str(path).startswith("/hung-mount/"):
            time.sleep(5)
        return real(path)

    monkeypatch.setattr(os.path, "lexists", hung)
    paths = [f"/hung-mount/d{k}/f" for k in range(40)] + ["/no/such/thing-at-all"]
    said = main.command_line_targets_missing(main.build_parser().parse_args(["--", *paths]))
    assert said is not None and "thing-at-all" in said


# -- N3-M1: Quick Connect reads no secret to show its list ------------------------------------


def test_sad_quick_connect_lists_without_reading_a_secret_and_reads_one_off_the_gui_thread(
        monkeypatch):
    from core.profiles import ConnectionProfile
    from ui.main_window import MainWindow

    window = MainWindow()
    window._reconnect_timer.stop()
    try:
        profiles = {n: ConnectionProfile(name=n, protocol="sftp", host="h") for n in ("a", "b", "c")}
        reads = []

        def get(name):
            reads.append(threading.current_thread() is threading.main_thread())
            time.sleep(0.3)  # (a slow keyring)
            return profiles.get(name)

        monkeypatch.setattr(window._profile_manager, "get", get)
        monkeypatch.setattr(window._profile_manager, "peek", lambda name: profiles.get(name))
        monkeypatch.setattr(window._profile_manager, "list_names", lambda: sorted(profiles))
        window._recent_profiles = ["a", "b"]
        began = time.monotonic()
        menu = window._build_quick_connect_menu()
        assert time.monotonic() - began < 0.5 and reads == [], "the menu read the keyring"
        connected = []
        monkeypatch.setattr(window, "_quick_connect_profile", lambda p, **k: connected.append(p))
        window._with_secrets(profiles["b"], lambda p: window._quick_connect_profile(p))
        assert pump(lambda: connected, 5)
        assert connected == [profiles["b"]] and reads == [False]
        menu.deleteLater()
    finally:
        window.close()
        window.deleteLater()
