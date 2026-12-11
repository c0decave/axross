"""Release review 0.15.186, round 6: the lows.

* N6-L1: a quit during a short wait spun the GUI thread and never timed out.
* N6-L2: the FUSE unmount at a pane's close was modal to the hidden pane
  and raced the connection's release; Quit during it left the mount.
* N6-L3: Quit while an editor's save hung gave no way out.
* N6-L4: a write past its timeout went unsaid when it ended late, its
  widget took a second run meanwhile, and its box said "Keyring".
* N6-L5: the font child had the whole environment; a secret unset before
  the scrub stayed in /proc/<pid>/environ.
* N6-L6: the editor window wrote blind when its conflict check failed.
* N6-L7: tiles kept and fetched ahead.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does
from tests.bg_wait import wait_background  # noqa: E402

APP = QApplication.instance() or QApplication([])
ROOT = Path(__file__).resolve().parents[1]


def pump(until, seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until():
            return True
        time.sleep(0.005)
    return bool(until())


# -- N6-L1 -----------------------------------------------------------------------------------


def test_sad_a_quit_during_a_wait_ends_it_at_its_timeout_without_spinning():
    script = (
        "import sys, time, threading\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from PyQt6.QtCore import QTimer\n"
        "from PyQt6.QtWidgets import QApplication\n"
        "app = QApplication([])\n"
        "import ui\n"
        "from ui import off_gui as OG\n"
        "out = {}\n"
        "def go():\n"
        "    began, cpu = time.monotonic(), time.thread_time()\n"
        "    try:\n"
        "        OG.run_off_gui(lambda: time.sleep(6), timeout=1.0)\n"
        "        out['how'] = 'returned'\n"
        "    except OG.GaveUp:\n"
        "        out['how'] = 'gave up'\n"
        "    except OG.Cancelled:\n"
        "        out['how'] = 'cancelled'\n"
        "    out['took'] = time.monotonic() - began\n"
        "    out['cpu'] = time.thread_time() - cpu\n"
        "QTimer.singleShot(0, go)\n"
        "QTimer.singleShot(50, app.quit)\n"
        "app.exec()\n"
        "print(out['how'], round(out['took'], 2), round(out['cpu'], 2))\n"
    )
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
    proc = subprocess.run([sys.executable, "-c", script, str(ROOT)], env=env,
                          capture_output=True, text=True, timeout=60)
    how, took, cpu = proc.stdout.split()[-3:]
    assert how in ("gave up", "cancelled"), proc.stdout + proc.stderr[-2000:]
    assert float(took) < 3.0  # (the 1 s timeout - not the call's 6 s)
    assert float(cpu) < 0.5  # (no spin)


# -- N6-L2 -----------------------------------------------------------------------------------


class _Handle:
    def __init__(self, order: list, fail: bool = False, seconds: float = 0.4) -> None:
        self.order, self.fail, self.seconds = order, fail, seconds
        self.mount_point = "/mnt/x"

    def is_alive(self) -> bool:
        return True

    def unmount(self) -> None:
        time.sleep(self.seconds)
        self.order.append("unmount")
        if self.fail:
            raise OSError("busy")


@pytest.fixture
def window(tmp_path):
    from ui import main_window as MW

    with mock.patch("pathlib.Path.home", return_value=tmp_path):
        win = MW.MainWindow()
    win._reconnect_timer.stop()
    win._quit_with_transfers = True
    yield win
    win._pane_profiles.clear()
    for pane in win._panes:
        pane._fuse_handle = None
    win.close()
    win.deleteLater()


def test_sad_a_panes_mount_is_unmounted_before_its_connection_goes_and_in_the_background(
        window):
    from core.profiles import ConnectionProfile

    window._add_local_pane()
    pane = window._panes[-1]
    order: list[str] = []
    pane._fuse_handle = _Handle(order)
    window._pane_profiles[pane] = ConnectionProfile(name="srv", host="h")
    with mock.patch.object(window, "_release_pane_connection",
                           side_effect=lambda profile, backend: order.append("release")):
        began = time.monotonic()
        window._close_pane(pane)
        assert time.monotonic() - began < 0.3  # (the window goes on meanwhile)
        assert order == []
        assert wait_background()
    assert order == ["unmount", "release"]


def test_sad_quit_unmounts_first_and_asks_when_it_cannot(window, monkeypatch):
    order: list[str] = []
    window._panes[0]._fuse_handle = _Handle(order, fail=True, seconds=0.0)
    asked: list[str] = []
    answers = iter([QMessageBox.StandardButton.No, QMessageBox.StandardButton.Yes])
    monkeypatch.setattr(QMessageBox, "question", staticmethod(
        lambda parent, title, text, *a, **k: (asked.append(text), next(answers))[1]))
    window.show()
    window.close()
    assert window.isVisible() and asked and "could not be unmounted" in asked[0]
    window.close()  # asked again: Yes, quit with the mount left
    assert not window.isVisible() and len(asked) == 2


# -- N6-L3 -----------------------------------------------------------------------------------


def test_sad_closing_the_editor_while_its_save_hangs_offers_close_anyway(tmp_path, monkeypatch):
    from core.local_fs import LocalFS
    from ui import background_task as BT
    from ui.editor_window import EditorWindow

    gate = threading.Event()

    class Hung(LocalFS):
        def open_write(self, *a, **k):
            gate.wait(30)
            return super().open_write(*a, **k)

    path = tmp_path / "f.txt"
    path.write_text("one\n")
    window = EditorWindow()
    window.show()
    tab = window.open_file(Hung(), str(path))
    pump(lambda: not tab.loading, 5)
    tab.editor.setPlainText("two\n")
    asked: list[str] = []
    monkeypatch.setattr(BT, "close_while_saving",
                        lambda parent, what, more="": asked.append(what) or True)
    try:
        assert window.save_tab(tab) is None  # (it runs, and hangs)
        assert window.close() is False  # first: it waits for the save
        assert window.close() is True  # again: asked - Close Anyway
        assert asked == [tab.name]
        assert path.read_text() == "one\n"  # the file as it was
    finally:
        gate.set()
        wait_background()
        window.deleteLater()


# -- N6-L4 -----------------------------------------------------------------------------------


def test_sad_a_write_past_its_timeout_stays_busy_and_says_its_late_end():
    from PyQt6.QtWidgets import QProgressDialog

    from ui import background_task as BT

    ended: list = []
    failed: list = []
    gate = threading.Event()
    task = BT.start(None, lambda: gate.wait(10) and "written", ended.append,
                    failed=failed.append, write=True, timeout=0.3, text="Writing x…",
                    title="Encrypt")
    pump(lambda: task.timed_out, 5)
    pump(lambda: False, 0.2)
    note = next(w for w in QApplication.topLevelWidgets()
                if isinstance(w, QProgressDialog) and w.isVisible())
    assert "it goes on" in note.labelText() and note.windowTitle() == "Encrypt"
    assert failed == [] and ended == [] and task in BT.RUNNING  # (still busy)
    gate.set()
    assert wait_background()
    assert ended == ["written"] and failed == []  # (its late end is said)


def test_sad_an_ended_orphan_writes_failure_box_has_its_own_title(monkeypatch):
    from PyQt6.QtWidgets import QWidget

    from ui import background_task as BT

    owner = QWidget()
    boxes: list[str] = []
    monkeypatch.setattr(QMessageBox, "warning",
                        staticmethod(lambda parent, title, *a, **k: boxes.append(title)))
    gate = threading.Event()

    def write():
        gate.wait(10)
        raise OSError("disk full")

    BT.start(owner, write, lambda _r: None, write=True, text="Saving x…", title="Encrypt")
    from PyQt6 import sip

    sip.delete(owner)  # (its window gone while it writes)
    gate.set()
    assert wait_background()
    assert boxes == ["Encrypt"]


# -- N6-L5 -----------------------------------------------------------------------------------


def test_sad_the_font_child_gets_the_small_environment():
    from core import font_worker as FW

    with mock.patch.dict(os.environ, {"AXR_API_TOKEN": "sk-x", "DISPLAY": ":5",
                                      "XDG_RUNTIME_DIR": "/run/user/1",
                                      "https_proxy": "http://u:pw@p:1"}):
        env = FW._child_env()
    for name in ("AXR_API_TOKEN", "DISPLAY", "XDG_RUNTIME_DIR", "https_proxy"):
        assert name not in env


def test_sad_a_secret_unset_before_the_scrub_is_hidden_too():
    if not sys.platform.startswith("linux"):
        pytest.skip("/proc/<pid>/environ is Linux's")
    script = (
        "import os, sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "os.environ.pop('AXR_OLD_TOKEN')\n"
        "from core import env_scrub\n"
        "env_scrub.scrub()\n"
        "data = open(f'/proc/{os.getpid()}/environ', 'rb').read()\n"
        "print('secret' if b'sk-gone' in data or b'sk-kept' in data else 'clean',"
        " os.environ['AXR_API_TOKEN'])\n"
    )
    env = dict(os.environ, AXR_OLD_TOKEN="sk-gone", AXR_API_TOKEN="sk-kept")
    out = subprocess.run([sys.executable, "-c", script, str(ROOT)], env=env,
                         capture_output=True, text=True, timeout=60)
    assert out.stdout.split() == ["clean", "sk-kept"], out.stdout + out.stderr[-1000:]
    assert "env_scrub.scrub()" in (ROOT / "main.py").read_text()  # (at the start)


# -- N6-L6 -----------------------------------------------------------------------------------


def test_sad_the_editor_window_asks_when_its_conflict_check_fails(tmp_path, monkeypatch):
    from core.local_fs import LocalFS
    from core.text_document import TextDocument
    from tests.bg_wait import finished
    from ui.editor_window import EditorWindow

    path = tmp_path / "g.txt"
    path.write_text("one\n")
    window = EditorWindow()
    tab = window.open_file(LocalFS(), str(path))
    pump(lambda: not tab.loading, 5)
    tab.editor.setPlainText("two\n")
    asked: list[str] = []
    monkeypatch.setattr(QMessageBox, "question", staticmethod(
        lambda parent, title, text, *a, **k: (asked.append(title),
                                              QMessageBox.StandardButton.No)[1]))
    with mock.patch.object(TextDocument, "changed_on_disk", side_effect=OSError("timed out")):
        assert finished(window.save_tab, tab) is False
    assert asked == ["Not Checked"] and path.read_text() == "one\n"
    window.deleteLater()


# -- N6-L7 -----------------------------------------------------------------------------------


def test_edge_the_tiles_kept_are_fewer_and_the_view_comes_first():
    from ui import rendered_page as RP

    assert RP.KEEP_PIXELS <= 24_000_000
    page = RP.RenderedPage()
    try:
        page.resize(400, 300)
        page.tiles = [(float(y), 100.0, b"", (400, 100, 1600)) for y in range(0, 3000, 100)]
        asked: list[int] = []
        page._ask_tile = asked.append
        page.verticalScrollBar().setRange(0, 3000)
        page.verticalScrollBar().setValue(1000)
        page._want_visible()
        view = page.viewport().height()
        in_view = [i for i, (y, h, *_r) in enumerate(page.tiles) if y + h >= 1000 and
                   y <= 1000 + view]
        assert asked[:len(in_view)] == in_view  # the view first
        ahead = max(y for i, (y, *_r) in enumerate(page.tiles) if i in asked)
        assert ahead >= 1000 + view * (1 + RP.AHEAD_SCROLLED) - 100  # two views ahead
    finally:
        page.shutdown()
        page.deleteLater()


_COLLECTED_PAGE_THEN_STYLE = """
import gc, os, sys
from PyQt6.QtWidgets import QApplication
app = QApplication([])
from ui import rendered_page as RP
def leak():
    page = RP.RenderedPage()
    page.resize(400, 300)
    page.tiles = [(float(y), 100.0, b"", (400, 100, 1600)) for y in range(0, 3000, 100)]
    page._ask_tile = [].append
    page.verticalScrollBar().setRange(0, 3000)
    page.verticalScrollBar().setValue(1000)
    page.shutdown()
    page.deleteLater()
leak()
gc.collect()
app.setStyleSheet("")
app.setStyleSheet("QScrollBar:vertical { width: 30px; } QAbstractScrollArea { padding: 7px; }")
for widget in app.allWidgets():
    widget.ensurePolished()
print("alive")
"""


def test_sad_a_page_collected_before_its_deferred_delete_survives_a_theme_change():
    """The test above leaves its page to a deleteLater nobody ran; collected
    first, its scroll bar's lambda over the page crashed the next test's main
    window at its first theme (a segmentation fault in the full suite). The
    scroll bar now calls a method of the page, whose connection ends with it.
    In a child process: the old code ends it with SIGSEGV."""
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
    done = subprocess.run([sys.executable, "-c", _COLLECTED_PAGE_THEN_STYLE], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and "alive" in done.stdout, (done.returncode, done.stderr[-2000:])
