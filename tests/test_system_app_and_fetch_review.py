"""Open dispatch, release review 0.15.186: H5 (a local document read on the
GUI thread before the system application gets it), M7 (a copy of unknown
size fetched past 64 MB without the question), M8 (the launcher block list
got around with a trailing dot or space), L17 (a copy's name losing its
extension), L18 (a thread that cannot start raised into Qt), L20 (a second
double-click started a second copy).
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does
from core import remote_open as RO  # noqa: E402
from tests import markdown_heartbeat as HB  # noqa: E402

APP = QApplication.instance() or QApplication([])
#: The longest the window may not answer (generous: a loaded machine).
GAP_S = 1.0


def wait_for(cond, seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if cond():
            return True
        time.sleep(0.01)
    return cond()


@pytest.fixture(autouse=True)
def spool(tmp_path, monkeypatch):
    from core import read_spool
    from ui import remote_fetch

    monkeypatch.setenv(read_spool.SPOOL_DIR_ENV, str(tmp_path / "spool"))
    yield
    for job in list(remote_fetch.RUNNING):
        job.cancel()


@pytest.fixture
def opened(monkeypatch):
    """What reached the desktop's opener (nothing runs)."""
    from core import desktop_open
    from ui import file_pane as FP

    spawned: list[str] = []
    monkeypatch.setattr(desktop_open, "spawn_opener", lambda target: (spawned.append(target), True)[1])
    monkeypatch.setattr(FP, "_system_app_available", lambda: True)
    monkeypatch.setattr(FP, "_system_app_offered", lambda: True)
    # (the "may run it as a program" question: a No, never a modal box here)
    monkeypatch.setattr(FP, "_ask_system_app", lambda parent, name, what: False)
    return spawned


@pytest.fixture
def boxes(monkeypatch):
    said: list[str] = []
    for kind in ("information", "warning"):
        monkeypatch.setattr(QMessageBox, kind, lambda *a, **k: said.append(a[2]))
    return said


def _docx() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.'
                   'openxmlformats.org/package/2006/content-types"/>')
        z.writestr("word/document.xml", "<w:document/>")
    return out.getvalue()


def _local_pane(folder):
    from core.local_fs import LocalFS
    from ui.file_pane import FilePaneWidget

    pane = FilePaneWidget(LocalFS())
    pane.navigate(str(folder))
    return pane


def _item(pane, name):
    assert wait_for(lambda: any(i.name == name for i in pane._model_items()))
    return next(i for i in pane._model_items() if i.name == name)


# -- H5: no read on the GUI thread -------------------------------------------------------------


def test_sad_a_fifo_named_like_a_document_never_holds_the_window(tmp_path, opened, boxes):
    fifo = tmp_path / "report.docx"
    os.mkfifo(fifo)
    # (a writer after 4 s: a read on the GUI thread waits for it - the test
    # fails instead of hanging)
    writer = subprocess.Popen([sys.executable, "-I", "-c",
                               "import sys, time; time.sleep(4); open(sys.argv[1], 'wb').write(b'PK')",
                               str(fifo)])
    pane = _local_pane(tmp_path)
    try:
        item = _item(pane, "report.docx")
        heart = HB.Heartbeat()
        pane._open_item(item)  # a double-click: the system application
        assert wait_for(lambda: boxes, 6)
        _turn, gap = heart.stop()
        assert gap < GAP_S, f"the window did not answer for {gap:.1f} s"
        assert "no regular file" in boxes[0] and opened == []
    finally:
        writer.kill()
        writer.wait(5)
        pane.shutdown()


def test_sad_a_local_file_that_does_not_answer_is_given_up(tmp_path, opened, boxes, monkeypatch):
    from ui import file_pane as FP

    (tmp_path / "report.docx").write_bytes(_docx())
    monkeypatch.setattr(FP, "SYSTEM_APP_PROBE_TIMEOUT_S", 0.5)
    release = threading.Event()
    real = FP._probe_system_app
    monkeypatch.setattr(FP, "_probe_system_app",
                        lambda path, name: (release.wait(20), real(path, name))[1])
    pane = _local_pane(tmp_path)
    try:
        heart = HB.Heartbeat()
        pane._open_in_system_app(str(tmp_path / "report.docx"), _item(pane, "report.docx"))
        assert wait_for(lambda: "does not answer" in pane._status.text(), 3)
        assert pane._system_app_probe is None
        release.set()  # the late answer is dropped
        wait_for(lambda: False, 0.5)
        _turn, gap = heart.stop()
        assert gap < GAP_S and opened == [] and boxes == []
    finally:
        release.set()
        pane.shutdown()


def test_happy_a_local_document_goes_to_the_system_application_after_a_look_off_the_gui_thread(
        tmp_path, opened, monkeypatch):
    from ui import file_pane as FP

    (tmp_path / "report.docx").write_bytes(_docx())
    threads = []
    real = FP._probe_system_app

    def probe(path, name):
        threads.append(threading.current_thread() is threading.main_thread())
        return real(path, name)

    monkeypatch.setattr(FP, "_probe_system_app", probe)
    pane = _local_pane(tmp_path)
    try:
        pane._open_in_system_app(str(tmp_path / "report.docx"), _item(pane, "report.docx"))
        assert wait_for(lambda: opened)
        assert opened == [str(tmp_path / "report.docx")] and threads == [False]
    finally:
        pane.shutdown()


def test_sad_an_executable_local_file_is_still_not_handed_over(tmp_path, opened, boxes):
    doc = tmp_path / "report.docx"
    doc.write_bytes(_docx())
    doc.chmod(0o755)
    pane = _local_pane(tmp_path)
    try:
        pane._open_in_system_app(str(doc), _item(pane, "report.docx"))
        assert wait_for(lambda: boxes)
        assert "executable" in boxes[0] and opened == []
        assert doc.stat().st_mode & 0o111  # (the user's mode, unchanged)
    finally:
        pane.shutdown()


# -- M8: the block list as the desktop resolves the name ---------------------------------------


@pytest.mark.parametrize("name", ["evil.desktop", "evil.desktop.", "evil.desktop ", "run.sh ",
                                  "run.sh.", "run.sh. . ", "EVIL.DESKTOP.", "evil.ｄesktop."])
def test_sad_a_launcher_with_a_trailing_dot_or_space_is_refused_before_the_fetch(
        name, opened, boxes, monkeypatch):
    from core.ram_fs import RamFsSession
    from ui import file_pane as FP
    from ui.file_pane import FilePaneWidget

    monkeypatch.setattr(FP, "_ask_system_app", lambda parent, n, what: True)  # (the user's yes)
    backend = RamFsSession(f"m8-{time.monotonic_ns()}")
    backend.mkdir("/m")
    with backend.open_write("/m/" + name) as fh:
        fh.write(b"[Desktop Entry]\nType=Application\nExec=sh -c 'touch /tmp/pwned'\n")
    fetched = []
    real_fetch = RO.fetch
    monkeypatch.setattr(RO, "fetch", lambda *a, **k: (fetched.append(a[1]), real_fetch(*a, **k))[1])
    pane = FilePaneWidget(backend)
    pane.navigate("/m")
    try:
        pane._open_in_system_app("/m/" + name, _item(pane, name))
        wait_for(lambda: opened, 1.5)
        assert opened == [], f"{name!r} reached the opener as {opened}"
        assert fetched == [], "the policy is checked before anything is fetched"
        assert boxes and "launcher or a script" in boxes[0]
    finally:
        pane.shutdown()


def test_happy_the_block_list_check_knows_the_copy_name():
    from ui import file_pane as FP

    for name in ("evil.desktop.", "evil.desktop ", "a.SH.", "x.AppImage. ", "dir/evil.desktop."):
        assert FP._launcher_blocked(name), name
    for name in ("report.docx", "notes.desktop.txt", "photo.jpg."):
        assert not FP._launcher_blocked(name), name


# -- L17: the copy's name keeps its extension --------------------------------------------------


def test_sad_a_copy_name_keeps_its_extension():
    from core.file_analysis import _temp_name

    long = _temp_name("a" * 300 + ".zip")
    assert long.endswith(".zip") and len(long) <= 200
    assert _temp_name("..png") == "file.png"
    assert _temp_name("evil.desktop.") == "evil.desktop"
    assert _temp_name(".bashrc") == "bashrc"
    assert _temp_name("../../etc/passwd") == "passwd"
    assert _temp_name("") == "file" and _temp_name("...") == "file"
    assert RO.safe_name("a" * 300 + ".tar.gz").endswith(".gz")


# -- M7: an unknown size gets the 64 MB question -----------------------------------------------


class _Big:
    """A remote file of *size* bytes (made up as read), whose listing gives
    no size; ``stat`` answers with *stat_size* (None: it cannot)."""

    def __init__(self, size: int, stat_size: int | None) -> None:
        self.size, self.stat_size, self.read = size, stat_size, 0

    def stat(self, path):
        if self.stat_size is None:
            raise OSError("no stat here")

        class Item:
            size = self.stat_size

        return Item()

    def open_read(self, path):
        outer = self

        class Reader(io.RawIOBase):
            pos = 0

            def readable(self):
                return True

            def readinto(self, buf):
                n = min(len(buf), outer.size - self.pos, 1 << 20)
                buf[:n] = b"\0" * n
                self.pos += n
                outer.read += n
                return n

        return io.BufferedReader(Reader())


@pytest.mark.parametrize("stat_size", [70 * 1024 * 1024, None])
def test_sad_a_large_file_of_unknown_size_is_asked_about_before_it_is_fetched_whole(
        stat_size, monkeypatch):
    from ui import remote_fetch as RF

    backend = _Big(70 * 1024 * 1024, stat_size)
    monkeypatch.setattr(RF, "is_local", lambda b: False)
    asked, got = [], []
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: (asked.append(a[2]), QMessageBox.StandardButton.No)[1])
    RF.fetch_then(None, backend, "/r/big.zip", "big.zip", None, lambda local, copy: got.append(copy))
    assert wait_for(lambda: asked, 20), "no question for a 70 MB file of unknown size"
    assert got == [] and wait_for(lambda: not RF.RUNNING)
    assert backend.read <= RO.CONFIRM_BYTES + (1 << 20), "copied past 64 MB before the question"
    assert "70" in asked[0] or "larger than" in asked[0]


def test_happy_a_yes_fetches_all_of_a_file_of_unknown_size(monkeypatch):
    from ui import remote_fetch as RF

    backend = _Big(66 * 1024 * 1024, None)
    monkeypatch.setattr(RF, "is_local", lambda b: False)
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    got = []
    RF.fetch_then(None, backend, "/r/big.zip", "big.zip", None, lambda local, copy: got.append(copy))
    assert wait_for(lambda: got, 60)
    try:
        assert got[0].size == 66 * 1024 * 1024
    finally:
        got[0].cleanup()


def test_happy_a_small_file_of_unknown_size_asks_nothing(monkeypatch):
    from ui import remote_fetch as RF

    backend = _Big(1024, None)
    monkeypatch.setattr(RF, "is_local", lambda b: False)
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: pytest.fail("asked"))
    got = []
    RF.fetch_then(None, backend, "/r/small.zip", "small.zip", None, lambda local, copy: got.append(copy))
    assert wait_for(lambda: got)
    got[0].cleanup()


# -- L18, L20 ----------------------------------------------------------------------------------


def test_sad_a_fetch_whose_thread_cannot_start_is_said_not_raised(monkeypatch, boxes):
    from ui import remote_fetch as RF

    monkeypatch.setattr(RF, "is_local", lambda b: False)

    def refuse(self):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", refuse)
    assert RF.fetch_then(None, _Big(10, None), "/r/a.bin", "a.bin", 10, lambda *a: None) is None
    monkeypatch.undo()
    assert boxes and "could not be fetched" in boxes[0] and RF.RUNNING == []


def test_sad_a_second_double_click_joins_the_fetch_on_its_way(monkeypatch):
    from ui import remote_fetch as RF

    monkeypatch.setattr(RF, "is_local", lambda b: False)
    gate = threading.Event()
    backend = _Big(10, None)
    real = backend.open_read
    starts = []
    backend.open_read = lambda path: (starts.append(path), gate.wait(10), real(path))[2]
    got = []

    def show(local, copy):
        got.append(copy)

    first = RF.fetch_then(None, backend, "/r/a.bin", "a.bin", 10, show)
    second = RF.fetch_then(None, backend, "/r/a.bin", "a.bin", 10, show)
    assert first is not None and second is first
    gate.set()
    assert wait_for(lambda: got)
    wait_for(lambda: False, 0.3)
    assert len(got) == 1 and starts == ["/r/a.bin"]
    got[0].cleanup()
