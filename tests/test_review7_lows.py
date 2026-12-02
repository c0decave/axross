"""Release review 0.15.186, round 7: the lows.

* N7-L1: after Close Anyway, the write given up and ending late never replaces a newer save of
  the file - the newer one waits for it and its change check asks; one given up before it wrote
  writes nothing.
* N7-L2: after a clicked Save, the keys stay in the text (Return does not close the dialog).
* N7-L3: the text and hex editor dialogs say all through a save that the keys are refused.
* N7-L4: a busy note never covers a question: it waits until the question is answered.
* N7-L5: Quit right after closing a pane with a FUSE mount waits for its unmount.
* N7-L6: a write's note at its timeout shows no markup, and a note hidden by Cancel stays hidden.
* N7-L7: an encoding chosen during a save leaves the tab modified.
* N7-L8: a second Encrypt of the same file while the first runs is refused and said; a second
  Ctrl+S during a save saves again once it has ended.
* N7-L9: the tiles fetched past the view fit in what is kept.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication, QInputDialog, QMessageBox  # noqa: E402

from core.local_fs import LocalFS  # noqa: E402
from tests.bg_wait import finished, wait_background  # noqa: E402

APP = QApplication.instance() or QApplication([])


def pump(seconds: float, until=None) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until is not None and until():
            return True
        time.sleep(0.005)
    return bool(until()) if until is not None else True


class FirstWriteHeld(LocalFS):
    """A server whose first write is held until *gate* is set; later ones go through."""

    def __init__(self) -> None:
        super().__init__()
        self.gate = threading.Event()
        self.writes = 0

    def open_write(self, *a, **k):
        self.writes += 1
        if self.writes == 1:
            self.gate.wait(20)
        return super().open_write(*a, **k)


@pytest.fixture
def window():
    from ui.editor_window import EditorWindow

    win = EditorWindow()
    win.show()
    yield win
    for tab in win._tabs():
        tab.editor.document().setModified(False)
        tab.written = None
    win._busy.clear()
    win._close_after_saves = False
    win.close()
    win.deleteLater()
    pump(0.05)


# -- N7-L1 ---------------------------------------------------------------------------------------


def test_sad_a_write_given_up_by_close_anyway_never_replaces_a_newer_save(window, tmp_path):
    from ui import background_task as BT

    path = tmp_path / "a.txt"
    path.write_text("hello\n")
    backend = FirstWriteHeld()
    tab = window.open_file(backend, str(path))
    pump(0.3, lambda: not tab.loading)
    tab.editor.moveCursor(tab.editor.textCursor().MoveOperation.End)
    tab.editor.textCursor().insertText("x")
    tab.editor.moveCursor(tab.editor.textCursor().MoveOperation.End)
    assert window.save_tab(tab) is None  # (held)
    pump(0.2)
    window.close()  # closes once the save has ended
    with mock.patch.object(BT, "close_while_saving", return_value=True):
        window.close()  # Close Anyway
    pump(0.1)
    assert not window.isVisible() and path.read_text() == "hello\n"
    # Opened again, edited and saved: the old write still hangs.
    again = window.open_file(backend, str(path))
    window.show()
    pump(0.3, lambda: not again.loading)
    assert again.editor.toPlainText() == "hello\n"
    cursor = again.editor.textCursor()
    cursor.movePosition(cursor.MoveOperation.Start)
    cursor.movePosition(cursor.MoveOperation.EndOfLine)
    cursor.insertText("new")
    asked: list[str] = []
    done: list[bool] = []
    with mock.patch.object(QMessageBox, "question", side_effect=lambda *a, **k: (
            asked.append(a[2]), QMessageBox.StandardButton.Yes)[1]):
        window.save_tab(again, done=done.append)
        pump(0.5)
        assert path.read_text() == "hello\n" and not done  # (it waits for the earlier write)
        backend.gate.set()  # the old write ends after all ...
        assert pump(10, lambda: bool(done))
    # ... and the newer save, which waited for it, saw the file changed and asked.
    assert done == [True] and len(asked) == 1 and "changed" in asked[0]
    assert path.read_text() == "hellonew\n"
    assert not again.is_modified()


def test_sad_a_save_given_up_before_it_wrote_writes_nothing(tmp_path):
    from core.text_document import TextDocument, write_ticket

    path = tmp_path / "a.txt"
    path.write_text("hello\n")
    first, second = TextDocument(LocalFS(), str(path)), TextDocument(LocalFS(), str(path))
    first.load()
    second.load()
    held = threading.Event()
    release = threading.Event()

    class Held(LocalFS):
        """A device of its own (a LocalFS subclass): its first write is held."""

        def open_write(self, *a, **k):
            if not held.is_set():
                held.set()
                release.wait(10)
            return super().open_write(*a, **k)

    device = Held()
    first.backend = second.backend = device
    out: dict = {}
    writer = threading.Thread(target=lambda: out.update(first=first.save(["one", ""])))
    writer.start()
    assert held.wait(5)
    ticket = write_ticket(device, str(path))
    waiter = threading.Thread(target=lambda: out.update(second=second.save(["two", ""],
                                                                          ticket=ticket)))
    waiter.start()
    time.sleep(0.3)
    assert "second" not in out  # (one write of a file at a time: it waits)
    ticket.abandon()  # Close Anyway meanwhile
    waiter.join(5)
    assert out["second"] == "abandoned"
    release.set()
    writer.join(5)
    assert out["first"] == "saved" and path.read_text() == "one\n"


# -- N7-L2 / N7-L3 -------------------------------------------------------------------------------


class SlowWrite(LocalFS):
    """A write that takes a while - less than a busy note's delay (offscreen, the note takes
    the window's activation with it when it goes)."""

    def __init__(self) -> None:
        super().__init__()
        self.writing = threading.Event()

    def open_write(self, *a, **k):
        self.writing.set()
        time.sleep(0.15)
        return super().open_write(*a, **k)


def _text_dialog(tmp_path):
    from ui.text_editor import TextEditorDialog

    path = tmp_path / "t.txt"
    path.write_text("hello\n")
    dialog = TextEditorDialog(SlowWrite(), str(path))
    dialog.show()
    dialog.activateWindow()
    pump(0.3, lambda: not getattr(dialog, "loading", False))
    return dialog, path


def _hex_dialog(tmp_path):
    from ui.hex_editor import HexEditorDialog

    path = tmp_path / "h.bin"
    path.write_bytes(b"\x00\x01\x02\x03")
    dialog = HexEditorDialog(SlowWrite(), str(path))
    dialog.show()
    dialog.activateWindow()
    pump(0.3, lambda: not getattr(dialog, "loading", False))
    return dialog, path


@pytest.mark.parametrize("kind", ["text", "hex"])
def test_sad_after_a_clicked_save_the_keys_stay_in_the_view(tmp_path, kind, monkeypatch):
    from ui import background_task as BT

    # (no busy note: offscreen, a note is activated when shown, and takes the window's
    # activation with it when it goes - a window manager keeps it, tests/xwm_minimal.py)
    monkeypatch.setattr(BT, "BUSY_AFTER_MS", 60_000)
    dialog, _path = (_text_dialog if kind == "text" else _hex_dialog)(tmp_path)
    view = dialog._editor if kind == "text" else dialog._hex_widget
    try:
        view.setFocus()
        pump(0.1)
        QTest.keyClick(view, Qt.Key.Key_4 if kind == "hex" else Qt.Key.Key_X)
        pump(0.1)
        assert dialog._btn_save.isEnabled()
        QTest.mouseClick(dialog._btn_save, Qt.MouseButton.LeftButton)
        assert pump(5, lambda: getattr(dialog, "_saving", False))
        assert pump(5, lambda: not dialog._saving)
        pump(0.1)
        assert QApplication.focusWidget() is view, QApplication.focusWidget()
        QTest.keyClick(QApplication.focusWidget(), Qt.Key.Key_Return)
        pump(0.1)
        assert dialog.isVisible()  # (Return reached the view, not Close)
    finally:
        dialog._modified = False
        if kind == "hex":
            dialog._hex_widget._modified_offsets.clear()
        dialog.done(0)
        dialog.deleteLater()
        pump(0.05)


@pytest.mark.parametrize("kind", ["text", "hex"])
def test_sad_a_key_typed_during_a_save_is_refused_and_said(tmp_path, kind):
    dialog, _path = (_text_dialog if kind == "text" else _hex_dialog)(tmp_path)
    view = dialog._editor if kind == "text" else dialog._hex_widget
    try:
        view.setFocus()
        QTest.keyClick(view, Qt.Key.Key_4 if kind == "hex" else Qt.Key.Key_X)
        dialog._save_file()
        assert pump(5, lambda: getattr(dialog, "_saving", False))
        assert pump(5, dialog._backend.writing.is_set)  # (the check has run: the write is under way)
        QTest.keyClick(view, Qt.Key.Key_5 if kind == "hex" else Qt.Key.Key_Y)
        pump(0.05)
        assert dialog._saving
        assert "no edits" in dialog._status_label.text(), dialog._status_label.text()
        assert pump(5, lambda: not dialog._saving)
    finally:
        dialog._modified = False
        if kind == "hex":
            dialog._hex_widget._modified_offsets.clear()
        dialog.done(0)
        dialog.deleteLater()
        pump(0.05)


# -- N7-L4 / N7-L6 -------------------------------------------------------------------------------


def test_sad_a_busy_note_waits_while_a_question_is_up():
    from PyQt6.QtWidgets import QWidget

    from ui import background_task as BT

    owner = QWidget()
    owner.show()
    release = threading.Event()
    box = QMessageBox(QMessageBox.Icon.Question, "Delete", "Delete it?",
                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, owner)
    task = BT.start(owner, lambda: release.wait(10), lambda _r: None, text="Decoding…")
    try:
        box.open()
        pump(BT.BUSY_AFTER_MS / 1000 + 0.3)
        assert QApplication.activeModalWidget() is box
        assert task.dialog is None  # (it would lie over the question's buttons)
        box.done(0)
        assert pump(1.0, lambda: task.dialog is not None and task.dialog.isVisible())
    finally:
        box.done(0)
        release.set()
        wait_background(5)
        owner.deleteLater()


def test_sad_a_late_writes_note_shows_no_markup_and_a_hidden_one_stays_hidden():
    from PyQt6.QtWidgets import QWidget

    from ui import background_task as BT

    owner = QWidget()
    owner.show()
    release = threading.Event()
    task = BT.start(owner, lambda: release.wait(10), lambda _r: None, text="Writing x…",
                    write=True, timeout=0.3)
    hidden = BT.start(owner, lambda: release.wait(10), lambda _r: None, text="Writing y…",
                      write=True, timeout=0.6)
    try:
        assert pump(2, lambda: hidden.dialog is not None)
        hidden.cancel()  # "goes on in the background": the note goes
        assert hidden.dialog is None
        assert pump(2, lambda: task.timed_out and hidden.timed_out)
        pump(0.1)
        label = task.dialog.labelText()
        assert label.count("<qt") == 1 and "&lt;qt" not in label, label
        assert "It has taken more than" in label
        assert hidden.dialog is None  # (not shown again at its timeout)
    finally:
        release.set()
        wait_background(5)
        owner.deleteLater()


# -- N7-L5 ---------------------------------------------------------------------------------------


def test_sad_quit_right_after_closing_a_pane_waits_for_its_fuse_unmount(tmp_path):
    from ui import main_window as MW

    calls: list[str] = []

    class Handle:
        mount_point = "/mnt/x"

        def unmount(self, timeout=5.0):
            time.sleep(0.6)
            calls.append("unmounted")

    with mock.patch("pathlib.Path.home", return_value=tmp_path):
        win = MW.MainWindow()
    try:
        win._add_local_pane()
        pane = win._panes[-1]
        pane._fuse_handle = Handle()
        win._close_pane(pane)
        cm = win._connection_manager
        original = cm.disconnect_all
        with mock.patch.object(cm, "disconnect_all",
                               side_effect=lambda: (calls.append("disconnect_all"), original())):
            win.close()
        assert calls[:2] == ["unmounted", "disconnect_all"], calls
    finally:
        win.deleteLater()
        pump(0.05)


# -- N7-L7 / N7-L8 -------------------------------------------------------------------------------


def test_sad_an_encoding_chosen_during_a_save_leaves_the_tab_modified(window, tmp_path):
    path = tmp_path / "a.txt"
    path.write_text("hello\n")
    backend = FirstWriteHeld()
    tab = window.open_file(backend, str(path))
    pump(0.3, lambda: not tab.loading)
    tab.editor.textCursor().insertText("x")
    done: list[bool] = []
    window.save_tab(tab, done=done.append)
    pump(0.2)
    window.set_encoding("latin-1")  # Format > Encoding while it is written
    backend.gate.set()
    assert pump(5, lambda: bool(done)) and done == [True]
    assert tab.is_modified()  # (the file was written before the encoding was chosen)


def test_sad_a_line_ending_chosen_during_a_save_holds_for_the_next_one(tmp_path):
    from core.text_document import TextDocument

    path = tmp_path / "a.txt"
    path.write_text("one\ntwo\n")
    document = TextDocument(LocalFS(), str(path))
    document.load()
    content = document.encode(["one", "two", ""])
    document.set_newline("\r\n")  # (chosen while the bytes encoded before are written)
    path.write_bytes(content)
    document._after_write(content)
    assert document.newline == "\r\n"
    assert document.encode(["one", "two", ""]) == b"one\r\ntwo\r\n"


def test_sad_a_second_ctrl_s_during_a_save_saves_again_once_it_ended(window, tmp_path):
    path = tmp_path / "a.txt"
    path.write_text("hello\n")
    backend = FirstWriteHeld()
    tab = window.open_file(backend, str(path))
    pump(0.3, lambda: not tab.loading)
    tab.editor.textCursor().insertText("x")
    window.save_tab(tab)
    pump(0.2)
    tab.editor.textCursor().insertText("y")  # typed during the save ...
    assert finished(window.save_tab, tab) is False  # ... and Ctrl+S again: not now
    assert "saved again" in window.statusBar().currentMessage()
    backend.gate.set()
    assert pump(5, lambda: path.read_text() == tab.editor.toPlainText() and not window._busy)
    assert "y" in path.read_text() and not tab.is_modified()


def test_sad_a_second_encrypt_of_the_same_file_is_refused_while_the_first_runs(tmp_path):
    from models.file_item import FileItem
    from ui.file_pane import FilePaneWidget

    (tmp_path / "secret.txt").write_text("plain words")
    release = threading.Event()

    class SlowWrite(LocalFS):
        def open_write(self, *a, **k):
            release.wait(10)
            return super().open_write(*a, **k)

    pane = FilePaneWidget(SlowWrite())
    pane.navigate(str(tmp_path))
    answers = iter(["p1", "p1", "p2", "p2"])
    try:
        with mock.patch.object(QInputDialog, "getText",
                               side_effect=lambda *a, **k: (next(answers), True)), \
                mock.patch.object(QMessageBox, "information") as info, \
                mock.patch.object(QMessageBox, "question",
                                  return_value=QMessageBox.StandardButton.Yes) as question:
            pane._encrypt_selected_file(FileItem(name="secret.txt"))
            pump(0.3)
            pane._encrypt_selected_file(FileItem(name="secret.txt"))
            pump(0.2)
            # The second is refused and said - it never runs its check before the first wrote.
            assert info.call_count == 1 and "under way" in info.call_args[0][2]
            assert question.call_count == 0
            release.set()
            assert wait_background(15)
        assert info.call_count == 2  # the first one's "Encrypted"
        from core import encrypted_overlay as E

        assert E.read_encrypted(LocalFS(), str(tmp_path / "secret.txt.axenc"), "p1") \
            == b"plain words"
    finally:
        release.set()
        pane.shutdown()
        pane.deleteLater()


# -- N7-L9 ---------------------------------------------------------------------------------------


def test_sad_the_tiles_fetched_past_the_view_fit_in_what_is_kept(monkeypatch):
    from ui import rendered_page as RP

    page = RP.RenderedPage.__new__(RP.RenderedPage)
    asked: list[int] = []
    # 40 tiles of 100 px and 2 Mpx each (dpr 2, 5000 px wide): a view of 700 px shows 8 of
    # them (16 Mpx), a view behind and two ahead ask for 29 more - 74 Mpx, past 24 Mpx kept.
    page.tiles = [(i * 100.0, 100.0, b"", (5000, 400, 20000)) for i in range(40)]
    page._images = {}
    page._ask_tile = asked.append

    class Bar:
        def value(self):
            return 1000

    class Port:
        def height(self):
            return 700

    page.verticalScrollBar = lambda: Bar()
    page.viewport = lambda: Port()
    page._last_top = 0  # (scrolled down)
    page._want_visible()
    in_view = [i for i in range(40) if i * 100 + 100 >= 1000 and i * 100 <= 1700]
    assert set(in_view) <= set(asked)
    assert asked[:len(in_view)] == in_view  # (in view first)
    assert sum(5000 * 400 for _ in asked) <= RP.KEEP_PIXELS
    ahead = [i for i in asked if i not in in_view]
    assert ahead and ahead[0] == in_view[-1] + 1  # (the nearest, the way it is scrolled, next)
