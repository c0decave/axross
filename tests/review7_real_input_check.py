"""Real keys and clicks under Xvfb and a window manager (XTest; tests/xwm_minimal.py), run by
tests/test_review7_real_input.py.

Release review 0.15.186, round 7:

* N7-M1 - "Close Anyway" on a save that hangs discarded every other tab's changes without a
  question (``closeanyway``);
* N7-M2 - an edit during a save, then undo past the save point: the tab read unmodified while
  text and file differed, and the close asked nothing (``undo``);
* N7-M3 - keys during a short wait were lost: F3 on a big text reached the search's note
  (``f3``), and the keys typed right after Ctrl+S on a big text were dropped (``bigkeys``).

Every key and click is a real one: an XTest event to the X server, delivered by it to the window
the window manager gave the focus, through Qt's whole input path. One scenario a call:
``review7_real_input_check.py <scenario> <scratch>``; prints ``<SCENARIO> OK`` or
``<SCENARIO> FAIL ...`` and exits 0 / 1.
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from PyQt6.QtCore import QEvent, QObject, QTimer  # noqa: E402
from PyQt6.QtWidgets import QAbstractButton, QApplication, QMessageBox, QWidget  # noqa: E402

APP = QApplication.instance() or QApplication(["axross"])
APP.setQuitOnLastWindowClosed(False)
import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does

_X = ctypes.CDLL("libX11.so.6")
_XT = ctypes.CDLL("libXtst.so.6")
_X.XOpenDisplay.restype = ctypes.c_void_p
_X.XStringToKeysym.restype = ctypes.c_ulong
_X.XInternAtom.restype = ctypes.c_ulong
_X.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]


class _ClientMessage(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int), ("serial", ctypes.c_ulong), ("send_event", ctypes.c_int),
                ("display", ctypes.c_void_p), ("window", ctypes.c_ulong), ("message_type", ctypes.c_ulong),
                ("format", ctypes.c_int), ("l", ctypes.c_long * 5)]


class _XEvent(ctypes.Union):
    _fields_ = [("xclient", _ClientMessage), ("pad", ctypes.c_long * 24)]


_X.XSendEvent.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_long,
                          ctypes.POINTER(_XEvent)]


def _display():
    return ctypes.c_void_p(_X.XOpenDisplay(None))


def combo(*names: str) -> None:
    """Press *names* in order, release them in reverse (Control_L, s: Ctrl+S)."""
    display = _display()
    codes = [_X.XKeysymToKeycode(display, _X.XStringToKeysym(name.encode())) for name in names]
    for code in codes:
        _XT.XTestFakeKeyEvent(display, code, 1, 0)
    for code in reversed(codes):
        _XT.XTestFakeKeyEvent(display, code, 0, 0)
    _X.XFlush(display)
    _X.XCloseDisplay(display)


def click(widget: QWidget) -> None:
    """A real click at the middle of *widget*."""
    at = widget.mapToGlobal(widget.rect().center())
    display = _display()
    _XT.XTestFakeMotionEvent(display, -1, at.x(), at.y(), 0)
    _XT.XTestFakeButtonEvent(display, 1, 1, 0)
    _XT.XTestFakeButtonEvent(display, 1, 0, 0)
    _X.XFlush(display)
    _X.XCloseDisplay(display)


def wm_close(window: QWidget) -> None:
    """What a window manager sends for the title bar's x (WM_DELETE_WINDOW)."""
    display = _display()
    event = _XEvent()
    event.xclient.type = 33  # ClientMessage
    event.xclient.window = int(window.winId())
    event.xclient.message_type = _X.XInternAtom(display, b"WM_PROTOCOLS", 0)
    event.xclient.format = 32
    event.xclient.l[0] = _X.XInternAtom(display, b"WM_DELETE_WINDOW", 0)
    _X.XSendEvent(display, int(window.winId()), 0, 0, ctypes.byref(event))
    _X.XFlush(display)
    _X.XCloseDisplay(display)


def fail(name: str, why: str) -> None:
    print(f"{name} FAIL {why}")
    sys.stdout.flush()
    os._exit(1)


def ok(name: str) -> None:
    print(f"{name} OK")
    sys.stdout.flush()
    os._exit(0)


def run_steps(name: str, steps, limit: float = 60.0) -> None:
    """*steps*: a generator run on the GUI thread; each value it yields is the seconds to wait
    before its next step - nested event loops (a box's exec) run on meanwhile."""
    def tick() -> None:
        try:
            delay = next(steps)
        except StopIteration:
            return
        QTimer.singleShot(int(delay * 1000), tick)

    QTimer.singleShot(0, tick)
    QTimer.singleShot(int(limit * 1000), lambda: fail(name, "did not end in time"))
    APP.exec()


def boxes() -> list[QMessageBox]:
    return [w for w in APP.topLevelWidgets() if isinstance(w, QMessageBox) and w.isVisible()]


def box_button(box: QMessageBox, label: str) -> QAbstractButton | None:
    for button in box.findChildren(QAbstractButton):
        if label.lower() in button.text().replace("&", "").lower():
            return button
    return None


class KeySpy(QObject):
    """Where each key press went (the widget class), in order."""

    def __init__(self) -> None:
        super().__init__()
        self.seen: list[tuple[str, int]] = []

    def eventFilter(self, obj, event) -> bool:  # noqa: N802 - Qt
        if event.type() == QEvent.Type.KeyPress and isinstance(obj, QWidget):
            self.seen.append((type(obj).__name__, event.key()))
        return False


def _gated_fs():
    from core.local_fs import LocalFS

    gate = threading.Event()

    class Gated(LocalFS):
        """A server whose write is held until *gate* is set."""

        def open_write(self, *a, **k):
            gate.wait()
            return super().open_write(*a, **k)

    return Gated(), gate


def _window():
    from ui.editor_window import EditorWindow

    window = EditorWindow()
    window.resize(900, 600)
    window.move(20, 20)
    window.show()
    return window


def _wait(until, seconds: float):
    """(a step) yield until *until()* or *seconds* passed."""
    end = time.monotonic() + seconds
    while not until() and time.monotonic() < end:
        yield 0.05


# -- the scenarios ---------------------------------------------------------------------------


def closeanyway(scratch: Path) -> None:
    """Tab A saves to a server that never answers, tab B has typed changes: a close, a second
    close, a real click on Close Anyway - tab B is asked about (Save), and its file then holds
    what was typed."""
    from core.local_fs import LocalFS

    a, b = scratch / "a.txt", scratch / "b.txt"
    a.write_text("hello\n")
    b.write_text("bee\n")
    gated, _gate = _gated_fs()
    window = _window()
    tab_a = window.open_file(gated, str(a))
    tab_b = window.open_file(LocalFS(), str(b))
    asked: list[str] = []

    def steps():
        yield 0.8
        window.tabs.setCurrentWidget(tab_b)
        tab_b.editor.setFocus()
        yield 0.3
        combo("End")
        for ch in "bbb":
            combo(ch)
        yield 0.4
        if not tab_b.is_modified():
            fail("CLOSEANYWAY", f"the keys did not reach tab B: {tab_b.editor.toPlainText()!r}")
        window.tabs.setCurrentWidget(tab_a)
        tab_a.editor.setFocus()
        yield 0.3
        combo("End")
        combo("x")
        combo("Control_L", "s")
        yield 0.6
        wm_close(window)
        yield 0.6
        wm_close(window)
        yield from _wait(lambda: any("still being saved" in box.text() for box in boxes()), 5)
        box = next((box for box in boxes() if "still being saved" in box.text()), None)
        if box is None:
            fail("CLOSEANYWAY", "no Still Saving box")
        click(box_button(box, "Close Anyway"))
        def asked_b():
            return next((box for box in boxes()
                         if "b.txt" in box.text() and "still being saved" not in box.text()), None)

        yield from _wait(lambda: asked_b() is not None, 3)
        question = asked_b()
        if question is None:
            fail("CLOSEANYWAY", f"tab B was not asked about; window visible {window.isVisible()}, "
                                f"b.txt {b.read_text()!r}, boxes {[x.text() for x in boxes()]}")
        asked.append(question.text())
        click(box_button(question, "Save"))
        yield from _wait(lambda: b.read_text() != "bee\n" and not window.isVisible(), 5)
        if b.read_text() != "beebbb\n":
            fail("CLOSEANYWAY", f"b.txt {b.read_text()!r}")
        if window.isVisible():
            fail("CLOSEANYWAY", "the window stayed open")
        if a.read_text() != "hello\n":
            fail("CLOSEANYWAY", f"a.txt {a.read_text()!r}")
        ok("CLOSEANYWAY")

    run_steps("CLOSEANYWAY", steps())


def undo(scratch: Path) -> None:
    """End, x, Ctrl+S (the write held), y typed meanwhile, the write let go, Ctrl+Z twice (the
    text back to the one opened, the file holds x), the window manager's close: asked."""
    a = scratch / "a.txt"
    a.write_text("hello\n")
    gated, gate = _gated_fs()
    window = _window()
    tab = window.open_file(gated, str(a))

    def steps():
        yield 0.8
        tab.editor.setFocus()
        yield 0.3
        combo("End")
        combo("x")
        yield 0.1
        combo("Control_L", "s")
        yield 0.3
        combo("y")
        yield 0.3
        gate.set()
        yield from _wait(lambda: a.read_text() == "hellox\n" and not window._busy, 5)  # noqa: SLF001
        if a.read_text() != "hellox\n":
            fail("UNDO", f"the save did not write: {a.read_text()!r}")
        combo("Control_L", "z")
        yield 0.2
        combo("Control_L", "z")
        yield 0.4
        text = tab.editor.toPlainText()
        if text == a.read_text():
            fail("UNDO", f"the undo did not go past the save point: {text!r}")
        wm_close(window)
        yield from _wait(lambda: bool(boxes()) or not window.isVisible(), 3)
        question = next((box for box in boxes() if "a.txt" in box.text()), None)
        if question is None:
            fail("UNDO", f"no question: window visible {window.isVisible()}, text {text!r}, "
                         f"file {a.read_text()!r}")
        click(box_button(question, "Cancel"))
        yield 0.4
        if not window.isVisible() or not tab.is_modified():
            fail("UNDO", "Cancel did not keep the window and its changes")
        ok("UNDO")

    run_steps("UNDO", steps())


def _big_tab(window, path: Path):
    from core.local_fs import LocalFS

    return window.open_file(LocalFS(), str(path))


def f3(scratch: Path) -> None:
    """Find Next (F3) pressed 10 times, 50 ms apart, on a text of 10 MB whose needle is at its
    start and end only (each press a whole scan, longer than the gap): every press reaches the
    window and moves the selection."""
    path = scratch / "f.txt"
    line = "lorem ipsum dolor sit amet BLAH consectetur adipiscing\n"
    path.write_text("NEEDLE here\n" + line * int(10e6 / len(line)) + "NEEDLE end\n")
    window = _window()
    tab = _big_tab(window, path)
    spy = KeySpy()
    moves: list[int] = []

    def steps():
        yield from _wait(lambda: not tab.loading and not tab.editor.busy, 30)
        window.show_find()
        window.find_bar.find_edit.setText("NEEDLE")
        yield 0.2
        tab.editor.setFocus()
        yield 0.5
        real = tab.editor.setTextCursor

        def counted(cursor):
            moves.append(cursor.selectionStart())
            real(cursor)

        tab.editor.setTextCursor = counted
        APP.installEventFilter(spy)
        for _ in range(10):
            combo("F3")
            yield 0.05
        bar = window.find_bar
        yield from _wait(lambda: len(moves) >= 10 and not getattr(bar, "searching", False), 40)
        yield 0.3
        APP.removeEventFilter(spy)
        from PyQt6.QtCore import Qt

        f3s = [where for where, key in spy.seen if key == Qt.Key.Key_F3]
        lost = [where for where in f3s if where == "QProgressDialog"]
        if len(moves) != 10 or lost:
            fail("F3", f"10 F3 pressed: {len(moves)} moves {moves}; F3 seen at {f3s}")
        ok("F3")

    run_steps("F3", steps(), limit=120)


def bigkeys(scratch: Path) -> None:
    """Ctrl+End, x, Ctrl+S on a text of 5 MB, then abcdef 60 ms apart, then zz: every key in the
    text, in order, and the file holds the text of the Ctrl+S."""
    path = scratch / "big.txt"
    line = "the quick brown fox jumps over the lazy dog 0123456789\n"
    path.write_text(line * int(5e6 / len(line)))
    window = _window()
    tab = _big_tab(window, path)
    from ui import editor_text

    def steps():
        yield from _wait(lambda: not tab.loading and not tab.editor.busy, 30)
        # (the read for the save a small slice a turn: it lasts past the keys on an idle machine
        # too, as it did on a loaded one - the reviewer's 5 MB lost 2 of 8 keys at a load of 3+)
        editor_text.READ_CHARS, editor_text.TURN_SECONDS = 5_000, 0.0
        if not tab.editor.big:
            fail("BIGKEYS", "the text is not a big one")
        tab.editor.setFocus()
        yield 0.5

        def typing() -> None:
            combo("Control_L", "End")
            time.sleep(0.05)
            combo("x")
            time.sleep(0.1)
            combo("Control_L", "s")
            for ch in "abcdef":
                time.sleep(0.06)
                combo(ch)
            time.sleep(1.5)
            combo("z")
            time.sleep(0.1)
            combo("z")

        threading.Thread(target=typing, daemon=True).start()
        yield from _wait(lambda: tab.editor.toPlainText().endswith("zz"), 20)
        yield from _wait(lambda: not window._busy, 20)  # noqa: SLF001
        text = tab.editor.toPlainText()
        if not text.endswith("xabcdefzz"):
            fail("BIGKEYS", f"the text ends {text[-14:]!r}")
        saved = path.read_text()
        if not saved.endswith(line + "x"):
            fail("BIGKEYS", f"the file ends {saved[-14:]!r}")
        if not tab.is_modified():
            fail("BIGKEYS", "the keys after the save did not leave the tab modified")
        ok("BIGKEYS")

    run_steps("BIGKEYS", steps(), limit=120)


SCENARIOS = {"closeanyway": closeanyway, "undo": undo, "f3": f3, "bigkeys": bigkeys}


if __name__ == "__main__":
    SCENARIOS[sys.argv[1]](Path(sys.argv[2]))
