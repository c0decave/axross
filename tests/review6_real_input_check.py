"""Real keys under Xvfb (XTest), run by tests/test_review6_real_input.py.

Release review 0.15.186, round 6: keys after a background task went
nowhere (N6-H1: a disabled widget lost the keyboard focus for good - all
typing after the editor's Ctrl+S, and after New Symlink the arrows and
Delete went to the OTHER pane), and keys typed in the first 250 ms of a
short wait were dropped once its note blocked the window (N6-M1).

Every key here is a real one: an XTest event to the X server, delivered
by it to whichever window has the focus, through Qt's whole input path.
One scenario a call: ``review6_real_input_check.py <scenario> <scratch>``;
prints ``<SCENARIO> OK`` or ``<SCENARIO> FAIL ...`` and exits 0 / 1.
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
import time
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from PyQt6.QtCore import QEvent, QObject, QTimer  # noqa: E402
from PyQt6.QtGui import QColor, QImage  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMessageBox, QWidget  # noqa: E402

APP = QApplication.instance() or QApplication(["axross"])
APP.setQuitOnLastWindowClosed(False)
import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does

_X = ctypes.CDLL("libX11.so.6")
_XT = ctypes.CDLL("libXtst.so.6")
_X.XOpenDisplay.restype = ctypes.c_void_p
_X.XStringToKeysym.restype = ctypes.c_ulong


def keys(*names: str, gap: float = 0.0, ctrl: bool = False) -> None:
    """Real key presses (and releases), one X connection of their own."""
    display = ctypes.c_void_p(_X.XOpenDisplay(None))
    control = _X.XKeysymToKeycode(display, _X.XStringToKeysym(b"Control_L"))
    for name in names:
        code = _X.XKeysymToKeycode(display, _X.XStringToKeysym(name.encode()))
        if ctrl:
            _XT.XTestFakeKeyEvent(display, control, 1, 0)
        _XT.XTestFakeKeyEvent(display, code, 1, 0)
        _XT.XTestFakeKeyEvent(display, code, 0, 0)
        if ctrl:
            _XT.XTestFakeKeyEvent(display, control, 0, 0)
        _X.XFlush(display)
        if gap:
            time.sleep(gap)
    _X.XCloseDisplay(display)


def pointer_to(widget: QWidget) -> None:
    """The pointer over *widget* (no window manager: the focus follows it)."""
    display = ctypes.c_void_p(_X.XOpenDisplay(None))
    at = widget.mapToGlobal(widget.rect().center())
    _XT.XTestFakeMotionEvent(display, -1, at.x(), at.y(), 0)
    _X.XFlush(display)
    _X.XCloseDisplay(display)


def pump(seconds: float, until=None) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until is not None and until():
            return True
        time.sleep(0.005)
    return bool(until()) if until is not None else True


def focus(window: QWidget, widget: QWidget) -> None:
    window.raise_()
    window.activateWindow()
    pointer_to(widget)
    pump(0.3)
    widget.setFocus()
    pump(0.2)


def fail(name: str, why: str) -> None:
    print(f"{name} FAIL {why}")
    sys.stdout.flush()
    os._exit(1)


def ok(name: str) -> None:
    print(f"{name} OK")
    sys.stdout.flush()
    os._exit(0)


# -- the scenarios ---------------------------------------------------------------------------


def editor(scratch: Path) -> None:
    """Ctrl+S in the editor window, then typing on: every key reaches the text."""
    from core.local_fs import LocalFS
    from ui.editor_window import EditorWindow

    class Slow(LocalFS):
        def open_write(self, *a, **k):
            time.sleep(0.4)  # (a server's write)
            return super().open_write(*a, **k)

    path = scratch / "n.txt"
    path.write_text("hello\n")
    window = EditorWindow()
    window.resize(900, 600)
    window.show()
    tab = window.open_file(Slow(), str(path))
    pump(0.5, lambda: not tab.loading)
    focus(window, tab.editor)
    threading.Thread(target=lambda: (keys("End"), keys("x"), keys("s", ctrl=True),
                                     time.sleep(0.05), keys(*"abc", gap=0.06),
                                     time.sleep(1.0), keys(*"zz", gap=0.08)),
                     daemon=True).start()
    pump(4.0, lambda: tab.editor.toPlainText().rstrip("\n").endswith("zz"))
    text = tab.editor.toPlainText()
    if not text.startswith("hellox") or "abc" not in text or not text.rstrip("\n").endswith("zz"):
        fail("EDITOR", f"text {text!r}")
    if APP.focusWidget() is not tab.editor:
        fail("EDITOR", f"focus on {APP.focusWidget()!r}")
    if "hellox" not in path.read_text():
        fail("EDITOR", f"file {path.read_text()!r}")
    ok("EDITOR")


def pane(scratch: Path) -> None:
    """New Symlink in the left pane, then Down, Down and Delete: the LEFT
    pane takes them - the Delete never offers the other pane's file."""
    from PyQt6.QtWidgets import QInputDialog, QSplitter

    from core.local_fs import LocalFS
    from ui import column_prefs as CP
    from ui.file_pane import FilePaneWidget

    mock.patch.object(CP, "DEFAULT_PATH", scratch / "cols.json").start()
    folders = []
    for side in "LR":
        folder = scratch / side
        folder.mkdir()
        for n in "abcdef":
            (folder / f"{side}{n}.txt").write_text(n)
        folders.append(str(folder))
    window = QSplitter()
    window.resize(1100, 600)
    left, right = FilePaneWidget(LocalFS()), FilePaneWidget(LocalFS())
    window.addWidget(left)
    window.addWidget(right)
    window.show()
    left.navigate(folders[0])
    right.navigate(folders[1])
    answers = iter([("La.txt", True), ("link1", True)])
    QInputDialog.getText = staticmethod(lambda *a, **k: next(answers))
    asked: list[str] = []

    def exec_box(box) -> int:
        asked.append(box.text())
        return QMessageBox.StandardButton.No

    QMessageBox.exec = exec_box
    for kind in ("question", "warning", "information"):
        setattr(QMessageBox, kind, staticmethod(
            lambda *a, **k: (asked.append(str(a[2]) if len(a) > 2 else ""),
                             QMessageBox.StandardButton.No)[1]))

    def current(p):
        index = p._table.currentIndex()
        return p._proxy.data(index.siblingAtColumn(0)) if index.isValid() else None

    focus(window, left._table)
    left._table.selectRow(1)
    before_left, before_right = current(left), current(right)
    left._create_symlink()
    pump(0.6, lambda: os.path.islink(os.path.join(folders[0], "link1")))
    threading.Thread(target=lambda: keys("Down", "Down", "Delete", gap=0.15),
                     daemon=True).start()
    pump(1.5)
    if current(left) == before_left:
        fail("PANE", f"the left pane did not move: {current(left)!r}")
    if current(right) != before_right:
        fail("PANE", f"the right pane moved: {current(right)!r}")
    if any("R" in text and ".txt" in text and "L" not in text for text in asked):
        fail("PANE", f"Delete offered the other pane's file: {asked!r}")
    if not any(text for text in asked):
        fail("PANE", "Delete asked nothing")
    ok("PANE")


def hexview(scratch: Path) -> None:
    """Ctrl+S in the hex editor, then hex digits: they reach the view."""
    from core.local_fs import LocalFS
    from ui.hex_editor import HexEditorDialog

    path = scratch / "b.bin"
    path.write_bytes(b"\x00" * 64)
    dialog = HexEditorDialog(LocalFS(), str(path))
    dialog.resize(800, 500)
    dialog.show()
    pump(1.0, lambda: dialog._loaded_once)
    dialog._hex_widget._modified_offsets.add(0)
    dialog._btn_save.setEnabled(True)
    focus(dialog, dialog._hex_widget)
    threading.Thread(target=lambda: (keys("s", ctrl=True), time.sleep(0.8), keys("4", "1")),
                     daemon=True).start()
    pump(3.0, lambda: dialog._hex_widget.get_data()[:1] != b"\x00")
    if APP.focusWidget() is not dialog._hex_widget:
        fail("HEX", f"focus on {APP.focusWidget()!r}")
    if dialog._hex_widget.get_data()[:1] == b"\x00":
        fail("HEX", "the digits typed after the save were lost")
    ok("HEX")


def wait(scratch: Path) -> None:
    """A short wait: its note is up before any key can reach the window,
    so a key typed meanwhile is refused where it is seen - none is lost
    without a sign - and the keys after it arrive."""
    from PyQt6.QtWidgets import QLineEdit, QProgressDialog, QVBoxLayout

    from ui.off_gui import run_off_gui

    window = QWidget()
    layout = QVBoxLayout(window)
    edit = QLineEdit()
    layout.addWidget(edit)
    window.resize(400, 200)
    window.show()
    focus(window, edit)
    seen: list[tuple[str, bool]] = []

    def note_up() -> bool:
        return any(isinstance(w, QProgressDialog) and w.isVisible()
                   for w in QApplication.topLevelWidgets())

    class Spy(QObject):
        def eventFilter(self, obj, event):
            if event.type() == QEvent.Type.KeyPress and obj.isWidgetType():
                seen.append((type(obj).__name__, note_up()))
            return False

    spy = Spy()
    APP.installEventFilter(spy)
    state: dict = {}
    sent: list[float] = []
    shown: list[float] = []

    def watch() -> None:
        if not shown and note_up():
            shown.append(time.monotonic())

    watcher = QTimer()
    watcher.setInterval(2)
    watcher.timeout.connect(watch)
    watcher.start()

    def type_b() -> None:
        time.sleep(0.04)
        for _ in range(4):
            sent.append(time.monotonic())
            keys("b")
            time.sleep(0.04)

    def call() -> str:
        threading.Thread(target=type_b, daemon=True).start()
        time.sleep(1.0)
        return "done"

    QTimer.singleShot(0, lambda: state.setdefault("result", run_off_gui(
        call, parent=window, text="Waiting…")))
    pump(4.0, lambda: "result" in state)
    watcher.stop()
    if state.get("result") != "done":
        fail("WAIT", f"the wait ended with {state!r}")
    # Each key typed in the wait either reached a widget, or was typed while
    # the note was up - refused in sight. Typed before the note showed and
    # never delivered: lost without a sign (N6-M1).
    delivered = len(seen)
    unseen = [t for t in sent if not shown or t < shown[0]]
    if len(unseen) > delivered:
        fail("WAIT", f"{len(unseen)} keys typed before the note showed, {delivered} delivered "
                     f"(note at {shown and round(shown[0] - sent[0], 3)} s after the first key)")
    keys("c")
    pump(1.0, lambda: edit.text().endswith("c"))
    if not edit.text().endswith("c"):
        fail("WAIT", f"a key after the wait was lost: edit {edit.text()!r}")
    ok("WAIT")


def viewer(scratch: Path) -> None:
    """Three Next presses during slow decodes: the third picture is shown."""
    from core import previews as P
    from core.local_fs import LocalFS
    from ui.image_viewer import ImageViewerDialog

    real = P.decode_image

    def slow(*a, **k):
        time.sleep(0.6)
        return real(*a, **k)

    P.decode_image = slow
    paths = []
    for i in range(6):
        image = QImage(200, 150, QImage.Format.Format_RGB32)
        image.fill(QColor(40 * i, 80, 120))
        image.save(str(scratch / f"p{i}.png"))
        paths.append(str(scratch / f"p{i}.png"))
    dialog = ImageViewerDialog(LocalFS(), paths[0], paths)
    dialog.resize(600, 400)
    dialog.show()
    pump(2.0, lambda: dialog._shown_path == paths[0])
    focus(dialog, dialog)
    threading.Thread(target=lambda: keys("Right", "Right", "Right", gap=0.15),
                     daemon=True).start()
    pump(6.0, lambda: dialog._shown_path == paths[3] and not dialog._loading)
    if os.path.basename(dialog.current_path()) != "p3.png":
        fail("VIEWER", f"shown {dialog.current_path()!r}")
    ok("VIEWER")


if __name__ == "__main__":
    scenario, scratch = sys.argv[1], Path(sys.argv[2])
    import faulthandler

    faulthandler.dump_traceback_later(60, exit=True)
    {"editor": editor, "pane": pane, "hex": hexview, "wait": wait,
     "viewer": viewer}[scenario](scratch)
