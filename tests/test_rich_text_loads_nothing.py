"""The rich-text views of outside text load nothing the text names (release
review 0.15.186, C1): Open Rendered (Safe), the guides, the release notes
and the mail project's message view.

They answered ``None`` from ``loadResource``; Qt then read the name
itself - a local picture showed (``<img src="/path">``, ``file://``,
``data:``, CSS ``url()``), a FIFO froze the window for 40 s and
``/dev/zero`` ended axross. Proven here by what is *not* done, not by what
was asked for: a FIFO named by the page is never opened (a watcher sees a
reader the moment one opens it - and then lets it go, so a failing test
fails instead of hanging), and a bright red local picture never reaches
the screen.
"""

from __future__ import annotations

import base64
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtGui import QColor, QImage  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does
from tests import markdown_heartbeat as HB  # noqa: E402

APP = QApplication.instance() or QApplication([])


#: The watcher, in a process of its own: the GUI thread holds Python's lock
#: while Qt waits in open() for a FIFO's writer, so a thread here would never
#: run. It prints the name of each FIFO it found opened.
WATCHER = r"""
import os, sys, time
paths = sys.argv[1:]
while True:
    for path in paths:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
        except OSError:
            continue
        print(os.path.basename(path), flush=True)
        try:
            os.write(fd, b"x")
        except OSError:
            pass
        os.close(fd)
    time.sleep(0.005)
"""


class FifoWatch:
    """FIFOs whose opening by a reader is seen: a writer's non-blocking
    open succeeds only while a reader has it open. The writer then sends a
    byte and closes, so the reader is not held."""

    def __init__(self, folder: Path, names) -> None:
        import subprocess

        self.paths = {}
        for name in names:
            path = folder / name
            os.mkfifo(path)
            self.paths[name] = str(path)
        self._out = folder / "watch.out"
        with open(self._out, "w") as out:
            self._child = subprocess.Popen([sys.executable, "-I", "-c", WATCHER, *self.paths.values()],
                                           stdout=out)

    def stop(self) -> list[str]:
        time.sleep(0.2)  # a last look
        if self._child.poll() is None:
            self._child.kill()
            self._child.wait(5)
        return self._out.read_text().split()


@pytest.fixture
def bait(tmp_path):
    red = QImage(48, 48, QImage.Format.Format_RGB32)
    red.fill(QColor(255, 0, 0))
    png = tmp_path / "secret.png"
    red.save(str(png))
    watch = FifoWatch(tmp_path, ("pipe.png", "pipe.css", "pipe-bg.png", "pipe-rel.png"))
    yield {"png": str(png), "b64": base64.b64encode(png.read_bytes()).decode(),
           "fifo": watch.paths, "watch": watch, "folder": str(tmp_path)}
    watch.stop()


def hostile_html(b: dict) -> str:
    png, fifo = b["png"], b["fifo"]
    return (f'<html><head><link rel="stylesheet" href="{fifo["pipe.css"]}">'
            f'<style>@import url({fifo["pipe.css"]}); body {{ background-image: url({png}) }}</style>'
            f'</head><body><p>page</p>'
            f'<img src="{png}" width=48 height=48><img src="file://{png}" width=48 height=48>'
            f'<img src="data:image/png;base64,{b["b64"]}" width=48 height=48>'
            f'<p style="background-image: url(file://{png})">css</p>'
            f'<table background="{png}"><tr><td background="{png}">cell</td></tr></table>'
            f'<img src="{fifo["pipe.png"]}"><img src="file://{fifo["pipe.png"]}">'
            f'<p style="background-image: url({fifo["pipe-bg.png"]})">x</p>'
            f'<img src="pipe-rel.png"></body></html>')


def hostile_markdown(b: dict) -> str:
    png, fifo = b["png"], b["fifo"]
    return (f"# Notes\n\n![a]({png}) ![b](file://{png}) "
            f"![c](data:image/png;base64,{b['b64']})\n\n![d]({fifo['pipe.png']}) ![e](pipe-rel.png)\n")


def red_pixels(view) -> int:
    if not view.isVisible():
        view.resize(500, 500)
        view.show()
    for _ in range(3):
        APP.processEvents()
    image = view.viewport().grab().toImage()
    count = 0
    for x in range(0, image.width(), 2):
        for y in range(0, image.height(), 2):
            colour = image.pixelColor(x, y)
            if colour.red() > 200 and colour.green() < 60 and colour.blue() < 60:
                count += 1
    return count


def assert_loaded_nothing(view, bait, heart) -> None:
    os.chdir(bait["folder"])  # (a relative name would be read from here)
    reds = red_pixels(view)
    _turn, gap = heart.stop()
    opened = bait["watch"].stop()
    assert opened == [], f"FIFOs the page names were opened: {opened}"
    assert reds == 0, f"{reds} pixels of the local picture were drawn"
    assert gap < 2.0, f"the window did not answer for {gap:.1f} s"


@pytest.fixture(autouse=True)
def _keep_cwd():
    here = os.getcwd()
    yield
    os.chdir(here)


def test_sad_open_rendered_safe_loads_no_picture_style_sheet_or_fifo(bait):
    from ui import html_safe_view as HV

    os.chdir(bait["folder"])  # (a relative name would be read from here - by the child too)
    heart = HB.Heartbeat()
    dialog = HV.SafeHtmlDialog(hostile_html(bait), "page.html")
    try:
        dialog.show()
        end = time.monotonic() + 30
        while dialog.page.state == "drawing" and time.monotonic() < end:
            APP.processEvents()
            time.sleep(0.01)
        assert dialog.page.state == "shown"
        # (drawn by a child process: a FIFO it opened is seen by the watcher all the same)
        assert_loaded_nothing(dialog.page, bait, heart)
        image = dialog.page.picture()
        reds = sum(1 for x in range(0, image.width(), 2) for y in range(0, image.height(), 2)
                   if image.pixelColor(x, y).red() > 200 and image.pixelColor(x, y).green() < 60
                   and image.pixelColor(x, y).blue() < 60)
        assert reds == 0, f"{reds} pixels of the local picture were drawn"
        assert "page" in dialog.page.toPlainText()
        asked = " ".join(dialog.blocked)
        assert "secret.png" in asked and "pipe.png" in asked  # asked for, and refused
    finally:
        dialog.done(0)


def test_sad_the_guides_load_no_picture_or_fifo(bait):
    from ui.guide_view import GuideBrowser

    heart = HB.Heartbeat()
    view = GuideBrowser()
    view.set_guide_markdown(hostile_markdown(bait))
    try:
        assert_loaded_nothing(view, bait, heart)
        assert view.refused_resources
    finally:
        view.deleteLater()


def test_sad_the_release_notes_load_no_picture_or_fifo(bait):
    from ui.update_ui import ReleaseNotesView

    heart = HB.Heartbeat()
    view = ReleaseNotesView()
    view.set_notes(hostile_markdown(bait))
    try:
        assert_loaded_nothing(view, bait, heart)
        assert view.refused_resources
    finally:
        view.deleteLater()


def test_sad_the_mail_message_view_loads_no_picture_or_fifo(bait):
    from ui.mail_project import _safe_browser_class

    heart = HB.Heartbeat()
    view = _safe_browser_class()()
    view.setHtml(hostile_html(bait))  # (as if the sanitiser had let it through)
    try:
        assert_loaded_nothing(view, bait, heart)
    finally:
        view.deleteLater()


def test_happy_every_kind_of_request_gets_a_valid_empty_answer():
    from PyQt6.QtCore import QByteArray, QUrl
    from PyQt6.QtGui import QTextDocument

    from ui.no_resources import NoResourceDocument, blank_resource

    image = blank_resource(QTextDocument.ResourceType.ImageResource.value)
    assert isinstance(image, QImage) and not image.isNull() and image.size().width() == 1
    for kind in (QTextDocument.ResourceType.StyleSheetResource, QTextDocument.ResourceType.HtmlResource,
                 QTextDocument.ResourceType.MarkdownResource, QTextDocument.ResourceType.UserResource):
        answer = blank_resource(kind.value)
        assert isinstance(answer, QByteArray) and answer.size() > 0  # (empty: Qt reads it itself)
    doc = NoResourceDocument()
    got = doc.resource(QTextDocument.ResourceType.ImageResource.value, QUrl("file:///dev/zero"))
    assert isinstance(got, QImage) and got.width() == 1
    assert doc.asked == ["file:///dev/zero"]


def test_sad_a_deleted_view_leaves_nothing_qt_calls_later():
    # (its document's resource provider - a Python callable held by Qt's
    # std::function - outlived its wrapper: later documents called a freed
    # object, "'tuple' object is not callable", then axross crashed in the
    # main window's style sheet)
    import subprocess
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    child = r"""
import gc, os, sys
sys.path.insert(0, sys.argv[1])
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PyQt6.QtCore import QCoreApplication, QEvent
from PyQt6.QtWidgets import QApplication, QTextBrowser
app = QApplication([sys.argv[0]])
import ui
from ui.guide_view import GuideBrowser
from ui.update_ui import ReleaseNotesView
from ui.mail_project import _safe_browser_class
def one(make):
    view = make()
    if hasattr(view, "set_notes"):
        view.set_notes("# x\n\n![a](/nowhere/x.png) ![b](file:///nowhere/y.png)\n")
    else:
        view.setHtml('<img src="/nowhere/x.png"><p>x</p>')
    view.resize(500, 500); view.show()
    for _ in range(3):
        app.processEvents()
    view.viewport().grab()
    view.deleteLater()  # (as the tests leave them: deleted at a later event-loop pass)


for make in (GuideBrowser, ReleaseNotesView, _safe_browser_class()):
    one(make)
    gc.collect()
junk = [tuple(range(n)) for n in range(2000)]
for _ in range(20):
    other = QTextBrowser(); other.setHtml('<img src="/nowhere/y.png">'); other.show()
    app.processEvents(); other.deleteLater()
from ui.main_window import MainWindow
win = MainWindow(); win.show(); app.processEvents()
print("SURVIVED", flush=True)
os._exit(0)
"""
    out = subprocess.run([sys.executable, "-c", child, str(root)], cwd=root, capture_output=True,
                         text=True, timeout=180, env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
    assert "SURVIVED" in out.stdout and out.returncode == 0, (out.returncode, out.stderr[-2000:])
    assert "not callable" not in out.stderr and "escaped into Qt" not in out.stderr, out.stderr[-2000:]
