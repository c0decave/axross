"""Open Rendered (Safe) never holds the window (release review 0.15.186,
H6): the page is parsed and cut off the GUI thread, a file larger than the
render limit is offered as text, a cut page says so and offers the text,
and the file read is no FIFO or device and is given up on when its mount
does not answer. A wall-clock heartbeat on the GUI thread measures it: a
2 MB table held the window 10 s, an 8 MB one 39 s.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does
from tests import markdown_heartbeat as HB  # noqa: E402

APP = QApplication.instance() or QApplication([])
ROW = "<tr><td>cell 1</td><td>cell 2 with some words</td><td>3</td></tr>\n"
#: The longest the window may not answer (generous: a loaded machine).
GAP_S = 1.0


def table(kib: int) -> str:
    return "<html><body><table>" + ROW * (kib * 1024 // len(ROW)) + "</table></body></html>"


@pytest.fixture
def shown(monkeypatch):
    from ui import viewer_window as VW

    windows = []
    monkeypatch.setattr(VW, "show_independent", lambda dlg: (windows.append(dlg), dlg.show()))
    yield windows
    for dlg in windows:
        dlg.done(0)
    APP.processEvents()


def settle(heart):
    for _ in range(5):
        APP.processEvents()
    return heart.stop()[1]


def opened_or_none(task, shown, seconds: float = 30.0, drawn: bool = True):
    """Wait (the event loop running) until *task* is done - and the page of
    the window it opened drawn (or refused) by its child; the window, or
    None."""
    from ui import background_task as BT

    end = time.monotonic() + seconds
    while (task in BT.RUNNING) and time.monotonic() < end:
        APP.processEvents()
        time.sleep(0.005)
    for _ in range(3):
        APP.processEvents()
    if not shown:
        return None
    dialog = shown[-1]
    if drawn:
        wait_until(lambda: dialog.page.state in ("shown", "too_costly", "failed"), seconds)
    return dialog


def wait_until(cond, seconds: float) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if cond():
            return True
        time.sleep(0.01)
    return cond()


def resize_and_wait(dialog, width: int) -> None:
    """Resize, and wait until the page is drawn at the new width."""
    dialog.resize(width, 600)
    APP.processEvents()
    wait_until(lambda: dialog.page._settle.isActive() is False and dialog.page._job is None
               and dialog.page.state in ("shown", "too_costly", "failed"), 30)


def test_happy_a_long_page_is_drawn_cut_and_offers_the_text(tmp_path, shown):
    from ui import html_safe_view as HV

    page = tmp_path / "report.html"
    page.write_text(table(1000))  # (taller than a picture is drawn)
    texts = []
    heart = HB.Heartbeat()
    task = HV.open_safe_html(None, str(page), "report.html", as_text=lambda: texts.append(1))
    dialog = opened_or_none(task, shown)
    gap = settle(heart)
    assert dialog is not None and dialog.page.state == "shown" and dialog.cut
    assert gap < GAP_S, f"the window did not answer for {gap:.1f} s"
    assert "cell 2 with some words" in dialog.page.toPlainText()
    dialog.as_text_button.click()
    assert texts == [1]


def test_sad_a_file_larger_than_the_render_limit_is_offered_as_text(tmp_path, shown, monkeypatch):
    from ui import html_safe_view as HV

    page = tmp_path / "huge.html"
    page.write_text(table(2 * 1024))
    asked, texts = [], []
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: (asked.append(a[2]), QMessageBox.StandardButton.Yes)[1])
    heart = HB.Heartbeat()
    task = HV.open_safe_html(None, str(page), "huge.html", as_text=lambda: texts.append(1))
    opened = opened_or_none(task, shown)
    gap = settle(heart)
    assert gap < GAP_S, f"the window did not answer for {gap:.1f} s"
    assert opened is None and asked
    assert "too large to draw" in asked[0] and texts == [1] and shown == []


def test_happy_a_small_page_is_drawn_whole_and_its_links_are_not_followed(tmp_path, shown):
    from ui import html_safe_view as HV

    page = tmp_path / "small.html"
    page.write_text("<h1>Title</h1><p>text <a href='https://example.invalid/x'>a link</a></p>"
                    + table(4))
    dialog = opened_or_none(HV.open_safe_html(None, str(page), "small.html", as_text=lambda: None),
                            shown)
    assert dialog is not None and dialog.page.state == "shown" and not dialog.cut
    assert "Title" in dialog.page.toPlainText()
    assert not dialog.page.picture().isNull()
    links = dialog.page.links
    assert links and links[0][4] == "https://example.invalid/x"
    dialog.page.link_clicked.emit(links[0][4])
    assert "Not followed" in dialog.note.text()


def nested(depth: int, reps: int = 1) -> str:
    return ("<table><tr><td>" * depth + "x" + "</td></tr></table>" * depth + "\n") * reps


#: Pages that held the window when they were laid out in axross' own
#: process (reviews 2 and 3): nested tables, one long <pre> line, one long
#: word, a regex's worst case.
HOSTILE = {
    "nested16": lambda: nested(16),
    "nested20": lambda: nested(20),
    "nested30x300": lambda: nested(30, 300),
    "pre100k": lambda: "<pre>" + "x" * 100_000 + "</pre>",
    "pre470k": lambda: "<pre>" + "x" * 470_000 + "</pre>",
    "word100k": lambda: "<p>" + "y" * 100_000 + "</p>",
    "td250k": lambda: "<td " * 250_000,
}


@pytest.mark.parametrize("kind", sorted(HOSTILE))
def test_sad_a_hostile_page_never_holds_the_window_open_or_resized(kind, tmp_path, shown,
                                                                     monkeypatch):
    # (N-C1, N3-C1, N3-C2: laid out in this process they held it 7 s to more than 90 s)
    from ui import html_safe_view as HV

    page = tmp_path / "hostile.html"
    page.write_text(HOSTILE[kind]())
    heart = HB.Heartbeat()
    began = time.monotonic()
    task = HV.open_safe_html(None, str(page), "hostile.html", as_text=lambda: None)
    dialog = opened_or_none(task, shown, seconds=40)
    assert dialog is not None
    for width in (300, 100, 1600):  # (the window's narrowest and a wide one)
        resize_and_wait(dialog, width)
        dialog.grab()
    gap = settle(heart)
    assert gap < GAP_S, f"the window did not answer for {gap:.1f} s"
    assert dialog.page.state in ("shown", "too_costly")
    assert time.monotonic() - began < 120


def test_happy_tables_six_deep_are_kept_deeper_ones_taken_apart_in_one_linear_pass():
    from core import rich_prep as RP

    flat = RP.prepare_html(nested(9))
    assert flat.lower().count("<table") == RP.MAX_TABLE_DEPTH
    assert flat.lower().count("</table") == RP.MAX_TABLE_DEPTH and "x" in flat
    assert RP.prepare_html(nested(4)) == nested(4)
    # linear: the review's quadratic case and its relatives, in CPU time
    for text in ("<td " * 250_000, "<" * 1_000_000, "<table" * 150_000,
                 "<pre>" + "x" * 1_000_000):
        began = time.thread_time()
        RP.prepare_html(text)
        assert time.thread_time() - began < 1.5, text[:12]
    folded = RP.prepare_html("<pre>" + "x" * 5000 + "</pre>")
    assert max(len(line) for line in folded.split("\n")) <= RP.MAX_LINE + 10
    assert RP.prepare_html("<style>" + "a" * 5000 + "</style>") == "<style>" + "a" * 5000 + "</style>"
    assert "&amp;" in RP.prepare_html("a" * 395 + "&amp;" + "b" * 50)


def test_sad_a_fifo_named_like_a_page_is_refused_unread(tmp_path, shown, monkeypatch):
    from ui import html_safe_view as HV

    fifo = tmp_path / "page.html"
    os.mkfifo(fifo)
    # (a writer that comes after 3 s: a read that waited for it ends then -
    # the test fails instead of hanging)
    writer = subprocess.Popen([sys.executable, "-I", "-c",
                               "import sys, time; time.sleep(3); "
                               "open(sys.argv[1], 'w').write('<p>late</p>')", str(fifo)])
    boxes = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: boxes.append(a[2]))
    try:
        began = time.monotonic()
        assert opened_or_none(HV.open_safe_html(None, str(fifo), "page.html"), shown) is None
        assert time.monotonic() - began < 2.0
        assert boxes and "no regular file" in boxes[0]
    finally:
        writer.kill()
        writer.wait(5)


def test_sad_a_read_that_never_comes_back_holds_nothing_and_can_be_cancelled(
        tmp_path, shown, monkeypatch):
    # (N-H2: the read waited up to 15 s with every key and click held back, no Cancel)
    import threading

    from ui import background_task as BT
    from ui import html_safe_view as HV

    page = tmp_path / "stale.html"
    page.write_text("<p>x</p>")
    release = threading.Event()
    real = HV.read_html
    monkeypatch.setattr(HV, "read_html", lambda path, limit: (release.wait(20), real(path, limit))[1])
    heart = HB.Heartbeat()
    began = time.monotonic()
    task = HV.open_safe_html(None, str(page), "stale.html")
    assert time.monotonic() - began < 0.3, "the call waited for the read"
    assert task is not None and task in BT.RUNNING
    assert wait_until(lambda: task.dialog is not None and task.dialog.isVisible(), 3), "no busy note"
    from PyQt6.QtWidgets import QPushButton

    task.dialog.findChild(QPushButton).click()  # its Cancel
    assert task.cancelled and task not in BT.RUNNING
    release.set()  # the late answer comes - and is dropped
    wait_until(lambda: False, 0.5)
    assert settle(heart) < GAP_S and shown == []


def test_happy_the_pane_offers_the_text_view_for_a_cut_page(monkeypatch, shown):
    from core.ram_fs import RamFsSession
    from ui.file_pane import FilePaneWidget

    backend = RamFsSession(f"html-{time.monotonic_ns()}")
    backend.mkdir("/m")
    with backend.open_write("/m/report.html") as fh:
        fh.write(table(900).encode())
    pane = FilePaneWidget(backend)
    pane.navigate("/m")
    opened = []
    monkeypatch.setattr(pane, "_open_editor", lambda path, read_only=False: opened.append(
        (path, read_only)))
    try:
        item = next(i for i in pane._model_items() if i.name == "report.html")
        pane._open_html_rendered("/m/report.html", item)
        assert wait_until(lambda: shown, 20)
        shown[0].as_text_button.click()
        assert opened == [("/m/report.html", True)]
    finally:
        pane.shutdown()
