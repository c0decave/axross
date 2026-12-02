"""A previewed font never changes the interface's own (release review
0.15.186, H4): the preview registered the font with the application
(QFontDatabase.addApplicationFontFromData), and a hostile font named like
the interface's font - its glyphs swapped - drew every "Yes" as "No!"
while the preview was open. It is drawn with a QRawFont now, registered
nowhere: the application's font list, its font and every label stay as
they were, while the preview itself shows the font's own glyphs.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")
pytest.importorskip("fontTools.ttLib", reason="fontTools builds the hostile font")

from PyQt6.QtGui import QFontDatabase, QFontInfo  # noqa: E402
from PyQt6.QtWidgets import QApplication, QLabel, QMessageBox  # noqa: E402

import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does

APP = QApplication.instance() or QApplication([])


def _ui_font_file() -> tuple[str, str]:
    family = QFontInfo(APP.font()).family()
    try:
        path = subprocess.run(["fc-match", "-f", "%{file}", family], capture_output=True,
                              text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        path = ""
    if not path.lower().endswith((".ttf", ".otf")) or not os.path.exists(path):
        pytest.skip(f"no TrueType file of the interface's font {family!r} here")
    return family, path


def hostile_font() -> tuple[str, bytes]:
    """The interface's font file, renamed to its own family and with "Y",
    "e", "s" drawn as "N", "o", "!"."""
    from fontTools.ttLib import TTFont

    family, path = _ui_font_file()
    font = TTFont(path)
    for record in font["name"].names:
        if record.nameID in (1, 4, 16):
            record.string = family
    for table in font["cmap"].tables:
        cmap = table.cmap
        if all(ord(c) in cmap for c in "YesNo!"):
            cmap[ord("Y")], cmap[ord("e")], cmap[ord("s")] = cmap[ord("N")], cmap[ord("o")], cmap[ord("!")]
    out = io.BytesIO()
    font.save(out)
    return family, out.getvalue()


def drawn(text: str):
    label = QLabel(text)
    label.setFont(APP.font())
    label.adjustSize()
    return label.grab().toImage()


def test_sad_a_hostile_font_named_like_the_interface_changes_no_label():
    from ui import font_viewer as FV

    family, data = hostile_font()
    yes_before, no_before = drawn("Yes"), drawn("No!")
    assert yes_before != no_before
    families_before = set(QFontDatabase.families())
    dialog = FV.FontPreviewDialog(data, "evil.ttf")
    try:
        assert dialog.loaded and dialog.family == family
        dialog.show()
        APP.processEvents()
        assert drawn("Yes") == yes_before, "the interface's 'Yes' changed while the preview was open"
        assert drawn("Yes") != no_before
        assert QFontInfo(APP.font()).family() == family
        assert set(QFontDatabase.families()) == families_before, "the font was registered"
        # (the font is drawn in a child process: none of it is loaded here)
    finally:
        dialog.done(0)
    APP.processEvents()
    assert drawn("Yes") == yes_before


@pytest.mark.skipif(not Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf").exists(),
                    reason="no DejaVu Sans here")
def test_happy_a_font_is_previewed_without_being_added_to_the_application():
    from ui import font_viewer as FV

    data = Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf").read_bytes()
    before = set(QFontDatabase.families())
    dialog = FV.FontPreviewDialog(data, "DejaVuSans.ttf")
    try:
        assert dialog.loaded and dialog.family == "DejaVu Sans" and dialog.glyph_count > 300
        assert len(dialog.samples) == len(FV.SAMPLE_SIZES)
        # (the facts as plain text: as_written's "<qt style=...>" showed in the label)
        assert "<qt" not in dialog.facts.text() and "Family: DejaVu Sans\n" in dialog.facts.text()
        dialog.show()
        APP.processEvents()
        dialog.glyphs.viewport().grab()  # the grid: the child's picture
        assert dialog.glyph_grid.char_at(2, 2) == " " and dialog.glyph_grid.char_at(
            dialog.glyph_grid.cell * 1.5, 2) == "!"
        assert set(QFontDatabase.families()) == before
    finally:
        dialog.done(0)


def test_sad_a_fifo_named_like_a_font_is_refused_unread(tmp_path, monkeypatch):
    from ui import font_viewer as FV

    fifo = tmp_path / "x.ttf"
    os.mkfifo(fifo)
    writer = subprocess.Popen([sys.executable, "-I", "-c",
                               "import sys, time; time.sleep(3); open(sys.argv[1], 'wb').write(b'x')",
                               str(fifo)])
    boxes = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: boxes.append(a[2]))
    try:
        began = time.monotonic()
        FV.open_font_preview(None, str(fifo), "x.ttf")
        assert wait_until(lambda: boxes, 2.5)
        assert time.monotonic() - began < 2.5
        assert "no regular file" in boxes[0]
    finally:
        writer.kill()
        writer.wait(5)


def wait_until(cond, seconds: float) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if cond():
            return True
        time.sleep(0.01)
    return cond()


# -- N-C2: a hostile font never holds the window, nor Python ------------------------------------


def build_font(tmp_path, name, *, upm=1000, coord=600, ascent=800, descent=-200, contours=1):
    """A font built with fontTools (the review's b_make_hostile_fonts.py)."""
    from fontTools.fontBuilder import FontBuilder
    from fontTools.pens.ttGlyphPen import TTGlyphPen

    fb = FontBuilder(upm, isTTF=True)
    letters = [chr(c) for c in range(0x20, 0x7F)]
    order = [".notdef"] + [f"g{ord(c)}" for c in letters]
    fb.setupGlyphOrder(order)
    fb.setupCharacterMap({ord(c): f"g{ord(c)}" for c in letters})
    pen = TTGlyphPen(None)
    for k in range(contours):
        o = (k * 7) % max(1, coord)
        pen.moveTo((o, 0))
        pen.lineTo((o, coord))
        pen.lineTo((coord, coord))
        pen.lineTo((coord, o))
        pen.closePath()
    glyph = pen.glyph()
    fb.setupGlyf({n: glyph for n in order})
    fb.setupHorizontalMetrics({n: (min(coord, 65535), 0) for n in order})
    fb.setupHorizontalHeader(ascent=ascent, descent=descent)
    fb.setupNameTable({"familyName": "Hostile", "styleName": "Regular"})
    fb.setupOS2(sTypoAscender=ascent, sTypoDescender=descent, usWinAscent=max(0, ascent),
                usWinDescent=max(0, -descent))
    fb.setupPost()
    path = tmp_path / name
    fb.save(str(path))
    return path


class Ticker:
    """A Python thread that ticks every 10 ms: its longest pause is how long
    something held Python's lock (drawing a glyph did, for minutes)."""

    def __init__(self) -> None:
        import threading

        self.longest, self.last, self.stop = 0.0, time.monotonic(), threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self) -> None:
        while not self.stop.is_set():
            time.sleep(0.01)
            now = time.monotonic()
            self.longest = max(self.longest, now - self.last)
            self.last = now

    def end(self) -> float:
        self.stop.set()
        self.thread.join(2)
        return self.longest


@pytest.mark.parametrize("kind", ["huge_glyph", "huge_ascent", "many_contours", "big_glyphs"])
def test_sad_a_hostile_font_never_holds_the_window_nor_python(kind, tmp_path, monkeypatch):
    from tests import markdown_heartbeat as HB
    from ui import font_viewer as FV
    from ui import viewer_window as VW

    path = {
        "huge_glyph": lambda: build_font(tmp_path, "f.ttf", upm=16, coord=32000, ascent=32000,
                                         descent=-32000),
        "huge_ascent": lambda: build_font(tmp_path, "f.ttf", upm=16, coord=8, ascent=32767,
                                          descent=-32768),
        "many_contours": lambda: build_font(tmp_path, "f.ttf", contours=3000, coord=1000),
        # (normal metrics, glyphs 30 times the size: drawn without them)
        "big_glyphs": lambda: build_font(tmp_path, "f.ttf", upm=1000, coord=30000),
    }[kind]()
    shown, boxes = [], []
    monkeypatch.setattr(VW, "show_independent", lambda dlg: (shown.append(dlg), dlg.show()))
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: boxes.append(a[2]))
    ticker, heart = Ticker(), HB.Heartbeat()
    began = time.monotonic()
    FV.open_font_preview(None, str(path), "f.ttf")
    assert wait_until(lambda: shown or boxes, 30), "no answer"
    for dlg in shown:
        dlg.glyphs.viewport().grab()
        dlg.grab()
    _turn, gap = heart.stop()
    held = ticker.end()
    try:
        assert time.monotonic() - began < 20
        assert gap < 1.0, f"the window did not answer for {gap:.1f} s"
        assert held < 1.0, f"Python's lock was held {held:.1f} s"
        if kind == "big_glyphs":
            assert shown and "left out" in shown[0].facts.text()
            assert shown[0].width() < 2000 and shown[0].height() < 2000
        else:
            assert boxes and "cannot be shown as a font" in boxes[0] and shown == []
    finally:
        for dlg in shown:
            dlg.done(0)


def test_sad_a_drawing_that_never_ends_is_killed(monkeypatch):
    from core import font_worker

    monkeypatch.setattr(font_worker, "_CHILD_SOURCE", "import time\ntime.sleep(60)\n")
    began = time.monotonic()
    with pytest.raises(font_worker.FontTooSlow):
        font_worker.render(b"x", sizes=[16], grid=16, dpr=1, text="a", ranges=[(32, 40)],
                           grid_max=8, columns=4, seconds=1.0)
    assert time.monotonic() - began < 5
