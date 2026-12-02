"""The font preview: a font file's name, style and version, sample text in
a few sizes and the grid of its glyphs.

Opened by a double-click on a .ttf, .otf, .ttc, .woff or .woff2 file
(core.open_dispatch's FONT) of any backend. The file is read once - from
where it lies, or from the private copy the pane fetched
(core.remote_open), which is removed right after - and drawn by a killable
child process (core.font_worker): the sample lines and the glyph grid come
back as pictures. Neither the application nor this process loads the font:
registered with the application (``addApplicationFontFromData``), a font
named like the interface's replaced it in every window - a hostile one drew
every "Yes" as "No!" - and drawn here with a QRawFont, a 3.8 KB font with
outlines 2000 times its size held the GUI thread, and Python's lock, for
minutes and took gigabytes. A font is hostile input like any file: nothing
in it is run, a font that cannot be drawn (or is out of all proportion) is
said in words, no file larger than :data:`FONT_LIMIT` is read, and the read
and the drawing never hold the window (ui.background_task: a busy note with
Cancel).
"""

from __future__ import annotations

import logging
import struct

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QPalette, QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QDialog,
    QLabel,
    QMessageBox,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from core.i18n import tr
from core.remote_name import sanitize_for_display
from ui import viewer_window as VW
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon
from ui.plain_text import as_written, set_plain

log = logging.getLogger(__name__)

#: The largest font file read (CJK fonts reach 20 MB).
FONT_LIMIT = 48 * 1024 * 1024
#: The sizes the sample line is shown in (points).
SAMPLE_SIZES = (12, 18, 28, 40)
#: Code points looked at for the glyph grid, and how many cells it shows.
GRID_RANGES = ((0x20, 0x7F), (0xA0, 0x250), (0x370, 0x530), (0x2000, 0x2200))
GRID_MAX = 512
GRID_COLUMNS = 16


def sample_text() -> str:
    """The sample line: a pangram of the user's language, digits, umlauts."""
    return tr("The quick brown fox jumps over the lazy dog.") + " 0123456789 ÄÖÜ äöü ß"


def name_table(data: bytes) -> dict[int, str]:
    """The font's 'name' table as {name id: text} (1 family, 2 style, 4 full
    name, 5 version), read with bounds checks from the bytes of an SFNT
    (TrueType / OpenType) file; {} for anything else (WOFF, a collection,
    garbage). Windows (UTF-16) names are preferred to Macintosh ones."""
    try:
        if data[:4] not in (b"\x00\x01\x00\x00", b"OTTO", b"true"):
            return {}
        (count,) = struct.unpack_from(">H", data, 4)
        for n in range(min(count, 64)):
            tag, _check, offset, length = struct.unpack_from(">4sIII", data, 12 + 16 * n)
            if tag == b"name":
                return _names(data[offset:offset + length])
    except struct.error:
        return {}
    return {}


def _names(table: bytes) -> dict[int, str]:
    found: dict[int, tuple[int, str]] = {}
    try:
        _fmt, count, strings = struct.unpack_from(">HHH", table, 0)
        for n in range(min(count, 1024)):
            platform, encoding, _lang, name_id, length, offset = struct.unpack_from(
                ">HHHHHH", table, 6 + 12 * n)
            raw = table[strings + offset:strings + offset + length]
            if platform == 3 or platform == 0:
                text, rank = raw.decode("utf-16-be", "replace"), 2
            elif platform == 1 and encoding == 0:
                text, rank = raw.decode("latin-1"), 1
            else:
                continue
            text = "".join(c for c in text if c.isprintable())[:200]
            if text and found.get(name_id, (0, ""))[0] < rank:
                found[name_id] = (rank, text)
    except struct.error:
        pass
    return {key: text for key, (_rank, text) in found.items()}


def _pixels(points: float, widget: QWidget | None = None) -> float:
    """*points* in pixels on the screen."""
    dpi = widget.logicalDpiY() if widget is not None else 96
    return points * (dpi or 96) / 72


def _screen_ratio() -> float:
    from PyQt6.QtGui import QGuiApplication

    screen = QGuiApplication.primaryScreen()
    return max(1.0, min(4.0, screen.devicePixelRatio() if screen is not None else 1.0))


def _pixmap(png: bytes, ratio: float) -> QPixmap:
    pixmap = QPixmap()
    pixmap.loadFromData(png, "PNG")
    pixmap.setDevicePixelRatio(ratio)
    return pixmap


def drawing_options() -> dict:
    """What the child draws with - the ink, the screen's pixel ratio, the
    sample line: read here, on the GUI thread (the palette and the screen
    are not to be asked from a worker: review 3, N3-L9)."""
    ink = QApplication.palette().color(QPalette.ColorRole.WindowText).name() \
        if QApplication.instance() is not None else "#000000"
    return {"ink": ink, "dpr": _screen_ratio(), "text": sample_text()}


def draw_preview(data: bytes, options: dict | None = None, *, started=None,
                 cancelled=None) -> dict:
    """The font's preview pictures, drawn by the killable child
    (core.font_worker) - on a worker thread, never the GUI thread, with
    *options* read on the GUI thread (:func:`drawing_options`)."""
    from core import font_worker

    options = options or drawing_options()
    return font_worker.render(
        data, sizes=[_pixels(size) for size in SAMPLE_SIZES], grid=_pixels(16),
        dpr=options["dpr"], text=options["text"], ranges=GRID_RANGES, grid_max=GRID_MAX,
        columns=GRID_COLUMNS, ink=options["ink"], started=started, cancelled=cancelled)


def refusal_text(exc: BaseException) -> str:
    """Why a font cannot be shown, in the user's language."""
    from core import font_worker

    if isinstance(exc, font_worker.FontTooSlow):
        return tr("drawing it takes too long")
    code = getattr(exc, "code", "failed")
    return {
        "not_a_font": tr("it is no font Qt can read"),
        "line_height": tr("its line height is out of all proportion to its size"),
        "outlines": tr("its glyphs have far more points and contours than a font's"),
        "memory": tr("drawing it takes more memory than a font may"),
    }.get(code, tr("it could not be drawn"))


class GlyphGrid(QLabel):
    """The glyph grid: the child's picture; the code point of the cell under
    the mouse as its tooltip."""

    def __init__(self, pixmap: QPixmap, chars: str, cell: int, ratio: float, parent=None) -> None:
        super().__init__(parent)
        self.setPixmap(pixmap)
        self.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.chars, self.cell = chars, max(1.0, cell / ratio)
        self.setMouseTracking(True)
        self.setAccessibleName(tr("Glyphs of the font"))
        self.setAccessibleDescription(chars[:200])

    def char_at(self, x: float, y: float) -> str:
        column, row = int(x // self.cell), int(y // self.cell)
        if not 0 <= column < GRID_COLUMNS:
            return ""
        index = row * GRID_COLUMNS + column
        return self.chars[index] if 0 <= index < len(self.chars) else ""

    def event(self, event) -> bool:  # noqa: D401 - Qt override
        from PyQt6.QtCore import QEvent
        from PyQt6.QtWidgets import QToolTip

        if event.type() == QEvent.Type.ToolTip:
            char = self.char_at(event.pos().x(), event.pos().y())
            if char:
                QToolTip.showText(event.globalPos(), tr("Code point U+{code}").format(
                    code=f"{ord(char):04X}"), self)
            else:
                QToolTip.hideText()
            return True
        return super().event(event)


class FontPreviewDialog(QDialog):
    """A font's preview (see the module), from the pictures the child drew
    (*drawn*: :func:`draw_preview`'s result; drawn here, on the calling
    thread, when not given - tests). ``loaded`` is False when the font
    could not be drawn (``refused`` says why); the window then is not
    shown. Nothing of the font is loaded into this process."""

    def __init__(self, data: bytes, name: str, parent=None, *, drawn: dict | None = None) -> None:
        super().__init__(parent)
        from core import font_worker

        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        VW.allow_maximize(self)
        shown = sanitize_for_display(name)
        self.setWindowTitle(tr("Font: {name}").format(name=shown))
        set_window_icon(self, "file")
        self.refused = ""
        if drawn is None:
            try:
                drawn = draw_preview(data)
            except (font_worker.FontRefused, font_worker.FontTooSlow) as exc:
                drawn, self.refused = None, refusal_text(exc)
        self.loaded = drawn is not None
        if not self.loaded:
            return
        names = name_table(data)
        self.family = names.get(16) or names.get(1) or drawn.get("family", "")
        self.style = names.get(2) or drawn.get("style", "")
        self.version = names.get(5, "")
        self.full_name = names.get(4) or f"{self.family} {self.style}".strip()
        layout = QVBoxLayout(self)
        # Plain text: the names come from the file. (as_written's rich-text
        # wrapper showed as "<qt style=...>" in a PlainText label.)
        self.facts = facts = QLabel()
        left_out = int(drawn.get("left_out", 0))
        set_plain(facts, "\n".join(line for line in (
            tr("Name: {name}").format(name=self.full_name),
            tr("Family: {family}").format(family=self.family),
            tr("Style: {style}").format(style=self.style) if self.style else "",
            tr("Version: {version}").format(version=self.version) if self.version else "",
            tr("File: {name}").format(name=shown),
            tr("{count} glyphs far larger than the font's size are left out.").format(
                count=left_out) if left_out else "",
        ) if line))
        layout.addWidget(facts)
        ratio = _screen_ratio()
        self.samples = []
        for png in drawn["samples"]:
            sample = QLabel()
            pixmap = _pixmap(png, ratio)
            sample.setPixmap(pixmap)
            # (cut at the window's edge, as a line of text would be: a long
            # line's picture made the window as wide)
            sample.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
            sample.setMinimumHeight(round(pixmap.height() / ratio))
            sample.setAccessibleName(sample_text())
            self.samples.append(sample)
            layout.addWidget(sample)
        self.glyph_count = len(drawn.get("chars", ""))
        grid = GlyphGrid(_pixmap(drawn["grid"], ratio), drawn.get("chars", ""),
                         int(drawn.get("cell", 1)), ratio)
        self.glyphs = QScrollArea()
        self.glyphs.setWidget(grid)
        self.glyph_grid = grid
        layout.addWidget(self.glyphs, 1)
        self.resize(760, 680)
        add_close_corner(self)


def read_font(path: str) -> bytes:
    """At most FONT_LIMIT + 1 bytes of *path* (a local, regular file: a
    FIFO or a device is refused unread)."""
    from core.regular_file import read_regular

    return read_regular(path, FONT_LIMIT + 1)


def open_font_preview(parent, path: str, name: str, *, copy=None, opened=None):
    """Read the local file *path* and have its preview drawn - both on a
    worker, the window going on meanwhile with a busy note that offers
    Cancel (ui.background_task) - remove *copy* (the private copy of a
    remote font) and show the preview; a font that cannot be drawn is said
    in a box. *opened(window)* is told the window. Returns the task."""
    from core import font_worker
    from ui import background_task

    shown = sanitize_for_display(name)
    done = []
    options = drawing_options()  # (on the GUI thread)
    child: dict = {}

    def clean_up() -> None:
        if copy is not None and not done:
            done.append(True)
            copy.cleanup()  # read: the bytes are all the window keeps

    def cancel() -> None:
        # A Cancel ends the drawing child too (twelve cancelled opens left
        # twelve children running: review 3, N3-L1).
        child["stop"] = True
        proc = child.get("proc")
        if proc is not None and proc.poll() is None:
            proc.kill()
        clean_up()

    def started(proc) -> None:
        child["proc"] = proc
        if child.get("stop"):
            proc.kill()

    def work():
        data = read_font(path)
        if len(data) > FONT_LIMIT:
            return data, None
        return data, draw_preview(data, options, started=started,
                                  cancelled=lambda: bool(child.get("stop")))

    def ready(result) -> None:
        clean_up()
        data, drawn = result
        if drawn is None:
            QMessageBox.information(parent, tr("File Too Large"), as_written(
                tr("{name} is larger than a font file axross reads.").format(name=shown)))
            return
        dialog = FontPreviewDialog(data, name, parent=VW.owner_window(parent), drawn=drawn)
        VW.show_independent(dialog)
        if opened is not None:
            opened(dialog)

    def failed(exc: BaseException) -> None:
        clean_up()
        if isinstance(exc, (font_worker.FontRefused, font_worker.FontTooSlow)):
            log.info("font %s not shown: %s", name, exc)
            text = tr("{name} cannot be shown as a font: {why}.").format(
                name=shown, why=refusal_text(exc))
        else:
            text = str(exc)
        QMessageBox.warning(parent, tr("Cannot Open"), as_written(text))

    return background_task.start(
        parent, work, ready, failed=failed, on_cancel=cancel,
        text=tr("Reading {name}…").format(name=shown), title=tr("Font Preview"))
