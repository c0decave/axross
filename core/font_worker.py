"""Draw a font's preview in a killable child process.

The font preview drew a file's glyphs itself (QRawFont, QPainter) on the
GUI thread - and a 3.8 KB font whose glyphs are 2000 times larger than its
size says (unitsPerEm 16, outlines at 32000) took three seconds per glyph,
gigabytes of memory, and held Python's lock the whole time, so every thread
of axross stopped for minutes (release review 0.15.186, N-C2). Drawing an
outline cannot be interrupted.

So the child draws: ``python -I -c`` :data:`_CHILD_SOURCE` (a frozen build
answers ``--font-worker``, main.py) reads the font from stdin, refuses one
whose metrics or outlines are out of all proportion (:data:`MAX_POINTS`,
:data:`MAX_CONTOURS`, ascent and descent past :data:`MAX_LINE_FACTOR`
times the size), leaves out a glyph whose box is past
:data:`MAX_GLYPH_FACTOR` times the size, draws the sample lines and the
glyph grid into pictures and writes them as JSON (PNG in base64) to
stdout. It has a CPU and an address-space limit, ends with its parent, and
the parent kills it after :data:`RENDER_SECONDS`. The application never
loads the font itself.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import struct
import subprocess
import sys

from core.child_slots import ChildSlots

log = logging.getLogger(__name__)

#: Seconds the drawing may take (the child's start included).
RENDER_SECONDS = 12.0
#: Address space of the child (bytes).
ADDRESS_SPACE_LIMIT = 3 * 1024**3
#: A glyph's outline points and contours at most (the font's maxp table):
#: real fonts stay far below; 3000 contours a glyph took 4.7 s to draw.
MAX_POINTS = 20000
MAX_CONTOURS = 2000
#: The line's height (ascent + descent) at most this many times the size.
MAX_LINE_FACTOR = 3.0
#: A glyph's box at most this many times the size: past it, left out.
MAX_GLYPH_FACTOR = 4.0
#: The widest sample picture (pixels, before the device pixel ratio).
MAX_SAMPLE_WIDTH = 4000
#: Exit statuses of the child.
INVALID, NO_MEMORY, HOSTILE = 3, 4, 5


class FontTooSlow(Exception):
    """Drawing took longer than :data:`RENDER_SECONDS` (the child was killed)."""


class FontRefused(Exception):
    """The font cannot be drawn. ``code`` says why (:data:`REASONS`; the
    window translates it), ``str()`` the detail for the log."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(detail or code)
        self.code = code


#: Why a font is refused (FontRefused.code).
REASONS = ("not_a_font", "line_height", "outlines", "memory", "failed", "too_slow")
#: The most drawing children at once (each may take its CPU seconds and
#: its address space: twelve opens, each cancelled, left twelve running).
MAX_CHILDREN = 2
_SLOTS = ChildSlots(MAX_CHILDREN)


def outline_limits(data: bytes) -> tuple[int, int] | None:
    """(maxPoints, maxContours) of a TrueType font's maxp table, read with
    bounds checks; None when there is none (CFF, WOFF, a collection)."""
    try:
        if data[:4] not in (b"\x00\x01\x00\x00", b"true"):
            return None
        (count,) = struct.unpack_from(">H", data, 4)
        for n in range(min(count, 64)):
            tag, _check, offset, length = struct.unpack_from(">4sIII", data, 12 + 16 * n)
            if tag == b"maxp":
                version, _glyphs, points, contours = struct.unpack_from(">IHHH", data, offset)
                if version != 0x00010000 or length < 32:
                    return None
                return points, contours
    except struct.error:
        return None
    return None


_CHILD_SOURCE = r'''
import json, os, sys
_parent, _cpu, _space = (int(a) for a in sys.argv[-4:-1])
_request = json.loads(sys.argv[-1])
if sys.platform.startswith("linux"):
    import ctypes
    try:
        ctypes.CDLL(None, use_errno=True).prctl(1, 9, 0, 0, 0)  # end with the parent
    except (OSError, AttributeError):
        pass
    if os.getppid() != _parent:
        try:
            with open(f"/proc/{os.getppid()}/stat", "rb") as _stat:
                _grand = int(_stat.read().rsplit(b")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            _grand = -1
        if _grand != _parent:
            sys.exit(1)
try:
    import resource
    for _name, _value in (("RLIMIT_CORE", 0), ("RLIMIT_CPU", _cpu), ("RLIMIT_AS", _space)):
        try:
            resource.setrlimit(getattr(resource, _name), (_value, _value))
        except (ValueError, OSError):
            pass
except ImportError:
    pass
data = sys.stdin.buffer.read()
os.environ["QT_HIGHDPI_DISABLE_2X_IMAGE_LOADING"] = "1"
from PyQt6.QtCore import QBuffer, QByteArray, QIODevice, QLibraryInfo, QPointF, Qt
from PyQt6.QtGui import QColor, QGlyphRun, QGuiApplication, QImage, QPainter, QRawFont
try:
    _platforms = os.path.join(QLibraryInfo.path(QLibraryInfo.LibraryPath.PluginsPath), "platforms")
    if any("qoffscreen" in _n for _n in os.listdir(_platforms)):
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
except OSError:
    pass
app = QGuiApplication(["axross-font-worker"])


def refuse(code):
    sys.stdout.write(json.dumps({"refused": code}))
    sys.stdout.flush()
    os._exit(5)


sizes, grid_px, dpr = _request["sizes"], _request["grid"], _request["dpr"]
raw = QRawFont(QByteArray(data), float(grid_px))
if not raw.isValid() or not raw.familyName():
    sys.exit(3)
fixed = _request["max_glyph"]
line_factor = _request["max_line"]


def sized(px):
    r = QRawFont(raw)
    r.setPixelSize(float(px) * dpr)
    if r.ascent() + r.descent() > line_factor * px * dpr or r.ascent() < 0 or r.descent() < 0:
        refuse("line_height")
    return r


left_out = set()


def run_of(r, text, px):
    indexes = r.glyphIndexesForString(text)
    keep, positions, x = [], [], 0.0
    bound = fixed * px * dpr
    for index, advance in zip(indexes, r.advancesForGlyphIndexes(indexes)):
        box = r.boundingRect(index)
        adv = advance.x()
        if box.width() > bound or box.height() > bound or abs(box.x()) > bound \
                or abs(box.y()) > bound or not (0 <= adv <= bound):
            left_out.add(index)
            x += px * dpr * 0.6
            continue
        keep.append(index)
        positions.append(QPointF(x, 0.0))
        x += adv
    run = QGlyphRun()
    run.setRawFont(r)
    run.setGlyphIndexes(keep)
    run.setPositions(positions)
    return run, x


def png(image):
    out = QByteArray()
    buf = QBuffer(out)
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    if not image.save(buf, "PNG"):
        sys.exit(4)
    import base64
    return base64.b64encode(bytes(out)).decode("ascii")


ink = QColor(_request["ink"])
samples = []
for px in sizes:
    r = sized(px)
    run, width = run_of(r, _request["text"], px)
    w = max(1, min(int(width) + 2, int(_request["max_width"] * dpr)))
    h = max(1, int(r.ascent() + r.descent()) + 2)
    image = QImage(w, h, QImage.Format.Format_ARGB32_Premultiplied)
    if image.isNull():
        sys.exit(4)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setPen(ink)
    painter.drawGlyphRun(QPointF(1.0, 1.0 + r.ascent()), run)
    painter.end()
    samples.append(png(image))
chars = []
for first, end in _request["ranges"]:
    chars += [chr(c) for c in range(first, end) if raw.supportsCharacter(chr(c))]
    if len(chars) >= _request["grid_max"]:
        break
chars = chars[:_request["grid_max"]]
r = sized(grid_px)
# (the font's own average width may be anything: the cell is bounded by the size)
average = r.averageCharWidth() if 0 < r.averageCharWidth() <= fixed * grid_px * dpr else 0
cell = int(min(max(r.ascent() + r.descent(), average * 2), fixed * grid_px * dpr)) + int(8 * dpr)
columns = _request["columns"]
rows = max(1, (len(chars) + columns - 1) // columns)
grid = QImage(columns * cell, rows * cell, QImage.Format.Format_ARGB32_Premultiplied)
if grid.isNull():
    sys.exit(4)
grid.fill(Qt.GlobalColor.transparent)
painter = QPainter(grid)
painter.setPen(ink)
for n, char in enumerate(chars):
    run, width = run_of(r, char, grid_px)
    x = (n % columns) * cell + (cell - width) / 2
    y = (n // columns) * cell + (cell + r.ascent() - r.descent()) / 2
    painter.drawGlyphRun(QPointF(x, y), run)
painter.end()
sys.stdout.write(json.dumps({
    "family": raw.familyName(), "style": raw.styleName(), "samples": samples,
    "grid": png(grid), "chars": "".join(chars), "cell": cell, "left_out": len(left_out)}))
sys.stdout.flush()
os._exit(0)
'''


def worker_argv(request: dict, seconds: float = RENDER_SECONDS) -> list[str]:
    tail = [str(os.getpid()), str(int(seconds) * 2 + 5), str(ADDRESS_SPACE_LIMIT),
            json.dumps(request)]
    if getattr(sys, "frozen", False):
        return [sys.executable, "--font-worker", *tail]
    return [sys.executable, "-I", "-c", _CHILD_SOURCE, *tail]


def _child_main() -> int:
    """The frozen build's ``--font-worker`` entry point."""
    exec(compile(_CHILD_SOURCE, "<font-worker>", "exec"), {"__name__": "__font_worker__"})
    return 0


def render(data: bytes, *, sizes: list[float], grid: float, dpr: float, text: str,
           ranges, grid_max: int, columns: int, ink: str = "#000000",
           seconds: float | None = None, started=None, cancelled=None) -> dict:
    """The preview of the font *data* drawn by the child (see the module):
    ``{"family", "style", "samples": [PNG bytes per size], "grid": PNG
    bytes, "chars", "cell", "left_out"}``. Raises :class:`FontRefused`
    (with its code) or :class:`FontTooSlow`. At most :data:`MAX_CHILDREN`
    draw at once; *started(proc)* is told the child as soon as it runs
    (a Cancel kills it), *cancelled()* is asked before one is started."""
    limits = outline_limits(data)
    if limits is not None and (limits[0] > MAX_POINTS or limits[1] > MAX_CONTOURS):
        raise FontRefused("outlines", f"up to {limits[0]} points in {limits[1]} contours")
    seconds = RENDER_SECONDS if seconds is None else seconds
    request = {"sizes": list(sizes), "grid": grid, "dpr": dpr, "text": text,
               "ranges": [list(r) for r in ranges], "grid_max": grid_max, "columns": columns,
               "ink": ink, "max_glyph": MAX_GLYPH_FACTOR, "max_line": MAX_LINE_FACTOR,
               "max_width": MAX_SAMPLE_WIDTH}
    if not _SLOTS.acquire(cancelled):
        raise FontRefused("failed", "cancelled")
    try:
        if cancelled is not None and cancelled():
            raise FontRefused("failed", "cancelled")
        return _render_in_child(data, request, seconds, started)
    finally:
        _SLOTS.release()


def _child_env() -> dict:
    """The font child's small environment - the one the rich-text child gets
    (no token, no proxy password, no display, no session bus: it parses an
    untrusted font; it had the whole environment, N6-L5). Of the worker
    kind of core.subprocess_env: the child is this program itself, and a
    frozen build's worker needs its loader path (worker_env)."""
    from core.rich_render import child_env
    from core.subprocess_env import worker_env

    return child_env(worker_env())


def _render_in_child(data: bytes, request: dict, seconds: float, started) -> dict:
    from core import env_scrub

    env_scrub.scrub()  # (the parent's secrets out of /proc/<pid>/environ: N5-L6)
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.Popen(worker_argv(request, seconds), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=_child_env(), **kwargs)
    except OSError as exc:
        raise FontRefused("failed", f"the drawing process could not start: {exc}") from exc
    try:
        from core.regex_worker import _kill_with_parent_windows

        _kill_with_parent_windows(proc)
    except ImportError:
        pass
    if started is not None:
        started(proc)
    try:
        out, _ = proc.communicate(data, timeout=seconds)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise FontTooSlow(f"drawing it took longer than {seconds:g} s") from None
    except BaseException:
        proc.kill()
        proc.communicate()
        raise
    if proc.returncode == HOSTILE:
        try:
            code = json.loads(out)["refused"]
        except (ValueError, KeyError, TypeError, RecursionError):
            code = "failed"
        raise FontRefused(code if code in REASONS else "failed")
    if proc.returncode == INVALID:
        raise FontRefused("not_a_font")
    if proc.returncode in (NO_MEMORY, -6, 134):
        raise FontRefused("memory")
    if proc.returncode in (-9, -24, 128 + 24):  # killed (a Cancel), or its CPU limit
        raise FontTooSlow(f"the drawing process ended (status {proc.returncode})")
    if proc.returncode != 0 or not out:
        raise FontRefused("failed", f"exit status {proc.returncode}")
    try:
        result = json.loads(out)
        result["samples"] = [base64.b64decode(s) for s in result["samples"]]
        result["grid"] = base64.b64decode(result["grid"])
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise FontRefused("failed", "the drawing process answered nonsense") from exc
    return result


__all__ = ["FontRefused", "FontTooSlow", "MAX_CHILDREN", "REASONS", "outline_limits", "render",
           "worker_argv"]
