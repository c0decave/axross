"""Lay out and paint untrusted rich text (HTML, Markdown) in a killable
child process; the window shows the picture.

Laying out a page cannot be interrupted, and no budget measured beforehand
held: Open Rendered (Safe) measured a different document at a different
width than the one the window then laid out, and one 100 KB ``<pre>`` line
held the window 10 s, 470 KB more than 90 s (release review 0.15.186,
N3-C1); a 60 KB one-line Markdown file held the Markdown Preview dock 1.4
to 5.2 s. So no layout of untrusted rich text runs in axross' own process:
the child (``python -I -c`` :data:`_CHILD_SOURCE`; a frozen build answers
``--rich-worker``, main.py)

* prepares the text in one linear pass (core.rich_prep: deep tables taken
  apart, long lines folded),
* parses it into a document that loads nothing (every resource a blank),
* lays it out at exactly the width the window shows it at, paints it in
  tiles (:data:`TILE_PIXELS` device pixels at most each) - at most
  :data:`MAX_HEIGHT_PX` logical and :data:`MAX_PIXELS` device pixels, the
  rest said to be cut - and
* answers a JSON line (height, whether it was cut, the plain text for Copy,
  one rectangle per line of every link, the names the page asked for, the
  tiles) and the tiles' PNGs.

One picture of a whole long page was decoded on the GUI thread (0.5-2.3 s
per open and resize) and, on HiDPI or in a wide window, went past Qt's
256 MB image limit and showed blank (release review 0.15.186, N4-H1,
N4-M1): tiles are decoded on a worker as they come into view
(ui.rendered_page).

It has a CPU-time limit (:data:`CPU_SECONDS` - the budget, the same on a
busy machine as on an idle one) and an address-space limit, ends with its
parent, and is killed after :data:`WALL_SECONDS` (well above the CPU
limit: on a loaded machine the CPU limit decides, N4-L9). It gets a small
environment (no proxy, no token of the user's), and on Linux, where the
kernel lets it, no network at all (a namespace of its own). At most
:data:`MAX_CHILDREN` draw at once (core.child_slots, as the font
previews). ``started(proc)`` hands the caller the process, so a Cancel or
a newer width kills it at once.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys

from core.child_slots import ChildSlots
from core.subprocess_env import worker_env

log = logging.getLogger(__name__)

#: CPU seconds the child may use (its own limit: SIGXCPU ends it).
CPU_SECONDS = 8
#: Seconds the parent waits at most (the child's start included).
WALL_SECONDS = 60.0
#: Address space of the child (bytes).
ADDRESS_SPACE_LIMIT = 3 * 1024**3
#: The tallest picture painted (logical pixels): past it the page is cut.
MAX_HEIGHT_PX = 20000
#: The most device pixels painted for one page: past them it is cut (at
#: 2500 px and a device pixel ratio of 2: 32 000 px - the tiles are decoded
#: only as they come into view, N5-L7).
MAX_PIXELS = 320_000_000
#: The most device pixels of one tile: small, so one decode on the worker
#: is short (it held Python's lock 0.1-0.2 s for 4 Mpx, N5-L1).
TILE_PIXELS = 1_000_000
#: The tallest tile (logical pixels).
TILE_PX = 1024
#: The most drawing children at once (each may take its CPU seconds and
#: its address space: ten windows ran ten children, N4-L6).
MAX_CHILDREN = 2
_SLOTS = ChildSlots(MAX_CHILDREN)
#: The mark a fold leaves (core.rich_prep): dropped from the copied text.
FOLD_MARK = "\u2060\u200b"
#: The plain text handed back for Copy, at most (characters).
MAX_TEXT = 2 * 1024 * 1024
#: Links handed back, at most.
MAX_LINKS = 2000
#: Exit statuses of the child.
NO_MEMORY = 4


class RenderTooCostly(Exception):
    """The page took longer than its budget (the child was ended)."""


#: Why a page could not be drawn (RenderFailed.code).
REASONS = ("start", "memory", "failed", "nonsense", "cancelled")


class RenderFailed(Exception):
    """The child could not draw the page: ``code`` (:data:`REASONS`) says
    why, :meth:`text` in the user's language; ``str()`` is the detail for
    the log."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(detail or code)
        self.code = code if code in REASONS else "failed"

    def text(self) -> str:
        from core.i18n import tr

        return {
            "start": tr("the drawing process could not start"),
            "memory": tr("drawing it took more memory than a page may"),
            "nonsense": tr("the drawing process answered nonsense"),
            "cancelled": tr("it was cancelled"),
        }.get(self.code, tr("the drawing process failed"))


#: The environment the child keeps: what a Python and Qt start needs - no
#: proxy, no token of the user's (names; a prefix ends in "_" or "*").
#: No display (it draws offscreen: an X connection lets a client read keys)
#: and no session bus (XDG_RUNTIME_DIR holds its socket).
_ENV_NAMES = frozenset({"PATH", "HOME", "LANG", "LANGUAGE", "TMPDIR", "TMP", "TEMP",
                        "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR",
                        "USERPROFILE", "LOCALAPPDATA", "APPDATA", "PROGRAMDATA", "COMSPEC",
                        "PATHEXT", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
                        "XDG_DATA_DIRS", "XDG_CONFIG_DIRS", "XDG_CACHE_HOME", "XDG_DATA_HOME",
                        "XDG_CONFIG_HOME"})
_ENV_PREFIXES = ("LC_", "QT_", "QML", "FONTCONFIG_", "LD_", "DYLD_", "_PYI", "_MEI")
#: Said once: the child had no namespace of its own (it has network then).
_ISOLATION_SAID: list[bool] = []


def child_env(env: dict | None = None) -> dict:
    """The child's small environment (:data:`_ENV_NAMES`, :data:`_ENV_PREFIXES`)."""
    return {k: v for k, v in worker_env(env).items()
            if (k.upper() in _ENV_NAMES or k.upper().startswith(_ENV_PREFIXES))
            and k.upper() != "QT_QPA_PLATFORMTHEME"}


_CHILD_SOURCE = r'''
import json, os, sys, zlib
_root, _parent, _cpu, _space = sys.argv[-4], int(sys.argv[-3]), int(sys.argv[-2]), int(sys.argv[-1])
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
    _isolated = False
    try:
        # No network for the page (a user and a network namespace of its
        # own - single-threaded still, so the kernel allows it where
        # unprivileged namespaces are on). unshare() says -1, it raises
        # nothing: where it is refused (no unprivileged namespaces, an
        # AppArmor default) the child goes on with network, and says so.
        _isolated = ctypes.CDLL(None, use_errno=True).unshare(0x10000000 | 0x40000000) == 0
    except (OSError, AttributeError):
        _isolated = False
else:
    _isolated = False
try:
    import resource
    for _name, _value in (("RLIMIT_CORE", 0), ("RLIMIT_CPU", _cpu), ("RLIMIT_AS", _space)):
        try:
            resource.setrlimit(getattr(resource, _name), (_value, _value))
        except (ValueError, OSError):
            pass
except ImportError:
    pass
if _root and _root not in sys.path:
    sys.path.insert(0, _root)
_raw = sys.stdin.buffer.read()
_head, _, _body = _raw.partition(b"\n")
request = json.loads(_head)
text = _body.decode("utf-8", "replace")
from core.rich_prep import prepare
text = prepare(request["kind"], text)
os.environ["QT_HIGHDPI_DISABLE_2X_IMAGE_LOADING"] = "1"
from PyQt6.QtCore import QBuffer, QByteArray, QIODevice, QLibraryInfo, QRectF, Qt
from PyQt6.QtGui import (QAbstractTextDocumentLayout, QColor, QFont, QGuiApplication, QImage,
                         QPainter, QPalette, QTextDocument)
try:
    _platforms = os.path.join(QLibraryInfo.path(QLibraryInfo.LibraryPath.PluginsPath), "platforms")
    if any("qoffscreen" in _n for _n in os.listdir(_platforms)):
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
except OSError:
    pass
app = QGuiApplication(["axross-rich-worker"])
asked = []


class Doc(QTextDocument):
    def loadResource(self, kind, url):  # noqa: N802 - Qt
        if len(asked) < 200:
            asked.append(url.toString()[:300])
        if kind == QTextDocument.ResourceType.ImageResource.value:
            image = QImage(1, 1, QImage.Format.Format_ARGB32)
            image.fill(0)
            return image
        return QByteArray(b" ")


doc = Doc()
font = QFont(request["font"][0])
if request["font"][1] > 0:
    font.setPointSizeF(request["font"][1])
doc.setDefaultFont(font)
if request["kind"] == "markdown":
    doc.setMarkdown(text)
else:
    doc.setHtml(text)
width, dpr = max(1, int(request["width"])), float(request["dpr"])
doc.setTextWidth(width)
full = doc.size().height()
# (cut where the device pixels would pass their cap - a picture past Qt's
# image limit showed blank - or at the tallest page: the cut said either way)
limit = min(float(request["max_height"]), request["max_pixels"] / (width * dpr * dpr))
height = int(min(full, limit)) + 1
tile_h = int(max(64, min(request["tile_px"], request["tile_pixels"] / (width * dpr * dpr))))
colors = request["colors"]
palette = QPalette()
palette.setColor(QPalette.ColorRole.Text, QColor(colors["text"]))
palette.setColor(QPalette.ColorRole.Link, QColor(colors["link"]))
ctx = QAbstractTextDocumentLayout.PaintContext()
ctx.palette = palette
tiles, pngs = [], []
y = 0
while y < height:
    h = min(tile_h, height - y)
    image = QImage(max(1, int(width * dpr + 0.999)), max(1, int(h * dpr + 0.999)),
                   QImage.Format.Format_ARGB32_Premultiplied)
    if image.isNull():
        sys.exit(4)
    image.setDevicePixelRatio(dpr)
    image.fill(QColor(colors["base"]))
    painter = QPainter(image)
    painter.translate(0, -y)
    clip = QRectF(0, y, width, h)
    painter.setClipRect(clip)
    ctx.clip = clip
    doc.documentLayout().draw(painter, ctx)
    painter.end()
    # The pixels as they are, deflated: the window's decode is a zlib
    # inflate (it lets go of Python's lock) - a PNG decode held it (N5-L1).
    bits = image.constBits()
    bits.setsize(image.sizeInBytes())
    data = zlib.compress(bytes(bits), 1)
    tiles.append([y, h, len(data), image.width(), image.height(), image.bytesPerLine()])
    del bits, image
    pngs.append(data)
    y += h
# One rectangle per line a link runs over (a wrapped link was one, its first
# line's; a right-to-left one was 1 px wide: min/max of the x values).
links = []
block = doc.begin()
layout_of = doc.documentLayout()
while block.isValid() and len(links) < request["max_links"]:
    box = layout_of.blockBoundingRect(block)
    if box.y() > height:
        break
    layout = block.layout()
    it = block.begin()
    while not it.atEnd() and len(links) < request["max_links"]:
        fragment = it.fragment()
        it += 1
        fmt = fragment.charFormat()
        if not fmt.isAnchor() or not fmt.anchorHref():
            continue
        start = fragment.position() - block.position()
        end = start + fragment.length()
        first = layout.lineForTextPosition(start)
        last = layout.lineForTextPosition(max(start, end - 1))
        if not first.isValid():
            continue
        stop = last.lineNumber() if last.isValid() else first.lineNumber()
        for number in range(first.lineNumber(), stop + 1):
            if len(links) >= request["max_links"]:
                break
            line = layout.lineAt(number)
            a = max(start, line.textStart())
            b = min(end, line.textStart() + line.textLength())
            if b <= a and number != first.lineNumber():
                continue
            xa, xb = line.cursorToX(a)[0], line.cursorToX(b)[0]
            x1, x2 = min(xa, xb), max(xa, xb)
            links.append([box.x() + x1, box.y() + line.y(), max(1.0, x2 - x1), line.height(),
                          fmt.anchorHref()[:1000]])
    block = block.next()
plain = doc.toPlainText()
mark = "\u2060\u200b"
plain = plain.replace(mark + "\n", "").replace(mark + " ", "").replace(mark + "\u2029", "")
header = {"height": height, "full_height": full, "cut": full > limit + 1,
          "text": plain[:request["max_text"]], "links": links, "asked": asked, "tiles": tiles,
          "dpr": dpr, "isolated": _isolated}
sys.stdout.buffer.write(json.dumps(header).encode("utf-8") + b"\n")
for data in pngs:
    sys.stdout.buffer.write(data)
sys.stdout.flush()
os._exit(0)
'''


def _package_root() -> str:
    """The folder holding the ``core`` package (the child imports
    core.rich_prep from there)."""
    import core

    return os.path.dirname(os.path.dirname(os.path.abspath(core.__file__)))


def worker_argv() -> list[str]:
    tail = [_package_root(), str(os.getpid()), str(CPU_SECONDS), str(ADDRESS_SPACE_LIMIT)]
    if getattr(sys, "frozen", False):
        return [sys.executable, "--rich-worker", *tail]
    return [sys.executable, "-I", "-c", _CHILD_SOURCE, *tail]


def _child_main() -> int:
    """The frozen build's ``--rich-worker`` entry point."""
    exec(compile(_CHILD_SOURCE, "<rich-worker>", "exec"), {"__name__": "__rich_worker__"})
    return 0


def render(kind: str, text: str, *, width: int, dpr: float = 1.0, font=("", 0.0),
           colors: dict | None = None, max_height: int = MAX_HEIGHT_PX,
           max_pixels: int = MAX_PIXELS, seconds: float = WALL_SECONDS, started=None,
           cancelled=None) -> dict:
    """*text* (``kind`` ``"html"`` or ``"markdown"``) laid out at *width*
    logical pixels and painted by the child (see the module). Returns
    ``{"tiles": [(y, h, png bytes)], "height", "full_height", "cut",
    "text", "links": [[x, y, w, h, href]], "asked", "dpr"}``.
    *started(proc)* is called with the child as soon as it runs;
    *cancelled()* is asked while it waits for a slot (:data:`MAX_CHILDREN`).
    Raises :class:`RenderTooCostly` past the budget and
    :class:`RenderFailed` otherwise."""
    request = {"kind": kind, "width": int(width), "dpr": float(dpr),
               "font": [font[0] or "", float(font[1] or 0.0)],
               "colors": colors or {"base": "#ffffff", "text": "#000000", "link": "#0000ee"},
               "max_height": int(max_height), "max_pixels": int(max_pixels),
               "tile_px": TILE_PX, "tile_pixels": TILE_PIXELS,
               "max_text": MAX_TEXT, "max_links": MAX_LINKS}
    data = json.dumps(request).encode("utf-8") + b"\n" + text.encode("utf-8", "replace")
    if not _SLOTS.acquire(cancelled):
        raise RenderFailed("cancelled")
    try:
        if cancelled is not None and cancelled():
            raise RenderFailed("cancelled")
        return _render_in_child(data, seconds, started)
    finally:
        _SLOTS.release()


def _render_in_child(data: bytes, seconds: float, started) -> dict:
    from core import env_scrub

    env_scrub.scrub()  # (the parent's secrets out of /proc/<pid>/environ: N5-L6)
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.Popen(worker_argv(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, env=child_env(), **kwargs)
    except OSError as exc:
        raise RenderFailed("start", f"the drawing process could not start: {exc}") from exc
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
        raise RenderTooCostly(f"drawing it took longer than {seconds:g} s") from None
    except BaseException:
        proc.kill()
        proc.communicate()
        raise
    code = proc.returncode
    if code in (-24, -9) or code == 128 + 24:  # SIGXCPU (its CPU limit), or killed
        raise RenderTooCostly(f"drawing it took more than {CPU_SECONDS} s of CPU time")
    if code == NO_MEMORY or code in (-6, 134):
        raise RenderFailed("memory", f"exit status {code}")
    head, sep, body = out.partition(b"\n")
    if code != 0 or not sep:
        raise RenderFailed("failed", f"exit status {code}")
    try:
        result = json.loads(head)
        tiles, at = [], 0
        for y, h, size, w_px, h_px, bpl in result["tiles"]:
            if size < 0 or at + size > len(body) or not (0 < w_px <= 100_000) \
                    or not (0 < h_px <= 100_000) or bpl < 4 * w_px:
                raise ValueError("a tile past the answer's end")
            tiles.append((float(y), float(h), body[at:at + size], (int(w_px), int(h_px),
                                                                   int(bpl))))
            at += size
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise RenderFailed("nonsense", str(exc)) from exc
    result["tiles"] = tiles
    if not result.get("isolated") and not _ISOLATION_SAID and sys.platform.startswith("linux"):
        _ISOLATION_SAID.append(True)
        log.info("The drawing child runs without a network namespace of its own (the kernel "
                 "refused unshare): it has network, as the user has.")
    return result


__all__ = ["CPU_SECONDS", "MAX_CHILDREN", "MAX_HEIGHT_PX", "MAX_PIXELS", "REASONS",
           "RenderFailed", "RenderTooCostly", "child_env", "render", "worker_argv"]
