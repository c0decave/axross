"""A page of untrusted rich text (HTML, Markdown), shown as the picture a
child process drew (core.rich_render) - never laid out in this process.

Used by Open Rendered (Safe) (ui.html_safe_view) and the Markdown Preview
extension. The page is drawn at the view's width; a resize asks for a new
picture once the size has settled (:data:`RESIZE_SETTLE_MS`), and a newer
request ends the child still drawing an older one. Meanwhile the old
picture stays, or a "Drawing…" note. Links: a click says where one would
lead (*link_clicked*), the mouse shows it - nothing is followed here. The
page's text, extracted by the child, is there for Copy
(:meth:`toPlainText`).

The picture comes in tiles, decoded into images on a worker thread as
they come into view (:class:`_Decoder`; at most :data:`KEEP_PIXELS` kept):
the whole page decoded on the GUI thread held the window 0.5-2.3 s per
open and resize, and past Qt's 256 MB image limit showed nothing
(release review 0.15.186, N4-H1, N4-M1). Only painting the images, a
part of the view at a time, is the GUI thread's. A page cut short says so
below its picture (N4-L4).
"""

from __future__ import annotations

import collections
import logging
import queue
import threading
import weakref

from PyQt6.QtCore import QRectF, QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QGuiApplication, QImage, QPainter, QPalette
from PyQt6.QtWidgets import QLabel, QScrollArea, QToolTip, QWidget

from core.i18n import tr

log = logging.getLogger(__name__)

#: How long a resize must rest before the page is drawn anew (ms).
RESIZE_SETTLE_MS = 250
#: The narrowest width the page is drawn at (logical px).
MIN_WIDTH = 100
#: How often the GUI thread looks for the child's answer (ms).
POLL_MS = 30
#: Decoded tiles kept, at most (device pixels; the tiles in view always):
#: about three views of a wide HiDPI window (N6-L7).
KEEP_PIXELS = 24_000_000
#: How far past the view tiles are decoded (in view heights): behind, and
#: ahead in the way it is scrolled (blank tiles in a fast scroll, N6-L7).
AHEAD = 1.0
AHEAD_SCROLLED = 2.0


def _end_page(holder: dict) -> None:
    """A page collected: end its child and its decoder (plain data only -
    called by the garbage collector, on whatever thread runs it)."""
    _kill(holder.get("job"))
    holder["decoder"].close()


def _gone(ref) -> bool:
    """Whether the page *ref* (a weak reference) is collected or deleted."""
    from PyQt6 import sip

    page = ref() if ref is not None else None
    return page is None or sip.isdeleted(page)


def _trim_heap() -> None:
    """Give the freed pixel buffers of a burst of decodes back to the system
    (glibc keeps them otherwise: 0.9 GB resident at a device pixel ratio of
    2, release review 0.15.186, N6-L7)."""
    try:
        import ctypes

        ctypes.CDLL(None).malloc_trim(0)
    except (OSError, AttributeError):
        pass


def _kill(job: dict | None) -> None:
    """End *job*'s child (now, or as soon as it has started)."""
    if job is None:
        return
    job["stopped"] = True
    proc = job.get("proc")
    if proc is not None and proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass


def _tile_pixels(tile) -> int:
    """The device pixels *tile* takes once decoded."""
    try:
        width, height, _per_line = tile[3]
        return int(width) * int(height)
    except (IndexError, TypeError, ValueError):
        return 0


def decode_tile(tile, dpr: float) -> QImage:
    """A tile (core.rich_render: ``(y, h, deflated pixels, (width, height,
    bytes per line))``) as an image - on a worker: inflating lets go of
    Python's lock, and an image made from the pixels is a copy of them, so
    the GUI thread is not held (a PNG decode held it, release review
    0.15.186, N5-L1). A QImage, never a QPixmap: any thread."""
    import zlib

    _y, _h, data, (width, height, per_line) = tile
    try:
        pixels = zlib.decompress(data)
    except zlib.error:
        return QImage()
    if len(pixels) < per_line * height:
        return QImage()
    image = QImage(pixels, width, height, per_line,
                   QImage.Format.Format_ARGB32_Premultiplied).copy()
    if not image.isNull():
        image.setDevicePixelRatio(dpr)
    return image


class _Decoder:
    """One worker thread decoding the tiles asked for, newest page first;
    the results are picked up by the GUI thread (:meth:`take`)."""

    def __init__(self) -> None:
        self._queue: queue.Queue = queue.Queue()
        self._done: list = []
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self.closed = False
        #: The page's picture now: a tile of an older one is skipped.
        self.current = 0
        #: A weak reference to the page; once it is gone the thread ends.
        self.owner = None

    def ask(self, generation: int, index: int, data, dpr: float) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="rich-tiles", daemon=True)
            self._thread.start()
        self._queue.put((generation, index, data, dpr))

    def _run(self) -> None:
        while not self.closed:
            try:
                job = self._queue.get(timeout=1.0)
            except queue.Empty:
                if self.owner is not None and _gone(self.owner):
                    return  # (its page deleted without shutdown())
                continue
            if job is None:
                return
            generation, index, data, dpr = job
            if generation != self.current:
                image = QImage()  # (an older picture's: not decoded)
            else:
                image = decode_tile(data, dpr)
            with self._lock:
                self._done.append((generation, index, image))
            if self._queue.empty():
                _trim_heap()  # (a burst of 4 MB buffers: given back - N6-L7)

    def take(self) -> list:
        with self._lock:
            done, self._done = self._done, []
        return done

    def close(self) -> None:
        self.closed = True
        self._queue.put(None)


class _PageCanvas(QWidget):
    """The picture: the tiles in view painted (a tile not decoded yet is
    the page's ground until it is); a link under the mouse is said and
    its click told; a cut page's note below."""

    def __init__(self, page: "RenderedPage") -> None:
        super().__init__()
        self.page = page
        self.setMouseTracking(True)
        self.note = QLabel(self)
        self.note.setWordWrap(True)
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        self.note.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.picture_height = 0.0

    def show_note(self, text: str, width: int) -> None:
        """A message instead of a picture."""
        self.picture_height = 0.0
        self.note.setText(text)
        self.note.setGeometry(4, 4, max(MIN_WIDTH, width - 8), 52)
        self.note.show()
        self.resize(width, 60)
        self.update()

    def show_picture(self, width: int, height: float, cut_note: str) -> None:
        self.picture_height = height
        extra = 0
        if cut_note:
            self.note.setText(cut_note)
            self.note.setGeometry(4, int(height) + 6, max(MIN_WIDTH, width - 8), 44)
            self.note.show()
            extra = 54
        else:
            self.note.hide()
        self.resize(width, int(height) + extra)
        self.update()

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt
        return self.size()

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt
        page = self.page
        if not page.tiles or self.picture_height <= 0:
            return
        area = QRectF(event.rect())
        painter = QPainter(self)
        ground = QColor(page.palette().color(QPalette.ColorRole.Base))
        for index, (y, h, *_rest) in enumerate(page.tiles):
            if y + h < area.top() or y > area.bottom():
                continue
            image = page.image_of(index)
            target = QRectF(0, y, area.right() + 1, h).intersected(area)
            if image is None or image.isNull():
                painter.fillRect(target, ground)
                continue
            dpr = image.devicePixelRatio()
            source = QRectF(target.x() * dpr, (target.y() - y) * dpr,
                            target.width() * dpr, target.height() * dpr)
            painter.drawImage(target, image, source)
        painter.end()

    def _link_at(self, pos) -> str:
        for x, y, w, h, href in self.page.links:
            if QRectF(x, y, w, h).contains(pos.x(), pos.y()):
                return href
        return ""

    def mouseMoveEvent(self, event) -> None:  # noqa: N802 - Qt
        href = self._link_at(event.position())
        self.setCursor(Qt.CursorShape.PointingHandCursor if href else Qt.CursorShape.ArrowCursor)
        if href:
            from core.remote_name import sanitize_for_display

            QToolTip.showText(event.globalPosition().toPoint(),
                              sanitize_for_display(href[:300]), self)
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt
        href = self._link_at(event.position())
        if href and event.button() == Qt.MouseButton.LeftButton:
            self.page.link_clicked.emit(href)
        super().mouseReleaseEvent(event)


class RenderedPage(QScrollArea):
    """See the module. ``state``: ``"empty"``, ``"drawing"``, ``"shown"``,
    ``"too_costly"`` or ``"failed"``. *rendered()* after a picture is
    shown, *failed(reason)* when none could be drawn (``too_costly`` -
    past its budget - or the reason in the user's language);
    *copy_ready(bool)* whether there is a drawn page's text to copy."""

    rendered = pyqtSignal()
    failed = pyqtSignal(str)
    link_clicked = pyqtSignal(str)
    copy_ready = pyqtSignal(bool)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWidgetResizable(False)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.canvas = _PageCanvas(self)
        self.setWidget(self.canvas)
        self.kind, self.source = "html", None
        self.state = "empty"
        self.result: dict = {}
        self.links: list = []
        self.tiles: list = []
        self.cut = False
        self.asked: list[str] = []
        self._text = ""
        self._placeholder = ""
        self._drawn_width = -1
        self._generation = 0
        self._shown_generation = 0
        self._dpr = 1.0
        self._images: collections.OrderedDict = collections.OrderedDict()
        self._asked_tiles: set[int] = set()
        self._decoder = _Decoder()
        self._job: dict | None = None
        self._settle = QTimer(self)
        self._settle.setSingleShot(True)
        self._settle.timeout.connect(self._render)
        self._poll = QTimer(self)
        self._poll.setInterval(POLL_MS)
        self._poll.timeout.connect(self._check)
        # A method, not a lambda over self: a page collected before its
        # deferred delete ran left the lambda on its scroll bar, and the next
        # style sheet change (a theme switch, a window's first theme) moved
        # the bar and called it - a segmentation fault. A method's connection
        # ends with the page.
        self.verticalScrollBar().valueChanged.connect(self._scrolled)
        # The page gone - collected, or deleted with its window - ends the
        # child drawing and the decoder too. Not a Python slot on its own
        # destroyed signal: that ran inside the deletion and crashed axross
        # once. A finalizer over plain data when the page is
        # collected, and the threads ask whether the page is still there
        # (_gone) while its C++ side is deleted first.
        holder: dict = {"decoder": self._decoder}
        self._holder = holder
        self._finalizer = weakref.finalize(self, _end_page, holder)
        self._finalizer.atexit = False
        self._decoder.owner = weakref.ref(self)

    # -- the text -----------------------------------------------------------------------------

    def set_text(self, kind: str, text: str) -> None:
        """Show *text* (``"html"`` or ``"markdown"``) drawn."""
        self.kind, self.source = kind, text
        self._drawn_width = -1
        self._forget_picture()
        self._show_note(tr("Drawing…"))
        self.state = "drawing"
        self.copy_ready.emit(False)
        self._render()

    def setPlainText(self, text: str) -> None:  # noqa: N802 - QTextEdit's name
        """A message instead of a page (an error, a hint)."""
        self._stop()
        self.source = None
        self.state = "empty"
        self._text = text
        self.links, self.cut = [], False
        self._forget_picture()
        self._show_note(text)
        self.copy_ready.emit(bool(text))

    def setPlaceholderText(self, text: str) -> None:  # noqa: N802 - QTextEdit's name
        self._placeholder = text
        if self.state == "empty" and not self._text:
            self._show_note(text)

    def toPlainText(self) -> str:  # noqa: N802 - QTextEdit's name
        """The page's text (for Copy), as the child extracted it."""
        return self._text

    def copy_text(self) -> None:
        """The page's text to the clipboard - only when there is one: Copy
        before the page was drawn, or after it could not be, emptied the
        clipboard (N4-L3)."""
        if self._text and self.state in ("shown", "empty"):
            QGuiApplication.clipboard().setText(self._text)

    def picture(self) -> QImage:
        """The whole drawn picture as one image, decoded here (for tests and
        checks only: the view itself never decodes on this thread)."""
        if not self.tiles:
            return QImage()
        width = max(1, int(self._drawn_width * self._dpr + 0.999))
        height = max(1, int((self.tiles[-1][0] + self.tiles[-1][1]) * self._dpr + 0.999))
        whole = QImage(width, height, QImage.Format.Format_ARGB32_Premultiplied)
        whole.fill(0)
        painter = QPainter(whole)
        for tile in self.tiles:
            y = tile[0]
            image = decode_tile(tile, 1.0)
            painter.drawImage(0, int(y * self._dpr), image)
        painter.end()
        return whole

    # -- drawing ------------------------------------------------------------------------------

    def _width(self) -> int:
        return max(MIN_WIDTH, self.viewport().width() - 2)

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt
        super().resizeEvent(event)
        if self.source is not None and abs(self._width() - self._drawn_width) > 4:
            self._settle.start(RESIZE_SETTLE_MS)
        self._want_visible()

    def _render(self) -> None:
        from core import rich_render as RR

        if self.source is None:
            return
        self._stop()
        self._generation += 1
        generation, width = self._generation, self._width()
        # (the palette, the font, the screen and the view's height read
        # here, on the GUI thread)
        palette = self.palette()
        colors = {"base": palette.color(QPalette.ColorRole.Base).name(),
                  "text": palette.color(QPalette.ColorRole.Text).name(),
                  "link": palette.color(QPalette.ColorRole.Link).name()}
        font = (self.font().family(), self.font().pointSizeF())
        dpr = max(1.0, min(4.0, self.devicePixelRatioF()))
        first_view = self.viewport().height() * (1 + AHEAD)
        kind, text = self.kind, self.source
        job: dict = {"generation": generation, "width": width, "result": None}
        owner = weakref.ref(self)

        def stopped() -> bool:
            return bool(job.get("stopped")) or _gone(owner)

        def started(proc) -> None:
            job["proc"] = proc
            if stopped():
                proc.kill()

        def run() -> None:
            try:
                value = RR.render(kind, text, width=width, dpr=dpr, font=font, colors=colors,
                                  started=started, cancelled=stopped)
                # The tiles of the first view decoded here, on this thread:
                # the page shows at once, the rest follows as it is scrolled to.
                value["images"] = {i: decode_tile(tile, dpr)
                                   for i, tile in enumerate(value["tiles"])
                                   if tile[0] <= first_view}
                job["result"] = ("done", value)
            except RR.RenderTooCostly as exc:
                job["result"] = ("too_costly", exc)
            except BaseException as exc:  # noqa: BLE001 - said on the GUI thread
                job["result"] = ("failed", exc)

        self._job = job
        self._holder["job"] = job
        try:
            threading.Thread(target=run, name="rich-render", daemon=True).start()
        except RuntimeError as exc:
            job["result"] = ("failed", exc)
        self._poll.start()

    def _stop(self) -> None:
        """End the child still drawing (a newer width, a new text, the end)."""
        job, self._job = self._job, None
        _kill(job)
        if not self._asked_tiles:
            self._poll.stop()

    def _forget_picture(self) -> None:
        self.tiles, self.links = [], []
        self._images.clear()
        self._asked_tiles.clear()

    def _check(self) -> None:
        self._take_tiles()
        job = self._job
        if job is None or job["result"] is None:
            if job is None and not self._asked_tiles:
                self._poll.stop()
            return
        self._job = None
        kind, value = job["result"]
        if job["generation"] != self._generation:
            return
        if kind == "done":
            self._forget_picture()
            self._shown_generation = self._decoder.current = job["generation"]
            self._dpr = float(value.get("dpr") or 1.0)
            self.tiles = list(value["tiles"])
            for index, image in value.pop("images", {}).items():
                self._images[index] = image
            self.result, self.links = value, value.get("links", [])
            self.cut = bool(value.get("cut"))
            self.asked = list(value.get("asked", []))
            self._text = value.get("text", "")
            self._drawn_width = job["width"]
            height = float(value.get("height") or 0)
            self.canvas.show_picture(
                job["width"], height,
                tr("Only the beginning of the page is drawn: it is longer.") if self.cut else "")
            if self.tiles and all(image.isNull() for image in self._images.values()) \
                    and self._images:
                self.state = "failed"
                reason = tr("the picture could not be shown")
                self._show_note(tr("This page could not be drawn: {error}").format(error=reason))
                self.copy_ready.emit(bool(self._text))
                self.failed.emit(reason)
                return
            self.state = "shown"
            self._want_visible()
            self.copy_ready.emit(bool(self._text))
            self.rendered.emit()
            return
        if not self._asked_tiles:
            self._poll.stop()
        self.state = kind
        from core import rich_render as RR

        reason = ("too_costly" if kind == "too_costly"
                  else value.text() if isinstance(value, RR.RenderFailed)
                  else tr("the drawing process failed"))
        log.info("rich text not drawn: %s", value)
        self._forget_picture()
        self._text = ""
        self._show_note(tr("This page would take too long to draw.") if kind == "too_costly"
                        else tr("This page could not be drawn: {error}").format(error=reason))
        self.copy_ready.emit(False)
        self.failed.emit(reason)

    # -- tiles --------------------------------------------------------------------------------

    def image_of(self, index: int) -> QImage | None:
        """The decoded tile *index*, or None (then it is asked for)."""
        image = self._images.get(index)
        if image is not None:
            self._images.move_to_end(index)
            return image
        self._ask_tile(index)
        return None

    def _ask_tile(self, index: int) -> None:
        if index in self._asked_tiles or not 0 <= index < len(self.tiles):
            return
        self._asked_tiles.add(index)
        self._decoder.ask(self._shown_generation, index, self.tiles[index], self._dpr)
        self._poll.start()

    def _scrolled(self, _value: int) -> None:
        """The view moved: ask for what is in view now."""
        self._want_visible()

    def _want_visible(self) -> None:
        """Ask for the tiles in view, a view behind and two ahead in the way
        it is scrolled - in view first, then outward, the nearest first -
        and only as many past the view as KEEP_PIXELS leaves room for: at
        dpr 2 the views asked for came to more than it, and the tiles
        fetched ahead pushed each other out before they were drawn, to be
        decoded again (release review 0.15.186, N7-L9)."""
        if not self.tiles:
            return
        top = self.verticalScrollBar().value()
        view = self.viewport().height()
        down = top >= getattr(self, "_last_top", 0)
        self._last_top = top
        before = view * (AHEAD if down else AHEAD_SCROLLED)
        after = view * (AHEAD_SCROLLED if down else AHEAD)
        bottom = top + view
        wanted = []
        for index, (y, h, *_rest) in enumerate(self.tiles):
            if y + h < top - before or y > bottom + after:
                continue
            if y + h >= top and y <= bottom:
                wanted.append((0, 0.0, index))
                continue
            # (how far out: the way it is scrolled counts half as far)
            gap = (y - bottom) if y > bottom else (top - (y + h))
            ahead = (y > bottom) == down
            wanted.append((1, gap * (0.5 if ahead else 1.0), index))
        room = KEEP_PIXELS
        for order, _gap, index in sorted(wanted):
            size = _tile_pixels(self.tiles[index])
            if order and size > room:
                break  # (decoded only to be dropped again before it is drawn)
            room -= size
            if index not in self._images:
                self._ask_tile(index)

    def _take_tiles(self) -> None:
        got = False
        for generation, index, image in self._decoder.take():
            self._asked_tiles.discard(index)
            if generation != self._shown_generation or index >= len(self.tiles):
                continue
            self._images[index] = image
            got = True
        if got:
            self._trim()
            self.canvas.update()

    def _trim(self) -> None:
        """Keep at most :data:`KEEP_PIXELS` decoded (the oldest used go first)."""
        total = sum(image.width() * image.height() for image in self._images.values())
        while total > KEEP_PIXELS and len(self._images) > 3:
            _index, image = self._images.popitem(last=False)
            total -= image.width() * image.height()

    def _show_note(self, text: str) -> None:
        self.canvas.show_note(text, max(MIN_WIDTH, self.viewport().width() - 4))

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt
        self._stop()
        super().closeEvent(event)

    def shutdown(self) -> None:
        """End any child (the owner closes)."""
        self._stop()
        self._settle.stop()
        self._poll.stop()
        self._decoder.close()


__all__ = ["RenderedPage", "decode_tile"]
