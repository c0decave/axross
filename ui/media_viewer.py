"""Media viewer: all images, PDFs and videos of a folder, as an overview
grid, a click-through viewer or a slideshow.

Opened from the pane's context menu or *View -> View Media...* for the
current folder (optionally recursive) or the selection. Layers:

* :class:`MediaViewOptionsDialog` - which types, how deep, how to start.
* :class:`MediaViewerDialog` - the window: runs the walk
  (:func:`core.media_collect.collect_media`) on a :class:`~ui.scan_job.ScanJob`
  with progress and Cancel, then shows the overview or the viewer.
* :class:`MediaOverview` - thumbnail grid (lazy: a thumbnail is made when
  its tile is first painted), filter, sort, tile size.
* :class:`MediaViewer` - one item at a time: zoom / rotate for images, pages
  for PDFs, playback for videos, slideshow, fullscreen.

All file I/O and decoding runs on :class:`TaskRunner` threads through
:mod:`core.media_load`; the GUI thread only turns finished QImages into
pixmaps. A result that arrives after its request was superseded (new
items, dialog closed) is dropped.

Navigation decision: Left / Right / PageUp / PageDown / Space stop at the
first and last item (the status line says so) - stepping past the end by
accident should not throw away your place. The slideshow loops. Those keys,
the item buttons and the slideshow always move to another FILE, never to
another page: a multi-page item (a PDF) has its own page control
``← n / m →`` under the picture, shown only when it has more than one page,
with Up / Down as its keys. A PDF opened on its own from a pane (double-click,
F3) is the same viewer with that one item.
"""

from __future__ import annotations

import logging
import threading
import time
import weakref
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from PyQt6 import sip
from PyQt6.QtCore import (
    QAbstractListModel,
    QEvent,
    QModelIndex,
    QObject,
    QSize,
    QSortFilterProxyModel,
    Qt,
    QTimer,
    QUrl,
    pyqtSignal,
)
from PyQt6.QtGui import (
    QIcon,
    QImage,
    QKeyEvent,
    QKeySequence,
    QPainter,
    QPixmap,
    QShortcut,
    QTransform,
)
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGraphicsPixmapItem,
    QGraphicsScene,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListView,
    QPushButton,
    QRadioButton,
    QSlider,
    QSpinBox,
    QStackedWidget,
    QStyle,
    QStyledItemDelegate,
    QVBoxLayout,
    QWidget,
)

from core import audio_route as AR
from core import media_collect as MC
from core import media_load as ML
from core import multimedia_probe as MPROBE
from core import pdf_worker as PW
from core.i18n import format_count, format_percent, tr, tr_n
from core.multimedia_env import prime_notify_lookups
from core.remote_name import sanitize_for_display as _shown
from core.thread_relay import GuiCall
from ui import viewer_file_actions as VFA
from ui import viewer_window as VW
from ui.close_corner import add_close_corner
from ui.scan_job import BusyStrip, ScanJob, shorten
from ui.icon_provider import set_window_icon
from ui import video_controls as VC
from ui.video_controls import VideoControls

log = logging.getLogger("ui.media_viewer")

START_OVERVIEW = "overview"
START_SLIDESHOW = "slideshow"
START_BROWSE = "browse"

DEFAULT_INTERVAL_S = 5
#: The video bar saves a chosen volume this long after the last change.
VOLUME_SAVE_MS = 600
#: The longest the window waits for the last volume to be written at closing.
VOLUME_FLUSH_WAIT_S = 0.25
THUMB_MIN, THUMB_MAX, THUMB_DEFAULT = 64, 256, 160
#: Prepared items (decoded image / PDF or video copy) kept around the current one.
PREPARED_KEPT = 4


_video_ok: bool | None = None
#: Why a video cannot play where Qt Multimedia imports but has no backend
#: (core.multimedia_probe.ProbeResult.decoding).
NO_VIDEO_BACKEND = ("Qt Multimedia has no backend here that can play video "
                    "(its FFmpeg plugin is missing or cannot be loaded)")


_pdf_ok: bool | None = None


def pdf_supported() -> bool:
    """True when QtPdf imports (the drawing child, core.pdf_worker, uses
    this Python's). It needs libatomic from the host, which the one-file
    binary does not bundle."""
    global _pdf_ok
    if _pdf_ok is None:
        try:
            from PyQt6.QtPdf import QPdfDocument  # noqa: F401

            _pdf_ok = True
        except Exception as exc:  # noqa: BLE001 - any import failure means "no PDF"
            log.info("PDF viewing unavailable: %s", exc)
            _pdf_ok = False
    return _pdf_ok


def video_supported() -> bool:
    """True when QtMultimedia and its widgets import (FFmpeg backend)."""
    global _video_ok
    if _video_ok is None:
        try:
            from PyQt6.QtMultimedia import QMediaPlayer  # noqa: F401
            from PyQt6.QtMultimediaWidgets import QVideoWidget  # noqa: F401

            _video_ok = True
        except Exception as exc:  # noqa: BLE001 - any import failure means "no video"
            log.info("Video playback unavailable: %s", exc)
            _video_ok = False
    return _video_ok


@dataclass(frozen=True)
class MediaViewOptions:
    kinds: frozenset = field(default_factory=lambda: frozenset({MC.IMAGE, MC.PDF}))
    recursive: bool = False
    max_depth: int = MC.DEFAULT_MAX_DEPTH
    start_mode: str = START_OVERVIEW
    interval: int = DEFAULT_INTERVAL_S
    max_items: int = MC.MAX_ITEMS
    #: The page a PDF opens at in the browse mode (0-based; Watermark Spy's "Show").
    start_page: int = 0


# ---------------------------------------------------------------------------
# Background work
# ---------------------------------------------------------------------------


class _RunnerState:
    """What the workers share with their TaskRunner: plain Python, so a
    worker never calls into the runner's Qt object, which may be gone."""

    def __init__(self, max_pending: int) -> None:
        self.cond = threading.Condition()
        self.queue: deque = deque()
        self.active: set = set()
        self.running = 0
        self.generation = 0
        self.cancel = threading.Event()
        self.stopped = False
        self.max_pending = max(1, max_pending)
        #: Results posted to the GUI thread and not taken there yet, by
        #: ticket: after the runner's deletion its GuiCall drops the post,
        #: so stop() releases what is left (a remote file's temp copy).
        self.posted: dict[int, Any] = {}
        self.tickets = 0

    def reset(self) -> None:
        with self.cond:
            self.generation += 1
            self.queue.clear()
            self.active.clear()
            self.cancel.set()
            self.cancel = threading.Event()

    def stop(self) -> None:
        self.reset()
        with self.cond:
            self.stopped = True
            self.cond.notify_all()
            left = list(self.posted.values())
            self.posted.clear()
        for value in left:
            _release(value)

    def take(self, ticket: int) -> tuple[bool, Any]:
        """The posted result *ticket*, once: ``(False, None)`` if stop()
        released it already."""
        with self.cond:
            if ticket not in self.posted:
                return False, None
            return True, self.posted.pop(ticket)


#: How often an idle worker checks that its runner still exists.
_IDLE_CHECK_SECONDS = 2.0


def _runner_gone(runner: weakref.ref) -> bool:
    """True once the runner was deleted without shutdown() (its window closed
    and collected). Read from the worker: only the wrapper's deleted flag, no
    call into Qt - and nothing hooked on ``destroyed`` (core/thread_relay.py)."""
    obj = runner()
    return obj is None or sip.isdeleted(obj)


def _work(state: _RunnerState, deliver: GuiCall, runner: weakref.ref) -> None:
    while True:
        with state.cond:
            gone = False
            while not state.queue and not state.stopped:
                if not state.cond.wait(_IDLE_CHECK_SECONDS) and _runner_gone(runner):
                    gone = True
                    break
            leave = gone or state.stopped
            if not leave:
                gen, key, fn = state.queue.pop()  # newest first
                cancel = state.cancel
                state.running += 1
        if leave:
            if gone:
                state.stop()  # releases what was posted to the deleted runner
            return
        value, error = None, None
        try:
            value = fn(cancel)
        except Exception as exc:  # noqa: BLE001 - handed to the GUI thread
            error = exc
        if _runner_gone(runner):
            state.stop()
        with state.cond:
            state.running -= 1
            current = gen == state.generation and not state.stopped
            if current:
                state.active.discard(key)
                # Kept until the GUI thread takes it: marked current here but
                # posted after the lock, a result whose runner was deleted in
                # between was dropped by the GuiCall and never released.
                state.tickets += 1
                ticket = state.tickets
                state.posted[ticket] = value
        if current:
            # Never self.<signal>.emit() here: the runner may be being deleted
            # in the GUI thread right now (core/thread_relay.py).
            deliver(ticket, gen, key, error)
        else:
            _release(value)


class TaskRunner(QObject):
    """A few worker threads over a newest-first queue.

    ``submit(key, fn)`` runs ``fn(cancel_event)`` on a worker; ``finished
    (key, value, error)`` fires in the GUI thread. The queue keeps at most
    ``max_pending`` requests - the oldest are dropped, since a tile that
    scrolled away long ago is no longer worth the read. :meth:`reset` drops
    the queue, tells running work to stop and discards its results.
    :meth:`shutdown` ends the workers; so does deleting the runner.
    """

    finished = pyqtSignal(object, object, object)

    def __init__(self, workers: int = 2, max_pending: int = 256, parent: QObject | None = None):
        super().__init__(parent)
        self._state = _RunnerState(max_pending)
        deliver = GuiCall(self._deliver)
        me = weakref.ref(self)
        self._threads = [
            threading.Thread(target=_work, args=(self._state, deliver, me),
                             name="media-task", daemon=True)
            for _ in range(max(1, workers))
        ]
        for t in self._threads:
            t.start()

    def submit(self, key, fn: Callable[[threading.Event], Any]) -> bool:
        """Queue *fn* under *key*; ``False`` when *key* is already queued or
        running, or the runner is shut down."""
        s = self._state
        with s.cond:
            if s.stopped or key in s.active:
                return False
            s.queue.append((s.generation, key, fn))
            s.active.add(key)
            while len(s.queue) > s.max_pending:
                _gen, old_key, _fn = s.queue.popleft()
                s.active.discard(old_key)
            s.cond.notify()
            return True

    def active(self, key) -> bool:
        with self._state.cond:
            return key in self._state.active

    def running_count(self) -> int:
        with self._state.cond:
            return self._state.running

    def reset(self) -> None:
        self._state.reset()

    def shutdown(self) -> None:
        self._state.stop()

    @property
    def stopper(self) -> Callable[[], None]:
        """What :meth:`shutdown` does, without the runner: safe from any
        thread and after the runner is gone (a finalizer of its owner)."""
        return self._state.stop

    def _deliver(self, ticket: int, gen: int, key, error) -> None:
        s = self._state
        posted, value = s.take(ticket)
        if not posted:
            return  # released by shutdown() meanwhile
        if gen != s.generation or s.stopped:
            _release(value)
            return
        self.finished.emit(key, value, error)


def _release(value) -> None:
    release = getattr(value, "release", None)
    if callable(release):
        try:
            release()
        except Exception:  # noqa: BLE001 - cleanup only
            log.debug("release failed", exc_info=True)


# ---------------------------------------------------------------------------
# Options
# ---------------------------------------------------------------------------


class MediaViewOptionsDialog(QDialog):
    """Types, recursion and start mode for one media view."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        selection: bool = False,
        defaults: MediaViewOptions | None = None,
    ) -> None:
        super().__init__(parent)
        set_window_icon(self, "media-view")
        d = defaults or MediaViewOptions(
            kinds=frozenset(
                {MC.IMAGE}
                | ({MC.PDF} if pdf_supported() else set())
                | ({MC.VIDEO} if video_supported() else set())
            )
        )
        self.setWindowTitle(tr("View Selected Media") if selection else tr("View Media"))
        root = QVBoxLayout(self)
        add_close_corner(self)
        form = QFormLayout()

        types = QHBoxLayout()
        self.image_box = QCheckBox(tr("Images"))
        self.image_box.setToolTip(tr("PNG, JPEG, GIF, BMP, WebP, TIFF, PPM and SVG"))
        self.pdf_box = QCheckBox(tr("PDFs"))
        self.video_box = QCheckBox(tr("Videos"))
        for box, kind in (
            (self.image_box, MC.IMAGE),
            (self.pdf_box, MC.PDF),
            (self.video_box, MC.VIDEO),
        ):
            box.setChecked(kind in d.kinds)
            box.toggled.connect(self._update_ok)
            types.addWidget(box)
        if not pdf_supported():
            self.pdf_box.setChecked(False)
            self.pdf_box.setEnabled(False)
            tip = tr("PDF viewing needs QtPdf, which cannot be loaded here")
            if ML.qtpdf_install_hint():
                tip += "\n" + tr("With PyQt6 6.12 or newer it is the separate package PyQt6-Pdf.")
            self.pdf_box.setToolTip(tip)
        if not video_supported():
            self.video_box.setChecked(False)
            self.video_box.setEnabled(False)
            self.video_box.setToolTip(
                tr("Video playback needs QtMultimedia, which is not installed")
            )
        types.addStretch(1)
        form.addRow(tr("Types:"), types)

        self.recursive_box = QCheckBox(
            tr("Include subfolders of the selected folders")
            if selection
            else tr("Include subfolders")
        )
        self.recursive_box.setChecked(d.recursive)
        form.addRow("", self.recursive_box)
        self.depth_spin = QSpinBox()
        self.depth_spin.setRange(1, MC.MAX_DEPTH)
        self.depth_spin.setValue(max(1, d.max_depth))
        self.depth_spin.setToolTip(tr("How many folder levels below the start to search"))
        self.recursive_box.toggled.connect(self.depth_spin.setEnabled)
        self.depth_spin.setEnabled(d.recursive)
        form.addRow(tr("Depth:"), self.depth_spin)
        cap = QLabel(tr("At most {n} files are collected.").format(n=d.max_items))
        cap.setProperty("role", "muted")
        form.addRow("", cap)

        self.overview_radio = QRadioButton(tr("Overview first"))
        self.slideshow_radio = QRadioButton(tr("Start slideshow"))
        self.browse_radio = QRadioButton(tr("Click through"))
        self._mode_group = QButtonGroup(self)
        modes = QVBoxLayout()
        for radio, mode in (
            (self.overview_radio, START_OVERVIEW),
            (self.slideshow_radio, START_SLIDESHOW),
            (self.browse_radio, START_BROWSE),
        ):
            self._mode_group.addButton(radio)
            radio.setChecked(mode == d.start_mode)
            modes.addWidget(radio)
        form.addRow(tr("Start with:"), modes)
        root.addLayout(form)

        self.buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        root.addWidget(self.buttons)
        self._interval = d.interval
        self._max_items = d.max_items
        self._update_ok()

    def _kinds(self) -> frozenset:
        return frozenset(
            kind
            for box, kind in (
                (self.image_box, MC.IMAGE),
                (self.pdf_box, MC.PDF),
                (self.video_box, MC.VIDEO),
            )
            if box.isChecked() and box.isEnabled()
        )

    def _update_ok(self, *_args) -> None:
        self.buttons.button(QDialogButtonBox.StandardButton.Ok).setEnabled(bool(self._kinds()))

    def options(self) -> MediaViewOptions:
        if self.slideshow_radio.isChecked():
            mode = START_SLIDESHOW
        elif self.browse_radio.isChecked():
            mode = START_BROWSE
        else:
            mode = START_OVERVIEW
        return MediaViewOptions(
            kinds=self._kinds(),
            recursive=self.recursive_box.isChecked(),
            max_depth=self.depth_spin.value(),
            start_mode=mode,
            interval=self._interval,
            max_items=self._max_items,
        )


# ---------------------------------------------------------------------------
# Overview
# ---------------------------------------------------------------------------


_KIND_ICONS = {
    MC.IMAGE: QStyle.StandardPixmap.SP_FileIcon,
    MC.PDF: QStyle.StandardPixmap.SP_FileDialogDetailedView,
    MC.VIDEO: QStyle.StandardPixmap.SP_MediaPlay,
}


def _square_canvas(image: QImage) -> QImage:
    """``image`` centred on a transparent square. The grid sizes every tile
    from one item, so a portrait thumbnail (a PDF page) taller than the
    others pushed its caption out of the tile; on a square every tile lays
    out the same."""
    edge = max(image.width(), image.height(), 1)
    if image.width() == image.height():
        return image
    canvas = QImage(edge, edge, QImage.Format.Format_ARGB32_Premultiplied)
    canvas.fill(0)
    painter = QPainter(canvas)
    painter.drawImage((edge - image.width()) // 2, (edge - image.height()) // 2, image)
    painter.end()
    return canvas


class MediaListModel(QAbstractListModel):
    """The collected items, their thumbnails and why a thumbnail failed."""

    ItemRole = Qt.ItemDataRole.UserRole + 1
    #: A tile without a thumbnail was painted (queued: never re-enters data()).
    thumbnail_needed = pyqtSignal(object)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._items: list[MC.MediaItem] = []
        self._rows: dict[str, int] = {}
        self._thumbs: dict[str, QIcon] = {}
        self._failed: dict[str, str] = {}
        self._icons: dict[str, QIcon] = {}

    def set_items(self, items: list[MC.MediaItem]) -> None:
        self.beginResetModel()
        self._items = list(items)
        self._rows = {item.path: row for row, item in enumerate(self._items)}
        self._thumbs.clear()
        self._failed.clear()
        self.endResetModel()

    def items(self) -> list[MC.MediaItem]:
        return list(self._items)

    def remove_path(self, path: str) -> bool:
        """Take the item at *path* out (deleted or moved away)."""
        row = self._rows.get(path)
        if row is None:
            return False
        self.beginRemoveRows(QModelIndex(), row, row)
        del self._items[row]
        self._rows = {item.path: r for r, item in enumerate(self._items)}
        self._thumbs.pop(path, None)
        self._failed.pop(path, None)
        self.endRemoveRows()
        return True

    def thumbnail_count(self) -> int:
        return len(self._thumbs)

    def set_thumbnail(self, path: str, image: QImage) -> None:
        row = self._rows.get(path)
        if row is None:
            return
        self._thumbs[path] = QIcon(QPixmap.fromImage(_square_canvas(image)))
        index = self.index(row, 0)
        self.dataChanged.emit(index, index, [Qt.ItemDataRole.DecorationRole])

    def set_failed(self, path: str, reason: str) -> None:
        row = self._rows.get(path)
        if row is None:
            return
        self._failed[path] = reason
        index = self.index(row, 0)
        self.dataChanged.emit(index, index, [Qt.ItemDataRole.ToolTipRole])

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: B008 - Qt signature
        return 0 if parent.isValid() else len(self._items)

    def _kind_icon(self, kind: str) -> QIcon:
        icon = self._icons.get(kind)
        if icon is None:
            from PyQt6.QtWidgets import QApplication

            icon = QApplication.style().standardIcon(_KIND_ICONS[kind])
            self._icons[kind] = icon
        return icon

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid() or not 0 <= index.row() < len(self._items):
            return None
        item = self._items[index.row()]
        if role == Qt.ItemDataRole.DisplayRole:
            # (as the pane shows names: a bidi override or a line break is U+FFFD)
            return f"{_shown(item.name)}\n{_shown(item.folder or '.')}"
        if role == Qt.ItemDataRole.DecorationRole:
            icon = self._thumbs.get(item.path)
            if icon is not None:
                return icon
            if item.kind != MC.VIDEO and item.path not in self._failed:
                self.thumbnail_needed.emit(item)
            return self._kind_icon(item.kind)
        if role == Qt.ItemDataRole.ToolTipRole:
            text = tr("{path}\n{size} bytes").format(path=item.path, size=format_count(item.size))
            reason = self._failed.get(item.path)
            from ui.plain_text import plain_tooltip

            # a path (and a decoder's reason) is never ours: shown as text
            return plain_tooltip(f"{text}\n{reason}" if reason else text)
        if role == self.ItemRole:
            return item
        return None


SORT_KEYS = ("name", "date", "folder")


class MediaSortProxy(QSortFilterProxyModel):
    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._key = "name"
        self._needle = ""

    def set_sort_key(self, key: str) -> None:
        if key not in SORT_KEYS:
            raise ValueError(f"unknown sort key {key!r}")
        self._key = key
        self.invalidate()
        self.sort(0)

    def set_needle(self, text: str) -> None:
        self._needle = text.strip().lower()
        self.invalidateFilter()

    def _sort_tuple(self, item: MC.MediaItem) -> tuple:
        if self._key == "date":
            return (item.mtime, item.name.lower(), item.folder.lower())
        if self._key == "folder":
            return (item.folder.lower(), item.name.lower())
        return (item.name.lower(), item.folder.lower())

    def lessThan(self, left: QModelIndex, right: QModelIndex) -> bool:
        a = left.data(MediaListModel.ItemRole)
        b = right.data(MediaListModel.ItemRole)
        return self._sort_tuple(a) < self._sort_tuple(b)

    def filterAcceptsRow(self, row: int, parent: QModelIndex) -> bool:
        if not self._needle:
            return True
        item = self.sourceModel().index(row, 0, parent).data(MediaListModel.ItemRole)
        return self._needle in item.name.lower() or self._needle in item.folder.lower()


class _TileDelegate(QStyledItemDelegate):
    """Every tile is the grid cell, whatever its icon or text: the view
    takes one uniform size from a single item, and that item may still
    carry its small type icon when the layout runs."""

    def __init__(self, view: QListView) -> None:
        super().__init__(view)
        self._view = view

    def sizeHint(self, option, index):  # noqa: N802 - Qt name
        grid = self._view.gridSize()
        return QSize(grid.width() - 4, grid.height() - 4)


class MediaOverview(QWidget):
    """Thumbnail grid with filter, sort and tile size."""

    open_requested = pyqtSignal(int)  # row in the proxy (display order)

    def __init__(self, model: MediaListModel, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.proxy = MediaSortProxy(self)
        self.proxy.setSourceModel(model)
        self.proxy.sort(0)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        bar = QHBoxLayout()
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText(tr("Filter by name or folder"))
        self.filter_edit.setClearButtonEnabled(True)
        self.filter_edit.textChanged.connect(self.proxy.set_needle)
        bar.addWidget(self.filter_edit, stretch=1)
        bar.addWidget(QLabel(tr("Sort:")))
        self.sort_combo = QComboBox()
        for label, key in ((tr("Name"), "name"), (tr("Date"), "date"), (tr("Folder"), "folder")):
            self.sort_combo.addItem(label, key)
        self.sort_combo.currentIndexChanged.connect(
            lambda _i: self.proxy.set_sort_key(self.sort_combo.currentData())
        )
        bar.addWidget(self.sort_combo)
        bar.addWidget(QLabel(tr("Size:")))
        self.size_slider = QSlider(Qt.Orientation.Horizontal)
        self.size_slider.setRange(THUMB_MIN, THUMB_MAX)
        self.size_slider.setValue(THUMB_DEFAULT)
        self.size_slider.setFixedWidth(140)
        self.size_slider.valueChanged.connect(self._set_tile_size)
        bar.addWidget(self.size_slider)
        layout.addLayout(bar)

        self.view = QListView()
        self.view.setViewMode(QListView.ViewMode.IconMode)
        self.view.setResizeMode(QListView.ResizeMode.Adjust)
        self.view.setMovement(QListView.Movement.Static)
        self.view.setUniformItemSizes(True)
        self.view.setItemDelegate(_TileDelegate(self.view))
        self.view.setWordWrap(True)
        self.view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.view.setModel(self.proxy)
        self.view.activated.connect(lambda index: self.open_requested.emit(index.row()))
        self.view.doubleClicked.connect(lambda index: self.open_requested.emit(index.row()))
        layout.addWidget(self.view, stretch=1)
        self._set_tile_size(THUMB_DEFAULT)

    def _set_tile_size(self, size: int) -> None:
        self.view.setIconSize(QSize(size, size))
        self.view.setGridSize(QSize(size + 24, size + 2 * self.fontMetrics().height() + 16))

    def count(self) -> int:
        return self.proxy.rowCount()

    def visible_items(self) -> list[MC.MediaItem]:
        return [
            self.proxy.index(row, 0).data(MediaListModel.ItemRole)
            for row in range(self.proxy.rowCount())
        ]

    def display_texts(self) -> list[str]:
        return [self.proxy.index(row, 0).data() for row in range(self.proxy.rowCount())]


# ---------------------------------------------------------------------------
# Viewer
# ---------------------------------------------------------------------------


class _ImageView(QGraphicsView):
    """Image with fit / 100 % / zoom steps / rotation; the wheel zooms."""

    zoom_changed = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setScene(QGraphicsScene(self))
        self._pixmap = QGraphicsPixmapItem()
        self._pixmap.setTransformationMode(Qt.TransformationMode.SmoothTransformation)
        self.scene().addItem(self._pixmap)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.fit_mode = True
        self.zoom = 1.0
        self.rotation = 0

    def set_image(self, image: QImage) -> None:
        self._pixmap.setPixmap(QPixmap.fromImage(image))
        self.scene().setSceneRect(self._pixmap.boundingRect())
        self.rotation = 0
        self.fit()

    def clear(self) -> None:
        self._pixmap.setPixmap(QPixmap())

    def _apply(self) -> None:
        self.setTransform(QTransform().rotate(self.rotation).scale(self.zoom, self.zoom))
        self.zoom_changed.emit()

    def fit(self) -> None:
        self.fit_mode = True
        rect = self._pixmap.sceneBoundingRect()
        if rect.isEmpty():
            return
        if self.rotation % 180:
            w, h = rect.height(), rect.width()
        else:
            w, h = rect.width(), rect.height()
        vp = self.viewport().size()
        self.zoom = max(0.01, min(vp.width() / w, vp.height() / h))
        self._apply()

    def actual_size(self) -> None:
        self.fit_mode = False
        self.zoom = 1.0
        self._apply()

    def zoom_by(self, factor: float) -> None:
        self.fit_mode = False
        self.zoom = max(0.02, min(50.0, self.zoom * factor))
        self._apply()

    def rotate_cw(self) -> None:
        self.rotation = (self.rotation + 90) % 360
        if self.fit_mode:
            self.fit()
        else:
            self._apply()

    def wheelEvent(self, event) -> None:  # noqa: N802 - Qt override
        steps = event.angleDelta().y() / 120.0
        if steps:
            self.zoom_by(1.25**steps)
        event.accept()

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(event)
        if self.fit_mode:
            self.fit()


#: Pages of the current PDF kept drawn (back and forth without a new drawing),
#: and the most bytes they take together (a zoomed page is up to 96 MB; the
#: newest page is kept whatever its size).
PDF_PAGES_KEPT = 6
PDF_PAGES_BYTES = 256 * 1024 * 1024
#: A drawn page this much smaller than the window needs is drawn again.
PDF_SHARPEN_BELOW = 0.85


class _PdfView(_ImageView):
    """One PDF page, drawn by the document's child process (core.pdf_worker)
    as a picture: fit / 100 % / zoom like a picture, where the zoom counts
    the page's own size at the screen's resolution (100 %: a point is
    1/72 inch). The wheel scrolls; Ctrl + wheel zooms (the viewer's filter)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        #: The page's size in px at 100 %, and how many image px are one of those.
        self.page_px = (0.0, 0.0)
        self.scale = 1.0
        self.page = -1
        self.pdf_zoom = 1.0

    def show_page(self, page: int, image: QImage, page_px: tuple[float, float]) -> None:
        fit_mode = self.fit_mode
        self._pixmap.setPixmap(QPixmap.fromImage(image))
        self.scene().setSceneRect(self._pixmap.boundingRect())
        self.page, self.page_px = page, page_px
        self.scale = image.width() / max(1.0, page_px[0])
        if fit_mode:
            self.fit()
        else:
            self.set_pdf_zoom(self.pdf_zoom)

    def image_width(self) -> int:
        return self._pixmap.pixmap().width()

    def shown_zoom(self) -> float:
        return self.zoom * self.scale

    def set_pdf_zoom(self, zoom: float) -> None:
        self.fit_mode = False
        self.pdf_zoom = max(0.05, min(20.0, zoom))
        self.zoom = self.pdf_zoom / max(1e-6, self.scale)
        self._apply()

    def fit(self) -> None:
        super().fit()
        self.pdf_zoom = self.shown_zoom()

    def wheelEvent(self, event) -> None:  # noqa: N802 - Qt override
        QGraphicsView.wheelEvent(self, event)  # scrolls; Ctrl zooms (MediaViewer.eventFilter)


def _image_bytes(image) -> int:
    """The memory a drawn page takes (0 for anything but a QImage)."""
    return image.sizeInBytes() if isinstance(image, QImage) else 0


#: Writes of the preview's volume, one at a time, from the worker or the
#: closing viewer's flush thread.
_VOLUME_WRITE_LOCK = threading.Lock()


def _write_preview_volume(wanted: tuple[int, bool]):
    """Save the preview's volume (the Mixer's linear percent) and mute; the
    settings it wrote (the caller publishes them, in the GUI thread)."""
    with _VOLUME_WRITE_LOCK:
        return AR.save_changes(preview_volume=wanted[0], preview_muted=wanted[1])


class _NavBar(QWidget):
    """The viewer's navigation bar: one row while it fits, two rows (file
    navigation, then pictures / slideshow / window) when it is narrower, so
    the viewer can be made as narrow as a phone-sized window needs."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._first: list = []
        self._second: list = []
        self._two_rows = False
        self._root = QVBoxLayout(self)
        self._root.setContentsMargins(0, 0, 0, 0)
        self._root.setSpacing(2)
        self._row1 = QHBoxLayout()
        self._row2 = QHBoxLayout()
        for row in (self._row1, self._row2):
            row.setContentsMargins(0, 0, 0, 0)
        self._root.addLayout(self._row1)
        self._root.addLayout(self._row2)

    def set_items(self, first: list, second: list) -> None:
        """The widgets (None: a stretch) of the file navigation and of the rest."""
        self._first, self._second = list(first), list(second)
        self._arrange(True)

    @staticmethod
    def _width_of(items: list, spacing: int) -> int:
        shown = [w for w in items if w is not None and not w.isHidden()]
        return sum(w.sizeHint().width() for w in shown) + spacing * max(0, len(shown) - 1)

    def _spacing(self) -> int:
        return self._row1.spacing() if self._row1.spacing() >= 0 else 6

    def one_row_width(self) -> int:
        sp = self._spacing()
        return self._width_of(self._first + self._second, sp)

    def minimumSizeHint(self) -> QSize:  # noqa: N802 - Qt override
        sp = self._spacing()
        width = max(self._width_of(self._first, sp), self._width_of(self._second, sp))
        height = max((w.sizeHint().height() for w in self._first + self._second
                      if w is not None), default=0)
        return QSize(width, height)

    def _arrange(self, force: bool = False) -> None:
        two = self.width() < self.one_row_width()
        if not force and two == self._two_rows:
            return
        self._two_rows = two
        for row in (self._row1, self._row2):
            while row.count():
                row.takeAt(0)
        rows = ((self._row1, self._first), (self._row2, self._second)) if two \
            else ((self._row1, self._first + self._second),)
        for row, items in rows:
            for w in items:
                if w is None:
                    row.addStretch(1)
                else:
                    row.addWidget(w)

    def reflow(self) -> None:
        """A child was shown or hidden: the one-row width changed."""
        self._arrange()

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(event)
        self._arrange()

    def two_rows(self) -> bool:
        return self._two_rows


class MediaViewer(QWidget):
    """One item at a time, with keyboard navigation and a slideshow."""

    back_requested = pyqtSignal()
    index_changed = pyqtSignal(int)

    def __init__(self, backend, parent: QWidget | None = None, *, workers: int = 1) -> None:
        super().__init__(parent)
        # The decoding child (core.image_worker) starts while the viewer is built.
        from core import image_worker

        image_worker.warm()
        self._backend = backend
        #: {path: local copy} of remote videos fetched before the viewer
        #: opened (the pane's, core.remote_open): played from there.
        self.prefetched: dict[str, str] = {}
        self._items: list[MC.MediaItem] = []
        self.current_index = -1
        self.current_page = 0
        self.page_count = 0
        self.mode = "empty"
        self._status = ""
        self._prepared: OrderedDict[int, Any] = OrderedDict()
        self._runner = TaskRunner(workers=workers, max_pending=8, parent=self)
        self._runner.finished.connect(self._on_prepared)
        self._pdf_view: _PdfView | None = None
        self._pdf_runner: TaskRunner | None = None
        #: Drawn pages of the shown PDFs: (path, page) -> (QImage, page px at 100 %).
        self._pdf_pages: OrderedDict = OrderedDict()
        #: Pages that could not be drawn: (path, page) -> (why, the visit
        #: it failed in). The next visit tries such a page once more
        #: (_pdf_retried): a passing failure - a child killed while the
        #: machine was busy - stayed for as long as the viewer was open.
        self._pdf_failed: dict = {}
        self._pdf_retried: set = set()
        #: Page visits so far (each page turned to, each document shown).
        self._pdf_visit = 0
        self._pdf_sharpen = QTimer(self)
        self._pdf_sharpen.setSingleShot(True)
        self._pdf_sharpen.setInterval(120)
        self._pdf_sharpen.timeout.connect(self._request_pdf_page)
        self._player = None
        self._audio = None
        self._video_widget = None
        #: (index, entry) of the video waiting for core.multimedia_probe.
        self._probe_wait = None
        self._slideshow = False
        #: When the pointer or a key last touched the video (time.monotonic()),
        #: and the timer that hides the bars of a fullscreen video after
        #: CHROME_HIDE_S without any.
        self._last_activity = time.monotonic()
        self._chrome_hidden = False
        self._chrome_timer = QTimer(self)
        self._chrome_timer.setInterval(500)
        self._chrome_timer.timeout.connect(self._chrome_tick)
        #: The volume the bar chose and has not saved yet, the quiet before
        #: it is saved, and True while the save runs.
        self._volume_wanted: tuple[int, bool] | None = None
        #: The settings write runs on a worker of its own (a home directory
        #: on a slow mount must not hold the window), one at a time.
        self._volume_runner: TaskRunner | None = None
        self._volume_in_flight = False
        #: What the bar has chosen / taken, as the Mixer's linear percent
        #: and mute: a published setting that equals it is news for nobody.
        self._volume_known: tuple[int, bool] | None = None
        self._volume_timer = QTimer(self)
        self._volume_timer.setSingleShot(True)
        self._volume_timer.setInterval(VOLUME_SAVE_MS)
        self._volume_timer.timeout.connect(self._save_volume)
        self._saving_volume = False
        self._pacer = VW.HeldStepPacer(self)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._build_ui()

    # -- construction -------------------------------------------------------
    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.pages = QStackedWidget()
        self.loading_label = QLabel(tr("Loading…"), alignment=Qt.AlignmentFlag.AlignCenter)
        self.placeholder_label = QLabel("", alignment=Qt.AlignmentFlag.AlignCenter)
        self.placeholder_label.setWordWrap(True)
        self.image_view = _ImageView()
        self.image_view.zoom_changed.connect(self._update_status)
        for w in (self.loading_label, self.placeholder_label, self.image_view):
            self.pages.addWidget(w)
        self.pages.currentChanged.connect(self._page_changed)
        # Metadata side panel, hidden until I (or the Info button) shows it.
        from ui.metadata_dialog import MetadataPanel

        body = QHBoxLayout()
        body.addWidget(self.pages, stretch=1)
        self.metadata_panel = MetadataPanel(self)
        self.metadata_panel.setVisible(False)
        body.addWidget(self.metadata_panel)
        layout.addLayout(body, stretch=1)

        # The transport bar of a video (one widget, ui.video_controls); shown
        # with the video only.
        # Made only where video plays at all: without QtMultimedia the viewer
        # still shows pictures and PDFs, and None is "no video bar".
        self.video_controls = None
        if video_supported():
            self.video_controls = VideoControls()
            self.video_controls.setVisible(False)
            self.video_controls.fullscreen_requested.connect(self.toggle_fullscreen)
            self.video_controls.activity.connect(self._note_activity)
            self.video_controls.volume_chosen.connect(self._volume_chosen)
            layout.addWidget(self.video_controls)

        self.nav_bar = _NavBar()

        def button(text: str, tip: str, slot) -> QPushButton:
            b = QPushButton(text)
            b.setToolTip(tip)
            b.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            b.clicked.connect(slot)
            return b

        nav_first = [
            button(tr("Overview"), tr("Back to the overview (Esc)"), self.back_requested.emit),
            button("◀", tr("Previous file (Left, PageUp)"), self.prev_item),
            button("▶", tr("Next file (Right, PageDown, Space)"), self.next_item),
        ]
        self.counter_label = QLabel("")
        nav_first += [self.counter_label, None]
        # Pages of the current item, apart from the file navigation; shown
        # only for an item with more than one page.
        self.page_bar = QWidget()
        page_row = QHBoxLayout(self.page_bar)
        page_row.setContentsMargins(0, 0, 0, 0)
        self.prev_page_button = QPushButton("←")
        self.prev_page_button.setToolTip(tr("Previous page (Up)"))
        self.page_label = QLabel("")
        self.page_label.setToolTip(tr("Page"))
        self.next_page_button = QPushButton("→")
        self.next_page_button.setToolTip(tr("Next page (Down)"))
        for b, slot in (
            (self.prev_page_button, self.prev_page),
            (self.next_page_button, self.next_page),
        ):
            b.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            b.clicked.connect(slot)
        page_row.addWidget(self.prev_page_button)
        page_row.addWidget(self.page_label)
        page_row.addWidget(self.next_page_button)
        self.page_bar.setVisible(False)
        nav_first += [self.page_bar, None]
        #: The picture buttons (zoom, rotate) and the Fullscreen button: a
        #: video has its own bar with a Fullscreen button, and no zoom.
        self._picture_buttons = [
            button(tr("Fit"), tr("Fit to window (F)"), self.fit),
            button("1:1", tr("Actual size (1)"), self.actual_size),
            button("−", tr("Zoom out (-)"), lambda: self.zoom_by(0.8)),
            button("+", tr("Zoom in (+)"), lambda: self.zoom_by(1.25)),
            button("⟳", tr("Rotate 90° clockwise (R)"), self.rotate),
        ]
        self.slideshow_button = button(
            tr("Slideshow"), tr("Start / pause the slideshow (S)"), self.toggle_slideshow
        )
        self.interval_spin = QSpinBox()
        self.interval_spin.setRange(1, 3600)
        self.interval_spin.setValue(DEFAULT_INTERVAL_S)
        self.interval_spin.setSuffix(" s")
        self.interval_spin.setToolTip(tr("Slideshow interval"))
        self.interval_spin.valueChanged.connect(self._interval_changed)
        self._nav_fullscreen_button = button(
            tr("Fullscreen"), tr("Toggle fullscreen (F11)"), self.toggle_fullscreen)
        nav_second = [
            *self._picture_buttons, None, self.slideshow_button, self.interval_spin,
            self._nav_fullscreen_button,
            button(tr("Info"), tr("Show / hide the metadata (I)"), self.toggle_metadata),
        ]
        self.nav_bar.set_items(nav_first, nav_second)
        layout.addWidget(self.nav_bar)
        self.status_label = QLabel("")
        self.status_label.setProperty("role", "muted")
        layout.addWidget(self.status_label)

        self.slideshow_timer = QTimer(self)
        self.slideshow_timer.setSingleShot(True)
        self.slideshow_timer.timeout.connect(self._slideshow_tick)

    def _ensure_pdf_view(self) -> _PdfView:
        if self._pdf_view is None:
            self._pdf_view = _PdfView(None)
            # Ctrl + wheel zooms the page (the wheel alone still scrolls it)
            self._pdf_view.viewport().installEventFilter(self)
            self._pdf_view.zoom_changed.connect(self._pdf_zoom_changed)
            self.pages.addWidget(self._pdf_view)
            self._pdf_runner = TaskRunner(workers=1, max_pending=4, parent=self)
            self._pdf_runner.finished.connect(self._on_pdf_page)
        return self._pdf_view

    def eventFilter(self, obj, event) -> bool:  # noqa: N802 - Qt override
        if obj is self._video_widget and self._video_widget is not None:
            kind = event.type()
            if kind == QEvent.Type.MouseMove:
                self._note_activity()
            elif kind == QEvent.Type.MouseButtonPress \
                    and event.button() == Qt.MouseButton.LeftButton:
                self._note_activity()
                self.video_controls.toggle_play()  # a click on the picture
            elif kind == QEvent.Type.MouseButtonDblClick \
                    and event.button() == Qt.MouseButton.LeftButton:
                self.video_controls.toggle_play()  # (the press before it toggled once)
                self.toggle_fullscreen()
            return False
        if (
            event.type() == QEvent.Type.Wheel
            and self._pdf_view is not None
            and obj is self._pdf_view.viewport()
            and event.modifiers() & Qt.KeyboardModifier.ControlModifier
        ):
            steps = event.angleDelta().y() / 120.0
            if steps:
                self.zoom_by(1.25**steps)
            event.accept()
            return True
        return super().eventFilter(obj, event)

    def _pdf_shown_zoom(self) -> float:
        """The zoom the PDF page is shown at, its fit included (100 %: the
        page's own size at the screen's resolution)."""
        view = self._pdf_view
        if view is None or view.page < 0:
            return 1.0
        return view.shown_zoom() if view.fit_mode else view.pdf_zoom

    def _pdf_entry(self):
        entry = self._prepared.get(self.current_index)
        return entry if self.mode == "pdf" and getattr(entry, "pdf", None) else None

    def _pdf_dpi_scale(self) -> float:
        screen = self.screen() or QApplication.primaryScreen()
        return (screen.logicalDotsPerInch() if screen is not None else 96.0) / 72.0

    def _pdf_wanted(self, page_px: tuple[float, float] | None) -> tuple[str, tuple]:
        """What the next drawing of the page is to fill: ("fit", viewport
        px) or ("zoom", factor), both in device px."""
        view = self._pdf_view
        ratio = self.devicePixelRatioF() or 1.0
        if view.fit_mode:
            vp = view.viewport().size()
            return "fit", (max(1.0, vp.width() * ratio), max(1.0, vp.height() * ratio))
        return "zoom", (view.pdf_zoom * ratio,)

    def page_shown(self) -> int:
        """The PDF page the view shows now (-1: none)."""
        if self._pdf_view is None or self.pages.currentWidget() is not self._pdf_view:
            return -1
        return self._pdf_view.page

    def _show_pdf_page(self) -> None:
        """Show the current page from what is drawn already, or ask for it."""
        entry = self._pdf_entry()
        if entry is None:
            return
        key = (entry.local_path, self.current_page)
        failed = self._pdf_failed.get(key)
        if failed is not None:
            self._show_placeholder(
                tr("Cannot show page {n} of {name}").format(n=self.current_page + 1,
                                                          name=_shown(entry.item.name))
                + f"\n\n{failed[0]}")
            return
        drawn = self._pdf_pages.get(key)
        if drawn is not None:
            self._pdf_pages.move_to_end(key)
            self._pdf_view.show_page(self.current_page, drawn[0], drawn[1])
            self.pages.setCurrentWidget(self._pdf_view)
        elif self.pages.currentWidget() is not self._pdf_view:
            # The page before stays until this one is drawn (no flash of
            # an empty view on every page turned).
            self.pages.setCurrentWidget(self.loading_label)
        self._request_pdf_page()

    def _pdf_zoom_changed(self) -> None:
        if self._pdf_entry() is not None:
            self._pdf_sharpen.start()

    def _request_pdf_page(self) -> None:
        """Have the current page drawn for the view's zoom, unless what is
        shown is sharp enough."""
        entry = self._pdf_entry()
        if entry is None or self._pdf_view is None:
            return
        page = self.current_page
        key = (entry.local_path, page)
        if key in self._pdf_failed:
            return
        drawn = self._pdf_pages.get(key)
        mode, size = self._pdf_wanted(drawn[1] if drawn else None)
        if drawn is not None:
            image, page_px = drawn
            if mode == "fit":
                need = min(size[0] / page_px[0], size[1] / page_px[1])
            else:
                need = size[0]
            have = image.width() / max(1.0, page_px[0])
            limit_w, _h = PW.clamp_size(page_px[0] * need, page_px[1] * need)
            if image.width() >= PDF_SHARPEN_BELOW * limit_w or have >= need * PDF_SHARPEN_BELOW:
                return
        renderer, dpi = entry.pdf, self._pdf_dpi_scale()
        bucket = tuple(round(v, 1) for v in size)

        def draw(_cancel, renderer=renderer, page=page, mode=mode, size=size, dpi=dpi):
            w_pt, h_pt = renderer.page_size(page)
            page_px = (max(1.0, w_pt * dpi), max(1.0, h_pt * dpi))
            if mode == "fit":
                scale = min(size[0] / page_px[0], size[1] / page_px[1])
            else:
                scale = size[0]
            image = ML.render_page(renderer, page, round(page_px[0] * scale),
                                   round(page_px[1] * scale))
            return image, page_px

        self._pdf_runner.submit(("page", entry.local_path, page, mode, bucket), draw)

    def _on_pdf_page(self, key, value, error) -> None:
        _kind, path, page, _mode, _bucket = key
        if error is not None:
            if not isinstance(error, (ML.MediaUnavailable, PW.PdfError)):
                log.warning("Media viewer: page %d of %s failed: %r", page + 1, path, error)
            entry = self._prepared.get(self.current_index)
            if getattr(entry, "local_path", None) == path and getattr(entry, "pdf", None):
                self._pdf_failed[(path, page)] = (str(error) or type(error).__name__,
                                                  self._pdf_visit)
        else:
            self._pdf_pages[(path, page)] = value
            self._pdf_pages.move_to_end((path, page))
            while len(self._pdf_pages) > PDF_PAGES_KEPT or (
                    len(self._pdf_pages) > 1
                    and sum(_image_bytes(v[0]) for v in self._pdf_pages.values())
                    > PDF_PAGES_BYTES):
                self._pdf_pages.popitem(last=False)
        entry = self._pdf_entry()
        if entry is not None and entry.local_path == path and page == self.current_page:
            self._show_pdf_page()

    def _ensure_player(self):
        if self._player is None:
            from PyQt6.QtMultimedia import QAudioOutput, QMediaPlayer
            from PyQt6.QtMultimediaWidgets import QVideoWidget

            self._video_widget = QVideoWidget()
            self._video_widget.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            self._video_widget.setMouseTracking(True)
            self._video_widget.installEventFilter(self)
            self.pages.addWidget(self._video_widget)
            self._player = QMediaPlayer(self)
            prime_notify_lookups(self._player)
            try:
                self._audio = QAudioOutput(self)
                prime_notify_lookups(self._audio)
                self._player.setAudioOutput(self._audio)
            except Exception:  # noqa: BLE001 - no audio device: play silently
                log.debug("no audio output", exc_info=True)
            else:
                self._audio_settings_saved(None)
                # Edit > Settings… > Audio saved: device and master volume at once.
                AR.notifier().changed.connect(self._audio_settings_saved)
            self._player.setVideoOutput(self._video_widget)
            self._player.mediaStatusChanged.connect(self._on_media_status)
            self._player.errorOccurred.connect(self._on_media_error)
            if self.video_controls is not None:
                # The video's own volume and mute are the preview's in the
                # audio settings (what the bar's last use left there).
                saved = AR.settings()
                self._volume_known = (saved.preview_volume, saved.preview_muted)
                self.video_controls.set_audio_state(
                    VC.linear_percent_to_level(saved.preview_volume), saved.preview_muted,
                    AR.output_gain())
                self.video_controls.bind(self._player, self._audio)
        return self._player

    def _route_audio(self) -> None:
        """The output device and volume of Edit > Settings… > Audio
        (core.audio_route): the system's default when none is chosen or the
        chosen one is not connected."""
        from PyQt6.QtMultimedia import QMediaDevices

        self._audio.setDevice(AR.source_device("preview") or QMediaDevices.defaultAudioOutput())
        if self.video_controls is None:
            self._audio.setVolume(AR.source_gain("preview"))

    def _audio_settings_saved(self, _saved) -> None:
        """Take the saved output device and master volume (at the start and
        when the Audio page saves); a failure leaves the output as it was.
        The video's own volume and mute are the user's at the bar: a save of
        the settings does not move them."""
        if self._audio is None or self._saving_volume:
            return
        try:
            self._route_audio()
            if self.video_controls is not None:
                self._take_mixer_volume()
                self.video_controls.set_master(AR.output_gain())
        except Exception:  # noqa: BLE001 - the preview plays on as it was
            log.warning("the media preview could not take the new audio settings",
                        exc_info=True)

    def _take_mixer_volume(self) -> None:
        """The Audio Mixer changed the preview's volume or mute: the open
        video takes it (a save of our own, or a choice not yet written, is
        not a change of the Mixer)."""
        saved = AR.settings()
        now = (saved.preview_volume, saved.preview_muted)
        if now == self._volume_known or self._volume_wanted is not None \
                or self._volume_in_flight:
            return
        self._volume_known = now
        self.video_controls.set_audio_state(
            VC.linear_percent_to_level(now[0]), now[1], AR.output_gain())

    def _volume_chosen(self, level: int, muted: bool) -> None:
        """The volume or mute was chosen at the bar: saved (after a short
        quiet, one write for a run of key presses) as the preview's volume
        and mute of the audio settings, so the next video starts there. The
        settings keep the Mixer's linear percent, the bar's slider is a
        perceived loudness."""
        self._volume_wanted = (VC.level_to_linear_percent(level), muted)
        self._volume_known = self._volume_wanted
        self._volume_timer.start()

    def _save_volume(self) -> None:
        """Hand the wanted volume to the settings worker (read, write); a
        newer choice made meanwhile follows when that one is done."""
        if self._volume_wanted is None or self._volume_in_flight:
            return
        wanted, self._volume_wanted = self._volume_wanted, None
        if self._volume_runner is None:
            self._volume_runner = TaskRunner(workers=1, max_pending=2, parent=self)
            self._volume_runner.finished.connect(self._volume_saved)
        self._volume_in_flight = True
        if not self._volume_runner.submit(
                "preview-volume", lambda _cancel, w=wanted: _write_preview_volume(w)):
            self._volume_in_flight = False
            self._volume_wanted = self._volume_wanted or wanted

    def _volume_saved(self, key, saved, error) -> None:
        """The worker is done (GUI thread): publish what it wrote."""
        if key != "preview-volume":
            return
        self._volume_in_flight = False
        if error is not None:
            log.warning("the media preview volume could not be saved: %s", error)
        elif saved is not None:
            self._saving_volume = True  # (our own save is not news for the output)
            try:
                AR.publish(saved)
            finally:
                self._saving_volume = False
        if self._volume_wanted is not None and not self._volume_timer.isActive():
            self._save_volume()

    def _flush_volume(self) -> None:
        """The viewer is closing: a volume not yet written goes to the disk
        on a thread of its own; the window waits for it only briefly."""
        self._volume_timer.stop()
        wanted, self._volume_wanted = self._volume_wanted, None
        if wanted is None:
            return
        worker = threading.Thread(target=_write_preview_volume, args=(wanted,),
                                  name="preview-volume-flush", daemon=True)
        worker.start()
        worker.join(VOLUME_FLUSH_WAIT_S)
        if worker.is_alive():
            log.warning("the media preview volume is still being written")

    # -- public state --------------------------------------------------------
    def items(self) -> list[MC.MediaItem]:
        return list(self._items)

    def current_item(self) -> MC.MediaItem | None:
        if 0 <= self.current_index < len(self._items):
            return self._items[self.current_index]
        return None

    @property
    def slideshow_active(self) -> bool:
        return self._slideshow

    @property
    def fit_mode(self) -> bool:
        if self.mode == "pdf" and self._pdf_view is not None:
            return self._pdf_view.fit_mode
        return self.image_view.fit_mode

    @property
    def zoom_factor(self) -> float:
        if self.mode == "pdf" and self._pdf_view is not None:
            return self._pdf_shown_zoom()
        return self.image_view.zoom

    @property
    def rotation(self) -> int:
        return self.image_view.rotation

    def placeholder_text(self) -> str:
        return self.placeholder_label.text()

    def status_text(self) -> str:
        return self.status_label.text()

    def is_prepared(self, index: int) -> bool:
        return index in self._prepared

    def current_local_path(self) -> str:
        entry = self._prepared.get(self.current_index)
        return getattr(entry, "local_path", "")

    # -- items ------------------------------------------------------------
    def set_items(self, items: list[MC.MediaItem], index: int = 0) -> None:
        self._runner.reset()
        self._release_all()
        self._items = list(items)
        self.current_index = -1
        if not self._items:
            self.mode = "empty"
            self._show_placeholder(tr("Nothing to show"))
            return
        self.show_index(max(0, min(index, len(self._items) - 1)))

    def remove_path(self, path: str) -> None:
        """Drop the item at *path*; the viewer stays on the next one."""
        rows = [i for i, item in enumerate(self._items) if item.path == path]
        if not rows:
            return
        items = [item for item in self._items if item.path != path]
        current = self.current_index - sum(1 for r in rows if r < self.current_index)
        self.set_items(items, max(0, min(current, len(items) - 1)))

    def show_index(self, index: int, *, page: int = 0) -> None:
        if not 0 <= index < len(self._items):
            return
        self._stop_media()
        self.slideshow_timer.stop()
        self.current_index = index
        self.current_page = page
        self.page_count = 0
        self.metadata_panel.set_target(self._backend, self._items[index].path)
        self._status = ""
        entry = self._prepared.get(index)
        if entry is None:
            self.mode = "loading"
            self.pages.setCurrentWidget(self.loading_label)
            # The runner serves the newest request first (tiles in view
            # first): the prefetch goes in before the shown item, or the
            # shown item waited for the next one's decode too (2.9 s instead
            # of 1.5 s for an 8000x8000 PNG).
            self._prefetch()
            self._request(index)
        else:
            self._prepared.move_to_end(index)
            self._display(entry)
            self._prefetch()
        self._update_status()
        self.index_changed.emit(index)
        self.setFocus()

    def _request(self, index: int) -> None:
        item = self._items[index]
        backend = self._backend
        local = self.prefetched.get(item.path)
        self._runner.submit(
            ("prepare", index, item.path),
            lambda cancel, item=item: ML.prepare(backend, item, cancel=cancel, local_path=local),
        )

    def _prefetch(self) -> None:
        n = len(self._items)
        if n < 2:
            return
        nxt = self.current_index + 1
        if nxt >= n:
            if not self._slideshow:
                return
            nxt = 0
        if nxt not in self._prepared:
            self._request(nxt)

    def _on_prepared(self, key, value, error) -> None:
        _kind, index, path = key
        if not (0 <= index < len(self._items)) or self._items[index].path != path:
            _release(value)
            return
        if error is not None:
            if not isinstance(error, ML.MediaUnavailable):
                log.warning("Media viewer: %s failed: %r", path, error)
            value = ML.MediaUnavailable(str(error) or type(error).__name__)
        old = self._prepared.pop(index, None)
        if old is not None and old is not value:
            _release(old)
        self._prepared[index] = value
        self._trim_prepared()
        if index == self.current_index and self.mode == "loading":
            self._display(value)
            self._update_status()

    def _trim_prepared(self) -> None:
        while len(self._prepared) > PREPARED_KEPT:
            for index in list(self._prepared):
                if index != self.current_index:
                    _release(self._prepared.pop(index))
                    break
            else:
                return

    def _release_all(self) -> None:
        self._stop_media()
        self._pdf_pages.clear()
        self._pdf_failed.clear()
        self._pdf_retried.clear()
        if self._pdf_runner is not None:
            self._pdf_runner.reset()
        for entry in self._prepared.values():
            _release(entry)
        self._prepared.clear()

    def shutdown(self) -> None:
        """Stop everything and remove temp copies (the window closes)."""
        self.stop_slideshow()
        self._runner.shutdown()
        if self._pdf_runner is not None:
            self._pdf_runner.shutdown()
        self.metadata_panel.job.abandon()
        self._release_all()
        self._release_player()

    def _release_player(self) -> None:
        """Let go of the player, the audio output and the video widget: the
        media closed, the controls unbound, the audio-settings signal
        disconnected (it would keep this viewer alive)."""
        self._chrome_timer.stop()
        self._flush_volume()  # a volume chosen a moment ago is not lost
        if self._volume_runner is not None:
            self._volume_runner.shutdown()
        if self.video_controls is not None:
            self.video_controls.release()
        player, audio = self._player, self._audio
        self._player = None
        self._audio = None
        if player is None:
            return
        try:
            AR.notifier().changed.disconnect(self._audio_settings_saved)
        except (TypeError, RuntimeError):
            pass
        for sig in (player.mediaStatusChanged, player.errorOccurred):
            try:
                sig.disconnect()
            except (TypeError, RuntimeError):
                pass
        player.stop()
        player.setSource(QUrl())
        player.setVideoOutput(None)
        player.setAudioOutput(None)
        player.deleteLater()
        if audio is not None:
            audio.deleteLater()
        if self._video_widget is not None:
            self.pages.removeWidget(self._video_widget)
            self._video_widget.deleteLater()
            self._video_widget = None

    # -- display ------------------------------------------------------------
    def _show_placeholder(self, text: str) -> None:
        self.placeholder_label.setText(text)
        self.pages.setCurrentWidget(self.placeholder_label)

    def _display(self, entry) -> None:
        item = self._items[self.current_index]
        if isinstance(entry, ML.MediaUnavailable):
            self.mode = "placeholder"
            self._show_placeholder(
                tr("Cannot show {name}").format(name=_shown(item.name)) + f"\n\n{entry}"
            )
            self._arm_slideshow()
            return
        if item.kind == MC.IMAGE:
            self.mode = "image"
            self.image_view.set_image(entry.image)
            self.pages.setCurrentWidget(self.image_view)
            self._arm_slideshow()
        elif item.kind == MC.PDF:
            self._display_pdf(entry)
        else:
            self._display_video(entry)

    def _display_pdf(self, entry) -> None:
        view = self._ensure_pdf_view()
        if self._pdf_pages and next(iter(self._pdf_pages))[0] != entry.local_path:
            # pages of another document are not shown again soon
            self._pdf_pages = OrderedDict(
                (k, v) for k, v in self._pdf_pages.items() if k[0] == entry.local_path)
        self.mode = "pdf"
        self.page_count = entry.page_count
        self.current_page = max(0, min(self.current_page, self.page_count - 1))
        first = (entry.local_path, 0)
        if (isinstance(entry.image, QImage) and entry.first_page_points
                and first not in self._pdf_pages):
            # the first page, drawn when the document was opened
            dpi = self._pdf_dpi_scale()
            w_pt, h_pt = entry.first_page_points
            self._pdf_pages[first] = (entry.image, (max(1.0, w_pt * dpi), max(1.0, h_pt * dpi)))
        elif isinstance(entry.image, Exception):
            # failed while the document was opened: in the visit to come
            self._pdf_failed.setdefault(first, (str(entry.image), self._pdf_visit + 1))
        view.fit_mode = True
        self._jump_page(self.current_page)
        self._arm_slideshow()

    def _jump_page(self, page: int) -> None:
        self.current_page = page
        self._pdf_visit += 1
        entry = self._pdf_entry()
        if entry is not None:
            key = (entry.local_path, page)
            failed = self._pdf_failed.get(key)
            if failed is not None and failed[1] < self._pdf_visit and key not in self._pdf_retried:
                # Failed in an earlier visit: drawn once more (a fresh child
                # opens the document again, core.pdf_worker). Loading meanwhile:
                # the page turned from does not stand for this one.
                del self._pdf_failed[key]
                self._pdf_retried.add(key)
                self.pages.setCurrentWidget(self.loading_label)
        self._show_pdf_page()
        self._update_status()

    def _display_video(self, entry) -> None:
        if not video_supported():
            self.mode = "placeholder"
            self._show_placeholder(tr("Video playback needs QtMultimedia, which is not installed"))
            self._arm_slideshow()
            return
        if self._player is None:
            # QMediaPlayer, QAudioOutput and QVideoWidget start Qt's
            # multimedia backend in this (the GUI) thread, and a GPU driver
            # or audio server that hangs there freezes the window: a child
            # tries it first (core.multimedia_probe).
            result = MPROBE.cached()
            if result is None:
                self.mode = "starting"
                self._show_placeholder(tr("Starting video playback…"))
                self._probe_wait = (self.current_index, entry)
                MPROBE.probe_async(self._multimedia_checked, context=self)
                return
            if not result.ok or not result.decoding:
                # Without a backend QMediaPlayer is "not available": a video
                # stayed a black player that reported no error and never
                # ended, and a slideshow stopped on it for good.
                item = self.current_item()
                self.mode = "placeholder"
                self._show_placeholder(
                    tr("Cannot play {name}").format(name=_shown(item.name) if item else "")
                    + "\n\n" + (MPROBE.unavailable_text(result) if not result.ok
                                  else tr(NO_VIDEO_BACKEND))
                )
                self._arm_slideshow()
                return
        player = self._ensure_player()
        self.mode = "video"
        self.pages.setCurrentWidget(self._video_widget)
        player.setSource(QUrl.fromLocalFile(entry.local_path))
        if self.video_controls is not None:
            self.video_controls.new_media()
        player.play()

    def _multimedia_checked(self, _result) -> None:
        """The probe answered: show the waiting video, if it is still the
        one on screen (the answer itself is cached in MPROBE)."""
        wait, self._probe_wait = self._probe_wait, None
        if wait is None:
            return
        index, entry = wait
        if self.mode != "starting" or self.current_index != index \
                or self._prepared.get(index) is not entry:
            return
        self._display_video(entry)
        self._update_status()

    def _stop_media(self) -> None:
        if self._player is not None:
            self._player.stop()

    def _on_media_status(self, status) -> None:
        from PyQt6.QtMultimedia import QMediaPlayer

        if self.mode != "video":
            return
        if status == QMediaPlayer.MediaStatus.EndOfMedia and self._slideshow:
            self.step(+1, wrap=True)
        elif status == QMediaPlayer.MediaStatus.InvalidMedia:
            self._video_failed(self._player.errorString() or tr("unsupported or broken video"))

    def _on_media_error(self, _error, text: str) -> None:
        if self.mode == "video":
            self._video_failed(text)

    def _video_failed(self, text: str) -> None:
        item = self.current_item()
        self.mode = "placeholder"
        self._show_placeholder(
            tr("Cannot show {name}").format(name=_shown(item.name) if item else "") + f"\n\n{text}"
        )
        self._arm_slideshow()

    # -- navigation ------------------------------------------------------------
    def step(self, delta: int, *, wrap: bool = False) -> None:
        """Move *delta* files; never turns a page (see :meth:`step_page`)."""
        if not self._items:
            return
        index = self.current_index + delta
        n = len(self._items)
        if not 0 <= index < n:
            if not wrap:
                self._status = tr("Last item") if delta > 0 else tr("First item")
                self._update_status()
                return
            index %= n
        self.show_index(index)

    def next_item(self) -> None:
        self.step(+1)

    def prev_item(self) -> None:
        self.step(-1)

    def step_page(self, delta: int) -> None:
        """Turn *delta* pages inside the current item; stops at its first
        and last page."""
        if self.mode != "pdf" or self.page_count < 2:
            return
        page = self.current_page + delta
        if not 0 <= page < self.page_count:
            self._status = tr("Last page") if delta > 0 else tr("First page")
            self._update_status()
            return
        self._status = ""
        self._jump_page(page)
        if self._slideshow:
            self._arm_slideshow()  # a full interval for the page just turned to

    def next_page(self) -> None:
        self.step_page(+1)

    def prev_page(self) -> None:
        self.step_page(-1)

    def first(self) -> None:
        self.show_index(0)

    def last(self) -> None:
        self.show_index(len(self._items) - 1)

    # -- zoom ---------------------------------------------------------------
    def fit(self) -> None:
        if self.mode == "pdf" and self._pdf_view is not None:
            self._pdf_view.fit()
        else:
            self.image_view.fit()
        self._update_status()

    def actual_size(self) -> None:
        if self.mode == "pdf" and self._pdf_view is not None:
            self._pdf_view.set_pdf_zoom(1.0)
        else:
            self.image_view.actual_size()
        self._update_status()

    def zoom_by(self, factor: float) -> None:
        if self.mode == "pdf" and self._pdf_view is not None:
            self._pdf_view.set_pdf_zoom(self._pdf_shown_zoom() * factor)
        else:
            self.image_view.zoom_by(factor)
        self._update_status()

    def rotate(self) -> None:
        if self.mode == "image":
            self.image_view.rotate_cw()

    # -- slideshow -----------------------------------------------------------
    def start_slideshow(self, *, interval_ms: int | None = None) -> None:
        self._slideshow = True
        if self.video_controls is not None:
            self.video_controls.set_slideshow(True)
        self._interval_ms = interval_ms
        self.slideshow_button.setText(tr("Pause"))
        self._arm_slideshow()
        self._prefetch()
        self._update_status()

    def stop_slideshow(self) -> None:
        self._slideshow = False
        if self.video_controls is not None:
            self.video_controls.set_slideshow(False)
        self.slideshow_timer.stop()
        self.slideshow_button.setText(tr("Slideshow"))
        self._update_status()

    def toggle_slideshow(self) -> None:
        if self._slideshow:
            self.stop_slideshow()
        else:
            self.start_slideshow()

    def _interval(self) -> int:
        override = getattr(self, "_interval_ms", None)
        return override if override else self.interval_spin.value() * 1000

    def _interval_changed(self, _value: int) -> None:
        self._interval_ms = None
        if self.slideshow_timer.isActive():
            self._arm_slideshow()

    def _arm_slideshow(self) -> None:
        """(Re)start the countdown for the item on screen; a video plays to
        its end instead, a loading item starts it once shown."""
        self.slideshow_timer.stop()
        if self._slideshow and self.mode not in ("loading", "starting", "video", "empty"):
            self.slideshow_timer.start(self._interval())

    def _slideshow_tick(self) -> None:
        if not self._slideshow:
            return
        if len(self._items) == 1 and self._has_pages():
            # A document opened on its own is being read: its slideshow
            # turns the pages and starts over after the last one. With
            # other items around, the slideshow only ever moves files.
            if self.current_page + 1 < self.page_count:
                self.step_page(+1)
            else:
                self._jump_page(0)
                self._arm_slideshow()
            return
        self.step(+1, wrap=True)

    # -- window -------------------------------------------------------------
    def toggle_fullscreen(self) -> None:
        VW.toggle_fullscreen(self.window())
        self._note_activity()
        self._sync_chrome()

    #: Seconds of quiet after which a fullscreen video hides its bars.
    CHROME_HIDE_S = 3.0

    def _page_changed(self, _index: int) -> None:
        """The video's transport bar goes with the video page."""
        video = self._video_widget is not None and self.pages.currentWidget() is self._video_widget
        if self.video_controls is not None:
            self.video_controls.setVisible(video)
        # A video has no zoom or rotation and its own Fullscreen button.
        for b in (*self._picture_buttons, self._nav_fullscreen_button):
            b.setVisible(not video)
        self.nav_bar.reflow()
        if video:
            self._note_activity()
            if self.isVisible():
                self._chrome_timer.start()
        else:
            self._chrome_timer.stop()
            self._set_chrome(True)

    def showEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        if self._video_widget is not None and self.pages.currentWidget() is self._video_widget:
            self._chrome_timer.start()

    def hideEvent(self, event) -> None:  # noqa: N802 - Qt override
        # Behind the overview (or closed) nobody watches the bars.
        self._chrome_timer.stop()
        super().hideEvent(event)

    def _note_activity(self, *_args) -> None:
        """The pointer or a key touched the video: bars back, countdown anew."""
        self._last_activity = time.monotonic()
        if self._chrome_hidden:
            self._set_chrome(True)

    def _in_video_fullscreen(self) -> bool:
        return self.mode == "video" and self.window().isFullScreen()

    def _chrome_tick(self) -> None:
        if not self._in_video_fullscreen():
            if self._chrome_hidden:
                self._set_chrome(True)
            return
        controls = self.video_controls
        if controls is None:
            return
        busy = controls.seek_slider.isSliderDown() or controls.underMouse() \
            or controls.volume_slider.isSliderDown()
        if busy:
            self._last_activity = time.monotonic()
        elif not self._chrome_hidden \
                and time.monotonic() - self._last_activity >= self.CHROME_HIDE_S:
            self._set_chrome(False)

    def _sync_chrome(self) -> None:
        if not self._in_video_fullscreen():
            self._set_chrome(True)

    def _set_chrome(self, shown: bool) -> None:
        """Show or hide everything but the picture (the transport bar, the
        navigation bar, the status line) and the pointer over it."""
        self._chrome_hidden = not shown
        video = self._video_widget is not None \
            and self.pages.currentWidget() is self._video_widget
        if self.video_controls is not None:
            self.video_controls.setVisible(shown and video)
        self.nav_bar.setVisible(shown)
        self.status_label.setVisible(shown)
        if self._video_widget is not None:
            if shown:
                self._video_widget.unsetCursor()
            else:
                self._video_widget.setCursor(Qt.CursorShape.BlankCursor)

    def toggle_metadata(self) -> None:
        self.metadata_panel.setVisible(not self.metadata_panel.isVisible())

    def keyPressEvent(self, event: QKeyEvent) -> None:  # noqa: N802 - Qt override
        key = event.key()
        ctrl = bool(event.modifiers() & Qt.KeyboardModifier.ControlModifier)
        K = Qt.Key
        if self.mode == "video" and self.video_controls is not None:
            self._note_activity()
            if key == K.Key_Escape and self.window().isFullScreen():
                VW.leave_fullscreen(self.window())  # first Esc: out of fullscreen only
                self._sync_chrome()
                event.accept()
                return
            if self.video_controls.handle_key(event):
                event.accept()
                return
        # PageUp / PageDown move files with and without Ctrl (Ctrl was the
        # "skip the rest of this PDF" key while they also turned pages).
        if key in (K.Key_Right, K.Key_Space, K.Key_PageDown):
            self._paced(event, lambda: self.step(+1))
        elif key in (K.Key_Left, K.Key_Backspace, K.Key_PageUp):
            self._paced(event, lambda: self.step(-1))
        elif key == K.Key_Down and not ctrl and self._has_pages():
            self._paced(event, self.next_page)
        elif key == K.Key_Up and not ctrl and self._has_pages():
            self._paced(event, self.prev_page)
        elif key == K.Key_Home:
            self.first()
        elif key == K.Key_End:
            self.last()
        elif key in (K.Key_Plus, K.Key_Equal):
            self.zoom_by(1.25)
        elif key == K.Key_Minus:
            self.zoom_by(0.8)
        elif key in (K.Key_1, K.Key_0):
            self.actual_size()
        elif key == K.Key_F:
            self.fit()
        elif key == K.Key_R:
            self.rotate()
        elif key == K.Key_S:
            self.toggle_slideshow()
        elif key == K.Key_F11:
            self.toggle_fullscreen()
        elif key == K.Key_I:
            self.toggle_metadata()
        elif key == K.Key_Escape:
            VW.leave_fullscreen(self.window())
            self.stop_slideshow()
            self._stop_media()
            self.back_requested.emit()
        else:
            super().keyPressEvent(event)
            return
        event.accept()

    def _paced(self, event: QKeyEvent, step) -> None:
        """*step* for a key press: at once, or - a held key's repeat - at
        most three a second (viewer_window.HeldStepPacer)."""
        if event.isAutoRepeat():
            self._pacer.request(step)
        else:
            self._pacer.note()
            step()

    def _has_pages(self) -> bool:
        """Whether the current item has pages to turn (Up / Down are page
        keys only then; elsewhere they stay with the view)."""
        return self.mode == "pdf" and self.page_count > 1

    def _update_page_bar(self) -> None:
        paged = self._has_pages()
        self.page_bar.setVisible(paged)
        self.nav_bar.reflow()
        if paged:
            self.page_label.setText(f"{self.current_page + 1} / {self.page_count}")
            self.prev_page_button.setEnabled(self.current_page > 0)
            self.next_page_button.setEnabled(self.current_page < self.page_count - 1)

    def _update_status(self) -> None:
        self._update_page_bar()
        item = self.current_item()
        if item is None:
            self.counter_label.setText("")
            self.status_label.setText(self._status)
            return
        self.counter_label.setText(f"{self.current_index + 1} / {len(self._items)}")
        parts = [_shown(item.name)]
        if item.folder:
            parts.append(_shown(item.folder))
        if self.mode == "pdf":
            parts.append(
                tr("page {n} of {total}").format(n=self.current_page + 1, total=self.page_count)
            )
        if self.mode in ("image", "pdf"):
            parts.append(tr("fit") if self.fit_mode else format_percent(self.zoom_factor * 100))
        if self._slideshow:
            parts.append(tr("slideshow"))
        if self._status:
            parts.append(self._status)
        self.status_label.setText(" — ".join(parts))


# ---------------------------------------------------------------------------
# The window
# ---------------------------------------------------------------------------


class MediaViewerDialog(QDialog):
    """Walk a folder for media, then show the overview or the viewer."""

    def __init__(
        self,
        backend,
        folder: str,
        options: MediaViewOptions,
        *,
        only_names: set[str] | None = None,
        include_hidden: bool = False,
        parent: QWidget | None = None,
        source_pane=None,
        prefetched: dict | None = None,
    ) -> None:
        super().__init__(parent)
        set_window_icon(self, "media-view")
        # {path: core.remote_open.PrivateCopy}: remote videos the pane fetched
        # (no open size limit: a question past a size instead), removed when
        # the window closes (and at the latest when axross exits).
        copies = self._copies = dict(prefetched or {})
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        VW.allow_maximize(self)
        self._backend = backend
        # The pane the files belong to: Delete refreshes it, a drag out
        # moves or copies as if it started there (none: no drag).
        self._pane = source_pane if source_pane is not None else VFA.owning_pane(parent)
        self._folder = folder
        self._options = options
        self._only_names = set(only_names) if only_names is not None else None
        self._include_hidden = include_hidden
        self.scan_finished = False
        self.scan_result: MC.MediaScan | None = None
        self._closed = False
        title = tr("Media") + f" — {folder}"
        self.setWindowTitle(title)
        VW.restore_window_state(self, "media")
        # F11 stays a viewer key (MediaViewer.keyPressEvent); Ctrl+M works
        # on the overview and in the viewer alike.
        VW.install_window_keys(self, fullscreen=False)

        root = QVBoxLayout(self)
        add_close_corner(self)
        self.status_label = QLabel(tr("Scanning…"))
        self.status_label.setProperty("role", "muted")
        status_row = QHBoxLayout()
        status_row.addWidget(self.status_label, 1)
        root.addLayout(status_row)
        add = getattr(VW.owner_window(self), "bookmark_document", None)
        if add is not None:
            self.bookmark_button = QPushButton(tr("Bookmark Document"))
            self.bookmark_button.setAutoDefault(False)
            self.bookmark_button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            self.bookmark_button.setToolTip(tr("Bookmark the shown file"))
            self.bookmark_button.clicked.connect(
                lambda _c=False: add(backend, path) if (path := self.current_path()) else None)
            status_row.addWidget(self.bookmark_button)
        self.scan_job = ScanJob(
            self,
            formatter=lambda s: (
                tr("Scanning… {folders}, {items}").format(
                    folders=tr_n(s["scanned"], "{n} folder", "{n} folders"),
                    items=tr_n(s["indexed"], "{n} media file", "{n} media files"),
                )
                + f" — {shorten(s['path'])}"
            ),
        )
        self.scan_job.finished.connect(self._on_scan_finished)
        self.busy = BusyStrip(self.scan_job, self)
        root.addWidget(self.busy)

        from core.file_analysis import is_local_backend

        self.thumbs = TaskRunner(workers=3 if is_local_backend(backend) else 1, parent=self)
        self.thumbs.finished.connect(self._on_thumbnail)
        self.model = MediaListModel(self)
        self.model.thumbnail_needed.connect(
            self._want_thumbnail, Qt.ConnectionType.QueuedConnection
        )
        self.overview = MediaOverview(self.model)
        self.overview.open_requested.connect(self.open_viewer)
        self.viewer = MediaViewer(backend)
        self.viewer.prefetched = {path: copy.path for path, copy in copies.items()}
        self.viewer.interval_spin.setValue(options.interval)
        self.viewer.back_requested.connect(self.show_overview)
        self.stack = QStackedWidget()
        self.stack.addWidget(self.overview)
        self.stack.addWidget(self.viewer)
        root.addWidget(self.stack, stretch=1)

        # The shown file (or the selected tile): Delete, and a drag onto a
        # pane - move, or copy with Ctrl. A zoomed-in image pans instead.
        QShortcut(QKeySequence(QKeySequence.StandardKey.Delete), self).activated.connect(
            self.delete_current
        )
        # Del moves to the trash (as in the pane), Shift+Del deletes for good.
        QShortcut(QKeySequence("Shift+Del"), self).activated.connect(
            lambda: self.delete_current(permanent=True)
        )
        image_view = self.viewer.image_view
        VFA.DragOut(
            image_view.viewport(),
            backend,
            self._pane,
            path_at=lambda _pos: self._viewer_path(),
            done=self._after_drag,
            allowed=lambda: (
                image_view.horizontalScrollBar().maximum() <= 0
                and image_view.verticalScrollBar().maximum() <= 0
            ),
        )
        tiles = self.overview.view
        VFA.DragOut(
            tiles.viewport(),
            backend,
            self._pane,
            path_at=lambda pos: self._tile_path(tiles.indexAt(pos)),
            done=self._after_drag,
        )
        self._move_watch = VFA.MoveWatch(self, backend, self._pane, self.remove_path)

    # -- scan -----------------------------------------------------------------
    def start(self) -> None:
        o = self._options
        backend, folder = self._backend, self._folder
        only, hidden = self._only_names, self._include_hidden

        def work(cancel, progress):
            return MC.collect_media(
                backend,
                folder,
                kinds=o.kinds,
                recursive=o.recursive,
                max_depth=o.max_depth,
                max_items=o.max_items,
                include_hidden=hidden,
                only_names=only,
                cancel=cancel,
                progress=progress,
            )

        self.scan_finished = False
        self.scan_job.start(work, replace=True)

    def _on_scan_finished(self, kind: str, value, cancelled: bool) -> None:
        self.scan_finished = True
        if kind != "done":
            self.status_label.setText(tr("Scan failed: {error}").format(error=value))
            return
        scan: MC.MediaScan = value
        self.scan_result = scan
        self.model.set_items(scan.items)
        self.status_label.setText(self._summary(scan, cancelled or scan.cancelled))
        if not scan.items:
            return
        mode = self._options.start_mode
        if mode in (START_SLIDESHOW, START_BROWSE):
            self.open_viewer(0)
            if mode == START_BROWSE and self._options.start_page > 0:
                self.viewer.show_index(self.viewer.current_index, page=self._options.start_page)
            if mode == START_SLIDESHOW:
                self.viewer.start_slideshow()
        else:
            self.overview.view.setFocus()
            self.overview.view.setCurrentIndex(self.overview.proxy.index(0, 0))

    @staticmethod
    def _summary(scan: MC.MediaScan, cancelled: bool) -> str:
        n = len(scan.items)
        if n == 0:
            parts = [tr("No matching media found")]
        elif n == 1:
            parts = [tr("1 item")]
        else:
            parts = [tr("{n} items").format(n=n)]
        if scan.unreadable:
            parts.append(
                tr("1 unreadable folder skipped")
                if scan.unreadable == 1
                else tr("{n} unreadable folders skipped").format(n=scan.unreadable)
            )
        if scan.truncated:
            parts.append(tr("stopped at the limit"))
        if scan.depth_capped:
            parts.append(tr("depth limit reached"))
        if scan.links_skipped:
            parts.append(tr_n(
                scan.links_skipped,
                "{n} linked folder not followed",
                "{n} linked folders not followed",
            ))
        text = ", ".join(parts)
        if cancelled:
            text += " " + tr("(cancelled)")
        return text

    # -- thumbnails ------------------------------------------------------------
    def _want_thumbnail(self, item: MC.MediaItem) -> None:
        if self._closed or self.thumbs.active(item.path):
            return
        backend = self._backend
        self.thumbs.submit(
            item.path, lambda cancel, item=item: ML.thumbnail(backend, item, cancel=cancel)
        )

    def _on_thumbnail(self, path: str, image, error) -> None:
        if self._closed:
            return
        if error is not None:
            if not isinstance(error, ML.MediaUnavailable):
                log.warning("Media thumbnail for %s failed: %r", path, error)
            self.model.set_failed(path, str(error) or type(error).__name__)
        elif isinstance(image, QImage) and not image.isNull():
            self.model.set_thumbnail(path, image)
        else:
            self.model.set_failed(path, tr("no thumbnail"))

    # -- pages ---------------------------------------------------------------
    def open_viewer(self, proxy_row: int) -> None:
        items = self.overview.visible_items()
        if not 0 <= proxy_row < len(items):
            return
        showing = self.stack.currentWidget() is self.viewer
        if showing and self.viewer.current_item() == items[proxy_row]:
            return  # a double-click also reports "activated" on some styles
        self.stack.setCurrentWidget(self.viewer)
        self.viewer.set_items(items, proxy_row)
        self.viewer.setFocus()

    def show_overview(self) -> None:
        self.viewer.stop_slideshow()
        self.stack.setCurrentWidget(self.overview)
        item = self.viewer.current_item()
        if item is not None:
            for row in range(self.overview.proxy.rowCount()):
                index = self.overview.proxy.index(row, 0)
                if index.data(MediaListModel.ItemRole) == item:
                    self.overview.view.setCurrentIndex(index)
                    self.overview.view.scrollTo(index)
                    break
        self.overview.view.setFocus()

    # -- the file itself: delete, drag out -------------------------------------
    def _viewer_path(self) -> str | None:
        item = self.viewer.current_item()
        return item.path if item is not None else None

    @staticmethod
    def _tile_path(index) -> str | None:
        item = index.data(MediaListModel.ItemRole) if index.isValid() else None
        return item.path if item is not None else None

    def current_path(self) -> str | None:
        """The shown file in the viewer, else the selected tile's."""
        if self.stack.currentWidget() is self.viewer:
            return self._viewer_path()
        return self._tile_path(self.overview.view.currentIndex())

    def drag_surface(self) -> QWidget:
        """The widget a drag out starts on, for the page that is shown."""
        if self.stack.currentWidget() is self.viewer:
            return self.viewer.image_view.viewport()
        return self.overview.view.viewport()

    def delete_current(self, permanent: bool = False) -> None:
        path = self.current_path()
        # The delete runs in the background: the viewer may be gone once it
        # is through.
        if path:
            VFA.delete_file(self, self._backend, path, self._pane, permanent=permanent,
                            then=lambda gone: gone and not sip.isdeleted(self)
                            and self.remove_path(path))

    def _after_drag(self, path: str, action) -> None:
        # A drop accepted as a move has not moved anything yet: the file
        # leaves the grid when the source pane shows it gone.
        if action == Qt.DropAction.MoveAction:
            self._move_watch.watch(path)

    def remove_path(self, path: str) -> None:
        """*path* is gone (deleted, moved): out of the grid and the viewer."""
        self.model.remove_path(path)
        if self.stack.currentWidget() is self.viewer:
            self.viewer.remove_path(path)
            if self.viewer.current_item() is None:
                self.show_overview()

    # -- teardown ---------------------------------------------------------------
    def _teardown(self) -> None:
        if self._closed:
            return
        self._closed = True
        VW.save_window_state(self, "media")
        self.scan_job.abandon()
        self.thumbs.shutdown()
        self.viewer.shutdown()
        copies, self._copies = self._copies, {}
        for copy in copies.values():  # the player let go of them
            copy.cleanup()

    def done(self, result: int) -> None:  # noqa: D401 - Qt override
        self._teardown()
        super().done(result)

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt override
        self._teardown()
        super().closeEvent(event)


__all__ = [
    "MediaListModel",
    "MediaOverview",
    "MediaSortProxy",
    "MediaViewOptions",
    "MediaViewOptionsDialog",
    "MediaViewer",
    "MediaViewerDialog",
    "START_BROWSE",
    "START_OVERVIEW",
    "START_SLIDESHOW",
    "TaskRunner",
    "pdf_supported",
    "video_supported",
]
