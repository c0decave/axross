"""Image viewer window — zoom, pan, rotate, next/prev.

Opened from the file pane via F3 / double-click on an allowlisted
image MIME. Decoding routes through :mod:`core.previews` so the
MAX_INPUT_SIZE, MAX_DIMENSION, and allocation-limit guards from
Defense Layer 2 apply to every image the user opens.

The decoder reads local files only (core.previews' gate). An image on
any other backend is opened by the user on purpose and decoded from a
private copy (core.remote_open, fetched with progress and Cancel by
ui.remote_fetch), through the same gates and caps as a local file; the
copy goes as soon as the picture is decoded.
"""

from __future__ import annotations

import logging

from PyQt6 import sip
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QImage, QKeySequence, QPainter, QPixmap, QShortcut, QTransform
from PyQt6.QtWidgets import (
    QDialog,
    QGraphicsPixmapItem,
    QGraphicsScene,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
)

from core import previews as P
from core.i18n import format_percent, tr
from core.remote_name import sanitize_for_display as _shown
from ui import viewer_file_actions as VFA
from ui import viewer_window as VW
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon

log = logging.getLogger("ui.image_viewer")

#: The decode of one picture, at most (s).
DECODE_TIMEOUT_S = 120.0


class _DecodeCancelled(Exception):
    """The decode's note was cancelled."""


class ImageViewerDialog(QDialog):
    """Show a single image, with keyboard-driven zoom / pan / rotate.

    Parameters
    ----------
    backend : FileBackend
        The backend of *path*: a local one is decoded in place, any other
        from a private copy (*prefetched*, else fetched for each picture).
    path : str
        The image's path on *backend*.
    siblings : list[str] | None
        Other image paths in the same directory, for Prev/Next. If
        None, Prev/Next are disabled.
    source_pane : FilePaneWidget | None
        The pane the images belong to (default: the pane *parent* lies
        in). Delete refreshes it, and a drag out of the viewer moves or
        copies as if it started there; without one there is no drag.
    prefetched : dict | None
        ``{path: core.remote_open.PrivateCopy}`` already fetched (the
        pane's first picture); the viewer removes them.
    """

    def __init__(
        self,
        backend,
        path: str,
        siblings: list[str] | None = None,
        parent=None,
        *,
        source_pane=None,
        prefetched: dict | None = None,
    ) -> None:
        super().__init__(parent)
        # The decoding child (core.image_worker) starts while the window is built.
        from core import image_worker

        image_worker.warm()
        set_window_icon(self, "image")
        self._backend = backend
        self._pane = source_pane if source_pane is not None else VFA.owning_pane(parent)
        self._siblings = siblings or [path]
        self._idx = self._siblings.index(path) if path in self._siblings else 0
        self._zoom = 1.0
        #: Fit the picture to the window (each new picture, resizes) until
        #: the user zooms or asks for 100 %.
        self._fit_mode = True
        self._rotation = 0
        self._original: QImage | None = None
        #: A picture was shown: a later one that fails is said in place.
        self._shown_any = False
        # A decode is being waited for (_load_current); a load asked for
        # meanwhile follows it.
        self._loading = False
        self._reload_pending = False
        #: The file whose picture (or reason) is on screen: Del and a drag
        #: take it, not the next one still being decoded.
        self._shown_path = ""
        #: Files a Delete is under way for, and what could not be shown of
        #: one of them meanwhile: said only if the file stays.
        self._deleting: set[str] = set()
        self._held_failure: tuple[str, str, str] | None = None
        #: A file of another backend (a server, a phone, the RAM workspace)
        #: is decoded from a private copy (core.remote_open), fetched with
        #: progress and Cancel (ui.remote_fetch) - the same viewer as for a
        #: local file. {path: PrivateCopy} fetched and not yet decoded; the
        #: pane hands over the first one.
        self._copies: dict = dict(prefetched or {})
        self._fetch_job = None
        self._closed = False

        self.setWindowTitle(tr("Image Viewer"))
        VW.allow_maximize(self)
        VW.restore_window_state(self, "image")
        self._build_ui()
        self._load_current()

    @property
    def loaded(self) -> bool:
        """Whether an image is shown; a viewer whose first image failed to
        decode said why and is not shown."""
        return self._original is not None

    @property
    def opening(self) -> bool:
        """Whether its first picture is still on its way (decoded or fetched
        in the background): it is shown, and a failure closes it, said."""
        return self._original is None and (self._loading or self._fetch_job is not None)

    # ------------------------------------------------------------------
    # UI
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        add_close_corner(self)

        # The picture is shown at its own size and zoomed / rotated by the
        # view's transform: scaling it into a new pixmap for every zoom step
        # made pixmaps of zoom^2 times its size (a big photo at 14x crashed
        # the process).
        self._scroll = QGraphicsView(self)
        self._scroll.setScene(QGraphicsScene(self._scroll))
        self._item = QGraphicsPixmapItem()
        self._item.setTransformationMode(Qt.TransformationMode.SmoothTransformation)
        self._scroll.scene().addItem(self._item)
        self._scroll.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        self._scroll.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._scroll.setBackgroundBrush(self.palette().window())
        # A picture that cannot be shown is said in its place.
        self._label = QLabel("", alignment=Qt.AlignmentFlag.AlignCenter)
        self._label.setWordWrap(True)
        self._stack = QStackedWidget(self)
        self._stack.addWidget(self._scroll)
        self._stack.addWidget(self._label)
        # Metadata side panel, hidden until I (or the Info button) shows it.
        from ui.metadata_dialog import MetadataPanel

        body = QHBoxLayout()
        body.addWidget(self._stack, stretch=1)
        self.metadata_panel = MetadataPanel(self)
        self.metadata_panel.setVisible(False)
        self.metadata_panel.removed.connect(self._on_metadata_removed)
        body.addWidget(self.metadata_panel)
        root.addLayout(body, stretch=1)

        bar = QHBoxLayout()
        prev_btn = QPushButton(tr("◀ Prev"))
        prev_btn.clicked.connect(self._prev)
        bar.addWidget(prev_btn)

        next_btn = QPushButton(tr("Next ▶"))
        next_btn.clicked.connect(self._next)
        bar.addWidget(next_btn)

        bar.addStretch(1)

        zoom_out = QPushButton("−")
        zoom_out.clicked.connect(lambda: self._zoom_by(0.8))
        bar.addWidget(zoom_out)

        self._zoom_label = QLabel("100%")
        self._zoom_label.setMinimumWidth(60)
        self._zoom_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        bar.addWidget(self._zoom_label)

        zoom_in = QPushButton("+")
        zoom_in.clicked.connect(lambda: self._zoom_by(1.25))
        bar.addWidget(zoom_in)

        fit_btn = QPushButton(tr("Fit"))
        fit_btn.clicked.connect(self._fit_window)
        bar.addWidget(fit_btn)

        reset_btn = QPushButton("1:1")
        reset_btn.clicked.connect(self._reset_zoom)
        bar.addWidget(reset_btn)

        rot_btn = QPushButton("⟳")
        rot_btn.clicked.connect(self._rotate_cw)
        rot_btn.setToolTip(tr("Rotate 90° clockwise"))
        bar.addWidget(rot_btn)

        info_btn = QPushButton(tr("Info"))
        info_btn.setToolTip(tr("Show / hide the metadata (I)"))
        info_btn.clicked.connect(self.toggle_metadata)
        bar.addWidget(info_btn)

        bar.addStretch(1)

        close_btn = QPushButton(tr("Close"))
        close_btn.clicked.connect(self.reject)
        bar.addWidget(close_btn)

        root.addLayout(bar)

        self._info = QLabel("")
        self._info.setProperty("role", "muted")
        root.addWidget(self._info)

        # Keyboard shortcuts
        # A held arrow turns at most three pictures a second
        # (viewer_window.HeldStepPacer): the step keys' shortcuts take single
        # presses, their repeats reach keyPressEvent.
        self._pacer = VW.HeldStepPacer(self)
        for seq, slot in (
            (QKeySequence("Right"), self._next),
            (QKeySequence("Left"), self._prev),
            (QKeySequence("Space"), self._next),
        ):
            sh = QShortcut(seq, self)
            sh.setAutoRepeat(False)
            sh.activated.connect(lambda slot=slot: (self._pacer.note(), slot()))
        for seq, slot in (
            (QKeySequence("+"), lambda: self._zoom_by(1.25)),
            (QKeySequence("="), lambda: self._zoom_by(1.25)),
            (QKeySequence("-"), lambda: self._zoom_by(0.8)),
            (QKeySequence("0"), self._reset_zoom),
            # Ctrl + / - / 0 as in browsers and the other viewers
            (QKeySequence("Ctrl++"), lambda: self._zoom_by(1.25)),
            (QKeySequence("Ctrl+="), lambda: self._zoom_by(1.25)),
            (QKeySequence("Ctrl+-"), lambda: self._zoom_by(0.8)),
            (QKeySequence("Ctrl+0"), self._reset_zoom),
            (QKeySequence("f"), self._fit_window),
            (QKeySequence("r"), self._rotate_cw),
            (QKeySequence("i"), self.toggle_metadata),
            (QKeySequence("Escape"), self._escape),
            (QKeySequence(QKeySequence.StandardKey.Delete), self.delete_current),
            # Del moves to the trash (as in the pane), Shift+Del deletes for good
            (QKeySequence("Shift+Del"), lambda: self.delete_current(permanent=True)),
        ):
            sh = QShortcut(seq, self)
            sh.activated.connect(slot)
        VW.install_window_keys(self, fullscreen=True)
        # Drag the image onto a pane: move, or copy with Ctrl.
        VFA.DragOut(
            self._scroll.viewport(),
            self._backend,
            self._pane,
            path_at=lambda _pos: self.current_path(),
            done=self._after_drag,
        )
        self._move_watch = VFA.MoveWatch(self, self._backend, self._pane, self._moved_away)
        # Ctrl + wheel zooms (the wheel alone still scrolls a large image)
        self._scroll.viewport().installEventFilter(self)
        self._scroll.installEventFilter(self)

    def eventFilter(self, obj, event) -> bool:  # noqa: N802 - Qt override
        from PyQt6.QtCore import QEvent

        if event.type() == QEvent.Type.KeyPress and obj is self._scroll \
                and self._held_step(event):
            return True  # (the view would scroll with it)
        if (
            event.type() == QEvent.Type.Resize
            and obj is self._scroll.viewport()
            and self._fit_mode
            and self._original is not None
        ):
            # The view area changed without the window (a scroll bar went)
            self._fit_window()
        if (
            event.type() == QEvent.Type.Wheel
            and obj is self._scroll.viewport()
            and event.modifiers() & Qt.KeyboardModifier.ControlModifier
        ):
            steps = event.angleDelta().y() / 120.0
            if steps:
                self._zoom_by(1.25**steps)
            event.accept()
            return True
        return super().eventFilter(obj, event)

    def _held_step(self, event) -> bool:
        """A held step key's repeat, paced; True when *event* was one."""
        steps = {Qt.Key.Key_Right: self._next, Qt.Key.Key_Space: self._next,
                 Qt.Key.Key_Left: self._prev}
        if event.isAutoRepeat() and event.key() in steps and \
                event.modifiers() == Qt.KeyboardModifier.NoModifier:
            self._pacer.request(steps[event.key()])
            event.accept()
            return True
        return False

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt override
        if not self._held_step(event):
            super().keyPressEvent(event)

    # ------------------------------------------------------------------
    # Window
    # ------------------------------------------------------------------
    def _escape(self) -> None:
        """Escape leaves fullscreen first and closes the viewer second."""
        if self.isFullScreen():
            VW.leave_fullscreen(self)
        else:
            self.reject()

    def done(self, result: int) -> None:  # noqa: D401 - Qt override
        # Every close (button, Esc, title-bar [x]) ends here while visible.
        VW.save_window_state(self, "image")
        self._closed = True
        self._drop_copies()
        super().done(result)

    def _drop_copies(self) -> None:
        """Stop a fetch on its way and remove the copies not yet decoded."""
        job, self._fetch_job = self._fetch_job, None
        if job is not None:
            job.cancel()
        copies, self._copies = self._copies, {}
        for copy in copies.values():
            copy.cleanup()

    def _needs_copy(self) -> bool:
        """Whether the decoder needs a copy of this backend's files (it reads
        local files only: core.previews)."""
        return not P._is_local_backend(self._backend)

    def _fetch(self, path: str) -> None:
        """Fetch *path* (a file of another backend) for the decoder; the
        picture shown stays until it is there. A fetch for another picture
        still on its way is cancelled."""
        from ui.remote_fetch import fetch_then

        if self._fetch_job is not None:
            self._fetch_job.cancel()
        name = path.rsplit("/", 1)[-1]
        self._info.setText(tr("Fetching {name}…").format(name=_shown(name)))
        self._fetch_job = fetch_then(
            self, self._backend, path, name, None,
            lambda _local, copy, p=path: self._fetched(p, copy),
            limit=P.MAX_INPUT_SIZE,  # the decoder's own cap, as for a local picture
            failed=lambda exc, p=path: self._fetch_failed(p, exc))

    def _wanted(self, path: str) -> bool:
        siblings = self._siblings
        return bool(siblings) and siblings[min(self._idx, len(siblings) - 1)] == path

    def _fetched(self, path: str, copy) -> None:
        self._fetch_job = None
        if sip.isdeleted(self) or self._closed or not self._wanted(path):
            copy.cleanup()  # closed, or stepped on meanwhile
            return
        old = self._copies.pop(path, None)
        if old is not None:
            old.cleanup()
        self._copies[path] = copy
        self._load_current()

    def _fetch_failed(self, path: str, exc: BaseException) -> None:
        self._fetch_job = None
        if sip.isdeleted(self) or self._closed or not self._wanted(path):
            return
        self._failed(tr("Cannot Preview"), f"{path}\n\n{exc}")

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------
    def _load_current(self) -> None:
        if self._loading:
            # Called again while a decode is waited for (a confirmed move,
            # removed metadata): the newest wish is loaded when it is done.
            self._reload_pending = True
            return
        path = self._siblings[self._idx]
        self._held_failure = None
        self.metadata_panel.set_target(self._backend, path)
        if self._needs_copy() and path not in self._copies:
            self._fetch(path)
            return
        # Decode through core.previews so MAX_INPUT_SIZE / MAX_DIMENSION
        # gates apply - decode_image, the full-window decode: the thumbnail
        # path it used before encoded the picture as a PNG to decode it
        # again (11.8 s of a 14 s open for a 4000x3000 photo), and capped it
        # at 2048 px. In the background (a QImage may be made on a worker):
        # a wait held each open and each Prev / Next, and the keys typed in
        # it - a second Next - were lost (release review 0.15.186, N6-M1).
        # Next / Prev meanwhile is kept, and the newest is shown afterwards.
        from ui import background_task

        backend, source = self._backend, path
        copy = self._copies.pop(path, None)
        if copy is not None:  # a file of another backend: its private copy
            from core.local_fs import LocalFS

            backend, source = LocalFS(), copy.path
        self._loading = True

        def ended(img, failure) -> None:
            self._loading = False
            if copy is not None:
                copy.cleanup()  # decoded: the pixels are all the viewer keeps
            if sip.isdeleted(self):
                return
            self._decoded(path, img, failure)

        task = background_task.start(
            self, lambda: P.decode_image(backend, source), lambda img: ended(img, None),
            failed=lambda exc: ended(None, exc),
            on_cancel=lambda: ended(None, _DecodeCancelled()),
            timeout=DECODE_TIMEOUT_S, text=tr("Decoding the picture…"), title=tr("Image Viewer"))
        if task is None:
            self._loading = False
            if copy is not None:
                copy.cleanup()

    def _decoded(self, path: str, img, failure) -> None:
        """The decode of *path* has ended: shown - or, when another picture
        was asked for meanwhile, that one is loaded instead."""
        if self._reload_pending or not self._siblings or \
                self._siblings[min(self._idx, len(self._siblings) - 1)] != path:
            # What was decoded is no longer what is to be shown.
            self._reload_pending = False
            if self._siblings:
                self._idx = min(self._idx, len(self._siblings) - 1)
                self._load_current()
            return
        try:
            if failure is not None:
                raise failure
        except P.PreviewTooLarge as exc:
            self._failed(tr("Image Too Large"),
                         tr("Refusing to decode (Defense Layer 2):\n{error}").format(error=exc))
            return
        except P.PreviewNotAvailable as exc:
            self._failed(tr("Cannot Preview"), f"{path}\n\n{exc}")
            return
        except P.PreviewDecodeFailed as exc:
            self._failed(tr("Decode Failed"), f"{path}\n\n{exc}")
            return
        except _DecodeCancelled:
            self._failed(tr("Not Shown"), f"{path}\n\n" + tr("Decoding it was cancelled."))
            return
        except (TimeoutError, OSError) as exc:
            self._failed(tr("Decode Failed"), f"{path}\n\n{exc}")
            return
        if img is None or img.isNull():
            self._failed(tr("Decode Failed"),
                         f"{path}\n\n" + tr("The picture could not be decoded."))
            return
        self._shown_path = path
        self._shown_any = True
        self._original = img
        self._rotation = 0
        self._item.setPixmap(QPixmap.fromImage(img))
        self._scroll.scene().setSceneRect(self._item.boundingRect())
        self._stack.setCurrentWidget(self._scroll)
        self._fit_window()  # every picture starts fitted to the window

    def _failed(self, title: str, text: str) -> None:
        """The current picture cannot be shown. The first one: said in a
        box, and the viewer does not open. A later one (Prev / Next): said
        in its place, and the viewer stays - one corrupt picture closed
        it, so Prev / Next could not step past it."""
        if self._closed:
            return  # nobody looks: no box over the window behind it
        path = self._siblings[self._idx]
        if path in self._deleting:
            # The decode found the file already moved away by the Delete
            # still under way: a box here lay over the deletion.
            self._held_failure = (path, title, text)
            return
        if not self._shown_any:
            QMessageBox.warning(self, title, text)
            self.reject()
            return
        self._shown_path = self._siblings[self._idx]
        self._original = None
        self._item.setPixmap(QPixmap())
        self._label.setTextFormat(Qt.TextFormat.PlainText)  # the path is not ours
        self._label.setText(f"{title}\n\n{text}")
        self._stack.setCurrentWidget(self._label)
        name = _shown(self._siblings[self._idx].rsplit("/", 1)[-1])
        self._info.setText(tr("{name} – cannot be shown [{n}/{count}]").format(
            name=name, n=self._idx + 1, count=len(self._siblings)))

    def _render(self) -> None:
        if self._original is None:
            return
        self._scroll.setTransform(
            QTransform().rotate(self._rotation).scale(self._zoom, self._zoom))
        self._zoom_label.setText(format_percent(int(self._zoom * 100)))
        path = self._siblings[self._idx]
        name = _shown(path.rsplit("/", 1)[-1])
        self._info.setText(
            f"{name} — {self._original.width()}×{self._original.height()} "
            f"[{self._idx + 1}/{len(self._siblings)}]"
        )

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def _zoom_by(self, factor: float) -> None:
        new_zoom = max(0.05, min(20.0, self._zoom * factor))
        self._set_fit_mode(False)
        self._zoom = new_zoom
        self._render()

    def _reset_zoom(self) -> None:
        self._set_fit_mode(False)
        self._zoom = 1.0
        self._render()

    def _set_fit_mode(self, fit: bool) -> None:
        """A fitted picture needs no scroll bars: shown while it was still
        zoomed, one took its room from the fit, and went once it fitted."""
        self._fit_mode = fit
        policy = (Qt.ScrollBarPolicy.ScrollBarAlwaysOff if fit
                  else Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self._scroll.setHorizontalScrollBarPolicy(policy)
        self._scroll.setVerticalScrollBarPolicy(policy)

    def _fit_window(self) -> None:
        """Fit the picture (as rotated) into the visible area; it stays
        fitted through resizes and the next pictures until the user zooms."""
        self._set_fit_mode(True)
        if self._original is None:
            return
        width, height = self._original.width(), self._original.height()
        if self._rotation % 180:
            width, height = height, width
        viewport = self._scroll.viewport().size()
        w_ratio = viewport.width() / max(1, width)
        h_ratio = viewport.height() / max(1, height)
        self._zoom = max(0.05, min(20.0, w_ratio, h_ratio))
        self._render()

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(event)
        if getattr(self, "_fit_mode", False) and getattr(self, "_original", None) is not None:
            self._fit_window()

    def showEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        # the first fit ran before the window had its final size
        if getattr(self, "_fit_mode", False) and getattr(self, "_original", None) is not None:
            self._fit_window()

    def toggle_metadata(self) -> None:
        self.metadata_panel.setVisible(not self.metadata_panel.isVisible())

    def _on_metadata_removed(self, path: str) -> None:
        # The pixels are the same; reloading shows the file as it is now.
        if path == self._siblings[self._idx]:
            self._load_current()

    def _rotate_cw(self) -> None:
        self._rotation = (self._rotation + 90) % 360
        if self._fit_mode:
            self._fit_window()
        else:
            self._render()

    # ------------------------------------------------------------------
    # The file itself: delete, drag out
    # ------------------------------------------------------------------
    def current_path(self) -> str:
        """The file on screen - while the next one is decoded still the
        one shown before."""
        if self._shown_path in self._siblings:
            return self._shown_path
        return self._siblings[self._idx]

    def drag_surface(self):
        """The widget a drag out of the viewer starts on."""
        return self._scroll.viewport()

    def delete_current(self, permanent: bool = False) -> None:
        """Move the shown image to the trash (*permanent*: delete it), after
        a question, and go on with the next."""
        # The delete runs in the background: the viewer may be gone once it
        # is through.
        path = self.current_path()
        done = []

        def ended(gone: bool) -> None:
            done.append(gone)
            if not sip.isdeleted(self):
                self._delete_ended(path, gone)

        asked = VFA.delete_file(self, self._backend, path, self._pane, permanent=permanent,
                                then=ended)
        if asked is None and not done:
            self._deleting.add(path)

    def _delete_ended(self, path: str, gone: bool) -> None:
        self._deleting.discard(path)
        held, self._held_failure = self._held_failure, None
        if gone:
            self._moved_away(path)
        elif held is not None and held[0] == path:
            self._failed(held[1], held[2])

    def _after_drag(self, path: str, action) -> None:
        # A drop accepted as a move has not moved anything yet: the file
        # leaves the viewer when the source pane shows it gone.
        if action == Qt.DropAction.MoveAction:
            self._move_watch.watch(path)

    def _moved_away(self, path: str) -> None:
        if path not in self._siblings:
            return
        idx = self._siblings.index(path)
        if idx == self._idx:
            self._drop_current()
            return
        del self._siblings[idx]
        if idx < self._idx:
            self._idx -= 1

    def _drop_current(self) -> None:
        del self._siblings[self._idx]
        if not self._siblings:
            self.reject()
            return
        self._idx = min(self._idx, len(self._siblings) - 1)
        self._load_current()

    def _prev(self) -> None:
        if len(self._siblings) < 2:
            return
        self._idx = (self._idx - 1) % len(self._siblings)
        self._load_current()

    def _next(self) -> None:
        if len(self._siblings) < 2:
            return
        self._idx = (self._idx + 1) % len(self._siblings)
        self._load_current()
