"""The info card: what an entry is, shown when the mouse rests on it.

Resting the pointer on an entry of a file list - a file pane's details
table or thumbnails, an archive's tree - for the delay of Edit > Settings…
> General > Info card (2 s by default; core.hover_info) opens a small card
beside the pointer: the entry's name (cut in the middle when very long)
with its icon, its kind (file, folder, link → target), size, modified and
created time, permissions (rwx and octal), owner and group - each where
the listing knows it. Terminal and shell panes have none.

* **No freeze.** The card shows what the listing already holds. The one
  thing it may lack - the birth time of a local file on Linux, a link's
  target - the pane's provider names as :attr:`EntryInfo.fetch`; it runs on
  a worker thread of its own (one at a time per list, the next waits its
  turn), the card says "…" meanwhile and "—" when the answer takes longer
  than :data:`FETCH_TIMEOUT_MS`; an answer arriving after the card moved
  on to another entry, or closed, is dropped.
* **Never in the way.** The card is a tooltip window that takes no focus
  and no input. It closes when the pointer leaves the entry, at a scroll,
  a key, a click (a drag starts with one), a right-click menu, a dialog or
  another window taking the focus; it does not open during a drag, an
  inline rename, while a menu or a dialog is open, or in a window that is
  not the active one. Moving on to another entry while a card is open (or
  was a moment ago) opens the next one after :data:`CHAIN_MS`, as
  tooltips chain.
* **One box at a time.** While the card is on, the Name cell's own tooltip
  (the complete name, its tags) is not shown: the card carries both.
  Switched off, the tooltip is back.
* **Readable.** The card takes the theme's tooltip colours and the list's
  font; its text is its accessible description and, while it is open, the
  list's as well, so a screen reader can read it.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from PyQt6 import sip
from PyQt6.QtCore import (
    QEvent,
    QModelIndex,
    QObject,
    QPersistentModelIndex,
    QPoint,
    QRect,
    QSize,
    Qt,
    QTimer,
)
from PyQt6.QtGui import QColor, QFontMetrics, QGuiApplication
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from core import hover_info as HI
from core.i18n import format_count, tr, tr_n
from core.thread_relay import GuiCall

log = logging.getLogger(__name__)

#: The next card's delay when one is open or was a moment ago (ms).
CHAIN_MS = 250
#: How long after a card closed (the pointer moved off its entry) the next
#: one still chains (s).
WARM_SECONDS = 1.0
#: How long the card waits for what is read off the GUI thread (ms); then
#: it says "—" (an answer that comes later is still filled in).
FETCH_TIMEOUT_MS = 1500
#: The widest card (px), the screen's margin permitting.
MAX_WIDTH = 460
#: The card's distance from the pointer (px).
OFFSET = QPoint(16, 20)
#: Shown while a value is being read, and for one not known.
PENDING = "…"
UNKNOWN = "—"

KINDS = {
    "file": "File",
    "folder": "Folder",
    "link": "Link",
    "hardlink": "Hard link",
    "other": "Special file",
}


@dataclass
class EntryInfo:
    """What the card shows of one entry. ``None`` is "not known"."""

    name: str
    kind: str = "file"  # a key of KINDS
    is_dir: bool = False
    link_target: str | None = None
    size: int | None = None
    #: The size as the list shows it, instead of :attr:`size` (a measured folder).
    size_text: str | None = None
    modified: datetime | None = None
    created: datetime | None = None
    permissions: int | None = None
    owner: str = ""
    group: str = ""
    #: What Watermark Spy's cheap check saw (core.watermark.quick), read
    #: off the GUI thread; a row only when it found something.
    provenance: str | None = None
    #: More rows, after the standard ones: (label, value), both shown as given.
    extra: list[tuple[str, str]] = field(default_factory=list)
    #: Lines below the rows (tags, an unreadable entry, a hint).
    notes: list[str] = field(default_factory=list)
    #: Read off the GUI thread; returns a dict of the fields above it
    #: found ("created", "link_target"). Those fields show "…" meanwhile.
    fetch: Callable[[], dict] | None = None
    #: The fields :attr:`fetch` reads (shown "…" until it is back).
    pending: set[str] = field(default_factory=set)

    def apply(self, found: dict) -> None:
        for key, value in found.items():
            if key in ("created", "link_target", "provenance"):
                setattr(self, key, value)
        self.pending.clear()


# -- what the card says ---------------------------------------------------------


def _ui_locale():
    """The locale times are written in: the system's when it speaks the
    interface language (en_GB keeps its day/month order), else the
    interface language's."""
    from PyQt6.QtCore import QLocale

    from core import i18n

    language = i18n.active().language
    system = QLocale.system()
    if QLocale(language).language() == system.language():
        return system
    return QLocale(language)


def format_time(value: datetime) -> str:
    """*value* (local wall clock time) as the user's locale writes a date
    and a time - the year in full, the seconds shown."""
    from PyQt6.QtCore import QDate, QDateTime, QLocale, QTime

    try:
        locale = _ui_locale()
        date_format = locale.dateFormat(QLocale.FormatType.ShortFormat)
        if "yyyy" not in date_format:
            date_format = date_format.replace("yy", "yyyy")
        time_format = locale.timeFormat(QLocale.FormatType.ShortFormat)
        if "s" not in time_format:
            time_format = time_format.replace("mm", "mm:ss", 1)
        when = QDateTime(QDate(value.year, value.month, value.day),
                         QTime(value.hour, value.minute, value.second))
        text = locale.toString(when, f"{date_format} {time_format}")
    except (AttributeError, TypeError, ValueError, OverflowError):
        text = ""
    return text or value.strftime("%Y-%m-%d %H:%M:%S")


def size_text(size: int) -> str:
    """"1.5 KB (1536 bytes)": the human size and the exact count."""
    from core import i18n
    from ui.format_utils import human_bytes

    count = str(size) if i18n.active().language == i18n.DEFAULT_LANGUAGE else format_count(size)
    exact = tr_n(size, "{count} byte", "{count} bytes", count=count)
    if abs(size) < 1024:
        return exact
    return f"{human_bytes(size)} ({exact})"


def kind_text(info: EntryInfo) -> str:
    kind = tr(KINDS.get(info.kind, "File"))
    if info.kind != "link":
        return kind
    if "link_target" in info.pending:
        target = PENDING
    elif info.link_target:
        from core.remote_name import sanitize_for_display

        target = sanitize_for_display(info.link_target)
    else:
        return kind
    return tr("Link → {target}").format(target=target)


def card_rows(info: EntryInfo) -> list[tuple[str, str]]:
    """The card's rows below the name: (label, value), in the interface
    language."""
    from models.file_item import permission_string

    rows = [(tr("Kind"), kind_text(info))]
    if info.size_text is not None:
        rows.append((tr("Size"), info.size_text))
    elif info.size is not None and not info.is_dir:
        rows.append((tr("Size"), size_text(info.size)))
    rows.append((tr("Modified"), format_time(info.modified) if info.modified else UNKNOWN))
    if "created" in info.pending:
        created = PENDING
    else:
        created = format_time(info.created) if info.created else UNKNOWN
    rows.append((tr("Created"), created))
    if info.permissions is not None:
        mode = info.permissions
        rows.append((tr("Permissions"), f"{permission_string(mode)} ({HI.octal(mode)})"))
    if info.owner:
        rows.append((tr("Owner"), info.owner))
    if info.group:
        rows.append((tr("Group"), info.group))
    if info.provenance:
        rows.append((tr("Provenance"), info.provenance))
    rows.extend(info.extra)
    # (an owner, a group, a link's target are a server's words: no line
    # break of theirs makes a row, no override turns a value round)
    return [(label, _one_line(value)) for label, value in rows]


def _one_line(text: str) -> str:
    from core.remote_name import sanitize_for_display

    return sanitize_for_display(text)


def card_notes(info: EntryInfo) -> list[str]:
    """The lines below the rows (tags, an unreadable entry's error), each
    one line as :func:`card_rows`' values."""
    return [_one_line(note) for note in info.notes]


def card_text(info: EntryInfo) -> str:
    """The card as plain text: its accessible description."""
    from core.remote_name import sanitize_for_display

    lines = [sanitize_for_display(info.name)]
    lines += [f"{label}: {value}" for label, value in card_rows(info)]
    lines += card_notes(info)
    return "\n".join(lines)


def place(pointer: QPoint, size: QSize, screen: QRect) -> QPoint:
    """Where a card of *size* goes for the pointer at *pointer*: below and
    right of it, flipped above / left of it where the *screen* (its
    available area) ends there, and never outside it."""
    x = pointer.x() + OFFSET.x()
    y = pointer.y() + OFFSET.y()
    if x + size.width() > screen.right() + 1:
        x = pointer.x() - size.width() - 4
    if y + size.height() > screen.bottom() + 1:
        y = pointer.y() - size.height() - 4
    x = max(screen.left(), min(x, screen.right() + 1 - size.width()))
    y = max(screen.top(), min(y, screen.bottom() + 1 - size.height()))
    return QPoint(x, y)


def _mix(a: QColor, b: QColor, share: float) -> str:
    """*a* with *share* of *b* mixed in, as #rrggbb."""
    return QColor(
        round(a.red() * (1 - share) + b.red() * share),
        round(a.green() * (1 - share) + b.green() * share),
        round(a.blue() * (1 - share) + b.blue() * share),
    ).name()


# -- the card -------------------------------------------------------------------


class HoverInfoCard(QFrame):
    """The card: a tooltip window that never takes the focus or the pointer."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent, Qt.WindowType.ToolTip | Qt.WindowType.FramelessWindowHint
                         | Qt.WindowType.WindowDoesNotAcceptFocus
                         | Qt.WindowType.WindowTransparentForInput)
        self.setObjectName("axHoverInfoCard")
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setAccessibleName(tr("File information"))
        outer = QVBoxLayout(self)
        outer.setContentsMargins(10, 8, 10, 8)
        outer.setSpacing(6)
        head = QHBoxLayout()
        head.setSpacing(6)
        self.icon_label = QLabel()
        self.icon_label.setFixedSize(20, 20)
        head.addWidget(self.icon_label, 0, Qt.AlignmentFlag.AlignTop)
        self.name_label = QLabel()
        self.name_label.setObjectName("axHoverInfoName")
        self.name_label.setTextFormat(Qt.TextFormat.PlainText)
        head.addWidget(self.name_label, 1)
        outer.addLayout(head)
        self._grid = QGridLayout()
        self._grid.setHorizontalSpacing(12)
        self._grid.setVerticalSpacing(2)
        outer.addLayout(self._grid)
        self.notes_label = QLabel()
        self.notes_label.setProperty("role", "hoverNote")
        self.notes_label.setTextFormat(Qt.TextFormat.PlainText)
        self.notes_label.setWordWrap(True)
        outer.addWidget(self.notes_label)
        self.info: EntryInfo | None = None
        for label in (self.icon_label, self.name_label, self.notes_label):
            label.setFocusPolicy(Qt.FocusPolicy.NoFocus)

    # -- content ----------------------------------------------------------------

    def rows(self) -> list[tuple[str, str]]:
        """The (label, value) rows as shown (tests read them)."""
        out = []
        for row in range(self._grid.rowCount()):
            key = self._grid.itemAtPosition(row, 0)
            value = self._grid.itemAtPosition(row, 1)
            if key is not None and value is not None:
                out.append((key.widget().text(), value.widget().text()))
        return out

    def show_info(self, info: EntryInfo, like: QWidget) -> None:
        """Fill the card with *info*, in the font and colours of *like* (the list)."""
        self.info = info
        self.setFont(like.font())
        self._style(like)
        screen = (like.screen() or QGuiApplication.primaryScreen())
        width = MAX_WIDTH
        if screen is not None:
            width = max(160, min(MAX_WIDTH, screen.availableGeometry().width() - 32))
        self.setMaximumWidth(width)
        self._set_icon(info)
        from core.remote_name import sanitize_for_display

        name = sanitize_for_display(info.name)
        bold = self.name_label.font()
        bold.setBold(True)
        self.name_label.setFont(bold)
        room = width - 20 - 6 - 20  # (the icon, the spacing, the margins)
        shown = QFontMetrics(bold).elidedText(HI.middle_elide(name, 200),
                                              Qt.TextElideMode.ElideMiddle, room)
        self.name_label.setText(shown)
        self._fill_rows(card_rows(info), room)
        self.notes_label.setText("\n".join(card_notes(info)))
        self.notes_label.setVisible(bool(info.notes))
        text = card_text(info)
        self.setAccessibleDescription(text)
        self.adjustSize()

    def _fill_rows(self, rows: list[tuple[str, str]], room: int) -> None:
        while self._grid.count():
            item = self._grid.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.hide()
                widget.deleteLater()
        metrics = QFontMetrics(self.font())
        key_width = max((metrics.horizontalAdvance(k) for k, _v in rows), default=0)
        value_room = max(60, room - key_width - 12)
        for row, (key, value) in enumerate(rows):
            key_label = QLabel(key)
            key_label.setProperty("role", "hoverKey")
            value_label = QLabel(metrics.elidedText(value, Qt.TextElideMode.ElideMiddle,
                                                    value_room))
            for label in (key_label, value_label):
                label.setTextFormat(Qt.TextFormat.PlainText)
                label.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            self._grid.addWidget(key_label, row, 0, Qt.AlignmentFlag.AlignTop)
            self._grid.addWidget(value_label, row, 1, Qt.AlignmentFlag.AlignTop)

    def _set_icon(self, info: EntryInfo) -> None:
        from ui.icon_provider import entry_icon, icon

        if info.kind == "link":
            pic = icon("link", 20)
        else:
            pic = entry_icon(info.is_dir, 20)
        self.icon_label.setPixmap(pic.pixmap(20, 20))

    def _style(self, like: QWidget) -> None:
        """The theme's tooltip colours (Light, the dark themes, Hacker and
        Amber alike), a border and the muted labels mixed from them."""
        palette = like.palette()
        back = palette.color(palette.ColorRole.ToolTipBase)
        text = palette.color(palette.ColorRole.ToolTipText)
        if back == text:  # (a palette without tooltip colours)
            back = palette.color(palette.ColorRole.Base)
            text = palette.color(palette.ColorRole.Text)
        border = _mix(back, text, 0.45)
        muted = _mix(text, back, 0.3)
        self.setStyleSheet(
            f"QFrame#axHoverInfoCard {{ background-color: {back.name()}; color: {text.name()};"
            f" border: 1px solid {border}; border-radius: 6px; }}\n"
            f"QFrame#axHoverInfoCard QLabel {{ color: {text.name()}; background: transparent;"
            f" border: none; }}\n"
            f'QFrame#axHoverInfoCard QLabel[role="hoverKey"],'
            f' QFrame#axHoverInfoCard QLabel[role="hoverNote"] {{ color: {muted}; }}\n'
        )


# -- when the card shows ------------------------------------------------------------


Provider = Callable[[QAbstractItemView, QModelIndex], "EntryInfo | None"]


class HoverInfoController(QObject):
    """Shows the card for the item views it is attached to. *provider(view,
    index)* says what an index's entry is (None: no card - ".", "..", a
    placeholder row); *suppressed()* says when the owner wants none at all
    (a pane being closed). Owned by the pane: deleted with it."""

    def __init__(self, owner: QWidget, provider: Provider,
                 suppressed: Callable[[], bool] | None = None) -> None:
        super().__init__(owner)
        self._owner = owner
        self._provider = provider
        self._suppressed = suppressed
        self._views: list[QAbstractItemView] = []
        self._models: dict[int, object] = {}  # id(view) -> the model whose signals hide
        self.card: HoverInfoCard | None = None
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._show_now)
        self._fetch_timer = QTimer(self)
        self._fetch_timer.setSingleShot(True)
        self._fetch_timer.timeout.connect(self._fetch_timed_out)
        #: The view and entry the pointer rests on (column 0 of its row).
        self._view: QAbstractItemView | None = None
        self._armed: QPersistentModelIndex | None = None
        self._pos = QPoint()
        self._global = QPoint()
        #: When an open card last closed with the pointer moving on.
        self._closed_at = float("-inf")
        #: Bumped at every show and hide: a fetch's answer for another is dropped.
        self.generation = 0
        self._busy = False
        self._queued: tuple | None = None
        self._fetched = GuiCall(self._on_fetched)
        self._window = None  # the QWindow whose keys and clicks close the card
        self._saved_description: tuple | None = None  # (view, its own description)
        app = QApplication.instance()
        if app is not None:
            app.focusWindowChanged.connect(self._focus_window_changed)
            app.applicationStateChanged.connect(self._application_state_changed)

    # -- wiring -----------------------------------------------------------------

    def attach(self, view: QAbstractItemView) -> None:
        if view in self._views:
            return
        self._views.append(view)
        view.setMouseTracking(True)
        view.viewport().setMouseTracking(True)
        view.installEventFilter(self)
        view.viewport().installEventFilter(self)
        for bar in (view.verticalScrollBar(), view.horizontalScrollBar()):
            bar.valueChanged.connect(self._scrolled)
        self._follow_model(view)

    def _follow_model(self, view: QAbstractItemView) -> None:
        """Hide when *view*'s model changes under the card (a refresh, a
        sort, rows gone); connected again when the view gets another model."""
        model = view.model()
        if model is None or self._models.get(id(view)) is model:
            return
        self._models[id(view)] = model
        for signal in (model.modelReset, model.layoutChanged, model.rowsRemoved,
                       model.rowsInserted):
            signal.connect(self._model_changed)

    @property
    def visible(self) -> bool:
        return self.card is not None and not sip.isdeleted(self.card) and self.card.isVisible()

    # -- events -----------------------------------------------------------------

    def eventFilter(self, watched, event) -> bool:  # noqa: N802 - Qt override
        try:
            kind = event.type()
        except RuntimeError:
            return False
        if watched is self._window:
            if kind in (QEvent.Type.KeyPress, QEvent.Type.ShortcutOverride,
                        QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonDblClick,
                        QEvent.Type.Wheel):
                self.dismiss()
            return False
        view = self._view_of(watched)
        if view is None:
            return False
        if watched is view.viewport():
            return self._viewport_event(view, kind, event)
        if kind in (QEvent.Type.KeyPress, QEvent.Type.Hide):
            self.dismiss()
        return False

    def _view_of(self, watched) -> QAbstractItemView | None:
        for view in self._views:
            if sip.isdeleted(view):
                continue
            if watched is view or watched is view.viewport():
                return view
        return None

    def _viewport_event(self, view, kind, event) -> bool:
        if kind == QEvent.Type.MouseMove:
            if event.buttons() != Qt.MouseButton.NoButton:
                self.dismiss()  # (a drag, a selection band)
            else:
                self.pointer_at(view, event.position().toPoint(),
                                event.globalPosition().toPoint())
        elif kind == QEvent.Type.Leave:
            self._disarm(moving_on=True)
        elif kind in (QEvent.Type.Wheel, QEvent.Type.MouseButtonPress,
                      QEvent.Type.MouseButtonDblClick, QEvent.Type.ContextMenu,
                      QEvent.Type.DragEnter, QEvent.Type.DragMove, QEvent.Type.Drop,
                      QEvent.Type.Hide):
            self.dismiss()
        elif kind == QEvent.Type.ToolTip:
            return self._replaces_tooltip(view, event)
        return False

    def _replaces_tooltip(self, view, event) -> bool:
        """The Name cell's tooltip is not shown while the card is on: the
        card carries the name (and the tags) itself."""
        on, _delay = HI.cached()
        if not on:
            return False
        index = view.indexAt(event.pos())
        if not index.isValid() or index.column() != 0:
            return False
        try:
            info = self._provider(view, index)
        except Exception:  # noqa: BLE001 - the tooltip then shows as before
            log.debug("Info card: no entry for the tooltip", exc_info=True)
            return False
        if info is None:
            return False
        QToolTip.hideText()
        event.accept()
        return True

    def _scrolled(self, *_args) -> None:
        if self.visible or self.timer.isActive():
            self.dismiss()

    def _model_changed(self, *_args) -> None:
        if self.visible or self.timer.isActive():
            self.dismiss()
            self._armed = None  # (the row under the pointer may be another entry now)

    def _focus_window_changed(self, window) -> None:
        if not (self.visible or self.timer.isActive()):
            return
        view = self._view
        own = None
        if view is not None and not sip.isdeleted(view):
            own = view.window().windowHandle()
        if window is None or window is not own:
            self.dismiss()

    def _application_state_changed(self, state) -> None:
        if state != Qt.ApplicationState.ApplicationActive:
            self.dismiss()

    # -- the pointer --------------------------------------------------------------

    def pointer_at(self, view: QAbstractItemView, pos: QPoint, global_pos: QPoint) -> None:
        """The pointer moved to *pos* (viewport coordinates) of *view*."""
        on, delay = HI.cached()
        if not on:
            self.hide_card()
            self.timer.stop()
            self._armed = None
            return
        self._follow_model(view)
        index = view.indexAt(pos)
        self._pos, self._global = QPoint(pos), QPoint(global_pos)
        if not index.isValid():
            self._disarm(moving_on=True)
            return
        entry = QPersistentModelIndex(index.siblingAtColumn(0))
        if self._view is view and self._armed is not None and self._armed == entry:
            return  # still on the same entry: the rest goes on
        was_open = self.visible
        self.hide_card()
        if was_open:
            self._closed_at = time.monotonic()
        warm = was_open or time.monotonic() - self._closed_at < WARM_SECONDS
        self._view = view
        self._armed = entry
        self._watch_window(view)
        self.timer.start(CHAIN_MS if warm else delay)

    def _disarm(self, *, moving_on: bool) -> None:
        if self.visible and moving_on:
            self._closed_at = time.monotonic()
        self.timer.stop()
        self.hide_card()
        self._armed = None
        self._unwatch_window()

    def dismiss(self) -> None:
        """Close the card for a key, a click, a scroll, a menu: the entry
        under the pointer gets no card until the pointer moves on to
        another one (as a tooltip after a click)."""
        self._closed_at = float("-inf")
        self.timer.stop()
        self.hide_card()
        self._unwatch_window()

    def stop(self) -> None:
        """The owner closes: no card any more."""
        self.dismiss()
        self._armed = None
        self._view = None
        for view in self._views:
            if not sip.isdeleted(view):
                view.removeEventFilter(self)
                view.viewport().removeEventFilter(self)
        self._views = []

    def _watch_window(self, view) -> None:
        try:
            handle = view.window().windowHandle()
        except RuntimeError:
            return
        if handle is self._window:
            return
        self._unwatch_window()
        if handle is not None:
            handle.installEventFilter(self)
            self._window = handle

    def _unwatch_window(self) -> None:
        window, self._window = self._window, None
        if window is not None and not sip.isdeleted(window):
            window.removeEventFilter(self)

    # -- showing ------------------------------------------------------------------

    def may_show(self, view) -> bool:
        """Whether a card may open over *view* now."""
        from ui import pane_roles as PR

        if sip.isdeleted(view) or not view.isVisible():
            return False
        if self._suppressed is not None and self._suppressed():
            return False
        if not HI.cached()[0]:
            return False
        if not PR.window_active(view):
            return False
        if QApplication.activePopupWidget() is not None:
            return False  # a menu is open
        modal = QApplication.activeModalWidget()
        if modal is not None and modal is not view.window():
            return False  # a dialog is open
        if QApplication.mouseButtons() != Qt.MouseButton.NoButton:
            return False  # a drag or a selection band
        if view.state() != QAbstractItemView.State.NoState:
            return False  # an inline rename, a drag
        return True

    def _show_now(self) -> None:
        view, armed = self._view, self._armed
        if view is None or armed is None or not armed.isValid() or not self.may_show(view):
            return
        under = view.indexAt(self._pos)
        if not under.isValid() or QPersistentModelIndex(under.siblingAtColumn(0)) != armed:
            return
        try:
            info = self._provider(view, QModelIndex(armed))
        except Exception:  # noqa: BLE001 - an entry gone meanwhile: no card
            log.debug("Info card: no entry", exc_info=True)
            return
        if info is None:
            return
        self.show_info(view, info)

    def show_info(self, view: QAbstractItemView, info: EntryInfo) -> None:
        """Open the card for *info* beside the pointer over *view*."""
        self.generation += 1
        self._view = view
        card = self.card
        if card is None or sip.isdeleted(card):
            card = self.card = HoverInfoCard(self._owner)
        card.show_info(info, view)
        self._place(view, card)
        card.show()
        self._announce(view, card)
        if info.fetch is not None and info.pending:
            self._start_fetch(self.generation, info.fetch)

    def _place(self, view, card) -> None:
        screen = QGuiApplication.screenAt(self._global) or view.screen() \
            or QGuiApplication.primaryScreen()
        area = screen.availableGeometry() if screen is not None else QRect(0, 0, 1920, 1080)
        card.move(place(self._global, card.size(), area))

    def hide_card(self) -> None:
        card = self.card
        if card is not None and not sip.isdeleted(card) and card.isVisible():
            card.hide()
            self.generation += 1
            self._fetch_timer.stop()
        self._unannounce()

    # -- the screen reader --------------------------------------------------------

    def _announce(self, view, card) -> None:
        text = card.accessibleDescription()
        if self._saved_description is None or self._saved_description[0] is not view:
            self._unannounce()
            self._saved_description = (view, view.accessibleDescription())
        view.setAccessibleDescription(text)
        _description_changed(view)

    def _unannounce(self) -> None:
        saved, self._saved_description = self._saved_description, None
        if saved is None:
            return
        view, description = saved
        if not sip.isdeleted(view):
            view.setAccessibleDescription(description)
            _description_changed(view)

    # -- what is read off the GUI thread --------------------------------------------

    def _start_fetch(self, generation: int, fetch) -> None:
        self._fetch_timer.start(FETCH_TIMEOUT_MS)
        if self._busy:
            self._queued = (generation, fetch)  # after the one running (a slow disk)
            return
        self._busy = True
        call = self._fetched

        def run() -> None:
            try:
                found = fetch() or {}
            except Exception:  # noqa: BLE001 - the card then says "—"
                log.debug("Info card: reading the entry failed", exc_info=True)
                found = {}
            call(generation, found)

        threading.Thread(target=run, name="axross-hover-info", daemon=True).start()

    def _on_fetched(self, generation: int, found: dict) -> None:
        self._busy = False
        queued, self._queued = self._queued, None
        if queued is not None and queued[0] == self.generation:
            self._start_fetch(*queued)
        if generation != self.generation or not self.visible:
            return  # another entry's card by now, or none
        self._fetch_timer.stop()
        self._update(found)

    def _fetch_timed_out(self) -> None:
        if self.visible:
            self._update({})

    def _update(self, found: dict) -> None:
        card, view = self.card, self._view
        if card is None or card.info is None or view is None or sip.isdeleted(view):
            return
        card.info.apply(found)
        card.show_info(card.info, view)
        self._place(view, card)
        self._announce(view, card)


def _description_changed(widget) -> None:
    try:
        from PyQt6.QtGui import QAccessible, QAccessibleEvent

        if QAccessible.isActive():
            QAccessible.updateAccessibility(
                QAccessibleEvent(widget, QAccessible.Event.DescriptionChanged))
    except (ImportError, AttributeError, TypeError, RuntimeError):  # (a PyQt without it)
        pass


__all__ = [
    "CHAIN_MS",
    "EntryInfo",
    "FETCH_TIMEOUT_MS",
    "HoverInfoCard",
    "HoverInfoController",
    "card_notes",
    "card_rows",
    "card_text",
    "format_time",
    "place",
    "size_text",
]
