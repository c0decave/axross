"""The Messages window's lists: conversations, a chat's bubbles, contacts -
their models and how they are painted (ui.messages_window builds the
window around them).

* :class:`ThreadModel` - the conversations, newest first, filtered by a
  search text (names, numbers, the last message); painted by
  :class:`ThreadDelegate`: the contact's photo or initials, the name, the
  last message, its time and the unread count.
* :class:`ChatModel` - one conversation, oldest at the top. It holds only
  the pages read so far: :meth:`ChatModel.fetch_older_page` asks the
  window for the page before the oldest one when the view is scrolled to
  its top (a 100,000-message thread is read as far as the user scrolls). Painted by
  :class:`BubbleDelegate`: received on the left, sent on the right in the
  theme's highlight colour, the time and the delivery state under the
  text, an MMS's pictures as thumbnails and its other parts as chips.
* :class:`ContactModel` - the address book, filtered.

Colours come from the palette (light and dark themes alike); every row
has an accessible text (a screen reader reads "Ada, 10:42: text,
delivered"). A phone's texts are untrusted: they are drawn as plain text,
never as markup.
"""

from __future__ import annotations

import zlib
from collections.abc import Callable

from PyQt6.QtCore import QAbstractListModel, QModelIndex, QRect, QRectF, QSize, Qt, QTimer
from PyQt6.QtGui import QColor, QFont, QFontMetrics, QImage, QPainter, QPainterPath, QPalette, QPixmap
from PyQt6.QtWidgets import QStyle, QStyledItemDelegate, QStyleOptionViewItem

from core import messages_model as M
from core.i18n import format_count, tr, tr_n

#: Roles of the models.
ITEM_ROLE = Qt.ItemDataRole.UserRole + 1
KIND_ROLE = Qt.ItemDataRole.UserRole + 2
#: Rows a chat holds before it asks for older ones.
PAGE = 200
#: The widest a bubble gets, as a share of the view's width, and at most.
BUBBLE_SHARE = 0.72
BUBBLE_MAX = 620
WIDTH_STEP = 40
#: How a bubble's text wraps: at word boundaries, a word longer than the
#: bubble anywhere (measured and drawn by the same rule).
WRAP = int(Qt.TextFlag.TextWordWrap.value) | int(Qt.AlignmentFlag.AlignLeft.value)
WRAP_ANYWHERE = int(Qt.TextFlag.TextWrapAnywhere.value) | int(Qt.AlignmentFlag.AlignLeft.value)
THUMB = 132


_LOCALE: list = []


def _locale():
    """The interface language's QLocale (dates and day names as it writes them)."""
    from PyQt6.QtCore import QLocale

    from core import i18n

    language = i18n.active().language
    if not _LOCALE or _LOCALE[0][0] != language:
        _LOCALE[:] = [(language, QLocale(language))]
    return _LOCALE[0][1]


def _qdate(when):
    from PyQt6.QtCore import QDate

    return QDate(when.year, when.month, when.day)


def short_time(date_ms: int, *, now_ms: int | None = None) -> str:
    """A message's time for a list: the time today, the weekday this week,
    else the date (in the interface language's way)."""
    from PyQt6.QtCore import QLocale

    when = M.local_time(date_ms)
    if when is None:
        return ""
    now = M.local_time(now_ms or M.now_ms())
    if now is not None and when.date() == now.date():
        return when.strftime("%H:%M")
    if now is not None and 0 <= (now.date() - when.date()).days < 7:
        return _locale().dayName(when.isoweekday(), QLocale.FormatType.ShortFormat)
    return _locale().toString(_qdate(when), QLocale.FormatType.ShortFormat)


def day_of(date_ms: int) -> str:
    """The day a message was written, as a chat's day line shows it."""
    from PyQt6.QtCore import QLocale

    when = M.local_time(date_ms)
    if when is None:
        return ""
    return _locale().toString(_qdate(when), QLocale.FormatType.LongFormat)


def long_time(date_ms: int) -> str:
    from PyQt6.QtCore import QLocale

    when = M.local_time(date_ms)
    if when is None:
        return ""
    return _locale().toString(_qdate(when), QLocale.FormatType.ShortFormat) + " " + when.strftime("%H:%M")


def clock(date_ms: int) -> str:
    when = M.local_time(date_ms)
    return when.strftime("%H:%M") if when is not None else ""


STATUS_TEXT = {"pending": "being sent", "sent": "sent", "delivered": "delivered", "failed": "failed",
               "unknown": "may have been sent – check on the phone"}


def status_text(message: M.Message) -> str:
    if not message.outgoing:
        return ""
    if message.box == "draft":
        return tr("draft")
    word = STATUS_TEXT.get(message.status)
    return tr(word) if word else ""


def status_mark(message: M.Message) -> str:
    return {"pending": "…", "sent": "✓", "delivered": "✓✓", "failed": "⚠",
            "unknown": "?"}.get(message.status, "")


def avatar_colour(key: str) -> QColor:
    hue = zlib.crc32(key.encode("utf-8", "replace")) % 360
    return QColor.fromHsl(hue, 120, 112)


def initials(name: str) -> str:
    words = [w for w in name.replace(",", " ").split() if w[:1].isalnum()]
    if not words:
        return "#"
    if words[0][:1] in "+0123456789":
        return "#"
    return (words[0][:1] + (words[1][:1] if len(words) > 1 else "")).upper()


def paint_avatar(painter: QPainter, rect: QRect, name: str, key: str,
                 photo: QPixmap | None) -> None:
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    path = QPainterPath()
    path.addEllipse(QRectF(rect))
    if photo is not None and not photo.isNull():
        painter.setClipPath(path)
        scaled = photo.scaled(rect.size(), Qt.AspectRatioMode.KeepAspectRatioByExpanding,
                              Qt.TransformationMode.SmoothTransformation)
        painter.drawPixmap(rect, scaled, QRect((scaled.width() - rect.width()) // 2,
                                               (scaled.height() - rect.height()) // 2,
                                               rect.width(), rect.height()))
    else:
        painter.fillPath(path, avatar_colour(key))
        font = QFont(painter.font())
        font.setBold(True)
        font.setPixelSize(max(9, rect.height() * 2 // 5))
        painter.setFont(font)
        painter.setPen(QColor("white"))
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, initials(name))
    painter.restore()


def accent(palette: QPalette) -> tuple[QColor, QColor]:
    """(fill, ink) of what is ours - a sent bubble, an unread count: the
    theme's accent (the palette's link colour, as the themes set it) and a
    text colour that reads on it."""
    fill = palette.color(QPalette.ColorRole.Link)
    if fill.saturation() < 30:   # a grey link colour: the selection's instead
        fill = palette.color(QPalette.ColorRole.Highlight)
    ink = QColor("#ffffff") if fill.lightnessF() < 0.55 else QColor("#0b0e17")
    return fill, ink


class Privacy:
    """The window's presentation mode (L12): names, numbers, photos and
    message texts hidden - for a screenshot, a screen share, a talk.
    Everyone gets a stable stand-in ("Contact 3"); texts become dots of
    about their length."""

    def __init__(self) -> None:
        self.on = False
        self._names: dict[str, int] = {}

    def person(self, key: str) -> str:
        n = self._names.setdefault(key, len(self._names) + 1)
        return tr("Contact {n}").format(n=n)

    @staticmethod
    def text(value: str) -> str:
        return "•" * min(max(3, len(value or "")), 48) if value else ""


#: One for every window's models (it is the window that switches it).
PRIVACY_KEY = "privacy"


#: Pictures from a phone: the largest file and the most pixels decoded (a
#: bigger one shows initials / a placeholder - never a stall). JPEG is
#: scaled while it decodes (a quarter, an eighth...); the other formats are
#: decoded whole first, so they get less (N-M3: 12 MP is 48 MB at most).
MAX_IMAGE_BYTES = 32 * 1024 * 1024
MAX_IMAGE_PIXELS = 40_000_000
MAX_WHOLE_PIXELS = 12_000_000

#: The raster formats decoded, told by their first bytes - never by the
#: MIME type a phone or a sender declared, never by Qt's guess: SVG, svgz,
#: PDF, TIFF and every other reader Qt may have are refused (N-H6).
_MAGIC = (
    (b"\xff\xd8\xff", "jpeg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"BM", "bmp"),
)
_HEIF_BRANDS = (b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1", b"avif")


def image_format(data: bytes) -> str:
    """The raster format of *data* by its magic bytes (jpeg, png, gif, webp,
    bmp, heif where this Qt reads it), "" for anything else."""
    head = bytes(data[:32])
    for magic, name in _MAGIC:
        if head.startswith(magic):
            return name
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    if head[4:8] == b"ftyp" and head[8:12] in _HEIF_BRANDS and _readable("heif"):
        return "heif"
    return ""


def _readable(name: str) -> bool:
    from PyQt6.QtGui import QImageReader

    return name.encode() in {bytes(f).lower() for f in QImageReader.supportedImageFormats()}


def decode_image(data: bytes, max_side: int, cancel=None) -> QImage | None:
    """*data* (a contact photo, an MMS picture) decoded and scaled to at most
    *max_side* pixels - on a worker thread: QImage needs no GUI thread, and
    a camera JPEG takes a quarter of a second.

    Only a raster format told by its first bytes is decoded
    (:func:`image_format`), with Qt held to that format; anything else -
    SVG and svgz (a few KiB that render for minutes into gigabytes), PDF, a
    "JPEG" that is none - is None. The size is read from the header first:
    more than :data:`MAX_IMAGE_PIXELS` (JPEG, which scales while it decodes)
    or :data:`MAX_WHOLE_PIXELS` (the rest), or more than
    :data:`MAX_IMAGE_BYTES`, is not decoded. *cancel* (a callable) is asked
    before the decode. Only QPixmap.fromImage of the small result runs on
    the GUI thread."""
    from PyQt6.QtCore import QBuffer, QByteArray, QIODevice
    from PyQt6.QtGui import QImageReader

    if not data or len(data) > MAX_IMAGE_BYTES:
        return None
    kind = image_format(data)
    if not kind or not _readable(kind):
        return None
    buffer = QBuffer()
    buffer.setData(QByteArray(bytes(data)))
    if not buffer.open(QIODevice.OpenModeFlag.ReadOnly):
        return None
    reader = QImageReader(buffer, kind.encode())
    try:
        return _read_scaled(reader, kind, max_side, cancel)
    finally:
        # (the reader lets go of the buffer while both are here: an image handler closes its device as it
        # is deleted - as two locals the buffer could be freed first; ui.markdown_view.image_reader)
        reader.setDevice(None)
        buffer.close()


def _read_scaled(reader, kind: str, max_side: int, cancel):
    """(decode_image) the picture *reader* reads (on its buffer, as *kind*), within the limits."""
    reader.setDecideFormatFromContent(False)
    reader.setAutoDetectImageFormat(False)
    reader.setAutoTransform(True)
    if bytes(reader.format()).lower() != kind.encode():
        return None
    size = reader.size()
    limit = MAX_IMAGE_PIXELS if kind == "jpeg" else MAX_WHOLE_PIXELS
    if not size.isValid() or size.width() <= 0 or size.height() <= 0 or \
            size.width() * size.height() > limit:
        return None
    if cancel is not None and cancel():
        return None
    if max(size.width(), size.height()) > max_side:
        reader.setScaledSize(size.scaled(max_side, max_side, Qt.AspectRatioMode.KeepAspectRatio))
    image = reader.read()
    if image.isNull():
        return None
    if max(image.width(), image.height()) > max_side:   # (a format that did not scale)
        image = image.scaled(max_side, max_side, Qt.AspectRatioMode.KeepAspectRatio,
                             Qt.TransformationMode.SmoothTransformation)
    return image


def address_index(threads) -> dict:
    """The set of a thread's number keys -> its id, for every one of
    *threads* (made on a worker for a big list)."""
    out: dict[frozenset, str] = {}
    for thread in threads:
        out.setdefault(frozenset(M.number_key(a) for a in thread.addresses), thread.id)
    return out


def thumb_key(message: M.Message, attachment: M.Attachment) -> str:
    """One message's part: the key of its thumbnail (attachment ids repeat
    across messages over Bluetooth - N-H9)."""
    return f"{message.id}\x1f{attachment.id}"


def _repaint_later(model) -> None:
    """One dataChanged for every row of *model*, at the next turn - however
    many photos arrived in this one."""
    if getattr(model, "_repaint_due", False):
        return
    model._repaint_due = True

    def repaint() -> None:
        model._repaint_due = False
        rows = model.rowCount()
        if rows:
            model.dataChanged.emit(model.index(0), model.index(rows - 1))

    QTimer.singleShot(0, repaint)


def mix(a: QColor, b: QColor, share: float) -> QColor:
    return QColor(round(a.red() + (b.red() - a.red()) * share),
                  round(a.green() + (b.green() - a.green()) * share),
                  round(a.blue() + (b.blue() - a.blue()) * share))


# ---------------------------------------------------------------------------
# Conversations
# ---------------------------------------------------------------------------


class ThreadModel(QAbstractListModel):
    """The conversations (see the module)."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.threads: list[M.Thread] = []
        self.shown: list[M.Thread] = []
        self.book = M.ContactBook()
        self.photos: dict[str, QPixmap] = {}
        self._filter = ""
        self.privacy = Privacy()
        #: (thread) -> None: asks for a photo the first time a row is painted.
        self.want_photo: Callable[[M.Contact], None] | None = None
        self._by_id: dict[str, M.Thread] = {}
        #: the set of a thread's number keys -> its id (address_index)
        self._by_keys: dict[frozenset, str] | None = None
        #: the ids of the conversations with a "not sent" send waiting for
        #: the user (N4-M3): their row says so
        self.not_sent: frozenset = frozenset()

    def set_threads(self, threads: list[M.Thread], keys: dict | None = None) -> None:
        """Every conversation anew; *keys* is :func:`address_index` of them
        when a worker made it (else it is made when first asked)."""
        self.beginResetModel()
        self.threads = list(threads)
        self._by_id = {t.id: t for t in self.threads}
        self._by_keys = keys
        self._apply()
        self.endResetModel()

    def thread_by_id(self, thread_id: str) -> M.Thread | None:
        return self._by_id.get(thread_id)

    def set_not_sent(self, ids) -> None:
        ids = frozenset(ids)
        if ids == self.not_sent:
            return
        self.not_sent = ids
        if self.shown:
            self.dataChanged.emit(self.index(0), self.index(len(self.shown) - 1))

    def set_book(self, book: M.ContactBook) -> None:
        self.book = book
        self.beginResetModel()
        self._apply()
        self.endResetModel()

    def set_filter(self, text: str) -> None:
        self._filter = text.strip()
        self.beginResetModel()
        self._apply()
        self.endResetModel()

    def _apply(self) -> None:
        key = M.search_key(self._filter)
        if not key:
            self.shown = list(self.threads)
            return
        digits = "".join(ch for ch in self._filter if ch.isdigit())
        out = []
        for thread in self.threads:
            hay = M.search_key(" ".join((self.name(thread), thread.snippet)))
            if key in hay or (len(digits) >= 3 and any(digits in "".join(c for c in a if c.isdigit())
                                                       for a in thread.addresses)):
                out.append(thread)
        self.shown = out

    def name(self, thread: M.Thread) -> str:
        if self.privacy.on:
            return ", ".join(self.privacy.person(M.number_key(a)) for a in thread.addresses) or \
                self.privacy.person(thread.id)
        names = []
        for n, address in enumerate(thread.addresses):
            contact = self.book.lookup(address)
            if contact is not None and contact.name:
                names.append(contact.name)
            elif n < len(thread.names) and thread.names[n]:
                names.append(thread.names[n])
            else:
                names.append(address or tr("(no number)"))
        return ", ".join(names) or tr("(no number)")

    def photo(self, thread: M.Thread) -> QPixmap | None:
        if len(thread.addresses) != 1 or self.privacy.on:
            return None
        contact = self.book.lookup(thread.addresses[0])
        if contact is None or not contact.has_photo:
            return None
        pixmap = self.photos.get(contact.id)
        if pixmap is None and self.want_photo is not None:
            self.want_photo(contact)
        return pixmap

    def set_photo_image(self, contact_id: str, image: QImage | None) -> None:
        """A photo decoded on a worker (decode_image): only made a pixmap
        here; the rows are repainted once for a burst of them."""
        self.photos[contact_id] = QPixmap.fromImage(image) if image is not None else QPixmap()
        if self.shown:
            _repaint_later(self)

    def update_threads(self, fresh: list[M.Thread]) -> None:
        """Several threads' new states at once (a burst of new messages): one
        sort, and the rows moved - not reset: the selection, the current row
        and the scroll position stay with their conversations (N-L11)."""
        if not fresh:
            return
        latest = {t.id: t for t in fresh}
        self.threads = [t for t in self.threads if t.id not in latest] + list(latest.values())
        self.threads.sort(key=lambda t: t.date_ms, reverse=True)
        for thread in latest.values():
            self._by_id[thread.id] = thread
            if self._by_keys is not None:
                self._by_keys.setdefault(frozenset(M.number_key(a) for a in thread.addresses),
                                         thread.id)
        old = self.shown
        self._apply()
        new, self.shown = self.shown, old
        if len(new) < len(old):
            self.beginResetModel()
            self.shown = new
            self.endResetModel()
            return
        if len(new) > len(old):
            # (the rows that come are added at the end first, then moved)
            have = {t.id for t in old}
            extra = [t for t in new if t.id not in have]
            self.beginInsertRows(QModelIndex(), len(old), len(old) + len(extra) - 1)
            self.shown = old + extra
            self.endInsertRows()
        self.layoutAboutToBeChanged.emit()
        persistent = self.persistentIndexList()
        ids = [self.shown[i.row()].id if 0 <= i.row() < len(self.shown) else None
               for i in persistent]
        self.shown = new
        rows = {t.id: n for n, t in enumerate(new)}
        self.changePersistentIndexList(persistent, [
            self.index(rows[i]) if i in rows else QModelIndex() for i in ids])
        self.layoutChanged.emit()

    def update_thread(self, thread: M.Thread) -> None:
        """A thread's new state (a message came or was read): moved to where
        its date puts it."""
        self.update_threads([thread])

    def thread_at(self, row: int) -> M.Thread | None:
        return self.shown[row] if 0 <= row < len(self.shown) else None

    def row_of(self, thread_id: str) -> int:
        return next((n for n, t in enumerate(self.shown) if t.id == thread_id), -1)

    def find_by_addresses(self, addresses) -> M.Thread | None:
        """The conversation of exactly *addresses* - by an index made once,
        never a scan per message (N-H7)."""
        return self.find_by_keys(frozenset(M.number_key(a) for a in addresses))

    def find_by_keys(self, keys: frozenset) -> M.Thread | None:
        """The conversation whose number keys are *keys*."""
        if self._by_keys is None:
            self._by_keys = address_index(self.threads)
        ident = self._by_keys.get(keys)
        return self._by_id.get(ident) if ident is not None else None

    # -- the model ----------------------------------------------------------
    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802 - Qt override
        return 0 if parent.isValid() else len(self.shown)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        thread = self.thread_at(index.row())
        if thread is None:
            return None
        if role == ITEM_ROLE:
            return thread
        if role == Qt.ItemDataRole.DisplayRole:
            return self.name(thread)
        if role in (Qt.ItemDataRole.AccessibleTextRole, Qt.ItemDataRole.ToolTipRole):
            parts = [self.name(thread)]
            if thread.unread:
                parts.append(tr_n(thread.unread, "{count} unread", "{count} unread", count=format_count(thread.unread)))
            parts.append(long_time(thread.date_ms))
            if role == Qt.ItemDataRole.AccessibleTextRole and thread.snippet:
                parts.append(self.privacy.text(thread.snippet) if self.privacy.on else thread.snippet)
            elif role == Qt.ItemDataRole.ToolTipRole and not self.privacy.on:
                parts.append(", ".join(thread.addresses))
            return ", ".join(p for p in parts if p)
        return None


class ThreadDelegate(QStyledItemDelegate):
    """A conversation's row (see the module)."""

    AVATAR = 40

    def sizeHint(self, option, index) -> QSize:  # noqa: N802 - Qt override
        fm = QFontMetrics(option.font)
        return QSize(200, max(self.AVATAR + 14, fm.height() * 2 + 18))

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index) -> None:
        model = index.model()
        thread: M.Thread = index.data(ITEM_ROLE)
        if thread is None:
            return
        painter.save()
        style = option.widget.style() if option.widget is not None else None
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        opt.text = ""
        if style is not None:
            style.drawPrimitive(QStyle.PrimitiveElement.PE_PanelItemViewItem, opt, painter, option.widget)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        palette = option.palette
        text_colour = palette.color(QPalette.ColorRole.HighlightedText if selected else QPalette.ColorRole.Text)
        muted = mix(text_colour, palette.color(QPalette.ColorRole.Highlight if selected else QPalette.ColorRole.Base), 0.38)
        rect = option.rect.adjusted(8, 6, -8, -6)
        avatar = QRect(rect.left(), rect.top() + (rect.height() - self.AVATAR) // 2, self.AVATAR, self.AVATAR)
        name = model.name(thread)
        paint_avatar(painter, avatar, name, thread.id, model.photo(thread))
        left = avatar.right() + 10
        fm = QFontMetrics(option.font)
        bold = QFont(option.font)
        bold.setBold(True)
        bfm = QFontMetrics(bold)
        when = short_time(thread.date_ms)
        when_w = fm.horizontalAdvance(when) + 4
        top = rect.top() + (rect.height() - fm.height() * 2 - 4) // 2
        painter.setFont(bold if thread.unread else option.font)
        painter.setPen(text_colour)
        name_rect = QRect(left, top, rect.right() - left - when_w - 6, fm.height())
        painter.drawText(name_rect, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                         (bfm if thread.unread else fm).elidedText(name, Qt.TextElideMode.ElideRight, name_rect.width()))
        painter.setFont(option.font)
        painter.setPen(muted if not thread.unread else text_colour)
        painter.drawText(QRect(rect.right() - when_w, top, when_w, fm.height()),
                         Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, when)
        badge_w = 0
        if thread.unread:
            label = format_count(thread.unread) if thread.unread < 1000 else "999+"
            badge_w = max(fm.height() + 2, fm.horizontalAdvance(label) + 10)
            badge = QRectF(rect.right() - badge_w, top + fm.height() + 4, badge_w, fm.height() + 2)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            path = QPainterPath()
            path.addRoundedRect(badge, badge.height() / 2, badge.height() / 2)
            fill, ink = accent(palette)
            painter.fillPath(path, ink if selected else fill)
            painter.setPen(fill if selected else ink)
            painter.drawText(badge, Qt.AlignmentFlag.AlignCenter, label)
        snippet = (("📎 " if thread.has_mms and not thread.snippet else "") + thread.snippet).replace("\n", " ")
        if model.privacy.on:
            snippet = model.privacy.text(snippet)
        line = QRect(left, top + fm.height() + 4, rect.right() - left - badge_w - 8, fm.height() + 2)
        if thread.id in getattr(model, "not_sent", ()):
            # (a send of it did not go and waits for the user - N4-M3)
            mark = tr("Not sent") + " · "
            painter.setFont(bold)
            painter.setPen(text_colour if selected else QColor(196, 43, 43))
            mark_w = min(line.width(), bfm.horizontalAdvance(mark))
            painter.drawText(QRect(line.left(), line.top(), mark_w, line.height()),
                             Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, mark)
            painter.setFont(option.font)
            line = line.adjusted(mark_w, 0, 0, 0)
        painter.setPen(muted)
        painter.drawText(line, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                         fm.elidedText(snippet, Qt.TextElideMode.ElideRight, line.width()))
        painter.restore()


# ---------------------------------------------------------------------------
# A conversation's messages
# ---------------------------------------------------------------------------


def _thumbs_of(message: M.Message, model) -> int:
    """How many of *message*'s own thumbnails are there - in a bubble's size
    key: a thumbnail that arrives measures its own bubble again, never every
    bubble of the conversation (N5-L2)."""
    if not message.attachments:
        return 0
    return sum(1 for att in message.attachments if thumb_key(message, att) in model.thumbs)


class ChatModel(QAbstractListModel):
    """One conversation, oldest first; pages before the oldest are asked for
    with *fetch_older(cursor)* (the window answers with :meth:`add_older`)."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.thread: M.Thread | None = None
        self.items: list[M.Message] = []
        self.cursor = None
        self.loading = False
        self.total = -1
        self.book = M.ContactBook()
        self.fetch_older: Callable[[object], None] | None = None
        #: attachment id -> QPixmap (thumbnails)
        self.thumbs: dict[str, QPixmap] = {}
        self.want_thumb: Callable[[M.Message, M.Attachment], None] | None = None
        self.sizes: dict[tuple, QSize] = {}
        self._ids: set[str] = set()
        self._days: dict[str, int] = {}
        self.privacy = Privacy()

    def reset(self, thread: M.Thread | None) -> None:
        self.beginResetModel()
        self.thread = thread
        self.items = []
        self._ids = set()
        self.cursor = None
        self.loading = thread is not None
        self.total = thread.count if thread is not None else -1
        self.sizes.clear()
        self._days.clear()
        self.thumbs.clear()
        self.endResetModel()

    def set_first_page(self, page: M.Page) -> None:
        self.beginResetModel()
        self.items = list(reversed(page.items))
        self._ids = {m.id for m in self.items}
        self.cursor = page.cursor
        self.total = page.total if page.total >= 0 else self.total
        self.loading = False
        self.endResetModel()

    def add_older(self, page: M.Page) -> int:
        """Put *page* (newest first) above what is shown; returns its rows."""
        older = [m for m in reversed(page.items) if m.id not in self._ids]
        self.loading = False
        self.cursor = page.cursor
        if not older:
            return 0
        self.beginInsertRows(QModelIndex(), 0, len(older) - 1)
        self.items[0:0] = older
        self._ids.update(m.id for m in older)
        self.endInsertRows()
        return len(older)

    def add_many(self, messages, *, reset: bool = True) -> None:
        """Several messages at once (a window's open sends): those new here
        put in place in one reset of the sizes (or, not *reset*, row by row:
        the scroll position and the sizes stay), the others replaced."""
        fresh = []
        for message in messages:
            if message.id in self._ids:
                self.replace(message)
            else:
                fresh.append(message)
        if not fresh:
            return
        if len(fresh) < 8 or not reset:
            for message in fresh:
                self.add_newest(message)
            return
        self.beginResetModel()
        self.items.extend(fresh)
        self.items.sort(key=lambda m: m.date_ms)   # (stable: the page's order kept)
        self._ids.update(m.id for m in fresh)
        self._days.clear()
        self.endResetModel()

    def add_newest(self, message: M.Message) -> None:
        if message.id in self._ids:
            self.replace(message)
            return
        row = len(self.items)
        while row > 0 and self.items[row - 1].date_ms > message.date_ms:
            row -= 1
        self.beginInsertRows(QModelIndex(), row, row)
        self.items.insert(row, message)
        self._ids.add(message.id)
        self.endInsertRows()

    def replace(self, message: M.Message, old_id: str | None = None) -> bool:
        ident = old_id or message.id
        for row, item in enumerate(self.items):
            if item.id == ident:
                self.items[row] = message
                self._ids.discard(ident)
                self._ids.add(message.id)
                self.sizes.pop((ident,), None)
                self.dataChanged.emit(self.index(row), self.index(row))
                return True
        return False

    def remove(self, ident: str) -> None:
        for row, item in enumerate(self.items):
            if item.id == ident:
                self.beginRemoveRows(QModelIndex(), row, row)
                del self.items[row]
                self._ids.discard(ident)
                self.endRemoveRows()
                return

    def message_at(self, row: int) -> M.Message | None:
        return self.items[row] if 0 <= row < len(self.items) else None

    def message_by_id(self, ident: str) -> M.Message | None:
        return next((m for m in reversed(self.items) if m.id == ident), None)

    def day_number(self, message: M.Message) -> int:
        """The local day of *message* (kept: a layout asks for it often)."""
        day = self._days.get(message.id)
        if day is None:
            when = M.local_time(message.date_ms)
            day = self._days[message.id] = when.toordinal() if when is not None else 0
        return day

    def starts_day(self, row: int) -> bool:
        message = self.message_at(row)
        if message is None:
            return False
        before = self.message_at(row - 1)
        return before is None or self.day_number(before) != self.day_number(message)

    def attachment_name(self, attachment: M.Attachment) -> str:
        """A part's name as shown: its file name, or only its kind in the
        presentation mode (a file name tells much - N-M4)."""
        if self.privacy.on:
            return tr("picture") if attachment.is_image else tr("attachment")
        return attachment.name or attachment.mime

    def set_thumb_image(self, key: str, image: QImage | None) -> None:
        """A thumbnail decoded on a worker (decode_image); *key* is
        :func:`thumb_key` - one message's part, never an id another
        message's part may have too (N-H9)."""
        self.thumbs[key] = QPixmap.fromImage(image) if image is not None else QPixmap()
        for row, item in enumerate(self.items):
            if any(thumb_key(item, a) == key for a in item.attachments):
                self.sizes = {k: v for k, v in self.sizes.items() if k[0] != item.id}
                self.dataChanged.emit(self.index(row), self.index(row))

    # -- the model ----------------------------------------------------------
    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802 - Qt override
        return 0 if parent.isValid() else len(self.items)

    # (not Qt's canFetchMore / fetchMore: a view asks for those at its
    # bottom - here the newest message, where a chat sits - and would read a
    # 100,000-message thread to its start; the window asks at the top)
    def can_fetch_older(self) -> bool:
        return self.thread is not None and self.cursor is not None and not self.loading

    def fetch_older_page(self) -> bool:
        if self.can_fetch_older() and self.fetch_older is not None:
            self.loading = True
            self.fetch_older(self.cursor)
            return True
        return False

    def who(self, message: M.Message) -> str:
        if message.outgoing:
            return tr("Me")
        if self.privacy.on:
            return self.privacy.person(M.number_key(message.address))
        return self.book.name_of(message.address) if message.address else tr("(no number)")

    def shown_text(self, message: M.Message) -> str:
        text = message.body or message.subject or ""
        return self.privacy.text(text) if self.privacy.on else text

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        message = self.message_at(index.row())
        if message is None:
            return None
        if role == ITEM_ROLE:
            return message
        if role == Qt.ItemDataRole.DisplayRole:
            return self.shown_text(message)
        if role == Qt.ItemDataRole.AccessibleTextRole:
            parts = [self.who(message), long_time(message.date_ms), self.shown_text(message)]
            names = [self.attachment_name(a) for a in message.attachments if not a.text]
            if names:
                parts.append(tr("attachments: {names}").format(names=", ".join(names)))
            parts.append(status_text(message))
            return ", ".join(p for p in parts if p)
        if role == Qt.ItemDataRole.ToolTipRole:
            text = long_time(message.date_ms)
            if message.sim is not None:
                text += " · " + tr("SIM {n}").format(n=message.sim)
            state = status_text(message)
            return text + (f" · {state}" if state else "")
        return None


class BubbleDelegate(QStyledItemDelegate):
    """A message as a bubble (see the module)."""

    PAD_X, PAD_Y, GAP, RADIUS = 11, 7, 4, 14

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._layouts: dict[tuple, tuple] = {}
        self._sizes: dict[tuple, int] = {}
        self._statics: dict[tuple, dict] = {}
        self._font_cache: dict[str, tuple] = {}

    def _width(self, option) -> int:
        """A bubble's widest: a share of the view, at most :data:`BUBBLE_MAX`,
        in steps of :data:`WIDTH_STEP` (a resize that does not cross a step
        lays out no text again)."""
        view_w = option.rect.width() if option.rect.width() > 0 else 600
        width = min(BUBBLE_MAX, max(160, int(view_w * BUBBLE_SHARE)))
        return width - width % WIDTH_STEP if width < BUBBLE_MAX else width

    def _fonts(self, font: QFont):
        """(key, metrics, the small font, its metrics) of *font* - kept."""
        key = font.key()
        hit = self._font_cache.get(key)
        if hit is None:
            small = QFont(font)
            small.setPointSizeF(max(6.0, font.pointSizeF() * 0.82))
            hit = self._font_cache[key] = (key, QFontMetrics(font), small, QFontMetrics(small))
        return hit

    def _static(self, message: M.Message, model: ChatModel, font: QFont) -> dict:
        """What of a bubble does not depend on the view's width: its text's
        natural width, the foot, the pictures and chips - measured once per
        message (a resize then costs a few look-ups a row)."""
        fkey, fm, small, sfm = self._fonts(font)
        key = (message.id, fkey, len(message.body), message.complete, message.status,
               _thumbs_of(message, model), model.privacy.on)
        hit = self._statics.get(key)
        if hit is not None:
            return hit
        text = model.shown_text(message)
        if not message.complete and text:
            text += "…"
        foot = clock(message.date_ms)
        mark = status_mark(message)
        pics = [a for a in message.attachments if a.is_image]
        chips = [a for a in message.attachments if not a.is_image and not a.text]
        pic_h = pic_w = 0
        for att in pics:
            pix = model.thumbs.get(thumb_key(message, att))
            if pix is not None and not pix.isNull():
                size = pix.size().scaled(THUMB * 2, THUMB, Qt.AspectRatioMode.KeepAspectRatio)
                pic_w = max(pic_w, size.width())
                pic_h += size.height() + 4
            else:
                pic_w = max(pic_w, THUMB)
                pic_h += THUMB // 2 + 4
        sender = ""
        if not message.outgoing and model.thread is not None and len(model.thread.addresses) > 1:
            sender = model.who(message)
        hit = {
            "text": text, "fm": fm, "small": small, "sfm": sfm, "foot": foot, "mark": mark,
            "natural": float(fm.horizontalAdvance(text)) if text and "\n" not in text
            and len(text) < 400 else None,
            "foot_w": sfm.horizontalAdvance(foot + ("  " + mark if mark else "")),
            "pics": pics, "chips": chips, "pic_w": pic_w, "pic_h": pic_h,
            "chip_w": max((fm.horizontalAdvance("📎 " + (c.name or c.mime)) + 12 for c in chips),
                          default=0),
            "chip_h": len(chips) * (fm.height() + 6),
            "sender": sender, "sender_w": fm.horizontalAdvance(sender) if sender else 0,
            "longest_word": None,   # (measured when the text first wraps)
        }
        if len(self._statics) > 50000:
            self._statics.clear()
        self._statics[key] = hit
        return hit

    def _geometry(self, option, message: M.Message, model: ChatModel):
        inner = self._width(option) - 2 * self.PAD_X
        st = self._static(message, model, option.font)
        text, fm = st["text"], st["fm"]
        layout = None
        if not text:
            widest = height = 0.0
        elif st["natural"] is not None and st["natural"] <= inner:
            # one line (most texts): measured once, drawn without a layout
            widest, height = st["natural"], float(fm.height())
        else:
            # wrapped: measured by Qt in one call, drawn by the same rule
            key = (message.id, inner, text)
            hit = self._layouts.get(key)
            if hit is None:
                if len(self._layouts) > 20000:
                    self._layouts.clear()
                # at word boundaries - anywhere only when a word (a link) is
                # wider than the bubble
                if st["longest_word"] is None:
                    # (no word can be wider than its letters at the widest glyph:
                    # measured only when that bound does not settle it)
                    longest = max((len(w) for w in text.split()), default=0)
                    st["longest_word"] = longest * fm.maxWidth() if longest * fm.maxWidth() \
                        <= inner else max(fm.horizontalAdvance(w) for w in text.split())
                flags = WRAP if st["longest_word"] <= inner else WRAP_ANYWHERE
                box = fm.boundingRect(QRect(0, 0, inner, 1 << 24), flags, text)
                hit = self._layouts[key] = (min(box.width(), inner), box.height(), flags)
            widest, height = float(hit[0]), float(hit[1])
            layout = hit[2]
        content_w = int(max(widest, st["foot_w"], st["pic_w"], min(st["chip_w"], inner),
                            st["sender_w"]) + 1)
        content_h = int(height) + st["pic_h"] + st["chip_h"] + st["sfm"].height() + 2
        if st["sender"]:
            content_h += fm.height()
        return (layout, content_w, content_h, st["foot"], st["mark"], st["small"], st["pics"],
                st["chips"], st["sender"], st["pic_h"])

    def _day_header(self, model: ChatModel, row: int) -> str:
        """The day line above *row*: the first message of a day has one."""
        message = model.message_at(row)
        if message is None or not model.starts_day(row):
            return ""
        return day_of(message.date_ms)

    def sizeHint(self, option, index) -> QSize:  # noqa: N802 - Qt override
        model: ChatModel = index.model()
        row = index.row()
        message = model.message_at(row)
        if message is None:
            return QSize(0, 0)
        width = option.rect.width() or 600
        header = model.starts_day(row)
        # (a layout asks every row; a 100,000-message chat read far back has
        # thousands: the height is kept per message, the width its text is
        # laid out to - a resize within one WIDTH_STEP, a scroll bar that
        # comes, measures nothing again - and day line)
        key = (message.id, self._width(option), header, len(message.body), message.status,
               _thumbs_of(message, model), model.privacy.on)
        height = self._sizes.get(key)
        if height is None:
            geo = self._geometry(option, message, model)
            extra = QFontMetrics(option.font).height() + 10 if header else 0
            height = geo[2] + 2 * self.PAD_Y + self.GAP * 2 + extra
            if len(self._sizes) > 20000:
                self._sizes.clear()
            self._sizes[key] = height
        return QSize(width, height)

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index) -> None:
        model: ChatModel = index.model()
        message = model.message_at(index.row())
        if message is None:
            return
        layout, content_w, content_h, foot, mark, small, pics, chips, sender, _pic_h = \
            self._geometry(option, message, model)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        palette = option.palette
        base = palette.color(QPalette.ColorRole.Base)
        text_colour = palette.color(QPalette.ColorRole.Text)
        rect = option.rect
        top = rect.top() + self.GAP
        day = self._day_header(model, index.row())
        fm = QFontMetrics(option.font)
        if day:
            painter.setPen(mix(text_colour, base, 0.45))
            painter.drawText(QRect(rect.left(), top, rect.width(), fm.height() + 6),
                             Qt.AlignmentFlag.AlignCenter, day)
            top += fm.height() + 10
        bubble_w = content_w + 2 * self.PAD_X
        bubble_h = content_h + 2 * self.PAD_Y
        outgoing = message.outgoing
        x = rect.right() - 12 - bubble_w if outgoing else rect.left() + 12
        bubble = QRectF(x, top, bubble_w, bubble_h)
        if outgoing:
            fill, ink = accent(palette)
            if message.status == "failed":
                fill = mix(fill, QColor(196, 43, 43), 0.7)
                ink = QColor("#ffffff")
            elif message.status in ("pending", "unknown"):
                fill = mix(fill, base, 0.35)
        else:
            fill = mix(base, text_colour, 0.09 if base.lightness() > 128 else 0.16)
            ink = text_colour
        path = QPainterPath()
        path.addRoundedRect(bubble, self.RADIUS, self.RADIUS)
        painter.fillPath(path, fill)
        if option.state & QStyle.StateFlag.State_Selected:
            pen_colour = text_colour if outgoing else palette.color(QPalette.ColorRole.Highlight)
            painter.setPen(pen_colour)
            painter.drawPath(path)
        if option.state & QStyle.StateFlag.State_HasFocus:
            painter.setPen(Qt.PenStyle.DotLine)
            painter.drawRoundedRect(bubble.adjusted(-3, -3, 3, 3), self.RADIUS + 2, self.RADIUS + 2)
        y = top + self.PAD_Y
        left = x + self.PAD_X
        painter.setPen(ink)
        if sender:
            bold = QFont(option.font)
            bold.setBold(True)
            painter.setFont(bold)
            painter.drawText(QRectF(left, y, content_w, fm.height()), Qt.AlignmentFlag.AlignLeft, sender)
            painter.setFont(option.font)
            y += fm.height()
        for att in pics:
            pix = None if model.privacy.on else model.thumbs.get(thumb_key(message, att))
            if pix is None and model.want_thumb is not None and not model.privacy.on:
                model.want_thumb(message, att)
            if pix is not None and not pix.isNull():
                size = pix.size().scaled(THUMB * 2, THUMB, Qt.AspectRatioMode.KeepAspectRatio)
                painter.drawPixmap(QRect(int(left), int(y), size.width(), size.height()), pix)
                y += size.height() + 4
            else:
                box = QRectF(left, y, THUMB, THUMB // 2)
                painter.setPen(mix(ink, fill, 0.5))
                painter.drawRoundedRect(box, 6, 6)
                painter.drawText(box, Qt.AlignmentFlag.AlignCenter,
                                 "🖼 " + (model.attachment_name(att) if model.privacy.on or att.name
                                         else tr("picture")))
                painter.setPen(ink)
                y += THUMB // 2 + 4
        for att in chips:
            label = "📎 " + model.attachment_name(att)
            chip = QRectF(left, y, min(content_w, fm.horizontalAdvance(label) + 12), fm.height() + 4)
            chip_path = QPainterPath()
            chip_path.addRoundedRect(chip, 6, 6)
            painter.fillPath(chip_path, mix(fill, ink, 0.12))
            painter.drawText(chip.adjusted(6, 0, -6, 0), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                             fm.elidedText(label, Qt.TextElideMode.ElideMiddle, int(chip.width()) - 12))
            y += fm.height() + 6
        text = self._static(message, model, option.font)["text"]
        if layout is not None:   # (the wrap flags its size was measured with)
            box = QFontMetrics(option.font).boundingRect(QRect(0, 0, content_w + 1, 1 << 24),
                                                         layout, text)
            painter.drawText(QRectF(left, y, content_w + 1, box.height()), layout, text)
            y += box.height()
        elif text:
            painter.drawText(QRectF(left, y, content_w + 2, fm.height()),
                             Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, text)
            y += fm.height()
        painter.setFont(small)
        painter.setPen(mix(ink, fill, 0.32))
        foot_text = foot + ("  " + mark if mark else "")
        painter.drawText(QRectF(left, y + 2, content_w, QFontMetrics(small).height()),
                         Qt.AlignmentFlag.AlignRight, foot_text)
        painter.restore()


# ---------------------------------------------------------------------------
# Contacts
# ---------------------------------------------------------------------------


class ContactModel(QAbstractListModel):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.contacts: list[M.Contact] = []
        self.shown: list[M.Contact] = []
        self._filter = ""
        self.photos: dict[str, QPixmap] = {}
        self.privacy = Privacy()
        #: (contact) -> None: asks for a photo the first time a row is painted
        self.want_photo: Callable[[M.Contact], None] | None = None

    def shown_name(self, contact: M.Contact) -> str:
        if self.privacy.on:
            return self.privacy.person(M.number_key(contact.first_number) or contact.id)
        return contact.name or contact.first_number

    def photo(self, contact: M.Contact) -> QPixmap | None:
        if self.privacy.on:
            return None
        pixmap = self.photos.get(contact.id)
        if pixmap is None and contact.has_photo and self.want_photo is not None:
            self.want_photo(contact)
        return pixmap

    def repaint(self) -> None:
        _repaint_later(self)

    def set_contacts(self, contacts: list[M.Contact], *, ordered: bool = False) -> None:
        """*contacts* shown by name - *ordered* when a worker sorted them
        already (a big book is never sorted here: N-M5)."""
        self.beginResetModel()
        self.contacts = list(contacts) if ordered else sorted(
            contacts, key=lambda c: M.search_key(c.name))
        self._apply()
        self.endResetModel()

    def set_filter(self, text: str) -> None:
        self._filter = text.strip()
        self.beginResetModel()
        self._apply()
        self.endResetModel()

    def _apply(self) -> None:
        key = M.search_key(self._filter)
        digits = "".join(ch for ch in self._filter if ch.isdigit())
        if not key:
            self.shown = list(self.contacts)
            return
        self.shown = [c for c in self.contacts if key in M.search_key(c.name) or (
            len(digits) >= 3 and any(digits in "".join(ch for ch in n if ch.isdigit())
                                     for n, _l in c.numbers))]

    def contact_at(self, row: int) -> M.Contact | None:
        return self.shown[row] if 0 <= row < len(self.shown) else None

    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802 - Qt override
        return 0 if parent.isValid() else len(self.shown)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        contact = self.contact_at(index.row())
        if contact is None:
            return None
        if role == ITEM_ROLE:
            return contact
        if role == Qt.ItemDataRole.DisplayRole:
            return self.shown_name(contact)
        if role in (Qt.ItemDataRole.AccessibleTextRole, Qt.ItemDataRole.ToolTipRole):
            if self.privacy.on:
                return self.shown_name(contact)
            numbers = ", ".join(f"{n} ({tr(label)})" if label else n for n, label in contact.numbers)
            return f"{contact.name}: {numbers}" if numbers else contact.name
        return None


class ContactDelegate(QStyledItemDelegate):
    AVATAR = 32

    def sizeHint(self, option, index) -> QSize:  # noqa: N802 - Qt override
        fm = QFontMetrics(option.font)
        return QSize(200, max(self.AVATAR + 10, fm.height() * 2 + 12))

    def paint(self, painter, option, index) -> None:
        contact: M.Contact = index.data(ITEM_ROLE)
        if contact is None:
            return
        painter.save()
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        opt.text = ""
        style = option.widget.style() if option.widget is not None else None
        if style is not None:
            style.drawPrimitive(QStyle.PrimitiveElement.PE_PanelItemViewItem, opt, painter, option.widget)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        palette = option.palette
        ink = palette.color(QPalette.ColorRole.HighlightedText if selected else QPalette.ColorRole.Text)
        muted = mix(ink, palette.color(QPalette.ColorRole.Highlight if selected else QPalette.ColorRole.Base), 0.38)
        rect = option.rect.adjusted(8, 5, -8, -5)
        avatar = QRect(rect.left(), rect.top() + (rect.height() - self.AVATAR) // 2, self.AVATAR, self.AVATAR)
        model = index.model()
        paint_avatar(painter, avatar, model.shown_name(contact), contact.id, model.photo(contact))
        fm = QFontMetrics(option.font)
        left = avatar.right() + 10
        top = rect.top() + (rect.height() - fm.height() * 2 - 2) // 2
        painter.setPen(ink)
        painter.drawText(QRect(left, top, rect.right() - left, fm.height()), Qt.AlignmentFlag.AlignLeft,
                         fm.elidedText(model.shown_name(contact), Qt.TextElideMode.ElideRight, rect.right() - left))
        numbers = ", ".join(n for n, _l in contact.numbers[:3])
        if model.privacy.on:
            numbers = model.privacy.text(numbers)
        painter.setPen(muted)
        painter.drawText(QRect(left, top + fm.height() + 2, rect.right() - left, fm.height()), Qt.AlignmentFlag.AlignLeft,
                         fm.elidedText(numbers, Qt.TextElideMode.ElideRight, rect.right() - left))
        painter.restore()


__all__ = ["BubbleDelegate", "ChatModel", "ContactDelegate", "ContactModel", "ITEM_ROLE", "PAGE",
           "ThreadDelegate", "ThreadModel", "long_time", "short_time", "status_text"]
