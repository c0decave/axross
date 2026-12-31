"""Watermark Spy for PDFs (no Qt; pypdf for the structure).

Detectors: watermark annotations, watermark layers (optional content
groups), Acrobat watermark artifacts, the same XObject or text on (almost)
every page, hidden text (invisible render mode, white, tiny, off the page),
two-valued spacing patterns, invisible Unicode in the text, the trailer
/ID, Info and XMP metadata, C2PA in attachments, actions that contact a
server on opening, incremental revisions and data after the last %%EOF.

The content streams are read, never rendered: colours are only the fill
colour operators, positions only the text and transformation matrices.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict

from core import metadata_formats as MF
from core.watermark import c2pa as C
from core.watermark import fields as FC
from core.watermark import images as IM
from core.watermark import model as M
from core.watermark import textscan as T
from core.watermark.limits import (
    MAX_OPS_PER_PAGE,
    MAX_OPS_TOTAL,
    MAX_PDF_PAGES,
    MAX_PDF_TEXT_PAGES,
    TAIL_BYTES,
    Budget,
    isolate,
)

#: Largest decoded content stream interpreted (one page or form).
MAX_CONTENT_BYTES = 16 * 1024**2
#: Most nodes of the embedded-files name tree walked.
MAX_NAME_TREE_NODES = 1000

WATERMARK_NAMES = re.compile(
    r"(water\s*mark|wasserzeichen|marca\s+de\s+agua|filigrane|filigrana|watermerk|"
    r"marca\s+d.?agua|confidential|draft|entwurf|vertraulich|borrador|copy\s*right)", re.I)
STANDARD_INFO = {"Title", "Author", "Subject", "Keywords", "Creator", "Producer",
                 "CreationDate", "ModDate", "Trapped"}
_TEXT_OPS = {b"Tj", b"TJ", b"'", b'"'}


def _offset(reader, ref) -> int | None:
    idnum = getattr(ref, "idnum", None)
    if idnum is None:
        return None
    for table in getattr(reader, "xref", {}).values():
        if idnum in table:
            try:
                return int(table[idnum])
            except (TypeError, ValueError):
                return None
    return None


def _num(x, default=0.0) -> float:
    try:
        return float(x)
    except (TypeError, ValueError):
        return default


def _mul(a, b):
    """Product of two 6-number PDF matrices (a then b)."""
    return (a[0] * b[0] + a[1] * b[2], a[0] * b[1] + a[1] * b[3],
            a[2] * b[0] + a[3] * b[2], a[2] * b[1] + a[3] * b[3],
            a[4] * b[0] + a[5] * b[2] + b[4], a[4] * b[1] + a[5] * b[3] + b[5])


def _text_of(raw: bytes) -> str:
    if not raw:
        return ""
    printable = sum(32 <= c < 127 for c in raw)
    if printable >= len(raw) * 0.8:
        return raw.decode("latin-1")
    return "<" + raw[:40].hex() + (">" if len(raw) <= 40 else "…>")


class _PageState:
    def __init__(self) -> None:
        self.ctm = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
        self.fill = None  # (r, g, b); None: not a plain colour (a spot colour, a pattern)
        self.fill_set = False  # False: the default fill (black)
        #: Components of the fill colour space: 1, 3, 4 (DeviceGray / RGB /
        #: CMYK or an equivalent), 0 for anything else (Separation, DeviceN,
        #: Indexed, Pattern: their values are not RGB).
        self.fill_n = 1
        self.stroke = None  # the stroke colour, as fill (text render modes 1, 2, 5, 6)
        self.stroke_set = False
        self.stroke_n = 1
        #: The clip box in device space (None: the page).
        self.clip = None
        self.alpha = 1.0
        self.render = 0
        self.size = 0.0
        self.tm = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
        self.tlm = self.tm
        self.leading = 0.0

    def copy(self) -> _PageState:
        new = _PageState()
        new.__dict__.update(self.__dict__)
        return new


class _Collect:
    """What the content streams showed, over all pages."""

    def __init__(self) -> None:
        self.text_pages: dict[bytes, set[int]] = defaultdict(set)
        self.text_marked: dict[bytes, set[str]] = defaultdict(set)
        self.xobj_pages: dict[int, set[int]] = defaultdict(set)
        self.xobj_marked: dict[int, set[str]] = defaultdict(set)
        self.hidden: dict[tuple[str, int], list[str]] = defaultdict(list)
        #: Per page what was painted, in order: ``(boxes, even_odd, light)``
        #: - device-space boxes of a fill's subpaths (clipped), whether the
        #: even-odd rule holds (a frame: a hole in the middle) and whether
        #: its colour is near white. White text is hidden where the topmost
        #: area under it is light, or nothing is (the paper).
        self.areas: dict[int, list[tuple]] = defaultdict(list)
        #: Per text key and page the text direction (degrees), and per page
        #: how much text runs in each direction (the dominant one is "upright").
        self.text_angles: dict[bytes, dict[int, int]] = defaultdict(dict)
        self.page_angles: dict[int, Counter] = defaultdict(Counter)
        self.text_size: dict[bytes, float] = defaultdict(float)
        self.kerning: Counter = Counter()
        self.word_spacing: Counter = Counter()
        self.char_spacing: Counter = Counter()
        self.ops = 0
        self.image_pages: set[int] = set()
        #: Form XObjects read per page (one form drawn 1000 times on a page,
        #: or nested into itself, is read once).
        self.forms_read: set[tuple[int, int]] = set()
        #: Pages whose content stream was too large to interpret.
        self.oversized: set[int] = set()
        #: Annotation authors and watermark annotations with their pages
        #: (one finding each for the file, not one per page).
        self.authors: dict[str, set[int]] = defaultdict(set)
        self.wm_annots: dict[str, set[int]] = defaultdict(set)
        self.wm_offset: dict[str, int] = {}
        #: Pages with more annotations than are read.
        self.annots_cut: set[int] = set()


def _rgb(op: bytes, args) -> tuple | None:
    vals = [_num(a, -1) for a in args]
    if op == b"g" and len(vals) == 1:
        return (vals[0],) * 3
    if op == b"rg" and len(vals) == 3:
        return tuple(vals)
    if op == b"k" and len(vals) == 4:
        c, m, y, k = vals
        return ((1 - c) * (1 - k), (1 - m) * (1 - k), (1 - y) * (1 - k))
    return None


def _components(space, resources) -> int:
    """Components of the colour space *space* (a name) when it is a plain
    gray / RGB / CMYK space, else 0."""
    name = str(space)
    plain = {"/DeviceGray": 1, "/G": 1, "/CalGray": 1, "/DeviceRGB": 3, "/RGB": 3,
             "/CalRGB": 3, "/DeviceCMYK": 4, "/CMYK": 4, "/Lab": 0, "/Pattern": 0}
    if name in plain:
        return plain[name]
    try:
        spaces = resources.get("/ColorSpace")
        value = spaces.get_object()[space].get_object() if spaces is not None else None
    except Exception:  # noqa: BLE001 - an unknown space: not a plain colour
        return 0
    if isinstance(value, list) and value:
        family = str(value[0])
        if family in ("/CalRGB",):
            return 3
        if family in ("/CalGray",):
            return 1
        if family == "/ICCBased" and len(value) > 1:
            try:
                n = int(value[1].get_object().get("/N", 0))
            except Exception:  # noqa: BLE001
                return 0
            return n if n in (1, 3, 4) else 0
        return 0
    return plain.get(str(value), 0)


def _sc(n: int, args) -> tuple | None:
    vals = [_num(a, -1) for a in args]
    if n == 1 and len(vals) == 1:
        return (vals[0],) * 3
    if n == 3 and len(vals) == 3:
        return tuple(vals)
    if n == 4 and len(vals) == 4:
        c, m, y, k = vals
        return ((1 - c) * (1 - k), (1 - m) * (1 - k), (1 - y) * (1 - k))
    return None


def _white(fill) -> bool:
    return fill is not None and min(fill) >= 0.98


def _light(fill) -> bool:
    """Whether a fill colour is too light for white text over it to show
    (white, a 0.97 gray page tint)."""
    return fill is not None and 0.2126 * fill[0] + 0.7152 * fill[1] + 0.0722 * fill[2] >= 0.85


def _clip(area, clip) -> tuple | None:
    """*area* cut to the box *clip* (None: no clip); None when nothing is left."""
    if area is None or clip is None:
        return area
    x0, y0 = max(area[0], clip[0]), max(area[1], clip[1])
    x1, y1 = min(area[2], clip[2]), min(area[3], clip[3])
    return (x0, y0, x1, y1) if x0 <= x1 and y0 <= y1 else None


def _paint(col: _Collect, number: int, boxes, even_odd: bool, light: bool) -> None:
    boxes = tuple(b for b in boxes if b is not None)
    if boxes and len(col.areas[number]) < 2000:
        col.areas[number].append((boxes, even_odd, light))


def _hidden_white(x: float, y: float, areas) -> bool:
    """Whether white text at *x*, *y* is on a light ground: the topmost
    painted area there is light, or none is (the paper)."""
    for boxes, even_odd, light in reversed(areas):
        hits = sum(1 for a in boxes if a[0] - 1 <= x <= a[2] + 1 and a[1] - 1 <= y <= a[3] + 1)
        if hits % 2 if even_odd else hits:
            return light
    return True


def _box(points, ctm) -> tuple | None:
    """The device-space bounding box of user-space *points* under *ctm*."""
    if not points:
        return None
    xs, ys = [], []
    for x, y in points:
        xs.append(ctm[0] * x + ctm[2] * y + ctm[4])
        ys.append(ctm[1] * x + ctm[3] * y + ctm[5])
    return (min(xs), min(ys), max(xs), max(ys))


def _white_text(st: _PageState) -> bool:
    """Whether text drawn now is white: its fill (render modes 0, 4), its
    stroke (1, 5), or both (2, 6)."""
    fill = st.fill_set and _white(st.fill)
    stroke = st.stroke_set and _white(st.stroke)
    return {0: fill, 4: fill, 1: stroke, 5: stroke, 2: fill and stroke,
            6: fill and stroke}.get(st.render, False)


def _angle(m) -> int:
    """The direction of text under the matrix *m*, in whole degrees 0-359."""
    return int(round(math.degrees(math.atan2(m[1], m[0])))) % 360


def _interpret(reader, page, number: int, box, col: _Collect, budget: Budget,
               depth: int = 0, resources=None, start: _PageState | None = None) -> None:
    from pypdf.generic import ContentStream

    resources = resources if resources is not None else (page.get("/Resources") or {})
    try:
        resources = resources.get_object()
    except AttributeError:
        pass
    try:
        contents = page.get_contents() if depth == 0 else page
        if contents is None:
            return
        # Measured before pypdf parses it: the parser has no bound of its own.
        if len(contents.get_data() or b"") > MAX_CONTENT_BYTES:
            col.oversized.add(number)
            return
        ops = ContentStream(contents, reader).operations
    except Exception:  # noqa: BLE001 - a damaged stream: nothing more from this page
        return
    xobjects = (resources.get("/XObject") or {}) if hasattr(resources, "get") else {}
    gstates = (resources.get("/ExtGState") or {}) if hasattr(resources, "get") else {}
    try:
        xobjects, gstates = xobjects.get_object(), gstates.get_object()
    except AttributeError:
        pass
    st = start.copy() if start is not None else _PageState()
    stack: list[_PageState] = []
    path: list[tuple[float, float]] = []
    subpaths: list[list[tuple[float, float]]] = []  # closed by "m" / "re"
    clipping = False  # a W / W* waits for the path's end
    painting = {b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*"}
    width = _num(box[2]) - _num(box[0])
    height = _num(box[3]) - _num(box[1])
    for n, (args, op) in enumerate(ops):
        if n >= MAX_OPS_PER_PAGE or col.ops >= MAX_OPS_TOTAL:
            break
        col.ops += 1
        if n % 2000 == 0:
            budget.check()
        if op == b"q":
            stack.append(st.copy())
        elif op == b"Q":
            if stack:
                st = stack.pop()
        elif op == b"cm" and len(args) == 6:
            st.ctm = _mul(tuple(_num(a) for a in args), st.ctm)
        elif op in (b"g", b"rg", b"k"):
            st.fill, st.fill_set = _rgb(op, args), True
            st.fill_n = {b"g": 1, b"rg": 3, b"k": 4}[op]
        elif op in (b"G", b"RG", b"K"):
            st.stroke, st.stroke_set = _rgb(op.lower(), args), True
            st.stroke_n = {b"G": 1, b"RG": 3, b"K": 4}[op]
        elif op == b"cs" and args:
            st.fill_n = _components(args[0], resources)
            st.fill, st.fill_set = ((0.0, 0.0, 0.0) if st.fill_n else None), True
        elif op == b"CS" and args:
            st.stroke_n = _components(args[0], resources)
            st.stroke, st.stroke_set = ((0.0, 0.0, 0.0) if st.stroke_n else None), True
        elif op in (b"sc", b"scn"):
            # Only in a gray / RGB / CMYK space are the values a colour: a
            # spot colour's "1" is its full tint (the darkest), not white.
            st.fill, st.fill_set = (_sc(st.fill_n, args) if st.fill_n else None), True
        elif op in (b"SC", b"SCN"):
            st.stroke, st.stroke_set = (_sc(st.stroke_n, args) if st.stroke_n else None), True
        elif op == b"re" and len(args) == 4:
            x, y, w, h = (_num(a) for a in args)
            if path:
                subpaths.append(path)
            subpaths.append([(x, y), (x + w, y), (x, y + h), (x + w, y + h)])
            path = []
        elif op == b"m" and len(args) == 2:
            if path:
                subpaths.append(path)
            path = [(_num(args[0]), _num(args[1]))]
        elif op == b"l" and len(args) == 2:
            path.append((_num(args[0]), _num(args[1])))
        elif op in (b"c", b"v", b"y") and len(args) >= 4:
            vals = [_num(a) for a in args]
            path += list(zip(vals[0::2], vals[1::2]))
        elif op in (b"W", b"W*"):
            clipping = True
        elif op in painting or op in (b"S", b"s", b"n"):
            shapes = (subpaths + [path] if path else subpaths)[:200]
            if op in painting:
                light = st.fill_set and _light(st.fill)
                _paint(col, number, [_clip(_box(sp, st.ctm), st.clip) for sp in shapes],
                       op.endswith(b"*"), light)
            if clipping:
                st.clip = _clip(_box([pt for sp in shapes for pt in sp], st.ctm), st.clip) \
                    or (0.0, 0.0, 0.0, 0.0)
                clipping = False
            path, subpaths = [], []
        elif op == b"sh":
            # A shading fills the clip (the page when there is none).
            _paint(col, number, [st.clip or (-1e9, -1e9, 1e9, 1e9)], False, False)
        elif op == b"gs" and args:
            try:
                gs = gstates[args[0]].get_object()
                st.alpha = min(_num(gs.get("/ca", 1), 1), _num(gs.get("/CA", 1), 1))
            except Exception:  # noqa: BLE001 - an unknown state: no change
                pass
        elif op == b"BT":
            st.tm = st.tlm = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
        elif op == b"Tf" and len(args) == 2:
            st.size = _num(args[1])
        elif op == b"Tr" and args:
            st.render = int(_num(args[0]))
        elif op == b"Tc" and args:
            col.char_spacing[round(_num(args[0]), 3)] += 1
        elif op == b"Tw" and args:
            col.word_spacing[round(_num(args[0]), 3)] += 1
        elif op == b"TL" and args:
            st.leading = _num(args[0])
        elif op == b"Tm" and len(args) == 6:
            st.tm = st.tlm = tuple(_num(a) for a in args)
        elif op in (b"Td", b"TD") and len(args) == 2:
            tx, ty = _num(args[0]), _num(args[1])
            if op == b"TD":
                st.leading = -ty
            st.tm = st.tlm = _mul((1, 0, 0, 1, tx, ty), st.tlm)
        elif op == b"T*":
            st.tm = st.tlm = _mul((1, 0, 0, 1, 0, -st.leading), st.tlm)
        elif op in _TEXT_OPS:
            if op in (b"'", b'"'):
                st.tm = st.tlm = _mul((1, 0, 0, 1, 0, -st.leading), st.tlm)
            parts = args[-1] if op == b"TJ" and args else (args[-1] if args else b"")
            raw = b""
            if op == b"TJ" and isinstance(parts, list):
                for item in parts:
                    if isinstance(item, (bytes, str)):
                        raw += item if isinstance(item, bytes) else item.encode("latin-1", "replace")
                    else:
                        col.kerning[round(_num(item), 1)] += 1
            else:
                raw = parts if isinstance(parts, bytes) else (
                    parts.encode("latin-1", "replace") if isinstance(parts, str) else b"")
            raw = bytes(getattr(raw, "original_bytes", raw))
            if not raw.strip():
                continue
            m = _mul(st.tm, st.ctm)
            scale = (abs(m[0] * m[3] - m[1] * m[2])) ** 0.5
            size = abs(st.size) * scale
            marks = set()
            if st.alpha < 0.999:
                marks.add("transparent")
            text = _text_of(raw)
            key = raw[:200]
            angle = _angle(m)
            col.text_pages[key].add(number)
            col.text_marked[key] |= marks
            col.text_angles[key].setdefault(number, angle)
            col.page_angles[number][angle] += len(raw)
            col.text_size[key] = max(col.text_size[key], size)
            x, y = m[4] - _num(box[0]), m[5] - _num(box[1])
            if st.render == 3:
                col.hidden[("invisible", number)].append(text)
            elif _white_text(st) and _hidden_white(m[4], m[5], col.areas[number]):
                col.hidden[("white", number)].append(text)
            if 0 < size < 1.0:
                col.hidden[("tiny", number)].append(text)
            if x < -36 or y < -36 or x > width + 36 or y > height + 36:
                col.hidden[("offpage", number)].append(text)
        elif op == b"Do" and args:
            try:
                ref = xobjects.raw_get(args[0]) if hasattr(xobjects, "raw_get") else None
                xobj = xobjects[args[0]].get_object()
            except Exception:  # noqa: BLE001
                continue
            idnum = getattr(ref, "idnum", None) or id(xobj)
            col.xobj_pages[idnum].add(number)
            marks = set()
            if st.alpha < 0.999:
                marks.add("transparent")
            if abs(st.ctm[1]) > 1e-3 or abs(st.ctm[2]) > 1e-3:
                marks.add("rotated")
            piece = xobj.get("/PieceInfo")
            if piece is not None:
                try:
                    private = piece.get_object().get("/ADBE_CompoundType", {}).get_object().get("/Private")
                    if private:
                        marks.add(f"acrobat:{str(private).lstrip('/')}")
                except Exception:  # noqa: BLE001
                    pass
            if xobj.get("/Subtype") == "/Image":
                col.image_pages.add(number)
                _paint(col, number, [_clip(_box([(0, 0), (1, 0), (0, 1), (1, 1)], st.ctm),
                                           st.clip)], False, False)
            col.xobj_marked[idnum] |= marks
            if xobj.get("/Subtype") == "/Form" and depth < 3 \
                    and (idnum, number) not in col.forms_read:
                col.forms_read.add((idnum, number))
                _interpret(reader, xobj, number, box, col, budget, depth + 1,
                           xobj.get("/Resources") or resources, st)


def _pages_text(pages) -> str:
    pages = sorted(pages)
    shown = ", ".join(map(str, pages[:12]))
    return shown + (f" and {len(pages) - 12} more" if len(pages) > 12 else "")


def _hidden_findings(col: _Collect, report: M.FileReport) -> None:
    """One finding per kind of hidden text for the whole file, with the
    pages it is on (white text: only where nothing coloured is behind it)."""
    titles = {
        "invisible": ("pdf.invisible_text", "Invisible text (render mode 3)", M.MEDIUM, 0.6),
        "white": ("pdf.white_text", "White text on a white background", M.LOW, 0.4),
        "tiny": ("pdf.tiny_text", "Tiny text (below 1 pt)", M.MEDIUM, 0.6),
        "offpage": ("pdf.offpage_text", "Text placed outside the page", M.MEDIUM, 0.7),
    }
    groups: dict[tuple[str, bool], dict[int, list[str]]] = defaultdict(dict)
    for (what, page), texts in col.hidden.items():
        ocr = what == "invisible" and page in col.image_pages
        groups[(what, ocr)][page] = texts
    for (what, ocr), by_page in sorted(groups.items()):
        kind, title, sev, conf = titles[what]
        if ocr:
            title += " - probably an OCR layer over a scan"
            sev, conf = M.INFO, 0.3
        runs = [t for page in sorted(by_page) for t in by_page[page]]
        report.add(M.Finding(
            M.TRACKING, kind, title + f" ({len(by_page)} page(s))", severity=sev,
            confidence=conf,
            evidence=f"{len(runs)} run(s) on page(s) {_pages_text(by_page)}: "
            + " | ".join(runs[:5]),
            location={"page": min(by_page)}, heuristic=what != "invisible",
            detector="pdf-content"))


def _square(angle: int) -> bool:
    """Whether *angle* is within 10 degrees of a multiple of 90."""
    return min(angle % 90, 90 - angle % 90) <= 10


def _dominant(col: _Collect, page: int) -> int:
    """The page's upright direction: the direction most of its text runs in
    among the square ones (0, 90, 180, 270 - a landscape page drawn turned);
    a diagonal direction never is one, however much text runs in it (a
    watermark over a scan, a tiled watermark), and with no square text 0."""
    angles = col.page_angles.get(page)
    square = [(n, a) for a, n in (angles or {}).items() if _square(a)]
    return max(square)[1] if square else 0


def _turned(col: _Collect, key: bytes) -> set[int]:
    """The angles (degrees from the page's upright direction, see
    :func:`_dominant`) at which *key* is drawn - 0 for text that runs like
    the rest of its page (a landscape page drawn turned, a running header).
    A diagonal is always turned; the page's own text only decides which
    square direction is upright."""
    out = set()
    for page, angle in col.text_angles.get(key, {}).items():
        diff = (angle - _dominant(col, page)) % 360
        out.add(0 if min(diff, 360 - diff) <= 10 else diff)
    return out


def _diagonal(angles: set[int]) -> bool:
    return any(20 <= a % 90 <= 70 for a in angles if a)


def _repetition_findings(col: _Collect, pages: int, report: M.FileReport, total: int = 0,
                         decoded: dict | None = None) -> None:
    """Text and pictures on (almost) every page. Ordinary running headers
    and footers make one summary finding (info); text drawn turned against
    the page's own text or transparent is rated by how much it looks like a
    watermark: high only when it is both, large and diagonal more than
    either alone. *decoded*: per page the text pypdf extracted, for
    evidence that is not glyph codes."""
    need = max(2, int(pages * 0.8 + 0.5))
    of = f"{pages} pages" + (" read" if total > pages else "")
    plain: list[tuple[bytes, set]] = []
    marked_texts: list[str] = []
    for key, on in col.text_pages.items():
        marks = set(col.text_marked.get(key, set()))
        text = _text_of(key)
        if len(text.strip()) < 3 or text.strip().isdigit():
            continue
        turned = {a for a in _turned(col, key) if a}
        if turned:
            marks.add("rotated")
        transparent = "transparent" in marks
        if not turned and not transparent:
            if len(on) >= need:
                plain.append((key, on))
            continue
        large = col.text_size.get(key, 0.0) >= 24
        if turned and transparent:
            sev, conf, what = M.HIGH, 0.8, "Watermark-like text"
        elif turned and _diagonal(turned) and large:
            sev, conf, what = M.MEDIUM, 0.6, "Watermark-like text"
        elif transparent and large:
            # Upright: a faded heading is as likely as a watermark.
            sev, conf, what = M.MEDIUM, 0.5, "Large semi-transparent text"
        elif len(on) >= need:
            sev, conf, what = M.LOW, 0.4, "Turned or transparent text on most pages"
        else:
            continue
        evidence = text if not text.startswith("<") else _decoded_sample(decoded, min(on)) or text
        marked_texts.append(" ".join(text.split()))
        report.add(M.Finding(
            M.OVERLAY, "pdf.repeated_text",
            f"{what} ({', '.join(sorted(marks))}; {len(on)} of {of})",
            severity=sev, confidence=conf, evidence=evidence, location={"page": min(on)},
            heuristic=True, detector="pdf-content"))
    if plain:
        lines = [line for line in (_repeated_lines(decoded, need) if decoded else [])
                 if not any(line in m or m in line for m in marked_texts)]
        if not lines:
            lines = [_text_of(k) for k, _on in plain if not _text_of(k).startswith("<")]
        first = min(min(on) for _k, on in plain)
        most = max(len(on) for _k, on in plain)
        report.add(M.Finding(
            M.OVERLAY, "pdf.repeated_text",
            f"The same text on most pages – headers or footers ({len(plain)} text(s), up to "
            f"{most} of {of})",
            severity=M.INFO, confidence=0.3,
            evidence=" | ".join(lines[:6]) or f"{len(plain)} repeated text run(s)",
            location={"page": first}, heuristic=True, detector="pdf-content"))
    for idnum, on in col.xobj_pages.items():
        marks = col.xobj_marked.get(idnum, set())
        acrobat = sorted(m for m in marks if m.startswith("acrobat:"))
        if acrobat:
            report.add(M.Finding(
                M.OVERLAY, "pdf.acrobat_artifact",
                f"Acrobat {acrobat[0].split(':', 1)[1]} object",
                severity=M.HIGH if "Watermark" in acrobat[0] else M.LOW, confidence=0.95,
                evidence=f"object {idnum}, drawn on {len(on)} of {pages} pages",
                location={"page": min(on)}, detector="pdf-content"))
        elif len(on) >= need:
            marked = bool(marks & {"rotated", "transparent"})
            report.add(M.Finding(
                M.OVERLAY, "pdf.repeated_xobject",
                f"The same picture or form on {len(on)} of {pages} pages"
                + (f" ({', '.join(sorted(marks))})" if marks else ""),
                severity=M.MEDIUM if marked else M.LOW, confidence=0.6 if marked else 0.3,
                evidence=f"object {idnum}", location={"page": min(on)}, heuristic=True,
                detector="pdf-content"))


def _decoded_sample(decoded: dict | None, page: int) -> str:
    if not decoded or page not in decoded:
        return ""
    return " ".join(decoded[page].split())[:160]


def _repeated_lines(decoded: dict, need: int) -> list[str]:
    """Lines of extracted text found on at least *need* pages."""
    counts: Counter = Counter()
    for text in decoded.values():
        counts.update({" ".join(line.split()) for line in text.splitlines()
                       if len(line.strip()) >= 3})
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:20]
    return [line for line, n in ranked if n >= need]  # ties by text: the same every run


def _two_valued(counter: Counter, minimum: int, max_gap: float) -> tuple | None:
    total = sum(counter.values())
    if total < minimum:
        return None
    (a, na), (b, nb) = (counter.most_common(2) + [(None, 0)])[:2]
    if b is None or a == b:
        return None
    share = (na + nb) / total
    if share < 0.9 or min(na, nb) < total * 0.15 or abs(a - b) > max_gap:
        return None
    return a, b, na, nb, total


def _spacing_findings(col: _Collect, report: M.FileReport) -> None:
    for counter, what, minimum, gap in ((col.kerning, "TJ adjustments", 64, 30.0),
                                        (col.word_spacing, "word spacing (Tw)", 32, 1.0),
                                        (col.char_spacing, "character spacing (Tc)", 32, 0.5)):
        hit = _two_valued(counter, minimum, gap)
        if hit is None:
            continue
        a, b, na, nb, total = hit
        report.add(M.Finding(
            M.TRACKING, "pdf.spacing_pattern",
            f"Spacing takes two close values ({what}) - may encode bits",
            severity=M.MEDIUM, confidence=0.4,
            evidence=f"{a} × {na}, {b} × {nb} of {total}",
            heuristic=True, detector="pdf-spacing"))


def _node_id(ref) -> object:
    idnum = getattr(ref, "idnum", None)
    return ("ref", idnum, getattr(ref, "generation", 0)) if idnum is not None else ("obj", id(ref))


def _attachments(reader, root, report: M.FileReport, budget: Budget | None = None) -> None:
    files = []
    try:
        names = root.get("/Names")
        tree = names.get_object().get("/EmbeddedFiles") if names is not None else None
        raw = names.get_object().raw_get("/EmbeddedFiles") if tree is not None else None
        stack = [(raw, tree.get_object())] if tree is not None else []
        # A name tree is a tree: a node seen before (a /Kids cycle) is skipped.
        seen: set = set()
        while stack and len(files) < 200 and len(seen) < MAX_NAME_TREE_NODES:
            ref, node = stack.pop()
            key = _node_id(ref)
            if key in seen:
                continue
            seen.add(key)
            if budget is not None:
                budget.check()
            for kid in list(node.get("/Kids", []) or [])[:MAX_NAME_TREE_NODES]:
                stack.append((kid, kid.get_object()))
            arr = node.get("/Names", []) or []
            for i in range(1, len(arr), 2):
                files.append(arr[i].get_object())
    except Exception:  # noqa: BLE001 - a damaged name tree
        pass
    try:
        for spec in root.get("/AF", []) or []:
            files.append(spec.get_object())
    except Exception:  # noqa: BLE001
        pass
    seen = set()
    for spec in files:
        try:
            name = str(spec.get("/UF") or spec.get("/F") or "?")
            relation = str(spec.get("/AFRelationship", ""))
            ef = spec.get("/EF")
            stream = ef.get_object().get("/F").get_object() if ef is not None else None
            subtype = str(stream.get("/Subtype", "")) if stream is not None else ""
        except Exception:  # noqa: BLE001
            continue
        if (name, relation) in seen:
            continue
        seen.add((name, relation))
        is_c2pa = "C2PA" in relation or "c2pa" in subtype.lower() or name.lower().endswith(".c2pa")
        if is_c2pa and stream is not None:
            try:
                data = stream.get_data()[: C.MAX_STORE]
                first = len(report.findings)
                IM._c2pa(report, data, 0, {"part": f"attachment {name}"}, "c2pa")
                for finding in report.findings[first:]:
                    finding.removable = False  # attachments stay in the cleaned copy
            except Exception as exc:  # noqa: BLE001
                report.skipped.append(f"C2PA attachment {name}: {type(exc).__name__}")
            continue
        report.add(M.Finding(
            M.TRACKING, "pdf.attachment", "Attached file (can carry anything)",
            severity=M.LOW, confidence=0.5, evidence=f"{name} {subtype}".strip(),
            location={"part": "attachments"}, detector="pdf"))


def _beacons(root, reader, report: M.FileReport) -> None:
    hits = []

    def look(obj, where: str, depth: int = 0) -> None:
        if obj is None or depth > 4 or len(hits) > 10:
            return
        try:
            obj = obj.get_object()
        except AttributeError:
            pass
        if hasattr(obj, "get"):
            kind = str(obj.get("/S", ""))
            if kind in ("/URI", "/SubmitForm", "/JavaScript", "/Launch", "/GoToR", "/ImportData"):
                detail = obj.get("/URI") or obj.get("/F") or ""
                if kind == "/JavaScript":
                    detail = "script"
                hits.append(f"{where}: {kind.lstrip('/')} {M.excerpt(detail, 100)}")
            for key in ("/Next",):
                look(obj.get(key), where, depth + 1)
            if where.endswith("AA"):
                for value in list(obj.values())[:20]:
                    look(value, where, depth + 1)
        elif isinstance(obj, list):
            for item in obj[:20]:
                look(item, where, depth + 1)

    look(root.get("/OpenAction"), "OpenAction")
    look(root.get("/AA"), "document AA")
    for n, page in enumerate(reader.pages[:50]):
        look(page.get("/AA"), f"page {n + 1} AA")
    for hit in hits:
        report.add(M.Finding(
            M.TRACKING, "pdf.open_action",
            "Action that runs or contacts a server when the PDF is opened",
            severity=M.HIGH if "URI" in hit or "Submit" in hit or "JavaScript" in hit else M.MEDIUM,
            confidence=0.8, evidence=hit, detector="pdf"))


def _raw(path: str, size: int, report: M.FileReport) -> None:
    """What the bytes show without pypdf (uncompressed parts only)."""
    with open(path, "rb") as fh:
        data = fh.read(min(size, 64 * 1024**2))
    for m in re.finditer(rb"/Subtype\s*/Watermark", data):
        report.add(M.Finding(M.OVERLAY, "pdf.watermark_annotation", "Watermark annotation",
                             severity=M.HIGH, confidence=0.8, evidence="/Subtype /Watermark",
                             location={"offset": m.start()}, detector="pdf-raw"))
        break
    fields = MF._Fields()
    MF._xmp_scan(data, fields)
    FC.classify(fields, report, "metadata")
    for offset in C.scan_raw(data):
        IM._c2pa(report, data[offset:offset + C.MAX_STORE], offset, {}, "c2pa")


def _tail(path: str, size: int, report: M.FileReport) -> None:
    with open(path, "rb") as fh:
        fh.seek(max(0, size - TAIL_BYTES))
        tail = fh.read()
    base = max(0, size - TAIL_BYTES)
    end = tail.rfind(b"%%EOF")
    if end >= 0:
        IM.appended(report, tail, end + 5, "PDF", "pdf")
        if report.findings and report.findings[-1].kind == "appended.data":
            report.findings[-1].location["offset"] = base + end + 5


def scan(path: str, size: int, report: M.FileReport, budget: Budget, options: dict) -> None:
    report.analysed.append("pdf")
    isolate(report, "pdf-tail", budget, lambda _b: _tail(path, size, report))
    if not MF.have_pypdf():
        report.skipped.append("PDF structure and content: needs pypdf (axross[metadata]); "
                              "only the raw bytes were searched")
        isolate(report, "pdf-raw", budget, lambda _b: _raw(path, size, report))
        return
    from pypdf import PdfReader

    opened: list = []

    def structure(_sub: Budget) -> None:
        reader = PdfReader(path, strict=False)
        if reader.is_encrypted:
            try:
                ok = reader.decrypt("")
            except Exception:  # noqa: BLE001
                ok = 0
            if not ok:
                report.skipped.append("encrypted PDF: only its unencrypted parts were read")
                return
        opened.append((reader, reader.trailer["/Root"].get_object()))

    isolate(report, "pdf-structure", budget, structure)
    if not opened:
        isolate(report, "pdf-raw", budget, lambda _b: _raw(path, size, report))
        return
    reader, root = opened[0]
    # Every detector on its own (limits.isolate): a cyclic name tree or a
    # stream pypdf chokes on costs that detector, not the others' findings.
    isolate(report, "metadata", budget, lambda _b: _metadata(path, report))
    isolate(report, "pdf-ids", budget, lambda _b: _trailer_id(reader, report))
    isolate(report, "pdf-layers", budget, lambda _b: _layers(reader, root, report))
    isolate(report, "pdf-attachments", budget, lambda sub: _attachments(reader, root, report, sub))
    isolate(report, "pdf-actions", budget, lambda _b: _beacons(root, reader, report))
    isolate(report, "pdf-form", budget, lambda _b: _form_values(root, report))
    col = _Collect()
    pages = [0]

    def content(sub: Budget) -> None:
        for n, page in enumerate(reader.pages):
            if n >= MAX_PDF_PAGES:
                report.skipped.append(f"pages after {MAX_PDF_PAGES} were not read")
                report.truncated = True
                break
            sub.check()
            pages[0] += 1
            _annotations(reader, page, n, col)
            box = page.mediabox
            _interpret(reader, page, n + 1, (box.left, box.bottom, box.right, box.top), col, sub)

    if isolate(report, "pdf-content", budget, content):
        report.analysed.append("pdf-content")
    isolate(report, "pdf-annotations", budget, lambda _b: _annotation_findings(col, report))
    if col.oversized:
        report.skipped.append(f"content streams over {MAX_CONTENT_BYTES // 1024**2} MiB were "
                              f"not read (pages {', '.join(map(str, sorted(col.oversized)[:10]))})")

    decoded: dict[int, str] = {}

    def text(sub: Budget) -> None:
        for n, page in enumerate(reader.pages[:MAX_PDF_TEXT_PAGES]):
            sub.check()
            try:
                found = page.extract_text() or ""
            except Exception:  # noqa: BLE001
                continue
            decoded[n + 1] = found[:20000]
            # No trailing-whitespace check: pypdf's extraction adds blanks.
            for finding in T.text_findings(found, {"page": n + 1}, "pdf-text",
                                           trailing=False):
                report.add(finding)

    if isolate(report, "pdf-text", budget, text):
        report.analysed.append("pdf-text")
    try:
        total = len(reader.pages)
    except Exception:  # noqa: BLE001
        total = pages[0]

    def content_findings(_sub: Budget) -> None:  # also from the pages read before a stop
        _hidden_findings(col, report)
        _repetition_findings(col, pages[0], report, total, decoded)
        _spacing_findings(col, report)

    isolate(report, "pdf-content-findings", budget, content_findings)


def _metadata(path: str, report: M.FileReport) -> None:
    fields, error, truncated = MF._pdf_fields_pypdf(path)
    if error:
        report.skipped.append(f"metadata: {error}")
    if truncated:
        report.truncated = True
    adjusted = []
    for f in fields:
        if f.group == "PDF Info" and f.name not in STANDARD_INFO:
            f = MF.Field("PDF Info custom", f.name, f.value, f.removable)
        if f.group == "PDF" and f.name == "saved revisions":
            report.add(M.Finding(
                M.TRACKING, "pdf.revisions",
                "Earlier saved revisions (they can hold removed content)",
                severity=M.LOW, confidence=0.7, evidence=f.value, removable=True,
                detector="pdf"))
        adjusted.append(f)
    FC.classify(adjusted, report, "metadata")


def _trailer_id(reader, report: M.FileReport) -> None:
    ids = reader.trailer.get("/ID")
    if not ids:
        return
    values = [bytes(getattr(v, "original_bytes", b"") or v.get_object()) for v in ids][:2]
    report.add(M.Finding(
        M.TRACKING, "pdf.trailer_id", "Document ID in the trailer (/ID)",
        severity=M.LOW, confidence=0.5,
        evidence=" / ".join(v.hex() for v in values)
        + (" (the two differ: the file was changed after creation)"
           if len(values) == 2 and values[0] != values[1] else ""),
        location={"part": "trailer"}, removable=True, detector="pdf"))


def _layers(reader, root, report: M.FileReport) -> None:
    ocprops = root.get("/OCProperties")
    ocgs = ocprops.get_object().get("/OCGs", []) if ocprops is not None else []
    for ref in list(ocgs)[:500]:
        name = str(ref.get_object().get("/Name", ""))[:2000]
        if WATERMARK_NAMES.search(name):
            off = _offset(reader, ref)
            report.add(M.Finding(
                M.OVERLAY, "pdf.watermark_layer", "Layer (optional content) named like a watermark",
                severity=M.HIGH, confidence=0.85, evidence=name,
                location={"offset": off} if off else {}, detector="pdf"))


#: Annotations whose /T is not an author (a form field's name, a link).
_NO_AUTHOR = {"/Widget", "/Link"}


def annotation_authors(page) -> list[str]:
    """The authors (/T) of the page's markup annotations (notes, highlights)."""
    out: list[str] = []
    for annot in (page.get("/Annots") or [])[:500]:
        try:
            obj = annot.get_object()
            if str(obj.get("/Subtype", "")) in _NO_AUTHOR:
                continue
            author = obj.get("/T")
        except Exception:  # noqa: BLE001
            continue
        if author is not None:
            name = M.excerpt(author, 120)
            if name and name not in out:
                out.append(name)
    return out


def _form_values(root, report: M.FileReport) -> None:
    """Values filled into the form (/AcroForm fields with a /V): content, so
    a cleaned copy keeps them - reported so they are not overlooked."""
    form = root.get("/AcroForm")
    if form is None:
        return
    stack = [(f, "") for f in list(form.get_object().get("/Fields") or [])[:2000]]
    values: list[str] = []
    seen: set = set()
    while stack and len(seen) < 5000:
        ref, prefix = stack.pop()
        key = _node_id(ref)
        if key in seen:
            continue
        seen.add(key)
        try:
            field = ref.get_object()
            name = prefix + M.excerpt(field.get("/T") or "", 80)
            for kid in list(field.get("/Kids") or [])[:500]:
                stack.append((kid, name + "."))
            value = field.get("/V")
        except Exception:  # noqa: BLE001
            continue
        if value is None or isinstance(value, (list, dict)):
            continue
        text = M.excerpt(value, 120)
        if text and text.lstrip("/") not in ("Off", "") and len(values) < 50:
            values.append(f"{name or '?'} = {text}")
    if values:
        unique = any(T.unique_strings(v) for v in values)
        report.add(M.Finding(
            M.TRACKING, "pdf.form_value",
            "Filled-in form fields (the values stay in a cleaned copy: they are content)",
            severity=M.MEDIUM, confidence=0.7 if unique else 0.5,
            evidence=f"{len(values)} value(s): " + "; ".join(values[:6]),
            location={"part": "form"}, detector="pdf"))


def _annotations(reader, page, n: int, col: _Collect) -> None:
    for author in annotation_authors(page):
        col.authors[author].add(n + 1)
    try:
        if len(page.get("/Annots") or []) > 500:
            col.annots_cut.add(n + 1)
    except Exception:  # noqa: BLE001
        pass
    for annot in (page.get("/Annots") or [])[:500]:
        try:
            obj = annot.get_object()
        except Exception:  # noqa: BLE001
            continue
        if obj.get("/Subtype") == "/Watermark":
            text = M.excerpt(obj.get("/Contents") or obj.get("/NM") or "/Watermark")
            col.wm_annots[text].add(n + 1)
            off = _offset(reader, annot)
            if off and text not in col.wm_offset:
                col.wm_offset[text] = off


def _annotation_findings(col: _Collect, report: M.FileReport) -> None:
    """One finding for the authors of all pages and one per watermark
    annotation text, each with its pages (a 500-page reviewed PDF is one
    finding, so it cannot use up the finding limit)."""
    if col.annots_cut:
        report.skipped.append(f"annotations after the 500th of a page were not read (page(s) "
                              f"{_pages_text(col.annots_cut)})")
        report.truncated = True
    if col.authors:
        pages = set().union(*col.authors.values())
        names = sorted(col.authors, key=lambda a: (min(col.authors[a]), a))
        report.add(M.Finding(
            M.TRACKING, "pdf.annotation_author",
            f"Names of annotation (comment) authors ({len(pages)} page(s))",
            severity=M.MEDIUM, confidence=0.9,
            evidence="; ".join(f"{a} (page(s) {_pages_text(col.authors[a])})" for a in names[:8])
            + (f"; and {len(names) - 8} more" if len(names) > 8 else ""),
            location={"page": min(pages)}, removable=True, detector="pdf"))
    for text in sorted(col.wm_annots, key=lambda t: (min(col.wm_annots[t]), t)):
        on = col.wm_annots[text]
        loc = {"page": min(on)}
        if text in col.wm_offset:
            loc["offset"] = col.wm_offset[text]
        report.add(M.Finding(
            M.OVERLAY, "pdf.watermark_annotation",
            f"Watermark annotation ({len(on)} page(s))", severity=M.HIGH, confidence=1.0,
            evidence=f"{text} - page(s) {_pages_text(on)}", location=loc, detector="pdf"))
