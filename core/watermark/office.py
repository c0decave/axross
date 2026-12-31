"""Watermark Spy for Office files: DOCX / XLSX / PPTX and ODT / ODS / ODP (no Qt).

Metadata through core.metadata_formats.office_fields; then the parts
themselves, streamed (no DTD, no entities, bounded): watermark shapes in
headers, Word revision IDs (rsid) and document IDs, hidden / white / tiny
text, hidden sheets and slides, invisible Unicode and spacing patterns in
the text. Nothing in the file is run.
"""

from __future__ import annotations

import html
import io
import re
import urllib.parse
import zipfile
import zlib

from core import metadata_formats as MF
from core.watermark import fields as FC
from core.watermark import identities as ID
from core.watermark import model as M
from core.watermark import textscan as T
from core.watermark.limits import (
    MAX_STREAM_XML,
    MAX_TEXT_CHARS,
    MAX_ZIP_RATIO,
    Budget,
    isolate,
)

_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
W_NS = _W.encode()
W14_NS = b"http://schemas.microsoft.com/office/word/2010/wordml"
W15_NS = b"http://schemas.microsoft.com/office/word/2012/wordml"
#: One tag (start, end or empty), at most 64 KiB: stops at the next "<", so a
#: part full of unclosed tags is still walked in linear time.
_TAG = re.compile(rb"<[^<>]{0,65536}>")
_XMLNS = re.compile(rb'xmlns:([A-Za-z_][\w.-]{0,63})\s*=\s*"([^"<>]{0,512})"')
_WATERMARK_SHAPES = (b"PowerPlusWaterMarkObject", b"WordPictureWatermark")
_ODF_HIDDEN = {"hidden-text", "hidden-paragraph"}


class _Part:
    def __init__(self, name: str, data: bytes) -> None:
        self.name, self.data = name, data


def _read(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int = MAX_STREAM_XML) -> bytes:
    if info.compress_size and info.file_size / max(1, info.compress_size) > MAX_ZIP_RATIO \
            and info.file_size > 1024 * 1024:
        raise MF.FormatError(f"{info.filename}: compression ratio over {MAX_ZIP_RATIO} (a bomb?)")
    return MF._read_member(zf, info, limit)


def _prefixes(data: bytes, ns: bytes, default: bytes) -> list[bytes]:
    """The prefixes *data* binds to the namespace *ns* (*default* when it binds none)."""
    found = sorted({p for p, uri in _XMLNS.findall(data) if uri == ns})
    return found or [default]


class WordIds:
    """The prefixes a Word part uses for its own namespaces, and patterns
    for the revision IDs (``rsid*`` attributes, the ``rsids`` list) and the
    document IDs (``w14:docId`` / ``w15:docId``) under those prefixes - so
    a part that binds Word's namespace to another prefix is read the same."""

    def __init__(self, data: bytes) -> None:
        w = b"|".join(re.escape(p) for p in _prefixes(data, W_NS, b"w"))
        d = b"|".join(re.escape(p) for p in _prefixes(data, W14_NS, b"w14")
                      + _prefixes(data, W15_NS, b"w15"))
        self.rsid_attr = re.compile(rb'\s+(?:' + w + rb'):rsid[A-Za-z]*\s*=\s*"([0-9A-Fa-f]{8})"')
        self.docid = re.compile(rb"<((?:" + d + rb"):docId)\b")
        self.docid_val = re.compile(rb'\s(?:' + d + rb'):val\s*=\s*"([^"]{1,80})"')
        self.rsids_open = re.compile(rb"<(?:" + w + rb"):rsids[\s/>]")
        self.rsids_close = re.compile(rb"</(?:" + w + rb"):rsids\s*>")


def word_ids(data: bytes) -> tuple[set[bytes], list[tuple[bytes, bytes]]]:
    """``(rsid values, [(docId tag, value)])`` of the Word part *data*, read
    tag by tag (linear in the size of the part)."""
    ids = WordIds(data)
    rsids: set[bytes] = set()
    docids: list[tuple[bytes, bytes]] = []
    for m in _TAG.finditer(data):
        tag = m.group()
        if b"rsid" in tag:
            rsids.update(ids.rsid_attr.findall(tag))
        if b"docId" in tag:
            name = ids.docid.match(tag)
            value = ids.docid_val.search(tag) if name else None
            if value and len(docids) < 100:
                docids.append((name.group(1), value.group(1)))
    return rsids, docids


def strip_word_ids(data: bytes) -> bytes:
    """The Word part *data* without rsid attributes, the ``rsids`` list and
    the docId elements - changed only inside tags, never in the text."""
    ids = WordIds(data)
    out = []
    pos = 0
    skip_to = None  # inside <w:rsids>…</w:rsids>
    for m in _TAG.finditer(data):
        tag = m.group()
        if skip_to is not None:
            if ids.rsids_close.match(tag):
                skip_to, pos = None, m.end()
            continue
        if ids.rsids_open.match(tag):
            out.append(data[pos:m.start()])
            pos = m.end()
            if not tag.endswith(b"/>"):
                skip_to = True
            continue
        if b"docId" in tag and ids.docid.match(tag) and tag.endswith(b"/>"):
            out.append(data[pos:m.start()])
            pos = m.end()
            continue
        if b"rsid" in tag:
            new = ids.rsid_attr.sub(b"", tag)
            if new != tag:
                out.append(data[pos:m.start()])
                out.append(new)
                pos = m.end()
    if skip_to is not None:
        raise MF.FormatError("an unclosed rsids list")
    out.append(data[pos:])
    return b"".join(out)


def _iter(data: bytes):
    """``(event, element)`` of *data*, streamed; DTDs refused (also in UTF-16)."""
    if MF.has_dtd(data):
        raise MF.FormatError("XML with a DTD is refused")
    try:
        from defusedxml.ElementTree import iterparse  # type: ignore[import-not-found]
    except ImportError:
        from xml.etree.ElementTree import iterparse
    return iterparse(io.BytesIO(data), events=("start", "end"))


def _local(tag) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _attr(elem, local: str) -> str | None:
    for key, value in elem.attrib.items():
        if _local(key) == local:
            return value
    return None


class _Text:
    def __init__(self) -> None:
        self.parts: list[str] = []
        self.size = 0

    def add(self, text: str | None) -> None:
        if text and self.size < MAX_TEXT_CHARS:
            self.parts.append(text)
            self.size += len(text)

    def value(self) -> str:
        return "".join(self.parts)


def _word_part(part: _Part, report: M.FileReport, text: _Text, budget: Budget) -> None:
    hidden: dict[str, list[str]] = {"vanish": [], "white": [], "tiny": []}
    deleted: list[str] = []
    in_run = False
    props: set[str] = set()
    run_text: list[str] = []
    # What is behind the text: a shaded cell, paragraph or run, a highlight,
    # a page colour - white text over a dark fill is ordinary styling.
    open_tags: list[str] = []
    cells: list[bool] = []
    para_dark = page_dark = False
    for n, (event, elem) in enumerate(_iter(part.data)):
        if n % 20000 == 0:
            budget.check()
        tag = _local(elem.tag)
        if event == "start":
            open_tags.append(tag)
            if tag == "r":
                in_run, props, run_text = True, set(), []
            elif tag == "tc":
                cells.append(False)
            elif tag == "p":
                para_dark = False
            continue
        parent = open_tags[-2] if len(open_tags) >= 2 else ""
        if open_tags:
            open_tags.pop()
        if tag == "tc" and cells:
            cells.pop()
        elif tag == "shd" and _dark(_attr(elem, "fill")):
            if parent == "tcPr" and cells:
                cells[-1] = True
            elif parent == "pPr":
                para_dark = True
            elif parent == "rPr":
                props.add("background")
        elif tag == "highlight" and (_attr(elem, "val") or "none") != "none":
            props.add("background")
        elif tag == "background" and _dark(_attr(elem, "color")):
            page_dark = True
        if tag in ("vanish", "specVanish") and _attr(elem, "val") not in ("0", "false"):
            props.add("vanish")
        elif tag == "color" and (_attr(elem, "val") or "").upper() in ("FFFFFF", "FFFFFE"):
            props.add("white")
        elif tag == "sz":
            try:
                if int(_attr(elem, "val") or "99") <= 2:
                    props.add("tiny")
            except ValueError:
                pass
        elif tag in ("t", "delText", "instrText"):
            run_text.append(elem.text or "")
            text.add(elem.text)
            if tag == "delText" and (elem.text or "").strip() and len(deleted) < 1000:
                deleted.append(elem.text.strip())
        elif tag == "tab":
            text.add("\t")
        elif tag == "p":
            text.add("\n")
        elif tag == "r" and in_run:
            joined = "".join(run_text)
            if "background" in props or para_dark or page_dark or any(cells):
                props.discard("white")
            if joined.strip():
                for p in props:
                    hidden[p].append(joined)
            in_run = False
        if tag in ("p", "tbl", "body", "hdr", "ftr"):
            elem.clear()
    titles = {"vanish": ("office.hidden_text", "Hidden text (Word: hidden)", M.MEDIUM, 0.8),
              "white": ("office.white_text", "White text on a white background", M.LOW, 0.4),
              "tiny": ("office.tiny_text", "Tiny text (1 pt or less)", M.MEDIUM, 0.6)}
    for what, runs in hidden.items():
        if runs:
            kind, title, sev, conf = titles[what]
            report.add(M.Finding(
                M.TRACKING, kind, title, severity=sev, confidence=conf,
                evidence=f"{len(runs)} run(s): " + " | ".join(runs[:5]),
                location={"part": part.name}, heuristic=what != "vanish", detector="office"))
    if deleted:
        report.add(_deleted_finding(part.name, len(deleted), " | ".join(deleted[:5])))


def _deleted_finding(part: str, count: int, sample: str) -> M.Finding:
    return M.Finding(
        M.TRACKING, "office.deleted_text",
        "Deleted text still in the file (tracked changes): accepting all changes removes it",
        severity=M.MEDIUM, confidence=0.9,
        evidence=f"{count} deletion(s)" + (f": {sample}" if sample else ""),
        location={"part": part}, detector="office")


#: Parts whose names are comment authors (the rest of a "review" part: changes).
_COMMENT_PARTS = re.compile(r"(comments\w*\.xml|commentauthors\.xml|ppt/authors\.xml|"
                            r"xl/persons/|xl/threadedcomments/|ppt/comments/|xl/comments/)")
#: Content types of comment / comment-author parts.
_COMMENT_TYPES = re.compile(r"(comment|author)[\w.-]*\+xml\Z")
_PEOPLE_TYPES = re.compile(r"(people|person)[\w.-]*\+xml\Z")
#: A user's own folder in a saved-from path (C:\Users\you, /home/you, /Users/you).
_HOME = re.compile(r"(\\users\\|/users/|/home/|\\documents and settings\\)[^\\/]", re.I)


def identity_findings(name: str, data: bytes, report: M.FileReport, ctype: str = "") -> None:
    """Names and accounts of reviewers and commenters in the part *name*
    (of content type *ctype*), customXml data (SharePoint columns), Excel's
    saved-from folder and file-sharing user, Word's editing permissions:
    see core.watermark.identities."""
    kind = ID.kind_of(name, ctype)
    lower = name.lower()
    if kind == "custom":
        sharepoint, values = ID.custom_values(data)
        if not values:
            return
        people = ID.identity_values(values)
        emails = [v for _k, v in values if T.EMAIL_RE.search(v)]
        shown = people or values
        report.add(M.Finding(
            M.TRACKING, "office.custom_xml",
            "SharePoint / document library data (names, accounts)" if sharepoint
            else "Custom XML data part",
            severity=M.HIGH if people or emails else (M.MEDIUM if sharepoint else M.LOW),
            confidence=0.85 if people or emails else 0.5,
            evidence="; ".join(f"{k} = {v}" for k, v in shown[:6]),
            location={"part": name}, removable=sharepoint, detector="office"))
        return
    if kind != "review":
        return
    found = ID.scan_part(name, data, ctype)
    if not found:
        return
    if found.paths:
        home = any(_HOME.search(p) for p in found.paths)
        report.add(M.Finding(
            M.TRACKING, "office.saved_path",
            "Folder the file was saved in (Excel absPath)"
            + (" - names the user's own folder" if home else ""),
            severity=M.HIGH if home else M.MEDIUM, confidence=0.9,
            evidence="; ".join(found.paths[:4]), location={"part": name}, removable=True,
            detector="office"))
    if found.sharers:
        report.add(M.Finding(
            M.TRACKING, "office.file_sharing", "User name in the file-sharing settings (Excel)",
            severity=M.MEDIUM, confidence=0.9, evidence=", ".join(found.sharers[:8]),
            location={"part": name}, removable=True, detector="office"))
    if found.editors:
        report.add(M.Finding(
            M.TRACKING, "office.edit_permission",
            "Users allowed to edit parts of the document (Word: w:ed; kept in a cleaned copy, "
            "it is a permission)",
            severity=M.MEDIUM, confidence=0.85, evidence=", ".join(found.editors[:8]),
            location={"part": name}, detector="office"))
    names = ", ".join(found.authors[:8])
    if found.initials:
        names += (" " if names else "") + "(initials: " + ", ".join(found.initials[:8]) + ")"
    people = lower == "word/people.xml" or lower.startswith("xl/persons/") \
        or bool(ctype and _PEOPLE_TYPES.search(ctype))
    commented = bool(_COMMENT_PARTS.search(lower) or (ctype and _COMMENT_TYPES.search(ctype)))
    if people or found.accounts:
        report.add(M.Finding(
            M.TRACKING, "office.people", "Reviewer accounts and directory IDs",
            severity=M.HIGH, confidence=0.95,
            evidence="; ".join(found.accounts[:4]) + (f" ({names})" if names else ""),
            location={"part": name}, removable=True, detector="office"))
    elif found.authors or found.initials:
        shared = lower.startswith("xl/revisions/") or "usernames" in ctype \
            or "revisionheaders" in ctype
        report.add(M.Finding(
            M.TRACKING, "office.comment_author" if commented else "office.revision_author",
            "Names of comment authors" if commented
            else "Users of the shared workbook (Excel)" if shared
            else "Names of reviewers on tracked changes and comments",
            severity=M.MEDIUM, confidence=0.9, evidence=names,
            location={"part": name}, removable=True, detector="office"))
    if found.comments and (commented or "content.xml" in lower):
        report.add(M.Finding(
            M.TRACKING, "office.comments", "Comments (their text stays in a cleaned copy)",
            severity=M.LOW, confidence=0.9, evidence=f"{found.comments} comment(s)"
            + (" (Excel note texts often start with their author's name)"
               if ID.excel_comments(name, ctype) else ""),
            location={"part": name}, detector="office"))
    if found.deletions and not lower.startswith("word/"):
        report.add(_deleted_finding(name, found.deletions, ""))


#: A user's own folder in a web address (OneDrive for Business: /personal/<user>).
_PERSONAL_URL = re.compile(r"/personal/[^/]", re.I)
_WEB = re.compile(r"(https?|ftp|mailto|news|tel):", re.I)


def external_target(target: str) -> tuple[str, str] | None:
    """``(what, severity)`` of an external relationship target: "path" for a
    file path (``file:``, drive letter, UNC, absolute or relative), "web" for
    a web address; severity high when it names a user's own folder."""
    text = urllib.parse.unquote(target).strip()
    if not text:
        return None
    if _WEB.match(text):
        return "web", M.HIGH if _HOME.search(text) or _PERSONAL_URL.search(text) else M.LOW
    if _HOME.search(text):
        return "path", M.HIGH
    absolute = text.lower().startswith("file:") or bool(re.match(r"[A-Za-z]:[\\/]", text)) \
        or text.startswith(("\\\\", "//", "/"))
    return "path", M.MEDIUM if absolute else M.LOW


def external_findings(name: str, data: bytes, report: M.FileReport) -> None:
    """External targets (``TargetMode="External"``) of the ``.rels`` part
    *name*: Word's attached template (removed in a cleaned copy), linked
    files, workbooks and pictures (kept: removing them breaks the link).
    Hyperlinks to web addresses are content and not listed."""
    template: list[tuple[str, str]] = []
    links: list[tuple[str, str]] = []
    for rel in ID.relationships(data):
        if not rel.external:
            continue
        rated = external_target(rel.target)
        if rated is None or (rated[0] == "web" and rel.type == "hyperlink"
                             and rated[1] != M.HIGH):
            continue
        item = (f"{rel.type}: {urllib.parse.unquote(rel.target)}", rated[1])
        (template if rel.type == "attachedTemplate" else links).append(item)
    for items, kind, title, removable in (
            (template, "office.attached_template", "Path of the attached template (Word)", True),
            (links, "office.external_link",
             "Links to files outside the document (kept in a cleaned copy: removing them breaks "
             "the link)", False)):
        if not items:
            continue
        worst = max((sev for _t, sev in items), key=M.SEVERITIES.index)
        report.add(M.Finding(
            M.TRACKING, kind,
            title + (" - names the user's own folder" if worst == M.HIGH else ""),
            severity=worst, confidence=0.9 if worst == M.HIGH else 0.7,
            evidence="; ".join(dict.fromkeys(t for t, _s in items[:6]))
            + (f" and {len(items) - 6} more" if len(items) > 6 else ""),
            location={"part": name}, removable=removable, detector="office"))


#: Printer settings: Office's binary print setup (a Windows DEVMODE starts
#: with the printer's name) and OpenDocument's ``PrinterName`` setting.
_PRINTER_PART = re.compile(r"(^|/)printersettings/[^/]+\Z")
_ODF_PRINTER = re.compile(
    rb'(<config:config-item\s[^<>]{0,512}config:name="(PrinterName|PrinterSetup)"[^<>]{0,512}>)'
    rb"([^<]{0,1048576})(</config:config-item\s*>)")


def is_printer_settings(name: str, ctype: str = "") -> bool:
    return bool(_PRINTER_PART.search(name.lower())) or "printersettings" in ctype


def printer_name(data: bytes) -> str:
    """The printer named at the start of a Windows DEVMODE ("" when none)."""
    text = data[:64].decode("utf-16-le", "replace").split("\0", 1)[0].strip()
    if len(text) >= 2 and all(32 <= ord(c) < 0x250 for c in text):
        return text
    return ""


def odf_printer(data: bytes) -> str | None:
    """The ``PrinterName`` of an OpenDocument ``settings.xml`` (None: no
    printer setting; "" when only the binary setup is there)."""
    name = None
    for m in _ODF_PRINTER.finditer(data):
        value = html.unescape(m.group(3).decode("utf-8", "replace")).strip()
        if m.group(2) == b"PrinterName" and value:
            name = value
        elif value and name is None:
            name = ""
    return name


def strip_odf_printer(data: bytes) -> bytes:
    """*data* (``settings.xml``) with ``PrinterName`` and ``PrinterSetup`` emptied."""
    return _ODF_PRINTER.sub(lambda m: m.group(1) + m.group(4), data)


def _printer_finding(parts: list[str], names: list[str], report: M.FileReport) -> None:
    if not parts:
        return
    shown = list(dict.fromkeys(n for n in names if n))
    report.add(M.Finding(
        M.TRACKING, "office.printer_settings",
        "Printer settings (binary, may name a printer / computer)",
        severity=M.MEDIUM if shown else M.LOW, confidence=0.8 if shown else 0.5,
        evidence=(("printer: " + ", ".join(shown[:4]) + "; ") if shown else "")
        + ", ".join(dict.fromkeys(parts[:6])),
        location={"part": "printer settings"}, removable=True, detector="office"))


#: Embedded pictures read for their metadata (count, bytes each).
MAX_PICTURES = 200
MAX_PICTURE_BYTES = 64 * 1024**2


def picture_findings(name: str, data: bytes, report: M.FileReport) -> bool:
    """The identifying metadata of an embedded picture or thumbnail, as one
    finding, and its C2PA Content Credentials; False when it is not a
    picture Watermark Spy reads (SVG, EMF, WMF: not examined)."""
    if MF.sniff_image(data[:64]) is None:
        return False
    _picture_c2pa(name, data, report)
    fields, _error, _truncated = MF.image_fields(data)
    found = []
    for f in fields:
        found += [x for x in FC.classify_one(f) if x.severity != M.INFO]
    if not found:
        return True
    worst = max(found, key=lambda x: (x.rank, x.confidence))
    thumb = "thumbnail" in name.lower()
    report.add(M.Finding(
        M.TRACKING, "office.embedded_picture_metadata",
        ("Metadata in the document's thumbnail" if thumb else "Metadata in an embedded picture")
        + f" ({len(found)} item(s))",
        severity=worst.severity, confidence=worst.confidence,
        evidence="; ".join(dict.fromkeys(x.evidence for x in found[:8])),
        location={"part": name}, removable=True, detector="office"))
    return True


def _picture_c2pa(name: str, data: bytes, report: M.FileReport) -> None:
    """C2PA manifests in an embedded picture (JPEG APP11, PNG caBX, WebP,
    TIFF): their findings with the picture's part in front of the place."""
    from core.watermark import images as IM

    inner = M.FileReport(name, name)
    fmt = MF.sniff_image(data[:64])
    readers = {"jpeg": IM._jpeg, "png": IM._png, "webp": IM._webp, "tiff": IM._tiff}
    if fmt not in readers:
        return
    readers[fmt](data, inner)
    for f in inner.findings:
        if f.kind.startswith("c2pa."):
            f.location = {k: v for k, v in f.location.items() if k != "offset"}
            f.location["part"] = f"{name} {f.location.get('part', '')}".strip()
            report.add(f)


#: Parts with objects of their own that are not read: OLE objects, embedded
#: workbooks / documents, ActiveX, OpenDocument's "Object N" sub-documents.
_EMBEDDED = re.compile(r"(^|/)(embeddings|activex)/|^object \d+/|(^|/)objectreplacements/", re.I)


def _not_examined(names: list[str], report: M.FileReport) -> None:
    """One finding (above info) for embedded objects, pictures and every
    other part that is not read, so the result never reads "nothing
    identifying" over them."""
    if not names:
        return
    shown = list(dict.fromkeys(names))
    report.add(M.Finding(
        M.TRACKING, "office.embedded_object",
        f"Embedded objects and parts not examined ({len(shown)}) - they can carry names and "
        "metadata of their own",
        severity=M.LOW, confidence=0.5,
        evidence=", ".join(shown[:8]) + (f" and {len(shown) - 8} more" if len(shown) > 8 else ""),
        location={"part": "embedded objects"}, detector="office"))


def _object_name(name: str) -> str:
    """An embedded object's name for the report (an ODF sub-document: its folder)."""
    m = re.match(r"(object \d+)/", name, re.I)
    return m.group(1) if m else name


def _dark(colour: str | None) -> bool:
    """Whether a Word fill colour is something other than white / none."""
    value = (colour or "").strip().upper()
    return bool(value) and value not in ("AUTO", "FFFFFF", "FFFFFE", "NONE")


def _odf_part(part: _Part, report: M.FileReport, text: _Text, budget: Budget) -> None:
    hidden: list[str] = []
    hidden_styles: set[str] = set()
    current_style = None
    for n, (event, elem) in enumerate(_iter(part.data)):
        if n % 20000 == 0:
            budget.check()
        tag = _local(elem.tag)
        if event == "start":
            if tag == "style":
                current_style = _attr(elem, "name")
            continue
        if tag == "text-properties" and (_attr(elem, "display") or "") in ("none", "true") \
                and current_style:
            hidden_styles.add(current_style)
        elif tag in _ODF_HIDDEN:
            value = _attr(elem, "string-value") or "".join(elem.itertext())
            hidden.append(value or f"<{tag}>")
        elif tag in ("span", "p", "h") and _attr(elem, "style-name") in hidden_styles:
            hidden.append("".join(elem.itertext()))
        if tag in ("p", "h", "span", "s", "tab", "line-break"):
            if tag == "s":
                count = _attr(elem, "c") or "1"
                text.add(" " * (min(64, int(count)) if count.isascii() and count.isdigit()
                                else 1))
            elif tag in ("p", "h"):
                text.add((elem.text or "") + "\n")
            else:
                text.add(elem.text)
            text.add(elem.tail)
        if tag in ("p", "h", "table"):
            elem.clear()
    if hidden:
        report.add(M.Finding(
            M.TRACKING, "office.hidden_text", "Hidden text (OpenDocument)",
            severity=M.MEDIUM, confidence=0.8,
            evidence=f"{len(hidden)} item(s): " + " | ".join(h for h in hidden[:5] if h),
            location={"part": part.name}, detector="office"))


def _simple_text(part: _Part, text: _Text, budget: Budget, tags=("t",)) -> None:
    for n, (event, elem) in enumerate(_iter(part.data)):
        if n % 20000 == 0:
            budget.check()
        if event == "end" and _local(elem.tag) in tags:
            text.add(elem.text)
            text.add(" ")


def _tags(data: bytes, start: bytes):
    """The tags of *data* that begin with *start* (e.g. ``b"<sheet"``)."""
    for m in _TAG.finditer(data):
        tag = m.group()
        if tag.startswith(start) and tag[len(start):len(start) + 1] in (b" ", b"\t", b"\n",
                                                                         b"\r", b"/", b">"):
            yield tag


_SHEET_STATE = re.compile(rb'\sstate\s*=\s*"(hidden|veryHidden)"')
_SHEET_NAME = re.compile(rb'\sname\s*=\s*"([^"]{0,100})"')
_SLIDE_HIDDEN = re.compile(rb'\sshow\s*=\s*"(0|false)"')


def _ooxml_part(name: str, data: bytes, report: M.FileReport, text: _Text, rsids: set,
                budget: Budget) -> None:
    lower = name.lower()
    part = _Part(name, data)
    if lower.startswith("word/"):
        found, docids = word_ids(data)
        rsids.update(found)
    else:
        docids = []
    for marker in _WATERMARK_SHAPES:
        pos = data.find(marker)
        if pos >= 0:
            report.add(M.Finding(
                M.OVERLAY, "office.watermark_shape",
                "Watermark shape (Word / LibreOffice watermark)",
                severity=M.HIGH, confidence=0.95,
                evidence=M.excerpt(data[max(0, pos - 40):pos + 120]),
                location={"part": name}, detector="office"))
            break
    if lower.startswith("word/") and re.search(r"word/(document|header\d*|footer\d*|"
                                               r"footnotes|endnotes|comments)\.xml\Z", lower):
        _word_part(part, report, text, budget)
    elif lower == "word/settings.xml":
        for tag, value in docids:
            report.add(M.Finding(
                M.TRACKING, "office.doc_id", "Word document ID",
                severity=M.LOW, confidence=0.6,
                evidence=f"{tag.decode('latin-1')} = {value.decode('latin-1')}",
                location={"part": name}, removable=True, detector="office"))
    elif lower == "xl/workbook.xml":
        for tag in _tags(data, b"<sheet"):
            state = _SHEET_STATE.search(tag)
            if state is None:
                continue
            sheet = _SHEET_NAME.search(tag)
            report.add(M.Finding(
                M.TRACKING, "office.hidden_sheet",
                "Hidden sheet" + (" (very hidden: not listed in Excel)"
                                  if state.group(1) == b"veryHidden" else ""),
                severity=M.MEDIUM if state.group(1) == b"veryHidden" else M.LOW,
                confidence=0.9,
                evidence=(sheet.group(1) if sheet else b"?").decode("utf-8", "replace"),
                location={"part": name}, detector="office"))
    elif lower.startswith("xl/worksheets/") and b"legacyDrawingHF" in data:
        report.add(M.Finding(
            M.OVERLAY, "office.header_picture",
            "Picture in the sheet's header or footer (Excel's watermark)",
            severity=M.MEDIUM, confidence=0.6, location={"part": name},
            evidence="legacyDrawingHF", detector="office"))
    elif lower == "xl/sharedstrings.xml":
        _simple_text(part, text, budget)
    elif lower.startswith("ppt/slides/slide"):
        if any(_SLIDE_HIDDEN.search(tag) for tag in _tags(data, b"<p:sld")):
            report.add(M.Finding(
                M.TRACKING, "office.hidden_slide", "Hidden slide",
                severity=M.LOW, confidence=0.9, location={"part": name},
                evidence='show="0"', detector="office"))
        _simple_text(part, text, budget)


def _content_types(zf: zipfile.ZipFile,
                   report: M.FileReport) -> tuple[dict[str, str], dict[str, str]]:
    """``(part name to content type, extension to default content type)``."""
    try:
        data = _read(zf, zf.getinfo("[Content_Types].xml"))
        return ID.content_types(data), ID.default_types(data)
    except KeyError:
        return {}, {}
    except (MF.FormatError, zipfile.BadZipFile, OSError, RuntimeError, EOFError,
            zlib.error) as exc:
        report.skipped.append(f"[Content_Types].xml: {exc}")
        return {}, {}


#: Parts read as XML whatever their content type (VML drawings are XML).
_XML_NAMES = (".xml", ".rels", ".vml")


def part_role(name: str, ctype: str, default: str = "") -> str:
    """What the scan and the cleaner do with an OOXML part: "embedded" (an
    object not read), "picture", "printer", "xml" or "other" (read by its
    first bytes: a picture wherever it sits, else not examined). *ctype*:
    the part's own content type, *default*: its extension's."""
    lower = name.lower()
    if _EMBEDDED.search(lower):
        return "embedded"
    if ID.kind_of(name, ctype) == "picture" or (ctype or default).startswith("image/"):
        return "picture"
    if is_printer_settings(lower, ctype or default):
        return "printer"
    if lower.endswith(_XML_NAMES) or (ctype or default).endswith("xml"):
        return "xml"
    return "other"


def sniff_part(zf: zipfile.ZipFile, info) -> bool:
    """Whether the part *info* starts like a picture Watermark Spy reads."""
    try:
        with zf.open(info) as fh:
            return MF.sniff_image(fh.read(64)) is not None
    except (zipfile.BadZipFile, OSError, RuntimeError, EOFError, zlib.error, NotImplementedError):
        return False


def _printer_part(zf, name: str, info, printers: list, report: M.FileReport) -> None:
    printers[0].append(name)
    try:
        with zf.open(info) as fh:
            printers[1].append(printer_name(fh.read(64)))
    except (zipfile.BadZipFile, OSError, RuntimeError, EOFError, zlib.error,
            NotImplementedError) as exc:
        report.skipped.append(f"{name}: {exc}")


def _picture_part(zf, name: str, info, pictures: list, unread: list,
                  report: M.FileReport) -> None:
    """Read one embedded picture (the first MAX_PICTURES of a file)."""
    pictures[0] += 1
    if pictures[0] == MAX_PICTURES + 1:
        report.skipped.append(f"embedded pictures after the {MAX_PICTURES}th were not read")
        report.truncated = True
    if pictures[0] > MAX_PICTURES:
        return
    if info.file_size > MAX_PICTURE_BYTES:
        report.skipped.append(f"{name}: larger than {MAX_PICTURE_BYTES // 1024**2} MiB, "
                              "not read")
        unread.append(name)
        return
    try:
        if not picture_findings(name, _read(zf, info, MAX_PICTURE_BYTES), report):
            unread.append(name)
    except Exception as exc:  # noqa: BLE001 - one bad picture: the rest goes on
        if type(exc).__name__ in ("OutOfTime", "Cancelled"):
            raise
        report.skipped.append(f"{name}: unreadable ({type(exc).__name__})")
        unread.append(name)


def _ooxml(zf: zipfile.ZipFile, report: M.FileReport, budget: Budget) -> None:
    names = {i.filename: i for i in zf.infolist()}
    text = _Text()
    rsids: set[bytes] = set()
    types, defaults = _content_types(zf, report)
    unread: list[str] = []
    printers: tuple[list, list] = ([], [])

    def parts(sub: Budget) -> None:
        pictures = [0]
        for name, info in names.items():
            lower = name.lower()
            if lower.endswith("/"):
                continue  # a folder entry
            ctype = types.get(lower, "")
            role = part_role(name, ctype, defaults.get(lower.rpartition(".")[2], "")
                             if "." in lower.rpartition("/")[2] else "")
            if role == "embedded":
                unread.append(name)
                continue
            if role == "other" and info.file_size:
                sub.check()
                role = "picture" if sniff_part(zf, info) else role
                if role == "other":
                    unread.append(name)
            if role == "picture":
                sub.check()
                _picture_part(zf, name, info, pictures, unread, report)
            elif role == "printer":
                _printer_part(zf, name, info, printers, report)
            if role != "xml":
                continue
            sub.check()
            try:
                data = _read(zf, info)
            except (MF.FormatError, zipfile.BadZipFile, OSError, RuntimeError, EOFError,
                    zlib.error) as exc:
                report.skipped.append(f"{name}: {exc}")
                continue
            try:
                if lower.endswith(".rels"):
                    external_findings(name, data, report)
                identity_findings(name, data, report, ctype)
                _ooxml_part(name, data, report, text, rsids, sub)
            except MF.FormatError as exc:
                report.skipped.append(f"{name}: {exc}")
            except Exception as exc:  # noqa: BLE001 - a malformed part: the rest goes on
                if type(exc).__name__ in ("OutOfTime", "Cancelled"):
                    raise
                report.skipped.append(f"{name}: unreadable ({type(exc).__name__})")

    # What the parts showed is reported even when the walk stopped early.
    isolate(report, "office-parts", budget, parts)
    _not_examined(unread, report)
    _printer_finding(*printers, report)
    if rsids:
        report.add(M.Finding(
            M.TRACKING, "office.rsid", "Word revision IDs (rsid)",
            severity=M.LOW, confidence=0.6,
            evidence=f"{len(rsids)} distinct: " + ", ".join(sorted(r.decode() for r in rsids)[:8]),
            location={"part": "word/*.xml"}, removable=True, detector="office"))
    isolate(report, "office-text", budget, lambda _b: [
        report.add(f) for f in T.text_findings(text.value(), {"part": "document text"},
                                                "office-text")])


def _odf(zf: zipfile.ZipFile, report: M.FileReport, budget: Budget) -> None:
    text = _Text()
    unread: list[str] = []
    printers: tuple[list, list] = ([], [])

    def parts(sub: Budget) -> None:
        pictures = [0]
        for info in zf.infolist():
            name = info.filename
            if name.endswith("/") or not info.file_size:
                continue
            if _EMBEDDED.search(name):
                unread.append(_object_name(name))
                if not name.lower().endswith(("content.xml", "styles.xml")):
                    continue
            role = odf_role(name)
            if role == "other":
                sub.check()
                role = "picture" if sniff_part(zf, info) else role
                if role == "other":
                    unread.append(name)
            if role == "picture":
                sub.check()
                _picture_part(zf, name, info, pictures, unread, report)
                continue
            if role == "settings":
                try:
                    printer = odf_printer(_read(zf, info))
                except (MF.FormatError, zipfile.BadZipFile, OSError, RuntimeError, EOFError,
                        zlib.error) as exc:
                    report.skipped.append(f"{name}: {exc}")
                    continue
                if printer is not None:
                    printers[0].append(name)
                    printers[1].append(printer)
                continue
            if not (name.endswith("content.xml") or name.endswith("styles.xml")):
                continue
            sub.check()
            try:
                data = _read(zf, info)
            except (MF.FormatError, zipfile.BadZipFile, OSError, RuntimeError, EOFError,
                    zlib.error) as exc:
                report.skipped.append(f"{name}: {exc}")
                continue
            for marker in _WATERMARK_SHAPES:
                pos = data.find(marker)
                if pos >= 0:
                    report.add(M.Finding(
                        M.OVERLAY, "office.watermark_shape",
                        "Watermark shape (LibreOffice watermark)",
                        severity=M.HIGH, confidence=0.95,
                        evidence=M.excerpt(data[max(0, pos - 40):pos + 120]),
                        location={"part": name}, detector="office"))
                    break
            try:
                identity_findings(name, data, report)
                _odf_part(_Part(name, data), report,
                          text if name.endswith("content.xml") else _Text(), sub)
            except MF.FormatError as exc:
                report.skipped.append(f"{name}: {exc}")
            except Exception as exc:  # noqa: BLE001
                if type(exc).__name__ in ("OutOfTime", "Cancelled"):
                    raise
                report.skipped.append(f"{name}: unreadable ({type(exc).__name__})")

    isolate(report, "office-parts", budget, parts)
    _not_examined(unread, report)
    _printer_finding(*printers, report)
    isolate(report, "office-text", budget, lambda _b: [
        report.add(f) for f in T.text_findings(text.value(), {"part": "document text"},
                                                "office-text")])


#: OpenDocument parts read elsewhere or holding no personal data: the
#: properties (meta.xml, read with the metadata), the manifest, the RDF
#: metadata, the user-interface configuration.
_ODF_KNOWN = re.compile(r"(mimetype|meta\.xml|meta-inf/manifest\.xml|manifest\.rdf|"
                        r"configurations2/.*)\Z")


def odf_role(name: str) -> str:
    """What the scan and the cleaner do with an OpenDocument part:
    "picture", "settings" (printer name), "xml" (read or known), "other"
    (read by its first bytes: a picture, else not examined)."""
    lower = name.lower()
    if ID.kind_of(name) == "picture":
        return "picture"
    if lower == "settings.xml" or lower.endswith("/settings.xml"):
        return "settings"
    if _ODF_KNOWN.match(lower) or lower.endswith(("content.xml", "styles.xml")):
        return "xml"
    return "other"


def scan(path: str, size: int, report: M.FileReport, budget: Budget, options: dict) -> None:
    def metadata(_sub: Budget) -> None:
        fields, error, truncated = MF.office_fields(path)
        if error:
            report.skipped.append(f"metadata: {error}")
        if truncated:
            report.truncated = True
        adjusted = []
        for f in fields:
            if f.group == "ODF meta" and ":" not in f.name:
                f = MF.Field("ODF user-defined", f.name, f.value, f.removable)
            adjusted.append(f)
        FC.classify(adjusted, report, "metadata")

    isolate(report, "metadata", budget, metadata)
    try:
        zf, flavour, _parts = MF._office_open(path)
    except MF.FormatError as exc:
        report.error = report.error or str(exc)
        return
    report.analysed.append(f"office:{flavour}")
    with zf:
        if flavour == "ooxml":
            _ooxml(zf, report, budget)
        else:
            _odf(zf, report, budget)
