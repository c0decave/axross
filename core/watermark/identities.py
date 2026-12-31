"""Reviewer and account identities inside Office files (no Qt).

Word, Excel and PowerPoint keep the names of the people who changed or
commented a document apart from its properties: ``w:author`` /
``w:initials`` on tracked changes and comments, ``word/people.xml`` with
their accounts and directory IDs, the comment authors of Excel and
PowerPoint, SharePoint columns in ``customXml`` (who it was shared with).
OpenDocument names them as ``dc:creator`` of annotations and tracked
changes.

:func:`scan_part` lists them; :func:`strip_part` rewrites a part with
neutral values (``Author`` / ``A``, account IDs emptied, Word's presence
entries dropped, a SharePoint properties part emptied) - changed only
inside tags and identity elements, never in the text. Deleted text of
tracked changes is reported, not removed: accepting the changes is the
author's call (Word: Review > Accept All Changes).
"""

from __future__ import annotations

import bisect
import codecs
import html
import re

#: The neutral value Word itself writes for "remove personal information".
NEUTRAL = b"Author"
#: Values that name nobody (what the cleaner writes, or what a file has).
NEUTRAL_VALUES = {"", "author", "a", "none", "unknown", "anonymous"}

_TAG = re.compile(rb"<[^<>]{0,65536}>")
_ATTR = re.compile(
    rb'(\s)((?:[A-Za-z_][\w.-]{0,63}:)?)'
    rb'(author|initials|userId|displayName|name|providerId|userName|url|ed)'
    rb'(\s*=\s*)(?:"([^"]*)"|\'([^\']*)\')')
_TAG_NAME = re.compile(rb"<\s*(?:[A-Za-z_][\w.-]{0,63}:)?([A-Za-z_][\w.-]{0,63})")
#: Elements whose text is a name (Excel's comment authors, ODF's creators).
_NAME_ELEMENT = re.compile(
    rb"(<(?:([A-Za-z_][\w.-]{0,63}):)?(author|creator)(?:\s[^<>]{0,4096})?>)([^<]{0,4096})"
    rb"(</(?:[A-Za-z_][\w.-]{0,63}:)?(?:author|creator)\s*>)")
#: ODF comment / change initials (``meta:creator-initials``, ``loext:sender-initials``).
_INITIALS_ELEMENT = re.compile(
    rb"(<(?:[A-Za-z_][\w.-]{0,63}:)?(?:creator|sender)-initials(?:\s[^<>]{0,4096})?>)"
    rb"([^<]{0,4096})(</(?:[A-Za-z_][\w.-]{0,63}:)?(?:creator|sender)-initials\s*>)")
#: Tags whose ``name`` attribute is a person (PowerPoint comment authors,
#: Excel's shared-workbook users in ``xl/revisions/userNames.xml``).
_NAME_TAGS = {b"cmAuthor", b"author", b"person", b"userInfo"}
#: Attributes read only on some elements, and what they are: Excel's
#: ``fileSharing userName``, the ``userName`` of a revision header (shared
#: workbook), ``x15ac:absPath url`` (the folder it was saved in,
#: C:\Users\<name>\...), Word's ``permStart w:ed`` (who may edit a range:
#: DOMAIN\user).
_ONLY_ON = {(b"userName", b"fileSharing"): "sharers", (b"userName", b"header"): "authors",
            (b"url", b"absPath"): "paths", (b"ed", b"permStart"): "editors"}
_ONLY_ATTRS = {a for a, _t in _ONLY_ON}

_WORD = re.compile(r"word/(document|header\d*|footer\d*|footnotes|endnotes|comments\w*|people|"
                   r"glossary/document)\.xml\Z")
_XL = re.compile(r"xl/(comments\d*|comments/[^/]+|threadedcomments/[^/]+|persons/[^/]+|"
                 r"revisions/(usernames|revisionheaders)|workbook)\.xml\Z")
_PPT = re.compile(r"ppt/(commentauthors|authors|comments/[^/]+)\.xml\Z")
_ODF = re.compile(r"(^|/)(content|styles)\.xml\Z")
_CUSTOM = re.compile(r"customxml/item\d+\.xml\Z")
_PICTURE = re.compile(r"((word|xl|ppt)/media/[^/]+|docprops/thumbnail\.\w+|pictures/[^/]+|"
                      r"thumbnails/thumbnail\.png)\Z")
_DELETION = re.compile(rb"<(?:[A-Za-z_][\w.-]{0,63}:)?(delText|deletion)[\s>/]")
_COMMENT = re.compile(rb"<(?:[A-Za-z_][\w.-]{0,63}:)?(comment|cm|threadedComment|annotation)"
                      rb"[\s>/]")
SHAREPOINT_NS = b"http://schemas.microsoft.com/office/2006/metadata/properties"
#: Spans whose "tags" are text, not markup.
_OPAQUE = re.compile(rb"<!\[CDATA\[.*?(?:\]\]>|\Z)|<!--.*?(?:-->|\Z)", re.S)


class _Opaque:
    """Positions inside CDATA sections and XML comments of a part."""

    def __init__(self, data: bytes) -> None:
        self.spans = [m.span() for m in _OPAQUE.finditer(data)] if b"<!" in data else []
        self.starts = [a for a, _b in self.spans]

    def __contains__(self, pos: int) -> bool:
        i = bisect.bisect_right(self.starts, pos) - 1
        return i >= 0 and self.spans[i][0] <= pos < self.spans[i][1]


def _utf16(data: bytes) -> str | None:
    """The codec of a UTF-16 part (with its byte order mark), else None."""
    if data.startswith(codecs.BOM_UTF16_LE):
        return "utf-16-le"
    if data.startswith(codecs.BOM_UTF16_BE):
        return "utf-16-be"
    if data[:4] in (b"<\x00?\x00", b"\x00<\x00?"):
        return "utf-16-le" if data[0] == 0x3C else "utf-16-be"
    return None


def _as_utf8(data: bytes) -> tuple[bytes, str | None]:
    """*data* as UTF-8 and the UTF-16 codec it was in (None: it was not)."""
    codec = _utf16(data)
    if codec is None:
        return data, None
    bom = codecs.BOM_UTF16_LE if codec == "utf-16-le" else codecs.BOM_UTF16_BE
    body = data[len(bom):] if data.startswith(bom) else data
    return body.decode(codec, "replace").encode("utf-8"), codec


#: Content types of parts that name reviewers, commenters or the user
#: (whatever the part is called: openpyxl writes ``xl/comments/comment1.xml``).
_REVIEW_TYPES = re.compile(
    r"(comment|author|people|person|usernames|revisionheaders)[\w.-]*\+xml\Z|"
    r"wordprocessingml\.(document\.main|template\.main|header|footer|footnotes|endnotes|"
    r"document\.glossary)\+xml\Z|ms-word\.(document|template)\.macroenabled\w*\.main\+xml\Z|"
    r"spreadsheetml\.(sheet|template)\.main\+xml\Z|ms-excel\.(sheet|template)\.macroenabled\w*\.main"
    r"\+xml\Z")
_OVERRIDE = re.compile(rb"<(?:[A-Za-z_][\w.-]{0,63}:)?Override\s[^<>]{0,4096}>")
_PART_NAME = re.compile(rb'\sPartName\s*=\s*(?:"([^"]{1,1024})"|\'([^\']{1,1024})\')')
_CONTENT_TYPE = re.compile(rb'\sContentType\s*=\s*(?:"([^"]{1,512})"|\'([^\']{1,512})\')')


def content_types(data: bytes) -> dict[str, str]:
    """Part name (lower case, no leading "/") to content type (lower case)
    of an OOXML ``[Content_Types].xml``."""
    out: dict[str, str] = {}
    for m in _OVERRIDE.finditer(data[:4 * 1024**2]):
        name, ctype = _PART_NAME.search(m.group()), _CONTENT_TYPE.search(m.group())
        if name and ctype and len(out) < 100000:
            key = (name.group(1) or name.group(2)).decode("utf-8", "replace")
            out[key.lstrip("/").lower()] = (ctype.group(1) or ctype.group(2)).decode(
                "ascii", "replace").strip().lower()
    return out


_DEFAULT = re.compile(rb"<(?:[A-Za-z_][\w.-]{0,63}:)?Default\s[^<>]{0,4096}>")
_EXTENSION = re.compile(rb'\sExtension\s*=\s*(?:"([^"]{1,64})"|\'([^\']{1,64})\')')


def default_types(data: bytes) -> dict[str, str]:
    """Extension (lower case) to content type (lower case) of the
    ``Default`` entries of an OOXML ``[Content_Types].xml``."""
    out: dict[str, str] = {}
    for m in _DEFAULT.finditer(data[:4 * 1024**2]):
        ext, ctype = _EXTENSION.search(m.group()), _CONTENT_TYPE.search(m.group())
        if ext and ctype and len(out) < 1000:
            out[(ext.group(1) or ext.group(2)).decode("utf-8", "replace").lower()] = (
                ctype.group(1) or ctype.group(2)).decode("ascii", "replace").strip().lower()
    return out


def excel_comments(name: str, ctype: str = "") -> bool:
    """Whether *name* is an Excel comments part (authors as elements)."""
    return ctype.endswith("spreadsheetml.comments+xml") or bool(
        re.match(r"xl/comments(\d*|/[^/]+)\.xml\Z", name.lower()))


def kind_of(name: str, ctype: str = "") -> str | None:
    """Which identity part *name* (of content type *ctype*, when known) is:
    "review" (names on changes and comments), "custom" (customXml data),
    "picture" or None."""
    lower = name.lower()
    if _WORD.match(lower) or _XL.match(lower) or _PPT.match(lower) or _ODF.search(lower) \
            or (ctype and _REVIEW_TYPES.search(ctype)):
        return "review"
    if _CUSTOM.search(lower):
        return "custom"
    if _PICTURE.search(lower) or ctype.startswith("image/"):
        return "picture"
    return None


def _value(m) -> bytes:
    return m.group(5) if m.group(5) is not None else (m.group(6) or b"")


#: Excel's placeholder author that ties a legacy note to its threaded
#: comment: an ID, not a name (left as it is).
_THREAD_PLACEHOLDER = re.compile(r"tc=\{[0-9A-Fa-f-]{1,64}\}\Z")


def _named(value: bytes) -> str | None:
    text = html.unescape(value.decode("utf-8", "replace")).strip()
    if text.lower() in NEUTRAL_VALUES or _THREAD_PLACEHOLDER.match(text):
        return None
    return text


class Found:
    """What one part names."""

    def __init__(self) -> None:
        self.authors: list[str] = []
        self.initials: list[str] = []
        self.accounts: list[str] = []
        #: Excel's fileSharing user, the folder it was saved in (absPath),
        #: Word's editing permissions (w:ed).
        self.sharers: list[str] = []
        self.paths: list[str] = []
        self.editors: list[str] = []
        self.deletions = 0
        self.comments = 0

    def _add(self, items: list[str], value: str | None) -> None:
        if value and value not in items and len(items) < 50:
            items.append(value)

    def __bool__(self) -> bool:
        return bool(self.authors or self.initials or self.accounts or self.sharers
                    or self.paths or self.editors or self.deletions or self.comments)


def scan_part(name: str, data: bytes, ctype: str = "") -> Found:
    """The names, initials and account IDs *data* (the part *name*, of
    content type *ctype*) holds, and how many deletions / comments it
    has - read tag by tag."""
    found = Found()
    lower = name.lower()
    odf = bool(_ODF.search(lower)) and not lower.startswith(("word/", "xl/", "ppt/"))
    data, _codec = _as_utf8(data)
    opaque = _Opaque(data)
    for m in _TAG.finditer(data):
        tag = m.group()
        if tag.startswith((b"</", b"<?", b"<!")) or m.start() in opaque:
            continue
        local = _TAG_NAME.match(tag)
        local = local.group(1) if local else b""
        if _DELETION.match(tag):
            found.deletions += 1
        if _COMMENT.match(tag):
            found.comments += 1
        if odf:
            continue
        for a in _ATTR.finditer(tag):
            attr, value = a.group(3), _value(a)
            if attr == b"name" and local not in _NAME_TAGS:
                continue
            if attr == b"providerId":
                continue
            if attr in _ONLY_ATTRS:
                where = _ONLY_ON.get((attr, local))
                if where:
                    found._add(getattr(found, where), _named(value))
                continue
            if attr in (b"author", b"displayName", b"name"):
                found._add(found.authors, _named(value))
            elif attr == b"initials":
                found._add(found.initials, _named(value))
            elif attr == b"userId":
                found._add(found.accounts, _named(value))
    if odf or excel_comments(name, ctype):
        for m in _NAME_ELEMENT.finditer(data):
            # ODF: dc:creator inside annotations and change-info only (the
            # document's own creator lives in meta.xml, read elsewhere).
            if m.start() not in opaque:
                found._add(found.authors, _named(m.group(4)))
    if odf:
        for m in _INITIALS_ELEMENT.finditer(data):
            if m.start() not in opaque:
                found._add(found.initials, _named(m.group(2)))
    if odf:
        found.comments = len(re.findall(rb"<(?:[A-Za-z_][\w.-]{0,63}:)?annotation[\s>]", data))
    return found


def _replacement(attr: bytes, local: bytes) -> bytes | None:
    if attr in (b"author", b"displayName"):
        return NEUTRAL
    if attr == b"name":
        return NEUTRAL if local in _NAME_TAGS else None
    if attr == b"initials":
        return b"A"
    if attr == b"userId":
        return b""
    if attr == b"providerId":
        return b"None"
    if attr == b"userName" and local in (b"fileSharing", b"header"):
        return NEUTRAL
    if attr == b"url" and local == b"absPath":
        return b""
    return None  # w:ed: a permission, left (reported)


def strip_part(name: str, data: bytes, ctype: str = "") -> bytes:
    """*data* with every name, initials and account ID of :func:`scan_part`
    replaced by a neutral value; Word's ``presenceInfo`` (account and
    directory ID) and Excel's ``absPath`` (the folder it was saved in)
    dropped. Only tags and name elements change."""
    lower = name.lower()
    odf = bool(_ODF.search(lower)) and not lower.startswith(("word/", "xl/", "ppt/"))
    original = data
    data, codec = _as_utf8(data)
    opaque = _Opaque(data)
    out: list[bytes] = []
    pos = 0
    if not odf:
        for m in _TAG.finditer(data):
            tag = m.group()
            if tag.startswith((b"</", b"<?", b"<!")) or m.start() in opaque:
                continue
            local = _TAG_NAME.match(tag)
            local = local.group(1) if local else b""
            if local in (b"presenceInfo", b"absPath") and tag.endswith(b"/>"):
                out.append(data[pos:m.start()])
                pos = m.end()
                continue
            if not _ATTR.search(tag):
                continue

            def sub(a, local=local):
                new = _replacement(a.group(3), local)
                if new is None or _value(a) == new:
                    return a.group(0)
                return a.group(1) + a.group(2) + a.group(3) + a.group(4) + b'"' + new + b'"'

            new_tag = _ATTR.sub(sub, tag)
            if new_tag != tag:
                out.append(data[pos:m.start()])
                out.append(new_tag)
                pos = m.end()
        out.append(data[pos:])
        data = b"".join(out)
    if odf or excel_comments(name, ctype):
        opaque = _Opaque(data)
        data = _NAME_ELEMENT.sub(
            lambda m: m.group(0) if m.start() in opaque or not _named(m.group(4))
            else m.group(1) + NEUTRAL + m.group(5), data)
    if odf:
        opaque = _Opaque(data)
        data = _INITIALS_ELEMENT.sub(
            lambda m: m.group(0) if m.start() in opaque or not _named(m.group(2))
            else m.group(1) + b"A" + m.group(3), data)
    if codec is None:
        return data
    if data == _as_utf8(original)[0]:
        return original  # nothing changed: the part as it was
    bom = codecs.BOM_UTF16_LE if codec == "utf-16-le" else codecs.BOM_UTF16_BE
    return bom + data.decode("utf-8").encode(codec)


# -- customXml ------------------------------------------------------------------------------

_IDENTITY_ELEMENTS = re.compile(r"(displayname|accountid|accountname|loginname|email|userinfo|"
                                r"author|owner|editor|sharedwith|assignedto|manager)", re.I)


def custom_values(data: bytes, limit: int = 40) -> tuple[bool, list[tuple[str, str]]]:
    """``(is SharePoint properties, [(element, text)])`` of a customXml item."""
    sharepoint = SHAREPOINT_NS in data[:4096]
    values: list[tuple[str, str]] = []
    for m in re.finditer(rb"<(?:[A-Za-z_][\w.-]{0,63}:)?([A-Za-z_][\w.-]{0,63})(?:\s[^<>]{0,4096})?>"
                         rb"([^<]{1,4096})</", data):
        text = m.group(2).decode("utf-8", "replace").strip()
        if text:
            values.append((m.group(1).decode("ascii", "replace"), text))
            if len(values) >= limit:
                break
    return sharepoint, values


def identity_values(values: list[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(k, v) for k, v in values if _IDENTITY_ELEMENTS.search(k)]


def empty_root(data: bytes) -> bytes:
    """*data* with everything inside its root element removed (the root's
    start and end tags kept)."""
    start = None
    for m in _TAG.finditer(data):
        if not m.group().startswith((b"<?", b"<!")):
            start = m
            break
    if start is None or start.group().endswith(b"/>"):
        return data
    end = data.rfind(b"</")
    if end <= start.end():
        return data
    return data[:start.end()] + data[end:]


# -- relationships -------------------------------------------------------------------------

_RELATIONSHIP = re.compile(rb"<(?:[A-Za-z_][\w.-]{0,63}:)?Relationship\s[^<>]{0,8192}>")
_REL_ATTR = re.compile(rb'\s(Id|Type|Target|TargetMode)\s*=\s*(?:"([^"]{0,4096})"|\'([^\']{0,4096})\')')
REL_NS = b"http://schemas.openxmlformats.org/officeDocument/2006/relationships"


class Relationship:
    """One ``<Relationship>`` of a ``.rels`` part (its tag's place kept)."""

    def __init__(self, start: int, end: int, attrs: dict[str, str]) -> None:
        self.start, self.end = start, end
        self.id = attrs.get("Id", "")
        self.type = attrs.get("Type", "").rsplit("/", 1)[-1]
        self.target = attrs.get("Target", "")
        self.external = attrs.get("TargetMode", "").lower() == "external"


def relationships(data: bytes) -> list[Relationship]:
    """The relationships of a ``.rels`` part (at most 100 000)."""
    data, _codec = _as_utf8(data)
    out = []
    for m in _RELATIONSHIP.finditer(data):
        attrs = {a.group(1).decode(): html.unescape((a.group(2) if a.group(2) is not None
                                                     else a.group(3) or b"").decode(
                                                         "utf-8", "replace"))
                 for a in _REL_ATTR.finditer(m.group())}
        out.append(Relationship(m.start(), m.end(), attrs))
        if len(out) >= 100000:
            break
    return out


def rels_source(rels_name: str) -> str:
    """The part a ``.rels`` part belongs to (``word/_rels/settings.xml.rels``:
    ``word/settings.xml``; ``_rels/.rels``: the package, "")."""
    folder, _sep, base = rels_name.rpartition("/")
    parent = folder.rpartition("/")[0] if folder.endswith("_rels") else folder
    if folder == "_rels":
        parent = ""
    source = base[:-5] if base.lower().endswith(".rels") else base
    return f"{parent}/{source}" if parent else source


def rel_target(rels_name: str, target: str) -> str:
    """The part name (as in the zip) an internal target of *rels_name* points to."""
    import posixpath

    target = target.split("#", 1)[0]
    if target.startswith("/"):
        return posixpath.normpath(target.lstrip("/"))
    base = posixpath.dirname(rels_source(rels_name))
    return posixpath.normpath(posixpath.join(base, target)).lstrip("/")
