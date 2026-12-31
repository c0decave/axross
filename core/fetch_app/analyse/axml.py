"""Android's binary XML (AXML), read with bounds.

``AndroidManifest.xml`` and the other XML files of an APK are compiled to
a chunked binary format: a string pool, an optional resource map (attribute
names as resource ids) and start / end element chunks. :func:`parse` returns
the element tree as plain dicts. Every count, size and offset is checked
against the data first; the number of strings, elements, attributes and the
depth are bounded, so a hostile file ends with AxmlError, never with
memory or time spent on a claimed size.

:func:`string_pool_of_table` reads only the global string pool of a
``resources.arsc``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

RES_STRING_POOL = 0x0001
RES_TABLE = 0x0002
RES_XML = 0x0003
RES_XML_START_NAMESPACE = 0x0100
RES_XML_END_NAMESPACE = 0x0101
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_CDATA = 0x0104
RES_XML_RESOURCE_MAP = 0x0180

MAX_STRINGS = 1_000_000
#: One string of a pool is cut at this many characters (a manifest needs far fewer).
MAX_STRING_CHARS = 4096
#: Characters one string pool may decode in all (a string at one offset is
#: decoded once, however many entries point at it); the pool of resources.arsc
#: gets the larger bound.
MAX_POOL_CHARS = 16 << 20
MAX_TABLE_POOL_CHARS = 64 << 20
MAX_ELEMENTS = 200_000
MAX_ATTRS = 2_000
MAX_DEPTH = 200

TYPE_REFERENCE, TYPE_FLOAT, TYPE_STRING = 0x01, 0x04, 0x03
TYPE_INT_DEC, TYPE_INT_HEX, TYPE_BOOL = 0x10, 0x11, 0x12

#: Attribute resource ids (android.R.attr) of the attributes the report reads;
#: used when a manifest was stripped of its attribute names.
ATTR_IDS = {
    0x01010001: "label", 0x01010002: "icon", 0x01010003: "name", 0x01010006: "permission",
    0x0101000E: "enabled", 0x0101000F: "debuggable", 0x01010010: "exported",
    0x01010018: "authorities", 0x01010026: "mimeType", 0x01010027: "scheme",
    0x01010028: "host", 0x01010029: "port", 0x0101002A: "path", 0x0101002B: "pathPrefix",
    0x0101002C: "pathPattern", 0x0101020C: "minSdkVersion", 0x0101021B: "versionCode",
    0x0101021C: "versionName", 0x01010270: "targetSdkVersion", 0x01010271: "maxSdkVersion",
    0x01010280: "allowBackup", 0x0101028E: "required", 0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig", 0x01010572: "compileSdkVersion",
}


class AxmlError(ValueError):
    """The data is no (sane) binary XML."""


@dataclass
class Element:
    tag: str
    attrs: dict
    children: list

    def find_all(self, tag: str):
        for child in self.children:
            if child.tag == tag:
                yield child

    def as_dict(self) -> dict:
        return {"tag": self.tag, "attrs": self.attrs,
                "children": [c.as_dict() for c in self.children]}


def _u16(data, at: int) -> int:
    return struct.unpack_from("<H", data, at)[0]


def _u32(data, at: int) -> int:
    return struct.unpack_from("<I", data, at)[0]


def _need(data, at: int, n: int, what: str) -> None:
    if at < 0 or n < 0 or at + n > len(data):
        raise AxmlError(f"{what} runs past the end of the data")


def read_string_pool(data, start: int, end: int, max_strings: int = MAX_STRINGS,
                     max_chars: int = MAX_POOL_CHARS) -> list[str]:
    """The strings of the string pool chunk at ``data[start:end]``. Offsets
    that point at the same string share one decoded string; the characters
    decoded in all are bounded by *max_chars* (AxmlError beyond: a hostile
    pool is no reason to spend memory)."""
    _need(data, start, 28, "the string pool header")
    header_size = _u16(data, start + 2)
    count, styles, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, start + 8)
    if header_size < 28 or start + header_size > end:
        raise AxmlError("the string pool's header is malformed")
    if count > max_strings:
        raise AxmlError(f"the string pool claims {count} strings")
    if styles > max_strings:
        raise AxmlError("the string pool claims too many styles")
    offsets_at = start + header_size
    if offsets_at + count * 4 > end:
        raise AxmlError("the string pool's offset table runs past the chunk")
    base = start + strings_start
    if strings_start > end - start:
        raise AxmlError("the string pool's strings start outside the chunk")
    utf8 = bool(flags & 0x100)
    out: list[str] = []
    cache: dict[int, str] = {}
    used = 0
    for i in range(count):
        offset = _u32(data, offsets_at + i * 4)
        at = base + offset
        if at >= end:
            out.append("")
            continue
        text = cache.get(at)
        if text is None:
            try:
                text = _read_one(data, at, end, utf8)
            except (struct.error, IndexError):
                text = ""
            used += len(text) + 1
            if used > max_chars:
                raise AxmlError(f"the string pool decodes to more than {max_chars} characters")
            cache[at] = text
        out.append(text)
    return out


def _read_one(data, at: int, end: int, utf8: bool) -> str:
    if utf8:
        def length(pos):
            first = data[pos]
            if first & 0x80:
                return ((first & 0x7F) << 8) | data[pos + 1], pos + 2
            return first, pos + 1

        _chars, pos = length(at)
        size, pos = length(pos)
        size = min(size, MAX_STRING_CHARS * 4, end - pos)
        return bytes(data[pos:pos + size]).decode("utf-8", "replace")[:MAX_STRING_CHARS]
    first = _u16(data, at)
    pos = at + 2
    if first & 0x8000:
        first = ((first & 0x7FFF) << 16) | _u16(data, pos)
        pos += 2
    size = min(first, MAX_STRING_CHARS, (end - pos) // 2)
    return bytes(data[pos:pos + size * 2]).decode("utf-16-le", "replace")


def _value(strings: list[str], raw: int, vtype: int, vdata: int):
    if vtype == TYPE_STRING:
        return strings[vdata] if vdata < len(strings) else ""
    if vtype == TYPE_BOOL:
        return vdata != 0
    if vtype == TYPE_INT_DEC:
        return vdata - (1 << 32) if vdata & 0x80000000 else vdata
    if vtype == TYPE_INT_HEX:
        return f"0x{vdata:x}"
    if vtype == TYPE_REFERENCE:
        return f"@0x{vdata:08x}"
    if vtype == TYPE_FLOAT:
        return struct.unpack("<f", struct.pack("<I", vdata))[0]
    if raw != 0xFFFFFFFF and raw < len(strings):
        return strings[raw]
    return f"0x{vdata:x}"


def parse(data: bytes) -> Element:
    """The root element of the binary XML *data*."""
    if len(data) < 8:
        raise AxmlError("the data is too short")
    kind, header, size = struct.unpack_from("<HHI", data, 0)
    if kind != RES_XML or header != 8:
        raise AxmlError("the data is no binary XML")
    end = min(size, len(data))
    if size < 8:
        raise AxmlError("the document's size is wrong")
    pos = 8
    strings: list[str] = []
    resource_ids: list[int] = []
    stack: list[Element] = []
    root: Element | None = None
    elements = 0
    while pos + 8 <= end:
        ctype, chdr, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or chdr < 8 or chdr > csize or pos + csize > end:
            raise AxmlError("a chunk's size is wrong")
        stop = pos + csize
        if ctype == RES_STRING_POOL:
            if strings:
                raise AxmlError("two string pools")
            strings = read_string_pool(data, pos, stop)
        elif ctype == RES_XML_RESOURCE_MAP:
            count = (csize - chdr) // 4
            if count > MAX_STRINGS:
                raise AxmlError("the resource map is too large")
            resource_ids = list(struct.unpack_from(f"<{count}I", data, pos + chdr))
        elif ctype == RES_XML_START_ELEMENT:
            if csize < 36 or chdr < 16:
                raise AxmlError("an element chunk is too short")
            elements += 1
            if elements > MAX_ELEMENTS:
                raise AxmlError("too many elements")
            _ns, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                "<IIHHH", data, pos + 16)
            if attr_count > MAX_ATTRS or attr_size < 20:
                raise AxmlError("an element has too many attributes")
            first = pos + 16 + attr_start
            if first + attr_count * attr_size > stop:
                raise AxmlError("an element's attributes run past its chunk")
            attrs: dict = {}
            for i in range(attr_count):
                at = first + i * attr_size
                _ns2, aname, raw, _vsize, _res0, vtype, vdata = struct.unpack_from(
                    "<IIIHBBI", data, at)
                name = strings[aname] if aname < len(strings) else ""
                if not name and aname < len(resource_ids):
                    name = ATTR_IDS.get(resource_ids[aname], f"attr_0x{resource_ids[aname]:08x}")
                attrs[name or f"attr_{aname}"] = _value(strings, raw, vtype, vdata)
            tag = strings[name_idx] if name_idx < len(strings) else ""
            node = Element(tag, attrs, [])
            if stack:
                if len(stack) >= MAX_DEPTH:
                    raise AxmlError("the elements are nested too deeply")
                stack[-1].children.append(node)
            elif root is None:
                root = node
            else:
                raise AxmlError("two root elements")
            stack.append(node)
        elif ctype == RES_XML_END_ELEMENT:
            if not stack:
                raise AxmlError("an element ends that never started")
            stack.pop()
        pos = stop
    if root is None:
        raise AxmlError("the document has no element")
    return root


def string_pool_of_table(data: bytes, max_strings: int = MAX_STRINGS,
                         max_chars: int = MAX_TABLE_POOL_CHARS) -> list[str]:
    """The global value string pool of a ``resources.arsc``."""
    if len(data) < 12:
        raise AxmlError("the table is too short")
    kind, header, size = struct.unpack_from("<HHI", data, 0)
    if kind != RES_TABLE:
        raise AxmlError("the data is no resource table")
    pos = header
    end = min(size, len(data))
    if pos + 8 > end:
        raise AxmlError("the table has no string pool")
    ctype, _chdr, csize = struct.unpack_from("<HHI", data, pos)
    if ctype != RES_STRING_POOL or csize < 28 or pos + csize > end:
        raise AxmlError("the table has no string pool")
    return read_string_pool(data, pos, pos + csize, max_strings, max_chars)
