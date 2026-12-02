"""The thumbnail a camera embeds in a JPEG's EXIF block, from the head of
the file: a grid of remote pictures needs 64 KiB of each, not the whole
picture (core.media_load, for a backend with ``read_head`` such as ADB).

A camera writes an APP1 segment (``Exif\\0\\0`` and a TIFF structure)
right after the start of the image; its second image file directory
(IFD1) points at a small JPEG (usually 160 x 120) inside the segment.
:func:`embedded_jpeg` finds it in untrusted bytes - every offset and
length is checked against the segment, nothing is decoded here (the
thumbnail goes through core.previews like any picture) - and
:func:`with_orientation` gives it the orientation of the picture (the
embedded JPEG carries none, a portrait shot would show on its side).
"""

from __future__ import annotations

import struct

#: The most the EXIF block can be (an APP segment's length is 16 bits),
#: and what comes before it at most (SOI, a JFIF APP0).
HEAD_BYTES = 64 * 1024 + 4 * 1024

_SOI = b"\xff\xd8"
_TAG_ORIENTATION = 0x0112
_TAG_COMPRESSION = 0x0103
_TAG_JPEG_OFFSET = 0x0201
_TAG_JPEG_LENGTH = 0x0202
#: The most IFD entries read (a camera writes a few dozen).
_MAX_ENTRIES = 512


def _app1(head: bytes) -> bytes | None:
    """The EXIF payload (the TIFF structure) of the first APP1 ``Exif``
    segment before the image data, or None."""
    if not head.startswith(_SOI):
        return None
    pos = 2
    while pos + 4 <= len(head):
        if head[pos] != 0xFF:
            return None
        marker = head[pos + 1]
        if marker == 0xFF:  # fill byte
            pos += 1
            continue
        if marker in (0xD9, 0xDA):  # end of image, start of scan: no EXIF before it
            return None
        (length,) = struct.unpack_from(">H", head, pos + 2)
        if length < 2:
            return None
        start, end = pos + 4, pos + 2 + length
        if marker == 0xE1 and head[start:start + 6] == b"Exif\x00\x00":
            if end > len(head):
                return None  # cut off: the head was too short
            return head[start + 6:end]
        pos = end
    return None


def _ifd(tiff: bytes, offset: int, endian: str) -> tuple[dict[int, tuple[int, int, bytes]], int] | None:
    """The entries ``{tag: (type, count, value field)}`` of the IFD at
    *offset* and the offset of the next IFD (0: none)."""
    if offset < 8 or offset + 2 > len(tiff):
        return None
    (count,) = struct.unpack_from(endian + "H", tiff, offset)
    if count > _MAX_ENTRIES or offset + 2 + 12 * count + 4 > len(tiff):
        return None
    entries = {}
    for i in range(count):
        tag, kind, n = struct.unpack_from(endian + "HHI", tiff, offset + 2 + 12 * i)
        entries[tag] = (kind, n, tiff[offset + 2 + 12 * i + 8:offset + 2 + 12 * i + 12])
    (nxt,) = struct.unpack_from(endian + "I", tiff, offset + 2 + 12 * count)
    return entries, nxt


def _number(entry, endian: str) -> int | None:
    """A SHORT (3) or LONG (4) value of count 1."""
    if entry is None:
        return None
    kind, n, field = entry
    if n != 1:
        return None
    if kind == 3:
        return struct.unpack_from(endian + "H", field)[0]
    if kind == 4:
        return struct.unpack_from(endian + "I", field)[0]
    return None


def jpeg_size(data: bytes) -> tuple[int, int] | None:
    """``(width, height)`` of a JPEG from its first SOF segment."""
    if not data.startswith(_SOI):
        return None
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            return None
        marker = data[pos + 1]
        if marker == 0xFF:
            pos += 1
            continue
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        (length,) = struct.unpack_from(">H", data, pos + 2)
        if length < 2:
            return None
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            if pos + 9 > len(data):
                return None
            height, width = struct.unpack_from(">HH", data, pos + 5)
            return (width, height) if width and height else None
        if marker == 0xDA:
            return None
        pos += 2 + length
    return None


def embedded_jpeg(head: bytes) -> tuple[bytes, int, tuple[int, int]] | None:
    """``(thumbnail JPEG, orientation 1-8, (width, height))`` of the EXIF
    thumbnail in *head* (the first bytes of a JPEG file), or None when
    there is none, it is not a JPEG, or anything does not add up."""
    tiff = _app1(bytes(head[:HEAD_BYTES]))
    if tiff is None or len(tiff) < 8:
        return None
    order = tiff[:2]
    if order == b"II":
        endian = "<"
    elif order == b"MM":
        endian = ">"
    else:
        return None
    magic, first = struct.unpack_from(endian + "HI", tiff, 2)
    if magic != 42:
        return None
    ifd0 = _ifd(tiff, first, endian)
    if ifd0 is None:
        return None
    entries0, nxt = ifd0
    orientation = _number(entries0.get(_TAG_ORIENTATION), endian) or 1
    if not 1 <= orientation <= 8:
        orientation = 1
    if nxt == 0 or nxt == first:
        return None
    ifd1 = _ifd(tiff, nxt, endian)
    if ifd1 is None:
        return None
    entries1, _ = ifd1
    compression = _number(entries1.get(_TAG_COMPRESSION), endian)
    if compression not in (None, 6, 7):
        return None  # an uncompressed (TIFF) thumbnail: not a JPEG
    offset = _number(entries1.get(_TAG_JPEG_OFFSET), endian)
    length = _number(entries1.get(_TAG_JPEG_LENGTH), endian)
    if not offset or not length or offset + length > len(tiff):
        return None
    jpeg = tiff[offset:offset + length]
    size = jpeg_size(jpeg)
    if size is None:
        return None
    return jpeg, orientation, size


def with_orientation(jpeg: bytes, orientation: int) -> bytes:
    """*jpeg* with an EXIF block holding only *orientation* (1-8), so a
    decoder that honours it turns the thumbnail as the picture."""
    if orientation == 1 or not jpeg.startswith(_SOI):
        return jpeg
    tiff = b"II*\x00" + struct.pack("<I", 8) + struct.pack("<H", 1)
    tiff += struct.pack("<HHIHH", _TAG_ORIENTATION, 3, 1, orientation, 0) + struct.pack("<I", 0)
    payload = b"Exif\x00\x00" + tiff
    return _SOI + b"\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload + jpeg[2:]
