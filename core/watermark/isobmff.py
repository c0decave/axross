"""A bounded ISO base media file walker (MP4, M4A, MOV, HEIC, AVIF; no Qt).

Reads box headers with seeks, so a large video costs a few reads; box
bodies are read only when asked and only up to a limit.
"""

from __future__ import annotations

import struct

from core.watermark.limits import MAX_BOX_READ, MAX_BOXES

CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"udta", b"edts", b"dinf", b"moof",
              b"traf", b"ilst", b"iprp", b"ipco", b"meco", b"tref", b"stbl"}
#: Full boxes whose children start after 4 bytes of version and flags.
FULL_CONTAINERS = {b"meta"}
MAX_DEPTH = 12


class BoxInfo:
    __slots__ = ("kind", "offset", "head", "size", "path", "depth")

    def __init__(self, kind, offset, head, size, path, depth) -> None:
        self.kind, self.offset, self.head, self.size = kind, offset, head, size
        self.path, self.depth = path, depth

    @property
    def body(self) -> int:
        return self.offset + self.head

    @property
    def end(self) -> int:
        return self.offset + self.size


def _read(fh, offset: int, n: int) -> bytes:
    fh.seek(offset)
    return fh.read(n)


def walk(fh, size: int, check=None) -> tuple[list[BoxInfo], int, str]:
    """``(boxes, end of the last top-level box, error)``; boxes in file
    order, children after their parent. *check()* may raise to stop."""
    boxes: list[BoxInfo] = []
    error = ""

    def level(start: int, end: int, path: str, depth: int) -> int:
        nonlocal error
        pos = start
        while pos + 8 <= end:
            if len(boxes) >= MAX_BOXES:
                error = "too many boxes; the rest was not read"
                return pos
            if check is not None:
                check()
            head = _read(fh, pos, 16)
            if len(head) < 8:
                break
            bsize, kind = struct.unpack(">I4s", head[:8])
            hlen = 8
            if bsize == 1:
                if len(head) < 16:
                    break
                bsize = struct.unpack(">Q", head[8:16])[0]
                hlen = 16
            elif bsize == 0:
                bsize = end - pos
            if bsize < hlen or pos + bsize > end or not _plausible(kind):
                break  # at the top level: data after the last box (the caller reports it)
            if kind == b"uuid":
                if bsize < hlen + 16:
                    # Too short for its own UUID: skipped (its body length
                    # would be negative - "read to the end of the file").
                    error = error or "a uuid box too short for its UUID was skipped"
                    pos += bsize
                    continue
                hlen += 16
            info = BoxInfo(kind, pos, hlen, bsize, f"{path}/{kind.decode('latin-1')}", depth)
            boxes.append(info)
            if depth < MAX_DEPTH and (kind in CONTAINERS or kind in FULL_CONTAINERS
                                      or path.endswith("/ilst")):
                child = pos + hlen + (4 if kind in FULL_CONTAINERS else 0)
                if kind == b"meta" and _read(fh, pos + hlen + 4, 4) == b"hdlr":
                    child = pos + hlen  # QuickTime's meta has no version and flags
                level(child, pos + bsize, info.path, depth + 1)
            pos += bsize
        return pos

    last = level(0, size, "", 0)
    return boxes, last, error


def _plausible(kind: bytes) -> bool:
    return all(32 <= c < 127 or c == 0xA9 for c in kind)


def read_body(fh, box: BoxInfo, limit: int = MAX_BOX_READ) -> bytes:
    """At most *limit* bytes of *box*'s body (never a negative count, which
    ``read`` takes as "to the end of the file")."""
    return _read(fh, box.body, max(0, min(box.size - box.head, limit)))


def uuid_of(fh, box: BoxInfo) -> bytes:
    return _read(fh, box.offset + box.head - 16, 16)


def heif_items(fh, meta: BoxInfo, boxes: list[BoxInfo]) -> list[dict]:
    """HEIF items of the top-level ``meta`` box: ``{"id", "type",
    "content_type", "extents": [(offset, length)]}`` (bounded)."""
    children = [b for b in boxes if b.path.startswith(meta.path + "/") and b.depth == meta.depth + 1]
    items: dict[int, dict] = {}
    for box in children:
        data = read_body(fh, box, 1024 * 1024)
        if box.kind == b"iinf" and len(data) >= 6:
            version = data[0]
            pos = 4 + (2 if version == 0 else 4)
            while pos + 8 <= len(data) and len(items) < 4096:
                isize, ikind = struct.unpack(">I4s", data[pos:pos + 8])
                if ikind != b"infe" or isize < 12:
                    break
                body = data[pos + 8:pos + isize]
                if body and body[0] >= 2 and len(body) >= 12:
                    v = body[0]
                    if v == 2:
                        iid = struct.unpack(">H", body[4:6])[0]
                        itype = body[8:12]
                        rest = body[12:]
                    else:
                        iid = struct.unpack(">I", body[4:8])[0]
                        itype = body[10:14]
                        rest = body[14:]
                    name, _, rest = rest.partition(b"\x00")
                    ctype = rest.partition(b"\x00")[0] if itype == b"mime" else b""
                    items[iid] = {"id": iid, "type": itype.decode("latin-1"),
                                  "content_type": ctype.decode("latin-1", "replace"),
                                  "extents": []}
                pos += isize
        elif box.kind == b"iloc" and len(data) >= 8:
            _iloc(data, items)
    return list(items.values())


def _iloc(data: bytes, items: dict) -> None:
    version = data[0]
    sizes = data[4], data[5]
    off_size, len_size = sizes[0] >> 4, sizes[0] & 0xF
    base_size, idx_size = sizes[1] >> 4, (sizes[1] & 0xF if version in (1, 2) else 0)
    pos = 6
    if version < 2:
        count = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
    else:
        count = struct.unpack(">I", data[pos:pos + 4])[0]
        pos += 4

    def num(n: int) -> int:
        nonlocal pos
        if n == 0:
            return 0
        if pos + n > len(data) or n not in (4, 8):
            raise ValueError("iloc")
        value = int.from_bytes(data[pos:pos + n], "big")
        pos += n
        return value

    try:
        for _ in range(min(count, 4096)):
            if version < 2:
                iid = struct.unpack(">H", data[pos:pos + 2])[0]
                pos += 2
            else:
                iid = struct.unpack(">I", data[pos:pos + 4])[0]
                pos += 4
            method = 0
            if version in (1, 2):
                method = struct.unpack(">H", data[pos:pos + 2])[0] & 0xF
                pos += 2
            pos += 2  # data reference index
            base = num(base_size)
            extents = struct.unpack(">H", data[pos:pos + 2])[0]
            pos += 2
            ext = []
            for _ in range(min(extents, 64)):
                if idx_size:
                    num(idx_size)
                eo = num(off_size)
                el = num(len_size)
                ext.append((base + eo, el))
            if iid in items and method == 0:
                items[iid]["extents"] = ext
    except (ValueError, struct.error):
        return
