"""ZIP archives built byte by byte, with the defects an APK verifier must see:
a prefix (Janus), a gap or an overlap between entries, trailing bytes, a local
header that disagrees with the central directory, a second end record."""

from __future__ import annotations

import struct
import zlib


def raw_zip(entries: list[tuple[str, bytes]], *, prefix: bytes = b"", gaps: dict[int, bytes] | None = None,
            after_entries: bytes = b"", trailing: bytes = b"", comment: bytes = b"",
            lfh_names: dict[int, str] | None = None, lfh_sizes: dict[int, int] | None = None,
            cd_offsets: dict[int, int] | None = None, descriptor: bool = False,
            deflate: bool = False, cd_total: int | None = None, absolute: bool = False) -> bytes:
    """A ZIP of *entries* (name, data). *gaps* {i: bytes} puts bytes before
    entry i; *after_entries* between the last entry and the central
    directory; *trailing* after the end record; *lfh_names* / *lfh_sizes* make
    a local header differ from the central record; *cd_offsets* points a central
    record elsewhere; *descriptor* uses data descriptors (flag bit 3)."""
    out = bytearray(prefix)
    base = len(prefix)
    shift = base if absolute else 0     # (absolute: offsets count from the file's first byte)
    records = []
    for i, (name, data) in enumerate(entries):
        out += (gaps or {}).get(i, b"")
        offset = len(out) - base
        method = 8 if deflate else 0
        if deflate:
            comp = zlib.compressobj(9, zlib.DEFLATED, -15)
            packed = comp.compress(data) + comp.flush()
        else:
            packed = data
        crc = zlib.crc32(data)
        flags = 0x0008 if descriptor else 0
        lname = (lfh_names or {}).get(i, name).encode()
        lsize = (lfh_sizes or {}).get(i, len(data))
        head = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, flags, method, 0, 0x21,
                           0 if descriptor else crc, 0 if descriptor else len(packed),
                           0 if descriptor else lsize, len(lname), 0)
        out += head + lname + packed
        if descriptor:
            out += struct.pack("<4sIII", b"PK\x07\x08", crc, len(packed), len(data))
        records.append((name, flags, method, crc, len(packed), len(data), offset + shift))
    out += after_entries
    cd_start = len(out) - base
    for i, (name, flags, method, crc, csize, usize, offset) in enumerate(records):
        raw_name = name.encode()
        out += struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, flags, method, 0, 0x21, crc,
                           csize, usize, len(raw_name), 0, 0, 0, 0, 0,
                           (cd_offsets or {}).get(i, offset)) + raw_name
    cd_size = len(out) - base - cd_start
    out += struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, len(records) if cd_total is None else cd_total,
                       len(records) if cd_total is None else cd_total, cd_size, cd_start + shift,
                       len(comment))
    out += comment + trailing
    return bytes(out)
