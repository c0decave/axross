"""The one ZIP parser every APK check reads the archive through.

An APK is read by several tools that must all see the same archive: the
APK Signature Scheme v2 / v3 digest (core.apk_signature), the JAR (v1)
verification (core.fetch_app.jar_verify, through ``zipfile``), the analysis
and Android itself. They disagree when a file is built to be read
differently (a "Janus" polyglot: a DEX in front of a v1-signed archive, a
second end record in the comment, a gap between entries that nothing
digests). :func:`parse` is the single reading of the structure and it
refuses everything that leaves room for such a difference. In *strict*
mode (the default) it requires:

* exactly one end record: the last ``PK\\x05\\x06`` of the final 64 KiB + 22
  bytes, whose comment length is exact (no byte after the declared comment)
  and whose comment holds no further end record signature; no ZIP64, no
  several disks;
* a central directory that ends where the end record begins, with exactly
  the declared number of records, each well formed (no encryption, only
  *stored* and *deflated*, no ZIP64 sizes, no NUL in a name);
* the first local file header at offset 0 (the file starts with
  ``PK\\x03\\x04``: no DEX, no other prefix), every local header equal to its
  central directory record (name, method, and - without a data descriptor -
  CRC and sizes; with one, the descriptor equal), and the records following
  each other with no overlap and no gap but a hole of zero bytes only (AGP's
  zipflinger leaves such holes; no header or payload fits in them), the last
  one ending at the central directory - or at an APK Signing Block that sits directly
  before it (its size at both ends, the magic ``APK Sig Block 42``). Whether
  that block holds a valid v2 / v3 signature is for core.apk_signature to
  decide; this module only guarantees that no other byte is hidden.

*Loose* mode (``strict=False``, for an IPA, whose structure Apple's tools
write) keeps the end record and central directory checks and skips the
local header and layout checks.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

EOCD_SIG = b"PK\x05\x06"
CD_SIG = b"PK\x01\x02"
LFH_SIG = b"PK\x03\x04"
DD_SIG = b"PK\x07\x08"
ZIP64_LOCATOR_SIG = b"PK\x06\x07"
MAGIC = b"APK Sig Block 42"
EOCD_SIZE = 22
CD_SIZE = 46
LFH_SIZE = 30
MAX_ENTRIES = 100_000
MAX_CD_BYTES = 64 << 20

_CD = struct.Struct("<4sHHHHHHIIIHHHHHII")
_LFH = struct.Struct("<4sHHHHHIIIHH")


class ZipLayoutError(ValueError):
    """The archive's structure is not one every reader reads the same way."""


class ZipLayoutTooBig(ZipLayoutError):
    """A bound is exceeded (a hostile count or size) or ZIP64 is needed."""


@dataclass(frozen=True)
class ZipEntry:
    name_raw: bytes
    flags: int
    method: int
    crc: int
    compressed: int
    size: int
    offset: int                     # of the local file header
    #: the ends the entry's record can have (data, or data + descriptor)
    ends: tuple[int, ...] = ()
    end: int = 0                    # the chosen end (strict mode)

    @property
    def name(self) -> str:
        return self.name_raw.decode("utf-8" if self.flags & 0x800 else "cp437", "replace")


@dataclass
class ZipLayout:
    entries: list[ZipEntry] = field(default_factory=list)      # central directory order
    eocd_offset: int = 0
    cd_offset: int = 0
    cd_size: int = 0
    comment: bytes = b""
    #: where the last entry ends: the central directory's offset, or the
    #: start of the APK Signing Block that sits before it
    entries_end: int = 0
    #: the offset of the APK Signing Block, None when there is none
    signing_block_start: int | None = None
    strict: bool = True


def _u64(data, at: int) -> int:
    return struct.unpack_from("<Q", data, at)[0]


def find_eocd(data) -> tuple[int, int]:
    """(offset of the end record, comment length); ZipLayoutError unless
    there is exactly one consistent end record with a clean comment."""
    n = len(data)
    if n < EOCD_SIZE:
        raise ZipLayoutError("the file is no ZIP archive (too short)")
    low = max(0, n - EOCD_SIZE - 0xFFFF)
    tail = bytes(data[low:])
    at = tail.rfind(EOCD_SIG)
    if at < 0:
        raise ZipLayoutError("the file is no ZIP archive (no end of central directory)")
    at += low
    if at + EOCD_SIZE > n:
        raise ZipLayoutError("the end of central directory is cut short")
    comment_len = struct.unpack_from("<H", data, at + 20)[0]
    if at + EOCD_SIZE + comment_len != n:
        raise ZipLayoutError(
            "the end of central directory does not end the file (data after it, or a comment "
            "length that is not the real one)")
    if EOCD_SIG in bytes(data[at + 4:n]):
        raise ZipLayoutError("the end record's comment holds another end record signature")
    if at >= 20 and bytes(data[at - 20:at - 16]) == ZIP64_LOCATOR_SIG:
        raise ZipLayoutTooBig("a ZIP64 archive is not taken")
    return at, comment_len


def parse(data, *, strict: bool = True, max_entries: int = MAX_ENTRIES,
          max_cd_bytes: int = MAX_CD_BYTES) -> ZipLayout:
    """The checked :class:`ZipLayout` of *data* (bytes or an mmap); see the
    module for what is refused. ZipLayoutError says why."""
    n = len(data)
    eocd, comment_len = find_eocd(data)
    disk, cd_disk, here, total, cd_size, cd_offset = struct.unpack_from("<HHHHII", data, eocd + 4)
    if disk or cd_disk or here != total:
        raise ZipLayoutError("a ZIP archive of several disks is not taken")
    if total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
        raise ZipLayoutTooBig("a ZIP64 archive is not taken")
    if total > max_entries:
        raise ZipLayoutTooBig(f"the archive lists {total} entries (at most {max_entries})")
    if cd_size > max_cd_bytes:
        raise ZipLayoutTooBig("the archive's central directory is too large")
    if cd_offset + cd_size != eocd:
        raise ZipLayoutError("the central directory does not end where the archive's end "
                             "record begins")
    if total * CD_SIZE > cd_size:
        raise ZipLayoutError("the central directory is smaller than its entry count needs")
    cd = bytes(data[cd_offset:cd_offset + cd_size])
    entries: list[ZipEntry] = []
    names: set[bytes] = set()
    pos = 0
    for _ in range(total):
        if pos + CD_SIZE > len(cd):
            raise ZipLayoutError("the central directory is cut short")
        (sig, _vm, _vn, flags, method, _t, _d, crc, csize, usize, nlen, elen, clen, disk_start,
         _ia, _ea, lho) = _CD.unpack_from(cd, pos)
        if sig != CD_SIG:
            raise ZipLayoutError("a central directory record is malformed")
        end = pos + CD_SIZE + nlen + elen + clen
        if end > len(cd):
            raise ZipLayoutError("a central directory record runs past the directory")
        name = cd[pos + CD_SIZE:pos + CD_SIZE + nlen]
        if flags & 0x41:
            raise ZipLayoutError("an encrypted entry is not taken")
        if method not in (0, 8):
            raise ZipLayoutError(f"an entry uses the compression method {method}, which is not taken")
        if method == 0 and csize != usize:
            raise ZipLayoutError("a stored entry's two sizes differ")
        if 0xFFFFFFFF in (csize, usize, lho) or disk_start:
            raise ZipLayoutTooBig("a ZIP64 entry is not taken")
        if not name or b"\x00" in name:
            raise ZipLayoutError("an entry has an empty name or a NUL in its name")
        if lho >= cd_offset:
            raise ZipLayoutError("an entry's local header lies outside the entry area")
        if strict:
            if name in names:
                # (which of two entries of one name a reader takes differs between
                # tools - the "Master Key" shape - so no APK may have such a pair)
                raise ZipLayoutError("the archive lists an entry name twice: "
                                     + name[:80].decode("utf-8", "replace"))
            names.add(name)
        entries.append(ZipEntry(name, flags, method, crc, csize, usize, lho))
        pos = end
    if pos != len(cd):
        raise ZipLayoutError("the central directory holds more than its entry count says")
    layout = ZipLayout(entries=entries, eocd_offset=eocd, cd_offset=cd_offset, cd_size=cd_size,
                       comment=bytes(data[eocd + EOCD_SIZE:n]), entries_end=cd_offset,
                       strict=strict)
    if comment_len != len(layout.comment):          # (cannot differ: find_eocd checked)
        raise ZipLayoutError("the end record's comment length is wrong")
    if strict:
        _check_layout(data, layout)
    return layout


def _record_ends(data, entry: ZipEntry, cd_offset: int) -> ZipEntry:
    """The entry with its local header checked against the central record and
    the possible ends of its record (data, data descriptor)."""
    off = entry.offset
    if off + LFH_SIZE > cd_offset:
        raise ZipLayoutError("a local file header runs past the entry area")
    head = bytes(data[off:off + LFH_SIZE])
    (sig, _v, flags, method, _t, _d, crc, csize, usize, nlen, elen) = _LFH.unpack(head)
    if sig != LFH_SIG:
        raise ZipLayoutError("a local file header is missing where the central directory "
                             "puts it")
    start = off + LFH_SIZE + nlen + elen
    if start > cd_offset:
        raise ZipLayoutError("a local file header runs past the entry area")
    if bytes(data[off + LFH_SIZE:off + LFH_SIZE + nlen]) != entry.name_raw:
        raise ZipLayoutError(f"the local header of {entry.name!r} names another file than "
                             "the central directory")
    if method != entry.method or (flags & 0x0809) != (entry.flags & 0x0809):
        raise ZipLayoutError(f"the local header of {entry.name!r} differs from its central "
                             "directory record (method or flags)")
    end = start + entry.compressed
    if end > cd_offset:
        raise ZipLayoutError(f"the data of {entry.name!r} runs past the entry area")
    if not flags & 0x0008:
        if (crc, csize, usize) != (entry.crc, entry.compressed, entry.size):
            raise ZipLayoutError(f"the local header of {entry.name!r} says other sizes than "
                                 "the central directory")
        return ZipEntry(entry.name_raw, entry.flags, entry.method, entry.crc, entry.compressed,
                        entry.size, entry.offset, (end,), end)
    ends = []
    want = (entry.crc, entry.compressed, entry.size)
    if bytes(data[end:end + 4]) == DD_SIG and end + 16 <= cd_offset and \
            struct.unpack_from("<III", data, end + 4) == want:
        ends.append(end + 16)
    if end + 12 <= cd_offset and struct.unpack_from("<III", data, end) == want:
        ends.append(end + 12)
    if not ends:
        raise ZipLayoutError(f"the data descriptor of {entry.name!r} is missing or differs "
                             "from the central directory")
    return ZipEntry(entry.name_raw, entry.flags, entry.method, entry.crc, entry.compressed,
                    entry.size, entry.offset, tuple(ends), ends[0])


def _zero(data, start: int, end: int) -> bool:
    """Whether data[start:end] is all zero bytes (an empty range is)."""
    step = 1 << 20
    for at in range(start, end, step):
        chunk = bytes(data[at:min(at + step, end)])
        if chunk.count(0) != len(chunk):
            return False
    return True


def _check_layout(data, layout: ZipLayout) -> None:
    cd_offset = layout.cd_offset
    checked = [_record_ends(data, e, cd_offset) for e in layout.entries]
    order = sorted(range(len(checked)), key=lambda i: checked[i].offset)
    # where the signing block starts, if the 16 bytes before the directory say so
    block_start = None
    if cd_offset >= 16 and bytes(data[cd_offset - 16:cd_offset]) == MAGIC:
        if cd_offset < 32:
            raise ZipLayoutError("the APK Signing Block's size is wrong")
        size = _u64(data, cd_offset - 24)
        if size < 24 or size > cd_offset - 8:
            raise ZipLayoutError("the APK Signing Block's size is wrong")
        start = cd_offset - size - 8
        if _u64(data, start) != size:
            raise ZipLayoutError("the APK Signing Block's two sizes differ")
        block_start = start
    limit = block_start if block_start is not None else cd_offset
    expected = 0
    if not checked:
        if limit != 0:
            raise ZipLayoutError("bytes lie before the central directory but no entry does")
    elif checked[order[0]].offset != 0:
        raise ZipLayoutError("the file does not begin with a local file header (PK\\x03\\x04): "
                             "bytes in front of the first entry (a polyglot?)")
    for rank, idx in enumerate(order):
        entry = checked[idx]
        if entry.offset < expected:
            raise ZipLayoutError("entries overlap")
        if not _zero(data, expected, entry.offset):
            raise ZipLayoutError("bytes lie between two entries")
        nxt = checked[order[rank + 1]].offset if rank + 1 < len(order) else limit
        # the record ends where the next one (or the directory / signing block)
        # begins; only zero bytes may lie between (AGP's zipflinger leaves such
        # holes where it dropped or replaced an entry: no header can hide in them)
        match = [e for e in entry.ends if e == nxt] or \
            [e for e in entry.ends if e < nxt and _zero(data, e, nxt)]
        if not match:
            raise ZipLayoutError(
                f"{entry.name!r} does not end where the next record (or the central directory)"
                " begins: a gap or an overlap")
        layout.entries[idx] = ZipEntry(entry.name_raw, entry.flags, entry.method, entry.crc,
                                       entry.compressed, entry.size, entry.offset, entry.ends,
                                       match[0])
        expected = nxt
    layout.entries_end = expected if checked else 0
    layout.signing_block_start = block_start


__all__ = ["MAGIC", "ZipEntry", "ZipLayout", "ZipLayoutError", "ZipLayoutTooBig", "find_eocd", "parse"]
