"""Tag readers for Watermark Spy: ID3, Vorbis comments, FLAC, Ogg, RIFF INFO (no Qt).

Own small readers instead of ffprobe: they run in the paranoid security
mode too (no external program sees the file) and keep what ffprobe drops
(ID3 PRIV / UFID owners, FLAC application blocks). Every reader is
bounded and yields ``core.metadata_formats.Field`` values; findings that
need more than a field (private frames, unique IDs) are added directly.
"""

from __future__ import annotations

import struct

from core.watermark import model as M
from core.watermark.limits import MAX_BOX_READ

ID3_NAMES = {
    "TIT2": "title", "TPE1": "performer", "TALB": "album", "TENC": "encodedby",
    "TSSE": "software", "TOWN": "owner", "TCOP": "copyright", "TPUB": "publisher",
    "TPE2": "band", "TCOM": "composer", "TEXT": "lyricist", "TDRC": "date",
    "TYER": "year", "TCON": "genre", "TRCK": "track", "TSRC": "isrc", "WOAF": "url",
    "WCOM": "url", "WPAY": "url", "TDEN": "encodingtime", "TDTG": "taggingtime",
    "TMED": "media", "TFLT": "filetype", "TOFN": "originalfilename", "TIT1": "grouping",
}


def _syncsafe(b: bytes) -> int:
    return (b[0] << 21) | (b[1] << 14) | (b[2] << 7) | b[3]


def _decode(enc: int, raw: bytes) -> str:
    try:
        if enc == 1:
            return raw.decode("utf-16", errors="replace")
        if enc == 2:
            return raw.decode("utf-16-be", errors="replace")
        if enc == 3:
            return raw.decode("utf-8", errors="replace")
        return raw.decode("latin-1")
    except (LookupError, ValueError):
        return raw.decode("latin-1")


def _split(enc: int, raw: bytes) -> tuple[bytes, bytes]:
    """Split *raw* at its first terminator for encoding *enc*."""
    if enc in (1, 2):
        for i in range(0, len(raw) - 1, 2):
            if raw[i:i + 2] == b"\x00\x00":
                return raw[:i], raw[i + 2:]
        return raw, b""
    head, _, tail = raw.partition(b"\x00")
    return head, tail


def id3v2(data: bytes, fields, report: M.FileReport) -> int:
    """Fields of an ID3v2 tag at the start of *data*; the tag's length."""
    if len(data) < 10 or data[:3] != b"ID3":
        return 0
    major, flags = data[3], data[5]
    size = _syncsafe(data[6:10])
    body = data[10:10 + size]
    if flags & 0x80 and major < 4:
        body = body.replace(b"\xff\x00", b"\xff")
    pos = 0
    if flags & 0x40 and len(body) >= 4:
        ext = _syncsafe(body[:4]) if major == 4 else struct.unpack(">I", body[:4])[0] + 4
        pos = min(len(body), max(4, ext))
    id_len, head = (3, 6) if major == 2 else (4, 10)
    count = 0
    while pos + head <= len(body) and count < 2000:
        fid = body[pos:pos + id_len].decode("latin-1", "replace")
        if not fid.strip("\x00") or not fid.isalnum():
            break
        if major == 2:
            fsize = int.from_bytes(body[pos + 3:pos + 6], "big")
        elif major == 4:
            fsize = _syncsafe(body[pos + 4:pos + 8])
        else:
            fsize = struct.unpack(">I", body[pos + 4:pos + 8])[0]
        payload = body[pos + head:pos + head + fsize]
        offset = 10 + pos
        pos += head + fsize
        count += 1
        if not payload:
            continue
        _frame(fid, payload, offset, fields, report)
    return 10 + size + (10 if flags & 0x10 else 0)


def _frame(fid: str, payload: bytes, offset: int, fields, report: M.FileReport) -> None:
    enc = payload[0]
    if fid in ("TXXX", "TXX"):
        desc, value = _split(enc, payload[1:])
        # A user-defined frame: classified like a custom property (a key
        # such as CustomerID is a recipient hint).
        fields.add("ID3 user-defined", f"TXXX:{_decode(enc, desc)}", _decode(enc, value))
    elif fid in ("COMM", "COM", "USLT"):
        desc, value = _split(enc, payload[4:])
        fields.add("ID3", f"{fid}:comment", _decode(enc, value))
    elif fid in ("PRIV", "UFID", "UFI"):
        owner, value = payload.partition(b"\x00")[::2]
        kind = "media.private_frame" if fid == "PRIV" else "media.unique_file_id"
        public = _public_owner(owner.decode("latin-1", "replace"))
        printable = bool(value[:64]) and all(32 <= c < 127 for c in value[:64])
        report.add(M.Finding(
            M.TRACKING, kind,
            ("Private ID3 frame (vendor data, often a purchase or account ID)" if fid == "PRIV"
             else "Unique file identifier (ID3 UFID)")
            + (" - a public database ID, the same in every copy" if public else ""),
            severity=M.INFO if public else M.MEDIUM, confidence=0.9 if public else 0.7,
            evidence=f"{owner.decode('latin-1', 'replace')}: "
            + (value[:64].decode("latin-1") if printable else value[:32].hex()),
            location={"offset": offset, "field": f"ID3 {fid}"}, removable=True,
            detector="id3"))
    elif fid in ("WXXX", "WXX"):
        desc, value = _split(enc, payload[1:])
        fields.add("ID3", f"WXXX:{_decode(enc, desc) or 'url'}", value.decode("latin-1"))
    elif fid in ("GEOB", "GEO"):
        mime, rest = payload[1:].partition(b"\x00")[::2]
        name, rest = _split(enc, rest)
        report.add(M.Finding(
            M.STEGO, "media.embedded_object", "Embedded object in the tags (ID3 GEOB)",
            severity=M.MEDIUM, confidence=0.6,
            evidence=f"{mime.decode('latin-1')} {_decode(enc, name)} ({len(payload)} bytes)",
            location={"offset": offset}, removable=True, detector="id3"))
    elif fid in ("APIC", "PIC"):
        fields.add("ID3", "APIC:picture", f"<{len(payload)} bytes>")
    elif fid.startswith(("T", "W")):
        name = ID3_NAMES.get(fid, fid)
        value = _decode(enc, payload[1:]) if fid.startswith("T") else payload.decode("latin-1")
        fields.add("ID3", f"{fid}:{name}", value.replace("\x00", " / ").strip(" /"))


#: ID3 UFID / PRIV owners whose values are the same for every copy (a public
#: database's recording ID, loudness data of Windows Media Player).
_PUBLIC_OWNERS = ("http://musicbrainz.org", "musicbrainz", "averagelevel", "peakvalue",
                  "wm/mediaclassprimaryid", "wm/mediaclasssecondaryid", "wm/provider",
                  "com.apple.streaming.transportstreamtimestamp", "http://www.cddb.com/id3/")


def _public_owner(owner: str) -> bool:
    owner = owner.strip().lower()
    return any(owner == p or owner.startswith(p) for p in _PUBLIC_OWNERS)


def id3v1(tail: bytes, fields) -> None:
    if len(tail) >= 128 and tail[-128:-125] == b"TAG":
        tag = tail[-128:]
        comment = tag[97:127].rstrip(b"\x00 ")
        if comment:
            fields.add("ID3v1", "comment", comment.decode("latin-1"))


def vorbis_comments(data: bytes, fields, group: str) -> None:
    """A Vorbis comment block (little-endian lengths), as FLAC and Ogg keep it."""
    try:
        (vlen,) = struct.unpack_from("<I", data, 0)
        vendor = data[4:4 + vlen].decode("utf-8", "replace")
        fields.add(group, "vendor:software", vendor)
        pos = 4 + vlen
        (count,) = struct.unpack_from("<I", data, pos)
        pos += 4
        for _ in range(min(count, 5000)):
            (n,) = struct.unpack_from("<I", data, pos)
            entry = data[pos + 4:pos + 4 + n].decode("utf-8", "replace")
            pos += 4 + n
            key, _, value = entry.partition("=")
            fields.add(group, _vorbis_name(key), value)
    except struct.error:
        fields.add(group, "comments", "<damaged>")


def _vorbis_name(key: str) -> str:
    k = key.upper()
    mapped = {"ENCODED_BY": "encodedby", "ENCODER": "encoder", "ENCODED-BY": "encodedby",
              "ARTIST": "performer", "COPYRIGHT": "copyright", "LICENSE": "license",
              "ORGANIZATION": "organization", "CONTACT": "contact", "COMMENT": "comment",
              "DESCRIPTION": "description"}.get(k)
    return f"{key}:{mapped}" if mapped else key


def flac(fh, size: int, fields, report: M.FileReport) -> dict:
    """FLAC metadata blocks; returns STREAMINFO ``{"rate", "channels", "bits"}``."""
    info: dict = {}
    fh.seek(0)
    head = fh.read(10)
    start = 0
    if head[:3] == b"ID3":
        start = _syncsafe(head[6:10]) + 10
    fh.seek(start)
    if fh.read(4) != b"fLaC":
        return info
    pos = start + 4
    for _ in range(1000):
        fh.seek(pos)
        header = fh.read(4)
        if len(header) < 4:
            break
        last, btype = header[0] & 0x80, header[0] & 0x7F
        length = int.from_bytes(header[1:4], "big")
        body = fh.read(min(length, MAX_BOX_READ))
        if btype == 0 and len(body) >= 18:
            bits = int.from_bytes(body[10:18], "big")
            info = {"rate": bits >> 44, "channels": ((bits >> 41) & 0x7) + 1,
                    "bits": ((bits >> 36) & 0x1F) + 1}
        elif btype == 4:
            vorbis_comments(body, fields, "FLAC")
        elif btype == 2 and len(body) >= 4:
            report.add(M.Finding(
                M.TRACKING, "media.application_block", "FLAC application block (vendor data)",
                severity=M.LOW, confidence=0.6,
                evidence=f"{body[:4]!r} {len(body)} bytes: {body[4:36].hex()}",
                location={"offset": pos}, removable=True, detector="flac"))
        elif btype == 1 and body.strip(b"\x00"):
            report.add(M.Finding(
                M.STEGO, "media.padding_data", "Data in the FLAC padding (should be zeros)",
                severity=M.MEDIUM, confidence=0.7, evidence=body.strip(b"\x00")[:32].hex(" "),
                location={"offset": pos}, removable=True, detector="flac"))
        elif btype == 6:
            fields.add("FLAC", "picture", f"<{length} bytes>")
        pos += 4 + length
        if last:
            break
    info["audio_offset"] = pos
    return info


def ogg(fh, size: int, fields, report: M.FileReport, check) -> None:
    """The comment packet of the first stream, and data after the last page."""
    pos = 0
    packets: list[bytes] = []
    current = bytearray()
    pages = 0
    serial = None
    while pos + 27 <= size and pages < 500_000:
        if pages % 1000 == 0:
            check()
        fh.seek(pos)
        head = fh.read(27)
        if head[:4] != b"OggS" or len(head) < 27:
            break
        nseg = head[26]
        table = fh.read(nseg)
        body_len = sum(table)
        if serial is None:
            serial = head[14:18]
        if len(packets) < 2 and head[14:18] == serial:
            body = fh.read(body_len)
            i = 0
            for lace in table:
                current += body[i:i + lace]
                i += lace
                if lace < 255:
                    packets.append(bytes(current))
                    current = bytearray()
                    if len(packets) >= 2:
                        break
                if len(current) > MAX_BOX_READ:
                    current = bytearray()
                    break
        pos += 27 + nseg + body_len
        pages += 1
    if len(packets) >= 2:
        tags = packets[1]
        if tags.startswith(b"OpusTags"):
            vorbis_comments(tags[8:], fields, "Opus")
        elif tags.startswith(b"\x03vorbis"):
            vorbis_comments(tags[7:], fields, "Vorbis")
    if pages and pos < size:
        fh.seek(pos)
        extra = fh.read(min(4096, size - pos))
        if extra.strip(b"\x00"):
            report.add(M.Finding(
                M.STEGO, "appended.data", f"{size - pos} bytes after the last Ogg page",
                severity=M.MEDIUM, confidence=0.7, evidence=extra[:48].hex(" "),
                location={"offset": pos}, removable=True, detector="ogg"))


RIFF_INFO = {b"INAM": "title", b"IART": "performer", b"ICMT": "comment", b"ISFT": "software",
             b"IENG": "engineer", b"ICOP": "copyright", b"ITCH": "technician",
             b"ICRD": "date", b"ISRC": "source", b"IPRD": "product", b"ISBJ": "subject"}


def riff_info(data: bytes, fields) -> None:
    pos = 4
    while pos + 8 <= len(data):
        kind = data[pos:pos + 4]
        (n,) = struct.unpack_from("<I", data, pos + 4)
        value = data[pos + 8:pos + 8 + n].rstrip(b"\x00")
        name = RIFF_INFO.get(kind, kind.decode("latin-1", "replace"))
        if kind == b"IENG":
            name = "IENG:author"
        fields.add("RIFF INFO", name, value.decode("latin-1"))
        pos += 8 + n + (n & 1)


def bext(data: bytes, fields) -> None:
    """Broadcast WAV: description, originator and its reference (unique)."""
    if len(data) < 346:
        return
    fields.add("BWF", "description", data[:256].rstrip(b"\x00").decode("latin-1"))
    fields.add("BWF", "originator:software", data[256:288].rstrip(b"\x00").decode("latin-1"))
    fields.add("BWF", "originatorreference", data[288:320].rstrip(b"\x00").decode("latin-1"))


__all__ = ["bext", "flac", "id3v1", "id3v2", "ogg", "riff_info", "vorbis_comments"]
