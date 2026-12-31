"""Watermark Spy for audio and video: MP3, FLAC, Ogg / Opus, MP4 / M4A / MOV,
Matroska / WebM, WAV (no Qt).

Tags and IDs by the readers of core.watermark.media_tags and the box /
element walkers here; C2PA in MP4 ``uuid`` boxes; data after the end of
the container; for PCM audio (WAV, and FLAC decoded by ffmpeg when the
security mode allows it) the LSB chi-square and the echo check.
"""

from __future__ import annotations

import os
import struct
import sys
from array import array

from core import metadata_formats as MF
from core.watermark import c2pa as C
from core.watermark import fields as FC
from core.watermark import images as IM
from core.watermark import isobmff as ISO
from core.watermark import media_tags as MT
from core.watermark import model as M
from core.watermark import stego as S
from core.watermark.limits import (
    MAX_AUDIO_SAMPLES,
    MAX_BOX_READ,
    MAX_BOXES,
    TAIL_BYTES,
    Budget,
    isolate,
)

#: Nesting of Matroska master elements read (also of segments of unknown size).
MAX_EBML_DEPTH = 8

MP4_NAMES = {
    "©nam": "title", "©ART": "performer", "©too": "encoder", "©cmt": "comment",
    "©wrt": "composer", "©day": "date", "©alb": "album", "cprt": "copyright",
    "apID": "apid", "ownr": "owner", "purd": "purchasedate", "cnID": "cnid",
    "atID": "artistid", "plID": "playlistid", "geID": "genreid", "sfID": "storefront",
    "cmID": "composerid", "xid ": "vendorid", "©enc": "encodedby", "aART": "albumartist",
    "desc": "description", "ldes": "description", "©des": "description",
    "©xyz": "gpslocation",
}
_STORE_IDS = {"apID", "ownr", "purd", "cnID", "atID", "plID", "sfID", "cmID", "xid ", "geID"}


#: Bytes read to tell the format (an MP3 may start with padding).
SNIFF_BYTES = 1024


def _mpeg_sync(b: bytes) -> bool:
    """An MPEG audio frame header (layer I-III) at the start of *b*."""
    return len(b) >= 3 and b[0] == 0xFF and b[1] & 0xE0 == 0xE0 and b[1] & 0x06 != 0 \
        and b[1] & 0x18 != 0x08 and b[2] & 0xF0 != 0xF0


def _sniff(head: bytes) -> str | None:
    if head[:3] == b"ID3" or head[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2", b"\xff\xfa"):
        return "mp3"
    if len(head) >= 7 and head[0] == 0xFF and head[1] & 0xF6 == 0xF0:
        return "aac"  # ADTS: sync, layer 0
    stripped = head[:SNIFF_BYTES].lstrip(b"\x00")
    if stripped is not head and len(stripped) < len(head) and _mpeg_sync(stripped):
        return "mp3"  # after padding
    if head[:4] == b"fLaC":
        return "flac"
    if head[:4] == b"OggS":
        return "ogg"
    if head[4:8] == b"ftyp" or head[4:8] in (b"moov", b"mdat", b"free", b"wide"):
        return "mp4"
    if head[:4] == b"\x1a\x45\xdf\xa3":
        return "matroska"
    if head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "wav"
    return None


# -- MP4 -------------------------------------------------------------------------------


def _mp4(fh, size: int, fields, report: M.FileReport, budget: Budget) -> None:
    boxes, last, error = ISO.walk(fh, size, budget.check)
    if error:
        report.skipped.append(f"MP4 structure: {error}")
    # Children by their parent's path, once (an ilst of 30 000 items filtered
    # the whole box list per item).
    children: dict[str, list] = {}
    for box in boxes:
        children.setdefault(box.path.rsplit("/", 1)[0], []).append(box)
    for n, box in enumerate(boxes):
        if n % 500 == 0:
            budget.check()
        kind = box.kind.decode("latin-1")
        if box.depth == 0 and box.kind == b"uuid":
            uuid = ISO.uuid_of(fh, box)
            if uuid == C.ISOBMFF_UUID:
                jumbf = C.from_isobmff_uuid(ISO.read_body(fh, box))
                IM._c2pa(report, jumbf or b"", box.body, {"part": "uuid box"}, "c2pa")
            elif uuid == C.XMP_UUID:
                MF.xmp_fields(ISO.read_body(fh, box, MF.MAX_XML_BYTES), fields)
            continue
        if box.kind == b"XMP_" and box.path.endswith("udta/XMP_"):
            MF.xmp_fields(ISO.read_body(fh, box, MF.MAX_XML_BYTES), fields)
        elif box.kind == b"\xa9xyz" and box.path.endswith("/udta/\xa9xyz"):
            # QuickTime's own position (a phone video): size, language, text.
            body = ISO.read_body(fh, box, 256)
            text = body[4:].decode("utf-8", "replace").strip("\x00 ")
            if text:
                fields.add("MP4", "©xyz:gpslocation", text)
        elif box.kind in (b"free", b"skip") and box.depth == 0 and box.size > box.head:
            body = ISO.read_body(fh, box, 65536)
            if body.strip(b"\x00"):
                report.add(M.Finding(
                    M.STEGO, "media.free_box_data", f"Data in an unused '{kind}' box",
                    severity=M.LOW, confidence=0.4, evidence=body.strip(b"\x00")[:48].hex(" "),
                    location={"offset": box.offset}, heuristic=True, removable=True,
                    detector="mp4"))
        elif box.path.count("/ilst/") == 1 and box.path.endswith("/" + kind) and \
                box.path.split("/")[-2] == "ilst":
            _ilst_item(fh, box, children.get(box.path, []), fields, report)
    if 0 < last < size:
        fh.seek(last)
        extra = fh.read(min(4096, size - last))
        IM.appended(report, extra, 0, "MP4 container", "mp4")
        if report.findings and report.findings[-1].kind == "appended.data":
            report.findings[-1].location["offset"] = last


def _ilst_item(fh, item, children, fields, report) -> None:
    """One ``ilst`` item; *children*: its direct child boxes."""
    kind = item.kind.decode("latin-1")
    data = next((b for b in children if b.kind == b"data"), None)
    if data is None:
        return
    raw = ISO.read_body(fh, data, 65536)
    if len(raw) < 8:
        return
    dtype, value = struct.unpack(">I", raw[:4])[0] & 0xFFFFFF, raw[8:]
    if kind == "----":
        name = next((b for b in children if b.kind == b"name"), None)
        label = ISO.read_body(fh, name, 256)[4:].decode("utf-8", "replace") if name else "----"
        text = value.decode("utf-8", "replace") if dtype == 1 else value[:64].hex()
        fields.add("MP4 custom", label, text)
        return
    if dtype == 1:
        text = value.decode("utf-8", "replace")
    elif dtype in (0, 21, 22) and 0 < len(value) <= 8:
        text = str(int.from_bytes(value, "big", signed=dtype == 21))
    else:
        text = f"<{len(value)} bytes>"
    name = MP4_NAMES.get(kind, kind)
    if kind in _STORE_IDS:
        report.add(M.Finding(
            M.TRACKING, "media.store_id",
            "Store purchase or account ID" + (" (Apple ID)" if kind == "apID" else ""),
            severity=M.HIGH if kind in ("apID", "ownr") else M.MEDIUM, confidence=0.85,
            evidence=f"{kind} = {text}", location={"offset": item.offset, "field": kind},
            removable=True, detector="mp4"))
        return
    fields.add("MP4", f"{kind}:{name}", text)


# -- Matroska / WebM -------------------------------------------------------------------

_EBML_MASTER = {0x18538067, 0x1549A966, 0x1254C367, 0x7373, 0x67C8, 0x1941A469, 0x61A7,
                0x63C0}
_EBML_TEXT = {0x7BA9: "title", 0x4D80: "MuxingApp:software", 0x5741: "WritingApp:software",
              0x45A3: "TagName", 0x4487: "TagString", 0x466E: "FileName",
              0x4660: "FileMimeType", 0x467E: "FileDescription"}


def _vint(fh, keep_marker: bool) -> tuple[int, int] | None:
    first = fh.read(1)
    if not first:
        return None
    b = first[0]
    length = 1
    mask = 0x80
    while length <= 8 and not b & mask:
        mask >>= 1
        length += 1
    if length > 8:
        return None
    rest = fh.read(length - 1)
    if len(rest) < length - 1:
        return None
    value = (b if keep_marker else b & (mask - 1))
    for c in rest:
        value = (value << 8) | c
    if not keep_marker and value == (1 << (7 * length)) - 1:
        value = -1  # unknown size
    return value, length


def _matroska(fh, size: int, fields, report: M.FileReport, budget: Budget) -> None:
    count = [0]
    tag_name = [""]
    segment_end = [None]

    def level(start: int, end: int, depth: int) -> None:
        pos = start
        while pos < end and count[0] < MAX_BOXES:
            count[0] += 1
            if count[0] % 1000 == 0:
                budget.check()
            fh.seek(pos)
            ident = _vint(fh, True)
            length = _vint(fh, False) if ident else None
            if ident is None or length is None:
                return
            eid, ilen = ident
            esize, slen = length
            body = pos + ilen + slen
            if esize < 0:
                if eid == 0x18538067 and depth < MAX_EBML_DEPTH:
                    level(body, end, depth + 1)
                elif eid == 0x18538067:
                    report.skipped.append("Matroska: segments nested too deep")
                return  # an element of unknown size: nothing after it is known
            if body + esize > end:
                report.skipped.append(f"Matroska element 0x{eid:X} runs past its parent")
                return
            if eid == 0x18538067 and depth == 0:
                segment_end[0] = body + esize
            if eid in _EBML_MASTER and depth < MAX_EBML_DEPTH:
                level(body, body + esize, depth + 1)
            elif eid == 0x73A4:
                fh.seek(body)
                fields.add("Matroska", "segmentuid", fh.read(min(esize, 32)).hex())
            elif eid == 0x46AE:
                fh.seek(body)
                fields.add("Matroska attachment", "FileUID:imageuniqueid",
                           fh.read(min(esize, 16)).hex())
            elif eid in _EBML_TEXT and esize <= MAX_BOX_READ:
                fh.seek(body)
                text = fh.read(min(esize, 65536)).rstrip(b"\x00").decode("utf-8", "replace")
                if eid == 0x45A3:
                    tag_name[0] = text
                elif eid == 0x4487:
                    fields.add("Matroska tags", tag_name[0] or "tag", text)
                else:
                    fields.add("Matroska", _EBML_TEXT[eid], text)
                if eid == 0x466E:
                    report.add(M.Finding(
                        M.STEGO, "media.attachment", "Attached file in the container",
                        severity=M.LOW, confidence=0.6, evidence=text,
                        location={"offset": pos}, removable=False, detector="matroska"))
            pos = body + esize

    level(0, size, 0)
    if segment_end[0] is not None and segment_end[0] < size:
        fh.seek(segment_end[0])
        extra = fh.read(min(4096, size - segment_end[0]))
        IM.appended(report, extra, 0, "Matroska segment", "matroska")
        if report.findings and report.findings[-1].kind == "appended.data":
            report.findings[-1].location["offset"] = segment_end[0]


# -- PCM audio --------------------------------------------------------------------------


def _pcm_findings(samples, rate: int, report: M.FileReport, source: str) -> None:
    if len(samples) < rate:
        return
    p, pairs = S.chi_square_lsb(S.sample_histogram(samples))
    if p >= 0.95 and pairs >= 64:
        report.add(M.Finding(
            M.STEGO, "stego.audio_lsb",
            "Lowest bits of the samples look like hidden data (heuristic)",
            severity=M.MEDIUM if p >= 0.99 else M.LOW, confidence=0.55 if p >= 0.99 else 0.3,
            evidence=f"{source}: chi-square p={p:.3f} over {pairs} value pairs",
            heuristic=True, detector="stego"))
    quiet = S.silence_lsb(samples)
    if quiet is not None and quiet[1] >= 2 and quiet[1] >= quiet[0] * 0.5:
        report.add(M.Finding(
            M.STEGO, "stego.audio_silence_lsb",
            "Digital silence carries random lowest bits (LSB embedding, heuristic)",
            severity=M.MEDIUM, confidence=0.6,
            evidence=f"{source}: {quiet[1]} of {quiet[0]} silent windows hold only 0/1 "
            f"values, {quiet[2]:.0%} odd",
            heuristic=True, detector="stego"))
    echo = S.echo_delay(samples, rate)
    if echo is None:
        report.skipped.append("echo check: needs numpy (axross[media]) and 1 s of audio")
        return
    delay, share, height = echo
    if share >= 0.6 and height >= 3.0:
        report.add(M.Finding(
            M.STEGO, "stego.audio_echo",
            "A constant short echo in most frames (echo hiding, or the room / an effect)",
            severity=M.LOW, confidence=round(min(0.5, share * 0.6), 2),
            evidence=f"{source}: echo at {delay} samples ({delay / rate * 1000:.2f} ms) "
            f"in {share:.0%} of the frames, {height:.1f} x the median",
            location={"time": 0.0}, heuristic=True, detector="stego"))


def _channel_one(fh, count: int, channels: int, budget: Budget) -> array:
    """The first channel of *count* 16-bit little-endian frames at the file
    position, read in pieces: never one Python int per sample of every
    channel (16 channels made 1.6 GiB)."""
    out = array("h")
    frame = 2 * channels
    step = max(1, (1024 * 1024) // frame)
    left = count
    while left > 0:
        raw = fh.read(min(left, step) * frame)
        got = len(raw) // frame
        if not got:
            break
        piece = array("h")
        piece.frombytes(raw[:got * frame])
        if sys.byteorder == "big":
            piece.byteswap()
        out.extend(piece[0::channels])
        left -= got
        budget.check()
    return out


def _wav(fh, size: int, fields, report: M.FileReport, budget: Budget) -> tuple | None:
    """Walk the RIFF chunks; the PCM ``data`` chunk to analyse, as
    ``(offset, frames, channels, rate)`` (or None)."""
    pcm = None
    pos = 12
    fmt = None
    chunks = 0
    while pos + 8 <= size and chunks < MAX_BOXES:
        chunks += 1
        if chunks % 1000 == 0:
            budget.check()
        fh.seek(pos)
        head = fh.read(8)
        kind, n = head[:4], struct.unpack("<I", head[4:8])[0]
        if kind == b"fmt ":
            body = fh.read(min(n, 64))
            if len(body) >= 16:
                tag, ch, rate, _br, _al, bits = struct.unpack("<HHIIHH", body[:16])
                fmt = (tag, ch, rate, bits)
        elif kind == b"LIST":
            body = fh.read(min(n, MAX_BOX_READ))
            if body[:4] == b"INFO":
                MT.riff_info(body, fields)
        elif kind == b"bext":
            MT.bext(fh.read(min(n, 4096)), fields)
        elif kind in (b"_PMX", b"iXML"):
            body = fh.read(min(n, MF.MAX_XML_BYTES))
            if kind == b"_PMX":
                MF.xmp_fields(body, fields)
            else:
                fields.add("iXML", "document", f"<{n} bytes>")
        elif kind in (b"id3 ", b"ID3 "):
            MT.id3v2(fh.read(min(n, MAX_BOX_READ)), fields, report)
        elif kind == b"data" and fmt and fmt[0] in (1, 0xFFFE) and fmt[3] == 16 \
                and 1 <= fmt[1] <= 16 and pcm is None:
            pcm = (pos + 8, min(n // (2 * fmt[1]), MAX_AUDIO_SAMPLES), fmt[1], fmt[2])
        pos += 8 + n + (n & 1)
    if pos < size:
        fh.seek(pos)
        IM.appended(report, fh.read(4096), 0, "RIFF file", "wav")
        if report.findings and report.findings[-1].kind == "appended.data":
            report.findings[-1].location["offset"] = pos
    return pcm


def _wav_samples(fh, pcm: tuple, report: M.FileReport, budget: Budget) -> None:
    offset, frames, channels, rate = pcm
    fh.seek(offset)
    samples = _channel_one(fh, frames, channels, budget)
    report.analysed.append("stego:audio")
    _pcm_findings(samples, rate, report, "WAV channel 1")


def _for_child(path: str) -> str:
    """*path* as another process opens it: this process's /proc/self/fd/N
    (core.watermark.scan.Pinned) is /proc/<pid>/fd/N for ffmpeg."""
    if path.startswith("/proc/self/fd/"):
        return f"/proc/{os.getpid()}/fd/" + path.rsplit("/", 1)[1]
    return path


def _flac_samples(path: str, info: dict, report: M.FileReport, options: dict) -> None:
    if not options.get("external_tools", False):
        report.skipped.append("FLAC sample checks: running ffmpeg is not allowed "
                              "(security mode), or not asked for")
        return
    if info.get("bits") != 16:
        report.skipped.append("FLAC sample checks: only 16-bit audio is analysed")
        return
    ffmpeg = MF.ffmpeg_path()
    if ffmpeg is None:
        report.skipped.append("FLAC sample checks: ffmpeg is not installed")
        return
    seconds = MAX_AUDIO_SAMPLES / max(8000, info.get("rate", 44100))
    # Only the FLAC demuxer, only local files: ffmpeg never picks a reader by
    # its own probe (as the cleaner's whitelists do).
    argv = [ffmpeg, "-nostdin", "-v", "error", "-protocol_whitelist", "file,pipe",
            "-format_whitelist", "flac", "-f", "flac", "-t", f"{seconds:.1f}",
            "-i", MF._ff_input(_for_child(path)),
            "-map", "0:a:0", "-af", "pan=mono|c0=c0", "-f", "s16le", "-acodec", "pcm_s16le",
            "pipe:1"]
    try:
        code, out, _err = MF.run_bounded(argv, timeout=30.0, max_output=MAX_AUDIO_SAMPLES * 2 + 4096,
                                         die_with_parent=True)
    except MF.FormatError as exc:
        report.skipped.append(f"FLAC sample checks: {exc}")
        return
    if code != 0:
        report.skipped.append("FLAC sample checks: ffmpeg could not decode the file")
        return
    samples = array("h")
    samples.frombytes(out[: len(out) // 2 * 2])
    if sys.byteorder == "big":
        samples.byteswap()
    report.analysed.append("stego:audio")
    _pcm_findings(samples, info.get("rate", 44100), report, "FLAC channel 1 (ffmpeg)")


def scan(path: str, size: int, report: M.FileReport, budget: Budget, options: dict) -> None:
    fields = MF._Fields()
    try:
        with open(path, "rb") as fh:
            head = fh.read(SNIFF_BYTES)
            fmt = _sniff(head)
            if fmt is None:
                report.error = "not an audio or video format Watermark Spy reads"
                return
            report.analysed.append(f"media:{fmt}")
            _scan_format(fh, path, size, fmt, fields, report, budget, options)
    finally:
        # The tags read so far are reported whatever stopped the walk (they
        # were all lost to one exception before).
        if fields.truncated:
            report.truncated = True
        FC.classify(fields, report, "metadata")


def _scan_format(fh, path, size, fmt, fields, report, budget, options) -> None:
    if fmt == "mp3":
        def tags(_sub: Budget) -> None:
            fh.seek(0)
            MT.id3v2(fh.read(MAX_BOX_READ), fields, report)
            fh.seek(max(0, size - TAIL_BYTES))
            tail = fh.read()
            MT.id3v1(tail, fields)
            if b"APETAGEX" in tail:
                fields.add("APE", "tag", "APEv2 tag present")

        isolate(report, "mp3", budget, tags)
        report.skipped.append("hidden data in MP3 frames is not analysed")
    elif fmt == "aac":
        report.skipped.append("raw AAC (ADTS) has no tags; hidden data in the audio stream is "
                              "not analysed")
    elif fmt == "flac":
        info: list = []
        isolate(report, "flac", budget,
                lambda _sub: info.append(MT.flac(fh, size, fields, report)))
        if info and info[0]:
            isolate(report, "stego:audio", budget,
                    lambda _sub: _flac_samples(path, info[0], report, options))
    elif fmt == "ogg":
        isolate(report, "ogg", budget, lambda sub: MT.ogg(fh, size, fields, report, sub.check))
        report.skipped.append("hidden data in Vorbis / Opus audio is not analysed")
    elif fmt == "mp4":
        isolate(report, "mp4", budget, lambda sub: _mp4(fh, size, fields, report, sub))
        report.skipped.append("hidden data in the audio / video streams is not analysed")
    elif fmt == "matroska":
        isolate(report, "matroska", budget,
                lambda sub: _matroska(fh, size, fields, report, sub))
        report.skipped.append("hidden data in the audio / video streams is not analysed")
    elif fmt == "wav":
        pcm: list = []
        isolate(report, "wav", budget, lambda sub: pcm.append(_wav(fh, size, fields, report, sub)))
        if pcm and pcm[0]:
            isolate(report, "stego:audio", budget,
                    lambda sub: _wav_samples(fh, pcm[0], report, sub))
