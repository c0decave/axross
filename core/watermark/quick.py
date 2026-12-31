"""The cheap check behind the info card's "Provenance" row (no Qt).

Reads at most the first :data:`HEAD` and the last :data:`TAIL` bytes of a
local file and searches them for byte markers - no parsing, no
decompression - so it is safe and fast enough for the hover card's worker
thread. It can miss what lies elsewhere in the file (a full scan finds it)
and only ever claims what the markers say.

Setting ``watermark_spy_hover`` (bool, default true) in settings.json.
"""

from __future__ import annotations

import os
import stat

from core import open_limits as OL
from core.watermark import scan as SC

SETTING = "watermark_spy_hover"
HEAD = 256 * 1024
TAIL = 64 * 1024
_AI_SOURCES = (b"trainedAlgorithmicMedia", b"compositeWithTrainedAlgorithmicMedia")
_AI_PARAMS = (b"tEXtparameters\x00", b"tEXtprompt\x00", b"iTXtparameters\x00",
              b"tEXtworkflow\x00", b"tEXtDream\x00", b"tEXtsd-metadata\x00")
_ISOBMFF_C2PA = bytes.fromhex("d8fec3d61b0e483c92975828877ec481")

C2PA = "Content Credentials (C2PA)"
AI_SOURCE = "AI-generated (says its metadata)"
AI_PARAMS = "AI generation parameters"
PDF_WATERMARK = "Watermark annotation"


def enabled() -> bool:
    value = OL.read_setting(SETTING, True)
    return value if isinstance(value, bool) else True


def set_enabled(on: bool) -> None:
    if not isinstance(on, bool):
        raise TypeError(f"{SETTING} must be true or false, not {on!r}")
    OL.write_setting(SETTING, on)


#: Windows: FILE_ATTRIBUTE_OFFLINE, _RECALL_ON_OPEN, _RECALL_ON_DATA_ACCESS
#: (OneDrive, Dropbox, iCloud placeholders: reading them downloads them).
_WIN_RECALL = 0x1000 | 0x40000 | 0x400000
#: macOS: SF_DATALESS (an iCloud file whose content is not on the disk).
_MAC_DATALESS = 0x40000000


def placeholder(st) -> bool:
    """Whether *st* is a cloud placeholder whose read would fetch it."""
    if getattr(st, "st_file_attributes", 0) & _WIN_RECALL:
        return True
    return bool(getattr(st, "st_flags", 0) & _MAC_DATALESS)


def _remote_mount(path: str) -> bool:
    """A network, FUSE or phone mount (core.sqlite_remote.mount_reason):
    the hover check does not read there unasked."""
    try:
        from core.sqlite_remote import mount_reason

        return bool(mount_reason(path))
    except Exception:  # noqa: BLE001 - unknown: read as before
        return False


def _png_cabx(head: bytes) -> bool:
    """Whether the PNG starting with *head* has a ``caBX`` (C2PA) chunk among
    the chunks *head* holds - by the chunk walk, not a byte search (four
    bytes "caBX" turn up in about one compressed file in 16 000)."""
    if head[:8] != b"\x89PNG\r\n\x1a\n":
        return False
    pos = 8
    while pos + 8 <= len(head):
        length = int.from_bytes(head[pos:pos + 4], "big")
        kind = head[pos + 4:pos + 8]
        if kind == b"caBX":
            return True
        if kind == b"IEND" or length > 2**31:
            return False
        pos += 12 + length
    return False


def flags(path: str) -> list[str]:
    """Labels of what the cheap check saw in the local file *path* (English;
    the card translates them). Cloud placeholders and files on network,
    FUSE or phone mounts are not read (the hover asks nobody)."""
    if SC.kind_of(path) not in (SC.IMAGE, SC.PDF, SC.AUDIO, SC.VIDEO):
        return []
    try:
        if placeholder(os.stat(path)) or _remote_mount(path):
            return []
    except OSError:
        return []
    try:
        # O_NONBLOCK: a FIFO named like a picture must not hold the card's thread.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return []
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return []
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            head = fh.read(HEAD)
            tail = b""
            if st.st_size > HEAD:
                fh.seek(max(HEAD, st.st_size - TAIL))
                tail = fh.read(TAIL)
    except OSError:
        return []
    finally:
        if fd >= 0:
            os.close(fd)
    data = head + tail
    found = []
    if (b"jumb" in data and b"c2pa" in data) or _png_cabx(head) or _ISOBMFF_C2PA in data:
        found.append(C2PA)
    if any(marker in data for marker in _AI_SOURCES):
        found.append(AI_SOURCE)
    if any(marker in head for marker in _AI_PARAMS):
        found.append(AI_PARAMS)
    if head[:5] == b"%PDF-" and (b"/Subtype/Watermark" in data or b"/Subtype /Watermark" in data):
        found.append(PDF_WATERMARK)
    return found
