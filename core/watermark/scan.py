"""Scan one local file: pick the detectors by content, run them, report (no Qt).

This runs inside the scanning child (core.watermark.worker); tests call it
directly. It never raises for what a file contains: a detector that fails
becomes a note on the report.
"""

from __future__ import annotations

import os
import time

from core.watermark import model as M
from core.watermark.limits import (
    SOFT_SECONDS,
    WHOLE_READ_CAP,
    Budget,
    Cancelled,
    Deadline,
    OutOfTime,
)

IMAGE, PDF, OFFICE, AUDIO, VIDEO = "image", "pdf", "office", "audio", "video"
KINDS = (IMAGE, PDF, OFFICE, AUDIO, VIDEO)

EXTENSIONS = {
    IMAGE: {".jpg", ".jpeg", ".jpe", ".jfif", ".png", ".webp", ".tif", ".tiff", ".gif",
            ".heic", ".heif", ".avif"},
    PDF: {".pdf"},
    OFFICE: {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".odt", ".ods", ".odp",
             ".odg"},
    AUDIO: {".mp3", ".flac", ".ogg", ".oga", ".opus", ".m4a", ".m4b", ".wav", ".aac"},
    VIDEO: {".mp4", ".m4v", ".mov", ".mkv", ".webm", ".3gp"},
}


def kind_of(name: str) -> str | None:
    ext = os.path.splitext(name or "")[1].lower()
    for kind, exts in EXTENSIONS.items():
        if ext in exts:
            return kind
    return None


def by_content(head: bytes, name: str) -> str | None:
    """The kind of a file starting with *head* (up to 1 KiB) and named
    *name*: by content, which wins over the extension (audio and video kept
    apart by the name); the one rule of the scan and the cleaner."""
    kind = sniff(head)
    by_name = kind_of(name)
    if kind == AUDIO and by_name == VIDEO:
        return VIDEO
    if kind == VIDEO and by_name == AUDIO:
        return AUDIO
    return kind


def head_of(path: str, size: int = 1024) -> bytes:
    """The first *size* bytes of the local regular file *path* (never
    blocks on a FIFO: opened non-blocking, checked before reading)."""
    import stat as _stat

    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    try:
        if not _stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        return os.read(fd, size)
    finally:
        os.close(fd)


def sniff(head: bytes) -> str | None:
    """The kind by content, which wins over the extension."""
    from core.watermark import images, media

    if head[:5] == b"%PDF-":
        return PDF
    if images.sniff(head) is not None:
        return IMAGE
    if head[:4] == b"PK\x03\x04":
        return OFFICE
    fmt = media._sniff(head)
    if fmt is not None:
        return VIDEO if fmt in ("mp4", "matroska") else AUDIO
    return None


def too_large(size: int, limit: int) -> str:
    return (f"larger than a scan reads ({size // (1024 * 1024)} MB > "
            f"{limit // (1024 * 1024)} MB; a higher open-size limit in Settings > Files raises "
            f"it up to {WHOLE_READ_CAP // (1024 * 1024)} MB)")


def reads_whole(kind: str | None, head: bytes) -> bool:
    """Whether the detectors of *kind* read the file whole (or nearly):
    pictures but HEIC / AVIF, PDFs and Office files. Audio and video are
    read box by box."""
    if kind in (PDF, OFFICE):
        return True
    if kind == IMAGE:
        from core.watermark import images

        return images.sniff(head) != "heif"
    return False


def whole_read_limit(options: dict) -> int:
    """The open-size limit the parent passed (``max_bytes``), never above
    :data:`core.watermark.limits.WHOLE_READ_CAP`."""
    try:
        asked = int(options.get("max_bytes") or WHOLE_READ_CAP)
    except (TypeError, ValueError):
        asked = WHOLE_READ_CAP
    return max(0, min(asked, WHOLE_READ_CAP))


class Replaced(OSError):
    """The file is not the one the parent checked (a link swapped in)."""


def identity_of(st) -> list[int]:
    return [int(st.st_dev), int(st.st_ino)]


class Pinned:
    """The file at *path* opened once and checked to be the one with
    *identity* (``[st_dev, st_ino]`` the parent saw): :attr:`path` is what
    the detectors open - on Linux ``/proc/self/fd/N``, the same open file
    whatever is renamed or linked in its place afterwards; elsewhere the
    path, checked again by :meth:`still_same` when the work is done."""

    def __init__(self, path: str, identity) -> None:
        import stat as _stat

        self.original, self.identity, self.fd = path, list(identity), None
        flags = (os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
                 | getattr(os, "O_BINARY", 0))
        self.fd = os.open(path, flags)
        st = os.fstat(self.fd)
        if identity_of(st) != self.identity or not _stat.S_ISREG(st.st_mode):
            self.close()
            raise Replaced("the file was replaced after it was chosen (not scanned)")
        proc = f"/proc/self/fd/{self.fd}"
        self.path = proc if os.path.exists(proc) else path

    def still_same(self) -> bool:
        if self.path != self.original:
            return True  # read through the descriptor: the same file throughout
        try:
            return identity_of(os.stat(self.original)) == self.identity
        except OSError:
            return False

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def scan_local(path: str, name: str | None = None, options: dict | None = None,
               cancel=None, seconds: float = SOFT_SECONDS) -> M.FileReport:
    """The report of the local file *path* (*name* is what the user sees).
    With ``options["identity"]`` (``[st_dev, st_ino]``) the file is opened
    once and checked to be that one (:class:`Pinned`)."""
    options = dict(options or {})
    identity = options.get("identity")
    if identity is not None:
        display = options.get("display_path") or path
        try:
            pinned = Pinned(path, identity)
        except OSError as exc:
            report = M.FileReport(path=display, name=name or os.path.basename(path))
            report.error = (str(exc) if isinstance(exc, Replaced)
                            else f"cannot read: {exc.strerror or exc}")
            return report
        try:
            report = scan_local(pinned.path, name or os.path.basename(path),
                                {**options, "identity": None, "display_path": display},
                                cancel, seconds)
            if not pinned.still_same():
                return M.FileReport(path=display, name=report.name, kind=report.kind,
                                    error="the file was replaced while it was scanned")
            return report
        finally:
            pinned.close()
    name = name or os.path.basename(path)
    report = M.FileReport(path=options.get("display_path") or path, name=name)
    budget = Budget(seconds, cancel)
    started = time.monotonic()
    try:
        st = os.stat(path)
        report.size = st.st_size
        with open(path, "rb") as fh:
            head = fh.read(1024)
    except OSError as exc:
        report.error = f"cannot read: {exc.strerror or exc}"
        return report
    kind = sniff(head)
    by_name = kind_of(name)
    if kind is None:
        report.kind = by_name
        report.error = "not a file type Watermark Spy reads"
        return report
    if by_name is not None and by_name != kind and not (
            {kind, by_name} <= {AUDIO, VIDEO}):
        report.add(M.Finding(
            M.TRACKING, "file.type_mismatch",
            f"The content is {kind}, the name says {by_name}",
            severity=M.LOW, confidence=0.9, evidence=head[:16].hex(" "), detector="scan"))
    if kind == AUDIO and by_name == VIDEO:
        kind = VIDEO
    if kind == VIDEO and by_name == AUDIO:
        kind = AUDIO
    report.kind = kind
    # The limit goes by the content, not by the name: a PDF named .mp4 is
    # still read whole by pypdf.
    limit = whole_read_limit(options)
    if reads_whole(kind, head) and report.size > limit:
        report.error = too_large(report.size, limit)
        return report
    try:
        if kind == IMAGE:
            from core.watermark import images as mod
        elif kind == PDF:
            from core.watermark import pdf as mod
        elif kind == OFFICE:
            from core.watermark import office as mod
        else:
            from core.watermark import media as mod
        mod.scan(path, report.size, report, budget, options)
    except (OutOfTime, Deadline):
        report.truncated = True
        report.skipped.append(f"stopped after {seconds:g} s: the findings so far are listed")
    except Cancelled:
        report.error = "cancelled"
    except MemoryError:
        report.error = "the file needs more memory than a scan may use"
    except Exception as exc:  # noqa: BLE001 - hostile input must not escape
        report.error = M.excerpt(f"unreadable {kind}: {type(exc).__name__}: {exc}", 300)
    report.seconds = time.monotonic() - started
    return report
