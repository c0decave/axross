"""A ZIP archive opened with bounds, and entries read in bounded pieces.

``zipfile`` reads the whole central directory when it opens an archive, so
a hostile count or size must be refused before that; an entry's unpacked
size and its ratio to the packed size are checked before a byte is
inflated, and the inflated bytes are counted again while reading (the
header's sizes are the attacker's words).
"""

from __future__ import annotations

import mmap
import os
import stat
import zipfile
from collections.abc import Iterator

from core import zip_layout
from core.fetch_app import consts
from core.fetch_app.model import FetchError

CHUNK = 1 << 18


class ZipTooBig(FetchError):
    """The archive is beyond the bounds (a zip bomb or a hostile count)."""


def open_regular(path) -> tuple[object, int]:
    """(file object, size) of the regular file *path*; no symbolic link."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) \
        | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise FetchError(f"the file cannot be read: {exc.strerror or exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FetchError("the path is no regular file")
        return os.fdopen(fd, "rb"), st.st_size
    except BaseException:
        os.close(fd)
        raise


def read_layout(handle, size: int, *, strict: bool = True,
                max_entries: int = consts.MAX_ZIP_ENTRIES) -> zip_layout.ZipLayout:
    """The :class:`core.zip_layout.ZipLayout` of the open file (the one ZIP
    parser); ZipTooBig / FetchError when it is refused."""
    if size < zip_layout.EOCD_SIZE:
        raise FetchError("the file is no ZIP archive (too short)")
    try:
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
            return zip_layout.parse(mapped, strict=strict, max_entries=max_entries,
                                    max_cd_bytes=consts.MAX_ZIP_CD_BYTES)
    except zip_layout.ZipLayoutTooBig as exc:
        raise ZipTooBig(str(exc)) from None
    except zip_layout.ZipLayoutError as exc:
        raise FetchError(str(exc)) from None
    except (OSError, ValueError) as exc:
        raise FetchError(f"the file cannot be read: {exc}") from None


def archive_of(handle, layout: zip_layout.ZipLayout, *,
               signing_block: bool = True) -> zipfile.ZipFile:
    """``zipfile`` over *handle*, checked to see exactly the entries of
    *layout* (the differential between the two readers). With *signing_block*
    False an APK Signing Block before the central directory is refused (a
    JAR such as entry.jar has none). The caller closes *handle*."""
    if layout.signing_block_start is not None and not signing_block:
        raise FetchError("the archive has an APK Signing Block where none is expected")
    handle.seek(0)
    try:
        archive = zipfile.ZipFile(handle)
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError,
            OverflowError, EOFError) as exc:
        raise FetchError(f"the file is no ZIP archive: {exc}") from None
    try:
        infos = archive.infolist()
        if len(infos) != len(layout.entries):
            raise FetchError("the archive's readers disagree on its entry count (refused)")
        for info, entry in zip(infos, layout.entries):
            if (info.header_offset, info.compress_size, info.file_size, info.CRC,
                    info.compress_type) != (entry.offset, entry.compressed, entry.size,
                                            entry.crc, entry.method) \
                    or info.orig_filename != entry.name:
                raise FetchError("the archive's readers disagree on an entry (refused)")
    except BaseException:
        archive.close()
        raise
    archive.layout = layout             # type: ignore[attr-defined]
    return archive


def _own_handle(archive: zipfile.ZipFile, handle) -> zipfile.ZipFile:
    archive._axross_handle = handle     # closed with the archive
    original = archive.close

    def close() -> None:
        try:
            original()
        finally:
            handle.close()

    archive.close = close               # type: ignore[method-assign]
    return archive


def open_zip(path, *, max_size: int = consts.MAX_APK_VERIFY,
             max_entries: int = consts.MAX_ZIP_ENTRIES, strict: bool = True,
             signing_block: bool = True) -> zipfile.ZipFile:
    """The archive at *path*, once the one parser (core.zip_layout) accepts its
    structure and ``zipfile`` is shown to read the same entries. *strict*
    (default) also demands the layout of an APK / JAR (the first local header
    at offset 0, no gap, nothing after the end record's comment); an IPA is
    opened with ``strict=False``. *signing_block* allows an APK Signing Block
    before the central directory (an APK has one; a JAR such as entry.jar must
    not: pass False)."""
    handle, size = open_regular(path)
    try:
        if size > max_size:
            raise ZipTooBig(f"the file is larger than {max_size} bytes")
        layout = read_layout(handle, size, strict=strict, max_entries=max_entries)
        archive = archive_of(handle, layout, signing_block=signing_block)
    except BaseException:
        handle.close()
        raise
    return _own_handle(archive, handle)


def check_entries(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    """The archive's entries, refused when one name occurs twice (which of
    the two a reader takes differs between tools) or the sum of the
    unpacked sizes is beyond the bound."""
    infos = archive.infolist()
    seen: set[str] = set()
    total = 0
    for info in infos:
        if info.filename in seen:
            raise ZipTooBig(f"the archive lists {info.filename!r} twice")
        seen.add(info.filename)
        if info.is_dir():
            continue
        total += info.file_size
        packed = max(1, info.compress_size)
        if info.file_size > consts.MAX_RATIO_FROM and info.file_size // packed > consts.MAX_RATIO:
            raise ZipTooBig(f"{info.filename!r} unpacks {info.file_size // packed} times its "
                            f"packed size (a zip bomb)")
        if total > consts.MAX_ZIP_TOTAL_UNPACKED:
            raise ZipTooBig("the archive unpacks to more than "
                            f"{consts.MAX_ZIP_TOTAL_UNPACKED} bytes")
    return infos


def iter_entry(archive: zipfile.ZipFile, info: zipfile.ZipInfo,
               limit: int | None = None) -> Iterator[bytes]:
    """The unpacked bytes of *info* in pieces; more than the declared size
    (or *limit*) ends it with ZipTooBig."""
    cap = info.file_size
    got = 0
    try:
        with archive.open(info) as stream:
            while True:
                chunk = stream.read(CHUNK)
                if not chunk:
                    break
                got += len(chunk)
                if got > cap:
                    raise ZipTooBig(f"{info.filename!r} unpacks to more than its size")
                yield chunk
                if limit is not None and got >= limit:
                    break
    except (zipfile.BadZipFile, OSError, EOFError, ValueError, NotImplementedError,
            RuntimeError, OverflowError) as exc:
        raise FetchError(f"{info.filename!r} cannot be read: {exc}") from None


def read_entry(archive: zipfile.ZipFile, name: str, limit: int) -> bytes:
    """The whole entry *name*, at most *limit* bytes (else ZipTooBig)."""
    try:
        info = archive.getinfo(name)
    except KeyError:
        raise FetchError(f"the archive has no {name!r}") from None
    if info.file_size > limit:
        raise ZipTooBig(f"{name!r} is larger than {limit} bytes")
    return b"".join(iter_entry(archive, info, limit))


def is_symlink(info: zipfile.ZipInfo) -> bool:
    return stat.S_ISLNK(info.external_attr >> 16)
