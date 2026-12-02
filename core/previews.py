"""Local-only preview helpers: MIME detection, thumbnails, external open.

These helpers are **disabled by default on remote backends**. Decoding
an image from an S3 bucket means downloading bytes and then running
them through QImageReader / libpng / libjpeg — decoders have a long
history of CVEs, so we treat input as attacker-controlled and require
an explicit "this backend is local, I trust its filesystem" flag
before touching the file.

Security model
--------------
* Gated on :attr:`BackendCapabilities.is_local` == True.
* All helpers raise :class:`PreviewNotAvailable` when the backend is
  not local — they never silently skip.
* MIME detection is extension + content-sniff via ``QMimeDatabase``.
  We don't trust the filename alone because a ``.txt`` file might be
  a ZIP; we don't trust the content alone because a malicious
  attacker can forge magic bytes. QMimeDatabase combines both.
* Thumbnail generation:
  - Rejects files larger than :data:`MAX_INPUT_SIZE` (50 MiB default)
    so we never feed a decoder a multi-GB "image".
  - Rejects declared dimensions beyond :data:`MAX_DIMENSION`
    (20 000px) to block decompression bombs.
  - Sets ``QImageReader.setAllocationLimit`` (Qt 6) so the decoder's
    internal allocator caps out at a safe value.
  - Uses ``setScaledSize`` so we don't fully decode before scaling.
  - Only allow-list common lossy/lossless raster MIMEs; SVG is
    excluded by default because it can contain script / external
    references (XXE risk). A caller may opt in with ``allow_svg=True``
    (the media viewer); the source then has to pass :func:`svg_refusal`
    (no DOCTYPE / entities, no scripts, no reference outside the file)
    and is drawn by QtSvg's static Tiny-1.2 renderer.
* :func:`decode_image` is the full-window variant of :func:`thumbnail`:
  same gates, no cache, up to :data:`VIEWER_MAX_EDGE` px.
* The decoders never run in this process: the checks above run here, the
  decode itself (Qt's plugins, Pillow) in a pooled child that is killed
  past its time and capped in memory (:mod:`core.image_worker`). A crafted
  picture that keeps a decoder busy or crashes it ends only that child.
* External open:
  - Rejects NUL bytes, absolute paths outside the given root, and
    non-existent paths.
  - Uses ``QDesktopServices.openUrl`` rather than ``os.system`` /
    ``subprocess.shell=True``. The underlying handler is whatever
    the desktop session registered; we don't try to second-guess it.

Thumbnail cache
---------------
Thumbnails are content-addressed by ``(abspath, mtime, size)`` and
cached under ``$XDG_CACHE_HOME/axross/thumbnails/`` as PNG files.
A cache hit avoids re-decoding — crucial for large image
directories.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import logging
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from core import svg_gate

if TYPE_CHECKING:  # pragma: no cover
    pass

log = logging.getLogger(__name__)

# Optional Pillow fallback. Qt's QImageReader is the primary decoder,
# but its plugin set varies by build (this environment has no TIFF
# plugin, for example). When Qt can't read a format we still trust
# (it's in ALLOWED_THUMBNAIL_MIMES), we fall back to Pillow.
try:
    from PIL import Image as _PILImage
except Exception:  # pragma: no cover - Pillow optional at runtime
    _PILImage = None


# ---------------------------------------------------------------------------
# Security knobs — change with extreme care
# ---------------------------------------------------------------------------

# Largest file we'll feed to an image decoder. 50 MiB is plenty for any
# realistic photo; anything beyond is a sign of a dangerous payload.
MAX_INPUT_SIZE = 50 * 1024 * 1024

# Maximum width or height we'll accept from an image header. Above
# this the file is almost certainly a decompression bomb
# (a 1x1 PNG can declare 100_000 × 100_000 and explode on decode).
MAX_DIMENSION = 20_000

# Pillow's global ``MAX_IMAGE_PIXELS`` is deliberately left at Pillow's
# default: raising it here (it used to be MAX_DIMENSION**2 = 400 million
# pixels) loosened the guard for every other Pillow user in the process -
# the metadata cleaner then decoded 20000 x 20000 bombs. The preview loader
# below checks its own bounds (MAX_DIMENSION, PILLOW_ALLOC_LIMIT_MIB) from
# the header before decoding, which lie inside Pillow's default.

# Qt allocation limit in MiB — applies to every QImageReader we create.
QIMAGE_ALLOC_LIMIT_MIB = 128

# The Pillow fallback is reached exactly when Qt refused (often because
# of QIMAGE_ALLOC_LIMIT_MIB), so it needs its own RGBA decode budget;
# MAX_DIMENSION alone still allows 20000x20000 = 1.6 GiB.
PILLOW_ALLOC_LIMIT_MIB = 512

# Raster formats the fallback may open. Deliberately excludes EPS (runs
# Ghostscript), PDF/WMF/EMF and anything else that is a program or a
# container rather than pixels.
PILLOW_FALLBACK_FORMATS = (
    "PNG", "JPEG", "GIF", "BMP", "WEBP", "TIFF", "PPM", "ICO", "TGA", "PCX", "DDS", "ICNS",
)

# Default thumbnail edge length.
DEFAULT_THUMBNAIL_EDGE = 256

# The quality Qt writes a thumbnail's PNG with. Qt turns it into zlib's
# level as (100 - quality) * 9 // 91: 50 -> 4. Measured on photo tiles: the
# default (level 6) took 5.9 ms at 128 px and 28 ms at 256 px, level 4 takes
# 1.7 and 8 ms for files of the same size (lossless either way).
THUMBNAIL_PNG_QUALITY = 50
# The same level for a thumbnail the Pillow fallback writes.
THUMBNAIL_PNG_LEVEL = (100 - THUMBNAIL_PNG_QUALITY) * 9 // 91

# Longest edge :func:`decode_image` produces by default (the media viewer's
# full-window view). Larger pictures are scaled down while decoding.
VIEWER_MAX_EDGE = 4096

SVG_MIME = "image/svg+xml"

# Largest SVG source the gate reads. SVG is text; anything beyond is not a
# drawing anyone hand-made, and the XML parser should never see it.
MAX_SVG_INPUT_SIZE = 8 * 1024 * 1024

# The most elements an SVG's references may draw: core.svg_gate.
MAX_SVG_USE_EXPANSION = svg_gate.MAX_SVG_USE_EXPANSION

# MIME types we're willing to decode for previews. Anything else is
# refused — even if Qt claims it can read it. Keep this small on
# purpose. SVG is NOT here (script/XXE surface): only callers that pass
# ``allow_svg=True`` (the media viewer) get it, and then only through
# :func:`svg_refusal` and QtSvg's restricted static renderer.
ALLOWED_THUMBNAIL_MIMES: frozenset[str] = frozenset(
    {
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/bmp",
        "image/webp",
        "image/tiff",
        # Netpbm: .ppm, and .pgm / .pbm / .pnm - the same decoders (Qt's
        # ppm plugin reads all three, Pillow's PPM plugin P1-P6) under the
        # same caps. F3 sent them to the image viewer, which refused them.
        "image/x-portable-pixmap",
        "image/x-portable-graymap",
        "image/x-portable-bitmap",
        "image/x-portable-anymap",
    }
)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class PreviewError(Exception):
    """Base for everything this module raises."""


class PreviewNotAvailable(PreviewError):
    """Backend is not local, or the file type isn't previewable."""


class PreviewTooLarge(PreviewError):
    """File exceeds MAX_INPUT_SIZE or MAX_DIMENSION."""


class PreviewIsPdf(PreviewNotAvailable):
    """The file's content is a PDF document (whatever its name says): the
    picture decoders do not draw it; the media viewer shows its first page
    through its PDF path (core.media_load)."""


class PreviewDecodeFailed(PreviewError):
    """The decoder couldn't produce an image even though the file
    passed the gate checks (malformed PNG, corrupted JPEG, etc.)."""


# ---------------------------------------------------------------------------
# Local-only gate
# ---------------------------------------------------------------------------


def _is_local_backend(backend) -> bool:
    """True iff the backend's class is flagged ``is_local`` by the registry
    (its own or a base class's capabilities) or, unregistered, is a
    ``LocalFS``. Anything we can't positively identify is treated as
    remote — safe default. (core.remote_open.is_local_backend: one answer
    for the decoders and for whether a viewer gets a copy.) A standalone
    tool exported without the backends (axross-markdown) knows the local
    disk only."""
    try:
        from core.remote_open import is_local_backend
    except ImportError:
        try:
            from core.local_fs import LocalFS
        except ImportError:
            return False
        return isinstance(backend, LocalFS)
    return is_local_backend(backend)


def _require_local(backend) -> None:
    if not _is_local_backend(backend):
        raise PreviewNotAvailable(
            "preview helpers are restricted to local backends "
            "(set BackendCapabilities.is_local=True to opt in)"
        )


# ---------------------------------------------------------------------------
# Path safety
# ---------------------------------------------------------------------------


def _validate_local_path(path: str) -> str:
    """Normalise + reject unsafe inputs. Returns an absolute path."""
    if not isinstance(path, str) or not path:
        raise ValueError("path must be a non-empty string")
    if "\x00" in path:
        raise ValueError("path contains a NUL byte")
    abs_path = os.path.abspath(os.path.expanduser(path))
    return abs_path


# ---------------------------------------------------------------------------
# MIME detection
# ---------------------------------------------------------------------------


def guess_mime(backend, path: str) -> str:
    """Return the MIME type of *path* on *backend*.

    Raises :class:`PreviewNotAvailable` when the backend is not local.
    Falls back to ``application/octet-stream`` when even the
    combined extension+content sniff can't classify the file.
    """
    _require_local(backend)
    abs_path = _validate_local_path(path)
    if not os.path.isfile(abs_path):
        raise PreviewNotAvailable(f"not a regular file: {abs_path}")
    try:
        from PyQt6.QtCore import QMimeDatabase
    except ImportError:
        # Headless (axross-headless-mcp has no Qt): the content as Pillow
        # reads it, from its own format list only.
        return _pillow_mime(abs_path)
    db = QMimeDatabase()
    mt = db.mimeTypeForFile(abs_path)
    name = mt.name() or "application/octet-stream"
    # QMimeDatabase returns "application/octet-stream" for unknown —
    # pass through without further classification.
    return name


#: Header bytes -> (Pillow format, MIME) of the formats a headless preview
#: reads: told from the first bytes, nothing decoded.
_SIGNATURES = (
    (b"\x89PNG\r\n\x1a\n", "PNG", "image/png"),
    (b"\xff\xd8\xff", "JPEG", "image/jpeg"),
    (b"GIF87a", "GIF", "image/gif"),
    (b"GIF89a", "GIF", "image/gif"),
    (b"BM", "BMP", "image/bmp"),
    (b"II*\x00", "TIFF", "image/tiff"),
    (b"MM\x00*", "TIFF", "image/tiff"),
)


def _sniff(abs_path: str) -> tuple[str, str] | None:
    try:
        with open(abs_path, "rb") as fh:
            head = fh.read(16)
    except OSError:
        return None
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "WEBP", "image/webp"
    # Netpbm: the magic, then whitespace (a text that starts "P1:" is none)
    netpbm = head[2:3] in (b" ", b"\t", b"\r", b"\n")
    if netpbm and head[:2] in (b"P3", b"P6"):
        return "PPM", "image/x-portable-pixmap"
    if netpbm and head[:2] in (b"P2", b"P5"):
        return "PPM", "image/x-portable-graymap"
    if netpbm and head[:2] in (b"P1", b"P4"):
        return "PPM", "image/x-portable-bitmap"
    for magic, fmt, mime in _SIGNATURES:
        if head.startswith(magic):
            return fmt, mime
    return None


def _sniff_format(abs_path: str) -> str | None:
    found = _sniff(abs_path)
    return found[0] if found is not None else None


def _pillow_mime(abs_path: str) -> str:
    """The MIME type of *abs_path* from its first bytes (no decoding: an
    ICO's embedded PNG was decoded in full just to name its type),
    ``application/octet-stream`` for anything else."""
    if _PILImage is None:
        raise PreviewNotAvailable("no image decoder here: neither Qt nor Pillow is installed "
                                  "(pip install Pillow, or axross-headless-mcp[images])")
    found = _sniff(abs_path)
    return found[1] if found is not None else "application/octet-stream"


_QT_GUI: bool | None = None


def _qt_gui() -> bool:
    """Whether Qt's image classes load here (PyQt6 installed and its GUI
    libraries present: a headless host may lack libEGL)."""
    global _QT_GUI
    if _QT_GUI is None:
        try:
            from PyQt6.QtGui import QImageReader  # noqa: F401
        except ImportError:
            _QT_GUI = False
        else:
            _QT_GUI = True
    return _QT_GUI


def preview_available() -> bool:
    """Whether :func:`thumbnail` can decode anything here: Pillow (the
    headless server's ``images`` extra), or PyQt6 being installed. Nothing
    of Qt is imported to answer (the MCP server asks while it starts, and
    its start never touches Qt): PyQt6 is looked up on the path only."""
    if _PILImage is not None:
        return True
    from importlib.machinery import PathFinder

    try:
        return PathFinder.find_spec("PyQt6") is not None
    except (ImportError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Thumbnails
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ThumbnailResult:
    """Outcome of :func:`thumbnail`."""

    data: bytes  # PNG-encoded thumbnail
    mime: str  # source file's MIME
    width: int  # thumbnail width (px)
    height: int  # thumbnail height (px)
    from_cache: bool  # True if served from the on-disk cache


def _cache_root() -> Path:
    from core.xdg_dirs import base_dir

    root = base_dir("XDG_CACHE_HOME") / "axross" / "thumbnails"  # a relative one is ignored
    # Private, as the freedesktop thumbnail rules ask (0700, each file 0600):
    # with the umask's 0755 anyone on a shared machine saw small copies of
    # the user's pictures, also of folders the user keeps closed.
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        if os.name == "posix" and (root.stat().st_mode & 0o077):
            os.chmod(root, 0o700)
    except OSError as exc:
        log.debug("thumbnail cache: cannot make %s private: %s", root, exc)
    return root


#: Part of every cache key; changed when the same file gives another
#: thumbnail. 2: EXIF orientation applied (the earlier ones were sideways).
_CACHE_GENERATION = b"2"


def _cache_key(abs_path: str, mtime: float, size: int, edge: int) -> str:
    h = hashlib.sha256()
    h.update(_CACHE_GENERATION + b"\x00")
    h.update(abs_path.encode("utf-8", errors="replace"))
    h.update(b"\x00")
    # Full mtime precision: rapid write/read/write within one second
    # still invalidates the cache. ``int(mtime)`` would have kept the
    # stale thumbnail in that window.
    h.update(f"{mtime:.6f}:{size}:{edge}".encode("ascii"))
    return h.hexdigest()


#: Thumbnails kept on disk: past CACHE_MAX_FILES the least recently used go
#: until CACHE_KEEP_FILES are left (a thumbnail is 5-60 KB; every one ever
#: made stayed - gigabytes after a large photo library). Looked at every
#: CACHE_PRUNE_EVERY stores.
CACHE_MAX_FILES = 20_000
CACHE_KEEP_FILES = 16_000
CACHE_PRUNE_EVERY = 200
_stores = 0
_prune_lock = threading.Lock()


def _load_cached(cache_file: Path) -> bytes | None:
    try:
        if cache_file.is_file():
            data = cache_file.read_bytes()
            with contextlib.suppress(OSError):
                os.utime(cache_file)  # used: the last to go when the cache is pruned
            return data
    except OSError as exc:
        log.debug("thumbnail cache read failed: %s", exc)
    return None


def _prune_cache(root: Path) -> None:
    """Remove the least recently used thumbnails past CACHE_MAX_FILES."""
    if not _prune_lock.acquire(blocking=False):
        return  # another thread prunes
    try:
        entries = []
        with os.scandir(root) as it:
            for entry in it:
                if entry.name.endswith(".png") and entry.is_file(follow_symlinks=False):
                    with contextlib.suppress(OSError):
                        entries.append((entry.stat(follow_symlinks=False).st_mtime, entry.path))
        if len(entries) <= CACHE_MAX_FILES:
            return
        entries.sort()
        for _mtime, path in entries[:len(entries) - CACHE_KEEP_FILES]:
            with contextlib.suppress(OSError):
                os.unlink(path)
    except OSError as exc:
        log.debug("thumbnail cache prune failed: %s", exc)
    finally:
        _prune_lock.release()


def _store_cached(cache_file: Path, data: bytes) -> None:
    # Atomic write: tmp in same dir then rename. Use a per-call random
    # suffix so two parallel thumbnail jobs for the same key don't
    # clobber each other's temp file.
    import secrets as _secrets

    tmp = cache_file.parent / f"{cache_file.name}.{_secrets.token_hex(6)}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, cache_file)
    except OSError as exc:
        log.debug("thumbnail cache write failed: %s", exc)
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return
    global _stores
    _stores += 1
    if _stores % max(1, CACHE_PRUNE_EVERY) == 0:
        _prune_cache(cache_file.parent)


def _decode_with_pillow(abs_path: str, edge: int | None, *, encode: bool = True):
    """Decode *abs_path* with Pillow and return PNG-encoded bytes - or,
    with ``encode=False``, the decoded image itself (mode RGB, RGBA, L, LA
    or P) for :func:`_qimage_from_pillow`: the viewer does not pay for a PNG
    encode and decode of a picture it shows at once.

    This is the fallback for formats Qt's ``QImageReader`` can't read
    in this build (e.g. TIFF when the Qt tiff plugin is absent). The
    same security caps as the Qt path apply:

    * ``MAX_INPUT_SIZE`` (file st_size) is already enforced by the
      caller *before* we ever open the file here.
    * Dimension cap (``MAX_DIMENSION``) is checked from the header
      (``img.size`` is available lazily, before ``.load()``) so a
      decompression bomb is rejected before a full decode.
    * The decoded size (``PILLOW_ALLOC_LIMIT_MIB``) is checked from the
      header too; Pillow's own ``MAX_IMAGE_PIXELS`` guard stays at its
      default as a second layer and is never raised.

    Raises:
      * :class:`PreviewDecodeFailed` — Pillow missing or decode failed.
      * :class:`PreviewTooLarge` — header dimensions or a Pillow
        decompression-bomb error exceed the cap.
    """
    if _PILImage is None:
        raise PreviewDecodeFailed(
            f"{abs_path}: Qt cannot decode this format and Pillow is not "
            f"installed (pip install Pillow for TIFF/extra formats)"
        )

    with _PILLOW_SLOTS:
        return _decode_with_pillow_slot(abs_path, edge, encode=encode)


#: Pillow decodes at once (each may hold up to PILLOW_ALLOC_LIMIT_MIB):
#: three parallel previews of a big picture reached 1.9 GB.
_PILLOW_SLOTS = threading.BoundedSemaphore(2)
#: Pixel copies a decode makes on top of the image itself (the mode
#: conversion, EXIF transpose, the thumbnail): the budget counts them.
PILLOW_COPIES = 3


def _decode_with_pillow_slot(abs_path: str, edge: int | None, *, encode: bool = True):
    # The format from the file's first bytes, and Pillow told to open that
    # one only: its own probing decoded an .ico's embedded PNG in full
    # (13000x13000, 700 MB) before any check ran.
    sniffed = _sniff_format(abs_path)
    # Not one of those (the viewer's TGA, PCX, DDS): Pillow's list without
    # the containers that embed a PNG (ICO, ICNS) - Qt reads those itself.
    formats = [sniffed] if sniffed is not None else [
        f for f in PILLOW_FALLBACK_FORMATS if f not in ("ICO", "ICNS")]
    try:
        # An explicit format list: Pillow's default opens EPS, which
        # spawns Ghostscript on load(), and sniffs content rather than
        # the extension, so "x.png" can be a PostScript program.
        img = _PILImage.open(abs_path, formats=formats)
    except _PILImage.DecompressionBombError as exc:
        raise PreviewTooLarge(
            f"{abs_path}: Pillow decompression-bomb guard tripped: {exc}"
        ) from exc
    except Exception as exc:
        raise PreviewDecodeFailed(f"{abs_path}: Pillow could not open file: {exc}") from exc

    # Multi-page formats (TIFF, GIF) — always decode the first frame.
    try:
        img.seek(0)
    except Exception:
        pass

    # Dimension cap from the header, BEFORE a full load — blocks bombs.
    w, h = img.size
    if w > MAX_DIMENSION or h > MAX_DIMENSION:
        raise PreviewTooLarge(
            f"{abs_path}: dimensions {w}x{h} exceed MAX_DIMENSION {MAX_DIMENSION}"
        )

    if edge is not None and img.format == "JPEG":
        # JPEG decodes scaled down by 1/2, 1/4, 1/8 for a thumbnail.
        try:
            img.draft("RGB", (edge, edge))
            w, h = img.size
        except Exception:  # noqa: BLE001 - a full decode then
            pass
    if w * h * 4 * PILLOW_COPIES > PILLOW_ALLOC_LIMIT_MIB * 1024 * 1024:
        raise PreviewTooLarge(
            f"{abs_path}: {w}x{h} would need more than {PILLOW_ALLOC_LIMIT_MIB} MiB to decode"
        )

    try:
        img.load()
    except _PILImage.DecompressionBombError as exc:
        raise PreviewTooLarge(
            f"{abs_path}: Pillow decompression-bomb guard tripped: {exc}"
        ) from exc
    except Exception as exc:
        raise PreviewDecodeFailed(f"{abs_path}: Pillow decode failed: {exc}") from exc

    # Upright as the camera meant it (EXIF / TIFF orientation), as on the
    # Qt path.
    try:
        from PIL import ImageOps

        ImageOps.exif_transpose(img, in_place=True)
    except Exception as exc:  # noqa: BLE001 - a broken tag leaves it as stored
        log.debug("%s: EXIF orientation not applied: %s", abs_path, exc)
    w, h = img.size

    # Convert to a PNG-friendly mode. CMYK / I;16 / YCbCr etc. can't be
    # PNG-encoded directly; RGBA is the safe superset (handles palette
    # transparency too).
    if img.mode not in ("RGB", "RGBA", "L", "LA", "P"):
        try:
            img = img.convert("RGBA")
        except Exception as exc:
            raise PreviewDecodeFailed(
                f"{abs_path}: Pillow mode conversion failed: {exc}"
            ) from exc

    # Downscale only when the image is LARGER than the requested edge.
    # The viewer passes a large edge meaning "full res" — never upscale.
    if edge is not None and max(w, h) > edge:
        img.thumbnail((edge, edge))
    if not encode:
        return img
    return _pillow_png(img, abs_path)


def _pillow_png(img, abs_path: str) -> bytes:
    """*img* (a Pillow image) as PNG bytes at THUMBNAIL_PNG_LEVEL."""
    buf = io.BytesIO()
    try:
        img.save(buf, format="PNG", compress_level=THUMBNAIL_PNG_LEVEL)
    except Exception as exc:
        raise PreviewDecodeFailed(f"{abs_path}: Pillow PNG encode failed: {exc}") from exc
    return buf.getvalue()


def _qimage_from_pillow(img):
    """A QImage of the Pillow image *img* (from :func:`_decode_with_pillow`
    with ``encode=False``) in the format Qt's PNG reader gives the same
    picture: RGB32 for colour, ARGB32 with an alpha channel, Grayscale8 for
    grey - the same pixels the PNG round trip produced."""
    from PyQt6.QtGui import QImage

    if img.mode == "P":
        img = img.convert("RGBA" if "transparency" in img.info else "RGB")
    elif img.mode == "LA":
        img = img.convert("RGBA")
    if img.mode == "RGB":
        source, target = QImage.Format.Format_RGB888, QImage.Format.Format_RGB32
        depth = 3
    elif img.mode == "RGBA":
        source, target = QImage.Format.Format_RGBA8888, QImage.Format.Format_ARGB32
        depth = 4
    elif img.mode == "L":
        source = target = QImage.Format.Format_Grayscale8
        depth = 1
    else:  # pragma: no cover - _decode_with_pillow converts every other mode
        raise PreviewDecodeFailed(f"no QImage for Pillow mode {img.mode!r}")
    width, height = img.size
    data = img.tobytes()
    image = QImage(data, width, height, width * depth, source)
    # convertToFormat / copy make an image that owns its pixels: *data*
    # goes when this returns.
    out = image.convertToFormat(target) if target != source else image.copy()
    if out.isNull():
        raise PreviewDecodeFailed(f"{width}x{height} picture could not be converted")
    return out


def _checked_source(backend, path: str, *, allow_svg: bool) -> tuple[str, os.stat_result, str]:
    """The gates every decode passes first: security mode, local backend,
    a non-empty regular file within the size cap, an allow-listed MIME.

    Returns ``(abs_path, stat, mime)``."""
    from core.security_mode import current_policy, require

    require("automatic previews", current_policy().allow_auto_preview)
    _require_local(backend)
    abs_path = _validate_local_path(path)

    try:
        st = os.stat(abs_path)
    except OSError as exc:
        raise PreviewNotAvailable(f"stat failed: {exc}") from exc
    if st.st_size == 0:
        raise PreviewNotAvailable("file is empty")
    if st.st_size > MAX_INPUT_SIZE:
        raise PreviewTooLarge(
            f"file {abs_path} exceeds MAX_INPUT_SIZE ({st.st_size} > {MAX_INPUT_SIZE})"
        )

    mime = guess_mime(backend, abs_path)
    if mime == SVG_MIME and allow_svg:
        if st.st_size > MAX_SVG_INPUT_SIZE:
            raise PreviewTooLarge(
                f"SVG {abs_path} exceeds MAX_SVG_INPUT_SIZE ({st.st_size} > {MAX_SVG_INPUT_SIZE})"
            )
    elif mime not in ALLOWED_THUMBNAIL_MIMES:
        raise PreviewNotAvailable(f"MIME {mime!r} is not in the thumbnail allow-list")
    return abs_path, st, mime


def _png_bytes(image) -> bytes:
    from PyQt6.QtCore import QBuffer, QIODevice

    buf = QBuffer()
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    if not image.save(buf, "PNG", THUMBNAIL_PNG_QUALITY):
        raise PreviewDecodeFailed("PNG encode of decoded image failed")
    return bytes(buf.data())


# Qt image formats the raster path decodes in this process. A file whose
# content Qt takes for anything else goes to Pillow's own format list, or
# - SVG, PDF - is refused here: an SVG under a raster name (x.png) was
# drawn in-process by Qt's svg imageformat plugin, past svg_refusal() and
# the killable svg_worker child (2 KB: 14 s, 2.2 KB: more than 90 s).
_QT_RASTER_FORMATS: frozenset[str] = frozenset(
    {"png", "jpeg", "jpg", "gif", "bmp", "webp", "tiff", "tif", "ppm", "pgm", "pbm"}
)
_QT_SVG_FORMATS: frozenset[str] = frozenset({"svg", "svgz"})
_QT_REFUSED_FORMATS: frozenset[str] = frozenset({"pdf"})


def _starts_as_pdf(abs_path: str) -> bool:
    """Whether *abs_path* begins as a PDF does (``%PDF``, what Qt's own pdf
    image plugin looks for)."""
    try:
        with open(abs_path, "rb") as fh:
            return fh.read(4) == b"%PDF"
    except OSError:
        return False


def _content_format(abs_path: str) -> str:
    """The image format Qt reads from the first bytes of *abs_path*
    (``"png"``, ``"svg"``, ``"pdf"``... or ``""``): the plugins' cheap
    content checks only, nothing is decoded.

    A PDF is found by its first bytes here too: Qt knows one only through
    its pdf image plugin, which Debian ships apart from QtPdf
    (qt6-image-formats-plugin-pdf) - without it a PDF named x.png went
    to Pillow and ended as "cannot identify image file"."""
    if _starts_as_pdf(abs_path):
        return "pdf"
    try:
        from PyQt6.QtGui import QImageReader
    except ImportError as exc:  # pragma: no cover
        raise PreviewNotAvailable(f"PyQt6.QtGui unavailable: {exc}") from exc
    sniff = QImageReader(abs_path)
    sniff.setDecideFormatFromContent(True)
    return bytes(sniff.format()).decode("ascii", "replace").lower()


def _raster_route(abs_path: str, *, allow_svg: bool) -> str:
    """``"svg"`` when the content is an SVG the caller may draw (through
    :func:`_render_svg`, its gate and its killable worker), else the Qt
    raster format to decode it with (``""``: Pillow). Vector content under
    a raster name is never drawn in this process. Without Qt's image
    classes everything goes to Pillow, which opens only raster formats."""
    if not _qt_gui():
        return ""
    fmt = _content_format(abs_path)
    if fmt in _QT_SVG_FORMATS:
        if allow_svg:
            return "svg"
        raise PreviewNotAvailable(f"{abs_path}: the content is an SVG drawing, not a raster image")
    if fmt == "pdf":
        raise PreviewIsPdf(f"{abs_path}: the content is a PDF document, not an image")
    if fmt in _QT_REFUSED_FORMATS:
        raise PreviewNotAvailable(f"{abs_path}: the content is a {fmt.upper()} document, not an image")
    return fmt if fmt in _QT_RASTER_FORMATS else ""


def _read_raster(abs_path: str, edge: int, fmt: str | None = None):
    """Decode *abs_path* scaled to fit *edge*: ``(QImage, None)`` from Qt, or
    ``(None, pillow_image)`` from the Pillow fallback (not yet encoded).

    *fmt* is the raster format :func:`_raster_route` found (worked out here
    when not given). Qt decodes with that format's handler only, so a file
    swapped for an SVG or a PDF after the check fails instead of being
    drawn; an empty *fmt* goes to Pillow (its own format list)."""
    if fmt is None:
        fmt = _raster_route(abs_path, allow_svg=False)
    if fmt not in _QT_RASTER_FORMATS:
        if fmt:
            raise PreviewNotAvailable(f"{abs_path}: no raster decoder for {fmt!r}")
        return None, _decode_with_pillow(abs_path, edge, encode=False)
    try:
        from PyQt6.QtCore import QSize
        from PyQt6.QtGui import QImage, QImageReader
    except ImportError as exc:  # pragma: no cover
        raise PreviewNotAvailable(f"PyQt6.QtGui unavailable: {exc}") from exc

    # Global per-process cap — libpng/libjpeg won't allocate past this.
    try:
        QImageReader.setAllocationLimit(QIMAGE_ALLOC_LIMIT_MIB)
    except Exception as exc:
        # Older Qt without this API: rely on MAX_DIMENSION gate instead.
        log.debug("QImageReader.setAllocationLimit unavailable: %s", exc)

    reader = QImageReader(abs_path, fmt.encode("ascii"))
    # That format's handler only: no content detection, no other plugin.
    reader.setAutoDetectImageFormat(False)
    # Upright as the camera meant it (EXIF orientation): a phone photo
    # stored sideways was shown, and thumbnailed, sideways. The scaled
    # size below is in stored orientation, which is what Qt applies it to.
    reader.setAutoTransform(True)

    # Sniff declared dimensions BEFORE decoding.
    raw_size = reader.size()
    if raw_size.isValid():
        if raw_size.width() > MAX_DIMENSION or raw_size.height() > MAX_DIMENSION:
            raise PreviewTooLarge(
                f"declared image dimensions "
                f"{raw_size.width()}x{raw_size.height()} "
                f"exceed MAX_DIMENSION={MAX_DIMENSION}"
            )

    # Let Qt scale during decode so we never materialise the full-res
    # raster for a 40-megapixel photo when all we want is a 256-px tile.
    if raw_size.isValid():
        w, h = raw_size.width(), raw_size.height()
        if w > edge or h > edge:
            if w >= h:
                new_w = edge
                new_h = max(1, round(h * edge / w))
            else:
                new_h = edge
                new_w = max(1, round(w * edge / h))
            reader.setScaledSize(QSize(new_w, new_h))

    # Qt-first: only fall back to Pillow when Qt genuinely can't read
    # this format here (no plugin → canRead() False, or read() returns
    # a null QImage). Formats Qt CAN decode (png/jpg/gif/webp/…) stay
    # on the QImageReader path untouched.
    can_read = reader.canRead()
    image: QImage = reader.read() if can_read else QImage()
    if image.isNull():
        # Pillow fallback. The MAX_INPUT_SIZE gate already ran above;
        # _decode_with_pillow re-checks the dimension cap from the
        # header before fully decoding.
        return None, _decode_with_pillow(abs_path, edge, encode=False)
    return image, None


# ---------------------------------------------------------------------------
# SVG (media viewer only, behind allow_svg=True)
# ---------------------------------------------------------------------------

# The gate in front of QtSvg lives in core.svg_gate (the Markdown reader
# draws its SVGs through it too); its names stay here for the callers.
svg_refusal = svg_gate.svg_refusal
_svg_expansion = svg_gate.svg_expansion
_svg_options = svg_gate.svg_options


def _render_svg(abs_path: str, edge: int):
    """Render the SVG at *abs_path* to a QImage whose longer side is *edge*."""
    try:
        from PyQt6.QtGui import QImage
        from PyQt6.QtSvg import QSvgRenderer  # noqa: F401 - the child draws with it
    except ImportError as exc:  # pragma: no cover - QtSvg is part of the wheel
        raise PreviewNotAvailable(f"PyQt6.QtSvg unavailable: {exc}") from exc

    try:
        with open(abs_path, "rb") as fh:
            data = fh.read(MAX_SVG_INPUT_SIZE + 1)
    except OSError as exc:
        raise PreviewNotAvailable(f"cannot read {abs_path}: {exc}") from exc
    if len(data) > MAX_SVG_INPUT_SIZE:
        raise PreviewTooLarge(f"SVG {abs_path} exceeds MAX_SVG_INPUT_SIZE")
    reason = svg_refusal(data)
    if reason is not None:
        raise PreviewNotAvailable(f"{abs_path}: {reason}")

    # Drawn in a child process that is killed past its time: the gate
    # counts elements, not what each costs (one path of 10,000 segments
    # drawn 1000 times: 61 KB, 13 s; filled, 23 KB past two minutes), and
    # QSvgRenderer.render() cannot be interrupted (core.svg_worker).
    options = -1
    try:
        from PyQt6.QtSvg import QtSvg

        found = _svg_options(QtSvg)
        if found is not None:
            options = found.value
    except (ImportError, AttributeError, TypeError, ValueError) as exc:
        # Qt < 6.7 has no options; the gate above still applies.
        log.debug("QSvgRenderer options unavailable: %s", exc)
    from core import svg_worker

    try:
        png = svg_worker.render_png(data, edge, options)
    except svg_worker.SvgTooSlow as exc:
        raise PreviewTooLarge(f"{abs_path}: {exc}") from exc
    except svg_worker.SvgFailed as exc:
        raise PreviewDecodeFailed(f"{abs_path}: {exc}") from exc
    image = QImage.fromData(png, "PNG")
    if image.isNull():
        raise PreviewDecodeFailed(f"{abs_path}: not a valid SVG")
    return image


# ---------------------------------------------------------------------------
# Decoding in a child process (core.image_worker)
# ---------------------------------------------------------------------------

#: Decode in a killable child (core.image_worker). False decodes in this
#: process - only for tests that change this module's decoders.
ISOLATED = True

_REFUSALS: dict[str, type[PreviewError]] = {
    cls.__name__: cls
    for cls in (PreviewNotAvailable, PreviewTooLarge, PreviewIsPdf, PreviewDecodeFailed)
}

#: QImage formats whose pixels travel from the child as they are; any
#: other (a palette, one bit per pixel) is converted to (A)RGB32 first.
_PLAIN_FORMATS = (
    "Format_RGB32", "Format_ARGB32", "Format_ARGB32_Premultiplied", "Format_Grayscale8",
    "Format_Grayscale16", "Format_RGB888", "Format_RGBA8888", "Format_RGBX8888",
    "Format_RGBA64", "Format_RGBX64",
)


#: The most bytes of pixels a decode may hand back: Qt's own cap is
#: QIMAGE_ALLOC_LIMIT_MIB, Pillow's PILLOW_ALLOC_LIMIT_MIB over its copies.
_MAX_DECODED_BYTES = 256 * 1024 * 1024


def _plain_format_values() -> frozenset[int]:
    from PyQt6.QtGui import QImage

    return frozenset(getattr(QImage.Format, name).value for name in _PLAIN_FORMATS
                     if hasattr(QImage.Format, name))


def _pack_qimage(image) -> tuple[dict, _Pixels]:
    """*image* as a header and its pixels (then its ICC profile) for the parent."""
    from PyQt6.QtGui import QImage

    if image.format().value not in _plain_format_values():
        image = image.convertToFormat(QImage.Format.Format_ARGB32 if image.hasAlphaChannel()
                                      else QImage.Format.Format_RGB32)
        if image.isNull():
            raise PreviewDecodeFailed("the decoded picture could not be converted")
    icc = b""
    with contextlib.suppress(Exception):  # a profile Qt cannot write: none
        if image.colorSpace().isValid():
            icc = bytes(image.colorSpace().iccProfile())
    head = {"w": image.width(), "h": image.height(), "stride": image.bytesPerLine(),
            "format": image.format().value, "icc": len(icc)}
    return head, _Pixels(image, icc)


class _Pixels:
    """A decoded picture's pixels, then its ICC profile: written to the
    parent as they lie in memory (a copy of 45 MB per photo cost 0.1 s)."""

    def __init__(self, image, icc: bytes) -> None:
        self._image = image  # holds the memory the view points into
        ptr = image.constBits()
        ptr.setsize(image.sizeInBytes())
        self._view = memoryview(ptr)
        self._icc = icc

    def parts(self) -> tuple:
        return (self._view, self._icc)

    def __len__(self) -> int:
        return self._view.nbytes + len(self._icc)

    def __bytes__(self) -> bytes:
        return bytes(self._view) + self._icc


def _unpack_qimage(head: dict, body, abs_path: str):
    """The QImage the child sent (see :func:`_pack_qimage`). *body*: bytes,
    or a core.image_worker.SharedBody read straight into the QImage."""
    from PyQt6.QtGui import QImage

    try:
        w, h, stride = int(head["w"]), int(head["h"]), int(head["stride"])
        fmt, icc = int(head["format"]), int(head.get("icc", 0))
    except (KeyError, TypeError, ValueError):
        raise PreviewDecodeFailed(f"{abs_path}: the decoder answered nonsense") from None
    if (fmt not in _plain_format_values() or not 1 <= w <= MAX_DIMENSION
            or not 1 <= h <= MAX_DIMENSION or icc < 0 or stride < w
            or stride * h > _MAX_DECODED_BYTES or stride * h + icc != len(body)):
        raise PreviewDecodeFailed(f"{abs_path}: the decoder answered nonsense")
    image = QImage(w, h, QImage.Format(fmt))
    if image.isNull():
        raise PreviewTooLarge(f"{abs_path}: not enough memory for a {w}x{h} picture")
    if stride * 8 < w * image.depth():
        raise PreviewDecodeFailed(f"{abs_path}: the decoder answered nonsense")
    if hasattr(body, "read_into") and image.bytesPerLine() == stride:
        # The pixels go straight into the picture's own memory.
        ptr = image.bits()
        ptr.setsize(image.sizeInBytes())
        body.read_into(memoryview(ptr), 0)
        profile = body.tail(stride * h) if icc else b""
    else:
        data = bytes(body) if hasattr(body, "read_into") else body
        view = QImage(data, w, h, stride, QImage.Format(fmt))
        if view.isNull() or view.bytesPerLine() != stride:
            raise PreviewDecodeFailed(f"{abs_path}: the decoder answered nonsense")
        image = view.copy()  # owns its pixels: *data* goes when this returns
        del view
        if image.isNull():
            raise PreviewTooLarge(f"{abs_path}: not enough memory for a {w}x{h} picture")
        profile = bytes(data[stride * h:]) if icc else b""
    if profile:
        from PyQt6.QtCore import QByteArray
        from PyQt6.QtGui import QColorSpace

        space = QColorSpace.fromIccProfile(QByteArray(profile))
        if space.isValid():
            image.setColorSpace(space)
    return image


def _decode_here(op: str, abs_path: str, edge: int, allow_svg: bool) -> tuple[dict, bytes]:
    """Decode *abs_path* in this process - the child's side of
    :func:`_decoded`. *op* ``"thumb"``: a PNG (header ``w``, ``h``);
    ``"decode"``: the picture's pixels (:func:`_pack_qimage`). An SVG the
    caller may draw is answered ``{"route": "svg"}``: the parent draws it
    through core.svg_worker."""
    route = _raster_route(abs_path, allow_svg=allow_svg)
    if route == "svg":
        return {"route": "svg"}, b""
    image, pillow = _read_raster(abs_path, edge, route)
    if op == "thumb":
        if pillow is not None:
            return {"w": pillow.size[0], "h": pillow.size[1]}, _pillow_png(pillow, abs_path)
        return {"w": image.width(), "h": image.height()}, _png_bytes(image)
    if image is None:
        image = _qimage_from_pillow(pillow)
    return _pack_qimage(image)


def _decode_request(request: dict) -> tuple[dict, bytes]:
    """One request of :func:`_decoded` answered (in the child): a refusal
    is a header ``{"error": its class name, "text": why}``."""
    global MAX_DIMENSION, QIMAGE_ALLOC_LIMIT_MIB, PILLOW_ALLOC_LIMIT_MIB
    path = str(request.get("path", ""))
    caps = request.get("caps") or {}
    try:
        MAX_DIMENSION = int(caps.get("max_dimension", MAX_DIMENSION))
        QIMAGE_ALLOC_LIMIT_MIB = int(caps.get("qt_alloc_mib", QIMAGE_ALLOC_LIMIT_MIB))
        PILLOW_ALLOC_LIMIT_MIB = int(caps.get("pillow_alloc_mib", PILLOW_ALLOC_LIMIT_MIB))
        return _decode_here(str(request.get("op")), path, int(request.get("edge", 0)),
                            bool(request.get("allow_svg")))
    except MemoryError:
        raise
    except PreviewError as exc:
        name = next((c.__name__ for c in type(exc).__mro__ if c.__name__ in _REFUSALS),
                    "PreviewDecodeFailed")
        return {"error": name, "text": str(exc)}, b""
    except PermissionError as exc:
        return {"error": "PermissionError", "text": str(exc)}, b""
    except Exception as exc:  # noqa: BLE001 - a decoder's failure is the answer
        return {"error": "PreviewDecodeFailed", "text": f"{path}: {exc}"}, b""


def _decoded(op: str, abs_path: str, edge: int, allow_svg: bool, consume=None):
    """*abs_path* decoded by a child process (core.image_worker): a crafted
    picture that keeps a decoder busy or crashes it ends only that child.
    Raises the PreviewError the decoder raised, PreviewTooLarge past the
    child's time or memory, PreviewDecodeFailed when the child died."""
    request = {
        "op": op, "path": abs_path, "edge": int(edge), "allow_svg": bool(allow_svg),
        "caps": {"max_dimension": MAX_DIMENSION, "qt_alloc_mib": QIMAGE_ALLOC_LIMIT_MIB,
                 "pillow_alloc_mib": PILLOW_ALLOC_LIMIT_MIB},
    }

    def checked(head: dict, body):
        error = head.get("error")
        if error is None:
            return consume(head, body) if consume is not None else (head, body)
        _raise_refusal(head, abs_path)

    if not ISOLATED:
        head, body = _decode_request(request)
        return checked(head, bytes(body))
    from core import image_worker

    try:
        return image_worker.ask(request, checked)
    except image_worker.ImageTooSlow as exc:
        raise PreviewTooLarge(f"{abs_path}: {exc}") from None
    except image_worker.ImageWorkerError as exc:
        raise PreviewDecodeFailed(f"{abs_path}: {exc}") from None


def _raise_refusal(head: dict, abs_path: str):
    """Raise the refusal a child's answer *head* names."""
    error = head.get("error")
    text = str(head.get("text", ""))
    if error == "memory":
        raise PreviewTooLarge(f"{abs_path}: not enough memory to decode the picture")
    if error == "PermissionError":
        raise PermissionError(text)
    raise _REFUSALS.get(str(error), PreviewDecodeFailed)(text or f"{abs_path}: cannot decode")


def thumbnail(
    backend,
    path: str,
    *,
    edge: int = DEFAULT_THUMBNAIL_EDGE,
    use_cache: bool = True,
    allow_svg: bool = False,
) -> ThumbnailResult:
    """Produce a PNG-encoded thumbnail of *path* at roughly *edge* px.

    The full security contract is enforced here: local-only,
    size-bounded, dimension-bounded, allocation-limited, allow-listed
    MIME. Returns the PNG bytes plus metadata. ``allow_svg`` lets an SVG
    through :func:`svg_refusal` to QtSvg (the media viewer opts in; the
    pane does not).

    Raises:
      * :class:`PreviewNotAvailable` — remote backend, wrong MIME,
        missing Qt imaging bindings.
      * :class:`PreviewTooLarge` — file too big or dimension bomb.
      * :class:`PreviewDecodeFailed` — decoder couldn't parse.
    """
    abs_path, st, mime = _checked_source(backend, path, allow_svg=allow_svg)
    edge = max(16, min(int(edge), 2048))

    cache_file: Path | None = None
    if use_cache:
        key = _cache_key(abs_path, st.st_mtime, st.st_size, edge)
        cache_file = _cache_root() / (key + ".png")
        hit = _load_cached(cache_file)
        if hit is not None:
            # Minimal metadata on cache-hit — we don't re-parse to
            # extract dimensions because we trust our own cache.
            return ThumbnailResult(
                data=hit,
                mime=mime,
                width=edge,
                height=edge,
                from_cache=True,
            )

    head, data = ({"route": "svg"}, b"") if mime == SVG_MIME else \
        _decoded("thumb", abs_path, edge, allow_svg)
    if head.get("route") == "svg":
        image = _render_svg(abs_path, edge)
        data = _png_bytes(image)
        out_w, out_h = image.width(), image.height()
    else:
        data = bytes(data)
        out_w, out_h = int(head["w"]), int(head["h"])

    if cache_file is not None:
        _store_cached(cache_file, data)

    return ThumbnailResult(
        data=data,
        mime=mime,
        width=out_w,
        height=out_h,
        from_cache=False,
    )


def decode_image(
    backend, path: str, *, max_edge: int = VIEWER_MAX_EDGE, allow_svg: bool = False
):
    """Decode *path* for a full-window view and return a ``QImage``.

    The same gates as :func:`thumbnail` (security mode, local only, size,
    dimensions, allocation limit, MIME allow-list), no cache, and an edge
    up to *max_edge* instead of the thumbnail's 2048 px clamp; a larger
    picture is scaled down while decoding.

    Raises the same :class:`PreviewError` subclasses as :func:`thumbnail`.
    """
    abs_path, _st, mime = _checked_source(backend, path, allow_svg=allow_svg)
    edge = max(16, min(int(max_edge), MAX_DIMENSION))
    if mime == SVG_MIME:
        return _render_svg(abs_path, edge)
    def unpack(head: dict, body):
        if head.get("route") == "svg":
            return None
        return _unpack_qimage(head, body, abs_path)

    image = _decoded("decode", abs_path, edge, allow_svg, unpack)
    return _render_svg(abs_path, edge) if image is None else image


# ---------------------------------------------------------------------------
# External open
# ---------------------------------------------------------------------------


def open_externally(backend, path: str) -> None:
    """Hand *path* to the desktop's default handler.

    Uses :class:`QDesktopServices` so we don't have to shell out - except
    in a frozen build, which starts xdg-open with a clean environment
    (:mod:`core.desktop_open`).
    Still validates the path (NUL byte, existence, regular-file)
    before invoking anything — the desktop handler itself is the
    remaining attack surface and is outside our control.

    Raises:
      * :class:`PreviewNotAvailable` on a remote backend.
      * :class:`ValueError` on malformed path.
      * :class:`OSError` if the desktop refuses to open the file.
    """
    from core.security_mode import current_policy, require

    require("external viewer", current_policy().allow_external_viewer)
    _require_local(backend)
    abs_path = _validate_local_path(path)
    if not os.path.exists(abs_path):
        raise FileNotFoundError(abs_path)
    # Only open regular files and directories — refuse devices /
    # FIFOs / sockets.
    st = os.stat(abs_path)
    from stat import S_ISDIR, S_ISREG

    if not (S_ISREG(st.st_mode) or S_ISDIR(st.st_mode)):
        raise PreviewNotAvailable(f"refusing to open special file: {abs_path}")
    try:
        from PyQt6.QtCore import QUrl
        from PyQt6.QtGui import QDesktopServices  # noqa: F401 - core.desktop_open uses it
    except ImportError as exc:  # pragma: no cover
        raise PreviewNotAvailable(f"PyQt6.QtGui.QDesktopServices unavailable: {exc}") from exc
    from core import desktop_open

    url = QUrl.fromLocalFile(abs_path)
    # Through core.desktop_open, so the frozen build's opener starts too.
    ok = desktop_open.open_url(url)
    if not ok:
        raise OSError(f"QDesktopServices.openUrl refused to open {abs_path}")


__all__ = [
    "ALLOWED_THUMBNAIL_MIMES",
    "DEFAULT_THUMBNAIL_EDGE",
    "MAX_DIMENSION",
    "MAX_INPUT_SIZE",
    "MAX_SVG_INPUT_SIZE",
    "MAX_SVG_USE_EXPANSION",
    "PreviewDecodeFailed",
    "PreviewError",
    "PreviewNotAvailable",
    "PreviewTooLarge",
    "SVG_MIME",
    "ThumbnailResult",
    "VIEWER_MAX_EDGE",
    "decode_image",
    "guess_mime",
    "open_externally",
    "PreviewIsPdf",
    "svg_refusal",
    "thumbnail",
]
