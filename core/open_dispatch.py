"""What opens a file: one decision for every backend.

A double-click (or Enter, or *Open*) and F3 ask :func:`choose` which
viewer a file gets. The answer depends on the file - its name, its first
bytes, its size - and on what this installation and the security mode
allow (:class:`Abilities`); never on the backend it lies on. Before, the
pane asked "is this a local file?" at several turns, and a PNG, a ZIP or
a PGM on a phone or a server ended in the hex editor while the same file
on the local disk opened in its viewer.

How the bytes reach the viewer is the backend's part, decided elsewhere:
a local file is opened where it is; a viewer that needs a file of its own
(the image viewer, the archive view, the desktop's application) gets a
private copy fetched in the background (core.remote_open); the editors,
the Markdown viewer, the media viewer and the SQLite browser read through
the backend themselves.

The order, first match wins:

* a Markdown name                      -> MARKDOWN
* an image name (previews allowed)     -> IMAGE
* a PDF name (QtPdf, previews allowed) -> PDF
* a video name (Qt Multimedia, ditto)  -> VIDEO
* an audio name (previews allowed)     -> AUDIO     (axross' media player)
* a font name (previews allowed)       -> FONT      (the font preview)
* an office document, HEIC without a Qt plugin -> SYSTEM (the desktop's
  application, with a note that axross has no viewer of its own)
* an archive name core.archive reads   -> ARCHIVE
* the SQLite header (previews allowed) -> SQLITE   (first bytes read when
  the name ends like a database's or says nothing)
* an unknown name whose first bytes are a picture -> IMAGE
* binary by name or by first bytes     -> HEX
* anything else                        -> TEXT, or TOO_LARGE past the open
  size limit

A known text name (``notes.txt``) is text whatever its content: its bytes
are not read first (a PNG renamed to ``.txt`` opens as text everywhere).
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from core.file_type import BINARY_SIGNATURES

MARKDOWN = "markdown"
IMAGE = "image"
PDF = "pdf"
VIDEO = "video"
ARCHIVE = "archive"
AUDIO = "audio"
FONT = "font"
#: The desktop's application, through a private copy for a remote file -
#: for what axross has no viewer of its own (office documents, HEIC
#: without a Qt plugin), with a note saying so.
SYSTEM = "system"
SQLITE = "sqlite"
TEXT = "text"
HEX = "hex"
TOO_LARGE = "too_large"

#: The viewers that need a file on the local disk: a file of another
#: backend reaches them as a private copy (core.remote_open).
NEEDS_LOCAL_COPY = frozenset({IMAGE, ARCHIVE, FONT, SYSTEM})

#: Names the image viewer opens (core.previews decides by content after).
IMAGE_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff",
    ".ppm", ".pgm", ".pbm", ".pnm",
)

#: First bytes of the pictures the image viewer decodes, for a name that
#: does not say what it is.
IMAGE_MAGIC = (
    (0, b"\x89PNG\r\n\x1a\n"),
    (0, b"\xff\xd8\xff"),
    (0, b"GIF87a"),
    (0, b"GIF89a"),
    (0, b"BM"),
    (0, b"II*\x00"),
    (0, b"MM\x00*"),
)

#: What axross' media player plays (resources/extensions/media_player.py's
#: AUDIO_SUFFIXES without .webm, a video first; a test keeps them in step).
AUDIO_EXTENSIONS = (
    ".mp3", ".wav", ".ogg", ".oga", ".opus", ".flac", ".m4a", ".aac", ".wma", ".aiff",
    ".aif", ".mka", ".m4b", ".wv", ".spx", ".tta", ".ac3", ".mp2", ".caf", ".au", ".amr",
)
#: Fonts the font preview reads (Qt's FreeType: WOFF / WOFF2 where it was
#: built with them - the preview says so when it cannot).
FONT_EXTENSIONS = (".ttf", ".otf", ".ttc", ".otc", ".woff", ".woff2")
#: Pictures Qt reads only with a plugin (kimageformats' HEIF).
HEIF_EXTENSIONS = (".heic", ".heif", ".avif")
#: Documents without a viewer in axross: the desktop's application. (A
#: .docx, .xlsx, .odt is a ZIP too: Open With keeps Preview Archive.)
OFFICE_EXTENSIONS = (
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".odp", ".odg",
    ".rtf", ".epub",
)

BINARY_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tiff", ".tif",
    ".ppm", ".pgm", ".pbm", ".pnm", ".heic", ".heif", ".avif",
    ".ttf", ".otf", ".ttc", ".otc", ".woff", ".woff2", ".odt", ".ods", ".odp", ".odg",
    ".rtf", ".epub",
    ".mp3", ".mp4", ".avi", ".mkv", ".flac", ".wav", ".ogg", ".webm", ".opus", ".m4a",
    ".aac", ".oga", ".wma", ".aiff", ".aif",
    ".zip", ".gz", ".bz2", ".xz", ".tar", ".7z", ".rar", ".zst",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".exe", ".dll", ".so", ".dylib", ".o", ".a", ".pyc", ".pyo", ".class", ".wasm",
    ".bin", ".dat", ".db", ".sqlite", ".sqlite3", ".iso", ".img", ".dmg", ".deb", ".rpm",
})

TEXT_EXTENSIONS = frozenset({
    ".txt", ".md", ".py", ".js", ".ts", ".json", ".xml", ".html", ".css", ".csv",
    ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".sh", ".bash", ".zsh", ".fish",
    ".c", ".h", ".cpp", ".hpp", ".java", ".rs", ".go", ".rb", ".pl", ".lua", ".sql",
    ".log", ".env", ".gitignore", ".dockerfile", ".makefile", ".tsx", ".jsx", ".svelte",
    ".vue", ".scss", ".less", ".sass", ".php", ".swift", ".kt", ".scala", ".zig", ".nim",
    ".r", ".jl", ".ex", ".exs", ".erl", ".hs", ".ml", ".v", ".sv", ".vhd", ".tcl",
    ".cmake", ".service", ".timer", ".socket", ".desktop", ".rules",
})

TEXT_FILENAMES = frozenset({
    "makefile", "dockerfile", "readme", "license", "changelog", "authors", "todo",
    "copying", "contributing", "cmakelists.txt",
})

BINARY_MAGIC = tuple(BINARY_SIGNATURES)


@dataclass(frozen=True)
class Abilities:
    """What may open here: the security mode's automatic previews (the
    image, media and SQLite viewers open nothing by themselves without
    it) and whether QtPdf and Qt Multimedia load."""

    previews: bool = True
    pdf: bool = True
    video: bool = True
    #: Qt reads HEIC / HEIF / AVIF here (a kimageformats plugin).
    heif: bool = False


def binary_by_name(name: str) -> bool | None:
    """True / False when the extension says binary / text; None when only
    the content can."""
    lower = name.lower()
    if any(lower.endswith(ext) for ext in BINARY_EXTENSIONS):
        return True
    if any(lower.endswith(ext) for ext in TEXT_EXTENSIONS):
        return False
    return None


def header_is_binary(header: bytes) -> bool:
    """Magic bytes, or a NUL in the first bytes of the file."""
    if not header:
        return False
    if any(header[offset:offset + len(magic)] == magic for offset, magic in BINARY_MAGIC):
        return True
    return b"\x00" in header


def header_is_image(header: bytes) -> bool:
    if header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return True
    return any(header[offset:offset + len(magic)] == magic for offset, magic in IMAGE_MAGIC)


def is_image_name(name: str) -> bool:
    return name.lower().endswith(IMAGE_EXTENSIONS)


#: The Markdown viewer's names (ui.markdown_view.SUFFIXES; a test keeps
#: the two the same - core imports nothing from ui).
MARKDOWN_SUFFIXES = (".md", ".markdown", ".mdown", ".mkd")


def _is_markdown(name: str) -> bool:
    return name.lower().endswith(MARKDOWN_SUFFIXES)


def _media_kind(name: str) -> str | None:
    from core import media_collect as MC

    kind = MC.classify(name)
    return {MC.PDF: PDF, MC.VIDEO: VIDEO}.get(kind)


def _is_archive(name: str) -> bool:
    from core import archive as ARCH

    return ARCH.is_supported_archive(name)


def _sqlite_name(name: str) -> bool:
    from core import sqlite_browser as SB

    return SB.has_sqlite_name(name)


def by_name(name: str, abilities: Abilities, *, intent: str = "open") -> str | None:
    """The opener when the name alone decides; None when the first bytes
    must be read (:func:`choose` with them). *intent* ``"open"`` (a
    double-click, Enter, *Open*) or ``"view"`` (F3: the same viewers,
    the editors read-only)."""
    del intent  # the same viewers for both; the caller opens them read-only for "view"
    lower = name.lower()
    if _is_markdown(name):
        return MARKDOWN
    if abilities.previews:
        if is_image_name(name) or lower.endswith(HEIF_EXTENSIONS) and abilities.heif:
            return IMAGE
        kind = _media_kind(name)
        if kind == PDF and abilities.pdf or kind == VIDEO and abilities.video:
            return kind
        if lower.endswith(AUDIO_EXTENSIONS):
            return AUDIO
        if lower.endswith(FONT_EXTENSIONS):
            return FONT
    if lower.endswith(HEIF_EXTENSIONS + OFFICE_EXTENSIONS):
        return SYSTEM
    if _is_archive(name):
        return ARCHIVE
    binary = binary_by_name(name)
    if binary is None or abilities.previews and _sqlite_name(name):
        return None  # the first bytes say: a database, a picture, binary or text
    return HEX if binary else TEXT


def needs_header(name: str, abilities: Abilities) -> bool:
    """Whether :func:`choose` needs the file's first bytes for *name*."""
    return by_name(name, abilities) is None


def choose(name: str, abilities: Abilities, header: bytes | None = None, *,
           size: int = 0, limit: int | None = None, intent: str = "open") -> str:
    """The opener of the file *name*: one of the constants above. *header*
    is its first bytes (512 are plenty) when :func:`needs_header` said so;
    *size* and *limit* (the open size limit) turn a text past the limit
    into TOO_LARGE. The backend plays no part."""
    opener = by_name(name, abilities, intent=intent)
    if opener is None:
        from core import sqlite_browser as SB

        header = header or b""
        if abilities.previews and SB.is_sqlite_header(header):
            return SQLITE
        by_ext = binary_by_name(name)
        if by_ext is None and abilities.previews and header_is_image(header):
            return IMAGE
        binary = by_ext if by_ext is not None else header_is_binary(header)
        opener = HEX if binary else TEXT
    if opener == TEXT and limit is not None and size > limit:
        return TOO_LARGE
    return opener


def extension(name: str) -> str:
    """*name*'s extension as the copy of it keeps it (lower case)."""
    return os.path.splitext(name)[1].lower()
