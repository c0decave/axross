"""Whether a file must never be handed to the desktop's default
application: a launcher, a script, a program or an installer - by its name
as the desktop resolves it, and by its first bytes.

The name check was a hand list (``.desktop``, ``.sh`` ...) with gaps: the
shared MIME database gives ``.kdelnk`` the type of ``.desktop`` and opens
``.jnlp``, ``.flatpak``, ``.xpi``, ``.apk``, ``.url``, ``.iso`` and others
with programs that install or run them (release review 0.15.186, N-L2).
Now a name is blocked when its extension is on :data:`BLOCKED_EXTENSIONS`
(the list, kept for systems without the database) *or* the shared MIME
database (``globs2``) gives it a type of :data:`BLOCKED_TYPES` /
:data:`BLOCKED_TYPE_PREFIXES`. The name is looked at in every form the
desktop may see it in: as given, without trailing dots and spaces, NFKC,
without invisible format and control characters (``evil.desktop\\x7f``,
``evil.desktop\\u200b``), and as the private copy of a remote file is named
(core.remote_open.safe_name).

A name says too little on its own: a copy named ``evil.desktop_`` is still
a desktop entry to a MIME sniffer. :func:`launcher_content` refuses by the
first bytes: a desktop entry, a ``#!`` script, an ELF, PE or Mach-O
program.
"""

from __future__ import annotations

import os
import threading
import unicodedata

#: Extensions blocked whatever the MIME database says.
BLOCKED_EXTENSIONS = frozenset({
    ".desktop", ".kdelnk", ".sh", ".bash", ".zsh", ".csh", ".ksh", ".fish", ".run", ".bin",
    ".appimage", ".exe", ".msi", ".bat", ".cmd", ".com", ".scr", ".ps1", ".vbs", ".vbe", ".js",
    ".jse", ".wsf", ".wsh", ".hta", ".jar", ".jnlp", ".py", ".pyw", ".pyc", ".pyo", ".pl",
    ".pm", ".rb", ".php", ".phar", ".command", ".app", ".deb", ".udeb", ".rpm", ".flatpak",
    ".flatpakref", ".flatpakrepo", ".xdgapp", ".snap", ".xpi", ".crx", ".apk", ".url",
    ".webloc", ".lnk", ".iso", ".img", ".dmg", ".shar", ".so", ".dylib", ".dll", ".elf",
    ".ko", ".service", ".reg", ".inf", ".scf", ".pif", ".gadget", ".application", ".appref-ms",
    ".msc", ".cpl", ".sys",
})
#: MIME types (from the shared MIME database's globs) that are blocked.
BLOCKED_TYPES = frozenset({
    "application/x-desktop", "application/x-executable", "application/x-sharedlib",
    "application/x-shellscript", "application/x-csh", "application/x-perl",
    "application/x-php", "application/x-python-bytecode", "application/x-ruby",
    "application/x-java-archive", "application/x-java-jnlp-file", "application/x-msi",
    "application/x-ms-dos-executable", "application/x-msdownload", "application/x-ms-shortcut",
    "application/x-mswinurl", "application/x-shar", "application/x-xpinstall",
    "application/vnd.android.package-archive", "application/x-apple-diskimage",
    "application/x-cd-image", "application/x-iso9660-image", "application/x-iso9660-appimage",
    "application/vnd.appimage", "application/x-deb", "application/vnd.debian.binary-package",
    "application/x-rpm", "application/x-redhat-package-manager", "application/x-shared-library-la",
    "text/x-python", "text/x-python3", "application/x-bat", "application/x-sh",
})
#: ... and every type that starts so.
BLOCKED_TYPE_PREFIXES = ("application/vnd.flatpak", "text/x-script", "application/x-executable",
                         "application/x-ms-", "application/x-desktop")
#: Where the shared MIME database's globs are.
GLOBS_FILES = ("/usr/share/mime/globs2", "/usr/local/share/mime/globs2")

_globs: dict[str, str] | None = None
_globs_lock = threading.Lock()


def _blocked_type(mime: str) -> bool:
    return mime in BLOCKED_TYPES or mime.startswith(BLOCKED_TYPE_PREFIXES)


def blocked_glob_extensions() -> dict[str, str]:
    """{".ext": type} of the database's simple ``*.ext`` globs whose type
    is blocked (read once; {} without a database)."""
    global _globs
    with _globs_lock:
        if _globs is not None:
            return _globs
        found: dict[str, str] = {}
        for path in GLOBS_FILES:
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    lines = handle.read(4 * 1024 * 1024).splitlines()
            except OSError:
                continue
            for line in lines:
                parts = line.split(":")
                if len(parts) < 3 or line.startswith("#"):
                    continue
                mime, glob = parts[1], parts[2]
                if not _blocked_type(mime) or not glob.startswith("*."):
                    continue
                ext = glob[1:].lower()
                if "*" not in ext and "[" not in ext and "?" not in ext:
                    found[ext] = mime
        _globs = found
        return found


def forms(name: str) -> set[str]:
    """*name* in every form the desktop may resolve it in (see the module)."""
    from core.remote_open import safe_name

    base = os.path.basename((name or "").replace("\\", "/"))
    nfkc = unicodedata.normalize("NFKC", base)
    visible = "".join(c for c in nfkc if c.isprintable()
                      and unicodedata.category(c) not in ("Cf", "Cc", "Zl", "Zp"))
    out = {base, nfkc, visible}
    out |= {f.rstrip(". \t ") for f in list(out)}
    copy = safe_name(base)
    out |= {copy, copy.rstrip("_. ")}
    return {f for f in out if f}


def _extensions(form: str) -> list[str]:
    """The extensions of *form*: the last, and the last two (``.tar.gz``)."""
    lower = form.lower()
    parts = lower.split(".")
    if len(parts) < 2:
        return []
    return ["." + parts[-1], "." + ".".join(parts[-2:])]


def blocked_name(name: str) -> bool:
    """Whether *name* names a launcher, a script, a program or an installer
    (see the module)."""
    globs = blocked_glob_extensions()
    for form in forms(name):
        for ext in _extensions(form):
            if ext in BLOCKED_EXTENSIONS or ext in globs:
                return True
    return False


#: The first bytes of a program or a script.
_PROGRAM_MAGIC = (b"\x7fELF", b"MZ", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                  b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"#!")


def launcher_content(data: bytes) -> bool:
    """Whether the first bytes *data* are a desktop entry, a ``#!`` script
    or a program (ELF, PE, Mach-O): never handed over, whatever the name."""
    head = data[:4096]
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    if head.startswith(_PROGRAM_MAGIC):
        return True
    for line in head.lstrip().splitlines()[:40]:
        line = line.strip()
        if not line or line.startswith(b"#"):
            continue
        return line.lower().startswith((b"[desktop entry]", b"[kde desktop entry]",
                                        b"[internetshortcut]"))
    return False


__all__ = ["BLOCKED_EXTENSIONS", "BLOCKED_TYPES", "blocked_glob_extensions", "blocked_name",
           "forms", "launcher_content"]
