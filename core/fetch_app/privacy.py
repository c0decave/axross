"""Nothing secret leaves Fetch app: tokens, passwords, cookies and the account's
address are scrubbed from every text that is logged, shown, or put in a file.

Two layers: the *shapes* of Google's tokens (``aas_et/...``, ``oauth2_4/...``,
``ya29....``) are always removed; the *values* that were handed to a store
tool in this process - the token, the Apple ID, the password, the keychain
passphrase - are registered for as long as they are in use and removed
wherever they appear. :func:`install_log_scrubber` makes that apply to every
log record of the process, so a stray ``log.info("%s", exc)`` cannot leak.
Nothing here keeps a secret longer than :func:`forget` / :func:`forget_all`.

The scrubbing reaches what a log record does not: the whole exception chain
(``__cause__`` / ``__context__``, every ``args`` item, whatever its type), the
uncaught-exception hooks (``sys.excepthook``, ``threading.excepthook``), warnings, text
written to ``sys.stderr``, and - at exit - the crash log (:func:`scrub_file`;
faulthandler's dumps hold function names, no values, but a file is cheap to check).
"""

from __future__ import annotations

import atexit
import logging
import re
import sys
import threading
import warnings

REDACTED = "[redacted]"
_SHAPES = re.compile(
    r"(aas_et/[A-Za-z0-9_\-./=+]+|oauth2_4/[A-Za-z0-9_\-./=+]+|ya29\.[A-Za-z0-9_\-.]+"
    r"|(?i:(?:password|passwd|passphrase|oauth[_-]?token|aas[_-]?token|auth[_-]?token|cookie)"
    r"\s*[:=]\s*)[^\s,;\"']+)")
_MIN_LEN = 3         # of a value that is only *extra*; a registered secret counts from one character

_lock = threading.Lock()
_secrets: set[str] = set()
_installed = False


def register(*values: str) -> None:
    """Take *values* (a password, a token, an address) as secret until forgotten."""
    with _lock:
        for value in values:
            if isinstance(value, str) and value:
                _secrets.add(value)


def forget(*values: str) -> None:
    with _lock:
        for value in values:
            _secrets.discard(value)


def forget_all() -> None:
    with _lock:
        _secrets.clear()


def scrub(text: object, extra: tuple[str, ...] | list[str] = ()) -> str:
    """*text* without a token shape, a registered secret or one of *extra*."""
    out = text if isinstance(text, str) else str(text)
    with _lock:
        known = sorted(_secrets | {e for e in extra if isinstance(e, str) and len(e) >= _MIN_LEN},
                       key=len, reverse=True)
    for value in known:
        if value in out:
            out = out.replace(value, REDACTED)
    return _SHAPES.sub(REDACTED, out)


def install_log_scrubber() -> None:
    """Scrub every log record of the process, and the hooks of :func:`install_hooks`
    (idempotent)."""
    global _installed
    install_hooks()
    with _lock:
        if _installed:
            return
        _installed = True
    previous = logging.getLogRecordFactory()

    def factory(*args, **kwargs):
        record = previous(*args, **kwargs)
        try:
            message = record.getMessage()
        except Exception:
            return record
        cleaned = scrub(message)
        if cleaned != message:
            record.msg, record.args = cleaned, None
        if record.exc_info and record.exc_info[1] is not None:
            if exception_holds_secret(record.exc_info[1]):
                record.exc_info = None
                record.exc_text = None
                record.msg = cleaned + " (the exception text held a secret and is dropped)"
        return record

    logging.setLogRecordFactory(factory)


# -- exceptions, hooks, streams, files ---------------------------------------------------------------
def _chain(exc: BaseException | None):
    seen = set()
    while exc is not None and id(exc) not in seen and len(seen) < 20:
        seen.add(id(exc))
        yield exc
        exc = exc.__cause__ or exc.__context__


def _dirty(text: str) -> bool:
    return scrub(text) != text


def exception_holds_secret(exc: BaseException | None) -> bool:
    """True when the text, an ``args`` item (of any type) or the repr of *exc* or anything it
    was raised from / during holds a registered secret or a token shape."""
    for item in _chain(exc):
        try:
            if _dirty(str(item)) or _dirty(repr(item)):
                return True
            for arg in item.args:
                if _dirty(arg if isinstance(arg, str) else repr(arg)):
                    return True
        except Exception:                      # noqa: BLE001 - a broken __str__ is not a reason to leak
            return True
    return False


def format_exception(exc: BaseException) -> str:
    """The traceback of *exc* (chain included) with every secret removed."""
    import traceback

    return scrub("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)))


class _ScrubbingStream:
    """A text stream that scrubs what is written; everything else is the wrapped stream's."""

    def __init__(self, stream) -> None:
        self._stream = stream

    def write(self, text):
        return self._stream.write(scrub(text) if isinstance(text, str) else text)

    def writelines(self, lines):
        for line in lines:
            self.write(line)

    def __getattr__(self, name):
        return getattr(self._stream, name)


def scrub_file(path) -> bool:
    """Rewrite the text file *path* without any registered secret; True when it had one."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(8 << 20)
    except OSError:
        return False
    cleaned = scrub(text)
    if cleaned == text:
        return False
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(cleaned)
    except OSError:
        return False
    return True


def _scrub_crash_log() -> None:
    try:
        from core import crash_log

        path = getattr(crash_log, "LAST_PATH", None)
    except Exception:                          # noqa: BLE001
        return
    if path and _secrets:
        scrub_file(path)


_hooks_installed = False


def install_hooks() -> None:
    """Scrub uncaught exceptions, thread exceptions, warnings and ``sys.stderr`` (idempotent)."""
    global _hooks_installed
    with _lock:
        if _hooks_installed:
            return
        _hooks_installed = True
    previous_hook = sys.excepthook

    def excepthook(etype, value, tb):
        if value is not None and exception_holds_secret(value):
            sys.stderr.write(format_exception(value))
            return
        previous_hook(etype, value, tb)

    sys.excepthook = excepthook
    previous_thread_hook = threading.excepthook

    def thread_hook(args):
        if args.exc_value is not None and exception_holds_secret(args.exc_value):
            sys.stderr.write(format_exception(args.exc_value))
            return
        previous_thread_hook(args)

    threading.excepthook = thread_hook
    previous_warn = warnings.showwarning

    def showwarning(message, category, filename, lineno, file=None, line=None):
        previous_warn(scrub(str(message)), category, filename, lineno, file, line)

    warnings.showwarning = showwarning
    if sys.stderr is not None and not isinstance(sys.stderr, _ScrubbingStream):
        sys.stderr = _ScrubbingStream(sys.stderr)
    atexit.register(_scrub_crash_log)
