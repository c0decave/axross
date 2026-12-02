"""Read a local file only when it is a regular one.

A viewer that reads a file the user opens - a page, a font, the first bytes
of a document - waited forever on a FIFO named like one (``report.docx``,
``page.html``: open() blocks until a writer comes) and read a device
without end. :func:`open_regular` opens without blocking and without making
a terminal the process's own, and refuses anything but a regular file
before a byte is read; the descriptor is then switched back to blocking
reads. (A mount that does not answer still blocks: callers read on a
worker with a time limit.)
"""

from __future__ import annotations

import errno
import os
import stat

from core.i18n import tr
from core.remote_name import sanitize_for_display

_FLAGS = (os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
          | getattr(os, "O_NOCTTY", 0) | getattr(os, "O_BINARY", 0))


class NotRegularFile(OSError):
    """The path is a FIFO, a device, a socket or a folder: not read."""


def not_regular_text(path: str) -> str:
    return tr("{name} is no regular file (a pipe, a device or a socket); it is not "
              "read.").format(name=sanitize_for_display(os.path.basename(path)))


def open_regular(path: str) -> int:
    """A descriptor of the regular file *path*, for blocking reads; raises
    :class:`NotRegularFile` (nothing read) for anything else."""
    fd = os.open(path, _FLAGS)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise NotRegularFile(errno.EINVAL, not_regular_text(path))
        os.set_blocking(fd, True)
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_regular(path: str, limit: int) -> bytes:
    """At most *limit* bytes of the regular file *path*."""
    with os.fdopen(open_regular(path), "rb") as handle:
        return handle.read(limit)


__all__ = ["NotRegularFile", "not_regular_text", "open_regular", "read_regular"]
