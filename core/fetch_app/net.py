"""The one download path of Fetch app: https only, a host list, a size
bound, a deadline, Cancel - core.self_update.fetch with this module's
errors, and a file download that hashes while it writes.

*opener* is the urllib opener of the request (default: the proxy of
Settings > Network & Proxy, no automatic redirects); tests give their own,
so no test reaches the network.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import threading
import time
from collections.abc import Callable

from core import self_update as SU
from core.fetch_app.model import Cancelled, FetchError, VerifyError


#: Whole-transfer bounds when the caller sets none (seconds).
GET_SECONDS = 30 * 60
DOWNLOAD_SECONDS = 4 * 3600
#: Free space kept beyond a download's size (bytes).
SPACE_MARGIN = 64 << 20


def _check_space(dest: str, needed: int) -> None:
    """FetchError when the folder of *dest* has less free space than *needed*
    (+ a margin): fail before a 2 GiB download, not after."""
    import shutil

    if needed <= 0:
        return
    try:
        free = shutil.disk_usage(os.path.dirname(dest) or ".").free
    except OSError:
        return
    if free < needed + SPACE_MARGIN:
        raise FetchError(f"not enough free space in the destination: {needed >> 20} MiB are "
                         f"needed, {free >> 20} MiB are free")


class RateLimited(FetchError):
    """The API's rate limit is reached."""


def user_agent() -> str:
    from axross._version import __version__

    return f"axross/{__version__} (fetch app)"


def _wrap(call):
    try:
        return call()
    except SU.Cancelled:
        raise Cancelled("cancelled") from None
    except SU.RateLimited as exc:
        raise RateLimited(str(exc)) from None
    except SU.UpdateError as exc:
        raise FetchError(str(exc)) from None


def get(url: str, hosts, *, max_bytes: int, opener=None, cancel: threading.Event | None = None,
        accept: str = "*/*", timeout: float = 30.0, deadline: float | None = None,
        progress: Callable[[int, int], None] | None = None, total: int = 0) -> bytes:
    """The body of *url* (at most *max_bytes*)."""
    if deadline is None:
        deadline = deadline_in(GET_SECONDS)

    def call():
        op = opener if opener is not None else SU.build_opener()
        return SU.fetch(url, opener=op, max_bytes=max_bytes, timeout=timeout, deadline=deadline,
                        accept=accept, cancel=cancel, hosts=frozenset(hosts), progress=progress,
                        total=total, user_agent=user_agent())

    return _wrap(call)


def download(url: str, hosts, dest, *, max_bytes: int, expect_sha256: str = "",
             expect_size: int = 0, opener=None, cancel: threading.Event | None = None,
             timeout: float = 30.0, deadline: float | None = None,
             progress: Callable[[int, int], None] | None = None) -> tuple[str, int]:
    """Download *url* to the file *dest* (via ``<dest>.part-xxxx``, renamed
    when whole): (sha256 hex, size). With *expect_sha256* / *expect_size*
    a differing file is deleted and VerifyError raised - *dest* never holds
    bytes that were not checked."""
    dest = os.fspath(dest)
    if deadline is None:
        deadline = deadline_in(DOWNLOAD_SECONDS)       # (a server that trickles bytes ends)
    _check_space(dest, expect_size or 0)
    part = f"{dest}.part-{secrets.token_hex(4)}"
    digest = hashlib.sha256()
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    handle = os.fdopen(fd, "wb")
    try:
        def sink(chunk: bytes) -> None:
            digest.update(chunk)
            handle.write(chunk)

        def call():
            op = opener if opener is not None else SU.build_opener()
            return SU.fetch(url, opener=op, max_bytes=max_bytes, timeout=timeout,
                            deadline=deadline, accept="application/octet-stream", sink=sink,
                            progress=progress, total=expect_size, cancel=cancel,
                            hosts=frozenset(hosts), user_agent=user_agent())

        size = _wrap(call)
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
        hexdigest = digest.hexdigest()
        if expect_size and size != expect_size:
            raise VerifyError(f"the download is {size} bytes, the index says {expect_size}")
        if expect_sha256 and hexdigest != expect_sha256.lower():
            raise VerifyError("the download's SHA-256 differs from the expected one")
        os.replace(part, dest)
        return hexdigest, size
    except BaseException:
        handle.close()
        try:
            os.unlink(part)
        except OSError:
            pass
        raise


def deadline_in(seconds: float) -> float:
    return time.monotonic() + seconds
