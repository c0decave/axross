"""Keep this process's secrets out of reach of the children it starts.

``/proc/<pid>/environ`` shows the environment block a process was started
with, and every process of the same user can read it: a drawing child
(core.rich_render, core.font_worker) that a crafted page or font took
over could read the parent's API tokens and a proxy's password there,
however small its own environment was (release review 0.15.186, N5-L6).

:func:`scrub` overwrites, in that original block, the values of the
variables that look like secrets. Python's ``os.environ`` keeps them, and
each is set again first (``putenv`` puts it on the heap), so axross and
the programs it starts with its environment still get them - only the
block ``/proc`` shows holds asterisks. Linux only; once a process.

What it does not hide (said, not solved): the launching shell's own
``/proc/<ppid>/environ`` holds the same values; the values live on in
this process's memory, which a process of the same user can read where
the kernel lets it ptrace this one (``kernel.yama.ptrace_scope`` 0); and
a child started with this environment has them in its own block. The
drawing children get none of them (core.rich_render.child_env, also for
core.font_worker).
"""

from __future__ import annotations

import logging
import os
import re
import sys

log = logging.getLogger(__name__)

#: Names whose values are secrets.
_SECRET_NAME = re.compile(
    r"(TOKEN|SECRET|PASSW|PASSPHRASE|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|_AUTH|AUTH_|"
    r"COOKIE|SESSION_?KEY)", re.I)
#: Values with a password in them (a proxy URL "http://user:pass@host").
_URL_WITH_PASSWORD = re.compile(r"^[a-z][a-z0-9+.-]*://[^/@\s:]*:[^/@\s]+@", re.I)

_DONE: list[bool] = []


def is_secret(name: str, value: str) -> bool:
    return bool(_SECRET_NAME.search(name) or _URL_WITH_PASSWORD.match(value or ""))


def scrub() -> int:
    """Overwrite the secrets in this process's original environment block
    (see the module); the number scrubbed. Never raises. Called once at the
    start, on the main thread, before any thread runs (main.main): while
    the block is overwritten, a thread reading the C environment could see
    a half-written value (N6-L5); the drawing children call it again (it
    does nothing a second time)."""
    if _DONE or not sys.platform.startswith("linux"):
        return 0
    _DONE.append(True)
    try:
        import ctypes

        with open("/proc/self/stat", "rb") as fh:
            fields = fh.read().rsplit(b")", 1)[1].split()
        # (env_start and env_end: the 50th and 51st fields of stat)
        env_start, env_end = int(fields[47]), int(fields[48])
        if not 0 < env_start < env_end or env_end - env_start > 64 * 1024 * 1024:
            return 0
        block = ctypes.string_at(env_start, env_end - env_start)
    except (OSError, ValueError, IndexError, AttributeError) as exc:
        log.debug("environment not scrubbed: %s", exc)
        return 0
    # The block itself is scanned - not environ[]: an entry unset or changed
    # since the start stays in the block all the same (N6-L5).
    entries = []
    at = 0
    for raw in block.split(b"\0"):
        if b"=" in raw:
            key, _, value = raw.partition(b"=")
            name, text = key.decode("utf-8", "replace"), value.decode("utf-8", "replace")
            if value and is_secret(name, text):
                entries.append((env_start + at + len(key) + 1, len(value), name))
        at += len(raw) + 1
    count = 0
    for address, value_len, name in entries:
        try:
            value = os.environ.get(name)
            if value is not None:
                # Set again first: on the heap now, for axross and its programs.
                os.environ[name] = value
            ctypes.memset(address, ord("*"), value_len)
            count += 1
        except (OSError, ValueError) as exc:
            log.debug("%s not scrubbed: %s", name, exc)
    if count:
        log.info("%d secret(s) of the environment hidden from /proc/%d/environ", count,
                 os.getpid())
    return count


__all__ = ["is_secret", "scrub"]
