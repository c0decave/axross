"""LLM API keys for the window: read on the keyring worker, kept after the
first read.

The agent and analysis docks read a profile's key from the keyring when a
task was sent - on the GUI thread, so a locked keyring held the window
until it was unlocked (release review 0.15.186, round 6). :func:`with_key`
hands the key to a continuation instead: at once when it was read before,
else after a read on the keyring worker (ui.background_task.keyring_task:
in order with the keyring's writes, a busy note with Cancel when it takes
long). Only a key that was found is kept - a failed read (a locked
keyring, a dismissed unlock prompt: core.credentials says "" for every
error) was kept as "no key" until the settings were saved, and every
request went out without one (release review 0.15.186, N4-M3). The cache
is emptied when the LLM profiles are saved and when the keyring is looked
for again (:func:`forget`), so a changed key is read anew.
"""

from __future__ import annotations

import threading
from collections.abc import Callable

from core.i18n import tr

_CACHE: dict[str, str] = {}
_LOCK = threading.Lock()


def forget(name: str | None = None) -> None:
    """Drop the kept key of *name* (every key when None)."""
    with _LOCK:
        if name is None:
            _CACHE.clear()
        else:
            _CACHE.pop(name, None)


def cached(name: str) -> str | None:
    with _LOCK:
        return _CACHE.get(name)


def with_key(parent, name: str, then: Callable[[str], None], *,
             lookup: Callable[[str], str] | None = None, on_cancel=None) -> None:
    """*then(key)* with the API key of the LLM profile *name* ("" when none
    or the keyring failed): from the cache, else read on the keyring worker.
    A Cancel of the read calls *on_cancel* (and not *then*)."""
    from core import llm_profiles as LP
    from ui import background_task

    # (kept only for the keyring's own lookup: an injected one - a test's -
    # is asked every time)
    keep = lookup is None
    known = cached(name) if keep else None
    if known is not None:
        then(known)
        return
    read = lookup or LP.get_api_key

    def work() -> str:
        value = read(name) or ""
        if keep and value:  # (never "no key": that may be a failed read)
            with _LOCK:
                _CACHE[name] = value
        return value

    def failed(exc: BaseException) -> None:
        import logging

        logging.getLogger(__name__).warning("API key lookup failed for %s: %s", name, exc)
        then("")

    background_task.keyring_task(
        parent, work, then, failed=failed, on_cancel=on_cancel,
        text=tr("Reading the API key (the keyring may ask to be unlocked)…"),
        title=tr("API Key"))


__all__ = ["cached", "forget", "with_key"]
