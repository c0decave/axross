"""The one place the Fetch App secrets live in the OS keyring.

Everything the account stores keep - the Google AAS token, the address, and the key
that signs the store settings - is under the keyring *service* ``axross-fetch-app``,
a name of its own (the connection profiles' passwords are under ``axross``, and the
generic :mod:`core.credentials` refuses every entry named ``fetch-app-*``). Only the
Fetch App account code may call this module: the caller's module is checked on every
call (:data:`ALLOWED_CALLERS`), and :mod:`core.import_guard` keeps scripts and the MCP
server process from importing it at all.

An in-process check cannot stop code that runs inside the process from reading its
memory; it keeps every honest path (a script, an MCP tool, a plugin calling
``credentials.get_secret``) away from the secrets. The OS keyring itself has the
same limit for any program of the same user; the docs say so.

One more cheap fence: the module answers nothing until axross's own entry points
(the GUI and the ``--fetch-*`` command line in ``main.py``) have called :func:`arm`. A
copy of this file loaded by path (``spec_from_file_location``) is a fresh module that
nobody armed, and the script and MCP processes never arm it (their fence is installed,
and they never reach the GUI or Fetch branches). A script that reaches into this module's
globals and sets the flag defeats it; this is a fence, not a sandbox.
"""

from __future__ import annotations

import logging
import sys

from core import credentials

log = logging.getLogger(__name__)

SERVICE = "axross-fetch-app"
#: The only modules that may read or write the secrets.
ALLOWED_CALLERS = frozenset({
    "core.fetch_app.play", "core.fetch_app.store_settings", "core.fetch_app.cli_stores",
    "core.fetch_app.appstore", "ui.fetch_app_stores", __name__,
})


#: The module that may arm the account: main.py's GUI and Fetch command line paths call it.
ENTRY_MODULES = frozenset({"core.fetch_app.cli"})
#: Set only by :func:`arm`; a module loaded by file path starts un-armed.
_armed = False


class AccessDenied(PermissionError):
    """The caller is not Fetch App's account code."""


def arm() -> None:
    """Called by axross's GUI and Fetch command line entry (main.py), never by a script.

    Refused to any other caller, and in a process whose credential fence is installed
    (a script child, an MCP server process)."""
    global _armed
    frame = sys._getframe(1)
    name = frame.f_globals.get("__name__")
    module = sys.modules.get(name) if isinstance(name, str) else None
    from core import import_guard

    if (name not in ENTRY_MODULES or import_guard.installed() or module is None
            or getattr(module, "__dict__", None) is not frame.f_globals):
        raise AccessDenied("the Fetch App account is armed by axross's own entry points only")
    _armed = True


def armed() -> bool:
    return _armed


def _caller_check() -> None:
    if not _armed:
        raise AccessDenied("the Fetch App account is not armed in this process")
    frame = sys._getframe(1)
    while frame is not None and frame.f_globals.get("__name__") == __name__:
        frame = frame.f_back
    name = frame.f_globals.get("__name__") if frame is not None else None
    module = sys.modules.get(name) if isinstance(name, str) else None
    if (name not in ALLOWED_CALLERS or module is None
            or getattr(module, "__dict__", None) is not frame.f_globals):
        raise AccessDenied("the Fetch App secrets are only for the Fetch App account code")


def available() -> bool:
    """True when a keyring that needs no terminal is usable."""
    _caller_check()
    return credentials.is_keyring_available() and not credentials.keyring_known_unusable()


def store(name: str, value: str) -> bool:
    _caller_check()
    if not available():
        return False
    try:
        import keyring

        keyring.set_password(SERVICE, name, value)
        return True
    except Exception as exc:                       # noqa: BLE001 - the message may name a backend only
        log.warning("Fetch App: a secret could not be stored (%s)", type(exc).__name__)
        return False


def get(name: str) -> str | None:
    _caller_check()
    if not credentials.is_keyring_available():
        return None
    try:
        import keyring

        return keyring.get_password(SERVICE, name)
    except Exception as exc:                       # noqa: BLE001
        log.warning("Fetch App: a secret could not be read (%s)", type(exc).__name__)
        return None


def remove(name: str) -> bool:
    _caller_check()
    if not credentials.is_keyring_available():
        return False
    try:
        import keyring

        keyring.delete_password(SERVICE, name)
        return True
    except Exception:                              # noqa: BLE001 - not there is as good as gone
        return False
