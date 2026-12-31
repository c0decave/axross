"""Keep the account stores' credentials out of reach of MCP and scripts.

Installed once, before any user code runs, in the two processes that serve
untrusted callers: the script child (the Scripts dock, ``script_run`` of MCP, the
scheduler, ``axross --script``) and the MCP server process itself. It does three
things:

* **Refuses the Fetch App account modules outright** (and the VM access modules that hold guest
  logins: ``core.vm.settings``, ``access``, ``backend``, ``guestchannel*``) (``core.fetch_app.play``,
  ``appstore``, ``exttool``, ``store_settings``, ``cli_stores``, ``privacy``,
  ``account`` and the Fetch window's store module): an
  ``ImportError`` for ``import``, ``from ... import``, ``__import__``,
  ``importlib.import_module`` and the import system's finders. Anything of them
  that is already loaded is dropped from ``sys.modules``.
* **Refuses the keyring** (``keyring``, ``core.credentials``) to code that is not
  axross's own: the importing frame must belong to a ``core`` / ``ui`` / ``models``
  module whose globals *are* that module's ``__dict__`` (a script's namespace is
  not). Axross's own code - which reads the saved profile passwords for a script
  that opens a connection - keeps working.
* Nothing else changes.

This is a hard fence for the honest paths and a speed bump for the dishonest ones:
code that runs inside a Python process can always reach what that process can,
(``ctypes``, a second interpreter, reading the module dicts of axross itself). The
account store's secrets therefore are *also* under a service name of their own that
only :mod:`core.fetch_app.account` reads, and never in this process at all unless the
Fetch window or the Fetch command line is what runs. See docs/FETCH_APP.md, Privacy.
"""

from __future__ import annotations

import builtins
import importlib
import importlib.abc
import sys

#: Refused for every caller.
HARD_BLOCKED = (
    "core.fetch_app.play", "core.fetch_app.appstore", "core.fetch_app.exttool",
    "core.fetch_app.store_settings", "core.fetch_app.cli_stores", "core.fetch_app.privacy",
    "core.fetch_app.account", "ui.fetch_app_stores",
    # The VM access feature's guest logins (the keyring entries, the hypervisor tools that take them):
    # never reachable from scripts or MCP (docs/VM_ACCESS.md, Credentials).
    "core.vm.settings", "core.vm.access", "core.vm.backend", "core.vm.guestchannel",
    "core.vm.guestchannel_vbox", "core.vm.guestchannel_vmware", "core.vm.guestchannel_libvirt",
    "core.vm.guestchannel_hyperv", "core.vm.cli", "core.vm.service", "ui.vm_dialog",
)
#: Refused unless the importing frame is axross's own code.
CALLER_CHECKED = ("keyring", "core.credentials")
_TRUSTED_ROOTS = ("core", "ui", "models", "keyring")

_installed = False
_undo: list = []


def _matches(name: str, roots: tuple[str, ...]) -> bool:
    return any(name == r or name.startswith(r + ".") for r in roots)


def _importer(frame):
    """The first frame that is not the import machinery or this module."""
    while frame is not None:
        glob = frame.f_globals
        name = glob.get("__name__", "")
        file = frame.f_code.co_filename
        if (file.startswith("<frozen importlib") or name in ("importlib", "importlib._bootstrap",
                                                             "importlib.util", "importlib.abc")
                or glob is globals()):
            frame = frame.f_back
            continue
        return frame
    return None


def _trusted(frame) -> bool:
    if frame is None:
        return False
    glob = frame.f_globals
    name = glob.get("__name__")
    if not isinstance(name, str) or not _matches(name, _TRUSTED_ROOTS):
        return False
    module = sys.modules.get(name)
    return module is not None and getattr(module, "__dict__", None) is glob


def check(fullname: str, frame=None) -> None:
    """ImportError when importing *fullname* from *frame* (default: the importer) is refused."""
    if _matches(fullname, HARD_BLOCKED):
        what = ("the virtual machine access and its guest logins"
                if fullname.startswith(("core.vm", "ui.vm")) else "the Fetch App account code and its credentials")
        raise ImportError(f"importing {fullname} is refused here: {what} are not reachable from scripts or MCP",
                          name=fullname)
    if _matches(fullname, CALLER_CHECKED):
        who = _importer(frame if frame is not None else sys._getframe(1))
        if not _trusted(who):
            raise ImportError(f"importing {fullname} is refused here: the keyring and the "
                              "credentials module are not reachable from scripts or MCP",
                              name=fullname)


def _check_import_args(name, fromlist, level, frame) -> None:
    if level or not isinstance(name, str):
        return
    check(name, frame)
    for item in fromlist or ():
        if isinstance(item, str) and item != "*":
            check(name + "." + item, frame)


class _Finder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        check(fullname)
        return None


def install() -> None:
    """Install the fence in this process (idempotent). Not undone."""
    global _installed
    if _installed:
        return
    _installed = True
    for name in list(sys.modules):
        if _matches(name, HARD_BLOCKED):
            del sys.modules[name]
    finder = _Finder()
    sys.meta_path.insert(0, finder)
    original = builtins.__import__

    def guarded_import(name, globals=None, locals=None, fromlist=(), level=0):   # noqa: A002
        if not level:
            _check_import_args(name, fromlist, level, sys._getframe(1))
        return original(name, globals, locals, fromlist, level)

    builtins.__import__ = guarded_import
    boot = importlib._bootstrap
    gcd = boot._gcd_import
    original_public = importlib.__import__

    def guarded_gcd(name, package=None, level=0):
        if not level:
            check(name, sys._getframe(1))
        return gcd(name, package, level)

    boot._gcd_import = guarded_gcd
    boot_import = boot.__import__

    def guarded_boot_import(name, globals=None, locals=None, fromlist=(), level=0):   # noqa: A002
        if not level:
            _check_import_args(name, fromlist, level, sys._getframe(1))
        return boot_import(name, globals, locals, fromlist, level)

    boot.__import__ = guarded_boot_import
    importlib.__import__ = guarded_boot_import

    def undo() -> None:
        builtins.__import__ = original
        boot._gcd_import = gcd
        boot.__import__ = boot_import
        importlib.__import__ = original_public
        if finder in sys.meta_path:
            sys.meta_path.remove(finder)

    _undo.append(undo)


def uninstall() -> None:
    """Take the fence away again. For the test suite only (a test that runs ``main`` in the
    pytest process must not fence the rest of the run); no running program calls it."""
    global _installed
    while _undo:
        _undo.pop()()
    _installed = False


def installed() -> bool:
    return _installed
