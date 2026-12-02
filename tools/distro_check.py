#!/usr/bin/env python3
"""The checks of tools/distro-test.sh that are easier in Python: ``distro_check.py COMMAND NAME...``.

NAME is ``axross`` or ``axross-markdown``, as installed (not the source tree).

requirements          every dependency axross declares (no extra) is installed in a version its floor allows;
                      the extras are listed with what is there and what is not
only-distro-packages  nothing but NAME itself is installed outside the distribution's own directories
smoke                 the installed program starts offscreen and works on the distribution's libraries
marker                the distribution package's update marker (/etc/axross/no-update-check) is honoured
"""

from __future__ import annotations

import importlib
import importlib.metadata as md
import json
import os
import pkgutil
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

#: Libraries whose distribution packages do not always carry Python metadata: name -> (module, attribute).
VERSION_FROM_MODULE = {
    "pyqt6": ("PyQt6.QtCore", "PYQT_VERSION_STR"),
    "pysocks": ("socks", "__version__"),
    "pillow": ("PIL", "__version__"),
    "pygments": ("pygments", "__version__"),
    "cryptography": ("cryptography", "__version__"),
    "paramiko": ("paramiko", "__version__"),
}
#: Modules of the installed program that need an optional library to import (the rest must import
#: without any: the optional features are hidden or say what to install - never an import error).
OPTIONAL_ONLY = {"core.adb_wire": {"adb_shell"}}
#: Where a distribution's package manager puts Python packages.
SYSTEM_DIRS = tuple(os.environ.get("DISTRO_CHECK_SYSTEM_DIRS", "").split(":")) if os.environ.get(
    "DISTRO_CHECK_SYSTEM_DIRS") else ("/usr/lib/", "/usr/lib64/", "/usr/share/")

FAILURES: list[str] = []


def fail(message: str) -> None:
    FAILURES.append(message)
    print(f"  FAIL  {message}")
    if os.environ.get("GITHUB_ACTIONS"):
        print(f"::error title=distro_check::{message}")


def ok(message: str) -> None:
    print(f"  ok    {message}")


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def installed_version(name: str) -> str | None:
    try:
        return md.version(name)
    except md.PackageNotFoundError:
        pass
    probe = VERSION_FROM_MODULE.get(norm(name))
    if probe:
        try:
            return str(getattr(importlib.import_module(probe[0]), probe[1]))
        except Exception:  # noqa: BLE001
            return None
    return None


def where(dist: md.Distribution) -> str:
    try:
        return os.path.realpath(str(dist.locate_file("")))
    except Exception:  # noqa: BLE001
        return ""


# -- requirements --------------------------------------------------------------------------------------

def cmd_requirements(names: list[str]) -> None:
    from packaging.requirements import Requirement

    for name in names:
        print(f"{name} {md.version(name)} requires:")
        for text in md.requires(name) or []:
            req = Requirement(text)
            extra = None
            if req.marker is not None:
                if "extra" in str(req.marker):
                    m = re.search(r"extra\s*==\s*['\"]([^'\"]+)['\"]", str(req.marker))
                    extra = m.group(1) if m else "?"
                elif not req.marker.evaluate():
                    continue
            have = installed_version(req.name)
            if extra is not None:
                if extra == "all":
                    continue
                state = "missing" if have is None else (
                    "ok" if req.specifier.contains(have, prereleases=True) else f"below the floor ({req.specifier})")
                print(f"    [{extra}] {req.name}{req.specifier}: installed {have or '-'}  {state}")
                continue
            if have is None:
                fail(f"{name}: {req.name}{req.specifier} is not installed")
            elif not req.specifier.contains(have, prereleases=True):
                fail(f"{name}: {req.name}{req.specifier} but the distribution has {have}")
            else:
                ok(f"{req.name}{req.specifier}: {have}")


# -- only the distribution's packages --------------------------------------------------------------------

def cmd_only_distro(names: list[str]) -> None:
    expected = {norm(n) for n in names}
    foreign = []
    for dist in md.distributions():
        loc = where(dist)
        label = norm(dist.metadata["Name"] or "?")
        if label in expected:
            ok(f"{label} {dist.version} at {loc} (the one thing installed from source)")
            continue
        if loc and not loc.rstrip("/").startswith(tuple(d.rstrip("/") for d in SYSTEM_DIRS)):
            foreign.append(f"{label} {dist.version} at {loc}")
    if foreign:
        for f in foreign:
            fail(f"not from the distribution: {f}")
    else:
        ok("every other Python package is in the distribution's directories")


# -- the smoke test --------------------------------------------------------------------------------------

def run(argv, *, env=None, timeout=180):
    return subprocess.run(argv, capture_output=True, text=True, env=env, timeout=timeout, cwd="/")


def clean_env(home: str, **extra) -> dict:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("AXROSS_", "PYTEST_")) and k not in ("PYTHONPATH",)}
    env.update(
        HOME=home,
        XDG_CONFIG_HOME=f"{home}/.config", XDG_DATA_HOME=f"{home}/.local/share",
        XDG_STATE_HOME=f"{home}/.local/state", XDG_CACHE_HOME=f"{home}/.cache",
        QT_QPA_PLATFORM="offscreen",
        PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring",
        AXROSS_NO_UPDATE_CHECK="1", AXROSS_MARKDOWN_NO_UPDATE_CHECK="1",
    )
    env.update(extra)
    return env


def import_all(packages: tuple[str, ...], allowed: dict[str, set[str]]) -> int:
    count = 0
    for pkg in packages:
        try:
            top = importlib.import_module(pkg)
        except Exception as exc:  # noqa: BLE001
            fail(f"import {pkg}: {type(exc).__name__}: {exc}")
            continue
        for info in pkgutil.walk_packages(top.__path__, pkg + "."):
            if info.name.endswith("__main__"):
                continue
            count += 1
            try:
                importlib.import_module(info.name)
            except ModuleNotFoundError as exc:
                if (exc.name or "").split(".")[0] in allowed.get(info.name, set()):
                    continue
                fail(f"import {info.name}: {exc}")
            except BaseException as exc:  # noqa: BLE001
                fail(f"import {info.name}: {type(exc).__name__}: {exc}")
    return count


def smoke_axross() -> None:
    home = tempfile.mkdtemp(prefix="axross-smoke-home-")
    exe = shutil.which("axross")
    if not exe:
        fail("the command `axross` is not installed")
        return
    out = run([exe, "--version"], env=clean_env(home))
    if out.returncode == 0 and out.stdout.startswith("axross "):
        ok(f"`axross --version`: {out.stdout.strip()}")
    else:
        fail(f"`axross --version` returned {out.returncode}: {out.stderr[-300:]}")

    # The installed modules, not a source tree: the running directory is /.
    import core  # noqa: PLC0415
    import ui  # noqa: PLC0415

    for mod in (core, ui):
        if "/site-packages/" in mod.__file__ or "/dist-packages/" in mod.__file__:
            ok(f"{mod.__name__} comes from {os.path.dirname(mod.__file__)}")
        else:
            fail(f"{mod.__name__} is not the installed copy: {mod.__file__}")

    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    os.environ["HOME"] = home
    n = import_all(("core", "ui", "models", "axross"), OPTIONAL_ONLY)
    ok(f"{n} modules import without a failure (optional libraries or not)")

    # The window: the real start path (main.py), a window shown on the offscreen platform, a clean quit.
    out = run([exe], env=clean_env(home, AXROSS_SMOKE_GUI_MS="2500"), timeout=240)
    if out.returncode == 0 and "gui smoke: window shown on offscreen" in out.stdout:
        ok("the main window comes up offscreen and quits cleanly")
    else:
        fail(f"GUI smoke returned {out.returncode}; stdout {out.stdout[-300:]!r}; stderr {out.stderr[-600:]!r}")
    if "Traceback" in out.stderr:
        fail(f"the start wrote a traceback: {out.stderr[-600:]}")

    # The libraries the distribution gave it, doing real work.
    from PyQt6.QtCore import QT_VERSION_STR, PYQT_VERSION_STR  # noqa: PLC0415
    from PyQt6.QtGui import QGuiApplication, QImage, QPainter  # noqa: PLC0415
    from PyQt6.QtSvg import QSvgRenderer  # noqa: PLC0415

    ok(f"Qt {QT_VERSION_STR}, PyQt6 {PYQT_VERSION_STR}")
    app = QGuiApplication.instance() or QGuiApplication([])
    svg = (b'<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><rect width="16" height="16" '
           b'fill="#e00"/></svg>')
    renderer = QSvgRenderer(svg)
    image = QImage(16, 16, QImage.Format.Format_ARGB32)
    image.fill(0)
    painter = QPainter(image)
    renderer.render(painter)
    painter.end()
    if image.pixelColor(8, 8).red() > 200:
        ok("QtSvg renders")
    else:
        fail("QtSvg rendered nothing")
    for module in ("QtPdf", "QtMultimedia", "QtDBus"):
        try:
            importlib.import_module("PyQt6." + module)
            ok(f"PyQt6.{module} is there")
        except ImportError as exc:
            print(f"  note  PyQt6.{module} is not there ({exc}): the feature is off, not broken")
    del app

    import cryptography  # noqa: PLC0415
    import paramiko  # noqa: PLC0415
    import PIL  # noqa: PLC0415
    import pygments  # noqa: PLC0415
    from cryptography.fernet import Fernet  # noqa: PLC0415
    from PIL import Image  # noqa: PLC0415
    from pygments import highlight  # noqa: PLC0415
    from pygments.formatters import HtmlFormatter  # noqa: PLC0415
    from pygments.lexers import PythonLexer  # noqa: PLC0415

    key = paramiko.RSAKey.generate(2048)
    if key.sign_ssh_data(b"x", "rsa-sha2-256"):
        ok(f"paramiko {paramiko.__version__} makes and signs with an RSA key (cryptography {cryptography.__version__})")
    token = Fernet(Fernet.generate_key())
    if token.decrypt(token.encrypt(b"abc")) == b"abc":
        ok("cryptography encrypts and decrypts")
    img = Image.new("RGB", (4, 4), (1, 2, 3))
    buf = Path(home) / "x.png"
    img.save(buf)
    if Image.open(buf).getpixel((1, 1)) == (1, 2, 3):
        ok(f"Pillow {PIL.__version__} writes and reads a PNG")
    if "<span" in highlight("def f(): pass", PythonLexer(), HtmlFormatter()):
        ok(f"Pygments {pygments.__version__} highlights")

    from watchdog.events import FileSystemEventHandler  # noqa: PLC0415
    from watchdog.observers import Observer  # noqa: PLC0415
    import threading  # noqa: PLC0415

    seen = threading.Event()

    class Handler(FileSystemEventHandler):
        def on_created(self, event):
            seen.set()

    obs = Observer()
    watched = tempfile.mkdtemp(prefix="axross-watch-")
    obs.schedule(Handler(), watched)
    obs.start()
    Path(watched, "new.txt").write_text("x")
    if seen.wait(10):
        ok("watchdog sees a new file (inotify)")
    else:
        fail("watchdog saw no event within 10 s")
    obs.stop()
    obs.join(5)

    # The optional features: the registry says which backends are there, and the missing ones say what to install.
    from core import backend_registry as BR  # noqa: PLC0415

    have, lacking = [], []
    for info in BR.all_backends():
        (have if info.available else lacking).append(info)
    print(f"  note  {len(have)} backends available, {len(lacking)} not (their dependencies are missing)")
    for info in lacking:
        try:
            BR.load_backend_class(info.protocol_id)
        except ImportError as exc:
            if "not available" not in str(exc):
                fail(f"{info.protocol_id}: unavailable but the message does not say so: {exc}")
        except Exception as exc:  # noqa: BLE001
            fail(f"{info.protocol_id}: unavailable and loading it raised {type(exc).__name__}: {exc}")
    ok("every unavailable backend raises an ImportError that says what it needs")
    print("  note  available:", ", ".join(sorted(b.protocol_id for b in have)))
    print("  note  not available:", ", ".join(sorted(b.protocol_id for b in lacking)) or "-")
    if not have:
        fail("no backend is available")


def smoke_markdown() -> None:
    home = tempfile.mkdtemp(prefix="axross-md-smoke-home-")
    env = clean_env(home)
    exe = shutil.which("axross-markdown")
    cat = shutil.which("axross-mdcat")
    if not exe or not cat:
        fail("axross-markdown / axross-mdcat are not installed")
        return
    page = Path(home) / "page.md"
    page.write_text("# A heading\n\nSome *text*, a [link](https://example.org) and `code`.\n\n"
                    "| a | b |\n|---|---|\n| 1 | 2 |\n\n```python\nprint('x')\n```\n", encoding="utf-8")
    out = run([cat, str(page)], env=env)
    if out.returncode == 0 and "A heading" in out.stdout and "Traceback" not in out.stderr:
        ok("`axross-mdcat` renders a page")
    else:
        fail(f"axross-mdcat returned {out.returncode}: {out.stderr[-400:]}")
    env_gui = clean_env(home, AXROSS_SMOKE_MS="1500")
    out = run([exe, str(page)], env=env_gui, timeout=240)
    if out.returncode == 0 and "Unhandled exception" not in out.stderr and "Traceback" not in out.stderr:
        ok("axross-markdown shows its window offscreen and ends cleanly")
    else:
        fail(f"axross-markdown returned {out.returncode}: {out.stderr[-600:]}")
    os.environ["HOME"] = home
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    import axross_markdown  # noqa: PLC0415

    n = import_all(("axross_markdown",), {})
    ok(f"axross_markdown {getattr(axross_markdown, '__version__', '')}: {n} modules import")
    for module in ("markdown_it", "mdit_py_plugins"):
        importlib.import_module(module)
    try:
        importlib.import_module("linkify_it")
        ok("linkify-it-py is there: bare links are found")
    except ImportError:
        print("  note  linkify-it-py is not there: bare links are found by the built-in rule only")


# -- the update marker -------------------------------------------------------------------------------------

def cmd_marker(names: list[str]) -> None:
    if "axross" in names:
        from core import dep_floors, self_update  # noqa: PLC0415

        marker = self_update.DISTRIBUTION_MARKER
        if not os.path.exists(marker):
            fail(f"{marker} does not exist (the package installs it)")
        allowed, why = self_update.start_check_allowed({})
        if not allowed and "distribution package" in why:
            ok(f"the check at start is off: {why}")
        else:
            fail(f"the check at start would run: {(allowed, why)}")
        inst = self_update.detect_install(frozen=False)
        if inst.distribution and not inst.can_self_replace and "package manager" in inst.why_not():
            ok(f"the update window says: {inst.why_not()}")
        else:
            fail("a distribution install is not recognised by detect_install()")
        found = dep_floors.findings(packaged=True)
        # Libraries in /usr/lib are the distribution's: it fixes advisories inside the version it ships.
        if found:
            fail("distribution libraries named as too old: " + ", ".join(f.describe() for f in found))
        else:
            ok("no library of the distribution is named as too old (the distribution backports fixes)")
        for name, floor in sorted(dep_floors.ADVISORY_FLOORS.items()):
            print(f"  note  {name}: {installed_version(name) or '-'} (advisory floor of a pip install: {floor})")
    if "axross-markdown" in names:
        mu = importlib.import_module("axross_markdown._ax.core.markdown_update")
        allowed, why = mu.checks_allowed({})
        if not allowed and "distribution package" in why:
            ok(f"axross-markdown's checks are off: {why}")
        else:
            fail(f"axross-markdown's checks would run: {(allowed, why)}")
        if mu.detect_install(frozen=False).kind == "distro":
            ok("axross-markdown knows it is a distribution install")
        else:
            fail("axross-markdown does not know it is a distribution install")


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] not in ("requirements", "only-distro-packages", "smoke", "marker"):
        print(__doc__)
        return 2
    command, names = argv[0], argv[1:]
    if command == "requirements":
        cmd_requirements(names)
    elif command == "only-distro-packages":
        cmd_only_distro(names)
    elif command == "smoke":
        for name in names:
            {"axross": smoke_axross, "axross-markdown": smoke_markdown}[name]()
    else:
        cmd_marker(names)
    if FAILURES:
        print(json.dumps({"failures": FAILURES}, indent=1))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
