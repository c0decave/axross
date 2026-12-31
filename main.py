#!/usr/bin/env python3
"""Axross — Flexible multi-protocol file manager."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

LOG_DIR = Path.home() / ".local" / "state" / "axross" / "logs"
LOG_FILE = LOG_DIR / "axross.log"


def setup_logging(debug: bool = False, verbose: bool = False) -> None:
    """The log file always, the levels and the rest of Settings > Logging
    (core.log_config); --debug (DEBUG) and --verbose (INFO) lower every
    axross area to that level for this run and turn the terminal on."""
    from core import log_config

    log_config.configure(LOG_FILE, debug=debug, verbose=verbose)


CRASH_FILE_NAME = "crash.log"  # (core.crash_log.FILE_NAME)
CRASH_FILE_MAX_BYTES = 1024 * 1024  # (core.crash_log.MAX_BYTES)
# faulthandler writes to this file's descriptor at the moment of a fatal
# signal, so it stays open for the life of the process.
_crash_file = None
# The namespace of a --script run, kept until the process ends (_run).
_script_namespace: dict | None = None


def enable_crash_traces() -> Path | None:
    """Have a segfault or abort write every thread's Python stack to
    <log dir>/crash.log, after a header with version and platform - and,
    for a hang, ``kill -USR1 <pid>`` (POSIX) too, without ending the
    process.

    A crash in Qt ends the process without a Python traceback, and the
    regular log stops at whatever ran last. The file is private (0600),
    appended to, and moved to crash.log.1 once it passes 1 MiB. Returns
    its path, or None when it cannot be opened - a start never fails
    over its crash log.
    """
    global _crash_file
    from axross._version import __version__
    from core.crash_log import open_crash_log

    path, handle = open_crash_log(LOG_DIR, "axross", __version__)
    if handle is None:
        return None
    if _crash_file is not None and _crash_file is not handle:
        _crash_file.close()
    _crash_file = handle
    return path


def _load_app_icon():
    """Build a multi-resolution :class:`PyQt6.QtGui.QIcon` from the
    constellation PNGs that ship under ``resources/logo/``. We attach
    every available size so taskbars / window managers can pick the
    sharpest match. Falls back to an empty icon if the resources
    tree is absent (slim wheel / repo-less install)."""
    from PyQt6.QtGui import QIcon, QPixmap

    icon = QIcon()
    base = Path(__file__).resolve().parent / "resources" / "logo"
    # The SVG works as a vector source; PyQt rasterises on demand
    # when the SVG plugin is present. We add explicit PNGs too so
    # the build still has crisp sizes if SVG plugin is unavailable.
    svg = base / "axross-logo.svg"
    if svg.exists():
        icon.addFile(str(svg))
    for size in (16, 32, 48, 64, 128, 256, 512):
        png = base / f"axross-logo-{size}.png"
        if png.exists():
            icon.addPixmap(QPixmap(str(png)))
    return icon


def _install_excepthook() -> None:
    """Keep Qt from aborting the process on unhandled slot exceptions.

    PyQt 6.5+ aborts (``core dumped``) when an exception escapes a
    Python slot. Without this hook a single bug during a button click
    can kill the whole app mid-session and discard unsaved state. The
    hook logs the traceback and — if a QApplication is up — shows a
    QMessageBox. KeyboardInterrupt still stops the app; only
    non-interactive errors are caught.
    """
    import traceback

    log = logging.getLogger("axross.excepthook")

    def _hook(exc_type, exc, tb):
        if issubclass(exc_type, (KeyboardInterrupt, SystemExit)):
            sys.__excepthook__(exc_type, exc, tb)
            return
        text = "".join(traceback.format_exception(exc_type, exc, tb))
        log.error("Unhandled exception:\n%s", text)
        # REPL-originating exceptions: render inline + log only; never
        # pop a dialog. The user is at an interactive prompt — a modal
        # dialog interrupts the typing flow and is the wrong UX for a
        # typo like ``axross.list_scrips()``.
        walker = tb
        while walker is not None:
            fname = walker.tb_frame.f_code.co_filename
            if fname == "<repl>" or fname.endswith("repl_widget.py"):
                return
            walker = walker.tb_next
        # Only pop a dialog when we're safely in the GUI thread AND
        # the app isn't already closing. Cross-thread modal dialogs
        # are undefined behaviour in Qt; showing a dialog during
        # shutdown can deadlock.
        try:
            from PyQt6.QtCore import QThread
            from PyQt6.QtWidgets import QApplication, QMessageBox

            app = QApplication.instance()
            if (
                app is not None
                and not app.closingDown()
                and app.thread() == QThread.currentThread()
            ):
                QMessageBox.critical(
                    None,
                    "Axross — Unexpected Error",
                    f"{exc_type.__name__}: {exc}\n\n(Details in the log.)",
                )
                return
        except Exception:  # noqa: BLE001
            # PyQt import failed, or the dialog itself raised — fall
            # through to the console-style traceback. Never crash the
            # excepthook itself.
            pass
        sys.__excepthook__(exc_type, exc, tb)

    sys.excepthook = _hook


# The MCP command line lives in core.mcp_cli (shared with the Qt-free
# axross-mcp); the names stay here for callers and tests that use them.
from core.mcp_cli import MCP_HTTP_TOKEN_ENV  # noqa: E402,F401
from core.mcp_cli import parse_mcp_http as _parse_mcp_http  # noqa: E402,F401
from core.mcp_cli import resolve_mcp_root as _resolve_mcp_root  # noqa: E402,F401


def _gui_smoke_ms() -> int | None:
    """AXROSS_SMOKE_GUI_MS: open the window, report, quit after that many ms.

    For the bundle smoke (scripts/bundle_smoke.py --native): a CI run on
    macOS and Windows starts the real window and sees it come up. None
    when unset, -1 (after a message) when it is no number.
    """
    raw = os.environ.get("AXROSS_SMOKE_GUI_MS")
    if raw is None:
        return None
    try:
        value = int(raw)
    except ValueError:
        value = -1
    if value < 0:
        print(tr("AXROSS_SMOKE_GUI_MS must be a number of milliseconds, not {raw}").format(raw=repr(raw)),
              file=sys.stderr)
        return -1
    return value


def _arm_gui_smoke(app, ms: int) -> None:
    from PyQt6.QtCore import QTimer

    def shown() -> None:
        print(f"gui smoke: window shown on {app.platformName()}", flush=True)
        QTimer.singleShot(ms, app.quit)

    QTimer.singleShot(0, shown)  # runs once the event loop has painted the window


def _no_screen_message(app) -> str | None:
    """The message for a platform without a screen, None when there is one.

    Without a screen Qt aborts on the first window ("Cannot create window:
    no screens available") - on macOS that is a start over SSH without a
    desktop session, and the abort leaves crash reports that look like a
    bug in axross.
    """
    if app.screens():
        return None
    return tr("axross: no screen to open the window on (Qt platform '{platform}'). "
              "Start axross in a desktop session – over SSH on macOS only the user logged in "
              "at the screen has one – or run it without a window: --mcp-server, --script FILE, "
              "or QT_QPA_PLATFORM=offscreen.").format(platform=app.platformName())


#: How long a detached start watches its child for an immediate failure
#: before it gives the terminal back - when the startup watchdog is
#: switched off. With it (the default) the parent waits until the child
#: reports its window shown - 0.7-0.8 s measured for a warm start from a
#: terminal, less than this fixed second used to cost - or reports a stall,
#: at most the watchdog's bound plus core.startup_guard.DETACH_GRACE_SECONDS.
DETACH_CHECK_SECONDS = 1.0
_TRUTHY = {"1", "true", "yes", "on"}
#: The pipe to the parent of a detached start (core.startup_guard), taken
#: from the environment in main() before anything can start a child.
_NOTIFY_FD: int | None = None


def should_detach(
    args, environ, streams, platform: str = os.name, system: str = sys.platform
) -> bool:
    """Whether this start gives the terminal back by re-executing itself
    in the background (core.startup_guard.should_detach, shared with
    axross-markdown's window).

    Only a GUI start from a terminal detaches: on POSIX, with stdout or
    stderr a terminal, without --foreground / --debug / --verbose. Every
    mode that prints or talks over stdio (--version and --help exit in the
    parser already; --script, the MCP server, --mcp-list-tools, the worker
    modes) stays, and so does the bundle smoke (AXROSS_SMOKE_GUI_MS).
    """
    from core.startup_guard import should_detach as shared

    stay = bool(
        args.foreground or args.debug or args.verbose
        or args.script or args.mcp_server or args.mcp_list_tools or args.mcp_http
        or getattr(args, "fetch_cli", False)
        or getattr(args, "vm_cli", False)
        or environ.get("AXROSS_MCP", "").strip().lower() in _TRUTHY
    )
    return shared(stay, environ, streams, platform, system, stay_env=("AXROSS_SMOKE_GUI_MS",))


def consume_detached_marker(environ=os.environ) -> bool:
    """True in the re-executed child of a detached start. The marker is
    removed, so a terminal or an axross started from inside this one
    detaches normally."""
    from core.startup_guard import consume_detached_marker as consume

    return consume(environ)


def detach_from_terminal() -> bool:
    """Start this command again in the background
    (core.startup_guard.detach_from_terminal: a new session, stdio on
    /dev/null, a frozen one-file child extracting itself again).

    This process gives the terminal back once the child reports its window
    shown, and prints the child's startup watchdog message when the window
    does not come - the child's own stderr goes nowhere. False when the
    child cannot be started, or ends with an error at once - the caller
    then runs in the foreground, where the error reaches the terminal."""
    from core import startup_guard as SG

    bound = SG.watchdog_seconds(os.environ)
    if bound > 0:
        return SG.detach_from_terminal(
            SG.child_command(), bound + SG.DETACH_GRACE_SECONDS,
            crash_path=LOG_DIR / CRASH_FILE_NAME,
        )
    return SG.detach_from_terminal(
        SG.child_command(), DETACH_CHECK_SECONDS, report_timeout=False,
    )


def build_parser() -> argparse.ArgumentParser:
    from core.i18n import tr

    # prog: argparse names the script it was started as - "__main__.py" for
    # `python -m axross`, "main.py" from a checkout; the command is axross.
    parser = argparse.ArgumentParser(prog="axross", description=tr("Axross File Manager"))
    from axross._version import __version__

    parser.add_argument(
        "--version",
        action="version",
        version=f"axross {__version__}",
    )
    parser.add_argument(
        "--lang",
        metavar="XX",
        default=None,
        help=tr("Interface language for this run: de, en, es or pl (also AXROSS_LANG)"),
    )
    parser.add_argument(
        "--debug", action="store_true", help=tr("Enable debug logging (also on the terminal)")
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help=tr("Log to the terminal as well as to the log file; stays in the foreground"),
    )
    parser.add_argument(
        "--foreground",
        action="store_true",
        help=tr("Keep the terminal: started from a terminal, the window otherwise "
        "runs in the background and the prompt returns at once"),
    )
    parser.add_argument(
        "--safe-mode",
        action="store_true",
        help=tr("Load no extension at the start (they stay switched on; Extensions › "
        "Manage Extensions… can still switch one on). For a start that hangs or "
        "crashes in an extension"),
    )
    parser.add_argument(
        "--profile",
        metavar="NAME",
        default=None,
        help=tr("Open the PATH on this saved connection (Connection Manager) instead of "
        "the local disk: axross --profile=NAME -- /remote/path. Connects as Quick "
        "Connect does (it asks for a password that is not stored)."),
    )
    parser.add_argument(
        "--connection-manager",
        metavar="NAME",
        nargs="?",
        const="",
        default=None,
        help=tr("Open the Connection Manager at the start, with the saved connection NAME "
        "loaded when one is given (to store a password for it; a key's passphrase is "
        "never stored)."),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="PATH",
        help=tr("Show these files or folders in panes, each selected in the folder "
        "holding it. Taken literally (no ~ or wildcards); put -- before paths that "
        "start with '-'."),
    )
    _add_mode_arguments(parser)
    return parser


#: The most PATHs one start takes (``axross -- *`` in a large folder): more
#: is refused with exit code 2 - 5,000 on a hung mount ended in a traceback,
#: 20,000 took 13 s to look at.
MAX_COMMAND_LINE_PATHS = 1000
#: The threads that look at the PATHs at most (one per path could not be
#: started for thousands), and the time all of them get together.
PATH_CHECK_THREADS = 16
PATH_CHECK_SECONDS = 1.0


def tr(text: str) -> str:
    """core.i18n.tr, imported on first use (this module loads before core)."""
    from core.i18n import tr as _tr

    return _tr(text)


def command_line_targets_problem(args, environ=None) -> str | None:
    """Why the paths / --profile of *args* cannot be used (None: they can).
    They open panes in the window: not with --script or an MCP mode."""
    wants = (
        bool(getattr(args, "paths", None))
        or getattr(args, "profile", None) is not None
        or getattr(args, "connection_manager", None) is not None
    )
    if not wants:
        return None
    if getattr(args, "script", None):
        return tr("--script runs a script and exits; PATH, --profile and --connection-manager "
                  "open the window.")
    env = os.environ if environ is None else environ
    if env.get("AXROSS_MCP", "").strip().lower() in _TRUTHY and not getattr(args, "script", None):
        return tr("AXROSS_MCP is set, which serves MCP tools and opens no window; PATH, --profile "
                  "and --connection-manager need the window (unset AXROSS_MCP).")
    if args.mcp_server or args.mcp_http or args.mcp_list_tools:
        return tr("an MCP mode serves tools and opens no window; PATH, --profile and "
                  "--connection-manager need the window.")
    if getattr(args, "fetch_cli", False):
        return tr("--analyse-app, --fetch-app, --fetch-list and --fetch-search run without a window; "
                  "PATH, --profile and --connection-manager need it.")
    if getattr(args, "profile", None) is not None and not args.profile.strip():
        return tr("--profile needs the name of a saved connection.")
    paths = getattr(args, "paths", None) or []
    if len(paths) > MAX_COMMAND_LINE_PATHS:
        return tr("{count} paths are more than the {most} the command "
                  "line takes: name their folder instead.").format(count=len(paths),
                                                                   most=MAX_COMMAND_LINE_PATHS)
    return None


def command_line_targets_missing(args) -> str | None:
    """What the command line names that is not there (None: all is): a
    saved connection of --profile or --connection-manager that does not
    exist, a local PATH that does not exist. Said, with exit code 2 - the
    caller (axross-files-matrix's "Open in axross") learns it failed.
    Remote paths are checked once connected, in the window."""
    names = [n for n in (getattr(args, "profile", None), getattr(args, "connection_manager", None)) if n]
    if names:
        from core.profiles import ProfileManager

        try:
            known = set(ProfileManager().list_names())
        except Exception:  # noqa: BLE001 - an unreadable file: the window says it
            known = None
        for name in names:
            if known is not None and name not in known:
                return tr("no saved connection named {name} (Connection Manager).").format(name=repr(name))
    if getattr(args, "profile", None) is None:
        paths = list(getattr(args, "paths", None) or [])
        # (all looked at together, within one second: paths on mounts that
        # do not answer never hold the start - the window says it then)
        for path, there in zip(paths, _lexists_within(paths, PATH_CHECK_SECONDS)):
            if there is False:
                return tr("no such file or folder: {path}").format(path=_printable(path))
    return None


def _lexists_within(paths: list[str], seconds: float,
                    threads: int | None = None) -> list[bool | None]:
    """os.path.lexists of each of *paths*, looked at by at most *threads*
    workers (PATH_CHECK_THREADS) taking the next path in turn, all within
    *seconds* from the call; None for one not answered in time (a path on
    a mount that does not answer holds one worker, the others go on). A
    worker that cannot be started is done without: the paths it would have
    looked at stay unknown."""
    import threading
    import time

    deadline = time.monotonic() + seconds
    results: list[bool | None] = [None] * len(paths)
    lock = threading.Lock()
    turn = [0]
    # Taken folder by folder in turn - the first path of every folder, then
    # the second ...: the paths of a mount that does not answer usually share
    # their folder, and 16 of them first held every worker, so a missing path
    # after them was never said (review N-L6).
    order = _round_robin_by_folder(paths)

    def work() -> None:
        while time.monotonic() < deadline:
            with lock:
                if turn[0] >= len(order):
                    return
                k = order[turn[0]]
                turn[0] += 1
            try:
                there = os.path.lexists(paths[k])
            except (OSError, ValueError):  # (a NUL in it)
                there = False
            with lock:
                results[k] = there

    workers = []
    for _ in range(min(threads or PATH_CHECK_THREADS, len(paths))):
        worker = threading.Thread(target=work, name="path-check", daemon=True)
        try:
            worker.start()
        except RuntimeError:  # can't start new thread
            break
        workers.append(worker)
    for worker in workers:
        worker.join(max(0.0, deadline - time.monotonic()))
    with lock:
        return list(results)


def _round_robin_by_folder(paths: list[str]) -> list[int]:
    """The indexes of *paths*, in turn by the top folder they are under
    (``/mnt``, ``/home`` ...: where a mount usually hangs below), then by
    their own folder - the groups in the order they first come. Paths of a
    hung mount, each in a folder of its own, all came first before
    (review 3, N3-L5)."""
    by_top: dict[str, dict[str, list[int]]] = {}
    for k, path in enumerate(paths):
        full = os.path.abspath(path)
        parts = [p for p in full.split(os.sep) if p]
        top = parts[0] if len(parts) > 1 else ""
        by_top.setdefault(top, {}).setdefault(os.path.dirname(full), []).append(k)
    columns = []
    for folders in by_top.values():
        inner = list(folders.values())
        ordered: list[int] = []
        for depth in range(max(len(c) for c in inner)):
            ordered.extend(c[depth] for c in inner if depth < len(c))
        columns.append(ordered)
    order: list[int] = []
    for depth in range(max((len(c) for c in columns), default=0)):
        order.extend(c[depth] for c in columns if depth < len(c))
    return order


def qt_argv(argv: list[str]) -> list[str]:
    """What QApplication is given of *argv*: the program's name only. axross
    takes no Qt option ("-platform", "-stylesheet", "-reverse",
    "-platformpluginpath" ...) - the environment's QT_* variables still
    work - so none can come in as a PATH. Also sets the environment Qt
    starts with (core.qt_start: no "@2x" lookups of pictures)."""
    from core.qt_start import qt_argv as _qt_argv

    return _qt_argv(argv)


def _printable(text: str) -> str:
    """*text* with its control characters escaped (no escape sequence of
    a path reaches the terminal)."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in str(text))


def main() -> int:
    global _NOTIFY_FD
    # The secrets of the environment hidden from /proc/<pid>/environ - now,
    # on this thread, before any other runs (core.env_scrub).
    from core import env_scrub

    env_scrub.scrub()
    # First of all: a one-file bundle keeps reading its modules from the file
    # it started from, even after an update renamed a new version over it
    # (core.frozen_archive; before, the next late import failed in zlib).
    from core.frozen_archive import lock_bundle_dir, pin_frozen_archive

    pin_frozen_archive()
    # onnxruntime's telemetry (on by default; Piper voices, faster-whisper's
    # VAD, any extension or script): off for this process and its children.
    os.environ["ORT_DISABLE_TELEMETRY"] = "1"
    # And its unpacked folder (/tmp/_MEI*) is locked against the daily temp
    # cleaner, which deleted the files a long-running process had not
    # touched since its start (core.frozen_archive.lock_bundle_dir).
    lock_bundle_dir()
    # A binary's installed packs (core.packs: units added from its release,
    # each checked against the signed release when it was installed) go on
    # the import path before anything imports them. pip installs use extras.
    if getattr(sys, "frozen", False):
        try:
            from axross._version import __version__ as _version
            from core import packs as _packs

            _packs.activate(_version)
            _packs.prune(_version)          # an update started once: older versions' packs go
        except Exception:  # a broken pack folder must not stop the start
            logging.getLogger(__name__).warning("packs could not be activated", exc_info=True)
    # Before anything can start a child: give the process the environment
    # it started with (a frozen bundle points LD_LIBRARY_PATH, QT_PLUGIN_PATH
    # and more into its unpacked folder, and host programs then load our
    # libraries). See core.subprocess_env.restore_loader_env.
    from core.subprocess_env import restore_loader_env

    restore_loader_env(bundle_dir=getattr(sys, "_MEIPASS", None) if getattr(sys, "frozen", False)
                       else None)
    # Before anything opens a TLS connection: the one-file binary's OpenSSL
    # looks for RHEL's CA paths; elsewhere it found no CA certificate and
    # every download failed (core.tls_env).
    from core.tls_env import apply_ca_bundle

    apply_ca_bundle()
    # Before anything can create a Qt Multimedia object: Qt's FFmpeg backend
    # must not try the GPU drivers (an NVIDIA driver hung in cuInit inside
    # QAudioDecoder() and the window never came). See core.multimedia_env.
    from core.multimedia_env import apply_no_gpu_probe

    apply_no_gpu_probe()
    # The audio backend the user chose (PipeWire or PulseAudio) - Qt reads
    # it once, so before anything can create a multimedia object.
    from core.audio_settings import apply_saved_backend

    apply_saved_backend()
    if sys.argv[1:] == ["--agent-worker"]:
        # The agent in its own process (core.agent_sandbox starts it, mostly
        # in a sandbox): no GUI, no log files, stdin/stdout are its channel.
        from core.agent_worker import main as agent_worker_main

        return agent_worker_main()
    if sys.argv[1:] == ["--analysis-worker"]:
        # The sift analysis child (core.analysis_worker starts it): no GUI,
        # stdin/stdout are its channel. The frozen build's "python -m".
        from core.analysis_worker import _child_main

        return _child_main()
    if sys.argv[1:2] == ["--fetch-app-worker"]:
        # Fetch app's reader of untrusted APK / IPA / index files
        # (core.fetch_app.worker starts it): stdin/stdout are its channel.
        from core.fetch_app.worker import _child_main as fetch_worker_main

        return fetch_worker_main()
    if sys.argv[1:2] == ["--regex-worker"]:
        # The MCP grep tool's matcher (core.regex_worker starts it): no GUI,
        # stdin/stdout are its channel. The frozen build's "python -c".
        from core.regex_worker import _child_main as regex_worker_main

        return regex_worker_main()
    if sys.argv[1:2] == ["--svg-worker"]:
        # An SVG drawn for the media viewer (core.svg_worker starts it):
        # stdin/stdout are its channel. The frozen build's "python -c".
        from core.svg_worker import _child_main as svg_worker_main

        return svg_worker_main()
    if sys.argv[1:2] == ["--font-worker"]:
        # A font's preview drawn (core.font_worker starts it): stdin/stdout
        # are its channel. The frozen build's "python -c".
        from core.font_worker import _child_main as font_worker_main

        return font_worker_main()
    if sys.argv[1:2] == ["--rich-worker"]:
        # A page of untrusted HTML or Markdown laid out and painted
        # (core.rich_render starts it): stdin/stdout are its channel.
        from core.rich_render import _child_main as rich_worker_main

        return rich_worker_main()
    if sys.argv[1:2] == ["--pdf-worker"]:
        # PDF pages drawn for the media viewer and the thumbnails
        # (core.pdf_worker starts it): stdin/stdout are its channel.
        from core.pdf_worker import _child_main as pdf_worker_main

        return pdf_worker_main()
    if sys.argv[1:2] == ["--image-worker"]:
        # Pictures decoded for the viewers and the thumbnails
        # (core.image_worker starts it): stdin/stdout are its channel.
        from core.image_worker import _child_main as image_worker_main

        return image_worker_main()
    if sys.argv[1:2] == ["--watermark-worker"]:
        # Watermark Spy's file parser (core.watermark.worker starts it):
        # stdin/stdout are its channel.
        from core.watermark.worker import _child_main as watermark_worker_main

        return watermark_worker_main()
    if sys.argv[1:2] == ["--lex-worker"]:
        # The editor's syntax highlighting lexed (core.lex_worker starts
        # it): stdin/stdout are its channel.
        from core.lex_worker import _child_main as lex_worker_main

        return lex_worker_main()
    if sys.argv[1:] == ["--voice-worker"]:
        # Speech synthesis and recognition for the Agent dock
        # (core.voice_worker starts it): no GUI, stdin/stdout are its channel.
        from core.voice_worker import _child_main as voice_worker_main

        return voice_worker_main()
    if sys.argv[1:] == ["--multimedia-probe"]:
        # Qt Multimedia tried in a child before the GUI touches it
        # (core.multimedia_probe starts it): no window, stdout is its channel.
        from core.multimedia_probe import _child_main as multimedia_probe_main

        return multimedia_probe_main()
    # The language first, so that --help is in it too (--lang is read from
    # the raw arguments; the parser's own --lang repeats it for --help).
    from core.i18n import detect_language, install, language_from_argv, stored_language

    install(detect_language(configured=stored_language(),
                            requested=language_from_argv(sys.argv[1:])))
    args = build_parser().parse_args()
    from core.fetch_app.cli import requested as fetch_cli_requested
    from core.vm.cli import requested as vm_cli_requested

    args.fetch_cli = fetch_cli_requested(args)
    args.vm_cli = vm_cli_requested(args)
    problem = command_line_targets_problem(args) or command_line_targets_missing(args)
    if problem:
        print(f"axross: {problem}", file=sys.stderr)  # (problem is translated above)
        return 2
    detach = should_detach(args, os.environ, (sys.stdout, sys.stderr))
    consume_detached_marker(os.environ)
    # The detached parent's pipe (in its child only): out of the environment
    # before anything can start a child of its own.
    from core.startup_guard import take_notify_fd

    _NOTIFY_FD = take_notify_fd(os.environ)
    if detach and detach_from_terminal():
        return 0
    return _run(args)


class _ScriptAction(argparse.Action):
    """``--script FILE [ARG ...]``: the first value is the script, every
    value after it (options too) is the script's own ``sys.argv[1:]``, as
    with ``python FILE ARG ...``. axross's own options go before
    ``--script``."""

    def __call__(self, parser, namespace, values, option_string=None):
        if not values:
            raise argparse.ArgumentError(self, "expected a script FILE (or - for stdin)")
        namespace.script = values[0]
        namespace.script_args = list(values[1:])


def _add_mode_arguments(parser: argparse.ArgumentParser) -> None:
    from core.i18n import tr

    parser.add_argument(
        "--script",
        default=None,
        nargs=argparse.REMAINDER,
        action=_ScriptAction,
        help=tr("Run a Python script against the axross scripting surface "
        "(headless, no GUI). Use '-' to read from stdin. Inside the script "
        "the curated API is reachable as `axross.*`. Everything after FILE "
        "goes to the script as sys.argv[1:]; axross's own options go before "
        "--script. Wins over AXROSS_MCP; refused together with --mcp-server, "
        "--mcp-http and --mcp-list-tools."),
    )
    parser.set_defaults(script_args=[])
    from core.mcp_cli import add_arguments as add_mcp_arguments

    add_mcp_arguments(parser)
    from core.fetch_app.cli import add_arguments as add_fetch_arguments

    add_fetch_arguments(parser)
    from core.vm.cli import add_arguments as add_vm_arguments

    add_vm_arguments(parser)


def _run(args) -> int:
    setup_logging(args.debug, args.verbose)
    log = logging.getLogger("axross")
    # A library older than the first release free of its known advisories (pyproject.toml's floors:
    # pip installs none for axross; one installed without them, --no-deps or brought by something
    # else): the log says so. Nothing for a distribution's own libraries, nor for a one-file build.
    from core import dep_floors

    dep_findings = dep_floors.log_findings(logging.getLogger("core.dep_floors"))
    crash_log = enable_crash_traces()
    if crash_log is not None:
        from core.crash_log import tilde

        log.info("Crash traces go to %s", tilde(crash_log))
        if args.debug:
            print(tr("axross: a crash writes every thread's stack to {path}").format(path=crash_log),
                  file=sys.stderr)
            if hasattr(__import__("signal"), "SIGUSR1"):
                print(tr("axross: hanging? kill -USR1 {pid} writes them there too").format(pid=os.getpid()),
                      file=sys.stderr)

    # Interface language, before any window is built. Precedence and the
    # reasoning behind it live in core.i18n: a deliberate locale
    # outranks the timezone, because a timezone says where the machine
    # is and not what its owner reads.
    from core.i18n import detect_language, install, stored_language

    install(detect_language(configured=stored_language(), requested=args.lang))

    # The SSH banner override for every Transport made later - set the
    # moment paramiko is imported, not by importing it now: the window
    # needs no SSH until a connection opens. Harmless without paramiko
    # (headless MCP builds that drop it): nothing ever imports it then.
    from core.client_identity import banner_override_on_import

    banner_override_on_import()

    # Route tempfile to tmpfs if the user opted in (off by default),
    # tmpfs is available and TMPDIR is not set. Affects every subsequent
    # tempfile / NamedTemporaryFile / mkdtemp call (archive extracts,
    # FUSE flush buffers, download spools, …) so temp data doesn't land
    # on disk - and takes RAM, which is why it is an opt-in.
    try:
        from core.tmpfs_detect import apply_tempdir_preference

        apply_tempdir_preference()
    except Exception as exc:  # noqa: BLE001 — never block boot for this
        log.debug("tmpfs tempdir routing skipped: %s", exc)

    # The security mode chosen in Edit > Settings > Security comes back
    # for every mode, before any of their gates: the paranoid mode blocks
    # --script and --mcp-allow-scripts too (SPEC.md, MCP.md, USAGE.md).
    # AXROSS_SECURITY_MODE, when set, wins.
    from core.security_mode import apply_stored_mode

    apply_stored_mode()

    # Fetch app on the command line: no window, no MCP (core.fetch_app.cli).
    if getattr(args, "fetch_cli", False):
        from core.fetch_app import cli as fetch_cli

        fetch_cli.arm_account()
        return fetch_cli.run(args)

    # Virtual machines on the command line: no window, no MCP (core.vm.cli).
    if getattr(args, "vm_cli", False):
        from core.vm import cli as vm_cli

        return vm_cli.run(args)

    # Feature flag: the MCP path must be explicitly opted into, either
    # via --mcp-server (or --mcp-http) or via AXROSS_MCP={1,true,yes,on}. Anything
    # else boots the GUI as before — PyQt isn't imported on the MCP
    # path so the server runs on headless machines without a display.
    truthy = _TRUTHY
    mcp_env = os.environ.get("AXROSS_MCP", "").strip().lower()
    mcp_flags = bool(args.mcp_list_tools or args.mcp_server or args.mcp_http)
    if args.script and mcp_flags:
        print(
            tr("--script runs a script and exits; it cannot be combined with "
               "--mcp-server, --mcp-http or --mcp-list-tools."),
            file=sys.stderr,
        )
        return 2
    # An explicit --script wins over AXROSS_MCP: the variable is inherited
    # by everything an MCP client's environment starts - a frozen build's
    # script child (`axross --script -`) included, which served MCP on its
    # stdin instead of running the script.
    if args.script and mcp_env in truthy:
        log.info("AXROSS_MCP is set, --script wins: running the script")
    # --mcp-http is a mode of its own (SPEC.md): it implies --mcp-server.
    if mcp_flags or (mcp_env in truthy and not args.script):
        from core import mcp_cli
        from core.import_guard import install as _fence_credentials

        _fence_credentials()        # the account stores' credentials are not reachable from MCP
        return mcp_cli.run(args, install_excepthook=_install_excepthook)

    if args.script:
        from core.security_mode import current_policy

        if not current_policy().allow_scripts:
            print(
                tr("Security mode 'paranoid' blocks --script execution."),
                file=sys.stderr,
            )
            return 2
        log.info("Running Axross script %s", args.script)
        from core.import_guard import install as _fence_credentials

        _fence_credentials()        # before any user code: the account stores are not reachable
        from core.backend_registry import init_registry

        init_registry()
        if args.script == "-":
            source = sys.stdin.read()
            filename = "<stdin>"
        else:
            # A missing or unreadable file is one line, never a traceback.
            try:
                with open(args.script, "r", encoding="utf-8") as fh:
                    source = fh.read()
            except (OSError, UnicodeDecodeError) as exc:
                reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else exc
                print(tr("--script {script}: {reason}").format(script=args.script, reason=reason),
                      file=sys.stderr)
                return 2
            filename = args.script
        # The script's own command line, as with `python FILE ARG ...`
        # (and as script_run, Run and the scheduler hand it over).
        sys.argv = [args.script, *args.script_args]
        # Shared with the Scripts dock's child process: one namespace and
        # one SystemExit mapping (None is 0, an int is the status, anything
        # else is a message on stderr and status 1).
        from core.script_runner import execute_source

        # The script's globals live until the exit, as __main__'s do with
        # `python FILE`: a Qt slot it left connected (a `destroyed` handler
        # the exit clean-up of core.qt_exit calls) still finds its names.
        # Unreferenced, they were a garbage cycle the collector could empty
        # first - the slot then died with a NameError, the process aborted.
        global _script_namespace
        _script_namespace = {}
        try:
            status = execute_source(source, filename, _script_namespace)
        except Exception:  # noqa: BLE001 - shown like the interpreter would
            # As the Scripts dock shows it: the script's own frames, not
            # main.py's and the runner's above them (review round 9).
            from core.script_runner import _script_traceback_text

            sys.stderr.write(_script_traceback_text(skip=(__file__,)))
            status = 1
        # A script that built Qt objects of its own and left them: they go
        # before PyQt's exit walk, which crashes when one of their
        # destructors calls into Python (core.qt_exit).
        from core.qt_exit import install_orderly_qt_exit

        install_orderly_qt_exit(only_if_loaded=True)
        return status

    log.info("Starting Axross")
    _install_excepthook()
    smoke_ms = _gui_smoke_ms()
    if smoke_ms == -1:
        return 2

    # Armed before anything of the GUI is built: everything up to the shown
    # window (imports, QApplication, the window, extensions, the restored
    # layout) is watched; a window that does not come is reported instead
    # of a silent process (core.startup_guard).
    from core import startup_guard as SG

    watchdog = SG.StartupWatchdog(
        SG.watchdog_seconds(),
        crash_file=_crash_file,
        crash_path=crash_log,
        notify_fd=_NOTIFY_FD,
    )
    watchdog.start()
    if args.safe_mode:
        from core import extensions as EX

        EX.set_safe_mode(True)
        log.info("Safe mode: no extension is loaded at the start")

    # The XDG folders of the user's session, for an MCP server started
    # without them (core.protected_places).
    from core import protected_places

    protected_places.remember_xdg()

    from core.backend_registry import init_registry

    init_registry()

    from PyQt6.QtWidgets import QApplication

    from ui.main_window import MainWindow
    from core.fetch_app.cli import arm_account

    arm_account()             # the Fetch window's secrets answer only in this process

    # Qt gets the program's name only: it acts on its own options anywhere in
    # argv, after "--" too - "axross -- -reverse -stylesheet=x.qss" turned the
    # window right to left with x.qss its style sheet, "-platform" switched
    # the platform plugin. argparse took all of them as PATHs already.
    app = QApplication(qt_argv(sys.argv))
    app.setApplicationName("Axross")
    app.setOrganizationName("axross")
    # Qt's own button texts (OK, Cancel, Apply...) in the interface language.
    from ui.qt_translations import install_qt_translator

    install_qt_translator(app)
    no_screen = _no_screen_message(app)
    if no_screen:
        # Also in the log: a start detached from the terminal has no stderr.
        log.error("%s", no_screen)
        print(no_screen, file=sys.stderr)
        return 1

    # Load the constellation logo at every standard icon size so the
    # window manager / taskbar / Wayland xdg-toplevel pick the closest
    # match without re-scaling. Falls back silently if the resources
    # tree is missing (e.g. a slim wheel).
    _icon = _load_app_icon()
    if not _icon.isNull():
        app.setWindowIcon(_icon)

    window = MainWindow()
    if not _icon.isNull():
        window.setWindowIcon(_icon)
    # The last session's layout, before the first paint (File > Restore
    # Layout on Start switches it off). It never connects: remote panes
    # come back as placeholders with a Reconnect button.
    if not window.restore_layout_on_start():
        window.apply_first_start_layout()  # nothing saved yet: two panes
    window.show()
    # Disarmed on the first event-loop pass: the window is up then.
    from PyQt6.QtCore import QTimer

    # axross PATH ... / axross --profile=NAME -- PATH: after the window is up
    # (the restored layout first; nothing here touches a file system).
    if args.paths or args.profile is not None:
        QTimer.singleShot(0, lambda: window.open_from_command_line(list(args.paths), args.profile))
    if args.connection_manager is not None:
        QTimer.singleShot(0, lambda: window.open_connection_manager(args.connection_manager))

    QTimer.singleShot(0, watchdog.window_shown)
    # After it (faulthandler's one timer is the startup watchdog's until
    # then): a window that stops answering for 10 s writes every thread's
    # stack to crash.log (core.gui_watchdog).
    from core import gui_watchdog

    stall_watch: list = []
    QTimer.singleShot(0, lambda: stall_watch.append(
        gui_watchdog.start_for(_crash_file, app, program="axross")))
    # What the first right-click and double-click need, imported on a worker
    # meanwhile: the first menu imported it on the GUI thread (ui.import_warmup).
    from ui.import_warmup import schedule as _warm_up_imports

    _warm_up_imports()

    log.info("Application ready")
    if smoke_ms is not None:
        _arm_gui_smoke(app, smoke_ms)
    else:
        # Once per start, in the background, after the window is up
        # (Settings > Updates; a smoke start never reaches the network).
        from ui.update_ui import schedule_start_check

        schedule_start_check(window)
        QTimer.singleShot(0, window.offer_whats_new)  # once after an update, before the tour
        # Once: a notice in the status bar offers the Getting Started tour
        # (never a dialog - nothing at the start may wait for an answer).
        QTimer.singleShot(0, window.offer_getting_started_tour)
        # What an axross that ended unexpectedly left in a VM (core.vm.access): taken back, on a thread.
        QTimer.singleShot(1500, window._recover_vm_leftovers)
        # A pip install with libraries older than their advisory floors: said
        # in the status bar too (the log alone was read by nobody).
        if dep_findings:
            QTimer.singleShot(0, lambda: window.show_dependency_advisories(dep_findings))
    # The system rlogin (an rsh pane's terminal) is looked for once, on a
    # thread: New Shell ▾ reads only the answer (core.remote_shell).
    from core import fuse_probe, remote_shell

    remote_shell.rlogin_status()
    # FUSE's library lookup runs ldconfig: on a thread, before the first
    # right-click asks for it (core.fuse_probe).
    fuse_probe.start()
    status = app.exec()
    for dog in stall_watch:
        if dog is not None:
            dog.stop()  # (the exit's own waits are no stall)
    # Remote shells closed with their panes say goodbye on threads of their
    # own (a WinRM shell's Delete is a request): given a moment to send it.
    remote_shell.close_all(timeout=2.0)
    # No worker may still be doing Qt work while Qt is taken down: the
    # import warm-up parses the Handbook into a QTextDocument, and one still
    # in setMarkdown crashed the exit (SIGSEGV after "Cleanup complete",
    # under load). Waited for here; one that does not end in time is not
    # raced: the process ends now, its log flushed.
    from ui import import_warmup

    if not import_warmup.finish():
        log.warning("A background worker is still running Qt code at the end; "
                    "ending the process without Qt's clean-up")
        # (os._exit skips atexit: a local shell that ignored the hangup of
        # its closed terminal would outlive axross)
        terminals = sys.modules.get("ui.terminal_widget")
        if terminals is not None:
            terminals.end_unreaped_shells()
        logging.shutdown()
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except (OSError, ValueError, AttributeError):
                pass
        os._exit(status)
    # The window and every other Qt object Python owns go now: when this
    # frame ends, releasing ``app`` deletes them from inside PyQt's walk of
    # sip's object map, and a destructor that calls back into Python there
    # can make sip move that map and the walk crash (core.qt_exit).
    from core.qt_exit import delete_python_owned_qobjects

    delete_python_owned_qobjects()
    return status


if __name__ == "__main__":
    raise SystemExit(main())
