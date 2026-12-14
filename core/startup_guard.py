"""The startup watchdog: a main window that does not come up is reported.

A GUI start that hangs before its window is shown looks like nothing at
all: the process runs, no window comes, and nobody says a word (seen with
an NVIDIA driver that hung in cuInit inside an extension's activate()).
:class:`StartupWatchdog` is armed by main.py before anything of the GUI is
built and cancelled once the event loop runs with the window shown. When
the bound passes first it

* writes every thread's stack to crash.log, after a header line,
* says on stderr and in the log what happened, where the stacks are and
  what the user can do (``--safe-mode`` loads no extension; an extension
  that was being activated is skipped on the next start anyway), and
* tells the parent of a detached start (main.detach_from_terminal), whose
  stderr is still the user's terminal, through an inherited pipe:
  JSON lines ``{"event": "shown"}`` and ``{"event": "stalled",
  "message": ...}``. :func:`await_detached_child` is that parent's side.

Two layers write the stacks: a Python thread (it also writes the message;
PyQt releases the GIL while Qt runs, so it gets to run while the main
thread hangs in native code) and faulthandler's own C timer
:data:`BACKSTOP_SECONDS` later, for a main thread that holds the GIL. The
Python thread cancels the backstop once it has written them.

The detached start itself is here too, shared by axross's main window and
axross-markdown's (ui.markdown_app): :func:`should_detach` (a window start
from a terminal gives it back), :func:`detach_from_terminal` (the re-exec
in a session of its own, marked with :data:`DETACHED_ENV`) and
:func:`tell_shown` (the child's word for a program without the watchdog).

Qt-free: main.py uses it before Qt is imported.
"""

from __future__ import annotations

import json
import logging
import math
import os
import stat
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

log = logging.getLogger(__name__)

#: How long a GUI start may take until its window is shown. A warm start
#: with a restored layout and every bundled extension takes about 1 s
#: (0.75-1.05 s measured from "Starting Axross" to "Application ready");
#: 20 s leaves a cold start on a slow disk room and still reports a hang
#: while the user is waiting for the window. The watchdog only reports, it
#: never ends the process: a false alarm costs a message, not the window.
WATCHDOG_SECONDS = 20.0
#: Seconds as a number; 0 switches the watchdog off.
WATCHDOG_ENV = "AXROSS_STARTUP_WATCHDOG_SECONDS"
#: How much later faulthandler's own timer writes the stacks when the
#: Python watchdog thread could not run.
BACKSTOP_SECONDS = 5.0
#: The write end of the pipe to the parent of a detached start.
NOTIFY_FD_ENV = "AXROSS_DETACHED_NOTIFY_FD"
#: How much longer than the child's bound the parent of a detached start
#: waits: the child arms its watchdog only after the interpreter (or a
#: frozen one-file build, which unpacks itself first) has started.
DETACH_GRACE_SECONDS = 10.0
#: The header of the watchdog's block in crash.log.
CRASH_HEADER = "startup watchdog: the main window"
#: Set in the environment of the re-executed child of a detached start.
DETACHED_ENV = "AXROSS_DETACHED"
#: The variables that tell a window start where Qt's window goes.
_DISPLAY_ENV = ("DISPLAY", "WAYLAND_DISPLAY", "QT_QPA_PLATFORM")


def watchdog_seconds(environ=os.environ) -> float:
    """The bound from :data:`WATCHDOG_ENV`: a number of seconds, 0 for
    off; anything else (no number, negative, nan, inf) is the default."""
    raw = environ.get(WATCHDOG_ENV)
    if raw is None:
        return WATCHDOG_SECONDS
    try:
        value = float(raw)
    except ValueError:
        return WATCHDOG_SECONDS
    if not math.isfinite(value) or value < 0:
        return WATCHDOG_SECONDS
    return value


def wait_for(cond: Callable[[], bool], seconds: float, step: float = 0.02) -> bool:
    """Poll *cond* until it holds or *seconds* pass; its last value."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(step)
    return bool(cond())


def take_notify_fd(environ=os.environ) -> int | None:
    """The detached parent's pipe, from :data:`NOTIFY_FD_ENV`; the variable
    is removed either way. Only an open pipe counts (a stale number could
    name any descriptor), and it is made non-inheritable at once: a shell
    or worker started later must not hold the parent's pipe open."""
    raw = environ.pop(NOTIFY_FD_ENV, None)
    if raw is None:
        return None
    try:
        fd = int(raw)
        if fd < 0 or not stat.S_ISFIFO(os.fstat(fd).st_mode):
            return None
        os.set_inheritable(fd, False)
    except (ValueError, OSError):
        return None
    return fd


def should_detach(
    stay: bool,
    environ,
    streams,
    platform: str = os.name,
    system: str = sys.platform,
    *,
    stay_env: tuple[str, ...] = (),
) -> bool:
    """Whether a window start gives the terminal back by re-executing itself
    in the background (axross's main window, axross-markdown's): the part
    every program shares. *stay* is the program's own verdict - a flag that
    keeps the terminal (--foreground, --debug, --verbose) or a mode that
    prints or talks over stdio; *stay_env* names variables whose presence
    keeps it too (a build's start test).

    Only on POSIX, with stdout or stderr a terminal. Output to a pipe or a
    file on both streams means a caller reads it or waits for the exit
    status (a launcher, a smoke test, systemd) - nothing to give back there,
    and detaching would break it. On Linux and the BSDs a start without
    DISPLAY, WAYLAND_DISPLAY or QT_QPA_PLATFORM (an SSH login without X
    forwarding) stays: the "no screen" message must reach the terminal, not
    /dev/null. The detached child itself (:data:`DETACHED_ENV`) never goes
    again. Windows: the frozen GUI builds are windowed programs the console
    does not wait for; a source start stays as it is.
    """
    if platform != "posix":
        return False
    if system != "darwin" and not any(environ.get(name) for name in _DISPLAY_ENV):
        return False
    if stay:
        return False
    if any(name in environ for name in stay_env) or environ.get(DETACHED_ENV):
        return False
    return any(_is_tty(stream) for stream in streams)


def _is_tty(stream) -> bool:
    try:
        return bool(stream is not None and stream.isatty())
    except (AttributeError, ValueError, OSError):  # closed or replaced stream
        return False


def consume_detached_marker(environ=os.environ) -> bool:
    """True in the re-executed child of a detached start. The marker is
    removed, so a terminal or a program started from inside this one
    detaches normally."""
    return environ.pop(DETACHED_ENV, None) is not None


def _is_mount(path: str) -> bool:
    """Whether *path* is a mount point (its own name: a test's)."""
    return os.path.ismount(path)


def appimage_file(executable: str | None = None, environ=os.environ) -> str | None:
    """The AppImage file this frozen program runs from when its image is
    the AppImage runtime's mount, or None: ``$APPIMAGE`` - an absolute path
    to a regular file that may be run - when *executable* (sys.executable)
    lies inside ``$APPDIR`` and ``$APPDIR`` is a mount point. A stale pair
    (a program started from another AppImage's terminal) names a folder this
    program is not in. An extracted image (``APPIMAGE_EXTRACT_AND_RUN``,
    ``--appimage-extract-and-run``, an AppRun started from an unpacked
    folder) is a folder, no mount: it stays where it is when its first
    process ends, and the binary in it is started as it always was."""
    image, appdir = environ.get("APPIMAGE", ""), environ.get("APPDIR", "")
    if not image or not appdir or not os.path.isabs(image) or not os.path.isabs(appdir):
        return None
    try:
        real_dir = os.path.realpath(appdir)
        inside = os.path.commonpath(
            [os.path.realpath(sys.executable if executable is None else executable), real_dir]
        ) == real_dir
        usable = (inside and _is_mount(real_dir)
                  and stat.S_ISREG(os.stat(image).st_mode) and os.access(image, os.X_OK))
    except (OSError, ValueError):
        return None
    return image if usable else None


def child_command() -> list[str]:
    """This start's command line: the frozen binary with its arguments, or
    the interpreter with its own options, ``-m PACKAGE`` / the script path
    (a console script's too), and the arguments (``sys.orig_argv``).

    A frozen binary inside an AppImage is started as the AppImage file
    (:func:`appimage_file`), never as the binary in its image: the image is
    this start's. The AppImage runtime keeps it mounted only while a process
    holds its keepalive pipe - the detached child, started with close_fds,
    does not - so the image went the moment the prompt came back and the
    child lost its own executable (its workers - the pictures', the SVG's
    and the highlighting's children - are that executable again). The
    AppImage file started again mounts an image of its own. (An extracted
    image - ``APPIMAGE_EXTRACT_AND_RUN`` - is a folder every start of that
    file shares and the runtime 20251108 leaves in place: the binary in it
    is started as before, :func:`appimage_file`.)"""
    if getattr(sys, "frozen", False):
        return [appimage_file() or sys.executable, *sys.argv[1:]]
    return [sys.executable, *sys.orig_argv[1:]]


def detach_from_terminal(
    command: list[str],
    wait: float,
    *,
    program: str = "axross",
    crash_path=None,
    report_timeout: bool = True,
    environ=os.environ,
    stderr=None,
) -> bool:
    """Start *command* (:func:`child_command`) again in a new session (no
    controlling terminal, so closing the terminal does not take it down)
    with stdin, stdout and stderr on /dev/null, marked with
    :data:`DETACHED_ENV`. A re-exec and not a bare fork: a forked copy of a
    process with threads is not safe to continue. A frozen one-file child
    extracts itself again (core.subprocess_env.relaunch_env): this process's
    folder is deleted when it exits.

    The child gets a pipe (:data:`NOTIFY_FD_ENV`); this process gives the
    terminal back once the child reports its window shown, or a stall, or
    after *wait* seconds (:func:`await_detached_child`). False when the
    child cannot be started or ends with an error at once - its output went
    nowhere, so the caller then runs in the foreground, where the error
    reaches the terminal."""
    import subprocess

    from core.subprocess_env import relaunch_env

    stderr = stderr if stderr is not None else sys.stderr
    env = relaunch_env(environ, frozen=bool(getattr(sys, "frozen", False)))
    env[DETACHED_ENV] = "1"
    read_fd, write_fd = os.pipe()
    env[NOTIFY_FD_ENV] = str(write_fd)
    try:
        child = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
            pass_fds=(write_fd,),
            env=env,
        )
    except OSError:
        os.close(read_fd)
        return False
    finally:
        os.close(write_fd)  # the child holds its own copy
    try:
        return await_detached_child(
            child, read_fd, wait, stderr, crash_path=crash_path,
            report_timeout=report_timeout, program=program,
        )
    except KeyboardInterrupt:
        return True  # the child runs on in its own session; the prompt is back
    finally:
        os.close(read_fd)


def tell_shown(fd: int | None) -> None:
    """The detached child's window is up: the parent waiting in the
    terminal (:func:`detach_from_terminal`) may go; its pipe closed. For a
    program without a :class:`StartupWatchdog` (whose ``window_shown`` says
    the same)."""
    if fd is None:
        return
    _send(fd, {"event": "shown"})
    try:
        os.close(fd)
    except OSError:
        pass


def _current_activation():
    """The extension being activated right now, from core.extensions -
    only when that module is loaded already (never imported from here)."""
    module = sys.modules.get("core.extensions")
    probe = getattr(module, "current_activation", None)
    return probe() if callable(probe) else None


def _how_to_end(pid: int) -> str:
    if os.name == "nt":
        return f"end it in the Task Manager (pid {pid})"
    return f'end it with "kill {pid}"'


def stall_message(seconds: float, pid: int, crash_path, activation=None) -> str:
    """What the user reads when the window has not come within *seconds*."""
    lines = [f"axross: the main window has not appeared after {seconds:g} s (pid {pid})."]
    if activation:
        ext_id, name, _running = activation
        lines.append(
            f'It is stuck activating the extension "{name}" ({ext_id}); '
            "the next start does not load it."
        )
    if crash_path:
        lines.append(f"Every thread's stack is in {crash_path} (below \"{CRASH_HEADER}\").")
    else:
        lines.append("The stacks could not be written (no crash log).")
    lines.append(
        "What you can do: wait a little longer (a slow disk or network can take "
        f"this long), or {_how_to_end(pid)} and start \"axross --safe-mode\", which "
        "loads no extension."
        + (f" Please attach {crash_path} to a bug report." if crash_path else "")
    )
    return "\n".join(lines)


#: Frames of the main thread written ahead of faulthandler's dump (its own cap).
MAIN_STACK_DEPTH = 100


def _write_main_thread_stack(handle) -> None:
    """The main thread's stack, in faulthandler's format, ahead of its dump.

    faulthandler writes at most 100 threads, newest first, and ends with
    "...": with more threads alive (a pool, an extension's workers) the
    oldest one is cut off, and that is the main thread, whose hang the
    report is about.
    """
    main = threading.main_thread()
    frame = sys._current_frames().get(main.ident)
    if frame is None or main is threading.current_thread():
        return  # faulthandler writes the calling thread first anyway
    lines = [f"Main thread 0x{main.ident:016x} (most recent call first):\n"]
    for _ in range(MAIN_STACK_DEPTH):
        if frame is None:
            break
        lines.append(f'  File "{frame.f_code.co_filename}", line {frame.f_lineno} '
                     f"in {frame.f_code.co_name}\n")
        frame = frame.f_back
    else:
        if frame is not None:
            lines.append("  ...\n")
    handle.write("".join(lines) + "\n")
    handle.flush()


def _send(fd: int | None, event: dict) -> bool:
    """One JSON line to the detached parent; False when it is gone."""
    if fd is None:
        return False
    try:
        os.write(fd, (json.dumps(event) + "\n").encode("utf-8"))
    except OSError:  # EPIPE: the parent exited; EBADF: closed
        return False
    return True


class StartupWatchdog:
    """Reports a main window that is not shown within *seconds*.

    ``start()`` arms it; ``window_shown()`` (from the first event-loop pass
    after ``show()``) disarms it, or - after it fired - notes the late
    window. *seconds* 0 means off. *crash_file* is crash.log's open text
    handle (main.enable_crash_traces), *notify_fd* the detached parent's
    pipe, *activation* a callable naming the extension being activated.
    """

    def __init__(
        self,
        seconds: float,
        *,
        crash_file=None,
        crash_path: Path | str | None = None,
        notify_fd: int | None = None,
        stderr=None,
        activation: Callable[[], tuple | None] | None = None,
    ) -> None:
        self.seconds = float(seconds)
        self._crash_file = crash_file
        self._crash_path = crash_path
        self._notify_fd = notify_fd
        self._stderr = stderr if stderr is not None else sys.stderr
        self._activation = activation if activation is not None else _current_activation
        self._lock = threading.Lock()
        self._done = threading.Event()
        self._started_at: float | None = None
        self._fired = False
        # Set once the report is out (stacks, message, parent, log).
        self._reported = threading.Event()
        self._shown = False
        self._backstop = False
        self._thread: threading.Thread | None = None

    @property
    def fired(self) -> bool:
        """True once the watchdog has reported the missing window - all of
        it: the stacks are in crash.log, the message on stderr and in the
        log, the parent has heard. It was True from the moment the report
        began, so whoever waited for it could read a report not written
        yet (and close crash.log under it)."""
        return self._reported.is_set()

    def start(self) -> None:
        with self._lock:
            if self._started_at is not None or self.seconds <= 0:
                return
            self._started_at = time.monotonic()
            self._arm_backstop()
            self._thread = threading.Thread(
                target=self._run, name="axross-startup-watchdog", daemon=True
            )
            self._thread.start()

    def _arm_backstop(self) -> None:
        if self._crash_file is None:
            return
        import faulthandler

        try:
            faulthandler.dump_traceback_later(
                self.seconds + BACKSTOP_SECONDS, repeat=False, file=self._crash_file
            )
            self._backstop = True
        except (OSError, ValueError, RuntimeError, AttributeError):
            log.debug("startup watchdog: no faulthandler backstop", exc_info=True)

    def _cancel_backstop(self) -> None:
        if self._backstop:
            import faulthandler

            faulthandler.cancel_dump_traceback_later()
            self._backstop = False

    def _run(self) -> None:
        if self._done.wait(self.seconds):
            return
        with self._lock:
            if self._shown or self._fired:
                return
            self._fired = True
        try:
            self._fire()
        finally:
            self._reported.set()

    def _fire(self) -> None:
        pid = os.getpid()
        try:
            activation = self._activation()
        except Exception:  # noqa: BLE001 - the report must come regardless
            activation = None
        crash_path = self._crash_path if self._write_stacks(pid, activation) else None
        message = stall_message(self.seconds, pid, crash_path, activation)
        # The log last: a main thread hung inside a log handler holds its
        # lock, and the parent and the terminal must hear it regardless.
        with self._lock:  # window_shown closes the descriptor under the same lock
            _send(self._notify_fd, {"event": "stalled", "message": message})
        try:
            print(message, file=self._stderr, flush=True)
        except (OSError, ValueError, AttributeError):  # closed or missing stderr
            pass
        log.error("%s", message)

    def _write_stacks(self, pid: int, activation) -> bool:
        handle = self._crash_file
        if handle is None:
            return False
        import faulthandler

        what = f"; activating {activation[0]}" if activation else ""
        try:
            handle.write(
                f"--- {CRASH_HEADER} has not appeared after {self.seconds:g} s "
                f"(pid {pid}, {time.strftime('%Y-%m-%d %H:%M:%S %z')}{what}); "
                "every thread's stack: ---\n"
            )
            handle.flush()
            _write_main_thread_stack(handle)
            faulthandler.dump_traceback(file=handle, all_threads=True)
            handle.flush()
        except (OSError, ValueError):
            return False
        self._cancel_backstop()
        return True

    def window_shown(self) -> None:
        with self._lock:
            if self._shown:
                return
            self._shown = True
            fired = self._fired
            self._done.set()
            self._cancel_backstop()
        if fired and self._started_at is not None:
            took = time.monotonic() - self._started_at
            log.warning("The main window appeared after all, after %.1f s", took)
            if self._crash_file is not None:
                try:
                    self._crash_file.write(
                        f"--- window shown after {took:.1f} s (pid {os.getpid()}) ---\n"
                    )
                    self._crash_file.flush()
                except (OSError, ValueError):
                    pass
        with self._lock:
            _send(self._notify_fd, {"event": "shown"})
            if self._notify_fd is not None:
                try:
                    os.close(self._notify_fd)
                except OSError:
                    pass
                self._notify_fd = None


def _exit_code(child, seconds: float) -> int | None:
    import subprocess

    try:
        return child.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        return None


def no_word_message(seconds: float, pid: int, crash_path, program: str = "axross") -> str:
    """The detached parent's message when the child said nothing in time
    (its watchdog could not run, or it is switched off)."""
    if program != "axross":
        return (
            f"{program}: the window has not appeared after {seconds:g} s; the background "
            f"start (pid {pid}) keeps running.\n"
            f"If no window comes: {_how_to_end(pid)} and start \"{program} --foreground\" "
            "to see its messages here."
        )
    where = f" to {crash_path}" if crash_path else ""
    return (
        f"axross: the main window has not appeared after {seconds:g} s; the background "
        f"start (pid {pid}) keeps running.\n"
        f"If no window comes: \"kill -USR1 {pid}\" writes every thread's stack{where}; "
        f"then {_how_to_end(pid)} and start \"axross --safe-mode\" (loads no extension) "
        "or \"axross --foreground\" to see its messages here."
    )


def await_detached_child(
    child, read_fd: int, seconds: float, stderr, *, crash_path, report_timeout: bool = True,
    program: str = "axross",
) -> bool:
    """The parent of a detached start: wait until *child* reports its window
    shown (True), reports a stall (its message goes to *stderr*, True: it
    keeps running), or ends. A child that ends with an error returns False
    - its output went nowhere, so the caller runs in the foreground. No
    word within *seconds*: True, with a message of its own unless
    *report_timeout* is off (the watchdog is switched off: a quiet check
    for an immediate failure, as before the watchdog)."""
    deadline = time.monotonic() + seconds
    buffer = b""
    import select

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if report_timeout:
                print(no_word_message(seconds, child.pid, crash_path, program), file=stderr)
            return True
        ready, _, _ = select.select([read_fd], [], [], min(remaining, 0.25))
        if not ready:
            code = child.poll()
            if code is None:
                continue
            return _ended(code, stderr, program)
        try:
            chunk = os.read(read_fd, 65536)
        except OSError:
            chunk = b""
        if not chunk:  # EOF: the child ended (or closed the pipe)
            return _ended(_exit_code(child, 2.0), stderr, program)
        buffer += chunk
        *lines, buffer = buffer.split(b"\n")
        for line in lines:
            try:
                event = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if not isinstance(event, dict):
                continue
            if event.get("event") == "shown":
                return True
            if event.get("event") == "stalled":
                print(str(event.get("message", "")), file=stderr)
                return True


def _ended(code: int | None, stderr, program: str = "axross") -> bool:
    if code is None or code == 0:
        return True
    print(
        f"{program}: the background start ended with status {code}; "
        "starting in the foreground instead (--foreground does this directly).",
        file=stderr,
    )
    return False


__all__ = [
    "BACKSTOP_SECONDS",
    "CRASH_HEADER",
    "DETACHED_ENV",
    "DETACH_GRACE_SECONDS",
    "NOTIFY_FD_ENV",
    "StartupWatchdog",
    "WATCHDOG_ENV",
    "WATCHDOG_SECONDS",
    "appimage_file",
    "await_detached_child",
    "child_command",
    "consume_detached_marker",
    "detach_from_terminal",
    "no_word_message",
    "should_detach",
    "stall_message",
    "take_notify_fd",
    "tell_shown",
    "wait_for",
    "watchdog_seconds",
]
