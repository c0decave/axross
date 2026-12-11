"""axross-markdown's window gives the terminal back, as axross's does.

Asked for: tools started from the command line go to the background
unless --debug or --foreground is given, so the shell is free again.

The decision is core.startup_guard.should_detach, shared with main.py; the
re-exec is core.startup_guard.detach_from_terminal (a session of its own,
stdio on /dev/null, the child's word over a pipe once its window is
shown). The end-to-end tests run the EXPORTED package
(scripts/export_standalone.py markdown) on a pseudo-terminal with
offscreen Qt and a home of their own: the parent returns, the window
process lives on; --foreground keeps it; the modes without a window
(--term, --html, --help, --version) never start a second process.
"""

from __future__ import annotations

import importlib.util
import os
import select
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

#: How long a start may take on a busy host (a wait, not a budget).
READY_SECONDS = 120.0


class _Stream:
    def __init__(self, tty: bool) -> None:
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


TTY, PIPE = _Stream(True), _Stream(False)
X11 = {"DISPLAY": ":0"}


def _options(*argv: str):
    from ui import markdown_app

    return markdown_app._parser().parse_args(list(argv))


# --- the decision ------------------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "environ", "streams", "system", "detach"),
    [
        ((), X11, (TTY, TTY), "linux", True),
        (("a.md", "b.md"), X11, (TTY, TTY), "linux", True),
        ((), {"WAYLAND_DISPLAY": "wayland-0"}, (TTY, TTY), "linux", True),
        ((), {"QT_QPA_PLATFORM": "offscreen"}, (TTY, TTY), "linux", True),
        ((), {}, (TTY, TTY), "darwin", True),  # macOS: no DISPLAY to look at
        ((), X11, (PIPE, TTY), "linux", True),  # > file: stderr still the terminal
        ((), X11, (TTY, PIPE), "linux", True),
        ((), X11, (PIPE, PIPE), "linux", False),  # a launcher reading its output
        ((), {}, (TTY, TTY), "linux", False),  # ssh without X: the error must show
        (("--foreground",), X11, (TTY, TTY), "linux", False),
        (("-F",), X11, (TTY, TTY), "linux", False),
        (("--debug",), X11, (TTY, TTY), "linux", False),
        (("--verbose",), X11, (TTY, TTY), "linux", False),
        (("-v", "a.md"), X11, (TTY, TTY), "linux", False),
        ((), {**X11, "AXROSS_SMOKE_MS": "100"}, (TTY, TTY), "linux", False),  # a build's start test
        ((), {**X11, "AXROSS_SMOKE_GUI_MS": "0"}, (TTY, TTY), "linux", False),
        ((), {**X11, "AXROSS_BUNDLE_SMOKE": "1"}, (TTY, TTY), "linux", False),
        ((), {**X11, "AXROSS_DETACHED": "1"}, (TTY, TTY), "linux", False),  # the child itself
    ],
)
def test_edge_who_detaches(argv, environ, streams, system, detach):
    from ui import markdown_app

    assert markdown_app.window_detaches(_options(*argv), environ, streams, "posix", system) is detach


def test_edge_windows_never_detaches():
    from ui import markdown_app

    assert markdown_app.window_detaches(_options(), X11, (TTY, TTY), "nt", "win32") is False


def test_edge_the_shared_decision_is_axross_s_too():
    """main.should_detach is the same function underneath: one table."""
    import main
    from core import startup_guard as SG

    args = main.build_parser().parse_args([])
    for environ, streams in ((X11, (TTY, TTY)), (X11, (PIPE, PIPE)), ({}, (TTY, TTY))):
        assert main.should_detach(args, environ, streams, "posix", "linux") is SG.should_detach(
            False, environ, streams, "posix", "linux")


def test_edge_main_with_a_list_of_its_own_never_starts_again(monkeypatch):
    """main(argv) called with a list (a test, an embedding) is no command line:
    it never re-executes the process, whatever the streams are."""
    from core import startup_guard as SG
    from ui import markdown_app

    monkeypatch.setattr(markdown_app, "window_detaches", lambda *a, **k: True)
    monkeypatch.setattr(SG, "detach_from_terminal", lambda *a, **k: pytest.fail("detached"))
    monkeypatch.setattr(markdown_app, "run", lambda *a, **k: 7)
    assert markdown_app.main(["axross-markdown", "x.md"]) == 7


def test_edge_the_window_start_takes_the_marker_and_the_pipe(monkeypatch):
    """The child: the marker and the pipe's number out of the environment
    before the window is made (its own starts of the program detach as any)."""
    from core import startup_guard as SG
    from ui import markdown_app

    read_fd, write_fd = os.pipe()
    try:
        monkeypatch.setenv(SG.DETACHED_ENV, "1")
        monkeypatch.setenv(SG.NOTIFY_FD_ENV, str(write_fd))
        monkeypatch.setattr(markdown_app, "run", lambda *a, **k: 0)
        monkeypatch.setattr(sys, "argv", ["axross-markdown"])
        assert markdown_app.main() == 0
        assert SG.DETACHED_ENV not in os.environ and SG.NOTIFY_FD_ENV not in os.environ
        assert markdown_app._NOTIFY_FD[0] == write_fd
        SG.tell_shown(markdown_app._NOTIFY_FD[0])
        markdown_app._NOTIFY_FD[0] = None
        assert os.read(read_fd, 100) == b'{"event": "shown"}\n'
    finally:
        os.close(read_fd)


def test_sad_a_child_that_dies_at_once_runs_in_the_foreground(monkeypatch, capsys):
    """A child that ends with an error at once: said in the program's name,
    and the start runs here, where its error reaches the terminal."""
    from core import startup_guard as SG

    class DeadPopen:
        pid = 4242

        def __init__(self, cmd, **kwargs) -> None:
            pass

        def wait(self, timeout=None):
            return 1

        def poll(self):
            return 1

    monkeypatch.setattr(subprocess, "Popen", DeadPopen)
    assert SG.detach_from_terminal(["x"], 5.0, program="axross-markdown") is False
    assert "axross-markdown: the background start ended with status 1" in capsys.readouterr().err


def test_sad_no_word_names_the_program():
    from core import startup_guard as SG

    said = SG.no_word_message(20, 4242, None, "axross-markdown")
    assert said.startswith("axross-markdown:") and "axross-markdown --foreground" in said
    assert "--safe-mode" not in said
    assert "--safe-mode" in SG.no_word_message(20, 4242, None)  # (axross's own, unchanged)


# --- end to end, the exported package ------------------------------------------


@pytest.fixture(scope="module")
def exported(tmp_path_factory):
    if not sys.platform.startswith("linux"):
        pytest.skip("reads /proc and opens a pty")
    exp = sys.modules.get("export_standalone")  # (tests/test_export_standalone.py's, when loaded)
    if exp is None:
        spec = importlib.util.spec_from_file_location("export_standalone", ROOT / "scripts" / "export_standalone.py")
        exp = importlib.util.module_from_spec(spec)
        sys.modules["export_standalone"] = exp  # (its dataclasses look their module up)
        spec.loader.exec_module(exp)
    return exp.export("markdown", tmp_path_factory.mktemp("md-detach") / "project")


def _marked(marker: str) -> list[int]:
    """Live processes whose environment carries *marker*."""
    found = []
    needle = f"AXROSS_TEST_MARKER={marker}".encode()
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            environ = Path(f"/proc/{entry}/environ").read_bytes()
            state = Path(f"/proc/{entry}/stat").read_text().split(")")[-1].split()[0]
        except OSError:
            continue
        if needle in environ.split(b"\0") and state != "Z":
            found.append(int(entry))
    return found


def _alive(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/stat").read_text().split(")")[-1].split()[0] != "Z"
    except OSError:
        return False


class _Terminal:
    """The exported ``python -m axross_markdown`` on a pseudo-terminal."""

    def __init__(self, project: Path, home: Path, *args: str) -> None:
        import pty

        home.mkdir(parents=True, exist_ok=True)
        (home / "note.md").write_text("# A note\n\nSome *text*.\n", encoding="utf-8")
        self.marker = uuid.uuid4().hex
        env = {k: v for k, v in os.environ.items() if not k.startswith("AXROSS_")}
        env.update(
            HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"), XDG_STATE_HOME=str(home / ".local" / "state"),
            XDG_CACHE_HOME=str(home / ".cache"), QT_QPA_PLATFORM="offscreen",
            PYTHONPATH=str(project / "src"), AXROSS_TEST_MARKER=self.marker,
            AXROSS_MARKDOWN_NO_UPDATE_CHECK="1",
            # (the parent waits for the window's word, not a bound: a busy host's start is no failure)
            AXROSS_STARTUP_WATCHDOG_SECONDS=str(READY_SECONDS),
        )
        self.master, slave = pty.openpty()
        self.proc = subprocess.Popen([sys.executable, "-m", "axross_markdown", *args],
                                     stdin=slave, stdout=slave, stderr=slave, cwd=home, env=env)
        os.close(slave)
        self.output = b""

    def read(self, seconds: float) -> bytes:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            ready, _, _ = select.select([self.master], [], [], 0.05)
            if ready:
                try:
                    chunk = os.read(self.master, 65536)
                except OSError:  # every slave end closed
                    break
                if not chunk:
                    break
                self.output += chunk
        return self.output

    def wait(self, seconds: float) -> int | None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            code = self.proc.poll()
            if code is not None:
                return code
            self.read(0.1)
        return self.proc.poll()

    def close(self) -> None:
        pids = _marked(self.marker)
        for pid in pids:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        end = time.monotonic() + 15
        while time.monotonic() < end and any(_alive(p) for p in pids):
            time.sleep(0.1)
        for pid in pids:
            if _alive(pid):
                os.kill(pid, signal.SIGKILL)
        self.proc.wait(timeout=15)
        os.close(self.master)


@pytest.fixture
def terminal(exported, tmp_path):
    started: list[_Terminal] = []

    def start(*args: str) -> _Terminal:
        term = _Terminal(exported, tmp_path / f"home{len(started)}", *args)
        started.append(term)
        return term

    yield start
    for term in started:
        term.close()


def test_happy_e2e_the_parent_returns_and_the_window_lives_on(terminal):
    term = terminal("note.md")
    code = term.wait(READY_SECONDS)
    assert code == 0, term.read(0.5)
    # (the parent returned on the child's word: its window is shown)
    assert b"has not appeared" not in term.read(0.5)
    (child,) = [p for p in _marked(term.marker) if p != term.proc.pid]
    assert _alive(child)
    assert os.getsid(child) == child  # a session of its own: no terminal to hang up on it
    for fd in (0, 1, 2):
        assert os.readlink(f"/proc/{child}/fd/{fd}") == "/dev/null"
    assert b"axross_markdown" in Path(f"/proc/{child}/cmdline").read_bytes()
    # (the marker and the pipe out of its environment once it started: the window's own process)
    time.sleep(0.5)
    assert _alive(child)


@pytest.mark.parametrize("flag", ["--foreground", "-F", "--debug", "--verbose"])
def test_happy_e2e_foreground_debug_and_verbose_keep_the_terminal(terminal, flag):
    term = terminal(flag, "note.md")
    # the started process IS the window: it is still running, and no second one
    assert term.wait(8.0) is None, term.read(0.5)
    assert _marked(term.marker) == [term.proc.pid]


@pytest.mark.parametrize(
    ("args", "expect"),
    [
        (("--term", "note.md"), b"A note"),
        (("--html", "note.md"), b"<html"),
        (("--help",), b"--foreground"),
        (("--version",), b"axross-markdown "),
    ],
)
def test_sad_the_modes_without_a_window_stay_in_the_terminal(terminal, args, expect):
    term = terminal(*args)
    assert term.wait(READY_SECONDS) == 0
    assert expect in term.read(1.0)
    assert _marked(term.marker) == []
