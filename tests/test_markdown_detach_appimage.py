"""A window started from a terminal out of an AppImage keeps its program.

The detached start (core.startup_guard.detach_from_terminal) started the
binary *inside* the AppImage's image again. That image is the first
process's: the AppImage runtime keeps it mounted only while a process holds
its keepalive pipe (type2-runtime, runtime.c: write_pipe_thread ends the
FUSE process once the pipe has no reader), and the detached child - started
with close_fds - does not hold it. The image went the moment the prompt
came back, and the window lived on without its own executable: every worker
it starts as itself (the pictures', the SVG's and the highlighting's
children) could no longer be started. The child is the AppImage file now
(core.startup_guard.child_command / appimage_file), with an image of its own.

The end-to-end test runs a stand-in for the runtime: an image folder per
start, APPIMAGE and APPDIR set, AppRun run from it, the folder gone once
AppRun has ended (a mount would need FUSE, which a test host may not have;
the program in it is told its image is a mount).

Only a mounted image: an extracted one (APPIMAGE_EXTRACT_AND_RUN) is a
folder that stays - the binary in it is started as before.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from core import startup_guard as SG

pytestmark = pytest.mark.skipif(os.name != "posix", reason="the detached start is POSIX's")

#: How long the whole detached start may take on a busy host.
BUDGET_SECONDS = 60.0


def _image(tmp_path: Path, monkeypatch, *, inside: bool = True, mode: int = 0o755,
           mounted: bool = True) -> tuple[str, str]:
    appdir = tmp_path / "mount"
    (appdir / "usr" / "bin").mkdir(parents=True)
    binary = appdir / "usr" / "bin" / "tool"
    binary.write_text("")
    image = tmp_path / "tool-x86_64.AppImage"
    image.write_text("")
    image.chmod(mode)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(binary if inside else elsewhere))
    monkeypatch.setattr(sys, "argv", ["tool", "a.md", "--flag"])
    monkeypatch.setenv("APPIMAGE", str(image))
    monkeypatch.setenv("APPDIR", str(appdir))
    # (the runtime's image is a mount; a test's is a folder said to be one)
    monkeypatch.setattr(SG, "_is_mount", lambda path: mounted and path == os.path.realpath(appdir))
    return str(image), sys.executable


def test_bug_a_frozen_start_inside_an_appimage_starts_the_appimage_again(tmp_path, monkeypatch):
    image, _binary = _image(tmp_path, monkeypatch)
    assert SG.appimage_file() == image
    assert SG.child_command() == [image, "a.md", "--flag"]


def test_edge_a_stale_appimage_pair_is_not_this_program(tmp_path, monkeypatch):
    # (started from a terminal that is an AppImage itself: its APPIMAGE and APPDIR are inherited)
    _image_path, binary = _image(tmp_path, monkeypatch, inside=False)
    assert SG.appimage_file() is None
    assert SG.child_command() == [binary, "a.md", "--flag"]


def test_edge_an_extracted_image_starts_its_binary_as_before(tmp_path, monkeypatch):
    # (APPIMAGE_EXTRACT_AND_RUN: the image is a folder that stays when its first process ends - seen with
    # the built AppImage on a pseudo-terminal; the binary in it is started again, as it always was)
    _image_path, binary = _image(tmp_path, monkeypatch, mounted=False)
    assert SG.appimage_file() is None
    assert SG.child_command() == [binary, "a.md", "--flag"]


def test_happy_a_mount_point_is_asked_of_the_system(tmp_path):
    assert SG._is_mount("/") is True
    assert SG._is_mount(str(tmp_path)) is False


@pytest.mark.parametrize("change", ["gone", "not-executable", "relative", "no-appdir", "a-folder"])
def test_edge_an_appimage_that_cannot_be_started_is_not_used(tmp_path, monkeypatch, change):
    image, binary = _image(tmp_path, monkeypatch)
    if change == "gone":
        os.unlink(image)
    elif change == "not-executable":
        os.chmod(image, 0o644)
    elif change == "relative":
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("APPIMAGE", os.path.basename(image))
    elif change == "no-appdir":
        monkeypatch.delenv("APPDIR")
    else:
        os.unlink(image)
        os.mkdir(image)
    if change == "not-executable" and os.access(image, os.X_OK):
        pytest.skip("this user may run any file (root)")
    assert SG.appimage_file() is None
    assert SG.child_command() == [binary, "a.md", "--flag"]


def test_happy_not_frozen_is_the_interpreters_command(tmp_path, monkeypatch):
    _image(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    monkeypatch.setattr(sys, "orig_argv", [sys.executable, "-m", "tool", "a.md"])
    assert SG.child_command() == [sys.executable, "-m", "tool", "a.md"]


#: The stand-in for the AppImage runtime: a fresh image folder per start,
#: AppRun run from it, the folder removed when AppRun has ended.
RUNTIME = """\
#!{python}
import os, shutil, subprocess, sys, tempfile
image = tempfile.mkdtemp(prefix="image-", dir={work!r})
run = os.path.join(image, "AppRun")
shutil.copy({payload!r}, run)
os.chmod(run, 0o755)
first = not os.environ.get("AXROSS_DETACHED")
env = dict(os.environ, APPIMAGE=os.path.abspath(__file__), APPDIR=image)
status = subprocess.call([run, *sys.argv[1:]], env=env, close_fds=False)  # (the runtime execs: every descriptor stays)
shutil.rmtree(image)
if first:
    open({gone!r}, "w").close()
sys.exit(status)
"""

#: The program in the image: a one-file program's start (sys.frozen, its
#: executable the file in the image) - detached as ui.markdown_app does it.
PAYLOAD = """\
#!{python}
import os, sys, time
sys.frozen = True
sys.executable = os.path.abspath(__file__)
sys.argv = [sys.executable, *sys.argv[1:]]
from core import startup_guard as SG
SG._is_mount = lambda path: path == os.path.realpath(os.environ["APPDIR"])  # (the stand-in's image: a mount)
if SG.consume_detached_marker():
    SG.tell_shown(SG.take_notify_fd())
    end = time.monotonic() + 30
    while not os.path.exists({gone!r}) and time.monotonic() < end:
        time.sleep(0.02)
    time.sleep(0.2)
    with open({out!r} + ".part", "w") as said:
        said.write("alive" if os.path.exists(sys.executable) else "lost")
    os.replace({out!r} + ".part", {out!r})
    sys.exit(0)
sys.exit(0 if SG.detach_from_terminal(SG.child_command(), 30, program="tool") else 3)
"""


def test_bug_the_detached_window_of_an_appimage_keeps_its_executable(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    gone, out = str(tmp_path / "first-image-gone"), str(tmp_path / "said")
    payload = tmp_path / "payload.py"
    payload.write_text(textwrap.dedent(PAYLOAD).format(python=sys.executable, gone=gone, out=out))
    runtime = tmp_path / "tool-x86_64.AppImage"
    runtime.write_text(textwrap.dedent(RUNTIME).format(
        python=sys.executable, work=str(work), payload=str(payload), gone=gone))
    runtime.chmod(runtime.stat().st_mode | stat.S_IXUSR)
    env = {name: value for name, value in os.environ.items()
           if name not in ("AXROSS_DETACHED", "AXROSS_DETACHED_NOTIFY_FD", "APPIMAGE", "APPDIR")}
    env["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p)
    began = time.monotonic()
    done = subprocess.run([str(runtime), "a.md"], env=env, capture_output=True, text=True,
                          timeout=BUDGET_SECONDS, check=False)
    assert done.returncode == 0, done.stderr
    assert done.stderr == "", "the child's word (its window shown) did not reach the terminal's process"
    end = began + BUDGET_SECONDS
    while not os.path.exists(out) and time.monotonic() < end:
        time.sleep(0.05)
    assert os.path.exists(out), "the detached child never said a word"
    assert Path(out).read_text() == "alive", "the detached child's executable went with the first start's image"
    # (and its own image is cleaned up once it has ended)
    while os.listdir(work) and time.monotonic() < end:
        time.sleep(0.05)
    assert os.listdir(work) == []
