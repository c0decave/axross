"""Release review 0.15.186, round 6: keys after a background task and
during a short wait - with real keys (XTest under Xvfb, the window
system's whole input path; tests/review6_real_input_check.py).

* N6-H1: Ctrl+S in the editor, then typing on - every key reaches the
  text; New Symlink in a pane, then Down and Delete - that pane takes
  them; the hex editor's Save, then digits - they reach the view.
* N6-M1: a short wait's note is up before any key reaches the window;
  three Next presses during slow decodes show the third picture.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent / "review6_real_input_check.py"


@pytest.fixture(scope="module")
def display():
    if shutil.which("Xvfb") is None:
        pytest.skip("Xvfb not installed")
    # Xvfb picks a free display itself and names it on -displayfd (parallel
    # runs raced for one number with xvfb-run -a).
    read_end, write_end = os.pipe()
    server = subprocess.Popen(
        ["Xvfb", "-displayfd", str(write_end), "-screen", "0", "1280x1024x24",
         "-nolisten", "tcp", "-noreset"],
        pass_fds=(write_end,), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.close(write_end)
    try:
        number = os.read(read_end, 32).decode().strip()
        os.close(read_end)
        assert number.isdigit(), "Xvfb did not report its display"
        yield f":{number}"
    finally:
        server.terminate()
        server.wait(10)


def run(display: str, scenario: str, tmp_path: Path) -> None:
    env = dict(os.environ, QT_QPA_PLATFORM="xcb", DISPLAY=display)
    proc = subprocess.run([sys.executable, str(SCRIPT), scenario, str(tmp_path)], env=env,
                          capture_output=True, text=True, timeout=120)
    if "cannot open shared object" in proc.stderr or "libXtst" in proc.stderr:
        pytest.skip("no XTest library")
    assert proc.returncode == 0 and f"{scenario.upper()} OK" in proc.stdout, (
        proc.stdout[-2000:], proc.stderr[-3000:])


def test_sad_typing_on_after_the_editors_ctrl_s_reaches_the_text(display, tmp_path):
    run(display, "editor", tmp_path)


def test_sad_down_and_delete_after_new_symlink_act_on_the_same_pane(display, tmp_path):
    run(display, "pane", tmp_path)


def test_sad_digits_after_the_hex_editors_save_reach_the_view(display, tmp_path):
    run(display, "hex", tmp_path)


def test_sad_a_short_waits_note_is_up_before_any_key_reaches_the_window(display, tmp_path):
    run(display, "wait", tmp_path)


def test_sad_three_next_presses_during_slow_decodes_show_the_third_picture(display, tmp_path):
    run(display, "viewer", tmp_path)
