"""Release review 0.15.186, round 7: closing, saving and searching in the editor window - with
real keys and clicks (XTest under Xvfb and a window manager that gives the focus as a desktop's
does, tests/xwm_minimal.py; the scenarios are in tests/review7_real_input_check.py).

* N7-M1: Close Anyway on a save that hangs asks about the other tab's changes, and saves them.
* N7-M2: an edit during a save, then undo past the save point - the close asks.
* N7-M3: ten F3 on a big text move the selection ten times; the keys typed right after Ctrl+S on
  a big text all reach it.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "review7_real_input_check.py"
WM = HERE / "xwm_minimal.py"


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
    manager = None
    try:
        number = os.read(read_end, 32).decode().strip()
        os.close(read_end)
        assert number.isdigit(), "Xvfb did not report its display"
        name = f":{number}"
        manager = subprocess.Popen([sys.executable, str(WM)], env=dict(os.environ, DISPLAY=name),
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        yield name
    finally:
        if manager is not None:
            manager.terminate()
            manager.wait(10)
        server.terminate()
        server.wait(10)


def run(display: str, scenario: str, tmp_path: Path) -> None:
    env = dict(os.environ, QT_QPA_PLATFORM="xcb", DISPLAY=display)
    proc = subprocess.run([sys.executable, str(SCRIPT), scenario, str(tmp_path)], env=env,
                          capture_output=True, text=True, timeout=180)
    if "cannot open shared object" in proc.stderr or "libXtst" in proc.stderr:
        pytest.skip("no XTest library")
    assert proc.returncode == 0 and f"{scenario.upper()} OK" in proc.stdout, (
        proc.stdout[-2000:], proc.stderr[-3000:])


def test_sad_close_anyway_on_a_hung_save_asks_about_the_other_tabs_changes(display, tmp_path):
    run(display, "closeanyway", tmp_path)


def test_sad_an_undo_past_a_save_that_took_edits_meanwhile_is_asked_about_at_the_close(
        display, tmp_path):
    run(display, "undo", tmp_path)


def test_sad_ten_f3_on_a_big_text_move_the_selection_ten_times(display, tmp_path):
    run(display, "f3", tmp_path)


def test_sad_the_keys_typed_right_after_ctrl_s_on_a_big_text_all_reach_it(display, tmp_path):
    run(display, "bigkeys", tmp_path)
