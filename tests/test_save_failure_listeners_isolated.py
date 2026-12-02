"""One test's save-failure listener (core.json_store - a MainWindow's "Not saved" box) is no later
test's: tests/conftest.py restores the listeners after each test. Before, a main window an earlier test
left alive showed "Not saved" in a later test that only simulated a full disk, and the conftest's guard
failed that test for the box it left up (test_scripting_bookmark_calls, test_new_features: in the full
suite only, never alone)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_sad_a_listener_an_earlier_test_left_hears_nothing_of_a_later_test():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "AXROSS_TEST_HOME"))}
    out = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "no:xdist",
         "-p", "no:randomly", str(ROOT / "tests" / "save_failure_listener_probe.py")],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert out.returncode == 0, out.stdout[-2000:] + out.stderr[-2000:]
    assert "2 passed" in out.stdout
