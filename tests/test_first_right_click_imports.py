"""The first right-click after the start never holds the window on imports
(release review 0.15.186, a freeze the findability review saw): building
the menu imported py7zr (core.packer's 7z check: Cryptodome, cffi, brotli,
multiprocessing), rarfile and cryptography (core.archive), the image
decoder (core.previews: PIL) and sqlite3 on the GUI thread - 0.5-1 s.

Each case runs in a process of its own: what an earlier test imported
would hide the cost. Wall-clock times, generous for a loaded machine.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

#: A pane on a folder of files; the first context menu of each is built and
#: timed, the modules it imported listed. argv: "cold" or "warm".
_DRIVER = r"""
import json, os, sys, tempfile, time
sys.path.insert(0, sys.argv[2])
from PyQt6.QtWidgets import QApplication
app = QApplication([sys.argv[0]])
import ui
from core.local_fs import LocalFS
from ui.file_pane import FilePaneWidget
from tests import markdown_heartbeat as HB

folder = tempfile.mkdtemp()
names = ["a.txt", "b.db", "c.zip", "d.7z", "e.tar.zst"]
for name in names:
    with open(os.path.join(folder, name), "w") as fh:
        fh.write("x")
pane = FilePaneWidget(LocalFS())
pane.navigate(folder)
for _ in range(30):
    app.processEvents()
    time.sleep(0.01)
result = {"warm_gap": 0.0}
if sys.argv[1] == "warm":
    from ui import import_warmup as IW
    heart = HB.Heartbeat()
    thread = IW.warm_up()
    done = []
    IW.warm_up_gui(done=lambda: done.append(1))
    end = time.monotonic() + 60
    while (thread.is_alive() or not done) and time.monotonic() < end:
        app.processEvents()
        time.sleep(0.005)
    result["warm_gap"] = heart.stop()[1]
menus = []
for name in names:
    row = next(r for r in range(pane._proxy.rowCount()) if pane._proxy.index(r, 0).data() == name)
    pane._table.selectRow(row)
    before = set(sys.modules)
    began = time.monotonic()
    pane._build_context_menu()
    menus.append([name, time.monotonic() - began, sorted(set(sys.modules) - before)])
result["menus"] = menus
print("RESULT " + json.dumps(result), flush=True)
os._exit(0)
"""

#: Never imported by a menu: their import is what held it.
HEAVY = ("py7zr", "Cryptodome", "cffi", "brotli", "multiprocessing", "rarfile", "cryptography",
         "PIL")


def _run(mode: str) -> dict:
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
    out = subprocess.run([sys.executable, "-c", _DRIVER, mode, str(ROOT)], cwd=ROOT, env=env,
                         capture_output=True, text=True, timeout=180)
    line = next((ln for ln in out.stdout.splitlines() if ln.startswith("RESULT ")), None)
    assert line is not None, out.stderr[-3000:]
    return json.loads(line[len("RESULT "):])


def test_sad_the_first_menus_import_nothing_heavy_even_right_after_the_start():
    result = _run("cold")
    for name, _took, imported in result["menus"]:
        heavy = sorted({m.split(".")[0] for m in imported} & set(HEAVY))
        assert heavy == [], f"the menu of {name} imported {heavy} on the GUI thread"


def test_happy_after_the_warm_up_the_first_right_click_is_quick():
    result = _run("warm")
    assert result["warm_gap"] < 0.5, f"the warm-up held the window {result['warm_gap']:.2f} s"
    first = result["menus"][0]
    assert first[1] < 0.25, f"the first right-click took {first[1]:.2f} s ({first[2]})"
    for name, took, _imported in result["menus"]:
        assert took < 0.25, f"the first menu of {name} took {took:.2f} s"


def test_happy_the_start_schedules_the_warm_up():
    source = (ROOT / "main.py").read_text()
    assert "import_warmup import schedule" in source


def test_happy_7z_zstd_and_rar_are_looked_up_not_imported():
    probe = r"""
import sys
sys.path.insert(0, sys.argv[1])
from core import packer, archive
for fmt in packer.FORMATS.values():
    fmt.available()
archive.is_supported_archive("x.rar")
print(sorted(m for m in ("py7zr", "rarfile", "Cryptodome", "cryptography") if m in sys.modules))
"""
    out = subprocess.run([sys.executable, "-c", probe, str(ROOT)], cwd=ROOT,
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-2000:]
    assert out.stdout.strip() == "[]", out.stdout
