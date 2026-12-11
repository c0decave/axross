"""No picture a text names is looked for on the file system, on a high-DPI
screen either (release review 0.15.186, N-H1).

Above 100 % scaling Qt's rich text checked ``name@2x.ext`` of every picture
(QFile::exists on the GUI thread) before any "loads nothing" answer of
axross was asked: five pictures on a stale mount held the window 5.1 s, and
``file://host/share/x.png`` became ``//host/share/x@2x.png`` - on Windows an
SMB connection. Every QApplication of axross is now started through
core.qt_start, which switches that lookup off.

The end-to-end case runs a child under the review's LD_PRELOAD shim
(libstatshim.so, named by AXROSS_STAT_SHIM), which reports every stat,
access and open of a matching path with its thread; it is skipped where
the shim is not there.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SHIM = Path(os.environ.get("AXROSS_STAT_SHIM") or "/nonexistent/libstatshim.so")

_CHILD = r"""
import os, sys, time
sys.path.insert(0, sys.argv[1])
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PyQt6.QtWidgets import QApplication, QTextBrowser
import main
app = QApplication(main.qt_argv([sys.argv[0]]))
import ui
from ui.guide_view import GuideBrowser
from ui.update_ui import ReleaseNotesView
md = "![x](/nowhere-axross-probe/stale/p.png) ![y](file://attacker.invalid/share/b.png)\n"
views = []
g = GuideBrowser(); g.set_guide_markdown(md); views.append(g)
n = ReleaseNotesView(); n.set_notes(md); views.append(n)
p = QTextBrowser(); p.setHtml('<img src="/nowhere-axross-probe/stale/q.png">'
                              '<img src="file://attacker.invalid/share/c.png">'); views.append(p)
for v in views:
    v.resize(500, 300); v.show()
end = time.time() + 1.0
while time.time() < end:
    app.processEvents()
for v in views:
    v.resize(300, 500)
app.processEvents()
print("dpr", views[0].devicePixelRatioF(), flush=True)
"""


def test_happy_every_qapplication_is_started_without_the_2x_lookup(monkeypatch):
    import main
    from core import qt_start

    monkeypatch.delenv("QT_HIGHDPI_DISABLE_2X_IMAGE_LOADING", raising=False)
    assert main.qt_argv(["/usr/bin/axross", "--", "x"]) == ["/usr/bin/axross"]
    assert os.environ["QT_HIGHDPI_DISABLE_2X_IMAGE_LOADING"] == "1"
    env: dict = {}
    qt_start.prepare_qt_environment(env)
    assert env == {"QT_HIGHDPI_DISABLE_2X_IMAGE_LOADING": "1"}
    source = (ROOT / "ui" / "standalone_app.py").read_text()
    # (the application class: QApplication, or the one routing its Quit - ui.standalone_app.run)
    assert re.search(r"\b(QApplication|app_class)\(qt_argv\(", source)


@pytest.mark.skipif(not SHIM.exists(), reason="the review's stat shim is not here")
def test_sad_a_picture_on_a_stale_mount_or_a_share_is_never_looked_for_at_2x(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith("QT_HIGHDPI")}
    env.update(QT_QPA_PLATFORM="offscreen", QT_SCALE_FACTOR="2", LD_PRELOAD=str(SHIM),
               SHIM_MATCH="axross-probe", HOME=str(tmp_path), XDG_CONFIG_HOME=str(tmp_path / "c"),
               PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring")
    out = subprocess.run([sys.executable, "-c", _CHILD, str(ROOT)], cwd=ROOT, env=env,
                         capture_output=True, text=True, timeout=120)
    assert "dpr 2.0" in out.stdout, out.stderr[-2000:]
    probes = [line for line in out.stderr.splitlines() if line.startswith("SHIM")]
    assert probes == [], f"looked up on the file system: {probes}"
    env["SHIM_MATCH"] = "attacker.invalid"
    out = subprocess.run([sys.executable, "-c", _CHILD, str(ROOT)], cwd=ROOT, env=env,
                         capture_output=True, text=True, timeout=120)
    probes = [line for line in out.stderr.splitlines() if line.startswith("SHIM")]
    assert "dpr 2.0" in out.stdout and probes == [], f"a share was asked for: {probes}"
