"""The checked-in man pages (packaging/linux/axross.1 and the spin-offs' pages in
scripts/standalone_repo/*/packaging/linux) are the ones scripts/gen_manpages.py writes from the
current command lines: an option added or changed is in the page a distribution installs."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_happy_the_man_pages_are_current():
    env = {**os.environ, "QT_QPA_PLATFORM": "offscreen"}
    run = subprocess.run([sys.executable, str(ROOT / "scripts" / "gen_manpages.py"), "--check"],
                         cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, (run.stdout + run.stderr) + "\nrun: python scripts/gen_manpages.py"


def test_happy_a_page_is_valid_roff_without_a_date_or_a_version():
    text = (ROOT / "packaging" / "linux" / "axross.1").read_text(encoding="utf-8")
    assert text.startswith('.TH AXROSS 1 "" "axross" "User Commands"\n')
    for section in ("NAME", "SYNOPSIS", "DESCRIPTION", "OPTIONS", "FILES", "SEE ALSO"):
        assert f"\n.SH {section}\n" in text
    assert "\\-\\-mcp\\-server" in text and "/etc/axross/no\\-update\\-check" in text
    # a text line never starts with a control character; no bare hyphen in an option name
    for line in text.splitlines():
        if line.startswith((".", "'")):
            assert line.split()[0] in (".TH", ".SH", ".TP", ".I", ".B", ".BR", ".PP"), line
    assert "--" not in text
