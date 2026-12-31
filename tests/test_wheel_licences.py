"""THIRD_PARTY_LICENSES.md travels inside the wheel (resources/credits/), so the Markdown viewer's Help > About
shows the licences in an installed axross (a pip install, a distribution's package) and not only in a checkout.

The official distribution packages found the wheel without it: they installed the file by hand beside the
modules. One source: setup.py's build_py copies the tree's file into the wheel, no second copy in git.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import pytest

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

PACKAGED = "resources/credits/THIRD_PARTY_LICENSES.md"


@pytest.fixture(scope="module")
def wheel(tmp_path_factory) -> Path:
    """The wheel PyPA build makes the way a distribution does: the sdist first, the wheel from it."""
    if not (ROOT / "THIRD_PARTY_LICENSES.md").is_file():
        pytest.skip("no THIRD_PARTY_LICENSES.md in this tree")
    if importlib.util.find_spec("build.__main__") is None:
        pytest.skip("PyPA build is not installed (dev-requirements.txt)")
    out = tmp_path_factory.mktemp("dist")
    # one build of this tree at a time (the lock of tests/test_sdist_manifest.py: setuptools works in the tree)
    lock_path = Path(tempfile.gettempdir()) / (
        "axross-sdist-" + hashlib.sha256(str(ROOT).encode()).hexdigest()[:16] + ".lock")
    with open(lock_path, "w") as lock:
        if fcntl is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        built = subprocess.run([sys.executable, "-m", "build", "--no-isolation", "--outdir", str(out), str(ROOT)],
                               capture_output=True, text=True, timeout=900)
    assert built.returncode == 0, built.stdout[-3000:] + built.stderr[-3000:]
    (path,) = out.glob("*.whl")
    return path


def test_happy_the_wheel_carries_the_licences_of_the_tree(wheel):
    with zipfile.ZipFile(wheel) as zf:
        names = zf.namelist()
        assert PACKAGED in names, sorted(n for n in names if "LICENSE" in n.upper())
        assert zf.read(PACKAGED) == (ROOT / "THIRD_PARTY_LICENSES.md").read_bytes()
        # and not at the top of site-packages, where another package's file of that name would clash
        assert "THIRD_PARTY_LICENSES.md" not in names


def test_happy_an_installed_viewer_finds_them(tmp_path, monkeypatch):
    """The installed layout: …/site-packages/ui/markdown_about.py, …/site-packages/resources/credits/."""
    from ui import markdown_about as MA

    site = tmp_path / "site-packages"
    (site / "ui").mkdir(parents=True)
    packaged = site / PACKAGED
    packaged.parent.mkdir(parents=True)
    packaged.write_text("# Third-party licences\n", encoding="utf-8")
    monkeypatch.setattr(MA, "__file__", str(site / "ui" / "markdown_about.py"))
    assert MA.licences_path() == packaged
    assert MA.licences_text().startswith("# Third-party licences")


def test_sad_a_stray_file_at_the_top_of_site_packages_is_not_taken_first(tmp_path, monkeypatch):
    from ui import markdown_about as MA

    site = tmp_path / "site-packages"
    (site / "ui").mkdir(parents=True)
    (site / "THIRD_PARTY_LICENSES.md").write_text("someone else's\n", encoding="utf-8")
    packaged = site / PACKAGED
    packaged.parent.mkdir(parents=True)
    packaged.write_text("axross's\n", encoding="utf-8")
    monkeypatch.setattr(MA, "__file__", str(site / "ui" / "markdown_about.py"))
    assert MA.licences_path() == packaged


def test_edge_the_checkout_reads_the_trees_file():
    from ui import markdown_about as MA

    if (ROOT / PACKAGED).exists() or Path(MA.__file__).resolve().parent.parent != ROOT:
        pytest.skip("a packaged copy sits in this tree, or the tests run against an installed axross")
    assert MA.licences_path() == ROOT / "THIRD_PARTY_LICENSES.md"
