"""The 7z code needs py7zr 1.0: its listing carries is_file and is_symlink. Debian 13 ships py7zr 0.22, whose
FileInfo has neither - a symlink entry would have passed the symlink refusal as "not a symlink". An older py7zr is
treated as not installed, with a message that names its version."""

from __future__ import annotations

import importlib.metadata
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import archive as A  # noqa: E402
from core import packer as P  # noqa: E402


@pytest.fixture
def py7zr_is(monkeypatch):
    def set_to(version, installed=True):
        monkeypatch.setattr(A, "_installed", lambda name: installed if name == "py7zr" else True)
        monkeypatch.setattr(P, "_installed", lambda name: installed if name == "py7zr" else True)

        def fake(name):
            if name != "py7zr" or version is None:
                raise importlib.metadata.PackageNotFoundError(name)
            return version

        monkeypatch.setattr(importlib.metadata, "version", fake)

    return set_to


@pytest.mark.parametrize("version", ["1.0.0", "1.1.4", "2.0", "10.1.1", "1.0.0rc1"])
def test_happy_py7zr_1_or_newer_is_usable(py7zr_is, version):
    py7zr_is(version)
    assert A.py7zr_problem() == ""
    assert P._have_py7zr() is True


@pytest.mark.parametrize("version", ["0.22.0", "0.9", "0.99.99"])
def test_sad_an_older_py7zr_says_so_and_is_no_7z_support(py7zr_is, version, monkeypatch):
    py7zr_is(version)
    text = A.py7zr_problem()
    assert text == f"needs py7zr 1.0 or newer (installed: {version})"
    assert P._have_py7zr() is False
    ok, why = P.FORMATS["7z"].available()
    assert ok is False and why == f"7z {text}"
    # listing and extracting refuse by name and version, never with "unsupported type"
    monkeypatch.setattr(A, "SEVEN_Z_AVAILABLE", False)
    with pytest.raises(A.UnsafeArchive, match=r"7z listing needs py7zr 1\.0 or newer \(installed: " + version):
        A._list_7z.__wrapped__("/no/such.7z") if hasattr(A._list_7z, "__wrapped__") else A._list_7z("/no/such.7z")


def test_edge_no_py7zr_and_unreadable_metadata(py7zr_is):
    py7zr_is(None, installed=False)
    assert "requires py7zr — install with: pip install py7zr" == A.py7zr_problem()
    assert P._have_py7zr() is False and P.FORMATS["7z"].available()[1].startswith("7z needs the py7zr package")
    # installed but no metadata (a source copy): not judged, py7zr itself decides when it is used
    py7zr_is(None, installed=True)
    assert A.py7zr_problem() == ""
    py7zr_is("not a version", installed=True)
    assert A.py7zr_problem() == ""


def test_happy_the_installed_py7zr_is_judged_by_the_same_rule():
    """Whatever this environment has: the flag and the problem text agree."""
    assert A.SEVEN_Z_AVAILABLE == (A.py7zr_problem() == "")
