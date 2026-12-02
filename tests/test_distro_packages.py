"""core.distro_packages: what a missing optional feature says to install on a distribution's package of
axross (a package manager that owns the system's Python), against pip's text everywhere else."""

from __future__ import annotations

import dataclasses
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from core import backend_registry as BR  # noqa: E402
from core import distro_packages as DP  # noqa: E402
from core import features as F  # noqa: E402
from core import self_update as SU  # noqa: E402


@pytest.fixture
def marker(monkeypatch, tmp_path):
    """The distribution marker, absent; a test makes it with ``marker.write_text("")``."""
    path = tmp_path / "no-update-check"
    monkeypatch.setattr(SU, "DISTRIBUTION_MARKER", str(path))
    monkeypatch.setattr(F, "in_virtualenv", lambda: False)
    return path


# -- the table ---------------------------------------------------------------------------------------------

def test_happy_the_table_names_exactly_the_libraries_of_the_extras():
    wanted = set()
    for requirements in F.EXTRAS.values():
        wanted.update(DP.required_by(requirements, python=(3, 13)))
    assert wanted == set(DP.PACKAGES), (wanted ^ set(DP.PACKAGES))


def test_happy_package_names_are_the_distributions_python_names():
    for name, (debian, fedora) in DP.PACKAGES.items():
        assert debian is None or debian.startswith("python3-"), (name, debian)
        assert fedora is None or fedora.startswith("python3-"), (name, fedora)
        assert debian != "python3-pil" or name == "pillow"


@pytest.mark.parametrize("text, name", [
    ("psycopg[binary]>=3.1", "psycopg"), ("Matrix_NIO[e2e]>=0.26", "matrix-nio"),
    ("backports.zstd>=1.0; python_version < '3.14'", "backports-zstd"), ("  requests", "requests"), ("", ""),
])
def test_edge_requirement_name(text, name):
    assert DP.requirement_name(text) == name


def test_edge_a_python_marker_is_understood():
    archive = F.EXTRAS["archive"]
    assert "backports-zstd" in DP.required_by(archive, python=(3, 13))
    assert "backports-zstd" not in DP.required_by(archive, python=(3, 14))
    assert DP.required_by(["adb-shell[usb]>=0.4"]) == ["adb-shell", "libusb1"]


# -- the plan ------------------------------------------------------------------------------------------------

def test_happy_a_packaged_extra_is_one_command():
    assert DP.how_to_get(F.EXTRAS["webdav"], "debian") == "sudo apt install python3-requests python3-defusedxml"
    assert DP.how_to_get(F.EXTRAS["s3"], "fedora") == "sudo dnf install python3-boto3"
    assert DP.how_to_get(F.EXTRAS["gdrive"], "debian").startswith("sudo apt install python3-googleapi ")


def test_happy_a_library_the_family_lacks_is_said_not_hidden():
    text = DP.how_to_get(F.EXTRAS["smb"], "debian")
    assert text.startswith("your distribution has no package for smbprotocol")
    assert "--system-site-packages" in text and "sudo" not in text
    assert DP.how_to_get(F.EXTRAS["smb"], "fedora") == "sudo dnf install python3-smbprotocol"


def test_happy_part_packaged_extras_name_both():
    text = DP.how_to_get(F.EXTRAS["azure"], "debian")
    assert text.startswith("your distribution has no package for azure-storage-blob, azure-storage-file-share")
    mixed = DP.how_to_get(F.EXTRAS["archive"], "debian", python=(3, 13))
    assert mixed.startswith("sudo apt install python3-rarfile; not packaged by your distribution: py7zr, backports-zstd")
    assert "backports-zstd" not in DP.how_to_get(F.EXTRAS["archive"], "fedora", python=(3, 14))


def test_edge_a_family_without_a_table_keeps_the_callers_text():
    assert DP.how_to_get(F.EXTRAS["s3"], "arch") == ""
    assert DP.how_to_get(F.EXTRAS["s3"], "") == ""
    assert DP.plan(["not-in-the-table>=1"], "debian") == ([], ["not-in-the-table"])


# -- the places that say it ------------------------------------------------------------------------------------

def test_happy_a_pip_install_keeps_pip_everywhere(marker):
    assert F.extra_hint("s3", family="debian") == "pip install axross[s3]"
    assert F.can_pip_install()[0] in (True, False)       # (pip may be absent here), but never for the distribution's reason
    assert "distribution" not in F.can_pip_install()[1]
    feature = next(f for f in F.collect() if f.key == "backend:s3")
    assert F.how_to_get(feature) == "pip install axross[s3]"


def test_happy_a_distribution_install_names_the_distributions_packages(marker):
    marker.write_text("")
    assert F.distribution_install() is True
    assert F.extra_hint("s3", family="debian") == "sudo apt install python3-boto3"
    assert F.extra_hint("webdav", family="fedora") == "sudo dnf install python3-requests python3-defusedxml"
    assert F.extra_hint("s3", family="arch") == "pip install axross[s3]"      # no table for that family
    feature = next(f for f in F.collect() if f.key == "backend:s3")
    assert F.how_to_get(feature, family="debian") == "sudo apt install python3-boto3"
    ok, why = F.can_pip_install()
    assert ok is False and "package manager" in why and "--system-site-packages" in why


def test_happy_a_virtual_environment_may_use_pip_even_beside_the_marker(marker, monkeypatch):
    marker.write_text("")
    monkeypatch.setattr(F, "in_virtualenv", lambda: True)
    assert F.distribution_install() is False
    assert F.extra_hint("s3", family="debian") == "pip install axross[s3]"


def test_sad_a_frozen_build_is_never_a_distribution_install(marker, monkeypatch):
    marker.write_text("")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert F.distribution_install() is False and "frozen" in F.can_pip_install()[1]


def test_happy_the_unavailable_backends_message_and_the_connection_label_follow(marker, monkeypatch):
    BR.init_registry()
    try:
        BR.register(dataclasses.replace(BR.get("s3"), available=False))
        with pytest.raises(ImportError) as pip_form:
            BR.load_backend_class("s3")
        assert "pip install axross[s3]" in str(pip_form.value)
        marker.write_text("")
        monkeypatch.setattr(F, "system_family", lambda: "debian")
        with pytest.raises(ImportError) as distro_form:
            BR.load_backend_class("s3")
        assert "Install it with: sudo apt install python3-boto3" in str(distro_form.value)
        assert "pip install" not in str(distro_form.value)
        from ui.connection_dialog import ConnectionDialog

        label = ConnectionDialog._protocol_label(BR.get("s3"), False)
        assert "sudo apt install python3-boto3" in label and "pip install" not in label
    finally:
        BR.init_registry()
