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
    for name, (debian, fedora, arch, suse) in DP.PACKAGES.items():
        for package in (debian, fedora, suse):
            assert package is None or package.startswith("python3-"), (name, package)
        assert arch is None or arch.startswith("python-") or arch == "impacket", (name, arch)
        assert debian != "python3-pil" or name == "pillow"


def test_happy_the_debian_column_is_sid_forky():
    """What the official packages found in Debian sid (2026-12): fusepy left, python3-azure-storage is the
    whole Azure storage SDK, pysnmp 7, py7zr 1.1 and adb-shell are in, matrix-nio 0.25 is below the floor."""
    debian = {name: row[0] for name, row in DP.PACKAGES.items()}
    assert debian["fusepy"] is None
    assert debian["azure-storage-blob"] == debian["azure-storage-file-share"] == "python3-azure-storage"
    assert debian["pysnmp"] == "python3-pysnmp" and debian["py7zr"] == "python3-py7zr"
    assert debian["adb-shell"] == "python3-adb-shell" and debian["matrix-nio"] is None
    assert DP.how_to_get(F.EXTRAS["azure"], "debian") == "sudo apt install python3-azure-storage"


def test_happy_arch_names_its_official_repositories_only():
    assert DP.how_to_get(F.EXTRAS["s3"], "arch") == "sudo pacman -S --needed python-boto3"
    assert DP.how_to_get(F.EXTRAS["wmi"], "arch").endswith(" impacket")
    text = DP.how_to_get(F.EXTRAS["azure"], "arch")                          # only in the AUR
    assert text.startswith("your distribution has no package for azure-storage-blob") and "pacman" not in text


def test_happy_opensuse_names_the_flavour_of_the_running_python():
    assert DP.how_to_get(F.EXTRAS["s3"], "suse", python=(3, 13)) == "sudo zypper install python313-boto3"
    assert DP.how_to_get(F.EXTRAS["whois"], "suse", python=(3, 14)) == "sudo zypper install python314-ipwhois"
    assert DP.how_to_get(F.EXTRAS["adb"], "suse").endswith("libusb1; not packaged by your distribution: adb-shell"
                                                          " (pip in a virtual environment: python3 -m venv --system-site-packages)")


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
    text = DP.how_to_get(F.EXTRAS["azure"], "fedora")
    assert text == "sudo dnf install python3-azure-storage-blob python3-azure-storage-file-share"
    mixed = DP.how_to_get(F.EXTRAS["archive"], "fedora", python=(3, 13))
    assert mixed.startswith("sudo dnf install python3-rarfile; not packaged by your distribution: py7zr, backports-zstd")
    assert "backports-zstd" not in DP.how_to_get(F.EXTRAS["archive"], "fedora", python=(3, 14))


def test_edge_a_family_without_a_table_keeps_the_callers_text():
    assert DP.how_to_get(F.EXTRAS["s3"], "alpine") == ""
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
    assert F.extra_hint("s3", family="alpine") == "pip install axross[s3]"    # no table for that family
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


@pytest.mark.parametrize("call, extra, library", [
    (lambda NH: NH.whois("192.0.2.1"), "whois", "ipwhois"),
    (lambda NH: NH.mac_lookup("00:1A:2B:3C:4D:5E"), "mac", "manuf"),
])
def test_happy_the_net_helpers_hints_follow_the_install(marker, monkeypatch, call, extra, library):
    """whois() and mac_lookup() said "pip install ipwhois/manuf" even in a distribution's package."""
    from core import net_helpers as NH

    monkeypatch.setitem(sys.modules, library, None)                   # not installed
    with pytest.raises(OSError) as pip_form:
        call(NH)
    assert f"pip install axross[{extra}]" in str(pip_form.value)
    marker.write_text("")
    monkeypatch.setattr(F, "system_family", lambda: "debian")
    with pytest.raises(OSError) as debian_form:
        call(NH)
    assert f"your distribution has no package for {library}" in str(debian_form.value)
    assert "pip install" not in str(debian_form.value).split("(pip in a virtual environment")[0]
    monkeypatch.setattr(F, "system_family", lambda: "suse")
    with pytest.raises(OSError) as suse_form:
        call(NH)
    if library == "ipwhois":
        assert f"sudo zypper install python3{sys.version_info[1]}-ipwhois" in str(suse_form.value)


def test_happy_install_md_names_what_each_family_lacks_of_all():
    """INSTALL.md's list of the libraries of axross[all] each family does not package, held to the table."""
    import re
    import tomllib

    text = (ROOT / "INSTALL.md").read_text(encoding="utf-8")
    with open(ROOT / "pyproject.toml", "rb") as fh:
        everything = tomllib.load(fh)["project"]["optional-dependencies"]["all"]
    for label, family in (("Debian", "debian"), ("Fedora", "fedora"), ("Arch", "arch"), ("Tumbleweed", "suse")):
        line = re.search(rf"^- {label}: (.+)$", text, re.M)
        assert line, label
        named = [name.strip() for name in re.sub(r"\s*\(.*\)$", "", line.group(1)).split(",")]
        assert named == DP.plan(everything, family, python=(3, 14))[1], label
