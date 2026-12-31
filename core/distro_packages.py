"""The optional Python libraries as a Linux distribution packages them.

A distribution package of axross cannot run ``pip install`` into the system's Python (PEP 668: the
package manager owns it), so what a missing feature says to install - ``pip install axross[smb]`` for a
pip install - is, for a distribution install (:func:`core.self_update.packaged_by_distribution`), the
distribution's own package: ``sudo apt install python3-requests``. A library the distribution does not
have says so and names the way that works anywhere: a virtual environment that sees the system's
libraries (``python3 -m venv --system-site-packages``), where pip may add it.

:data:`PACKAGES` is measured, not guessed: the package indexes of Debian sid (forky), Fedora rawhide, Arch
(official repositories, not the AUR: pacman cannot install from it) and openSUSE Tumbleweed on 2026-12-12.
``None`` is "not packaged there", or packaged below the floor of the extra (matrix-nio 0.25 for 0.26, ...).
Tumbleweed builds each library per Python ("python313-", "python314-"): the table writes "python3-" and
:func:`plan` names the flavour of the Python that runs axross. ``tests/test_distro_packages.py`` holds the
table to the extras of pyproject.toml.
"""

from __future__ import annotations

import re
import sys

#: Distribution name of the library (PEP 503 normalised) -> (Debian, Fedora, Arch, openSUSE package).
PACKAGES: dict[str, tuple[str | None, str | None, str | None, str | None]] = {
    "smbprotocol": (None, "python3-smbprotocol", "python-smbprotocol", "python3-smbprotocol"),
    "requests": ("python3-requests", "python3-requests", "python-requests", "python3-requests"),
    "defusedxml": ("python3-defusedxml", "python3-defusedxml", "python-defusedxml", "python3-defusedxml"),
    "boto3": ("python3-boto3", "python3-boto3", "python-boto3", "python3-boto3"),
    # Debian: one package for the whole Azure storage SDK (azure.storage.blob, azure.storage.fileshare)
    "azure-storage-blob": ("python3-azure-storage", "python3-azure-storage-blob", None,
                           "python3-azure-storage-blob"),
    "azure-storage-file-share": ("python3-azure-storage", "python3-azure-storage-file-share", None,
                                 "python3-azure-storage-file-share"),
    "msal": ("python3-msal", "python3-msal", None, "python3-msal"),
    "google-api-python-client": ("python3-googleapi", "python3-google-api-client",
                                 "python-google-api-python-client", "python3-google-api-python-client"),
    "google-auth-oauthlib": ("python3-google-auth-oauthlib", "python3-google-auth-oauthlib",
                             "python-google-auth-oauthlib", "python3-google-auth-oauthlib"),
    "google-auth-httplib2": ("python3-google-auth-httplib2", "python3-google-auth-httplib2",
                             "python-google-auth-httplib2", "python3-google-auth-httplib2"),
    "dropbox": ("python3-dropbox", "python3-dropbox", "python-dropbox", "python3-dropbox"),
    "fusepy": (None, "python3-fusepy", None, "python3-fusepy"),            # left Debian after trixie
    "pywinrm": ("python3-winrm", "python3-winrm", "python-pywinrm", "python3-pywinrm"),
    "impacket": ("python3-impacket", "python3-impacket", "impacket", "python3-impacket"),
    "exchangelib": ("python3-exchangelib", None, None, None),
    "adb-shell": ("python3-adb-shell", "python3-adb-shell", "python-adb-shell", None),
    "libusb1": ("python3-usb1", "python3-libusb1", "python-libusb1", "python3-libusb1"),
    "py7zr": ("python3-py7zr", None, "python-py7zr", "python3-py7zr"),
    "rarfile": ("python3-rarfile", "python3-rarfile", "python-rarfile", "python3-rarfile"),
    "backports-zstd": (None, None, None, None),                 # Python 3.14 has zstd itself
    "tftpy": (None, "python3-tftpy", "python-tftpy", None),
    "psycopg": ("python3-psycopg", "python3-psycopg3", "python-psycopg", "python3-psycopg"),
    "redis": ("python3-redis", "python3-redis", "python-redis", "python3-redis"),
    "pymongo": ("python3-pymongo", "python3-pymongo", "python-pymongo", "python3-pymongo"),
    "dulwich": ("python3-dulwich", "python3-dulwich", "python-dulwich", "python3-dulwich"),
    "urllib3": ("python3-urllib3", "python3-urllib3", "python-urllib3", "python3-urllib3"),
    "dnspython": ("python3-dnspython", "python3-dns", "python-dnspython", "python3-dnspython"),
    "puremagic": ("python3-puremagic", "python3-puremagic", "python-puremagic", "python3-puremagic"),
    "chardet": ("python3-chardet", "python3-chardet", "python-chardet", "python3-chardet"),
    "pysnmp": ("python3-pysnmp", "python3-pysnmp", "python-pysnmp", "python3-pysnmp"),     # all pysnmp 7
    "ldap3": ("python3-ldap3", "python3-ldap3", "python-ldap3", "python3-ldap3"),
    "manuf": (None, None, None, None),
    "ipwhois": (None, None, None, "python3-ipwhois"),
    "ntplib": ("python3-ntplib", "python3-ntplib", None, "python3-ntplib"),
    "pypdf": ("python3-pypdf", "python3-pypdf", "python-pypdf", "python3-pypdf"),
    "sift-summarizer": (None, None, None, None),
    "bumble": ("python3-bumble", None, None, None),
    "numpy": ("python3-numpy", "python3-numpy", "python-numpy", "python3-numpy"),
    "matrix-nio": (None, None, None, None),                     # Debian 0.25, Tumbleweed 0.23: the floor is 0.26
    "vodozemac": (None, None, None, None),
    "slixmpp": ("python3-slixmpp", None, None, None),           # Fedora 1.13, Tumbleweed 1.16: the floor is 1.17
    "omemo": ("python3-omemo", "python3-omemo", None, None),
    "twomemo": ("python3-twomemo", "python3-twomemo", None, None),
    "piper-tts": (None, None, None, None),                      # Fedora 1.4: the floor is 1.8
    "onnxruntime": (None, None, None, None),                    # Debian 1.23, Fedora 1.26: the floor is 1.31
    "faster-whisper": (None, None, None, None),
    "ctranslate2": (None, None, None, None),                    # Tumbleweed 4.6: the floor is 4.8.3
}

_FAMILY_INDEX = {"debian": 0, "fedora": 1, "arch": 2, "suse": 3}
_INSTALL = {"debian": "sudo apt install {pkg}", "fedora": "sudo dnf install {pkg}",
            "arch": "sudo pacman -S --needed {pkg}", "suse": "sudo zypper install {pkg}"}
_REQ_NAME = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def requirement_name(requirement: str) -> str:
    """The PEP 503 name of a requirement string ("psycopg[binary]>=3.1; python_version < '3.14'")."""
    match = _REQ_NAME.match(requirement)
    return re.sub(r"[-_.]+", "-", match.group(1)).lower() if match else ""


def required_by(requirements, *, python: tuple[int, int] | None = None) -> list[str]:
    """The library names of *requirements* that apply to this Python (a marker "python_version < '3.14'"
    is understood; every other marker is taken as applying). adb-shell[usb] also needs libusb1, matrix-nio[e2e]
    vodozemac."""
    python = python or sys.version_info[:2]
    names: list[str] = []
    for req in requirements:
        head, _, marker = req.partition(";")
        match = re.search(r"python_version\s*<\s*['\"](\d+)\.(\d+)['\"]", marker)
        if match and python >= (int(match.group(1)), int(match.group(2))):
            continue
        name = requirement_name(head)
        if name and name not in names:
            names.append(name)
        # what an extra of the requirement brings that axross imports itself
        for owner, extra, library in (("adb-shell", "[usb", "libusb1"), ("matrix-nio", "[e2e", "vodozemac")):
            if name == owner and extra in head and library not in names:
                names.append(library)
    return names


def plan(requirements, family: str, *, python: tuple[int, int] | None = None) -> tuple[list[str], list[str]]:
    """``(packages, not_packaged)``: the packages of *family* that bring *requirements*, and the
    libraries that family does not package."""
    column = _FAMILY_INDEX[family]
    flavour = "python%d%d-" % (python or sys.version_info[:2])
    packages: list[str] = []
    missing: list[str] = []
    for name in required_by(requirements, python=python):
        package = PACKAGES.get(name, (None,) * len(_FAMILY_INDEX))[column]
        if package and family == "suse":
            package = flavour + package.removeprefix("python3-")
        if package:
            if package not in packages:
                packages.append(package)
        else:
            missing.append(name)
    return packages, missing


def how_to_get(requirements, family: str, *, python: tuple[int, int] | None = None) -> str:
    """One line for a distribution install: the package command, and what the family does not have.
    "" for a family this module does not know (the caller keeps its pip text)."""
    if family not in _FAMILY_INDEX:
        return ""
    packages, missing = plan(requirements, family, python=python)
    parts = []
    if packages:
        parts.append(_INSTALL[family].format(pkg=" ".join(packages)))
    if missing:
        parts.append(("not packaged by your distribution: " if packages else
                      "your distribution has no package for ") + ", ".join(missing)
                     + " (pip in a virtual environment: python3 -m venv --system-site-packages)")
    return "; ".join(parts)
