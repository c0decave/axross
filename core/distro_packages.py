"""The optional Python libraries as a Linux distribution packages them.

A distribution package of axross cannot run ``pip install`` into the system's Python (PEP 668: the
package manager owns it), so what a missing feature says to install - ``pip install axross[smb]`` for a
pip install - is, for a distribution install (:func:`core.self_update.packaged_by_distribution`), the
distribution's own package: ``sudo apt install python3-requests``. A library the distribution does not
have says so and names the way that works anywhere: a virtual environment that sees the system's
libraries (``python3 -m venv --system-site-packages``), where pip may add it.

:data:`PACKAGES` is measured, not guessed: the package indexes of Debian 13 (trixie), Fedora 44 and
Fedora 45 on 2026-11-30 (tools/distro-test.sh installs them). ``None`` is "not in that family's
current releases". ``tests/test_distro_packages.py`` holds it to the extras of pyproject.toml.
"""

from __future__ import annotations

import re
import sys

#: Distribution name of the library (PEP 503 normalised) -> (Debian package, Fedora package).
PACKAGES: dict[str, tuple[str | None, str | None]] = {
    "smbprotocol": (None, "python3-smbprotocol"),
    "requests": ("python3-requests", "python3-requests"),
    "defusedxml": ("python3-defusedxml", "python3-defusedxml"),
    "boto3": ("python3-boto3", "python3-boto3"),
    "azure-storage-blob": (None, "python3-azure-storage-blob"),
    "azure-storage-file-share": (None, "python3-azure-storage-file-share"),
    "msal": ("python3-msal", "python3-msal"),
    "google-api-python-client": ("python3-googleapi", "python3-google-api-client"),
    "google-auth-oauthlib": ("python3-google-auth-oauthlib", "python3-google-auth-oauthlib"),
    "google-auth-httplib2": ("python3-google-auth-httplib2", "python3-google-auth-httplib2"),
    "dropbox": ("python3-dropbox", "python3-dropbox"),
    "fusepy": ("python3-fusepy", "python3-fusepy"),
    "pywinrm": ("python3-winrm", "python3-winrm"),
    "impacket": ("python3-impacket", "python3-impacket"),
    "exchangelib": ("python3-exchangelib", None),
    "adb-shell": (None, "python3-adb-shell"),
    "libusb1": ("python3-usb1", "python3-libusb1"),
    "py7zr": (None, None),                          # Debian 13 has 0.22: the 7z code needs 1.0, Fedora has none
    "rarfile": ("python3-rarfile", "python3-rarfile"),
    "backports-zstd": (None, None),                 # Python 3.14 has zstd itself
    "tftpy": (None, "python3-tftpy"),
    "psycopg": ("python3-psycopg", "python3-psycopg3"),
    "redis": ("python3-redis", "python3-redis"),
    "pymongo": ("python3-pymongo", "python3-pymongo"),
    "dulwich": ("python3-dulwich", "python3-dulwich"),
    "urllib3": ("python3-urllib3", "python3-urllib3"),
    "dnspython": ("python3-dnspython", "python3-dns"),
    "puremagic": ("python3-puremagic", "python3-puremagic"),
    "chardet": ("python3-chardet", "python3-chardet"),
    "pysnmp": (None, "python3-pysnmp"),             # Debian 13 has the old pysnmp4 (4.4), another API
    "ldap3": ("python3-ldap3", "python3-ldap3"),
    "manuf": (None, None),
    "ipwhois": (None, None),
    "ntplib": ("python3-ntplib", "python3-ntplib"),
    "pypdf": ("python3-pypdf", "python3-pypdf"),
    "sift-summarizer": (None, None),
    "bumble": (None, None),
    "numpy": ("python3-numpy", "python3-numpy"),
    "matrix-nio": ("python3-matrix-nio", "python3-matrix-nio"),   # Fedora 45 has none
    "vodozemac": (None, None),
    "slixmpp": ("python3-slixmpp", "python3-slixmpp"),
    "omemo": ("python3-omemo", "python3-omemo"),    # Debian 13 has 1.2, the chat extra asks for 2.1
    "twomemo": ("python3-twomemo", "python3-twomemo"),
    "piper-tts": (None, None),
    "onnxruntime": ("python3-onnxruntime", "python3-onnxruntime"),
    "faster-whisper": (None, None),
    "ctranslate2": (None, None),
}

_FAMILY_INDEX = {"debian": 0, "fedora": 1}
_INSTALL = {"debian": "sudo apt install {pkg}", "fedora": "sudo dnf install {pkg}"}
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
    packages: list[str] = []
    missing: list[str] = []
    for name in required_by(requirements, python=python):
        package = PACKAGES.get(name, (None, None))[column]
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
