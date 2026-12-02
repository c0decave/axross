"""Which installed libraries are older than the first releases free of their known advisories.

:data:`ADVISORY_FLOORS` holds, for each library a known advisory concerns, the first release
without the advisories known when the floor was set. ``pyproject.toml`` declares exactly these
floors (the published metadata: what pip installs cannot go below them), and the lock input of the
one-file builds, ``build/requirements-bundle.in``, asks for them too - ``tests/test_dep_floors.py``
holds all three equal. So a pip install of axross with its extras never has a finding.

A Linux distribution packages axross against its own, older libraries and backports the security
fixes into the versions it ships (Debian's ``python3-pil 11.1.0-5+deb13u3`` is not Pillow 11.1.0, and
a version number cannot tell): the distro-native patch of c0decave/axross-packaging
(``upstream-patches/axross-0003-distro-floors.patch``) lowers the floors of ``pyproject.toml`` for those
packages only. At start, :func:`log_findings` names an installed library below its advisory floor
(in the log, and main.py says it in the status bar) - which, with the floors above, is a library pip
did not install for axross: one installed with ``--no-deps``, one an extra not asked for brought along
from elsewhere, a ``pip install --user`` beside a distribution package - unless

* a distribution package installed axross (:data:`core.self_update.DISTRIBUTION_MARKER`
  exists) and the library comes from the distribution too (it lives under
  ``/usr/lib``: the distribution backports fixes into it), or
* axross runs as a one-file build (the bundle carries the locked releases).

``python -m core.dep_floors`` prints the table for this installation.
``python -m security.dep_floor_audit`` asks OSV whether these floors are free of
advisories.
"""

from __future__ import annotations

import logging
import os
import re
import sys
from dataclasses import dataclass
from importlib import metadata

log = logging.getLogger(__name__)

#: Distribution name (PEP 503 normalised) -> the first release without the advisories known
#: when the floor was set: pyproject.toml's floor of that library (the reasons are its comments).
ADVISORY_FLOORS: dict[str, str] = {
    "paramiko": "5.0",
    "pillow": "13.0.0",
    "pygments": "2.20.0",
    "cryptography": "50.0.0",
    "requests": "2.33.0",
    "py7zr": "1.1.3",
    "pymongo": "4.18.3",
    "dulwich": "1.2.9",
    "urllib3": "2.8.0",
    "dnspython": "2.9.2",
    "pypdf": "6.21.4",
}

#: Where a distribution's own Python packages live (apt: /usr/lib/python3/dist-packages, dnf:
#: /usr/lib/python3.N/site-packages and /usr/lib64/...). /usr/local is pip's, not the distribution's.
_SYSTEM_PREFIXES = ("/usr/lib/", "/usr/lib64/", "/usr/share/")
_LOCAL_PREFIX = "/usr/local/"


@dataclass(frozen=True)
class Finding:
    """One installed library older than its advisory floor."""

    name: str
    installed: str
    floor: str

    def describe(self) -> str:
        return (f"{self.name} {self.installed} is older than {self.floor}, the first release without the "
                f"security advisories known for it; update it (pip install -U {self.name})")


def normalise(name: str) -> str:
    """PEP 503 normalisation of a distribution name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def version_tuple(version: str) -> tuple[int, ...]:
    """The numeric release of *version* ("5.0.1rc1" -> (5, 0, 1)); ``()`` for text with none.

    Pre-releases and local versions compare as their release: a floor is a release, and the
    distributions' own suffixes ("43.0.0-3+deb13u1") are not part of what pip installs."""
    version = re.sub(r"^\d+!", "", version.strip())
    match = re.match(r"\d+(?:\.\d+)*", version)
    return tuple(int(part) for part in match.group(0).split(".")) if match else ()


def is_older(installed: str, floor: str) -> bool:
    """True when *installed* is a lower release than *floor* (unreadable versions are not "older")."""
    have, want = version_tuple(installed), version_tuple(floor)
    if not have or not want:
        return False
    width = max(len(have), len(want))
    return have + (0,) * (width - len(have)) < want + (0,) * (width - len(want))


def _distribution_managed(dist: metadata.Distribution) -> bool:
    """The library sits where the distribution's package manager puts its Python packages."""
    try:
        where = os.path.realpath(str(dist.locate_file("")))
    except (OSError, ValueError, TypeError):
        return False
    where += "/"
    return where.startswith(_SYSTEM_PREFIXES) and not where.startswith(_LOCAL_PREFIX)


def findings(*, packaged: bool | None = None, floors: dict[str, str] | None = None,
             get_dist=metadata.distribution) -> list[Finding]:
    """The installed libraries below their advisory floor (*packaged*: axross is a distribution
    package; None asks :func:`core.self_update.packaged_by_distribution`). Libraries that are not
    installed are not findings: axross asks for them only when a feature needs them."""
    if packaged is None:
        from core import self_update

        packaged = self_update.packaged_by_distribution()
    out: list[Finding] = []
    for name, floor in sorted((ADVISORY_FLOORS if floors is None else floors).items()):
        try:
            dist = get_dist(name)
            installed = dist.version
        except (metadata.PackageNotFoundError, ValueError, OSError):
            continue
        if not installed or not is_older(installed, floor):
            continue
        if packaged and _distribution_managed(dist):
            continue            # the distribution fixes it inside the version it ships
        out.append(Finding(name, installed, floor))
    return out


def log_findings(logger: logging.Logger | None = None) -> list[Finding]:
    """Warn once per library in the log; never raises (a start must not fail on this)."""
    if getattr(sys, "frozen", False):
        return []               # a one-file build carries the locked releases
    try:
        found = findings()
    except Exception:  # noqa: BLE001 - metadata of a broken installation
        (logger or log).debug("dependency floors not checked", exc_info=True)
        return []
    for finding in found:
        (logger or log).warning("%s", finding.describe())
    return found


def main() -> int:
    """``python -m core.dep_floors``: the table for this installation (exit 1 when a library is below)."""
    from core import self_update

    packaged = self_update.packaged_by_distribution()
    print("installed by a distribution package:", "yes" if packaged else "no")
    found = {f.name: f for f in findings(packaged=packaged)}
    for name, floor in sorted(ADVISORY_FLOORS.items()):
        try:
            dist = metadata.distribution(name)
            installed = dist.version
            source = "distribution" if _distribution_managed(dist) else "pip/other"
        except metadata.PackageNotFoundError:
            installed, source = "-", ""
        flag = "BELOW" if name in found else ("not installed" if installed == "-" else "ok")
        print(f"{name:14s} installed {installed:12s} advisory floor {floor:8s} {source:13s} {flag}")
    return 1 if found else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
