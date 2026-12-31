"""The pinned binary tools of Fetch app (P1 apkeep, P2 ipatool).

axross does not ship these programs. When the user turns a store on and
confirms, the one pinned release asset of the running platform is
downloaded from the project's own GitHub release, checked against the
SHA-256 below and put in axross's data folder (:mod:`core.fetch_app.exttool`).
Every value here is checked again by the supply-chain gate's *binary tools*
category (``security/supply_chain_tools.py``): the release exists, is at
least 14 days old, and its asset's SHA-256 (GitHub's ``digest``) equals the
pin. A bump is a new pin plus a new gate run - never an automatic update.

Read from the real release assets on 2026-12-26 (hashes computed from the
downloaded files and equal to GitHub's ``digest`` of each asset, and, for
ipatool, to the project's own ``.sha256sum`` files).
"""

from __future__ import annotations

import platform
import sys
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ToolAsset:
    url: str                     # https://github.com/<owner>/<repo>/releases/download/<tag>/<name>
    sha256: str                  # of the downloaded file
    size: int
    #: "" = the download is the program; "tar.gz" = *member* is the program.
    archive: str = ""
    member: str = ""
    member_sha256: str = ""      # of the program inside the archive
    member_size: int = 0


@dataclass(frozen=True)
class ToolPin:
    name: str
    version: str
    tag: str
    released: str                # the release's published_at (UTC, ISO)
    licence: str
    repo: str                    # owner/name on GitHub
    homepage: str
    #: platform key -> asset (see :func:`platform_key`).
    assets: dict[str, ToolAsset] = field(default_factory=dict)
    #: The project's detached signatures (OpenPGP) next to the assets; recorded for the
    #: gate and for people, not checked at run time (the pin is the trust anchor).
    notes: str = ""
    #: The oldest glibc the Linux builds run on ("" = no limit, or not Linux).
    min_glibc: str = ""

    @property
    def release_url(self) -> str:
        return f"https://github.com/{self.repo}/releases/tag/{self.tag}"


_APKEEP = "https://github.com/EFForg/apkeep/releases/download/1.1.0/"
_IPATOOL = "https://github.com/majd/ipatool/releases/download/v2.8.1/"

APKEEP = ToolPin(
    name="apkeep", version="1.1.0", tag="1.1.0", released="2026-10-01T23:29:39Z",
    licence="MIT", repo="EFForg/apkeep", homepage="https://github.com/EFForg/apkeep",
    assets={
        "linux-x86_64": ToolAsset(
            _APKEEP + "apkeep-x86_64-unknown-linux-gnu",
            "badd7ad9fa7d2f32abe01eaf33b7ff086361a95bbc000a33bf44b630d4bf2140", 16939544),
        "linux-aarch64": ToolAsset(
            _APKEEP + "apkeep-aarch64-unknown-linux-gnu",
            "1a2e959842bbca4bc8db455b8132cc6f37534d70f2384409096268d8fc442ae8", 15811960),
        "windows-x86_64": ToolAsset(
            _APKEEP + "apkeep-x86_64-pc-windows-msvc.exe",
            "fb61e52fa48c321bbbb6d899dd06abf1705e3dbd74f07813bd2784279766ff6f", 12098560),
    },
    notes="No macOS build is published upstream. The Linux builds need glibc 2.38 or newer.",
    min_glibc="2.38",
)

IPATOOL = ToolPin(
    name="ipatool", version="2.8.1", tag="v2.8.1", released="2026-11-11T23:37:55Z",
    licence="MIT", repo="majd/ipatool", homepage="https://github.com/majd/ipatool",
    assets={
        "linux-x86_64": ToolAsset(
            _IPATOOL + "ipatool-2.8.1-linux-amd64.tar.gz",
            "c5a7d35d98a0ac41fbb9d21c19437c3e6006c6e32556f484d09ed26872f9c283", 25760341,
            "tar.gz", "bin/ipatool-2.8.1-linux-amd64",
            "0e3e7e56b01a03302dada5058a870d9ec860671c4e499b6d11a5a07d7bb1832d", 53155856),
        "linux-aarch64": ToolAsset(
            _IPATOOL + "ipatool-2.8.1-linux-arm64.tar.gz",
            "64dc6311acbd92f8165fe382ee86852f520b23355dae65933cb0f60177357116", 24183602,
            "tar.gz", "bin/ipatool-2.8.1-linux-arm64",
            "4d1d992dd7e9c15c5037c7b853695b0fedbc08d4c350f80ccf77539f77dd5885", 50758488),
        "macos-x86_64": ToolAsset(
            _IPATOOL + "ipatool-2.8.1-macos-amd64.tar.gz",
            "8d1d93c1f72724cec01e72dab30ecb8eb3faf4c783f71d2310c2db3c7976efbb", 27449062,
            "tar.gz", "bin/ipatool-2.8.1-macos-amd64",
            "caeaa7b3ce56d6cc81bb27490bffdc09555d0eb4637bd34f3658f237493003d6", 54552736),
        "macos-arm64": ToolAsset(
            _IPATOOL + "ipatool-2.8.1-macos-arm64.tar.gz",
            "3ad673375ea6bc479df0340df03950c3f6669ab554466b05e4bb99b3369d0dd2", 26072820,
            "tar.gz", "bin/ipatool-2.8.1-macos-arm64",
            "3c84c92cb2fd9d733763decaae96b4199d394d03f0e299e600d16ae894f24b53", 52364834),
    },
    notes="2.8.3 (2026-12-21) and 2.8.2 (2026-12-20) are younger than the gate's 14 days; "
          "bump after 2027-01-04. The App Store login is not offered on Windows.",
)

PINS: dict[str, ToolPin] = {APKEEP.name: APKEEP, IPATOOL.name: IPATOOL}

#: Hosts a tool download may use: GitHub's, as for the updater.
def download_hosts() -> frozenset[str]:
    from core import self_update as SU

    return SU.ALLOWED_HOSTS


def platform_key(system: str | None = None, machine: str | None = None) -> str:
    """``linux-x86_64``, ``linux-aarch64``, ``macos-arm64``, ``macos-x86_64``,
    ``windows-x86_64`` ... (what the pins are keyed by)."""
    system = (system or sys.platform).lower()
    machine = (machine or platform.machine()).lower()
    osname = ("linux" if system.startswith("linux") else "macos" if system == "darwin"
              else "windows" if system in ("win32", "cygwin", "windows") else system)
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "x64": "x86_64", "aarch64": "aarch64",
            "arm64": "arm64" if osname == "macos" else "aarch64"}.get(machine, machine)
    return f"{osname}-{arch}"


def asset_for(pin: ToolPin, key: str | None = None) -> ToolAsset | None:
    return pin.assets.get(key or platform_key())
