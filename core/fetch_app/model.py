"""The errors and result types of Fetch app."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


class FetchError(Exception):
    """Something failed; the message says what, in words for the user."""


class Cancelled(FetchError):
    """The user cancelled."""


class VerifyError(FetchError):
    """A signature or a hash did not verify: the file is not to be trusted."""


class AnalyseError(FetchError):
    """A file could not be analysed (hostile, damaged, too big, too slow)."""


@dataclass
class VersionInfo:
    version_name: str
    version_code: int
    apk_url: str
    size: int = 0
    sha256: str = ""                       # of the APK, from the signed index / API
    signers: list[str] = field(default_factory=list)   # certificate SHA-256 (index)
    abis: list[str] = field(default_factory=list)      # [] = any / unknown
    file_name: str = ""
    min_sdk: int = 0
    target_sdk: int = 0
    variant: str = ""                      # asset name / label shown to the user
    release: str = ""                      # release tag / title (GitHub, GitLab)
    published: str = ""
    checksum_urls: list[str] = field(default_factory=list)   # checksum files of the release
    score: int = 0                                           # asset ranking (releases)
    anti_features: list[str] = field(default_factory=list)
    prerelease: bool = False                                 # a pre-release (GitHub / GitLab)

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class AppRef:
    source: str                            # fdroid | github | gitlab
    package: str                           # package id, or owner/repo
    name: str = ""
    summary: str = ""
    repo: str = ""                         # the F-Droid repository's URL
    versions: list[VersionInfo] = field(default_factory=list)

    def as_dict(self) -> dict:
        data = asdict(self)
        return data
