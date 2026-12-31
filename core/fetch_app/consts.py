"""Pinned values and bounds of Fetch app, in one place."""

from __future__ import annotations

#: The official F-Droid repository.
FDROID_URL = "https://f-droid.org/repo"
#: SHA-256 of the certificate that signs the official repository's entry.jar
#: (and index-v1.jar). Source: the default repository list F-Droid's own
#: client ships (gitlab.com/fdroid/fdroidclient, app/src/main/assets/
#: default_repos.json, field ``certificate``, hashed here), read on
#: 2026-12-26 and equal to the signer of the live https://f-droid.org/repo/
#: entry.jar of that day. f-droid.org's documentation pages do not print it.
#: tests/test_fetch_app_fdroid.py pins this value.
FDROID_FINGERPRINT = "43238D512C1E5EB2D6569F4A3AFBF5523418B82E0A3ED1552770ABB9A9C9CCAB"

#: Hosts a GitHub release may be fetched from (self_update's list: the API,
#: the repository host and the two asset hosts the downloads redirect to).
GITHUB_API = "https://api.github.com"
GITLAB_API = "https://gitlab.com/api/v4"
GITLAB_HOSTS = frozenset({"gitlab.com"})

# -- sizes (bytes) -----------------------------------------------------------
MAX_ENTRY_JAR = 4 << 20          # entry.jar
MAX_ENTRY_JSON = 1 << 20         # entry.json
MAX_INDEX = 512 << 20            # index-v2.json
MAX_DIFF = 256 << 20             # one diff
MAX_API_JSON = 8 << 20           # a GitHub / GitLab API answer
MAX_SUMS = 1 << 20               # a checksum file
MAX_APK_DOWNLOAD = 2 << 30       # a downloaded APK (2 GiB)
MAX_APK_VERIFY = 4 << 30         # an APK the verifier takes (ZIP without ZIP64)
MAX_DIFFS_CHAINED = 5            # more: the full index is fetched again

# -- ZIP bounds ---------------------------------------------------------------
MAX_ZIP_ENTRIES = 100_000
MAX_ZIP_CD_BYTES = 64 << 20
MAX_ZIP_TOTAL_UNPACKED = 8 << 30
#: An entry above MAX_RATIO_FROM bytes that unpacks more than this many times
#: its packed size is refused (a zip bomb).
MAX_RATIO = 1000
MAX_RATIO_FROM = 16 << 20

# -- the analysis child --------------------------------------------------------
WORKER_WALL_SECONDS = 120
WORKER_CPU_SECONDS = 90
WORKER_ADDRESS_SPACE = 3 << 30
#: The parent kills a child whose resident memory exceeds this (macOS and
#: Windows have no RLIMIT_AS; on Linux it is a second line behind the limit).
WORKER_RSS_BYTES = 2 << 30
WORKER_REPLY_BYTES = 8 << 20
WORKER_REQUEST_BYTES = 1 << 20

#: Seconds an index older than its own ``maxAge`` days is refused after.
DEFAULT_MAX_AGE_DAYS = 30
#: A repository may sign a longer maxAge; it is capped here (a frozen mirror can
#: replay an old signed index until it expires).
MAX_AGE_CAP_DAYS = 60
