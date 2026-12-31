# Installation

This is the single canonical install reference. The top-level READMEs
(EN/DE/ES) link here instead of duplicating these steps in each language.

## Prerequisites

- **Python** ≥ 3.11
- **Linux**: `apt install python3-venv` or the equivalent on your distro so
  `python3 -m venv` is available.
- **Linux GUI / containers**: PyQt6 ships Qt itself, but minimal images still
  need the system loader libraries used by Qt plugins. On Debian/Ubuntu slim
  images install:

  ```bash
  apt-get update
  apt-get install -y --no-install-recommends \
      libglib2.0-0 libgl1 libegl1 libfontconfig1 libxkbcommon0 libdbus-1-3
  ```

  Headless modes such as `axross --help`, `axross --script`, and
  `axross --mcp-server` do not need those GUI libraries.
- Optional system tools (only needed for protocols that call out via
  `subprocess`):
  - `rsync` binary — Rsync backend.
  - `mount.nfs`, `umount` (root/sudo) — NFS backend.
  - `iscsiadm`, `mount`, `blkid` (root/sudo + `open-iscsi`) — iSCSI backend.
  - `pkexec` + polkit rules — "Open as root…" action
    (`core.elevated_io`).

## PyPI install

Once a release is published:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install "axross[all]"
axross        # launches the GUI
```

Use `pip install axross` for the smallest base install and add
protocol extras as needed.

## Source install

```bash
git clone <repo-url>
cd axross
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
axross        # launches the GUI
```

Base install pulls only what the always-available protocols need:

| Package         | Version  | Purpose                                        |
|-----------------|----------|------------------------------------------------|
| PyQt6           | ≥ 6.6    | GUI framework                                  |
| paramiko        | ≥ 5.0    | SSH / SFTP / SCP                               |
| PySocks         | ≥ 1.7    | SOCKS4 / SOCKS5 proxy                          |
| keyring         | ≥ 25.0   | OS secret store for passwords                  |
| Pillow          | ≥ 13.0.0 | image previews and thumbnails                  |
| Pygments        | ≥ 2.20.0 | syntax highlighting in the editor              |
| cryptography    | ≥ 50.0.0 | encrypted overlay, certificates                |
| watchdog        | ≥ 6.0    | local panes see changes at once                |

FTP, Telnet, IMAP use only the Python standard library — no extra deps.

## Linux distributions (the system's Python libraries)

axross installs and runs with the Python libraries of Debian 13 (trixie) and Fedora 44 and 45, so that a
distribution can package it. The floors in `pyproject.toml` are security floors for pip and higher than
what these systems ship; a distribution package lowers them in its build (see
[Security floors](#security-floors)). Nothing comes from PyPI:

```bash
# Debian 13
sudo apt install python3 python3-pip python3-setuptools python3-wheel \
    python3-pyqt6 python3-pyqt6.qtsvg python3-pyqt6.qtmultimedia python3-pyqt6.qtpdf qt6-svg-plugins \
    python3-paramiko python3-socks python3-keyring python3-pil python3-pygments \
    python3-cryptography python3-watchdog
# Fedora 44 / 45
sudo dnf install python3 python3-pip python3-setuptools python3-wheel python3-pyqt6 \
    python3-paramiko python3-pysocks python3-keyring python3-pillow python3-pygments \
    python3-cryptography python3-watchdog

# axross itself, from the source tree or an sdist: no dependencies, the system's build tools
# (--no-deps: pip does not hold the system's libraries against pyproject's security floors)
sudo python3 -m pip install --no-deps --no-build-isolation --no-index --break-system-packages .
```

A distribution package of axross does the same in its build and installs
`packaging/linux/` (desktop entry, AppStream metadata, icon) and an empty file
`/etc/axross/no-update-check` (axross-markdown: `/etc/axross-markdown/no-update-check`): the package
manager updates the program, so axross does not ask GitHub at start (Help > Check for Updates still
asks and says so). A missing optional library is then named with the distribution's package
(`sudo apt install python3-boto3`), not with pip, which cannot add to a system Python.

`tools/distro-test.sh` does all of this in a fresh Debian or Fedora container and runs a part of the
test suite and a headless smoke test on it (`--profile core` with nothing but the libraries above,
`--profile full` with every optional module the distribution has); the `distro-native` workflow of
c0decave/axross-packaging runs it on Debian 13 and Fedora 44 and 45.

Optional features whose libraries these systems do not package are off, with a message that names
the library. SMB (smbprotocol), Azure (azure-storage-blob, azure-storage-file-share), ADB (adb-shell),
TFTP (tftpy) and SNMP (pysnmp 7) are packaged by Fedora only; MAC vendors (manuf), WHOIS (ipwhois), the
Bluetooth stick without BlueZ (bumble), file analysis (sift), Matrix end-to-end encryption (vodozemac)
and the voice packages (faster-whisper, ctranslate2; Fedora 45 has piper-tts 1.4, the extra asks for
1.8) by neither. 7z archives need py7zr 1.0 (Debian 13 has 0.22, which axross names and does not use; Fedora has none); PDF metadata removal needs pypdf 5.0 (Fedora 44 has 4.2). zstd archives need Python 3.14 (Fedora) or backports.zstd (not packaged; Debian 13 has
Python 3.13); OMEMO needs omemo 2.x (Debian 13 has 1.2).

The install hints of a distribution's package (`core/distro_packages.py`, also those of
`net_helpers.whois()` and `mac_lookup()`) name the packages of the trees such a package goes into:
Debian sid / forky (`python3-azure-storage` brings Azure; pysnmp 7, py7zr 1.1, adb-shell and bumble are
in; fusepy is gone), Fedora rawhide, Arch (official repositories only: pacman does not install from the
AUR) and openSUSE Tumbleweed (`zypper`, the `python313-`/`python314-` package of the Python that runs
axross). The libraries of `axross[all]` they do not package:

- Debian: smbprotocol, tftpy, manuf, ipwhois
- Fedora: py7zr, manuf, ipwhois
- Arch: azure-storage-blob, azure-storage-file-share, msal, manuf, ipwhois, ntplib (in the AUR)
- Tumbleweed: adb-shell, tftpy, manuf

PyQt6 6.12 ships no QtPdf (Riverbank's separate `PyQt6-Pdf` has it; Debian's `python3-pyqt6.qtpdf`
too): without it a PDF opens in the generic viewer and the message names the package.

### Security floors

The floors in `pyproject.toml` - what pip installs - are the first releases free of the security
advisories known for each library (Pillow 13.0.0, pypdf 7.2.0, urllib3 2.8.0, cryptography 50.0.0,
paramiko 5.0, ...; to build: setuptools 84.1.0, wheel 0.46.2). The table is `ADVISORY_FLOORS` in
`core/dep_floors.py`; the one-file builds lock these or newer releases (`build/requirements-bundle.in`),
`python -m core.dep_floors` prints the table for an installation and `python -m security.dep_floor_audit`
asks OSV whether the floors are clean.

A version number says little about a distribution's library, though: Debian's
`python3-pil 11.1.0-5+deb13u3` carries the fixes of a newer Pillow, because the distributions backport
security fixes into the versions they ship. So the distribution packages lower the floors to what
Debian 13 and Fedora 44/45 ship (paramiko 3.5, Pillow 11.1, cryptography 43, Pygments 2.18, pypdf 5.0,
urllib3 2.3, requests 2.32.3, dulwich 0.22.7, pymongo 4.10, dnspython 2.7, setuptools 78.1.1, wheel
0.45) in their own build: `upstream-patches/axross-0003-distro-floors.patch` of c0decave/axross-packaging,
which its `distro-native` workflow applies. A library older than its floor that pip did not install for
axross (`--no-deps`, or an extra not asked for that came with something else) is named at start, in the
log and in the status bar; a distribution's own libraries never are.

## Optional protocol extras

Install just the ones you need. Unavailable backends appear greyed out
in the Connection Manager with an inline `pip install` hint.

```bash
pip install "axross[smb]"       # SMB / CIFS + DFS-N (smbprotocol)
pip install "axross[webdav]"    # WebDAV (requests + defusedxml — pure-Python)
pip install "axross[s3]"        # S3-compatible (boto3)
pip install "axross[azure]"     # Azure Blob + Azure Files (azure-storage-*)
pip install "axross[onedrive]"  # OneDrive + SharePoint (msal, requests)
pip install "axross[gdrive]"    # Google Drive (google-api-python-client)
pip install "axross[dropbox]"   # Dropbox (dropbox SDK)
pip install "axross[winrm]"     # WinRM / PowerShell-Remoting (pywinrm)
pip install "axross[wmi]"       # WMI / DCOM read-only (impacket)
pip install "axross[exchange]"  # Exchange Web Services (exchangelib)
pip install "axross[fuse]"      # FUSE mount any backend (fusepy, Linux/macOS)
```

From a source checkout, use the editable equivalent, for example
`pip install -e ".[smb]"`.

### Install light extras at once

```bash
pip install "axross[all]"
```

`[all]` covers SMB, WebDAV, S3, Azure, OneDrive/SharePoint, GDrive,
Dropbox. It deliberately **excludes** `winrm`, `wmi`, `exchange`, and
`fuse` because each of those pulls a heavy dep (impacket brings in
~50 MB of crypto code; exchangelib pulls lxml; fusepy needs matching
kernel FUSE support). Add them explicitly when you need them.

### One-shot sanity check

```bash
.venv/bin/python -c 'import main; print("axross ok")'
```

## Cloud services (OAuth)

OneDrive, SharePoint, Google Drive, and Dropbox require OAuth app
registration before first use. Client IDs are not shipped with the
repo — every user needs their own.

See [OAUTH_SETUP.md](OAUTH_SETUP.md) for each provider's step-by-step
recipe.

## Building a wheel

```bash
pip install build twine
python -m build
python -m twine check dist/*
# dist/axross-<version>.tar.gz
# dist/axross-<version>-py3-none-any.whl
```

Install on another machine:

```bash
pip install dist/axross-<version>-py3-none-any.whl
# Or with extras:
pip install "dist/axross-<version>-py3-none-any.whl[all]"
```

Smoke-test the built artifact without the source tree:

```bash
tmpdir="$(mktemp -d)"
python3 -m venv "$tmpdir/venv"
"$tmpdir/venv/bin/pip" install --no-deps dist/axross-<version>-py3-none-any.whl
"$tmpdir/venv/bin/python" -c 'import axross; print(axross.__version__)'
"$tmpdir/venv/bin/python" -m axross --help
"$tmpdir/venv/bin/axross" --help
```

## Publishing to PyPI

Build from a clean, tagged checkout and always validate on TestPyPI first:

```bash
rm -rf dist
python -m build
python -m twine check dist/*
python -m twine upload --repository testpypi dist/*
python -m twine upload dist/*
```

Authentication should use PyPI/TestPyPI API tokens, either from
`~/.pypirc` or environment variables consumed by `twine`.

## Versioning

The package version has one source of truth: `axross/_version.py`.
`pyproject.toml` reads it via `tool.setuptools.dynamic`, so do not
duplicate the version in project metadata.

Use PEP 440 versions:

```text
0.4.1        # patch release
0.5.0        # feature release
1.0.0        # stable major release
0.5.0rc1     # release candidate
0.4.1.post1  # post-release metadata/docs fix
```

Release bump checklist:

```bash
python - <<'PY'
from axross._version import __version__
print(__version__)
PY
rm -rf dist
python -m build
python -m twine check dist/*
```

Tag releases as `v<version>`, for example `v0.4.1`.

## Development setup

```bash
source .venv/bin/activate
pip install -e ".[all]"
pip install -r dev-requirements.txt
```

`dev-requirements.txt` covers pytest, coverage, ruff, build, twine, plus
`cryptography` and `jsonschema` that some MCP tests exercise directly.

Run the host test suite (no Docker required):

```bash
QT_QPA_PLATFORM=offscreen .venv/bin/pytest -q \
    tests/test_regressions.py \
    tests/test_new_features.py tests/test_backend_regressions.py \
    tests/test_pane_layout_regressions.py tests/test_e2e.py
```

Expected without the Docker lab: 271 passed, 5 skipped (the five SSH
tests in `tests/test_new_features.py` that need the lab). A missing
optional dependency (`dulwich`, `defusedxml`) skips the tests that
need it.

For the Docker protocol lab see the **Development / Testing** section
in [README.md](README.md) — the protocol coverage matrix there spells
out exactly which backends are cleanly tested and which aren't.

## Uninstall

```bash
pip uninstall axross
rm -rf .venv
rm -rf ~/.config/axross ~/.local/state/axross  # settings + logs
# Keyring entries — the "Forget Password" option in the Connection
# Manager removes individual entries; wholesale cleanup depends on
# your OS keyring front-end (Seahorse, kwallet-query, security).
```
