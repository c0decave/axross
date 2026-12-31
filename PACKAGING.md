# Packaging axross for a Linux distribution

The short guide for a distribution's package (Debian, Fedora, Arch, openSUSE, nixpkgs). How our own
releases are built (one-file programs, AppImages, signing) is [docs/PACKAGING.md](docs/PACKAGING.md).

## Source and build

- **Source:** the sdist on PyPI (`axross-X.Y.Z.tar.gz`, with the tests) or the tag `vX.Y.Z` on GitHub.
- **Licence:** Apache-2.0 (`LICENSE` is the licence text as published; the copyright is in `NOTICE`).
  `THIRD_PARTY_LICENSES.md` lists the libraries axross imports (none is bundled in the source). The
  wheel carries it as `resources/credits/THIRD_PARTY_LICENSES.md` (the Markdown viewer's Help > About).
- **Build:** pure Python, PEP 517 with setuptools: `python3 -m build --wheel --no-isolation`, or
  `pip install --no-deps --no-build-isolation .`. Python 3.11 or newer.
- **Dependencies:** `pyproject.toml` `dependencies` (PyQt6, paramiko, PySocks, keyring, Pillow, Pygments,
  cryptography, watchdog). Every optional backend is an extra; a missing optional library turns its
  feature off and names the distribution package to install (apt, dnf, pacman, zypper). Which package
  of Debian and Fedora gives each library: [INSTALL.md](INSTALL.md#linux-distributions-the-systems-python-libraries).
- **Version floors:** the floors in `pyproject.toml` are security floors for pip users (the first
  release free of known advisories). A distribution that backports fixes into older versions lowers
  them in its own patch; c0decave/axross-packaging carries one as an example
  (`upstream-patches/axross-0003-distro-floors.patch`). PyQt6 has no upper bound.

## Files to install

| File in the source | Installed as |
|---|---|
| `packaging/linux/io.github.c0decave.axross.desktop` | `/usr/share/applications/io.github.c0decave.axross.desktop` |
| `packaging/linux/io.github.c0decave.axross.metainfo.xml` | `/usr/share/metainfo/io.github.c0decave.axross.metainfo.xml` |
| `packaging/linux/io.github.c0decave.axross.svg` | `/usr/share/icons/hicolor/scalable/apps/io.github.c0decave.axross.svg` |
| `packaging/linux/axross.1` | `/usr/share/man/man1/axross.1` |

```sh
install -Dm644 packaging/linux/io.github.c0decave.axross.desktop -t "$DESTDIR/usr/share/applications"
install -Dm644 packaging/linux/io.github.c0decave.axross.metainfo.xml -t "$DESTDIR/usr/share/metainfo"
install -Dm644 packaging/linux/io.github.c0decave.axross.svg -t "$DESTDIR/usr/share/icons/hicolor/scalable/apps"
install -Dm644 packaging/linux/axross.1 -t "$DESTDIR/usr/share/man/man1"
```

The metadata validates with `desktop-file-validate` and `appstreamcli validate --pedantic`. The man
page is written from the command line's `--help` by `scripts/gen_manpages.py` (`--check` says whether
it is current; `tests/test_manpages.py` runs it).

## Update check

axross asks GitHub for a new release at start (Settings > Updates). A distribution's package turns
that off at **build time** with one line before the build:

```sh
sed -i 's/^DISTRIBUTION_BUILD = False$/DISTRIBUTION_BUILD = True/' core/build_config.py
```

With it, axross makes no request at start, its update window says the package manager updates it,
and a missing optional library is named by its distribution package. Instead of the build switch a
package can install an empty `/etc/axross/no-update-check` (a config file; same effect). Our own
releases keep `DISTRIBUTION_BUILD = False`. `AXROSS_NO_UPDATE_CHECK=1` switches the check off per user.
The tests run on a switched tree as well: `tests/conftest.py` puts the switch back for the test run,
and reads the marker files at a path that does not exist (an installed marker is no test's).

## Tests without network

A build host without network (a buildd, mock) runs the tests with `AXROSS_TEST_OFFLINE=1`: every
connection that would leave the machine is refused at once, no name but localhost resolves, and the
tests marked `network` (they need the internet) are skipped. The suite's own servers listen on
127.0.0.1; tests of the podman lab, of containers and of real devices skip themselves when those are
not there. Qt runs offscreen.

```sh
AXROSS_TEST_OFFLINE=1 QT_QPA_PLATFORM=offscreen \
  python3 -m pytest -q -p no:cacheprovider -n auto -m "not network and not timing" \
  $(grep -v '^#' tools/distro-tests.txt)
```

- `tools/distro-tests.txt` is the subset we run against the libraries of Debian 13 and Fedora 44/45
  (the full suite has about 2000 files; it runs too, but a loaded build host fails some window tests
  that measure time). `tools/distro-test.sh` runs the same in a fresh Debian or Fedora container.
- `-m "not timing"` leaves out the tests that pass or fail by elapsed time only.
- Test tools: pytest, pytest-xdist (`-n`), pytest-timeout (optional), PyYAML, packaging.

## axross-headless-mcp

The headless MCP server (no Qt) is written out of this source by
`python3 scripts/export_standalone.py mcp OUT` and published as its own project
(github.com/c0decave/axross-headless-mcp, PyPI `axross-headless-mcp`) with its own `PACKAGING.md` and
man page. A distribution can package it from that repository, or ship axross's own `--mcp-server`
mode instead.
