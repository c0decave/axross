# Packaging axross-markdown for a Linux distribution

The short guide for a distribution's package (Debian, Fedora, Arch, openSUSE, nixpkgs). The code is
axross's Markdown viewer, written out by axross's `scripts/export_standalone.py markdown`.

## Source and build

- **Source:** the sdist on PyPI (`axross_markdown-X.Y.Z.tar.gz`: with the tests, `packaging/` and this
  file) or the tag `vX.Y.Z` on GitHub.
- **Licence:** Apache-2.0 (`LICENSE` is the licence text as published; the copyright is in `NOTICE`).
  `THIRD_PARTY_LICENSES.txt` is about our one-file programs (they bundle PyQt6 and Qt); a distribution
  package bundles nothing.
- **Build:** pure Python, PEP 517 with setuptools: `python3 -m build --wheel --no-isolation`, or
  `pip install --no-deps --no-build-isolation .`. Python 3.11 or newer.
- **Dependencies:** PyQt6 (6.6 or newer, no upper bound; QtSvg is used, QtPdf is not),
  markdown-it-py, mdit-py-plugins, Pygments, Pillow. `requirements.lock.txt` is the lock of our own
  one-file programs, not a requirement of a package.
- **Commands:** `axross-markdown` (the window; `--term` and `--html` start no Qt) and `axross-mdcat`
  (the terminal).

## Files to install

| File in the source | Installed as |
|---|---|
| `packaging/linux/io.github.c0decave.axross-markdown.desktop` | `/usr/share/applications/` |
| `packaging/linux/io.github.c0decave.axross-markdown.metainfo.xml` | `/usr/share/metainfo/` |
| `packaging/icons/axross-logo-N.png` (N = 16, 32, 64, 128, 256, 512) | `/usr/share/icons/hicolor/NxN/apps/io.github.c0decave.axross-markdown.png` |
| `packaging/linux/axross-markdown.1`, `packaging/linux/axross-mdcat.1` | `/usr/share/man/man1/` |

```sh
install -Dm644 packaging/linux/io.github.c0decave.axross-markdown.desktop -t "$DESTDIR/usr/share/applications"
install -Dm644 packaging/linux/io.github.c0decave.axross-markdown.metainfo.xml -t "$DESTDIR/usr/share/metainfo"
for n in 16 32 64 128 256 512; do
  install -Dm644 "packaging/icons/axross-logo-$n.png" \
    "$DESTDIR/usr/share/icons/hicolor/${n}x${n}/apps/io.github.c0decave.axross-markdown.png"
done
install -Dm644 packaging/linux/axross-markdown.1 packaging/linux/axross-mdcat.1 -t "$DESTDIR/usr/share/man/man1"
```

The metadata validates with `desktop-file-validate` and `appstreamcli validate --pedantic`. The man
pages are written from the commands' `--help` (axross's `scripts/gen_manpages.py`).

## Update check

The window asks GitHub for a new release (at start and once a day; Help > Updates). A distribution's
package turns that off at **build time** with one line before the build:

```sh
sed -i 's/^DISTRIBUTION_BUILD = False$/DISTRIBUTION_BUILD = True/' src/axross_markdown/_ax/core/build_config.py
```

With it, the window makes no request on its own and its update window says the package manager
updates the program; `--check-update` still asks when the user runs it. Instead of the build switch
a package can install an empty `/etc/axross-markdown/no-update-check` (a config file; same effect).
Our own releases keep `DISTRIBUTION_BUILD = False`. `AXROSS_MARKDOWN_NO_UPDATE_CHECK=1` switches the
checks off per user.
The tests run on a switched tree as well: `tests/conftest.py` puts the switch back for the test run.

## Tests without network

No test needs the network (the update tests talk to a fake GitHub in the test process). Qt runs
offscreen; a test's home and settings are temporary folders.

```sh
QT_QPA_PLATFORM=offscreen python3 -m pytest -q -p no:cacheprovider -m "not timing" tests
```

- `-m "not timing"` leaves out the tests that pass or fail by elapsed time only (a loaded build host
  fails them; our CI runs them in a job of their own).
- The tests that need axross itself (`test_packaging_*`) skip themselves.
- Test tools: pytest; `linkify-it-py` is optional (the tests of bare links run with and without it).
