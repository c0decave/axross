# Packaging axross-headless-mcp for a Linux distribution

The short guide for a distribution's package. The code is axross's MCP server without Qt, written out
by axross's `scripts/export_standalone.py mcp` (src/axross_headless_mcp/_ax is a copy of axross's
modules, kept identical by the `drift` workflow).

## Source and build

- **Source:** the sdist on PyPI (`axross_headless_mcp-X.Y.Z.tar.gz`, with the tests, the man page and
  this file) or the tag `vX.Y.Z` on GitHub.
- **Licence:** Apache-2.0 (`LICENSE` is the licence text as published; the copyright is in `NOTICE`).
- **Build:** pure Python, PEP 517 with setuptools: `python3 -m build --wheel --no-isolation`, or
  `pip install --no-deps --no-build-isolation .`. Python 3.11 or newer.
- **Dependencies:** paramiko, cryptography, jsonschema, keyring, PySocks; never PyQt6. Every other
  backend is an extra (`pyproject.toml`); a missing optional library turns its tools off and says
  which package to install.
- **Command:** `axross-headless-mcp` (stdio by default; `--mcp-http HOST:PORT` for HTTP).

## Files to install

| File in the source | Installed as |
|---|---|
| `packaging/linux/axross-headless-mcp.1` | `/usr/share/man/man1/axross-headless-mcp.1` |

It is a server for MCP clients, not a desktop program: no desktop entry, no AppStream file. The man
page is written from `--help` (axross's `scripts/gen_manpages.py`).

## Update check

The server never checks for updates and makes no request of its own. `src/axross_headless_mcp/_ax/core/build_config.py`
(`DISTRIBUTION_BUILD`) only changes the hint for a missing optional library: with
`sed -i 's/^DISTRIBUTION_BUILD = False$/DISTRIBUTION_BUILD = True/' src/axross_headless_mcp/_ax/core/build_config.py`
it names the distribution package instead of the pip extra.

## Tests without network

No test needs the network: the tests start the server (the installed package, else this checkout's
`src/`) in a child process and talk to it over stdio and on 127.0.0.1.

```sh
python3 -m pytest -q -p no:cacheprovider tests
```
