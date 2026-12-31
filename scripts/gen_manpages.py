#!/usr/bin/env python3
"""The man pages of axross and its spin-offs, written from their argparse command lines.

    python scripts/gen_manpages.py           # write them
    python scripts/gen_manpages.py --check   # exit 1 when a checked-in page is not current

Pages (roff, man(7)): packaging/linux/axross.1, and in the spin-off repositories' own files
(scripts/standalone_repo/...) axross-markdown.1, axross-mdcat.1 and axross-headless-mcp.1 - a
distribution installs them to /usr/share/man/man1 (PACKAGING.md). No date and no version in the
pages: a release does not change them, the options do. tests/test_manpages.py runs --check.
Run with LC_ALL=C (the help texts of axross-mdcat follow the locale; the generator sets it itself).
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.update({"LC_ALL": "C.UTF-8", "LC_MESSAGES": "C.UTF-8", "LANG": "C.UTF-8", "LANGUAGE": "C"})
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

REPO = "https://github.com/c0decave/{}"

_SPECIAL = {"–": "\\(en", "—": "\\(em", "…": "...", "’": "'", "‘": "'",
            "“": '"', "”": '"', "→": "->", " ": " "}


def esc(text: str) -> str:
    """Roff-safe text: backslashes and hyphens escaped, a line never starts with . or '."""
    text = text.replace("\\", "\\e").replace("-", "\\-")
    for char, roff in _SPECIAL.items():
        text = text.replace(char, roff)
    return "\n".join("\\&" + line if line[:1] in (".", "'") else line for line in text.splitlines())


def _flags(action: argparse.Action, parser: argparse.ArgumentParser) -> str:
    formatter = parser._get_formatter()
    if not action.option_strings:
        return "\\fI" + esc(formatter._metavar_formatter(action, action.dest)(1)[0]) + "\\fR"
    parts = []
    for flag in action.option_strings:
        part = "\\fB" + esc(flag) + "\\fR"
        if action.nargs != 0:
            metavar = formatter._format_args(action, formatter._get_default_metavar_for_optional(action))
            part += " \\fI" + esc(metavar) + "\\fR"
        parts.append(part)
    return ", ".join(parts)


def page(parser: argparse.ArgumentParser, *, name: str, summary: str, description: str = "",
         sections: tuple[tuple[str, str], ...] = (), see_also: str = "") -> str:
    """The man page of *parser*'s command *name*: NAME, SYNOPSIS (argparse's usage), DESCRIPTION,
    OPTIONS (every option not suppressed), the extra *sections* (title, roff body) and SEE ALSO."""
    formatter = parser._get_formatter()
    usage = parser.format_usage().strip()
    usage = usage.split(":", 1)[1].strip() if usage.lower().startswith("usage:") else usage
    usage = " ".join(usage.split())
    title = esc(name.upper())
    lines = [
        f'.TH {title} 1 "" "{esc(name)}" "User Commands"',
        ".SH NAME",
        f"{esc(name)} \\- {esc(summary)}",
        ".SH SYNOPSIS",
        esc(usage),
        ".SH DESCRIPTION",
        esc(description or parser.description or summary),
        ".SH OPTIONS",
    ]
    for action in parser._actions:
        if action.help == argparse.SUPPRESS:
            continue
        lines += [".TP", _flags(action, parser)]
        help_text = formatter._expand_help(action) if action.help else ""
        lines.append(esc(" ".join(help_text.split())) if help_text else "")
    if parser.epilog:
        lines += [".SH NOTES", esc(" ".join(parser.epilog.split()))]
    for title, body in sections:
        lines += [f".SH {title}", body.strip("\n")]
    lines += [".SH SEE ALSO", see_also.strip("\n") or esc(REPO.format(name))]
    return "\n".join(line for line in lines if line != "") + "\n"


# The extra sections: what the --help does not say and a packager needs.

AXROSS_FILES = """.TP
.I ~/.config/axross/
Settings, saved connections (credentials in the system keyring) and bookmarks.
.TP
.I ~/.local/state/axross/logs/
The log files and crash.log.
.TP
.I ~/.config/axross/background\\-net.log
The connections axross started by itself, and those refused (Help, Background Connections). axross
asks before the first of each purpose.
.TP
.I /etc/axross/no\\-update\\-check
An empty file a distribution package installs: no check against GitHub for new releases at
start; the update window names the package manager. A distribution build can set the same
at build time instead (PACKAGING.md, "Update check")."""

AXROSS_ENV = """.TP
.B AXROSS_NO_UPDATE_CHECK=1
No check for new releases at start (and no question about it).
.TP
.B QT_QPA_PLATFORM
Qt's platform plugin (e.g. \\fBwayland\\fR, \\fBxcb\\fR, \\fBoffscreen\\fR)."""

MARKDOWN_FILES = """.TP
.I ~/.config/axross\\-markdown/settings.json
The window's and the terminal's settings (theme, update checks), written only by the user's choice.
The window asks before it looks for a new release by itself.
.TP
.I ~/.local/state/axross\\-markdown/background\\-net.log
The connections the window started by itself, and those refused (Help, Background Connections).
.TP
.I /etc/axross\\-markdown/no\\-update\\-check
An empty file a distribution package installs: the window's update checks stay off; the update
window names the package manager. A distribution build can set the same at build time instead
(PACKAGING.md, "Update check")."""

MARKDOWN_ENV = """.TP
.B AXROSS_MARKDOWN_NO_UPDATE_CHECK=1
The window does not check for new releases.
.TP
.B AXROSS_MDCAT_THEME
axross\\-mdcat's theme when \\fB\\-\\-theme\\fR is not given.
.TP
.BR NO_COLOR ", " FORCE_COLOR ", " COLORTERM ", " COLORFGBG
axross\\-mdcat's colours (\\fB\\-\\-color auto\\fR)."""

MCP_FILES = """.TP
.I ~/.config/axross/
axross's settings and saved connection profiles (credentials in the system keyring), shared
with axross; the audit log of the tools.
.PP
The server never checks for updates."""


def pages() -> dict[Path, str]:
    """Every page: its path below ROOT and its text."""
    import main
    from core import mcp_cli, markdown_cli
    from ui import markdown_app

    md_repo = ROOT / "scripts" / "standalone_repo" / "axross-markdown" / "packaging" / "linux"
    mcp_repo = ROOT / "scripts" / "standalone_repo" / "axross-headless-mcp" / "packaging" / "linux"
    return {
        ROOT / "packaging" / "linux" / "axross.1": page(
            main.build_parser(), name="axross", summary="multi-protocol file manager",
            description="axross opens local folders and remote systems (SFTP, SCP, FTP, SMB, WebDAV, S3, "
                        "rsync, NFS, Android over ADB or MTP and more) side by side in one window, with an "
                        "editor and viewers, a scripting API (--script) and an MCP server (--mcp-server).",
            sections=(("FILES", AXROSS_FILES), ("ENVIRONMENT", AXROSS_ENV))),
        md_repo / "axross-markdown.1": page(
            markdown_app._parser(), name="axross-markdown", summary="Markdown viewer",
            sections=(("FILES", MARKDOWN_FILES), ("ENVIRONMENT", MARKDOWN_ENV)),
            see_also=".BR axross\\-mdcat (1)\n.PP\n" + esc(REPO.format("axross-markdown"))),
        md_repo / "axross-mdcat.1": page(
            markdown_cli._parser(), name="axross-mdcat", summary="show Markdown files in the terminal",
            sections=(("FILES", MARKDOWN_FILES), ("ENVIRONMENT", MARKDOWN_ENV)),
            see_also=".BR axross\\-markdown (1)\n.PP\n" + esc(REPO.format("axross-markdown"))),
        mcp_repo / "axross-headless-mcp.1": page(
            mcp_cli.build_parser(), name="axross-headless-mcp",
            summary="headless MCP server with axross's file tools",
            sections=(("FILES", MCP_FILES),),
            see_also=esc(REPO.format("axross-headless-mcp"))),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="exit 1 when a page is not current; write nothing")
    args = ap.parse_args(argv)
    stale = []
    for path, text in pages().items():
        current = path.read_text(encoding="utf-8") if path.is_file() else None
        if current == text:
            continue
        stale.append(path.relative_to(ROOT))
        if not args.check:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    for rel in stale:
        print(f"{'stale' if args.check else 'wrote'}: {rel}")
    return 1 if (args.check and stale) else 0


if __name__ == "__main__":
    sys.exit(main())
