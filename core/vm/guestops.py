"""The commands a guest channel sends into the guest, and the parsers of what they print.

One script per operation and per shell family (POSIX ``sh``: Linux, macOS; PowerShell: Windows).
Every path is quoted for the shell it goes to (``shlex.quote``; for PowerShell a path
is never source text at all, it travels as base64: :func:`ps_str`) and the PowerShell scripts travel as ``-EncodedCommand``, so no path, however
hostile, is ever part of a command line that a shell re-reads.

A script prints its result on stdout and a failure as a line ``AXERR <ERRNO-NAME>`` (sh: on stderr,
PowerShell: in the output) with a nonzero exit status; :func:`errno_of` turns that back into an :class:`OSError` of the right kind.
"""

from __future__ import annotations

import base64
import errno
import os
import re
import shlex
from dataclasses import replace
from datetime import datetime, timezone

from core.i18n import tr
from core.path_policy import UNADDRESSABLE_MARK, drop_impossible_names
from models.file_item import FileItem

MARKER = b"@@AXRC:"
_ERRNO = {"ENOENT": errno.ENOENT, "ENOTDIR": errno.ENOTDIR, "EACCES": errno.EACCES, "EEXIST": errno.EEXIST,
          "ENOTEMPTY": errno.ENOTEMPTY, "EISDIR": errno.EISDIR, "EIO": errno.EIO}


# -- shells -----------------------------------------------------------------------------------
def ps_str(text: str) -> str:
    """A PowerShell expression whose value is *text*. Data never becomes source text: PowerShell takes
    several typographic characters (U+2018 to U+201B, U+201C to U+201E) as quotes too, so no escaping
    is relied on - the value travels as base64, whose alphabet has no character PowerShell reads."""
    data = base64.b64encode(text.encode("utf-16-le", "surrogatepass")).decode("ascii")
    return f"([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{data}')))"


def sh_wrap(script: str) -> str:
    """*script* run in a subshell (an ``exit`` in it ends only it), then its status as a marker line."""
    return f"( {script}\n)\nrc=$?\nprintf '\\n@@AXRC:%d@@\\n' \"$rc\"\n"


def ps_wrap(script: str) -> str:
    """*script* in a script block of its own, then its status as a marker line. A script reports a
    failure with :func:`ps_fail` (``return`` leaves the block only; ``exit`` would end PowerShell
    before the marker). Everything goes down the pipeline: what is written to ``[Console]`` does not
    come back through ``Invoke-Command`` (Hyper-V) or ``2>&1 | Out-File`` (VMware)."""
    return ("$ErrorActionPreference = 'Stop'\n"
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
            "$global:axrc = 0\n"
            "$global:LASTEXITCODE = 0\n"
            "try {\n& {\n" + script + "\n}\nif ($LASTEXITCODE) { $global:axrc = $LASTEXITCODE }\n"
            "} catch { Write-Output ('AXERR EIO ' + $_.Exception.Message); $global:axrc = 1 }\n"
            "Write-Output \"`n@@AXRC:$($global:axrc)@@\"\n")


def ps_fail(code: str, status: int) -> str:
    """The PowerShell statements that report *code* (an errno name) and leave the script."""
    return f"Write-Output 'AXERR {code}'; $global:axrc = {status}; return"


def encode_ps(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def split_marker(data: bytes) -> tuple[int | None, bytes]:
    """(the script's exit status, its output without the marker line); status None when the output
    does not END with the marker (the shell never got to print it, or the output was cut)."""
    at = data.rfind(b"\n" + MARKER)
    if at < 0:
        return None, data
    m = re.fullmatch(rb"(-?\d{1,10})@@\s*", data[at + 1 + len(MARKER):])
    if not m:
        return None, data
    body = data[:at]
    return int(m.group(1)), body[:-1] if body.endswith(b"\r") else body


def errno_of(stderr: str, path: str = "") -> OSError:
    """The OSError an ``AXERR`` line (or any other failure text) stands for."""
    m = re.search(r"^AXERR ([A-Z]+)(?: (.*))?", stderr, re.M)
    if m:
        code = _ERRNO.get(m.group(1), errno.EIO)
        return OSError(code, (m.group(2) or os.strerror(code)).strip()[:200], path)
    low = stderr.lower()
    if "no such file" in low or "cannot find" in low:
        return OSError(errno.ENOENT, tr("No such file or directory"), path)
    if "permission denied" in low or "access is denied" in low:
        return OSError(errno.EACCES, tr("Permission denied"), path)
    if "exists" in low:
        return OSError(errno.EEXIST, tr("File exists"), path)
    return OSError(errno.EIO, " ".join(stderr.split())[:200] or tr("the command in the VM failed"), path)


# -- POSIX scripts ----------------------------------------------------------------------------
_ERR = "{ echo 'AXERR %s' >&2; exit %d; }"


def posix_home() -> str:
    return 'printf "%s" "${HOME:-/}"'


#: Prints ``mode|size|mtime|owner|group|name`` and a NUL for each path: a name is every byte up to the
#: NUL, whatever it holds. GNU stat does it in one call; busybox and BSD stat one path at a time.
_RECORDS = r"""LC_ALL=C; export LC_ALL
if stat --printf='' / >/dev/null 2>&1; then
  AXFMT=printf
elif stat -c '%A' / >/dev/null 2>&1; then
  AXFMT=c
else
  AXFMT=f
fi
"""
#: An entry whose stat fails is left out only when it is certainly gone (it vanished since the folder
#: was read); one that is there but may not be looked at is listed with question marks.
_EMIT = r"""for f do
  case $AXFMT in
    printf) stat --printf='%A|%s|%Y|%U|%G|%n\0' -- "$f" 2>/dev/null && continue ;;
    c) s=$(stat -c '%A|%s|%Y|%U|%G' -- "$f" 2>/dev/null) && { printf '%s|%s\000' "$s" "$f"; continue; } ;;
    *) s=$(stat -f '%Sp|%z|%m|%Su|%Sg' "$f" 2>/dev/null) && { printf '%s|%s\000' "$s" "$f"; continue; } ;;
  esac
  e=$(ls -d -- "$f" 2>&1 >/dev/null)
  case $e in *': No such file or directory') continue ;; esac
  printf '??????????|0|0|||%s\000' "$f"
done
"""


def posix_list(path: str) -> str:
    q = shlex.quote(path)
    # The names come from the shell (a glob reads the folder and stats nothing); find only tells whether
    # the folder could be read to its end: what it says about single entries does not count.
    # "${D%/}"/* also follows a symbolic link to a folder.
    return f"""D={q}
[ -e "$D" ] || {_ERR % ("ENOENT", 2)}
[ -d "$D" ] || {_ERR % ("ENOTDIR", 20)}
[ -r "$D" ] && [ -x "$D" ] || {_ERR % ("EACCES", 13)}
{_RECORDS}if ! e=$(find -H "$D" -mindepth 1 -maxdepth 1 2>&1 >/dev/null); then
  printf '%s\\n' "$e" | while IFS= read -r l; do
    case $l in *"${{D%/}}/"[!\\':]*) ;; *) exit 1 ;; esac
  done || {_ERR % ("EIO", 5)}
fi
set -- "${{D%/}}"/* "${{D%/}}"/.[!.]* "${{D%/}}"/..?*
{_EMIT}printf '@@LINKDIRS\\000'
for f do
  if [ -L "$f" ] && [ -d "$f" ]; then printf '%s\\000' "$f"; fi
done
"""


def posix_stat(path: str) -> str:
    q = shlex.quote(path)
    # "No such file" only when the folders above could be searched; else it is not known whether it is there.
    return f"""P={q}
LC_ALL=C; export LC_ALL
if [ ! -e "$P" ] && [ ! -L "$P" ]; then
  d=$(dirname -- "$P")
  while [ ! -e "$d" ] && [ "$d" != / ] && [ "$d" != . ]; do d=$(dirname -- "$d"); done
  [ -d "$d" ] && [ ! -x "$d" ] && {_ERR % ("EACCES", 13)}
  e=$(ls -d -- "$P" 2>&1 >/dev/null)
  case $e in ''|*': No such file or directory'|*': Not a directory') {_ERR % ("ENOENT", 2)} ;; esac
fi
{_RECORDS}set -- "$P"
{_EMIT}printf '@@LINKDIRS\\000'
if [ -L "$P" ] && [ -d "$P" ]; then printf '%s\\000' "$P"; fi
"""


def posix_mkdir(path: str) -> str:
    q = shlex.quote(path)
    return f"""P={q}
[ -e "$P" ] || [ -L "$P" ] && {_ERR % ("EEXIST", 17)}
mkdir -- "$P" 2>/dev/null || {_ERR % ("EACCES", 13)}
"""


def posix_remove(path: str, recursive: bool) -> str:
    q = shlex.quote(path)
    if recursive:
        return f"""P={q}
[ -e "$P" ] || [ -L "$P" ] || {_ERR % ("ENOENT", 2)}
rm -rf -- "$P" 2>/dev/null || {_ERR % ("EACCES", 13)}
"""
    return f"""P={q}
[ -e "$P" ] || [ -L "$P" ] || {_ERR % ("ENOENT", 2)}
if [ -d "$P" ] && [ ! -L "$P" ]; then rmdir -- "$P" 2>/dev/null || {_ERR % ("ENOTEMPTY", 39)}
else rm -f -- "$P" 2>/dev/null || {_ERR % ("EACCES", 13)}; fi
"""


def posix_rename(src: str, dst: str) -> str:
    return f"""S={shlex.quote(src)}
T={shlex.quote(dst)}
[ -e "$S" ] || [ -L "$S" ] || {_ERR % ("ENOENT", 2)}
if [ -d "$T" ] && [ ! "$S" -ef "$T" ]; then {_ERR % ("EEXIST", 17)}; fi
mv -- "$S" "$T" 2>/dev/null || {_ERR % ("EACCES", 13)}
"""


def posix_chmod(path: str, mode: int) -> str:
    return f"chmod {mode & 0o7777:o} -- {shlex.quote(path)} 2>/dev/null || {_ERR % ('EACCES', 13)}\n"


def posix_readlink(path: str) -> str:
    return f"readlink -- {shlex.quote(path)} || {_ERR % ('EIO', 5)}\n"


def posix_mkdir_p(path: str) -> str:
    return f"mkdir -p -- {shlex.quote(path)}"


# -- PowerShell scripts -----------------------------------------------------------------------
_PS_ITEM = (
    "$t = if ($_.PSIsContainer) { 'd' } elseif ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { 'l' } "
    "else { '-' }\n"
    "$sz = if ($_.PSIsContainer) { 0 } else { [long]$_.Length }\n"
    "$mt = ([DateTimeOffset]$_.LastWriteTimeUtc).ToUnixTimeSeconds()\n"
    "Write-Output ('{0}|{1}|{2}|{3}' -f $t, $sz, $mt, $_.Name)"
)


def ps_home() -> str:
    return "Write-Output $env:USERPROFILE"


def _ps_get_item(path: str) -> str:
    """``$i`` is the item of *path*. Only PowerShell's "not found" is ENOENT: Test-Path also says
    False for what may not be looked at, and then whether it is there is unknown."""
    return (f"$p = {ps_str(path)}\n"
            "try { $i = Get-Item -LiteralPath $p -Force }\n"
            f"catch [System.Management.Automation.ItemNotFoundException] {{ {ps_fail('ENOENT', 2)} }}\n")


def ps_list(path: str) -> str:
    return (_ps_get_item(path) +
            f"if (-not $i.PSIsContainer) {{ {ps_fail('ENOTDIR', 20)} }}\n"
            f"Get-ChildItem -LiteralPath $p -Force | ForEach-Object {{\n{_PS_ITEM}\n}}\n")


def ps_stat(path: str) -> str:
    return _ps_get_item(path) + f"$i | ForEach-Object {{\n{_PS_ITEM}\n}}\n"


def _ps_absent(var: str) -> str:
    """Leave with EEXIST unless there is certainly nothing at *var*."""
    return (f"$there = $true\ntry {{ $null = Get-Item -LiteralPath {var} -Force }}\n"
            "catch [System.Management.Automation.ItemNotFoundException] { $there = $false }\n"
            f"if ($there) {{ {ps_fail('EEXIST', 17)} }}\n")


def ps_mkdir(path: str) -> str:
    return (f"$p = {ps_str(path)}\n" + _ps_absent("$p") +
            "New-Item -ItemType Directory -Path $p | Out-Null\n")


def ps_remove(path: str, recursive: bool) -> str:
    flag = "-Recurse " if recursive else ""
    check = "" if recursive else (
        "if ($i.PSIsContainer -and @(Get-ChildItem -LiteralPath $p -Force).Count -gt 0) "
        f"{{ {ps_fail('ENOTEMPTY', 39)} }}\n")
    return _ps_get_item(path) + f"{check}Remove-Item -LiteralPath $p -Force {flag}\n"


def ps_rename(src: str, dst: str) -> str:
    return (_ps_get_item(src) + f"$d = {ps_str(dst)}\n"
            f"if ((Test-Path -LiteralPath $d -PathType Container) -and $d -ne $p) {{ {ps_fail('EEXIST', 17)} }}\n"
            "Move-Item -LiteralPath $p -Destination $d -Force\n")


# -- parsing ----------------------------------------------------------------------------------
_MODE_LINE = re.compile(r"^([-dlcbpsD?][-rwxsStT?]{9})[+.@]?\|(\d+)\|(-?\d+)\|([^|]*)\|([^|]*)\|(.*)\Z", re.S)
_WIN_LINE = re.compile(r"^([-dl])\|(\d+)\|(-?\d+)\|(.*)\Z", re.S)

_BITS = ((0o400, "r"), (0o200, "w"), (0o100, "x"), (0o040, "r"), (0o020, "w"), (0o010, "x"),
         (0o004, "r"), (0o002, "w"), (0o001, "x"))


def mode_from_string(text: str) -> int:
    """The permission bits of ``drwxr-xr-x`` (setuid / setgid / sticky included)."""
    mode = 0
    for (bit, _), ch in zip(_BITS, text[1:10]):
        if ch in "rwxsStT":
            if ch in "rwx":
                mode |= bit
            elif ch in "sS":
                pass
            if ch in "sx" or ch == "t":
                mode |= bit if bit in (0o100, 0o010, 0o001) else 0
    if len(text) >= 10:
        if text[3] in "sS":
            mode |= 0o4000
        if text[6] in "sS":
            mode |= 0o2000
        if text[9] in "tT":
            mode |= 0o1000
    return mode


def _item(kind: str, mode: int, size: int, mtime: int, name: str, owner: str = "", group: str = "") -> FileItem:
    if kind == "?":         # listed, but it could not be looked at
        return FileItem(name=name, stat_error=tr("its attributes could not be read"))
    try:
        when = datetime.fromtimestamp(mtime, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        when = datetime.fromtimestamp(0, tz=timezone.utc)
    return FileItem(name=name, size=size, modified=when, permissions=mode, is_dir=kind == "d",
                    is_link=kind == "l", owner=owner, group=group)


def parse_listing(text: str, base: str, windows: bool = False) -> list[FileItem]:
    """The entries of a list/stat script's output. *base* is the folder listed (a POSIX name is
    printed as the full path and cut to its last component).

    POSIX records end with a NUL, so a name is whatever stands before it; Windows names hold no line
    break, so one entry is one line. Anything else in the output means the listing cannot be trusted:
    an error, never a shorter list. A name that could not be joined onto a folder without naming
    something else is marked unusable (core.path_policy)."""
    linkdirs: set[str] = set()
    if windows:
        lines = [line for line in text.replace("\r", "").split("\n") if line]
    else:
        parts = text.split("\0")
        if "@@LINKDIRS" in parts:
            at = parts.index("@@LINKDIRS")
            linkdirs = {p for p in parts[at + 1:] if p.strip()}
            parts = parts[:at] + [""]
        if parts[-1].strip():
            raise OSError(errno.EIO, tr("the listing was cut off"), base)
        lines = parts[:-1]
    items = []
    for line in lines:
        m = _WIN_LINE.match(line) if windows else _MODE_LINE.match(line)
        if not m:
            raise OSError(errno.EIO, tr("the list of files from the VM could not be read"), base)
        if windows:
            kind, size, mtime, name = m.groups()
            mode = 0o755 if kind == "d" else 0o644
            owner = group = full = ""
        else:
            modestr, size, mtime, owner, group, full = m.groups()
            kind = modestr[0]
            mode = mode_from_string(modestr)
            name = full.rsplit("/", 1)[-1] if full != "/" else "/"
        item = _item(kind, mode, int(size), int(mtime), name, owner, group)
        if kind == "l" and full in linkdirs:
            item = replace(item, is_dir=True, is_link=True)
        if windows and ("\\" in name or "/" in name):
            item = replace(item, name=UNADDRESSABLE_MARK + name)
        items.append(item)
    if len(items) == 1 and items[0].name == "/":
        return items          # stat of the root itself
    return drop_impossible_names(items, origin="the VM")
