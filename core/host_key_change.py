"""A changed SSH host key: the old keys known_hosts holds for the host,
and replacing them with the new one when the user says so.

The connect stops at a changed key (core.ssh_client.HostKeyMismatchError)
as before. A host-key question that knows about changed keys (marked with
:func:`asks_about_changed_host_keys`, the GUI's) is asked as well; when it
answers :data:`REPLACE_HOST_KEY`, :func:`replace_known_host_key` takes the
old keys of exactly this host and port out of known_hosts (a backup first,
then a new file put in place in one rename) and adds the new key the way a
first trust does. A question without the mark - a script's ``lambda e:
True``, the headless MCP server's none - is never asked: the connect fails.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import stat
import tempfile
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from core.i18n import tr
from core.posix_compat import fchmod_private

if TYPE_CHECKING:
    import paramiko

log = logging.getLogger(__name__)

#: The answer that replaces the old key; anything else keeps it. A string,
#: so no ``True`` of a callback written for unknown keys can mean it.
REPLACE_HOST_KEY = "replace-changed-host-key"

_MARK = "asks_about_changed_host_keys"


def asks_about_changed_host_keys(fn: Callable) -> Callable:
    """Mark *fn* (a host-key question) as one that shows a changed key
    for what it is and may answer :data:`REPLACE_HOST_KEY`."""
    setattr(fn, _MARK, True)
    return fn


def asks_about_changed(callback: object) -> bool:
    """True when *callback* carries the mark (a bound method: its function's)."""
    return callback is not None and getattr(callback, _MARK, False) is True


def is_changed_host_key(exc: object) -> bool:
    """True for the question about a changed key (HostKeyMismatchError)."""
    return getattr(exc, "changed_host_key", False) is True


def fingerprint_sha256(key: paramiko.PKey) -> str:
    """The SHA256 fingerprint of *key*, base64 without padding (OpenSSH
    prints it after ``SHA256:``)."""
    return base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode("ascii").rstrip("=")


@dataclass(frozen=True)
class StoredHostKey:
    """One known_hosts line that trusts a key for the host."""

    path: str
    line: int  #: 1-based
    key_type: str
    fingerprint: str  #: base64, as :func:`fingerprint_sha256`
    blob: bytes  #: the key itself (never shown)


class KnownHostsWriteRefused(OSError):
    """known_hosts was not changed (read-only, changed meanwhile, ...);
    the text is written for the user."""


def _name_matches(name: str, aliases: Sequence[str]) -> bool:
    """*name* (one host name field of a line, plain or ``|1|`` hashed) is
    one of *aliases* - as OpenSSH compares them: plain names without
    regard to case, hashed ones by their HMAC."""
    if name.startswith("|1|"):
        import paramiko

        for alias in aliases:
            try:
                hashed = paramiko.HostKeys.hash_host(alias, name)
            except Exception:  # noqa: BLE001 - a broken salt matches nothing
                return False
            if hmac.compare_digest(hashed.encode(), name.encode()):
                return True
        return False
    return name.lower() in {alias.lower() for alias in aliases}


def _split(raw: bytes) -> tuple[str, str, str] | None:
    """(leading space, host field, rest) of a key line; None for a blank
    line, a comment or a marker line (``@revoked``, ``@cert-authority``)."""
    text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
    stripped = text.lstrip()
    if not stripped or stripped.startswith("#") or stripped.startswith("@"):
        return None
    field = stripped.split(None, 1)[0]
    lead = text[: len(text) - len(stripped)]
    return lead, field, stripped[len(field):]


def _parse_key(text: str, lineno: int):
    import paramiko

    try:
        entry = paramiko.hostkeys.HostKeyEntry.from_line(text, lineno)
    except Exception:  # noqa: BLE001 - as core.ssh_client.KnownHosts: skipped
        return None
    if entry is None or entry.key is None:
        return None
    return entry


def _revoked(lines: Iterable[bytes]) -> set[bytes]:
    found: set[bytes] = set()
    for lineno, raw in enumerate(lines, 1):
        text = raw.decode("utf-8", errors="replace").strip()
        if not text.startswith("@revoked"):
            continue
        entry = _parse_key(text.partition(" ")[2].strip(), lineno)
        if entry is not None:
            found.add(entry.key.asbytes())
    return found


def _lines(data: bytes) -> list[bytes]:
    # (bytes.splitlines: \n, \r\n and \r, the line numbers KnownHosts.load counts)
    return data.splitlines(keepends=True)


def _host_lines(lines: list[bytes], aliases: Sequence[str], path: str) -> list[StoredHostKey]:
    revoked = _revoked(lines)
    found: list[StoredHostKey] = []
    for lineno, raw in enumerate(lines, 1):
        parts = _split(raw)
        if parts is None:
            continue
        _lead, field, _rest = parts
        if not any(_name_matches(name, aliases) for name in field.split(",")):
            continue
        entry = _parse_key((field + parts[2]).strip(), lineno)
        if entry is None or entry.key.asbytes() in revoked:
            continue  # not trusted by core.ssh_client.KnownHosts either
        found.append(StoredHostKey(path, lineno, entry.key.get_name(),
                                   fingerprint_sha256(entry.key), entry.key.asbytes()))
    return found


def stored_host_keys(path: Path, aliases: Sequence[str]) -> list[StoredHostKey]:
    """Every trusted key line of known_hosts at *path* for *aliases*
    (one host and port); empty when the file cannot be read."""
    try:
        data = Path(path).read_bytes()
    except OSError:
        return []
    return _host_lines(_lines(data), aliases, str(path))


def old_host_keys(stored: Sequence[StoredHostKey], new_key: paramiko.PKey) -> list[StoredHostKey]:
    """The stored keys *new_key* replaces: those of its type that differ
    from it; when known_hosts holds none of its type, every stored key of
    the host (the server was offered those types first and showed none of
    them, core.ssh_client.prefer_host_key_algorithms). Keys of other
    types stay while one of the new key's type is on record."""
    blob = new_key.asbytes()
    same_type = [k for k in stored if k.key_type == new_key.get_name()]
    candidates = same_type or list(stored)
    return [k for k in candidates if k.blob != blob]


def _writable(path: Path, st: os.stat_result) -> bool:
    """Writable, and not made read-only by its owner (root may write to
    anything; a file without any write bit was meant to stay as it is)."""
    return (
        os.access(path, os.W_OK)
        and bool(stat.S_IMODE(st.st_mode) & 0o222)
        and os.access(path.parent, os.W_OK | os.X_OK)
    )




def _backup(real: Path, data: bytes, st: os.stat_result) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for n in range(100):
        name = f"{real.name}.axross-bak-{stamp}" + (f"-{n}" if n else "")
        target = real.with_name(name)
        try:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.chown(target, st.st_uid, st.st_gid)
            except OSError:
                pass  # ours, 0600: still private
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        return target
    raise FileExistsError(str(real) + ".axross-bak-*")


def replace_known_host_key(
    path: Path,
    aliases: Sequence[str],
    new_key: paramiko.PKey,
    shown: Sequence[StoredHostKey],
) -> Path:
    """Take the old keys of *aliases* (one host and port) out of known_hosts
    at *path* and add *new_key*; the backup's path is returned.

    Only the lines :func:`old_host_keys` names are touched, and only when
    they are still exactly the ones the user was *shown*; a line that also
    names other hosts keeps them. The new key is added at the end as a
    first trust adds it (hashed when the file hashes its host names). The
    file is written to a temporary file beside it, with its mode and owner,
    and renamed over it after a backup; a symlink is followed. When any of
    that fails, nothing has changed and KnownHostsWriteRefused says why.
    """
    path = Path(path)
    real = Path(os.path.realpath(path))
    try:
        st = os.stat(real)
        data = real.read_bytes()
    except OSError as exc:
        raise KnownHostsWriteRefused(
            tr("known_hosts was not changed: {path} cannot be read ({reason}).").format(
                path=path, reason=exc.strerror or exc)) from exc
    if not _writable(real, st):
        raise KnownHostsWriteRefused(
            tr("known_hosts was not changed: {path} is read-only. Make it writable and try "
               "again, or remove the old key by hand (ssh-keygen -R).").format(path=path))
    lines = _lines(data)
    old = old_host_keys(_host_lines(lines, aliases, str(path)), new_key)
    if not old or {(k.line, k.blob) for k in old} != {(k.line, k.blob) for k in shown}:
        raise KnownHostsWriteRefused(
            tr("known_hosts was not changed: {path} changed since the question was asked. "
               "Connect again to see what it holds now.").format(path=path))

    out: list[bytes] = list(lines)
    for key in old:
        raw = lines[key.line - 1]
        lead, field, rest = _split(raw)
        keep = [name for name in field.split(",") if not _name_matches(name, aliases)]
        ending = raw[len(raw.rstrip(b"\r\n")):]
        # A line that also names other hosts keeps them (and the key for them).
        out[key.line - 1] = (lead + ",".join(keep) + rest).encode("utf-8") + ending if keep else b""
    body = b"".join(out)
    blob = new_key.asbytes()
    if not any(k.blob == blob for k in _host_lines(_lines(body), aliases, str(path))):
        # As a first trust adds it (core.ssh_client.append_known_host).
        hashes = any(
            (parts := _split(raw)) is not None and parts[1].startswith("|1|") for raw in lines
        )
        import paramiko

        name = paramiko.HostKeys.hash_host(aliases[0]) if hashes else aliases[0]
        if body and not body.endswith(b"\n"):
            body += b"\n"
        body += f"{name} {new_key.get_name()} {new_key.get_base64()}\n".encode()

    tmp: Path | None = None
    backup: Path | None = None
    try:
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=f".{real.name}.axross-", dir=real.parent)
            tmp = Path(tmp_name)
            with os.fdopen(fd, "wb") as fh:
                fh.write(body)
                fh.flush()
                fchmod_private(fh.fileno(), stat.S_IMODE(st.st_mode))  # (Windows: none)
                mine = os.fstat(fh.fileno())
                if (mine.st_uid, mine.st_gid) != (st.st_uid, st.st_gid):
                    os.fchown(fh.fileno(), st.st_uid, st.st_gid)
                os.fsync(fh.fileno())
            backup = _backup(real, data, st)
            now = os.stat(real)
            if (now.st_ino, now.st_size, now.st_mtime_ns) != (
                    st.st_ino, st.st_size, st.st_mtime_ns):
                raise KnownHostsWriteRefused(
                    tr("known_hosts was not changed: {path} changed while it was being "
                       "written. Connect again.").format(path=path))
            os.replace(tmp, real)
            tmp = None
        except KnownHostsWriteRefused:
            raise
        except OSError as exc:
            raise KnownHostsWriteRefused(
                tr("known_hosts was not changed: {path} could not be written "
                   "({reason}).").format(path=path, reason=exc.strerror or exc)) from exc
    except BaseException:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
            if backup is not None:
                backup.unlink(missing_ok=True)
        raise
    try:
        dir_fd = os.open(real.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass
    log.debug("known_hosts backup: %s", backup)
    return backup
