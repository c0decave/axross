"""Optional MCP capability groups (``--mcp-tools GROUP[,GROUP...]``).

The MCP server (:mod:`core.mcp_server`) always serves the file tools. Every
other axross feature an LLM may drive is a *capability group* the operator
switches on at start:

``--mcp-tools metadata,packer`` or ``AXROSS_MCP_TOOLS=metadata,packer``;
``all`` means every general group - every group but the device ones of
:data:`OPT_IN_GROUPS` (adb), which come only by name (``all,adb``). No flag
keeps the plain file tools exactly as before.

Safety layering, on top of every guard of the base server:

* A group's mutating tools are registered only with ``--mcp-write`` (which
  itself needs ``--mcp-root``); its read-only tools work without it.
* Local paths go through the same root confinement as the file tools, and
  everything written (archives, extracted folders, decrypted files, metadata
  exports, cleaned copies) lands under the root under a fresh name - nothing
  is overwritten.
* Mutating tools leave attempt / ok / refused lines on the
  ``core.mcp_server.audit`` logger (paths, names, sizes - never payloads,
  passphrases or passwords).
* Long operations report MCP progress, poll cancellation and run under
  ``tasks/start``.

The builders below get a :class:`GroupEnv` from
:func:`core.mcp_server._build_tools` - the same backend resolution, root
confinement and audit helpers the file tools use - and return
:class:`core.mcp_server._Tool` records.
"""

from __future__ import annotations

import contextvars
import io
import logging
import os
import posixpath
import re
import sys
import threading
import weakref
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass
from typing import Any

from core import mcp_names as N
from core import mcp_terms as T
from core.server_ops import ShortCopy

log = logging.getLogger(__name__)

#: Every capability group, in documentation order. ``all`` is not a group
#: but the name for all of them.
GROUPS: tuple[str, ...] = (
    "metadata",
    "duplicates",
    "archive",
    "crypto",
    "index",
    "filetype",
    "transfer",
    "remote",
    "adb",
    "exec",
    "agent",
    "extensions",
)
ALL = "all"
#: Groups for one kind of device, not for files: ``all`` leaves them out
#: (0.15.184) - they come only by name, e.g. ``--mcp-tools all,adb``. An
#: agent of a file manager gets the file tools; one that drives a phone
#: asks for the phone's.
OPT_IN_GROUPS: frozenset[str] = frozenset({"adb"})
#: What ``all`` means: :data:`GROUPS` without :data:`OPT_IN_GROUPS`.
ALL_GROUPS: tuple[str, ...] = tuple(g for g in GROUPS if g not in OPT_IN_GROUPS)
#: Former group names (up to 0.15.182) -> the group that holds their tools now.
GROUP_ALIASES = N.GROUP_ALIASES
#: Environment variable equivalent of ``--mcp-tools``; merged with the flag.
ENV_VAR = "AXROSS_MCP_TOOLS"

#: One line per group for ``--help``, the manifest and the docs.
GROUP_DESCRIPTIONS: dict[str, str] = {
    "metadata": "Show and export file metadata (EXIF/XMP/IPTC, Office, PDF, media tags); "
    "remove it (mutating, writes a cleaned copy).",
    "duplicates": "Duplicate Finder: scan a folder into the duplicate index, list scans and "
    "duplicate groups; dedupe to the axross trash (mutating, dry run by default), list the "
    "trash and restore from it (mutating).",
    "archive": "List archive formats and an archive's members; create zip / tar.* / 7z / "
    "single-file compression archives, 7z optionally AES-256 encrypted, and extract one into "
    "a fresh folder (both mutating). The former group name packer still works.",
    "crypto": "Encrypt a file into the axross .axenc format and decrypt it again (mutating).",
    "index": "Build or refresh the offline metadata index that the search tool reads.",
    "filetype": "Identify files by content (magic bytes), flag extension mismatches.",
    "transfer": "Copy or move files and folders between backends, optionally resumable "
    "(mutating).",
    "remote": "List saved connection profiles (no secrets), open one as an extra backend "
    "that every tool can address with its backend argument, close it again.",
    "adb": "Android devices opened as ADB profiles (needs the remote group): identity, "
    "properties, battery, apps and their permissions, running apps, the log, a screenshot, "
    "SMS; start, stop, install, uninstall, back up apps, grant and revoke permissions, "
    "reboot, write an SMS into the store, prepare one for sending, AT commands to the modem "
    "(mutating; refused on production profiles and in the paranoid security mode).",
    "agent": "Hand a task to the user's own LLM (the active profile of the axross GUI): it "
    "works with the read-only tools inside the MCP root and answers; it can change nothing.",
    "exec": "Run commands and scripts on remote hosts over SSH, SCP, Telnet, rsh, ADB, "
    "WinRM (PowerShell) and Cisco (show commands only); only with --mcp-allow-exec "
    "(mutating), refused in the paranoid security mode and on production profiles.",
    "extensions": "List installed extensions and whether they are enabled (read-only: "
    "extensions are GUI plugins).",
}


class GroupError(ValueError):
    """An ``--mcp-tools`` / ``AXROSS_MCP_TOOLS`` value names no known group."""


#: Most findings one scan_watermarks call returns (the result limit is 16 MiB).
WATERMARK_MAX_FINDINGS = 5000


def _valid_names() -> str:
    return ", ".join((ALL, *GROUPS))


def _split(values: Iterable[str]) -> list[str]:
    names: list[str] = []
    for value in values:
        for part in str(value).split(","):
            name = part.strip().lower()
            if name:
                names.append(name)
    return names


def _resolve(names: list[str]) -> frozenset[str]:
    names = [GROUP_ALIASES.get(n, n) for n in names]
    unknown = [n for n in names if n != ALL and n not in GROUPS]
    if unknown:
        listed = ", ".join(repr(n) for n in unknown)
        raise GroupError(f"unknown MCP tool group {listed}; valid groups: {_valid_names()}")
    if ALL in names:
        return frozenset(ALL_GROUPS) | frozenset(n for n in names if n != ALL)
    return frozenset(names)


def parse_groups(values: Iterable[str] | None) -> frozenset[str]:
    """Groups named by the ``--mcp-tools`` values (each may be comma-separated).

    ``None`` or no values means no group. A flag that was given but names
    nothing (``--mcp-tools ","``) is an error, like an unknown group.
    """
    values = list(values or [])
    if not values:
        return frozenset()
    names = _split(values)
    if not names:
        raise GroupError(f"--mcp-tools needs at least one group; valid groups: {_valid_names()}")
    return _resolve(names)


def groups_from(values: Iterable[str] | None, *, env_value: str | None) -> frozenset[str]:
    """The flag's groups merged with ``AXROSS_MCP_TOOLS``. An unset or blank
    environment value adds nothing."""
    groups = parse_groups(values)
    if env_value and env_value.strip():
        groups = groups | _resolve(_split([env_value]))
    return groups


def check_groups(groups: Iterable[str]) -> frozenset[str]:
    """Validate an already-split collection of group names (library callers)."""
    return _resolve([str(g).strip().lower() for g in groups])


# ---------------------------------------------------------------------------
# Shared plumbing
# ---------------------------------------------------------------------------


@dataclass
class GroupEnv:
    """What a group builder gets from :func:`core.mcp_server._build_tools`."""

    default_backend: Any
    #: ``resolve_backend(args)`` - the backend a call addresses.
    resolve_backend: Callable[[dict], Any]
    #: ``scope_path(path, backend)`` - read confinement (the root, locally).
    scope_path: Callable[[str, Any], str]
    #: ``write_path(path, backend)`` - confinement of what a tool writes.
    write_path: Callable[[str, Any], str]
    #: ``entry_path(path, backend)`` - confinement of an entry that is itself
    #: removed or moved (a symlink there is acted on, not its target).
    entry_path: Callable[[str, Any], str]
    #: ``refuse_root(path, backend, operation)`` - no mutation of the root itself.
    refuse_root: Callable[[str, Any, str], None]
    #: The metadata-index id the search tool reads for a backend.
    index_backend_id: Callable[[Any], str]
    #: ``audit(tool, outcome, **fields)`` on core.mcp_server.audit.
    audit: Callable[..., None]
    root: str | None
    allow_write: bool
    #: ``backend_by_id(id)`` - strict lookup ("local" is the default backend).
    backend_by_id: Callable[[Any], Any] | None = None
    #: The ``remote`` group's registry of opened profiles (None without it).
    remote: RemoteRegistry | None = None
    #: ``--mcp-allow-exec`` (and the security mode allows it).
    allow_exec: bool = False
    #: ``all_backends()`` - every addressable backend by id.
    all_backends: Callable[[], dict] | None = None
    #: The groups this server offers (``--mcp-tools``).
    groups: frozenset = frozenset()
    #: ``refuse_moved_links(src, dst, backend)`` - a move that re-points a
    #: relative symlink out of the root or at a protected place is refused.
    refuse_moved_links: Callable[[str, str, Any], None] | None = None
    #: ``entry_checker(backend)`` -> ``check(path)``: :attr:`entry_path` for
    #: the many new entries of ONE call (an archive's members), with the
    #: protected places resolved once. None: entry_path per path.
    entry_checker: Callable[[Any], Callable[[str], str]] | None = None
    #: The folders the tools read (the root and the extra ones): granted for
    #: the read side's default-deny (core.protected_places.secret_checker).
    read_roots: tuple = ()


def _entry_checker(env: GroupEnv, backend) -> Callable[[str], str]:
    """``check(path)`` confining each new entry of one tool call."""
    if env.entry_checker is not None:
        return env.entry_checker(backend)
    return lambda path: env.entry_path(path, backend)


def _tool(
    name,
    description,
    properties,
    handler,
    *,
    group,
    required=(),
    write=False,
    timeout_class="quick",
    accepts_backend=True,
):
    """A _Tool with a strict object schema (unknown arguments are refused)."""
    from core.mcp_server import _Tool

    schema: dict = {
        "type": "object",
        "properties": properties,
        "additionalProperties": False,
    }
    if required:
        schema["required"] = list(required)
    return _Tool(
        name=name,
        description=description,
        schema=schema,
        handler=handler,
        write=write,
        timeout_class=timeout_class,
        group=group,
        accepts_backend=accepts_backend,
    )


def _path_prop(text: str) -> dict:
    return {"type": "string", "minLength": 1, "description": text}


def _int_prop(text: str, *, minimum: int, maximum: int, default: int) -> dict:
    return {
        "type": "integer",
        "minimum": minimum,
        "maximum": maximum,
        "default": default,
        "description": text,
    }


def _bool_prop(text: str, *, default: bool) -> dict:
    return {"type": "boolean", "default": default, "description": text}


def _str_arg(args: dict, key: str) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{key} must be a non-empty string")
    if "\x00" in value:
        raise ValueError(f"{key} contains a NUL byte")
    return value


def _int_arg(args: dict, key: str, default: int, minimum: int, maximum: int) -> int:
    value = args.get(key, default)
    if value is None:
        value = default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{key} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"{key} must be between {minimum} and {maximum}, got {value}")
    return value


def _bool_arg(args: dict, key: str, default: bool) -> bool:
    value = args.get(key, default)
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ValueError(f"{key} must be true or false")
    return value


def _cancel_event(ctx) -> threading.Event:
    """The call's cancel event (a fresh one for direct handler calls)."""
    return ctx.cancel_event if ctx.cancel_event is not None else threading.Event()


def _is_dir(backend, path: str) -> bool:
    try:
        return bool(backend.is_dir(path))
    except OSError:
        return False


def _is_local(backend) -> bool:
    from core.local_fs import LocalFS

    return isinstance(backend, LocalFS)


def _confined(env: GroupEnv, backend, path: str) -> str | None:
    """*path* after read confinement, or None when it leaves the root (a
    walk then skips it instead of failing the whole call)."""
    try:
        return env.scope_path(path, backend)
    except (PermissionError, ValueError):
        return None


def _secret_refuser(env: GroupEnv, backend) -> Callable[[str], bool]:
    """``refuse(path)``: true for an entry below a confined folder that the
    tools must not read - a secret (core.protected_places: an SSH key, a
    token) unless the operator allowed secret reads. The secret places are
    resolved once per call; only a path among them goes through the full
    read confinement (:func:`_confined`), which decides."""
    if not _is_local(backend):
        return lambda path: False  # no secret places on a remote backend
    from core import protected_places

    check = protected_places.secret_checker(granted=env.read_roots)
    return lambda path: check(path) is not None and _confined(env, backend, path) is None


class _ConfinedListing:
    """*backend* with ``list_dir`` leaving out every secret entry
    (:func:`_secret_refuser`): for a walk in another module (core.cas)
    whose files are read."""

    def __init__(self, env: GroupEnv, backend) -> None:
        self._backend = backend
        self._refuse = _secret_refuser(env, backend)
        #: Folders whose listing failed (the walk goes on without them).
        self.failed: list[str] = []

    def __getattr__(self, name):
        return getattr(self._backend, name)

    def list_dir(self, path: str):
        try:
            listed = self._backend.list_dir(path)
        except OSError:
            self.failed.append(path)
            raise
        return [
            child
            for child in listed
            if getattr(child, "name", "") in ("", ".", "..")
            or not self._refuse(self._backend.join(path, child.name))
        ]


def _removable(path: str, backend, env: GroupEnv, *, entry: bool = True) -> bool:
    """Whether a tool walking a folder may change *path* in it: confined for
    writing (*entry*: removed or moved as an entry) - a read-only extra
    folder below the folder the call names stays untouched."""
    try:
        (env.entry_path if entry else env.write_path)(path, backend)
    except (PermissionError, ValueError):
        return False
    return True


def _split_name(name: str) -> tuple[str, str]:
    """``report.json`` -> (``report``, ``.json``); a dot file has no suffix."""
    stem, ext = posixpath.splitext(name)
    if not stem:
        return name, ""
    return stem, ext


def _free_name(stem: str, ext: str, n: int) -> str:
    """The packer's naming: ``stem.ext``, then ``stem (2).ext``, …"""
    return f"{stem}{ext}" if n == 1 else f"{stem} ({n}){ext}"


def _write_into(fh, data) -> None:
    """*data* (bytes, or a callable that writes into the handle) into *fh*."""
    if callable(data):
        data(fh)
    else:
        fh.write(data)


def _place_new(env: GroupEnv, backend, path: str, data, *, ext: str | None = None) -> str:
    """Write *data* to *path*, or to ``stem (2).ext``, ``stem (3).ext`` …
    when the name is taken - never over an existing file. Every candidate
    is confined like *path*. *ext* overrides the suffix split (``.axenc``
    for ``a.txt.axenc``). *data* is bytes or a callable ``write(fh)`` that
    streams into the new file. Returns the path used.

    The content is written under a temporary name beside the target
    (``.<name>.axross-part-<pid>-<random>``, mode 0600, recorded by
    core.partials) and renamed to the free name only when it is complete -
    without replacing anything. A process killed mid-write (a decrypt cut
    at 0.9 s) left a truncated file under the final name, indistinguishable
    from a whole one; now it leaves a temporary file, removed when it fails
    and swept at the next start when the process was killed."""
    from core import partials

    folder = backend.parent(path)
    name = posixpath.basename(path.replace("\\", "/").rstrip("/"))
    if ext is not None and name.endswith(ext) and len(name) > len(ext):
        stem = name[: -len(ext)]
    else:
        stem, ext = _split_name(name)
    import secrets

    tmp = env.entry_path(backend.join(
        folder, f".{name[:80]}.axross-part-{os.getpid()}-{secrets.token_hex(4)}"), backend)
    local = _is_local(backend)
    record = partials.track(tmp) if local else None
    try:
        if hasattr(backend, "create_new"):
            # core.confined_fs: created beneath the root's descriptor - a
            # folder of the path swapped for a symlink meanwhile is refused.
            with backend.create_new(tmp, 0o600) as fh:
                _write_into(fh, data)
        elif local:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(os.open(tmp, flags, 0o600), "wb") as fh:
                _write_into(fh, data)
        else:
            with backend.open_write(tmp) as fh:
                _write_into(fh, data)
        for n in range(1, 10_000):
            # A new entry: checked as one (a missing folder that would hold
            # a protected place is refused, not only the places themselves).
            candidate = env.entry_path(backend.join(folder, _free_name(stem, ext, n)), backend)
            try:
                if hasattr(backend, "rename_no_replace"):
                    backend.rename_no_replace(tmp, candidate)
                elif local:
                    os.link(tmp, candidate)  # fails when the name is taken
                    os.unlink(tmp)
                else:
                    if backend.exists(candidate):
                        continue
                    backend.rename(tmp, candidate)
            except FileExistsError:
                continue
            partials.done(record)
            return candidate
        raise OSError(f"no free name for {path}")
    except BaseException:
        _remove_quietly(backend, tmp)
        partials.done(record)
        raise


def _remove_quietly(backend, path: str) -> None:
    try:
        backend.remove(path)
    except Exception as exc:  # noqa: BLE001 - clean-up is best effort
        log.debug("could not remove the partial %s: %s", path, exc)


def _audited(
    env: GroupEnv,
    tool: str,
    fields: dict,
    work: Callable[[], Any],
    ok_fields: Callable[[Any], dict],
):
    """Run *work* between an attempt line and an ok / refused audit line."""
    env.audit(tool, "attempt", **fields)
    try:
        result = work()
    except BaseException as exc:
        env.audit(tool, "refused", **fields, error=type(exc).__name__)
        raise
    env.audit(tool, "ok", **ok_fields(result))
    return result


# ---------------------------------------------------------------------------
# metadata
# ---------------------------------------------------------------------------

_MAX_METADATA_FILES = 2000


def _metadata_targets(
    env: GroupEnv, backend, folder: str, recursive: bool, max_files: int, cancel
) -> tuple[list[str], bool]:
    """Supported files under *folder* (confined), and whether the cap cut."""
    from core import metadata_tools as MT

    scan = MT.collect_targets(
        backend, folder, recursive=recursive, max_items=max_files + 1, cancel=cancel
    )
    paths = [p for p in (_confined(env, backend, i.path) for i in scan.items) if p]
    # A folder that could not be listed (a remote over its listing cap)
    # makes the result incomplete, not empty.
    truncated = bool(scan.truncated) or bool(scan.unreadable) or len(paths) > max_files
    return paths[:max_files], truncated


def _build_metadata(env: GroupEnv) -> list:
    from core import metadata_tools as MT

    def _scope_args(args):
        backend = env.resolve_backend(args)
        path = env.scope_path(_str_arg(args, "path"), backend)
        recursive = _bool_arg(args, "recursive", False)
        max_files = _int_arg(args, "max_files", 200, 1, _MAX_METADATA_FILES)
        return backend, path, recursive, max_files

    def _reports(backend, path, recursive, max_files, ctx):
        if not _is_dir(backend, path):
            return [MT.read_metadata(backend, path, cancel=ctx.cancel_event)], False, False
        cancel = _cancel_event(ctx)
        targets, truncated = _metadata_targets(env, backend, path, recursive, max_files, cancel)
        reports = []
        for n, target in enumerate(targets, start=1):
            ctx.check_cancel()
            reports.append(MT.read_metadata(backend, target, cancel=cancel))
            ctx.progress(float(n), float(len(targets)), f"metadata {n}/{len(targets)}")
        ctx.check_cancel()
        return reports, truncated, True

    def _read(args, ctx):
        backend, path, recursive, max_files = _scope_args(args)
        reports, truncated, is_dir = _reports(backend, path, recursive, max_files, ctx)
        return {
            "path": path,
            "is_dir": is_dir,
            "files": [r.to_dict() for r in reports],
            "truncated": truncated,
        }

    def _export_text(args, ctx):
        backend, path, recursive, max_files = _scope_args(args)
        fmt = args.get("format", "json") or "json"
        if fmt not in MT.EXPORT_FORMATS:
            raise ValueError(f"format must be one of {list(MT.EXPORT_FORMATS)}")
        reports, truncated, _ = _reports(backend, path, recursive, max_files, ctx)
        return path, fmt, MT.export_reports(reports, fmt), len(reports), truncated

    def _export(args, ctx):
        if args.get("out") is not None:
            return _export_file(args, ctx)
        path, fmt, text, count, truncated = _export_text(args, ctx)
        return {"path": path, "format": fmt, "files": count, "truncated": truncated, "text": text}

    def _export_file(args, ctx):
        out = _str_arg(args, "out")
        source = args.get("path")

        def work():
            backend = env.resolve_backend(args)
            target = env.write_path(out, backend)
            path, fmt, text, count, truncated = _export_text(args, ctx)
            data = text.encode("utf-8")
            written = _place_new(env, backend, target, data)
            return {
                "path": path,
                "out": written,
                "format": fmt,
                "files": count,
                "truncated": truncated,
                "size": len(data),
            }

        return _audited(
            env,
            "metadata_export",
            {"path": source, "out": out},
            work,
            lambda r: {"path": source, "out": r["out"], "size": r["size"]},
        )

    def _remove(args, ctx):
        source = args.get("path")

        def work():
            backend, path, recursive, max_files = _scope_args(args)
            env.write_path(path, backend)
            cancel = _cancel_event(ctx)
            if _is_dir(backend, path):
                targets, truncated = _metadata_targets(
                    env, backend, path, recursive, max_files, cancel
                )
                # The cleaned copy is written next to each file: none in a
                # read-only folder below *path*.
                skipped = [t for t in targets if not _removable(t, backend, env, entry=False)]
                targets = [t for t in targets if t not in skipped]
            else:
                if not backend.exists(path):
                    raise FileNotFoundError(f"no such file: {path}")
                targets, truncated, skipped = [path], False, []
            batch = MT.remove_many(
                backend,
                targets,
                mode=MT.MODE_COPY,
                cancel=cancel,
                progress=lambda done, total, p: ctx.progress(float(done), float(total), p),
                source=path,
            )
            ctx.check_cancel()
            # Over MCP every result is a copy: the per-result mode and the
            # in-place trash_id would always be "copy" and "".
            results = [{k: v for k, v in r.to_dict().items() if k not in ("mode", "trash_id")}
                       for r in batch.results]
            results += [{"path": s, "status": "skipped", "output": "", "removed": 0,
                         "error": "", "sha256": "", "note": "in a read-only folder"}
                        for s in skipped]
            return {
                "path": path,
                "mode": MT.MODE_COPY,
                "results": results,
                "truncated": truncated,
            }

        def ok(result):
            cleaned = sum(1 for r in result["results"] if r["status"] == MT.CLEANED)
            return {"path": source, "files": len(result["results"]), "cleaned": cleaned}

        return _audited(env, "metadata_remove", {"path": source}, work, ok)

    common = {
        "path": _path_prop(
            "A file, or a folder whose supported files are read (absolute, or relative to "
            "the MCP root)."
        ),
        "recursive": _bool_prop(
            "For a folder: also take the files in its subfolders (false: the folder's own "
            "files only). Ignored for a file.",
            default=False,
        ),
        "max_files": _int_prop(
            "For a folder: take at most this many files; more sets truncated=true. Ignored for "
            "a file.",
            minimum=1,
            maximum=_MAX_METADATA_FILES,
            default=200,
        ),
    }
    fmt = {
        "type": "string",
        "enum": list(MT.EXPORT_FORMATS),
        "default": "json",
        "description": "Text format. json: {\"files\": [<read_metadata file report>, ...]}; "
        "csv: header path,kind,group,field,value,removable,error and one row per field, cells "
        "that would start a spreadsheet formula prefixed with '.",
    }

    def export_tool():
        """export_metadata: the text in the response; with --mcp-write also
        saved as a new file (out) - a write tool then, annotated as one."""
        props = {**common, "format": fmt}
        saved = ""
        if env.allow_write:
            props["out"] = _path_prop(
                "Save the text as this new file on path's backend instead of returning it "
                "(absolute, or relative to the MCP root); its folder must exist, a taken name "
                "gets ' (2)', ' (3)' ... ('meta (2).json'). Default: none, the text is returned."
            )
            saved = (
                " With out (served with --mcp-write): only adds; each call adds a new file "
                "(locally mode 0600)."
            )
        tool = _tool(
            "metadata_export",
            "Export the read_metadata data of a file or folder as one JSON or CSV text"
            + (", returned or saved as a new file" if env.allow_write else "")
            + ".\n"
            "Use when: you need the metadata as a document to quote, diff"
            + (" or keep next to the data" if env.allow_write else "")
            + ".\n"
            "Instead: read_metadata for structured fields.\n"
            "Behavior: "
            + ("without out it writes nothing" if env.allow_write else "read-only")
            + "; reads as read_metadata does. A returned text over 16 MiB fails"
            + ("; save a big folder's with out." if env.allow_write else ".")
            + saved
            + "\n"
            "Returns: {path, format, files (number of file reports), truncated, text}"
            + ("; with out {path, out (the file written), format, files, truncated, size "
               "(bytes)}." if env.allow_write else "."),
            props,
            _export,
            group="metadata",
            required=("path",),
            write=env.allow_write,
            timeout_class="stream",
        )
        if env.allow_write:
            tool.write_args = ("out",)
            tool.title = "Export file metadata"
            tool.annotations = {
                "title": tool.title,
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": False,
                "openWorldHint": False,
            }
        return tool

    def _watermarks(args, ctx):
        from core.watermark import worker as WW

        backend, path, recursive, max_files = _scope_args(args)
        cancel = _cancel_event(ctx)
        if _is_dir(backend, path):
            scan = WW.collect(backend, path, recursive=recursive, cancel=cancel.is_set,
                              max_items=max_files + 1)
            # Confined like the metadata tools: secrets and links out of the root stay out.
            targets = [p for p in (_confined(env, backend, i.path) for i in scan.items) if p]
            truncated = bool(scan.truncated) or bool(scan.unreadable) or len(targets) > max_files
            targets, is_dir = targets[:max_files], True
        else:
            if not backend.exists(path):
                raise FileNotFoundError(f"no such file: {path}")
            targets, truncated, is_dir = [path], False, False
        reports = []
        options = WW.default_options()
        # One call's findings stay well below the result limit (2000 files of
        # 500 findings each would not): once the budget is spent the rest is
        # not scanned (up to 60 s each for nothing) and the answer says truncated.
        budget = WATERMARK_MAX_FINDINGS
        for n, target in enumerate(targets, start=1):
            ctx.check_cancel()
            if budget <= 0:
                truncated = True
                break
            report = WW.scan_file(backend, target, options=options,
                                  cancel=cancel.is_set).to_dict()
            report.pop("extras", None)
            if len(report["findings"]) > budget:
                report["findings"] = report["findings"][:budget]
                report["truncated"] = truncated = True
            budget -= len(report["findings"])
            reports.append(report)
            ctx.progress(float(n), float(len(targets)), f"watermarks {n}/{len(targets)}")
        ctx.check_cancel()
        return {"path": path, "is_dir": is_dir, "truncated": truncated, "files": reports}

    return [
        _tool(
            "metadata_read",
            "Read the embedded metadata (EXIF, XMP, document properties, tags) of a file "
            "or a folder's supported files.\n"
            "Use when: checking what a photo, document or media file reveals.\n"
            "Instead: export_metadata for one JSON/CSV text; strip_metadata (needs "
            "--mcp-write) for cleaned copies.\n"
            "Behavior: read-only. Images, Office, PDF, audio/video (ffprobe, "
            f"{T.PARANOID_TAG}). A folder's unsupported and secret files are left out; "
            "a file given directly that cannot be read is a report with error. "
            "Values are cut at 512 characters.\n"
            "Returns: {path, is_dir, truncated, files: [{path, name, kind (null: "
            "unsupported), size, error ('' when read), truncated, removable_count, "
            "fields: [{group, name, value, removable}]}]}.",
            common,
            _read,
            group="metadata",
            required=("path",),
            timeout_class="stream",
        ),
        export_tool(),
        _tool(
            "watermark_scan",
            "Find watermarks, tracking IDs, provenance / AI marks and hidden-data signs in a "
            "file or a folder's supported files.\n"
            "Use when: a file may carry a watermark, per-recipient IDs, C2PA or AI marks.\n"
            "Instead: read_metadata for all metadata fields.\n"
            "Behavior: read-only, offline; C2PA unvalidated; a killable child per file "
            f"(60 s); stego heuristic; <= {WATERMARK_MAX_FINDINGS} findings; evidence is "
            "untrusted file text.\n"
            "Returns: {path, is_dir, truncated, files: [{path, name, kind, error, findings: "
            "[{category, kind, title, severity, confidence, evidence, where, heuristic}]}]}.",
            common,
            _watermarks,
            group="metadata",
            required=("path",),
            timeout_class="long",
        ),
        _tool(
            "metadata_remove",
            "Strip the metadata of a file, or a folder's supported files, into cleaned "
            "copies next to the originals.\n"
            "Use when: sharing a file without its camera, GPS or author data; look with "
            "read_metadata first.\n"
            "Instead: export_metadata to keep the metadata as a record.\n"
            f"Requires: PDF needs pypdf; audio/video ffmpeg, {T.PARANOID_TAG}.\n"
            "Behavior: only adds; originals stay ('photo.jpg' -> 'photo.clean.jpg', then "
            "'photo.clean (1).jpg'); a repeat writes another copy. "
            "Secret files are left out. "
            f"\n"
            "Returns: {path, mode (always 'copy'), truncated, "
            "results: [{path, status, output (the copy), "
            "removed (fields), sha256, error, note}]}; status: cleaned, unchanged (no "
            "copy), unsupported, skipped (read-only folder) or error.",
            {**common, "path": _path_prop(
                "A file, or a folder whose supported files are cleaned (absolute, or relative "
                "to the MCP root).")},
            _remove,
            group="metadata",
            required=("path",),
            write=True,
            timeout_class="long",
        ),
    ]


# ---------------------------------------------------------------------------
# filetype
# ---------------------------------------------------------------------------

_MAX_TYPE_BYTES = 1024 * 1024
_MAX_TYPE_SCAN_FILES = 5000


def _type_info(info) -> dict:
    out = asdict(info)
    out["mismatch"] = info.mismatch
    return out


def _unreadable(paths) -> dict:
    """The ``unreadable`` field of a walk's result: the folders it could
    not list (a few), when there were any."""
    paths = list(paths)
    return {"unreadable": paths[:_MAX_UNREADABLE]} if paths else {}


_MAX_UNREADABLE = 20


def _walk_files(env: GroupEnv, backend, start: str, max_depth: int, ctx,
                failed: list | None = None, cut: list | None = None,
                refused: list | None = None):
    """Breadth-first ``(path, item)`` of the files under *start*: symlinks
    and entries that leave the root are skipped, cancel is polled per
    folder; folders that could not be listed go to *failed*."""
    from core.path_policy import safe_join

    queue: list[tuple[str, int]] = [(start, 0)]
    while queue:
        ctx.check_cancel()
        folder, depth = queue.pop(0)
        try:
            children = sorted(backend.list_dir(folder), key=lambda c: getattr(c, "name", ""))
        except OSError:
            if failed is not None:
                failed.append(folder)
            continue
        for child in children:
            name = getattr(child, "name", "")
            if not name or name in (".", "..") or getattr(child, "is_link", False):
                continue
            try:
                full = safe_join(backend, folder, name)
            except ValueError:
                continue
            if _confined(env, backend, full) is None:
                if refused is not None and not getattr(child, "is_dir", False):
                    refused.append(full)  # a secret file (or one outside the root)
                continue
            if getattr(child, "is_dir", False):
                if depth < max_depth:
                    queue.append((full, depth + 1))
                elif cut is not None:
                    cut.append(full)  # max_depth: listed, not entered
                continue
            yield full, child


def _build_filetype(env: GroupEnv) -> list:
    from core import file_type as FT

    def _limits(args):
        return (
            _int_arg(args, "max_bytes", FT.DEFAULT_MAX_BYTES, 1, _MAX_TYPE_BYTES),
            _bool_arg(args, "use_file_command", True),
        )

    def _one(args, ctx):
        backend = env.resolve_backend(args)
        path = env.scope_path(_str_arg(args, "path"), backend)
        max_bytes, use_file = _limits(args)
        info = FT.identify(
            backend,
            path,
            max_bytes=max_bytes,
            cancel=ctx.cancel_event,
            use_file_command=use_file,
        )
        return _type_info(info)

    def _scan(args, ctx):
        backend = env.resolve_backend(args)
        start = env.scope_path(_str_arg(args, "path"), backend)
        max_bytes, use_file = _limits(args)
        max_depth = _int_arg(args, "subfolder_levels", 2, 0, 50)
        max_files = _int_arg(args, "max_files", 500, 1, _MAX_TYPE_SCAN_FILES)
        only_mismatch = _bool_arg(args, "mismatches_only", False)
        entries: list[dict] = []
        scanned = 0
        truncated = False
        failed: list[str] = []
        cut: list[str] = []
        refused: list[str] = []
        for full, _item in _walk_files(env, backend, start, max_depth, ctx, failed, cut,
                                       refused):
            if scanned >= max_files:
                truncated = True
                break
            ctx.check_cancel()
            info = FT.identify(
                backend,
                full,
                max_bytes=max_bytes,
                cancel=ctx.cancel_event,
                use_file_command=use_file,
            )
            scanned += 1
            ctx.progress(float(scanned), None, f"identified {full}")
            if only_mismatch and not info.mismatch:
                continue
            entries.append(_type_info(info))
        return {
            "path": start,
            "entries": entries,
            "files_scanned": scanned,
            # As walk: truncated - max_files or max_depth cut it; complete -
            # nothing cut and no folder left unread.
            "truncated": truncated or bool(cut),
            "complete": not (truncated or cut or failed or refused),
            # Folders it could not list, then files it may not read (secrets).
            **_unreadable(failed + refused),
        }

    limits = {
        "max_bytes": _int_prop(
            "Bytes read from the start of each file for the content check (64 KiB default, "
            "at most 1 MiB).",
            minimum=1,
            maximum=_MAX_TYPE_BYTES,
            default=FT.DEFAULT_MAX_BYTES,
        ),
        "use_file_command": _bool_prop(
            "Also run the file(1) command for its description (file_command); local regular "
            "files only, ignored on remote backends.",
            default=True,
        ),
    }
    return [
        _tool(
            "file_type",
            "Identify one file's real type from its content (magic bytes) and check the "
            "extension against it.\n"
            "Use when: an extension may lie, or encoding and line endings matter.\n"
            "Instead: scan_file_types for a folder; get_path_info for size and date.\n"
            "Behavior: read-only; reads at most max_bytes. An unreadable or missing file "
            "is a result (kind error); reading gives up after 15 s per file (kind "
            f"timeout). {T.SECRET_TAG}\n"
            "Returns: {path, name, kind, verdict (match|mismatch|unknown), mismatch, "
            "mime, extension, encoding, line_endings, engine, ...}; outputSchema "
            "describes each.",
            {
                "path": _path_prop(
                    "The file to identify (absolute, or relative to the MCP root)."
                ),
                **limits,
                "max_bytes": {**limits["max_bytes"], "description": "Bytes read from the "
                              "start of the file for the content check (64 KiB default, at "
                              "most 1 MiB)."},
            },
            _one,
            group="filetype",
            required=("path",),
            timeout_class="walk",  # above its 15 s per-file limit: that is a result
        ),
        _tool(
            "file_type_scan",
            "Identify the content type of every file under a folder and flag misleading "
            "extensions.\n"
            "Use when: auditing a folder for disguised files (mismatches_only=true).\n"
            "Instead: identify_file_type for one file; walk_tree for names only.\n"
            "Behavior: read-only, breadth-first, name order; symlinks are skipped. "
            "max_files, or a folder below subfolder_levels, sets truncated. "
            "Unlistable folders and secret files go to unreadable.\n"
            "Returns: {path, files_scanned, truncated, complete, unreadable (paths), "
            "entries: [identify_file_type records]}; mismatches_only lists "
            "verdict=mismatch only.",
            {
                "path": _path_prop(
                    "The folder to scan (absolute, or relative to the MCP root)."
                ),
                "subfolder_levels": _int_prop(
                    T.descend_text(),
                    minimum=0,
                    maximum=50,
                    default=2,
                ),
                "max_files": _int_prop(
                    "Stop after identifying this many files; more sets truncated=true.",
                    minimum=1,
                    maximum=_MAX_TYPE_SCAN_FILES,
                    default=500,
                ),
                "mismatches_only": _bool_prop(
                    "List only files whose content contradicts their extension.",
                    default=False,
                ),
                **limits,
            },
            _scan,
            group="filetype",
            required=("path",),
            timeout_class="stream",
        ),
    ]


# ---------------------------------------------------------------------------
# duplicates
# ---------------------------------------------------------------------------

_HASH_ALGORITHMS = ("md5", "sha1", "sha256", "sha512")
_MAX_GROUPS = 1000
_MAX_LISTED = 1000


def _cancelled():
    from core.mcp_server import CancelledError

    return CancelledError("request cancelled by client")


def _folder_arg(env: GroupEnv, backend, args: dict) -> str:
    """The ``path`` argument as a confined folder; the MCP root when it is
    omitted on the local backend."""
    raw = args.get("path")
    if raw is None:
        if backend is not env.default_backend or not env.root:
            raise ValueError("path is required for this backend")
        raw = env.root
    folder = env.scope_path(_str_arg({"path": raw}, "path"), backend)
    if not _is_dir(backend, folder):
        raise ValueError(f"path must be a folder: {folder}")
    return folder


def _iso(when) -> str | None:
    return when.isoformat() if when is not None else None


def _iso_seconds(seconds) -> str | None:
    """Unix seconds as the ISO 8601 the file tools give (modified)."""
    from datetime import datetime

    if seconds is None:
        return None
    try:
        return datetime.fromtimestamp(float(seconds)).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _build_duplicates(env: GroupEnv) -> list:
    from core import cas
    from core.redaction import redact_text

    def _algorithm(args, default):
        algo = args.get("algorithm", default)
        if algo is None:
            return None
        if algo not in _HASH_ALGORITHMS:
            raise ValueError(f"algorithm must be one of {list(_HASH_ALGORITHMS)}")
        return algo

    def _scan(args, ctx):
        backend = env.resolve_backend(args)
        folder = _folder_arg(env, backend, args)
        algo = _algorithm(args, "sha256")
        rehash = _bool_arg(args, "rehash", False)
        bid = cas.backend_id_for(backend)
        cap = _WalkCap(env, backend, args)

        def progress(scanned, indexed, p):
            cap.count(scanned)
            ctx.progress(float(scanned), None, f"{indexed} indexed - {p}")

        listing = _ConfinedListing(env, backend)
        count = cas.rebuild(
            # Hashing reads every file: a secret is not read (nor indexed).
            listing,
            folder,
            backend_id=bid,
            algorithm=algo,
            rehash=rehash,
            cancel=lambda: ctx.is_cancelled or cap.reached,
            progress=progress,
        )
        if ctx.is_cancelled:
            raise _cancelled()
        record = next(
            (
                s
                for s in cas.list_scans(None)
                if s.backend_id == bid and s.root == folder and s.algorithm == algo
            ),
            None,
        )
        return {
            "scan_id": record.scan_id if record else None,
            "root": folder,
            "backend_id": bid,
            "algorithm": algo,
            "files_indexed": count,
            "status": record.status if record else cas.SCAN_COMPLETE,
            "truncated": cap.reached,
            "complete": not cap.reached and not listing.failed,
            **_unreadable(listing.failed),
        }

    def _scans(args, ctx):
        backend = env.resolve_backend(args)
        max_scans = _int_arg(args, "max_scans", 100, 1, _MAX_LISTED)
        offset = _int_arg(args, "offset", 0, 0, 2**31 - 1)
        bid = cas.backend_id_for(backend)
        out = []
        for s in cas.list_scans(None):
            if s.scan_id == cas.EARLIER_SCANS or s.backend_id != bid:
                continue
            if _confined(env, backend, s.root) is None:
                continue
            out.append(
                {
                    "scan_id": s.scan_id,
                    "root": s.root,
                    "backend_id": s.backend_id,
                    "algorithm": s.algorithm,
                    "started_at": _iso(s.started_at),
                    "finished_at": _iso(s.finished_at),
                    "files_indexed": s.files_indexed,
                    "files_in_index": s.files_in_index,
                    "duplicate_groups": s.duplicate_groups,
                    "status": s.status,
                    "error": redact_text(s.error or ""),
                }
            )
        more = len(out) > offset + max_scans
        return {"scans": out[offset:offset + max_scans], "offset": offset, "truncated": more,
                "next_offset": offset + max_scans if more else None}

    def _trash_root(backend) -> str | None:
        """The trash the trash tools work on: the MCP root's own
        .axross-trash on the local disk (the one trash_duplicates fills;
        never a link leading elsewhere), the home's on a remote backend
        (None: core.trash's default)."""
        if not (env.root and _is_local(backend)):
            return None
        from core.trash import TRASH_DIRNAME

        trash_root = os.path.join(env.scope_path(env.root, backend), TRASH_DIRNAME)
        if os.path.islink(trash_root) or (os.path.lexists(trash_root)
                                          and not os.path.isdir(trash_root)):
            raise PermissionError(f"{trash_root} is not a folder of the root")
        return trash_root

    def _visible(backend, entry) -> bool:
        """An entry whose original place the tools may read: a trash shared
        with the GUI also holds files from outside the MCP root."""
        return bool(entry.original_path) and _confined(env, backend, entry.original_path) \
            is not None

    def _trash_entries(args, ctx):
        from core import trash as TR

        backend = env.resolve_backend(args)
        max_results = _int_arg(args, "max_results", 100, 1, _MAX_LISTED)
        offset = _int_arg(args, "offset", 0, 0, 2**31 - 1)
        trash_root = _trash_root(backend)
        entries = [e for e in TR.list_trash(backend, trash_root) if _visible(backend, e)]
        page = entries[offset:offset + max_results]
        more = len(entries) > offset + max_results
        return {
            "trash_root": trash_root or TR._resolve_root(backend, None),
            "entries": [{"trash_id": e.trash_id, "original_path": e.original_path,
                         "trashed_at": _iso(e.trashed_at), "size": e.size, "is_dir": e.is_dir,
                         "label": e.label} for e in page],
            "count": len(entries),
            "offset": offset,
            "truncated": more,
            "next_offset": offset + max_results if more else None,
        }

    def _trash_restore(args, ctx):
        trash_id = _str_arg(args, "trash_id")
        wanted = args.get("dst")

        def work():
            from core import trash as TR

            backend = env.resolve_backend(args)
            trash_root = _trash_root(backend)
            entry = next((e for e in TR.list_trash(backend, trash_root)
                          if e.trash_id == trash_id), None)
            if entry is None or not _visible(backend, entry):
                raise FileNotFoundError(f"restore_from_trash: trash entry not found: {trash_id}")
            target = wanted if wanted is not None else entry.original_path
            if not isinstance(target, str) or not target:
                raise ValueError("dst must be a non-empty path")
            # A new entry, checked as one: inside a writable root, outside
            # the protected places (core.trash checks those again).
            safe = env.entry_path(target, backend)
            env.refuse_root(safe, backend, "restore_from_trash")
            if backend.exists(safe):
                raise FileExistsError(f"restore_from_trash: target already exists: {safe}")
            placed = TR.restore(backend, trash_id, trash_root, target=safe)
            return {"trash_id": trash_id, "path": placed, "is_dir": entry.is_dir}

        return _audited(env, "trash_restore", {"trash_id": trash_id, "dst": wanted}, work,
                        lambda r: {"trash_id": trash_id, "path": r["path"]})

    def _groups(args, backend):
        """Duplicate groups inside the confined folder: every copy of a group
        lies inside it (rows elsewhere in the shared index never count)."""
        folder = _folder_arg(env, backend, args)
        algo = _algorithm(args, None)
        scan_id = args.get("scan_id")
        if scan_id is not None:
            scan_id = _int_arg(args, "scan_id", 0, 0, 2**31 - 1)
        bid = cas.backend_id_for(backend)
        raw = cas.duplicates(None, algo, scan_id=scan_id, folder=folder, backend_id=bid)
        groups = []
        for group in raw:
            kept = [e for e in group if _confined(env, backend, e.path) is not None]
            if len(kept) >= 2:
                groups.append(cas.order_by_survivor(kept))
        return folder, bid, groups

    def _list_groups(args, ctx):
        backend = env.resolve_backend(args)
        max_groups = _int_arg(args, "max_groups", 100, 1, _MAX_GROUPS)
        offset = _int_arg(args, "offset", 0, 0, 2**31 - 1)
        folder, _bid, groups = _groups(args, backend)
        out = []
        for group in groups[offset:offset + max_groups]:
            head = group[0]
            out.append(
                {
                    "algorithm": head.algorithm,
                    "value": head.value,
                    "size": head.size,
                    "copies": [
                        {
                            "path": e.path,
                            "size": e.size,
                            "mtime": e.mtime,
                            "modified": _iso_seconds(e.mtime),
                            "scan_id": e.scan_id,
                            "keep": n == 0,
                        }
                        for n, e in enumerate(group)
                    ],
                }
            )
        more = len(groups) > offset + max_groups
        return {"path": folder, "groups": out, "truncated": more,
                "next_offset": offset + max_groups if more else None}

    def _dedupe(args, ctx):
        dry_run = _bool_arg(args, "dry_run", True)
        source = args.get("path")

        def work():
            backend = env.resolve_backend(args)
            folder, bid, groups = _groups(args, backend)
            env.write_path(folder, backend)
            # A copy in a read-only folder inside *folder* is neither moved
            # to the trash nor counted on to stay.
            groups = [g for g in ([e for e in group if _removable(e.path, backend, env)]
                                  for group in groups) if len(g) > 1]
            trash_root = None
            if backend is env.default_backend and env.root:
                # axross's own trash: no tool writes there (core.protected_places),
                # core.trash does - into the root's, which must be the root's own
                # folder (not a link leading elsewhere).
                from core.trash import TRASH_DIRNAME

                trash_root = os.path.join(env.write_path(env.root, backend), TRASH_DIRNAME)
                if os.path.islink(trash_root) or (os.path.lexists(trash_root)
                                                  and not os.path.isdir(trash_root)):
                    raise PermissionError(f"{trash_root} is not a folder of the root")
            result = cas.dedupe(
                groups,
                {bid: backend},
                dry_run=dry_run,
                trash_root=trash_root,
                cancel=lambda: ctx.is_cancelled,
                progress=lambda handled, removed, p: ctx.progress(
                    float(handled), None, f"{removed} moved to the trash - {p}"
                ),
            )
            if ctx.is_cancelled:
                raise _cancelled()

            def paths(entries):
                return [e.path for e in entries][:_MAX_LISTED]

            def reasons(pairs):
                return [{"path": e.path, "reason": redact_text(str(r))} for e, r in pairs][
                    :_MAX_LISTED
                ]

            return {
                "path": folder,
                "dry_run": result.dry_run,
                "groups": result.groups,
                "undated_groups": result.undated_groups,
                "keep": paths(result.keep),
                "trash": paths(result.trash),
                "removed": paths(result.removed),
                "refused": reasons(result.refused),
                "failed": reasons(result.failed),
                "trash_root": trash_root,
            }

        def ok(r):
            return {
                "path": source,
                "dry_run": r["dry_run"],
                "removed": len(r["removed"]),
                "refused": len(r["refused"]),
                "failed": len(r["failed"]),
            }

        return _audited(
            env, "duplicates_dedupe", {"path": source, "dry_run": dry_run}, work, ok
        )

    folder = _path_prop(
        "The folder (absolute, or relative to the MCP root). Default on the local "
        "backend: the MCP root; other backends need it."
    )
    algo_any = {
        "type": "string",
        "enum": list(_HASH_ALGORITHMS),
        "description": "Only groups hashed with this algorithm; omit for every algorithm.",
    }
    scope = {
        "path": folder,
        "algorithm": algo_any,
        "scan_id": {
            "type": "integer",
            "minimum": 0,
            "maximum": 2**31 - 1,
            "description": "Only groups with at least one copy from this scan (a scan_id from "
            "list_duplicate_scans); 0 = rows from before scans were recorded. Omit for all scans.",
        },
    }
    copy_shape = "{path, size, mtime (Unix seconds), modified (ISO 8601), scan_id, keep}"
    return [
        _tool(
            "duplicates_scan",
            "Run a duplicate scan: hash every file under a folder into axross's duplicate "
            "index, which list_duplicate_groups reads.\n"
            "Use when: before list_duplicate_groups or trash_duplicates, or after "
            "changes.\n"
            "Instead: list_duplicate_scans for past scans; compute_file_checksum for one "
            "file.\n"
            "Behavior: writes index rows, never files. path must be a folder. Each run "
            "adds a scan record; a complete one drops files gone since the last. Symlinks, the axross trash and "
            "secret files are skipped; unchanged files are not hashed again unless "
            "rehash. Remote backends use their own checksum (ETag-only ones index "
            "nothing).\n"
            "Returns: {scan_id, root, backend_id, algorithm, files_indexed, status "
            "(complete|cancelled|failed), truncated (max_files), complete (no cap, no "
            "unreadable folder), unreadable (folder paths)}.",
            {
                "path": folder,
                "algorithm": {
                    "type": "string",
                    "enum": list(_HASH_ALGORITHMS),
                    "default": "sha256",
                    "description": "Hash algorithm asked of the backend; a remote backend may "
                    "answer with its own (e.g. md5), and the rows and the result carry the one "
                    "used.",
                },
                "rehash": _bool_prop(
                    "Hash every file again, even when size and mtime are unchanged.",
                    default=False,
                ),
                "max_files": _WalkCap.prop(),
            },
            _scan,
            group="duplicates",
            timeout_class="long",
        ),
        _tool(
            "duplicates_scans",
            "List past duplicate scans (scan history), newest first.\n"
            "Use when: choosing a scan_id, or checking that a scan finished.\n"
            "Instead: scan_duplicates to run one; list_duplicate_groups for the "
            "duplicates.\n"
            "Behavior: read-only; this backend's scans (local: inside the MCP root), paged "
            "with offset and max_scans.\n"
            "Returns: {scans: [{scan_id, root, backend_id, algorithm, started_at, "
            "finished_at (ISO 8601, null while running), files_indexed, files_in_index, "
            "duplicate_groups, status, error}], offset, truncated, next_offset (null: no "
            "further page)}.",
            {
                "max_scans": _int_prop("Return at most this many scans; more sets "
                                       "truncated=true.",
                                       minimum=1, maximum=_MAX_LISTED, default=100),
                "offset": _int_prop("Scans to skip, for the next page: the previous call's "
                                    "next_offset.", minimum=0, maximum=2**31 - 1, default=0),
            },
            _scans,
            group="duplicates",
        ),
        _tool(
            "duplicates_groups",
            "List groups of identical files from the duplicate index, every copy inside "
            "path.\n"
            "Use when: reviewing duplicates after scan_duplicates.\n"
            "Instead: trash_duplicates (needs --mcp-write) with dry_run for the trash "
            "plan.\n"
            "Behavior: read-only; the index as of the last scan, no file is read. Groups "
            "are ordered by algorithm, then hash value, so offset pages are stable; empty "
            "files never group. keep=true marks the oldest copy (no "
            "mtime: the shorter, then alphabetically first path), the one "
            "trash_duplicates keeps. Pages with offset and max_groups.\n"
            f"Returns: {{path, truncated, next_offset, groups: [{{algorithm, value, size, "
            f"copies: [{copy_shape}]}}]}}.",
            {
                **scope,
                "max_groups": _int_prop(
                    "Return at most this many groups; more sets truncated=true.",
                    minimum=1,
                    maximum=_MAX_GROUPS,
                    default=100,
                ),
                "offset": _int_prop(
                    "Groups to skip, for the next page: the previous offset + max_groups.",
                    minimum=0,
                    maximum=2**31 - 1,
                    default=0,
                ),
            },
            _list_groups,
            group="duplicates",
        ),
        _tool(
            "duplicates_dedupe",
            "Move all but one copy of each duplicate group under path to the restorable "
            "axross trash, keeping the oldest (keep=true in list_duplicate_groups).\n"
            "Use when: after list_duplicate_groups; run dry_run=true first.\n"
            "Instead: list_duplicate_groups to look; delete_path to delete for good.\n"
            "Behavior: destructive but restorable (restore_from_trash); dry_run=true "
            "(default) only plans. Copies are re-checked first; changed ones go to "
            "refused; trashed ones leave the index. Moves done before a cancel or timeout "
            "stay: rerun to finish. Copies outside path are never touched or counted.\n"
            "Returns: {path, dry_run, groups, undated_groups (survivor chosen by path), "
            "keep, trash (planned), removed (done; [] on dry_run), refused, failed, "
            "trash_root (.axross-trash in the MCP root; remote: the home's)}.",
            {
                **scope,
                "dry_run": _bool_prop(
                    "true: only return the plan; false: move the planned copies to the trash.",
                    default=True,
                ),
            },
            _dedupe,
            group="duplicates",
            write=True,
            timeout_class="long",
        ),
        _tool(
            "trash_list",
            "List what is in axross's trash: what trash_duplicates moved there, newest "
            "first.\n"
            "Use when: finding the trash_id to restore, or checking what a dedupe took.\n"
            "Instead: restore_from_trash (needs --mcp-write) to put an entry back; "
            "list_duplicate_groups for duplicates still in place.\n"
            "Behavior: read-only; reads the trash's records, never the trashed files. The "
            "trash is .axross-trash in the MCP root (remote: in the home folder); entries "
            "whose original place is outside the MCP root are left out.\n"
            "Returns: {trash_root, entries: [{trash_id, original_path, trashed_at (ISO "
            "8601), size, is_dir, label}], count (all entries), offset, truncated, "
            "next_offset (null: no further page)}.",
            {
                "max_results": _int_prop("Return at most this many entries.", minimum=1,
                                         maximum=_MAX_LISTED, default=100),
                "offset": _int_prop("Entries to skip, for the next page: the previous call's "
                                    "next_offset.", minimum=0, maximum=2**31 - 1, default=0),
            },
            _trash_entries,
            group="duplicates",
        ),
        _tool(
            "trash_restore",
            "Move one entry out of axross's trash back to where it was, or to dst.\n"
            "Use when: undoing trash_duplicates for one file or folder.\n"
            "Instead: list_trash first, for the trash_id; restore_file_version for a "
            "backend's own version history.\n"
            "Behavior: only adds - never replaces: a taken target fails with 'target "
            "already exists'. A repeat fails with 'trash entry not found'. The target must "
            "be writable (locally: in the MCP root); missing parent folders are made. An entry whose "
            "record does not verify (changed by someone else) is refused.\n"
            "Returns: {trash_id, path (where it is now), is_dir}.",
            {
                "trash_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 200,
                    "description": "The trash_id of an entry from list_trash.",
                },
                "dst": _path_prop(
                    "Where to put it instead of its original path (absolute, or relative to "
                    "the MCP root); must not exist. Default: the original path."
                ),
            },
            _trash_restore,
            group="duplicates",
            required=("trash_id",),
            write=True,
            timeout_class="write",
        ),
    ]


# ---------------------------------------------------------------------------
# index
# ---------------------------------------------------------------------------


def _build_index(env: GroupEnv) -> list:
    from core import metadata_index as MX

    def _build(args, ctx):
        backend = env.resolve_backend(args)
        folder = _folder_arg(env, backend, args)
        recursive = _bool_arg(args, "recursive", True)
        prune = _bool_arg(args, "prune", False)
        bid = env.index_backend_id(backend)
        cap = _WalkCap(env, backend, args)

        def progress(scanned, done, p):
            cap.count(scanned)
            ctx.progress(float(done), None, f"indexed {p}")

        walk = {"skipped": [], "complete": True, "seen": set()}
        indexed = MX.index_dir(
            backend,
            folder,
            backend_id=bid,
            recursive=recursive,
            cancel=lambda: ctx.is_cancelled or cap.reached,
            progress=progress,
            _walk=walk,
        )
        if ctx.is_cancelled:
            raise _cancelled()
        pruned = MX.prune_missing(backend, folder, backend_id=bid) if prune else 0
        return {
            "path": folder,
            "backend_id": bid,
            "recursive": recursive,
            "indexed": indexed,
            "pruned": pruned,
            # A folder that could not be listed (a remote over its listing
            # cap) is no empty folder.
            "truncated": cap.reached or not walk["complete"],
            "complete": not cap.reached and walk["complete"] and not walk["skipped"],
            **_unreadable(walk["skipped"]),
        }

    return [
        _tool(
            "index_build",
            "Record every entry under a folder in the offline index that search_index "
            "reads.\n"
            "Use when: before search_index, or to refresh it.\n"
            "Instead: search_index to query; walk_tree for the live state.\n"
            "Behavior: writes index rows, never files; reads listings only. "
            "prune=true drops rows of files now gone. Linked folders are "
            "not followed; folders deeper than 50 levels go to unreadable. A cancelled "
            "run keeps its rows.\n"
            "Returns: {path, backend_id, recursive, indexed, pruned, truncated "
            "(max_files), complete, unreadable (folder paths)}.",
            {
                "path": _path_prop(
                    "The folder to index (absolute, or relative to the MCP root). Default on the "
                    "local backend: the MCP root; other backends need it."
                ),
                "recursive": _bool_prop(
                    "Also index the subfolders (false: the folder's own entries only).",
                    default=True,
                ),
                "prune": _bool_prop(
                    "Afterwards drop index rows below the folder whose file is gone.",
                    default=False,
                ),
                "max_files": _WalkCap.prop(),
            },
            _build,
            group="index",
            timeout_class="long",
        ),
    ]


# ---------------------------------------------------------------------------
# packer
# ---------------------------------------------------------------------------

_MAX_PACK_NAMES = 10_000


def _build_packer(env: GroupEnv) -> list:
    from core import packer as P

    def _formats(args, ctx):
        out = []
        for fmt in P.FORMATS.values():
            available, reason = fmt.available()
            out.append(
                {
                    "format": fmt.fmt_id,
                    "label": fmt.label,
                    "suffix": fmt.suffix,
                    "single": fmt.single,
                    "encrypts": fmt.encrypts,
                    "available": available,
                    "reason": reason,
                }
            )
        return {"formats": out, "levels": list(P.LEVELS)}

    def _pack(args, ctx):
        fmt = args.get("format", "zip") or "zip"
        names = args.get("names")
        fields = {
            "folder": args.get("path"),
            "archive_name": args.get("archive_name"),
            "format": fmt,
            "names": len(names) if isinstance(names, list) else None,
        }

        def work():
            from core.mcp_server import CancelledError

            backend = env.resolve_backend(args)
            folder = env.write_path(_str_arg(args, "path"), backend)
            if not _is_dir(backend, folder):
                raise ValueError(f"path must be a folder: {folder}")
            if not isinstance(names, list) or not names or not all(
                isinstance(n, str) and n for n in names
            ):
                raise ValueError("names must be a non-empty list of entry names")
            if len(set(names)) != len(names):
                # core.packer would pack a repeated name twice.
                raise ValueError("names must not repeat an entry")
            archive_name = _str_arg(args, "archive_name")
            try:
                options = P.PackOptions(
                    fmt=fmt,
                    level=args.get("level", "normal") or "normal",
                    password=args.get("password") or "",
                    encrypt_names=_bool_arg(args, "encrypt_names", True),
                )
                result = P.pack(
                    backend,
                    folder,
                    list(names),
                    archive_name,
                    options,
                    progress=lambda done, total, name: ctx.progress(
                        float(done), float(total), f"packed {name}"
                    ),
                    cancel=_cancel_event(ctx),
                    # Every name and everything below one: a secret (an SSH
                    # key, a token) is left out and listed in skipped, as
                    # transfer_copy does - packed, read_file on the archive
                    # would hand it out.
                    refuse=_secret_refuser(env, backend),
                    # Each name the archive may get, before it is made there.
                    check_target=lambda p: env.entry_path(p, backend),
                )
            except P.PackCancelled as exc:
                raise CancelledError("request cancelled by client") from exc
            except P.PackError as exc:
                raise ValueError(str(exc)) from exc
            # Built from the confined folder; re-checked so a surprise in the
            # naming can never leave the root unnoticed.
            env.write_path(result.path, backend)
            return {
                "path": result.path,
                "format": fmt,
                "files": result.files,
                "folders": result.folders,
                "bytes_in": result.bytes_in,
                "bytes_out": result.bytes_out,
                "skipped": result.skipped,
                "encrypted": bool(options.password),
            }

        return _audited(
            env,
            "pack",
            fields,
            work,
            lambda r: {"path": r["path"], "files": r["files"], "size": r["bytes_out"]},
        )

    return [
        _tool(
            "pack_formats",
            "List the archive formats create_archive can write and whether each works "
            "here.\n"
            "Use when: before create_archive, to pick an available format.\n"
            "Instead: list_archive_members to read an archive; create_archive (needs "
            "--mcp-write) to make one.\n"
            "Behavior: read-only, no arguments; availability depends on installed "
            "packages (zstd, py7zr).\n"
            "Returns: {formats: [{format, label, suffix, single (one file in), encrypts "
            "(takes a password), available, reason}], levels (create_archive's level "
            "values: fast, normal, best)}.",
            {},
            _formats,
            group="archive",
            accepts_backend=False,
        ),
        _tool(
            "pack",
            "Create a new archive from entries of one folder, in that folder.\n"
            "Use when: bundling or compressing files, optionally with a 7z password.\n"
            "Instead: list_archive_formats for formats; extract_archive to unpack; "
            "encrypt_file for one file.\n"
            "Behavior: works on any backend. Only adds: a taken "
            "name gets ' (2)' ('bundle (2).zip'); each call adds an "
            "archive. Folders go in recursively, hidden files too, up to 200,000 "
            "entries, no size cap (extract_archive refuses over 10,000 members or "
            "1 GiB). Symlinks and secret files go to skipped. "
            "\n"
            "Returns: {path, format, files, folders, bytes_in, bytes_out, skipped, "
            "encrypted}.",
            {
                "path": _path_prop(
                    "The folder holding the entries (absolute, or relative to the MCP root); the "
                    "archive is created in it."
                ),
                "names": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "minItems": 1,
                    "maxItems": _MAX_PACK_NAMES,
                    "uniqueItems": True,
                    "description": "Names of files or folders directly inside path, e.g. "
                    "['report.pdf', 'images']; no path separators, no repeats.",
                },
                "archive_name": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Archive file name without a folder, e.g. 'bundle'; the "
                    "format's suffix (.zip, .tar.gz, ...) is added when missing.",
                },
                "format": {
                    "type": "string",
                    "enum": list(P.FORMATS),
                    "default": "zip",
                    "description": "Archive format; list_archive_formats tells which are available "
                    "here. gz, zst, xz and bz2 compress exactly one file.",
                },
                "level": {
                    "type": "string",
                    "enum": list(P.LEVELS),
                    "default": "normal",
                    "description": "Compression level: fast (larger, quicker), normal or "
                    "best (smallest, slowest).",
                },
                "password": {
                    "type": "string",
                    "minLength": 1,
                    "writeOnly": True,
                    "description": "7z only: encrypt the archive with AES-256 using this "
                    "password; any other format fails with one. Never logged or returned.",
                },
                "encrypt_names": _bool_prop(
                    "7z with a password: also encrypt the file list, so names are hidden "
                    "without the password. Ignored otherwise.",
                    default=True,
                ),
            },
            _pack,
            group="archive",
            required=("path", "names", "archive_name"),
            write=True,
            timeout_class="long",
        ),
    ]


# ---------------------------------------------------------------------------
# archive
# ---------------------------------------------------------------------------

_MAX_ARCHIVE_ENTRIES = 10_000


def pinned_local_file(backend, path: str):
    """core.confined_fs.pinned_path (kept here for the group code)."""
    from core.confined_fs import pinned_path

    return pinned_path(backend, path)


def _local_archive(env: GroupEnv, args: dict) -> tuple[Any, str]:
    backend = env.resolve_backend(args)
    if not _is_local(backend):
        raise ValueError(
            "archive tools read archives on the local backend only; copy the archive "
            "under the MCP root first (copy_path_to_backend)"
        )
    path = env.scope_path(_str_arg(args, "path"), backend)
    if not os.path.isfile(path):
        raise ValueError(f"not a regular file: {path}")
    return backend, path


def _build_archive(env: GroupEnv) -> list:
    from core import archive as A

    def _list(args, ctx):
        backend, path = _local_archive(env, args)
        max_entries = _int_arg(args, "max_entries", 1000, 1, _MAX_ARCHIVE_ENTRIES)
        try:
            # Read through the file the confined backend opened, not by
            # name (a folder swapped for a symlink meanwhile).
            with pinned_local_file(backend, path) as pinned:
                entries = A.list_archive(pinned, cancel=lambda: ctx.is_cancelled,
                                         password=args.get("password") or None)
        except A.ExtractCancelled as exc:
            raise _cancelled() from exc
        return {
            "path": path,
            "total": len(entries),
            "truncated": len(entries) > max_entries,
            "entries": [
                {
                    "name": e.name,
                    "size": e.size,
                    "compressed": e.compressed,
                    "mtime": e.mtime,
                    "modified": _iso_seconds(e.mtime),
                    "is_dir": e.is_dir,
                }
                for e in entries[:max_entries]
            ],
        }

    def _extract(args, ctx):
        fields = {"path": args.get("path"), "dest_dir": args.get("dest_dir")}

        def work():
            from core.mcp_server import CancelledError

            backend, path = _local_archive(env, args)
            dest = args.get("dest_dir")
            dest = env.write_path(
                _str_arg(args, "dest_dir") if dest is not None else os.path.dirname(path),
                backend,
            )
            if not os.path.isdir(dest):
                raise ValueError(f"dest_dir must be an existing folder: {dest}")
            base = A.strip_archive_extension(path) or "extracted"
            # The new folder is an entry (a missing folder that holds a
            # protected place - ~/.local/share/systemd - is refused), and so
            # is every member below it, before it is made (core.archive
            # check_member): a member can land in a protected place.
            target = env.entry_path(A.auto_suffix_dir(dest, base), backend)
            if ctx.is_cancelled:
                raise CancelledError("request cancelled by client")

            def progress(done, total, name):
                if ctx.is_cancelled:
                    raise A.ExtractCancelled("cancelled")
                if total:  # 0: core.archive is still reading the headers
                    ctx.progress(float(done), float(total), f"extracted {name}")

            try:
                # Beneath the confined backend's descriptors (core.archive._Sink):
                # a folder swapped for a symlink while it extracts is refused.
                with pinned_local_file(backend, path) as pinned:
                    files = A.extract(pinned, target, progress=progress,
                                      parent_dir=getattr(backend, "parent_dir", None),
                                      check_member=_entry_checker(env, backend),
                                      password=args.get("password") or None)
            except A.ExtractCancelled as exc:
                raise CancelledError("request cancelled by client") from exc
            out = {"path": target, "files": int(files)}
            skipped = list(getattr(files, "skipped_links", None) or ())
            if skipped:
                # Links are never extracted; the caller must not take the
                # folder for the whole archive.
                out["skipped_links"] = skipped[:_MAX_ARCHIVE_ENTRIES]
                out["note"] = (
                    f"{len(skipped)} symbolic link{'s were' if len(skipped) != 1 else ' was'} "
                    f"not extracted: {', '.join(skipped[:10])}{', …' if len(skipped) > 10 else ''}"
                )
            return out

        return _audited(
            env,
            "archive_extract",
            fields,
            work,
            lambda r: {"path": fields["path"], "target": r["path"], "files": r["files"],
                       "skipped_links": len(r.get("skipped_links", ()))},
        )

    path = _path_prop(
        "The archive on the local disk (absolute, or relative to the MCP root): zip "
        "family, tar.*, 7z, rar, gz, bz2, xz or zst."
    )
    password = {
        "type": "string",
        "minLength": 1,
        "writeOnly": True,
        "description": "The password of an encrypted 7z or ZIP (e.g. one create_archive made "
        "with a password). Without it such an archive fails with 'the archive is encrypted with a "
        "password'; a wrong one fails too. Never logged or returned.",
    }
    return [
        _tool(
            "archive_list",
            "List the members of an archive on the local disk without extracting.\n"
            "Use when: checking contents or unpacked size before extract_archive.\n"
            "Instead: extract_archive (needs --mcp-write) to unpack. A remote "
            "archive: copy_path_to_backend (needs --mcp-tools transfer and --mcp-write) "
            "first.\n"
            "Behavior: read-only, local disk only. Unknown or damaged files fail; an "
            "encrypted 7z or ZIP needs password; 7z needs py7zr, rar rarfile. "
            f"{T.SECRET_TAG}\n"
            "Returns: {path, total, truncated, entries: [{name, size, compressed, mtime "
            "(Unix seconds), modified (ISO 8601), is_dir}]}.",
            {
                "path": path,
                "max_entries": _int_prop(
                    "Return at most this many members; total still counts all, truncated "
                    "tells when some were left out.",
                    minimum=1,
                    maximum=_MAX_ARCHIVE_ENTRIES,
                    default=1000,
                ),
                "password": password,
            },
            _list,
            group="archive",
            required=("path",),
            timeout_class="walk",
            accepts_backend=False,
        ),
        _tool(
            "archive_extract",
            "Extract an archive on the local disk into a new folder named after it.\n"
            "Use when: unpacking; look with list_archive_members first.\n"
            "Instead: list_archive_members to look; decrypt_file for .axenc files. A "
            "remote archive: copy_path_to_backend (needs --mcp-tools transfer and "
            "--mcp-write) first.\n"
            "Behavior: only adds. The folder is the name minus its suffix ('x.tar.gz' "
            "-> 'x'; 'notes.txt.gz' -> 'notes.txt' holding the file); taken, it becomes "
            "'x-1', 'x-2' ...; a repeat makes a new folder. An encrypted "
            "archive needs password. Zip-slip, over 10,000 members or 1 GiB unpacked, "
            "or zip bombs are refused, leaving nothing. "
            "\n"
            "Returns: {path (the new folder), files}, plus skipped_links and note (how "
            "many links were left out) when there were links.",
            {
                "path": path,
                "dest_dir": _path_prop(
                    "An existing local folder that receives the new folder (absolute, or relative "
                    "to the MCP root). Default: the archive's folder."
                ),
                "password": password,
            },
            _extract,
            group="archive",
            required=("path",),
            write=True,
            timeout_class="long",
            accepts_backend=False,
        ),
    ]


# ---------------------------------------------------------------------------
# crypto
# ---------------------------------------------------------------------------


#: Single-shot (AXXE1) decryptions held in memory at once: each holds the
#: whole file (up to 1 GiB) and its plaintext.
_SINGLE_SHOT_SLOTS = threading.BoundedSemaphore(2)


class _CountingWriter:
    """Counts the bytes written through it."""

    def __init__(self, out) -> None:
        self._out = out
        self.count = 0

    def write(self, data) -> int:
        self._out.write(data)
        self.count += len(data)
        return len(data)


def _build_crypto(env: GroupEnv) -> list:
    from core import encrypted_overlay as E

    def _source(args):
        backend = env.resolve_backend(args)
        path = env.scope_path(_str_arg(args, "path"), backend)
        if _is_dir(backend, path):
            raise ValueError(f"path must be a file: {path}")
        return backend, path

    def _encrypt(args, ctx):
        def work():
            backend, path = _source(args)
            passphrase = _str_arg(args, "passphrase")
            cap = E.MAX_ENCRYPTED_SIZE
            if not passphrase:
                raise ValueError("passphrase must be non-empty")
            # Streamed in the chunked format (AXXE2: every chunk
            # authenticated with its index, the last one marked, so a
            # reordered or cut file fails): a few MiB of memory whatever
            # the file's size, not the whole file several times.
            budget = _Budget(cap)
            sizes = {}

            def write(out) -> None:
                counted = _CountingWriter(out)
                with backend.open_read(path) as fh:
                    try:
                        E.encrypt_stream(_CancelAwareHandle(fh, ctx, budget), counted,
                                         passphrase)
                    except SourceTooLarge:
                        raise ValueError(f"file larger than {cap} bytes, the most one .axenc "
                                         "file holds") from None
                sizes["out"] = counted.count

            target = path if path.endswith(E.ENC_SUFFIX) else path + E.ENC_SUFFIX
            written = _place_new(env, backend, target, write, ext=E.ENC_SUFFIX)
            return {"path": written, "size": sizes.get("out", 0), "plaintext_size": budget.used}

        return _audited(
            env,
            "encrypt",
            {"path": args.get("path")},
            work,
            lambda r: {"path": args.get("path"), "out": r["path"], "size": r["size"]},
        )

    def _decrypt(args, ctx):
        def work():
            backend, path = _source(args)
            passphrase = _str_arg(args, "passphrase")
            if path.endswith(E.ENC_SUFFIX) and len(path) > len(E.ENC_SUFFIX):
                target = path[: -len(E.ENC_SUFFIX)]
            else:
                target = path + ".decrypted"
            with backend.open_read(path) as fh:
                head = fh.read(len(E.MAGIC_V2))
            if E.is_streaming_blob(head or b""):
                # The chunked format: decrypted chunk by chunk into the new
                # file; a chunk that fails, or a missing last chunk, removes
                # it again.
                sizes = {}

                def write(out) -> None:
                    counted = _CountingWriter(out)
                    with backend.open_read(path) as fh:
                        E.decrypt_stream(_CancelAwareHandle(fh, ctx), counted, passphrase)
                    sizes["out"] = counted.count

                written = _place_new(env, backend, target, write)
                return {"path": written, "size": sizes.get("out", 0)}
            # The single-shot format (AXXE1, files encrypted before): streamed
            # too (its GCM tag is read first, checked at the end; a failure
            # removes the new file). A source that cannot seek is held in
            # memory instead - at most _SINGLE_SHOT_SLOTS of them at a time.
            size = int(getattr(backend.stat(path), "size", 0) or 0)
            if size > E.MAX_ENCRYPTED_SIZE:
                raise ValueError(f"encrypted file larger than {E.MAX_ENCRYPTED_SIZE} bytes")
            sizes = {}

            def write_v1(out) -> None:
                with backend.open_read(path) as fh:
                    if not callable(getattr(fh, "seek", None)) or (
                            callable(getattr(fh, "seekable", None)) and not fh.seekable()):
                        raise io.UnsupportedOperation("not seekable")
                    sizes["out"] = E.decrypt_v1_stream(_CancelAwareHandle(fh, ctx), size,
                                                       out, passphrase)

            try:
                written = _place_new(env, backend, target, write_v1)
                return {"path": written, "size": sizes.get("out", 0)}
            except io.UnsupportedOperation:
                pass
            with _SINGLE_SHOT_SLOTS:
                plaintext = E.read_encrypted(backend, path, passphrase)
                written = _place_new(env, backend, target, plaintext)
                return {"path": written, "size": len(plaintext)}

        return _audited(
            env,
            "decrypt",
            {"path": args.get("path")},
            work,
            lambda r: {"path": args.get("path"), "out": r["path"], "size": r["size"]},
        )

    passphrase = {
        "type": "string",
        "minLength": 1,
        "writeOnly": True,
        "description": "The passphrase; the key is derived with PBKDF2-SHA256 (200,000 "
        "iterations) for AES-256-GCM. Never logged or returned.",
    }
    return [
        _tool(
            "encrypt",
            "Encrypt one file into a new .axenc file next to it (axross's format).\n"
            "Use when: one file must be kept under a passphrase; decrypt_file reverses "
            "it.\n"
            "Instead: create_archive as 7z with a password for several files.\n"
            "Behavior: only adds; the plaintext stays ('a.txt' -> 'a.txt.axenc', taken: "
            "'a.txt (2).axenc'); each call adds a file. At most 1 GiB; "
            f"new local files are mode 0600. {T.SECRET_TAG}\n"
            "Returns: {path, size, plaintext_size}.",
            {
                "path": _path_prop(
                    "The file to encrypt, not a folder (absolute, or relative to the MCP root)."
                ),
                "passphrase": passphrase,
            },
            _encrypt,
            group="crypto",
            required=("path", "passphrase"),
            write=True,
            timeout_class="stream",
        ),
        _tool(
            "decrypt",
            "Decrypt an .axenc file into a new plaintext file next to it.\n"
            "Use when: restoring a file encrypted with axross.\n"
            "Instead: extract_archive for encrypted 7z or ZIP archives.\n"
            "Behavior: only adds ('a.txt.axenc' -> 'a.txt', taken: 'a (2).txt'; a name "
            "without .axenc gets '.decrypted'); each call adds a file. A "
            "wrong passphrase or tampered file fails, leaving nothing. At most 1 GiB; new "
            "local files are mode 0600.\n"
            "Returns: {path, size}.",
            {
                "path": _path_prop(
                    "The .axenc file to decrypt (absolute, or relative to the MCP root)."
                ),
                "passphrase": passphrase,
            },
            _decrypt,
            group="crypto",
            required=("path", "passphrase"),
            write=True,
            timeout_class="stream",
        ),
    ]


# ---------------------------------------------------------------------------
# remote
# ---------------------------------------------------------------------------

#: Profiles one MCP session (one HTTP session, or the stdio server) may have
#: open at the same time; each holds a live connection.
MAX_REMOTE_BACKENDS = 8
#: Connect threads the whole process may run at once, given-up ones (a
#: cancel, a timeout, a close, a dropped HTTP session) included until their
#: thread really ends: a client that drops its session and starts a new one
#: again and again never piles up connects (each session has its own
#: MAX_REMOTE_BACKENDS, the threads of the sessions it dropped run on).
MAX_RUNNING_CONNECTS = 32

#: Protocols whose first sign-in is an interactive browser flow: Dropbox
#: reads the code with input() (core/dropbox_client.py), Google Drive runs
#: a local OAuth server (core/gdrive_client.py), OneDrive / SharePoint call
#: acquire_token_interactive (core/onedrive_client.py). On stdio, input()
#: would even read the JSON-RPC stream.
INTERACTIVE_PROTOCOLS = frozenset({"dropbox", "gdrive", "onedrive", "sharepoint"})


def password_prompt_needed(profile) -> bool:
    """Whether the GUI asks for a password before connecting this profile.

    The decision Quick Connect makes (core.profiles.password_needed); over
    MCP that password can only come from the keyring.
    """
    from core.profiles import password_needed

    return password_needed(profile)


def openable(profile) -> tuple[bool, str]:
    """``(can remote_open try it, why not)`` - decided without touching the
    keyring or the network."""
    proto = getattr(profile, "protocol", "")
    if proto in INTERACTIVE_PROTOCOLS:
        return False, (
            f"{proto} needs an interactive browser sign-in, which the MCP server cannot show"
        )
    from core.security_mode import LEGACY_PROTOCOLS, current_policy

    policy = current_policy()
    if not policy.allow_legacy_protocols and proto in LEGACY_PROTOCOLS:
        return False, f"the '{policy.name}' security mode blocks the legacy protocol {proto}"
    if password_prompt_needed(profile) and not getattr(profile, "store_password", False):
        return False, (
            "needs a password that is not stored in the keyring; store it once from the "
            "axross GUI (connection dialog: Store password)"
        )
    return True, ""


#: A ``..`` component, with either separator, or after a drive (``C:..``).
_PARENT_COMPONENT = re.compile(r"(?:^|[/\\:])\.\.(?:[/\\]|$)")


def check_remote_path(path, *, mutating: bool = False) -> str:
    """Shape check for a path on a remote backend: --mcp-root does not apply
    there (the profile defines what is reachable). A path a tool writes,
    moves or deletes (*mutating*) may hold no ``..`` component, split on
    ``/`` or ``\\``: where it lands depends on who resolves it (smbclient
    and Remove-Item apply Windows rules, ``/x\\..`` is the share root
    there). The backends refuse it too; this is the second line."""
    if not isinstance(path, str) or not path:
        raise ValueError("path must be a non-empty string")
    if "\x00" in path:
        raise ValueError("path contains NUL byte")
    if mutating and _PARENT_COMPONENT.search(path):
        raise ValueError(f"refusing a remote path with '..' in it: {path!r}")
    return path


@dataclass
class OpenedBackend:
    backend: Any
    profile: Any
    #: False for a connection lent by the GUI (attach): never released here.
    owned: bool = True
    #: The ConnectionManager it came from (released there).
    manager: Any = None


#: Seconds an SFTP request of a profile opened over MCP may wait for its
#: answer: a server that stops answering mid-read held a worker thread
#: (and its partial file) for good. A healthy server answers each
#: request long before this.
REMOTE_IO_TIMEOUT_SECONDS = 60.0


def remote_io_timeout() -> float:
    """The SFTP request deadline: AXROSS_MCP_REMOTE_TIMEOUT (seconds, 5 to
    3600) or REMOTE_IO_TIMEOUT_SECONDS. A CLOSE, REMOVE or rename waits
    longer anyway (core.ssh_client._SLOW_BY_NATURE)."""
    raw = os.environ.get("AXROSS_MCP_REMOTE_TIMEOUT", "").strip()
    try:
        value = float(raw) if raw else REMOTE_IO_TIMEOUT_SECONDS
    except ValueError:
        log.warning("AXROSS_MCP_REMOTE_TIMEOUT=%r is no number of seconds; using %g", raw,
                    REMOTE_IO_TIMEOUT_SECONDS)
        return REMOTE_IO_TIMEOUT_SECONDS
    if not 5 <= value <= 3600:
        log.warning("AXROSS_MCP_REMOTE_TIMEOUT=%g is outside 5..3600; using %g", value,
                    REMOTE_IO_TIMEOUT_SECONDS)
        return REMOTE_IO_TIMEOUT_SECONDS
    return value


def _bound_remote_io(backend) -> None:
    """Bound every SFTP request of *backend*: REMOTE_IO_TIMEOUT_SECONDS
    without an answer ends it (an OSError), keepalives or not, on every
    thread's channel (core.ssh_client.SSHSession.bound_requests). Other
    clients: their channel's read time-out."""
    bound = getattr(backend, "bound_requests", None)
    if callable(bound):
        bound(remote_io_timeout())
        return
    sftp = getattr(backend, "sftp", None)
    try:
        channel = sftp.get_channel() if sftp is not None else None
        if channel is not None:
            channel.settimeout(remote_io_timeout())
    except Exception as exc:  # noqa: BLE001 - a stand-in client: nothing to bound
        log.debug("no SFTP channel timeout for %s: %s", type(backend).__name__, exc)


def _unknown_host_advice(profile, exc) -> str:
    """How to trust a host key without the GUI: commands that work as given
    - the bare host name for ``-p`` (the known_hosts form ``[host]:port``
    is what ssh-keyscan writes, not what it takes) and ssh-keyscan's key
    type names (rsa, ed25519, ecdsa)."""
    import shlex

    host = str(getattr(profile, "host", "") or exc.host)
    port = int(getattr(profile, "port", 22) or 22)
    raw_type = str(getattr(exc, "key_type", "") or "")
    kind = ("rsa" if "rsa" in raw_type else "ed25519" if "ed25519" in raw_type
            else "ecdsa" if "ecdsa" in raw_type else "")
    scan = f"ssh-keyscan -p {port}{f' -t {kind}' if kind else ''} {shlex.quote(host)}"
    # Every command in backticks runs as given when pasted (a remark in
    # the middle of one was a shell syntax error).
    return (f"the host key of {exc.host} ({raw_type} SHA256:{exc.fingerprint_sha256}) is not "
            "trusted yet - the MCP server never prompts. Check that fingerprint with the "
            f"server's admin. To trust it: run `{scan} > /tmp/hostkey`, check that "
            "`ssh-keygen -lf /tmp/hostkey` shows the same SHA256, then run "
            "`mkdir -p ~/.ssh && cat /tmp/hostkey >> ~/.ssh/known_hosts`. Or connect once "
            f"with `ssh -p {port} {shlex.quote(host)}` and accept it there, or once in the "
            "axross GUI")


def _tear_down(backend, bid: str) -> None:
    """Close *backend*'s connection, whoever still holds it."""
    for name in ("close", "disconnect"):
        method = getattr(backend, name, None)
        if callable(method):
            try:
                method()
                log.info("remote_close: %s torn down (calls on it had not stopped)", bid)
                return
            except Exception as exc:  # noqa: BLE001 - best effort
                log.debug("remote_close: %s of %s failed: %s", name, bid, exc)


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _unreadable_name(name: str) -> bool:
    """*name* holds a character that changes how it reads without being
    seen: a control character, a format character (Unicode category Cf: a
    bidi override or isolate, U+202E, U+2066-2069; a zero-width space or
    joiner, U+200B-200D; a soft hyphen) or a line or paragraph separator.
    "prod\u200b" lists as "prod", "evil\u202egnp.exe" as "evilexe.png"."""
    import unicodedata

    return bool(_CONTROL_RE.search(name)) or any(
        unicodedata.category(c) in ("Cf", "Zl", "Zp") for c in name)


def profile_key_problem(key: str, profile) -> str | None:
    """Why the saved profile stored under *key* is not offered over MCP, or
    None. A profile is named by its key alone - listed, opened and closed
    by it: one whose name field says another name (a hand-edited file: two
    rows could read alike and open each other's host) or whose key holds
    control, bidi or zero-width characters (it would read as another
    name) is left out."""
    if not isinstance(key, str) or not key or _unreadable_name(key):
        return "its name holds control, bidi or zero-width characters"
    if getattr(profile, "name", None) != key:
        return "its stored name differs from its name field"
    return None


class _Connecting:
    """A slot held by a profile being connected; abandoned by a close, a
    cancel or the call's timeout (its cancel event). Its connect runs on
    (``running``) until it ends - a given-up one still counts toward the
    limit until then, and a new open of the same profile joins it."""

    def __init__(self, cancel: threading.Event | None = None) -> None:
        self._abandoned = False
        self._cancel = cancel
        self.running = True
        #: Its connect has decided (under the registry's lock) what becomes
        #: of its connection - registered, or released because it was given
        #: up. A new open no longer joins it then: it would only be told
        #: "given up" for a connect nobody cancelled.
        self.decided = False
        #: What its connect registered, set with ``decided``: an open whose
        #: cancel comes after it returns this - the connection is open and
        #: registered, never "given up" (review N-L3).
        self.result: tuple | None = None
        self.done = threading.Event()
        self.box: dict = {}

    def abandon(self) -> None:
        self._abandoned = True

    def revive(self, cancel: threading.Event | None) -> None:
        """Taken up again by a new open of its profile (under the lock)."""
        self._abandoned = False
        self._cancel = cancel

    @property
    def abandoned(self) -> bool:
        return self._abandoned or bool(self._cancel is not None and self._cancel.is_set())


#: Every connect thread of the process still running (its _Connecting
#: slot), whatever its registry or scope - given-up ones too, until the
#: thread ends: MAX_RUNNING_CONNECTS counts them. A dropped HTTP session
#: forgets its scope's slots; this set does not.
_RUNNING_CONNECTS: set = set()
_RUNNING_LOCK = threading.Lock()


def running_connects() -> int:
    """Connect threads running in this process (tests, diagnostics)."""
    with _RUNNING_LOCK:
        return len(_RUNNING_CONNECTS)


class RemoteRegistry:
    """Saved profiles opened over MCP, per session.

    The scope is the HTTP session id (``core.mcp_server._current_session_id``)
    or ``""`` on stdio, so one HTTP client never sees or closes another's
    connections. Connections go through one ConnectionManager - the GUI's
    connect path, with its keyring, proxy and security-mode handling.

    :meth:`attach` lends a connection the GUI already holds (a pane's) to
    every scope; it stays the GUI's and is never released here. *gate*,
    when given, is asked with the profile before every use and every
    open - it raises PermissionError to refuse (the agent sandbox's
    allowed hosts, which may change at run time).
    """

    #: Every live registry, so tests and shutdown can close what is open.
    _live: weakref.WeakSet = weakref.WeakSet()

    def __init__(self, gate: Callable[[Any], None] | None = None) -> None:
        self._lock = threading.Lock()
        self._scopes: dict[str, dict[str, OpenedBackend]] = {}
        # Profiles being connected, per scope: each holds a slot from the
        # moment open() starts (the limit counts them), and close() or a
        # cancel can abandon it - its connection is then released the
        # moment it is made, never left holding a slot.
        self._connecting: dict[str, dict[str, _Connecting]] = {}
        # Connects given up (a cancel, a timeout, a close) whose thread
        # still runs, per scope: they count toward the limit until they
        # end - a client that gives up and tries again never piles up
        # connects - and an open of the same profile joins one.
        self._lingering: dict[str, dict[str, _Connecting]] = {}
        self._attached: dict[str, OpenedBackend] = {}
        self._gate = gate
        self._manager = None
        # Production profiles connect through a pool of their own: the
        # shared pool hands two profiles of one server the same session,
        # and a write through the production one looked like a write
        # through the other (round 1 of the MCP review).
        self._production_manager = None
        RemoteRegistry._live.add(self)

    @staticmethod
    def _scope() -> str:
        from core.mcp_server import _current_session_id

        return _current_session_id.get() or ""

    def _connections(self, production: bool = False):
        attr = "_production_manager" if production else "_manager"
        if getattr(self, attr) is None:
            from core.backend_registry import all_backends, init_registry
            from core.connection_manager import ConnectionManager
            from core.profiles import ProfileManager

            if not all_backends():
                init_registry()
            manager = ConnectionManager()
            manager.set_profile_resolver(lambda name: ProfileManager().get(name))
            setattr(self, attr, manager)
        return getattr(self, attr)

    def attach(self, bid: str, backend, profile) -> None:
        """Lend *backend* (with its *profile*, or None) under *bid*."""
        with self._lock:
            if bid in self._attached or any(bid in scope for scope in self._scopes.values()):
                raise ValueError(f"the backend id {bid!r} is taken")
            self._attached[bid] = OpenedBackend(backend=backend, profile=profile, owned=False)

    def get(self, bid: str):
        with self._lock:
            opened = self._scopes.get(self._scope(), {}).get(bid) or self._attached.get(bid)
        if opened is None:
            return None
        if self._gate is not None:
            self._gate(opened.profile)
        return opened.backend

    def entries(self) -> list[tuple[str, OpenedBackend]]:
        with self._lock:
            return sorted({**self._attached, **self._scopes.get(self._scope(), {})}.items())

    def holds(self, backend) -> bool:
        return self._find(backend) is not None

    def _find(self, backend) -> OpenedBackend | None:
        if backend is None:
            return None
        with self._lock:
            for scope in (self._attached, *self._scopes.values()):
                for opened in scope.values():
                    if opened.backend is backend:
                        return opened
        return None

    def _all_for(self, backend) -> list[OpenedBackend]:
        if backend is None:
            return []
        with self._lock:
            return [o for scope in (self._attached, *self._scopes.values())
                    for o in scope.values() if o.backend is backend]

    def refuse_production(self, backend) -> None:
        # Every profile that reaches this connection counts, not the first
        # one found: one production profile among them refuses.
        for opened in self._all_for(backend):
            if getattr(opened.profile, "production", False):
                raise PermissionError(
                    f"profile {opened.profile.name!r} is flagged production: the MCP server "
                    "refuses every mutation on it (the GUI's production countdown cannot be "
                    "shown over MCP)"
                )

    def open(
        self, name: str, cancel: threading.Event | None = None
    ) -> tuple[str, OpenedBackend, bool]:
        bid = f"profile:{name}"
        scope = self._scope()
        if _unreadable_name(name):
            raise ValueError("a profile name with control, bidi or zero-width characters is "
                             "not opened over MCP")
        while True:
            outcome = self._take_slot(name, bid, scope, cancel)
            if outcome[0] == "wait":
                # (a given-up connect of this profile is releasing what it
                # opened: once it has, this open starts afresh)
                self._wait_for(outcome[1], name, cancel)
                continue
            break
        kind, slot = outcome
        if kind == "open":
            return slot
        joined = kind == "join"
        # The connect runs on a thread of its own; this call waits for it
        # or for its cancel (a client's notifications/cancelled, the
        # server's own time limit): given up, the call returns at once - it
        # never lingers as a worker that "did not stop" - and a connection
        # that comes later is released unseen.
        if not joined:
            context = contextvars.copy_context()

            def run() -> None:
                try:
                    slot.box["ok"] = self._connect(name, bid, scope, slot)
                except BaseException as exc:  # noqa: BLE001 - handed to the waiting call
                    slot.box["err"] = exc
                finally:
                    self._ended(scope, bid, slot)

            # (in the call's context: its session, its log fields)
            try:
                threading.Thread(
                    target=context.run, args=(run,), name=f"mcp-connect-{name}"[:60], daemon=True
                ).start()
            except RuntimeError:  # "can't start new thread": the slot goes back
                self._ended(scope, bid, slot)
                raise OSError(f"cannot open profile {name!r}: no thread could be started for "
                              "its connect; try again later") from None
        while not slot.done.wait(0.05):
            if slot.abandoned:
                kept = self._give_up(scope, bid, slot)
                if kept is not None:  # (registered before the cancel came)
                    return kept
                from core.mcp_server import CancelledError

                raise CancelledError(
                    f"opening profile {name!r} was given up; it counts toward the limit until "
                    "its connect ends"
                )
        if "err" in slot.box:
            raise slot.box["err"]
        return slot.box["ok"]

    def _take_slot(self, name: str, bid: str, scope: str, cancel):
        """Under the lock: ("open", result) - the profile is open in this
        scope already; ("join", slot) - a given-up connect of it still runs
        and is taken up again; ("new", slot) - a slot for a connect of its
        own, counted; ("wait", slot) - a given-up connect of it has decided
        to release its connection and is still at it."""
        slot = _Connecting(cancel)
        with self._lock:
            mine = self._scopes.get(scope, {})
            if bid in mine:
                return "open", (bid, mine[bid], True)
            connecting = self._connecting.setdefault(scope, {})
            if bid in connecting:
                raise ValueError(
                    f"profile {name!r} is being connected already; wait for it, or "
                    "close_remote_profile it to give it up"
                )
            lingering = self._lingering.setdefault(scope, {})
            earlier = lingering.get(bid)
            if earlier is not None and earlier.running:
                if earlier.decided:
                    return "wait", earlier
                # (a connect of this profile given up a moment ago still
                # runs and has not decided yet: taken up again - no second
                # connect)
                del lingering[bid]
                earlier.revive(cancel)  # (its thread is counted already)
                connecting[bid] = earlier
                return "join", earlier
            if earlier is not None:
                del lingering[bid]
            # (the limit counts the open ones, those being connected and
            # given-up connects still running, under the lock: ten opens at
            # once give exactly the slots, and cancelled ones pile up none)
            if len(mine) + len(connecting) + len(lingering) >= MAX_REMOTE_BACKENDS:
                raise ValueError(
                    f"at most {MAX_REMOTE_BACKENDS} profiles may be open or being connected at "
                    "once (a connect given up counts until it ends); call close_remote_profile "
                    "first"
                )
            with _RUNNING_LOCK:
                if len(_RUNNING_CONNECTS) >= MAX_RUNNING_CONNECTS:
                    raise ValueError(
                        f"at most {MAX_RUNNING_CONNECTS} connects may run in this MCP server at "
                        "once, given-up ones (also of sessions that ended) until they end; try "
                        "again later"
                    )
                _RUNNING_CONNECTS.add(slot)
            connecting[bid] = slot
        return "new", slot

    def _wait_for(self, earlier: "_Connecting", name: str, cancel) -> None:
        """Wait until the given-up connect *earlier* has ended - or for
        this call's own cancel."""
        while not earlier.done.wait(0.05):
            if cancel is not None and cancel.is_set():
                from core.mcp_server import CancelledError

                raise CancelledError(f"opening profile {name!r} was given up")

    def _ended(self, scope: str, bid: str, slot: "_Connecting") -> None:
        """*slot*'s connect thread has ended (or never started): it no
        longer counts anywhere."""
        with self._lock:
            slot.running = False
            if self._connecting.get(scope, {}).get(bid) is slot:
                del self._connecting[scope][bid]
            if self._lingering.get(scope, {}).get(bid) is slot:
                del self._lingering[scope][bid]
            with _RUNNING_LOCK:
                _RUNNING_CONNECTS.discard(slot)
        slot.done.set()

    def _give_up(self, scope: str, bid: str, slot: "_Connecting"):
        """Under the lock: *slot*'s connect is given up - or, when it has
        already registered its connection, what it registered is returned
        (a cancel that comes after that gives up nothing)."""
        with self._lock:
            if slot.decided and slot.result is not None:
                return slot.result
            slot.abandon()
            if self._connecting.get(scope, {}).get(bid) is slot:
                del self._connecting[scope][bid]
            if slot.running:
                self._lingering.setdefault(scope, {})[bid] = slot
        return None

    def in_flight(self) -> int:
        """Connects of this scope under way, given-up ones still running
        included (tests)."""
        with self._lock:
            scope = self._scope()
            return len(self._connecting.get(scope, {})) + len(self._lingering.get(scope, {}))

    def _connect(
        self, name: str, bid: str, scope: str, slot: _Connecting
    ) -> tuple[str, OpenedBackend, bool]:
        from core.local_fs import LocalFS
        from core.mcp_server import CancelledError
        from core.profiles import ProfileManager
        from core.redaction import redact_text
        from core.security_mode import require_protocol_allowed

        profile = ProfileManager().get(name)
        if profile is None:
            raise ValueError(f"no saved profile named {name!r}; call list_remote_profiles")
        problem = profile_key_problem(name, profile)
        if problem:
            raise PermissionError(
                f"profile {name!r} is not opened over MCP: {problem} - fix it in axross's "
                "connection manager")
        if self._gate is not None:
            self._gate(profile)
        require_protocol_allowed(profile.protocol)
        ok, reason = openable(profile)
        if not ok:
            raise PermissionError(f"profile {name!r} cannot be opened over MCP: {reason}")
        password = (profile.get_password() or "") if profile.store_password else ""
        if password_prompt_needed(profile) and not password:
            raise PermissionError(
                f"profile {name!r} needs a password that is not stored in the keyring; "
                "store it once from the axross GUI (connection dialog: Store password) - "
                "the MCP server never prompts"
            )
        production = bool(getattr(profile, "production", False))
        manager = self._connections(production=production)
        unknown_host, mismatch = _host_key_errors()
        try:
            backend = manager.connect(profile, password=password, on_unknown_host=None)
        except unknown_host as exc:
            raise PermissionError(_unknown_host_advice(profile, exc)) from None
        except mismatch as exc:
            raise PermissionError(
                f"refused: the host key of {name!r} does not match known_hosts "
                f"({redact_text(str(exc))})"
            ) from None
        except Exception as exc:  # noqa: BLE001 - any backend failure becomes one clear error
            raise OSError(
                f"cannot open profile {name!r}: {type(exc).__name__}: {redact_text(str(exc))}"
            ) from None
        if isinstance(backend, LocalFS):
            manager.release(profile)
            raise PermissionError(
                f"profile {name!r} opens the local file system, which would bypass --mcp-root; "
                "refused"
            )
        _bound_remote_io(backend)
        opened = OpenedBackend(backend=backend, profile=profile, manager=manager)
        shared = [o for o in self._all_for(backend)
                  if bool(getattr(o.profile, "production", False)) != production]
        if shared:
            # Belt and braces: a session must never be both a production
            # profile's and an ordinary one's.
            manager.release(profile)
            raise PermissionError(
                f"profile {name!r} would share its connection with "
                f"{shared[0].profile.name!r}, which differs in the production flag; refused")
        with self._lock:
            # given up while it connected (a cancel, a timeout, a close):
            # released, never registered - decided under the lock a close
            # abandons it under, so a close that said "closed" never
            # leaves it registered
            given_up = slot.abandoned
            mine = self._scopes.setdefault(scope, {})
            reused = None if given_up else mine.get(bid)
            if not given_up and reused is None:
                mine[bid] = opened
            if not given_up:
                slot.result = (bid, reused, True) if reused is not None else (bid, opened, False)
            # Decided: no new open joins it from here on (it would be told
            # "given up" for a release under way), and it is no longer
            # being connected - a close from now on finds what was
            # registered (and releases it) instead of giving up a connect
            # that already registered its connection. A given-up one stays
            # lingering (counted) until its thread ends.
            slot.decided = True
            if self._connecting.get(scope, {}).get(bid) is slot:
                del self._connecting[scope][bid]
        if given_up:
            manager.release(profile)
            raise CancelledError(f"opening profile {name!r} was given up; its connection is closed")
        if reused is not None:  # a concurrent open of the same profile won
            manager.release(profile)
            return bid, reused, True
        return bid, opened, False

    def close(self, bid: str) -> bool:
        with self._lock:
            if bid in self._attached:
                raise ValueError(f"{bid!r} is the connection of an axross pane; it stays open")
            scope = self._scope()
            connecting = self._connecting.get(scope, {}).pop(bid, None)
            if connecting is not None:
                # (being connected: given up - its connection is released
                # when it comes; it counts toward the limit until then)
                connecting.abandon()
                if connecting.running:
                    self._lingering.setdefault(scope, {})[bid] = connecting
                return True
            opened = self._scopes.get(self._scope(), {}).pop(bid, None)
        if opened is None:
            return False
        (opened.manager or self._connections()).release(opened.profile)
        from core.mcp_server import _ABANDONED

        if _ABANDONED.alive(bid):
            # Calls on it did not stop (a server that stalls a request but
            # answers keepalives): only closing the connection ends their
            # waits - and frees the profile for a new remote_open.
            _tear_down(opened.backend, bid)
        return True

    def _release(self, opened_backends) -> None:
        for opened in opened_backends:
            if not opened.owned:
                continue
            try:
                (opened.manager or self._connections()).release(opened.profile)
            except Exception as exc:  # noqa: BLE001 - closing is best effort
                log.debug("remote close failed: %s", exc)

    def close_all(self) -> None:
        with self._lock:
            everything = [o for scope in self._scopes.values() for o in scope.values()]
            self._scopes.clear()
            self._attached.clear()  # the GUI's: dropped, never released
        self._release(everything)

    def _close_scope(self, scope: str) -> int:
        with self._lock:
            mine = self._scopes.pop(scope, {})
            # (its connects under way: given up - what they open later is
            # released, never registered under a scope that is gone)
            for slot in self._connecting.pop(scope, {}).values():
                slot.abandon()
            self._lingering.pop(scope, None)
        self._release(mine.values())
        return len(mine)

    @staticmethod
    def close_session(session_id: str) -> int:
        """Release what an ended HTTP session left open, in every registry
        of this process (core.mcp_http calls this on drop and on idle
        eviction). Returns the number of connections released."""
        return sum(r._close_scope(session_id) for r in list(RemoteRegistry._live))


def _host_key_errors() -> tuple[type, type]:
    """The SSH host-key exception types, or never-raised stand-ins when
    paramiko is not installed (no SSH backend can connect then)."""
    try:
        from core.ssh_client import HostKeyMismatchError, UnknownHostKeyError
    except ImportError:

        class _Never(Exception):
            pass

        return _Never, _Never
    return UnknownHostKeyError, HostKeyMismatchError


#: Profiles in one page of list_remote_profiles (a few hundred bytes a
#: row: a page stays well under a client's line limit).
PROFILE_PAGE = 1000

_PROFILE_FIELDS = ("name", "protocol", "host", "port", "username", "auth_type", "store_password")


def protocol_registry() -> list[dict]:
    """Every protocol axross has a backend for, from the backend registry
    as it is at run time: its id, name, how it signs in, its default port,
    whether it is this machine's own disk. No import of a backend's SDK, no
    network, no secret."""
    from core.backend_registry import all_backends

    out = []
    for info in all_backends():
        caps = info.capabilities
        out.append({
            "protocol": info.protocol_id,
            "name": info.display_name,
            "credential": info.credential_kind.name.lower(),
            "default_port": int(info.default_port or 0),
            "is_local": bool(getattr(caps, "is_local", False)),
        })
    return sorted(out, key=lambda p: p["protocol"])


def _build_remote(env: GroupEnv) -> list:
    registry = env.remote

    def _profiles(args, ctx):
        from core.profiles import ProfileManager

        offset = _int_arg(args, "offset", 0, 0, 10_000_000)
        limit = _int_arg(args, "max_profiles", PROFILE_PAGE, 1, PROFILE_PAGE)
        opened = dict(registry.entries())
        known = {p["protocol"]: p["name"] for p in protocol_registry()}
        manager = ProfileManager()
        # No secret is read for the list - not even to see whether one is
        # there: profiles come without their keyring fields (peek). Where
        # the answer would depend on a keyring entry (a password kept there,
        # an Azure key), it is said to be unknown (needs_secret: null).
        # A profile is named by its key: one whose name field differs, or
        # whose key holds control characters, is left out (counted).
        # What a sandbox's allowed hosts refuse is not even named - nor
        # counted: it is gated before the paging and the counts, so neither
        # total, left_out nor a short page tells that something is hidden.
        names = []
        profiles = {}
        left_out = 0
        for name in manager.list_names():
            profile = manager.peek(name)
            if profile is None:
                continue
            if registry._gate is not None:
                try:
                    registry._gate(profile)
                except PermissionError:
                    continue
            if profile_key_problem(name, profile):
                left_out += 1
                continue
            names.append(name)
            profiles[name] = profile
        out = []
        for name in names[offset:offset + limit]:
            profile = profiles[name]
            proto = getattr(profile, "protocol", "")
            ok, reason = openable(profile)
            needs = bool(password_prompt_needed(profile))
            kept = bool(getattr(profile, "store_password", False))
            azure = proto in ("azure_blob", "azure_files")
            if azure and needs and not kept:
                # (its connection string or SAS token may be in the keyring:
                # not known without reading it)
                needs_secret = None
                ok, reason = True, ""
            elif needs and kept:
                needs_secret = None
            elif proto in ("sftp", "scp") and getattr(profile, "auth_type", "") == "key":
                # (whether the key file wants a passphrase is not known
                # without reading it - and a passphrase is never stored)
                needs_secret = None
            else:
                needs_secret = needs and not kept
            row = {field: getattr(profile, field, None) for field in _PROFILE_FIELDS}
            row["name"] = name
            bid = f"profile:{name}"
            row.update(
                production=bool(getattr(profile, "production", False)),
                open_as=bid if bid in opened else None,
                openable=ok,
                reason=reason,
                # (true: only a password or passphrase to store in the GUI
                # is missing; null: one is expected in the keyring - whether
                # it is there is not read; never the secret itself)
                needs_secret=needs_secret,
                protocol_name=known.get(proto, None),
            )
            out.append(row)
        end = offset + limit
        result = {
            "profiles": out,
            "total": len(names),
            "next_offset": end if end < len(names) else None,
            "left_out": left_out,
            # (the profile file could not be read whole - too big, broken:
            # the list may be short, said rather than silent)
            "incomplete": bool(getattr(manager, "_file_not_fully_loaded", False)),
        }
        if offset == 0:
            result["protocols"] = protocol_registry()
        return result

    def _open(args, ctx):
        bid, opened, reused = registry.open(
            _str_arg(args, "profile"), cancel=getattr(ctx, "cancel_event", None)
        )
        production = bool(getattr(opened.profile, "production", False))
        return {
            "backend": bid,
            "profile": opened.profile.name,
            "protocol": opened.profile.protocol,
            "class": type(opened.backend).__name__,
            "production": production,
            "writable": env.allow_write and not production,
            "reused": reused,
        }

    def _close(args, ctx):
        bid = _str_arg(args, "backend")
        if not registry.close(bid):
            raise ValueError(f"no open backend {bid!r} in this session; see list_backends")
        return {"backend": bid, "closed": True}

    return [
        _tool(
            "remote_profiles",
            "List saved connection profiles, whether open_remote_profile can open each.\n"
            "Use when: the name for open_remote_profile.\n"
            "Instead: list_backends for what is open.\n"
            "Behavior: read-only; no network/keyring/secret; skips misnamed profiles.\n"
            "Returns: {profiles: [{name, protocol(_name), host, port, username, auth_type, "
            "store_password, production, open_as, openable, reason, needs_secret}], "
            "next_offset, total, left_out, incomplete, protocols}.",
            {
                "offset": _int_prop(
                    "Profiles to skip; pass the previous call's next_offset to continue.",
                    minimum=0,
                    maximum=10_000_000,
                    default=0,
                ),
                "max_profiles": _int_prop(
                    "Return at most this many; next_offset is null after the last.",
                    minimum=1,
                    maximum=PROFILE_PAGE,
                    default=PROFILE_PAGE,
                ),
            },
            _profiles,
            group="remote",
            accepts_backend=False,
        ),
        _tool(
            "remote_open",
            "Connect a saved profile as backend 'profile:<name>' for this session.\n"
            "Use when: files on a remote server or cloud store are needed.\n"
            "Instead: list_remote_profiles to list profiles; close_remote_profile when done.\n"
            "Requires: a profile that needs no prompt (password in the keyring, host key "
            "trusted).\n"
            "Behavior: changes no files; opens a network connection and holds one of 8 "
            "session slots (a ninth fails: 'call close_remote_profile first'). "
            f"A repeat returns the open one (reused=true).\n"
            f"Returns: {{backend, profile, protocol, {T.CLASS_TEXT}, production, writable, "
            "reused}.",
            {
                "profile": {
                    "type": "string",
                    "minLength": 1,
                    "description": "The saved profile's name, exactly as list_remote_profiles "
                    "lists it, e.g. 'nas'.",
                }
            },
            _open,
            group="remote",
            required=("profile",),
            timeout_class="walk",
            accepts_backend=False,
        ),
        _tool(
            "remote_close",
            "Disconnect a profile that open_remote_profile opened in this session.\n"
            "Use when: done with a remote backend, or to free a slot.\n"
            "Instead: list_backends to see what is open.\n"
            "Behavior: changes no files; the id stops working and calls stuck on it end. "
            "A repeat fails with 'no open backend'. A connection lent by an "
            "axross pane (lent in list_backends) is refused.\n"
            "Returns: {backend, closed: true}.",
            {
                "backend": {
                    "type": "string",
                    "minLength": 1,
                    "description": "The backend id open_remote_profile returned, e.g. 'profile:nas'.",
                }
            },
            _close,
            group="remote",
            required=("backend",),
            accepts_backend=False,
        ),
    ]


# ---------------------------------------------------------------------------
# transfer
# ---------------------------------------------------------------------------

_MAX_TRANSFER_FILES = 10_000
_DEFAULT_MAX_FILE_BYTES = 10 * (1 << 30)


class SourceTooLarge(OSError):
    """A source sent more bytes than the call's byte cap (a server can say
    a file has 5 bytes and send gigabytes)."""


class _Budget:
    """Bytes one call may still read from its sources, shared by them."""

    def __init__(self, limit: int | None) -> None:
        self.limit = limit
        self.used = 0

    def take(self, count: int) -> None:
        self.used += count
        if self.limit is not None and self.used > self.limit:
            raise SourceTooLarge(f"the source sent more than {self.limit} bytes "
                                 "(the call's max_file_bytes); stopped")


class _CancelAwareHandle:
    """A read handle that polls the call's cancellation before every read
    and counts what it reads against the call's byte budget."""

    def __init__(self, handle, ctx, budget: "_Budget | None" = None) -> None:
        self._handle = handle
        self._ctx = ctx
        self._budget = budget

    def read(self, *args):
        self._ctx.check_cancel()
        data = self._handle.read(*args)
        if self._budget is not None and data:
            self._budget.take(len(data))
        return data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def close(self) -> None:
        self._handle.close()

    def __getattr__(self, name):
        return getattr(self._handle, name)


class _CancelAwareSource:
    """The source backend of a resumable copy, with cancel-polling reads, so
    tasks/cancel stops it within one segment (the manifest keeps the done
    segments for the next run)."""

    def __init__(self, backend, ctx, budget: "_Budget | None" = None) -> None:
        self._backend = backend
        self._ctx = ctx
        self._budget = budget

    def open_read(self, *args, **kwargs):
        return _CancelAwareHandle(self._backend.open_read(*args, **kwargs), self._ctx,
                                  self._budget)

    def __getattr__(self, name):
        attr = getattr(self._backend, name)
        if name == "open_read_range":
            return lambda *a, **k: _CancelAwareHandle(attr(*a, **k), self._ctx, self._budget)
        return attr


def _source_mode(backend, path: str) -> int | None:
    """The st_mode of *path* itself (not following a link) where the
    backend can tell: SFTP's lstat, the local file system's. None
    elsewhere (the byte budget still bounds what is read)."""
    import stat as _stat  # noqa: F401 - for callers' S_IS* checks

    sftp = getattr(backend, "sftp", None)
    try:
        if sftp is not None:
            return int(sftp.lstat(path).st_mode)
        if _is_local(backend):
            return os.lstat(path).st_mode
    except (OSError, AttributeError, TypeError, ValueError):
        return None
    except Exception:  # noqa: BLE001 - a backend's own error: not known
        return None
    return None


def _special_source(backend, path: str, item=None) -> str | None:
    """Why *path* is no regular file to copy, or None. On a remote: a
    symlink (the server follows it when reading: /zero -> /dev/zero), a
    device, a FIFO, a socket. On the local disk a link is followed - the
    root check already refused one that leaves the root - and what it
    reaches must be a regular file."""
    import stat as _stat

    if _is_local(backend):
        try:
            mode = os.stat(path).st_mode
        except OSError:
            return None
        return None if _stat.S_ISREG(mode) or _stat.S_ISDIR(mode) else "special-file"
    if item is not None and getattr(item, "is_link", False):
        return "symlink"
    mode = _source_mode(backend, path)
    if mode is None:
        return None
    if _stat.S_ISLNK(mode):
        return "symlink"
    if _stat.S_ISDIR(mode) or _stat.S_ISREG(mode):
        return None
    return "special-file"


#: Characters a name taken from another machine may not bring into a local
#: name (a newline split a file's line in every listing and log).
def _unsafe_name(name: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in name)


class _WalkCap:
    """The entries a whole-tree walk (index_build, duplicates_scan) may
    visit: ``max_files``, by default 100,000 on a remote (a server that
    lists without end) and 1,000,000 locally. Reached, the walk stops and
    the result says ``truncated``."""

    REMOTE_DEFAULT = 100_000
    LOCAL_DEFAULT = 1_000_000

    def __init__(self, env, backend, args) -> None:
        remote = env.remote is not None and env.remote.holds(backend)
        default = self.REMOTE_DEFAULT if remote else self.LOCAL_DEFAULT
        self.limit = _int_arg(args, "max_files", default, 1, self.LOCAL_DEFAULT)
        self.reached = False

    def count(self, scanned) -> None:
        if int(scanned) >= self.limit:
            self.reached = True

    @staticmethod
    def prop() -> dict:
        prop = _int_prop("Visit at most this many entries (files and folders together); "
                         "reaching it stops the walk and "
                         "sets truncated=true. Default 1,000,000 on the local backend, "
                         "100,000 on a remote one.", minimum=1, maximum=1_000_000,
                         default=1_000_000)
        prop.pop("default")  # it depends on the backend
        return prop


def _whole_or_raise(size: int, sent, backend, path: str) -> int:
    """The bytes a copy wrote to *path* on *backend* (*sent* when the copy
    counted them, else the destination's size); :class:`ShortCopy` when
    that is not the source's reported *size*."""
    got = int(sent) if sent else int(getattr(backend.stat(path), "size", 0) or 0)
    if got != int(size):
        raise ShortCopy(f"the source reported {int(size)} bytes and sent {got}; "
                        "not a complete copy")
    return got


def _sends_more_than(backend, path: str, size: int) -> bool:
    """Whether *path* has a byte past *size* (a server that reported 5
    bytes and holds 30 MiB). Seeks there; a stream that cannot seek is not
    asked (False)."""
    try:
        with backend.open_read(path) as fh:
            if not callable(getattr(fh, "seek", None)):
                return False
            fh.seek(size)
            return bool(fh.read(1))
    except (OSError, ValueError, io.UnsupportedOperation):
        return False


def _ensure_dir(backend, path: str) -> None:
    """Create *path* and missing parents (idempotent)."""
    if backend.exists(path) and backend.is_dir(path):
        return
    parent = backend.parent(path)
    if parent and parent != path:
        _ensure_dir(backend, parent)
    try:
        backend.mkdir(path)
    except OSError:
        if not (backend.exists(path) and backend.is_dir(path)):
            raise


def _build_transfer(env: GroupEnv) -> list:
    from core.redaction import redact_text

    def _ends(args, *, mutate_source: bool):
        src_backend = env.backend_by_id(args.get("src_backend"))
        dst_backend = env.backend_by_id(args.get("dst_backend"))
        raw_src = _str_arg(args, "src")
        if mutate_source:
            src = env.entry_path(raw_src, src_backend)
            env.refuse_root(src, src_backend, "transfer source")
        else:
            src = env.scope_path(raw_src, src_backend)
        dst = env.write_path(_str_arg(args, "dst"), dst_backend)
        env.refuse_root(dst, dst_backend, "transfer destination")
        if src_backend is dst_backend and src == dst:
            raise ValueError("src and dst are the same path")
        return src_backend, src, dst_backend, dst

    def _copy(args, ctx):
        fields = {
            "src_backend": args.get("src_backend") or "local",
            "src": args.get("src"),
            "dst_backend": args.get("dst_backend") or "local",
            "dst": args.get("dst"),
        }

        def work():
            from core import copy_resume as CR
            from core import scripting as S
            from core.mcp_server import CancelledError
            from core.path_policy import safe_join

            sb, src, db, dst = _ends(args, mutate_source=False)
            overwrite = _bool_arg(args, "overwrite", False)
            resumable = _bool_arg(args, "resumable", False)
            max_files = _int_arg(args, "max_files", 1000, 1, _MAX_TRANSFER_FILES)
            max_depth = _int_arg(args, "subfolder_levels", 10, 0, 50)
            max_file_bytes = _int_arg(
                args, "max_file_bytes", _DEFAULT_MAX_FILE_BYTES, 1, 1 << 50
            )
            entries: list[dict] = []

            def record(s, d, size, action, **extra):
                entries.append({"src": s, "dst": d, "size": size, "action": action, **extra})

            def one(s: str, d: str, size: int, item=None) -> None:
                try:
                    d = env.write_path(d, db)
                except PermissionError as exc:
                    # A protected place (a .git hook, a shell start file):
                    # this file is left out, the rest of the tree goes on
                    # and the report says what landed and what did not.
                    record(s, d, size, "skipped", reason="protected",
                           error=redact_text(str(exc)))
                    return
                except ValueError as exc:
                    # A name the destination refuses (C:.. from a hostile
                    # listing): this entry is left out, not the whole copy.
                    record(s, d, size, "skipped", reason="unsafe-name",
                           error=redact_text(str(exc)))
                    return
                if size > max_file_bytes:
                    record(s, d, size, "skipped", reason="too-large")
                    return
                why = _special_source(sb, s, item)
                if why is not None:
                    # A symlink is followed by the server when read (/zero
                    # -> /dev/zero filled the disk), a device or FIFO never
                    # ends: only regular files are copied.
                    record(s, d, size, "skipped", reason=why)
                    return
                if not resumable and not overwrite and db.exists(d):
                    record(s, d, size, "skipped", reason="exists")
                    return
                if _is_local(sb):
                    # A local link is followed: its target's size is what
                    # the copy must bring (a listing gave the link's own).
                    try:
                        size = os.stat(s).st_size
                    except OSError:
                        pass
                ctx.check_cancel()
                # What the source really sends counts, not what it said its
                # size was; the cap and a cancel stop the copy mid-file and
                # the partial destination is removed.
                budget = _Budget(max_file_bytes)
                try:
                    _ensure_dir(db, db.parent(d))
                    if resumable:
                        report = CR.resumable_copy(
                            _CancelAwareSource(sb, ctx, budget),
                            s,
                            db,
                            d,
                            overwrite=overwrite,
                            progress=lambda done, total: ctx.progress(
                                float(done), float(total), f"copied {done} bytes of {s}"
                            ),
                        )
                        if not report.completed:
                            raise OSError("the resumable copy did not complete")
                        if _sends_more_than(sb, s, size) or int(
                                getattr(db.stat(d), "size", 0) or 0) != size:
                            # It copied the size the source gave; the source
                            # holds more. Not a complete copy: no file.
                            _remove_quietly(db, d)
                            record(s, d, size, "error", reason="size-mismatch",
                                   error="the source sends more bytes than the size it "
                                         "reports; the copy was removed")
                            return
                        record(
                            s,
                            d,
                            size,
                            "copied",
                            bytes=report.bytes_transferred,
                            resumed_segments=report.segments_skipped,
                        )
                    elif sb is db:
                        # One backend: its own copy (the bytes never pass
                        # through here); the source is a regular file.
                        moved = S.copy(sb, s, db, d, overwrite=overwrite)
                        _whole_or_raise(size, None, db, d)
                        record(s, d, size, "copied", bytes=size)
                    else:
                        from core.server_ops import stream_copy_between_backends

                        if not overwrite and db.exists(d):
                            raise FileExistsError(d)
                        with S._mutation_gate(db, f"copy {s!r} to {d!r}"):
                            moved = stream_copy_between_backends(
                                _CancelAwareSource(sb, ctx, budget), s, db, d,
                                expected_size=size)
                        _whole_or_raise(size, moved, db, d)
                        record(s, d, size, "copied", bytes=size)
                    if _is_local(db):
                        # Files the groups create are the user's alone.
                        try:
                            os.chmod(d, 0o600)
                        except OSError:
                            pass
                except CancelledError:
                    raise
                except ShortCopy as exc:
                    # Another byte count than the source reported: the copy
                    # is removed, the entry says why (never complete).
                    _remove_quietly(db, d)
                    record(s, d, size, "error", reason="size-mismatch",
                           error=redact_text(str(exc)))
                except SourceTooLarge:
                    record(s, d, size, "skipped", reason="too-large", bytes=budget.used)
                except FileExistsError:
                    record(s, d, size, "skipped", reason="exists")
                except Exception as exc:  # noqa: BLE001 - one file must not end a tree copy
                    record(s, d, size, "error", error=redact_text(f"{type(exc).__name__}: {exc}"))

            def copied() -> int:
                return sum(1 for e in entries if e["action"] == "copied")

            # Every part of the tree left out gets a record and makes the
            # copy incomplete: dropped silently, a partial copy looked whole
            # to an agent that deletes the source next (bulk_copy, 0.12.10).
            truncated = False
            top = sb.stat(src)
            if not getattr(top, "is_dir", False):
                one(src, dst, int(getattr(top, "size", 0) or 0), top)
            else:
                queue: list[tuple[str, str, int]] = [(src, dst, 0)]
                while queue and not truncated:
                    ctx.check_cancel()
                    cur_src, cur_dst, depth = queue.pop(0)
                    try:
                        children = sorted(sb.list_dir(cur_src), key=lambda c: c.name)
                    except OSError as exc:
                        record(cur_src, cur_dst, 0, "error", folder=True,
                               error=redact_text(f"{type(exc).__name__}: {exc}"))
                        continue
                    for child in children:
                        name = getattr(child, "name", "")
                        if not name or name in (".", ".."):
                            continue
                        size = int(getattr(child, "size", 0) or 0)
                        try:
                            if _unsafe_name(name):
                                raise ValueError("control character in the name")
                            child_src = safe_join(sb, cur_src, name)
                            child_dst = safe_join(db, cur_dst, name)
                        except ValueError:
                            record(cur_src, cur_dst, size, "skipped", reason="unsafe-name",
                                   name=redact_text(repr(name)))
                            continue
                        if getattr(child, "is_link", False) and not (
                                _is_local(sb) and os.path.isfile(child_src)):
                            # A remote server follows a link when read (/zero ->
                            # /dev/zero); a local link to a file is copied as the
                            # file, as copy_tree does, once the root check below
                            # has resolved it.
                            record(child_src, child_dst, size, "skipped", reason="symlink")
                            continue
                        if _confined(env, sb, child_src) is None:
                            record(child_src, child_dst, size, "skipped", reason="outside-root")
                            continue
                        if getattr(child, "is_dir", False):
                            if depth < max_depth:
                                queue.append((child_src, child_dst, depth + 1))
                            else:
                                truncated = True
                                record(child_src, child_dst, 0, "skipped", reason="max-depth")
                            continue
                        if copied() >= max_files:
                            truncated = True
                            break
                        one(child_src, child_dst, size, child)
                        ctx.progress(float(copied()), None, f"copied {child_src}")
            from core.mcp_server import _bulk_copy_complete

            return {
                "src": src,
                "dst": dst,
                "copied": copied(),
                "truncated": truncated,
                "complete": _bulk_copy_complete(entries, truncated),
                "entries": entries,
            }

        def ok(r):
            skipped = sum(1 for e in r["entries"] if e["action"] == "skipped")
            errors = sum(1 for e in r["entries"] if e["action"] == "error")
            return {**fields, "copied": r["copied"], "skipped": skipped, "errors": errors}

        return _audited(env, "transfer_copy", fields, work, ok)

    def _move(args, ctx):
        fields = {
            "src_backend": args.get("src_backend") or "local",
            "src": args.get("src"),
            "dst_backend": args.get("dst_backend") or "local",
            "dst": args.get("dst"),
        }

        def work():
            from core import scripting as S

            sb, src, db, dst = _ends(args, mutate_source=True)
            if _is_dir(sb, src):
                raise ValueError("move_file_to_backend moves one file; copy a folder with copy_path_to_backend")
            if db.exists(dst):
                raise FileExistsError(f"destination exists: {dst}")
            if sb is db and env.refuse_moved_links is not None:
                env.refuse_moved_links(src, dst, sb)  # a link is moved as the link
            ctx.check_cancel()
            _ensure_dir(db, db.parent(dst))
            if sb is db:
                moved = S.move(sb, src, db, dst, overwrite=False)  # a rename
            else:
                item = sb.stat(src)
                why = _special_source(sb, src, item)
                if why is not None:
                    raise ValueError(f"move_file_to_backend moves regular files; {src} is a {why}")
                from core.server_ops import stream_copy_between_backends

                # The bytes the source sends count, cancellable, with the
                # size it gave plus slack as the cap.
                # The size the source says: a local link is followed (its
                # target is what is read), a remote link was refused above.
                said = int(getattr(item, "size", 0) or 0)
                if _is_local(sb):
                    try:
                        said = os.stat(src).st_size
                    except OSError:
                        pass
                budget = _Budget(said + (16 << 20))
                with S._mutation_gate(db, f"move {src!r} to {dst!r}"), \
                        S._mutation_gate(sb, f"remove {src!r} after moving it"):
                    moved = stream_copy_between_backends(
                        _CancelAwareSource(sb, ctx, budget), src, db, dst,
                        expected_size=said)
                    try:
                        # Only a whole copy lets the source go: a server that
                        # said 1 MiB and sent 10 bytes kept nothing else.
                        moved = _whole_or_raise(said, moved, db, dst)
                    except Exception:
                        _remove_quietly(db, dst)
                        raise
                    try:
                        sb.remove(src)
                    except Exception:
                        try:
                            db.remove(dst)  # the source stays: so does nothing else
                        except Exception as undo_exc:  # noqa: BLE001
                            log.warning("transfer_move: undo of %s failed: %s", dst, undo_exc)
                        raise
                if _is_local(db):
                    try:
                        os.chmod(dst, 0o600)
                    except OSError:
                        pass
            if not moved:
                moved = int(getattr(db.stat(dst), "size", 0) or 0)
            return {"src": src, "dst": dst, "bytes": int(moved)}

        return _audited(
            env, "transfer_move", fields, work, lambda r: {**fields, "bytes": r["bytes"]}
        )

    ends = {
        "src_backend": {
            "type": "string",
            "minLength": 1,
            "description": "Backend id of the source, from list_backends, e.g. 'profile:nas'; "
            "omit for the default backend.",
        },
        "src": _path_prop(
            "Source path on src_backend (absolute, or relative to the MCP root)."
        ),
        "dst_backend": {
            "type": "string",
            "minLength": 1,
            "description": "Backend id of the destination, from list_backends; omit for the "
            "default backend.",
        },
        "dst": _path_prop(
            "Destination on dst_backend (absolute, or relative to the MCP root): the file, or "
            "for a source folder the folder that becomes its copy. Parents are created."
        ),
    }
    return [
        _tool(
            "transfer_copy",
            "Copy a file or folder tree to another backend, or resumably within one.\n"
            "Use when: data must cross backends, or a big copy should be resumable.\n"
            "Instead: copy_tree within one backend; move_file_to_backend to move a file.\n"
            "Behavior: never changes the source; within one backend and resumable=false it "
            "copies as copy_tree does. Existing files are skipped unless overwrite=true "
            "(destructive). Local links to files are copied as files; "
            "other links and special files are skipped. Each skipped entry has a reason; "
            "a secret file's is outside-root. resumable=true with the same arguments "
            "continues an interrupted run. Mode and mtime are not kept.\n"
            "Returns: {src, dst, copied, truncated, complete, entries}; entry fields and "
            "reasons explained in outputSchema.",
            {
                **ends,
                "overwrite": _bool_prop(
                    "Replace destination files that exist (false: skip them, reason exists).",
                    default=False,
                ),
                "resumable": _bool_prop(
                    "Copy in 4 MiB segments that a repeated call can resume after an "
                    "interruption.",
                    default=False,
                ),
                "max_files": _int_prop(
                    "Copy at most this many files; more sets truncated=true.",
                    minimum=1,
                    maximum=_MAX_TRANSFER_FILES,
                    default=1000,
                ),
                "subfolder_levels": _int_prop(
                    T.descend_text("src"),
                    minimum=0,
                    maximum=50,
                    default=10,
                ),
                "max_file_bytes": _int_prop(
                    "Skip files larger than this many bytes (reason too-large), also when a "
                    "source sends more than it reported. Default 10 GiB.",
                    minimum=1,
                    maximum=1 << 50,
                    default=_DEFAULT_MAX_FILE_BYTES,
                ),
            },
            _copy,
            group="transfer",
            required=("src", "dst"),
            write=True,
            timeout_class="long",
            accepts_backend=False,
        ),
        _tool(
            "transfer_move",
            "Move one file to another backend: copy, check the byte count, delete the "
            "source.\n"
            "Use when: a file must leave one backend for another.\n"
            "Instead: move_path within one backend (folders too); for a folder across "
            "backends copy_path_to_backend, then delete_path.\n"
            "Behavior: destructive for the source, deleted only after a complete copy; a "
            "failed copy removes the partial destination and the source stays. "
            f"A repeat fails with 'destination exists'. No size cap, not "
            "resumable (copy_path_to_backend is). An existing destination or a folder "
            f"fails. {T.SECRET_TAG}\n"
            "Returns: {src, dst, bytes}.",
            {
                **ends,
                "src": _path_prop(
                    "The source file on src_backend, not a folder (absolute, or relative to "
                    "the MCP root)."
                ),
                "dst": _path_prop(
                    "The destination file on dst_backend (absolute, or relative to the MCP "
                    "root); it must not exist. Parents are created."
                ),
            },
            _move,
            group="transfer",
            required=("src", "dst"),
            write=True,
            timeout_class="long",
            accepts_backend=False,
        ),
    ]


# ---------------------------------------------------------------------------
# extensions
# ---------------------------------------------------------------------------

#: Why the MCP server lists extensions but never runs one.
EXTENSIONS_NOT_RUNNABLE = (
    "extensions are GUI plugins: activate(api) receives the Qt ExtensionAPI "
    "(ui/extension_host.py) and can only add menu actions, context actions and docks; "
    "there is no headless action to call, and loading one runs its code with the "
    "user's rights - so the MCP server only reports them"
)


def _build_extensions(env: GroupEnv) -> list:
    from core import extensions as EX

    def _rows() -> tuple[bool, list[dict]]:
        allowed = EX.extensions_allowed()
        enabled = EX.enabled_ids()
        rows = []
        for info in EX.discover():
            on = info.ext_id in enabled
            rows.append(
                {
                    "id": info.ext_id,
                    "name": info.name,
                    "version": info.version,
                    "description": info.description,
                    "author": info.author,
                    "source": info.source,
                    "enabled": on,
                    "loadable": not info.error,
                    "error": info.error,
                    # What the GUI loads at start: switched on, valid, and
                    # not blocked by the security mode.
                    "active": allowed and on and not info.error,
                }
            )
        return allowed, rows

    def _list(args, ctx):
        allowed, rows = _rows()
        wanted = args.get("name")
        if wanted is not None:
            rows = [r for r in rows if wanted in (r["id"], r["name"])]
            if not rows:
                raise ValueError(f"no extension {wanted!r}; list_extensions without name lists "
                                 "them")
        return {
            "allowed": allowed,
            "runnable_over_mcp": False,
            "why_not_runnable": EXTENSIONS_NOT_RUNNABLE,
            "extensions": rows,
        }

    row = (
        "{id ('user:<name>' or 'bundled:<name>'), name, version, description, author, source, "
        "enabled, loadable, error, active}"
    )
    return [
        _tool(
            "extensions_list",
            "List the installed axross extensions (app plugins) and their state, or the one "
            "named.\n"
            "Use when: the user asks about the app's plugins or why one does not load; none "
            "can be invoked over MCP.\n"
            "Instead: list_scripts (with --mcp-allow-scripts) for scripts it can run.\n"
            "Behavior: read-only; imports nothing. Extensions add app menus only; they "
            f"are {T.PARANOID_TAG}. A name that matches none fails.\n"
            "Returns: {allowed (extensions may load), runnable_over_mcp (always false), "
            f"why_not_runnable, extensions: [{row}]}}.",
            {
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Only the extension whose id (e.g. 'bundled:arcade') or "
                    "name this is. Default: all.",
                }
            },
            _list,
            group="extensions",
            accepts_backend=False,
        ),
    ]


# ---------------------------------------------------------------------------
# exec
# ---------------------------------------------------------------------------

#: How a script reaches each POSIX interpreter: on stdin, arguments after it.
_POSIX_INTERPRETERS = {
    "sh": "sh -s --",
    "bash": "bash -s --",
    "python3": "python3 -",
    "perl": "perl -",
}
_MAX_EXEC_OUTPUT = 16 * 1024 * 1024
#: remote_exec / remote_script ``timeout``: a minute below the tools' own deadline
#: (core.mcp_server's "long" class, 30 min), so a command that runs out is
#: answered as such, not cut off by the deadline first.
_MAX_EXEC_TIMEOUT = 1740


def _exec_kind(backend) -> str | None:
    """posix-shell, powershell (WinRM), ios-show (Cisco) or None."""
    if not callable(getattr(backend, "exec", None)):
        return None
    name = type(backend).__name__
    if name == "WinRMSession":
        return "powershell"
    if name == "CiscoTelnetSession":
        return "ios-show"
    return "posix-shell"


def _exec_result(result) -> dict:
    return {
        "returncode": int(result.returncode),
        "stdout": result.stdout.decode("utf-8", "replace"),
        "stderr": result.stderr.decode("utf-8", "replace"),
        "truncated_stdout": bool(result.truncated_stdout),
        "truncated_stderr": bool(result.truncated_stderr),
    }


def _build_exec(env: GroupEnv) -> list:
    import hashlib
    import shlex

    def target(args):
        backend = env.resolve_backend(args)
        kind = _exec_kind(backend)
        if kind is None:
            raise ValueError(
                f"backend {args.get('backend') or 'default'!r} ({type(backend).__name__}) has no "
                "remote shell; list_backends with can_run_commands=true lists the ones that do"
            )
        if env.remote is not None:
            env.remote.refuse_production(backend)
        return backend, kind

    def common(args):
        timeout = args.get("timeout", 60)
        if timeout is None:
            timeout = 60
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
                or not 1 <= timeout <= _MAX_EXEC_TIMEOUT:
            raise ValueError(f"timeout must be a number of seconds, 1 to {_MAX_EXEC_TIMEOUT}")
        cap = _int_arg(args, "max_output", 1024 * 1024, 1, _MAX_EXEC_OUTPUT)
        variables = args.get("env") or {}
        if not isinstance(variables, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in variables.items()
        ):
            raise ValueError("env must be an object of string values")
        return timeout, cap, variables or None

    def run(tool, args, backend, kind, command, stdin, timeout, cap, variables):
        from core.security_mode import current_policy

        # Checked at the call too: the mode can change after the tools were built.
        if not current_policy().allow_remote_exec:
            raise PermissionError("the security mode does not allow remote commands")
        sent = command
        if kind == "posix-shell" and variables:
            # Exported in the command line: SSH's env requests are dropped
            # by sshd unless AcceptEnv names the variable.
            from core.exec_util import sh_env_prefix

            try:
                sent = sh_env_prefix(variables, tool) + command
            except OSError as exc:
                raise ValueError(str(exc)) from None
            variables = None
        fields = {
            "backend": args.get("backend") or "default",
            "class": type(backend).__name__,
            "command_sha256": hashlib.sha256(command.encode()).hexdigest()[:16],
            "command_len": len(command),
            "stdin_len": len(stdin) if stdin is not None else 0,
        }
        if tool == "remote_script":
            fields["script"] = True  # audited as run_backend_command with a script
        return _audited(
            env,
            tool,
            fields,
            lambda: backend.exec(
                sent,
                timeout=timeout,
                stdin=stdin,
                stdout_cap=cap,
                stderr_cap=min(cap, 1024 * 1024),
                env=variables,
            ),
            lambda r: {**fields, "returncode": r.returncode},
        )

    def _remote_exec(args, ctx):
        has_script = args.get("script") is not None
        if has_script == (args.get("command") is not None):
            raise ValueError("run_backend_command takes command or script, exactly one")
        if has_script:
            return _remote_script(args, ctx)
        for key in ("interpreter", "args"):
            if args.get(key) is not None:
                raise ValueError(f"{key} goes with script, not with command")
        backend, kind = target(args)
        command = _str_arg(args, "command")
        stdin = args.get("stdin")
        if stdin is not None and not isinstance(stdin, str):
            raise ValueError("stdin must be a string")
        timeout, cap, variables = common(args)
        data = stdin.encode("utf-8") if stdin is not None else None
        return _exec_result(
            run("remote_exec", args, backend, kind, command, data, timeout, cap, variables)
        )

    def _remote_script(args, ctx):
        if args.get("stdin") is not None:
            raise ValueError("a script goes to the interpreter's stdin: stdin goes with "
                             "command only")
        backend, kind = target(args)
        script = _str_arg(args, "script")
        interpreter = args.get("interpreter") or ("powershell" if kind == "powershell" else "sh")
        extra = args.get("args") or []
        if not isinstance(extra, list) or not all(isinstance(a, str) for a in extra):
            raise ValueError("args must be a list of strings")
        timeout, cap, variables = common(args)
        if kind == "ios-show":
            raise ValueError("a Cisco device runs single show commands only; use run_backend_command")
        if kind == "powershell":
            if interpreter != "powershell":
                raise ValueError(
                    "a WinRM host runs PowerShell scripts only (interpreter=powershell)"
                )
            if extra:
                raise ValueError(
                    "PowerShell scripts take no args here; put the values into the script"
                )
            return _exec_result(
                run("remote_script", args, backend, kind, script, None, timeout, cap, variables)
            )
        if interpreter not in _POSIX_INTERPRETERS:
            raise ValueError(
                f"interpreter must be one of {sorted(_POSIX_INTERPRETERS)} on a POSIX shell"
            )
        command = " ".join([_POSIX_INTERPRETERS[interpreter], *map(shlex.quote, extra)])
        return _exec_result(
            run(
                "remote_script",
                args,
                backend,
                kind,
                command,
                script.encode("utf-8"),
                timeout,
                cap,
                variables,
            )
        )

    def env_prop(what):
        return {
            "type": "object",
            "propertyNames": {"pattern": "^[A-Za-z_][A-Za-z0-9_]*$"},
            "additionalProperties": {"type": "string"},
            "description": f"Environment variables for the {what} as {{NAME: value}}, e.g. "
            "{\"LANG\": \"C\"}. On POSIX shells they are exported in the command line, so "
            "other users of the host may see the values: pass no secrets this way.",
        }

    def timeout_prop(what):
        return {
            "type": "number",
            "minimum": 1,
            "maximum": _MAX_EXEC_TIMEOUT,
            "default": 60,
            "description": f"Seconds the {what} may run (at most {_MAX_EXEC_TIMEOUT}, below "
            "the call's 30 min); longer fails with a timeout error and returns no output.",
        }
    cap_prop = _int_prop(
        "Most bytes of stdout kept; stderr keeps min(max_output, 1 MiB). truncated_stdout "
        "/ truncated_stderr tell when output was cut.",
        minimum=1,
        maximum=_MAX_EXEC_OUTPUT,
        default=1024 * 1024,
    )
    result = "{returncode, stdout, stderr, truncated_stdout, truncated_stderr} (text, UTF-8 " \
        "with undecodable bytes replaced)"
    gate = "Requires: a backend that list_backends gives commands (not null).\n"
    return [
        _tool(
            "remote_exec",
            "Run one command line, or a script, on a remote host (SSH, Telnet, ADB, WinRM, "
            "Cisco).\n"
            "Use when: a shell command is needed there (ps, df, a Cisco show), or a script "
            "with loops.\n"
            "Instead: run_script on this machine; the file tools for files.\n"
            f"{gate}"
            "Behavior: destructive - runs with the profile user's rights. Refused on "
            "production profiles. Give command or script, not both; Cisco runs no scripts. "
            "A non-zero exit is a result; Cisco always reports 0, Telnet and ADB the real "
            "code (stderr inside stdout). Time limit: timeout; past it the call fails and "
            "no output returns.\n"
            f"Returns: {result}.",
            {
                "command": {
                    "type": "string",
                    "minLength": 1,
                    "description": "The command line, run by the remote's shell in the "
                    "folder a login starts in (prefix 'cd /dir && '), e.g. 'df -h /'. Give "
                    "this or script.",
                },
                "script": {
                    "type": "string",
                    "minLength": 1,
                    "description": "A multi-line script instead of command, fed to the "
                    "interpreter's stdin (so it cannot read stdin itself), e.g. 'for f in "
                    "/var/log/*.log; do wc -l \"$f\"; done'.",
                },
                "interpreter": {
                    "type": "string",
                    "enum": sorted([*_POSIX_INTERPRETERS, "powershell"]),
                    "description": "What runs script. Default: powershell on WinRM, sh on "
                    "POSIX; bash, perl, python3 and sh are POSIX only; a mismatch fails.",
                },
                "args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Arguments of script ($1... / sys.argv[1:]) as raw "
                    "strings; the server shell-quotes each one. POSIX hosts only. Default: none.",
                },
                "stdin": {
                    "type": "string",
                    "description": "Text fed to command's stdin (UTF-8); not with script, "
                    "not on WinRM or Cisco. Default: none.",
                },
                "env": env_prop("command or script"),
                "timeout": timeout_prop("command or script"),
                "max_output": cap_prop,
            },
            _remote_exec,
            group="exec",
            write=True,
            timeout_class="long",
        ),
    ]


# ---------------------------------------------------------------------------
# agent
# ---------------------------------------------------------------------------

#: Groups agent_run may offer its model: those with read-only tools. The
#: inner agent never gets a write, exec, script or agent tool.
AGENT_GROUPS = ("metadata", "duplicates", "archive", "index", "filetype", "remote",
                "extensions")
#: Groups that reach beyond the MCP root (saved connections with their
#: stored credentials, the extensions' code): agent_run passes them on only
#: when the server itself offers them.
AGENT_GROUPS_SERVER_ONLY = frozenset({"remote", "extensions"})
AGENT_GROUP_TOOLS = T.AGENT_GROUP_TOOLS


def _build_agent(env: GroupEnv) -> list:
    def _agent_run(args, ctx):
        import os

        from core import agent as A
        from core import llm_profiles as LP

        task = _str_arg(args, "task")
        name = args.get("llm_profile")
        settings = LP.LLMSettings.load()
        profile = settings.profile(name) if name else settings.active_profile()
        if profile is None:
            known = ", ".join(repr(p.name) for p in settings.profiles) or "none"
            raise ValueError(
                f"no LLM profile named {name!r}; the profiles: {known}" if name else
                "no LLM profile is active: set one up in the axross GUI (Agent dock: LLM…)"
            )
        groups = args.get("groups") or []
        if not isinstance(groups, list) or not all(g in AGENT_GROUPS for g in groups):
            raise ValueError(f"groups must be a list of {', '.join(AGENT_GROUPS)}")
        beyond = sorted(set(groups) & AGENT_GROUPS_SERVER_ONLY - env.groups)
        if beyond:
            raise PermissionError(
                f"the group(s) {', '.join(beyond)} reach beyond the MCP root: "
                "this server offers them only when started with them (--mcp-tools)"
            )
        max_steps = _int_arg(args, "max_steps", 10, 1, 30)
        if profile.needs_consent():
            raise PermissionError(
                f"the LLM profile {profile.name!r} sends to {profile.host() or 'an unknown host'}, "
                "which has no consent: confirm it once in the axross GUI"
            )
        config = A.AgentConfig(
            profile=profile,
            root=env.root or os.path.expanduser("~"),
            api_key=LP.get_api_key(profile.name),
            groups=frozenset(groups),
            allow_write=False,
            allow_exec=False,
            max_steps=max_steps,
        )
        agent = A.Agent(config, cancel=ctx.cancel_event)
        try:
            result = agent.run(task)
        except A.AgentError as exc:
            raise OSError(str(exc)) from None
        return {"answer": result.answer, "stopped": result.stopped, "calls": result.calls,
                "profile": profile.name, "model": profile.model}

    def _llm_profiles(args, ctx):
        from core import llm_profiles as LP

        # Names and models only: never a key (the keyring is not opened),
        # an endpoint or a host.
        settings = LP.LLMSettings.load()
        active = settings.active_profile()
        return {
            "profiles": [{"name": p.name, "model": p.model,
                          "active": active is not None and p.name == active.name}
                         for p in settings.profiles],
            "active": active.name if active is not None else None,
        }

    return [
        _tool(
            "agent_run",
            "Delegate a file task to the user's own configured LLM, which reads files with "
            "axross's read-only tools and answers in text.\n"
            "Use when: file contents should stay with the user's model (its answer may "
            "quote them: ask for a summary).\n"
            "Instead: read_file or search_content - faster, when the contents may reach "
            "you; list_llm_profiles for names.\n"
            "Requires: an LLM profile from the axross app.\n"
            "Behavior: does not write files itself; sends file contents to the "
            "configured LLM, one request per step up to max_steps (an API profile bills "
            "each), so it is not read-only. Its model gets the read-only tools the "
            "instructions list; with remote it may open saved connections, beyond the MCP "
            "root.\n"
            "Returns: {answer, stopped (answered|max_steps|cancelled), calls, profile, "
            "model}.",
            {
                "task": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 20000,
                    "description": "What the model should do, in plain language, e.g. "
                    "'Summarise the PDFs in reports/2024 in five bullet points'.",
                },
                "llm_profile": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Name of an LLM profile (from list_llm_profiles); omit "
                    "it for the active one.",
                },
                "groups": {
                    "type": "array",
                    "items": {"type": "string", "enum": list(AGENT_GROUPS)},
                    "description": "Extra tool groups for the model, each with its tools "
                    "that need no --mcp-write (the instructions list them). remote and "
                    "extensions only when this server serves them; the other groups "
                    "always. Default: none, the core file tools only.",
                },
                "max_steps": _int_prop(
                    "Most model requests for this task; reaching it ends with "
                    "stopped=max_steps.",
                    minimum=1,
                    maximum=30,
                    default=10,
                ),
            },
            _agent_run,
            group="agent",
            required=("task",),
            accepts_backend=False,
            timeout_class="long",
        ),
        _tool(
            "llm_profiles",
            "List the LLM profiles set up in the axross app: each name and model, and "
            "which one is active.\n"
            "Use when: choosing run_llm_agent's llm_profile.\n"
            "Instead: list_remote_profiles for connection profiles, which are another "
            "kind.\n"
            "Behavior: read-only; reads the app's settings file, never the keyring: no API "
            "key, endpoint or host is returned. An empty list: no profile set up yet.\n"
            "Returns: {profiles: [{name, model, active}], active (its name, or null)}.",
            {},
            _llm_profiles,
            group="agent",
            accepts_backend=False,
        ),
    ]


# ---------------------------------------------------------------------------
# adb
# ---------------------------------------------------------------------------

#: The adb tools that change the device: refused on production profiles and
#: in the paranoid security mode (export_app and take_screenshot's out only
#: write into the MCP root).
ADB_DEVICE_CHANGES = frozenset({
    "start_app", "stop_app", "install_app", "uninstall_app", "grant_permission",
    "revoke_permission", "reboot_device", "write_sms", "compose_sms", "send_at_command"})


def is_adb_session(backend) -> bool:
    """Whether *backend* is an ADB connection (core.adb_client.AdbSession)."""
    return callable(getattr(backend, "exec", None)) and any(
        cls.__name__ == "AdbSession" for cls in type(backend).__mro__)


class AdbShell:
    """An ADB session as core.adb_device's shell (exec, push_stream,
    pull_stream)."""

    def __init__(self, session) -> None:
        self._session = session

    def exec(self, command: str, *, timeout: float, stdout_cap: int):
        return self._session.exec(command, timeout=timeout, stdout_cap=stdout_cap)

    def push_stream(self, source, remote_path: str) -> None:
        self._session.push_stream(source, remote_path)

    def pull_stream(self, remote_path: str, sink, max_bytes: int) -> None:
        self._session.pull_stream(remote_path, sink, max_bytes)


def _adb_audit_fields(name: str, args: dict) -> dict:
    """What an adb call's audit lines say: the backend, the package and the
    permission - never a message, a number or an AT command's text."""
    import hashlib

    fields = {"backend": args.get("backend") or "default"}
    for key in ("package", "permission", "box", "mode"):
        if isinstance(args.get(key), str):
            fields[key] = args[key][:255]
    if name == "install_app" and isinstance(args.get("path"), str):
        fields["path"] = args["path"][:1024]
    if name == "send_at_command" and isinstance(args.get("command"), str):
        fields["command_sha256"] = hashlib.sha256(args["command"].encode()).hexdigest()[:16]
        fields["command_len"] = len(args["command"])
    return fields


def _build_adb(env: GroupEnv) -> list:
    import time

    from core import adb_device as A

    local_root = env.root is not None and _is_local(env.default_backend)

    def device(args, tool, ctx):
        backend = env.resolve_backend(args)
        if not is_adb_session(backend):
            raise ValueError(
                f"backend {args.get('backend') or 'default'!r} ({type(backend).__name__}) is no "
                "Android device: open an ADB profile with open_remote_profile (--mcp-tools remote) "
                "and pass its backend id, e.g. backend='profile:phone'")
        if tool.name in ADB_DEVICE_CHANGES:
            if env.remote is not None:
                env.remote.refuse_production(backend)
            from core.security_mode import current_policy

            # Checked at the call: the mode can change after the tools were built.
            if not current_policy().allow_remote_exec:
                raise PermissionError("the paranoid security mode refuses changes on a device")
        cancel = _cancel_event(ctx)
        deadline = time.monotonic() + max(5.0, float(tool.timeout_seconds or 60.0)
                                          - A.DEADLINE_MARGIN)
        return A.AndroidTools(AdbShell(backend), deadline=deadline, cancelled=cancel.is_set)

    def local_folder(raw: str, *, must_exist: bool = True) -> str:
        if not local_root:
            raise ValueError("this server has no local MCP root to write into")
        folder = env.write_path(raw, env.default_backend)
        if must_exist and not _is_dir(env.default_backend, folder):
            raise ValueError(f"not a folder: {raw}")
        return folder

    def apk_source(args):
        """The APK of install_app, opened through the confined root: no
        '..', no symbolic link (the name the open went through is checked
        against the file opened), one regular file."""
        import stat as stat_module

        raw = _str_arg(args, "path")
        if any(part == ".." for part in re.split(r"[/\\]", raw)):
            raise ValueError("install_app: path must not hold '..'")
        if not raw.lower().endswith(".apk"):
            raise ValueError("install_app: path must name an .apk file (split APKs, .apks and "
                             ".xapk are not taken)")
        if not local_root:
            raise ValueError("install_app takes its APK from the local MCP root, which this "
                             "server does not have")
        backend = env.default_backend
        path = env.scope_path(raw, backend)
        fh = backend.open_read(path)
        try:
            opened = os.fstat(fh.fileno())
            named = os.lstat(path)
            if stat_module.S_ISLNK(named.st_mode) or (named.st_dev, named.st_ino) != (
                    opened.st_dev, opened.st_ino):
                raise ValueError("install_app: path is a symbolic link (or was swapped while it "
                                 "was opened); give the APK itself")
        except BaseException:
            fh.close()
            raise
        return fh

    def run(tool, args, ctx):
        args = dict(args or {})
        name = tool.name
        tools = device(args, tool, ctx)
        if name == "install_app":
            source = apk_source(args)
            return A.call(tools, name, args, local=source)
        if name == "export_app":
            folder = local_folder(args.get("path") or ".")
            backend = env.default_backend

            def place(file_name, write):
                counter = {}

                def fill(fh):
                    counting = _CountingWriter(fh)
                    write(counting)
                    counter["size"] = counting.count

                where = _place_new(env, backend, backend.join(folder, file_name), fill)
                return where, counter.get("size", 0)

            return A.call(tools, name, {k: v for k, v in args.items() if k != "path"},
                          place=place)
        if name == "take_screenshot":
            out = args.pop("out", None)
            shot = A.call(tools, name, args)
            if out is None:
                import base64

                from core.mcp_server import _PreviewResult

                return _PreviewResult(data_b64=base64.b64encode(shot["png"]).decode("ascii"),
                                      mime="image/png", width=shot["width"], height=shot["height"])
            raw = _str_arg({"out": out}, "out")
            if not raw.lower().endswith(".png"):
                raw += ".png"
            target = env.write_path(raw, env.default_backend) if local_root else None
            if target is None:
                raise ValueError("this server has no local MCP root to write into")
            where = _place_new(env, env.default_backend, target, shot["png"])
            return {"path": where, "width": shot["width"], "height": shot["height"],
                    "size": shot["size"]}
        return A.call(tools, name, args)

    def handler(tool):
        def call(args, ctx):
            if not tool.write:
                return run(tool, args, ctx)
            fields = _adb_audit_fields(tool.name, args or {})
            return _audited(env, tool.name, fields, lambda: run(tool, args, ctx),
                            lambda result: fields)

        return call

    built = []
    for definition in A.tool_definitions():
        name = definition["name"]
        props = dict(definition["properties"])
        description = definition["description"]
        write = definition["mutating"]
        write_args: tuple = ()
        annotations = dict(definition["annotations"])
        if name == "take_screenshot" and env.allow_write and local_root:
            props["out"] = _path_prop(
                "Save the PNG as this new file in the MCP root instead of returning it, e.g. "
                "'shots/home.png'; a taken name gets ' (2)'. Default: none, the image is returned.")
            description = description.replace(
                "Behavior: read-only;", "Behavior: without out it writes nothing locally;").replace(
                "Returns: an MCP", "Returns: with out {path, width, height, size}; else an MCP")
            write, write_args = True, ("out",)
            annotations.update(readOnlyHint=False, idempotentHint=False)
        if name in ("install_app", "export_app") and not local_root:
            continue  # their files live in the local root
        tool = _tool(name, description, props, None, group="adb",
                     required=tuple(definition["required"]), write=write,
                     timeout_class=definition["timeout_class"])
        tool.handler = handler(tool)
        tool.title = definition["title"]
        tool.annotations = annotations
        tool.write_args = write_args
        if definition["output_schema"] is not None:
            import copy

            tool.output_schema = copy.deepcopy(definition["output_schema"])
        built.append(tool)
    return built


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------

_BUILDERS: dict[str, Callable[[GroupEnv], list]] = {
    "metadata": _build_metadata,
    "duplicates": _build_duplicates,
    "archive": lambda env: [*_build_packer(env), *_build_archive(env)],
    "crypto": _build_crypto,
    "index": _build_index,
    "filetype": _build_filetype,
    "transfer": _build_transfer,
    "remote": _build_remote,
    "adb": _build_adb,
    "exec": _build_exec,
    "agent": _build_agent,
    "extensions": _build_extensions,
}


def build_group_tools(groups: Iterable[str], env: GroupEnv) -> list:
    """The tools of *groups*, in :data:`GROUPS` order. Mutating tools are
    left out unless ``env.allow_write``."""
    wanted = check_groups(groups)
    tools: list = []
    for group in GROUPS:
        if group not in wanted:
            continue
        if group == "exec" and not env.allow_exec:
            continue  # off unless --mcp-allow-exec, also under "all"
        builder = _BUILDERS.get(group)
        if builder is None:
            raise GroupError(f"MCP tool group {group!r} has no tools in this build")
        try:
            built = builder(env)
        except ImportError as exc:
            # A package the group needs is missing (crypto without
            # cryptography): the group is left out with one clear line,
            # the server and every other group still start.
            missing = getattr(exc, "name", None) or str(exc)
            if group not in _MISSING_GROUPS:
                _MISSING_GROUPS[group] = str(missing)
                message = (f"MCP tool group {group!r} left out: it needs the Python package "
                           f"{missing!r} (pip install {missing})")
                log.warning("%s", message)
                print(f"axross MCP: {message}", file=sys.stderr)
            continue
        # exec's tools are mutating but gated by their own flag, not --mcp-write
        tools.extend(
            t for t in built if env.allow_write or not t.write or t.group == "exec"
        )
    return tools


#: Groups asked for but left out, with the package each one lacked.
_MISSING_GROUPS: dict[str, str] = {}


def missing_groups() -> dict[str, str]:
    return dict(_MISSING_GROUPS)


# ---------------------------------------------------------------------------
# Machine-readable manifest (--mcp-list-tools, docs/mcp-tools.json)
# ---------------------------------------------------------------------------

#: The tool sets that exist without --mcp-tools.
BASE_GROUP_DESCRIPTIONS: dict[str, str] = {
    "core": "File tools of the configured backend; always on, read-only.",
    "write": "Write tools; only with --mcp-write, which needs --mcp-root.",
    "scripts": "Saved-script tools; only with --mcp-allow-scripts, stdio only, not confined "
    "to the MCP root; refused in the paranoid security mode.",
}
_WRITE_FLAGS = ["--mcp-write", "--mcp-root DIR"]


def _required_flags(tool) -> list[str]:
    if tool.group == "core":
        return []
    if tool.group == "write":
        return list(_WRITE_FLAGS)
    if tool.group == "scripts":
        return ["--mcp-allow-scripts"]
    if tool.group == "exec":
        return ["--mcp-tools exec", "--mcp-allow-exec"]
    flags = [f"--mcp-tools {tool.group}"]
    if tool.write and not tool.write_args:
        flags += _WRITE_FLAGS
    return flags


def tool_manifest(
    tools,
    *,
    groups: Iterable[str],
    allow_write: bool,
    allow_scripts: bool,
    allow_exec: bool = False,
) -> dict:
    """The manifest of *tools* (as built by ``_build_tools`` for these flags):
    everything a client needs to call each tool, and nothing about the
    host (no root, no version)."""
    from core.mcp_server import (
        PROTOCOL_VERSION,
        SERVER_NAME,
        SUPPORTED_PROTOCOL_VERSIONS,
        TIMEOUT_CLASSES,
    )

    descriptions = {**BASE_GROUP_DESCRIPTIONS, **GROUP_DESCRIPTIONS}
    order = ["core", "write", "scripts", *GROUPS]
    present = [g for g in order if any(t.group == g for t in tools)]
    return {
        "server": SERVER_NAME,
        "protocol_version": PROTOCOL_VERSION,
        "protocol_versions": list(SUPPORTED_PROTOCOL_VERSIONS),
        "generated_for": {
            "mcp_tools": sorted(check_groups(groups)),
            "mcp_write": bool(allow_write),
            "mcp_allow_scripts": bool(allow_scripts),
            "mcp_allow_exec": bool(allow_exec),
        },
        "timeout_classes": dict(TIMEOUT_CLASSES),
        # The rules every tool shares (the initialize instructions carry them;
        # a description names one with a short tag only).
        "rules": list(T.RULES),
        "groups": {
            g: {
                "description": descriptions[g],
                "tools": [N.public(t.name) for t in tools if t.group == g],
            }
            for g in present
        },
        "tools": [
            {
                "name": N.public(t.name),
                **({"alias": t.name} if N.public(t.name) != t.name else {}),
                "title": t.title,
                "group": t.group,
                "mutating": bool(t.write),
                "required_flags": _required_flags(t),
                "transports": ["stdio"] if t.group == "scripts" else ["stdio", "http"],
                "timeout_class": t.timeout_class,
                "timeout_seconds": t.timeout_seconds,
                "description": t.description,
                "annotations": t.annotations,
                "input_schema": t.schema,
                **({"output_schema": t.output_schema} if t.output_schema is not None else {}),
            }
            for t in tools
        ],
    }


def manifest_json(manifest: dict) -> str:
    """The canonical text form: sorted keys, two-space indent, UTF-8."""
    import json

    return json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


__all__ = [
    "ALL",
    "ALL_GROUPS",
    "BASE_GROUP_DESCRIPTIONS",
    "ENV_VAR",
    "GROUPS",
    "GROUP_DESCRIPTIONS",
    "GroupEnv",
    "GroupError",
    "OPT_IN_GROUPS",
    "build_group_tools",
    "check_groups",
    "groups_from",
    "manifest_json",
    "parse_groups",
    "tool_manifest",
]
