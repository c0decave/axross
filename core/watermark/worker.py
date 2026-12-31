"""Run Watermark Spy scans in a killable child process (no Qt).

Every file is parsed in a child interpreter, as core.image_worker decodes
pictures: the child is bound to its parent, its data memory capped
(:data:`core.watermark.limits.DATA_LIMIT`), its CPU time budgeted, and the
parent kills it past :data:`core.watermark.limits.SCAN_SECONDS` or on
Cancel. A hang or a crash ends only that child; the report says why.

The child is ``python -I -c`` :data:`_CHILD_SOURCE` (a frozen build
answers ``--watermark-worker``, main.py). Request: ``{"path", "name",
"display", "options", "seconds"}``; answer: ``{"ok": true}`` and the
report as JSON in the body.

:func:`scan_file` adds the backend side: a local file is read where it is,
a file of any other backend is copied into a private temp folder first
(core.file_analysis.copy_bounded: folder 0700, file 0600, at most the
open-size limit) and removed afterwards.
"""

from __future__ import annotations

import json
import logging
import os
import stat
import sys
import threading
import time

from core import image_worker as IW
from core.watermark import limits as L
from core.watermark import model as M
from core.watermark import scan as SC

log = logging.getLogger(__name__)

COPY_TIMEOUT = 300.0
#: Largest report a scanning child may answer with (500 findings of 200
#: characters are well below it).
MAX_REPORT_BYTES = 8 * 1024**2
#: Prefix of the private temp folders, with this process's pid: a later
#: start removes those of processes that are gone (:func:`sweep_stale`).
TEMP_PREFIX = "axross-watermark-"

_CHILD_SOURCE = r'''
import sys
if sys.argv[-4] not in sys.path:
    sys.path.insert(0, sys.argv[-4])
from core.watermark.worker import _serve
_serve()
'''


def worker_argv(seconds: float | None = None) -> list[str]:
    seconds = L.SCAN_SECONDS if seconds is None else seconds
    tail = [IW._project_root(), str(os.getpid()), str(IW.cpu_seconds_for(seconds)),
            str(L.DATA_LIMIT)]
    if getattr(sys, "frozen", False):
        return [sys.executable, "--watermark-worker", *tail]
    return [sys.executable, "-I", "-c", _CHILD_SOURCE, *tail]


# -- the child -------------------------------------------------------------------------


def _handle(request: dict) -> tuple[dict, bytes]:
    if request.get("op") == "clean":
        from core.watermark import clean

        pinned = None
        try:
            src = str(request["src"])
            if request.get("identity") is not None:
                pinned = SC.Pinned(src, request["identity"])
                src = pinned.path
            steps = clean.clean_local(src, str(request["dst"]),
                                      str(request["kind"]),
                                      remove_provenance=bool(request.get("remove_provenance")))
            if pinned is not None and not pinned.still_same():
                os.unlink(str(request["dst"]))
                raise SC.Replaced("the file was replaced while it was cleaned")
        except MemoryError:
            raise
        except Exception as exc:  # noqa: BLE001 - the parent reports it
            return {"error": M.excerpt(f"{type(exc).__name__}: {exc}", 400)}, b""
        finally:
            if pinned is not None:
                pinned.close()
        return {"ok": True, "steps": steps}, b""
    report = SC.scan_local(
        str(request["path"]),
        str(request.get("name") or ""),
        {**(request.get("options") or {}), "display_path": request.get("display")},
        seconds=float(request.get("seconds") or L.SOFT_SECONDS),
    )
    return {"ok": True}, json.dumps(report.to_dict()).encode("utf-8")


def _serve() -> None:
    def ready() -> None:
        from core.watermark import images, media, office, pdf  # noqa: F401 - loaded early

    IW.serve(_handle, ready=ready)


def _child_main() -> int:
    """The frozen build's ``--watermark-worker`` entry point."""
    _serve()
    return 0


# -- the parent --------------------------------------------------------------------------


class ScanChild(IW.ImageChild):
    work_text = "scanning the file"
    process_text = "the scanning process"
    #: Ending the child ends the ffmpeg it started (cleaning, FLAC samples).
    own_group = True

    @staticmethod
    def _default_seconds() -> float:
        return L.SCAN_SECONDS

    def _argv(self) -> list[str]:
        return worker_argv(self._seconds)


class CleanChild(ScanChild):
    work_text = "cleaning the file"

    @staticmethod
    def _default_seconds() -> float:
        return L.CLEAN_SECONDS


_POOL = IW.ChildPool(ScanChild, lambda: 1, lambda: 120.0, lambda: 200, "watermark-worker")
#: Cleaning has its own children: an ffmpeg remux of a long video may take
#: minutes (limits.CLEAN_SECONDS), a scan never more than SCAN_SECONDS.
_CLEAN_POOL = IW.ChildPool(CleanChild, lambda: 1, lambda: 30.0, lambda: 50,
                           "watermark-clean-worker")


def scan_local_in_child(path: str, name: str, display: str, options: dict | None = None,
                        cancel=None) -> M.FileReport:
    """The report of the local file *path*, made by a child."""
    options = dict(options or {})
    options.setdefault("max_bytes", _limit_for(None))
    request = {"path": path, "name": name, "display": display, "options": options,
               "seconds": L.SOFT_SECONDS}

    def consume(head: dict, body) -> M.FileReport:
        if head.get("error") == "memory":
            raise IW.ImageWorkerError("the file needs more memory than a scan may use")
        if len(body) > MAX_REPORT_BYTES:
            raise IW.ImageWorkerError("the scanning process answered nonsense (too long)")
        data = body.read_all() if hasattr(body, "read_all") else body
        try:
            return M.FileReport.from_dict(json.loads(bytes(data).decode("utf-8")))
        except Exception as exc:  # noqa: BLE001 - whatever a broken child sends
            raise IW.ImageWorkerError(
                f"the scanning process answered nonsense ({type(exc).__name__})") from None

    try:
        return _POOL.ask(request, consume, cancel)
    except IW.ImageCancelled:
        return M.FileReport(path=display, name=name, error="cancelled")
    except IW.ImageTooSlow:
        return M.FileReport(path=display, name=name, kind=SC.kind_of(name),
                            error=f"the scan took longer than {L.SCAN_SECONDS:g} s and was ended")
    except IW.ImageWorkerError as exc:
        return M.FileReport(path=display, name=name, kind=SC.kind_of(name), error=str(exc))


def clean_in_child(src: str, dst: str, kind: str, cancel=None, *,
                   remove_provenance: bool = False, identity=None) -> dict:
    """Have a child write the cleaned *src* to *dst* (which must not exist):
    ``{"steps": [...]}`` or ``{"error": text}``. C2PA Content Credentials
    are kept unless *remove_provenance*."""
    request = {"op": "clean", "src": src, "dst": dst, "kind": kind,
               "remove_provenance": bool(remove_provenance), "identity": identity}
    try:
        head, _body = _CLEAN_POOL.ask(request, None, cancel)
    except IW.ImageCancelled:
        return {"error": "cancelled"}
    except IW.ImageTooSlow:
        return {"error": f"cleaning took longer than {L.CLEAN_SECONDS:g} s and was ended"}
    except IW.ImageWorkerError as exc:
        return {"error": str(exc)}
    if head.get("error") == "memory":
        return {"error": "the file needs more memory than cleaning may use"}
    return head


def close_pool() -> None:
    _POOL.close()
    _CLEAN_POOL.close()


_SWEPT = threading.Event()


def _pid_gone(pid: int) -> bool:
    if os.name != "posix":
        return False  # (Windows: os.kill(pid, 0) would send CTRL_C_EVENT)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return False


def sweep_stale(tmp: str | None = None, *, max_age: float = 86400.0) -> list[str]:
    """Remove private temp folders that a crashed or killed axross left
    (``axross-watermark-<pid>-…``, also the cleaning ones): those of a pid
    that is gone (POSIX), else those older than *max_age*. Only folders of
    this user, never through a link. The removed paths."""
    import shutil
    import tempfile

    tmp = tmp or tempfile.gettempdir()
    removed = []
    try:
        names = os.listdir(tmp)
    except OSError:
        return removed
    now = time.time()
    for entry in names:
        if not entry.startswith(TEMP_PREFIX):
            continue
        rest = entry[len(TEMP_PREFIX):]
        if rest.startswith("clean-"):
            rest = rest[len("clean-"):]
        pid_text = rest.split("-", 1)[0]
        if not pid_text.isascii() or not pid_text.isdigit() or int(pid_text) == os.getpid():
            continue
        path = os.path.join(tmp, entry)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISDIR(st.st_mode) or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
            continue
        if not (_pid_gone(int(pid_text)) or now - st.st_mtime > max_age):
            continue
        shutil.rmtree(path, ignore_errors=True)
        removed.append(path)
    return removed


def sweep_once() -> None:
    """:func:`sweep_stale` once per process."""
    if not _SWEPT.is_set():
        _SWEPT.set()
        try:
            sweep_stale()
        except Exception:  # noqa: BLE001 - a sweep never stops a scan
            log.debug("watermark: stale temp sweep failed", exc_info=True)


def temp_prefix(what: str = "") -> str:
    """``axross-watermark-[what-]<pid>-``: :func:`sweep_stale` knows it."""
    return f"{TEMP_PREFIX}{what + '-' if what else ''}{os.getpid()}-"


def default_options() -> dict:
    """What the security mode allows: ffmpeg for FLAC samples only where
    the media viewers may run external tools."""
    try:
        from core.security_mode import current_policy

        external = bool(current_policy().allow_auto_preview)
    except Exception:  # noqa: BLE001 - no policy: the safe choice
        external = False
    return {"external_tools": external, "pixels": True}


def _is_local(backend) -> bool:
    from core.file_analysis import is_local_backend

    return is_local_backend(backend)


def _name(backend, path: str) -> str:
    try:
        return backend.basename(path) if hasattr(backend, "basename") else os.path.basename(path)
    except Exception:  # noqa: BLE001
        return os.path.basename(path)


#: Size up to which a scan reads a file whole even when the open-size limit
#: (Settings > Files, 32 MiB by default) is lower: a scanned PDF or a 600 dpi
#: TIFF - the printer-dot check's input - is larger than that, and the
#: scanning child is bounded on its own (memory, time). A higher open-size
#: limit raises it up to limits.WHOLE_READ_CAP.
SCAN_LIMIT = 256 * 1024**2


def _limit_for(kind: str | None) -> int:
    """What a scan reads whole: the larger of the open-size limit and
    :data:`SCAN_LIMIT`, never above limits.WHOLE_READ_CAP; audio and video
    on the local disk are read box by box and are not bound by it."""
    from core import open_limits as OL

    return min(L.WHOLE_READ_CAP, max(OL.max_open_bytes(), SCAN_LIMIT))


def scan_file(backend, path: str, *, options: dict | None = None, cancel=None) -> M.FileReport:
    """The report of *path* on *backend*. Never raises for the file."""
    started = time.monotonic()
    name = _name(backend, path)
    kind = SC.kind_of(name)
    options = default_options() if options is None else options
    if kind is None and _is_local(backend):
        # No known extension: the content decides (a chosen file, not a walk).
        try:
            kind = SC.by_content(SC.head_of(path), name)
        except OSError:
            kind = None
    if kind is None:
        return M.FileReport(path=path, name=name, error="not a file type Watermark Spy reads")
    sweep_once()
    limit = _limit_for(kind)
    # The child applies the limit by content (core.watermark.scan): a PDF
    # named .mp4 is read whole all the same.
    options = {**options, "max_bytes": limit}
    cancel_event = threading.Event()

    def cancelled() -> bool:
        if cancel is not None and cancel():
            cancel_event.set()
        return cancel_event.is_set()

    if _is_local(backend):
        try:
            st = os.stat(path)
        except OSError as exc:
            return M.FileReport(path=path, name=name, kind=kind,
                                error=f"cannot read: {exc.strerror or exc}")
        if not stat.S_ISREG(st.st_mode):
            return M.FileReport(path=path, name=name, kind=kind, error="not a regular file")
        # The child opens the file once and checks it is this one (a link
        # swapped in after this check is refused, not followed).
        options = {**options, "identity": SC.identity_of(st)}
        report = scan_local_in_child(path, name, path, options, cancelled)
    else:
        report = _scan_remote(backend, path, name, kind, limit, options, cancelled, cancel_event)
    report.path, report.name = path, name
    report.seconds = time.monotonic() - started
    return report


_too_large = SC.too_large


def _scan_remote(backend, path, name, kind, limit, options, cancelled, cancel_event):
    from core.file_analysis import Target, copy_bounded

    try:
        item = backend.stat(path)
        size = int(item.size or 0)
    except Exception as exc:  # noqa: BLE001 - the backend says why
        return M.FileReport(path=path, name=name, kind=kind, error=f"cannot read: {exc}")
    if size > limit:
        return M.FileReport(path=path, name=name, kind=kind, size=size,
                            error=_too_large(size, limit))
    watcher_done = threading.Event()

    def watch() -> None:
        while not watcher_done.wait(0.1):
            if cancelled():
                return

    threading.Thread(target=watch, name="watermark-copy-cancel", daemon=True).start()
    copy = copy_bounded(Target(backend, path, name, size, 0.0), limit, cancel_event,
                        COPY_TIMEOUT, prefix=temp_prefix())
    watcher_done.set()
    try:
        if copy.status != "ok":
            text = {"too_large": _too_large(copy.total, limit), "cancelled": "cancelled",
                    "timeout": f"the copy took longer than {COPY_TIMEOUT:g} s"}.get(
                        copy.status, copy.error or copy.status)
            return M.FileReport(path=path, name=name, kind=kind, error=text)
        report = scan_local_in_child(copy.path, name, path, options, cancelled)
        report.skipped.append("read from a private temporary copy (removed after the scan)")
        return report
    finally:
        copy.cleanup()


def collect(backend, root: str, *, recursive: bool, cancel=None, progress=None,
            max_items: int | None = None):
    """The supported files under *root* (core.media_collect.MediaScan)."""
    from core import media_collect as MC

    return MC.collect_media(
        backend, root, kinds=SC.KINDS, recursive=True,
        max_depth=MC.DEFAULT_MAX_DEPTH if recursive else 0,
        max_items=max_items or MC.DEFAULT_MAX_ITEMS, include_hidden=True,
        cancel=cancel or (lambda: False), progress=progress, classify=SC.kind_of)


def scan_targets(backend, targets: list[tuple[str, bool]], *, recursive: bool = False,
                 cancel=None, progress=None, options: dict | None = None,
                 max_items: int | None = None) -> tuple[list[M.FileReport], list[str]]:
    """Reports for files and folders (``(path, is_dir)``) and notes on what
    a folder walk left out. ``progress(done, total, path)``."""
    cancel = cancel or (lambda: False)
    files: list[str] = []
    notes: list[str] = []
    for path, is_dir in targets:
        if cancel():
            break
        if not is_dir:
            files.append(path)
            continue
        scan = collect(backend, path, recursive=recursive, cancel=cancel,
                       progress=(lambda _f, _i, p: progress(0, 0, p)) if progress else None,
                       max_items=max_items)
        files.extend(item.path for item in scan.items)
        if scan.truncated:
            notes.append(f"{path}: the walk stopped at its item or folder limit")
        if scan.depth_capped and not recursive:
            notes.append(f"{path}: subfolders were not scanned")
        if scan.unreadable:
            notes.append(f"{path}: {scan.unreadable} folder(s) could not be read")
    reports = []
    for n, path in enumerate(files):
        if cancel():
            notes.append(f"cancelled after {n} of {len(files)} files")
            break
        if progress is not None:
            progress(n, len(files), path)
        reports.append(scan_file(backend, path, options=options, cancel=cancel))
    if progress is not None:
        progress(len(reports), len(files), "")
    return reports, notes
