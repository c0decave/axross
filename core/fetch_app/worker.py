"""The child process that reads untrusted files (``python -m core.fetch_app.worker``).

One request per child, so the whole child is the unit of containment: a
JSON line on stdin, a JSON line on stdout. The child sets its limits first
(address space, CPU seconds, no core dump, no written file larger than a
few bytes, few open files); the parent kills it at a wall-clock deadline, on
Cancel, or when its answer is larger than allowed. Nothing is pickled; the
request names a few operations and their string arguments only.

Operations: ``analyse`` {path}, ``identify`` {path}, ``verify`` {path} (every
signature scheme of an APK, :func:`core.fetch_app.apk_verify.verify_apk`),
``fdroid_search`` {base, diffs, query, repo_url}, ``fdroid_package`` {base,
diffs, package, repo_url}.

The child gets a minimal environment (no proxy, token or credential of the
parent's), and on Linux, where bubblewrap works, no network and a read-only
file system. Memory: the parsers carry their own caps; RLIMIT_AS bounds the
child where the OS honours it, and on every platform the parent reads the
child's resident memory (:mod:`core.fetch_app.rss`) and kills it above
:data:`consts.WORKER_RSS_BYTES`.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

from core.fetch_app import consts, rss
from core.fetch_app.model import AnalyseError, Cancelled, FetchError

__all__ = ["run", "worker_argv"]

OPS = ("analyse", "identify", "verify", "fdroid_search", "fdroid_package")
log = logging.getLogger(__name__)


# -- child side ------------------------------------------------------------------------------
def _limit_resources() -> list[str]:
    """Set the child's limits; the names of those that could not be set."""
    try:
        import resource
    except ImportError:  # pragma: no cover - Windows: the parent's watchdog is the bound
        return ["memory", "cpu", "files"]
    unset: list[str] = []
    for name, value in (("RLIMIT_CORE", 0), ("RLIMIT_AS", consts.WORKER_ADDRESS_SPACE),
                        ("RLIMIT_CPU", consts.WORKER_CPU_SECONDS), ("RLIMIT_FSIZE", 1 << 16),
                        ("RLIMIT_NOFILE", 64)):
        limit = getattr(resource, name, None)
        if limit is None:
            unset.append(name)
            continue
        try:
            _soft, hard = resource.getrlimit(limit)
            if hard != resource.RLIM_INFINITY:
                value = min(value, hard)
            resource.setrlimit(limit, (value, hard))
            if resource.getrlimit(limit)[0] != value:        # (macOS accepts and ignores some)
                unset.append(name)
        except (ValueError, OSError):
            unset.append(name)
    return unset


def _room_for(path: str) -> None:
    """RLIMIT_AS counts a memory-mapped file: give the child room for the
    file it maps (the verifier maps the whole APK)."""
    try:
        import resource

        size = os.stat(path).st_size
        _soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        want = consts.WORKER_ADDRESS_SPACE + size
        if hard != resource.RLIM_INFINITY:
            want = min(want, hard)
        resource.setrlimit(resource.RLIMIT_AS, (want, hard))
    except (ImportError, ValueError, OSError, AttributeError):
        pass


def _check_path(value) -> str:
    if not isinstance(value, str) or not value or "\x00" in value or len(value) > 4096:
        raise AnalyseError("a path argument is not valid")
    return value


def _dispatch(request: dict) -> dict:
    op = request.get("op")
    args = request.get("args")
    if op not in OPS or not isinstance(args, dict):
        raise AnalyseError("unknown request")
    if op in ("analyse", "identify", "verify"):
        path = _check_path(args.get("path"))
        name = args.get("name") if isinstance(args.get("name"), str) else ""
        _room_for(path)
        if op == "verify":
            from core.fetch_app import apk_verify
            from core.fetch_app.model import VerifyError

            try:
                return {"verified": True, **apk_verify.verify_apk(path).to_wire()}
            except VerifyError as exc:
                return {"verified": False, "error": str(exc)[:500]}
        if op == "identify":
            from core.fetch_app.analyse import apk
            return apk.identify(path)
        from core.fetch_app.analyse import apk, ipa
        return _analyse(path, name, apk, ipa)
    from core.fetch_app import fdroid_index

    base = _check_path(args.get("base"))
    diffs = [_check_path(d) for d in args.get("diffs", [])[:consts.MAX_DIFFS_CHAINED + 1]]
    repo_url = args.get("repo_url") if isinstance(args.get("repo_url"), str) else ""
    if op == "fdroid_search":
        query = args.get("query")
        if not isinstance(query, str) or not 1 <= len(query) <= 200:
            raise AnalyseError("the search text is not valid")
        return {"results": fdroid_index.search(base, diffs, query, repo_url)}
    package = args.get("package")
    if not isinstance(package, str) or not 1 <= len(package) <= 200:
        raise AnalyseError("the package name is not valid")
    return {"package": fdroid_index.package(base, diffs, package, repo_url)}


def _analyse(path: str, name: str, apk, ipa) -> dict:
    import zipfile

    from core.fetch_app import zipguard

    try:
        # (an IPA has the layout Apple's tools write; an APK is checked strictly later)
        archive = zipguard.open_zip(path, strict=False, signing_block=True)
    except FetchError as exc:
        raise AnalyseError(str(exc)) from None
    try:
        names = set()
        for info in archive.infolist()[:20000]:
            if info.filename in ("AndroidManifest.xml",) or info.filename.startswith("Payload/"):
                names.add("apk" if info.filename == "AndroidManifest.xml" else "ipa")
    except (zipfile.BadZipFile, OSError):
        raise AnalyseError("the archive's directory cannot be read") from None
    finally:
        archive.close()
    if "apk" in names and "ipa" not in names:
        return apk.analyse_apk(path, name=name or os.path.basename(path))
    if "ipa" in names:
        return ipa.analyse_ipa(path, name=name or os.path.basename(path))
    raise AnalyseError("the file is neither an APK (AndroidManifest.xml) nor an IPA (Payload/)")


def _child_main() -> int:
    unset = _limit_resources()
    line = sys.stdin.buffer.readline(consts.WORKER_REQUEST_BYTES + 1)
    try:
        if len(line) > consts.WORKER_REQUEST_BYTES:
            raise AnalyseError("the request is too large")
        request = json.loads(line.decode("utf-8"))
        if not isinstance(request, dict):
            raise AnalyseError("the request is not an object")
        reply: dict = {"ok": True, "result": _dispatch(request), "limits_unset": unset}
        text = json.dumps(reply, ensure_ascii=True)
        if len(text) > consts.WORKER_REPLY_BYTES - 1024:
            reply = {"ok": False, "error": "the result is larger than the report may be"}
            text = json.dumps(reply)
    except MemoryError:
        text = json.dumps({"ok": False, "error": "the file needs more memory than allowed"})
    except RecursionError:
        text = json.dumps({"ok": False, "error": "the file is nested too deeply"})
    except (FetchError, ValueError, OSError, KeyError, TypeError, IndexError, OverflowError) as exc:
        text = json.dumps({"ok": False, "error": f"{str(exc)[:500]}"}, ensure_ascii=True)
    except Exception as exc:  # noqa: BLE001 - a hostile file must never end in a traceback
        text = json.dumps({"ok": False, "error": f"the file could not be read ({type(exc).__name__})"})
    sys.stdout.write(text + "\n")
    sys.stdout.flush()
    return 0


# -- parent side -----------------------------------------------------------------------------
def _package_root() -> str:
    return str(Path(__file__).resolve().parent.parent.parent)


def worker_argv() -> list[str]:
    """A frozen build has no ``python -m``: the binary answers
    ``--fetch-app-worker`` (main.py)."""
    if getattr(sys, "frozen", False):
        return [sys.executable, "--fetch-app-worker"]
    return [sys.executable, "-m", "core.fetch_app.worker"]


_ENV_KEEP = frozenset({
    "PATH", "LANG", "LANGUAGE", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT",
    "TEMP", "TMP", "TMPDIR", "PYTHONHOME", "LD_LIBRARY_PATH", "SSL_CERT_FILE"})
_ENV_PREFIXES = ("LC_", "_PYI", "_MEI", "DYLD_")
_ENV_NEVER = re.compile(r"(?i)(proxy|token|secret|passw|credential|api_?key|_key$|^aws_|^gh_|"
                        r"^github_|^ssh_|^gpg_)")


def child_env(base: dict | None = None) -> dict:
    """The environment of the child: the interpreter's and loader's needs
    (PATH, locale, the bundle's own variables), nothing else - no proxy
    setting, token or credential of the parent's; HOME points nowhere."""
    from core.subprocess_env import worker_env

    source = worker_env() if base is None else dict(base)
    env = {k: v for k, v in source.items()
           if (k in _ENV_KEEP or k.startswith(_ENV_PREFIXES)) and not _ENV_NEVER.search(k)}
    env["HOME"] = "/nonexistent" if os.name == "posix" else env.get("USERPROFILE", "")
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


_BWRAP: list | None = None
_BWRAP_LOCK = threading.Lock()


def _sandbox_prefix(argv: list[str]) -> list[str]:
    """``bwrap`` arguments to put in front of *argv* (no network, no other
    namespace, the file system read-only), when bubblewrap is installed and a
    probe run with exactly these arguments works; else []. Checked once."""
    global _BWRAP
    if getattr(sys, "frozen", False) or not sys.platform.startswith("linux"):
        return []
    with _BWRAP_LOCK:           # (a second caller waits for the probe: none runs unsandboxed meanwhile)
        if _BWRAP is None:
            found: list = []
            program = shutil.which("bwrap")
            if program:
                prefix = [program, "--unshare-all", "--die-with-parent", "--ro-bind", "/", "/",
                          "--dev", "/dev", "--proc", "/proc"]
                try:
                    done = subprocess.run([*prefix, sys.executable, "-c", "pass"], timeout=20,
                                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                          stderr=subprocess.DEVNULL, env=child_env())
                    if done.returncode == 0:
                        found = prefix
                except (OSError, subprocess.SubprocessError):
                    pass
            if not found:
                log.info("fetch app: bubblewrap is not usable here; the analysis child runs "
                         "without a network / file system sandbox")
            _BWRAP = found          # (published only when the probe is done)
        result = list(_BWRAP)
    return result


def run(op: str, args: dict, *, timeout: float = consts.WORKER_WALL_SECONDS,
        cancel: threading.Event | None = None, command: list[str] | None = None,
        rss_limit: int | None = consts.WORKER_RSS_BYTES, sandbox: bool = True) -> dict:
    """Run *op* in a fresh child and return its result; AnalyseError for
    anything the child reports, Cancelled on Cancel, AnalyseError when it
    ran out of time or memory or sent too much. The child is killed in every
    case that is not a normal end. *rss_limit* is the resident memory (bytes)
    above which the parent kills it (None: no watchdog)."""
    request = json.dumps({"op": op, "args": args}, ensure_ascii=True).encode() + b"\n"
    if len(request) > consts.WORKER_REQUEST_BYTES:
        raise AnalyseError("the request is too large")
    env = child_env()
    root = _package_root()
    env["PYTHONPATH"] = root
    kwargs: dict = {}
    if os.name == "posix":
        kwargs["start_new_session"] = True
    argv = command or worker_argv()
    if sandbox and command is None:
        argv = _sandbox_prefix(argv) + argv
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env,
                                cwd=root, close_fds=True, **kwargs)
    except OSError as exc:
        raise AnalyseError(f"the analysis process cannot be started: {exc.strerror or exc}") from None
    box: dict = {}

    def feed() -> None:
        try:
            proc.stdin.write(request)
            proc.stdin.close()
        except OSError:
            pass

    def drain() -> None:
        data = proc.stdout.read(consts.WORKER_REPLY_BYTES + 1)
        box["data"] = data

    threads = [threading.Thread(target=feed, daemon=True), threading.Thread(target=drain, daemon=True)]
    for t in threads:
        t.start()
    deadline = time.monotonic() + timeout
    next_look = 0.0
    watched = False
    try:
        while threads[1].is_alive():
            if cancel is not None and cancel.is_set():
                _kill(proc)
                raise Cancelled("cancelled")
            now = time.monotonic()
            if now > deadline:
                _kill(proc)
                raise AnalyseError(f"the analysis took longer than {timeout:g} s and was stopped")
            if rss_limit and now >= next_look:
                next_look = now + 0.1
                used = rss.group_bytes(proc.pid)
                if used is not None:
                    watched = True
                    if used > rss_limit:
                        _kill(proc)
                        raise AnalyseError(
                            f"the analysis needed more than {rss_limit >> 20} MiB of memory "
                            "and was stopped")
            threads[1].join(0.02)
        data = box.get("data", b"")
        if len(data) > consts.WORKER_REPLY_BYTES:
            _kill(proc)
            raise AnalyseError("the analysis sent more than allowed and was stopped")
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _kill(proc)
    finally:
        _kill(proc)
        for pipe in (proc.stdout, proc.stdin):
            try:
                pipe.close()
            except OSError:
                pass
    if not data.strip():
        raise AnalyseError("the analysis ended without an answer (out of memory or time, or the "
                           f"file crashed the reader; exit code {proc.returncode})")
    try:
        reply = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        raise AnalyseError("the analysis sent an answer that cannot be read") from None
    if not isinstance(reply, dict) or not reply.get("ok"):
        raise AnalyseError(str(reply.get("error", "the analysis failed"))[:500]
                           if isinstance(reply, dict) else "the analysis failed")
    result = reply.get("result")
    if not isinstance(result, dict):
        raise AnalyseError("the analysis sent no result")
    unset = reply.get("limits_unset")
    if isinstance(unset, list) and unset and isinstance(result.get("limits"), list):
        note = ("the analysis process had no OS memory limit; the parent watched its memory"
                if watched else "the analysis process had no OS memory limit and none could "
                "be watched: only the parsers' own caps applied")
        result["limits"] = [*result["limits"], note]
        _log_once(note)
    return result


_LOGGED: set[str] = set()


def _log_once(text: str) -> None:
    if text not in _LOGGED:
        _LOGGED.add(text)
        log.warning("fetch app: %s", text)


def _kill(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        if os.name == "posix":
            import signal

            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except (OSError, ProcessLookupError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


if __name__ == "__main__":
    raise SystemExit(_child_main())
