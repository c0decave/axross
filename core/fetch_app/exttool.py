"""The pinned store tools on disk, and the one way they are run.

* **Install**: only after the caller's confirmation, from the pin's own
  GitHub release URL (the updater's host list, https, every redirect
  checked), the SHA-256 of the download and - for an archive - of the
  program inside it must equal the pin; the program lands in
  ``<data>/axross/tools/`` (0700) as ``NAME-VERSION`` and is made executable.
* **Verify and run, in one step** (:func:`prepare`): the tools folder's owner and
  mode are re-checked, the installed file is opened once (no symlink followed), its
  bytes are copied *while they are hashed* into a sealed in-memory file (Linux:
  ``memfd``, executed as ``/proc/self/fd/N``) or a private 0700 copy (macOS, or a
  system without memfd) whose own hash is checked again from its descriptor; what is
  executed is that verified copy, never the path that could be swapped between the
  hash and the exec. A file that changed is refused.
* **Run**: an argument list (never a shell), a minimal environment, a
  private working directory, the process in its own group, a wall-clock
  timeout, Cancel that kills the whole group, bounded output.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import re
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from core import subprocess_env
from core.fetch_app import net, privacy, tool_pins
from core.fetch_app.model import Cancelled, FetchError, VerifyError
from core.fetch_app.tool_pins import ToolPin

MAX_OUTPUT = 4 << 20
_POSIX = os.name == "posix"
#: Proxy and certificate variables a tool may need; nothing else of the user's environment.
_PASS_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy",
             "all_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "LANG", "LC_ALL", "TZ",
             "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")


class ToolUnavailable(FetchError):
    """The tool has no pinned build for this platform, or is not installed."""


@dataclass
class ToolDownload:
    """What the user is asked to confirm before a download."""
    name: str
    version: str
    url: str
    size: int
    sha256: str
    licence: str
    homepage: str


@dataclass
class ToolStatus:
    name: str
    version: str
    platform: str
    supported: bool
    installed: bool
    path: Path | None
    sha256: str            # of the program (the pin's)
    licence: str
    detail: str = ""


def tools_dir() -> Path:
    from core.xdg_dirs import base_dir

    return base_dir("XDG_DATA_HOME") / "axross" / "tools"


def _private_dir(path: Path) -> Path:
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if _POSIX:
            os.chmod(path, 0o700)
    except OSError as exc:
        raise FetchError(f"the folder {path} cannot be made: {exc.strerror or exc}") from None
    return path


def installed_path(pin: ToolPin) -> Path:
    suffix = ".exe" if tool_pins.platform_key().startswith("windows") else ""
    return tools_dir() / f"{pin.name}-{pin.version}{suffix}"


def expected_sha256(asset: tool_pins.ToolAsset) -> str:
    return asset.member_sha256 if asset.archive else asset.sha256


def status(pin: ToolPin) -> ToolStatus:
    key = tool_pins.platform_key()
    asset = tool_pins.asset_for(pin, key)
    if asset is None:
        return ToolStatus(pin.name, pin.version, key, False, False, None, "", pin.licence,
                          f"{pin.name} {pin.version} has no pinned build for {key}")
    problem = glibc_problem(pin)
    if problem:
        return ToolStatus(pin.name, pin.version, key, False, False, None, "", pin.licence, problem)
    path = installed_path(pin)
    try:
        info = path.lstat()
        want = asset.member_size if asset.archive else asset.size
        ok = stat.S_ISREG(info.st_mode) and (not want or info.st_size == want)
    except OSError:
        ok = False
    detail = "installed" if ok else "not installed"
    if not ok and path.exists():
        detail = "present but not the pinned size: delete it and install it again"
    return ToolStatus(pin.name, pin.version, key, True, ok, path if ok else None,
                      expected_sha256(asset), pin.licence, detail)


def glibc_problem(pin: ToolPin, version_text: str | None = None) -> str:
    """Why the Linux build of *pin* cannot run here (glibc too old, or not glibc), or ``""``."""
    need = pin.min_glibc
    if not need or not tool_pins.platform_key().startswith("linux"):
        return ""
    if version_text is None:
        try:
            version_text = os.confstr("CS_GNU_LIBC_VERSION") or ""
        except (ValueError, OSError, AttributeError):
            version_text = ""
    parts = version_text.split()
    if len(parts) != 2 or parts[0] != "glibc":
        return (f"{pin.name} {pin.version} needs glibc {need} or newer; this system does not use "
                f"glibc ({version_text or 'musl or unknown'}). Use a glibc distribution")
    try:
        have = tuple(int(x) for x in parts[1].split(".")[:2])
        want = tuple(int(x) for x in need.split(".")[:2])
    except ValueError:
        return f"{pin.name}: the glibc version {parts[1]!r} cannot be read"
    if have < want:
        return (f"{pin.name} {pin.version} needs glibc {need} or newer; this system has "
                f"glibc {parts[1]}. Update the system (or use a newer distribution)")
    return ""


def file_sha256(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _check_tools_folder(folder: Path) -> None:
    """The folder the tool lives in is a real folder of this user that no one else can
    write to (checked at every run; POSIX)."""
    if not _POSIX:
        return
    try:
        info = os.lstat(folder)
    except OSError:
        raise ToolUnavailable("the tools folder is missing") from None
    if not stat.S_ISDIR(info.st_mode):
        raise VerifyError(f"{folder} is not a plain folder (a link?); no tool is run from it")
    if info.st_uid != os.geteuid():
        raise VerifyError(f"{folder} is not owned by you; no tool is run from it")
    if info.st_mode & 0o077:
        raise VerifyError(f"{folder} can be read or changed by others (mode "
                          f"{info.st_mode & 0o777:o}); chmod 700 it. No tool is run from it")


def _open_tool(path: Path) -> int:
    """A read-only descriptor of *path*, a regular file of this user that others cannot
    write; VerifyError / ToolUnavailable otherwise. A link is never followed."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    if _POSIX:
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise ToolUnavailable(f"{path.name} is not installed") from None
    except OSError as exc:
        raise VerifyError(f"{path} cannot be opened safely: {exc.strerror or exc}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise VerifyError(f"{path} is not a regular file")
        if _POSIX and info.st_uid != os.geteuid():
            raise VerifyError(f"{path} is not owned by you; it is not run")
        if _POSIX and info.st_mode & 0o022:
            raise VerifyError(f"{path} is writable by others; it is not run")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _copy_hashing(src_fd: int, dst_fd: int | None, limit: int) -> str:
    """SHA-256 of what is read from *src_fd*, written to *dst_fd* on the way."""
    digest = hashlib.sha256()
    total = 0
    while chunk := os.read(src_fd, 1 << 20):
        total += len(chunk)
        if total > limit:
            raise VerifyError("the installed program is larger than pinned: it is not the pinned build; "
                              "delete it and install it again")
        digest.update(chunk)
        if dst_fd is not None:
            view = memoryview(chunk)
            while view:
                view = view[os.write(dst_fd, view):]
    return digest.hexdigest()


def verify_installed(pin: ToolPin, path=None) -> tuple[Path, str]:
    """(the program's path, its SHA-256) when the installed file is the pinned one;
    ToolUnavailable / VerifyError otherwise. A check only: a run goes through
    :func:`prepare`, which executes what it hashed."""
    asset = tool_pins.asset_for(pin)
    if asset is None:
        raise ToolUnavailable(f"{pin.name} {pin.version} has no pinned build for "
                              f"{tool_pins.platform_key()}")
    path = Path(path) if path else installed_path(pin)
    _check_tools_folder(path.parent)
    fd = _open_tool(path)
    try:
        digest = _copy_hashing(fd, None, _size_limit(asset))
    finally:
        os.close(fd)
    if digest != expected_sha256(asset):
        raise VerifyError(f"{pin.name} on disk is not the pinned build (SHA-256 differs); "
                          "delete it and install it again")
    return path, digest


def _size_limit(asset: tool_pins.ToolAsset) -> int:
    return (asset.member_size if asset.archive else asset.size) or (256 << 20)


@dataclass
class Launch:
    """What :func:`run` / the pty driver start: *path* is argv[0] and the program,
    *pass_fds* the descriptors it needs (the sealed memfd), *sha256* the verified hash."""
    path: str
    sha256: str
    pass_fds: tuple[int, ...] = ()


#: Test seam: called after the hash is taken and before the program is started.
_between_hash_and_exec: Callable[[], None] | None = None


def _memfd_exec_allowed() -> bool:
    if not (_POSIX and hasattr(os, "memfd_create") and os.path.isdir("/proc/self/fd")):
        return False
    import fcntl

    if not hasattr(fcntl, "F_ADD_SEALS"):  # (a Python built against old headers: the copy)
        return False
    try:
        with open("/proc/sys/vm/memfd_noexec") as handle:
            return int(handle.read().strip() or "0") < 2
    except (OSError, ValueError):
        return True


@contextlib.contextmanager
def prepare(pin: ToolPin, path=None) -> Iterator[Launch]:
    """Verify the installed tool and give what to execute, TOCTOU-safe: the bytes that
    are hashed are the bytes that run (a sealed memfd, or a private copy), never the
    file name. The folder's owner and mode and the file's are re-checked here, at
    every run. Cleans up its descriptor / copy on exit."""
    asset = tool_pins.asset_for(pin)
    if asset is None:
        raise ToolUnavailable(f"{pin.name} {pin.version} has no pinned build for "
                              f"{tool_pins.platform_key()}")
    problem = glibc_problem(pin)
    if problem:
        raise ToolUnavailable(problem)
    path = Path(path) if path else installed_path(pin)
    _check_tools_folder(path.parent)
    want, limit = expected_sha256(asset), _size_limit(asset)
    src = _open_tool(path)
    cleanup: list[Callable[[], None]] = [lambda: os.close(src)]
    try:
        if _memfd_exec_allowed():
            import fcntl

            mfd = os.memfd_create("axross-tool", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            cleanup.append(lambda: os.close(mfd))
            digest = _copy_hashing(src, mfd, limit)
            if digest != want:
                raise VerifyError(f"{pin.name} on disk is not the pinned build (SHA-256 differs); "
                                  "delete it and install it again")
            os.fchmod(mfd, 0o500)
            fcntl.fcntl(mfd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK
                        | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
            launch = Launch(f"/proc/self/fd/{mfd}", digest, (mfd,))
        else:
            run_dir = Path(tempfile.mkdtemp(prefix=".run-", dir=path.parent))
            cleanup.append(lambda: shutil.rmtree(run_dir, ignore_errors=True))
            os.chmod(run_dir, 0o700)
            copy = run_dir / path.name
            dst = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o700)
            try:
                digest = _copy_hashing(src, dst, limit)
                os.fsync(dst)
            finally:
                os.close(dst)
            if digest != want:
                raise VerifyError(f"{pin.name} on disk is not the pinned build (SHA-256 differs); "
                                  "delete it and install it again")
            os.chmod(copy, 0o500)
            again = _open_tool(copy)                       # what will run, hashed once more
            try:
                if _copy_hashing(again, None, limit) != want:
                    raise VerifyError(f"the private copy of {pin.name} changed while it was made")
            finally:
                os.close(again)
            launch = Launch(str(copy), digest)
        if _between_hash_and_exec is not None:
            _between_hash_and_exec()
        yield launch
    finally:
        for step in reversed(cleanup):
            try:
                step()
            except OSError:
                pass


@contextlib.contextmanager
def launcher(pin: ToolPin, tool_path=None) -> Iterator[Launch]:
    """:func:`prepare` for the pinned tool, or - tests only - a stand-in program at *tool_path*."""
    if tool_path is not None:
        yield Launch(str(tool_path), "0" * 64)
        return
    with prepare(pin) as launch:
        yield launch


def download_info(pin: ToolPin) -> ToolDownload:
    asset = tool_pins.asset_for(pin)
    if asset is None:
        raise ToolUnavailable(f"{pin.name} {pin.version} has no pinned build for "
                              f"{tool_pins.platform_key()}")
    return ToolDownload(pin.name, pin.version, asset.url, asset.size, asset.sha256, pin.licence,
                        pin.homepage)


def install(pin: ToolPin, *, confirm: Callable[[ToolDownload], bool], opener=None,
            cancel: threading.Event | None = None,
            progress: Callable[[int, int], None] | None = None) -> Path:
    """Download and install the pinned tool after *confirm* said yes."""
    from core.security_mode import is_paranoid

    if is_paranoid():
        raise FetchError("the security mode 'paranoid' blocks downloading tools")
    info = download_info(pin)
    asset = tool_pins.asset_for(pin)
    assert asset is not None
    if not confirm(info):
        raise Cancelled("the download of the tool was not confirmed")
    folder = _private_dir(tools_dir())
    stage = folder / f".dl-{os.getpid()}-{time.monotonic_ns()}-{os.urandom(4).hex()}"
    own = [stage, folder / (stage.name + ".bin")]       # this call's files; nobody else's are touched
    final = installed_path(pin)
    try:
        net.download(asset.url, tool_pins.download_hosts(), stage, max_bytes=asset.size,
                     expect_sha256=asset.sha256, expect_size=asset.size, opener=opener,
                     cancel=cancel, deadline=net.deadline_in(900), progress=progress)
        if asset.archive:
            _extract_member(stage, asset, folder / (stage.name + ".bin"))
            os.unlink(stage)
            stage = own[1]
        if file_sha256(stage) != expected_sha256(asset):
            raise VerifyError("the program's SHA-256 differs from the pin")
        if _POSIX:
            os.chmod(stage, 0o700)
        try:
            os.replace(stage, final)
        except OSError as exc:
            raise FetchError(f"the tool cannot be put in place: {exc.strerror or exc}") from None
    finally:
        for leftover in own:
            try:
                leftover.unlink()
            except OSError:
                pass
    return final


def _extract_member(archive: Path, asset: tool_pins.ToolAsset, out: Path) -> None:
    """Copy the one pinned member of the tar.gz *archive* to *out* (no extractall:
    nothing but that member is read, whatever else the archive holds)."""
    limit = (asset.member_size or 256 << 20) + 1
    try:
        with tarfile.open(archive, "r:gz") as tar:
            member = None
            for info in tar:
                if info.name == asset.member:
                    member = info
                    break
            if member is None or not member.isreg():
                raise VerifyError(f"the archive has no regular file {asset.member}")
            if member.size > limit or (asset.member_size and member.size != asset.member_size):
                raise VerifyError("the program in the archive has an unexpected size")
            source = tar.extractfile(member)
            if source is None:
                raise VerifyError("the program in the archive cannot be read")
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o700)
            with os.fdopen(fd, "wb") as handle, source:
                total = 0
                while chunk := source.read(1 << 20):
                    total += len(chunk)
                    if total > limit:
                        raise VerifyError("the program in the archive is larger than pinned")
                    handle.write(chunk)
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise VerifyError(f"the archive cannot be read: {exc}") from None


def remove(pin: ToolPin) -> None:
    try:
        installed_path(pin).unlink()
    except OSError:
        pass


def argv_exposure_note(*, proc_mounts: str | None = None, passwd: str | None = None) -> str:
    """A sentence about who can read the one-time cookie from the process list while the
    exchange runs, or ``""`` when nobody else can (Linux ``hidepid`` on /proc, or no other
    person has an account on this computer). Shown before the sign-in."""
    if sys.platform.startswith("linux"):
        try:
            mounts = proc_mounts if proc_mounts is not None else open("/proc/self/mountinfo").read()
        except OSError:
            mounts = ""
        for line in mounts.splitlines():
            if " - proc " in line or line.split(" ", 2)[:1] == ["proc"]:
                if re.search(r"hidepid=(1|2|noaccess|invisible|4|ptraceable)\b", line):
                    return ""
        try:
            lines = (passwd if passwd is not None else open("/etc/passwd").read()).splitlines()
        except OSError:
            lines = []
        me = os.geteuid() if hasattr(os, "geteuid") else -1
        others = 0
        for entry in lines:
            parts = entry.split(":")
            if len(parts) >= 7 and parts[2].isdigit() and int(parts[2]) >= 1000 and int(parts[2]) != me \
                    and int(parts[2]) < 60000 and not parts[6].endswith(("nologin", "false")):
                others += 1
        if not others:
            return ""
    return ("Local note: for the few seconds the one-time sign-in cookie is exchanged, it is on the "
            "command line of the apkeep process, which other users of this computer can read "
            "(their programs could use it before axross does). Do this only on a computer you "
            "alone use, or one where /proc is mounted with hidepid=2, or paste an AAS token "
            "you already have instead.")


# -- running ------------------------------------------------------------------------------------
def minimal_env(home: Path, **extra: str) -> dict[str, str]:
    """The environment of a store tool: a private HOME and XDG folders, a bare PATH,
    the proxy and certificate variables, nothing else of the user's."""
    env = {"HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
           "XDG_DATA_HOME": str(home / ".local" / "share"),
           "XDG_STATE_HOME": str(home / ".local" / "state"),
           "XDG_CACHE_HOME": str(home / ".cache"), "TMPDIR": str(home),
           "PATH": "/usr/bin:/bin" if _POSIX else os.environ.get("PATH", ""),
           "LANG": "C.UTF-8"}
    for name in _PASS_ENV:
        if name in os.environ:
            env[name] = os.environ[name]
    if not _POSIX:
        env["USERPROFILE"] = str(home)
        env["APPDATA"] = str(home / "AppData")
    env.update(extra)
    return env


def kill_group(proc: subprocess.Popen) -> None:
    """End *proc* and everything it started."""
    try:
        if _POSIX:
            os.killpg(proc.pid, signal.SIGKILL)
        else:  # pragma: no cover - Windows
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True,
                           timeout=10, check=False, env=subprocess_env.clean_child_env())
    except (ProcessLookupError, PermissionError, OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
    except OSError:
        pass


@dataclass
class RunResult:
    returncode: int
    stdout: str
    stderr: str
    truncated: bool = False


def popen_kwargs() -> dict:
    if _POSIX:
        return {"start_new_session": True}
    return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)  # pragma: no cover
            | getattr(subprocess, "CREATE_NO_WINDOW", 0)}


def run(argv: Sequence[str], *, env: dict[str, str], cwd: Path, stdin_data: bytes = b"",
        timeout: float = 600.0, cancel: threading.Event | None = None,
        max_output: int = MAX_OUTPUT, secrets: Sequence[str] = (),
        tick: Callable[[], None] | None = None, pass_fds: Sequence[int] = (),
        stop_when: Callable[[str], bool] | None = None) -> RunResult:
    """Run *argv* (no shell). *stdin_data* is written to its stdin and closed. Raises
    Cancelled on Cancel and FetchError past *timeout* (the process group is killed
    either way). Output is bounded; error texts have *secrets* scrubbed. *pass_fds* are kept
    open in the child (the verified program's descriptor). *stop_when(stdout_so_far)* ends the
    process group as soon as it says True (the exchange of a one-time token: the process
    lives no longer than it has to)."""
    try:
        proc = subprocess.Popen(list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=subprocess_env.clean_child_env(env),
                                cwd=str(cwd), shell=False,
                                close_fds=True, pass_fds=tuple(pass_fds), **popen_kwargs())
    except OSError as exc:
        raise FetchError(privacy.scrub(f"the tool cannot be started: {exc.strerror or exc}",
                                       tuple(secrets))) from None
    out: list[bytes] = [b"", b""]
    truncated = [False]

    def pump(index: int, stream) -> None:
        try:
            while chunk := stream.read1(65536):         # what is there now, not 64 KiB or end of file
                room = max_output - len(out[index])
                if room > 0:
                    out[index] += chunk[:room]
                if len(chunk) > room:
                    truncated[0] = True
        except (OSError, ValueError):
            pass

    def feed() -> None:
        try:
            if stdin_data:
                proc.stdin.write(stdin_data)
                proc.stdin.flush()
        except (OSError, ValueError):
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    threads = [threading.Thread(target=pump, args=(0, proc.stdout), daemon=True),
               threading.Thread(target=pump, args=(1, proc.stderr), daemon=True),
               threading.Thread(target=feed, daemon=True)]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + timeout
    last_tick = 0.0
    try:
        while proc.poll() is None:
            if tick is not None and time.monotonic() - last_tick > 0.3:
                last_tick = time.monotonic()
                tick()
            if cancel is not None and cancel.is_set():
                kill_group(proc)
                raise Cancelled("cancelled")
            if stop_when is not None and stop_when(out[0].decode("utf-8", "replace")):
                kill_group(proc)
                break
            if time.monotonic() > deadline:
                kill_group(proc)
                raise FetchError(f"the tool did not finish within {timeout:g} s and was stopped")
            time.sleep(0.03)
    except BaseException:
        kill_group(proc)
        raise
    finally:
        for thread in threads[:2]:
            thread.join(2.0)
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            kill_group(proc)
    return RunResult(proc.returncode, out[0].decode("utf-8", "replace"),
                     out[1].decode("utf-8", "replace"), truncated[0])
