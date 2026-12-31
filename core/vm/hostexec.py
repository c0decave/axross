"""Run a hypervisor tool on this computer or on a host axross has an SSH session to.

Every call is an argument list (never a shell on this computer), has a time limit, a
bounded output and - locally - its own process group, which Cancel and the time limit
kill. The environment of a local tool is minimal: PATH, HOME, the few variables the
hypervisor CLIs need to find their configuration, nothing else of the user's.

Secrets (a guest password) never go in argv or in the log:

* :data:`SECRET_FILE` in *argv* is replaced by the path of a private 0600 file that holds
  the secret for the one call (the tool's ``--passwordfile``); the file is deleted when the
  call ends. On a remote host the same is done by a few lines of ``sh`` that write the
  secret, sent over the exec channel's stdin, to a private ``mktemp`` file.
* Only the tool's name and its sub-command are logged, never the other arguments.
"""

from __future__ import annotations

import atexit
import logging
import os
import re
import select
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from core.i18n import tr
from core import subprocess_env

log = logging.getLogger(__name__)

MAX_OUTPUT = 4 << 20
#: Replaced, in the argument list, by the path of the private file that holds the secret.
SECRET_FILE = "\x00axross-secret-file\x00"
_POSIX = os.name == "posix"

#: Variables a hypervisor CLI needs to find its per-user configuration and daemon.
_PASS_ENV = ("HOME", "USER", "LOGNAME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
             "DBUS_SESSION_BUS_ADDRESS", "LIBVIRT_DEFAULT_URI", "LANG", "LC_ALL", "TZ",
             "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE", "APPDATA",
             "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA", "TEMP", "TMP",
             "VBOX_USER_HOME")

#: Where the tools live when they are not on PATH.
EXTRA_DIRS = (
    "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/lib/virtualbox",
    "/opt/VirtualBox", "/usr/lib/vmware/bin", "/usr/local/lib/vmware/bin",
    "/Applications/VMware Fusion.app/Contents/Public",
    "/Applications/VirtualBox.app/Contents/MacOS", "/opt/homebrew/bin",
    r"C:\Program Files\Oracle\VirtualBox", r"C:\Program Files (x86)\VMware\VMware Workstation",
    r"C:\Program Files\VMware\VMware Workstation", r"C:\Program Files (x86)\VMware\VMware VIX",
    r"C:\Windows\System32\WindowsPowerShell\v1.0", r"C:\Program Files\PowerShell\7",
)


class VmCancelled(Exception):
    """The user pressed Cancel."""


class VmError(OSError):
    """A VM operation failed; the message is meant for the user (no secrets in it)."""


@dataclass
class ExecOut:
    returncode: int
    stdout: bytes = b""
    stderr: bytes = b""
    timed_out: bool = False
    #: The tool is not installed (or not found on the host).
    missing: bool = False
    #: stdout was longer than asked for and was cut: never a success.
    truncated: bool = False

    @property
    def text(self) -> str:
        return self.stdout.decode("utf-8", "replace")

    @property
    def err(self) -> str:
        return self.stderr.decode("utf-8", "replace")

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and not self.missing and not self.truncated


#: The sub-commands of the hypervisor tools: the only words of an argument list that are ever logged.
#: Everything else - a guest password after vmrun's ``-gp``, a user, a path, a name - is never a word
#: of the log, whatever it looks like.
KNOWN_COMMANDS = frozenset({
    "list", "runningvms", "showvminfo", "guestproperty", "enumerate", "controlvm", "sharedfolder", "add",
    "remove", "snapshot", "take", "guestcontrol", "run", "copyfrom", "copyto", "stat", "mkdir", "rm",
    "getGuestIPAddress", "checkToolsState", "runProgramInGuest", "CopyFileFromGuestToHost",
    "CopyFileFromHostToGuest", "deleteFileInGuest", "addSharedFolder", "removeSharedFolder",
    "enableSharedFolders", "dominfo", "dumpxml", "domifaddr", "qemu-agent-command", "qemu-monitor-command",
    "snapshot-create-as", "cat", "mktemp",
})


#: Options whose next argument is a value, never a word to log.
VALUE_OPTIONS = frozenset({"-gp", "-gu", "-vp", "-T", "--password", "--passwordfile", "--username", "--name",
                           "--hostpath", "--exe", "--target-directory", "--timeout", "--source", "-c", "--hmp"})


def op_name(argv) -> str:
    """The tool and its sub-command(s), the only part of a call that is logged."""
    tool = os.path.basename(str(argv[0])) if argv else "?"
    words = []
    skip = False
    for arg in argv[1:]:
        arg = str(arg)
        if skip:                      # the value of an option (a password, a user, a path ...)
            skip = False
            continue
        if arg in VALUE_OPTIONS:
            skip = True
        elif arg in KNOWN_COMMANDS:
            words.append(arg)
    words = words[:2]
    return " ".join([tool, *words])[:80]


def kill_group(proc: subprocess.Popen) -> None:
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


# -- what a running axross has lying around --------------------------------------------------------
#: Private temporary folders of this process, and the tools it runs: what quitting takes with it
#: (daemon threads run no ``finally``). A folder's name carries the pid, so a later axross can tell
#: the leftovers of one that is gone (:func:`sweep_stale`).
_DIRS: set[str] = set()
_PROCS: set[subprocess.Popen] = set()
_LEFT_LOCK = threading.Lock()
_TEMP_NAME = re.compile(r"axross-vm-(?:secret|stage|file|share)-(\d+)-")


def private_tempdir(kind: str) -> str:
    """A new 0700 folder for *kind* (secret, stage, file or share)."""
    folder = tempfile.mkdtemp(prefix=f"axross-vm-{kind}-{os.getpid()}-")
    if _POSIX:
        os.chmod(folder, 0o700)
    with _LEFT_LOCK:
        _DIRS.add(folder)
    return folder


def drop_tempdir(folder) -> None:
    shutil.rmtree(folder, ignore_errors=True)
    with _LEFT_LOCK:
        _DIRS.discard(str(folder))


def end_all() -> None:
    """The program ends: kill the tools still running and remove every private folder."""
    with _LEFT_LOCK:
        procs, folders = list(_PROCS), list(_DIRS)
    for proc in procs:
        kill_group(proc)
    for folder in folders:
        drop_tempdir(folder)


atexit.register(end_all)


def sweep_stale() -> int:
    """Remove the private folders (a password file, copies of guest files) of an axross that was
    killed; returns how many."""
    from core.vm.journal import process_alive

    removed = 0
    try:
        with os.scandir(tempfile.gettempdir()) as entries:
            found = [(e.path, m) for e in entries if (m := _TEMP_NAME.match(e.name)) and e.is_dir(follow_symlinks=False)]
    except OSError:
        return 0
    for path, match in found:
        try:
            if hasattr(os, "getuid") and os.lstat(path).st_uid != os.getuid():
                continue
        except OSError:
            continue
        if not process_alive(int(match.group(1))):
            shutil.rmtree(path, ignore_errors=True)
            removed += 1
    return removed


def make_secret_file(secret: bytes) -> tuple[Path, Path]:
    """A private directory (0700) and in it a file (0600) that holds *secret*; returns both."""
    folder = Path(private_tempdir("secret"))
    path = folder / "secret"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(secret)
    return folder, path


#: The label of this computer. An identifier (settings and journal keys), not a text: the window shows
#: it translated.
LOCAL = "local"
#: The label of an SSH session that is itself called "local".
LOCAL_BY_SSH = "local (SSH)"


class HostExec:
    """Where a hypervisor tool runs."""

    #: "local" or the name of the SSH session.
    label = LOCAL
    is_remote = False
    #: Whether the host is Windows (PowerShell's Hyper-V cmdlets are probed there only).
    windows = False

    def run(self, argv, *, timeout: float = 20.0, stdin: bytes | None = None, secret: bytes | None = None,
            cancel: threading.Event | None = None, max_output: int = MAX_OUTPUT) -> ExecOut:
        raise NotImplementedError


class LocalHost(HostExec):
    """The tools of this computer."""

    label = LOCAL

    def __init__(self, *, extra_env: dict | None = None, search_path: str | None = None,
                 windows: bool | None = None) -> None:
        #: Added to the child's environment (tests point the tools at fakes with it).
        self._extra_env = dict(extra_env or {})
        self._search_path = search_path
        self.windows = (os.name == "nt") if windows is None else windows

    def _path(self) -> str:
        base = self._search_path if self._search_path is not None else os.environ.get("PATH", "")
        parts = [p for p in base.split(os.pathsep) if p]
        if self._search_path is None:
            parts += [d for d in EXTRA_DIRS if d not in parts and os.path.isdir(d)]
        return os.pathsep.join(parts)

    def find(self, tool: str) -> str | None:
        """The program path of *tool* on this computer, or None."""
        if os.sep in tool or (os.altsep and os.altsep in tool):
            return tool if os.path.isfile(tool) else None
        return shutil.which(tool, path=self._path())

    def environment(self) -> dict:
        env = {"PATH": self._path(), "LANG": "C.UTF-8" if _POSIX else os.environ.get("LANG", "")}
        for name in _PASS_ENV:
            if name in os.environ and name not in ("LANG",):
                env[name] = os.environ[name]
        env.update(self._extra_env)
        return subprocess_env.clean_child_env(env)

    def run(self, argv, *, timeout: float = 20.0, stdin: bytes | None = None, secret: bytes | None = None,
            cancel: threading.Event | None = None, max_output: int = MAX_OUTPUT) -> ExecOut:
        argv = [str(a) for a in argv]
        program = self.find(argv[0])
        if program is None:
            return ExecOut(127, missing=True, stderr=f"{argv[0]}: not found".encode())
        folder = None
        try:
            if secret is not None:
                folder, path = make_secret_file(secret)
                argv = [str(path) if a == SECRET_FILE else a for a in argv]
            elif SECRET_FILE in argv:
                raise ValueError("a secret file is asked for but no secret was given")
            log.debug("VM tool: %s", op_name(argv))
            return self._popen(program, argv, timeout, stdin, cancel, max_output)
        finally:
            if folder is not None:
                drop_tempdir(folder)

    def _popen(self, program, argv, timeout, stdin, cancel, max_output) -> ExecOut:
        if cancel is not None and cancel.is_set():
            raise VmCancelled()
        kwargs = {"start_new_session": True} if _POSIX else {
            "creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0)}
        try:
            proc = subprocess.Popen([program, *argv[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, env=self.environment(), shell=False,
                                    close_fds=True, cwd=tempfile.gettempdir(), **kwargs)
        except OSError as exc:
            return ExecOut(126, stderr=str(exc.strerror or exc).encode(), missing=exc.errno == 2)
        with _LEFT_LOCK:
            _PROCS.add(proc)
        try:
            return self._communicate(proc, timeout, stdin, cancel, max_output)
        finally:
            with _LEFT_LOCK:
                _PROCS.discard(proc)

    @staticmethod
    def _communicate(proc, timeout, stdin, cancel, max_output) -> ExecOut:
        out = [bytearray(), bytearray()]
        truncated = [False]
        stop = threading.Event()        # the pumps give up: somebody else still holds the pipes

        def pump(index: int, stream) -> None:
            try:
                if _POSIX:      # never blocked in a read, so it can be told to stop
                    fd = stream.fileno()
                    poller = select.poll()
                    poller.register(fd, select.POLLIN)
                    until = None
                    while until is None or time.monotonic() < until:
                        ready = poller.poll(50)
                        if stop.is_set() and until is None:
                            until = time.monotonic() + 0.5
                        if not ready:
                            if until is not None:
                                break
                            continue
                        if not (chunk := os.read(fd, 65536)):
                            break
                        keep(index, chunk)
                else:  # pragma: no cover - Windows: taskkill /T ends the whole tree
                    while chunk := stream.read1(65536):
                        keep(index, chunk)
            except (OSError, ValueError):
                pass

        def keep(index: int, chunk: bytes) -> None:
            room = max_output - len(out[index])
            if room > 0:
                out[index] += chunk[:room]
            if len(chunk) > room and index == 0:
                truncated[0] = True

        def feed() -> None:
            try:
                if stdin:
                    proc.stdin.write(stdin)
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
        timed_out = False
        try:
            while proc.poll() is None:
                if cancel is not None and cancel.is_set():
                    raise VmCancelled()
                if time.monotonic() > deadline:
                    kill_group(proc)
                    timed_out = True
                    break
                time.sleep(0.02)
        except BaseException:
            kill_group(proc)
            stop.set()
            raise
        finally:
            for thread in threads[:2]:
                thread.join(0.5)
            if any(t.is_alive() for t in threads[:2]):     # a child of the tool holds the pipes
                if timed_out:           # else it stays: a tool may start a daemon of its own
                    kill_group(proc)
                stop.set()
                for thread in threads[:2]:
                    thread.join(2.0)
            for thread, stream in zip(threads, (proc.stdout, proc.stderr)):
                if not thread.is_alive():       # closing under a blocked read would block here
                    try:
                        stream.close()
                    except OSError:
                        pass
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                kill_group(proc)
        return ExecOut(proc.returncode if proc.returncode is not None else -9, bytes(out[0]), bytes(out[1]),
                       timed_out=timed_out, truncated=truncated[0])


#: Directories added to PATH on a POSIX host reached over SSH (a non-interactive login has a short one).
_REMOTE_PATH = "/usr/local/bin:/usr/sbin:/sbin:/opt/VirtualBox:/usr/lib/virtualbox:/usr/lib/vmware/bin:/opt/homebrew/bin"


class SshHost(HostExec):
    """The tools of a host axross has an SSH session to, run through its exec channel.

    *session* is anything with ``exec(cmd, timeout=, stdin=, stdout_cap=) -> ExecResult``
    (core.ssh_client.SSHSession). The host is taken to be POSIX, unless *windows*."""

    is_remote = True

    def __init__(self, session, label: str, *, windows: bool = False) -> None:
        self._session = session
        self.label = label
        self.windows = windows

    @property
    def session(self):
        return self._session

    def run(self, argv, *, timeout: float = 20.0, stdin: bytes | None = None, secret: bytes | None = None,
            cancel: threading.Event | None = None, max_output: int = MAX_OUTPUT) -> ExecOut:
        argv = [str(a) for a in argv]
        if cancel is not None and cancel.is_set():
            raise VmCancelled()
        if secret is not None and stdin:
            raise ValueError("a remote call carries one input: the secret or stdin")
        if self.windows:
            command = subprocess.list2cmdline(argv)
            data = stdin
            if secret is not None or SECRET_FILE in argv:
                raise VmError(tr("a password cannot be handed to a Windows computer over SSH"))
        elif secret is not None:
            words = ['"$f"' if a == SECRET_FILE else shlex.quote(a) for a in argv]
            command = ("umask 077; f=$(mktemp) || exit 125; trap 'rm -f \"$f\"' EXIT HUP INT TERM; "
                       f"PATH=\"$PATH:{_REMOTE_PATH}\"; export PATH; cat >\"$f\"; " + " ".join(words))
            data = secret
        else:
            if SECRET_FILE in argv:
                raise ValueError("a secret file is asked for but no secret was given")
            command = f"PATH=\"$PATH:{_REMOTE_PATH}\"; export PATH; " + " ".join(shlex.quote(a) for a in argv)
            data = stdin
        log.debug("VM tool on %s: %s", self.label, op_name(argv))
        try:
            result = self._session.exec(command, timeout=timeout, stdin=data, stdout_cap=max_output,
                                        stderr_cap=64 * 1024)
        except TimeoutError:
            return ExecOut(-9, timed_out=True)
        except OSError as exc:
            raise VmError(tr("the SSH connection to {host} failed: {error}").format(host=self.label, error=exc.strerror or exc)) from None
        missing = result.returncode == 127 or (b"not found" in result.stderr[-300:] and result.returncode != 0
                                               and not result.stdout)
        return ExecOut(result.returncode, result.stdout, result.stderr, missing=bool(missing),
                       truncated=bool(getattr(result, "truncated_stdout", False)))


