"""The App Store through the pinned ``ipatool`` binary (Linux and macOS). EXPERIMENTAL.

The flow below has been built against ipatool 2.8.1's source and a stand-in program; it
has not been verified against Apple's servers by the maintainers yet (the GUI, the CLI and
the docs say so).

* **Nothing is persisted by axross.** One :class:`AppleSession` per axross run owns a
  private 0700 folder that is ipatool's HOME / state / keychain directory. The
  Apple ID and the password are fed to ipatool *once*, through a
  pseudo-terminal (its own prompts are the only way it takes them without argv),
  never on argv, never in the environment, never logged. ipatool keeps the
  password in its own keychain for its re-logins.
* **Linux**: that keychain is a file in the private folder, protected by a random
  per-session passphrase that is also fed through the pty; the Secret Service is made
  unreachable (a dead D-Bus address). The folder is wiped (``auth revoke`` first, files
  overwritten, then removed) at sign-out, at the end of the session and when the object is
  closed.
* **macOS**: ipatool's keychain backend list is Keychain, SecretService, File *in that
  order* and offers no flag or variable to pick another (cmd/common.go), and the Keychain
  APIs ignore a private HOME; a temporary keychain would mean changing the user's default
  keychain, which is not done. So the item ``ipatool-auth.service`` (``account``, and
  ``kbsync-v1``) lives in the user's **login keychain** from the login until it is removed
  by, in this order: ``auth revoke`` at sign-out / at the end of axross, and
  ``security delete-generic-password`` of both items right after; and, if axross is
  killed, by the same on the next start (a marker file per session says a login was made:
  :func:`sweep_stale`). A login keychain item of the user's own ipatool is never
  overwritten: the login is refused while one exists.
* ipatool's Apple asset cache (``tools/ipatool-cache``, a large download on the first
  login) is wiped at sign-out and at exit as well.
* The IPA stays FairPlay-encrypted; nothing here decrypts. The Analyse view
  reports ``cryptid`` and the report is written next to the file.
* Free only: a paid app is refused; a free app that needs its licence is
  purchased only after the caller's per-app confirmation.
* Windows: not available (no pty).
"""

from __future__ import annotations

import atexit
import dataclasses
import json
import os
import re
import secrets
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import logging
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from core import subprocess_env
from core.fetch_app import consts, exttool, layout, privacy, store_settings, tool_pins
from core.fetch_app.model import Cancelled, FetchError, VerifyError

log = logging.getLogger(__name__)

SOURCE = "app-store"
NOT_ON_WINDOWS = "The App Store login is not available on Windows (it needs a pseudo-terminal). " \
                 "Use Linux or macOS."
_BUNDLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,199}$")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-_]")
_PLATFORMS = store_settings.APPLE_PLATFORMS
LOGIN_TIMEOUT = 25 * 60.0       # the first login prepares machine data and "may take a few minutes"

AskCode = Callable[[bool], "str | None"]        # (previous code was wrong) -> the 6 digits, None = cancel
ConfirmPurchase = Callable[["AppleApp"], bool]
Progress = Callable[[int, int], None]


def supported() -> bool:
    if sys.platform == "win32":
        return False
    try:
        import pty  # noqa: F401
        import termios  # noqa: F401
    except ImportError:
        return False
    return True


class LicenceRequired(FetchError):
    """The app is free but this account has no licence for it yet."""


class SessionExpired(FetchError):
    """Apple's session ended: sign in again."""


@dataclass
class AppleApp:
    app_id: int
    bundle_id: str
    name: str
    version: str
    price: float

    @property
    def free(self) -> bool:
        return self.price == 0

    def as_dict(self) -> dict:
        return {"id": self.app_id, "bundleID": self.bundle_id, "name": self.name,
                "version": self.version, "price": self.price}


# -- the pty driver -----------------------------------------------------------------------------------
@dataclass
class PtyResult:
    returncode: int
    lines: list[str]         # the tool's output lines (ANSI removed); never logged


@dataclass
class Answer:
    """One prompt axross answers. A prompt counts only when it is a whole line at the very end
    of what the tool has printed (a real prompt has no newline after it), only after the
    answer named by *after* was given (the expected state), at most *max_times*, and - for
    *before_json* - only until the tool prints its first JSON line (what follows is data,
    e.g. an app's name in a search result)."""
    pattern: re.Pattern
    handler: Callable[[re.Match], "str | None"]
    name: str = ""
    after: str = ""
    max_times: int = 4
    before_json: bool = False
    used: int = 0
    rx: re.Pattern = dataclasses.field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.rx = re.compile(r"(?m)^(?:" + self.pattern.pattern + r")\Z", self.pattern.flags)


def _strip(text: str) -> str:
    return _ANSI.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


def pty_run(argv: list[str], answers: list, *, env: dict[str, str], cwd: Path, timeout: float,
            cancel: threading.Event | None, tick: Callable[[], None] | None = None,
            secrets_: tuple[str, ...] = (), pass_fds: tuple[int, ...] = ()) -> PtyResult:
    """Run *argv* on a pseudo-terminal and answer its prompts: *answers* is a list of
    :class:`Answer` (or ``(pattern, handler)`` pairs); when a prompt shows (see Answer) the
    handler's text plus a newline is typed. A handler may block (the GUI's 2FA dialog) and
    returns None to abort. The group is killed on Cancel / timeout; the deadline and Cancel
    are checked again when a handler returns."""
    if not supported():
        raise FetchError(NOT_ON_WINDOWS)
    import pty
    import termios

    rules = [a if isinstance(a, Answer) else Answer(a[0], a[1]) for a in answers]
    master, slave = pty.openpty()
    try:
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
    except termios.error:
        pass
    try:
        proc = subprocess.Popen(list(argv), stdin=slave, stdout=slave, stderr=slave,
                                env=subprocess_env.clean_child_env(env), pass_fds=tuple(pass_fds),
                                cwd=str(cwd), close_fds=True, shell=False, start_new_session=True)
    except OSError as exc:
        os.close(master)
        os.close(slave)
        raise FetchError(privacy.scrub(f"the tool cannot be started: {exc.strerror or exc}")) from None
    os.close(slave)
    raw = b""
    pending = ""
    seen = ""
    json_seen = False
    given: set[str] = set()
    deadline = time.monotonic() + timeout
    last_tick = 0.0
    try:
        while True:
            if cancel is not None and cancel.is_set():
                raise Cancelled("cancelled")
            if time.monotonic() > deadline:
                raise FetchError(f"the tool did not finish within {timeout / 60:.0f} minutes "
                                 "and was stopped")
            if tick is not None and time.monotonic() - last_tick > 0.3:
                last_tick = time.monotonic()
                tick()
            ready, _w, _x = select.select([master], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    chunk = b""            # EIO: every slave end is closed - the tool ended
                if not chunk:
                    break
                raw = (raw + chunk)[-(4 << 20):]
                text = _strip(chunk.decode("utf-8", "replace"))
                pending = (pending + text)[-8192:]
                seen = (seen + text)[-65536:]
                if not json_seen and re.search(r'\{"[A-Za-z_]+":', seen):
                    json_seen = True
                for rule in rules:
                    if rule.used >= rule.max_times or (rule.before_json and json_seen) \
                            or (rule.after and rule.after not in given):
                        continue
                    match = rule.rx.search(pending)
                    if not match:
                        continue
                    rule.used += 1
                    reply = rule.handler(match)
                    if reply is None:
                        raise Cancelled("cancelled")
                    if cancel is not None and cancel.is_set():
                        raise Cancelled("cancelled")
                    if time.monotonic() > deadline:
                        raise FetchError(f"the tool did not finish within {timeout / 60:.0f} "
                                         "minutes and was stopped")
                    os.write(master, (reply + "\n").encode("utf-8"))
                    if rule.name:
                        given.add(rule.name)
                    pending = ""
                    break
            elif proc.poll() is not None:
                break
        try:
            code = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            exttool.kill_group(proc)
            code = proc.wait(5)
    except BaseException:
        exttool.kill_group(proc)
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            pass
        raise
    finally:
        try:
            os.close(master)
        except OSError:
            pass
    text = _strip(raw.decode("utf-8", "replace"))
    return PtyResult(code, [line for line in text.split("\n") if line.strip()])


def json_lines(lines: list[str]) -> list[dict]:
    """The tool's structured log lines (``--format json``); the rest is dropped."""
    out = []
    for line in lines:
        line = line.strip()
        start = line.find("{")
        if start < 0:
            continue
        try:
            value = json.loads(line[start:])
        except (ValueError, RecursionError):
            continue
        if isinstance(value, dict):
            out.append(value)
    return out


def error_text(entries: list[dict], returncode: int, *, secrets_=()) -> str:
    """The failure in words; the tool's own message only when it is not one we know."""
    message = ""
    for entry in entries:
        if entry.get("level") == "error" or entry.get("success") is False:
            message = str(entry.get("error") or entry.get("message") or "")
    low = message.lower()
    table = (
        ("invalid credentials", "Apple refused the Apple ID or password (or the 2FA code)"),
        ("invalid or expired 2fa", "the 2FA code is wrong or expired"),
        ("auth code is required", "Apple wants a 2FA code"),
        ("password token is expired", "Apple's session ended: sign in again"),
        ("license is required", "this account has no licence for the app yet"),
        ("app not found", "the App Store has no such app for this account's country"),
        ("subscription required", "the app needs a subscription: not fetched"),
        ("temporarily unavailable", "Apple says the item is temporarily unavailable"),
        ("purchasing paid apps", "paid apps are not purchased"),
        ("not logged in", "Apple's session ended: sign in again"),
        ("keychain passphrase", "the tool's private keychain could not be unlocked"),
    )
    for needle, words in table:
        if needle in low:
            return words
    if message:
        return "the App Store tool said: " + privacy.scrub(message, tuple(secrets_))[:200]
    return f"the App Store tool failed (exit code {returncode})"


def _raise_for(entries: list[dict], returncode: int, secrets_=()) -> None:
    text = error_text(entries, returncode, secrets_=secrets_)
    low = text.lower()
    if "no licence" in low:
        raise LicenceRequired(text)
    if "session ended" in low:
        raise SessionExpired(text)
    raise FetchError(text)


# -- wiping --------------------------------------------------------------------------------------------
def wipe_tree(path: Path) -> None:
    """Overwrite the files below *path* with zeros, then remove the tree."""
    try:
        for sub, _dirs, files in os.walk(path):
            for name in files:
                full = os.path.join(sub, name)
                try:
                    info = os.lstat(full)
                    if stat.S_ISREG(info.st_mode) and info.st_size <= 64 << 20:
                        with open(full, "r+b") as handle:
                            handle.write(b"\x00" * info.st_size)
                            handle.flush()
                            os.fsync(handle.fileno())
                except OSError:
                    pass
    finally:
        shutil.rmtree(path, ignore_errors=True)


# -- what a session leaves, and the sweep after a crash -----------------------------------------------------
#: ipatool's keychain service name and the items it keeps in it (cmd/constants.go,
#: pkg/appstore: ``account`` and ``kbsync-v1``).
KEYCHAIN_SERVICE = "ipatool-auth.service"
KEYCHAIN_ACCOUNTS = ("account", "kbsync-v1")
SECURITY = "/usr/bin/security"
_HOME_PREFIX = "axross-ipatool-"
_STALE_HOME_SECONDS = 24 * 3600


def is_macos() -> bool:
    return sys.platform == "darwin"


def _security(*args: str) -> int | None:
    """The exit code of macOS's ``security`` with *args* (None: it cannot be run). No secret
    is ever on this command line: only the keychain service and item names."""
    try:
        done = subprocess.run([SECURITY, *args], capture_output=True, timeout=20, check=False,
                              env=subprocess_env.clean_child_env({}), stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.returncode


def keychain_item_present() -> bool:
    """macOS: an ipatool login is in the user's keychain."""
    return is_macos() and _security("find-generic-password", "-s", KEYCHAIN_SERVICE) == 0


def delete_keychain_items() -> bool:
    """macOS: remove ipatool's items from the login keychain. True when none is left."""
    if not is_macos():
        return True
    clean = True
    for account in KEYCHAIN_ACCOUNTS:
        code = _security("delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account)
        if code not in (0, 44):                         # 44: not there (already gone)
            clean = False
    return clean and not keychain_item_present()


def _marker_dir() -> Path:
    return exttool.tools_dir().parent / "ipatool-sessions"


def _proc_start(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/stat") as handle:
            return handle.read().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return ""


def _alive(pid: int, start: str) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    now = _proc_start(pid)
    return not (start and now and start != now)


def _write_marker(home: Path) -> Path:
    folder = exttool._private_dir(_marker_dir())
    marker = folder / f"{os.getpid()}-{secrets.token_hex(4)}.json"
    layout.write_private(marker, json.dumps({
        "pid": os.getpid(), "start": _proc_start(os.getpid()), "home": str(home),
        "macos": is_macos()}).encode())
    return marker


def _own_home_dir(path: str) -> Path | None:
    p = Path(path)
    if p.name.startswith(_HOME_PREFIX) and p.is_absolute() and not p.is_symlink() and p.is_dir():
        try:
            if p.stat().st_uid == os.geteuid():
                return p
        except OSError:
            pass
    return None


def sweep_stale(*, force_keychain: bool = False) -> list[str]:
    """Clean up what a crashed run left (called when the App Store code starts, in a worker):
    for every marker whose axross is gone, the private folder is wiped and - on macOS - the
    keychain items are deleted; folders ``axross-ipatool-*`` without a live owner that are a
    day old go too. *force_keychain* (the explicit sign-out) deletes the items on macOS even
    without a marker. Returns what was done, in words."""
    done: list[str] = []
    folder = _marker_dir()
    try:
        markers = sorted(folder.glob("*.json"))
    except OSError:
        markers = []
    live_homes: set[str] = set()
    need_keychain = force_keychain and is_macos()
    for marker in markers:
        try:
            data = json.loads(marker.read_text("utf-8"))
            pid, start, home = int(data["pid"]), str(data.get("start", "")), str(data["home"])
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            marker.unlink(missing_ok=True)
            continue
        if _alive(pid, start) and pid != os.getpid() or (pid == os.getpid() and Path(home).is_dir()):
            live_homes.add(home)
            continue
        own = _own_home_dir(home)
        if own is not None:
            wipe_tree(own)
            done.append(f"removed the private session folder of an earlier run ({own.name})")
        if data.get("macos") and is_macos():
            need_keychain = True
        elif not need_keychain:
            marker.unlink(missing_ok=True)
        if need_keychain:
            if delete_keychain_items():
                done.append("removed ipatool's login from the macOS keychain")
                marker.unlink(missing_ok=True)
            else:
                done.append("could not remove ipatool's login from the macOS keychain: remove the "
                            f"item '{KEYCHAIN_SERVICE}' in Keychain Access by hand")
    if need_keychain and not markers:
        if delete_keychain_items():
            done.append("removed ipatool's login from the macOS keychain (if there was one)")
    for base in {os.environ.get("XDG_RUNTIME_DIR", ""), tempfile.gettempdir()}:
        if not base or not os.path.isdir(base):
            continue
        try:
            names = os.listdir(base)
        except OSError:
            continue
        for name in names:
            if not name.startswith(_HOME_PREFIX) or os.path.join(base, name) in live_homes:
                continue
            own = _own_home_dir(os.path.join(base, name))
            if own is not None and time.time() - own.stat().st_mtime > _STALE_HOME_SECONDS:
                wipe_tree(own)
                done.append(f"removed an old private session folder ({name})")
    return done


def wipe_cache() -> None:
    """ipatool's Apple asset cache (a big download of the first login) is not kept."""
    cache = exttool.tools_dir() / "ipatool-cache"
    if cache.is_symlink():
        cache.unlink(missing_ok=True)
    elif cache.is_dir():
        shutil.rmtree(cache, ignore_errors=True)


# -- the session ----------------------------------------------------------------------------------------
class AppleSession:
    """One axross run's App Store login (see the module)."""

    def __init__(self, tool_path=None, runtime_root: Path | None = None) -> None:
        self._tool_path = tool_path
        self._root = runtime_root
        self._home: Path | None = None
        self._passphrase = ""
        self._email = ""
        self._marker: Path | None = None
        self._lock = threading.RLock()
        self._run_lock = threading.Lock()          # one ipatool at a time: they share one keychain
        self._closed = False
        self.signed_in = False
        self._registered = False

    # -- the private folder
    def _ensure_home(self, *, reopen: bool = False) -> Path:
        with self._lock:
            if self._closed and not reopen:
                raise SessionExpired("the App Store session was closed: sign in again")
            self._closed = False
            if self._home is None or not self._home.is_dir():
                base = self._root
                if base is None:
                    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
                    base = Path(runtime) if runtime and os.path.isdir(runtime) else Path(tempfile.gettempdir())
                home = Path(tempfile.mkdtemp(prefix=_HOME_PREFIX, dir=str(base)))
                os.chmod(home, 0o700)
                for sub in (".config", ".local/share", ".local/state"):
                    (home / sub).mkdir(mode=0o700, parents=True, exist_ok=True)
                cache = exttool.tools_dir() / "ipatool-cache"       # Apple's public machine data
                exttool._private_dir(cache)
                (home / ".cache").symlink_to(cache)
                if sys.platform == "darwin":
                    (home / "Library").mkdir(mode=0o700, exist_ok=True)
                    (home / "Library" / "Caches").symlink_to(cache)
                self._home = home
                self._passphrase = secrets.token_hex(24)
                privacy.install_log_scrubber()
                privacy.register(self._passphrase)
                self._marker = _write_marker(home)
            if not self._registered:               # also after a close(): the next login is wiped at exit too
                atexit.register(self._at_exit)
                self._registered = True
            return self._home

    def _env(self) -> dict[str, str]:
        home = self._ensure_home()
        env = exttool.minimal_env(home, XDG_STATE_HOME=str(home / ".local" / "state"))
        if sys.platform != "darwin":
            env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/nonexistent/axross-no-secret-service"
        return env

    def tool_sha(self) -> str:
        return "" if self._tool_path is not None else exttool.expected_sha256(
            tool_pins.asset_for(tool_pins.IPATOOL))

    def _passphrase_answer(self, *, login: bool) -> Answer:
        return Answer(re.compile(r"enter passphrase to unlock[^\n]*\): "), lambda _m: self._passphrase,
                      name="passphrase", max_times=3, before_json=not login)

    def _run(self, args: list[str], answers, *, timeout: float, cancel, tick=None,
             login: bool = False) -> tuple[list[dict], PtyResult]:
        store_settings.require_ready("apple")
        if not supported():
            raise FetchError(NOT_ON_WINDOWS)
        with self._run_lock:
            home = self._ensure_home(reopen=login)
            secrets_ = (self._email, self._passphrase)
            with exttool.launcher(tool_pins.IPATOOL, self._tool_path) as launch:
                result = pty_run([launch.path, "--format", "json", *args],
                                 [self._passphrase_answer(login=login), *answers], env=self._env(),
                                 cwd=home, timeout=timeout, cancel=cancel, tick=tick,
                                 secrets_=tuple(s for s in secrets_ if s), pass_fds=launch.pass_fds)
        entries = json_lines(result.lines)
        return entries, result

    # -- sign in / out
    def login(self, email: str, password: str, ask_code: AskCode, *,
              cancel: threading.Event | None = None, timeout: float = LOGIN_TIMEOUT) -> None:
        """Sign in. *email* / *password* are typed to ipatool's prompts once; *ask_code(wrong)*
        is called (from this thread) when Apple wants the 2FA code."""
        email, password = (email or "").strip(), password or ""
        if not email or len(email) > 256 or not password or len(password) > 256 \
                or "\n" in email + password or "\r" in email + password:
            raise FetchError("give the Apple ID and its password")
        for line in sweep_stale():                  # what a crashed run left (in this worker, not the GUI)
            log.info("fetch app: %s", line)
        if is_macos() and keychain_item_present():
            raise FetchError("an ipatool login already exists in your macOS keychain "
                             f"('{KEYCHAIN_SERVICE}'). axross would overwrite and then delete it. "
                             "Run 'ipatool auth revoke' yourself first, or use axross --fetch-logout apple")
        self._ensure_home(reopen=True)
        privacy.register(email, password)
        self._email = email
        codes = [0]
        registered_codes: list[str] = []

        def code(match: re.Match) -> str | None:
            codes[0] += 1
            if codes[0] > 4:
                return None
            wrong = "invalid" in match.group(0)
            value = ask_code(wrong)
            if value is None:
                return None
            value = re.sub(r"\s+", "", value)
            privacy.register(value)
            registered_codes.append(value)
            return value

        answers = [
            Answer(re.compile(r"enter Apple ID[^\n]*\): "), lambda _m: email, name="id", max_times=1),
            Answer(re.compile(r"enter password: "), lambda _m: password, name="password",
                   after="id", max_times=1),
            Answer(re.compile(r"(?:enter 2FA code|invalid 2FA code, please try again): "), code,
                   name="code", after="password", max_times=4)]
        try:
            entries, result = self._run(["auth", "login"], answers, timeout=timeout, cancel=cancel,
                                        login=True)
        finally:
            privacy.forget(password, *registered_codes)
            password = ""
        if result.returncode == 0 and any(e.get("success") is True for e in entries):
            self.signed_in = True
            return
        self.signed_in = False
        _raise_for(entries, result.returncode, (email,))

    def sign_out(self, *, cancel: threading.Event | None = None) -> None:
        """``auth revoke`` (best effort), then the private folder, the cache and (macOS) the
        keychain items are removed."""
        if self._home is not None and self.signed_in and supported():
            try:
                self._run(["auth", "revoke"], [], timeout=60, cancel=cancel)
            except (FetchError, OSError):
                pass
        self.close()

    def _at_exit(self) -> None:
        """The end of the axross run: revoke (quickly), then wipe."""
        if self._home is not None and self.signed_in and supported():
            try:
                self._run(["auth", "revoke"], [], timeout=15, cancel=None)
            except Exception:                      # noqa: BLE001 - the wipe below is what matters
                pass
        self.close()

    def close(self) -> None:
        """Wipe everything this session left: the folder, ipatool's cache and (macOS) the
        login-keychain items (``auth revoke`` is what :meth:`sign_out` / exit did before)."""
        with self._lock:
            self._closed = True
            home, self._home = self._home, None
            marker, self._marker = self._marker, None
            self.signed_in = False
            secrets_ = [s for s in (self._passphrase, self._email) if s]
            self._passphrase = self._email = ""
            if self._registered:
                atexit.unregister(self._at_exit)
                self._registered = False
        keychain_clean = True
        if home is not None:
            wipe_tree(home)
            wipe_cache()
            if is_macos():
                keychain_clean = delete_keychain_items()
        if marker is not None and keychain_clean:
            marker.unlink(missing_ok=True)
        if secrets_:
            privacy.forget(*secrets_)

    # -- store calls
    def search(self, term: str, platform: str = "iphone", limit: int = 10, *,
               cancel: threading.Event | None = None) -> list[AppleApp]:
        term = (term or "").strip()
        if not term or len(term) > 100 or term.startswith("-") or "\x00" in term:
            raise FetchError("the search text is 1 to 100 characters and does not start with '-'")
        self._need_login()
        entries, result = self._run(["search", term, "--limit", str(max(1, min(int(limit), 25))),
                                     "--platform", _platform(platform)], [], timeout=300,
                                    cancel=cancel)
        for entry in entries:
            if isinstance(entry.get("apps"), list):
                return parse_apps(entry["apps"])
        if result.returncode != 0 or any(e.get("success") is False for e in entries):
            self._after_failure(entries, result.returncode)
        return []

    def purchase(self, app: AppleApp, platform: str = "iphone", *,
                 cancel: threading.Event | None = None) -> None:
        if not app.free:
            raise FetchError("this app is not free: axross does not buy apps")
        self._need_login()
        entries, result = self._run(["purchase", "--app-id", str(app.app_id), "--platform",
                                     _platform(platform)], [], timeout=300, cancel=cancel)
        if result.returncode != 0 and "license already exists" not in json.dumps(entries).lower():
            self._after_failure(entries, result.returncode)

    def download(self, app: AppleApp, output_dir, *, platform: str = "iphone", external_version_id: str = "",
                 confirm_purchase: ConfirmPurchase | None = None, cancel: threading.Event | None = None,
                 progress: Progress | None = None, timeout: float = 3600.0) -> Path:
        """Download the IPA of *app* (free, or already owned) into
        ``<output_dir>/app-store/BUNDLE-VERSION/``; the folder."""
        platform = _platform(platform)
        if external_version_id and not re.fullmatch(r"\d{1,20}", external_version_id):
            raise FetchError("an external version id is a number")
        if not isinstance(app.app_id, int) or app.app_id <= 0 or not _BUNDLE.fullmatch(app.bundle_id or "a"):
            raise FetchError("the app is not valid")
        self._need_login()
        out = layout.ensure_output(output_dir, SOURCE)
        staging = layout.stage(out)
        try:
            drop = staging.path / "ipa"
            drop.mkdir(mode=0o700)
            last = [0]

            def tick() -> None:
                if progress is None:
                    return
                size = sum(f.stat().st_size for f in drop.glob("*") if f.is_file())
                if size != last[0]:
                    last[0] = size
                    progress(size, 0)

            args = ["download", "--app-id", str(app.app_id), "-o", str(drop), "--platform", platform]
            if external_version_id:
                args += ["--external-version-id", external_version_id]
            for attempt in (1, 2):
                entries, result = self._run(args, [], timeout=timeout, cancel=cancel, tick=tick)
                if result.returncode == 0 and any(e.get("success") is True for e in entries):
                    break
                try:
                    self._after_failure(entries, result.returncode)
                except LicenceRequired:
                    if attempt == 2:
                        raise
                    if not app.free:
                        raise FetchError("this app is not free and this account does not own it: "
                                         "axross does not buy apps") from None
                    if confirm_purchase is None or not confirm_purchase(app):
                        raise Cancelled("the licence was not confirmed") from None
                    self.purchase(app, platform, cancel=cancel)
            return self._finish(app, out, staging, drop, external_version_id, platform, cancel)
        except BaseException:
            staging.discard()
            raise

    def _after_failure(self, entries, returncode) -> None:
        try:
            _raise_for(entries, returncode, (self._email,))
        except SessionExpired:
            self.signed_in = False
            raise

    def _need_login(self) -> None:
        if not self.signed_in:
            raise SessionExpired("not signed in to the App Store: sign in first (the login "
                                 "lasts for this session only)")

    def _finish(self, app, out, staging, drop, external, platform, cancel) -> Path:
        from core.fetch_app import worker
        from core.fetch_app.analyse import report as R

        files = [p for p in drop.iterdir()]
        ipas = [p for p in files if p.name.lower().endswith(".ipa")]
        if len(ipas) != 1 or len(files) != 1 or not stat.S_ISREG(os.lstat(ipas[0]).st_mode):
            raise VerifyError("the tool did not produce exactly one IPA file")
        ipa = ipas[0]
        if ipa.stat().st_size > consts.MAX_APK_DOWNLOAD * 2:
            raise VerifyError("the IPA is larger than the limit")
        report = worker.run("analyse", {"path": str(ipa), "name": "app.ipa"}, cancel=cancel)
        summary = report.get("summary") or {}
        bundle = str(summary.get("bundle_id") or "")
        if not bundle or not _BUNDLE.fullmatch(bundle):
            raise VerifyError("the IPA has no readable bundle identifier: refused (it could not be "
                              "checked against the app asked for)")
        if not app.bundle_id or bundle != app.bundle_id:
            raise VerifyError("the IPA's bundle identifier is not the one asked for: refused")
        version = str(summary.get("version") or app.version or "unknown")
        build = str(summary.get("build") or "")
        label = f"{version}+{build}" if build and build != version else version
        encrypted = bool((report.get("fairplay") or {}).get("encrypted_binaries"))
        digest = exttool.file_sha256(ipa)
        package = bundle
        already = layout.existing_match(out, package, label, digest)
        if already is not None:
            staging.discard()
            return already
        info = layout.info_json(
            source=SOURCE, package=package, version_name=version, version_code=0,
            source_url=f"https://apps.apple.com/app/id{app.app_id}",
            files=[{"name": "app.ipa", "size": ipa.stat().st_size, "sha256": digest, "role": "ipa"}],
            signer_sha256="", schemes=[], verified={"index_sig": False, "file_hash": False,
                                                    "apk_sig": False,
                                                    "note": "the App Store publishes no hash; the "
                                                    "IPA was analysed, not decrypted"},
            variant="iPad" if platform == "ipad" else "iPhone",
            warnings=["the IPA carries the Apple ID of the account that fetched it (iTunesMetadata."
                      "plist): do not share it"],
            extra={"tool": {"name": "ipatool", "version": tool_pins.IPATOOL.version,
                            "sha256": self.tool_sha(), "licence": tool_pins.IPATOOL.licence},
                   "account": {"kind": "apple-id-session"}, "apple_app_id": app.app_id,
                   "build": build, "external_version_id": external,
                   "fairplay_encrypted": encrypted,
                   "price_paid": 0})
        os.replace(ipa, staging.file("app.ipa"))
        layout.write_private(staging.file("analysis.json"), R.to_json(report).encode("ascii"))
        layout.write_private(staging.file("analysis.md"), R.to_markdown(report).encode("utf-8"))
        return layout.commit(out, staging, package, label,
                             [("app.ipa", "app.ipa"), ("analysis.json", "analysis.json"),
                              ("analysis.md", "analysis.md")], info)


def _platform(value: str) -> str:
    if value not in _PLATFORMS:
        raise FetchError("the platform is iphone or ipad")
    return value


def parse_apps(rows: list) -> list[AppleApp]:
    """The search result rows, strictly: anything that is not shaped as expected is dropped."""
    apps = []
    for row in rows[:50]:
        if not isinstance(row, dict):
            continue
        app_id, bundle = row.get("id"), row.get("bundleID")
        name, version, price = row.get("name"), row.get("version"), row.get("price", 0)
        if not (isinstance(app_id, int) and not isinstance(app_id, bool) and app_id > 0
                and isinstance(bundle, str) and _BUNDLE.fullmatch(bundle)
                and isinstance(name, str) and isinstance(version, str)
                and isinstance(price, (int, float)) and not isinstance(price, bool) and price >= 0):
            continue
        apps.append(AppleApp(app_id, bundle, privacy.scrub(name)[:200], version[:60], float(price)))
    return apps


# -- the process-wide session ------------------------------------------------------------------------------
_session: AppleSession | None = None
_session_lock = threading.Lock()


def session() -> AppleSession:
    global _session
    with _session_lock:
        if _session is None:
            _session = AppleSession()
        return _session


def end_session() -> None:
    global _session
    with _session_lock:
        held, _session = _session, None
    if held is not None:
        held.sign_out()
