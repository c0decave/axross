"""The one gate for connections axross starts by itself, and their log (no Qt).

A connection the user did not ask for - a release check at start, say - is a
*purpose* registered in :data:`GATED`. Its caller hands the work to
:meth:`Gate.request`, which runs it only when the purpose is allowed: stored
as "allow", or answered in the window's question ("Always" / "Yes" / "No";
closing is No). Nothing waits for the answer: the work is a callback. Without
a window to ask in (command line, MCP, headless, scripts) only "allow" runs.

What the user set up and runs unattended (a scheduled job, a chat that connects
when axross starts, the reconnect of a session) is not asked about, but noted
(:meth:`Gate.note`, :data:`UNATTENDED`).

The log holds time, purpose, host, port, result, bytes and duration - never a
path, a file name, a URL or an error's text. It is 0600 and bounded.

Standard library only (and core.posix_compat): axross-markdown carries this module without the rest
of axross (scripts/export_standalone.py).
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import logging
import os
import re
import tempfile
import threading
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from core.posix_compat import fchmod_private

log = logging.getLogger(__name__)

#: A purpose's setting.
ASK, ALLOW, NEVER = "ask", "allow", "never"
POLICIES = (ASK, ALLOW, NEVER)
#: The three buttons of the question.
ALWAYS, ONCE, NO = "always", "once", "no"

#: The settings key both programs keep their policies under: {purpose: policy}.
SETTING = "background_connections"


@dataclass(frozen=True)
class Purpose:
    pid: str
    #: The host(s) contacted, as the question and the window name them.
    host: str


#: Asked for before the first connection. (Names and reasons: ui.background_net_ui.)
GATED = {p.pid: p for p in (
    Purpose("update_check", "api.github.com"),
    Purpose("companion_check", "api.github.com"),
    Purpose("packs_check", "api.github.com"),
    Purpose("markdown_update", "api.github.com"),
)}

#: Set up or opened by the user, running unattended: logged, not asked.
UNATTENDED = ("reconnect", "chat_autoconnect", "scheduled_job", "mail_timer", "llm_check")

MAX_ENTRIES = 1000
_MAX_READ = 4 << 20
_HOST_CHARS = re.compile(r"[^A-Za-z0-9._:%\[\]-]")
_RESULT = re.compile(r"[^A-Za-z0-9 :_,.()-]")


def clean_host(host) -> str:
    """A host name or address and nothing else: no user, password or path."""
    text = str(host or "").strip()
    if "://" in text:
        try:
            text = urllib.parse.urlsplit(text).hostname or ""
        except ValueError:
            return ""
    text = text.split("/", 1)[0].rsplit("@", 1)[-1]
    return _HOST_CHARS.sub("", text)[:253]


def is_loopback(host) -> bool:
    name = clean_host(host).strip("[]").split("%")[0].rstrip(".").lower()
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def _number(value) -> int:
    """A port or a count; anything else is 0 (a log line never breaks its caller)."""
    return value if type(value) is int and value >= 0 else 0


class ConnectionLog:
    """One JSON object a line. Every failure to write is swallowed (and
    logged at debug level): the log never stops a program."""

    def __init__(self, path, *, max_entries: int = MAX_ENTRIES, clock=time.time) -> None:
        self._path = path  # a path, or a callable that gives it (settings may move in tests)
        self.max_entries = max_entries
        self.clock = clock
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return Path(self._path() if callable(self._path) else self._path)

    def add(self, purpose: str, host="", port: int = 0, result: str = "ok", received: int = 0,
            ms: int = 0) -> None:
        entry = {"time": int(self.clock()), "purpose": str(purpose)[:40], "host": clean_host(host),
                 "port": _number(port), "result": _RESULT.sub("", str(result))[:80],
                 "bytes": _number(received), "ms": _number(ms)}
        line = json.dumps(entry, ensure_ascii=True) + "\n"
        with self._lock:
            try:
                path = self.path
                path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
                flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                if path.is_symlink():
                    return
                fd = os.open(path, flags, 0o600)
                try:
                    fchmod_private(fd)
                    os.write(fd, line.encode("ascii"))
                    size = os.fstat(fd).st_size
                finally:
                    os.close(fd)
                # (an entry is under 300 bytes: trimmed when clearly over)
                if size > self.max_entries * 130:
                    self._trim(path)
            except (OSError, ValueError):
                log.debug("the background connection log was not written", exc_info=True)

    def _read(self) -> list[dict]:
        try:
            path = self.path
            if path.is_symlink() or not path.is_file():
                return []
            with open(path, "rb") as handle:
                size = os.fstat(handle.fileno()).st_size
                handle.seek(max(0, size - _MAX_READ))
                data = handle.read(_MAX_READ)
        except (OSError, ValueError):
            return []
        out = []
        for line in data.decode("utf-8", "replace").splitlines():
            try:
                entry = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(entry, dict) and isinstance(entry.get("purpose"), str):
                out.append(entry)
        return out

    def entries(self) -> list[dict]:
        """The oldest first, at most :attr:`max_entries`."""
        return self._read()[-self.max_entries:]

    def _trim(self, path: Path) -> None:
        keep = self._read()[-(self.max_entries // 2 or 1):]
        fd, temp = tempfile.mkstemp(prefix=".bgnet-", dir=path.parent)  # (0600)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.writelines(json.dumps(e, ensure_ascii=True) + "\n" for e in keep)
            os.replace(temp, path)
        finally:
            with contextlib.suppress(OSError):
                os.unlink(temp)

    def clear(self) -> None:
        with self._lock:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.path)


# -- what a background job connected to ---------------------------------------------------

_LOCAL = threading.local()


@contextlib.contextmanager
def session(where: ConnectionLog, purpose: str):
    """Around the work of one background purpose, on its worker thread: the
    hosts the fetchers report (:func:`contacted`, :func:`received`) become
    one log line each when it ends."""
    outer = getattr(_LOCAL, "hosts", None)
    hosts: dict[tuple[str, int], int] = {}
    _LOCAL.hosts, _LOCAL.last = hosts, None
    began = time.monotonic()
    result = "ok"
    try:
        yield
    except BaseException as exc:
        result = f"failed: {type(exc).__name__}"
        raise
    finally:
        _LOCAL.hosts = outer
        ms = int((time.monotonic() - began) * 1000)
        for (host, port), got in hosts.items():
            where.add(purpose, host, port, result, got, ms)


def contacted(url: str) -> None:
    """(a fetcher) a request goes to *url*'s host. No-op outside a session."""
    hosts = getattr(_LOCAL, "hosts", None)
    if hosts is None:
        return
    try:
        parts = urllib.parse.urlsplit(url)
        key = (clean_host(parts.hostname), parts.port or (80 if parts.scheme == "http" else 443))
    except ValueError:
        return
    hosts.setdefault(key, 0)
    _LOCAL.last = key


def received(count: int) -> None:
    """(a fetcher) *count* bytes came from the host of the last request."""
    hosts = getattr(_LOCAL, "hosts", None)
    if hosts is not None and _LOCAL.last in hosts:
        hosts[_LOCAL.last] += count


# -- the gate ------------------------------------------------------------------------------


class _Question:
    def __init__(self, pid, run, refused, window):
        self.pid, self.run, self.refused, self.window = pid, run, refused, window
        self.shown = False
        self.dismiss = None


class Gate:
    """*load(pid)* / *save(pid, policy)*: the program's settings. *legacy(pid)*:
    what an older setting says when nothing is stored here (or None).

    The asker (:meth:`set_asker`) is ``asker(pid, answer, window)``: it shows
    the question without a modal loop and returns a callable that takes it
    down - or None when it has nowhere to show it. GUI thread only for
    :meth:`request` and the answers."""

    def __init__(self, load: Callable, save: Callable, log_: ConnectionLog, *, legacy: Callable | None = None,
                 blocked: Callable | None = None) -> None:
        self._load, self._save, self.log = load, save, log_
        #: *blocked(pid)*: what forbids the purpose whatever is stored or answered ("" - nothing).
        self._blocked = blocked or (lambda pid: "")
        self._legacy = legacy or (lambda pid: None)
        self._asker = None
        self._queue: list[_Question] = []
        self._said: set[tuple[str, str]] = set()
        self._noted: dict[tuple, str] = {}

    def set_asker(self, asker) -> None:
        self._asker = asker

    def policy(self, pid: str) -> str:
        try:
            value = self._load(pid)
            if value is None:
                value = self._legacy(pid)
        except Exception:  # noqa: BLE001 - settings that cannot be read: ask
            log.warning("The setting of the background connection %s cannot be read", pid, exc_info=True)
            value = ASK
        return value if value in POLICIES else ASK

    def set_policy(self, pid: str, value: str) -> None:
        if pid not in GATED or value not in POLICIES:
            raise ValueError(f"no such purpose or policy: {pid!r} {value!r}")
        self._save(pid, value)
        self._said = {said for said in self._said if said[0] != pid}
        if value == ASK:
            return
        for question in [q for q in self._queue if q.pid == pid]:
            self._queue.remove(question)
            if question.dismiss is not None:
                question.dismiss()
            if value == ALLOW:
                self._call(question.run)
            else:
                self._refuse(pid, "set to never", question.refused)
        self._show_next()

    def request(self, pid: str, run: Callable[[], object], *, window=None,
                on_refused: Callable[[], object] | None = None) -> None:
        """Run *run* when purpose *pid* may connect: now, after the answer,
        or never (*on_refused*)."""
        if pid not in GATED:
            raise ValueError(f"not a registered background purpose: {pid!r}")
        self._drop_gone()
        policy = self.policy(pid)
        if policy == ALLOW:
            self._call(run)
        elif policy == NEVER:
            self._refuse(pid, "set to never", on_refused)
        elif self._asker is None:
            self._refuse(pid, "no window to ask in", on_refused)
        else:
            for question in self._queue:
                if question.pid == pid:  # asked already: the newest work waits for the answer
                    question.run, question.refused = run, on_refused
                    return
            self._queue.append(_Question(pid, run, on_refused, window))
            self._show_next()

    def _drop_gone(self) -> None:
        """A question whose window was destroyed under it (no "No" reached us):
        refused, the next one shown."""
        for question in list(self._queue):
            alive = getattr(question.dismiss, "alive", None)
            if question.shown and alive is not None and not alive():
                self._queue.remove(question)
                self._refuse(question.pid, "answered no", question.refused)

    def refuse(self, pid: str, why: str) -> None:
        """A purpose something stronger than the setting forbids (the
        environment, a distribution package, the paranoid mode)."""
        self._refuse(pid, why, None)

    def note(self, purpose: str, host="", port: int = 0, result: str = "ok", *, once: bool = False) -> None:
        """An unattended connection of the user's own (not asked about).
        This computer itself is not a connection to log."""
        if host and is_loopback(host):
            return
        key = (purpose, clean_host(host), _number(port))
        if (once or result.startswith("failed")) and self._noted.get(key) == result:
            return  # (a reconnect tried again every half minute: one line, not thousands)
        self._noted[key] = result
        self.log.add(purpose, host, port, result)

    def session(self, pid: str):
        return session(self.log, pid)

    def _refuse(self, pid, why, on_refused) -> None:
        # Said once a run; a "no" is the user's act and logged each time.
        if why == "answered no" or (pid, why) not in self._said:
            self._said.add((pid, why))
            log.info("No background connection for %s: %s", pid, why)
            self.log.add(pid, GATED[pid].host, 443, f"refused: {why}")
        if on_refused is not None:
            self._call(on_refused)

    @staticmethod
    def _call(what) -> None:
        try:
            what()
        except Exception:  # noqa: BLE001 - one job's failure is not the queue's
            log.warning("A background job failed", exc_info=True)

    def _show_next(self) -> None:
        while self._queue and not self._queue[0].shown:
            question = self._queue[0]
            question.shown = True

            def answer(value, question=question):
                self._answered(question, value)

            # (the card asks now and then whether it is still wanted)
            answer.recheck = lambda question=question: self._withdraw(question)

            try:
                dismiss = self._asker(question.pid, answer, question.window) if self._asker else None
            except Exception:  # noqa: BLE001
                log.warning("The question about a background connection could not be shown", exc_info=True)
                dismiss = None
            if dismiss is None:
                if question in self._queue:
                    self._queue.remove(question)
                    self._refuse(question.pid, "no window to ask in", question.refused)
                continue
            question.dismiss = dismiss

    def _forbidden(self, pid: str) -> str:
        """Why *pid* may not connect whatever is answered: "never" stored meanwhile (here or by
        another process), or something stronger than the setting. "" when nothing does."""
        if self.policy(pid) == NEVER:
            return "set to never"
        try:
            why = self._blocked(pid)
        except Exception:  # noqa: BLE001 - cannot be told: not now
            log.warning("Whether %s is allowed cannot be read", pid, exc_info=True)
            why = "unknown"
        return f"not allowed here: {why}" if why else ""

    def _withdraw(self, question: _Question) -> None:
        """Take down an open question that something forbids by now."""
        if question not in self._queue:
            return
        why = self._forbidden(question.pid)
        if not why:
            return
        self._queue.remove(question)
        if question.dismiss is not None:
            question.dismiss()
        self._refuse(question.pid, why, question.refused)
        self._show_next()

    def _answered(self, question: _Question, value: str) -> None:
        if question not in self._queue:
            return  # a second click, or settled by the settings meanwhile
        self._queue.remove(question)
        if question.dismiss is not None:
            question.dismiss()
        why = self._forbidden(question.pid) if value in (ALWAYS, ONCE) else ""
        if why:
            self._refuse(question.pid, why, question.refused)
        elif value in (ALWAYS, ONCE):
            if value == ALWAYS:
                try:
                    self._save(question.pid, ALLOW)
                except OSError:
                    log.warning("The answer is not kept: the settings cannot be written", exc_info=True)
            self._call(question.run)
        else:
            self._refuse(question.pid, "answered no", question.refused)
        self._show_next()


__all__ = ["ALLOW", "ALWAYS", "ASK", "ConnectionLog", "GATED", "Gate", "MAX_ENTRIES", "NEVER", "NO", "ONCE",
           "POLICIES", "Purpose", "SETTING", "UNATTENDED", "clean_host", "contacted", "is_loopback", "received",
           "session"]
