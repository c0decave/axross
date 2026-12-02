"""A latency model of ADB over a USB cable: an adbd in this process that
counts and times every packet core.adb_client exchanges with it.

There is no phone in the tests. :class:`ModelPhone` plays the device side
of the ADB protocol as a real ``adbd`` does it, on a virtual clock:

* every packet the host writes reaches the phone half a round trip later,
  every answer comes back half a round trip after the phone is done; a
  bulk transfer costs :attr:`Costs.per_transfer` and its bytes
  ÷ :attr:`Costs.bandwidth`;
* flow control as adbd without delayed acks: one WRTE per stream and
  direction is in flight until its OKAY, so a pull is one round trip per
  WRTE, a shell answer one per chunk;
* what the phone spends: a ``shell:`` / ``exec:`` stream forks and execs
  ``sh`` (:attr:`Costs.shell_spawn`), each tool a command line runs costs
  by its kind (toybox, binder tools as ``pm`` / ``dumpsys``, Java VM tools
  as ``content`` and ``monkey``), a sync request :attr:`Costs.sync_op`,
  file bytes the flash's speed;
* protocol versions: a host announcing 0x01000001 (and a phone of Android
  9+) skips the data checksums; an older host gets them computed and
  checks them on what it sends;
* the host's own CPU between two packets is measured (wall time spent in
  core.adb_client and adb_shell between transport calls) and added to the
  clock where it happens.

The commands run for real: ``/bin/sh`` against a local folder standing in
for the phone (GNU ls with long-iso dates prints what toybox prints, as in
tests/fake_adbd.py), the Android tools of tests/fake_android.py on PATH.
Their real run time is no part of the clock - the phone's cost is.

:meth:`ModelPhone.measure` gives an action's :class:`Measure`: the
modelled time, the round trips the host waited for, streams by kind,
shell commands, tools, sync requests, packets, WRTEs and bytes each way.
:func:`install` makes core.adb_client's USB connections go to the model
(one phone or several on the cable).

The numbers are a model: real phones differ (an old phone forks slower, a
USB 3 cable carries more). What they show is where the time goes - round
trips × latency against bytes ÷ throughput against the phone's work - and
that it does not silently grow (tests/test_adb_round_trips.py).
"""

from __future__ import annotations

import contextlib
import heapq
import os
import re
import shlex
import struct
import subprocess
import threading
import time
from collections import Counter
from dataclasses import dataclass, field

from adb_shell import exceptions as adb_exceptions
from adb_shell.transport.base_transport import BaseTransport

A_CNXN = 0x4E584E43
A_AUTH = 0x48545541
A_OPEN = 0x4E45504F
A_OKAY = 0x59414B4F
A_CLSE = 0x45534C43
A_WRTE = 0x45545257
NAMES = {A_CNXN: "CNXN", A_AUTH: "AUTH", A_OPEN: "OPEN", A_OKAY: "OKAY", A_CLSE: "CLSE",
         A_WRTE: "WRTE"}

VERSION_MIN = 0x01000000
VERSION_SKIP_CHECKSUM = 0x01000001

#: The features of a phone on Android 14 (its CNXN banner).
MODERN_FEATURES = ("shell_v2,cmd,stat_v2,ls_v2,fixed_push_mkdir,apex,abb,fixed_push_symlink_timestamp,"
                   "abb_exec,remount_shell,track_app,sendrecv_v2,sendrecv_v2_brotli,sendrecv_v2_lz4,"
                   "sendrecv_v2_zstd,sendrecv_v2_dry_run_send,openscreen_mdns")

MAPPED = ("/sdcard", "/storage", "/data", "/system")


@dataclass
class Costs:
    """What one thing costs, in seconds (bytes per second for speeds).
    The defaults: a phone of the last years on a USB 2.0 cable."""

    rtt: float = 1.0e-3           # one host -> phone -> host turnaround
    per_transfer: float = 50e-6   # one bulk transfer, besides its bytes
    bandwidth: float = 40e6       # USB 2.0 high speed as adb gets it
    shell_spawn: float = 8e-3     # adbd forks and execs sh -c for a shell: / exec: stream
    subshell: float = 0.5e-3      # a ( ... ) of a running sh
    tool: float = 2e-3            # fork and exec of one toybox tool
    ls_line: float = 15e-6        # ls: per line (an lstat and the formatting)
    binder_tool: float = 150e-3   # pm, cmd, dumpsys, am, settings: a binder call into system_server
    jvm_tool: float = 450e-3      # content, monkey: app_process starts a Java VM
    service_call: float = 30e-3   # service call
    content_row: float = 0.3e-3   # content query: per row
    sync_open: float = 0.5e-3     # adbd starts the file sync service of a sync: stream
    sync_op: float = 0.2e-3       # one STAT / LIST entry / RECV / SEND request
    done_close: float = 2e-3      # a pushed file closed, its time set
    flash_read: float = 200e6     # the phone's storage
    hash_speed: float = 300e6     # sha256sum on the phone
    shell_wrte: int = 64 * 1024   # the most one WRTE of shell output holds (pipe)
    #: Seconds a program of that name takes (a phone that is slow at one
    #: command: ``{"axross-model-slow": 5.0}``).
    extra: dict = field(default_factory=dict)
    sync_wrte: int = 256 * 1024   # the most one WRTE of sync data holds (socket buffer)


# -- results -------------------------------------------------------------------

@dataclass
class Measure:
    """What one action cost (see the module docstring)."""

    name: str = ""
    seconds: float = 0.0
    host_cpu: float = 0.0
    phone_busy: float = 0.0
    waits: int = 0                       # round trips the host waited for
    streams: Counter = field(default_factory=Counter)   # OPENs by service kind
    commands: int = 0                    # shell command lines run (fresh or on a kept shell)
    tools: Counter = field(default_factory=Counter)
    sync: Counter = field(default_factory=Counter)
    packets_out: int = 0                 # host -> phone
    packets_in: int = 0
    wrte_out: int = 0
    wrte_in: int = 0
    bytes_out: int = 0
    bytes_in: int = 0
    transfers: int = 0                   # bulk transfers
    connects: int = 0

    @property
    def opens(self) -> int:
        return sum(self.streams.values())

    def row(self) -> dict:
        return {"action": self.name, "seconds": round(self.seconds, 3), "waits": self.waits,
                "streams": dict(self.streams), "commands": self.commands,
                "tools": dict(self.tools), "sync": dict(self.sync),
                "wrte_in": self.wrte_in, "wrte_out": self.wrte_out,
                "bytes_in": self.bytes_in, "bytes_out": self.bytes_out,
                "host_cpu": round(self.host_cpu, 3), "phone_busy": round(self.phone_busy, 3),
                "connects": self.connects}


def _diff(after: Measure, before: Measure, name: str) -> Measure:
    out = Measure(name=name)
    for key in ("seconds", "host_cpu", "phone_busy", "waits", "commands", "packets_out",
                "packets_in", "wrte_out", "wrte_in", "bytes_out", "bytes_in", "transfers",
                "connects"):
        setattr(out, key, getattr(after, key) - getattr(before, key))
    for key in ("streams", "tools", "sync"):
        setattr(out, key, getattr(after, key) - getattr(before, key))
    return out


def _copy(m: Measure) -> Measure:
    out = Measure(**{k: getattr(m, k) for k in ("name", "seconds", "host_cpu", "phone_busy",
                                                "waits", "commands", "packets_out", "packets_in",
                                                "wrte_out", "wrte_in", "bytes_out", "bytes_in",
                                                "transfers", "connects")})
    out.streams, out.tools, out.sync = Counter(m.streams), Counter(m.tools), Counter(m.sync)
    return out


# -- what a command line costs on the phone --------------------------------------

_BUILTINS = {"echo", "printf", "[", "test", "true", "false", ":", "exit", "if", "then", "else",
             "elif", "fi", "do", "done", "for", "while", "until", "case", "esac", "in", "export",
             "set", "read", "cd", "return", "local", "{", "}", "!", "trap", "wait", "shift",
             "unset", "eval", "break", "continue", "type", "command"}
_SEPARATORS = {";", "&&", "||", "|", "(", ")", "&", ";;", "\n", "|&", "{", "}"}
_JVM = {"content", "monkey"}
_BINDER = {"pm", "cmd", "dumpsys", "am", "settings", "wm", "input"}


def tools_of(line: str) -> list[str]:
    """The programs *line* runs, in order (``sh -c 'x'`` counted as sh and
    what x runs; variable assignments and shell builtins skipped)."""
    try:
        lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|()")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return []
    out: list[str] = []
    at_command = True
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in _SEPARATORS or tok.endswith(";") and tok.rstrip(";") == "":
            at_command = True
        elif at_command:
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tok):
                pass  # TZ=UTC0 ls ...
            elif tok in _BUILTINS:
                at_command = tok in {"if", "then", "else", "elif", "do", "while", "until", "!",
                                     "{", "command"}
                if tok == "for":
                    # for x in a b c; do: skip to the ';' / do
                    while i + 1 < len(tokens) and tokens[i + 1] not in (";", "do"):
                        i += 1
                if tok in {"echo", "printf", "[", "test", "read", "export", "set", "exit",
                           "return", "unset", "trap", "wait", "shift", "cd", "eval", "type"}:
                    at_command = False
            elif tok == "timeout" and i + 2 < len(tokens):
                i += 1  # timeout N cmd: cmd is the program
                at_command = True
                out.append("timeout")
            else:
                name = tok.rsplit("/", 1)[-1]
                out.append(name)
                at_command = False
                if name == "sh" and i + 2 < len(tokens) and tokens[i + 1] == "-c":
                    out.extend(tools_of(tokens[i + 2]))
                    i += 2
        i += 1
    return out


def command_cost(costs: Costs, line: str, output: bytes) -> tuple[float, list[str]]:
    """``(seconds, tools)`` the phone spends on *line* (without the stream's
    own start) for an answer of *output*."""
    tools = tools_of(line)
    lines = output.count(b"\n")
    total = 0.0
    for name in tools:
        total += costs.extra.get(name, 0.0)
        if name in _JVM:
            total += costs.jvm_tool + costs.content_row * lines
        elif name in _BINDER:
            total += costs.binder_tool
        elif name == "service":
            total += costs.service_call
        elif name == "ls":
            total += costs.tool + costs.ls_line * lines
        elif name in ("sha256sum", "sha1sum", "md5sum"):
            total += costs.tool  # the bytes: see ModelPhone._hash_cost
        elif name in ("head", "cat", "tar", "dd"):
            total += costs.tool + len(output) / costs.flash_read
        else:
            total += costs.tool
    return total, tools


# -- the phone ---------------------------------------------------------------------

#: A thread of the host is making a thread (ModelPhone.measure).
_MAKING = threading.local()


class ModelDeadlock(AssertionError):
    """The host reads, and the phone will never send anything: a protocol
    error of the host (a real phone would let it wait for its time-out)."""


class _Stream:
    def __init__(self, kind: str, local: int, peer: int) -> None:
        self.kind = kind            # shell, exec, sync, sh (a kept shell reading its stdin)
        self.local = local
        self.peer = peer
        self.out = bytearray()      # bytes the phone has to send
        self.ready = 0.0            # when they are there
        self.awaiting_okay = False
        self.close_when_drained = False
        self.inbuf = bytearray()    # what the host wrote into the stream
        self.source = None          # a RECV still reading its file
        self.source_rate_base = 0.0
        self.source_done = 0
        self.upload = None          # a SEND receiving its file
        self.cap = 0


class ModelPhone:
    """The phone: its files under *root*, its state, its costs, the clock and
    the counters (see the module docstring)."""

    def __init__(self, root: str, *, costs: Costs | None = None, version: int = VERSION_SKIP_CHECKSUM,
                 maxdata: int = 1024 * 1024, features: str = MODERN_FEATURES,
                 serial: str = "MODEL0001", model: str = "Pixel_6", path_prefix: str = "",
                 auth: bool = True, realtime: bool = False, kept_shell_works: bool = True) -> None:
        self.root = os.path.abspath(root)
        self.costs = costs or Costs()
        self.version = version
        self.maxdata = maxdata
        self.features = features
        self.serial = serial
        self.model = model
        self.path_prefix = path_prefix
        self.auth = auth
        #: Real time instead of the virtual clocks: the latencies are slept
        #: (tests of what waits for what across threads).
        self.realtime = realtime
        self._origin = time.monotonic()
        #: False: ``shell:sh`` ends at once (a phone whose shell: reads no
        #: stdin).
        self.kept_shell_works = kept_shell_works
        self.total = Measure(name="total")
        self._clocks: dict[int, float] = {}
        self._threads: dict[int, tuple] = {}  # thread ident -> (thread, parent ident)
        self._last_exit = time.perf_counter()
        self.lock = threading.RLock()
        self.log: list[str] = []         # the command lines, in order
        self.transports: list[ModelTransport] = []
        self.measuring = False
        self.unplugged = False

    # -- paths ---------------------------------------------------------------
    def local(self, device_path: str) -> str:
        for pre in MAPPED:
            if device_path == pre or device_path.startswith(pre + "/"):
                return self.root + device_path
        return device_path

    def _map_cmd(self, cmd: bytes) -> bytes:
        root = self.root.encode()
        return re.sub(rb"(?<![\w/])(/sdcard|/storage|/data|/system)(?=[/'\" ]|$)",
                      lambda m: root + m.group(0), cmd)

    def run(self, command: bytes) -> bytes:
        """What *command* prints (stdout and stderr), run against the folder."""
        env = dict(os.environ, TIME_STYLE="long-iso", LC_ALL="C", TZ="UTC0")
        if self.path_prefix:
            env["PATH"] = self.path_prefix + ":/usr/bin:/bin"
        result = subprocess.run([b"/bin/sh", b"-c", self._map_cmd(command)], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env,
                                cwd=self.root, check=False)
        return result.stdout.replace(self.root.encode(), b"")

    def _hash_cost(self, line: str) -> float:
        """sha256sum's bytes: the sizes of the files it names."""
        if not re.search(r"\b(sha256sum|sha1sum|md5sum)\b", line):
            return 0.0
        total = 0
        try:
            words = shlex.split(line)
        except ValueError:
            return 0.0
        for word in words:
            if word.startswith("/"):
                with contextlib.suppress(OSError):
                    total += os.path.getsize(self.local(word))
        return total / self.costs.hash_speed

    def shell_answer(self, line: str) -> tuple[bytes, float]:
        """The answer of the command line *line* and what it costs the phone."""
        self.log.append(line)
        out = self.run(line.encode("utf-8", "surrogateescape"))
        cost, tools = command_cost(self.costs, line, out)
        cost += self._hash_cost(line)
        self.total.commands += 1
        self.total.tools.update(tools)
        return out, cost

    # -- the clocks -------------------------------------------------------------
    # Each host thread has a clock of its own (threads of the host work side
    # by side: a pull in one, a listing in another). A thread made in an
    # action begins at its parent's time, or later when threads of that
    # parent ended later (the parent waited for them: a worker after a
    # worker); a parent is never earlier than its ended children. A packet a
    # thread sends on a stream is sent no earlier than that stream's last
    # packet reached the host.
    @property
    def t(self) -> float:
        if self.realtime:
            return time.monotonic() - self._origin
        return self._clock()

    @t.setter
    def t(self, value: float) -> None:
        if self.realtime:
            # Real time moves by itself: wait for *value*, the lock let go
            # meanwhile (other threads go on, as on a real cable).
            wait = value - (time.monotonic() - self._origin)
            if wait > 0:
                self.sleep_unlocked(wait)
            return
        self._clocks[threading.get_ident()] = value

    def sleep_unlocked(self, seconds: float) -> None:
        """Sleep with the model's lock let go (real time)."""
        count = 0
        while self.lock._is_owned():  # type: ignore[attr-defined]
            self.lock.release()
            count += 1
        try:
            time.sleep(seconds)
        finally:
            for _ in range(count):
                self.lock.acquire()

    def _ended_children(self, parent: int) -> float:
        return max((self._clocks.get(tid, 0.0) for tid, (th, up) in self._threads.items()
                    if up == parent and not th.is_alive()), default=0.0)

    def _clock(self) -> float:
        tid = threading.get_ident()
        thread = threading.current_thread()
        known = self._threads.get(tid)
        if known is not None and known[0] is not thread:  # an ident used again
            del self._threads[tid]
            self._clocks.pop(tid, None)
        if tid not in self._clocks or (known is None and getattr(thread, "_model_born", None)):
            born = getattr(thread, "_model_born", None)
            if born is not None:
                self._threads[tid] = (thread, born[0])
                self._clocks[tid] = born[1]
            else:
                self._clocks[tid] = max(self._clocks.values(), default=0.0)
        own = max(self._clocks[tid], self._ended_children(tid))
        self._clocks[tid] = own
        return own

    def after(self, when: float) -> None:
        """This thread acts no earlier than *when*."""
        if not self.realtime and when > self.t:
            self.t = when

    # -- measuring -----------------------------------------------------------
    @contextlib.contextmanager
    def measure(self, name: str):
        """Count and time the body (one user action): yields a Measure that
        is filled in when the body ends."""
        result = Measure(name=name)
        phone = self
        original_init = threading.Thread.__init__

        def init(thread, *args, **kwargs):
            original_init(thread, *args, **kwargs)
            # Its time is the parent's when it is made (with the children
            # that ended by then): threads made together run together. Not
            # for the stand-in of a thread Python did not start (a QThread):
            # making it is part of asking for the current thread.
            if isinstance(thread, threading._DummyThread) or getattr(_MAKING, "on", False):
                return
            _MAKING.on = True
            try:
                if phone.lock.acquire(timeout=5):
                    try:
                        thread._model_born = (threading.get_ident(), phone.t)
                    finally:
                        phone.lock.release()
            finally:
                _MAKING.on = False

        if self.realtime:
            start_total = _copy(self.total)
            begin = time.monotonic()
            try:
                yield result
            finally:
                self.total.seconds += time.monotonic() - begin
                for key, value in vars(_diff(self.total, start_total, name)).items():
                    setattr(result, key, value)
            return
        with self.lock:
            begin = max(self._clocks.values(), default=0.0)
            for tid in list(self._clocks):
                self._clocks[tid] = begin
            self._clocks[threading.get_ident()] = begin
            start_total = _copy(self.total)
            self.measuring = True
            self._last_exit = time.perf_counter()
            threading.Thread.__init__ = init
        try:
            yield result
        finally:
            with self.lock:
                threading.Thread.__init__ = original_init
                gap = time.perf_counter() - self._last_exit
                self.total.host_cpu += gap
                end = max(self._clocks.values(), default=begin) + gap
                for tid in list(self._clocks):
                    self._clocks[tid] = end
                self.total.seconds += end - begin
                self.measuring = False
                for key, value in vars(_diff(self.total, start_total, name)).items():
                    setattr(result, key, value)

    def advance_host(self, transport: "ModelTransport") -> None:  # noqa: ARG002
        """Count the host's time since the last packet (of any thread) on
        this thread's clock."""
        now = time.perf_counter()
        if self.measuring and not self.realtime:
            gap = max(0.0, now - self._last_exit)
            self.t = self.t + gap
            self.total.host_cpu += gap

    def left(self) -> None:
        self._last_exit = time.perf_counter()


class ModelTransport(BaseTransport):
    """adb_shell's side of one USB connection to *phone*: bulk transfers
    into and out of the model adbd."""

    def __init__(self, phone: ModelPhone) -> None:
        self.phone = phone
        self.connected = False
        self._reset()
        with phone.lock:
            phone.transports.append(self)

    def _reset(self) -> None:
        self.inbuf = bytearray()
        self.outq: list = []          # (available, seq, [transfers])
        self.current: list[bytes] = []
        self.seq = 0
        self.streams: dict[int, _Stream] = {}
        self.delivered: dict[int, float] = {}
        self.next_id = 100
        self.version = VERSION_MIN
        self.maxdata = 4096
        self.checksums = True
        self.authed = not self.phone.auth

    # -- BaseTransport ----------------------------------------------------------
    def connect(self, transport_timeout_s):  # noqa: ARG002
        with self.phone.lock:
            if self.phone.unplugged:
                raise adb_exceptions.UsbDeviceNotFoundError("model: the phone is unplugged")
            self._reset()
            self.connected = True
            self.phone.total.connects += 1
            self.phone.t = self.phone.t + 2e-3  # open the USB device, claim the interface

    def close(self):
        with self.phone.lock:
            self.connected = False
            self.streams.clear()
            self.outq.clear()
            self.current = []

    def bulk_write(self, data, transport_timeout_s):  # noqa: ARG002
        phone = self.phone
        with phone.lock:
            phone.advance_host(self)
            try:
                if not self.connected or phone.unplugged:
                    raise adb_exceptions.UsbWriteFailedError("model: the transport is closed", None)
                data = bytes(data)
                c = phone.costs
                phone.t = phone.t + c.per_transfer + len(data) / c.bandwidth
                phone.total.transfers += 1
                phone.total.bytes_out += len(data)
                self.inbuf += data
                self._parse()
                return len(data)
            finally:
                phone.left()

    def bulk_read(self, numbytes, transport_timeout_s):  # noqa: ARG002
        phone = self.phone
        with phone.lock:
            phone.advance_host(self)
            try:
                if not self.connected or phone.unplugged:
                    raise adb_exceptions.UsbReadFailedError("model: the transport is closed", None)
                c = phone.costs
                if not self.current:
                    if phone.realtime:
                        self._wait_for_packet(transport_timeout_s)
                    elif not self.outq:
                        raise ModelDeadlock("model: the host waits for a packet the phone never sends")
                    available, _seq, transfers, stream_id = heapq.heappop(self.outq)
                    if available > phone.t:
                        phone.total.waits += 1
                        phone.t = available
                    self.current = list(transfers)
                    phone.total.packets_in += 1
                    if stream_id is not None:
                        size = sum(len(x) for x in transfers)
                        self.delivered[stream_id] = phone.t + len(transfers) * c.per_transfer + size / c.bandwidth
                chunk = self.current[0]
                piece, rest = chunk[:numbytes], chunk[numbytes:]
                if rest:
                    self.current[0] = rest
                else:
                    self.current.pop(0)
                phone.t = phone.t + c.per_transfer + len(piece) / c.bandwidth
                phone.total.transfers += 1
                phone.total.bytes_in += len(piece)
                return piece
            finally:
                phone.left()

    def _wait_for_packet(self, timeout) -> None:
        """Real time: wait (the lock let go) until the first packet of the
        queue is there - a packet sent later that arrives earlier goes first,
        as each stream of adbd sends on its own - or *timeout* passes (the
        transport's time-out, as a USB bulk read that sees nothing)."""
        phone = self.phone
        deadline = time.monotonic() + float(timeout or 30)
        while True:
            if not self.connected or phone.unplugged:
                raise adb_exceptions.UsbReadFailedError("model: the transport is closed", None)
            now = phone.t
            if self.outq and self.outq[0][0] <= now:
                return
            left = deadline - time.monotonic()
            if left <= 0:
                raise adb_exceptions.TcpTimeoutException("model: nothing came within the time-out")
            wait = min(left, 0.02, (self.outq[0][0] - now) if self.outq else 0.02)
            phone.sleep_unlocked(max(wait, 0.001))

    # -- the phone's side --------------------------------------------------------
    def _emit(self, cmd: int, a0: int, a1: int, data: bytes, ready: float) -> None:
        check = (sum(data) & 0xFFFFFFFF) if self.checksums else 0
        header = struct.pack("<6I", cmd, a0, a1, len(data), check, cmd ^ 0xFFFFFFFF)
        self.seq += 1
        transfers = [header] + ([bytes(data)] if data else [])
        heapq.heappush(self.outq, (ready + self.phone.costs.rtt / 2, self.seq, transfers, a0 or None))
        if cmd == A_WRTE:
            self.phone.total.wrte_in += 1

    def _parse(self) -> None:
        c = self.phone.costs
        while len(self.inbuf) >= 24:
            cmd, a0, a1, length, check, magic = struct.unpack_from("<6I", self.inbuf)
            if magic != cmd ^ 0xFFFFFFFF:
                raise AssertionError(f"model: a packet with a bad magic ({cmd:#x})")
            if len(self.inbuf) < 24 + length:
                return
            data = bytes(self.inbuf[24:24 + length])
            del self.inbuf[:24 + length]
            if self.checksums and cmd != A_CNXN and (sum(data) & 0xFFFFFFFF) != check:
                raise AssertionError(f"model: {NAMES.get(cmd)} with a wrong checksum")
            self.phone.total.packets_out += 1
            if cmd in (A_OKAY, A_WRTE, A_CLSE) and a1 in self.delivered:
                self.phone.after(self.delivered[a1])  # an answer to what came on that stream
            self._packet(cmd, a0, a1, data, self.phone.t + c.rtt / 2)

    def _banner(self) -> bytes:
        p = self.phone
        return (f"device::ro.product.name={p.model.lower()};ro.product.model={p.model};"
                f"ro.product.device={p.model.lower()};features={p.features}").encode()

    def _packet(self, cmd: int, a0: int, a1: int, data: bytes, at: float) -> None:
        phone = self.phone
        if cmd == A_CNXN:
            self.version = min(a0, phone.version)
            self.maxdata = min(a1, phone.maxdata)
            self.checksums = self.version < VERSION_SKIP_CHECKSUM
            if self.authed:
                self._emit(A_CNXN, phone.version, self.maxdata, self._banner(), at + 0.2e-3)
            else:
                self._emit(A_AUTH, 1, 0, os.urandom(20), at + 0.2e-3)
            return
        if cmd == A_AUTH:
            # A signature (2) or a public key (3): the phone knows the key.
            self.authed = True
            self._emit(A_CNXN, phone.version, self.maxdata, self._banner(), at + 1e-3)
            return
        if not self.authed:
            return
        if cmd == A_OPEN:
            self._open(a0, data.rstrip(b"\0"), at)
        elif cmd == A_OKAY:
            stream = self.streams.get(a1)
            if stream is not None and stream.awaiting_okay:
                stream.awaiting_okay = False
                self._pump(stream, at + 20e-6)
        elif cmd == A_WRTE:
            phone.total.wrte_out += 1
            stream = self.streams.get(a1)
            if stream is None:
                return
            self._emit(A_OKAY, stream.local, stream.peer, b"", at + 20e-6)
            stream.inbuf += data
            if stream.kind == "sync":
                self._sync(stream, at)
                self._pump(stream, at)
            elif stream.kind == "sh":
                self._stdin(stream, at)
        elif cmd == A_CLSE:
            stream = self.streams.pop(a1, None)
            if stream is not None:
                if stream.upload is not None:
                    stream.upload["fh"].close()
                if stream.source is not None:
                    stream.source.close()
                self._emit(A_CLSE, stream.local, stream.peer, b"", at + 20e-6)

    def _open(self, peer: int, service: bytes, at: float) -> None:
        phone = self.phone
        c = phone.costs
        local = self.next_id
        self.next_id += 1
        text = service.decode("utf-8", "surrogateescape")
        if text == "sync:":
            kind, start = "sync", c.sync_open
        elif text.startswith(("shell:", "exec:")):
            command = text.split(":", 1)[1]
            kind = "sh" if command.strip() in ("sh", "exec sh", "/system/bin/sh") else (
                "shell" if text.startswith("shell:") else "exec")
            start = c.shell_spawn
            if not command.strip():
                self._emit(A_CLSE, 0, peer, b"", at)  # no interactive pty in the model
                return
        else:
            self._emit(A_CLSE, 0, peer, b"", at)
            return
        phone.total.streams[kind] += 1
        if kind == "sh" and not phone.kept_shell_works:
            self._emit(A_OKAY, local, peer, b"", at + start)
            self._emit(A_CLSE, local, peer, b"", at + start + 1e-3)
            return
        stream = _Stream(kind, local, peer)
        stream.cap = min(self.maxdata, c.sync_wrte if kind == "sync" else c.shell_wrte)
        self.streams[local] = stream
        self._emit(A_OKAY, local, peer, b"", at + start)
        if kind in ("shell", "exec"):
            out, cost = phone.shell_answer(text.split(":", 1)[1])
            phone.total.phone_busy += start + cost
            stream.out += out
            stream.ready = at + start + cost
            stream.close_when_drained = True
            self._pump(stream, at + start)
        else:
            phone.total.phone_busy += start

    def _pump(self, stream: _Stream, now: float) -> None:
        """Send the stream's next WRTE (one in flight), or its CLSE when all
        is sent."""
        if stream.awaiting_okay or stream.local not in self.streams:
            return
        while stream.source is not None and len(stream.out) < stream.cap:
            if self._refill(stream) and stream.kind == "sync":
                self._sync(stream, max(now, stream.ready))  # requests queued behind the file
        if stream.out:
            piece = bytes(stream.out[:stream.cap])
            del stream.out[:stream.cap]
            ready = max(now, stream.ready)
            if stream.source_rate_base:
                # A file is read at the flash's speed.
                stream.source_done += len(piece)
                ready = max(ready, stream.source_rate_base
                            + stream.source_done / self.phone.costs.flash_read)
            stream.awaiting_okay = True
            self._emit(A_WRTE, stream.local, stream.peer, piece, ready)
            return
        if stream.close_when_drained:
            del self.streams[stream.local]
            self._emit(A_CLSE, stream.local, stream.peer, b"", max(now, stream.ready))

    # -- a kept shell: command lines on its stdin ------------------------------
    def _stdin(self, stream: _Stream, at: float) -> None:
        phone = self.phone
        while b"\n" in stream.inbuf:
            line, _, rest = bytes(stream.inbuf).partition(b"\n")
            stream.inbuf = bytearray(rest)
            text = line.decode("utf-8", "surrogateescape")
            if text.strip() == "exit":
                stream.close_when_drained = True
                self._pump(stream, at)
                return
            out, cost = phone.shell_answer(text)
            cost += phone.costs.subshell
            phone.total.phone_busy += cost
            stream.out += out
            stream.ready = max(stream.ready, at) + cost
            self._pump(stream, at)

    # -- sync ---------------------------------------------------------------------
    def _reply(self, stream: _Stream, payload: bytes, at: float, cost: float) -> None:
        self.phone.total.phone_busy += cost
        stream.out += payload
        stream.ready = max(stream.ready, at) + cost

    def _refill(self, stream: _Stream) -> bool:
        """More of the file a RECV reads; True when it ended."""
        chunk = stream.source.read(64 * 1024)
        if not chunk:
            stream.source.close()
            stream.source = None
            stream.out += struct.pack("<4sI", b"DONE", 0)
            return True
        stream.out += struct.pack("<4sI", b"DATA", len(chunk)) + chunk
        return False

    def _sync(self, stream: _Stream, at: float) -> None:
        phone = self.phone
        c = phone.costs
        while stream.source is None and not stream.close_when_drained:
            buf = stream.inbuf
            if len(buf) < 8:
                return
            sid, length = struct.unpack_from("<4sI", buf)
            up = stream.upload
            if up is not None:
                if sid == b"DATA":
                    if len(buf) < 8 + length:
                        return
                    up["fh"].write(bytes(buf[8:8 + length]))
                    del buf[:8 + length]
                    continue
                if sid == b"DONE":
                    del buf[:8]
                    up["fh"].close()
                    stream.upload = None
                    phone.total.sync["DONE"] += 1
                    if up["fail"]:
                        msg = up["fail"].encode()
                        self._reply(stream, struct.pack("<4sI", b"FAIL", len(msg)) + msg, at, c.sync_op)
                        stream.close_when_drained = True
                        return
                    with contextlib.suppress(OSError):
                        os.chmod(up["local"], up["mode"] & 0o7777)
                        os.utime(up["local"], (length, length))
                    self._reply(stream, struct.pack("<4sI", b"OKAY", 0), at, c.done_close)
                    continue
                raise AssertionError(f"model: {sid!r} in the middle of a SEND")
            if len(buf) < 8 + length:
                return
            arg = bytes(buf[8:8 + length])
            del buf[:8 + length]
            name = sid.decode("ascii", "replace")
            phone.total.sync[name] += 1
            path = arg.decode("utf-8", "surrogateescape")
            local = os.fsencode(phone.local(path))
            if sid == b"STAT":
                try:
                    st = os.stat(local)
                    payload = struct.pack("<4s3I", b"STAT", st.st_mode, st.st_size & 0xFFFFFFFF,
                                          int(st.st_mtime) & 0xFFFFFFFF)
                except OSError:
                    payload = struct.pack("<4s3I", b"STAT", 0, 0, 0)
                self._reply(stream, payload, at, c.sync_op)
            elif sid in (b"STA2", b"LST2"):
                try:
                    st = os.stat(local) if sid == b"STA2" else os.lstat(local)
                    payload = struct.pack("<4sIQQIIIIQqqq", sid, 0, st.st_dev, st.st_ino,
                                          st.st_mode, st.st_nlink, st.st_uid, st.st_gid,
                                          st.st_size, int(st.st_atime), int(st.st_mtime),
                                          int(st.st_ctime))
                except OSError as exc:
                    payload = struct.pack("<4sIQQIIIIQqqq", sid, exc.errno or 5, 0, 0, 0, 0, 0,
                                          0, 0, 0, 0, 0)
                self._reply(stream, payload, at, c.sync_op)
            elif sid == b"LIST":
                payload = bytearray()
                entries = 0
                try:
                    for entry in os.scandir(local):
                        st = entry.stat(follow_symlinks=False)
                        nm = os.fsencode(entry.name)
                        payload += struct.pack("<4s4I", b"DENT", st.st_mode, st.st_size & 0xFFFFFFFF,
                                               int(st.st_mtime), len(nm)) + nm
                        entries += 1
                except OSError:
                    pass
                payload += struct.pack("<4s4I", b"DONE", 0, 0, 0, 0)
                self._reply(stream, bytes(payload), at, c.sync_op * (1 + entries / 10))
            elif sid == b"RECV":
                try:
                    if os.path.isdir(local):
                        raise IsADirectoryError(21, "Is a directory")
                    stream.source = open(local, "rb")  # noqa: SIM115 - closed by _refill
                except OSError as exc:
                    msg = f"open failed: {exc.strerror}".encode()
                    self._reply(stream, struct.pack("<4sI", b"FAIL", len(msg)) + msg, at, c.sync_op)
                    stream.close_when_drained = True  # adbd ends the sync service
                    return
                phone.total.phone_busy += c.sync_op
                stream.ready = max(stream.ready, at) + c.sync_op
                stream.source_rate_base = stream.ready
                stream.source_done = 0
                return
            elif sid == b"SEND":
                device_path, _, mode = path.rpartition(",")
                target = phone.local(device_path)
                try:
                    fh = open(os.fsencode(target), "wb")  # noqa: SIM115 - closed at DONE
                    fail = ""
                except OSError as exc:
                    fh, fail = open(os.devnull, "wb"), f"couldn't create file: {exc.strerror}"  # noqa: SIM115
                stream.upload = {"fh": fh, "local": target, "mode": int(mode or 0o644), "fail": fail}
                phone.total.phone_busy += c.sync_op
            elif sid == b"QUIT":
                stream.close_when_drained = True
                return
            else:
                raise AssertionError(f"model: unknown sync request {sid!r}")


# -- core.adb_client onto the model ------------------------------------------------

class _UsbDescriptor:
    """What libusb tells of the model phone before it is opened."""

    def __init__(self, phone: "ModelPhone") -> None:
        self._phone = phone

    def getProduct(self):  # noqa: N802 - libusb1's name
        return self._phone.model.replace("_", " ")


def install(adb_module, phones, monkeypatch=None):
    """Make *adb_module* (core.adb_client) reach the model phones *phones*
    (one, or a list: all on the cable) for USB; no adb server is asked.
    *monkeypatch* (pytest's) undoes it; without one the returned function
    does."""
    phones = list(phones) if isinstance(phones, (list, tuple)) else [phones]
    undo: list = []

    def setattr_(obj, name, value):
        if monkeypatch is not None:
            monkeypatch.setattr(obj, name, value)
        else:
            undo.append((obj, name, getattr(obj, name)))
            setattr(obj, name, value)

    if hasattr(adb_module, "_usb_candidates"):
        def candidates(timeout):  # noqa: ARG001
            out = []
            for n, phone in enumerate(phones):
                if phone.unplugged:
                    continue
                tr = ModelTransport(phone)
                tr.serial_number = phone.serial
                tr.port_path = [1, n + 1]
                tr._device = _UsbDescriptor(phone)
                out.append(tr)
            return out
        setattr_(adb_module, "_usb_candidates", candidates)
    else:  # core.adb_client before the fast device: adb_shell's AdbDevice
        from adb_shell.adb_device import AdbDevice

        def usb_device(serial=None, default_transport_timeout_s=None, banner=None):
            phone = next((p for p in phones if not serial or p.serial == serial), phones[0])
            return AdbDevice(ModelTransport(phone), default_transport_timeout_s, banner)
        setattr_(adb_module, "AdbDeviceUsb", usb_device)
    setattr_(adb_module.AdbSession, "_server_device", lambda self: None)

    def restore():
        for obj, name, value in reversed(undo):
            setattr(obj, name, value)
    return restore


def make_tree(root: str) -> None:
    """The phone's folders: /sdcard -> /storage/self/primary ->
    /storage/emulated/0, /data/local/tmp."""
    from tests.fake_adbd import make_device_tree

    make_device_tree(root)
