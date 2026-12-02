"""fastboot and the platform tools' ``adb`` program: phones in the
bootloader, in fastbootd and in recovery's sideload mode.

A phone in the bootloader (fastboot) or in fastbootd (Android's userspace
fastboot, ``is-userspace: yes``) speaks no ADB: axross drives the Android
platform tools' ``fastboot`` program for it, and the platform tools'
``adb`` for ``adb sideload`` (recovery's "Apply update from ADB"). Both
are found as :func:`find_tool` says: an explicit path
(``AXROSS_FASTBOOT`` / ``AXROSS_ADB``), the PATH, then the Android SDK's
``platform-tools`` (``ANDROID_HOME``, ``ANDROID_SDK_ROOT`` and the places
Android Studio and the distributions install it).

What a program prints is untrusted input as the adb server's answers are
(core.adb_server): every run has a deadline, output is capped and cleaned
of control characters, and a serial is checked (core.adb_server.valid_serial)
before it goes on a command line. The command line is a list - never a
shell - and every call names its phone with ``-s SERIAL``: a command for
one phone never reaches another one.

Destructive calls (flash, erase, format, unlock, lock, set_active) are
only methods here: they never run without the window's confirmation
(ui.fastboot_panel). :meth:`Fastboot.ensure_unchanged` lets the caller
refuse a change when the phones attached are no longer the ones the user
chose from, and :func:`check_image` refuses an image that cannot be meant
for the partition (missing, empty, larger than the partition, a zip).
"""

from __future__ import annotations

import dataclasses
import logging
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
import zipfile
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from core.adb_server import clean_text, valid_serial

log = logging.getLogger(__name__)

#: Environment variables naming the programs explicitly.
FASTBOOT_ENV = "AXROSS_FASTBOOT"
ADB_ENV = "AXROSS_ADB"
#: The most output kept of one run (``getvar all`` of a phone with many
#: partitions is some 20 KB).
OUTPUT_CAP = 1024 * 1024
#: The longest line handed to the caller's progress callback.
LINE_CAP = 300
#: Seconds for a query (devices, getvar) and for a quick command (reboot,
#: set_active).
QUERY_TIMEOUT = 20.0
#: Seconds the phone gets for unlock / lock: it asks its owner first (the
#: volume and power keys).
UNLOCK_TIMEOUT = 300.0
#: An image smaller than this is no image for any partition.
MIN_IMAGE_BYTES = 512
#: Sparse image header (libsparse): magic, versions, sizes, blocks.
SPARSE_MAGIC = 0xED26FF3A
_SPARSE_HEADER = struct.Struct("<IHHHHIIII")

#: Reboot targets: what fastboot is asked for each.
FASTBOOT_REBOOTS = {
    "system": ("reboot",),
    "bootloader": ("reboot", "bootloader"),
    "fastbootd": ("reboot", "fastboot"),
    "recovery": ("reboot", "recovery"),
    "edl": ("reboot", "edl"),
}
#: ``adb reboot`` targets for a phone without a shell (recovery, sideload).
ADB_REBOOTS = {
    "system": ("reboot",),
    "bootloader": ("reboot", "bootloader"),
    "fastbootd": ("reboot", "fastboot"),
    "recovery": ("reboot", "recovery"),
    "sideload": ("reboot", "sideload"),
}
#: ``fastboot flashing ...`` and ``fastboot oem ...`` commands axross runs.
FLASHING_COMMANDS = ("unlock", "lock", "unlock_critical", "lock_critical", "get_unlock_ability")
OEM_COMMANDS = ("unlock", "lock", "device-info")
#: The ones that change the lock (and wipe the phone).
LOCK_CHANGES = {("flashing", "unlock"), ("flashing", "lock"), ("flashing", "unlock_critical"),
                ("flashing", "lock_critical"), ("oem", "unlock"), ("oem", "lock")}
SLOTS = ("a", "b")
#: What a change checks the phone still says before it runs.
IDENTITY_VARS = ("product", "serialno", "is-userspace", "unlocked", "current-slot")

#: A partition name fastboot may be given: no option, no path, no space.
_PARTITION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}")
#: getvar keys made of a name and a partition (``partition-size:boot_a``).
_COMPOUND_VARS = ("partition-size", "partition-type", "has-slot", "is-logical",
                  "slot-successful", "slot-unbootable", "slot-retry-count")
#: sideload progress: ``serving: 'ota.zip'  (~47%)``.
_PERCENT_RE = re.compile(r"\(~\s*(\d{1,3})%\)")

#: The partitions usually flashed by hand - the boot images and the
#: logical system partitions: a wrong image leaves the phone in a boot loop
#: the bootloader still mends. Flashing any other partition (the boot
#: chain, the firmware, the radio, the calibration and the user's data:
#: Pixel Tensor bl1 / bl2 / bl31 / tzsw / gsa, Qualcomm xbl / abl /
#: keystore, MediaTek preloader / md1img, Unisoc uboot / sml / l_modem …)
#: asks the user to type the serial - an allow-list, so a name nobody
#: thought of is asked for too.
SAFE_FLASH_PARTITIONS = frozenset({
    "boot", "init_boot", "vendor_boot", "vendor_kernel_boot", "recovery", "dtbo",
    "system", "system_ext", "vendor", "product", "odm", "system_dlkm", "vendor_dlkm",
    "odm_dlkm",
})
#: Partitions known to belong to the boot chain and the firmware (the
#: consequence text names them so; every partition outside
#: SAFE_FLASH_PARTITIONS wants the typed serial all the same).
FIRMWARE_PARTITIONS = frozenset({
    "bl1", "pbl", "bl2", "bl31", "tzsw", "gsa", "ldfw", "dpm", "keystore", "storsec",
    "uefivarstore", "md1img", "boot_para", "logo", "uboot", "sml", "trustos", "l_modem",
    "l_fixnv1", "l_fixnv2", "l_runtimenv1", "l_runtimenv2", "teecfg", "vbmeta_system_ext",
    "abl", "aboot", "bootloader", "xbl", "xbl_config", "xbl_ramdump", "sbl1", "rpm", "tz",
    "hyp", "devcfg", "keymaster", "cmnlib", "cmnlib64", "aop", "qupfw", "uefisecapp",
    "imagefv", "shrm", "cpucp", "multiimgoem", "featenabler", "preloader", "lk", "lk2",
    "tee", "tee1", "tee2", "sspm", "scp", "mcupm", "gz", "spmfw", "dpm", "pi_img",
    "modem", "radio", "mdm1m9kefs1", "dsp", "bluetooth", "fsg", "modemst1", "modemst2",
    "persist", "efs", "nvdata", "nvram", "nvcfg", "protect1", "protect2", "sec1",
    "proinfo", "devinfo", "frp", "misc", "seccfg", "otp", "ddr", "cdt", "splash",
    "dtbo", "vbmeta", "vbmeta_system", "vbmeta_vendor", "pvmfw", "super", "gpt",
    "partition", "userdata", "metadata",
})
#: Boot images: the file must start with the boot image magic.
BOOT_IMAGE_PARTITIONS = {"boot": b"ANDROID!", "recovery": b"ANDROID!", "init_boot": b"ANDROID!",
                         "vendor_boot": b"VNDRBOOT", "vendor_kernel_boot": b"VNDRBOOT"}
VBMETA_PARTITIONS = {"vbmeta", "vbmeta_system", "vbmeta_vendor"}


class ToolError(OSError):
    """A platform-tools program failed; :attr:`kind` says how:
    ``missing`` (no such program), ``timeout``, ``cancelled``, ``gone``
    (the phone left: fastboot waits for it), ``failed`` (the program or
    the phone said no: the message), ``changed`` (the phones attached
    are no longer those the user chose from, or the phone no longer what
    the question named: ``identity``), ``duplicate`` (two phones answer with one
    serial), ``refused`` (axross refuses
    it: a bad name, image or state)."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message

    def __str__(self) -> str:
        return self.message


# ---------------------------------------------------------------------------
# Finding the programs
# ---------------------------------------------------------------------------

def _exe(name: str, platform: str) -> str:
    return name + ".exe" if platform.startswith("win") else name


def sdk_dirs(environ=None, home: str | None = None, platform: str | None = None) -> list[str]:
    """The ``platform-tools`` folders an Android SDK puts the programs in,
    in the order they are searched (after the PATH)."""
    env = os.environ if environ is None else environ
    platform = sys.platform if platform is None else platform
    home = os.path.expanduser("~") if home is None else home
    roots = [env.get("ANDROID_HOME", ""), env.get("ANDROID_SDK_ROOT", "")]
    if platform.startswith("win"):
        local = env.get("LOCALAPPDATA", "") or os.path.join(home, "AppData", "Local")
        roots += [os.path.join(local, "Android", "Sdk"), os.path.join(home, "Android", "Sdk")]
    elif platform == "darwin":
        roots += [os.path.join(home, "Library", "Android", "sdk"), "/opt/homebrew/share/android-commandlinetools",
                  "/usr/local/share/android-commandlinetools"]
    else:
        roots += [os.path.join(home, "Android", "Sdk"), os.path.join(home, "Android", "sdk"),
                  "/opt/android-sdk", "/usr/lib/android-sdk", "/opt/android-sdk-linux"]
    seen: list[str] = []
    for root in roots:
        if root:
            folder = os.path.join(root, "platform-tools")
            if folder not in seen:
                seen.append(folder)
    if not platform.startswith("win"):
        # The platform tools on their own (unzipped into the home folder).
        for folder in (os.path.join(home, "platform-tools"), "/usr/lib/android-sdk/platform-tools"):
            if folder not in seen:
                seen.append(folder)
    return seen


def find_tool(name: str, environ=None, *, home: str | None = None,
              platform: str | None = None) -> str | None:
    """The path of the platform tool *name* (``fastboot`` or ``adb``), None
    when there is none: the explicit variable, the PATH, the SDK folders."""
    if name not in ("fastboot", "adb"):
        raise ValueError(f"unknown platform tool: {name!r}")
    env = os.environ if environ is None else environ
    platform = sys.platform if platform is None else platform
    explicit = (env.get(FASTBOOT_ENV if name == "fastboot" else ADB_ENV) or "").strip()
    if explicit:
        return explicit if os.path.isfile(explicit) and os.access(explicit, os.X_OK) else None
    found = shutil.which(name, path=env.get("PATH", os.defpath))
    if found:
        return found
    for folder in sdk_dirs(env, home, platform):
        candidate = os.path.join(folder, _exe(name, platform))
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def missing_tool_text(name: str) -> str:
    """Why the program cannot run and how to get it (English; the window
    translates its own sentence)."""
    return (f"The Android platform tools' {name} is not installed: install the platform tools "
            f"(Android SDK, or your distribution's android-tools / android-sdk-platform-tools "
            f"package), or set {FASTBOOT_ENV if name == 'fastboot' else ADB_ENV} to the program.")


# ---------------------------------------------------------------------------
# Running a program
# ---------------------------------------------------------------------------

@dataclass
class RunResult:
    status: int
    output: str
    waited_for_device: bool = False


def _clean_line(line: str) -> str:
    return clean_text(line, LINE_CAP)


def _reap_orphans() -> None:
    """axross as PID 1 (a container without an init): the orphans it
    inherits are reaped by nobody else - their zombies kept the group
    "alive" for every Stop."""
    if os.name != "posix" or os.getpid() != 1:
        return
    while True:
        try:
            pid, _status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return


def _group_alive(pgid: int) -> bool:
    """Whether a process of group *pgid* still runs - zombies (finished,
    not yet reaped by whoever inherited them) do not count."""
    _reap_orphans()
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True  # (EPERM: someone's, alive)
    try:
        names = os.listdir("/proc")
    except OSError:
        return True  # no /proc: the group answered, so it lives
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as fh:
                raw = fh.read().decode("ascii", "replace")
            fields = raw[raw.rindex(")") + 2:].split()
            if int(fields[2]) == pgid and fields[0] != "Z":
                return True
        except (OSError, ValueError, IndexError):
            continue
    return False


def _kill(proc: subprocess.Popen) -> bool:
    """End *proc* and, on POSIX, its whole process group (it was started in
    a session of its own): TERM, and KILL to every one of them that is still
    there 2 s later - the program of a change runs under a shell that ends
    at once on TERM while the program may not. True when all of it ended."""
    posix = os.name == "posix"
    if proc.poll() is not None and not (posix and _group_alive(proc.pid)):
        return True
    try:
        if posix:
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
    except (OSError, ProcessLookupError):
        pass
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            proc.wait(timeout=0.05)
        except subprocess.TimeoutExpired:
            continue
        if not posix or not _group_alive(proc.pid):
            return True
        time.sleep(0.05)  # the shell is gone, the program not yet: no busy wait
    try:
        if posix:
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except (OSError, ProcessLookupError):
        pass
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            proc.wait(timeout=0.05)
        except subprocess.TimeoutExpired:
            continue
        if not posix or not _group_alive(proc.pid):
            return True
        time.sleep(0.05)
    log.warning("platform tool %s did not end", proc.pid)
    return False


#: A change's program under a watchdog of its own, its output into the
#: journal (not a pipe): it lives on when axross quits ("Quit, Let It
#: Finish"), ends after its hard limit there too, and leaves its exit
#: status in the journal for the next start. ``$1`` the limit (seconds),
#: ``$2`` the journal, ``$3`` its cap (bytes: past it the journal starts
#: again - the next start needs only its end), ``$4`` the end mark's token
#: (the program's own output cannot forge it), the rest the program and its
#: arguments. Everything stays in the program's process group: a Stop
#: (killpg, then KILL) ends all of it.
_CHANGE_SHELL = r"""limit=$1; log=$2; cap=$3; token=$4; shift 4
"$@" </dev/null &
pid=$!
(
  trap 'kill $s 2>/dev/null; exit 0' TERM
  left=$limit
  while [ "$left" -gt 0 ]; do
    sleep 1 & s=$!; wait $s
    left=$((left - 1))
    size=$(wc -c < "$log" 2>/dev/null || echo 0)
    if [ "$size" -gt "$cap" ] && kill -0 "$pid" 2>/dev/null; then
      # Started again, its last 4 KiB kept (the program's end, should it end
      # right now) - only while the program runs, and only when nothing came
      # while the end was copied (else the next second; past 4 times the cap
      # at once: a program that never pauses).
      tail -c 4096 "$log" > "$log.end" 2>/dev/null
      now=$(wc -c < "$log" 2>/dev/null || echo 0)
      if [ "$now" -eq "$size" ] || [ "$now" -gt $((cap * 4)) ]; then
        : > "$log"; echo "axross: (the journal started again at $cap bytes)"
        cat "$log.end" 2>/dev/null
      fi
      rm -f "$log.end"
    fi
  done
  echo "axross: no end after $limit s - ended" >&2
  kill -TERM "$pid" 2>/dev/null
  sleep 30 & s=$!; wait $s
  kill -KILL "$pid" 2>/dev/null
) &
dog=$!
wait "$pid"; rc=$?
kill -TERM "$dog" 2>/dev/null
wait "$dog" 2>/dev/null
printf '\nAXROSS-EXIT %s %s\n' "$token" "$rc"
exit "$rc"
"""
EXIT_MARK = "AXROSS-EXIT "
#: The journal's size past which it starts again (the in-memory copy has its
#: own cap, OUTPUT_CAP).
JOURNAL_CAP = 1024 * 1024


def run_tool(argv: list[str], *, timeout: float, cancelled: Callable[[], bool] | None = None,
             on_line: Callable[[str], None] | None = None, cap: int = OUTPUT_CAP,
             stop_when_waiting: bool = True, journal: str | None = None,
             token: str = "") -> RunResult:
    """Run *argv* (no shell) to its end, *timeout* seconds at most; stdout
    and stderr together (fastboot writes to stderr). ``on_line`` gets each
    line (a ``\\r`` ends one too: adb's progress) from a reader thread.
    ``cancelled()`` true ends the program. fastboot's ``< waiting for ... >``
    (the phone is not there) ends it at once with ``waited_for_device``.

    *journal* (POSIX): a change - the program's output goes into that file
    and is read from it, the program runs under :data:`_CHANGE_SHELL` with
    *timeout* as its own hard limit, and its exit status ends the file: so
    it finishes, ends in time and leaves its result when axross is gone."""
    from core.subprocess_env import clean_child_env

    if journal is not None and os.name != "posix":
        journal = None
    if journal is not None:
        if not (os.path.isfile(argv[0]) and os.access(argv[0], os.X_OK)):
            raise ToolError("missing", f"{os.path.basename(argv[0])}: not found")
        name_shown = argv[0]
        argv = ["/bin/sh", "-c", _CHANGE_SHELL, "axross-change", str(int(timeout) + 60), journal,
                str(JOURNAL_CAP), token or "-", *argv]

    kwargs: dict = {}
    if os.name == "posix":
        kwargs["start_new_session"] = True
        # The program keeps Python's ignored SIGPIPE: when axross quits while
        # it writes to a phone (the user let it finish), its next line of
        # output fails with EPIPE instead of killing it in the middle of the
        # write; it runs on in its own session and finishes.
        kwargs["restore_signals"] = False
    else:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    log_out = None
    try:
        if journal is not None:
            log_out = open(journal, "ab")  # noqa: SIM115 - the child's own copy outlives this
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log_out,
                                    stderr=subprocess.STDOUT, env=clean_child_env(),
                                    close_fds=True, **kwargs)
        else:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, env=clean_child_env(),
                                    close_fds=True, **kwargs)
    except FileNotFoundError as exc:
        raise ToolError("missing", f"{os.path.basename(argv[0])}: not found ({exc})") from exc
    except OSError as exc:
        raise ToolError("failed", f"{os.path.basename(argv[0])} could not start: {exc}") from exc
    finally:
        if log_out is not None:
            log_out.close()
    if journal is not None:
        argv = [name_shown]
    chunks: list[bytes] = []
    size = [0]
    waiting = threading.Event()

    def read_some(stream) -> bytes:
        if journal is None:
            return stream.read1(4096) if hasattr(stream, "read1") else stream.read(4096)
        while True:  # the journal: what the program wrote so far, until it ended
            data = stream.read(4096)
            if data:
                return data
            try:
                if os.fstat(stream.fileno()).st_size < stream.tell():
                    stream.seek(0)  # the watchdog started it again (its cap)
                    replay[0] = True
                    continue
            except (OSError, ValueError):
                pass
            if proc.poll() is not None:
                return stream.read(4096)
            time.sleep(0.05)

    said: list[str] = []  # the journal's lines given to on_line, the last ones
    replay = [False]  # after a restart: the kept end comes again - not said twice

    def say(text: str) -> None:
        if replay[0]:
            if text in said or text.startswith("axross: ("):
                return
            replay[0] = False
        said.append(text)
        del said[:-256]
        if on_line is not None:
            on_line(_clean_line(text))

    def say_the_end() -> None:
        """After a journal restart the reader may have read on from a place
        past the new start: the journal's own end gives the last lines
        (64 KiB of it), from after the last line said."""
        try:
            with open(journal, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                fh.seek(max(0, fh.tell() - 64 * 1024))
                tail = fh.read().decode("utf-8", "replace")
        except OSError:
            return
        lines = [ln for ln in re.split(r"[\r\n]", tail) if ln.strip()
                 and not ln.startswith(EXIT_MARK)]
        last = said[-1] if said else None
        at = next((n for n in range(len(lines) - 1, -1, -1) if lines[n] == last), None)
        if at is None:
            marks = [n for n, ln in enumerate(lines) if ln.startswith("axross: (")]
            at = marks[-1] if marks else -1
        for text in lines[at + 1:]:
            say(text)

    def reader() -> None:
        pending = b""
        stream = proc.stdout if journal is None else open(journal, "rb")  # noqa: SIM115
        try:
            while True:
                data = read_some(stream)
                if not data:
                    break
                if size[0] < cap:
                    keep = data[: cap - size[0]]
                    chunks.append(keep)
                    size[0] += len(keep)
                pending += data
                parts = re.split(rb"[\r\n]", pending)
                pending = parts.pop()[-4096:]
                for raw in parts:
                    text = raw.decode("utf-8", "replace")
                    if text.startswith(EXIT_MARK):
                        continue
                    if "< waiting for" in text:
                        waiting.set()
                    if text.strip():
                        say(text)
                if b"< waiting for" in pending:
                    waiting.set()
        except (OSError, ValueError):
            pass
        finally:
            if pending.strip() and not pending.startswith(EXIT_MARK.encode()):
                say(pending.decode("utf-8", "replace"))
            if journal is not None:
                stream.close()
                if proc.poll() is not None:
                    say_the_end()

    thread = threading.Thread(target=reader, name="platform-tool-reader", daemon=True)
    thread.start()
    deadline = time.monotonic() + timeout
    stop: str | None = None
    ended = True
    try:
        while True:
            try:
                proc.wait(timeout=0.05)
                break
            except subprocess.TimeoutExpired:
                pass
            if cancelled is not None and cancelled():
                stop = "cancelled"
            elif stop_when_waiting and waiting.is_set():
                stop = "gone"
            elif time.monotonic() > deadline:
                stop = "timeout"
            if stop:
                ended = _kill(proc)
                break
    finally:
        if proc.poll() is None:
            ended = _kill(proc)
        # A journal is a file: its reader ends - give it the time to read it
        # to its end (on a loaded machine it can be seconds behind).
        thread.join(timeout=2.0 if journal is None else 30.0)
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
    output = b"".join(chunks).decode("utf-8", "replace")
    if journal is not None:
        output = "\n".join(ln for ln in output.split("\n")
                            if not ln.startswith(EXIT_MARK) and not ln.startswith("axross: ("))
    name = os.path.basename(argv[0])
    if stop and not ended:
        # Never "stopped" while it still runs (a program that ignored TERM
        # and KILL - in uninterruptible I/O, say).
        raise ToolError("failed", f"{name} did not end when it was told to stop; it may still "
                                  "run - do not unplug the phone")
    if stop == "cancelled":
        raise ToolError("cancelled", f"{name}: stopped")
    if stop == "timeout":
        raise ToolError("timeout", f"{name} gave no answer within {timeout:.0f} s")
    return RunResult(proc.returncode if proc.returncode is not None else -1, output,
                     waited_for_device=stop == "gone")


def _failure(output: str) -> str | None:
    """fastboot's ``FAILED (remote: '...')`` / ``fastboot: error: ...``."""
    for line in output.replace("\r", "\n").split("\n"):
        text = line.strip()
        low = text.lower()
        if low.startswith("failed") or "fastboot: error:" in low or low.startswith("error:") \
                or "adb: error:" in low:
            return clean_text(text, LINE_CAP)
        if "failed (" in low:
            return clean_text(text[low.index("failed ("):], LINE_CAP)
    return None


# ---------------------------------------------------------------------------
# What fastboot says
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FastbootDevice:
    """One line of ``fastboot devices -l``."""

    serial: str
    state: str  # "fastboot", "fastbootd", "no permissions", ...
    transport: str = ""
    #: Another phone answers with the same serial: ``-s SERIAL`` would
    #: reach whichever fastboot picks, so neither is used.
    duplicate: bool = False

    @property
    def usable(self) -> bool:
        return (self.state in ("fastboot", "fastbootd") and valid_serial(self.serial)
                and not self.duplicate)


def parse_devices(text: str) -> list[FastbootDevice]:
    """The phones of ``fastboot devices [-l]``: ``SERIAL<blank>fastboot
    [usb:1-1]``, ``SERIAL<blank>no permissions ...``. A serial that may
    not go back on a command line is kept, unusable."""
    found: list[FastbootDevice] = []
    for line in text.replace("\r", "\n").split("\n")[:256]:
        line = line.strip()
        if not line or line.startswith("<") or line.lower().startswith(("finished", "*")):
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        serial, rest = parts[0], parts[1].strip()
        low = rest.lower()
        if low.startswith("no permissions"):
            state, transport = "no permissions", ""
        else:
            words = rest.split()
            state = words[0].lower()
            transport = next((w for w in words[1:] if w.startswith(("usb:", "tcp:", "udp:"))), "")
            if state not in ("fastboot", "fastbootd"):
                state = clean_text(state, 40)
        serial_text = serial if valid_serial(serial) else clean_text(serial, 64)
        found.append(FastbootDevice(serial_text, state, clean_text(transport, 64)))
    counts = Counter(d.serial for d in found)
    return [dataclasses.replace(d, duplicate=True) if counts[d.serial] > 1 else d for d in found]


def parse_getvar(text: str) -> dict[str, str]:
    """The variables of ``fastboot getvar all`` (``(bootloader) key: value``
    lines; ``partition-size:boot_a: 0x4000000`` keys keep their partition)
    and of a single ``getvar`` (``key: value``)."""
    found: dict[str, str] = {}
    for raw in text.replace("\r", "\n").split("\n"):
        line = raw.strip()
        if line.startswith("(bootloader)"):
            line = line[len("(bootloader)"):].strip()
        elif not line or line.lower().startswith(("finished", "okay", "getvar:", "all:", "<")):
            continue
        if ":" not in line:
            continue
        key, _sep, value = line.partition(":")
        key = key.strip()
        if key in _COMPOUND_VARS and ":" in value:
            name, _sep, value = value.partition(":")
            key = f"{key}:{name.strip()}"
        key = clean_text(key, 100)
        if not key or key in found and not value.strip():
            continue
        found[key] = clean_text(value.strip(), 200)
        if len(found) >= 4096:
            break
    return found


def _yes(value: str | None) -> bool | None:
    if value is None:
        return None
    low = value.strip().lower()
    if low in ("yes", "true", "1"):
        return True
    if low in ("no", "false", "0"):
        return False
    return None


def parse_size(value: str | None) -> int | None:
    if not value:
        return None
    try:
        return int(value.strip(), 0)
    except ValueError:
        return None


@dataclass(frozen=True)
class Partition:
    name: str  # the base name (``boot`` for boot_a / boot_b)
    type: str = ""
    size: int | None = None
    slotted: bool = False
    logical: bool = False
    sizes: dict = field(default_factory=dict, compare=False, hash=False)  # name_a: bytes


def partitions(variables: dict[str, str]) -> list[Partition]:
    """The partitions the phone names (``partition-size:*``,
    ``partition-type:*``, ``has-slot:*``), A/B pairs as one entry."""
    raw: dict[str, dict] = {}
    for key, value in variables.items():
        kind, _sep, name = key.partition(":")
        if kind not in ("partition-size", "partition-type", "has-slot", "is-logical") or \
                not _PARTITION_RE.fullmatch(name):
            continue
        raw.setdefault(name, {})[kind] = value
    slotted = {n for n, v in raw.items() if _yes(v.get("has-slot"))}
    merged: dict[str, dict] = {}
    for name, info in raw.items():
        base = name
        if name[-2:] in ("_a", "_b") and name[:-2] in slotted:
            base = name[:-2]
        entry = merged.setdefault(base, {"type": "", "sizes": {}, "logical": False})
        if info.get("partition-type") and not entry["type"]:
            entry["type"] = info["partition-type"]
        size = parse_size(info.get("partition-size"))
        if size is not None:
            entry["sizes"][name] = size
        if _yes(info.get("is-logical")):
            entry["logical"] = True
    result = []
    for base, entry in sorted(merged.items()):
        sizes = entry["sizes"]
        size = sizes.get(base)
        if size is None and sizes:
            size = max(sizes.values())
        result.append(Partition(base, entry["type"], size, base in slotted, entry["logical"],
                                dict(sizes)))
    return result


@dataclass(frozen=True)
class Summary:
    product: str = ""
    variant: str = ""
    serial: str = ""
    unlocked: bool | None = None
    secure: bool | None = None
    critical_unlocked: bool | None = None
    userspace: bool | None = None
    current_slot: str = ""
    slot_count: int = 0
    bootloader: str = ""
    baseband: str = ""
    battery_voltage: str = ""
    battery_ok: bool | None = None
    off_mode_charge: str = ""

    @property
    def mode(self) -> str:
        return "fastbootd" if self.userspace else "fastboot"


def summarize(variables: dict[str, str]) -> Summary:
    get = variables.get
    slot = (get("current-slot") or "").strip().lstrip("_")
    count = parse_size(get("slot-count")) or 0
    return Summary(
        product=get("product", ""), variant=get("variant", ""), serial=get("serialno", ""),
        unlocked=_yes(get("unlocked")), secure=_yes(get("secure")),
        critical_unlocked=_yes(get("unlocked_critical") or get("critical-unlocked")),
        userspace=_yes(get("is-userspace")), current_slot=slot if slot in SLOTS else slot[:8],
        slot_count=count, bootloader=get("version-bootloader", ""),
        baseband=get("version-baseband", ""), battery_voltage=get("battery-voltage", ""),
        battery_ok=_yes(get("battery-soc-ok")), off_mode_charge=get("off-mode-charge", ""))


def valid_partition(name: str) -> bool:
    return bool(name) and _PARTITION_RE.fullmatch(name) is not None


def is_firmware(partition: str) -> bool:
    """Whether changing *partition* asks for the typed serial: every
    partition but the boot images and the logical system ones
    (:data:`SAFE_FLASH_PARTITIONS`)."""
    base = partition[:-2] if partition[-2:] in ("_a", "_b") else partition
    return base.lower() not in SAFE_FLASH_PARTITIONS


# ---------------------------------------------------------------------------
# Checking an image before it is flashed
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Note:
    """A sentence about an image: an English *template* and its fields, so
    the window can translate the template (``tr(note.template)``)."""

    template: str
    fields: tuple = ()

    def text(self, translate: Callable[[str], str] = lambda s: s) -> str:
        return translate(self.template).format(**dict(self.fields))

    def __str__(self) -> str:
        return self.text()

    def __contains__(self, part: str) -> bool:
        return part in str(self)


@dataclass
class ImageCheck:
    path: str
    size: int = 0
    kind: str = "raw"  # "raw", "sparse", "boot", "vendor_boot", "vbmeta"
    expanded: int | None = None  # the bytes a sparse image writes
    target_size: int | None = None  # the partition's size, when the phone says it
    #: (size, mtime_ns, inode, device) when checked: a change right before
    #: the flash (another file of the same size in its place) is seen.
    stamp: tuple = ()
    problems: list[Note] = field(default_factory=list)  # refuse
    warnings: list[Note] = field(default_factory=list)  # say, and ask for the typed serial

    @property
    def ok(self) -> bool:
        return not self.problems


def _target_names(partition: Partition | None, name: str, slot: str, current: str) -> list[str]:
    if partition is None or not partition.slotted:
        return [name]
    if slot == "all":
        return [f"{name}_a", f"{name}_b"]
    chosen = slot if slot in SLOTS else current
    return [f"{name}_{chosen}"] if chosen in SLOTS else [f"{name}_a", f"{name}_b"]


def check_image(path: str, name: str, partition: Partition | None = None, *, slot: str = "",
                current_slot: str = "") -> ImageCheck:
    """Whether the file *path* can be meant for partition *name*: it
    exists, is a file, is not empty, not a zip, not larger than the
    partition (a sparse image: what it expands to); a boot partition's
    image starts with the boot image magic (else a warning)."""
    check = ImageCheck(path)
    try:
        st = os.stat(path)
    except OSError as exc:
        check.problems.append(Note("The file cannot be read: {why}",
                                   (("why", str(exc.strerror or exc)),)))
        return check
    import stat as _stat

    if not _stat.S_ISREG(st.st_mode):
        check.problems.append(Note("This is not a regular file."))
        return check
    check.size = st.st_size
    check.stamp = (st.st_size, st.st_mtime_ns, st.st_ino, st.st_dev)
    if st.st_size < MIN_IMAGE_BYTES:
        check.problems.append(Note("The file holds only {size} bytes: no image for a partition.",
                                   (("size", st.st_size),)))
        return check
    try:
        with open(path, "rb") as fh:
            head = fh.read(_SPARSE_HEADER.size)
    except OSError as exc:
        check.problems.append(Note("The file cannot be read: {why}",
                                   (("why", str(exc.strerror or exc)),)))
        return check
    if head[:4] == b"PK\x03\x04":
        check.problems.append(Note("This is a zip archive (a factory image or an OTA package), "
                                   "not a partition image: unpack it and flash its images one by "
                                   "one, or sideload an OTA package from recovery."))
        return check
    if len(head) >= _SPARSE_HEADER.size:
        magic, major, _minor, _fh, _ch, blk_sz, total_blks, _chunks, _crc = \
            _SPARSE_HEADER.unpack(head)
        if magic == SPARSE_MAGIC:
            check.kind = "sparse"
            if major != 1 or blk_sz == 0 or blk_sz % 4:
                check.problems.append(Note("The sparse image's header is broken."))
                return check
            check.expanded = blk_sz * total_blks
    magic = BOOT_IMAGE_PARTITIONS.get(name)
    if magic is not None:
        if head.startswith(magic):
            check.kind = "vendor_boot" if magic == b"VNDRBOOT" else "boot"
        else:
            check.warnings.append(Note("The file does not start like an Android boot image "
                                       "({magic}); {partition} may not start from it.",
                                       (("magic", magic.decode()), ("partition", name))))
    elif name in VBMETA_PARTITIONS:
        if head.startswith(b"AVB0"):
            check.kind = "vbmeta"
        else:
            check.warnings.append(Note("The file does not start like a vbmeta image (AVB0)."))
    sizes = [] if partition is None else [
        partition.sizes[n] for n in _target_names(partition, name, slot, current_slot)
        if n in partition.sizes]
    if not sizes and partition is not None and partition.size:
        sizes = [partition.size]
    if sizes:
        check.target_size = min(sizes)
        written = check.expanded if check.expanded is not None else check.size
        if written > check.target_size and not (partition is not None and partition.logical):
            check.problems.append(Note("The image ({written} bytes) is larger than the partition "
                                       "({size} bytes): it is not meant for it.",
                                       (("written", written), ("size", check.target_size))))
    else:
        check.warnings.append(Note("The phone does not say how large the partition is: the "
                                   "image's size could not be checked."))
    return check


def check_ota(path: str) -> ImageCheck:
    """Whether *path* looks like an OTA package for ``adb sideload``: a
    readable zip holding an update (``payload.bin`` or an update script)."""
    check = ImageCheck(path, kind="ota")
    try:
        st = os.stat(path)
    except OSError as exc:
        check.problems.append(Note("The file cannot be read: {why}",
                                   (("why", str(exc.strerror or exc)),)))
        return check
    check.size = st.st_size
    if st.st_size < 1024:
        check.problems.append(Note("The file holds only {size} bytes: no update package.",
                                   (("size", st.st_size),)))
        return check
    try:
        with open(path, "rb") as fh:
            if fh.read(4) != b"PK\x03\x04":
                check.problems.append(Note("This is no zip archive: an OTA package is a .zip file."))
                return check
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist()[:100000])
    except (OSError, zipfile.BadZipFile) as exc:
        check.problems.append(Note("The zip archive cannot be read: {why}", (("why", str(exc)),)))
        return check
    if not ({"payload.bin", "META-INF/com/google/android/update-binary",
             "META-INF/com/android/metadata"} & names):
        check.warnings.append(Note("The zip holds no payload.bin and no update script: it may "
                                   "be no OTA package; recovery will refuse it then."))
    return check


# ---------------------------------------------------------------------------
# One phone in fastboot
# ---------------------------------------------------------------------------

def list_devices(binary: str, *, cancelled=None, timeout: float = 10.0) -> list[FastbootDevice]:
    """The phones ``fastboot devices -l`` names."""
    result = run_tool([binary, "devices", "-l"], timeout=timeout, cancelled=cancelled,
                      stop_when_waiting=False)
    return parse_devices(result.output)


class Fastboot:
    """The fastboot commands for the phone *serial*, each one run of the
    program. *cancelled* is polled while a command runs (the window's
    Stop); *on_line* gets the program's lines (progress)."""

    def __init__(self, binary: str, serial: str, *, cancelled=None,
                 on_line: Callable[[str], None] | None = None,
                 journal_dir: str | None = None, label: str = "",
                 before_change: Callable[[], bool] | None = None,
                 kept: Callable[[], bool] | None = None) -> None:
        """*journal_dir*: where a change keeps its journal (:func:`run_tool`)
        - removed when it ends while axross runs, unless *kept()* says it was
        left to finish on its own (axross quits); the next start reports it
        (:func:`left_changes`). *before_change()* False: the change is not
        started at all (axross quits before it began). *label* names the
        phone in the journal."""
        if not valid_serial(serial):
            raise ToolError("refused", f"not a serial fastboot may be given: {clean_text(serial, 64)!r}")
        self.binary = binary
        self.serial = serial
        self.cancelled = cancelled
        self.on_line = on_line
        self.journal_dir = journal_dir
        self.label = label
        self.before_change = before_change
        self.kept = kept

    def _run(self, *args: str, timeout: float = QUERY_TIMEOUT, change: bool = False) -> str:
        journal = None
        if change:
            if self.before_change is not None and not self.before_change():
                raise ToolError("cancelled", "not started: axross quits")
            if self.journal_dir:
                journal = open_journal(self.journal_dir, self.serial, self.label,
                                       ["fastboot", *args], kind="fastboot")
        try:
            result = run_tool([self.binary, "-s", self.serial, *args], timeout=timeout,
                              cancelled=self.cancelled, on_line=self.on_line,
                              journal=journal[0] if journal else None,
                              token=journal[1] if journal else "")
        finally:
            if journal is not None:
                close_journal(journal[0], kept=self.kept is not None and self.kept())
        if result.waited_for_device:
            raise ToolError("gone", f"the phone {self.serial} is no longer in fastboot")
        failed = _failure(result.output)
        if failed:
            raise ToolError("failed", failed)
        if result.status != 0:
            last = [ln for ln in result.output.replace("\r", "\n").split("\n") if ln.strip()]
            raise ToolError("failed", clean_text(last[-1] if last else
                                                 f"fastboot ended with status {result.status}",
                                                 LINE_CAP))
        return result.output

    # -- reading -----------------------------------------------------------------
    def getvar_all(self) -> dict[str, str]:
        return parse_getvar(self._run("getvar", "all"))

    def getvar(self, name: str) -> str | None:
        if not re.fullmatch(r"[A-Za-z0-9_\-:.]{1,100}", name):
            raise ToolError("refused", f"not a fastboot variable: {name!r}")
        return parse_getvar(self._run("getvar", name)).get(name)

    def unlock_ability(self) -> str:
        out = self._run("flashing", "get_unlock_ability")
        found = parse_getvar(out)
        return found.get("get_unlock_ability", "") or clean_text(out, LINE_CAP)

    def ensure_unchanged(self, expected, *, transport: str | None = None) -> None:
        """Refuse a change when the phones in fastboot are not those
        *expected* (the serials of the list the user chose from, each as
        often as it was listed): one came, one left - or two answer with
        this phone's serial, when ``-s`` would reach whichever fastboot
        picks."""
        devices = list_devices(self.binary, cancelled=self.cancelled)
        now = Counter(d.serial for d in devices)
        if now[self.serial] > 1:
            raise ToolError("duplicate", f"{now[self.serial]} phones answer with the serial "
                                         f"{self.serial}; unplug all but one")
        if not now[self.serial]:
            raise ToolError("changed", f"the phone {self.serial} is no longer in fastboot")
        if now != Counter(expected):
            raise ToolError("changed", "the phones attached changed since you chose this one; "
                                       "nothing was done - look at the list again")
        if transport:
            # An identical phone on another USB port is another phone: the
            # path is the one thing that tells two of them apart.
            listed = next((d.transport for d in devices if d.serial == self.serial), "")
            if listed and listed != transport:
                raise ToolError("identity", f"the phone {self.serial} is on another USB port now "
                                            f"({transport} -> {listed}); nothing was done")

    def identity(self) -> dict[str, str | None]:
        """What the phone says it is now: product, serialno, is-userspace
        and unlocked (None where it does not say)."""
        found: dict[str, str | None] = {}
        for name in IDENTITY_VARS:
            try:
                found[name] = self.getvar(name)
            except ToolError as exc:
                if exc.kind != "failed":
                    raise
                found[name] = None
        return found

    def ensure_identity(self, shown: dict) -> None:
        """Refuse a change when the phone is no longer what the question
        named (*shown*: the variables the panel read): another phone with
        this serial was plugged in, or it changed its mode or its lock."""
        now = self.identity()
        for name in IDENTITY_VARS:
            if name not in shown and name != "is-userspace":
                # Not in the phone's getvar all (some bootloaders leave it
                # out but answer it alone): nothing to compare it with.
                continue
            before = (shown.get(name) or "").strip().lower()
            after = (now.get(name) or "").strip().lower()
            if name == "is-userspace":
                before, after = before or "no", after or "no"
            elif name == "current-slot":
                before, after = before.lstrip("_"), after.lstrip("_")
            if before != after:
                raise ToolError("identity", f"the phone is no longer the one the question named: "
                                           f"{name} was {before or '-'}, is {after or '-'}; "
                                           "nothing was done")

    # -- changes -----------------------------------------------------------------
    def reboot(self, target: str) -> str:
        if target not in FASTBOOT_REBOOTS:
            raise ToolError("refused", f"no reboot target {target!r}")
        return self._run(*FASTBOOT_REBOOTS[target])

    def set_active(self, slot: str) -> str:
        if slot not in SLOTS:
            raise ToolError("refused", f"no slot {slot!r} (a or b)")
        return self._run("set_active", slot, change=True)

    def flash(self, partition: str, path: str, *, slot: str = "", size: int = 0) -> str:
        if not valid_partition(partition):
            raise ToolError("refused", f"not a partition name: {clean_text(partition, 64)!r}")
        if slot and slot not in (*SLOTS, "all"):
            raise ToolError("refused", f"no slot {slot!r}")
        args = ["flash"] + ([f"--slot={slot}"] if slot else []) + [partition, os.path.abspath(path)]
        return self._run(*args, timeout=flash_timeout(size), change=True)

    def boot(self, path: str, *, size: int = 0) -> str:
        return self._run("boot", os.path.abspath(path), timeout=flash_timeout(size))

    def erase(self, partition: str) -> str:
        if not valid_partition(partition):
            raise ToolError("refused", f"not a partition name: {clean_text(partition, 64)!r}")
        return self._run("erase", partition, timeout=600.0, change=True)

    def format(self, partition: str) -> str:
        if not valid_partition(partition):
            raise ToolError("refused", f"not a partition name: {clean_text(partition, 64)!r}")
        return self._run("format", partition, timeout=600.0, change=True)

    def lock_command(self, group: str, command: str) -> str:
        """``fastboot flashing <command>`` or ``fastboot oem <command>``."""
        allowed = FLASHING_COMMANDS if group == "flashing" else OEM_COMMANDS if group == "oem" else ()
        if command not in allowed:
            raise ToolError("refused", f"not a command axross runs: {group} {command}")
        timeout = UNLOCK_TIMEOUT if (group, command) in LOCK_CHANGES else QUERY_TIMEOUT
        return self._run(group, command, timeout=timeout,
                         change=(group, command) in LOCK_CHANGES)


def journal_dir() -> str:
    """Where the changes keep their journals ($XDG_STATE_HOME/axross)."""
    from core.xdg_dirs import base_dir

    return str(base_dir("XDG_STATE_HOME") / "axross" / "android-changes")


def _process_start(pid: int) -> str:
    """When process *pid* started (Linux: /proc/PID/stat's starttime), ''
    where that cannot be read: with the pid it tells the process apart from
    a later one with the same number."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            raw = fh.read().decode("ascii", "replace")
        return raw[raw.rindex(")") + 2:].split()[19]
    except (OSError, ValueError, IndexError):
        return ""


def _writer_alive(info: dict) -> bool:
    """Whether the axross that wrote a journal still runs (another one, or
    this one): its change is its own, not one left to finish."""
    try:
        pid = int(info.get("pid", 0))
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        pass  # (EPERM: alive, someone else's)
    started = str(info.get("pid_start", ""))
    return not started or _process_start(pid) in ("", started)


def open_journal(folder: str, serial: str, label: str, command: list[str], *,
                 kind: str) -> tuple[str, str] | None:
    """A new change journal in *folder*: its description (0600, written to a
    temporary name and renamed, so a full disk leaves no half of one) and
    an empty log; ``(log path, end-mark token)``, or None - logged - when it
    cannot be made: the change runs without one then (it is not refused)."""
    if os.name != "posix":
        return None
    import json
    import secrets
    from datetime import datetime, timezone

    base = os.path.join(folder, f"change-{int(time.time())}-{secrets.token_hex(4)}")
    token = secrets.token_hex(8)
    info = {"serial": serial, "phone": label, "kind": kind,
            "command": " ".join(os.path.basename(a) if os.sep in a else a for a in command),
            "started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "pid": os.getpid(), "pid_start": _process_start(os.getpid()), "token": token}
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        os.chmod(folder, 0o700)
        tmp = base + ".json.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(info, fh)
        os.replace(tmp, base + ".json")
        os.close(os.open(base + ".log", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except OSError as exc:
        log.warning("change journal in %s could not be made (%s): the change runs without one",
                    folder, exc)
        for path in (base + ".json.tmp", base + ".json", base + ".log"):
            try:
                os.unlink(path)
            except OSError:
                pass
        return None
    return base + ".log", token


def close_journal(log_path: str, *, kept: bool) -> None:
    """The change ended while axross runs: its journal goes - unless it was
    left to finish (axross quits), when the next start reports it."""
    if kept:
        return
    for path in (log_path, log_path[:-len(".log")] + ".json"):
        try:
            os.unlink(path)
        except OSError:
            pass


@dataclass
class LeftChange:
    """A change axross left to finish on its own (or ended without its
    end): its phone, its command, and how it ended."""

    base: str
    phone: str
    serial: str
    command: str
    started: str
    status: int | None  # None: no end written (still running, or killed)
    last: str  # its last line (a FAILED one first)
    age: float = 0.0  # seconds since the journal last changed
    broken: bool = False  # the journal could not be read (a full disk)

    @property
    def ok(self) -> bool:
        return self.status == 0


def _end_status(lines: list[str], token: str) -> int | None:
    """The exit status in the wrapper's end mark (``AXROSS-EXIT token rc``;
    a mark with another token - the program's own output - does not count)."""
    for ln in reversed(lines):
        if not ln.startswith(EXIT_MARK):
            continue
        words = ln[len(EXIT_MARK):].split()
        if token:
            if len(words) >= 2 and words[0] == token:
                try:
                    return int(words[1])
                except ValueError:
                    return -1
            continue
        try:
            return int(words[-1])
        except (ValueError, IndexError):
            return -1
    return None


def left_changes(folder: str | None = None) -> list[LeftChange]:
    """The journals a change left behind (axross quit, or ended, while it
    ran) - not those of an axross that still runs (a second instance's own
    change)."""
    import json

    folder = folder or journal_dir()
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return []
    now = time.time()
    found = []
    for name in names:
        path = os.path.join(folder, name)
        if name.startswith("change-") and name.endswith(".json.tmp"):
            try:  # a description a full disk left half written
                if now - os.path.getmtime(path) > 60:
                    os.unlink(path)
            except OSError:
                pass
            continue
        if not name.endswith(".json") or not name.startswith("change-"):
            continue
        base = path[:-len(".json")]
        try:
            age = now - max(os.path.getmtime(base + ".json"),
                            os.path.getmtime(base + ".log") if os.path.exists(base + ".log")
                            else 0)
        except OSError:
            continue
        try:
            with open(base + ".json", encoding="utf-8") as fh:
                info = json.load(fh)
            if not isinstance(info, dict):
                raise ValueError("not an object")
        except (OSError, ValueError, RecursionError):
            if age > 60:  # not one being written: said once, then dropped
                found.append(LeftChange(base, "", "", "", "", -1, "", age, broken=True))
            continue
        if _writer_alive(info):
            continue
        tail = ""
        try:
            with open(base + ".log", "rb") as fh:
                fh.seek(0, os.SEEK_END)
                fh.seek(max(0, fh.tell() - 64 * 1024))
                tail = fh.read().decode("utf-8", "replace")
        except OSError:
            pass
        lines = [ln.strip() for ln in tail.replace("\r", "\n").split("\n") if ln.strip()]
        status = _end_status(lines, str(info.get("token", "")))
        text = [ln for ln in lines if not ln.startswith(EXIT_MARK)
                and not ln.startswith("axross: (")]
        if status not in (None, 0) and info.get("kind") == "adb-sideload" and any(
                "total xfer" in ln.lower() or "failed to read command: success" in ln.lower()
                for ln in text):
            status = 0  # adb's usual end of a good sideload (see adb_sideload)
        last = _failure("\n".join(text)) or (clean_text(text[-1], LINE_CAP) if text else "")
        found.append(LeftChange(base, clean_text(str(info.get("phone", "")), 200),
                                clean_text(str(info.get("serial", "")), 64),
                                clean_text(str(info.get("command", "")), 300),
                                clean_text(str(info.get("started", "")), 40), status, last, age))
    return found


def forget_left_change(change: LeftChange) -> None:
    for path in (change.base + ".json", change.base + ".log"):
        try:
            os.unlink(path)
        except OSError:
            pass


def flash_timeout(size: int) -> float:
    """Seconds for sending and writing *size* bytes: two minutes and one
    second per MiB (USB 2 sends some 30 MiB/s), at most two hours."""
    return min(7200.0, 120.0 + max(0, size) / (1024 * 1024))


# ---------------------------------------------------------------------------
# The platform tools' adb, for phones without a shell
# ---------------------------------------------------------------------------

def ensure_adb_server(binary: str, *, cancelled=None) -> bool:
    """Start the adb server with ``adb start-server`` when none answers -
    in a session of its own, so a later Stop (which ends the process group
    of the command it stops) never ends the server with it. True when one
    was started."""
    from core import adb_server

    try:
        if adb_server.server_version() is not None:
            return False
    except OSError:
        pass
    result = run_tool([binary, "start-server"], timeout=QUERY_TIMEOUT, cancelled=cancelled,
                      stop_when_waiting=False)
    if result.status != 0:
        raise ToolError("failed", _failure(result.output) or clean_text(result.output, LINE_CAP)
                        or f"adb start-server ended with status {result.status}")
    return True


def adb_reboot(binary: str, serial: str, target: str, *, cancelled=None) -> str:
    """``adb -s SERIAL reboot [target]`` (a phone in recovery or sideload)."""
    if not valid_serial(serial):
        raise ToolError("refused", f"not a serial adb may be given: {clean_text(serial, 64)!r}")
    if target not in ADB_REBOOTS:
        raise ToolError("refused", f"no reboot target {target!r}")
    result = run_tool([binary, "-s", serial, *ADB_REBOOTS[target]], timeout=QUERY_TIMEOUT,
                      cancelled=cancelled, stop_when_waiting=False)
    failed = _failure(result.output)
    if failed or result.status != 0:
        raise ToolError("failed", failed or clean_text(result.output, LINE_CAP)
                        or f"adb ended with status {result.status}")
    return result.output


def adb_sideload(binary: str, serial: str, path: str, *, cancelled=None,
                 on_percent: Callable[[int, str], None] | None = None,
                 journal_dir: str | None = None, label: str = "",
                 kept: Callable[[], bool] | None = None) -> str:
    """``adb -s SERIAL sideload PATH``: the OTA package to recovery, with
    its progress (``on_percent(percent, line)``). Returns a note.
    *journal_dir* / *label* / *kept*: as a fastboot change (a sideload left
    to finish is reported at the next start)."""
    if not valid_serial(serial):
        raise ToolError("refused", f"not a serial adb may be given: {clean_text(serial, 64)!r}")
    size = os.path.getsize(path)

    def line(text: str) -> None:
        match = _PERCENT_RE.search(text)
        if on_percent is not None:
            on_percent(min(100, int(match.group(1))) if match else -1, text)

    journal = open_journal(journal_dir, serial, label, ["adb", "sideload", path],
                           kind="adb-sideload") if journal_dir else None
    try:
        result = run_tool([binary, "-s", serial, "sideload", os.path.abspath(path)],
                          timeout=flash_timeout(size) + 1800.0, cancelled=cancelled,
                          on_line=line, stop_when_waiting=False,
                          journal=journal[0] if journal else None,
                          token=journal[1] if journal else "")
    finally:
        if journal is not None:
            close_journal(journal[0], kept=kept is not None and kept())
    out = result.output
    if "failed to read command: success" in out.lower() or "total xfer" in out.lower():
        # adb's "failed to read command: Success": recovery stopped reading
        # once it had all it needed - the usual end of a good sideload.
        return "done"
    failed = _failure(out)
    if failed or result.status != 0:
        raise ToolError("failed", failed or clean_text(out.strip().split("\n")[-1] if out.strip()
                                                       else f"adb ended with status {result.status}",
                                                       LINE_CAP))
    return "done"


__all__ = ["ADB_REBOOTS", "FASTBOOT_REBOOTS", "Fastboot", "FastbootDevice", "ImageCheck", "Note",
           "Partition", "Summary", "ToolError", "adb_reboot", "adb_sideload", "check_image",
           "check_ota", "find_tool", "is_firmware", "list_devices", "parse_devices",
           "parse_getvar", "partitions", "run_tool", "sdk_dirs", "summarize", "valid_partition"]
