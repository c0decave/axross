"""The GUI-stall watchdog: a GUI thread that stops answering is written down.

A window that freezes after its start leaves nothing behind: the GUI thread
holds the GIL in one long Qt call (the Log dock laying out a multi-MB line
took hours - axross 0.15.188), so no Python thread runs, the log stops at the
moment the freeze began, and only ``kill -USR1`` (crash.log) tells where it
hangs. This watchdog does it by itself:

* faulthandler's own C timer (``dump_traceback_later``) - it runs while the
  GUI thread holds the GIL, which a Python watchdog thread could not - is
  armed for :data:`STALL_SECONDS` and re-armed by a heartbeat on the GUI
  thread (a QTimer, :data:`HEARTBEAT_MS`). A GUI thread that does not come
  back to its event loop for that long gets one dump of every thread's stack
  in crash.log, under faulthandler's line ``Timeout (0:00:10)!``;
* when the heartbeat runs again it writes the stall's end below the dump:
  ``--- GUI stalled >= 10 s: 42.0 s in all (pid N) ---`` - and logs it;
* it never ends the process, writes one dump per stall and at most
  :data:`MAX_DUMPS` per start (then it says so and stops);
* a modal dialog runs an event loop of its own: the heartbeat goes on, no
  dump. A machine asleep is told from a stall by what the timer did, not by
  the clocks alone (which of them counts a sleep differs: Linux's monotonic
  clock and the timer stop; Windows' monotonic clock counts it, the timer
  does not; macOS's timed waits count it, its monotonic clock does not):
  see :meth:`GuiStallWatchdog.beat`. A sleep never counts towards
  MAX_DUMPS, never stops the watchdog, and a dump it caused is said as such;
* off where ``AXROSS_GUI_WATCHDOG_SECONDS`` is 0 - the tests set it (a test
  that wants it on starts one itself).

faulthandler has one such timer per process: core.startup_guard uses it
until the main window is shown; this one starts after that.
"""

from __future__ import annotations

import faulthandler
import logging
import math
import os
import re
import threading
import time

log = logging.getLogger(__name__)

#: A GUI thread away from its event loop this long gets a dump (s).
STALL_SECONDS = 10.0
#: Seconds as a number; 0 switches the watchdog off.
ENV = "AXROSS_GUI_WATCHDOG_SECONDS"
#: How often the GUI thread re-arms the timer (ms).
HEARTBEAT_MS = 1000
#: Dumps one start writes at most.
MAX_DUMPS = 3
#: Threads faulthandler lists in a dump at most (CPython's MAX_NTHREADS).
FAULTHANDLER_MAX_THREADS = 100
#: How much of what crash.log grew by is read back for the timer's dump
#: (kill -USR1 dumps and other processes' may come before it).
READ_BACK_BYTES = 1024 * 1024


def stall_seconds(environ=os.environ) -> float:
    """The bound from :data:`ENV`: seconds, 0 for off; anything else (no
    number, negative, nan, inf) is the default."""
    raw = environ.get(ENV)
    if raw is None:
        return STALL_SECONDS
    try:
        value = float(raw)
    except ValueError:
        return STALL_SECONDS
    if not math.isfinite(value) or value < 0:
        return STALL_SECONDS
    return value


class GuiStallWatchdog:
    """See the module. *crash_file*: the open crash.log (core.crash_log);
    *seconds*: the bound (0: off). :meth:`start` on the GUI thread."""

    def __init__(self, crash_file, seconds: float = STALL_SECONDS, *, program: str = "axross",
                 clock=time.monotonic, wall=time.time) -> None:
        self._file = crash_file
        self.seconds = float(seconds)
        self.program = program
        self._clock, self._wall = clock, wall
        self._timer = None
        self._armed = False
        self._last = (0.0, 0.0)
        #: Stalls written down (dumps), and the stalls seen (for tests and the log).
        self.dumps = 0
        self.stalls: list[tuple[float, bool]] = []  # (seconds, asleep)

    @property
    def active(self) -> bool:
        return self._timer is not None

    def start(self, parent=None) -> bool:
        """Arm the timer and start the heartbeat (the GUI thread). False when
        off (0 s) or without a crash.log."""
        if self.seconds <= 0 or self._file is None or self._timer is not None:
            return False
        from PyQt6.QtCore import QTimer

        self._timer = QTimer(parent)
        # (a beat well inside the bound: a normal gap is never a stall)
        self._timer.setInterval(int(min(HEARTBEAT_MS, self.seconds * 250)))
        self._timer.timeout.connect(self.beat)
        self._gui_ident = threading.get_ident()
        self._last = (self._clock(), self._wall())
        self._arm()
        self._timer.start()
        return True

    def stop(self) -> None:
        """Cancel the timer and the heartbeat (quit, shutdown)."""
        if self._timer is not None:
            try:
                self._timer.stop()
            except RuntimeError:  # (deleted with its parent)
                pass
            self._timer = None
        self._disarm()

    def _size(self) -> int:
        try:
            self._file.flush()
            return os.fstat(self._file.fileno()).st_size
        except (OSError, ValueError, AttributeError):
            return -1

    def _arm(self) -> None:
        if self.dumps >= MAX_DUMPS:
            self._disarm()
            return
        try:
            faulthandler.dump_traceback_later(self.seconds, repeat=False, file=self._file)
            self._armed = True
            self._armed_size = self._size()
        except (OSError, ValueError, RuntimeError):
            self._armed = False

    def _disarm(self) -> None:
        if self._armed:
            faulthandler.cancel_dump_traceback_later()
            self._armed = False

    def _timer_wrote(self) -> bool:
        """Whether faulthandler's timer wrote its dump - this process's -
        since it was armed: crash.log grew, and in what came there is a
        ``Timeout (`` dump that lists this process's GUI thread. A dump on
        kill -USR1 (no Timeout line) may come before it, and another axross
        process writing the same file dumps its own threads, not this one's."""
        start = getattr(self, "_armed_size", -1)
        if not self._armed or start < 0 or self._size() <= start:
            return False
        path = getattr(self._file, "crash_path", None) or getattr(self._file, "name", None)
        if not isinstance(path, str):
            return True  # (grown, and nothing to read it by: taken as the timer's)
        try:
            with open(path, "rb") as raw:
                raw.seek(start)
                grown = raw.read(READ_BACK_BYTES)
        except OSError:
            return True
        ident = getattr(self, "_gui_ident", None)
        mine = re.compile(rb"hread 0x0*%x \(" % ident) if ident is not None else None
        # faulthandler lists at most FAULTHANDLER_MAX_THREADS threads, the
        # newest first, then a line "...": with that many threads alive here
        # the GUI (main, oldest) thread is cut from its own timer's dump. A
        # cut dump is then taken for this process's - another process's is
        # cut only when it has as many (and this one stalled meanwhile).
        crowded = threading.active_count() >= FAULTHANDLER_MAX_THREADS
        for block in re.split(rb"(?m)^(?=Timeout \()", grown)[1:]:
            # (a block: the Timeout line up to the next one)
            if mine is None or mine.search(block):
                return True
            if crowded and re.search(rb"(?m)^\.\.\.$", block):
                return True
        return False

    def beat(self) -> None:
        """The heartbeat (the GUI thread, from its event loop). What happened
        since the last one is judged by what faulthandler's timer did, not by
        the clocks alone - which clock counts a sleep differs by platform:

        * the timer wrote its dump and the GUI thread was away the bound
          (monotonic gap): a stall - counted, the end line below the dump;
        * it wrote and the gap was short: the timer counted a sleep the
          monotonic clock did not (macOS, Python's timed waits on the wall
          clock) - the line below says so; not counted;
        * a long gap and no dump: a sleep the monotonic clock counted and the
          timer did not (Windows), or one it slept through - nothing written,
          nothing counted.

        A sleep never counts towards MAX_DUMPS nor stops the watchdog."""
        if self._timer is None and self._file is None:
            return
        now, wall = self._clock(), self._wall()
        gap = now - self._last[0]
        self._last = (now, wall)
        wrote = self._timer_wrote()
        if wrote and gap >= self.seconds:
            self._note_stall(gap)
        elif wrote:
            self.stalls.append((gap, True))
            self._write(f"--- {self.program}: the dump above was the machine sleeping, "
                        f"not a stall (pid {os.getpid()}) ---")
            log.info("The machine slept (the watchdog's dump in crash.log is no stall)")
        elif gap >= self.seconds:
            self.stalls.append((gap, True))
            log.info("No heartbeat for %.1f s without a dump: the machine slept", gap)
        if self.dumps >= MAX_DUMPS:
            self._finish()
            return
        self._arm()

    def _note_stall(self, gap: float) -> None:
        self.stalls.append((gap, False))
        self.dumps += 1
        self._write(f"--- GUI stalled >= {self.seconds:g} s: {gap:.1f} s in all "
                    f"({self.program}, pid {os.getpid()}; the stacks above) ---")
        log.warning("The window did not answer for %.1f s; every thread's stack is in "
                    "crash.log", gap)

    def _finish(self) -> None:
        """MAX_DUMPS stalls written: one line, then nothing more this run."""
        self._write(f"--- {self.program}: the GUI-stall watchdog stopped after {MAX_DUMPS} "
                    "dumps; no more this run ---")
        self.stop()
        self._file = None

    def _write(self, line: str) -> None:
        if self._file is None:
            return
        try:
            self._file.write(line + "\n")
            self._file.flush()
        except (OSError, ValueError):
            pass


def start_for(crash_file, parent=None, *, program: str = "axross") -> GuiStallWatchdog | None:
    """A started watchdog for this GUI (None when off or without crash.log)."""
    dog = GuiStallWatchdog(crash_file, stall_seconds(), program=program)
    return dog if dog.start(parent) else None
