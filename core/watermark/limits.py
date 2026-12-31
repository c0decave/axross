"""Bounds of one Watermark Spy scan (no Qt).

The child process is the hard bound (wall clock killed by the parent,
CPU and memory by rlimits); :class:`Budget` lets the detectors stop
early and politely inside it, so a slow file still yields the findings
made so far.
"""

from __future__ import annotations

import contextlib
import signal
import threading
import time

#: Wall-clock seconds one file may take in the scanning child.
SCAN_SECONDS = 60.0
#: Seconds the detectors aim to finish in (the rest is left for the report).
SOFT_SECONDS = 45.0
#: Seconds one detector may take (never past the scan's own budget): a
#: detector that hangs on one file leaves time for the others.
DETECTOR_SECONDS = 20.0
#: Wall-clock seconds a cleaning request may take (an ffmpeg remux of a
#: long video); ffmpeg itself gets a little less.
CLEAN_SECONDS = 600.0
#: Data memory of the scanning child (RLIMIT_DATA: enforced on Linux only).
DATA_LIMIT = 1536 * 1024**2
#: Largest file a detector reads whole (pictures, PDFs, Office files), on
#: every platform - also where no memory limit binds (macOS, Windows); the
#: open-size limit (Settings > Files) applies too, whichever is lower.
WHOLE_READ_CAP = 512 * 1024**2
#: Largest XML part parsed as a tree (core.metadata_formats.MAX_XML_BYTES);
#: content parts are streamed up to MAX_STREAM_XML.
MAX_STREAM_XML = 64 * 1024**2
#: ZIP: most entries; largest compression ratio of a member read.
MAX_ZIP_ENTRIES = 20_000
MAX_ZIP_RATIO = 200
#: PDF: most pages walked, content-stream operations per page and in all.
MAX_PDF_PAGES = 2000
MAX_PDF_TEXT_PAGES = 60
MAX_OPS_PER_PAGE = 200_000
MAX_OPS_TOTAL = 3_000_000
#: Bytes read of a structure that is only searched (a box, a tag).
MAX_BOX_READ = 8 * 1024**2
#: Most boxes / elements walked in a media container.
MAX_BOXES = 50_000
#: Text analysed for invisible characters and spacing, in characters.
MAX_TEXT_CHARS = 4_000_000
#: Image sample for RS analysis (pixels per side).
RS_SAMPLE_SIDE = 512
#: Audio analysed, in samples per channel (about 60 s at 44.1 kHz).
MAX_AUDIO_SAMPLES = 2_700_000
#: Tail read for appended-data checks.
TAIL_BYTES = 1024 * 1024


class OutOfTime(Exception):
    """The soft budget is used up; the scan reports what it has."""


class Deadline(BaseException):  # noqa: N818 - raised by a timer, like KeyboardInterrupt
    """A detector ran past its budget without checking it (a loop in a
    library): raised by a timer signal, a BaseException so that no
    ``except Exception`` on the way swallows it."""


class Cancelled(Exception):
    """The caller does not want the result any more."""


class Budget:
    """A soft deadline and an optional cancel callable."""

    def __init__(self, seconds: float = SOFT_SECONDS, cancel=None) -> None:
        self.started = time.monotonic()
        self.deadline = self.started + seconds
        self._cancel = cancel

    def left(self) -> float:
        return self.deadline - time.monotonic()

    def check(self) -> None:
        if self._cancel is not None and self._cancel():
            raise Cancelled()
        if time.monotonic() > self.deadline:
            raise OutOfTime()

    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def sub(self, seconds: float) -> Budget:
        """A budget of at most *seconds*, never past this one's deadline."""
        sub = Budget(0.0, self._cancel)
        sub.deadline = min(self.deadline, sub.started + seconds)
        return sub


#: Grace after a detector's soft deadline before the timer interrupts it.
ALARM_GRACE = 2.0


@contextlib.contextmanager
def _alarm(seconds: float):
    """Raise :class:`Deadline` in this thread after *seconds* (POSIX main
    thread only; elsewhere the soft checks are the bound). Not nested."""
    usable = (hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread()
              and signal.getitimer(signal.ITIMER_REAL)[0] == 0.0)
    if not usable:
        yield
        return

    def fire(_signum, _frame):
        raise Deadline()

    previous = signal.signal(signal.SIGALRM, fire)
    signal.setitimer(signal.ITIMER_REAL, max(0.05, seconds))
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous if previous is not None else signal.SIG_DFL)


def isolate(report, name: str, budget: Budget, fn, seconds: float = DETECTOR_SECONDS) -> bool:
    """Run the detector ``fn(sub_budget)`` on its own: its own soft budget
    (*seconds*, never past *budget*), a timer behind it, and any failure
    noted on *report* (``skipped`` with the reason, ``incomplete`` with
    *name*) while the next detectors still run. True when it finished.
    :class:`Cancelled` and a used-up overall budget go on to the caller."""
    budget.check()
    sub = budget.sub(seconds)
    try:
        try:
            with _alarm(sub.left() + ALARM_GRACE):
                fn(sub)
            return True
        except (OutOfTime, Deadline):
            report.skipped.append(f"{name}: stopped after {sub.elapsed():.0f} s; "
                                  "its findings so far are listed")
        except MemoryError:
            report.skipped.append(f"{name}: needs more memory than a scan may use")
        except RecursionError:
            report.skipped.append(f"{name}: nested too deep")
        except Cancelled:
            raise
        except Exception as exc:  # noqa: BLE001 - hostile input must not stop the others
            from core.watermark.model import excerpt

            report.skipped.append(excerpt(f"{name}: failed ({type(exc).__name__}: {exc})", 300))
    except Deadline:  # fired between the end of fn and the timer's end
        pass
    report.incomplete.append(name)
    return False
