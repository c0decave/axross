"""The search of the Android Device window's Logcat tab, without a frozen
window (release review 0.15.186, H3).

The lines come from the phone: any app can log text that makes a
reasonable-looking regular expression backtrack for seconds or hours -
``(\\w+\\s?)+:$`` on a line with a run of word characters blocked the GUI
for 9.9 s - and Python's ``re`` cannot be interrupted (it keeps the GIL,
so a thread does not help either). So:

* **plain text** is matched with ``str.find`` (no regular expression at
  all), once per render, the hits' places kept for the marks;
* a **regular expression** runs in a killable child process
  (core.regex_worker) on a worker thread with a time budget
  (:data:`BUDGET_S`): past it the child is killed and the tab says the
  pattern is too complex for the log. A regex hit marks its whole line
  (the child answers line numbers - finding the places would mean running
  the pattern in this process again);
* typing is debounced (:data:`DEBOUNCE_MS`), the view's text is set only
  when the lines shown changed, and the marks are laid out for the lines
  around the visible ones only (:data:`MARK_WINDOW`), again when the view
  scrolls.
"""

from __future__ import annotations

import logging
import re
import threading
from dataclasses import dataclass, field

from PyQt6.QtCore import QObject, pyqtSignal

log = logging.getLogger(__name__)

#: Milliseconds the search waits after the last keystroke.
DEBOUNCE_MS = 200
#: Seconds a regular expression may take over the lines read.
BUDGET_S = 1.5
#: Lines above and below the visible ones whose hits are marked, and the
#: most marks laid out (a log of 1000-character lines with a hit every few
#: characters laid out tens of thousands).
MARK_WINDOW = 30
MAX_MARKS = 600
#: The characters str.splitlines() breaks a line at (the child splits the
#: text so): turned into blanks inside a line, so line numbers stay true.
_BREAKS = {ord(c): " " for c in "\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"}


@dataclass
class Result:
    """Which lines match the search *key* (text, regex, case) on a version
    of the lines; :meth:`places` the hits' places in a line (plain text:
    found when asked - only the lines marked or gone to are looked at),
    ``error`` why there is no answer (an invalid or too slow regular
    expression, a search that failed)."""

    key: tuple
    version: int
    matched: list[int] = field(default_factory=list)
    error: str = ""
    too_slow: bool = False
    failed: bool = False  # the search itself failed (no word on the pattern)
    lines: list[str] | None = field(default=None, repr=False)  # plain text: the lines searched
    _places: dict = field(default_factory=dict, repr=False)

    @property
    def whole_lines(self) -> bool:
        return self.lines is None

    def places(self, n: int, limit: int = 64) -> list[tuple[int, int]]:
        """The places of the plain text in line *n* (at most *limit*)."""
        if self.lines is None or not 0 <= n < len(self.lines):
            return []
        found = self._places.get(n)
        if found is None:
            text, _regex, case = self.key
            needle = text if case else text.casefold()
            line = self.lines[n]
            hay = line if case else line.casefold()
            found = []
            if len(hay) == len(line):  # casefold kept the places (no ß -> ss)
                at = hay.find(needle)
                while at >= 0 and len(found) < limit:
                    found.append((at, at + len(needle)))
                    at = hay.find(needle, at + len(needle))
            self._places[n] = found
        return found


def plain_search(lines: list[str], text: str, case: bool, key: tuple, version: int) -> Result:
    """The lines that hold *text* (``in``: no regular expression at all);
    the places are found when they are marked."""
    needle = text if case else text.casefold()
    if case:
        matched = [n for n, line in enumerate(lines) if needle in line]
    else:
        matched = [n for n, line in enumerate(lines) if needle in line.casefold()]
    return Result(key, version, matched, lines=lines)


_LEADING_FLAGS = re.compile(r"\(\?([aiLmsux]+)\)")


def ignoring_case(pattern: str) -> str:
    """*pattern* with the IGNORECASE flag, its meaning otherwise kept: the
    flag goes into the pattern's own leading flag group, or a new one in
    front - wrapping it in ``(?i:...)`` let ``zzz)|(.`` match everything
    and refused ``(?m)…``."""
    match = _LEADING_FLAGS.match(pattern)
    if match is None:
        return "(?i)" + pattern
    flags = match.group(1)
    return pattern if "i" in flags else f"(?{flags}i)" + pattern[match.end():]


class RegexSearch(QObject):
    """A regular expression over the lines, in a killable child process on
    a worker thread; one at a time - a search asked for meanwhile waits and
    only the newest runs. :attr:`finished` carries the :class:`Result`."""

    finished = pyqtSignal(object)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        from core.thread_relay import GuiCall

        self._deliver = GuiCall(self._delivered)
        self._lock = threading.Lock()
        self._running = False
        self._pending = None
        self._matcher = None
        self._matcher_key = None
        self._cancel = threading.Event()
        self._matcher_lock = threading.Lock()
        self._too_slow: set[tuple[str, bool]] = set()

    @property
    def running(self) -> bool:
        return self._running

    def start(self, lines: list[str], pattern: str, case: bool, key: tuple, version: int) -> None:
        job = (list(lines), pattern, case, key, version)
        with self._lock:
            if self._running:
                self._pending = job
                return
            self._running = True
        threading.Thread(target=self._run, args=(job,), name="logcat-regex", daemon=True).start()

    def _run(self, job) -> None:
        while job is not None:
            result = self._match(*job)
            with self._lock:
                job, self._pending = self._pending, None
                if job is None:
                    self._running = False
            if job is None:
                self._deliver(result)
        if self._cancel.is_set():
            # stop() came while this search answered: it saw a search still
            # running and left the child to it - ended here, not left idle.
            self._close_matcher()

    def _match(self, lines, pattern, case, key, version) -> Result:
        from core import regex_worker as RW

        source = pattern if case else ignoring_case(pattern)
        text = "\n".join(line.translate(_BREAKS) for line in lines)
        for attempt in range(2):
            try:
                if self._matcher is None or self._matcher_key != source:
                    self._close_matcher()
                    self._matcher = RW.RegexMatcher(source, seconds_per_text=BUDGET_S,
                                                    is_cancelled=self._cancel.is_set)
                    self._matcher_key = source
                numbers = self._matcher.matching_lines(text, max(1, len(lines)))
            except ValueError as exc:
                self._close_matcher()
                return Result(key, version, error=str(exc) or "not a regular expression")
            except RW.RegexTimeout:
                self._close_matcher()
                with self._lock:
                    self._too_slow.add((pattern, case))
                return Result(key, version, error="too slow", too_slow=True)
            except RW.RegexCancelled as exc:
                self._close_matcher()
                return Result(key, version, error=str(exc), failed=True)
            except OSError as exc:
                # The child is gone (killed, crashed): once more with a new one.
                self._close_matcher()
                if attempt:
                    return Result(key, version, error=str(exc), failed=True)
                continue
            return Result(key, version, [n - 1 for n in numbers if 0 < n <= len(lines)])
        return Result(key, version, error="the search failed", failed=True)

    def known_too_slow(self, pattern: str, case: bool) -> bool:
        """Whether *pattern* ran past the budget on these lines once (it is
        not tried again on every Follow tick)."""
        with self._lock:
            return (pattern, case) in self._too_slow

    def _close_matcher(self) -> None:
        with self._matcher_lock:
            matcher, self._matcher, self._matcher_key = self._matcher, None, None
        if matcher is not None:
            try:
                matcher.close()
            except Exception:  # noqa: BLE001 - the child is gone either way
                log.debug("logcat regex: closing the matcher failed", exc_info=True)

    def _delivered(self, result: Result) -> None:
        self.finished.emit(result)

    def stop(self) -> None:
        """End the child (the tab goes away)."""
        self._cancel.set()
        with self._lock:
            self._pending = None
        if not self._running:
            self._close_matcher()


__all__ = ["BUDGET_S", "DEBOUNCE_MS", "MARK_WINDOW", "RegexSearch", "Result", "plain_search"]
