"""A cap on the drawing children running at once (font previews, rich
text pages): each may take its CPU seconds and its address space, and
ten windows ran ten of them (release review 0.15.186, N3-L1, N4-L6).

:meth:`ChildSlots.acquire` waits for a slot and gives up as soon as
*cancelled()* says so - a page drawn anew for a newer width, a closed
window: the newest request takes the slot the stale ones leave.
"""

from __future__ import annotations

import threading
from collections.abc import Callable

#: How often a waiting request asks whether it is still wanted (s).
ASK_EVERY = 0.1


class ChildSlots:
    def __init__(self, count: int) -> None:
        self.count = count
        self._slots = threading.BoundedSemaphore(count)

    def acquire(self, cancelled: Callable[[], bool] | None = None) -> bool:
        """A slot (True), or False once *cancelled()* is true (no slot held)."""
        while not self._slots.acquire(timeout=ASK_EVERY):
            if cancelled is not None and cancelled():
                return False
        return True

    def release(self) -> None:
        self._slots.release()


__all__ = ["ChildSlots"]
