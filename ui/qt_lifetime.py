"""``deleteLater()`` without the gap in which Python's cycle collector hollows
an object's slots.

``QObject.deleteLater()`` hands the object to C++ (PyQt transfers its
ownership) and Qt deletes it when control comes back to the event loop it
was called from - with ``processEvents()`` at the top level, or from inside
a nested loop, that can be much later. Meanwhile the Python side of the
object (its wrapper, its ``__dict__``, the lambdas and closures connected
to its signals and to its children's) may be unreferenced: a closed pane is
taken out of every list, a closed window dropped. PyQt makes those
callables visible to Python's cycle collector (the sender's wrapper visits
its connected slots), so a collection run in that gap *clears* them - a
lambda's closure and globals become NULL - while the C++ connections that
call them stay, because the C++ object is still alive. The next signal on
it calls into the emptied function and the process dies with SIGSEGV in
the lambda's first instruction (faulthandler: ``line ??? in <lambda>``).

Seen as a crash of the test suite: a MainWindow closed with
``deleteLater()`` at the top level, a gen-2 collection, and 1.5 s after the
window was made its "left changes" single-shot timer fired into its
cleared lambda (tests/test_qt_lifetime.py). In the application the same
gap opens for every pane, terminal and window closed with ``deleteLater()``.

:func:`keep_until_destroyed` closes it: a strong reference on the object
until Qt has destroyed it (its ``destroyed`` signal), so nothing of its
Python side is garbage while its C++ side can still emit. The classes that
are closed that way call it from their ``deleteLater``.
"""

from __future__ import annotations

import functools

#: Objects handed to deleteLater(), by id(), until Qt has destroyed them.
_PENDING: dict[int, object] = {}
#: Destroyed ones, let go on the next turn of the event loop (not inside
#: their own destructor, where their children are still being taken down).
_GRAVE: list = []
_sweep_armed = False


def keep_until_destroyed(obj) -> None:
    """Hold a strong reference on QObject *obj* until Qt destroys it."""
    from PyQt6 import sip

    if sip.isdeleted(obj):
        return
    key = id(obj)  # (unique while _PENDING holds it)
    if key in _PENDING:
        return
    _PENDING[key] = obj
    # A module function bound to a number: nothing in it refers back to
    # *obj*, so it is never part of the cycle it protects.
    obj.destroyed.connect(functools.partial(_destroyed, key))


def delete_later(obj) -> None:
    """``obj.deleteLater()`` with its Python side kept until it is deleted."""
    keep_until_destroyed(obj)
    obj.deleteLater()


def pending() -> int:
    """How many objects wait for Qt to delete them (tests)."""
    return len(_PENDING)


def is_kept(obj) -> bool:
    return _PENDING.get(id(obj)) is obj


def _destroyed(key: int, *_args) -> None:
    obj = _PENDING.pop(key, None)
    if obj is None:
        return
    _GRAVE.append(obj)
    _arm_sweep()


def _arm_sweep() -> None:
    global _sweep_armed
    if _sweep_armed:
        return
    try:
        from PyQt6.QtCore import QTimer

        QTimer.singleShot(0, _sweep)
        _sweep_armed = True
    except Exception:  # noqa: BLE001 - no application any more: let them go now
        _sweep()


def _sweep() -> None:
    global _sweep_armed
    _sweep_armed = False
    _GRAVE.clear()


__all__ = ["delete_later", "is_kept", "keep_until_destroyed", "pending"]
