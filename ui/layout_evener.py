"""Every layout change shares the room of a workspace evenly again.

A pane added, closed, split, dropped beside another, sent to another
workspace (the workspace it leaves and the one it comes to), a terminal
opened (Open Terminal, New Shell ▾, a remote shell), a placeholder that
became its pane, an extension panel moved, a layout preset: each was
evened out by a call of its own, and the paths without one - sending a pane
to another workspace among them - kept the sizes Qt gave (the user: "equalize
pane sizes is not always active, e.g. when a pane is moved to another
workspace").

Now it is one place: :class:`LayoutEvener` watches the splitters of every
workspace (the roots and each splitter nested in them, as they come). When
one of them gains or loses a child it looks on the next event-loop pass
whether the panes it lays out really changed - a splitter's handles, the
rubber band of a drag that resizes on release, a menu parented to it are
children too, and PyQt hands each out as a plain QWidget while it is being
made, so the child's type cannot tell - and evens out that workspace, once
per workspace however many changes came together.

Once the user has dragged a divider in a workspace, a change there evens
out only the splitter that changed: a new pane gets its even share of it,
the others keep their proportions among themselves; **Equalize Pane Sizes**
evens out the whole workspace again (:meth:`LayoutEvener.forget_user_sizes`).
Detaching or attaching a workspace window changes no pane: Qt scales its
splitters to the new size and the proportions stay.

Where sizes are set on purpose, :meth:`LayoutEvener.keep_sizes` holds it: a
restored session (the sizes the user had), the unused pane a connection
takes the place of, a placeholder of a restored session that connected.
A layout preset is evened out whole (``force``).
"""

from __future__ import annotations

import contextlib
import logging

from PyQt6 import sip
from PyQt6.QtCore import QEvent, QObject, QTimer
from PyQt6.QtWidgets import QSplitter, QWidget

log = logging.getLogger(__name__)


def _key(obj) -> int:
    """A Qt object's identity: its C++ address (PyQt may hand out another
    Python wrapper for the same object)."""
    return sip.unwrapinstance(obj)


def _contents(splitter: QSplitter) -> tuple:
    """The panes and splitters *splitter* lays out - not its handles, not
    any other child."""
    return tuple(_key(splitter.widget(i)) for i in range(splitter.count()))


class LayoutEvener(QObject):
    """Evens out a workspace after its splitters gained or lost a pane.

    *owner* is the main window: ``_equalize_splitter(root)`` sizes a
    workspace, ``_is_workspace_root(splitter)`` tells a workspace's root,
    ``_pane_count_along(widget, orientation)`` weighs a child."""

    def __init__(self, owner) -> None:
        super().__init__(owner)
        self._owner = owner
        self._held = 0
        #: (splitter, even it) in the order the changes came
        self._pending: list = []
        #: workspace roots to even out whole (a layout preset)
        self._forced: list = []
        #: splitter -> the panes it laid out when last looked at
        self._seen: dict[int, tuple] = {}
        #: roots whose dividers the user dragged since the last even
        self._user_sized: set[int] = set()
        self._watched: set[int] = set()
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(0)
        self._timer.timeout.connect(self._run)

    # -- watching ----------------------------------------------------------------

    def watch(self, splitter: QSplitter) -> None:
        """Watch *splitter* and every splitter inside it (idempotent). A
        splitter made with a splitter as its parent - ``QSplitter(parent)`` -
        is a plain QWidget at its ChildAdded and is found on the next pass
        (_run) instead; no caller makes one that way today."""
        if sip.isdeleted(splitter):
            return
        for sp in (splitter, *splitter.findChildren(QSplitter)):
            key = _key(sp)
            if key in self._watched:
                continue
            self._watched.add(key)
            self._seen.setdefault(key, _contents(sp))
            sp.installEventFilter(self)
            sp.splitterMoved.connect(lambda _pos, _index, s=sp: self._user_moved(s))
            sp.destroyed.connect(lambda _obj=None, k=key: self._forget(k))

    def _forget(self, key: int) -> None:
        self._watched.discard(key)
        self._seen.pop(key, None)
        self._user_sized.discard(key)

    def eventFilter(self, obj, event) -> bool:  # noqa: N802 - Qt override
        kind = event.type()
        if kind not in (QEvent.Type.ChildAdded, QEvent.Type.ChildRemoved):
            return False
        try:
            child = event.child()
            if not isinstance(child, QWidget) or not isinstance(obj, QSplitter):
                return False
            if kind == QEvent.Type.ChildAdded and isinstance(child, QSplitter):
                self.watch(child)  # a split or a drop nests one
            # Whether a pane really came or went is decided on the next pass.
            self._note(obj, even=not self._held)
        except RuntimeError:  # an object in its teardown
            pass
        return False

    # -- the user's own sizes ----------------------------------------------------

    @staticmethod
    def _root_of(splitter):
        root = splitter
        while isinstance(root.parent(), QSplitter):
            root = root.parent()
        return root

    def _user_moved(self, splitter) -> None:
        if not sip.isdeleted(splitter):
            self._user_sized.add(_key(self._root_of(splitter)))

    def user_sized(self, root) -> bool:
        return not sip.isdeleted(root) and _key(root) in self._user_sized

    def mark_user_sized(self, root) -> None:
        """A restored workspace whose dividers the user had dragged."""
        if not sip.isdeleted(root):
            self._user_sized.add(_key(root))

    def forget_user_sizes(self, root) -> None:
        """Equalize Pane Sizes: the next change evens out the whole workspace."""
        if not sip.isdeleted(root):
            self._user_sized.discard(_key(root))

    # -- evening out -------------------------------------------------------------

    @contextlib.contextmanager
    def keep_sizes(self):
        """Changes made inside set their sizes themselves: none is evened out."""
        self._held += 1
        try:
            yield
        finally:
            self._held -= 1

    @property
    def holding(self) -> bool:
        return self._held > 0

    def mark(self) -> int:
        """Where the pending changes stand now, for :meth:`drop_since`."""
        return len(self._pending)

    def drop_since(self, mark: int) -> None:
        """Even out none of the changes since *mark* (a close whose caller
        sets the sizes itself) - as :meth:`keep_sizes` around them would."""
        self._pending[mark:] = [(sp, False) for sp, _even in self._pending[mark:]]

    def schedule(self, splitter: QSplitter, *, force: bool = False) -> None:
        """Even out the workspace *splitter* belongs to on the next pass if a
        pane of it came or went - with *force* (a layout preset) whatever
        changed. Its outermost splitter is found then: a split may nest it
        meanwhile."""
        if self._held or sip.isdeleted(splitter):
            return
        if force:
            self._forced.append(splitter)
        self._note(splitter, even=True)

    def _note(self, splitter, *, even: bool) -> None:
        self._pending.append((splitter, even))
        self._timer.start()

    def _run(self) -> None:
        pending, self._pending = self._pending, []
        forced, self._forced = self._forced, []
        owner = self._owner
        changed: list = []  # (root, splitter, before, now)
        for splitter, even in pending:
            if sip.isdeleted(splitter):
                continue
            self.watch(splitter)  # (and a nested one made with it as its parent)
            key = _key(splitter)
            now = _contents(splitter)
            before = self._seen.get(key)
            self._seen[key] = now
            if not even or now == before:
                continue  # (a handle, a rubber band, a menu - or a kept size)
            changed.append((self._root_of(splitter), splitter, before, now))
        roots: list = []

        def even_whole(root) -> None:
            if not any(r is root for r in roots):
                roots.append(root)
                owner._equalize_splitter(root)

        for splitter in forced:  # a preset: a new root, evened out whole
            if not sip.isdeleted(splitter) and owner._is_workspace_root(self._root_of(splitter)):
                even_whole(self._root_of(splitter))
        for root, splitter, before, now in changed:
            if not owner._is_workspace_root(root):
                continue  # (a layout being built, or one already taken away)
            try:
                if self.user_sized(root):
                    self._rebalance(splitter, before, now)
                else:
                    even_whole(root)
            except RuntimeError:  # deleted during the pass
                log.debug("Even layout: a splitter went during the pass", exc_info=True)

    def _rebalance(self, splitter: QSplitter, before: tuple | None, now: tuple) -> None:
        """In a workspace the user sized by hand: only *splitter* changes.
        A new child gets its even share (weighed by the panes it holds), the
        others keep their proportions among themselves; a child taken out
        leaves its room to the others as Qt gives it."""
        sizes = splitter.sizes()
        total = sum(sizes)
        if len(now) < 2 or total <= 0:
            return
        old = set(before or ())
        new = [i for i, key in enumerate(now) if key not in old]
        if not new or (before and len(before) == len(now)):
            return  # (taken out, or one put in another's place: a split keeps its slot)
        orientation = splitter.orientation()
        weights = [self._owner._pane_count_along(splitter.widget(i), orientation)
                   for i in range(splitter.count())]
        unit = total / max(1, sum(weights))
        target = [0] * len(now)
        for i in new:
            target[i] = int(unit * weights[i])
        rest = total - sum(target)
        kept = [i for i in range(len(now)) if i not in new]
        kept_total = sum(sizes[i] for i in kept)
        for i in kept:
            if kept_total > 0:
                target[i] = int(rest * sizes[i] / kept_total)
            else:
                target[i] = rest // len(kept)
        splitter.setSizes(target)
