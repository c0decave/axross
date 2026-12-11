"""Every layout change shares the room of its workspace evenly.

Reported: "equalize pane sizes is not yet always active, e.g. when a pane is
moved to another workspace." Each path that changed a layout evened it out
by a call of its own; sending a pane to another workspace (the workspace it
left and the one it came to) had none, and neither had detaching or
attaching a workspace window or a layout preset. Now one place does it for
every change (ui.layout_evener): these tests make the layout uneven first,
then take each path.

Where the sizes are set on purpose they stay: a restored session, the
unused pane a connection takes the place of.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6 import sip  # noqa: E402
from PyQt6.QtCore import QCoreApplication, QEvent, Qt  # noqa: E402
from PyQt6.QtWidgets import QApplication, QSplitter  # noqa: E402

APP = QApplication.instance() or QApplication([])
H, V = Qt.Orientation.Horizontal, Qt.Orientation.Vertical


def pump(seconds: float = 0.1) -> None:
    end = time.time() + seconds
    while time.time() < end:
        APP.processEvents()
        time.sleep(0.01)
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
    APP.processEvents()


@pytest.fixture
def home(monkeypatch):
    path = Path(tempfile.mkdtemp())
    monkeypatch.setenv("HOME", str(path))
    from ui import main_window as MW

    monkeypatch.setattr(MW.MainWindow, "_SESSION_FILE", path / "session.json")
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def window(home):
    from ui.main_window import MainWindow

    win = MainWindow()
    win._reconnect_timer.stop()
    win.resize(1500, 800)
    win.show()
    pump()
    yield win
    if not sip.isdeleted(win):
        win._close_detached_windows()
        win.close()
        win.deleteLater()
    pump(0.1)


def three(win):
    win._add_local_pane()
    win._add_local_pane()
    pump()
    return list(win._panes)


def skew(root: QSplitter) -> None:
    """Every splitter of *root*'s layout uneven, as a user drags dividers."""
    for sp in [root, *root.findChildren(QSplitter)]:
        if sp.count() > 1:
            sp.setSizes([1000] + [60] * (sp.count() - 1))
    pump()


def extents(root: QSplitter) -> list[int]:
    """The width (or height) of each pane along the root's axis - each
    child of the root weighted by what it holds, as Equalize does."""
    horizontal = root.orientation() == H
    out = []
    for i in range(root.count()):
        w = root.widget(i)
        if w.isHidden():
            continue
        out.append(w.width() if horizontal else w.height())
    return out


def even_by_weight(win, root: QSplitter, slack: int = 14) -> bool:
    """Each child of *root* has room in proportion to the panes it holds
    along the root's axis, and so on inside each child splitter."""
    orientation = root.orientation()
    kids = [root.widget(i) for i in range(root.count()) if not root.widget(i).isHidden()]
    if len(kids) > 1:
        weights = [win._pane_count_along(k, orientation) for k in kids]
        sizes = [k.width() if orientation == H else k.height() for k in kids]
        unit = [s / w for s, w in zip(sizes, weights)]
        if max(unit) - min(unit) > slack:
            return False
    return all(even_by_weight(win, k, slack) for k in kids if isinstance(k, QSplitter))


def assert_even(win, root) -> None:
    assert even_by_weight(win, root), extents(root)


# -- moving panes ----------------------------------------------------------------------------


def test_happy_sending_a_pane_to_another_workspace_evens_out_both(window):
    a, b, c = three(window)
    ws1 = window.current_workspace()
    ws2 = window.new_workspace()  # one local pane of its own
    window._add_local_pane()
    window.switch_workspace(ws1)
    pump()
    skew(ws1.root)
    window.switch_workspace(ws2)
    skew(ws2.root)
    window.switch_workspace(ws1)
    pump()
    window.move_pane_to_workspace(c, ws2)
    pump(0.2)
    assert window.workspace_of(c) is ws2
    assert_even(window, ws2.root)  # the one it came to
    window.switch_workspace(ws1)
    pump(0.2)
    assert_even(window, ws1.root)  # the one it left


def test_happy_sending_a_pane_to_a_new_workspace_evens_out_the_one_left(window):
    a, b, c = three(window)
    ws1 = window.current_workspace()
    skew(ws1.root)
    window.move_active_pane_to_new_workspace(c)
    window.switch_workspace(ws1)
    pump(0.2)
    assert_even(window, ws1.root)


def test_happy_dropping_a_pane_beside_another_evens_out_the_workspace(window):
    a, b, c = three(window)
    root = window.current_workspace().root
    skew(root)
    window._on_pane_drop(str(id(c)), a, "bottom")
    pump(0.2)
    assert c.parent() is a.parent() and a.parent() is not root
    assert_even(window, root)


def test_happy_a_change_inside_a_nested_splitter_evens_out_the_workspace(window, home):
    """A terminal opened beside a pane of a nested splitter changes only
    that splitter - the root sees no child come or go."""
    a, b, c = three(window)
    root = window.current_workspace().root
    window._on_pane_drop(str(id(c)), a, "bottom")  # root[V[a, c], b]
    pump(0.2)
    skew(root)
    window._open_terminal_pane_at(c, str(home))  # V[a, H[c, term]]
    pump(0.2)
    assert_even(window, root)


def test_happy_dropping_a_pane_of_another_workspace_evens_out_both(window):
    a, b, c = three(window)
    ws1 = window.current_workspace()
    ws2 = window.new_workspace()
    window._add_local_pane()
    d, e = window._widgets_of(ws2)[0]
    window.switch_workspace(ws1)
    skew(ws1.root)
    window._on_pane_drop(str(id(e)), a, "right")  # dragged in from ws2's tab
    pump(0.2)
    assert_even(window, ws1.root)
    window.switch_workspace(ws2)
    pump(0.2)
    assert_even(window, ws2.root)


# -- terminals -------------------------------------------------------------------------------


def test_happy_open_terminal_evens_out_the_workspace(window, home):
    a, b, c = three(window)
    root = window.current_workspace().root
    skew(root)
    window._open_terminal_pane_at(b, str(home))
    pump(0.2)
    assert_even(window, root)


def test_happy_new_shell_local_evens_out_the_workspace(window, home):
    from ui import shell_hosts

    a, b, c = three(window)
    root = window.current_workspace().root
    first = window._open_terminal_pane_at(a, str(home))
    pump(0.1)
    skew(root)
    shell_hosts.open_local(window, first)  # New Shell ▾ > Local Shell
    pump(0.2)
    assert_even(window, root)


def test_happy_add_terminal_pane_evens_out_the_workspace(window):
    three(window)
    root = window.current_workspace().root
    skew(root)
    window.add_terminal_pane()
    pump(0.2)
    assert_even(window, root)


def test_happy_closing_a_terminal_evens_out_the_workspace(window, home):
    a, b, c = three(window)
    root = window.current_workspace().root
    term = window._open_terminal_pane_at(b, str(home))
    pump(0.1)
    skew(root)
    window._close_terminal_pane(term)
    pump(0.2)
    assert_even(window, root)


# -- closing, splitting ----------------------------------------------------------------------


def test_happy_closing_a_pane_evens_out_the_workspace(window):
    a, b, c = three(window)
    root = window.current_workspace().root
    window._add_local_pane()
    pump()
    skew(root)
    window._close_pane(b)
    pump(0.2)
    assert_even(window, root)


def test_happy_a_split_evens_out_the_whole_workspace(window):
    a, b, c = three(window)
    root = window.current_workspace().root
    skew(root)
    window._set_active_pane(b)
    window._split_pane(V)
    pump(0.2)
    assert_even(window, root)


# -- workspace windows, presets ------------------------------------------------------------


def proportions(root: QSplitter) -> list[float]:
    sizes = root.sizes()
    return [x / sum(sizes) for x in sizes]


def test_happy_detaching_and_attaching_a_workspace_keeps_the_users_proportions(window):
    """No pane comes or goes: Qt scales the splitters to the window's size
    and the proportions the user made stay (review F4)."""
    three(window)
    ws1 = window.current_workspace()
    ws2 = window.new_workspace()
    window._add_local_pane()
    pump()
    root = ws2.root
    total = sum(root.sizes())
    root.setSizes([int(total * 0.7), total - int(total * 0.7)])
    pump()
    before = proportions(root)
    assert before[0] > 0.6
    win2 = window.detach_workspace(ws2)
    assert win2 is not None
    pump(0.3)
    assert all(abs(x - y) < 0.06 for x, y in zip(before, proportions(root))), \
        (before, proportions(root))
    win2.close()  # back as a tab
    pump(0.3)
    window.switch_workspace(ws2)
    pump(0.1)
    assert all(abs(x - y) < 0.06 for x, y in zip(before, proportions(root))), \
        (before, proportions(root))
    assert ws1 in window.workspaces()


@pytest.mark.parametrize("name", ["dual", "dev-shells", "triage"])
def test_happy_a_layout_preset_evens_out(window, name):
    """dev-shells and triage came out 635 | 532 and 360 | 243."""
    window.apply_layout_preset(name)
    pump(0.3)
    assert_even(window, window.current_workspace().root)


# -- a placeholder replaced by its pane -------------------------------------------------------


def test_happy_a_reconnected_placeholder_evens_out_the_workspace(window):
    from core.local_fs import LocalFS
    from ui.disconnected_pane import KIND_PANE

    a, b, c = three(window)
    root = window.current_workspace().root
    holder = window._make_placeholder(root, KIND_PANE, "srv", "/")
    pump()
    skew(root)
    pane = window._add_pane_to_splitter(root, LocalFS())  # what Quick Connect does
    window._land_reconnected_pane(holder, pane)
    pump(0.2)
    assert_even(window, root)


# -- the sizes set on purpose ------------------------------------------------------------------


def test_edge_a_restored_session_keeps_its_saved_sizes(window, home):
    a, b, c = three(window)
    root = window.current_workspace().root
    window.add_terminal_pane()  # (a restored terminal is added as it is)
    pump(0.2)
    skew(root)
    saved = root.sizes()
    data = {"workspaces": window._serialize_workspaces(), "window": {}}
    window._apply_session(data, connect_remote=False)
    pump(0.3)
    sizes = window.current_workspace().root.sizes()
    assert max(saved) - min(saved) > 100, saved  # (skewed indeed)
    assert max(sizes) - min(sizes) > 100, (saved, sizes)


def test_edge_a_restored_remote_pane_that_connects_keeps_the_saved_sizes(window):
    from types import SimpleNamespace

    from core.local_fs import LocalFS
    from ui.disconnected_pane import KIND_PANE

    a, b = three(window)[:2]
    root = window.current_workspace().root
    holder = window._make_placeholder(root, KIND_PANE, "srv", "")
    pump()
    skew(root)
    before = root.sizes()
    window._restore_place(holder, SimpleNamespace(name="srv"), LocalFS(), "", "")
    pump(0.2)
    after = root.sizes()
    assert max(before) - min(before) > 100, before  # (skewed indeed)
    assert all(abs(x - y) <= 2 for x, y in zip(before, after)), (before, after)


def test_edge_inside_keep_sizes_nothing_is_evened_out(window):
    three(window)
    root = window.current_workspace().root
    skew(root)
    with window._keeping_sizes():
        window._add_pane_to_splitter(root, window._panes[0].backend.__class__(),
                                     equalize=False)
    pump(0.2)
    sizes = root.sizes()
    assert max(sizes) - min(sizes) > 100, sizes


def test_edge_a_close_whose_caller_sets_the_sizes_evens_nothing_out(window):
    """The unused pane a connection takes the place of is closed with
    equalize=False: the sizes the caller gives stay."""
    a, b, c = three(window)
    root = window.current_workspace().root
    window._add_local_pane()
    pump()
    skew(root)
    window._close_pane(window._panes[-1], equalize=False)
    pump(0.2)
    sizes = root.sizes()
    assert max(sizes) - min(sizes) > 100, sizes


# -- children that are no panes (review F5) ------------------------------------------------------


def test_sad_a_menu_parented_to_a_splitter_evens_nothing_out(window):
    """A child of the splitter that it does not lay out (a menu, a popup):
    PyQt hands it out as a plain QWidget at ChildAdded."""
    from PyQt6.QtWidgets import QMenu

    three(window)
    root = window.current_workspace().root
    skew(root)
    before = root.sizes()
    menu = QMenu(root)
    pump(0.2)
    menu.deleteLater()
    pump(0.2)
    assert root.sizes() == before


def test_sad_a_real_non_opaque_divider_drag_evens_nothing_out(window):
    from PyQt6.QtCore import QPoint
    from PyQt6.QtTest import QTest

    three(window)
    root = window.current_workspace().root
    root.setOpaqueResize(False)
    skew(root)
    handle = root.handle(1)
    mid = QPoint(handle.width() // 2, handle.height() // 2)
    QTest.mousePress(handle, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, mid)
    QTest.mouseMove(handle, mid + QPoint(-40, 0))
    pump(0.2)  # mid-drag: the rubber band is there
    assert max(root.sizes()) - min(root.sizes()) > 100, root.sizes()
    QTest.mouseRelease(handle, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
                       mid + QPoint(-40, 0))
    pump(0.2)
    assert max(root.sizes()) - min(root.sizes()) > 100, root.sizes()


# -- once the user dragged a divider -----------------------------------------------------------


def drag_divider(root: QSplitter, sizes: list[int]) -> None:
    """A real drag of the first divider (QTest on the splitter's handle, as
    a hand on the mouse does it) until the first pane is *sizes[0]* wide."""
    from PyQt6.QtCore import QPoint
    from PyQt6.QtTest import QTest

    assert root.orientation() == H
    root.setOpaqueResize(True)
    handle = root.handle(1)
    grip = QPoint(handle.width() // 2, handle.height() // 2)
    moved = []
    root.splitterMoved.connect(lambda pos, index: moved.append(pos))
    QTest.mousePress(handle, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, grip)
    start = handle.mapToGlobal(grip)
    shift = sizes[0] - root.sizes()[0]
    # (the handle moves along: each point is given where it is now)
    for step in range(1, 9):
        QTest.mouseMove(handle, handle.mapFromGlobal(start + QPoint(shift * step // 8, 0)))
        APP.processEvents()
    QTest.mouseRelease(handle, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
                       handle.mapFromGlobal(start + QPoint(shift, 0)))
    pump()
    assert moved, "the drag moved no divider"
    assert abs(root.sizes()[0] - sizes[0]) < 40, (root.sizes(), sizes)


def test_happy_after_a_drag_a_new_pane_gets_its_share_the_others_keep_proportions(window):
    a, b = window._panes[0], None
    window._add_local_pane()
    pump()
    a, b = window._panes
    root = window.current_workspace().root
    total = sum(root.sizes())
    drag_divider(root, [int(total * 0.62), total - int(total * 0.62)])  # (both above 220 px)
    ratio = root.sizes()[0] / root.sizes()[1]
    window._add_local_pane()
    pump(0.3)
    sizes = root.sizes()
    assert len(sizes) == 3
    assert abs(sizes[2] - sum(sizes) / 3) < 20, sizes  # its even share
    assert abs(sizes[0] / sizes[1] - ratio) < 0.25, (ratio, sizes)  # the user's proportion


def test_happy_after_a_drag_a_split_keeps_the_other_panes_sizes(window):
    window._add_local_pane()
    pump()
    a, b = window._panes
    root = window.current_workspace().root
    total = sum(root.sizes())
    drag_divider(root, [int(total * 0.7), total - int(total * 0.7)])
    before = root.sizes()
    window._set_active_pane(b)
    window._split_pane(Qt.Orientation.Vertical)
    pump(0.3)
    after = root.sizes()
    assert all(abs(x - y) <= 4 for x, y in zip(before, after)), (before, after)
    inner = b.parent()
    assert isinstance(inner, QSplitter) and inner is not root
    assert abs(inner.sizes()[0] - inner.sizes()[1]) <= 12, inner.sizes()


def test_happy_equalize_pane_sizes_evens_all_and_the_next_change_too(window):
    window._add_local_pane()
    pump()
    root = window.current_workspace().root
    total = sum(root.sizes())
    drag_divider(root, [int(total * 0.75), total - int(total * 0.75)])
    window._equalize_pane_sizes()  # Ctrl+Shift+E
    pump()
    assert_even(window, root)
    skew(root)  # (by code: no drag)
    window._add_local_pane()
    pump(0.3)
    assert_even(window, root)


def test_edge_without_a_drag_the_whole_workspace_is_evened_out(window):
    a, b, c = three(window)
    root = window.current_workspace().root
    skew(root)  # setSizes only - no splitterMoved
    window._add_local_pane()
    pump(0.3)
    assert_even(window, root)


def test_happy_dragged_dividers_stay_after_a_restart(window):
    """The 'dragged by hand' state is part of the session: the first pane
    added after a restart rebalances only its splitter (review N6)."""
    window._add_local_pane()
    pump()
    root = window.current_workspace().root
    total = sum(root.sizes())
    drag_divider(root, [int(total * 0.62), total - int(total * 0.62)])
    data = {"workspaces": window._serialize_workspaces(), "window": {}}
    assert data["workspaces"][0].get("sized_by_hand") is True
    window._apply_session(data, connect_remote=False)
    pump(0.3)
    root = window.current_workspace().root
    assert window._layout_evener.user_sized(root)
    ratio = root.sizes()[0] / root.sizes()[1]
    window._add_local_pane()
    pump(0.3)
    sizes = root.sizes()
    assert abs(sizes[0] / sizes[1] - ratio) < 0.25, (ratio, sizes)


def test_edge_a_session_without_dragged_dividers_evens_whole(window):
    window._add_local_pane()
    pump()
    data = {"workspaces": window._serialize_workspaces(), "window": {}}
    assert "sized_by_hand" not in data["workspaces"][0]
    data["workspaces"][0]["sized_by_hand"] = "yes"  # a hand edit: not True
    window._apply_session(data, connect_remote=False)
    pump(0.3)
    assert not window._layout_evener.user_sized(window.current_workspace().root)


def test_happy_a_preset_after_a_drag_is_evened_out_whole(window):
    window._add_local_pane()
    pump()
    root = window.current_workspace().root
    total = sum(root.sizes())
    drag_divider(root, [int(total * 0.62), total - int(total * 0.62)])
    window.apply_layout_preset("triage")
    pump(0.3)
    assert_even(window, window.current_workspace().root)
