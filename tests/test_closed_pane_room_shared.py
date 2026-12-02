"""When a pane is closed, the panes left in its workspace share the room
evenly again (the user: "if e.g. 3 panes exist and one of them is closed,
the room should be shared evenly again"). The neighbour used to take the
closed pane's room and the layout stayed lopsided."""

import pytest

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6 import sip  # noqa: E402
from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

APP = QApplication.instance() or QApplication([])


def pump(n: int = 8) -> None:
    for _ in range(n):
        QApplication.processEvents()


@pytest.fixture(autouse=True)
def own_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    from ui import main_window as MW

    monkeypatch.setattr(MW.MainWindow, "_SESSION_FILE", home / "session.json")
    return home


@pytest.fixture
def window():
    from ui.main_window import MainWindow

    win = MainWindow()
    win._reconnect_timer.stop()
    win.resize(1500, 800)
    win.show()
    pump()
    yield win
    if not sip.isdeleted(win):
        win.close()
        win.deleteLater()
        pump()


def leaf_widths(win) -> list[int]:
    ws = win.current_workspace()
    return [p.width() for p in win._panes if p.isVisible() and win.workspace_of(p) is ws]


def even(sizes: list[int], slack: int = 16) -> bool:
    return max(sizes) - min(sizes) <= slack


def three_panes(win):
    while len([p for p in win._panes if win.workspace_of(p) is win.current_workspace()]) < 3:
        win._add_local_pane()
        pump()
    root = win.current_workspace().root
    return root


def test_happy_closing_one_of_three_shares_the_room_evenly(window):
    root = three_panes(window)
    panes = [root.widget(i) for i in range(root.count())]
    # lopsided by hand, as a user drags the dividers
    total = sum(root.sizes())
    root.setSizes([total - 400, 200, 200])
    pump()
    window._close_pane(panes[2])  # the wide one and a narrow one are left
    pump()
    ws = leaf_widths(window)
    assert len(ws) == 2 and even(ws), ws


def test_happy_closing_a_middle_pane_evens_out_the_rest(window):
    root = three_panes(window)
    window._add_local_pane()
    pump()
    panes = [root.widget(i) for i in range(root.count())]
    window._close_pane(panes[1])
    pump()
    ws = leaf_widths(window)
    assert len(ws) == 3 and even(ws), ws


def test_happy_closing_a_nested_pane_evens_out_the_whole_workspace(window):
    window._split_pane(Qt.Orientation.Horizontal)
    pump(10)
    window._add_local_pane()
    pump()
    ws_before = [p for p in window._panes if window.workspace_of(p) is window.current_workspace()]
    nested = next(p for p in ws_before if p.parent() is not window.current_workspace().root)
    window._close_pane(nested)
    pump()
    ws = leaf_widths(window)
    assert len(ws) == len(ws_before) - 1 and even(ws), ws


def test_happy_closing_a_placeholder_evens_out_too(window):
    """Terminals and disconnected placeholders go through
    _remove_from_splitter, which evens out the same way."""
    root = three_panes(window)
    from ui.disconnected_pane import KIND_PANE

    ph = window._make_placeholder(root, KIND_PANE, "gone-profile")
    pump()
    total = sum(root.sizes())
    root.setSizes([total - 600, 200, 200, 200][: root.count()])
    pump()
    window._close_placeholder(ph)
    pump()
    ws = leaf_widths(window)
    assert len(ws) == 3 and even(ws), ws


def test_edge_the_spare_swap_keeps_its_sizes(window, monkeypatch):
    """The unused pane replaced by a fresh connection keeps the layout the
    user had: no evening out there (close with equalize=False)."""
    root = three_panes(window)
    panes = [root.widget(i) for i in range(root.count())]
    total = sum(root.sizes())
    wanted = [total - 400, 200, 200]
    root.setSizes(wanted)
    pump()
    calls = []
    monkeypatch.setattr(window, "_equalize_splitter", lambda s: calls.append(s))
    window._close_pane(panes[2], equalize=False)
    pump()
    assert calls == []
