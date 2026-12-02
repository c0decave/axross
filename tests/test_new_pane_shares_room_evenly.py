"""A pane added to a workspace shares the room evenly with the others
(the user: "when a new pane is added, the room is always shared evenly").
A pane used to take what Qt gave it, the others kept theirs."""

import pytest

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6 import sip  # noqa: E402
from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtWidgets import QApplication, QSplitter  # noqa: E402

APP = QApplication.instance() or QApplication([])



def pump(n: int = 6) -> None:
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


def widths(win) -> list[int]:
    root = win.current_workspace().root
    return [root.widget(i).width() for i in range(root.count()) if not root.widget(i).isHidden()]


def even(sizes: list[int], slack: int = 12) -> bool:
    return max(sizes) - min(sizes) <= slack


def test_happy_a_new_pane_shares_the_room_evenly(window):
    root = window.current_workspace().root
    # one pane made much wider by hand, as a user drags a divider
    sizes = root.sizes()
    if len(sizes) >= 2:
        root.setSizes([sum(sizes) - 120 * (len(sizes) - 1)] + [120] * (len(sizes) - 1))
        pump()
        assert not even(widths(window))
    before = root.count()
    window._add_local_pane()
    pump()
    assert root.count() == before + 1
    assert even(widths(window)), widths(window)


def test_happy_every_added_pane_evens_out_again(window):
    for _ in range(3):
        window._add_local_pane()
        pump()
        assert even(widths(window)), widths(window)


def test_happy_a_split_evens_out_the_whole_workspace(window):
    root = window.current_workspace().root
    window._split_pane(Qt.Orientation.Horizontal)
    pump(10)
    # every pane side by side the same width, nested splitters counted
    leaves = [p for p in window._panes if p.isVisible() and window.workspace_of(p) is window.current_workspace()]
    ws = [p.width() for p in leaves]
    assert even(ws, slack=16), ws
    assert isinstance(root, QSplitter)


def test_edge_a_restored_session_keeps_its_sizes(window):
    """Through the path main.py takes: the session saved at the quit, a new
    window built, restore_layout_on_start() before it is shown, then the
    event loop (UX release review, L9: the test never restored a session)."""
    from ui import main_window as MW

    root = window.current_workspace().root
    window._add_pane_to_splitter(root, MW.LocalFS())
    pump()
    total = sum(root.sizes())
    root.setSizes([int(total * 0.75), total - int(total * 0.75)])
    pump()
    saved = root.sizes()
    assert saved[0] / sum(saved) > 0.7, saved
    window._save_session()
    window.close()
    pump()

    again = MW.MainWindow()
    again._reconnect_timer.stop()
    try:
        assert again.restore_layout_on_start() is True
        # the size it gets on a screen as large as the saved one (restoreGeometry
        # keeps it within the offscreen test screen)
        again.resize(1500, 800)
        again.show()
        pump(20)
        got = again.current_workspace().root.sizes()
        assert len(got) == 2 and got[0] / sum(got) > 0.7, (saved, got)
    finally:
        again.close()
        again.deleteLater()
        pump()


def test_edge_a_pane_put_in_without_evening_keeps_the_sizes(window):
    from ui import main_window as MW

    splitter = window.current_workspace().root
    pane = window._add_pane_to_splitter(splitter, MW.LocalFS(), equalize=False)
    pump()
    count = splitter.count()
    total = sum(splitter.sizes())
    wanted = [total - 200 * (count - 1)] + [200] * (count - 1)
    splitter.setSizes(wanted)
    pump()
    got = splitter.sizes()
    # (not evened out: kept within the handles' few pixels)
    assert abs(got[0] - wanted[0]) <= 40 and got[0] > 2 * got[-1] and pane in window._panes, got
