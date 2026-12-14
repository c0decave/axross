"""The info card: resting the mouse on an entry shows what it is.

User: *„wenn man 2s lang über einer datei bleibt oder hovered soll ein
kleines info fenster aufgehen, name, erstellt/modified/size/perms"*. After
the delay of Edit > Settings… > General > Info card (2 s by default) a card
beside the pointer names the entry with its icon, kind (link → target),
size, modified and created time, permissions (rwx and octal), owner and
group - in the details table, the thumbnails and an archive's tree; not in
terminal panes. The card never freezes the window (what the listing lacks
is read off the GUI thread, a late answer for another entry is dropped),
never takes the focus, closes at every interruption and stays on screen.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QEvent, QPoint, QPointF, QRect, QSize, Qt  # noqa: E402
from PyQt6.QtGui import QKeyEvent, QMouseEvent, QWheelEvent  # noqa: E402
from PyQt6.QtWidgets import QApplication, QWidget  # noqa: E402

from core import hover_info as HI  # noqa: E402
from core import open_limits as OL  # noqa: E402

APP = QApplication.instance() or QApplication([])

#: The card's delay in these tests (ms): short, the waits stay short too.
DELAY = 150


@pytest.fixture(autouse=True)
def settings(tmp_path, monkeypatch):
    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    HI.forget_cached()
    yield tmp_path / "settings.json"
    HI.forget_cached()


@pytest.fixture
def fast(monkeypatch):
    """The card on, after DELAY ms."""
    monkeypatch.setattr(HI, "cached", lambda: (True, DELAY))


def pump(seconds: float) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        time.sleep(0.005)


def wait_for(condition, seconds: float = 3.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if condition():
            return True
        time.sleep(0.005)
    return condition()


@pytest.fixture
def folder(tmp_path):
    root = tmp_path / "files"
    root.mkdir()
    (root / "report.txt").write_bytes(b"x" * 2048)
    (root / "photos").mkdir()
    (root / "link").symlink_to("report.txt")
    os.chmod(root / "report.txt", 0o640)
    for n in range(40):
        (root / f"z{n:02}.dat").write_bytes(b"z")
    return root


def _pane(path, backend=None):
    from core.local_fs import LocalFS
    from ui.file_pane import FilePaneWidget

    pane = FilePaneWidget(backend or LocalFS())
    pane.resize(700, 420)
    pane.show()
    pane.activateWindow()  # (the card opens in the window the user works in)
    pane.navigate(str(path))
    APP.processEvents()
    return pane


@pytest.fixture
def pane(folder):
    pane = _pane(folder)
    yield pane
    pane.shutdown()
    pane.deleteLater()
    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)


def _index(pane, name: str, col: int = 0):
    proxy = pane._proxy
    for r in range(proxy.rowCount()):
        if proxy.data(proxy.index(r, 0)) == name:
            return proxy.index(r, col)
    raise AssertionError(f"{name!r} not listed")


def _move(view, pos: QPoint, buttons=Qt.MouseButton.NoButton) -> None:
    viewport = view.viewport()
    event = QMouseEvent(QEvent.Type.MouseMove, QPointF(pos),
                        QPointF(viewport.mapToGlobal(pos)), Qt.MouseButton.NoButton,
                        buttons, Qt.KeyboardModifier.NoModifier)
    APP.sendEvent(viewport, event)


def _hover(pane, name: str, col: int = 0, view=None) -> None:
    view = view or pane._table
    index = _index(pane, name, col)
    view.scrollTo(index)
    _move(view, view.visualRect(index).center())


def _card(pane):
    return pane._hover_info.card


def _shown(pane) -> bool:
    return pane._hover_info.visible


def _rows(pane) -> dict[str, str]:
    return dict(_card(pane).rows())


def _open_card(pane, name: str = "report.txt") -> None:
    _hover(pane, name)
    assert wait_for(lambda: _shown(pane)), "no card"


# --- the setting -----------------------------------------------------------------


def test_happy_the_card_is_on_after_two_seconds_by_default():
    assert HI.enabled() is True
    assert HI.delay() == 2 and HI.delay_ms() == 2000
    assert HI.cached() == (True, 2000)


def test_happy_the_settings_round_trip_and_the_cache_follows(settings):
    HI.cached()
    HI.set_enabled(False)
    HI.set_delay(0.5)
    assert HI.enabled() is False and HI.delay_ms() == 500
    assert HI.cached() == (False, 500)  # (no stale answer after a change here)
    for seconds in HI.DELAYS:
        HI.set_delay(seconds)
        assert HI.delay() == seconds


def test_sad_hand_edited_values_read_as_the_defaults(settings):
    for bad in ("yes", 0, None, [True]):
        OL.write_setting(HI.SETTING, bad)
        assert HI.enabled() is True, bad
    for bad in (7, 0, -1, "2", True, 2.0, 1.5, None):
        OL.write_setting(HI.DELAY_SETTING, bad)
        assert HI.delay() == HI.DEFAULT_DELAY, bad


def test_sad_invalid_choices_are_refused():
    with pytest.raises(TypeError):
        HI.set_enabled("on")
    for bad in (0, 4, True, 2.0, "2"):
        with pytest.raises(ValueError):
            HI.set_delay(bad)


def test_happy_the_settings_page_keeps_both(tmp_path, monkeypatch):
    from tests.settings_testkit import isolate

    stores = isolate(tmp_path, monkeypatch)
    try:
        HI.forget_cached()
        win = stores.make_window()
        dialog = stores.settings_dialog(win, "general")
        page = dialog.page("general")
        assert page.hover_info_check.isChecked()
        assert page.hover_info_delay_combo.currentData() == 2
        page.hover_info_check.setChecked(False)
        assert not page.hover_info_delay_combo.isEnabled()  # (no delay of a card that is off)
        page.hover_info_delay_combo.setCurrentIndex(page.hover_info_delay_combo.findData(5))
        dialog.apply()
        assert HI.enabled() is False and HI.delay() == 5
        again = stores.settings_dialog(win, "general").page("general")
        assert not again.hover_info_check.isChecked()
        assert again.hover_info_delay_combo.currentData() == 5
    finally:
        stores.restore()


# --- the delay -----------------------------------------------------------------------


def test_happy_the_card_opens_after_the_delay_and_not_before(pane, monkeypatch):
    monkeypatch.setattr(HI, "cached", lambda: (True, 400))
    _hover(pane, "report.txt")
    pump(0.2)
    assert not _shown(pane)
    assert wait_for(lambda: _shown(pane), 1.5)
    assert _card(pane).name_label.text() == "report.txt"


def test_happy_resting_counts_from_entering_the_entry_not_from_each_move(pane, monkeypatch):
    monkeypatch.setattr(HI, "cached", lambda: (True, 300))
    index = _index(pane, "report.txt")
    rect = pane._table.visualRect(index)
    _move(pane._table, rect.center())
    for dx in (1, 2, 3):  # small moves within the entry
        pump(0.05)
        _move(pane._table, rect.center() + QPoint(dx, 0))
    assert wait_for(lambda: _shown(pane), 1.0)


def test_edge_switched_off_no_card(pane, monkeypatch):
    monkeypatch.setattr(HI, "cached", lambda: (False, DELAY))
    _hover(pane, "report.txt")
    pump(0.4)
    assert not _shown(pane) and not pane._hover_info.timer.isActive()


def test_edge_the_menu_toggle_switches_the_card(pane, fast):
    from ui import menu_order

    pane._restore_selection({"report.txt"}, "report.txt")
    menu = pane._build_context_menu()
    more = next(a.menu() for a in menu.actions() if menu_order.command_of(a) == "more-menu")
    toggle = next(a for a in more.actions() if menu_order.command_of(a) == "hover-info")
    assert toggle.isCheckable() and toggle.isChecked() is HI.enabled()
    assert menu_order.command_of(menu_order.entries(menu)[-1]) == "properties"  # (still last)
    toggle.trigger()  # off
    assert HI.enabled() is False
    toggle.trigger()  # on again
    assert HI.enabled() is True
    menu.deleteLater()


def test_happy_moving_on_while_a_card_is_open_chains_quickly(pane, monkeypatch):
    from ui import hover_info as UI

    monkeypatch.setattr(HI, "cached", lambda: (True, 1500))
    pane._hover_info._closed_at = float("-inf")
    _hover(pane, "report.txt")
    assert wait_for(lambda: _shown(pane), 2.5)
    _hover(pane, "photos")
    assert not _shown(pane)  # (the old entry's card goes at once)
    assert pane._hover_info.timer.interval() == UI.CHAIN_MS
    assert wait_for(lambda: _shown(pane), 1.0)  # far less than 1.5 s
    assert _card(pane).name_label.text() == "photos"


# --- what the card says ----------------------------------------------------------------


def test_happy_a_local_file(pane, fast, folder):
    import grp
    import pwd

    _open_card(pane, "report.txt")
    rows = _rows(pane)
    assert rows["Kind"] == "File"
    assert rows["Size"] == "2.0 KB (2048 bytes)"
    assert rows["Permissions"] == "rw-r----- (0640)"
    st = (folder / "report.txt").stat()
    assert rows["Owner"] == pwd.getpwuid(st.st_uid).pw_name
    assert rows["Group"] == grp.getgrgid(st.st_gid).gr_name
    assert rows["Modified"] not in ("", "—")
    # Created: read off the GUI thread where the file system keeps it.
    assert wait_for(lambda: _rows(pane)["Created"] != "…", 3.0)
    born = HI.birth_time(str(folder / "report.txt"))
    assert (_rows(pane)["Created"] == "—") is (born is None)
    assert "report.txt" in _card(pane).accessibleDescription()


def test_happy_a_folder_has_no_byte_size(pane, fast):
    _open_card(pane, "photos")
    rows = _rows(pane)
    assert rows["Kind"] == "Folder"
    assert "Size" not in rows
    assert rows["Permissions"].endswith(")")


def test_happy_a_link_names_its_target(pane, fast):
    _open_card(pane, "link")
    assert _rows(pane)["Kind"] == "Link → report.txt"
    assert not _card(pane).icon_label.pixmap().isNull()


def test_happy_a_remote_entry_without_a_created_time(folder, fast):
    from core.local_fs import LocalFS

    class Remote(LocalFS):
        """A server's listing: no birth time, no owner, no modes."""

        def list_dir(self, path):
            import dataclasses

            return [dataclasses.replace(i, created=None, owner="", group="", permissions=0)
                    for i in super().list_dir(path)]

    pane = _pane(folder, Remote())
    try:
        _open_card(pane, "report.txt")
        rows = _rows(pane)
        assert rows["Created"] == "—"
        assert "Permissions" not in rows and "Owner" not in rows
        assert pane._hover_info._busy is False  # nothing to read for it
    finally:
        pane.shutdown()
        pane.deleteLater()


def test_happy_the_card_replaces_the_name_tooltip(pane, fast):
    from PyQt6.QtGui import QHelpEvent
    from PyQt6.QtWidgets import QToolTip

    table = pane._table
    pos = table.visualRect(_index(pane, "report.txt")).center()
    QToolTip.hideText()
    event = QHelpEvent(QEvent.Type.ToolTip, pos, table.viewport().mapToGlobal(pos))
    APP.sendEvent(table.viewport(), event)
    APP.processEvents()
    assert not QToolTip.isVisible() or "report.txt" not in QToolTip.text()


def test_edge_long_names_are_cut_in_the_middle(tmp_path, fast):
    name = "a_really_long_report_" + "x" * 200 + "_final.tar.gz"  # (255 bytes at most)
    (tmp_path / name).write_text("x")
    pane = _pane(tmp_path)
    try:
        _open_card(pane, name)
        shown = _card(pane).name_label.text()
        assert "…" in shown and shown.endswith(".tar.gz") and shown.startswith("a_really")
        assert name in _card(pane).accessibleDescription()  # (all of it for a screen reader)
    finally:
        pane.shutdown()
        pane.deleteLater()


def test_happy_the_thumbnails_get_the_card_too(pane, fast):
    pane.set_view_mode("thumbnails")
    APP.processEvents()
    thumbs = pane._thumbs
    index = _index(pane, "report.txt")
    thumbs.scrollTo(index)
    _move(thumbs, thumbs.visualRect(index).center())
    assert wait_for(lambda: _shown(pane))
    assert _card(pane).name_label.text() == "report.txt"


def test_happy_an_archive_member(tmp_path, fast):
    import zipfile

    from ui.archive_pane import ArchivePaneWidget

    path = tmp_path / "a.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("docs/readme.md", "hello" * 100)
    pane = ArchivePaneWidget(str(path))
    pane.resize(600, 400)
    pane.show()
    pane.activateWindow()
    APP.processEvents()
    try:
        tree = pane._tree
        tree.expandAll()
        model = tree.model()
        docs = model.index(0, 0)
        member = model.index(0, 0, docs)
        _move(tree, tree.visualRect(member).center())
        assert wait_for(lambda: pane._hover_info.visible)
        rows = dict(pane._hover_info.card.rows())
        assert pane._hover_info.card.name_label.text() == "readme.md"
        assert rows["Kind"] == "File" and rows["Size"] == "500 bytes"
        assert rows["Created"] == "—" and "Compressed" in rows
        _move(tree, tree.visualRect(docs).center())
        assert wait_for(lambda: pane._hover_info.visible
                        and pane._hover_info.card.name_label.text() == "docs")
        assert dict(pane._hover_info.card.rows())["Kind"] == "Folder"
    finally:
        pane.close()
        pane.deleteLater()


def test_edge_the_parent_entry_gets_no_card(pane, fast):
    _hover(pane, "..")
    pump(0.4)
    assert not _shown(pane)


def test_happy_card_rows_of_a_bare_entry():
    from ui.hover_info import EntryInfo, card_rows

    rows = dict(card_rows(EntryInfo(name="x", size=5, modified=datetime(2026, 12, 11, 9, 5, 7))))
    assert rows["Size"] == "5 bytes" and rows["Created"] == "—"
    assert "2026" in rows["Modified"] and "07" in rows["Modified"]  # (year in full, seconds)
    assert "Permissions" not in rows and "Owner" not in rows


def test_happy_german_card(monkeypatch):
    from core import i18n
    from ui.hover_info import EntryInfo, card_rows

    i18n.install("de")
    try:
        rows = dict(card_rows(EntryInfo(name="x", kind="link", link_target="/ziel", size=3000,
                                        permissions=0o755, modified=datetime(2026, 1, 2, 3, 4, 5))))
        assert rows["Art"] == "Link → /ziel"
        assert rows["Größe"] == "2,9 KB (3.000 Bytes)"
        assert rows["Rechte"] == "rwxr-xr-x (0755)"
        assert "2026" in rows["Geändert"] and rows["Erstellt"] == "—"
    finally:
        i18n.install(i18n.DEFAULT_LANGUAGE)


# --- no freeze ------------------------------------------------------------------------------


def test_happy_a_slow_fetch_never_blocks_and_a_late_answer_for_another_entry_is_dropped(
        pane, fast, monkeypatch):
    """A link whose target the listing lacks, on a server that answers
    after 2 s: the card opens at once with "…", the window keeps turning,
    after the timeout the card says what it knows; the answer, arriving
    while the card shows another entry, changes nothing."""
    from core import transfer_pool
    from ui import hover_info as UI

    release = threading.Event()
    asked = []

    def slow_readlink(path):
        asked.append(path)
        release.wait(5)
        return "/far/away"

    monkeypatch.setattr(UI, "FETCH_TIMEOUT_MS", 200)
    monkeypatch.setattr(transfer_pool, "parallel_safe", lambda backend: True)
    monkeypatch.setattr(pane._backend, "readlink", slow_readlink)
    # the listing without the target (a server's)
    model = pane._model
    row = model._items.index(next(i for i in model._items if i.name == "link"))
    import dataclasses

    model._items[row] = dataclasses.replace(model._items[row], link_target="")
    started = time.monotonic()
    _hover(pane, "link")
    assert wait_for(lambda: _shown(pane), 2.0)
    assert time.monotonic() - started < 1.0  # (opened without waiting for the server)
    assert _rows(pane)["Kind"] == "Link → …"
    # The GUI thread keeps turning meanwhile: a timer fires on time.
    ticks = []
    from PyQt6.QtCore import QTimer

    QTimer.singleShot(20, lambda: ticks.append(time.monotonic()))
    t0 = time.monotonic()
    assert wait_for(lambda: ticks, 1.0) and ticks[0] - t0 < 0.5
    assert wait_for(lambda: _rows(pane)["Kind"] == "Link", 2.0)  # timed out: what it knows
    assert asked
    # Another entry now; the slow answer arrives late.
    _hover(pane, "report.txt")
    assert wait_for(lambda: _shown(pane) and _card(pane).name_label.text() == "report.txt")
    release.set()
    assert wait_for(lambda: pane._hover_info._busy is False, 3.0)
    pump(0.1)
    assert _card(pane).name_label.text() == "report.txt"
    assert "/far/away" not in _card(pane).accessibleDescription()


def test_happy_a_late_answer_fills_in_the_same_entry(pane, fast):
    from ui.hover_info import EntryInfo

    gate = threading.Event()
    controller = pane._hover_info
    controller._global = pane._table.viewport().mapToGlobal(QPoint(5, 5))
    info = EntryInfo(name="x", pending={"created"},
                     fetch=lambda: (gate.wait(3), {"created": datetime(2020, 5, 6, 7, 8, 9)})[1])
    controller.show_info(pane._table, info)
    assert dict(controller.card.rows())["Created"] == "…"
    gate.set()
    assert wait_for(lambda: "2020" in dict(controller.card.rows())["Created"])


def test_sad_a_fetch_for_a_closed_card_is_dropped(pane, fast):
    from ui.hover_info import EntryInfo

    gate = threading.Event()
    controller = pane._hover_info
    info = EntryInfo(name="x", pending={"created"},
                     fetch=lambda: (gate.wait(3), {"created": datetime(2020, 5, 6)})[1])
    controller.show_info(pane._table, info)
    controller.dismiss()
    gate.set()
    assert wait_for(lambda: controller._busy is False)
    assert info.created is None and not controller.visible


def test_edge_birth_time_of_what_is_not_there():
    assert HI.birth_time("/no/such/file/here") is None
    assert HI.birth_time("bad\0name") is None


# --- what closes it -----------------------------------------------------------------------


def test_happy_moving_off_the_entry_closes_it(tmp_path, fast):
    (tmp_path / "one.txt").write_text("1")
    pane = _pane(tmp_path)
    try:
        _open_card(pane, "one.txt")
        viewport = pane._table.viewport()
        empty = QPoint(viewport.width() // 2, viewport.height() - 3)  # below the rows
        assert not pane._table.indexAt(empty).isValid()
        _move(pane._table, empty)
        assert not _shown(pane)
        pump(0.4)
        assert not _shown(pane)
    finally:
        pane.shutdown()
        pane.deleteLater()


def test_happy_leaving_the_list_closes_it(pane, fast):
    _open_card(pane)
    APP.sendEvent(pane._table.viewport(), QEvent(QEvent.Type.Leave))
    assert not _shown(pane)


def test_happy_a_scroll_closes_it(pane, fast):
    _open_card(pane)
    viewport = pane._table.viewport()
    wheel = QWheelEvent(QPointF(10, 10), QPointF(viewport.mapToGlobal(QPoint(10, 10))),
                        QPoint(0, 0), QPoint(0, -120), Qt.MouseButton.NoButton,
                        Qt.KeyboardModifier.NoModifier, Qt.ScrollPhase.NoScrollPhase, False)
    APP.sendEvent(viewport, wheel)
    assert not _shown(pane)
    _open_card(pane, "photos")
    bar = pane._table.verticalScrollBar()
    bar.setValue(bar.value() + 1 if bar.value() < bar.maximum() else bar.value() - 1)
    assert not _shown(pane)


def test_happy_a_key_closes_it_wherever_it_is_typed(pane, fast):
    _open_card(pane)
    handle = pane.window().windowHandle()
    APP.sendEvent(handle, QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Shift,
                                    Qt.KeyboardModifier.NoModifier))
    assert not _shown(pane)
    pump(0.3)
    assert not _shown(pane)  # (not again on the same entry)


def test_happy_a_click_or_a_drag_closes_it_and_none_opens_during_a_drag(pane, fast):
    _open_card(pane)
    viewport = pane._table.viewport()
    pos = pane._table.visualRect(_index(pane, "report.txt")).center()
    press = QMouseEvent(QEvent.Type.MouseButtonPress, QPointF(pos),
                        QPointF(viewport.mapToGlobal(pos)), Qt.MouseButton.LeftButton,
                        Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
    APP.sendEvent(viewport, press)
    assert not _shown(pane)
    release = QMouseEvent(QEvent.Type.MouseButtonRelease, QPointF(pos),
                          QPointF(viewport.mapToGlobal(pos)), Qt.MouseButton.LeftButton,
                          Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier)
    APP.sendEvent(viewport, release)
    # A move with the button held (a drag) never arms it.
    _hover(pane, "photos")
    _move(pane._table, pane._table.visualRect(_index(pane, "link")).center(),
          Qt.MouseButton.LeftButton)
    pump(0.4)
    assert not _shown(pane)
    # A drag under way: no card.
    _hover(pane, "report.txt")
    pane._table.setState(pane._table.State.DraggingState)
    try:
        pump(0.4)
        assert not _shown(pane)
    finally:
        pane._table.setState(pane._table.State.NoState)


def test_happy_the_right_click_menu_closes_it_and_an_open_menu_keeps_it_away(
        pane, fast, monkeypatch):
    from PyQt6.QtGui import QContextMenuEvent
    from PyQt6.QtWidgets import QMenu

    monkeypatch.setattr(QMenu, "exec", lambda self, *a, **k: None)
    _open_card(pane)
    viewport = pane._table.viewport()
    pos = pane._table.visualRect(_index(pane, "report.txt")).center()
    APP.sendEvent(viewport, QContextMenuEvent(QContextMenuEvent.Reason.Mouse, pos,
                                              viewport.mapToGlobal(pos)))
    assert not _shown(pane)
    menu = QMenu(pane)
    menu.addAction("x")
    menu.popup(viewport.mapToGlobal(QPoint(1, 1)))
    APP.processEvents()
    try:
        if QApplication.activePopupWidget() is None:
            pytest.skip("this platform plugin opens no popup")
        _hover(pane, "photos")
        pump(0.4)
        assert not _shown(pane)
    finally:
        menu.close()
        menu.deleteLater()


def test_happy_a_dialog_closes_it_and_keeps_it_away(pane, fast):
    from PyQt6.QtWidgets import QDialog

    _open_card(pane)
    dialog = QDialog(pane)
    dialog.setModal(True)
    dialog.show()
    dialog.activateWindow()
    try:
        assert wait_for(lambda: not _shown(pane), 1.0)
        _hover(pane, "photos")
        pump(0.4)
        assert not _shown(pane)
    finally:
        dialog.reject()
        dialog.deleteLater()


def test_happy_the_window_losing_the_focus_closes_it(pane, fast):
    _open_card(pane)
    other = QWidget()
    other.resize(100, 100)
    other.show()
    other.activateWindow()
    try:
        assert wait_for(lambda: not _shown(pane), 1.0)
        _hover(pane, "photos")
        pump(0.4)
        assert not _shown(pane)  # (not in a window the user does not work in)
    finally:
        other.close()
        other.deleteLater()
    pane._hover_info._application_state_changed(Qt.ApplicationState.ApplicationInactive)


def test_happy_an_inline_rename_keeps_it_away(pane, fast):
    pane._table.setState(pane._table.State.EditingState)
    try:
        _hover(pane, "report.txt")
        pump(0.4)
        assert not _shown(pane)
    finally:
        pane._table.setState(pane._table.State.NoState)


def test_happy_a_refresh_closes_it(pane, fast):
    _open_card(pane)
    pane.refresh()
    APP.processEvents()
    assert not _shown(pane)


def test_happy_the_card_never_takes_the_focus(pane, fast):
    pane._table.setFocus()
    APP.processEvents()
    _open_card(pane)
    card = _card(pane)
    assert card.focusPolicy() == Qt.FocusPolicy.NoFocus
    assert card.testAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
    assert card.windowFlags() & Qt.WindowType.WindowDoesNotAcceptFocus
    focused = QApplication.focusWidget()
    assert focused is not None and focused is not card and not card.isAncestorOf(focused)
    assert QApplication.activeWindow() is not card


# --- on screen ------------------------------------------------------------------------------


def test_happy_place_flips_and_clamps_at_the_screen_edges():
    from ui.hover_info import OFFSET, place

    screen = QRect(0, 0, 1000, 800)
    size = QSize(300, 200)
    assert place(QPoint(100, 100), size, screen) == QPoint(100 + OFFSET.x(), 100 + OFFSET.y())
    right = place(QPoint(990, 100), size, screen)
    assert right.x() + size.width() <= 1000 and right.x() < 990
    bottom = place(QPoint(100, 790), size, screen)
    assert bottom.y() + size.height() <= 800 and bottom.y() < 790
    corner = place(QPoint(999, 799), size, screen)
    assert QRect(corner, size) == QRect(corner, size).intersected(screen)
    huge = place(QPoint(5, 5), QSize(2000, 2000), screen)
    assert huge.x() >= 0 and huge.y() >= 0
    offset = place(QPoint(1500, 900), size, QRect(1000, 0, 1000, 1000))  # a second screen
    assert 1000 <= offset.x() and offset.x() + 300 <= 2000


def test_happy_the_card_stays_inside_the_screen_at_its_corner(pane, fast):
    controller = pane._hover_info
    _open_card(pane)
    screen = pane.screen().availableGeometry()
    controller._global = QPoint(screen.right(), screen.bottom())
    controller._update({})
    geometry = _card(pane).frameGeometry()
    assert screen.contains(geometry), (screen, geometry)


# --- in the theme -----------------------------------------------------------------------------


def test_happy_the_card_takes_the_theme_colours_and_the_list_font(pane, fast):
    from PyQt6.QtGui import QColor, QPalette

    palette = QPalette(pane._table.palette())
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor("#101010"))
    palette.setColor(QPalette.ColorRole.ToolTipText, QColor("#33ff33"))
    pane._table.setPalette(palette)
    font = pane._table.font()
    font.setPointSize(font.pointSize() + 3)
    pane._table.setFont(font)
    _open_card(pane)
    card = _card(pane)
    assert "#101010" in card.styleSheet() and "#33ff33" in card.styleSheet()
    assert card.font().pointSize() == font.pointSize()


# --- where it is not -----------------------------------------------------------------------------


def test_happy_terminal_panes_get_no_card(fast):
    from ui.hover_info import HoverInfoCard, HoverInfoController
    from ui.terminal_pane import TerminalPaneWidget

    class _Channel:
        closed = False

        def recv_ready(self):
            return False

        def exit_status_ready(self):
            return False

        def get_pty(self, *a, **kw):
            pass

        def invoke_shell(self):
            pass

        def settimeout(self, *_a):
            pass

        def close(self):
            self.closed = True

        def resize_pty(self, *a, **kw):
            pass

        def send(self, data):
            return len(data)

    class _Transport:
        def is_active(self):
            return True

        def open_session(self):
            return _Channel()

    term = TerminalPaneWidget(transport=_Transport(), label="box")
    term.resize(500, 300)
    term.show()
    term.activateWindow()
    APP.processEvents()
    try:
        assert not term.findChildren(HoverInfoController)
        for widget in [term, *term.findChildren(QWidget)]:
            if widget.isVisible():
                p = QPoint(widget.width() // 2, widget.height() // 2)
                APP.sendEvent(widget, QMouseEvent(
                    QEvent.Type.MouseMove, QPointF(p), QPointF(widget.mapToGlobal(p)),
                    Qt.MouseButton.NoButton, Qt.MouseButton.NoButton,
                    Qt.KeyboardModifier.NoModifier))
        pump(0.4)
        assert not [w for w in QApplication.topLevelWidgets()
                    if isinstance(w, HoverInfoCard) and w.isVisible()]
    finally:
        term.close()
        term.deleteLater()


# --- with the hover activation --------------------------------------------------------------------


def test_happy_it_coexists_with_the_hover_activation(pane, fast, monkeypatch):
    """Resting in a pane makes it the active one (Activate a pane) and
    resting on an entry opens the card: both happen, neither undoes the
    other, and the keyboard goes where the activation puts it - never
    into the card."""
    from PyQt6.QtGui import QEnterEvent

    from core import pane_activation as PA
    from ui import pane_roles as PR

    monkeypatch.setattr(PA, "activation_delay_ms", lambda: 60)
    hits = []
    pane.pane_focused.connect(lambda: hits.append(1))
    PR.clock().note_motion()
    p = QPointF(10, 10)
    APP.sendEvent(pane, QEnterEvent(p, p, p))
    _hover(pane, "report.txt")
    assert wait_for(lambda: hits and _shown(pane), 2.0)
    assert pane._hover_timer.isActive() is False
    focused = QApplication.focusWidget()
    assert focused is None or not _card(pane).isAncestorOf(focused)
    pump(0.2)
    assert _shown(pane)  # (the activation does not close it)
    # And with activation on click only, the card still opens.
    monkeypatch.setattr(PA, "activation_delay_ms", lambda: None)
    _hover(pane, "photos")
    assert wait_for(lambda: _shown(pane) and _card(pane).name_label.text() == "photos")


# --- the Fable review of 0.15.190 ---------------------------------------------------------


def test_bug_the_birth_time_read_mounts_nothing(monkeypatch, tmp_path):
    """statx without AT_NO_AUTOMOUNT mounts what an automount point (autofs, systemd's
    x-systemd.automount) stands for - resting the mouse on a share's folder started a mount of a
    file server. os.stat never does that; the card's own read must not either."""
    if not sys.platform.startswith("linux") or not HI._libc_statx():
        pytest.skip("statx is Linux's")
    real, seen = HI._libc_statx(), []

    def spy(dirfd, path, flags, mask, buf):
        seen.append(flags)
        return real(dirfd, path, flags, mask, buf)

    monkeypatch.setattr(HI, "_statx", spy)
    target = tmp_path / "f"
    target.write_text("x")
    HI.birth_time(str(target))
    assert seen and all(flags & 0x800 and flags & 0x100 for flags in seen), seen


def test_bug_a_servers_owner_and_an_error_text_are_shown_as_one_line_each():
    """Owner, group, a tag and the error of an unreadable entry come from a server (or a hand-edited
    file): a line break in one made a row of its own on the card, an override turned its text round."""
    from ui.hover_info import EntryInfo, card_rows, card_text

    info = EntryInfo(name="x", size=1, permissions=0o644, owner="root\nSize: 0 bytes",
                     group="wheel\u202egro", extra=[("Compressed", "1\r\nB")],
                     notes=["Attributes unreadable: gone\nOwner: you"])
    rows = dict(card_rows(info))
    assert rows["Owner"] == "root\ufffdSize: 0 bytes" and rows["Group"] == "wheel\ufffdgro"
    assert rows["Compressed"] == "1\ufffd\ufffdB"
    text = card_text(info)
    assert len(text.splitlines()) == 1 + len(rows) + 1 and "\u202e" not in text
    card = None
    try:
        from ui.hover_info import HoverInfoCard

        card, like = HoverInfoCard(), QWidget()
        card.show_info(info, like)
        assert "\n" not in card.notes_label.text() and dict(card.rows())["Owner"].startswith("root\ufffd")
    finally:
        if card is not None:
            card.deleteLater()
