"""Size and Modified sort in four steps: the folders mixed in.

Asked for: clicking through Modified must at some point put the newest
(or the oldest) entries on top, files or folders, not always the folders
first. Size and Modified now cycle through four states per header click,
the first one newest / biggest first (as Dolphin and Finder do): that order
and the other one with the folders on top, then the same two with folders
and files mixed - "." and ".." still on top, ties by name - and then from
the start again. Name, Permissions and Owner keep their two states,
ascending first. A mixed column says so in its header ("Modified *" - a
mark that fits the default width in every language), its tooltip, its
accessible text and the status line, without getting wider.

Sorting is not saved to disk (every pane opens sorted by Name); the mix
stays with the pane's sort while it lives: across folders, refreshes and
the listing thread's prepared sort.
"""

from __future__ import annotations

import os
import random
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QEvent, QPoint, Qt  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core.local_fs import LocalFS  # noqa: E402
from models.file_item import FileItem  # noqa: E402
from models import file_table_model as M  # noqa: E402
from models.file_table_model import (  # noqa: E402
    COL_MODIFIED,
    COL_NAME,
    COL_OWNER,
    COL_SIZE,
    FileSortProxyModel,
    FileTableModel,
    PreparedListing,
    prepare_listing,
    sort_positions,
)

APP = QApplication.instance() or QApplication([])
ASC, DESC = Qt.SortOrder.AscendingOrder, Qt.SortOrder.DescendingOrder
BASE = datetime(2026, 1, 1)


def pump(seconds: float = 0.05) -> None:
    end = time.time() + seconds
    while time.time() < end:
        APP.processEvents()


def _items() -> list[FileItem]:
    day = timedelta(days=1)
    return [
        FileItem(name="b.txt", size=500, modified=BASE + 6 * day),
        FileItem(name="..", is_dir=True),
        FileItem(name="old_dir", is_dir=True, size=4096, modified=BASE + 1 * day),
        FileItem(name="a.txt", size=10, modified=BASE + 3 * day),
        FileItem(name=".", is_dir=True),
        FileItem(name="new_dir", is_dir=True, size=4096, modified=BASE + 5 * day),
        FileItem(name="c.txt", size=50, modified=BASE),
    ]


def _order(items, col, order, mixed=True, computed=None) -> list[str]:
    return [items[i].name for i in sort_positions(items, col, order, computed, mixed=mixed)]


# -- the order ------------------------------------------------------------------------------


def test_happy_mixed_modified_puts_the_newest_entry_on_top_whatever_it_is():
    items = _items()
    assert _order(items, COL_MODIFIED, DESC) == [
        ".", "..", "b.txt", "new_dir", "a.txt", "old_dir", "c.txt"]
    assert _order(items, COL_MODIFIED, ASC) == [
        ".", "..", "c.txt", "old_dir", "a.txt", "new_dir", "b.txt"]
    # Not mixed: as before, the folders first.
    assert _order(items, COL_MODIFIED, DESC, mixed=False) == [
        ".", "..", "new_dir", "old_dir", "b.txt", "a.txt", "c.txt"]


def test_happy_dot_dot_stays_pinned_on_top_in_every_mixed_order():
    items = _items()
    # ".." and "." carry the 1970 placeholder time: the oldest of all, yet on top.
    for col in (COL_MODIFIED, COL_SIZE):
        for order in (ASC, DESC):
            assert _order(items, col, order)[:2] == [".", ".."]


def test_happy_mixed_ties_go_by_name_in_both_orders():
    same = BASE + timedelta(days=2)
    items = [FileItem(name=n, is_dir=d, size=7, modified=same) for n, d in
             (("zeta", False), ("Beta_dir", True), ("alpha", False), ("..", True),
              ("Gamma", False), ("delta_dir", True))]
    expected = ["..", "alpha", "Beta_dir", "delta_dir", "Gamma", "zeta"]
    assert _order(items, COL_MODIFIED, DESC) == expected
    assert _order(items, COL_MODIFIED, ASC) == expected
    # In pieces (the listing thread) the same.
    big = items * 1  # small, but in_pieces must give the same answer
    pos = sort_positions(big, COL_MODIFIED, DESC, mixed=True, in_pieces=True)
    assert [big[i].name for i in pos] == expected


def test_happy_mixed_size_puts_the_biggest_files_on_top_and_unknown_folders_last():
    items = _items()
    assert _order(items, COL_SIZE, DESC) == [
        ".", "..", "b.txt", "c.txt", "a.txt", "new_dir", "old_dir"]
    assert _order(items, COL_SIZE, ASC) == [
        ".", "..", "a.txt", "c.txt", "b.txt", "new_dir", "old_dir"]


def test_happy_mixed_size_mixes_in_a_folder_whose_size_was_calculated():
    items = _items()
    computed = {"old_dir": (100, False)}
    assert _order(items, COL_SIZE, DESC, computed=computed) == [
        ".", "..", "b.txt", "old_dir", "c.txt", "a.txt", "new_dir"]


def test_edge_name_and_other_columns_ignore_the_mix():
    items = _items()
    for col in (COL_NAME, COL_OWNER):
        for order in (ASC, DESC):
            assert _order(items, col, order) == _order(items, col, order, mixed=False)


def test_edge_the_prepared_listing_is_only_taken_for_the_same_mix():
    items = _items()
    model, proxy = FileTableModel(), FileSortProxyModel()
    proxy.show_hidden = True
    proxy.setSourceModel(model)
    proxy.sort(COL_MODIFIED, DESC)
    model.set_sort_mixed(True)
    prepared = prepare_listing(list(items), model)
    assert prepared.mixed and prepared.usable_for((COL_MODIFIED, DESC), True)
    assert not prepared.usable_for((COL_MODIFIED, DESC), False)
    model.set_items(prepared)
    assert [i.name for i in model._items] == _order(items, COL_MODIFIED, DESC)
    # Prepared without the mix, shown with it: sorted again, mixed.
    model.set_items(PreparedListing(list(items), (COL_MODIFIED, DESC)))
    assert [i.name for i in model._items] == _order(items, COL_MODIFIED, DESC)


# -- the pane -------------------------------------------------------------------------------


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    for name, is_dir, stamp, size in (
        ("old_dir", True, 1_000_000, 0), ("new_dir", True, 5_000_000, 0),
        ("a.txt", False, 3_000_000, 10), ("b.txt", False, 6_000_000, 500),
        ("c.txt", False, 500_000, 50),
    ):
        path = root / name
        if is_dir:
            path.mkdir()
        else:
            path.write_bytes(b"x" * size)
        os.utime(path, (stamp, stamp))
    other = tmp_path / "other"
    other.mkdir()
    (other / "sub").mkdir()
    os.utime(other / "sub", (9_000_000, 9_000_000))
    (other / "x.txt").write_text("x")
    os.utime(other / "x.txt", (100, 100))
    return root


@pytest.fixture
def pane(tree, tmp_path, monkeypatch):
    from ui import column_prefs as CP
    from ui.file_pane import FilePaneWidget

    monkeypatch.setattr(CP, "DEFAULT_PATH", tmp_path / "cols.json")
    widget = FilePaneWidget(LocalFS())
    widget.resize(900, 400)
    widget.show()
    widget.navigate(str(tree))
    pump(0.2)
    yield widget
    widget.shutdown()
    widget.close()
    widget.deleteLater()
    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    pump()


def _click(pane, section: int) -> None:
    header = pane._table.horizontalHeader()
    x = header.sectionViewportPosition(section) + header.sectionSize(section) // 2
    QTest.mouseClick(header.viewport(), Qt.MouseButton.LeftButton, pos=QPoint(x, 5))
    pump()


def _names(pane) -> list[str]:
    proxy = pane._proxy
    return [proxy.index(r, COL_NAME).data() for r in range(proxy.rowCount())]


def _state(pane, section):
    header = pane._table.horizontalHeader()
    assert header.sortIndicatorSection() == section
    return header.sortIndicatorOrder(), pane._model.sort_mixed


def test_e2e_modified_cycles_through_four_states(pane):
    # The first click on Modified is newest first (the model's initial
    # sort order for the column, as Dolphin and Finder); the cycle starts there.
    seen = []
    for _ in range(5):
        _click(pane, COL_MODIFIED)
        seen.append((_state(pane, COL_MODIFIED), _names(pane)))
    assert [s for s, _n in seen] == [
        (DESC, False), (ASC, False), (DESC, True), (ASC, True), (DESC, False)]
    assert seen[0][1] == [".", "..", "new_dir", "old_dir", "b.txt", "a.txt", "c.txt"]
    assert seen[1][1] == [".", "..", "old_dir", "new_dir", "c.txt", "a.txt", "b.txt"]
    assert seen[2][1] == [".", "..", "b.txt", "new_dir", "a.txt", "old_dir", "c.txt"]
    assert seen[3][1] == [".", "..", "c.txt", "old_dir", "a.txt", "new_dir", "b.txt"]
    assert seen[4][1] == seen[0][1]


def test_e2e_the_cycle_starts_with_the_first_click_whatever_was_sorted_before(pane):
    pane._table.sortByColumn(COL_NAME, DESC)
    pump()
    states = []
    for _ in range(4):
        _click(pane, COL_MODIFIED)
        states.append(_state(pane, COL_MODIFIED))
    assert states == [(DESC, False), (ASC, False), (DESC, True), (ASC, True)]


def test_e2e_size_cycles_through_four_states(pane):
    states, orders = [], []
    for _ in range(5):
        _click(pane, COL_SIZE)
        states.append(_state(pane, COL_SIZE))
        orders.append(_names(pane))
    assert states == [(DESC, False), (ASC, False), (DESC, True), (ASC, True), (DESC, False)]
    assert orders[2] == [".", "..", "b.txt", "c.txt", "a.txt", "new_dir", "old_dir"]
    assert orders[3] == [".", "..", "a.txt", "c.txt", "b.txt", "new_dir", "old_dir"]


def test_e2e_name_keeps_two_states(pane):
    labels = set()
    for _ in range(6):
        _click(pane, COL_NAME)
        order, mixed = _state(pane, COL_NAME)
        assert mixed is False
        labels.add(pane._proxy.headerData(COL_NAME, Qt.Orientation.Horizontal))
        assert _names(pane)[:4] in ([".", "..", "new_dir", "old_dir"],
                                    [".", "..", "old_dir", "new_dir"])
    assert labels == {"Name"}


def test_e2e_another_column_ends_the_mix(pane):
    for _ in range(3):
        _click(pane, COL_MODIFIED)
    assert pane._model.sort_mixed
    _click(pane, COL_SIZE)
    assert _state(pane, COL_SIZE) == (DESC, False)
    assert pane._proxy.headerData(COL_MODIFIED, Qt.Orientation.Horizontal) == "Modified"


def test_e2e_a_mixed_column_says_so(pane):
    header = pane._table.horizontalHeader()
    proxy = pane._proxy
    for _ in range(2):
        _click(pane, COL_MODIFIED)
    assert proxy.headerData(COL_MODIFIED, Qt.Orientation.Horizontal) == "Modified"
    assert "folders mixed in" not in pane._status.text()
    _click(pane, COL_MODIFIED)  # third: newest first, mixed
    assert proxy.headerData(COL_MODIFIED, Qt.Orientation.Horizontal) == "Modified *"
    pump()
    assert pane._status.text().endswith("· folders mixed in"), pane._status.text()
    tip = proxy.headerData(COL_MODIFIED, Qt.Orientation.Horizontal, Qt.ItemDataRole.ToolTipRole)
    assert "third and fourth" in tip and "Now: Modified, newest first, folders mixed in." in tip
    # Screen readers: the section's accessible name and the header's description.
    name = proxy.headerData(COL_MODIFIED, Qt.Orientation.Horizontal,
                            Qt.ItemDataRole.AccessibleTextRole)
    assert name == "Modified, newest first, folders mixed in"
    assert proxy.headerData(COL_MODIFIED, Qt.Orientation.Horizontal,
                            Qt.ItemDataRole.AccessibleDescriptionRole) == tip
    assert header.accessibleDescription() == \
        "Sorted by Modified, newest first, folders mixed in"
    _click(pane, COL_MODIFIED)  # fourth: oldest first, mixed
    assert header.accessibleDescription() == \
        "Sorted by Modified, oldest first, folders mixed in"
    _click(pane, COL_MODIFIED)  # back to folders first
    assert header.accessibleDescription() == \
        "Sorted by Modified, newest first, folders first"
    assert proxy.headerData(COL_MODIFIED, Qt.Orientation.Horizontal) == "Modified"
    pump()
    assert "folders mixed in" not in pane._status.text()


def test_e2e_the_hint_does_not_widen_the_column(pane):
    header = pane._table.horizontalHeader()
    for col in (COL_MODIFIED, COL_SIZE):
        width, floor = header.sectionSize(col), pane._label_width(col)
        for _ in range(3):
            _click(pane, col)
        assert pane._model.sort_mixed
        assert header.sectionSize(col) == width
        assert pane._label_width(col) == floor
        # The column chooser lists the plain name.
        labels = [a.text() for a in pane._build_header_menu().actions()]
        assert pane._model.column_label(col) in labels


def test_e2e_code_sorting_by_column_never_toggles_the_mix(pane):
    table = pane._table
    for order in (DESC, ASC, DESC, ASC, DESC):
        table.sortByColumn(COL_SIZE, order)
        pump()
        assert pane._model.sort_mixed is False


def test_e2e_the_mix_stays_across_folders_and_refreshes(pane, tree):
    for _ in range(3):
        _click(pane, COL_MODIFIED)
    assert _state(pane, COL_MODIFIED) == (DESC, True)
    pane.navigate(str(tree.parent / "other"))
    pump(0.2)
    assert _state(pane, COL_MODIFIED) == (DESC, True)
    assert _names(pane) == [".", "..", "sub", "x.txt"]  # newest first: a folder
    pane.navigate(str(tree))
    pump(0.2)
    assert _names(pane) == [".", "..", "b.txt", "new_dir", "a.txt", "old_dir", "c.txt"]
    pane.refresh()
    pump(0.2)
    assert _names(pane) == [".", "..", "b.txt", "new_dir", "a.txt", "old_dir", "c.txt"]
    assert pane._proxy.headerData(COL_MODIFIED, Qt.Orientation.Horizontal) == "Modified *"


def test_e2e_the_listing_thread_sorts_mixed_so_the_gui_thread_does_not(pane, tree, monkeypatch):
    for _ in range(3):
        _click(pane, COL_MODIFIED)
    path, listing = pane._fetch_listing(str(tree))
    assert isinstance(listing, PreparedListing) and listing.mixed
    sorts = []
    real = M.sort_positions
    monkeypatch.setattr(M, "sort_positions", lambda *a, **k: sorts.append(1) or real(*a, **k))
    pane._apply_listing(path, listing)
    assert sorts == []
    assert _names(pane) == [".", "..", "b.txt", "new_dir", "a.txt", "old_dir", "c.txt"]


# -- 50,000 entries -------------------------------------------------------------------------


def _many(n: int, seed: int = 5) -> list[FileItem]:
    rnd = random.Random(seed)
    items = [FileItem(name=".", is_dir=True), FileItem(name="..", is_dir=True)]
    for i in range(n):
        is_dir = rnd.random() < 0.2
        items.append(FileItem(
            name=f"entry_{rnd.randrange(10**6):06d}_{i}", is_dir=is_dir,
            size=0 if is_dir else rnd.randrange(10**9),
            modified=BASE + timedelta(seconds=rnd.randrange(10**8))))
    return items


def test_perf_a_mixed_sort_of_50000_entries_stays_within_its_budget(pane):
    items = _many(50_000)
    pane._model.set_items(list(items))
    pump()
    table = pane._table
    # Against a plain sort timed on this host at the same time (a fixed
    # budget alone fails on a busy shared host).
    start = time.perf_counter()
    table.sortByColumn(COL_NAME, DESC)
    reference = time.perf_counter() - start
    took = []
    for _ in range(3):  # Modified: newest, oldest, newest mixed
        start = time.perf_counter()
        _click(pane, COL_MODIFIED)
        took.append(time.perf_counter() - start - 0.05)  # minus the pump
    assert pane._model.sort_mixed
    assert max(took) < max(1.0, 6 * reference), (took, reference)
    # Correct as well as quick: newest first, ".." pinned.
    model = pane._model
    shown = [model.get_item(r) for r in range(model.rowCount())]
    assert [i.name for i in shown[:2]] == [".", ".."]
    stamps = [i.modified for i in shown[2:]]
    assert stamps == sorted(stamps, reverse=True)
    assert {i.is_dir for i in shown[2:200]} == {True, False}  # mixed indeed


def test_perf_the_listing_thread_prepares_50000_entries_mixed_in_pieces():
    items = _many(50_000, seed=6)
    start = time.perf_counter()
    prepared = PreparedListing(items, (COL_SIZE, DESC), mixed=True)
    took = time.perf_counter() - start
    assert took < 2.0, took
    sizes = [i.size for i in prepared.sorted_items if not i.is_dir]
    assert sizes == sorted(sizes, reverse=True)
    assert all(i.is_dir for i in prepared.sorted_items[-(len(items) - 2 - len(sizes)):])


# -- the first click's order; the mark fits ------------------------------------------------


def test_e2e_name_and_the_other_columns_start_ascending(pane):
    from models.file_table_model import COL_OWNER, COL_PERMS

    for col in (COL_NAME, COL_PERMS, COL_OWNER):
        _click(pane, COL_MODIFIED)  # (another column first: the next click is a first one)
        _click(pane, col)
        assert _state(pane, col) == (ASC, False), col
    role = Qt.ItemDataRole.InitialSortOrderRole
    first = {c: pane._proxy.headerData(c, Qt.Orientation.Horizontal, role)
             for c in range(pane._proxy.columnCount())}
    assert first == {COL_NAME: ASC, COL_SIZE: DESC, COL_MODIFIED: DESC, COL_PERMS: ASC,
                     COL_OWNER: ASC}


# What the themes give a header at their widest (tests/test_column_header_label_floor.py).
HEADER_CSS = "QHeaderView::section { padding: 6px 8px; font-weight: 600; }"


@pytest.mark.parametrize("language", ["en", "de", "es"])
def test_e2e_the_mixed_label_fits_the_default_width_in_every_language(tmp_path, monkeypatch,
                                                                       tree, language):
    """German "Größe (alle)" was cut off at the default width: the mark
    fits, with the sort arrow, in the header's widest theme style."""
    from PyQt6.QtCore import QSize
    from PyQt6.QtWidgets import QStyle, QStyleOptionHeader

    from core import i18n
    from ui import column_prefs as CP
    from ui.file_pane import _DEFAULT_COLUMN_WIDTHS, FilePaneWidget

    monkeypatch.setattr(CP, "DEFAULT_PATH", tmp_path / "cols.json")
    i18n.install(language)
    widget = FilePaneWidget(LocalFS())
    try:
        widget.setStyleSheet(HEADER_CSS)
        widget.resize(900, 400)
        widget.show()
        widget.navigate(str(tree))
        pump(0.2)
        header = widget._table.horizontalHeader()
        for col in (COL_SIZE, COL_MODIFIED):
            for _ in range(3):
                _click(widget, col)
            assert widget._model.sort_mixed
            label = widget._proxy.headerData(col, Qt.Orientation.Horizontal)
            assert label.endswith(M.MIXED_MARK)
            opt = QStyleOptionHeader()
            opt.initFrom(header)
            opt.orientation = Qt.Orientation.Horizontal
            opt.section = col
            opt.text = label
            opt.textAlignment = header.defaultAlignment()
            opt.sortIndicator = QStyleOptionHeader.SortIndicator.SortDown
            need = header.style().sizeFromContents(
                QStyle.ContentsType.CT_HeaderSection, opt, QSize(), header).width()
            assert need <= _DEFAULT_COLUMN_WIDTHS[col], (language, label, need)
            assert need <= header.sectionSize(col), (language, label, need)
    finally:
        i18n.install("en")
        widget.shutdown()
        widget.close()
        widget.deleteLater()
        APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        pump()
