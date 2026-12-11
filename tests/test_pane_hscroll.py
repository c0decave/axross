"""A pane too narrow for its columns scrolls sideways.

Reported: "kann es sein, dass wir in den panes keinen scrollbalken nach
rechts haben (der fehlt insbesondere dann wenn die panes langsam recht
klein werden)". The file pane laid its columns out to fill the viewport
exactly: in a narrow pane the other columns shrank, then the rightmost
ones stepped aside (hidden) until Name had its floor - the table was
never wider than the pane, no horizontal scroll bar could appear and the
hidden columns could not be reached. The other lists (ui.column_fit:
archive preview, Transfers, search results) squeezed their columns to
"…" instead.

Now a pane wide enough is laid out as before (Name takes the rest, no
empty tail); a narrower one keeps every column the user shows at least
at its floor, Name at its floor, and scrolls. Shift+wheel and a sideways
wheel scroll sideways, the vertical wheel stays vertical."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from ui import column_prefs as CP  # noqa: E402

NAME, SIZE, MODIFIED, PERMISSIONS, OWNER = range(5)
LONG = "holiday-photos-2026-summer-lake-and-mountains.jpg"


def _wheel(widget, dy: int = 0, dx: int = 0, shift: bool = False):
    """Send a wheel event (angle deltas, 120 = one notch) to *widget*."""
    from PyQt6.QtCore import QPoint, QPointF, Qt
    from PyQt6.QtGui import QWheelEvent
    from PyQt6.QtWidgets import QApplication

    pos = QPointF(widget.width() / 2, widget.height() / 2)
    mods = Qt.KeyboardModifier.ShiftModifier if shift else Qt.KeyboardModifier.NoModifier
    event = QWheelEvent(pos, QPointF(widget.mapToGlobal(pos)), QPoint(0, 0), QPoint(dx, dy),
                        Qt.MouseButton.NoButton, mods, Qt.ScrollPhase.NoScrollPhase, False)
    QApplication.sendEvent(widget, event)


class _Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            from PyQt6.QtWidgets import QApplication
        except ImportError:
            raise unittest.SkipTest("PyQt6 not installed")
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.prefs = self.dir / "column_prefs.json"
        patcher = mock.patch.object(CP, "DEFAULT_PATH", self.prefs)
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def _items(count: int = 40, long_at: int | None = 3):
        from models.file_item import FileItem

        return [
            FileItem(
                name=LONG if i == long_at else f"file{i:06d}.txt",
                size=12 * i,
                modified=datetime(2026, 1, 1),
                owner="al",
                group="al",
            )
            for i in range(count)
        ]

    def _pane(self, items=None, width: int = 1000, prefs: dict | None = None):
        from core.local_fs import LocalFS
        from ui.file_pane import FilePaneWidget

        if prefs is not None:
            self.prefs.write_text(json.dumps(prefs), encoding="utf-8")
        pane = FilePaneWidget(LocalFS())
        self.addCleanup(pane.deleteLater)
        pane._model.set_items(self._items() if items is None else items)
        pane.resize(width, 400)
        pane.show()
        self._settle()
        return pane

    def _settle(self, rounds: int = 3) -> None:
        for _ in range(rounds):
            self.app.processEvents()

    def _resize(self, pane, width: int) -> None:
        pane.resize(width, pane.height())
        self._settle()

    @staticmethod
    def _widths(pane) -> list[int]:
        h = pane._table.horizontalHeader()
        return [h.sectionSize(c) for c in range(h.count())]

    @staticmethod
    def _shown(pane) -> list[int]:
        return [c for c in range(pane._model.columnCount())
                if not pane._table.isColumnHidden(c)]

    @staticmethod
    def _overflow(pane) -> int:
        return pane._table.horizontalHeader().length() - pane._table.viewport().width()

    def _narrow_width(self, pane) -> int:
        """A pane width well below Name's floor plus the other columns'."""
        floors = sum(min(pane._preferred_width(c), pane._column_floor(c)) for c in range(1, 5))
        return max(220, (floors + pane._name_floor(300)) * 2 // 3)


class NarrowPaneScrollsTest(_Base):
    def test_happy_a_narrow_pane_shows_the_scroll_bar_and_every_column(self) -> None:
        pane = self._pane()
        self._resize(pane, self._narrow_width(pane))
        self.assertEqual(self._shown(pane), [0, 1, 2, 3, 4])
        self.assertGreater(self._overflow(pane), 0)
        bar = pane._table.horizontalScrollBar()
        self.assertEqual(bar.maximum(), self._overflow(pane))
        self.assertTrue(bar.isVisible())
        w = self._widths(pane)
        self.assertGreaterEqual(w[NAME], pane._name_floor(pane._table.viewport().width()), w)
        for col in range(1, 5):
            least = min(pane._preferred_width(col), pane._column_floor(col))
            self.assertGreaterEqual(w[col], least, (col, w))
        # the far right is reachable: the last column ends at the viewport's edge
        bar.setValue(bar.maximum())
        self._settle()
        h = pane._table.horizontalHeader()
        right = h.sectionViewportPosition(OWNER) + h.sectionSize(OWNER)
        self.assertEqual(right, pane._table.viewport().width())

    def test_happy_a_wide_pane_has_no_scroll_bar_and_no_empty_tail(self) -> None:
        pane = self._pane(width=1400)
        self.assertEqual(self._overflow(pane), 0)
        self.assertEqual(pane._table.horizontalScrollBar().maximum(), 0)
        self.assertEqual(sum(self._widths(pane)), pane._table.viewport().width())
        self.assertGreater(self._widths(pane)[NAME], 400)

    def test_edge_a_column_the_user_hid_stays_hidden_in_a_narrow_pane(self) -> None:
        pane = self._pane(prefs={"version": CP.VERSION, "widths": {}, "hidden": [PERMISSIONS]})
        self._resize(pane, self._narrow_width(pane))
        self.assertEqual(self._shown(pane), [0, 1, 2, 4])
        self._resize(pane, 1500)
        self.assertEqual(self._shown(pane), [0, 1, 2, 4])
        self.assertEqual(self._overflow(pane), 0)

    def test_edge_a_dragged_width_is_kept_while_the_pane_scrolls(self) -> None:
        pane = self._pane(prefs={"version": CP.VERSION, "widths": {str(OWNER): 230},
                                 "hidden": []})
        self._resize(pane, self._narrow_width(pane))
        self.assertEqual(self._widths(pane)[OWNER], 230)
        self.assertGreater(self._overflow(pane), 0)

    def test_sad_a_tiny_pane_does_not_break(self) -> None:
        pane = self._pane()
        for width in (120, 40, 1, 700):
            self._resize(pane, width)
        self.assertEqual(self._shown(pane), [0, 1, 2, 3, 4])
        self.assertGreaterEqual(min(self._widths(pane)),
                                pane._table.horizontalHeader().minimumSectionSize())


class SplitterResizeTest(_Base):
    """Dragging the splitter back and forth: the same width always gives
    the same columns, a narrower pane never a wider column, and the
    prefs file is never written."""

    def _splitter_pane(self):
        from core.local_fs import LocalFS
        from PyQt6.QtCore import Qt
        from PyQt6.QtWidgets import QLabel, QSplitter
        from ui.file_pane import FilePaneWidget

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.addCleanup(splitter.deleteLater)
        pane = FilePaneWidget(LocalFS())
        pane._model.set_items(self._items())
        other = QLabel("other pane")
        other.setMinimumWidth(1)
        pane.setMinimumWidth(1)
        splitter.addWidget(pane)
        splitter.addWidget(other)
        splitter.resize(1400, 400)
        splitter.show()
        self._settle()
        return splitter, pane

    def test_happy_back_and_forth_neither_jitters_nor_writes_prefs(self) -> None:
        splitter, pane = self._splitter_pane()
        total = splitter.width() - splitter.handleWidth()
        seen: dict[int, list[int]] = {}
        sweep = list(range(1100, 199, -23))
        previous = None
        for width in sweep + sweep[::-1]:
            splitter.setSizes([width, total - width])
            self._settle()
            got = pane._table.viewport().width()
            layout = self._widths(pane)
            self.assertEqual(self._shown(pane), [0, 1, 2, 3, 4], width)
            self.assertGreaterEqual(sum(layout), got, (width, layout))
            if got in seen:
                self.assertEqual(layout, seen[got], f"another layout at {got}px")
            seen[got] = layout
            if previous is not None and width < previous[0]:
                # narrower: no column grows
                for col in range(5):
                    self.assertLessEqual(layout[col], previous[1][col], (width, col))
            previous = (width, layout)
        self.assertFalse(self.prefs.exists(), "a resize wrote the column prefs")

    def test_happy_once_scrolling_the_columns_stand_still(self) -> None:
        """Past the point where scrolling starts the other columns keep the
        widths the shrinking ended at: nothing jumps back to the preferred
        widths, nothing keeps moving under the mouse."""
        splitter, pane = self._splitter_pane()
        total = splitter.width() - splitter.handleWidth()
        layouts = []
        for width in range(420, 200, -20):
            splitter.setSizes([width, total - width])
            self._settle()
            self.assertGreater(self._overflow(pane), 0, width)
            layouts.append(self._widths(pane)[1:])
        self.assertEqual(len({tuple(x) for x in layouts}), 1, layouts)


class WheelTest(_Base):
    def _scrolling_pane(self):
        pane = self._pane(self._items(400))
        self._resize(pane, self._narrow_width(pane))
        self.assertGreater(self._overflow(pane), 0)
        return pane

    def test_happy_shift_wheel_scrolls_sideways(self) -> None:
        pane = self._scrolling_pane()
        hbar, vbar = pane._table.horizontalScrollBar(), pane._table.verticalScrollBar()
        _wheel(pane._table.viewport(), dy=-120, shift=True)  # wheel down: right
        self._settle()
        self.assertGreater(hbar.value(), 0)
        self.assertEqual(vbar.value(), 0)
        right = hbar.value()
        _wheel(pane._table.viewport(), dy=120, shift=True)  # wheel up: left
        self._settle()
        self.assertLess(hbar.value(), right)
        self.assertEqual(vbar.value(), 0)

    def test_happy_a_sideways_wheel_or_touchpad_scrolls_sideways(self) -> None:
        pane = self._scrolling_pane()
        hbar, vbar = pane._table.horizontalScrollBar(), pane._table.verticalScrollBar()
        _wheel(pane._table.viewport(), dx=-120)
        self._settle()
        self.assertGreater(hbar.value(), 0)
        self.assertEqual(vbar.value(), 0)

    def test_sad_the_plain_wheel_stays_vertical(self) -> None:
        pane = self._scrolling_pane()
        hbar, vbar = pane._table.horizontalScrollBar(), pane._table.verticalScrollBar()
        _wheel(pane._table.viewport(), dy=-120)
        self._settle()
        self.assertGreater(vbar.value(), 0)
        self.assertEqual(hbar.value(), 0)

    def test_edge_shift_wheel_without_anything_to_the_side_keeps_qt_behaviour(self) -> None:
        pane = self._pane(self._items(400), width=1400)
        self.assertEqual(pane._table.horizontalScrollBar().maximum(), 0)
        _wheel(pane._table.viewport(), dy=-120, shift=True)
        self._settle()
        self.assertGreater(pane._table.verticalScrollBar().value(), 0)


class CurrentCellVisibleTest(_Base):
    def test_happy_the_keyboard_keeps_the_current_cell_in_view(self) -> None:
        from PyQt6.QtCore import Qt
        from PyQt6.QtTest import QTest

        pane = self._pane(self._items(400))
        self._resize(pane, self._narrow_width(pane))
        table = pane._table
        table.setFocus()
        table.setCurrentIndex(pane._proxy.index(0, NAME))
        self._settle()
        port = table.viewport().rect()

        def assert_in_view(what: str) -> None:
            rect = table.visualRect(table.currentIndex())
            self.assertTrue(port.contains(rect.topLeft()) and port.contains(rect.bottomRight())
                            or (rect.width() > port.width() and rect.left() <= 0),
                            (what, rect, port))

        for _ in range(4):
            QTest.keyClick(table, Qt.Key.Key_Right)
            self._settle()
        self.assertEqual(table.currentIndex().column(), OWNER)
        self.assertGreater(table.horizontalScrollBar().value(), 0)
        assert_in_view("right to Owner")
        for _ in range(60):
            QTest.keyClick(table, Qt.Key.Key_Down)
        self._settle()
        assert_in_view("down in Owner")
        QTest.keyClick(table, Qt.Key.Key_End)
        self._settle()
        assert_in_view("End")
        for _ in range(4):
            QTest.keyClick(table, Qt.Key.Key_Left)
            self._settle()
        self.assertEqual(table.currentIndex().column(), NAME)
        self.assertEqual(table.horizontalScrollBar().value(), 0)
        assert_in_view("back to Name")


class OverlaysWhileScrolledTest(_Base):
    def _scrolled(self, pane, value: int) -> None:
        pane._table.horizontalScrollBar().setValue(value)
        self._settle()

    def test_happy_the_drop_frame_and_label_stay_in_place(self) -> None:
        from PyQt6.QtCore import QPoint, Qt

        pane = self._pane()
        self._resize(pane, self._narrow_width(pane))
        self._scrolled(pane, 40)
        port = pane._table.viewport()
        row_y = pane._table.visualRect(pane._proxy.index(2, 0)).center().y()
        pos = QPoint(60, row_y)
        pane._show_drop_hint(pos, "/tmp", Qt.DropAction.CopyAction)
        label_at = pane._drop_hint.pos()
        self.assertEqual(pane._drop_row_marker.geometry().left(), 0)
        self.assertEqual(pane._drop_row_marker.width(), port.width())
        for value in (0, self._overflow(pane), 17):
            self._scrolled(pane, value)
            self.assertEqual(pane._drop_row_marker.x(), 0, value)
            self.assertEqual(pane._drop_row_marker.width(), port.width(), value)
            self.assertEqual(pane._drop_hint.pos(), label_at, value)
        pane._hide_drop_hint()
        self.assertFalse(pane._drop_row_marker.isVisible())

    def test_happy_the_empty_folder_hint_stays_in_the_middle(self) -> None:
        pane = self._pane(items=[])
        pane._empty_hint.update()
        self._resize(pane, self._narrow_width(pane))
        label = pane._empty_hint.label
        self.assertTrue(label.isVisible())
        if self._overflow(pane) <= 0:
            self.skipTest("the empty listing fits; nothing scrolls")
        port = pane._table.viewport()
        middle = lambda: label.geometry().center().x()  # noqa: E731
        expected = middle()
        self._scrolled(pane, self._overflow(pane))
        self.assertLessEqual(abs(middle() - expected), 1)
        self.assertLessEqual(abs(middle() - port.width() // 2), 2)


class NameDividerWhileScrollingTest(_Base):
    def _drag_divider(self, pane, dx: int) -> None:
        from PyQt6.QtCore import QPoint, Qt
        from PyQt6.QtTest import QTest

        h = pane._table.horizontalHeader()
        vp = h.viewport()
        x = h.sectionViewportPosition(NAME) + h.sectionSize(NAME) - 1
        y = h.height() // 2
        QTest.mousePress(vp, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
                         QPoint(x, y))
        for step in range(1, 6):
            QTest.mouseMove(vp, QPoint(x + dx * step // 5, y))
        QTest.mouseRelease(vp, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
                           QPoint(x + dx, y))
        self._settle()

    def test_happy_dragging_names_divider_while_scrolling_widens_name_alone(self) -> None:
        pane = self._pane()
        self._resize(pane, self._narrow_width(pane))
        before = self._widths(pane)
        self.assertGreater(self._overflow(pane), 0)
        self._drag_divider(pane, 60)
        after = self._widths(pane)
        self.assertEqual(after[NAME], before[NAME] + 60, (before, after))
        self.assertEqual(after[1:], before[1:])
        self.assertFalse(self.prefs.exists(), "Name's width is never a pref")
        # back below its floor: Name keeps the floor
        self._drag_divider(pane, -400)
        self.assertEqual(self._widths(pane), before)

    def test_edge_the_pane_catching_up_ends_the_dragged_width(self) -> None:
        pane = self._pane()
        self._resize(pane, self._narrow_width(pane))
        self._drag_divider(pane, 60)
        self._resize(pane, 1600)
        self.assertIsNone(pane._name_wish)
        self.assertEqual(self._overflow(pane), 0)
        self._resize(pane, self._narrow_width(pane))
        self.assertEqual(self._widths(pane)[NAME],
                         pane._name_floor(pane._table.viewport().width()))

    def test_guard_a_wide_pane_still_moves_space_to_the_next_column(self) -> None:
        pane = self._pane(width=1500)
        before = self._widths(pane)
        self._drag_divider(pane, 20)  # Size has 30 px above its minimum
        after = self._widths(pane)
        self.assertEqual(after[NAME], before[NAME] + 20, (before, after))
        self.assertEqual(after[SIZE], before[SIZE] - 20)
        self.assertEqual(sum(after), pane._table.viewport().width())


class ResizeTimeBudgetTest(_Base):
    """The GUI must never freeze: resizing a pane of 20 000 entries across
    the point where it starts to scroll stays fast."""

    def test_budget_resizing_a_20k_pane_stays_fast(self) -> None:
        pane = self._pane(self._items(20000, long_at=12345), width=1400)
        widths = list(range(1400, 250, -50)) + list(range(250, 1400, 50))
        slowest = 0.0
        started = time.perf_counter()
        for width in widths:
            t0 = time.perf_counter()
            self._resize(pane, width)
            slowest = max(slowest, time.perf_counter() - t0)
        took = time.perf_counter() - started
        self.assertLess(slowest, 0.25, f"one resize took {slowest:.3f}s")
        self.assertLess(took, 3.0, f"{len(widths)} resizes took {took:.3f}s")


class OtherListsScrollTest(_Base):
    """The lists laid out by ui.column_fit: too narrow for the labels,
    each column keeps its label and the view scrolls sideways."""

    def _check(self, view) -> None:
        from PyQt6.QtWidgets import QAbstractItemView

        h = view.horizontalHeader() if hasattr(view, "horizontalHeader") else view.header()
        self.assertEqual(view.horizontalScrollMode(), QAbstractItemView.ScrollMode.ScrollPerPixel)
        shown = [c for c in range(h.count()) if not h.isSectionHidden(c)]
        for c in shown:
            self.assertGreaterEqual(h.sectionSize(c),
                                    min(h.sectionSizeHint(c), max(view.sizeHintForColumn(c), 1)),
                                    c)
        total = sum(h.sectionSize(c) for c in shown)
        self.assertGreater(total, view.viewport().width())
        bar = view.horizontalScrollBar()
        self.assertEqual(bar.maximum(), total - view.viewport().width())
        _wheel(view.viewport(), dy=-120, shift=True)
        self._settle()
        self.assertGreater(bar.value(), 0)

    def test_happy_the_transfer_list_scrolls(self) -> None:
        from PyQt6.QtCore import QObject, pyqtSignal
        from core.transfer_worker import TransferDirection, TransferJob
        from ui.transfer_dock import TransferDock

        class Signals(QObject):
            job_added = pyqtSignal(object)
            job_updated = pyqtSignal(str)
            job_finished = pyqtSignal(str)
            job_error = pyqtSignal(str, str)

        signals = Signals()
        dock = TransferDock(signals)
        signals.all_jobs = lambda: list(dock._model._jobs)
        self.addCleanup(dock.deleteLater)
        dock._set_idle(False)
        for i in range(20):
            dock._model.add_job(TransferJob(
                job_id=f"j{i}", source_path=f"/a/f{i:05d}.bin", dest_path=f"/b/f{i:05d}.bin",
                filename=f"a-rather-long-file-name-{i:05d}.bin",
                direction=TransferDirection.UPLOAD, total_bytes=4096))
        dock.resize(1000, 300)
        dock.show()
        self._settle(5)
        dock.resize(200, 300)
        self._settle(5)
        self._check(dock._table)

    def test_happy_the_archive_preview_scrolls(self) -> None:
        from PyQt6.QtGui import QStandardItem, QStandardItemModel
        from PyQt6.QtWidgets import QTreeView
        from ui.column_fit import ColumnFitter

        # The archive pane's own view setup (ui.archive_pane): a QTreeView
        # with ColumnFitter(fill=0).
        tree = QTreeView()
        self.addCleanup(tree.deleteLater)
        model = QStandardItemModel(0, 4)
        model.setHorizontalHeaderLabels(["Name", "Size", "Compressed", "Modified"])
        for i in range(30):
            model.appendRow([QStandardItem(f"member-{i:03d}-with-a-longer-name.txt"),
                             QStandardItem("12.3 KiB"), QStandardItem("4.1 KiB"),
                             QStandardItem("2026-12-10 12:00")])
        tree.setModel(model)
        ColumnFitter(tree, fill=0)
        tree.resize(160, 300)
        tree.show()
        self._settle(5)
        self._check(tree)


if __name__ == "__main__":
    unittest.main()
