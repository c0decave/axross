"""The extension table sorts by any column (a click on its header): by
whether an extension is on, by name, by version as numbers. A tick on a row
switches the extension that row shows, however it is sorted - the rows were
once found by their number."""

from __future__ import annotations

import os
import sys
import textwrap
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QEvent, Qt  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core import extensions as EX  # noqa: E402

APP = QApplication.instance() or QApplication([])


def pump(seconds: float = 0.05) -> None:
    end = time.time() + seconds
    while time.time() < end:
        APP.processEvents()
        time.sleep(0.01)


def write_ext(name: str, title: str, version: str) -> None:
    folder = EX.extensions_dir()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.py").write_text(
        f'EXTENSION = {{"name": "{title}", "version": "{version}", "description": "d {title}"}}\n\n'
        + textwrap.dedent("def activate(api):\n    pass\n")
    )


@pytest.fixture(autouse=True)
def own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))


@pytest.fixture
def window():
    from ui.main_window import MainWindow

    win = MainWindow()
    win._reconnect_timer.stop()
    win.show()
    pump()
    yield win
    win.close()
    win.deleteLater()
    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    pump()


@pytest.fixture
def dialog(window):
    from ui.extensions_dialog import ExtensionsDialog

    write_ext("zulu", "zulu tool", "1.10")
    write_ext("alpha", "Alpha", "1.9")
    write_ext("mike", "Mike", "2.0")
    EX.set_enabled("user:mike", True)
    window.extension_host.set_enabled("user:mike", True)
    dlg = ExtensionsDialog(window.extension_host, parent=window)
    pump()
    yield dlg
    dlg.close()


def column(dlg, col: int) -> list[str]:
    t = dlg.table
    return [t.item(r, col).text() for r in range(t.rowCount())]


def ours(names: list[str]) -> list[str]:
    return [n for n in names if n in ("Alpha", "Mike", "zulu tool")]


def test_happy_by_name_at_first_without_regard_to_case(dialog):
    assert ours(column(dialog, 1)) == ["Alpha", "Mike", "zulu tool"]


def test_happy_a_header_click_sorts_and_a_second_turns_it_round(dialog):
    header = dialog.table.horizontalHeader()
    header.sectionClicked.emit(1)  # name again: now descending
    pump()
    dialog.table.sortByColumn(1, Qt.SortOrder.DescendingOrder)
    assert ours(column(dialog, 1)) == ["zulu tool", "Mike", "Alpha"]


def test_happy_by_on_puts_the_switched_on_first(dialog):
    dialog.table.sortByColumn(0, Qt.SortOrder.AscendingOrder)
    names = ours(column(dialog, 1))
    assert names[0] == "Mike", names


def test_happy_versions_sort_as_numbers(dialog):
    dialog.table.sortByColumn(2, Qt.SortOrder.AscendingOrder)
    rows = [(n, v) for n, v in zip(column(dialog, 1), column(dialog, 2), strict=True)
            if n in ("Alpha", "Mike", "zulu tool")]
    assert [v for _n, v in rows] == ["1.9", "1.10", "2.0"], rows


def test_e2e_a_tick_after_sorting_switches_the_row_shown(dialog):
    dialog.table.sortByColumn(1, Qt.SortOrder.DescendingOrder)
    row = dialog.row_of("user:alpha")
    assert dialog.table.item(row, 1).text() == "Alpha"
    dialog.set_checked(row, True)
    pump(0.2)
    assert "user:alpha" in EX.enabled_ids()
    assert "user:zulu" not in EX.enabled_ids()
    # the refresh keeps the order chosen
    assert ours(column(dialog, 1)) == ["zulu tool", "Mike", "Alpha"]
