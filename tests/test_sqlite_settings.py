"""core.sqlite_settings: the SQLite browser's three settings.

Rows per page, the backup before the first change, read-only by default -
each stored in settings.json, each reading as its default when the file
holds something else (it is hand-editable).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import open_limits as OL  # noqa: E402
from core import sqlite_settings as SS  # noqa: E402


@pytest.fixture
def store(tmp_path, monkeypatch):
    path = tmp_path / "settings.json"
    monkeypatch.setattr(OL, "SETTINGS_PATH", path)
    return path


def test_happy_the_defaults(store):
    assert SS.page_rows() == SS.DEFAULT_PAGE_ROWS == 200
    assert SS.backup_before_write() is True
    assert SS.open_read_only() is False
    assert not store.exists()        # reading writes nothing


def test_happy_each_setting_is_stored_and_read_back(store):
    SS.set_page_rows(500)
    SS.set_backup_before_write(False)
    SS.set_open_read_only(True)
    assert (SS.page_rows(), SS.backup_before_write(), SS.open_read_only()) == (500, False, True)
    assert json.loads(store.read_text()) == {
        SS.PAGE_ROWS: 500, SS.BACKUP: False, SS.READ_ONLY: True}
    SS.set_page_rows(SS.MIN_PAGE_ROWS)
    SS.set_page_rows(SS.MAX_PAGE_ROWS)
    assert SS.page_rows() == SS.MAX_PAGE_ROWS


def test_happy_other_keys_of_the_file_stay(store):
    store.write_text(json.dumps({"max_open_mb": 64, "future": [1]}))
    SS.set_open_read_only(True)
    assert json.loads(store.read_text()) == {"max_open_mb": 64, "future": [1],
                                             SS.READ_ONLY: True}


@pytest.mark.parametrize("value", [0, 49, 5001, -200, "200", 200.0, True, None, [200]])
def test_sad_a_hand_edited_page_size_reads_as_the_default(store, value):
    store.write_text(json.dumps({SS.PAGE_ROWS: value}))
    assert SS.page_rows() == SS.DEFAULT_PAGE_ROWS


@pytest.mark.parametrize("value", [0, 1, "yes", "false", None, [], {}])
def test_sad_a_hand_edited_switch_reads_as_the_default(store, value):
    store.write_text(json.dumps({SS.BACKUP: value, SS.READ_ONLY: value}))
    assert SS.backup_before_write() is SS.DEFAULT_BACKUP
    assert SS.open_read_only() is SS.DEFAULT_READ_ONLY


def test_sad_a_value_out_of_range_is_not_stored(store):
    for bad in (0, 49, 5001, "200", True, 200.5):
        with pytest.raises(ValueError):
            SS.set_page_rows(bad)
    for bad in (0, 1, "on", None):
        with pytest.raises(ValueError):
            SS.set_backup_before_write(bad)
        with pytest.raises(ValueError):
            SS.set_open_read_only(bad)
    assert not store.exists()


def test_edge_a_broken_settings_file_reads_as_the_defaults(store):
    store.write_text("{ not json")
    assert SS.page_rows() == 200 and SS.backup_before_write() and not SS.open_read_only()
    store.write_text(json.dumps([1, 2, 3]))
    assert SS.page_rows() == 200
