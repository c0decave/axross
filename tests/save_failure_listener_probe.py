"""Run by tests/test_save_failure_listeners_isolated.py in a pytest of its own (not collected by the
suite: the name does not start with test_): the first test leaves a save-failure listener behind, as
a MainWindow an earlier test kept alive did; the second simulates a full disk and must tell nobody."""

from __future__ import annotations

from core import json_store

TOLD: list[str] = []


def test_1_a_listener_is_left_behind():
    json_store.on_save_failure(lambda what, error: TOLD.append(what))
    assert json_store._SAVE_FAILURE_LISTENERS


def test_2_a_later_full_disk_tells_no_listener_of_an_earlier_test():
    json_store.report_save_failure("bookmarks", OSError(28, "No space left on device"))
    assert TOLD == []
