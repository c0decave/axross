"""Ctrl+Z goes to the connection the operation was made on, never to another one
that only has the same name (two virtual machines behind port forwards, two ports
of one host: all ``alice@127.0.0.1``)."""

from __future__ import annotations

from unittest import mock

import pytest

from core import operation_journal as OJ
from core.local_fs import LocalFS
from core.profiles import ConnectionProfile
from core.transfer_worker import TransferDirection, TransferJob, TransferWorker
from tests.test_document_bookmarks import _wait, app, store, win  # noqa: F401 - fixtures


def _profile(which: str, vm: bool, jump: bool = False):
    profile = ConnectionProfile(name=f"box-{which}", protocol="sftp", host="127.0.0.1",
                                port=2222 if jump else 2200 + ord(which), username="alice")
    if jump:  # one private address behind two jump hosts
        profile.proxy_command = f"ssh -W %h:%p jump-{which}"
    if vm:
        profile._host_key_alias = f"vm-virtualbox-{which * 8}"
    return profile


class _Machine:
    """A server of its own that every listing shows as ``alice@127.0.0.1``."""

    name = "alice@127.0.0.1"

    def __init__(self, which: str, vm: bool = True, jump: bool = False):
        self._disk = LocalFS()
        self._axross_profile = _profile(which, vm, jump)

    def exists(self, path):
        return True

    def __getattr__(self, item):
        return getattr(self._disk, item)


def _show(win, machine):
    win.pane._backend = machine
    win._pane_profiles[win.pane] = machine._axross_profile


def _move_on(machine) -> None:
    """The journal of a move made on *machine*, written as the transfer engine writes it."""
    job = TransferJob(source_path="/a/notes", dest_path="/b/notes", direction=TransferDirection.RELAY,
                      filename="notes", move=True)
    job.source_backend = job.dest_backend = machine
    job.operation_id = OJ.new_operation_id()
    TransferWorker._finish_journal(job, status="done")


def _ctrl_z(app, win):
    said, applied = [], []
    with mock.patch.object(win, "_undo_apply", lambda plan, by: applied.append(by[plan.backend][0])), \
            mock.patch("PyQt6.QtWidgets.QMessageBox.question",
                       lambda *a, **k: __import__("PyQt6.QtWidgets").QtWidgets.QMessageBox.StandardButton.Yes), \
            mock.patch("PyQt6.QtWidgets.QMessageBox.information", lambda _w, _t, text, *a: said.append(text)):
        win._undo_last_operation()
        assert _wait(app, lambda: said or applied)
    return said, applied


@pytest.fixture(autouse=True)
def journal(tmp_path, monkeypatch):
    monkeypatch.setenv("AXROSS_OPERATION_JOURNAL", str(tmp_path / "undo.jsonl"))


@pytest.mark.parametrize("vm,jump", [(True, False), (False, False), (False, True)],
                         ids=["virtual-machines", "two-ports", "two-jump-hosts"])
def test_sad_undo_never_goes_to_another_machine_of_the_same_name(app, win, vm, jump):
    first, second = _Machine("a", vm, jump), _Machine("b", vm, jump)
    _move_on(first)
    _show(win, second)  # the first one's pane was closed
    said, applied = _ctrl_z(app, win)
    assert not applied
    assert "alice@127.0.0.1" in said[0] and "nothing was undone" in said[0].lower()
    assert "close" in said[0].lower() and "older steps" in said[0].lower()


@pytest.mark.parametrize("field,value", [("proxy_command", "ssh -W %h:%p two"), ("proxy_username", "u2"),
                                         ("proxy_host", "proxy2"), ("port", 2299)])
def test_sad_the_identity_holds_everything_that_decides_which_machine_answers(field, value):
    first, second = _Machine("a", vm=False), _Machine("a", vm=False)
    setattr(second._axross_profile, field, value)
    assert OJ.connection_key(first) != OJ.connection_key(second)


def _cut_inside_an_item(log) -> None:
    """Pad the journal (blank lines are skipped) until the window starts right after the start of
    one item: its finish is read without it, as with most large batches."""
    data = log.read_bytes()
    edge = len(data) - OJ.MAX_READ_RECENT_BYTES  # where the window begins now
    offset = 0
    for line in data.splitlines(keepends=True):
        offset += len(line)
        if offset > edge and b'"phase":"start"' in line.replace(b" ", b""):
            break
    with log.open("ab") as handle:
        handle.write(b"\n" * (offset - edge))


def test_happy_a_very_large_move_to_trash_can_still_be_undone(app, win, tmp_path):
    from core import trash as T

    fs, files = LocalFS(), tmp_path / "many"
    files.mkdir()
    paths = [files / f"f{i:05d}" for i in range(4600)]
    for path in paths:
        path.write_bytes(b"x")
    with OJ.journal_batch(OJ.new_batch_id(), begin="trash", entries=len(paths)):
        for path in paths:
            T.trash(fs, str(path), root=str(tmp_path))
    log = tmp_path / "undo.jsonl"
    assert log.stat().st_size > OJ.MAX_READ_RECENT_BYTES  # the real window holds only a part
    _cut_inside_an_item(log)
    said, plans = [], []
    with mock.patch.object(win, "_undo_apply", lambda plan, by: plans.append(plan)), \
            mock.patch("PyQt6.QtWidgets.QMessageBox.question",
                       lambda *a, **k: __import__("PyQt6.QtWidgets").QtWidgets.QMessageBox.StandardButton.Yes), \
            mock.patch("PyQt6.QtWidgets.QMessageBox.information", lambda _w, _t, text, *a: said.append(text)):
        win._undo_last_operation()
        assert _wait(app, lambda: said or plans, 60.0)
    assert not said and len(plans[0].parts) == len(paths)


def test_happy_undo_picks_the_right_one_of_two_open_machines(app, win):
    first, second = _Machine("a"), _Machine("b")
    _move_on(second)
    _show(win, first)
    pane = win._add_pane_to_splitter(win._root_splitter, second, profile=second._axross_profile)
    assert pane in win._panes
    said, applied = _ctrl_z(app, win)
    assert applied == [second] and not said


def test_happy_a_reconnect_of_the_same_machine_still_undoes(app, win):
    _move_on(_Machine("a"))
    again = _Machine("a")  # a new session, the same machine
    _show(win, again)
    said, applied = _ctrl_z(app, win)
    assert applied == [again] and not said


def test_edge_an_entry_without_a_connection_is_refused_when_the_name_is_ambiguous(app, win):
    OJ.finish_operation(OJ.new_operation_id(), "move", status="done", source="/a", dest="/b",
                        backend="alice@127.0.0.1", details={"direction": "RELAY",
                                                            "source_backend": "alice@127.0.0.1"})
    first, second = _Machine("a", vm=False), _Machine("b", vm=False)
    _show(win, first)
    win._add_pane_to_splitter(win._root_splitter, second, profile=second._axross_profile)
    said, applied = _ctrl_z(app, win)
    assert not applied and "nothing was undone" in said[0].lower()
