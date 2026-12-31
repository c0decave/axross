"""The duplicate and search indexes file rows under the connection's name, which two machines
can share: nothing changes a file from a row unless the row was found on that very machine."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from core import cas as CAS
from core import metadata_index as MX
from core.local_fs import LocalFS
from tests.test_undo_same_name import _Machine as _Same


class _Machine(_Same):
    def exists(self, path):
        return LocalFS().exists(path)


BID = "_Machine:alice@127.0.0.1"


@pytest.fixture
def clone(tmp_path):
    """Two identical files, and a database: the machines of the test share the disk, as clones."""
    tree = tmp_path / "tree"
    tree.mkdir()
    for name in ("one", "two"):
        (tree / name).write_bytes(b"same content")
    return tree, tmp_path / "cas.db"


def _trash_from(backend, tree, db, trash_root):
    groups = CAS.duplicates(db, "sha256")
    return CAS.delete_duplicates([groups[0][1]], groups, {BID: backend}, db_path=db,
                                 trash_root=str(trash_root))


def test_sad_a_duplicate_of_another_machine_is_not_trashed(clone, tmp_path):
    tree, db = clone
    CAS.rebuild(_Machine("a", vm=False, jump=True), str(tree), backend_id=BID, db_path=db,
                read_missing=True)
    done = _trash_from(_Machine("b", vm=False, jump=True), tree, db, tmp_path)
    assert not done.removed and "index" in done.refused[0][1].lower()
    assert (tree / "one").exists() and (tree / "two").exists()
    done = _trash_from(_Machine("a", vm=False, jump=True), tree, db, tmp_path)
    assert len(done.removed) == 1


def test_sad_a_row_that_does_not_say_its_machine_is_not_acted_on(clone, tmp_path):
    tree, db = clone
    machine = _Machine("a", vm=False)
    CAS.rebuild(machine, str(tree), backend_id=BID, db_path=db, read_missing=True)
    for entry in CAS.list_for_backend(db, BID):  # as an index of an older release
        CAS.upsert(db, BID, entry.path, entry.algorithm, entry.value, entry.size)
    done = _trash_from(machine, tree, db, tmp_path)
    assert not done.removed and done.refused


@pytest.mark.parametrize("index", ["duplicates", "search"])
def test_sad_a_virtual_machine_is_not_indexed(clone, index):
    tree, db = clone
    machine = _Machine("a", vm=True)
    with pytest.raises(ValueError, match="virtual machine"):
        if index == "duplicates":
            CAS.rebuild(machine, str(tree), backend_id=BID, db_path=db, read_missing=True)
        else:
            MX.reindex_dir(machine, str(tree), backend_id=BID, db_path=db)
    assert not SimpleNamespace(rows=CAS.list_for_backend(db, BID)).rows
