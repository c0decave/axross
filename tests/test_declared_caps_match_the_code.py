"""The capabilities a backend declares are the ones its code has.

Review round 3 found:

* ``can_symlink=True`` for NFS, SCP, Telnet, RSH (Telnet's caps), rsync
  and iSCSI, none of which has a ``symlink()``.
* MTP inherited ``supports_symlinks`` / ``supports_hardlinks = True``
  from LocalFS - the pane read them and offered "New symlink" - while
  its symlink() / hardlink() always raise.
* RamFs and Git declared ``has_disk_usage`` and answered (0, 0, 0).
* ``CLOUD_CAPS.can_server_side_copy`` was False although OneDrive,
  Google Drive and Dropbox copy natively: a failed native copy fell
  back to a client-side stream copy instead of being reported.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core import backend_registry as br  # noqa: E402


def _classes():
    br.ensure_initialized()
    for info in br.all_backends():
        try:
            cls = getattr(importlib.import_module(info.module), info.class_name)
        except Exception:  # noqa: BLE001 - an optional SDK that is not installed
            continue
        yield info, cls


def _defines(cls, name: str) -> bool:
    skip = {"SessionLifecycle", "object", "Protocol", "FileBackend"}
    return any(name in vars(k) for k in cls.__mro__ if k.__name__ not in skip)


def test_sad_can_symlink_only_where_symlink_exists() -> None:
    wrong = [
        info.protocol_id
        for info, cls in _classes()
        if info.capabilities.can_symlink and not _defines(cls, "symlink")
    ]
    assert wrong == []
    for proto in ("nfs", "scp", "telnet", "rsh", "rsync", "iscsi"):
        assert br.get(proto).capabilities.can_symlink is False


def test_sad_supports_symlinks_agrees_with_can_symlink() -> None:
    """What the pane reads (``supports_symlinks``) and what the registry
    says (``can_symlink``) must not disagree."""
    wrong = [
        (info.protocol_id, cls.__name__)
        for info, cls in _classes()
        if bool(getattr(cls, "supports_symlinks", False)) != bool(info.capabilities.can_symlink)
    ]
    assert wrong == []


def test_sad_mtp_does_not_offer_links() -> None:
    from core.mtp_client import MtpSession

    assert MtpSession.supports_symlinks is False
    assert MtpSession.supports_hardlinks is False


def test_sad_ramfs_disk_usage_is_real() -> None:
    from core.ram_fs import RamFsSession

    s = RamFsSession("caps", max_bytes=1000)
    with s.open_write("/a") as fh:
        fh.write(b"x" * 100)
    assert s.disk_usage("/") == (1000, 100, 900)
    assert br.get("ramfs").capabilities.has_disk_usage is True


def test_sad_git_does_not_claim_disk_usage() -> None:
    caps = br.get("git").capabilities
    assert caps.has_disk_usage is False
    assert caps.can_chmod == br.DBFS_CAPS.can_chmod  # the rest stays DBFS


@pytest.mark.parametrize("proto", ["onedrive", "sharepoint", "gdrive", "dropbox"])
def test_sad_cloud_backends_declare_their_native_copy(proto) -> None:
    assert br.get(proto).capabilities.can_server_side_copy is True


# -- can_create / can_mkdir: what the file pane offers in a folder ------------------------
#
# The empty-folder hint, New Folder (F7), New File and Paste refuse where a backend
# declares it creates nothing (ui.pane_hints.declared_create). A wrong False
# takes New Folder, uploads and Paste from a backend that has them (PJL
# re-enables what GOPHER_CAPS switches off); a wrong True offers what only
# raises.

#: protocol id -> (can_create, can_mkdir), for every backend that is not (True, True).
CREATE_TABLE = {
    "cisco-telnet": (False, False),
    "gopher": (False, False),
    "ldap": (False, False),
    "pop3": (False, False),
    "slp": (False, False),
    "svn": (False, False),
    "wmi": (False, False),
    "nntp": (True, False),   # an article is posted (open_write); groups are the server's
    "tftp": (True, False),   # files are uploaded; no folders
}


def _class_index() -> dict:
    """Every class defined in core/ by name: (its AST node, its file), read
    from the source - no import, so a backend whose SDK is not installed
    is checked as well."""
    import ast

    index: dict = {}
    for path in sorted((Path(__file__).resolve().parents[1] / "core").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                index.setdefault(node.name, (node, path))
    return index


def _only_raises(index: dict, class_name: str, name: str) -> bool | None:
    """Whether the method *name* of the core class *class_name* (or the
    first base, by name, that defines it) is one ``raise`` - a docstring
    aside. None when it cannot be found in core/."""
    import ast

    todo, seen = [class_name], set()
    while todo:
        current = todo.pop(0)
        if current in seen or current not in index:
            continue
        seen.add(current)
        node, _path = index[current]
        for item in node.body:
            if isinstance(item, ast.FunctionDef) and item.name == name:
                body = item.body
                if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value,
                                                                         ast.Constant):
                    body = body[1:]
                return len(body) == 1 and isinstance(body[0], ast.Raise)
        todo.extend(ast.unparse(base).rsplit(".", 1)[-1] for base in node.bases)
    return None


def _registered():
    br.ensure_initialized()
    return br.all_backends()


@pytest.mark.parametrize("info", _registered(), ids=lambda i: i.protocol_id)
def test_happy_can_create_and_can_mkdir_per_backend(info) -> None:
    """Every registered backend - read from the registry, no import: none
    is left out because its SDK is missing."""
    caps = info.capabilities
    assert (caps.can_create, caps.can_mkdir) == CREATE_TABLE.get(info.protocol_id,
                                                                 (True, True))


def test_happy_the_create_table_names_registered_backends() -> None:
    known = {info.protocol_id for info in _registered()}
    assert set(CREATE_TABLE) <= known


def test_happy_pjl_keeps_new_folder_upload_and_paste() -> None:
    """PJL shares GOPHER_CAPS but writes and makes folders on many stacks."""
    caps = br.get("pjl").capabilities
    assert caps.can_create is True and caps.can_mkdir is True
    assert br.GOPHER_CAPS.can_create is False


def test_sad_the_create_flags_match_the_code() -> None:
    """can_create False exactly where mkdir and open_write only raise;
    can_mkdir False exactly where mkdir only raises. Read from the source
    of every registered backend (no import): one whose methods cannot be
    found fails here, by name - it is never skipped."""
    index = _class_index()
    wrong, unknown = [], []
    for info in _registered():
        mkdir_raises = _only_raises(index, info.class_name, "mkdir")
        write_raises = _only_raises(index, info.class_name, "open_write")
        if mkdir_raises is None or write_raises is None:
            unknown.append(info.protocol_id)
            continue
        caps = info.capabilities
        if caps.can_create != (not (mkdir_raises and write_raises)):
            wrong.append((info.protocol_id, "can_create", caps.can_create))
        if caps.can_mkdir != (not mkdir_raises):
            wrong.append((info.protocol_id, "can_mkdir", caps.can_mkdir))
    assert unknown == [], f"mkdir / open_write not found in core/ for: {unknown}"
    assert wrong == []


def test_sad_the_file_pane_reads_the_declared_flags() -> None:
    """ui.pane_hints.declared_create goes by the registry entry of the
    backend's class (no request to the connection)."""
    pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")
    from core.ram_fs import RamFsSession
    from ui.pane_hints import declared_create

    for protocol_id, expected in CREATE_TABLE.items():
        info = br.get(protocol_id)
        stand_in = type(info.class_name, (RamFsSession,), {})()
        assert declared_create(stand_in) == expected, protocol_id
    assert declared_create(RamFsSession()) == (True, True)
