"""Opening a file of another backend: the one dispatch, the private copy, no frozen window.

core.open_dispatch decides the viewer from the file alone; how the bytes
get there is the backend's part. The image viewer, the archive view and
the desktop's application need a file of the local disk: a file of a
server, a phone or the RAM workspace reaches them as a private copy
(core.remote_open), fetched on a worker with progress and Cancel
(ui.remote_fetch), capped, asked about when large, removed when done.
The matrix of every type on every backend is tests/test_open_matrix.py.
"""

from __future__ import annotations

import os
import stat
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from core import open_dispatch as OD  # noqa: E402
from core import remote_open as RO  # noqa: E402
from tests import markdown_heartbeat as HB  # noqa: E402
from tests.test_open_matrix import Wrapped, files, record_openers, wait_for  # noqa: E402

APP = QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def spool(tmp_path, monkeypatch):
    """The copies in a folder of the test's own; none left after it."""
    from core import read_spool

    folder = tmp_path / "spool"
    monkeypatch.setenv(read_spool.SPOOL_DIR_ENV, str(folder))
    yield folder
    for job in list(__import__("ui.remote_fetch", fromlist=["RUNNING"]).RUNNING):
        job.cancel()
    assert RO.live_folders() == []


def _ram(contents: dict[str, bytes]):
    from core.ram_fs import RamFsSession

    backend = RamFsSession(f"remote-open-{time.monotonic_ns()}")
    backend.mkdir("/m")
    for name, data in contents.items():
        with backend.open_write(f"/m/{name}") as fh:
            fh.write(data)
    return backend


def _pane(backend, folder="/m"):
    from ui.file_pane import FilePaneWidget

    pane = FilePaneWidget(backend)
    pane.navigate(folder)
    return pane


def _item(pane, name):
    return next(i for i in pane._model_items() if i.name == name)


# -- the dispatch: the file alone decides ------------------------------------------------------


def test_happy_the_markdown_names_are_the_viewers():
    from ui import markdown_view

    assert OD.MARKDOWN_SUFFIXES == markdown_view.SUFFIXES


@pytest.mark.parametrize("name, header, opener", [
    ("photo.png", None, OD.IMAGE),
    ("gray.pgm", None, OD.IMAGE),
    ("bundle.zip", None, OD.ARCHIVE),
    ("picture", b"\x89PNG\r\n\x1a\n" + b"\0" * 8, OD.IMAGE),    # no name: the content says
    ("png-named.txt", b"\x89PNG\r\n\x1a\n", OD.TEXT),          # a text name is text
    ("shop", b"SQLite format 3\x00", OD.SQLITE),
    ("shop.db", b"not a database", OD.HEX),
    ("notes", b"plain words", OD.TEXT),
    ("blob", b"\x00\x01", OD.HEX),
])
def test_happy_the_opener_comes_from_the_file(name, header, opener):
    abilities = OD.Abilities()
    assert OD.choose(name, abilities, header) == opener


def test_edge_without_previews_pictures_and_databases_go_to_the_editors():
    paranoid = OD.Abilities(previews=False, pdf=True, video=True)
    assert OD.choose("photo.png", paranoid) == OD.HEX
    assert OD.choose("gray.pgm", paranoid) == OD.HEX
    assert OD.choose("doc.pdf", paranoid) == OD.HEX
    assert OD.choose("shop", paranoid, b"SQLite format 3\x00") == OD.HEX
    assert OD.choose("picture", paranoid, b"\x89PNG\r\n\x1a\n") == OD.HEX
    assert OD.choose("notes.md", paranoid) == OD.MARKDOWN


def test_edge_a_text_past_the_open_limit_is_too_large():
    assert OD.choose("huge.log", OD.Abilities(), size=11, limit=10) == OD.TOO_LARGE
    assert OD.choose("huge.bin", OD.Abilities(), size=11, limit=10) == OD.HEX


# -- the private copy --------------------------------------------------------------------------


def test_happy_a_copy_is_private_and_holds_the_bytes(spool):
    backend = _ram({"photo.png": b"\x89PNG data"})
    copy = RO.fetch(backend, "/m/photo.png", "photo.png", limit=1000)
    try:
        assert Path(copy.path).read_bytes() == b"\x89PNG data"
        assert stat.S_IMODE(os.stat(copy.path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(copy.folder).st_mode) == 0o700
        assert Path(copy.folder).parent == spool
        assert RO.live_folders() == [copy.folder]
    finally:
        copy.cleanup()
    assert not os.path.exists(copy.path) and RO.live_folders() == []


@pytest.mark.parametrize("hostile, shown", [
    ("../../etc/passwd.png", "passwd.png"),
    ("..\\..\\evil.png", "evil.png"),
    ("\u202egnp.exe.png", "_gnp.exe.png"),
    (".hidden.zip", "hidden.zip"),
    ("a\nb\x00c.tar.gz", "a_bc.tar.gz"),
    ("", "file"),
    ("...", "file"),
])
def test_edge_a_hostile_remote_name_is_made_safe(hostile, shown):
    assert RO.safe_name(hostile) == shown


def test_sad_a_file_past_the_limit_is_not_read_and_leaves_nothing():
    backend = _ram({"big.zip": b"x" * 100})
    with mock.patch.object(backend, "open_read", wraps=backend.open_read) as reads:
        with pytest.raises(RO.CopyTooLarge):
            RO.fetch(backend, "/m/big.zip", "big.zip", limit=10, size=100)
    reads.assert_not_called()
    with pytest.raises(RO.CopyTooLarge):  # the listing said less than there is
        RO.fetch(backend, "/m/big.zip", "big.zip", limit=10, size=5)
    assert RO.live_folders() == []


def test_sad_a_cancelled_copy_leaves_nothing():
    backend = _ram({"big.zip": b"x" * (3 * RO.CHUNK)})
    with pytest.raises(RO.CopyStopped):
        RO.fetch(backend, "/m/big.zip", "big.zip", limit=10 * RO.CHUNK,
                 cancelled=lambda: True)
    assert RO.live_folders() == []


def test_edge_copies_still_there_at_exit_are_removed():
    backend = _ram({"a.zip": b"zip"})
    copy = RO.fetch(backend, "/m/a.zip", "a.zip", limit=100)
    RO._cleanup_at_exit()
    assert not os.path.exists(copy.folder) and RO.live_folders() == []


# -- the image viewer on a remote backend ------------------------------------------------------


def _png(color) -> bytes:
    import io

    from PIL import Image

    out = io.BytesIO()
    Image.new("RGB", (12, 9), color).save(out, format="PNG")
    return out.getvalue()


def test_happy_a_remote_png_opens_in_the_image_viewer_from_a_private_copy(monkeypatch):
    """The user's report: a PNG on a phone opened in the hex editor (later in
    the media viewer). It opens in the image viewer, as a local one does."""
    from ui import image_viewer as IV
    from ui import viewer_window as VW

    inner = _ram({"a.png": _png((200, 0, 0)), "b.png": _png((0, 200, 0)), "c.txt": b"x"})
    pane = _pane(inner)
    pane._backend = Wrapped(inner, delay=0.2)  # a slow phone: the window must not wait for it
    shown = []
    monkeypatch.setattr(VW, "show_independent", lambda dlg: (shown.append(dlg), dlg.show()))
    monkeypatch.setattr(pane, "_open_hex_editor", lambda *a, **k: pytest.fail("hex editor"))
    heart = HB.Heartbeat()
    pane._open_item(_item(pane, "a.png"))
    assert wait_for(lambda: shown)
    viewer = shown[0]
    try:
        from tests.bg_wait import decoded

        # (decoded in the background since release review 0.15.186, N6-M1)
        assert isinstance(viewer, IV.ImageViewerDialog) and decoded(viewer) and viewer.loaded
        assert viewer._original.pixelColor(0, 0).red() == 200
        assert viewer._siblings == ["/m/a.png", "/m/b.png"]
        assert wait_for(lambda: RO.live_folders() == [])  # decoded: the copy is gone
        viewer._next()  # Prev / Next fetch theirs
        assert wait_for(lambda: viewer.current_path() == "/m/b.png" and viewer._original
                        is not None and viewer._original.pixelColor(0, 0).green() == 200)
        assert RO.live_folders() == []
        turn, gap = heart.stop()
        HB.assert_turn(turn, "remote image viewer")
        HB.assert_responsive(gap, "remote image viewer")
    finally:
        heart.stop()
        pane._backend = inner
        viewer.done(0)
        viewer.deleteLater()
        pane.shutdown()


def test_sad_a_remote_picture_past_the_decoders_cap_is_refused_unread(monkeypatch):
    from core import previews

    backend = _ram({"big.png": _png((1, 2, 3))})
    pane = _pane(backend)
    monkeypatch.setattr(previews, "MAX_INPUT_SIZE", 10)
    record = record_openers(monkeypatch, pane)
    with mock.patch.object(backend, "open_read", wraps=backend.open_read) as reads:
        pane._open_item(_item(pane, "big.png"))
        assert wait_for(lambda: record)
    assert record[0][0] == "box"
    reads.assert_not_called()
    pane.shutdown()


def test_sad_cancel_stops_the_fetch_and_leaves_nothing(monkeypatch):
    from ui import remote_fetch as RF

    backend = Wrapped(_ram({"slow.png": _png((5, 5, 5))}), delay=0.4)
    pane = _pane(backend)
    record = record_openers(monkeypatch, pane)
    pane._open_item(_item(pane, "slow.png"))
    assert wait_for(lambda: RF.RUNNING)
    job = RF.RUNNING[0]
    assert wait_for(lambda: RO.live_folders())  # the copy is on its way
    job.dialog.canceled.emit()  # the progress window's Cancel
    assert not RF.RUNNING and job.cancelled.is_set()
    assert wait_for(lambda: RO.live_folders() == [], 5)  # the worker removed it
    APP.processEvents()
    assert record == []  # nothing opened
    pane.shutdown()


def test_edge_a_large_remote_file_is_fetched_only_after_a_question(monkeypatch):
    monkeypatch.setattr(RO, "CONFIRM_BYTES", 10)
    backend = _ram({"bundle.zip": b"PK\x03\x04" + b"\0" * 64})
    pane = _pane(backend)
    record = record_openers(monkeypatch, pane)
    asked = []
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: asked.append(a[2]) or QMessageBox.StandardButton.No)
    with mock.patch.object(backend, "open_read", wraps=backend.open_read) as reads:
        pane._open_archive_preview("/m/bundle.zip", _item(pane, "bundle.zip"))
    assert len(asked) == 1 and "bundle.zip" in asked[0]
    reads.assert_not_called()
    assert record == []
    pane.shutdown()


# -- the archive view --------------------------------------------------------------------------


def test_happy_a_remote_archive_is_previewed_from_a_copy_the_view_removes(monkeypatch, tmp_path):
    from ui.main_window import MainWindow

    import zipfile

    local_zip = tmp_path / "local.zip"
    with zipfile.ZipFile(local_zip, "w") as zf:
        zf.writestr("inner.txt", "hello")
    backend = _ram({"bundle.zip": local_zip.read_bytes()})
    win = MainWindow()
    win._reconnect_timer.stop()
    pane = win._active_pane
    extracted = []
    monkeypatch.setattr(win, "_archive_extract_to", lambda p: extracted.append(("to", p)))
    monkeypatch.setattr(win, "_archive_extract_all", lambda p, d=None: extracted.append(("here", p)))
    try:
        remote_pane = _pane(backend)
        monkeypatch.setattr(remote_pane, "window", lambda: win)
        remote_pane._open_item(_item(remote_pane, "bundle.zip"))
        assert wait_for(lambda: win._archive_views and win._archive_views[-1].get("copy"))
        view = win._archive_views[-1]
        copy = view["copy"]
        assert view["remote"] == (backend.name, "/m/bundle.zip")
        assert Path(view["path"]).read_bytes() == local_zip.read_bytes()
        win._archive_dock.widget().extract_all.emit()
        assert extracted == [("to", view["path"])]  # no local folder beside it: asked where
        win.open_archive_pane(str(local_zip))  # another archive: the copy goes
        assert not os.path.exists(copy.path) and RO.live_folders() == []
        remote_pane.shutdown()
        assert pane is not None
    finally:
        win._drop_archive_views(0)
        win.close()
        win.deleteLater()


def test_happy_find_files_opens_a_remote_archive_through_its_pane():
    from ui.main_window import MainWindow

    pane = mock.MagicMock()
    owner = SimpleNamespace(_reveal_found=lambda b, p: None, _pane_for_backend=lambda b: pane)
    MainWindow._open_found_archive(owner, object(), "/srv/a.zip", "inner.txt")
    pane._open_archive_preview.assert_called_once_with("/srv/a.zip")


# -- the desktop's application -----------------------------------------------------------------


def test_happy_open_with_the_system_application_gets_a_private_copy(monkeypatch):
    from core import desktop_open
    from ui import file_pane as FP

    if not FP._system_app_offered():
        pytest.skip("no xdg-open platform or external viewers blocked")
    pdf = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
    backend = _ram({"doc.pdf": pdf})
    pane = _pane(backend)
    handed = []
    monkeypatch.setattr(desktop_open, "spawn_opener",
                        lambda path: handed.append((path, Path(path).read_bytes())) or True)
    pane._table.selectRow(next(r for r in range(pane._proxy.rowCount())
                               if pane._proxy.index(r, 0).data() == "doc.pdf"))
    menu = pane._build_context_menu()
    entries = [a for m in [menu] + [a.menu() for a in menu.actions() if a.menu()]
               for a in m.actions()]
    action = next(a for a in entries if a.property("axCommand") == "open-system")
    action.trigger()
    assert wait_for(lambda: handed)
    path, data = handed[0]
    assert data == pdf and RO.live_folders() == [os.path.dirname(path)]
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o400  # read-only: nothing is written back
    RO._cleanup_at_exit()  # (stays for the program until axross exits)
    pane.shutdown()


def test_sad_a_local_executable_is_not_handed_to_another_program(monkeypatch, tmp_path):
    from core import desktop_open
    from core.local_fs import LocalFS

    script = tmp_path / "doc.pdf"
    script.write_bytes(b"%PDF-1.4\n")
    script.chmod(0o755)
    pane = _pane(LocalFS(), str(tmp_path))
    boxes = []
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **k: boxes.append(a[2]))
    monkeypatch.setattr(desktop_open, "spawn_opener", lambda path: pytest.fail("handed over"))
    pane._open_in_system_app(str(script), _item(pane, "doc.pdf"))
    assert wait_for(lambda: boxes) and "executable" in boxes[0]  # (looked at on a worker)
    assert stat.S_IMODE(script.stat().st_mode) == 0o755  # the user's mode, untouched
    pane.shutdown()


# -- the window never waits: a slow backend, every type ----------------------------------------


def test_happy_opening_every_type_on_a_slow_backend_never_holds_the_window(monkeypatch, tmp_path):
    """The owner's hard rule: opening a file must never hang the window. A
    backend that takes 0.3 s for every read and every listing - any read on
    the GUI thread shows as a gap - and a heartbeat on the GUI thread from
    the double-click to the viewer's call, for every row of the matrix."""
    from ui import file_pane as FP

    contents = files(tmp_path)
    contents.pop("huge.log")
    inner = _ram(contents)
    backend = Wrapped(inner, delay=0.3)
    pane = FP.FilePaneWidget(inner)
    pane.navigate("/m")
    pane._backend = backend  # the listing is there; every read from now on is slow
    record = record_openers(monkeypatch, pane)
    measured = {}
    try:
        for item in pane._model_items():
            if item.is_dir or item.name not in contents:
                continue
            before = len(record)
            heart = HB.Heartbeat()
            pane._open_item(item)
            assert wait_for(lambda: len(record) > before, 30), item.name
            turn, gap = heart.stop()
            measured[item.name] = (turn, gap)
            copy = record[before][2]
            if copy is not None:
                copy.cleanup()
            HB.assert_turn(turn, item.name)
            HB.assert_responsive(gap, item.name)
    finally:
        pane._backend = inner
        pane.shutdown()
    longest = max(measured.values(), key=lambda tg: tg[1])
    print(f"\nslow backend: {len(measured)} types opened; longest turn "
          f"{max(t for t, _g in measured.values()):.3f} s, longest gap {longest[1]:.3f} s")
    assert len(measured) == len(contents)

