"""Every type in a proper viewer, the same on every backend: sound, video,
fonts, HTML, HEIC and office documents, dragging into another program.

A sound file plays in axross' media player (no longer the hex editor); a
remote video is fetched with progress and a question past 64 MB instead of
being refused past the open size limit; a font opens in the font preview;
HTML can be drawn safely (Open With); a HEIC picture without a Qt plugin
and an office document go to the desktop's application with a note; a
remote file dragged into another program arrives as its local copy,
fetched in the background; closing the archive dock removes a remote
archive's copy. Whether a backend's file is opened in place or copied is
decided by its class' capabilities. The matrix of all of it is
tests/test_open_matrix.py.
"""

from __future__ import annotations

import ast
import os
import stat
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtCore import QMetaType, QUrl  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from core import open_dispatch as OD  # noqa: E402
from core import remote_open as RO  # noqa: E402
from tests import markdown_heartbeat as HB  # noqa: E402
from tests.test_open_matrix import Wrapped, record_openers, wait_for  # noqa: E402

APP = QApplication.instance() or QApplication([])
ROOT = Path(__file__).resolve().parents[1]
FONT = Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")


@pytest.fixture(autouse=True)
def spool(tmp_path, monkeypatch):
    from core import read_spool
    from ui import remote_drag, remote_fetch

    monkeypatch.setenv(read_spool.SPOOL_DIR_ENV, str(tmp_path / "spool"))
    before = {id(w) for w in APP.topLevelWidgets()}
    yield
    # Every window a test opened goes with it: a media viewer left open went
    # on fetching its folder's next items - into the spool of a later test
    # (test_open_matrix then found a copy of photo.png it never made).
    from PyQt6 import sip

    for widget in APP.topLevelWidgets():
        if id(widget) not in before and not sip.isdeleted(widget) and widget.isWindow():
            closer = getattr(widget, "done", None)
            try:
                closer(0) if callable(closer) else widget.close()
            except RuntimeError:  # gone meanwhile
                pass
    from ui import background_task

    # What a test left queued runs now, in this test's spool, not in the
    # next test's: a drag's deferred fetch (remote_drag: QTimer 0) fired in
    # test_open_matrix and left a copy of photo.png there.
    wait_for(lambda: False, 0.2)
    for task in list(background_task.RUNNING):
        task.cancel()
    for job in list(remote_fetch.RUNNING):
        job.cancel()
    for copy in list(remote_drag._COPIES.values()):
        copy.cleanup()
    remote_drag._COPIES.clear()
    remote_drag._FETCHING.clear()
    assert wait_for(lambda: RO.live_folders() == [], 5), RO.live_folders()


def _ram(contents: dict[str, bytes]):
    from core.ram_fs import RamFsSession

    backend = RamFsSession(f"viewers-{time.monotonic_ns()}")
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


# -- the dispatch ------------------------------------------------------------------------------


def test_happy_the_dispatch_knows_sound_fonts_and_documents():
    abilities = OD.Abilities()
    for name in ("a.mp3", "a.flac", "a.ogg", "a.wav", "a.opus", "a.m4a", "a.aac"):
        assert OD.choose(name, abilities) == OD.AUDIO, name
    for name in ("a.ttf", "a.otf", "a.woff", "a.woff2"):
        assert OD.choose(name, abilities) == OD.FONT, name
    for name in ("a.docx", "a.xlsx", "a.pptx", "a.odt", "a.doc", "a.rtf", "a.heic"):
        assert OD.choose(name, abilities) == OD.SYSTEM, name
    assert OD.choose("a.heic", OD.Abilities(heif=True)) == OD.IMAGE
    assert OD.choose("a.webm", abilities) == OD.VIDEO  # a video container first
    assert OD.choose("a.html", abilities) == OD.TEXT  # safe by default
    paranoid = OD.Abilities(previews=False)
    assert OD.choose("a.mp3", paranoid) == OD.HEX and OD.choose("a.ttf", paranoid) == OD.HEX


def test_happy_the_sound_names_are_the_media_players():
    source = (ROOT / "resources" / "extensions" / "media_player.py").read_text()
    tree = ast.parse(source)
    suffixes = next(ast.literal_eval(node.value) for node in tree.body
                    if isinstance(node, ast.Assign)
                    and getattr(node.targets[0], "id", "") == "AUDIO_SUFFIXES")
    assert set(OD.AUDIO_EXTENSIONS) == set(suffixes) - {".webm"}


# -- local path or copy: by the class' capabilities --------------------------------------------


def _registered_classes():
    import importlib

    from core import backend_registry

    for info in backend_registry.all_backends():
        try:
            cls = getattr(importlib.import_module(info.module), info.class_name)
        except Exception:  # noqa: BLE001 - an optional dependency missing here
            continue
        yield info, cls


def test_happy_every_backend_class_is_opened_in_place_or_copied_by_its_capabilities():
    from ui.remote_fetch import is_local

    seen = 0
    for info, cls in _registered_classes():
        backend = object.__new__(cls)
        assert RO.is_local_backend(backend) is info.capabilities.is_local, info.protocol_id
        assert is_local(backend) is info.capabilities.is_local, info.protocol_id
        sub = type(f"Custom{cls.__name__}", (cls,), {})  # a subclass: its base's capabilities
        assert RO.is_local_backend(object.__new__(sub)) is info.capabilities.is_local
        seen += 1
    assert seen >= 20


def test_edge_an_unregistered_backend_is_copied_unless_it_is_a_localfs():
    from core.local_fs import LocalFS

    assert RO.is_local_backend(LocalFS()) is True
    assert RO.is_local_backend(type("Mine", (LocalFS,), {})()) is True
    assert RO.is_local_backend(Wrapped(LocalFS())) is False
    assert RO.is_local_backend(object()) is False


# -- sound -------------------------------------------------------------------------------------


def test_happy_a_double_click_on_a_sound_file_plays_it_in_the_media_player(monkeypatch):
    backend = _ram({"song.mp3": b"ID3\x04" + b"\0" * 64})
    pane = _pane(backend)
    record = record_openers(monkeypatch, pane)
    pane._open_item(_item(pane, "song.mp3"))
    assert wait_for(lambda: record)
    assert record[0][:2] == ("audio", "/m/song.mp3")
    pane.shutdown()


def test_happy_the_main_window_runs_the_players_own_play_entry(monkeypatch):
    from ui.main_window import MainWindow

    win = MainWindow()
    win._reconnect_timer.stop()
    played = []
    try:
        monkeypatch.setattr(win, "_switch_on_extension", lambda ext_id, title: True)
        api = mock.MagicMock()
        api._reg.context = [("Play in Media Player", lambda ctx: played.append(ctx), "files",
                             (".mp3",), None)]
        api._reg.docks = []
        monkeypatch.setitem(win.extension_host._loaded, MainWindow.MEDIA_PLAYER_ID,
                            (None, api))
        backend = _ram({"song.mp3": b"x"})
        assert win.play_in_media_player(backend, ["/m/song.mp3"]) is True
        assert played and played[0].backend is backend
        assert played[0].paths == ("/m/song.mp3",) and not played[0].is_local
    finally:
        win.close()
        win.deleteLater()


def test_sad_without_the_player_the_sound_file_goes_to_the_system_application(monkeypatch):
    backend = _ram({"song.mp3": b"ID3\x04" + b"\0" * 64})
    pane = _pane(backend)
    record = record_openers(monkeypatch, pane)
    pane.window().play_in_media_player = lambda *a, **k: False  # declined
    pane._open_item(_item(pane, "song.mp3"))
    assert wait_for(lambda: record)
    assert record[0][0] == "system+copy"
    record[0][2].cleanup()
    pane.shutdown()


# -- video -------------------------------------------------------------------------------------


def test_happy_a_remote_video_past_the_open_limit_is_fetched_after_a_question(monkeypatch):
    """Locally a 200 MB video plays; remotely it was refused past the open
    size limit (32 MB). Now it is fetched with progress - past 64 MB after
    a question - and played from the copy (here: limits made small)."""
    from core import open_limits

    monkeypatch.setattr(open_limits, "max_open_bytes", lambda: 10)
    monkeypatch.setattr(RO, "CONFIRM_BYTES", 50)
    video = b"\x00\x00\x00\x18ftypisom" + b"v" * 100
    backend = _ram({"clip.mp4": video})
    pane = _pane(backend)
    record = record_openers(monkeypatch, pane)
    from ui import media_viewer as MV

    monkeypatch.setattr(MV, "video_supported", lambda: True)
    asked = []
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: asked.append(a[2]) or QMessageBox.StandardButton.Yes)
    pane._open_item(_item(pane, "clip.mp4"))
    assert wait_for(lambda: record)
    kind, names, copy = record[0]
    assert kind == "media-video+copy" and names == ["clip.mp4"]
    assert len(asked) == 1 and "clip.mp4" in asked[0]
    assert Path(copy.path).read_bytes() == video
    copy.cleanup()
    pane.shutdown()


def test_happy_the_media_viewer_plays_the_fetched_copy_and_removes_it(monkeypatch, tmp_path):
    from core import media_load as ML
    from ui import media_viewer as MV

    if not MV.video_supported():
        pytest.skip("Qt Multimedia is off here")
    backend = _ram({"clip.mp4": b"\x00\x00\x00\x18ftypisom" + b"v" * 64})
    copy = RO.fetch(backend, "/m/clip.mp4", "clip.mp4", limit=1000)
    seen = []
    monkeypatch.setattr(ML, "prepare", lambda backend, item, cancel, local_path=None, **kw:
                        seen.append(local_path) or (_ for _ in ()).throw(
                            ML.MediaUnavailable("not played in the test")))
    options = MV.MediaViewOptions(kinds=frozenset({"video"}), start_mode=MV.START_BROWSE)
    dialog = MV.MediaViewerDialog(backend, "/m", options, only_names={"clip.mp4"},
                                  prefetched={"/m/clip.mp4": copy})
    dialog.show()
    dialog.start()
    assert wait_for(lambda: seen)
    assert seen[0] == copy.path  # not copied again, not capped by the open size limit
    dialog.close()
    from PyQt6.QtCore import QEvent

    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
    assert wait_for(lambda: not os.path.exists(copy.path))


def test_happy_the_media_viewers_window_removes_the_fetched_copy_when_it_closes():
    from PyQt6.QtCore import QEvent

    from ui import media_viewer as MV

    backend = _ram({"clip.mp4": b"v" * 64})
    copy = RO.fetch(backend, "/m/clip.mp4", "clip.mp4", limit=1000)
    options = MV.MediaViewOptions(kinds=frozenset({"video"}), start_mode=MV.START_BROWSE)
    dialog = MV.MediaViewerDialog(backend, "/m", options, only_names={"clip.mp4"},
                                  prefetched={"/m/clip.mp4": copy})
    assert dialog.viewer.prefetched == {"/m/clip.mp4": copy.path}
    assert os.path.exists(copy.path)
    dialog.done(0)
    APP.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
    assert not os.path.exists(copy.path) and RO.live_folders() == []


# -- fonts -------------------------------------------------------------------------------------


@pytest.mark.skipif(not FONT.exists(), reason="no DejaVu Sans here")
def test_happy_a_remote_font_opens_in_the_font_preview_and_its_copy_goes(monkeypatch):
    from ui import viewer_window as VW

    backend = _ram({"DejaVuSans.ttf": FONT.read_bytes()})
    pane = _pane(backend)
    shown = []
    monkeypatch.setattr(VW, "show_independent", lambda dlg: shown.append(dlg))
    heart = HB.Heartbeat()
    pane._open_item(_item(pane, "DejaVuSans.ttf"))
    assert wait_for(lambda: shown)
    turn, gap = heart.stop()
    dialog = shown[0]
    try:
        assert dialog.loaded and dialog.family == "DejaVu Sans"
        assert dialog.style == "Book" and dialog.version.startswith("Version")
        assert dialog.glyph_count > 300
        assert RO.live_folders() == []  # read: the copy is gone
        HB.assert_turn(turn, "font preview")
    finally:
        dialog.done(0)
        pane.shutdown()


def test_sad_a_file_that_is_no_font_is_said_in_words(monkeypatch, tmp_path):
    from ui import font_viewer as FV

    bad = tmp_path / "bad.ttf"
    bad.write_bytes(b"\x00\x01\x00\x00garbage" * 10)
    boxes = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: boxes.append(a[2]))
    FV.open_font_preview(None, str(bad), "bad.ttf")  # (read and drawn on a worker)
    assert wait_for(lambda: boxes, 20) and "font" in boxes[0]
    assert FV.name_table(b"garbage") == {}
    assert FV.name_table(b"\x00\x01\x00\x00\xff\xff") == {}  # a table count past the end


# -- HTML --------------------------------------------------------------------------------------


HOSTILE_HTML = b"""<html><head><meta charset="utf-8">
<link rel="stylesheet" href="http://example.invalid/x.css">
<style>body { background: url(file:///etc/hostname) }</style>
<script>document.write("SCRIPT RAN")</script></head>
<body><h1>Gr\xc3\xbc\xc3\x9fe</h1>
<img src="file:///etc/passwd"><img src="http://example.invalid/track.png">
<img src="data:image/png;base64,iVBORw0KGgo=">
<a href="file:///etc/shadow">link</a></body></html>"""


def test_happy_html_opens_as_text_and_open_with_renders_it_loading_nothing(monkeypatch):
    from ui import html_safe_view as HV
    from ui import viewer_window as VW

    backend = _ram({"page.html": HOSTILE_HTML})
    pane = _pane(backend)
    record = record_openers(monkeypatch, pane)
    pane._open_item(_item(pane, "page.html"))
    assert wait_for(lambda: record) and record[0][0] == "text"  # the default stays text
    pane.shutdown()
    pane = _pane(backend)  # (one without the recorders)
    shown = []
    monkeypatch.setattr(VW, "show_independent", lambda dlg: shown.append(dlg))
    pane._open_html_rendered("/m/page.html", _item(pane, "page.html"))
    assert wait_for(lambda: shown)
    dialog = shown[0]
    try:
        # (drawn by a child process: rendered_page / core.rich_render)
        assert isinstance(dialog, HV.SafeHtmlDialog)
        assert wait_for(lambda: dialog.page.state == "shown", 30)
        text = dialog.page.toPlainText()
        assert "Grüße" in text and "SCRIPT RAN" not in text
        blocked = " ".join(dialog.blocked)  # drawn: every picture asked for
        assert "etc/passwd" in blocked and "track.png" in blocked
        assert any(href == "file:///etc/shadow" for *_box, href in dialog.page.links)
        dialog._link("file:///etc/shadow")
        assert "Not followed" in dialog.note.text()
        assert RO.live_folders() == []
    finally:
        dialog.done(0)
        pane.shutdown()


def test_happy_open_with_offers_rendered_html_only_for_html(monkeypatch):
    backend = _ram({"page.html": b"<p>x</p>", "notes.txt": b"x"})
    pane = _pane(backend)

    def commands(name):
        row = next(r for r in range(pane._proxy.rowCount())
                   if pane._proxy.index(r, 0).data() == name)
        pane._table.selectRow(row)
        menu = pane._build_context_menu()
        menus = [menu] + [a.menu() for a in menu.actions() if a.menu()]
        return {a.property("axCommand") for m in menus for a in m.actions()}

    assert "open-html" in commands("page.html")
    assert "open-html" not in commands("notes.txt")
    pane.shutdown()


# -- HEIC and office documents -----------------------------------------------------------------


def test_sad_no_system_application_says_so_and_offers_hex_not_silently(monkeypatch):
    from ui import file_pane as FP

    backend = _ram({"report.docx": b"PK\x03\x04" + b"\0" * 40})
    pane = _pane(backend)
    monkeypatch.setattr(FP, "_system_app_available", lambda: False)
    hexed, asked = [], []
    monkeypatch.setattr(pane, "_open_hex_editor", lambda path, read_only=False: hexed.append(path))
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: asked.append(a[2]) or QMessageBox.StandardButton.Yes)
    pane._open_item(_item(pane, "report.docx"))
    assert wait_for(lambda: hexed)
    assert "no built-in viewer" in asked[0] and hexed == ["/m/report.docx"]
    pane.shutdown()


def test_happy_a_docx_keeps_preview_archive_in_open_with(monkeypatch):
    backend = _ram({"report.docx": b"PK\x03\x04" + b"\0" * 40})
    pane = _pane(backend)
    pane._table.selectRow(next(r for r in range(pane._proxy.rowCount())
                               if pane._proxy.index(r, 0).data() == "report.docx"))
    menu = pane._build_context_menu()
    menus = [menu] + [a.menu() for a in menu.actions() if a.menu()]
    assert "preview-archive" in {a.property("axCommand") for m in menus for a in m.actions()}
    pane.shutdown()


# -- dragging into another program -------------------------------------------------------------


def test_happy_a_remote_drag_hands_over_the_local_copy_once_it_is_there(monkeypatch):
    from ui import remote_drag as RD

    backend = _ram({"photo.png": b"\x89PNG data"})
    said = []
    entry = ("/m/photo.png", "photo.png", 10, None)
    mime = RD.RemoteDragMime(backend, [entry], say=said.append)
    assert mime.hasFormat("text/uri-list") and "text/uri-list" in mime.formats()
    heart = HB.Heartbeat()
    assert mime.urls() == []  # not there yet: nothing, never a broken sftp: URL
    assert "drag it again" in said[-1]
    assert wait_for(lambda: RD.ready_copy(backend, entry) is not None)
    turn, gap = heart.stop()
    HB.assert_responsive(gap, "remote drag")
    second = RD.RemoteDragMime(backend, [entry], say=said.append)
    (url,) = second.urls()
    assert url.isLocalFile() and Path(url.toLocalFile()).read_bytes() == b"\x89PNG data"
    assert stat.S_IMODE(os.stat(url.toLocalFile()).st_mode) == 0o400
    raw = second.retrieveData("text/uri-list", QMetaType(QMetaType.Type.QByteArray.value))
    assert raw == (url.toString() + "\r\n").encode()


def test_sad_a_large_remote_file_is_not_fetched_for_a_drag(monkeypatch):
    from ui import remote_drag as RD

    backend = _ram({"big.iso": b"x"})
    said = []
    mime = RD.RemoteDragMime(backend, [("/m/big.iso", "big.iso", RO.CONFIRM_BYTES + 1, None)],
                             say=said.append)
    with mock.patch.object(backend, "open_read") as reads:
        assert mime.urls() == []
        APP.processEvents()
    reads.assert_not_called()
    assert "local pane" in said[-1]


def test_happy_the_pane_drags_a_remote_file_with_the_lazy_data(monkeypatch):
    from PyQt6.QtGui import QDrag

    from ui import remote_drag as RD

    backend = _ram({"photo.png": b"\x89PNG"})
    pane = _pane(backend)
    pane._table.selectRow(next(r for r in range(pane._proxy.rowCount())
                               if pane._proxy.index(r, 0).data() == "photo.png"))
    dragged = []
    monkeypatch.setattr(QDrag, "exec", lambda self, *a: dragged.append(self.mimeData()) or 0)
    pane._start_drag()
    (mime,) = dragged
    assert isinstance(mime, RD.RemoteDragMime)
    assert [e[0] for e in mime.entries] == ["/m/photo.png"]
    assert not any(u.scheme() == "sftp" for u in super(RD.RemoteDragMime, mime).urls())
    pane.shutdown()


# -- the archive dock --------------------------------------------------------------------------


def test_happy_closing_the_archive_dock_removes_the_remote_archives_copy(monkeypatch, tmp_path):
    import zipfile

    from ui.main_window import MainWindow

    archive = tmp_path / "a.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("inner.txt", "hello")
    backend = _ram({"a.zip": archive.read_bytes()})
    copy = RO.fetch(backend, "/m/a.zip", "a.zip", limit=10_000)
    win = MainWindow()
    win._reconnect_timer.stop()
    try:
        win.open_archive_pane(copy.path, remote=(backend.name, "/m/a.zip"), copy=copy)
        assert os.path.exists(copy.path)
        win._archive_dock.close()
        assert not os.path.exists(copy.path) and win._archive_views == []
        win.open_archive_pane(str(archive))  # a local one: closing keeps its view
        win._archive_dock.close()
        assert win._archive_views and win._archive_views[0]["path"] == str(archive)
    finally:
        win._drop_archive_views(0)
        win.close()
        win.deleteLater()
