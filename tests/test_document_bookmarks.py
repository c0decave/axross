"""Document bookmarks: one file each, in a section of their own.

The store keeps them beside folder and terminal bookmarks; an axross that
does not know the kind keeps them unchanged; adding and opening never touch
a file on the GUI thread, opening never runs it, deleting never removes it.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from core import bookmarks as BM  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402


def _doc(path, name=None, backend="Local", profile=""):
    return BM.Bookmark(name=name or os.path.basename(path), path=str(path), backend_name=backend,
                       profile_name=profile, kind=BM.KIND_DOCUMENT)


@pytest.fixture()
def store(tmp_path):
    file = tmp_path / "bookmarks.json"
    with mock.patch.object(BM, "BOOKMARKS_FILE", file):
        yield file


# -- the model ------------------------------------------------------------------


def test_round_trip_groups_and_sections(store):
    m = BM.BookmarkManager()
    group = m.add_group("Papers")
    assert m.add(_doc("/x/a.pdf"), group=group)
    assert m.add(BM.Bookmark(name="d", path="/x"))
    again = BM.BookmarkManager()
    marks = {b.name: b for b in again.all()}
    assert marks["a.pdf"].kind == "document" and marks["a.pdf"].is_document
    g = again.tree()[0]
    assert BM.in_section(g, BM.SECTION_DOCUMENTS)
    assert not BM.in_section(g, BM.SECTION_FOLDERS)
    assert not BM.in_section(g, BM.SECTION_SHELLS)
    assert BM.bookmark_section(marks["d"]) == BM.SECTION_FOLDERS
    stored = json.loads(store.read_text())[0]["children"][0]
    assert stored["kind"] == "document"
    assert not {"host", "port", "username", "key_file", "history", "display"} & set(stored)


def test_same_file_is_not_added_twice_but_a_folder_bookmark_of_it_is_another(store):
    m = BM.BookmarkManager()
    assert m.add(_doc("/x/a.txt"))
    assert not m.add(_doc("/x//a.txt"))
    assert not m.add(_doc("/x/./a.txt"))
    assert m.add(_doc("/x/a.txt", backend="u@h", profile="p"))
    assert m.add(BM.Bookmark(name="f", path="/x/a.txt"))
    assert len(m.all()) == 3


def test_sorting_moving_and_sections_of_a_mixed_group(store):
    m = BM.BookmarkManager()
    g = m.add_group("g")
    for p in ("/x/c.txt", "/x/a.txt"):
        m.add(_doc(p), group=g)
    m.add(BM.Bookmark(name="folder", path="/x"), group=g)
    assert BM.in_section(g, BM.SECTION_DOCUMENTS) and BM.in_section(g, BM.SECTION_FOLDERS)
    m.sort_children(g, "name", False)
    assert [n.name for n in BM.section_nodes(g.children, BM.SECTION_DOCUMENTS)] == [
        "a.txt", "c.txt"]
    first = BM.section_nodes(g.children, BM.SECTION_DOCUMENTS)[0]
    assert m.move_by(first, 1, BM.SECTION_DOCUMENTS)
    assert [n.name for n in BM.section_nodes(g.children, BM.SECTION_DOCUMENTS)] == [
        "c.txt", "a.txt"]


def test_two_writers_keep_both_documents(store):
    one, two = BM.BookmarkManager(), BM.BookmarkManager()
    one.add(_doc("/x/one.txt"))
    two.add(_doc("/x/two.txt"))
    assert sorted(b.name for b in BM.BookmarkManager().all()) == ["one.txt", "two.txt"]
    one.load()
    one.remove_node(next(b for b in one.all() if b.name == "two.txt"))
    two.add(_doc("/x/three.txt"))
    assert sorted(b.name for b in BM.BookmarkManager().all()) == ["one.txt", "three.txt"]


def test_a_reader_that_does_not_know_the_kind_keeps_it_unchanged(store):
    BM.BookmarkManager().add(_doc("/x/a.txt", backend="u@h", profile="p"))
    before = json.loads(store.read_text())[0]
    with mock.patch.object(BM, "KINDS", ("folder", "terminal")):
        old = BM.BookmarkManager()
        assert old.all()[0].is_foreign_kind
        old.add(BM.Bookmark(name="n", path="/n"))
    assert json.loads(store.read_text())[0] == before


def test_hostile_entries(store):
    store.write_text(json.dumps([
        {"name": "x" * 100_000, "path": "/h", "kind": "document", "icon_name": "a\r\nb",
         "color": "red'/>", "host": "evil", "history": "full"},
        {"name": 5, "path": "/n", "kind": "document"},
        {"name": "p", "path": ["/x"], "kind": "document"},
        {"name": "b", "path": "/b", "backend_name": 7, "kind": "document"},
        {"name": "ctl", "path": "/a\x00\n\u202egpj.txt", "kind": "document"},
        {"name": "s", "path": "/s", "kind": "document", "search": {"version": 1}},
    ]))
    m = BM.BookmarkManager()
    names = [b.name[:3] for b in m.all()]
    assert names == ["xxx", "ctl", "s"]
    first = m.all()[0]
    assert first.is_document and first.icon_name == "ab" and first.color == ""
    assert not m.all()[2].is_document  # a saved search stays a Smart Folder


def test_private_copies_are_recognised_by_name():
    from core import read_spool
    from ui.document_bookmarks import is_private_copy

    temp = tempfile.gettempdir()
    assert is_private_copy(os.path.join(temp, "axross-archive-ab12", "member", "a.txt"))
    assert is_private_copy(os.path.join("/any", read_spool.SPOOL_PREFIX + "open-x", "a.pdf"))
    assert not is_private_copy(os.path.join(temp, "notes", "a.txt"))
    assert not is_private_copy("/home/u/axross-notes/a.txt")


# -- quick connect, scripting, the bundled scripts -------------------------------


def test_profile_marks_list_documents(store):
    marks = BM.bookmarks_by_profile([_doc("/r/a.txt", backend="u@h", profile="p")])
    assert marks["p"].documents == ("/r/a.txt",) and bool(marks["p"])
    from ui.quick_connect_menu import bookmark_lines

    assert any("/r/a.txt" in line for line in bookmark_lines(marks["p"]))


def test_scripting_export_import_and_audit(store, tmp_path):
    import importlib.util

    from core import scripting as S

    doc = tmp_path / "a.txt"
    doc.write_text("x")
    S.add_bookmark("a", str(doc), kind="document")
    S.add_bookmark("gone", str(tmp_path / "nope.txt"), kind="document")
    S.add_bookmark("dir-as-doc", str(tmp_path), kind="document")
    with pytest.raises(ValueError):
        S.add_bookmark("t", "/t", kind="terminal")
    assert [b.kind for b in S.list_bookmarks()] == ["document"] * 3

    def load(name):
        path = Path(__file__).resolve().parents[1] / "resources" / "scripts" / name
        spec = importlib.util.spec_from_file_location(name[:-3], path)
        mod = importlib.util.module_from_spec(spec)
        mod.axross = S
        spec.loader.exec_module(mod)
        return mod

    report = load("bookmark_audit.py").audit_bookmarks()
    assert report["ok"] == ["a"]
    assert [e["name"] for e in report["broken"]] == ["gone", "dir-as-doc"]
    export = load("bookmarks_export.py")
    out = tmp_path / "e.json"
    export.write_json(str(out))
    export.write_csv(str(tmp_path / "e.csv"))
    assert (tmp_path / "e.csv").read_text().splitlines()[0].endswith(",kind")
    store.write_text("[]")
    assert export.import_json(str(out)) == 3
    assert [b.kind for b in S.list_bookmarks()] == ["document"] * 3


# -- the window --------------------------------------------------------------------


@pytest.fixture(scope="module")
def app():
    from PyQt6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


def _wait(app, cond, seconds=10.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        app.processEvents()
        if cond():
            return True
        time.sleep(0.01)
    return False


@pytest.fixture()
def win(app, tmp_path, store):
    from ui import column_prefs as CP
    from ui import main_window as MW
    from ui import viewer_window as VW

    home = tmp_path / "home"
    home.mkdir()
    files = tmp_path / "files"
    files.mkdir()
    (files / "notes.txt").write_text("hello")
    (files / "readme.md").write_text("# Title")
    (files / "data.bin").write_bytes(b"\x7fELF\x00\x00")
    (files / "run.desktop").write_text("[Desktop Entry]\nExec=touch pwned\n")
    (files / "sub").mkdir()
    with mock.patch.dict(os.environ, {"AXROSS_OPERATION_JOURNAL": str(tmp_path / "ops.jsonl")}), \
            mock.patch.object(CP, "DEFAULT_PATH", tmp_path / "cols.json"), \
            mock.patch("pathlib.Path.home", return_value=home):
        window = MW.MainWindow()
    window._reconnect_timer.stop()
    window.resize(1200, 700)
    window.show()
    for pane in list(window._panes)[1:]:
        window._close_pane(pane)
    pane = window._panes[0]
    pane.navigate(str(files))
    assert _wait(app, lambda: any(i.name == "notes.txt" for i in pane._model_items()))
    window.files = files
    window.pane = pane
    yield window
    VW.close_independent_windows(window)
    window.close()
    window.deleteLater()
    app.processEvents()


def _docs(window):
    return [b for b in window._bookmark_manager.all() if b.is_document]


def _add(app, window, *names, backend=None):
    before = len(_docs(window))
    window._document_bookmarks.add(backend or window.pane.backend,
                                   [str(window.files / n) for n in names], pane=window.pane)
    assert _wait(app, lambda: len(_docs(window)) == before + len(names))
    return _docs(window)[-len(names):]


def _side_items(window):
    from PyQt6.QtWidgets import QTreeWidgetItemIterator

    it = QTreeWidgetItemIterator(window._bookmark_sidebar._tree)
    out = []
    while it.value():
        out.append(it.value())
        it += 1
    return out


def _menu_actions(menu):
    return {a.text(): a for a in menu.actions() if a.text()}


def test_pane_menu_adds_several_files_and_not_a_folder(app, win):
    pane = win.pane
    pane._restore_selection({"notes.txt", "readme.md", "sub"}, "notes.txt")
    menu = pane._build_context_menu()
    found = []

    def walk(m):
        for a in m.actions():
            if a.menu() is not None:
                walk(a.menu())
            elif "Document" in a.text() or "Dokument" in a.text():
                found.append(a)

    walk(menu)
    assert len(found) == 1 and "2" in found[0].text()
    found[0].trigger()
    assert _wait(app, lambda: len(_docs(win)) == 2)
    assert sorted(b.name for b in _docs(win)) == ["notes.txt", "readme.md"]
    assert {b.backend_name for b in _docs(win)} == {"Local"}


def test_adding_again_points_to_the_existing_one(app, win):
    (mark,) = _add(app, win, "notes.txt")
    win.statusBar().clearMessage()
    win._document_bookmarks.add(win.pane.backend, [str(win.files / "notes.txt")], pane=win.pane)
    assert _wait(app, lambda: "notes.txt" in win.statusBar().currentMessage())
    assert len(_docs(win)) == 1
    current = win._bookmark_sidebar._tree.currentItem()
    from PyQt6.QtCore import Qt

    assert current.data(0, Qt.ItemDataRole.UserRole) is mark


def test_folders_and_fifos_are_not_documents(app, win):
    os.mkfifo(win.files / "pipe")
    os.symlink(win.files / "sub", win.files / "linkdir")
    win._document_bookmarks.add(
        win.pane.backend,
        [str(win.files / n) for n in ("pipe", "linkdir", "sub", "notes.txt")], pane=win.pane)
    assert _wait(app, lambda: len(_docs(win)) == 1)
    assert _docs(win)[0].name == "notes.txt"


def test_a_temporary_copy_is_refused(app, win):
    folder = tempfile.mkdtemp(prefix="axross-archive-")
    try:
        path = os.path.join(folder, "m.txt")
        Path(path).write_text("x")
        win.statusBar().clearMessage()
        win.bookmark_document(LocalFS(), path)
        assert _wait(app, lambda: win.statusBar().currentMessage())
        _wait(app, lambda: _docs(win), 1.0)
        assert not _docs(win)
    finally:
        shutil.rmtree(folder)


def test_sections_appear_only_when_used_and_menu_lists_them(app, win):
    from PyQt6.QtCore import Qt

    def headings():
        return [i.data(0, Qt.ItemDataRole.UserRole + 1) for i in _side_items(win)
                if i.data(0, Qt.ItemDataRole.UserRole + 1)]

    assert headings() == []
    win._bookmark_manager.add(BM.Bookmark(name="files", path=str(win.files)))
    win._rebuild_bookmarks_menu()
    assert headings() == []
    _add(app, win, "notes.txt")
    assert headings() == [BM.SECTION_DOCUMENTS]
    sub = next(a for a in win._bookmarks_menu.actions()
               if a.menu() is not None and a.menu().objectName() == "axBookmarksDocuments")
    assert [a.text().split("  [")[0] for a in sub.menu().actions()] == ["notes.txt"]
    top = [a.text() for a in win._bookmarks_menu.actions()]
    assert not any(t.startswith("notes.txt") for t in top)


def test_edge_the_documents_menu_stays_short_and_leads_to_the_rest(app, win):
    from core.i18n import tr
    from ui.main_window import BOOKMARK_MENU_LIMIT as LIMIT

    def entries():
        sub = next(a for a in win._bookmarks_menu.actions()
                   if a.menu() is not None and a.menu().objectName() == "axBookmarksDocuments")
        return [a for a in sub.menu().actions() if not a.isSeparator()]

    def add(start, stop):
        for i in range(start, stop):
            win._bookmark_manager.add(BM.Bookmark(
                name=f"d{i}", path=str(win.files / f"d{i}.txt"), kind=BM.KIND_DOCUMENT))
        win._rebuild_bookmarks_menu()

    add(0, LIMIT)
    assert len(entries()) == LIMIT  # exactly full: nothing said
    add(LIMIT, LIMIT + 3)
    shown = entries()
    assert len(shown) == LIMIT + 2
    assert shown[-2].text() == tr("Not shown here: {n}").format(n=3) and not shown[-2].isEnabled()
    assert shown[-1].text() == tr("Manage Bookmarks…")
    with mock.patch("ui.bookmark_manager_dialog.BookmarkManagerDialog.exec") as manage:
        shown[-1].trigger()
    assert manage.called


def test_drag_of_a_file_into_the_sidebar_and_a_group(app, win):
    group = win._bookmark_manager.add_group("Papers")
    win._on_document_drop([str(win.files / "notes.txt")], str(id(win.pane)), group, None)
    assert _wait(app, lambda: len(group.children) == 1)
    assert group.children[0].is_document


def test_a_transfer_onto_a_document_is_refused(app, win):
    (mark,) = _add(app, win, "notes.txt")
    with mock.patch.object(win, "_request_transfer") as transfer:
        win._on_bookmark_transfer_drop([str(win.files / "readme.md")], str(id(win.pane)),
                                       mark, True)
    assert not transfer.called


def test_ctrl_shift_o_in_the_editor_bookmarks_the_open_file(app, win):
    from PyQt6.QtCore import Qt
    from PyQt6.QtTest import QTest

    win.open_in_editor(win.pane.backend, str(win.files / "notes.txt"))
    editor = win._editor_window
    assert _wait(app, lambda: editor.current_tab() is not None and editor.isVisible())
    editor.activateWindow()
    editor.current_tab().editor.setFocus()
    app.processEvents()
    QTest.keyClick(editor.current_tab().editor, Qt.Key.Key_O,
                   Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier)
    assert _wait(app, lambda: len(_docs(win)) == 1)


def test_the_editor_action_bookmarks_the_open_file(app, win):
    win.open_in_editor(win.pane.backend, str(win.files / "notes.txt"))
    editor = win._editor_window
    assert _wait(app, lambda: editor.current_tab() is not None)
    editor.bookmark_action.trigger()
    assert _wait(app, lambda: [b.name for b in _docs(win)] == ["notes.txt"])
    editor.new_tab()
    editor.statusBar().clearMessage()
    editor.bookmark_action.trigger()
    app.processEvents()
    assert len(_docs(win)) == 1
    from core.i18n import tr

    assert editor.statusBar().currentMessage() == tr("Save the file first to bookmark it.")


def test_the_markdown_viewer_action(app, win):
    from ui.markdown_viewer import open_markdown_viewer

    viewer = open_markdown_viewer(win.pane.backend, str(win.files / "readme.md"), win,
                                  source_pane=win.pane)
    actions = _menu_actions(viewer.view_button.menu())
    next(a for t, a in actions.items() if "Dokument" in t or "Document" in t).trigger()
    assert _wait(app, lambda: [b.name for b in _docs(win)] == ["readme.md"])


def test_the_media_viewer_button(app, win):
    from ui import media_viewer as MV

    (win.files / "p.png").write_bytes(_png())
    viewer = MV.MediaViewerDialog(
        win.pane.backend, str(win.files),
        MV.MediaViewOptions(start_mode=MV.START_BROWSE), only_names={"p.png"}, parent=win)
    viewer.show()
    viewer.start()
    assert _wait(app, lambda: viewer.current_path() is not None)
    viewer.bookmark_button.click()
    assert _wait(app, lambda: [b.name for b in _docs(win)] == ["p.png"])
    viewer.close()


def _png() -> bytes:
    from PyQt6.QtCore import QBuffer, QByteArray, QIODevice
    from PyQt6.QtGui import QImage

    image = QImage(4, 4, QImage.Format.Format_RGB32)
    image.fill(0x336699)
    data = QByteArray()
    buf = QBuffer(data)
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buf, "PNG")
    return bytes(data)


def test_opening_picks_the_viewer_of_a_double_click(app, win):
    seen: list = []
    pane = win.pane

    def record(kind):
        return lambda *a, **k: seen.append(kind)

    (win.files / "p.png").write_bytes(_png())
    (win.files / "doc.pdf").write_bytes(b"%PDF-1.4\n")
    with mock.patch.object(type(pane), "_open_editor", record("editor")), \
            mock.patch.object(type(pane), "_open_hex_editor", record("hex")), \
            mock.patch.object(type(pane), "_open_markdown_viewer", record("markdown")), \
            mock.patch.object(type(pane), "_show_image_viewer", record("image")), \
            mock.patch("ui.document_bookmarks.DocumentBookmarks._open_media", record("media")), \
            mock.patch.object(type(pane), "_open_system_default", record("system")), \
            mock.patch("core.desktop_open.spawn_opener") as spawn:
        for name, expected in (("notes.txt", "editor"), ("readme.md", "markdown"),
                               ("data.bin", "hex"), ("p.png", "image"), ("doc.pdf", "media"),
                               ("run.desktop", "editor")):
            (mark,) = _add(app, win, name)
            before = len(seen)
            win._navigate_bookmark(mark)
            assert _wait(app, lambda: len(seen) > before), name
            assert seen[-1] == expected, name
    assert not spawn.called
    assert not (win.files / "pwned").exists()


def test_a_pdf_in_another_folder_than_the_pane_opens(app, win):
    from ui import media_viewer as MV

    if not MV.pdf_supported():
        pytest.skip("no QtPdf")
    other = win.files / "sub" / "doc.pdf"
    other.write_bytes(b"%PDF-1.4\n")
    mark = _doc(other)
    win._bookmark_manager.add(mark)
    made: list = []
    real = MV.MediaViewerDialog

    def make(*args, **kwargs):
        made.append((args, kwargs))
        return real(*args, **kwargs)

    with mock.patch.object(MV, "MediaViewerDialog", make):
        win._navigate_bookmark(mark)
        assert _wait(app, lambda: made)
    args, kwargs = made[0]
    assert args[1] == str(win.files / "sub") and kwargs["only_names"] == {"doc.pdf"}
    assert win.pane.current_path == str(win.files)  # the pane did not move


def test_a_bookmark_that_is_now_a_folder_is_not_opened(app, win):
    mark = _doc(win.files / "sub")
    win._bookmark_manager.add(mark)
    said: list = []
    with mock.patch("ui.document_bookmarks.DocumentBookmarks._unreachable",
                    lambda _s, _pane, _mark, why, answered=True: said.append(why)), \
            mock.patch.object(type(win.pane), "_run_opener") as opened:
        win._navigate_bookmark(mark)
        assert _wait(app, lambda: said or opened.called)
    assert said and not opened.called


def test_missing_file_offers_the_choices_and_delete_keeps_files(app, win):
    from PyQt6.QtWidgets import QMessageBox

    from core.i18n import tr

    (mark,) = _add(app, win, "notes.txt")
    (win.files / "notes.txt").unlink()
    keep = win.files / "readme.md"
    boxes: list = []

    def pick(label):
        def run(box):
            boxes.append((box.text(), [b.text() for b in box.buttons()]))
            button = next(b for b in box.buttons() if label in b.text())
            button.click()
            box.clickedButton = lambda: button
            return 0
        return run

    with mock.patch.object(QMessageBox, "exec", pick(tr("Delete Bookmark"))):
        win._navigate_bookmark(mark)
        assert _wait(app, lambda: not _docs(win))
    assert len(boxes[0][1]) == 4
    assert keep.exists()


def test_missing_file_choose_again_opens_the_new_one(app, win):
    from PyQt6.QtWidgets import QFileDialog

    from core.i18n import tr

    (mark,) = _add(app, win, "notes.txt")
    (win.files / "notes.txt").rename(win.files / "moved.txt")
    opened: list = []

    def run(box):
        button = next(b for b in box.buttons() if b.text() == tr("Choose File Again…"))
        box.clickedButton = lambda: button
        return 0

    with mock.patch("PyQt6.QtWidgets.QMessageBox.exec", run), \
            mock.patch.object(QFileDialog, "getOpenFileName",
                              return_value=(str(win.files / "moved.txt"), "")), \
            mock.patch.object(type(win.pane), "_open_editor",
                              lambda _p, path, **_k: opened.append(path)):
        win._navigate_bookmark(mark)
        assert _wait(app, lambda: opened)
    assert opened == [str(win.files / "moved.txt")]
    assert [b.path for b in _docs(win)] == [str(win.files / "moved.txt")]


def test_delete_from_the_menu_never_touches_the_file(app, win):
    from PyQt6.QtWidgets import QMessageBox

    from core.i18n import tr

    (mark,) = _add(app, win, "notes.txt")
    menu = win._bookmark_sidebar._build_menu(mark)
    actions = _menu_actions(menu)
    for label in ("&Open", "Edit &File", "&Show in Folder", "&Copy Path", "Re&name…",
                  "&Delete Bookmark"):
        assert tr(label) in actions, label
    asked: list = []

    def yes(_parent, _title, text, *a):
        asked.append(text)
        return QMessageBox.StandardButton.Yes

    with mock.patch.object(QMessageBox, "question", yes):
        actions[tr("&Delete Bookmark")].trigger()
    assert not _docs(win)
    assert tr("Only the bookmark is removed: the file itself stays.") in str(asked[0])
    assert (win.files / "notes.txt").read_text() == "hello"


def test_copy_path_rename_show_in_folder(app, win):
    from PyQt6.QtWidgets import QApplication, QInputDialog

    from core.i18n import tr

    (mark,) = _add(app, win, "notes.txt")
    side = win._bookmark_sidebar
    actions = _menu_actions(side._build_menu(mark))
    actions[tr("&Copy Path")].trigger()
    assert QApplication.clipboard().text() == str(win.files / "notes.txt")
    with mock.patch.object(QInputDialog, "getText", return_value=("Mine", True)):
        actions[tr("Re&name…")].trigger()
    (mark,) = _docs(win)
    assert mark.name == "Mine"
    win.pane.navigate(str(win.files / "sub"))
    _menu_actions(side._build_menu(mark))[tr("&Show in Folder")].trigger()
    assert _wait(app, lambda: win.pane.current_path == str(win.files)
                 and [i.name for i in win.pane.selected_file_items()] == ["notes.txt"])


def test_drawing_the_list_looks_at_no_file_and_opening_does_not_block(app, win):
    (mark,) = _add(app, win, "notes.txt")
    path = mark.path
    real_stat, real_lstat = os.stat, os.lstat
    on_gui: list = []
    main = threading.current_thread()

    def watched(real):
        def call(p, *a, **k):
            if str(p) == path:
                on_gui.append(threading.current_thread() is main)
                time.sleep(1.5)
            return real(p, *a, **k)
        return call

    with mock.patch("os.stat", watched(real_stat)), mock.patch("os.lstat", watched(real_lstat)):
        win._rebuild_bookmarks_menu()
        assert on_gui == []
        opened: list = []
        with mock.patch.object(type(win.pane), "_open_editor",
                               lambda _p, p, **_k: opened.append(p)):
            start = time.monotonic()
            win._navigate_bookmark(mark)
            assert time.monotonic() - start < 1.0
            assert _wait(app, lambda: opened)
    assert on_gui and not any(on_gui)


class _Remote:
    """A server (no LocalFS): its own name, records which thread asks it."""

    def __init__(self, asked: list):
        self._disk = LocalFS()
        self.asked = asked

    @property
    def name(self) -> str:
        return "me@server"

    def stat(self, path):
        self.asked.append(threading.current_thread() is threading.main_thread())
        return self._disk.stat(path)

    def __getattr__(self, item):
        return getattr(self._disk, item)


def test_remote_document(app, win):
    asked: list = []
    backend = _Remote(asked)
    opened: list = []
    win.pane._backend = backend
    win._pane_profiles[win.pane] = SimpleNamespace(name="srv")
    win._document_bookmarks.add(backend, [str(win.files / "notes.txt")], pane=win.pane)
    (mark,) = _docs(win)
    assert mark.profile_name == "srv"
    assert mark.backend_name == "me@server" and mark.path == str(win.files / "notes.txt")
    with mock.patch.object(type(win.pane), "_open_editor",
                           lambda _p, p, **_k: opened.append(p)):
        win._navigate_bookmark(mark)
        assert _wait(app, lambda: opened)
    assert opened == [mark.path] and asked and not any(asked)
    text = json.dumps([b.__dict__ for b in _docs(win)])
    assert "password" not in text


def test_remote_document_without_a_pane_connects_through_the_profile(app, win):
    mark = _doc("/srv/a.txt", backend="me@server", profile="gone")
    win._bookmark_manager.add(mark)
    with mock.patch("ui.document_bookmarks.QMessageBox.warning") as warn, \
            mock.patch.object(win, "_quick_connect_profile") as connect:
        win._navigate_bookmark(mark)
        assert warn.called and not connect.called
    with mock.patch.object(win._profile_manager, "peek", return_value=object()), \
            mock.patch.object(win, "_profile_off_gui", lambda name, then: then(name)), \
            mock.patch.object(win, "_quick_connect_profile") as connect:
        win._navigate_bookmark(mark)
        assert connect.call_args.args == ("gone",)
        assert callable(connect.call_args.kwargs["post_connect"])


def test_a_remote_document_that_never_had_a_profile_says_so(app, win):
    mark = _doc("/srv/a.txt", backend="me@server")
    win._bookmark_manager.add(mark)
    with mock.patch("ui.document_bookmarks.QMessageBox.warning") as warn, \
            mock.patch.object(win, "_quick_connect_profile") as connect:
        win._navigate_bookmark(mark)
    from core.i18n import tr

    lost = tr("Bookmark '{name}' has no associated connection profile. The profile "
              "reference was lost or never set – re-bookmark this location from the "
              "matching remote pane after connecting.").format(name=mark.name)
    assert lost.split(".")[0] in str(warn.call_args.args[2]) and not connect.called


def test_adding_asks_the_disk_off_the_gui_thread(app, win):
    path = str(win.files / "notes.txt")
    real = os.stat
    on_gui: list = []

    def slow(p, *a, **k):
        if str(p) == path:
            on_gui.append(threading.current_thread() is threading.main_thread())
        return real(p, *a, **k)

    with mock.patch("os.stat", slow):
        win.bookmark_document(win.pane.backend, path)
        assert _wait(app, lambda: _docs(win))
    assert on_gui and not any(on_gui)


def test_a_file_dropped_onto_a_document_bookmarks_it_and_moves_nothing(app, win):
    from PyQt6.QtCore import QMimeData, QPointF

    from ui.file_pane import TRANSFER_MIME_TYPE

    _add(app, win, "notes.txt")
    side = win._bookmark_sidebar
    item = next(i for i in _side_items(win) if i.text(0) == "notes.txt")
    mime = QMimeData()
    mime.setData(TRANSFER_MIME_TYPE, json.dumps(
        {"paths": [str(win.files / "readme.md")], "source_pane_id": str(id(win.pane)),
         "dirs": []}).encode())
    centre = side._tree.visualItemRect(item).center()

    class Event:
        def mimeData(self):  # noqa: N802
            return mime

        def position(self):
            return QPointF(centre)

    target = side._tree._external_drop(Event())
    assert target is not None and target[2] in ("above", "below")


def test_deleting_after_a_problem_keeps_an_existing_file(app, win):
    (mark,) = _add(app, win, "notes.txt")
    win._document_bookmarks._delete(mark)
    assert not _docs(win)
    with mock.patch.object(BM.BookmarkManager, "save") as save:
        win._document_bookmarks._delete(mark)  # gone already: nothing happens
    assert not save.called
    assert (win.files / "notes.txt").read_text() == "hello"


# -- many at once ---------------------------------------------------------------


def _held_seconds(work) -> float:
    """What *work* costs the calling thread: CPU plus time blocked (a disk, a
    lock, a sleep). Waiting for a processor on a loaded machine does not
    count (Linux's schedstat; elsewhere the plain clock)."""

    def queued() -> float:
        try:
            return int(Path("/proc/thread-self/schedstat").read_text().split()[1]) / 1e9
        except (OSError, ValueError, IndexError):
            return 0.0

    began, waited = time.monotonic(), queued()
    work()
    return time.monotonic() - began - (queued() - waited)


@pytest.fixture()
def saves():
    count: list = []
    real = BM.BookmarkManager.save

    def save(self):
        count.append(1)
        real(self)

    with mock.patch.object(BM.BookmarkManager, "save", save):
        yield count


def test_add_many_is_one_save_and_says_what_was_there(store, saves):
    m = BM.BookmarkManager()
    first = _doc("/x/a.txt")
    m.add(first)
    saves.clear()
    g = m.add_group("g")
    m.add(_doc("/x/z.txt"), group=g)
    saves.clear()
    added, there = m.add_many([_doc("/x/b.txt"), _doc("/x//a.txt"), _doc("/x/c.txt"),
                               _doc("/x/./b.txt")], group=g, index=0)
    assert [b.name for b in added] == ["b.txt", "c.txt"]
    assert there == [first, added[0]] and len(saves) == 1
    assert [b.name for b in g.children] == ["b.txt", "c.txt", "z.txt"]
    saves.clear()
    assert m.add_many([_doc("/x/a.txt")])[0] == [] and saves == []
    assert len(BM.BookmarkManager().all()) == 4


def test_add_many_keeps_another_writers_bookmarks(store):
    one, two = BM.BookmarkManager(), BM.BookmarkManager()
    two.add(_doc("/x/theirs.txt"))
    one.add_many([_doc("/x/a.txt"), _doc("/x/b.txt")])
    assert sorted(b.name for b in BM.BookmarkManager().all()) == [
        "a.txt", "b.txt", "theirs.txt"]


def test_1500_files_are_added_with_one_save_and_no_freeze(app, win, saves):
    from ui import background_task

    many = win.files / "many"
    many.mkdir()
    paths = []
    for i in range(1500):
        (many / f"d{i:04}.txt").write_text("x")
        paths.append(str(many / f"d{i:04}.txt"))
    held: list = []
    real = type(win._document_bookmarks)._add_checked

    def timed(self, *args):
        held.append(_held_seconds(lambda: real(self, *args)))

    with mock.patch.object(type(win._document_bookmarks), "_add_checked", timed):
        held.append(_held_seconds(lambda: win._document_bookmarks.add(
            win.pane.backend, paths, pane=win.pane)))
        assert _wait(app, lambda: len(held) == 2, 120)
    assert len(_docs(win)) == 1500 and len(saves) == 1
    assert "1500" in win.statusBar().currentMessage()
    assert sum(held) < 5.0, held  # (it was more than a minute)
    assert not background_task.RUNNING
    # again, with two new ones: what was added, what was there
    (many / "new1.txt").write_text("x")
    (many / "new2.txt").write_text("x")
    saves.clear()
    win.statusBar().clearMessage()
    win._document_bookmarks.add(
        win.pane.backend, [*paths, str(many / "new1.txt"), str(many / "new2.txt")],
        pane=win.pane)
    assert _wait(app, lambda: "1500" in win.statusBar().currentMessage(), 120)
    assert " 2 " in f" {win.statusBar().currentMessage()} " and len(saves) == 1


def test_many_folders_dragged_are_one_save(app, win, saves):
    paths = [f"/srv/dir{i}" for i in range(200)]
    win._on_bookmark_drop(paths, str(id(win.pane)), None, None)
    assert len(saves) == 1 and [b.path for b in win._bookmark_manager.all()] == paths
    assert "200" in win.statusBar().currentMessage()


def test_moving_and_deleting_many_are_one_save(store, saves):
    m = BM.BookmarkManager()
    g = m.add_group("g")
    m.add_many([_doc(f"/x/{i}") for i in range(50)])
    marks = m.all()
    saves.clear()
    assert m.move_nodes(marks, g) and len(saves) == 1
    saves.clear()
    assert m.remove_nodes(marks) == 50 and len(saves) == 1


# -- the Bookmarks menu -----------------------------------------------------------


def _files_action(win):
    return next(a for a in win._bookmarks_menu.actions()
                if a.objectName() == "axBookmarkSelectedFiles")


def test_the_bookmarks_menu_adds_the_selected_files(app, win):
    from PyQt6.QtCore import Qt
    from PyQt6.QtGui import QKeySequence
    from PyQt6.QtTest import QTest

    action = _files_action(win)
    top = win._bookmarks_menu.actions()
    assert top.index(action) == 1  # right beside Bookmark This Folder
    assert action.shortcut() == QKeySequence("Ctrl+Shift+O")
    from PyQt6.QtGui import QAction

    others = [a for a in win.findChildren(QAction)
              if a is not action and QKeySequence("Ctrl+Shift+O") in a.shortcuts()]
    assert not others, others
    win.statusBar().clearMessage()
    win.pane._restore_selection({"sub"}, "sub")
    action.trigger()
    assert win.statusBar().currentMessage() and not _docs(win)
    win.pane._restore_selection({"notes.txt", "readme.md", "sub"}, "notes.txt")
    win.activateWindow()
    win.pane._table.setFocus()
    QTest.keyClick(win.pane._table, Qt.Key.Key_O,
                   Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier)
    if not _wait(app, lambda: _docs(win), 2.0):
        _files_action(win).trigger()  # (no active window offscreen)
    assert _wait(app, lambda: len(_docs(win)) == 2)
    assert sorted(b.name for b in _docs(win)) == ["notes.txt", "readme.md"]


# -- the connection of a remote file -----------------------------------------------


def test_a_remote_file_keeps_its_profile_without_a_pane(app, win):
    from core.connection_manager import ConnectionManager
    from core.profiles import ConnectionProfile

    profile = ConnectionProfile(name="srv", protocol="sftp", host="h", username="me")
    backend = _Remote([])
    ConnectionManager._decorate_session(backend, profile, ("k",))
    win.bookmark_document(backend, "/srv/a.txt")
    (mark,) = _docs(win)
    assert mark.profile_name == "srv" and mark.backend_name == "me@server"


def test_a_remote_file_without_any_profile_is_refused_with_a_reason(app, win, saves):
    win.statusBar().clearMessage()
    win.bookmark_document(_Remote([]), "/srv/a.txt")
    assert not _docs(win) and saves == []
    assert "me@server" in win.statusBar().currentMessage()


# -- Choose File Again --------------------------------------------------------------


def _again(win, chosen, button="Choose File Again…"):
    """Open the bookmark's problem box, press *button*, choose *chosen*;
    the boxes' texts and the dialog's start folders."""
    from PyQt6.QtWidgets import QFileDialog

    from core.i18n import tr

    boxes: list = []
    starts: list = []

    def run(box):
        boxes.append(box.text())
        label = tr(button) if len(boxes) == 1 else None
        found = next((b for b in box.buttons() if b.text() == label), None)
        box.clickedButton = lambda: found
        return 0

    def dialog(_parent, _title, start):
        starts.append(start)
        return chosen, ""

    patches = (mock.patch("PyQt6.QtWidgets.QMessageBox.exec", run),
               mock.patch.object(QFileDialog, "getOpenFileName", dialog))
    return patches, boxes, starts


@pytest.mark.parametrize("what", ["folder", "missing", "unreadable"])
def test_choose_again_saves_nothing_that_is_no_readable_file(app, win, saves, what):
    (mark,) = _add(app, win, "notes.txt")
    old = mark.path
    (win.files / "notes.txt").unlink()
    chosen = {"folder": str(win.files / "sub"), "missing": str(win.files / "nope.txt"),
              "unreadable": str(win.files / "readme.md")}[what]
    real_open = os.open

    def refuse(path, *a, **k):
        if what == "unreadable" and str(path) == chosen:
            raise PermissionError(13, "no")
        return real_open(path, *a, **k)

    saves.clear()
    patches, boxes, _starts = _again(win, chosen)
    with patches[0], patches[1], mock.patch("os.open", refuse):
        win._navigate_bookmark(mark)
        assert _wait(app, lambda: len(boxes) == 2)
    assert chosen in boxes[1]
    assert [b.path for b in _docs(win)] == [old] and saves == []


def test_an_unreadable_file_offers_the_choices(app, win):
    (mark,) = _add(app, win, "notes.txt")
    real_open = os.open

    def refuse(path, *a, **k):
        if str(path) == mark.path:
            raise PermissionError(13, "no")
        return real_open(path, *a, **k)

    patches, boxes, _starts = _again(win, "", button="Cancel")
    with patches[0], patches[1], mock.patch("os.open", refuse), \
            mock.patch.object(type(win.pane), "_open_editor") as opened:
        win._navigate_bookmark(mark)
        assert _wait(app, lambda: boxes or opened.called)
    assert boxes and not opened.called


@pytest.mark.parametrize("answer", ["hung", "dead", "missing"])
def test_the_dialog_never_starts_in_a_folder_that_gave_no_answer(app, win, answer):
    import errno

    from ui import document_bookmarks as DB

    (mark,) = _add(app, win, "notes.txt")
    real = os.stat
    release = threading.Event()

    def stat_(path, *a, **k):
        if str(path) == mark.path:
            if answer == "hung":
                release.wait(20)
            code = {"hung": errno.EIO, "dead": errno.ENOTCONN, "missing": errno.ENOENT}[answer]
            raise OSError(code, "x")
        return real(path, *a, **k)

    patches, _boxes, starts = _again(win, "")
    try:
        with patches[0], patches[1], mock.patch("os.stat", stat_), \
                mock.patch.object(DB, "LOOK_TIMEOUT_S", 0.3 if answer == "hung" else 30.0):
            win._navigate_bookmark(mark)
            assert _wait(app, lambda: starts)
    finally:
        release.set()
    expected = str(win.files) if answer == "missing" else os.path.expanduser("~")
    assert starts == [expected]


@pytest.mark.parametrize("case", ["duplicate", "private", "deleted", "deleted_while_looking",
                                  "taken_while_looking"])
def test_choose_again_guards(app, win, saves, case):
    (mark,) = _add(app, win, "notes.txt")
    (other,) = _add(app, win, "readme.md")
    old = mark.path
    (win.files / "notes.txt").unlink()
    (win.files / "new.txt").write_text("n")
    chosen = str(win.files / "new.txt")
    folder = None
    if case == "duplicate":
        chosen = other.path
    if case == "private":
        folder = tempfile.mkdtemp(prefix="axross-archive-")
        chosen = os.path.join(folder, "m.txt")
        Path(chosen).write_text("x")
    saves.clear()
    patches, boxes, starts = _again(win, chosen)
    real = os.stat
    at_look: list = []

    def stat_(path, *a, **k):
        if str(path) == chosen and not at_look:
            at_look.append(1)
            if case == "deleted_while_looking":
                win._bookmark_manager.remove_node(mark)
            if case == "taken_while_looking":
                win._bookmark_manager.add(_doc(chosen))
        return real(path, *a, **k)

    def dialog(*a):
        if case == "deleted":
            win._bookmark_manager.remove_node(mark)
        return chosen, ""

    from PyQt6.QtWidgets import QFileDialog

    try:
        with patches[0], mock.patch.object(QFileDialog, "getOpenFileName", dialog), \
                mock.patch("os.stat", stat_), \
                mock.patch("ui.document_bookmarks.QMessageBox.information") as told, \
                mock.patch.object(type(win.pane), "_open_editor") as opened:
            win._navigate_bookmark(mark)
            assert _wait(app, lambda: boxes)
            _wait(app, lambda: opened.called, 1.5)
    finally:
        if folder:
            shutil.rmtree(folder)
    assert not opened.called
    if case == "duplicate":
        assert not at_look  # said at once: no look at the file
    assert told.called == (case in ("duplicate", "taken_while_looking"))
    paths = sorted(b.path for b in _docs(win))
    if case.startswith("deleted"):
        assert paths == [other.path]
    elif case == "taken_while_looking":
        assert paths == sorted([old, other.path, chosen])
    else:
        assert paths == sorted([old, other.path])


def test_edit_keeps_one_bookmark_per_file(app, win):
    from ui import bookmark_sidebar as BS

    (mark,) = _add(app, win, "notes.txt")
    (other,) = _add(app, win, "readme.md")
    side = win._bookmark_sidebar

    def edited(path):
        dialog = mock.Mock()
        dialog.exec.return_value = BS.QDialog.DialogCode.Accepted
        dialog.result_group.return_value = None
        dialog.result_bookmark.return_value = BM.dataclasses.replace(mark, path=path)
        return mock.patch.object(BS, "BookmarkEditDialog", lambda *a, **k: dialog)

    with edited(str(win.files) + "//readme.md"), \
            mock.patch.object(BS.QMessageBox, "information") as told:
        side._edit_node(mark)
    assert told.called and sorted(b.path for b in _docs(win)) == sorted([mark.path, other.path])
    with edited(str(win.files) + "//data.bin"):
        side._edit_node(mark)
    assert str(win.files / "data.bin") in [b.path for b in _docs(win)]


def test_double_click_in_manage_bookmarks_opens_a_document(app, win):
    from ui.bookmark_manager_dialog import BookmarkManagerDialog

    (mark,) = _add(app, win, "notes.txt")
    dialog = BookmarkManagerDialog(win._bookmark_manager, win)
    asked: list = []
    dialog.document_action.connect(lambda name, node: asked.append((name, node)))
    dialog.select_node(mark)
    with mock.patch.object(dialog, "_edit_node") as edit:
        dialog._on_double_clicked(dialog._tree.currentItem(), 0)
    assert asked == [("open", mark)] and not edit.called
    dialog.deleteLater()


# -- guards ---------------------------------------------------------------------------


def test_a_fifo_or_device_is_not_opened(app, win):
    os.mkfifo(win.files / "pipe")
    mark = _doc(win.files / "pipe")
    win._bookmark_manager.add(mark)
    patches, boxes, _starts = _again(win, "", button="Cancel")
    with patches[0], patches[1], mock.patch.object(type(win.pane), "_open_editor") as opened, \
            mock.patch("ui.file_pane._read_header") as read:
        win._navigate_bookmark(mark)
        assert _wait(app, lambda: boxes or opened.called)
    assert boxes and not opened.called and not read.called


@pytest.mark.parametrize("kind", ["dir", "link_to_dir"])
def test_a_remote_path_that_is_now_a_folder_is_not_opened(app, win, kind):
    os.symlink(win.files / "sub", win.files / "linkdir")
    backend = _Remote([])
    win.pane._backend = backend
    win._pane_profiles[win.pane] = SimpleNamespace(name="srv")
    mark = _doc(win.files / ("sub" if kind == "dir" else "linkdir"), backend="me@server",
                profile="srv")
    win._bookmark_manager.add(mark)
    said: list = []
    with mock.patch("ui.document_bookmarks.DocumentBookmarks._unreachable",
                    lambda _s, _p, _m, why, answered=True: said.append(why)), \
            mock.patch.object(type(win.pane), "_run_opener") as opened, \
            mock.patch.object(type(win.pane), "_open_editor") as editor:
        win._navigate_bookmark(mark)
        assert _wait(app, lambda: said or opened.called or editor.called)
    assert said and not opened.called and not editor.called


def test_a_connection_that_opened_something_else_opens_nothing(app, win):
    mark = _doc("/srv/a.txt", backend="me@server", profile="srv")
    win._bookmark_manager.add(mark)
    other = SimpleNamespace(backend=SimpleNamespace(name="me@elsewhere"))
    with mock.patch.object(win._profile_manager, "peek", return_value=object()), \
            mock.patch.object(win, "_profile_off_gui", lambda name, then: then(name)), \
            mock.patch.object(win, "_quick_connect_profile",
                              lambda _p, post_connect: post_connect(other)), \
            mock.patch("ui.document_bookmarks.DocumentBookmarks._look") as look:
        win._navigate_bookmark(mark)
    assert not look.called
    assert "me@elsewhere" in win.statusBar().currentMessage()


def test_a_pane_closed_during_the_look_opens_nothing(app, win):
    (mark,) = _add(app, win, "notes.txt")
    pane = win.pane
    with mock.patch.object(type(pane), "_open_editor") as opened:
        with mock.patch.object(win, "_panes", []):
            win._document_bookmarks._open(pane, mark, SimpleNamespace(name="notes.txt", size=5),
                                          b"", None, "edit")
        assert not opened.called


def test_a_file_cannot_go_on_the_shells_heading_but_a_folder_can(app, win):
    from PyQt6.QtCore import QMimeData, QPointF

    from ui.file_pane import TRANSFER_MIME_TYPE

    win._bookmark_manager.add(BM.Bookmark(name="s", path="", kind="terminal"))
    win._rebuild_bookmarks_menu()
    side = win._bookmark_sidebar
    heading = next(i for i in _side_items(win) if i.text(0) != "s")
    centre = side._tree.visualItemRect(heading).center()

    def drop(dirs):
        mime = QMimeData()
        mime.setData(TRANSFER_MIME_TYPE, json.dumps(
            {"paths": ["/x/a"], "source_pane_id": "1", "dirs": dirs}).encode())
        event = SimpleNamespace(mimeData=lambda: mime, position=lambda: QPointF(centre))
        return side._tree._external_drop(event)

    assert drop([]) is None
    assert drop(["/x/a"]) is not None


def test_an_empty_group_stays_among_the_folders(store):
    m = BM.BookmarkManager()
    g = m.add_group("empty")
    assert BM.in_section(g, BM.SECTION_FOLDERS)
    assert not BM.in_section(g, BM.SECTION_DOCUMENTS)
    assert not BM.in_section(g, BM.SECTION_SHELLS)


@pytest.mark.parametrize("docs", [True, False])
def test_deleting_several_says_that_no_file_goes_only_for_documents(app, win, docs):
    from PyQt6.QtWidgets import QMessageBox

    from core.i18n import tr

    nodes = [_doc("/x/a") if docs else BM.Bookmark(name="a", path="/x/a"),
             BM.Bookmark(name="b", path="/x/b")]
    for node in nodes:
        win._bookmark_manager.add(node)
    asked: list = []

    def no(_parent, _title, text, *a):
        asked.append(str(text))
        return QMessageBox.StandardButton.No

    with mock.patch.object(QMessageBox, "question", no):
        win._bookmark_sidebar._delete_nodes(nodes)
    assert (tr("Only the bookmarks are removed: no file is deleted.") in asked[0]) == docs
    assert len(win._bookmark_manager.all()) == 2


def test_opening_never_hands_a_file_to_the_system(app, win):
    """A script or desktop file by name, and a program with the executable
    bit, open in the editor or hex view: nothing is started."""
    for name, data in (("go.sh", b"#!/bin/sh\ntouch pwned\n"), ("go.desktop", b"[Desktop Entry]\n"),
                       ("go.html", b"<script></script>"), ("go.exe", b"MZ\x00\x00")):
        (win.files / name).write_bytes(data)
        (win.files / name).chmod(0o755)
    seen: list = []
    with mock.patch.object(type(win.pane), "_open_editor", lambda *a, **k: seen.append(1)), \
            mock.patch.object(type(win.pane), "_open_hex_editor",
                              lambda *a, **k: seen.append(1)), \
            mock.patch.object(type(win.pane), "_open_system_default") as system, \
            mock.patch("core.desktop_open.spawn_opener") as spawn, \
            mock.patch("subprocess.Popen") as popen, \
            mock.patch("PyQt6.QtGui.QDesktopServices.openUrl") as url:
        for name in ("go.sh", "go.desktop", "go.html", "go.exe"):
            (mark,) = _add(app, win, name)
            before = len(seen)
            win._navigate_bookmark(mark)
            assert _wait(app, lambda: len(seen) > before), name
    assert not (system.called or spawn.called or popen.called or url.called)


def test_edit_of_a_binary_goes_to_the_hex_view(app, win):
    (mark,) = _add(app, win, "data.bin")
    with mock.patch.object(type(win.pane), "_open_editor") as editor, \
            mock.patch.object(type(win.pane), "_open_hex_editor") as hexed:
        win._document_bookmarks.action("edit", mark)
        assert _wait(app, lambda: editor.called or hexed.called)
    assert hexed.called and not editor.called


@pytest.mark.parametrize("what", ["image", "video"])
def test_a_remote_image_or_video_is_fetched_within_its_limit(app, win, what):
    from core import previews

    backend = _Remote([])
    win.pane._backend = backend
    fetched: list = []
    item = SimpleNamespace(name="x", size=5)
    with mock.patch("ui.remote_fetch.fetch_then",
                    lambda *a, **k: fetched.append((a, k))), \
            mock.patch("ui.media_viewer.MediaViewerDialog") as viewer:
        if what == "image":
            win._document_bookmarks._open_image(win.pane, "/srv/x", item)
        else:
            from core import open_dispatch as OD

            win._document_bookmarks._open_media(win.pane, "/srv/x", item, OD.VIDEO)
    assert len(fetched) == 1 and not viewer.called
    if what == "image":
        assert fetched[0][1]["limit"] == previews.MAX_INPUT_SIZE


def test_selected_file_paths_leave_folders_out(app, win):
    win.pane._restore_selection({"notes.txt", "sub"}, "notes.txt")
    assert win.pane.selected_file_paths() == [str(win.files / "notes.txt")]


@pytest.mark.parametrize("language", ["en", "de", "es", "pl"])
def test_the_document_entries_share_their_letter_with_no_other(app, win, language):
    """In the Bookmarks menu, a file's More menu and a document's own menu."""
    from core import i18n
    from core.i18n import tr

    def letter(text):
        text = text.replace("&&", "")
        at = text.find("&")
        return text[at + 1].lower() if 0 <= at < len(text) - 1 else None

    def check(menu, ours, seen):
        entries = [a for a in menu.actions() if not a.isSeparator() and a.isVisible()]
        for action in entries:
            if action.text() in ours:
                seen.add(action.text())
                others = [b.text() for b in entries
                          if b is not action and letter(b.text()) == letter(action.text())]
                assert letter(action.text()) and not others, (action.text(), others)
            if action.menu() is not None:
                check(action.menu(), ours, seen)

    previous = i18n._ACTIVE
    i18n._ACTIVE = i18n.Translator(language)
    try:
        (mark,) = _add(app, win, "notes.txt")
        win._bookmark_manager.add(BM.Bookmark(name="sh", path="", kind="terminal"))
        win._rebuild_bookmarks_menu()
        seen: set = set()
        check(win._bookmarks_menu,
              {tr("Bookmark Selected F&iles"), tr("&Documents")}, seen)
        assert len(seen) == 2
        for names, label in ((("readme.md",), tr("Bookmark &Document")),
                             (("readme.md", "data.bin"),
                              tr("Bookmark {n} &Documents").format(n=2))):
            win.pane._restore_selection(set(names), names[0])
            seen = set()
            check(win.pane._build_context_menu(), {label}, seen)
            assert seen == {label}
        ours = {tr("Edit &File"), tr("&Delete Bookmark"), tr("Bookmark Prope&rties…")}
        seen = set()
        check(win._bookmark_sidebar._build_menu(mark), ours, seen)
        assert seen == ours
    finally:
        i18n._ACTIVE = previous


# -- virtual machines: one address for many machines ----------------------------------


def _vm_profile(uuid: str = "aaaaaaaa"):
    from core.profiles import ConnectionProfile

    profile = ConnectionProfile(name=f"vm-virtualbox-{uuid}-sftp", protocol="sftp",
                                host="127.0.0.1", port=52300, username="alice")
    profile._host_key_alias = f"vm-virtualbox-{uuid}"
    return profile


def _show(win, profile):
    """The window's pane shows a connection of *profile*; every VM behind a forward
    and every port of one host is called ``alice@127.0.0.1``."""
    backend = _Remote([])
    type(backend).name  # noqa: B018 - the class property
    backend.__class__ = type("_Alice", (_Remote,), {"name": property(lambda _s: "alice@127.0.0.1")})
    backend._axross_profile = profile
    win.pane._backend = backend
    win._pane_profiles[win.pane] = profile
    return backend


def test_no_bookmark_of_any_kind_on_a_virtual_machine(app, win, saves):
    backend = _show(win, _vm_profile())
    path = str(win.files / "notes.txt")
    for add in (lambda: win.bookmark_document(backend, path),
                lambda: win._on_bookmark_request(str(win.files), backend.name, win.pane),
                lambda: win._on_bookmark_drop([str(win.files / "sub")], str(id(win.pane)), None, None),
                lambda: win._save_smart_folder("s", {"scopes": [{"path": "/", "backend_name": backend.name,
                                                                "profile_name": _vm_profile().name}]})):
        win.statusBar().clearMessage()
        with mock.patch("ui.main_window.BookmarkEditDialog") as dialog:
            add()
        assert not dialog.called
        assert "virtual machine" in win.statusBar().currentMessage()
    assert not win._bookmark_manager.all() and saves == []


@pytest.mark.parametrize("other", ["vm", "other port"])
def test_another_machine_of_the_same_name_is_never_served(app, win, other):
    mark = _doc(str(win.files / "notes.txt"), backend="alice@127.0.0.1",
                profile="vm-virtualbox-aaaaaaaa-sftp" if other == "vm" else "port-2201")
    folder = BM.Bookmark(name="f", path=str(win.files / "sub"), backend_name="alice@127.0.0.1",
                         profile_name=mark.profile_name)
    for bookmark in (mark, folder):
        win._bookmark_manager.add(bookmark)
    if other == "vm":
        _show(win, _vm_profile("bbbbbbbb"))
    else:
        _show(win, SimpleNamespace(name="port-2202"))
    opened, moved, went = [], [], []
    with mock.patch.object(type(win.pane), "_open_editor", lambda _p, p, **_k: opened.append(p)), \
            mock.patch.object(type(win.pane), "navigate_async", lambda _p, p, **_k: went.append(p)), \
            mock.patch.object(win, "_request_transfer", lambda *a, **k: moved.append(a)), \
            mock.patch("PyQt6.QtWidgets.QMessageBox.warning") as warn:
        for action in ("open", "edit", "folder"):
            win._document_bookmarks.action(action, mark)
        win._navigate_bookmark(folder)
        win._on_bookmark_transfer_drop([str(win.files / "data.bin")], str(id(win.pane)), folder, True)
        _wait(app, lambda: False, 0.3)
    assert not opened and not went and not moved
    assert warn.call_count >= 4  # "Profile ... was not found", once for every action


def test_a_bookmark_of_a_profile_is_served_by_that_profile_and_one_without_by_the_name(app, win):
    _show(win, SimpleNamespace(name="prod"))
    mine = _doc("/a", backend="alice@127.0.0.1", profile="prod")
    old = _doc("/a", backend="alice@127.0.0.1")
    assert win._pane_for_bookmark(mine, win.pane) is win.pane
    assert win._pane_for_bookmark(old, win.pane) is win.pane
    win._on_profile_renamed("prod", "live")  # the bookmarks and the open pane follow
    mine.profile_name = "live"
    assert win._pane_for_bookmark(mine, win.pane) is win.pane
    _show(win, _vm_profile())
    assert win._pane_for_bookmark(old, win.pane) is None


def test_virtual_machine_panes_are_not_kept_in_the_session(app, win):
    _show(win, _vm_profile())
    assert win._serialize_pane(win.pane) is None
    term = SimpleNamespace(requested_history="", history_mode="", is_local=False, profile=_vm_profile(),
                           start_directory="", _terminal=None)
    with mock.patch("ui.terminal_display.kept_display", lambda _t: None):
        assert win._serialize_terminal(term) is None


def test_an_open_vm_does_not_block_a_saved_servers_smart_folder(app, win):
    backend = _show(win, _vm_profile())
    win._save_smart_folder("s", {"scopes": [{"path": "/", "backend_name": backend.name,
                                             "profile_name": "my-server"}]})
    assert [b.name for b in win._bookmark_manager.all()] == ["s"]


def test_go_to_a_tagged_file_on_a_guest_channel_pane(app, win):
    name = "alice vm (VirtualBox)"
    guest = type("_Guest", (_Remote,), {"__module__": "core.vm.backend",
                                        "name": property(lambda _s: name)})([])
    guest.vm = SimpleNamespace(key="virtualbox:aaaaaaaa")
    win.pane._backend = guest
    shown = []
    entry = SimpleNamespace(backend_name=name, profile_name="", path="~/a.txt")
    with mock.patch.object(type(win.pane), "reveal_path", lambda _p, p: shown.append(p)), \
            mock.patch.object(win, "_navigate_bookmark") as elsewhere:
        win._go_to_tagged_file(entry)
    assert shown == ["~/a.txt"] and not elsewhere.called


def test_a_bookmark_without_a_profile_is_not_served_when_two_machines_have_the_name(app, win):
    one = _vm_profile()
    del one._host_key_alias
    two = _vm_profile()
    del two._host_key_alias
    one.proxy_command, two.proxy_command = "ssh -W %h:%p one", "ssh -W %h:%p two"
    old = _doc("/a", backend="alice@127.0.0.1")
    _show(win, one)
    assert win._pane_for_bookmark(old, win.pane) is win.pane
    backend = type(win.pane.backend)([])
    backend._axross_profile = two
    win._add_pane_to_splitter(win._root_splitter, backend, profile=two)
    assert win._pane_for_bookmark(old, win.pane) is None


def test_no_tag_on_a_virtual_machine(app, win):
    from core import tags as T

    backend = _show(win, _vm_profile())
    with mock.patch.object(type(win.pane), "selected_items", lambda _p: ["/a"]):
        win.pane.toggle_tag("Red")
        assert "virtual machine" in win.statusBar().currentMessage()
        from PyQt6.QtWidgets import QMenu

        from ui.tag_ui import add_tags_menu

        assert add_tags_menu(win.pane, QMenu()) is None
    assert not T.store().tags_of(backend.name, "/a")
