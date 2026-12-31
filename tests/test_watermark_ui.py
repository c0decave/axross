"""The Watermark Spy window and its entries: grouped findings, Show, export,
the cleaned copy (asked first, original untouched), the consent question
for the online check (No: nothing goes online), Cancel, no GUI freeze; the
pane's menu, Tools ▸ Watermark Spy… and the info card's Provenance row."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QTimer  # noqa: E402
from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtGui import QTextDocument  # noqa: E402
from PyQt6.QtWidgets import QApplication, QFileDialog, QMessageBox  # noqa: E402

from core import open_limits as OL  # noqa: E402
from core import security_mode  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from core.watermark import worker as W  # noqa: E402
from tests import watermark_testkit as K  # noqa: E402
from tests.menu_walk import all_actions  # noqa: E402
from ui import watermark_spy as WS  # noqa: E402

APP = QApplication.instance() or QApplication([])


def wait_until(cond, timeout: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        APP.processEvents()
        if cond():
            return True
        time.sleep(0.005)
    APP.processEvents()
    return cond()


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    monkeypatch.setenv("AXROSS_OPERATION_JOURNAL", str(tmp_path / "ops.jsonl"))
    previous = security_mode.current_policy().name
    security_mode.set_policy("normal")
    yield
    security_mode.set_policy(previous)
    for w in QApplication.topLevelWidgets():
        if isinstance(w, WS.WatermarkSpyDialog):
            w.close()
    APP.processEvents()
    W.close_pool()


@pytest.fixture
def tree(tmp_path) -> Path:
    root = tmp_path / "inbox"
    root.mkdir()
    (root / "photo.jpg").write_bytes(K.jpeg_with(c2pa=K.c2pa_store()))
    (root / "letter.docx").write_bytes(K.docx())
    (root / "notes.txt").write_bytes(b"plain")
    (root / "sub").mkdir()
    (root / "sub" / "song.mp3").write_bytes(K.mp3())
    return root


def _dialog(targets, **kw) -> WS.WatermarkSpyDialog:
    dlg = WS.WatermarkSpyDialog(LocalFS(), targets, **kw)
    dlg.show()
    dlg.start()
    assert wait_until(lambda: dlg.idle)
    return dlg


def test_happy_folder_scan_groups_findings_per_file_and_kind(tree):
    dlg = _dialog([(str(tree), True)])
    names = sorted(r.name for r in dlg.reports())
    assert names == ["letter.docx", "photo.jpg"]
    top = [dlg.tree.topLevelItem(i) for i in range(dlg.tree.topLevelItemCount())]
    photo = next(t for t in top if t.text(0).startswith("photo.jpg"))
    groups = [photo.child(i).text(0) for i in range(photo.childCount())]
    assert any(g.startswith("Provenance and AI marks") for g in groups)
    dlg.recursive_box.setChecked(True)
    assert wait_until(lambda: dlg.idle and "song.mp3" in {r.name for r in dlg.reports()})


def test_happy_details_show_evidence_as_plain_text(tmp_path):
    p = tmp_path / "a.pdf"
    p.write_bytes(K.pdf([K.text_op(b"x")], annots={0: [
        b"<< /Type /Annot /Subtype /Watermark /Rect [0 0 1 1] /Contents (<b>bold</b>) >>"]}))
    dlg = _dialog([(str(p), False)])
    assert dlg.select_finding("pdf.watermark_annotation")
    text = dlg.details.toPlainText()
    assert "<b>bold</b>" in text and "page 1" in text


def test_happy_show_opens_the_page_or_offset(tmp_path):
    p = tmp_path / "a.pdf"
    p.write_bytes(K.pdf([K.text_op(b"x"), K.text_op(b"y")],
                        annots={1: [K.watermark_annot()]}))
    dlg = _dialog([(str(p), False)])
    got = []
    dlg.open_at.connect(lambda path, page, off: got.append((path, page, off)))
    assert dlg.select_finding("pdf.watermark_annotation")
    assert dlg.show_button.isEnabled()
    dlg.show_button.click()
    assert got and got[0][0] == str(p) and got[0][1] == 2 and got[0][2] > 0


def test_happy_export_json_and_markdown(tree, tmp_path, monkeypatch):
    dlg = _dialog([(str(tree / "photo.jpg"), False)])
    out = tmp_path / "r.json"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), ""))
    dlg.json_button.click()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["files"][0]["name"] == "photo.jpg"
    assert oct(os.stat(out).st_mode & 0o777) == "0o600"
    md = tmp_path / "r.md"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(md), ""))
    dlg.md_button.click()
    assert "# Watermark Spy report" in md.read_text(encoding="utf-8")


def test_happy_cleaned_copy_after_yes_original_untouched(tree, monkeypatch):
    src = tree / "letter.docx"
    digest = hashlib.sha256(src.read_bytes()).hexdigest()
    asked = []
    monkeypatch.setattr(WS, "_run_box", lambda box: asked.append(box.text()) or True)
    dlg = _dialog([(str(src), False)])
    dlg.select_file(0)
    changed = []
    dlg.changed.connect(lambda: changed.append(1))
    dlg.clean_button.click()
    assert wait_until(lambda: dlg.idle and dlg.cleaned())
    result = dlg.cleaned()[0]
    assert not result.error and result.output.endswith("letter.clean.docx")
    assert "letter.clean.docx" in asked[0]
    assert hashlib.sha256(src.read_bytes()).hexdigest() == digest
    assert changed == [1]
    text = dlg.details.toPlainText()
    assert "Removed:" in text and "Remains in the copy:" in text


def test_sad_cleaned_copy_declined_writes_nothing(tree, monkeypatch):
    monkeypatch.setattr(WS, "_run_box", lambda box: False)
    dlg = _dialog([(str(tree / "letter.docx"), False)])
    dlg.select_file(0)
    dlg.clean_button.click()
    APP.processEvents()
    assert not dlg.job.running and dlg.cleaned() == []
    assert sorted(p.name for p in tree.iterdir()) == ["letter.docx", "notes.txt", "photo.jpg",
                                                     "sub"]


def test_sad_online_check_declined_goes_nowhere(tree, monkeypatch):
    from core.watermark import online as ON

    asked = []
    monkeypatch.setattr(WS, "_run_box", lambda box: asked.append(box.text()) or False)
    fetched = []
    monkeypatch.setattr(ON, "fetch", lambda url, *a: fetched.append(url) or b"")
    dlg = _dialog([(str(tree / "photo.jpg"), False)])
    dlg.select_file(0)
    assert dlg.online_button.isEnabled()
    dlg.online_button.click()
    APP.processEvents()
    assert asked and ON.HOST in asked[0]
    assert fetched == [] and not dlg.job.running
    assert "Nothing was checked online" in dlg.status_label.text()


def test_happy_online_check_after_yes_uses_the_named_host(tree, monkeypatch):
    from core.watermark import online as ON

    monkeypatch.setattr(WS, "_run_box", lambda box: True)
    fetched = []

    def fake(report, fetcher=None, cancel=None):
        fetched.append(report.name)
        result = {"host": ON.HOST, "result": "signer NOT on the C2PA trust list", "at": "now"}
        report.online.append(result)
        return result

    monkeypatch.setattr(ON, "check_c2pa_trust", fake)
    dlg = _dialog([(str(tree / "photo.jpg"), False)])
    dlg.select_file(0)
    dlg.online_button.click()
    assert wait_until(lambda: dlg.idle and fetched)
    assert "NOT on the C2PA trust list" in dlg.status_label.text()


def test_sad_the_host_is_contacted_only_after_a_yes_for_that_file(tree, monkeypatch):
    import socket

    from core.watermark import online as ON

    def refuse(*_a, **_k):
        raise AssertionError("Watermark Spy connected to the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    fetched, asked, answer = [], [], [False]
    monkeypatch.setattr(ON, "_fetch", lambda url, *a: fetched.append(url) or b"")

    def ask(box):
        asked.append((box.text(), list(fetched)))
        return answer[0]

    monkeypatch.setattr(WS, "_run_box", ask)
    (tree / "other.jpg").write_bytes((tree / "photo.jpg").read_bytes())
    dlg = _dialog([(str(tree / "photo.jpg"), False), (str(tree / "other.jpg"), False)])
    for n in (0, 1):
        dlg.select_file(n)
        APP.processEvents()
    assert fetched == [] and asked == []  # scanning and looking go nowhere

    dlg.select_file(0)
    dlg.online_button.click()
    assert wait_until(lambda: dlg.idle)
    assert fetched == []  # no

    answer[0] = True
    dlg.select_file(1)
    dlg.online_button.click()
    assert wait_until(lambda: dlg.idle and len(fetched) == 2)
    assert asked[-1][1] == []  # nothing left before the question was answered
    assert "other.jpg" in asked[-1][0] and ON.HOST in asked[-1][0]
    assert fetched == [ON.ANCHORS_URL, ON.ALLOWED_URL]

    answer[0] = False
    dlg.select_file(0)
    dlg.online_button.click()  # that yes was for the other file: asked again
    assert wait_until(lambda: dlg.idle)
    assert len(asked) == 3 and len(fetched) == 2


def test_sad_online_button_is_off_without_a_certificate(tree):
    dlg = _dialog([(str(tree / "letter.docx"), False)])
    dlg.select_file(0)
    assert not dlg.online_button.isEnabled()


def test_edge_cancel_ends_a_hanging_scan_and_the_gui_stays_responsive(tmp_path, monkeypatch):
    if not hasattr(os, "mkfifo"):
        pytest.skip("needs a FIFO")
    fifo = tmp_path / "hang.pdf"
    os.mkfifo(fifo)
    real = W.scan_file

    def scan_fifo(backend, path, **kw):  # the stat check refuses FIFOs: go to the child
        return W.scan_local_in_child(path, "hang.pdf", path, {}, kw.get("cancel"))

    monkeypatch.setattr(W, "scan_file", scan_fifo)
    dlg = WS.WatermarkSpyDialog(LocalFS(), [(str(fifo), False)])
    dlg.show()
    ticks = []
    timer = QTimer()
    timer.timeout.connect(lambda: ticks.append(time.monotonic()))
    timer.start(20)
    dlg.start()
    assert wait_until(lambda: dlg.job.running, 5)
    started = time.monotonic()
    while time.monotonic() - started < 0.8:
        APP.processEvents()
        time.sleep(0.005)
    gaps = [b - a for a, b in zip(ticks, ticks[1:])]
    assert gaps and max(gaps) < 0.5, f"GUI thread stalled {max(gaps):.2f} s"
    dlg.busy.cancel_button.click()
    assert wait_until(lambda: dlg.idle, 5)
    assert time.monotonic() - started < 5
    assert "cancelled" in dlg.status_label.text() or dlg.reports()[0].error == "cancelled"
    timer.stop()
    monkeypatch.setattr(W, "scan_file", real)


def test_happy_badge_checkbox_switches_the_setting(tree):
    from core.watermark import quick

    dlg = _dialog([(str(tree / "photo.jpg"), False)])
    assert dlg.badge_box.isChecked() and quick.enabled()
    dlg.badge_box.setChecked(False)
    assert quick.enabled() is False


# -- pane, menus, info card --------------------------------------------------------------


@pytest.fixture
def window(tmp_path):
    from ui.main_window import MainWindow

    win = MainWindow()
    win.resize(1000, 700)
    win.show()
    APP.processEvents()
    yield win
    win.close()
    APP.processEvents()


def _pane_at(window, path: Path):
    pane = window._active_pane
    pane.navigate(str(path))
    assert wait_until(lambda: pane.current_path == str(path))
    return pane


def test_e2e_context_menu_and_tools_menu_open_the_window(window, tree):
    pane = _pane_at(window, tree)
    action = next(a for a in all_actions(pane._build_context_menu())
                  if a.text().replace("&", "") == "Watermark Spy…")
    action.trigger()
    assert wait_until(lambda: any(isinstance(d, WS.WatermarkSpyDialog) and d.idle
                                  for d in pane.metadata_dialogs))
    dlg = next(d for d in pane.metadata_dialogs if isinstance(d, WS.WatermarkSpyDialog))
    assert {r.name for r in dlg.reports()} == {"letter.docx", "photo.jpg"}
    dlg.close()
    tools = [a for m in window.menuBar().actions() if m.menu()
             for a in all_actions(m.menu()) if a.text().replace("&", "") == "Watermark Spy…"]
    assert tools
    tools[0].trigger()
    assert wait_until(lambda: any(isinstance(d, WS.WatermarkSpyDialog)
                                  for d in pane.metadata_dialogs))


def test_happy_info_card_fetch_reads_the_provenance_off_the_gui_thread(tree):
    from ui.file_pane import FilePaneWidget

    pane = FilePaneWidget(LocalFS())
    pane.navigate(str(tree))
    assert wait_until(lambda: pane._proxy.rowCount() >= 3)
    proxy = pane._proxy
    index = next(proxy.index(r, 0) for r in range(proxy.rowCount())
                 if proxy.data(proxy.index(r, 0)) == "photo.jpg")
    info = pane._hover_entry_info(pane._table, index)
    assert "provenance" in info.pending and info.fetch is not None
    threads = []

    def run():
        threads.append(threading.current_thread() is not threading.main_thread())
        info.apply(info.fetch())

    t = threading.Thread(target=run)
    t.start()
    t.join(5)
    assert threads == [True]
    assert "C2PA" in (info.provenance or "")
    from ui.hover_info import card_rows

    assert any(label == "Provenance" for label, _v in card_rows(info))
    pane.shutdown()


def test_edge_the_tree_caps_its_rows_and_says_so(tree, monkeypatch):
    monkeypatch.setattr(WS, "MAX_TREE_FINDINGS", 2)
    dlg = _dialog([(str(tree / "letter.docx"), False)])
    assert "not shown; Export has them all" in dlg.status_label.text()
    assert len(dlg.reports()[0].findings) > 2


# -- review 1, H1: what a file says is shown as plain text, never as markup ------------------


def _shown(tooltip_or_text: str) -> str:
    """What Qt displays for a tooltip / AutoText string."""
    if not Qt.mightBeRichText(tooltip_or_text):
        return tooltip_or_text
    doc = QTextDocument()
    doc.setHtml(tooltip_or_text)
    return doc.toPlainText()


def test_sad_markup_in_evidence_and_names_is_shown_verbatim(tmp_path, monkeypatch):
    # An <img src=...> in a tooltip made Qt open that path on the GUI thread
    # (a FIFO froze the window); a <!-- in a file name blanked the questions.
    sink = tmp_path / "never-opened.png"
    evil = f'<img src="{sink}">Alice'
    p = tmp_path / "a<br><!--.pdf"
    p.write_bytes(K.pdf([K.text_op(b"x")], annots={0: [
        b"<< /Type /Annot /Subtype /Watermark /Rect [0 0 1 1] /Contents (" + evil.encode()
        + b") >>"]}))
    asked = []

    def answer(box):
        asked.append(box)
        return False

    monkeypatch.setattr(WS, "_run_box", answer)
    dlg = _dialog([(str(p), False)])
    assert dlg.status_label.textFormat() == Qt.TextFormat.PlainText
    assert dlg.busy.label.textFormat() == Qt.TextFormat.PlainText  # the progress names files
    assert dlg.select_finding("pdf.watermark_annotation")
    item = dlg.tree.currentItem()
    assert evil in _shown(dlg.row_tooltip(item))
    top = dlg.tree.topLevelItem(0)
    assert str(p) in _shown(top.toolTip(0))
    dlg.select_file(0)
    dlg.clean_button.click()
    assert asked and asked[-1].textFormat() == Qt.TextFormat.PlainText
    assert p.name in asked[-1].text() and "The original is not changed" in asked[-1].text()
    dlg.status_label.setText(f"Failed: {evil}")
    assert dlg.status_label.text().endswith(evil)


def test_sad_the_online_question_is_plain_text_with_the_host(tmp_path, monkeypatch):
    from core.watermark import online as ON

    p = tmp_path / "x<br><!--.jpg"
    p.write_bytes(K.jpeg_with(c2pa=K.c2pa_store()))
    asked = []
    monkeypatch.setattr(WS, "_run_box", lambda box: asked.append(box) or False)
    dlg = _dialog([(str(p), False)])
    dlg.select_file(0)
    dlg.online_button.click()
    box = asked[-1]
    assert box.textFormat() == Qt.TextFormat.PlainText
    assert p.name in box.text() and ON.HOST in box.text() and "nothing from the file" in box.text()


def test_edge_a_fifo_in_an_img_tag_never_blocks_the_tooltip(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("needs a FIFO")
    fifo = tmp_path / "pipe.png"
    os.mkfifo(fifo)
    tip = WS._plain(f'Artist = <img src="{fifo}">Alice')
    # Laid out as Qt lays out a tooltip: with the markup escaped nothing is opened.
    from PyQt6.QtWidgets import QLabel

    started = time.monotonic()
    label = QLabel(tip)
    label.adjustSize()
    assert time.monotonic() - started < 5
    assert "<img" in _shown(tip)


# -- user decision 2026-12-13: C2PA kept by default, removal opt-in ---------------------------


@pytest.mark.parametrize("tick", [False, True])
def test_happy_the_clean_question_offers_removing_provenance(tree, monkeypatch, tick):
    asked = []

    def answer(box):
        asked.append(box)
        assert box.checkBox() is not None and not box.checkBox().isChecked()  # off by default
        box.checkBox().setChecked(tick)
        return True

    monkeypatch.setattr(WS, "_run_box", answer)
    dlg = _dialog([(str(tree / "photo.jpg"), False)])
    dlg.select_file(0)
    dlg.clean_button.click()
    assert wait_until(lambda: dlg.idle and dlg.cleaned())
    result = dlg.cleaned()[0]
    assert not result.error, result.error
    assert "Also remove provenance (C2PA)" == asked[0].checkBox().text()
    assert "proof" in asked[0].text() and "identify the creator" in asked[0].text()
    assert result.provenance == ("removed" if tick else "kept")
    text = dlg.details.toPlainText()
    assert ("removed (as asked)" if tick else "kept (the default)") in text
    assert "SHA-256 before and after" in text
    on_disk = Path(result.output).read_bytes()
    assert (b"c2pa" in on_disk) is (not tick)


# -- review 2 --------------------------------------------------------------------------------


def test_happy_the_clean_result_stays_on_a_row_under_the_file(tree, monkeypatch):
    monkeypatch.setattr(WS, "_run_box", lambda box: True)
    dlg = _dialog([(str(tree / "letter.docx"), False)])
    dlg.select_file(0)
    dlg.clean_button.click()
    assert wait_until(lambda: dlg.idle and dlg.cleaned())
    text = dlg.details.toPlainText()
    # The test kit's letter keeps hidden text and invisible characters: no all-clear.
    assert "still holds" in text and "nothing identifying" not in text
    assert "C2PA" not in text  # the file has none
    assert ": " in text.split("Removed:")[1].splitlines()[1]  # title: evidence
    dlg.select_file(0)
    assert "Removed:" not in dlg.details.toPlainText()
    assert dlg.select_cleaned()
    assert dlg.details.toPlainText() == text


def test_sad_the_clean_question_has_no_c2pa_box_without_c2pa(tree, monkeypatch):
    asked = []
    monkeypatch.setattr(WS, "_run_box", lambda box: asked.append(box) or False)
    dlg = _dialog([(str(tree / "letter.docx"), False)])
    dlg.select_file(0)
    dlg.clean_button.click()
    assert asked and asked[0].checkBox() is None and "C2PA" not in asked[0].text()


def test_happy_result_lists_say_and_n_more():
    from core.watermark import clean as CL
    from core.watermark import model as M

    result = CL.CleanResult(path="/a", output="/a.clean", removed=[
        M.Finding(M.TRACKING, "meta.person", "Name of a person or account", evidence=f"x{i}")
        for i in range(WS.MAX_RESULT_ITEMS + 3)])
    text = WS.clean_result_text(result)
    assert "and 3 more" in text and "Name of a person or account: x0" in text
    assert "The rescan of the copy found nothing identifying." in text


def test_happy_incomplete_rows_are_marked_and_counted(tree):
    from core.watermark import model as M

    dlg = _dialog([(str(tree / "photo.jpg"), False)])
    report = M.FileReport(path="/x.pdf", name="x.pdf", kind="pdf", truncated=True)
    dlg._reports = [report]
    dlg._fill()
    dlg._status()
    assert "incomplete" in dlg.tree.topLevelItem(0).text(0)
    assert "scanned incompletely" in dlg.status_label.text()


def test_happy_the_list_details_and_filter_have_accessible_names(tree):
    dlg = _dialog([(str(tree / "photo.jpg"), False)])
    assert dlg.tree.accessibleName() and dlg.details.accessibleName()
    assert dlg.filter_edit.accessibleName()
    assert "network" in dlg.badge_box.toolTip()


def test_happy_titles_translate_by_their_fixed_start(monkeypatch):
    monkeypatch.setattr(WS, "tr", lambda s: {"Watermark-like text": "Wasserzeichen-Text",
                                             "{n} x invisible character {what}":
                                                 "{n} × unsichtbares Zeichen {what}"}.get(s, s))
    assert WS.tr_title("Watermark-like text (rotated; 4 of 4 pages)") == \
        "Wasserzeichen-Text (rotated; 4 of 4 pages)"
    assert WS.tr_title("3 x invisible character U+200B ZERO WIDTH SPACE").startswith(
        "3 × unsichtbares Zeichen")
    assert WS.tr_title("Nothing known here") == "Nothing known here"


def test_sad_cancel_ends_the_online_check_and_records_nothing(tree, monkeypatch):
    from core.watermark import online as ON

    monkeypatch.setattr(WS, "_run_box", lambda box: True)
    entered = threading.Event()

    def slow(url, max_bytes, cancel, box=None):
        entered.set()
        time.sleep(20)
        return b""

    monkeypatch.setattr(ON, "_fetch", slow)
    dlg = _dialog([(str(tree / "photo.jpg"), False)])
    dlg.select_file(0)
    dlg.online_button.click()
    assert wait_until(entered.is_set, 10)
    started = time.monotonic()
    dlg.job.cancel()
    assert wait_until(lambda: dlg.idle, 10)
    assert time.monotonic() - started < 5
    assert "cancelled" in dlg.status_label.text().lower()
    assert dlg.reports()[0].online == []
