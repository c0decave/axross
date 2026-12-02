"""The second release review's lows in open dispatch, the command line and
rich text (0.15.186): N-L1, N-L2, N-L4, N-L5, N-L6, N-L7, N-L8."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import QApplication  # noqa: E402

import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does

APP = QApplication.instance() or QApplication([])


def pump(until, seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until():
            return True
        time.sleep(0.01)
    return until()


# -- N-L1, N-L8: German ------------------------------------------------------------------------


def test_sad_the_palette_state_and_the_file_type_and_editor_labels_are_in_german():
    catalogue = json.loads((ROOT / "resources" / "i18n" / "de.json").read_text(encoding="utf-8"))
    for key, german in (("on", "an"), ("off", "aus"), ("Detected type", None), ("MIME type", None),
                        ("Extension claims", None), ("Line endings", None), ("CR (old Mac)", None),
                        ("CRLF (Windows)", None), ("LF (Unix)", None), ("UTF-8 BOM", None)):
        assert key in catalogue, key
        if german is not None:
            assert catalogue[key] == german


# -- N-L2, N-L5: the launcher block list -------------------------------------------------------


@pytest.mark.parametrize("name", [
    "report.kdelnk", "a.jnlp", "a.flatpak", "a.xdgapp", "a.flatpakrepo", "a.xpi", "a.apk",
    "a.udeb", "a.csh", "a.php", "a.pyc", "a.pyo", "a.url", "a.iso", "a.dmg", "a.shar", "lib.so",
    "evil.desktop\x7f", "evil.desktop\u200b", "evil.desktop\u202e", "evil.desktop:",
    "evil.desktop。", "evil.desktop ", "EVIL.KDELNK.",
])
def test_sad_launchers_scripts_and_installers_are_blocked_by_name(name):
    from ui import file_pane as FP

    assert FP._launcher_blocked(name), repr(name)


@pytest.mark.parametrize("name", ["report.pdf", "notes.txt", "photo.jpg", "sheet.xlsx",
                                  "notes.desktop.txt", "archive.tar.gz"])
def test_happy_documents_are_not_blocked(name):
    from ui import file_pane as FP

    assert not FP._launcher_blocked(name)


@pytest.mark.parametrize("content", [
    b"[Desktop Entry]\nType=Application\nExec=sh -c 'touch /tmp/x'\n",
    b"\xef\xbb\xbf# a comment\n\n[Desktop Entry]\nExec=x\n",
    b"#!/bin/sh\nrm -rf ~\n", b"\x7fELF\x02\x01\x01" + b"\0" * 40, b"MZ\x90\x00" + b"\0" * 40,
    b"[InternetShortcut]\nURL=file:///x\n",
])
def test_sad_a_launcher_by_content_is_never_handed_over_even_after_a_yes(content, tmp_path,
                                                                         monkeypatch):
    # (N-L5: "evil.desktoр" - a Cyrillic letter - is copied as "evil.deskto_":
    # no blocked name, but a MIME sniffer still sees a desktop entry)
    from core import desktop_open
    from ui import file_pane as FP

    copy = tmp_path / "evil.deskto_"
    copy.write_bytes(content)
    spawned = []
    monkeypatch.setattr(desktop_open, "spawn_opener", lambda t: (spawned.append(t), True)[1])
    monkeypatch.setattr(FP, "_ask_system_app", lambda parent, name, what: True)  # the user's yes
    assert not FP._open_with_system_app(str(copy), "evil.desktoр", ask=True)
    assert spawned == []
    verdict, what = FP._probe_system_app(str(copy), "evil.desktoр")
    assert what == FP.LAUNCHER_CONTENT


def test_happy_a_real_document_still_goes(tmp_path, monkeypatch):
    from core import desktop_open
    from ui import file_pane as FP

    pdf = tmp_path / "report.pdf"
    pdf.write_bytes(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<<>>\nendobj\n")
    spawned = []
    monkeypatch.setattr(desktop_open, "spawn_opener", lambda t: (spawned.append(t), True)[1])
    from core.security_mode import current_policy

    if not current_policy().allow_external_viewer:
        pytest.skip("the security mode forbids external viewers")
    assert FP._open_with_system_app(str(pdf), "report.pdf")
    assert spawned == [str(pdf)]


# -- N-L4: hidden names of a command-line group ------------------------------------------------


def test_sad_hidden_entries_of_a_command_line_group_are_selected_too(tmp_path):
    from core.local_fs import LocalFS
    from ui.file_pane import FilePaneWidget

    names = ["a", ".b", ".c", ".d", "e"]
    for name in names:
        (tmp_path / name).write_text("x")
    pane = FilePaneWidget(LocalFS())
    try:
        pane.reveal_paths([str(tmp_path / n) for n in names])
        assert pump(lambda: len(pane.selected_items()) == len(names)), pane.selected_items()
    finally:
        pane.shutdown()


# -- N-L6: hung paths do not use up the check -------------------------------------------------


def test_sad_a_missing_path_after_many_hung_ones_is_still_said(monkeypatch):
    import main

    real = os.path.lexists

    def hung(path):
        if str(path).startswith("/hung-mount/"):
            time.sleep(5)
        return real(path)

    monkeypatch.setattr(os.path, "lexists", hung)
    paths = [f"/hung-mount/f{k}" for k in range(40)] + ["/no/such/thing-at-all"]
    args = main.build_parser().parse_args(["--", *paths])
    began = time.monotonic()
    said = main.command_line_targets_missing(args)
    assert time.monotonic() - began < 2.5
    assert said is not None and "thing-at-all" in said


# -- N-L7: labels Qt builds in C++ -------------------------------------------------------------


_LABELS_CHILD = r"""
import os, sys, time
sys.path.insert(0, sys.argv[1])
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PyQt6.QtGui import QImage, QTextDocument
from PyQt6.QtWidgets import QApplication, QFormLayout, QLabel, QLineEdit, QWidget, QWizard, QWizardPage
app = QApplication([sys.argv[0]])
import ui
asked = []
def provider(url):
    asked.append(url.toString())
    image = QImage(1, 1, QImage.Format.Format_ARGB32)
    image.fill(0)
    return image
QTextDocument.setDefaultResourceProvider(provider)
markup = '<b>x</b><img src="/nowhere/a.png">'
widget = QWidget()
form = QFormLayout(widget)
field = QLineEdit()
form.addRow(markup, field)
form.insertRow(0, "&Name:", QLineEdit())
widget.show(); widget.grab()
label = form.labelForField(field)
assert isinstance(label, QLabel) and label.buddy() is field
assert form.itemAt(0, QFormLayout.ItemRole.LabelRole).widget().text() == "&Name:"
wizard = QWizard(); page = QWizardPage(); page.setTitle(markup); page.setSubTitle(markup)
wizard.addPage(page); wizard.show(); wizard.grab()
end = time.time() + 0.3
while time.time() < end:
    app.processEvents()
print("ASKED", len(asked), flush=True)
os._exit(0)
"""


def test_sad_a_form_row_label_and_a_wizard_title_load_no_picture():
    # (in a child: a default resource provider is the whole process's)
    import subprocess

    out = subprocess.run([sys.executable, "-c", _LABELS_CHILD, str(ROOT)], cwd=ROOT,
                         capture_output=True, text=True, timeout=120,
                         env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
    assert "ASKED 0" in out.stdout, out.stdout + out.stderr[-2000:]
