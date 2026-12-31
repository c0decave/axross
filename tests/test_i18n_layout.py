"""The German and Polish windows at the default size: no clipped button text.

Polish and German words are longer than English ones. A button whose label
does not fit its width cuts the text ("Zastosu…"), and a menu bar wider than
the window gets Qt's overflow chevron. This test shows the main window and
every Settings page offscreen, in each language, and checks that

* the menu bar fits the window (no overflow),
* every visible push button, tool button with text and check box shows its
  whole text.

A Qt offscreen check, not a screenshot comparison: it needs no reference
images, and it says exactly which control is too narrow.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import (  # noqa: E402
    QAbstractButton,
    QCheckBox,
    QPushButton,
    QToolButton,
)

from tests.settings_testkit import app, isolate  # noqa: E402

APP = app()

#: The size the window opens at (the first start's default).
WINDOW_SIZE = (1280, 800)


def pump(seconds: float = 0.05) -> None:
    end = time.time() + seconds
    while time.time() < end:
        APP.processEvents()
        time.sleep(0.01)


def _label(button: QAbstractButton) -> str:
    return button.text().replace("&&", "\0").replace("&", "").replace("\0", "&")


def clipped(root) -> list[str]:
    """Buttons and check boxes under *root* whose text is wider than they are."""
    bad = []
    for button in root.findChildren(QAbstractButton):
        if not isinstance(button, (QPushButton, QToolButton, QCheckBox)):
            continue
        if not button.isVisibleTo(root) or button.width() <= 0:
            continue
        text = _label(button)
        if not text.strip() or text.strip() in ("...", "…"):
            continue
        if isinstance(button, QToolButton) and not button.icon().isNull():
            continue  # an icon button: its text is a tooltip
        need = button.fontMetrics().horizontalAdvance(text.split("\n")[0])
        if need > button.width():
            bad.append(f"{type(button).__name__} {text!r}: text {need}px, button {button.width()}px")
    return bad


@pytest.fixture(scope="module", params=["de", "pl", "es"])
def language(request):
    return request.param


@pytest.fixture()
def stores(tmp_path, language):
    from core import i18n

    mp = pytest.MonkeyPatch()
    store = isolate(tmp_path, mp)
    i18n.install(language)
    try:
        yield store
    finally:
        from PyQt6 import sip

        for dialog in store.dialogs:
            if not sip.isdeleted(dialog):
                dialog.close()
        store.close_windows()
        i18n.install(i18n.DEFAULT_LANGUAGE)
        mp.undo()


def test_happy_the_menu_bar_fits_the_default_window(stores, language):
    win = stores.make_window()
    win.resize(*WINDOW_SIZE)
    win.show()
    pump(0.3)
    bar = win.menuBar()
    # the menu bar wants no more width than the window gives it (Qt adds an
    # overflow extension button when it does)
    assert bar.sizeHint().width() <= win.width(), (
        f"{language}: menu bar needs {bar.sizeHint().width()}px, window has {win.width()}px")


def test_happy_no_button_of_the_main_window_is_clipped(stores, language):
    win = stores.make_window()
    win.resize(*WINDOW_SIZE)
    win.show()
    pump(0.4)
    assert clipped(win) == []


def test_happy_no_button_of_any_settings_page_is_clipped(stores, language):
    win = stores.make_window()
    win.resize(*WINDOW_SIZE)
    win.show()
    pump(0.2)
    settings = stores.settings_dialog(win)
    settings.show()
    pump(0.2)
    bad = []
    for page_id in list(settings._items):
        settings.show_page(page_id)
        pump(0.05)
        bad += [f"{page_id}: {line}" for line in clipped(settings)]
    settings.reject()
    assert bad == [], "\n".join(bad)


def test_sad_the_check_sees_a_clipped_button():
    """The helper itself: a button forced narrower than its text is reported."""
    from PyQt6.QtWidgets import QVBoxLayout, QWidget

    host = QWidget()
    layout = QVBoxLayout(host)
    button = QPushButton("Przenieś zaznaczone do kosza")
    button.setFixedWidth(40)
    layout.addWidget(button)
    host.show()
    pump(0.1)
    try:
        assert len(clipped(host)) == 1
        button.setFixedWidth(400)
        pump(0.1)
        assert clipped(host) == []
    finally:
        host.close()
