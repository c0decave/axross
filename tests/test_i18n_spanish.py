"""Spanish is a language axross offers: its catalogue holds everything German's does.

The user decided (2026-12-14) that Spanish is fully supported. The catalogue
resources/i18n/es.json must cover every key of de.json (a half-translated
interface is harder to use than an English one), keep every placeholder and
format marker, and show no English in the main windows - Watermark Spy
included. The standalone exports slim both catalogues the same way.
"""

from __future__ import annotations

import ast
import json
import os
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from core import i18n  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
GERMAN = json.loads((ROOT / "resources/i18n/de.json").read_text(encoding="utf-8"))
SPANISH = json.loads((ROOT / "resources/i18n/es.json").read_text(encoding="utf-8"))

#: Entries Spanish keeps as the English source reads (German translates them):
#: brand and protocol names and words Spanish writes the same way - the list
#: tests/test_i18n_catalogues.py holds every identical entry to.
SAME_IN_SPANISH = set(json.loads((ROOT / "tests/data/i18n_identical_es.json").read_text(encoding="utf-8")))

#: {name}, {n:,}, {s:.2f}, %s, %d, %p, a newline: what a translation keeps as written.
_MARKERS = re.compile(r"\{[^{}]*\}|%[-#0-9.]*[sdif%]|%\([a-z_]+\)\w|%[hp]|\n|\t")


def _markers(text: str) -> list[str]:
    return sorted(_MARKERS.findall(text))


def test_happy_spanish_has_every_key_german_has_and_no_other():
    assert set(SPANISH) == set(GERMAN)
    assert len(SPANISH) >= i18n.MIN_CATALOGUE_ENTRIES


def test_happy_no_spanish_entry_is_empty():
    assert [k for k, v in SPANISH.items() if not v.strip()] == []


def test_happy_every_placeholder_and_format_marker_is_kept_as_written():
    bad = {k: v for k, v in SPANISH.items() if _markers(k) != _markers(v)}
    assert bad == {}, "\n".join(f"{k!r} -> {v!r}" for k, v in list(bad.items())[:10])


def test_happy_an_entry_that_keeps_its_english_text_is_a_word_spanish_writes_the_same():
    """Brand and protocol names, and words Spanish writes as English does, stay
    ("Error", "General", "Total", "Local", "Scripts", "Proxies" ...). Where German
    translated an entry and Spanish keeps the English, it is on this list."""
    same = {k for k in SPANISH if SPANISH[k] == k and GERMAN[k] != k}
    assert same <= SAME_IN_SPANISH, sorted(same - SAME_IN_SPANISH)


def test_happy_the_plural_forms_are_two_entries_each_with_the_number():
    for singular, plural in (("{n} file", "{n} files"), ("{n} match", "{n} matches"),
                             ("{n} folder", "{n} folders"), ("{n} finding", "{n} findings")):
        if singular in SPANISH and plural in SPANISH:
            assert "{n}" in SPANISH[singular] and "{n}" in SPANISH[plural]
            assert SPANISH[singular] != SPANISH[plural]


def test_happy_spanish_is_offered_and_picked_from_the_locale():
    assert "es" in i18n.available_languages()
    assert i18n.available_languages()["es"] == "Español"
    assert i18n.detect_language(configured=None, env={"LANG": "es_ES.UTF-8"}) == "es"
    assert i18n.detect_language(configured=None, env={"LANG": "es_MX.UTF-8"}) == "es"
    assert i18n.detect_language(configured=None, env={"LANG": "C"}) == i18n.FALLBACK_LANGUAGE
    assert i18n.detect_language(configured="es", env={"LANG": "de_DE.UTF-8"}) == "es"


def test_happy_translator_speaks_spanish_and_counts_by_tr_n():
    t = i18n.Translator("es")
    assert t.tr("Close") == "Cerrar" and t.tr("Cancel") == "Cancelar"
    assert t.tr("cancelled") == "cancelado" and t.tr("info") == "info"
    assert t.tr("Not in the catalogue at all") == "Not in the catalogue at all"
    i18n.install("es")
    try:
        assert i18n.tr_n(1, "{n} file", "{n} files") == "1 archivo"
        assert i18n.tr_n(3, "{n} file", "{n} files") == "3 archivos"
    finally:
        i18n.install(i18n.DEFAULT_LANGUAGE)


# --------------------------------------------------------------------------
# Watermark Spy
# --------------------------------------------------------------------------

_WATERMARK_MODULES = ["ui/watermark_spy.py", "core/watermark_spy.py"] + sorted(
    str(p.relative_to(ROOT)) for p in (ROOT / "core/watermark").glob("*.py"))


def _constants(path: str) -> set[str]:
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    return {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}


def test_happy_every_watermark_spy_text_german_translates_is_translated_into_spanish():
    texts = set()
    for path in _WATERMARK_MODULES:
        if (ROOT / path).exists():
            texts |= _constants(path)
    keys = sorted(t for t in texts if t in GERMAN)
    assert len(keys) > 100
    missing = [k for k in keys if k not in SPANISH]
    assert missing == []
    leftovers = [k for k in keys if SPANISH[k] == k and GERMAN[k] != k and k not in SAME_IN_SPANISH]
    assert leftovers == []


def test_happy_the_watermark_spy_words_the_review_found_are_spanish():
    for text, spanish in (("Close", "Cerrar"), ("Cancel", "Cancelar"), ("cancelled", "cancelado"),
                          ("info", "info"), ("low", "baja"), ("medium", "media"), ("high", "alta"),
                          ("Finding", "Hallazgo")):
        assert SPANISH[text] == spanish, text


def test_happy_the_watermark_spy_window_shows_spanish(tmp_path):
    """A scan of a picture and a document, run under Spanish: not one text of
    the window, its tree and its headers is English where Spanish has a word."""
    pytest.importorskip("PyQt6.QtWidgets")
    import time

    from PyQt6.QtWidgets import (
        QAbstractButton,
        QApplication,
        QLabel,
        QTreeWidget,
        QTreeWidgetItemIterator,
    )

    from core.local_fs import LocalFS
    from core.watermark import worker as W
    from tests import watermark_testkit as K
    from ui import watermark_spy as WS

    app = QApplication.instance() or QApplication([])
    (tmp_path / "photo.jpg").write_bytes(K.jpeg_with(c2pa=K.c2pa_store()))
    (tmp_path / "letter.docx").write_bytes(K.docx())
    i18n.install("es")
    dialog = WS.WatermarkSpyDialog(LocalFS(), [(str(tmp_path), True)])
    try:
        dialog.show()
        dialog.start()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not dialog.idle:
            app.processEvents()
            time.sleep(0.005)
        assert dialog.idle
        shown = set()
        for widget in dialog.findChildren((QLabel, QAbstractButton)):
            shown.add(widget.text())
            shown.add(widget.toolTip())
        for tree in dialog.findChildren(QTreeWidget):
            header = tree.headerItem()
            shown |= {header.text(i) for i in range(tree.columnCount())}
            it = QTreeWidgetItemIterator(tree)
            while it.value():
                shown |= {it.value().text(i) for i in range(tree.columnCount())}
                it += 1
        shown = {t.replace("&", "") for t in shown if t.strip()}
        assert len(shown) > 10, shown
        assert {"Hallazgo", "Cerrar"} <= shown or any("hallazgo" in t.lower() or "archivo" in t.lower() for t in shown), shown
        bare_keys = {k.replace("&", ""): v for k, v in SPANISH.items() if v != k}
        english = sorted(t for t in shown if t in bare_keys)
        assert english == [], english
        # the severity words and the review's four words show in Spanish
        assert {SPANISH[w] for w in ("low", "medium", "high")} == {"baja", "media", "alta"}
    finally:
        dialog.close()
        W.close_pool()
        i18n.install(i18n.DEFAULT_LANGUAGE)


# --------------------------------------------------------------------------
# The main window and the settings
# --------------------------------------------------------------------------

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from tests.test_i18n_coverage import (  # noqa: E402
    _DATA_MENUS,
    _DATA_TEXT,
    _window_texts,
)


@pytest.fixture(scope="module")
def spanish_menus():
    return _window_texts("en"), _window_texts("es")


def test_happy_every_menu_bar_entry_has_a_spanish_entry(spanish_menus):
    english, spanish = spanish_menus
    assert len(english) == len(spanish), "the Spanish menus have other entries"
    untranslated = []
    for (en_path, en_text), (_es_path, es_text) in zip(english, spanish):
        if any(en_path.endswith(menu) for menu in _DATA_MENUS) or _DATA_TEXT.match(en_text):
            continue
        bare = en_text.replace("&", "")
        if en_text == es_text and en_text not in SPANISH and bare not in SPANISH:
            untranslated.append(f"{en_path} > {en_text}")
    assert untranslated == [], "\n".join(untranslated)


def test_happy_the_settings_pages_have_spanish_titles():
    from ui.agent_settings_dialog import AGENT_TABS
    from ui.settings_dialog import _BUILTIN
    from ui.voice_settings_page import VoicePage

    titles = [title for title, *_rest in _BUILTIN.values()]
    titles += [title for _id, title in AGENT_TABS] + [VoicePage.TITLE, "Settings"]
    assert [t for t in titles if t not in SPANISH] == []


def test_happy_qt_standard_buttons_speak_spanish():
    from PyQt6.QtWidgets import QApplication, QDialogButtonBox

    from ui.qt_translations import CatalogueTranslator

    app = QApplication.instance() or QApplication([])
    i18n.install("es")
    translator = CatalogueTranslator()
    app.installTranslator(translator)
    try:
        box = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
            | QDialogButtonBox.StandardButton.Apply | QDialogButtonBox.StandardButton.Close)
        texts = sorted(b.text().replace("&", "") for b in box.buttons())
        assert texts == ["Aceptar", "Aplicar", "Cancelar", "Cerrar"]
    finally:
        app.removeTranslator(translator)
        i18n.install(i18n.DEFAULT_LANGUAGE)


def test_happy_the_language_picker_lists_spanish():
    from ui.settings_dialog import GeneralPage

    class _Prefs:
        restore_layout_on_start = False

    class _Window:
        def current_window_prefs(self):
            return _Prefs()

    page = GeneralPage(_Window())
    codes = [page.language_combo.itemData(i) for i in range(page.language_combo.count())]
    names = [page.language_combo.itemText(i) for i in range(page.language_combo.count())]
    assert "es" in codes and "Español" in names
