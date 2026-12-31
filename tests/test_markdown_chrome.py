"""axross-markdown 0.17.6: one theme for the page AND the whole window (ui.markdown_chrome).

Every theme is a complete application theme: a palette of every role in every colour group and a style sheet
of every widget the viewer uses, on the Fusion style. These tests draw the real window (offscreen) on a light
and on a dark desktop palette, with another widget style and a platform theme named, and read the colours of
the pixels: window ground, toolbar button, find field, outline, status line, a menu, a tooltip, a dialog. Set
AXROSS_MD_SHOTS=DIR to also save a screenshot of each theme there.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from core import markdown_themes as MT
from tests.test_markdown_themes import _pump, _switched, _until, _viewer, qt  # noqa: F401 - qt: the fixture

pytest.importorskip("PyQt6.QtWidgets")

SAMPLE = """# Heading

Some *text* with a [link](https://example.org) and `code`.

> A quote

- item one
- item two

| a | b |
|---|---|
| 1 | 2 |

```py
print(1)
```
"""

THEME_IDS = list(MT.THEMES)


def _desktop(app, scheme: str, style: str | None = None) -> None:
    """The application as a desktop of *scheme* (and widget *style*) leaves it: its own palette and style."""
    from PyQt6.QtGui import QColor, QPalette

    palette = QPalette()
    dark = scheme == "dark"
    for role, light, deep in (
            (QPalette.ColorRole.Window, "#efefef", "#31363b"), (QPalette.ColorRole.WindowText, "#202020", "#eff0f1"),
            (QPalette.ColorRole.Base, "#ffffff", "#232629"), (QPalette.ColorRole.Text, "#000000", "#eff0f1"),
            (QPalette.ColorRole.Button, "#e0e0e0", "#3b4045"), (QPalette.ColorRole.ButtonText, "#000000", "#eff0f1"),
            (QPalette.ColorRole.ToolTipBase, "#ffffdc", "#4d4d4d"), (QPalette.ColorRole.ToolTipText, "#000000", "#ffffff")):
        palette.setColor(role, QColor(deep if dark else light))
    app.setStyleSheet("")
    if style:
        app.setStyle(style)
    app.setPalette(palette)


def _pixel(widget, x: int, y: int) -> str:
    return widget.grab().toImage().pixelColor(x, y).name()


def _apply(app, theme_id: str) -> None:
    from ui import markdown_theme_ui as TU

    TU.hub()._applied = float("-inf")
    TU.hub().choose(theme_id, keep=False)
    TU.apply_chrome(app, force=True)


# -- the palette and the style sheet -----------------------------------------------------------------------

@pytest.mark.parametrize("theme_id", THEME_IDS)
def test_happy_a_theme_s_window_colours_reach_the_contrast_the_roles_need(theme_id):
    from ui import markdown_chrome as C

    bad = [(fg, bg, round(ratio, 2), least) for fg, bg, ratio, least in C.contrast_report(MT.THEMES[theme_id])
           if ratio < least]
    assert not bad, bad


@pytest.mark.parametrize("theme_id", THEME_IDS)
def test_happy_the_palette_sets_every_role_in_every_group_and_its_text_reads(theme_id):
    from PyQt6.QtGui import QPalette

    from ui import markdown_chrome as C

    palette = C.palette_for(MT.THEMES[theme_id])
    role, group = QPalette.ColorRole, QPalette.ColorGroup
    pairs = ((role.WindowText, role.Window), (role.Text, role.Base), (role.Text, role.AlternateBase),
             (role.ButtonText, role.Button), (role.ToolTipText, role.ToolTipBase),
             (role.HighlightedText, role.Highlight), (role.PlaceholderText, role.Base),
             (role.Link, role.Window), (role.Link, role.Base))
    for g in (group.Active, group.Inactive, group.Disabled):
        for fg, bg in pairs:
            ratio = MT.contrast(palette.color(g, fg).name(), palette.color(g, bg).name())
            assert ratio >= 4.5, (theme_id, g.name, fg.name, bg.name, ratio)
        for r in QPalette.ColorRole:
            if r != role.NoRole and r != role.NColorRoles:
                assert palette.color(g, r).alpha() == 255
    # (no role left to the desktop: a palette built from nothing is what Qt's own default would be)
    assert palette.color(group.Active, role.Window).name() == MT.THEMES[theme_id].page["page_bg"]


# -- the real window ---------------------------------------------------------------------------------------

def _samples(viewer, app) -> dict[str, str]:
    """The colours of what is drawn in *viewer*, read from the pixels."""
    from PyQt6.QtCore import QPoint, Qt
    from PyQt6.QtWidgets import QMessageBox, QToolTip

    out = {}
    out["window"] = _pixel(viewer, 3, viewer.height() - 3)
    out["button"] = _pixel(viewer.back_button, 5, viewer.back_button.height() // 2)
    out["find"] = _pixel(viewer.find_field, 5, 5)
    out["outline"] = _pixel(viewer.view.outline, viewer.view.outline.width() - 12, viewer.view.outline.height() - 12)
    spot = viewer.view.status.mapTo(viewer, QPoint(1, 1))  # (a label has no ground of its own: the window's)
    out["status"] = _pixel(viewer, spot.x(), spot.y())
    menu = viewer.view_button.menu()
    menu.ensurePolished()
    menu.resize(160, 120)
    out["menu"] = _pixel(menu, 3, menu.height() - 3)
    box = QMessageBox(viewer)
    box.setText("A dialog")
    box.resize(300, 140)
    box.ensurePolished()
    out["dialog"] = _pixel(box, 3, box.height() - 3)
    box.deleteLater()
    QToolTip.showText(viewer.mapToGlobal(QPoint(20, 20)), "A tooltip", viewer)
    _pump(0.1)
    tips = [w for w in app.topLevelWidgets() if w.metaObject().className() == "QTipLabel" and w.isVisible()]
    assert tips, "no tooltip shown"
    out["tooltip"] = _pixel(tips[0], 2, tips[0].height() - 2)
    QToolTip.hideText()
    return out


def _expect(theme: MT.Theme) -> dict[str, str]:
    from ui import markdown_chrome as C

    c = C.colours(theme)
    return {"window": c["window"], "button": c["button"], "find": c["base"], "outline": c["base"],
            "status": c["window"], "menu": c["window"], "dialog": c["window"], "tooltip": c["tip"]}


SCHEMES = [("light", None), ("dark", None), ("light", "Windows"), ("dark", "Windows")]


@pytest.mark.parametrize("scheme,style", SCHEMES, ids=[f"{s}-{y or 'default'}" for s, y in SCHEMES])
def test_happy_every_theme_draws_the_whole_window_in_its_colours_on_any_desktop(qt, tmp_path, monkeypatch,
                                                                                scheme, style):
    from PyQt6.QtWidgets import QApplication

    from ui import markdown_theme_ui as TU

    monkeypatch.setattr(TU, "standalone", lambda: True)
    app = QApplication.instance()
    style_before = app.style().objectName()
    _desktop(app, scheme, style)
    _apply(app, "light")
    viewer = _viewer(tmp_path, SAMPLE, full=False)
    shots = os.environ.get("AXROSS_MD_SHOTS")
    try:
        for theme_id in THEME_IDS:
            _desktop(app, scheme, style)  # (the desktop's own palette again before each: nothing may stay of it)
            _apply(app, theme_id)
            assert _switched(viewer.view, theme_id)
            _pump(0.25)
            theme = MT.THEMES[theme_id]
            got, want = _samples(viewer, app), _expect(theme)
            assert got == want, (theme_id, scheme, style, got, want)
            assert app.property("axross_theme") == f"markdown:{theme_id}"
            assert app.palette().color(app.palette().ColorRole.Window).name() == theme.page["page_bg"]
            if shots:
                Path(shots).mkdir(parents=True, exist_ok=True)
                viewer.grab().save(str(Path(shots) / f"{theme_id}--system-{scheme}.png"))
    finally:
        viewer.close()
        app.setStyle(style_before)


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_happy_automatic_is_light_or_dark_as_the_desktop_and_the_whole_window_follows(qt, tmp_path, monkeypatch,
                                                                                      scheme):
    from PyQt6.QtWidgets import QApplication

    from ui import markdown_chrome as C
    from ui import markdown_theme_ui as TU

    monkeypatch.setattr(TU, "standalone", lambda: True)
    monkeypatch.setattr(C, "system_dark", lambda: scheme == "dark")
    app = QApplication.instance()
    _desktop(app, scheme)
    TU.apply_chrome(app, force=True)
    viewer = _viewer(tmp_path, SAMPLE, full=False)
    expect = MT.THEMES[scheme]
    assert _samples(viewer, app) == _expect(expect)
    assert viewer.view.theme is expect
    shots = os.environ.get("AXROSS_MD_SHOTS")
    if shots:
        Path(shots).mkdir(parents=True, exist_ok=True)
        viewer.grab().save(str(Path(shots) / f"automatic--system-{scheme}.png"))
    viewer.close()


def test_happy_a_change_applies_at_once_without_a_restart_and_back_to_automatic(qt, tmp_path, monkeypatch):
    from PyQt6.QtWidgets import QApplication

    from ui import markdown_theme_ui as TU

    from ui import markdown_chrome as C

    monkeypatch.setattr(TU, "standalone", lambda: True)
    monkeypatch.setattr(C, "system_dark", lambda: True)
    app = QApplication.instance()
    _desktop(app, "dark")
    viewer = _viewer(tmp_path, SAMPLE, full=False)
    for theme_id in ("paper", "retro", "high-contrast-light", "auto"):
        TU.hub()._applied = float("-inf")
        TU.hub().choose(theme_id, keep=False)  # (the hub's own signal: no apply_chrome call here)
        want = MT.THEMES.get(theme_id, MT.THEMES["dark"])
        _until(lambda: app.palette().color(app.palette().ColorRole.Window).name() == want.page["page_bg"], 5)
        assert app.palette().color(app.palette().ColorRole.Window).name() == want.page["page_bg"], theme_id
        assert _pixel(viewer, 3, viewer.height() - 3) == want.page["page_bg"]
    viewer.close()


def test_happy_the_program_has_one_theme_menu_and_ignores_an_old_window_theme(qt):
    from ui.markdown_app import MarkdownApp
    from ui.standalone_app import apply_theme

    viewer = MarkdownApp().open_paths([""])[0]
    names = [action.menu().objectName() for action in viewer.view_button.menu().actions() if action.menu()]
    assert names == ["markdown_page_theme", "language"]
    from PyQt6.QtWidgets import QApplication

    assert apply_theme(QApplication.instance(), "hacker", "axross-markdown").startswith("markdown:")


def test_sad_a_platform_theme_and_another_widget_style_leak_nothing(tmp_path):
    """The start, as a desktop with a platform theme (Breeze/GTK/qt5ct are named so) and a dark palette gives
    it: the window is in the theme's colours all the same."""
    script = f"""
import sys, os
sys.path.insert(0, {str(Path(__file__).resolve().parents[1])!r})
from PyQt6.QtWidgets import QApplication
app = QApplication(["x", "-style", "windows"])
from core import markdown_themes as MT
from ui import markdown_theme_ui as TU, standalone_app as SA
TU.hub().choose("retro", keep=False)
SA.apply_theme(app, name="axross-markdown")
from PyQt6.QtWidgets import QDialog, QLabel
d = QDialog(); QLabel("x", d); d.resize(200, 100); d.show(); app.processEvents()
print(d.grab().toImage().pixelColor(3, 97).name(), app.style().objectName())
"""
    env = {**os.environ, "QT_QPA_PLATFORM": "offscreen", "QT_QPA_PLATFORMTHEME": "qt6ct",
           "HOME": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path / "c")}
    done = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.split()[0] == MT.THEMES["retro"].page["page_bg"], done.stdout


@pytest.mark.parametrize("window,page", [("modern-light", "retro"), ("modern-dark", "paper")])
def test_sad_in_axross_the_page_keeps_its_theme_under_the_application_style_sheet(qt, tmp_path, window, page):
    """axross itself: its application style sheet gave the page a white ground (a style sheet beats the
    page's palette) with a dark theme's light text on it - unreadable. The page's colours are a style sheet
    of its own now; the window around it stays axross's."""
    from PyQt6.QtWidgets import QApplication

    from ui import markdown_theme_ui as TU
    from ui import themes

    app = QApplication.instance()
    app.setStyleSheet(themes.stylesheet_for(window, None))
    viewer = _viewer(tmp_path, SAMPLE, full=False)
    TU.hub()._applied = float("-inf")
    TU.hub().choose(page, keep=False)
    assert _switched(viewer.view, page)
    _pump(0.2)
    shown = viewer.view.browser.viewport().grab().toImage().pixelColor(2, viewer.view.browser.viewport().height() - 3)
    assert shown.name() == MT.THEMES[page].page["page_bg"]
    viewer.close()


def test_happy_file_dialogs_are_qt_s_own_in_axross_markdown_and_native_in_axross(qt, monkeypatch):
    from PyQt6.QtWidgets import QFileDialog

    from ui import markdown_theme_ui as TU

    monkeypatch.setattr(TU, "standalone", lambda: True)
    assert TU.file_dialog_options() & QFileDialog.Option.DontUseNativeDialog
    monkeypatch.setattr(TU, "standalone", lambda: False)
    assert not TU.file_dialog_options() & QFileDialog.Option.DontUseNativeDialog


def test_happy_the_dialogs_the_viewer_opens_are_passed_the_options(qt, tmp_path, monkeypatch):
    from PyQt6.QtWidgets import QFileDialog

    from ui import markdown_theme_ui as TU

    monkeypatch.setattr(TU, "standalone", lambda: True)
    seen = []
    monkeypatch.setattr(QFileDialog, "getSaveFileName",
                        staticmethod(lambda *a, **k: seen.append(a[-1]) or ("", "")))
    monkeypatch.setattr(QFileDialog, "getOpenFileNames",
                        staticmethod(lambda *a, **k: seen.append(a[-1]) or ([], "")))
    from ui.markdown_app import MarkdownApp

    app = MarkdownApp()
    viewer = app.open_paths([""])[0]
    viewer.ask_export_html()
    viewer.ask_export_pdf()
    app.ask_open(viewer)
    assert len(seen) == 3 and all(o & QFileDialog.Option.DontUseNativeDialog for o in seen)
    viewer.close()


def test_sad_a_fixed_theme_is_not_applied_again_when_nothing_changed_and_a_failure_is_only_logged(
        qt, monkeypatch, caplog):
    from PyQt6.QtWidgets import QApplication

    from ui import markdown_chrome as C
    from ui import markdown_theme_ui as TU

    app = QApplication.instance()
    C.apply(app, MT.THEMES["retro"])
    calls = []
    monkeypatch.setattr(app, "setStyleSheet", lambda sheet: calls.append(sheet), raising=False)
    C.apply(app, MT.THEMES["retro"])  # (the desktop's scheme turned: same theme)
    assert calls == []
    monkeypatch.setattr(TU, "apply_chrome", lambda *a, **k: 1 / 0)
    with caplog.at_level("WARNING"):
        TU._chrome_changed("x")  # (no exception into Qt)
    assert "could not take the new theme" in caplog.text


def test_happy_the_editor_window_s_file_dialogs_are_qt_s_own_in_axross_markdown(qt, monkeypatch):
    """F4's editor: Open and Save As too - no dialog of the program keeps the desktop's colours."""
    from PyQt6.QtWidgets import QFileDialog

    from ui import markdown_theme_ui as TU
    from ui.editor_window import EditorWindow

    seen = []
    monkeypatch.setattr(QFileDialog, "getOpenFileNames",
                        staticmethod(lambda *a, **k: seen.append(k.get("options")) or ([], "")))
    monkeypatch.setattr(QFileDialog, "getSaveFileName",
                        staticmethod(lambda *a, **k: seen.append(k.get("options")) or ("", "")))
    window = EditorWindow()
    tab = window.new_tab() if hasattr(window, "new_tab") else window.current_tab()
    for standalone in (True, False):
        monkeypatch.setattr(TU, "standalone", lambda standalone=standalone: standalone)
        seen.clear()
        window._ask_open_paths()
        window._ask_save_path(tab)
        assert len(seen) == 2, seen
        assert all(bool(o & QFileDialog.Option.DontUseNativeDialog) == standalone for o in seen), (standalone, seen)
    window.close()
