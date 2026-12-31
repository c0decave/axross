"""The Markdown viewer's theme for the WHOLE window: one theme, the page and the window around it.

axross-markdown has one theme setting (View > Theme: "Automatic" - the desktop's light or dark scheme - or one
of the twelve of core.markdown_themes). A theme is a complete application theme: :func:`palette_for` gives
every QPalette role in every colour group (Active, Inactive, Disabled), :func:`stylesheet_for` styles every
widget the viewer uses (window, toolbar, buttons, menus, tooltips, scroll bars, fields, combo boxes, tabs,
splitter handles, dialogs, the outline, the find bar, the status line, progress), and :func:`apply` sets both
on the QApplication with the Fusion style - a platform theme (Breeze, Adwaita, qt5ct/qt6ct, a KDE colour
scheme) has nothing left to leak in. It applies at the start and on every change, without a restart.

Every colour comes from the theme's page colours, on the grounds core.markdown_themes already holds to WCAG
(text, muted text, links and the selection reach 4.5:1 on them); :data:`CHROME_PAIRS` lists what is drawn on
what, with the least contrast each needs (tests/test_markdown_chrome.py measures them, and the screen).
"""

from __future__ import annotations

from core import markdown_themes as MT


def colours(theme: MT.Theme) -> dict[str, str]:
    """The window's colours in *theme* (names -> "#rrggbb"), all from the page's grounds."""
    page = theme.page
    return {
        "window": page["page_bg"], "text": page["text"], "muted": page["muted"], "link": page["link"],
        "base": page["page_bg"], "alt_base": page["zebra"],
        "bar": page["pre_bg"],  # (toolbar, status line, menu bar: a little apart from the page)
        "button": page["code_bg"], "hover": page["th_bg"], "border": page["muted"], "rule": page["rule"],
        "chosen": page["selection_bg"], "chosen_text": page["selection_fg"],
        "tip": page["code_bg"], "focus": page["link"],
    }


#: (foreground, ground, the least contrast): what is drawn on what in the window.
CHROME_PAIRS = (
    ("text", "window", 4.5), ("muted", "window", 4.5), ("link", "window", 4.5),  # (labels, disabled, links)
    ("text", "base", 4.5), ("muted", "base", 4.5), ("link", "base", 4.5),  # (fields, placeholders)
    ("text", "alt_base", 4.5), ("muted", "alt_base", 4.5), ("link", "alt_base", 4.5),
    ("text", "bar", 4.5), ("muted", "bar", 4.5), ("link", "bar", 3.0),  # (toolbar, status, find bar)
    ("text", "button", 4.5), ("muted", "button", 4.5), ("link", "button", 3.0),
    ("text", "hover", 4.5), ("muted", "hover", 4.5),
    ("chosen_text", "chosen", 4.5),  # (selection: outline, menus, the page's)
    ("text", "tip", 4.5),
    ("border", "window", 3.0), ("border", "base", 3.0), ("border", "bar", 3.0), ("border", "button", 3.0),
    ("focus", "window", 3.0), ("focus", "base", 3.0), ("focus", "bar", 3.0), ("focus", "button", 3.0),
    ("chosen", "window", 1.1),  # (the outline's current heading, a pressed button: told apart from the ground)
)


def contrast_report(theme: MT.Theme) -> list[tuple[str, str, float, float]]:
    """(foreground, ground, ratio, least) of every pair of :data:`CHROME_PAIRS` in *theme*."""
    c = colours(theme)
    return [(fg, bg, MT.contrast(c[fg], c[bg]), least) for fg, bg, least in CHROME_PAIRS]


def palette_for(theme: MT.Theme):
    """A QPalette of *theme* with every role in Active, Inactive and Disabled - nothing is left to the platform."""
    from PyQt6.QtGui import QColor, QPalette

    c = colours(theme)
    role, group = QPalette.ColorRole, QPalette.ColorGroup
    page = theme.page
    palette = QPalette()
    for g in (group.Active, group.Inactive, group.Disabled):
        disabled = g == group.Disabled
        ink = c["muted"] if disabled else c["text"]
        values = {
            role.Window: c["window"], role.WindowText: ink, role.Base: c["base"], role.AlternateBase: c["alt_base"],
            role.Text: ink, role.Button: c["button"], role.ButtonText: ink, role.BrightText: page["text"],
            role.ToolTipBase: c["tip"], role.ToolTipText: c["text"], role.PlaceholderText: c["muted"],
            role.Highlight: c["chosen"] if not disabled else c["hover"],
            role.HighlightedText: c["chosen_text"] if not disabled else c["muted"],
            role.Link: c["link"], role.LinkVisited: c["link"], role.Accent: c["link"],
            role.Light: _shade(c["button"], c["text"], 0.35),
            role.Midlight: _shade(c["button"], c["text"], 0.18), role.Mid: c["rule"],
            role.Dark: _shade(c["window"], c["text"], 0.45), role.Shadow: "#000000",
        }
        for r, colour in values.items():
            palette.setColor(g, r, QColor(colour))
    return palette


def _shade(a: str, b: str, share: float) -> str:
    """*a* mixed *share* of the way to *b*."""
    x, y = MT.rgb(a), MT.rgb(b)
    return "#" + "".join(f"{round(p + (q - p) * share):02x}" for p, q in zip(x, y))


def stylesheet_for(theme: MT.Theme) -> str:
    """The application style sheet of *theme*: every widget the viewer uses."""
    c = colours(theme)
    t, m, w, b = c["text"], c["muted"], c["window"], c["border"]
    chosen, chosen_text = c["chosen"], c["chosen_text"]
    from ui.markdown_theme_ui import scroll_bar_style

    field = (f"background-color: {c['base']}; color: {t}; border: 1px solid {b}; border-radius: 4px; "
             f"padding: 2px 4px; selection-background-color: {chosen}; selection-color: {chosen_text}; "
             f"placeholder-text-color: {m};")
    return "\n".join((
        f"QWidget {{ background-color: {w}; color: {t}; selection-background-color: {chosen}; "
        f"selection-color: {chosen_text}; }}",
        f"QWidget:disabled {{ color: {m}; }}",
        f"QDialog, QMessageBox, QMainWindow, QFrame {{ background-color: {w}; color: {t}; }}",
        f"QLabel {{ color: {t}; background: transparent; }}",
        f"QLabel:disabled {{ color: {m}; }}",
        f"QGroupBox {{ border: 1px solid {b}; border-radius: 4px; margin-top: 8px; padding-top: 6px; }}",
        f"QGroupBox::title {{ subcontrol-origin: margin; left: 8px; padding: 0 3px; color: {t}; }}",
        f"QPushButton, QToolButton {{ background-color: {c['button']}; color: {t}; border: 1px solid {b}; "
        "border-radius: 4px; padding: 3px 8px; }",
        f"QPushButton:hover, QToolButton:hover {{ background-color: {c['hover']}; border-color: {t}; }}",
        f"QPushButton:pressed, QPushButton:checked, QToolButton:pressed, QToolButton:checked "
        f"{{ background-color: {chosen}; color: {chosen_text}; }}",
        f"QPushButton:focus, QToolButton:focus {{ border: 2px solid {c['focus']}; }}",
        f"QPushButton:disabled, QToolButton:disabled {{ color: {m}; border-color: {c['rule']}; }}",
        "QPushButton::menu-indicator { image: none; width: 0px; }",
        f"QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox, QDoubleSpinBox {{ {field} }}",
        f"QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus, "
        f"QComboBox:focus {{ border: 2px solid {c['focus']}; }}",
        f"QLineEdit:disabled, QSpinBox:disabled, QComboBox:disabled {{ color: {m}; border-color: {c['rule']}; }}",
        f"QTextBrowser {{ background-color: {c['base']}; color: {t}; border: 1px solid {c['rule']}; "
        f"selection-background-color: {chosen}; selection-color: {chosen_text}; }}",
        f"QComboBox {{ background-color: {c['button']}; color: {t}; border: 1px solid {b}; border-radius: 4px; "
        "padding: 2px 6px; }",
        f"QComboBox QAbstractItemView {{ background-color: {c['base']}; color: {t}; border: 1px solid {b}; "
        f"selection-background-color: {chosen}; selection-color: {chosen_text}; }}",
        f"QAbstractItemView {{ background-color: {c['base']}; alternate-background-color: {c['alt_base']}; "
        f"color: {t}; border: 1px solid {c['rule']}; outline: 0; "
        f"selection-background-color: {chosen}; selection-color: {chosen_text}; }}",
        f"QAbstractItemView::item:selected, QAbstractItemView::item:selected:!active "
        f"{{ background-color: {chosen}; color: {chosen_text}; }}",
        f"QAbstractItemView::item:hover:!selected {{ background-color: {c['hover']}; color: {t}; }}",
        f"QAbstractItemView::item:disabled {{ color: {m}; }}",
        f"QHeaderView::section {{ background-color: {c['hover']}; color: {t}; border: 0px; "
        f"border-right: 1px solid {b}; padding: 3px 6px; }}",
        f"QTabWidget::pane {{ border: 1px solid {b}; background-color: {w}; }}",
        f"QTabBar::tab {{ background-color: {c['button']}; color: {t}; border: 1px solid {b}; padding: 4px 10px; }}",
        f"QTabBar::tab:selected {{ background-color: {w}; color: {t}; border-bottom-color: {w}; }}",
        f"QTabBar::tab:hover:!selected {{ background-color: {c['hover']}; }}",
        f"QToolBar {{ background-color: {c['bar']}; color: {t}; border: 0px; spacing: 4px; }}",
        f"QStatusBar {{ background-color: {c['bar']}; color: {t}; }}",
        "QStatusBar::item { border: 0px; }",
        f"QMenuBar {{ background-color: {c['bar']}; color: {t}; }}",
        f"QMenuBar::item:selected {{ background-color: {chosen}; color: {chosen_text}; }}",
        f"QMenu {{ background-color: {w}; color: {t}; border: 1px solid {b}; }}",
        "QMenu::item { background-color: transparent; padding: 4px 22px; }",
        f"QMenu::item:selected {{ background-color: {chosen}; color: {chosen_text}; }}",
        f"QMenu::item:disabled {{ color: {m}; background-color: transparent; }}",
        f"QMenu::separator {{ height: 1px; background: {c['rule']}; margin: 3px 6px; }}",
        f"QToolTip {{ background-color: {c['tip']}; color: {t}; border: 1px solid {b}; padding: 2px; }}",
        f"QSplitter::handle {{ background-color: {c['rule']}; }}",
        f"QProgressBar {{ background-color: {c['base']}; color: {t}; border: 1px solid {b}; border-radius: 3px; "
        "text-align: center; }",
        f"QProgressBar::chunk {{ background-color: {chosen}; }}",
        f"QCheckBox, QRadioButton {{ background: transparent; color: {t}; spacing: 6px; }}",
        f"QCheckBox:disabled, QRadioButton:disabled {{ color: {m}; }}",
        f"QCheckBox::indicator, QRadioButton::indicator {{ background-color: {c['base']}; border: 1px solid {b}; "
        "width: 13px; height: 13px; }",
        f"QCheckBox::indicator:checked, QRadioButton::indicator:checked {{ background-color: {chosen}; }}",
        "QCheckBox::indicator { border-radius: 2px; } QRadioButton::indicator { border-radius: 7px; }",
        "QDialogButtonBox { background: transparent; }",
        scroll_bar_style(theme),
    ))


def system_dark() -> bool:
    """Whether the desktop is in its dark scheme (light when it cannot tell)."""
    from ui import themes

    return themes.system_scheme() == "dark"


def apply(app, theme: MT.Theme) -> None:
    """*theme* as the whole application's: Fusion, its palette, its style sheet."""
    palette, sheet = palette_for(theme), stylesheet_for(theme)
    marker = f"markdown:{theme.id}"
    if app.property("axross_theme") == marker and app.styleSheet() == sheet and app.palette() == palette:
        return  # (the desktop turned light or dark, a fixed theme stays: nothing to change - nothing repolished)
    app.setStyle("Fusion")  # (a style sheet's proxy hides the base style's name: set it again, always)
    app.setPalette(palette)
    app.setStyleSheet(sheet)
    app.setProperty("axross_theme", marker)


__all__ = ["CHROME_PAIRS", "apply", "colours", "contrast_report", "palette_for", "stylesheet_for", "system_dark"]
