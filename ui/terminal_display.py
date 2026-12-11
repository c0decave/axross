"""How a shell is shown: its font, size and colour scheme.

The right-click menu of a terminal pane's screen has **Display ▸**:

* **Font ▸** - the monospace font families of this system (the one in
  use and the stored default first, at most :data:`MAX_FAMILIES`), then
  **More Fonts…**: Qt's font dialog with every monospace font, searchable;
* **Bigger** / **Smaller** / **Reset Size** - of this shell's text only
  (Reset: the size new shells start with).
  They have no keys: Ctrl+= / Ctrl+- / Ctrl+0 are View > Zoom In / Out /
  Reset, which stay with axross in a shell too (docs/USAGE.md);
* **Colour Scheme ▸** - the terminal's themes
  (``ui.terminal_widget.TERMINAL_THEMES``);
* **Use for New Shells** - what this shell shows becomes the default of
  every shell opened after it (``terminal_font_family``,
  ``terminal_font_pt``, ``terminal_theme_default`` in settings.json), and
  **Apply to All Open Shells**.

A change applies to the shell it was made in (per pane); the default is
stored only by *Use for New Shells*. A terminal bookmark, Open Shell and
the saved session keep the display of a shell (:func:`display_of` /
:func:`apply_display`, a small dict ``{"font", "size", "theme"}``).

The terminal draws its own cursor and keeps its own scrollback
(core.vt_screen): line height, cursor style and scrollback length are not
settings of axross's terminal, so they are not offered here.

No font file is read: the families come from Qt's font database as Font ▸
opens, each asked whether it is fixed-pitch, within SCAN_BUDGET_S; a scan
cut by the budget is used and done again next time, a whole one is kept.
"""

from __future__ import annotations

import logging
import time

from PyQt6.QtGui import QFont, QFontDatabase
from PyQt6.QtWidgets import QMenu

from core.i18n import tr

log = logging.getLogger(__name__)

SETTING_FAMILY = "terminal_font_family"
SETTING_SIZE = "terminal_font_pt"
SETTING_THEME = "terminal_theme_default"

#: The most families Font ▸ lists (a system may have hundreds).
MAX_FAMILIES = 40
#: The longest the family scan may take on the GUI thread (s): past it the
#: families found so far are listed.
SCAN_BUDGET_S = 0.25

_families: list[str] | None = None


def monospace_families() -> list[str]:
    """Every fixed-pitch font family, sorted - kept for the run only when
    the scan finished within SCAN_BUDGET_S: one cut short (a cold font
    cache, a busy machine) is used now and done again next time."""
    global _families
    if _families is not None:
        return list(_families)
    found: list[str] = []
    complete = True
    start = time.monotonic()
    try:
        for family in QFontDatabase.families():
            if time.monotonic() - start > SCAN_BUDGET_S:
                log.debug("Terminal fonts: the scan stopped at its time budget")
                complete = False
                break
            if family.startswith("."):
                continue  # (a system's hidden UI font)
            if QFontDatabase.isFixedPitch(family):
                found.append(family)
    except Exception:  # noqa: BLE001 - a broken font setup: the default only
        log.debug("Terminal fonts: the font database could not be read", exc_info=True)
        complete = False
    families = sorted(set(found), key=str.casefold)
    if complete:
        _families = families
    return list(families)


# -- the stored default ---------------------------------------------------------------------


def clean_display(value) -> dict:
    """*value* (a bookmark's, a session's, the settings') as a display dict
    with only usable entries; ``{}`` for anything else. One rule with the
    bookmarks' (core.bookmarks.clean_display: a font family on one line,
    6-28 pt), and the scheme must be one of this terminal's."""
    from core.bookmarks import clean_display as checked
    from ui.terminal_widget import TERMINAL_THEMES

    out = checked(value)
    if out.get("theme") not in TERMINAL_THEMES:
        out.pop("theme", None)
    return out


def default_display() -> dict:
    """The display new shells start with (Use for New Shells), ``{}`` when
    none was stored."""
    from core import open_limits as OL

    return clean_display({
        "font": OL.read_setting(SETTING_FAMILY, ""),
        "size": OL.read_setting(SETTING_SIZE, 0),
        "theme": OL.read_setting(SETTING_THEME, ""),
    })


def store_default(display: dict) -> None:
    from core import open_limits as OL

    display = clean_display(display)
    OL.write_setting(SETTING_FAMILY, display.get("font", ""))
    OL.write_setting(SETTING_SIZE, display.get("size", 0))
    OL.write_setting(SETTING_THEME, display.get("theme", ""))


# -- a terminal ----------------------------------------------------------------------------


def display_of(term) -> dict:
    """What *term* (a TerminalEmulator) shows: font family, size, theme."""
    font = term.font()
    return clean_display({"font": font.family(), "size": font.pointSize(),
                          "theme": term.theme_name})


def apply_display(term, display: dict) -> None:
    """Show *term* with *display* (missing entries stay as they are)."""
    display = clean_display(display)
    if not display:
        return
    font = QFont(term.font())
    if "font" in display:
        font.setFamily(display["font"])
        font.setStyleHint(QFont.StyleHint.Monospace)
    if "size" in display:
        font.setPointSize(display["size"])
    if font != term.font():
        term.setFont(font)
        term._update_grid()  # noqa: SLF001 - the grid follows the cell size
    if "theme" in display and display["theme"] != term.theme_name:
        term.set_theme(display["theme"])


def new_shell_display() -> dict:
    """What a shell opened now shows: the terminal's own font, size and
    scheme, with the stored default (Use for New Shells) over them."""
    from ui.terminal_widget import DEFAULT_TERMINAL_THEME, FONT_DEFAULT_PT

    base = {"font": QFont("Monospace", FONT_DEFAULT_PT).family(), "size": FONT_DEFAULT_PT,
            "theme": DEFAULT_TERMINAL_THEME}
    return clean_display({**base, **default_display()})


def kept_display(term) -> dict:
    """*term*'s display for a bookmark: ``{}`` when it is what a new shell
    shows anyway (the bookmark then follows the default), else all of it."""
    shown = display_of(term)
    return {} if shown == new_shell_display() else shown


def apply_default(term) -> None:
    """A new terminal: the stored default display, if any."""
    try:
        apply_display(term, default_display())
    except Exception:  # noqa: BLE001 - a damaged setting never stops a shell
        log.debug("Terminal display: the default could not be applied", exc_info=True)


def _all_terminals():
    from PyQt6.QtWidgets import QApplication

    from ui.terminal_widget import TerminalEmulator

    return [w for w in QApplication.allWidgets() if isinstance(w, TerminalEmulator)]


# -- the menu -----------------------------------------------------------------------------------


def add_display_menu(menu: QMenu, term) -> QMenu:
    """Display ▸ at the end of *menu* for the terminal *term*."""
    from ui.terminal_widget import TERMINAL_THEMES

    sub = menu.addMenu(tr("&Display"))
    sub.setObjectName("axTerminalDisplayMenu")
    fonts = sub.addMenu(tr("&Font"))
    fonts.setObjectName("axTerminalFontMenu")
    # (filled as it opens: the font scan is not paid for on every right click)
    fonts.aboutToShow.connect(lambda m=fonts, t=term: _fill_fonts(m, t))
    for text, slot in (
        (tr("&Bigger"), lambda: term.zoom_font(+1)),
        (tr("&Smaller"), lambda: term.zoom_font(-1)),
        # (the size new shells start with: Use for New Shells')
        (tr("&Reset Size"), lambda: apply_display(term, {"size": new_shell_display()["size"]})),
    ):
        # (no keys: Ctrl+= / Ctrl+- / Ctrl+0 zoom all of axross)
        action = sub.addAction(text)
        action.triggered.connect(lambda _c=False, s=slot: s())
    schemes = sub.addMenu(tr("&Colour Scheme"))
    for name in TERMINAL_THEMES:
        action = schemes.addAction(tr(name))
        action.setCheckable(True)
        action.setChecked(name == term.theme_name)
        action.triggered.connect(lambda _c=False, n=name: term.set_theme(n))
    sub.addSeparator()
    use = sub.addAction(tr("Use for &New Shells"))
    use.setToolTip(tr("New shells start with this font, size and colour scheme"))
    use.triggered.connect(lambda _c=False: store_default(display_of(term)))
    every = sub.addAction(tr("Apply to &All Open Shells"))
    every.triggered.connect(lambda _c=False: [apply_display(t, display_of(term))
                                              for t in _all_terminals() if t is not term])
    sub.setToolTipsVisible(True)
    return sub


def _fill_fonts(menu: QMenu, term) -> None:
    """The monospace families - this shell's and the stored default first
    when they are among the rest, at most MAX_FAMILIES - then More Fonts…
    (every monospace font, searchable: Qt's font dialog)."""
    menu.clear()
    current = term.font().family()
    stored = default_display().get("font", "")
    families = monospace_families()
    first = [f for f in (current, stored) if f]
    shown = list(dict.fromkeys(first + families))[:MAX_FAMILIES]
    if not families and not first:
        menu.addAction(tr("No monospace font found")).setEnabled(False)
    for family in shown:
        action = menu.addAction(family.replace("&", "&&"))
        action.setCheckable(True)
        action.setChecked(family == current)
        action.triggered.connect(lambda _c=False, f=family: apply_display(term, {"font": f}))
    menu.addSeparator()
    more = menu.addAction(tr("&More Fonts…"))
    more.setObjectName("axTerminalMoreFonts")
    more.triggered.connect(lambda _c=False: choose_font(term))


def choose_font(term) -> None:
    """More Fonts…: Qt's font dialog with the monospace fonts only."""
    from PyQt6.QtWidgets import QFontDialog

    font, ok = QFontDialog.getFont(
        term.font(), term, tr("Shell Font"),
        QFontDialog.FontDialogOption.MonospacedFonts)
    if ok:
        apply_display(term, {"font": font.family(), "size": font.pointSize()})
