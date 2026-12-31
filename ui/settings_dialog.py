"""Edit > Settings… (Ctrl+,): every setting of axross in one window.

A category list on the left, the category's page on the right, a filter
over the names of the settings above the list. The categories, in order:

==========  ===============================================  ==============================
Category    Settings                                         Store
==========  ===============================================  ==============================
General     language, restore the layout on start, when a    session.json (window), settings.json
            pane becomes the active one
Appearance  theme, compact mode, icon colours, font         session.json (window)
            size (zoom), highlight hidden files and their
            colour
Toolbar     group the buttons by category, the category      session.json (window)
            colours on or off, each category's colour
            (ui.toolbar_categories)
Files       show hidden files, open size limit, RAM          session.json, settings.json,
            workspaces and temporary files in RAM            ramfs.json
Terminal    where Open Terminal Here opens, the shell        settings.json
            history of new local and remote terminals (Off,
            Session only, Full; core.shell_history), start
            shells like a normal login, colours as in the
            shell, Alt+letter to the shell (core.shell_start)
Network     the default proxy (ui.network_proxy_dialog)      proxy.json + keyring
LLM         the LLM profiles (ui.llm_settings_dialog)        llm.json + keyring
Analysis    automatic analysis, the LLM profile of the       analysis.json
(sift)      Analysis dock, sift's read limit, time budget,
            vision, context, tags, categories, the cache
            and Clear Cache (ui.analysis_settings_page)
Agent       the agent's settings, seven sub-pages (MCP       agent/settings.json + keyring
            Servers and MCP Sources among them)
            (ui.agent_settings_dialog)
Voice       registered by the voice feature (register_page)  its own
Audio       audio backend, output and input device and       audio.json
            volume, a test of each (ui.audio_settings_page)
Metadata    how Remove Metadata writes, asking first         settings.json
Search      hosts searched at once by Find on Network        settings.json
            Hosts, where the indexes are (information)
Security    paranoid security mode, remember the sudo        settings.json
            password
Extensions  which extensions are switched on                 extensions.json
Updates     check for updates at start, download them        settings.json
            automatically, Check Now, the last check
            (ui.update_ui)
Logging     the overall level, a level per area, the log     logging.json
            file's size and count, the terminal, collapsing
            repeated messages (ui.logging_settings_page)
==========  ===============================================  ==============================

**OK, Apply, Cancel - one rule for every page.** Only pages whose values
were changed are written. OK and Apply first check every changed page; if
one has a problem nothing at all is saved, that page is shown and the
problem is named above it. Then the changed pages are saved in the order of
the list and take effect at once (the language at the next start; temporary
files in RAM at the next start). Should a page fail to save (a disk error),
the dialog stays open on that page; the pages before it are saved. Cancel,
Esc and the [x] discard every change not yet applied.

**A page** is a QWidget with three methods - the protocol the Voice page
(or any page registered with :func:`register_page`) implements as well:

* ``is_dirty() -> bool`` - a value differs from what is stored;
* ``problems() -> list[str]`` - why it cannot be saved (optional, [] = none);
* ``save() -> bool`` - store and apply; False when it could not (the page
  has said why), or raise OSError / ValueError with the reason.

``shutdown()`` (optional) runs when the dialog closes.

**A page is built when it is first needed** - shown, asked for with
``SettingsDialog.page()``, or searched: the first letter typed into "Find a
setting" builds the pages not built yet, whose widgets' texts the filter
matches. A page never built holds no change, so OK and Apply skip it.
"""

from __future__ import annotations

import logging
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass, field

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QAbstractButton,
    QCheckBox,
    QColorDialog,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.i18n import tr
from ui import themes, window_prefs
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon
from ui.plain_text import as_written
from ui.screen_fit import fit_size

log = logging.getLogger(__name__)

MIB = 1024 * 1024

#: Category ids in the order of the list. "voice" is the slot of the voice
#: feature's page: it appears once a page is registered under that id.
CATEGORY_ORDER: tuple[str, ...] = (
    "general",
    "appearance",
    "toolbar",
    "files",
    "terminal",
    "network",
    "llm",
    "analysis",
    "agent",
    "voice",
    "audio",
    "metadata",
    "search",
    "security",
    "extensions",
    "updates",
    "logging",
)


@dataclass
class _Registered:
    title: str
    factory: Callable
    keywords: tuple[str, ...] = ()
    #: (sub id, title) - entries below the category in the list.
    sub_pages: tuple[tuple[str, str], ...] = field(default_factory=tuple)


_REGISTERED: dict[str, _Registered] = {}


def register_page(
    page_id: str,
    title: str,
    factory: Callable,
    *,
    keywords: tuple[str, ...] = (),
    sub_pages: tuple[tuple[str, str], ...] = (),
) -> None:
    """Add a page to the Settings dialog. *factory(parent, window)* builds
    the page widget (see the module docstring for its methods). An id of
    :data:`CATEGORY_ORDER` ("voice") takes that place; any other id comes
    after the built-in pages. Registering an id again replaces the page."""
    if page_id in _BUILTIN:
        raise ValueError(f"{page_id!r} is a built-in settings page")
    _REGISTERED[page_id] = _Registered(title, factory, tuple(keywords), tuple(sub_pages))


def unregister_page(page_id: str) -> None:
    _REGISTERED.pop(page_id, None)


# ---------------------------------------------------------------------------
# Pages of their own
# ---------------------------------------------------------------------------


def _note(text: str) -> QLabel:
    label = QLabel(text)
    label.setWordWrap(True)
    label.setProperty("role", "muted")
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return label


def _decimal(value: float) -> str:
    """*value* as the interface language writes it: "0.5" in English,
    "0,5" in German and the other catalogues (the German page read
    "Nach 0.5 s")."""
    from core import i18n

    text = f"{value:g}"
    return text if i18n.active().language == i18n.DEFAULT_LANGUAGE else text.replace(".", ",")


class _FormPage(QWidget):
    """A page of plain values: ``_values()`` reads the widgets, ``_store``
    writes the changed ones. Dirty is "differs from what was loaded"."""

    def __init__(self, window, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._window = window
        self.layout_ = QVBoxLayout(self)
        self.layout_.setContentsMargins(0, 0, 0, 0)

    def _finish(self) -> None:
        self.layout_.addStretch(1)
        self._baseline = self._values()

    def _values(self) -> dict:
        raise NotImplementedError

    def _store(self, changed: dict) -> None:
        raise NotImplementedError

    def changed_values(self) -> dict:
        now = self._values()
        return {k: v for k, v in now.items() if self._baseline.get(k) != v}

    def is_dirty(self) -> bool:
        return bool(self.changed_values())

    def problems(self) -> list[str]:
        return []

    def save(self) -> bool:
        changed = self.changed_values()
        if changed:
            self._store(changed)
        self._baseline = self._values()
        return True


class GeneralPage(_FormPage):
    """Language, restore the layout on start, pane activation, the info
    card, the tour offer."""

    def __init__(self, window, parent: QWidget | None = None) -> None:
        super().__init__(window, parent)
        from core import i18n
        from core import pane_activation as PA

        form = QFormLayout()
        self.language_combo = QComboBox()
        self.language_combo.addItem(tr("Automatic (system locale)"), "")
        # Only the languages whose catalogue covers the interface: one
        # that translates a few labels gives menus in two languages.
        for code, name in i18n.available_languages().items():
            self.language_combo.addItem(name, code)
        stored = i18n.stored_language() or ""
        self.language_combo.setCurrentIndex(max(0, self.language_combo.findData(stored)))
        form.addRow(tr("Language"), self.language_combo)
        form.addRow("", _note(tr("The language changes when axross restarts.")))

        self.restore_check = QCheckBox(tr("Restore the layout of the last session on start"))
        self.restore_check.setToolTip(
            tr("Open the panes, terminals and docks of the last session on start. "
               "Remote panes come back disconnected, with a Reconnect button.")
        )
        self.restore_check.setChecked(window.current_window_prefs().restore_layout_on_start)
        form.addRow(tr("Start"), self.restore_check)

        self.activation_combo = QComboBox()
        self.activation_combo.addItem(tr("When clicked"), PA.CLICK)
        for seconds in PA.HOVER_SECONDS:
            self.activation_combo.addItem(
                tr("When the mouse rests on it for {n} s").format(n=_decimal(seconds)), seconds
            )
        current = PA.activation()
        self.activation_combo.setCurrentIndex(
            next(i for i in range(self.activation_combo.count())
                 if self.activation_combo.itemData(i) == current)
        )
        form.addRow(tr("Activate a pane"), self.activation_combo)

        # The info card of the entry the mouse rests on (core.hover_info).
        from core import hover_info as HI

        self.hover_info_check = QCheckBox(tr("Show an info card when the mouse rests on an entry"))
        self.hover_info_check.setToolTip(
            tr("Name, kind, size, modified and created time, permissions and owner of a file "
               "or folder, beside the pointer. The right-click menu's More ▸ Info Card on Hover "
               "switches it too."))
        self.hover_info_check.setChecked(HI.enabled())
        self.hover_info_delay_combo = QComboBox()
        for seconds in HI.DELAYS:
            self.hover_info_delay_combo.addItem(
                tr("After {n} s").format(n=_decimal(seconds)), seconds)
        current_delay = HI.delay()
        self.hover_info_delay_combo.setCurrentIndex(
            next(i for i in range(self.hover_info_delay_combo.count())
                 if self.hover_info_delay_combo.itemData(i) == current_delay)
        )
        self.hover_info_delay_combo.setEnabled(self.hover_info_check.isChecked())
        self.hover_info_check.toggled.connect(self.hover_info_delay_combo.setEnabled)
        hover_row = QHBoxLayout()
        hover_row.addWidget(self.hover_info_check)
        hover_row.addWidget(self.hover_info_delay_combo)
        hover_row.addStretch(1)
        form.addRow(tr("Info card"), hover_row)

        from core import tour_offer

        self.tour_offer_check = QCheckBox(tr("Offer the Getting Started tour at the next start"))
        self.tour_offer_check.setToolTip(
            tr("A notice in the status bar, shown once; Help → Tours… has every tour at any "
               "time.")
        )
        self.tour_offer_check.setChecked(tour_offer.offer_at_start())
        form.addRow(tr("Tours"), self.tour_offer_check)
        self.layout_.addLayout(form)
        self._finish()

    def _values(self) -> dict:
        return {
            "language": self.language_combo.currentData(),
            "restore": self.restore_check.isChecked(),
            "activation": self.activation_combo.currentData(),
            "hover_info": self.hover_info_check.isChecked(),
            "hover_info_delay": self.hover_info_delay_combo.currentData(),
            "tour_offer": self.tour_offer_check.isChecked(),
        }

    def _store(self, changed: dict) -> None:
        from core import i18n
        from core import pane_activation as PA

        if "language" in changed:
            i18n.store_language(changed["language"])
        if "restore" in changed:
            self._window.set_restore_on_start(changed["restore"])
        if "activation" in changed:
            PA.set_activation(changed["activation"])
        if "hover_info" in changed or "hover_info_delay" in changed:
            from core import hover_info as HI

            if "hover_info" in changed:
                HI.set_enabled(changed["hover_info"])
            if "hover_info_delay" in changed:
                HI.set_delay(changed["hover_info_delay"])
        if "tour_offer" in changed:
            from core import tour_offer

            tour_offer.set_offer_at_start(changed["tour_offer"])


#: Settings > Appearance > Icon colours (ui.window_prefs.ICON_COLOUR_MODES).
ICON_COLOUR_LABELS = {
    "theme": "Theme default",
    "coloured": "Own colours in every theme",
    "one": "One colour",
}


class AppearancePage(_FormPage):
    """Theme, compact mode, monochrome icons, font size, hidden files' look."""

    def __init__(self, window, parent: QWidget | None = None) -> None:
        super().__init__(window, parent)
        prefs = window.current_window_prefs()
        form = QFormLayout()
        self.theme_combo = QComboBox()
        for theme_id, label in themes.THEME_CHOICES:
            self.theme_combo.addItem(tr(label), theme_id)
        current = "classic" if prefs.theme == "dark" else prefs.theme
        self.theme_combo.setCurrentIndex(max(0, self.theme_combo.findData(current)))
        form.addRow(tr("Theme"), self.theme_combo)
        self.compact_check = QCheckBox(tr("Compact mode (smaller rows and margins)"))
        self.compact_check.setChecked(prefs.compact)
        form.addRow("", self.compact_check)
        self.monochrome_check = QCheckBox(tr("Monochrome icons"))
        self.monochrome_check.setChecked(prefs.monochrome_icons)
        form.addRow("", self.monochrome_check)
        self.title_bars_check = QCheckBox(tr("axross's own title bars (off: the window manager's)"))
        self.title_bars_check.setToolTip(tr(
            "On: each window's top row – its icon, name and _ [] x – is its title bar; the window "
            "manager draws none. Off: the window manager's title bar and buttons."))
        self.title_bars_check.setChecked(prefs.own_title_bars)
        form.addRow("", self.title_bars_check)
        self.icon_colours_combo = QComboBox()
        for mode, label in ICON_COLOUR_LABELS.items():
            self.icon_colours_combo.addItem(tr(label), mode)
        self.icon_colours_combo.setCurrentIndex(
            self.icon_colours_combo.findData(prefs.icon_colours))
        self._icon_colour: str | None = prefs.icon_colour
        self._icon_mode_before = prefs.icon_colours if prefs.icon_colours != "one" else "theme"
        self.icon_colour_label = QLabel()
        self.icon_colour_button = QPushButton(tr("Choose Colour…"))
        self.icon_colour_button.clicked.connect(self.choose_icon_colour)
        self.icon_colours_combo.currentIndexChanged.connect(self._sync_icon_colours)
        self.monochrome_check.toggled.connect(self._sync_icon_colours)
        icon_row = QHBoxLayout()
        icon_row.addWidget(self.icon_colours_combo)
        icon_row.addWidget(self.icon_colour_label)
        icon_row.addWidget(self.icon_colour_button)
        icon_row.addStretch(1)
        form.addRow(tr("Icon colours"), icon_row)
        self._sync_icon_colours()

        self.font_spin = QSpinBox()
        # The minimum stands for "the desktop's size".
        self.font_spin.setRange(window_prefs.MIN_FONT_SIZE - 1, window_prefs.MAX_FONT_SIZE)
        self.font_spin.setSpecialValueText(tr("Desktop default"))
        self.font_spin.setSuffix(tr(" pt"))
        self.font_spin.setValue(prefs.font_size or self.font_spin.minimum())
        form.addRow(tr("Font size (zoom)"), self.font_spin)
        form.addRow("", _note(tr("View → Zoom In / Out / Reset (Ctrl+= / Ctrl+- / Ctrl+0) "
                                 "change it too.")))

        # In the page's own form, not a box with a form of its own: the
        # check box stood right of the column every other field starts in
        # (UX review round 7).
        self.highlight_check = QCheckBox(tr("Highlight hidden files (italics, muted colour)"))
        self.highlight_check.setChecked(prefs.highlight_hidden)
        form.addRow(tr("Hidden files"), self.highlight_check)
        self.theme_colour_radio = QRadioButton(tr("Theme colour"))
        self.own_colour_radio = QRadioButton(tr("Own colour"))
        self.colour_button = QPushButton(tr("Choose Colour…"))
        self.colour_button.clicked.connect(self.choose_colour)
        self.colour_label = QLabel()
        row = QHBoxLayout()
        row.addWidget(self.theme_colour_radio)
        row.addWidget(self.own_colour_radio)
        row.addWidget(self.colour_label)
        row.addWidget(self.colour_button)
        row.addStretch(1)
        form.addRow(tr("Hidden files colour"), row)
        self._colour: str | None = prefs.hidden_color
        self.theme_colour_radio.setChecked(self._colour is None)
        self.own_colour_radio.setChecked(self._colour is not None)
        self.own_colour_radio.setEnabled(self._colour is not None)
        self.theme_colour_radio.toggled.connect(self._show_colour)
        self._show_colour()
        self.layout_.addLayout(form)
        self._finish()

    def _sync_icon_colours(self, *_args) -> None:
        mono = self.monochrome_check.isChecked()
        mode = self.icon_colours_combo.currentData()
        if mode != "one":
            self._icon_mode_before = mode
        self.icon_colours_combo.setEnabled(not mono)
        self.icon_colours_combo.setToolTip(
            tr("Monochrome icons is on: every icon takes the theme's colour.") if mono else "")
        self.icon_colour_button.setEnabled(not mono and mode == "one")
        shown = self._icon_colour if mode == "one" else None
        self.icon_colour_label.setText(shown or "")
        self.icon_colour_label.setStyleSheet(f"color: {shown};" if shown else "")

    def choose_icon_colour(self) -> None:
        """The colour of "One colour". Cancel keeps the colour there was;
        with none chosen yet, the previous choice comes back."""
        start = QColor(self._icon_colour or "#888888")
        chosen = QColorDialog.getColor(start, self, tr("Icon Colour"))
        if chosen.isValid():
            self._icon_colour = chosen.name()
        elif self._icon_colour is None:
            self.icon_colours_combo.setCurrentIndex(
                self.icon_colours_combo.findData(self._icon_mode_before))
        self._sync_icon_colours()

    def icon_colours(self) -> tuple[str, str | None]:
        """(mode, colour) as chosen here; "One colour" without a colour is
        the previous choice."""
        mode = self.icon_colours_combo.currentData()
        if mode == "one":
            return ("one", self._icon_colour) if self._icon_colour else (
                self._icon_mode_before, None)
        return mode, None

    def _show_colour(self, *_args) -> None:
        colour = self.colour()
        self.colour_label.setText(colour or "")
        self.colour_label.setStyleSheet(f"color: {colour};" if colour else "")

    def colour(self) -> str | None:
        """The hidden-files colour as chosen here (None: the theme's)."""
        return self._colour if self.own_colour_radio.isChecked() else None

    def choose_colour(self) -> None:
        """A colour that is hard to read on the current theme (below WCAG AA
        on either row background) is used only after a question, default No."""
        start = QColor(self._colour) if self._colour else QColor("#888888")
        chosen = QColorDialog.getColor(start, self, tr("Hidden Files Colour"))
        if not chosen.isValid():
            return
        colour = chosen.name()
        ratio = self._window.hidden_colour_contrast(colour)
        if ratio < themes.MIN_TEXT_CONTRAST:
            answer = QMessageBox.question(
                self,
                tr("Hidden Files Colour"),
                tr("{colour} is hard to read on the current theme (contrast {ratio:.1f}:1, "
                   "readable text needs {need}:1). Use it anyway?").format(
                    colour=colour, ratio=ratio, need=themes.MIN_TEXT_CONTRAST),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        self._colour = colour
        self.own_colour_radio.setEnabled(True)
        self.own_colour_radio.setChecked(True)
        self._show_colour()

    def font_size(self) -> int | None:
        value = self.font_spin.value()
        return None if value == self.font_spin.minimum() else value

    def _values(self) -> dict:
        return {
            "theme": self.theme_combo.currentData(),
            "compact": self.compact_check.isChecked(),
            "monochrome": self.monochrome_check.isChecked(),
            "title_bars": self.title_bars_check.isChecked(),
            "icon_colours": self.icon_colours(),
            "font_size": self.font_size(),
            "highlight": self.highlight_check.isChecked(),
            "colour": self.colour(),
        }

    def _store(self, changed: dict) -> None:
        win = self._window
        if "theme" in changed:
            # Compact first, unstored: the theme pass applies both at once.
            if "compact" in changed:
                win._compact_mode = changed["compact"]
            win.set_theme(changed["theme"])
            if "compact" in changed:
                win.store_window_prefs(**{window_prefs.COMPACT_KEY: changed["compact"]})
        elif "compact" in changed:
            win.set_compact_mode(changed["compact"])
        if "icon_colours" in changed:
            win.set_icon_colours(*changed["icon_colours"])
        if "monochrome" in changed:
            win.set_monochrome_icons(changed["monochrome"])
        if "title_bars" in changed:
            win.set_own_title_bars(changed["title_bars"])
        if "font_size" in changed:
            win.set_font_size(changed["font_size"])
        if "highlight" in changed:
            win.set_highlight_hidden(changed["highlight"])
        if "colour" in changed:
            win.set_hidden_color(changed["colour"])


class ToolbarPage(_FormPage):
    """The toolbar's groups and colours (ui.toolbar_categories): its own
    page, not a part of Appearance - seven colour buttons, two switches and
    a reset would double that page, and "Toolbar" in the list is where one
    looks for the toolbar."""

    def __init__(self, window, parent: QWidget | None = None) -> None:
        super().__init__(window, parent)
        from ui import toolbar_categories as TC

        style = window.toolbar_style()
        self.grouping_check = QCheckBox(tr("Group the buttons by category"))
        self.grouping_check.setToolTip(tr(
            "One category after another, a separator between them; a button is "
            "dragged only inside its group."))
        self.grouping_check.setChecked(style.grouping)
        self.tint_check = QCheckBox(tr("Show each category's colour behind its buttons"))
        self.tint_check.setChecked(style.tint)
        self.tint_check.toggled.connect(self._sync_enabled)
        self.layout_.addWidget(self.grouping_check)
        self.layout_.addWidget(self.tint_check)

        self.colours_box = QGroupBox(tr("Category colours"))
        form = QFormLayout(self.colours_box)
        self._colours: dict[str, str] = style.colour_map()
        self.colour_buttons: dict[str, QPushButton] = {}
        self.colour_labels: dict[str, QLabel] = {}
        for category in TC.CATEGORIES:
            label = QLabel(tr(category.title))
            button = QPushButton()
            button.setToolTip(tr("Choose the colour of {category}").format(
                category=tr(category.title)))
            button.clicked.connect(
                lambda _checked=False, c=category.id: self.choose_colour(c))
            self.colour_labels[category.id] = label
            self.colour_buttons[category.id] = button
            form.addRow(label, button)
        self.layout_.addWidget(self.colours_box)

        self.reset_button = QPushButton(tr("Reset to Defaults"))
        self.reset_button.setToolTip(tr("Grouping and colours on, every category's own colour"))
        self.reset_button.clicked.connect(self.reset_to_defaults)
        row = QHBoxLayout()
        row.addWidget(self.reset_button)
        row.addStretch(1)
        self.layout_.addLayout(row)
        self.layout_.addWidget(_note(tr(
            "Drag a button along its bar to move it. Right-click the toolbar → "
            "Reset Toolbar Order puts the buttons back in their default order.")))
        self._show_colours()
        self._sync_enabled()
        self._finish()

    def _show_colours(self) -> None:
        from PyQt6.QtGui import QIcon, QPixmap

        for category, button in self.colour_buttons.items():
            colour = self._colours[category]
            swatch = QPixmap(16, 16)
            swatch.fill(QColor(colour))
            button.setIcon(QIcon(swatch))
            button.setText(colour)

    def _sync_enabled(self, *_args) -> None:
        self.colours_box.setEnabled(self.tint_check.isChecked())

    def choose_colour(self, category: str) -> None:
        """QColorDialog for *category*; Cancel changes nothing. No contrast
        question: the tint weakens itself until every icon stays readable
        (ui.toolbar_categories.button_colours)."""
        from ui import toolbar_categories as TC

        title = next(c.title for c in TC.CATEGORIES if c.id == category)
        chosen = QColorDialog.getColor(QColor(self._colours[category]), self,
                                       tr("Colour of {category}").format(category=tr(title)))
        if not chosen.isValid():
            return
        self._colours[category] = chosen.name()
        self._show_colours()

    def reset_to_defaults(self) -> None:
        """Grouping and colours on and the default colours, here; stored on
        OK or Apply like every other change."""
        from ui import toolbar_categories as TC

        self.grouping_check.setChecked(True)
        self.tint_check.setChecked(True)
        self._colours = TC.default_colours()
        self._show_colours()

    def colour_overrides(self) -> dict[str, str]:
        """The colours chosen here that differ from the defaults."""
        from ui import toolbar_categories as TC

        return dict(TC.normalise_colours(self._colours))

    def _values(self) -> dict:
        from ui import toolbar_categories as TC

        return {
            "grouping": self.grouping_check.isChecked(),
            "tint": self.tint_check.isChecked(),
            "colours": TC.normalise_colours(self._colours),
        }

    def _store(self, changed: dict) -> None:
        from ui import toolbar_categories as TC

        values = self._values()
        self._window.set_toolbar_style(TC.ToolbarStyle(
            grouping=values["grouping"], tint=values["tint"], colours=values["colours"]))


class FilesPage(_FormPage):
    """Show hidden files, the open size limit, parallel transfers, RAM workspaces."""

    def __init__(self, window, parent: QWidget | None = None) -> None:
        super().__init__(window, parent)
        from core import open_limits as OL
        from core import ramfs_settings as RS
        from core import transfer_pool as TP

        form = QFormLayout()
        self.show_hidden_check = QCheckBox(tr("Show hidden files (Ctrl+H)"))
        self.show_hidden_check.setChecked(window.current_window_prefs().show_hidden)
        form.addRow(tr("Panes"), self.show_hidden_check)
        self.open_limit_spin = QSpinBox()
        self.open_limit_spin.setRange(OL.MIN_MAX_OPEN_MB, OL.MAX_MAX_OPEN_MB)
        self.open_limit_spin.setSuffix(" MB")
        self.open_limit_spin.setValue(OL.max_open_mb())
        form.addRow(tr("Open Size Limit"), self.open_limit_spin)
        form.addRow("", _note(tr("The largest file the text and hex viewers, the media "
                                 "viewer and the metadata tools read.")))
        self.layout_.addLayout(form)

        transfers = QGroupBox(tr("Transfers"))
        transfers_form = QFormLayout(transfers)
        self.parallel_transfers_spin = QSpinBox()
        self.parallel_transfers_spin.setRange(1, TP.MAX_PARALLEL)
        self.parallel_transfers_spin.setValue(TP.parallel_transfers())
        transfers_form.addRow(tr("Parallel transfers"), self.parallel_transfers_spin)
        transfers_form.addRow("", _note(tr(
            "Copy and move jobs that run at the same time, at most; 1 runs them one "
            "after the other. Jobs on different connections run side by side; jobs that "
            "share a connection follow its own limit (SFTP 3, SMB, WebDAV and S3 4, FTP "
            "and ADB 2, MTP, SCP and the cloud services 1). Applies to jobs that start "
            "after the change.")))
        self.layout_.addWidget(transfers)

        from core import sqlite_settings as SS

        sqlite = QGroupBox(tr("SQLite browser"))
        sqlite_form = QFormLayout(sqlite)
        self.sqlite_rows_spin = QSpinBox()
        self.sqlite_rows_spin.setRange(SS.MIN_PAGE_ROWS, SS.MAX_PAGE_ROWS)
        self.sqlite_rows_spin.setSingleStep(50)
        self.sqlite_rows_spin.setValue(SS.page_rows())
        sqlite_form.addRow(tr("Rows fetched per page"), self.sqlite_rows_spin)
        self.sqlite_backup_check = QCheckBox(
            tr("Back a local database up before its first change"))
        self.sqlite_backup_check.setChecked(SS.backup_before_write())
        sqlite_form.addRow("", self.sqlite_backup_check)
        self.sqlite_backups_spin = QSpinBox()
        self.sqlite_backups_spin.setRange(0, SS.MAX_BACKUPS_KEPT)
        self.sqlite_backups_spin.setSpecialValueText(tr("all"))
        self.sqlite_backups_spin.setValue(SS.backups_kept())
        sqlite_form.addRow(tr("Backups kept per database"), self.sqlite_backups_spin)
        self.sqlite_read_only_check = QCheckBox(tr("Open databases read-only"))
        self.sqlite_read_only_check.setChecked(SS.open_read_only())
        sqlite_form.addRow("", self.sqlite_read_only_check)
        sqlite_form.addRow("", _note(tr(
            "The backup is a whole copy beside the file (name.axross-date.bak), made once per "
            "window before the first edit; after a new one, only the newest of those are kept "
            "(a .bak of your own is never touched). Read-only can be switched off per window. "
            "Applies to windows opened after the change.")))
        self.layout_.addWidget(sqlite)

        from core import notepad as NP

        notepad = QGroupBox(tr("Notepad"))
        notepad_form = QFormLayout(notepad)
        self.notepad_edit = QLineEdit(NP.configured_path())
        self.notepad_edit.setObjectName("axNotepadPathEdit")
        self.notepad_edit.setPlaceholderText(tr("Found automatically"))
        notepad_form.addRow(tr("Path of axross-notepad"), self.notepad_edit)
        notepad_form.addRow("", _note(tr(
            "Empty: axross looks on the PATH and in the usual per-user install places. "
            "Otherwise the full path of the program.")))
        self.layout_.addWidget(notepad)

        ram = QGroupBox(tr("RAM workspace"))
        ram_form = QFormLayout(ram)
        settings = RS.RamFsSettings.load()
        self.ramfs_check = QCheckBox(tr("RAM workspaces can be opened"))
        self.ramfs_check.setChecked(settings.ramfs_enabled)
        ram_form.addRow("", self.ramfs_check)
        self.ramfs_max_spin = QSpinBox()
        self.ramfs_max_spin.setRange(1, RS.MAX_BYTES // MIB)
        self.ramfs_max_spin.setSuffix(" MiB")
        self.ramfs_max_spin.setValue(max(1, settings.ramfs_max_bytes // MIB))
        ram_form.addRow(tr("Size limit of a RAM workspace"), self.ramfs_max_spin)
        self.ramfs_reserve_spin = QSpinBox()
        self.ramfs_reserve_spin.setRange(0, RS.MAX_BYTES // MIB)
        self.ramfs_reserve_spin.setSuffix(" MiB")
        self.ramfs_reserve_spin.setValue(settings.ramfs_system_reserve_bytes // MIB)
        ram_form.addRow(tr("Memory kept free for the system"), self.ramfs_reserve_spin)
        self.tmpfs_check = QCheckBox(tr("Temporary files in RAM (tmpfs) instead of on disk"))
        self.tmpfs_check.setChecked(settings.tmpfs_enabled)
        ram_form.addRow("", self.tmpfs_check)
        ram_form.addRow("", _note(tr(
            "Download and upload buffers, archive extraction and FUSE write buffers then "
            "never touch a disk, but take RAM. Applies from the next start; a TMPDIR set "
            "in the environment always wins.")))
        self.layout_.addWidget(ram)
        self._finish()

    def _values(self) -> dict:
        return {
            "show_hidden": self.show_hidden_check.isChecked(),
            "open_limit": self.open_limit_spin.value(),
            "parallel_transfers": self.parallel_transfers_spin.value(),
            "sqlite_rows": self.sqlite_rows_spin.value(),
            "sqlite_backup": self.sqlite_backup_check.isChecked(),
            "sqlite_read_only": self.sqlite_read_only_check.isChecked(),
            "sqlite_backups": self.sqlite_backups_spin.value(),
            "notepad_path": self.notepad_edit.text().strip(),
            "ramfs_enabled": self.ramfs_check.isChecked(),
            "ramfs_max_mib": self.ramfs_max_spin.value(),
            "ramfs_reserve_mib": self.ramfs_reserve_spin.value(),
            "tmpfs_enabled": self.tmpfs_check.isChecked(),
        }

    def _store(self, changed: dict) -> None:
        from core import open_limits as OL
        from core import ramfs_settings as RS

        if "notepad_path" in changed:
            from core import notepad as NP

            if NP.refused_on_windows(changed["notepad_path"]):
                from ui import notepad_launch

                QMessageBox.warning(self, tr("Start Notepad"), as_written(
                    notepad_launch.batch_text(changed["notepad_path"])))
                self.notepad_edit.setText(NP.configured_path())
            else:
                NP.set_configured_path(changed["notepad_path"])
        if "show_hidden" in changed:
            self._window.set_show_hidden(changed["show_hidden"])
        if "open_limit" in changed:
            OL.set_max_open_mb(changed["open_limit"])
        if "parallel_transfers" in changed:
            from core import transfer_pool as TP

            TP.set_parallel_transfers(changed["parallel_transfers"])
            manager = getattr(self._window, "_transfer_manager", None)
            if manager is not None:
                manager.set_max_parallel(changed["parallel_transfers"])
        if {"sqlite_rows", "sqlite_backup", "sqlite_read_only", "sqlite_backups"} \
                & changed.keys():
            from core import sqlite_settings as SS

            if "sqlite_rows" in changed:
                SS.set_page_rows(changed["sqlite_rows"])
            if "sqlite_backup" in changed:
                SS.set_backup_before_write(changed["sqlite_backup"])
            if "sqlite_read_only" in changed:
                SS.set_open_read_only(changed["sqlite_read_only"])
            if "sqlite_backups" in changed:
                SS.set_backups_kept(changed["sqlite_backups"])
        ram_keys = {"ramfs_enabled", "ramfs_max_mib", "ramfs_reserve_mib", "tmpfs_enabled"}
        if ram_keys & changed.keys():
            # Read again: only what changed here replaces what is stored.
            settings = RS.RamFsSettings.load()
            if "ramfs_enabled" in changed:
                settings.ramfs_enabled = changed["ramfs_enabled"]
            if "ramfs_max_mib" in changed:
                settings.ramfs_max_bytes = changed["ramfs_max_mib"] * MIB
            if "ramfs_reserve_mib" in changed:
                settings.ramfs_system_reserve_bytes = changed["ramfs_reserve_mib"] * MIB
            if "tmpfs_enabled" in changed:
                settings.tmpfs_enabled = changed["tmpfs_enabled"]
            settings.save()
            RS.reload_settings()  # a new RAM workspace uses the new values


class TerminalPage(_FormPage):
    """Where Open Terminal Here opens its shell (core.terminal_here.open_in),
    the shell history of the local and of the remote terminals started
    from now on (core.shell_history; the start menu's choice and a
    connection profile's own choice win), and how a shell starts and is
    shown (core.shell_start): like a normal login, in its colours, with
    Alt+letter as its Meta key."""

    def __init__(self, window, parent: QWidget | None = None) -> None:
        super().__init__(window, parent)
        from core import shell_history as SH
        from core import shell_start as TS
        from core import terminal_here as TH

        form = QFormLayout()
        self.open_in_combo = QComboBox()
        self.open_in_combo.setObjectName("axTerminalOpenInCombo")
        self.open_in_combo.addItem(tr("A new Terminal Pane beside the files"), TH.OPEN_IN_PANE)
        self.open_in_combo.addItem(tr("The Terminal Panel at the bottom"), TH.OPEN_IN_PANEL)
        self.open_in_combo.setCurrentIndex(TH.OPEN_IN_CHOICES.index(TH.open_in()))
        form.addRow(tr("Open Terminal Here opens"), self.open_in_combo)
        form.addRow("", _note(tr(
            "A Terminal Pane sits among the file panes like one of them: several side by "
            "side, each with its own folder and connection, kept in the layout. Open "
            "Terminal (Ctrl+Shift+T) always opens a Terminal Pane; the Terminal Panel "
            "stays one click away (View ▸ Panels).")))
        self.history_combo = self._history_choice(SH.default_mode(remote=False))
        form.addRow(tr("Local shells"), self.history_combo)
        self.remote_history_combo = self._history_choice(SH.default_mode(remote=True))
        form.addRow(tr("Remote shells"), self.remote_history_combo)
        form.addRow("", _note(tr(
            "Off: no history at all – no history file, and Up / Ctrl+R recall nothing. "
            "Session only: Up, Down and Ctrl+R work in the shell, and nothing is written to "
            "disk. Full: the shell's own history, saved as usual. Sent to the shell as it "
            "starts (bash, zsh, fish, PowerShell; a remote shell gets the POSIX form). The "
            "Shell History menu beside Open Terminal, Open Terminal Here and a "
            "terminal's right-click wins over both for the shells started from then on "
            "(its Default entry hands the choice back), and a saved connection's own choice "
            "wins for its terminals. Local and remote shells keep their own history (Full), "
            "as in any terminal, unless you change it here.")))
        self.login_check = QCheckBox(tr("Start shells like a normal login"))
        self.login_check.setChecked(TS.login_shell())
        self.login_check.setToolTip(tr(
            "On: the shell reads its start files (~/.bashrc, ~/.zshrc, config.fish) – "
            "aliases, prompt, completion – and a remote shell is the server's login shell, "
            "as ssh opens it. Off: no start files and, for a local shell, a clean environment."))
        form.addRow("", self.login_check)
        self.colours_check = QCheckBox(tr("Colours as in my shell"))
        self.colours_check.setChecked(TS.shell_colours())
        self.colours_check.setToolTip(tr(
            "On: TERM=xterm-256color and COLORTERM=truecolor (also sent to an SSH server, "
            "which takes COLORTERM where it accepts it), and the terminal shows the 16, 256 "
            "and 24-bit colours, bold, underline and reverse video. Off: TERM=xterm and text "
            "without colours."))
        form.addRow("", self.colours_check)
        self.alt_meta_check = QCheckBox(tr("Alt+letter goes to the shell"))
        self.alt_meta_check.setChecked(TS.alt_is_meta())
        self.alt_meta_check.setToolTip(tr(
            "On: Alt+B, Alt+F, Alt+. reach the shell (a word back, a word on, the last "
            "argument), as in a terminal. Off: Alt+letter opens the window's menus "
            "(Alt+F: File)."))
        if sys.platform == "darwin":
            # Option types characters there: never the shell's Meta key.
            self.alt_meta_check.setEnabled(False)
        form.addRow("", self.alt_meta_check)
        form.addRow("", _note(tr(
            "The switches apply to the shells started from now on; the colours and the "
            "Alt key also to the terminals open now. Up, Down and Ctrl+R recall the commands "
            "of the shell's history in every mode but Off.")))
        self.layout_.addLayout(form)
        self._finish()

    @staticmethod
    def _history_choice(current: str) -> QComboBox:
        from core import shell_history as SH

        combo = QComboBox()
        for mode in SH.MODES:
            combo.addItem(tr(SH.LABELS[mode]), mode)
            combo.setItemData(combo.count() - 1, tr(SH.TIPS[mode]), Qt.ItemDataRole.ToolTipRole)
        combo.setCurrentIndex(SH.MODES.index(current))
        return combo

    def _values(self) -> dict:
        return {"open_in": self.open_in_combo.currentData(),
                "history_local": self.history_combo.currentData(),
                "history_remote": self.remote_history_combo.currentData(),
                "login": self.login_check.isChecked(),
                "colours": self.colours_check.isChecked(),
                "alt_meta": self.alt_meta_check.isChecked()}

    def _store(self, changed: dict) -> None:
        from core import shell_history as SH
        from core import shell_start as TS
        from core import terminal_here as TH

        if "open_in" in changed:
            TH.set_open_in(changed["open_in"])
        if {"login", "colours", "alt_meta"} & changed.keys():
            TS.set_flags(login=changed.get("login"), colours=changed.get("colours"),
                         alt_meta=changed.get("alt_meta"))
            from ui.terminal_widget import refresh_terminal_settings

            refresh_terminal_settings()
        if {"history_local", "history_remote"} & changed.keys():
            # The box changed is stored, the other keeps its stored default;
            # the start menu's choice, which would hide them, is cleared. Both
            # stored as shown made the menu's choice (shown in the boxes) the
            # remote default for good: a Full from the menu kept writing
            # ~/.bash_history on every server after only Local was changed.
            # Only the box changed is written: a default not chosen stays
            # unset and follows axross's (0.15.187 made the remote one Full).
            SH.set_kind_defaults(
                self.history_combo.currentData() if "history_local" in changed else None,
                self.remote_history_combo.currentData() if "history_remote" in changed
                else None)


class SearchPage(_FormPage):
    """Find on Network Hosts' parallelism; where the indexes live."""

    def __init__(self, window, parent: QWidget | None = None) -> None:
        super().__init__(window, parent)
        from core import cas
        from core import metadata_index as MI
        from core import remote_sweep as RW

        form = QFormLayout()
        self.parallel_spin = QSpinBox()
        self.parallel_spin.setRange(1, RW.MAX_PARALLEL)
        self.parallel_spin.setValue(RW.parallel_hosts())
        form.addRow(tr("Hosts searched at once (Find on Network Hosts)"), self.parallel_spin)
        self.layout_.addLayout(form)
        where = QGroupBox(tr("Index locations"))
        where_form = QFormLayout(where)
        self.metadata_index_label = _note(str(MI.default_db_path()))
        where_form.addRow(tr("Offline index (Find in Index)"), self.metadata_index_label)
        self.cas_index_label = _note(str(cas.default_db_path()))
        where_form.addRow(tr("Duplicate index"), self.cas_index_label)
        where_form.addRow("", _note(tr(
            "Set by AXROSS_METADATA_DB and AXROSS_CAS_DB in the environment, else "
            "$XDG_DATA_HOME/axross (default ~/.local/share/axross; an index already "
            "there stays in use). Search → Index Active Folder… fills the offline index.")))
        self.layout_.addWidget(where)
        self._finish()

    def _values(self) -> dict:
        return {"parallel": self.parallel_spin.value()}

    def _store(self, changed: dict) -> None:
        from core import remote_sweep as RW

        RW.set_parallel_hosts(changed["parallel"])


class SecurityPage(_FormPage):
    """Paranoid security mode and the sudo password."""

    def __init__(self, window, parent: QWidget | None = None) -> None:
        super().__init__(window, parent)
        from core import security_mode as SM
        from core import sudo_password as SP

        self.paranoid_check = QCheckBox(tr("Paranoid security mode"))
        self.paranoid_check.setChecked(SM.is_paranoid())
        self.layout_.addWidget(self.paranoid_check)
        self.layout_.addWidget(_note(tr(
            "Virtual machines too: another computer is asked for its VMs only after a click, and "
            "nothing is changed on a VM or its host.")))
        self.layout_.addWidget(_note(tr(
            "Blocks scripts and extensions, external viewers and automatic previews, legacy "
            "protocols (FTP, Telnet, TFTP, ...), remote commands, Find on Network Hosts and "
            "private proxy overrides. Kept for the next start.")))
        if (os.environ.get(SM.ENV) or "").strip():
            self.layout_.addWidget(_note(tr(
                "AXROSS_SECURITY_MODE is set in the environment: it decides the mode at "
                "every start; this switch changes it until axross exits.")))
        self.remember_check = QCheckBox(tr("Remember the sudo password while axross runs"))
        self.remember_check.setToolTip(
            tr("Keep the sudo password in memory while axross runs, so mounting a disk "
               "image asks once. Never stored on disk; off in Paranoid Security Mode.")
        )
        #: The stored choice; the box shows it only outside paranoid mode.
        self._remember = SP.remember_setting()
        self.layout_.addWidget(self.remember_check)
        self.layout_.addWidget(_note(tr(
            "Never written to disk. Paranoid security mode never remembers it.")))
        self.paranoid_check.toggled.connect(self._sync_remember)
        self.remember_check.toggled.connect(self._keep_remember)
        self._sync_remember()
        self._finish()

    def _sync_remember(self, *_args) -> None:
        paranoid = self.paranoid_check.isChecked()
        self.remember_check.blockSignals(True)
        self.remember_check.setChecked(not paranoid and self._remember)
        self.remember_check.blockSignals(False)
        self.remember_check.setEnabled(not paranoid)

    def _keep_remember(self, on: bool) -> None:
        if self.remember_check.isEnabled():
            self._remember = on

    def _values(self) -> dict:
        return {"paranoid": self.paranoid_check.isChecked(), "remember": self._remember}

    def _store(self, changed: dict) -> None:
        from core import sudo_password as SP

        if "remember" in changed:
            SP.set_remember(changed["remember"])
        if "paranoid" in changed:
            self._window.set_paranoid_mode(changed["paranoid"])


# ---------------------------------------------------------------------------
# The built-in pages
# ---------------------------------------------------------------------------


def _network_page(parent, window):
    from ui.network_proxy_dialog import NetworkProxyPage

    return NetworkProxyPage(window._profile_manager, parent)


def _llm_page(parent, window):
    from ui.llm_settings_dialog import LLMProfilesPage

    return LLMProfilesPage(parent)


def _agent_page(parent, window):
    from ui.agent_settings_dialog import AgentSettingsPage

    dock = getattr(window, "_agent_dock", None)
    live = dock is not None and hasattr(dock, "sessions")
    page = AgentSettingsPage(
        parent,
        sessions=dock.sessions if live else None,
        store_session=dock.store_session if live else None,
    )
    page.saved.connect(window.refresh_agent_settings)
    return page


def _analysis_page(parent, window):
    from ui.analysis_settings_page import AnalysisPage

    return AnalysisPage(parent, window=window)


def _analysis_keywords() -> tuple[str, ...]:
    from ui.analysis_settings_page import KEYWORDS

    return KEYWORDS


def _audio_page(parent, window):
    from ui.audio_settings_page import AudioPage

    return AudioPage(parent)


def _audio_keywords() -> tuple[str, ...]:
    from ui.audio_settings_page import KEYWORDS

    return KEYWORDS


def _metadata_page(parent, window):
    from ui.metadata_dialog import MetadataSettingsPage

    return MetadataSettingsPage(parent)


def _extensions_page(parent, window):
    from ui.extensions_dialog import ExtensionsPage

    return ExtensionsPage(window.extension_host, parent)


def _updates_page(parent, window):
    from ui.update_ui import updates_page

    return updates_page(parent, window)


def _logging_page(parent, window):
    from ui.logging_settings_page import LoggingPage

    return LoggingPage(parent)


def _logging_keywords() -> tuple[str, ...]:
    from ui.logging_settings_page import KEYWORDS

    return KEYWORDS


def _agent_sub_pages() -> tuple[tuple[str, str], ...]:
    from ui.agent_settings_dialog import AGENT_TABS

    return AGENT_TABS


#: id -> (title, factory(parent, window), keywords, sub pages()).
_BUILTIN: dict[str, tuple[str, Callable, tuple[str, ...], Callable | None]] = {
    "general": ("General", lambda p, w: GeneralPage(w, p),
                ("language", "restore", "layout", "start", "activate", "hover", "click",
                 "tour", "getting started", "info card", "tooltip", "file info"), None),
    "appearance": ("Appearance", lambda p, w: AppearancePage(w, p),
                   ("theme", "compact", "monochrome", "icons", "icon colours", "title bar", "frameless", "window manager", "font", "zoom", "hidden", "colour",
                    "color", "dark", "light"), None),
    "toolbar": ("Toolbar", lambda p, w: ToolbarPage(w, p),
                ("toolbar", "icon bar", "buttons", "category", "categories", "group",
                 "colour", "color", "tint"), None),
    "files": ("Files & Panes", lambda p, w: FilesPage(w, p),
              ("hidden", "open size limit", "ram", "tmpfs", "memory", "workspace",
               "transfers", "copy", "move"), None),
    "terminal": ("Terminal", lambda p, w: TerminalPage(w, p),
                 ("terminal", "shell", "history", "bash", "zsh", "fish", "histfile",
                  "cursor up", "opsec"), None),
    "network": ("Network & Proxy", _network_page,
                ("proxy", "socks", "http", "pac", "bypass", "network"), None),
    "llm": ("LLM Profiles", _llm_page, ("llm", "model", "endpoint", "api key", "ollama"), None),
    # The dock's title (ui.analysis_dock.DOCK_TITLE): the page is its settings.
    "analysis": ("Analysis (sift)", _analysis_page, _analysis_keywords(), None),
    "agent": ("Agent", _agent_page,
              ("agent", "sandbox", "mcp", "mcp servers", "mcp sources", "catalog", "podman",
               "docker", "registry", "access", "sessions", "bypass", "prompt",
               "system prompt", "user prompt", "agent profile", "profiles", "preset"),
              _agent_sub_pages),
    "audio": ("Audio", _audio_page, _audio_keywords(), None),
    "metadata": ("Metadata", _metadata_page, ("metadata", "exif", "remove", "clean"), None),
    "search": ("Search", lambda p, w: SearchPage(w, p),
               ("search", "network hosts", "smb", "parallel", "index"), None),
    "security": ("Security", lambda p, w: SecurityPage(w, p),
                 ("paranoid", "security", "sudo", "password"), None),
    "extensions": ("Extensions", _extensions_page, ("extensions", "plugins"), None),
    "updates": ("Updates", _updates_page,
                ("update", "updates", "version", "github", "download", "release", "upgrade"),
                None),
    "logging": ("Logging", _logging_page, _logging_keywords(), None),
}

#: Called after a page saved: id -> window method name.
_AFTER_SAVE = {
    "network": "refresh_proxy_indicators",
    "llm": "refresh_llm_profiles",
    "analysis": "refresh_analysis_settings",
}


# ---------------------------------------------------------------------------
# The dialog
# ---------------------------------------------------------------------------

_ID_ROLE = Qt.ItemDataRole.UserRole
_SUB_ROLE = Qt.ItemDataRole.UserRole + 1


def _known(text: str) -> str | None:
    from core.i18n import active

    return active().known(text)


def _searchable_texts(widget: QWidget) -> list[str]:
    """Every setting name a page shows: labels, check boxes, radio buttons,
    group titles, tab titles and combo box entries."""
    texts = []
    for child in widget.findChildren(QLabel):
        texts.append(child.text())
    for child in widget.findChildren(QAbstractButton):
        texts.append(child.text())
        texts.append(child.toolTip())
    for child in widget.findChildren(QGroupBox):
        texts.append(child.title())
    for child in widget.findChildren(QTabWidget):
        texts.extend(child.tabText(i) for i in range(child.count()))
    for child in widget.findChildren(QComboBox):
        texts.extend(child.itemText(i) for i in range(child.count()))
    return [t.replace("&", "").lower() for t in texts if t]


#: At most this many settings of a page are marked for one search.
_MAX_MARKS = 12


def _widget_text(widget: QWidget) -> str:
    if isinstance(widget, QGroupBox):
        return widget.title()
    if isinstance(widget, (QLabel, QAbstractButton)):
        return widget.text()
    return ""


def _matching_widgets(page: QWidget, needle: str) -> list[QWidget]:
    """The labels, buttons and group boxes of *page* whose text holds
    *needle* (case-insensitive, mnemonics ignored), in the page's order."""
    found = []
    for widget in page.findChildren(QWidget):
        text = _widget_text(widget)
        if text and needle in text.replace("&", "").lower():
            found.append(widget)
    return found


def _tabs_showing(widget: QWidget, page: QWidget) -> list[tuple[QTabWidget, int]] | None:
    """The tabs to switch to for *widget* of *page* to be in sight, as
    ``(tab widget, index)`` pairs; None when anything else hides it (a group
    shown only for some choice, a field of a profile not chosen)."""
    tabs = []
    current = widget
    while current is not None and current is not page:
        parent = current.parentWidget()
        if current.isHidden():
            holder = parent.parentWidget() if isinstance(parent, QStackedWidget) else None
            if not isinstance(holder, QTabWidget) or holder.indexOf(current) < 0:
                return None
            tabs.append((holder, holder.indexOf(current)))
        current = parent
    return tabs if current is page else None


class SettingsDialog(QDialog):
    """Edit > Settings…: the categories, their pages, OK / Apply / Cancel."""

    def __init__(self, parent: QWidget | None = None, *, window) -> None:
        super().__init__(parent)
        set_window_icon(self, "settings")
        self.setWindowTitle(tr("Settings"))
        self.resize(fit_size((980, 660), parent))
        self._window = window
        # A page is built when it is first shown, asked for or searched
        # (_page_built): one page at opening, not fifteen.
        self._pages: dict[str, QWidget] = {}
        self._titles: dict[str, str] = {}
        self._factories: dict[str, Callable] = {}
        self._keywords: dict[str, list[str]] = {}
        self._subs: dict[str, tuple] = {}
        self._terms: dict[str, list[str]] = {}
        self._items: dict[str, QTreeWidgetItem] = {}
        self._scrolls: dict[str, QScrollArea] = {}
        self._paranoid_wired = False

        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText(tr("Find a setting"))
        self.filter_edit.setClearButtonEnabled(True)
        self.filter_edit.textChanged.connect(self.apply_filter)
        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setRootIsDecorated(True)
        self.no_match_label = QLabel(tr("No setting matches."))
        self.no_match_label.setProperty("role", "muted")
        self.no_match_label.hide()
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.addWidget(self.filter_edit)
        left_layout.addWidget(self.tree, 1)
        left_layout.addWidget(self.no_match_label)

        self.title_label = QLabel()
        self.title_label.setStyleSheet("font-weight: bold; font-size: 14pt;")
        self.error_label = QLabel()
        self.error_label.setWordWrap(True)
        self.error_label.setObjectName("axSettingsError")
        self.error_label.setStyleSheet("color: #c0392b; font-weight: bold;")
        self.error_label.setTextFormat(Qt.TextFormat.PlainText)
        self.error_label.hide()
        self.stack = QStackedWidget()
        # A search without a hit shows this, not the page shown before.
        self.empty_page = QLabel()
        self.empty_page.setObjectName("axSettingsNoMatch")
        self.empty_page.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_page.setWordWrap(True)
        self.empty_page.setProperty("role", "muted")
        self.stack.addWidget(self.empty_page)
        #: The widgets a search marked (_mark_matches), to unmark.
        self._marked: list[QWidget] = []
        right = QWidget()
        right_layout = QVBoxLayout(right)
        # Room between the list and the page: the heading stood flush
        # against the list (UX review round 7).
        right_layout.setContentsMargins(12, 0, 0, 0)
        right_layout.addWidget(self.title_label)
        right_layout.addWidget(self.error_label)
        right_layout.addWidget(self.stack, 1)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(left)
        splitter.addWidget(right)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([220, 760])

        self.buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok
            | QDialogButtonBox.StandardButton.Cancel
            | QDialogButtonBox.StandardButton.Apply
        )
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        self.buttons.button(QDialogButtonBox.StandardButton.Apply).clicked.connect(self.apply)

        layout = QVBoxLayout(self)
        layout.addWidget(splitter, 1)
        layout.addWidget(self.buttons)

        self._build_pages()
        self.tree.currentItemChanged.connect(self._on_item_changed)
        if self.tree.topLevelItemCount():
            self.tree.setCurrentItem(self.tree.topLevelItem(0))
        add_close_corner(self)
        # F1: the handbook at the part of the open page (help_topic).
        from ui.handbook import install_help_key

        install_help_key(self, self.help_topic)

    def help_topic(self) -> str:
        """``settings.<page id>``: core.handbook.SECTIONS maps it to the
        handbook's section of the page (or "Settings")."""
        page_id = self.current_page_id()
        return f"settings.{page_id}" if page_id else "settings"

    # -- pages -------------------------------------------------------------
    def _categories(self) -> list[tuple[str, str, Callable, tuple, tuple]]:
        """(id, title, factory, keywords, sub pages) in list order."""
        out = []
        for page_id in CATEGORY_ORDER:
            if page_id in _BUILTIN:
                title, factory, keywords, subs = _BUILTIN[page_id]
                out.append((page_id, tr(title), factory, keywords, subs() if subs else ()))
            elif page_id in _REGISTERED:
                reg = _REGISTERED[page_id]
                out.append((page_id, reg.title, reg.factory, reg.keywords, reg.sub_pages))
        for page_id, reg in _REGISTERED.items():
            if page_id not in CATEGORY_ORDER:
                out.append((page_id, reg.title, reg.factory, reg.keywords, reg.sub_pages))
        return out

    def _build_pages(self) -> None:
        """The list of every category; their pages come with _page_built."""
        for page_id, title, factory, keywords, subs in self._categories():
            self._factories[page_id] = factory
            self._titles[page_id] = title
            # Each keyword in English and, where the catalogue has it, in the
            # interface language: a German user types "Sprache", not
            # "language". "tmpfs" or "socks" need no entry.
            self._keywords[page_id] = [title.lower()] + [
                term for k in keywords
                for term in dict.fromkeys((k.lower(), (_known(k) or k).lower()))]
            self._subs[page_id] = subs
            item = QTreeWidgetItem([title])
            item.setData(0, _ID_ROLE, page_id)
            self.tree.addTopLevelItem(item)
            self._items[page_id] = item
            for sub_id, sub_title in subs:
                child = QTreeWidgetItem([tr(sub_title)])
                child.setData(0, _ID_ROLE, page_id)
                child.setData(0, _SUB_ROLE, sub_id)
                item.addChild(child)
        self.tree.expandAll()

    def _page_built(self, page_id: str) -> QWidget:
        """The page *page_id*, built now if it was not yet (KeyError for no
        such category)."""
        page = self._pages.get(page_id)
        if page is not None:
            return page
        factory = self._factories[page_id]
        try:
            page = factory(None, self._window)
        except Exception:  # noqa: BLE001 - one broken page must not cost the others
            log.exception("Settings page %s could not be built", page_id)
            page = QLabel(tr("This page could not be opened; see the log."))
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        # The empty scroll area into the stack first: each new parent makes
        # Qt repolish the whole subtree under the style sheet, so adding a
        # filled one walked every widget of the page a second time.
        self.stack.addWidget(scroll)
        scroll.setWidget(page)
        self._pages[page_id] = page
        self._scrolls[page_id] = scroll
        self._terms[page_id] = self._keywords[page_id] + _searchable_texts(page)
        if self._subs[page_id] and isinstance(getattr(page, "tabs", None), QTabWidget):
            page.tabs.currentChanged.connect(
                lambda index, pid=page_id: self._follow_tab(pid, index)
            )
        self._wire_paranoid_preview()
        return page

    def _build_every_page(self) -> None:
        for page_id in self._titles:
            self._page_built(page_id)

    def _wire_paranoid_preview(self) -> None:
        """Once the Security and the Extensions page are both built, the
        second shows what the first's paranoid switch will do - also a
        switch flipped before the Extensions page was built."""
        security = self._pages.get("security")
        if (self._paranoid_wired or not isinstance(security, SecurityPage)
                or "extensions" not in self._pages):
            return
        self._paranoid_wired = True
        security.paranoid_check.toggled.connect(self._preview_paranoid)
        on = security.paranoid_check.isChecked()
        if on != security._baseline.get("paranoid"):
            self._preview_paranoid(on)

    def page(self, page_id: str) -> QWidget:
        return self._page_built(page_id)

    def page_ids(self) -> list[str]:
        return list(self._titles)

    def current_page_id(self) -> str:
        item = self.tree.currentItem()
        return item.data(0, _ID_ROLE) if item is not None else ""

    def show_page(self, page_id: str, sub: str | None = None) -> None:
        """Select the category *page_id* (and its sub-page *sub*)."""
        item = self._items.get(page_id)
        if item is None:
            raise KeyError(f"no settings page {page_id!r}")
        if sub is not None:
            for i in range(item.childCount()):
                if item.child(i).data(0, _SUB_ROLE) == sub:
                    item = item.child(i)
                    break
        self.tree.setCurrentItem(item)

    def show_page_titled(self, title: str) -> bool:
        """Select the first category whose list title is *title* (in English
        or in the interface language). False, and the selection unchanged,
        when no category has that title."""
        if not title:
            return False
        wanted = {title, tr(title)}
        for page_id, page_title in self._titles.items():
            if page_title in wanted:
                self.show_page(page_id)
                return True
        return False

    def _on_item_changed(self, item, _previous=None) -> None:
        if item is None:
            return
        page_id = item.data(0, _ID_ROLE)
        page = self._page_built(page_id)
        self.stack.setCurrentWidget(self._scrolls[page_id])
        self.title_label.setText(self._titles[page_id])
        sub = item.data(0, _SUB_ROLE)
        if sub and hasattr(page, "show_tab"):
            page.show_tab(sub)
        if page_id in ("agent", "analysis"):
            self._offer_llm_profiles()
        self._mark_matches(page_id, self.filter_edit.text().strip().lower())

    # -- search marks ----------------------------------------------------------
    MATCH_STYLE = ("background-color: palette(highlight); color: palette(highlighted-text);"
                   " border-radius: 3px;")

    @classmethod
    def _match_sheet(cls, widget: QWidget, own: str) -> str:
        """*widget*'s style sheet *own* plus the search mark, for *widget*
        alone: a rule without a selector reached every child too - "proxy"
        turned whole group boxes blue (UX review round 8). A group box gets
        its title marked, nothing else."""
        if own.strip() and "{" not in own:
            own = "* { " + own + " }"  # the same widget and children as before
        if isinstance(widget, QGroupBox):
            rule = f'QGroupBox[axSearchHit="true"]::title {{ {cls.MATCH_STYLE} }}'
        else:
            rule = f'[axSearchHit="true"] {{ {cls.MATCH_STYLE} }}'
        return own + "\n" + rule

    def _mark_matches(self, page_id: str, needle: str) -> None:
        """Mark the settings of *page_id* whose name holds *needle* and
        scroll the first into view: the page opened, but which of its
        twenty fields had matched was left to the eye (UX review round 7)."""
        for widget in self._marked:
            try:
                widget.setStyleSheet(widget.property("axSearchStyle") or "")
                widget.setProperty("axSearchHit", False)
            except RuntimeError:  # deleted with its page
                pass
        self._marked = []
        page = self._pages.get(page_id)
        if not needle or page is None:
            return
        hits = [w for w in _matching_widgets(page, needle) if not w.property("axSearchHit")]
        for widget in hits[:_MAX_MARKS]:
            widget.setProperty("axSearchStyle", widget.styleSheet())
            widget.setProperty("axSearchHit", True)
            widget.setStyleSheet(self._match_sheet(widget, widget.styleSheet()))
            self._marked.append(widget)
        shown = next((w for w in self._marked if w.isVisibleTo(page)), None)
        if shown is not None:
            self._scrolls[page_id].ensureWidgetVisible(shown)

    def marked_texts(self) -> list[str]:
        """The texts of the settings the search marked (for tests)."""
        return [_widget_text(w) for w in self._marked]

    def _follow_tab(self, page_id: str, index: int) -> None:
        """The agent page's own tabs keep the list's selection in step."""
        parent = self._items[page_id]
        if 0 <= index < parent.childCount() and self.current_page_id() == page_id:
            self.tree.blockSignals(True)
            self.tree.setCurrentItem(parent.child(index))
            self.tree.blockSignals(False)

    def _offer_llm_profiles(self) -> None:
        """Profiles added or renamed on the LLM page, not yet saved, can be
        chosen for new agent tabs and for analysis already."""
        llm = self._page_built("llm") if "llm" in self._titles else None
        if not hasattr(llm, "profile_names"):
            return
        for page_id in ("agent", "analysis"):
            page = self._pages.get(page_id)
            if hasattr(page, "refresh_llm_choices"):
                page.refresh_llm_choices(llm.profile_names())

    def _preview_paranoid(self, on: bool) -> None:
        """The Extensions page says what the Security page's switch will do."""
        page = self._pages["extensions"]
        blocked = getattr(page, "_blocked", None)
        if blocked is not None:
            from core.extensions import extensions_allowed

            blocked.setVisible(on or not extensions_allowed())

    # -- filter ------------------------------------------------------------
    def apply_filter(self, text: str) -> None:
        """Show only the categories with a setting whose name contains
        *text* (case-insensitive); the first of them is selected when the
        selected one is hidden."""
        needle = text.strip().lower()
        if needle:
            self._build_every_page()  # the names of a page are its widgets' texts
        first = None
        for page_id, item in self._items.items():
            match = not needle or any(needle in term for term in self._terms[page_id])
            item.setHidden(not match)
            if match and first is None:
                first = item
        self.no_match_label.setVisible(first is None)
        if first is None:
            # Nothing matches: say so where the page was, not the old page.
            self.empty_page.setText(
                tr("No setting matches “{text}”.").format(text=text.strip())
                + "\n\n" + tr("Try another word, or clear the search to see every page."))
            self.stack.setCurrentWidget(self.empty_page)
            self.title_label.setText(tr("No Matches"))
            self._mark_matches("", "")
            return
        current = self.tree.currentItem()
        top = (current.parent() or current) if current is not None else None
        if top is None or top.isHidden():
            self.tree.setCurrentItem(first)
        else:
            # The page shown before the search went empty, and its marks.
            self._on_item_changed(current)
        self._bring_mark_into_sight()

    def _bring_mark_into_sight(self) -> None:
        """When no setting the search marked is in sight because they sit
        on tabs not shown (the Agent page's Access tab), show the tab of the
        first one: the page opened at its first tab with nothing marked
        there (search review). A tab with a mark in sight stays."""
        page_id = self.current_page_id()
        page = self._pages.get(page_id)
        if page is None or not self._marked:
            return
        if any(w.isVisibleTo(page) for w in self._marked):
            return
        for widget in self._marked:
            tabs = _tabs_showing(widget, page)
            if tabs is None:
                continue
            for tab_widget, index in reversed(tabs):  # the outer tabs first
                tab_widget.setCurrentIndex(index)
            if widget.isVisibleTo(page):
                self._scrolls[page_id].ensureWidgetVisible(widget)
                return

    def visible_page_ids(self) -> list[str]:
        return [pid for pid, item in self._items.items() if not item.isHidden()]

    # -- OK / Apply / Cancel --------------------------------------------------
    def dirty_page_ids(self) -> list[str]:
        # In the order of the list: pages are built in the order they are used.
        return [pid for pid in self._titles
                if pid in self._pages and _page_dirty(self._pages[pid])]

    def apply(self) -> bool:
        """Check, then save every changed page (the rule in the module
        docstring). True when everything changed is saved."""
        self.error_label.hide()
        dirty = self.dirty_page_ids()
        for page_id in dirty:
            problems = _page_problems(self._pages[page_id])
            if problems:
                self._show_error(page_id, problems)
                return False
        for page_id in dirty:
            page = self._pages[page_id]
            try:
                ok = _page_save(page)
            except (OSError, ValueError) as exc:
                log.warning("Settings page %s not saved: %s", page_id, exc)
                self._show_error(page_id, [str(exc)])
                return False
            if not ok:
                self.show_page(page_id)
                return False
            after = _AFTER_SAVE.get(page_id)
            if after and hasattr(self._window, after):
                getattr(self._window, after)()
        return True

    def _show_error(self, page_id: str, problems: list[str]) -> None:
        self.show_page(page_id)
        self.error_label.setText(
            tr("Not saved – {page}:").format(page=self._titles[page_id]) + "\n"
            + "\n".join(problems)
        )
        self.error_label.show()

    def error_text(self) -> str:
        return self.error_label.text() if not self.error_label.isHidden() else ""

    def accept(self) -> None:
        if self.apply():
            super().accept()

    def done(self, result: int) -> None:  # noqa: D102 - Qt override
        for page in self._pages.values():
            shutdown = getattr(page, "shutdown", None)
            if callable(shutdown):
                try:
                    shutdown()
                except Exception:  # noqa: BLE001 - closing must not fail
                    log.warning("Settings page shutdown failed", exc_info=True)
        super().done(result)


def _page_dirty(page) -> bool:
    check = getattr(page, "is_dirty", None)
    if not callable(check):
        return False  # a page without the protocol stores nothing here
    return bool(check())


def _page_problems(page) -> list[str]:
    check = getattr(page, "problems", None)
    return list(check()) if callable(check) else []


def _page_save(page) -> bool:
    save = getattr(page, "save", None)
    if not callable(save):
        return True
    result = save()
    return True if result is None else bool(result)


__all__ = [
    "CATEGORY_ORDER",
    "AppearancePage",
    "FilesPage",
    "GeneralPage",
    "SearchPage",
    "SecurityPage",
    "SettingsDialog",
    "ToolbarPage",
    "register_page",
    "unregister_page",
]
