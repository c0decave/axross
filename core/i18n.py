"""Choosing the interface language.

Order: ``--lang xx`` → ``AXROSS_LANG`` → the stored setting (Settings >
General > Language) → the system locale (``LC_ALL`` / ``LC_MESSAGES`` / ``LANG``),
when it is German, English, Polish or Spanish → German.

``--lang`` and ``AXROSS_LANG`` apply to that run only; they never rewrite the
stored setting.

German is the fallback: a locale in another language, ``C``/``POSIX`` or no
locale at all gives German. There is no timezone guess: a timezone says where
the machine is, not what its owner reads, and with a silent locale the answer
is simply the fallback.

Two rules about *not* guessing:

* An unsupported language is rejected rather than approximated. Handing
  a Czech user the Polish catalogue produces words that look almost
  right, which is worse than the fallback.
* The first locale variable that says anything decides (POSIX precedence):
  ``LC_ALL=fr_FR`` is not overruled by a ``LANG=en_US`` behind it.

Plural forms: a catalogue value is a string, or for ``tr_n`` entries a dict of
CLDR forms (``one`` / ``few`` / ``many`` / ``other``); see :func:`plural_form`.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

log = logging.getLogger(__name__)

#: The language of the source strings (what a missing entry renders as).
DEFAULT_LANGUAGE = "en"
#: What detection falls back to when nothing asks for a supported language.
FALLBACK_LANGUAGE = "de"
#: The environment variable that picks the language for one run.
ENV_VAR = "AXROSS_LANG"

#: Language code -> display name, in the order the picker shows them. Only
#: the four languages with a complete catalogue; fr, sv and nb are not offered.
SUPPORTED: dict[str, str] = {
    "de": "Deutsch",
    "en": "English",
    "es": "Español",
    "pl": "Polski",
}

#: Locale values that carry no language information.
_NEUTRAL = {"c", "posix", ""}


def normalise_language(value: str | None) -> str | None:
    """Reduce a locale string to a supported language code, or ``None``.

    ``None`` means "no usable signal here" so the caller can move on to
    the next one, rather than settling on English prematurely.
    """
    # The stored setting is hand-editable JSON: a number or a list is no
    # signal either (and must not stop the start, which reads it first).
    if not value or not isinstance(value, str):
        return None
    text = value.strip().lower()
    if text in _NEUTRAL:
        return None
    # de_DE.UTF-8 / fr-CA / pl_PL -> the leading language subtag
    lang = text.split(".", 1)[0].replace("-", "_").split("_", 1)[0]
    if lang in _NEUTRAL:
        return None
    return lang if lang in SUPPORTED else None


def language_from_locale(env: dict | None = None) -> str | None:
    """The language the locale environment asks for, if it is a supported one.

    ``LC_ALL`` outranks ``LC_MESSAGES`` outranks ``LANG`` (POSIX): the first
    that names a language decides, even when that language is not supported
    (then ``None``, and the fallback applies, not a lower variable)."""
    source = os.environ if env is None else env
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        value = source.get(var)
        if not isinstance(value, str):
            continue
        text = value.strip().lower().split(".", 1)[0].replace("-", "_").split("_", 1)[0]
        if text in _NEUTRAL:
            continue
        return normalise_language(value)
    return None


def detect_language(
    *,
    configured: str | None = None,
    requested: str | None = None,
    env: dict | None = None,
    available=None,
) -> str:
    """The language to use, following the documented precedence.

    *requested* is the ``--lang`` value, *configured* the stored setting;
    ``AXROSS_LANG`` is read from *env* (default ``os.environ``).

    Only a language in *available* (default: :func:`available_languages`)
    is picked; anything else gives :data:`FALLBACK_LANGUAGE`.
    """
    usable = set(available_languages() if available is None else available)
    source = os.environ if env is None else env

    def ok(lang: str | None) -> str | None:
        return lang if lang in usable else None

    for candidate in (
        normalise_language(requested),
        normalise_language(source.get(ENV_VAR)),
        normalise_language(configured),
        language_from_locale(env),
    ):
        picked = ok(candidate)
        if picked is not None:
            return picked
    return FALLBACK_LANGUAGE


def language_from_argv(argv) -> str | None:
    """The value of ``--lang xx`` / ``--lang=xx`` in *argv*, raw (the parser
    has not run yet when the help text has to be in the language)."""
    items = list(argv)
    for index, item in enumerate(items):
        if item == "--":
            break
        if item == "--lang" and index + 1 < len(items):
            return items[index + 1]
        if item.startswith("--lang="):
            return item.split("=", 1)[1]
    return None


#: Where the language preference lives — the same file the window
#: already uses for persistent visual settings, rather than a second
#: settings store to keep in sync.
SETTINGS_FILE = Path.home() / ".config" / "axross" / "session.json"
#: A session.json larger than this is not read for the language (the window
#: refuses it too: ui.state_files.MAX_UI_STATE_BYTES).
MAX_SESSION_BYTES = 1024 * 1024


def stored_language(path: str | Path | None = None) -> str | None:
    """The language the user picked, or ``None``.

    Every failure returns ``None`` so detection falls through to the
    locale: this runs before the window exists, and an unreadable
    settings file must cost the user their preference, not their
    application.
    """
    target = Path(path or SETTINGS_FILE)
    try:
        with open(target, "rb") as handle:
            raw = handle.read(MAX_SESSION_BYTES + 1)
        if len(raw) > MAX_SESSION_BYTES:
            return None
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    window = data.get("window") if isinstance(data, dict) else None
    if not isinstance(window, dict):
        return None
    return normalise_language(window.get("language"))


def store_language(language: str, path: str | Path | None = None) -> None:
    """Persist the picked language, merging into the existing settings
    under the file lock every writer of session.json takes."""
    from core.json_store import read_for_merge, write_private
    from core.secure_storage import locked_store_update

    target = Path(path or SETTINGS_FILE)
    target.parent.mkdir(parents=True, exist_ok=True)
    with locked_store_update(target):
        # A broken file is set aside, an unreadable one (OSError) not written:
        # the window's layout, panes and preferences share it.
        data = read_for_merge(target, max_bytes=MAX_SESSION_BYTES)
        window = data.get("window")
        if not isinstance(window, dict):
            window = {}
        window["language"] = language
        data["window"] = window
        # 0600 like the window's own save: the file also lists the profiles and
        # remote paths of the open panes. Synced before it replaces the old one.
        write_private(target, json.dumps(data, indent=2))


#: Where the shipped catalogues live, relative to the project root.
CATALOGUE_DIR = Path(__file__).resolve().parent.parent / "resources" / "i18n"


#: The CLDR plural categories a catalogue entry may use.
PLURAL_FORMS = ("zero", "one", "two", "few", "many", "other")


def plural_form(language: str, n) -> str:
    """The CLDR plural category of the count *n* in *language*.

    pl: ``one`` for 1; ``few`` for 2-4, 22-24, 32-34 ... (not 12-14);
    ``many`` for the other integers (0, 5-21, 25-31 ...); ``other`` for
    fractions. de, en, es (and the rest): ``one`` for 1, ``other`` otherwise.
    """
    if language == "pl":
        if isinstance(n, float) and not n.is_integer():
            return "other"
        i = int(n)
        if i == 1:
            return "one"
        if 2 <= i % 10 <= 4 and not 12 <= i % 100 <= 14:
            return "few"
        return "many"
    return "one" if n == 1 else "other"


class Translator:
    """A language plus its catalogue.

    Plain JSON rather than Qt's ``.ts``/``.qm``: ``lrelease``, which
    compiles the binary format ``QTranslator`` reads, is not in the build
    toolchain (only ``pylupdate6`` is). Adding it would bake another tool
    into the builder image, and bundled build-image components fighting
    the host already cost this project two separate bugs. A JSON
    catalogue ships as ordinary resource data the PyInstaller spec
    already collects.

    Every failure path returns the SOURCE text: a missing catalogue, a
    corrupt one, a non-string value or an empty translation all render
    English. A half-translated interface is usable; a blank one is not.
    """

    def __init__(self, language: str, catalogue_dir: str | Path | None = None) -> None:
        self.language = language
        self._catalogue_dir = Path(catalogue_dir or CATALOGUE_DIR)
        self._entries: dict[str, str | dict[str, str]] = {}
        if language != DEFAULT_LANGUAGE:
            self._entries = self._load()

    def _load(self) -> dict[str, str | dict[str, str]]:
        path = self._catalogue_dir / f"{self.language}.json"
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            log.debug("i18n: no catalogue for %s at %s", self.language, path)
            return {}
        except (OSError, ValueError, RecursionError) as exc:
            log.warning("i18n: ignoring unusable catalogue %s: %s", path, exc)
            return {}
        if not isinstance(raw, dict):
            log.warning("i18n: catalogue %s is not an object; ignoring", path)
            return {}
        # Drop anything that cannot be rendered. An empty string is how
        # translation tools mark an untranslated entry, and rendering one
        # produces an invisible label.
        entries: dict[str, str | dict[str, str]] = {}
        for key, value in raw.items():
            if not isinstance(key, str):
                continue
            if isinstance(value, str) and value.strip():
                entries[key] = value
            elif isinstance(value, dict):
                # plural forms: {"one": ..., "few": ..., "many": ..., "other": ...}
                forms = {
                    name: text for name, text in value.items()
                    if name in PLURAL_FORMS and isinstance(text, str) and text.strip()
                }
                if forms:
                    entries[key] = forms
        return entries

    def tr(self, text: str) -> str:
        """Translate ``text``, or return it unchanged."""
        value = self._entries.get(text, text)
        if isinstance(value, dict):  # a plural entry used as a plain label
            return value.get("other") or value.get("many") or next(iter(value.values()))
        return value

    def tr_n(self, n, singular: str, plural: str) -> str:
        """The unformatted text for the count *n*: a plural-forms entry under
        *singular* wins, then the singular/plural pair of entries."""
        value = self._entries.get(singular)
        if isinstance(value, dict):
            form = plural_form(self.language, n)
            return value.get(form) or value.get("other") or value.get("many") \
                or next(iter(value.values()))
        return self.tr(singular if n == 1 else plural)

    def known(self, text: str) -> str | None:
        """The translation of ``text``, or None when the catalogue has none.

        For words that are no label and need no entry: the search terms of
        Settings ("tmpfs", "socks") are matched in English and, where the
        catalogue has one, in the interface language."""
        value = self._entries.get(text)
        if isinstance(value, dict):
            return self.tr(text)
        return value

    def __len__(self) -> int:
        return len(self._entries)


#: A catalogue with fewer usable entries than this is not offered in
#: Settings > General > Language and not picked from the locale or the
#: time zone. Below it not even the menu bar (some 170 labels) can be
#: translated, and a half-translated interface is harder to use than an
#: English one. A catalogue that grows past it is offered by itself.
MIN_CATALOGUE_ENTRIES = 200


def catalogue_size(language: str, catalogue_dir: str | Path | None = None) -> int:
    """How many usable entries the shipped catalogue of *language* has."""
    if language == DEFAULT_LANGUAGE:
        return 0
    return len(Translator(language, catalogue_dir))


def available_languages(catalogue_dir: str | Path | None = None) -> dict[str, str]:
    """The languages worth offering - code -> display name, in picker order.

    English always; any other supported language only when its catalogue
    reaches :data:`MIN_CATALOGUE_ENTRIES`.
    """
    key = str(Path(catalogue_dir or CATALOGUE_DIR))
    cached = _AVAILABLE.get(key)
    if cached is None:
        cached = {
            code: name for code, name in SUPPORTED.items()
            if code == DEFAULT_LANGUAGE
            or catalogue_size(code, catalogue_dir) >= MIN_CATALOGUE_ENTRIES
        }
        _AVAILABLE[key] = cached
    return dict(cached)


_AVAILABLE: dict[str, dict[str, str]] = {}


#: Process-wide translator. Replaced once at startup by ``install``.
_ACTIVE = Translator(DEFAULT_LANGUAGE)


def install(language: str, catalogue_dir: str | Path | None = None) -> Translator:
    """Make ``language`` the active one and return its translator."""
    global _ACTIVE
    _ACTIVE = Translator(language, catalogue_dir)
    log.debug("i18n: language %s (%d translated strings)", language, len(_ACTIVE))
    return _ACTIVE


def active() -> Translator:
    return _ACTIVE


def tr(text: str) -> str:
    """Translate through the active translator.

    Deliberately a module function rather than a Qt ``self.tr`` call:
    the catalogue is plain data, so this works in dialogs, in core code
    and in tests without a QApplication.
    """
    return _ACTIVE.tr(text)


def tr_n(n: int, singular: str, plural: str, **fields) -> str:
    """*singular* for one, *plural* otherwise - translated, then formatted
    with ``n`` and *fields*: ``tr_n(3, "{n} file", "{n} files")``.

    A catalogue may give the *singular* key a dict of CLDR forms instead of a
    string (Polish: one/few/many/other); the form for *n* is picked by
    :func:`plural_form`. Without one, the *singular* / *plural* entries are used.

    Rather than "{n} file(s)": "1 connection(s)" reads as a bug. The two
    catalogue entries let a language put the number where it belongs.
    """
    return _ACTIVE.tr_n(n, singular, plural).format(n=n, **fields)


#: The thousands separator of each language ("1,000,000" / "1.000.000").
_THOUSANDS = {"de": ".", "es": ".", "fr": "\u202f", "pl": "\u00a0", "sv": "\u00a0",
              "nb": "\u00a0"}


def format_count(n: int) -> str:
    """*n* with the active language's thousands separator."""
    return f"{int(n):,}".replace(",", _THOUSANDS.get(active().language, ","))


def format_decimal(value: float, digits: int = 1) -> str:
    """*value* with *digits* decimals and the active language's decimal
    mark: "1.5" in English, "1,5" in German and the other shipped
    catalogues (sizes such as "1,1 MB", durations such as "2,5 s")."""
    text = f"{value:.{digits}f}"
    return text if active().language == DEFAULT_LANGUAGE else text.replace(".", ",")


def percent_sign() -> str:
    """What follows a number as a percentage: "%" in English, a narrow
    no-break space and "%" in German and the other shipped catalogues
    ("87 %"; German showed "87%", "87 %" and "87 %" side by side - UX
    review round 8)."""
    return "%" if active().language == DEFAULT_LANGUAGE else "\u202f%"


def format_percent(value: float, digits: int = 0) -> str:
    """*value* (87.5 for 87.5 %) as a percentage in the active language:
    "87%" / "87 %", "2.9%" / "2,9 %"."""
    return format_decimal(value, digits) + percent_sign()


#: Key names as the keyboard of each language prints them ("Strg+Umschalt+A").
#: Qt's own .qm catalogues, which would do this, are not shipped.
_KEY_NAMES = {
    "de": {
        "Ctrl": "Strg", "Shift": "Umschalt", "Del": "Entf", "Delete": "Entf",
        "Ins": "Einfg", "Insert": "Einfg", "Return": "Eingabe", "Enter": "Eingabe",
        "Space": "Leertaste", "Backspace": "Rücktaste", "Home": "Pos1", "End": "Ende",
        "PgUp": "Bild auf", "PgDown": "Bild ab", "PageUp": "Bild auf",
        "PageDown": "Bild ab", "Left": "Links", "Right": "Rechts", "Up": "Hoch",
        "Down": "Runter", "Click": "Klick", "Drag": "Ziehen",
        "Header drag": "Spaltenkopf ziehen", "Menu": "Menütaste",
    },
}


def tr_keys(keys: str) -> str:
    """A key combination such as ``"Ctrl+Shift+A"`` or ``"Up / Down"`` with
    the active language's key names; English and unknown names unchanged."""
    import re

    names = _KEY_NAMES.get(active().language)
    if not names:
        return keys
    if keys in names:  # a phrase ("Header drag")
        return names[keys]
    return re.sub(r"[A-Za-z]+", lambda m: names.get(m.group(0), m.group(0)), keys)


__all__ = [
    "CATALOGUE_DIR",
    "format_count",
    "format_decimal",
    "MIN_CATALOGUE_ENTRIES",
    "available_languages",
    "catalogue_size",
    "DEFAULT_LANGUAGE",
    "ENV_VAR",
    "FALLBACK_LANGUAGE",
    "language_from_argv",
    "plural_form",
    "SUPPORTED",
    "detect_language",
    "language_from_locale",
    "Translator",
    "active",
    "install",
    "SETTINGS_FILE",
    "normalise_language",
    "store_language",
    "stored_language",
    "tr",
    "tr_keys",
    "tr_n",
]
