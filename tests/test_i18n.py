#!/usr/bin/env python3
"""Choosing the interface language.

The requested behaviour was "decide from /etc/localtime or manually".
Measured on the reporting machine, those two signals disagree:

    /etc/localtime -> Europe/Berlin      would say German
    LC_ALL, LANG   -> en_US.UTF-8        would say English

The user sits in Berlin and deliberately runs an English locale. A
timezone says where the machine IS, not what its owner READS —
Europe/Zurich is German, French or Italian; Europe/Brussels is Dutch or
French. The locale environment is a choice the user made; the timezone
is a fact about geography.

So the order is: an explicit setting in axross, then LC_ALL /
LC_MESSAGES / LANG, then the timezone as a last hint, then English.
Every step is tested, because the whole point is that they are consulted
in that order and not another.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.i18n import (  # noqa: E402
    DEFAULT_LANGUAGE,
    FALLBACK_LANGUAGE,
    SUPPORTED,
    detect_language,
    language_from_argv,
    language_from_locale,
    normalise_language,
)

FOUR = {"de": "Deutsch", "en": "English", "es": "Español", "pl": "Polski"}

# --------------------------------------------------------------------------
# The supported set
# --------------------------------------------------------------------------


def test_happy_exactly_the_four_complete_languages_are_supported():
    assert SUPPORTED == FOUR
    assert list(SUPPORTED) == ["de", "en", "es", "pl"]


def test_happy_german_is_the_fallback_english_the_source_language():
    assert FALLBACK_LANGUAGE == "de"
    assert DEFAULT_LANGUAGE == "en"


# --------------------------------------------------------------------------
# normalise_language
# --------------------------------------------------------------------------


def test_happy_a_full_locale_reduces_to_its_language():
    assert normalise_language("de_DE.UTF-8") == "de"
    assert normalise_language("pl_PL") == "pl"
    assert normalise_language("es-MX") == "es"


def test_sad_the_empty_catalogue_languages_are_not_supported():
    for value in ("fr", "fr-CA", "sv_SE", "nb_NO", "no", "nn_NO"):
        assert normalise_language(value) is None, value


def test_sad_an_unsupported_language_is_rejected_not_approximated():
    assert normalise_language("cs_CZ.UTF-8") is None
    assert normalise_language("ja_JP") is None
    assert normalise_language(7) is None


def test_edge_the_posix_locales_are_not_a_language():
    for value in ("C", "POSIX", "C.UTF-8", ""):
        assert normalise_language(value) is None, value


def test_edge_case_and_whitespace_do_not_matter():
    assert normalise_language("  DE_de.utf8  ") == "de"


# --------------------------------------------------------------------------
# language_from_locale
# --------------------------------------------------------------------------


def test_happy_lc_all_wins_over_lang():
    env = {"LC_ALL": "de_DE.UTF-8", "LANG": "pl_PL.UTF-8"}
    assert language_from_locale(env) == "de"


def test_happy_lc_messages_wins_over_lang():
    env = {"LC_MESSAGES": "es_ES.UTF-8", "LANG": "pl_PL.UTF-8"}
    assert language_from_locale(env) == "es"


def test_happy_lang_is_used_when_it_is_all_there_is():
    assert language_from_locale({"LANG": "es_ES.UTF-8"}) == "es"


def test_edge_an_unsupported_first_variable_decides_it_is_not_skipped():
    assert language_from_locale({"LC_ALL": "fr_FR.UTF-8", "LANG": "en_US.UTF-8"}) is None


def test_edge_a_c_locale_is_no_signal_so_the_next_variable_speaks():
    assert language_from_locale({"LC_ALL": "C", "LANG": "pl_PL.UTF-8"}) == "pl"
    assert language_from_locale({"LC_ALL": "C", "LANG": "C.UTF-8"}) is None


def test_edge_empty_environment():
    assert language_from_locale({}) is None


# --------------------------------------------------------------------------
# detect_language - the order: setting, --lang, AXROSS_LANG, locale, German
# --------------------------------------------------------------------------


def test_happy_lang_option_beats_everything():
    lang = detect_language(
        requested="es", configured="pl", env={"LC_ALL": "en_US.UTF-8", "AXROSS_LANG": "en"},
        available=SUPPORTED,
    )
    assert lang == "es"


def test_happy_axross_lang_beats_setting_and_locale():
    lang = detect_language(configured="de", env={"AXROSS_LANG": "pl_PL.UTF-8", "LANG": "en_US.UTF-8"},
                           available=SUPPORTED)
    assert lang == "pl"


def test_happy_the_stored_setting_beats_the_locale():
    assert detect_language(configured="es", env={"LANG": "pl_PL.UTF-8"}, available=SUPPORTED) == "es"


def test_happy_a_run_override_never_rewrites_the_setting(tmp_path):
    import json

    from core.i18n import stored_language, store_language

    path = tmp_path / "session.json"
    store_language("de", path)
    before = path.read_text()
    assert detect_language(configured=stored_language(path), requested="pl", env={}, available=SUPPORTED) == "pl"
    assert path.read_text() == before and json.loads(before)["window"]["language"] == "de"


def test_happy_the_locale_is_used_when_nothing_else_asks():
    assert detect_language(env={"LANG": "en_US.UTF-8"}, available=SUPPORTED) == "en"
    assert detect_language(env={"LANG": "es_AR.UTF-8"}, available=SUPPORTED) == "es"
    assert detect_language(env={"LC_ALL": "pl_PL.UTF-8"}, available=SUPPORTED) == "pl"


def test_sad_everything_silent_gives_german():
    assert detect_language(configured=None, env={}, available=SUPPORTED) == "de"


def test_sad_an_unsupported_locale_gives_german_not_english():
    assert detect_language(env={"LANG": "fr_FR.UTF-8"}, available=SUPPORTED) == "de"
    assert detect_language(env={"LANG": "C.UTF-8"}, available=SUPPORTED) == "de"


def test_sad_a_timezone_is_no_signal_any_more():
    import inspect

    assert "timezone" not in inspect.signature(detect_language).parameters


def test_sad_an_invalid_configured_value_does_not_win():
    lang = detect_language(configured="klingon", env={"LANG": "pl_PL.UTF-8"}, available=SUPPORTED)
    assert lang == "pl"
    assert detect_language(configured="fr", env={}, available=SUPPORTED) == "de"


def test_sad_a_language_without_a_usable_catalogue_is_skipped():
    lang = detect_language(requested="pl", env={"LANG": "es_ES"}, available={"de", "en", "es"})
    assert lang == "es"


def test_edge_a_configured_locale_string_is_normalised_too():
    assert detect_language(configured="de_AT.UTF-8", env={}, available=SUPPORTED) == "de"


def test_edge_the_real_catalogues_offer_exactly_the_four_in_picker_order():
    from core.i18n import available_languages

    assert available_languages() == FOUR
    assert list(available_languages()) == ["de", "en", "es", "pl"]


def test_happy_lang_is_read_from_the_raw_arguments():
    assert language_from_argv(["--lang", "pl", "x"]) == "pl"
    assert language_from_argv(["a", "--lang=es"]) == "es"
    assert language_from_argv(["--", "--lang", "pl"]) is None
    assert language_from_argv([]) is None
    assert language_from_argv(["--lang"]) is None


# --------------------------------------------------------------------------
# The catalogue
#
# Plain JSON rather than Qt's .ts/.qm: `lrelease`, which compiles the
# binary format QTranslator needs, is absent from the build toolchain
# (checked — only pylupdate6 is there). Adding it would mean another
# tool baked into the builder image, and this session already spent two
# bugs on bundled build-image components fighting the host. JSON
# catalogues ship as ordinary resource data the spec already bundles.
# --------------------------------------------------------------------------


def _catalogue(tmp_path, lang: str, mapping: dict) -> Path:
    import json

    d = tmp_path / "i18n"
    d.mkdir(exist_ok=True)
    (d / f"{lang}.json").write_text(json.dumps(mapping), encoding="utf-8")
    return d


def test_happy_a_known_string_is_translated(tmp_path):
    from core.i18n import Translator

    t = Translator("de", _catalogue(tmp_path, "de", {"Refresh": "Aktualisieren"}))
    assert t.tr("Refresh") == "Aktualisieren"


def test_happy_an_untranslated_string_falls_back_to_the_source_text(tmp_path):
    """A missing entry must show English, not a placeholder or a blank —
    a half-translated UI stays usable, an empty one does not."""
    from core.i18n import Translator

    t = Translator("de", _catalogue(tmp_path, "de", {"Refresh": "Aktualisieren"}))
    assert t.tr("Some New Button") == "Some New Button"


def test_happy_english_needs_no_catalogue(tmp_path):
    from core.i18n import Translator

    t = Translator("en", tmp_path / "i18n")
    assert t.tr("Refresh") == "Refresh"


def test_sad_a_missing_catalogue_degrades_to_source_text(tmp_path):
    """Shipping a language whose file failed to install must not blank
    the interface."""
    from core.i18n import Translator

    t = Translator("pl", tmp_path / "does-not-exist")
    assert t.tr("Refresh") == "Refresh"
    assert t.language == "pl"


def test_sad_a_corrupt_catalogue_degrades_to_source_text(tmp_path):
    from core.i18n import Translator

    d = tmp_path / "i18n"
    d.mkdir()
    (d / "de.json").write_text("{ not json", encoding="utf-8")
    t = Translator("de", d)
    assert t.tr("Refresh") == "Refresh"


def test_edge_a_non_string_value_is_ignored_rather_than_rendered(tmp_path):
    """A hand-edited catalogue must not put a list or a number into a
    button label."""
    from core.i18n import Translator

    t = Translator("de", _catalogue(tmp_path, "de", {"A": ["oops"], "B": "Bee"}))
    assert t.tr("A") == "A"
    assert t.tr("B") == "Bee"


def test_edge_an_empty_translation_is_treated_as_missing(tmp_path):
    """Translation tools leave untranslated entries as empty strings;
    rendering one would produce an invisible button."""
    from core.i18n import Translator

    t = Translator("de", _catalogue(tmp_path, "de", {"Refresh": ""}))
    assert t.tr("Refresh") == "Refresh"


def test_edge_the_shipped_german_catalogue_parses_and_has_no_empty_values():
    """Guards the file that actually ships."""
    import json

    path = Path(__file__).resolve().parent.parent / "resources/i18n/de.json"
    if not path.exists():
        import pytest

        pytest.skip("no German catalogue in this checkout")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict) and data
    empty = [k for k, v in data.items() if not (isinstance(v, str) and v.strip())]
    assert empty == [], f"untranslated entries would render blank: {empty[:5]}"


def test_edge_every_supported_language_has_a_catalogue_or_is_english():
    """A language offered in the picker with no catalogue at all shows a
    fully English UI — acceptable as a stub, but it must be a deliberate
    empty file rather than an oversight."""
    base = Path(__file__).resolve().parent.parent / "resources/i18n"
    if not base.exists():
        import pytest

        pytest.skip("no catalogue directory in this checkout")
    for lang in SUPPORTED:
        if lang == DEFAULT_LANGUAGE:
            continue
        assert (base / f"{lang}.json").exists(), f"no catalogue file for {lang}"


# --------------------------------------------------------------------------
# The stored preference
# --------------------------------------------------------------------------


def test_happy_a_stored_language_round_trips(tmp_path):
    from core.i18n import store_language, stored_language

    path = tmp_path / "session.json"
    store_language("de", path)
    assert stored_language(path) == "de"


def test_happy_storing_a_language_keeps_the_rest_of_the_settings(tmp_path):
    """It shares session.json with the window's visual settings; a
    language change must not wipe them."""
    import json

    path = tmp_path / "session.json"
    path.write_text(json.dumps({"window": {"monochrome_icons": True}, "panes": [1]}))
    from core.i18n import store_language

    store_language("sv", path)
    data = json.loads(path.read_text())
    assert data["window"]["monochrome_icons"] is True
    assert data["panes"] == [1]
    assert data["window"]["language"] == "sv"


def test_sad_storing_a_language_keeps_the_settings_file_private(tmp_path):
    """session.json lists the profiles and remote paths of the open panes;
    the window writes it 0600 and a language change must not widen that."""
    import json
    import os
    import stat

    from core.i18n import store_language

    old = os.umask(0o022)
    try:
        path = tmp_path / "session.json"
        path.write_text(json.dumps({"splitter": {"children": [{"profile": "prod-db"}]}}))
        os.chmod(path, 0o600)
        store_language("de", path)
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        store_language("sv", tmp_path / "fresh.json")
        assert stat.S_IMODE((tmp_path / "fresh.json").stat().st_mode) == 0o600
    finally:
        os.umask(old)
    # The .lock files are the file locks of the session.json writers.
    assert sorted(p.name for p in tmp_path.iterdir()
                  if not p.name.endswith(".lock")) == ["fresh.json", "session.json"]


def test_sad_a_missing_settings_file_yields_no_preference(tmp_path):
    from core.i18n import stored_language

    assert stored_language(tmp_path / "nope.json") is None


def test_sad_a_corrupt_settings_file_yields_no_preference(tmp_path):
    """This runs before the window exists — an unreadable file must cost
    the preference, not the application."""
    from core.i18n import stored_language

    path = tmp_path / "session.json"
    path.write_text("{{{ not json")
    assert stored_language(path) is None


def test_edge_a_stored_value_for_an_unsupported_language_is_ignored(tmp_path):
    import json

    from core.i18n import stored_language

    path = tmp_path / "session.json"
    path.write_text(json.dumps({"window": {"language": "klingon"}}))
    assert stored_language(path) is None


def test_sad_a_stored_language_that_is_no_text_is_ignored_not_a_crash(tmp_path):
    # Found by tests/test_settings_matrix.py: a hand-edited "language": 5 (or
    # a list) raised AttributeError out of stored_language(), which main.py
    # calls before the window exists - axross did not start at all.
    import json

    from core.i18n import normalise_language, stored_language

    path = tmp_path / "session.json"
    for bad in (5, ["de"], {"de": 1}, True, 1.5):
        path.write_text(json.dumps({"window": {"language": bad}}))
        assert stored_language(path) is None, bad
        assert normalise_language(bad) is None, bad


# --------------------------------------------------------------------------
# IT terms stay English in every catalogue
# --------------------------------------------------------------------------

#: Terms of the trade a translation keeps as they are: the label on screen
#: must name the thing the way the tool, the docs and every conversation
#: about it name it ("Close Pane" is not "Fenster schließen" - a pane is
#: not a window). Matched case-insensitively, mnemonic "&" removed.
#: "Duplicate Finder" and "Disk Usage" were on this list; they are the names
#: of two windows, not IT terms a German user knows in English, and the
#: German menus showed them as the only English entries among German ones
#: (UX review round 9): "Duplikatsuche" and "Speicherbelegung" now.
KEEP_ENGLISH = (
    "Bookmark", "Connection Manager", "Config",
    "Extension", "FUSE", "Hardlink", "Hex", "Jobs", "Keyring", "Layout", "Mount",
    "Pane", "Panel", "Preset", "Preview", "Profile", "Recovery", "Session",
    "Shell", "Shortcuts", "Symlink", "Theme", "Tools", "Workspace",
    "XLink",
)


def _bare(text: str) -> str:
    return text.replace("&&", "\0").replace("&", "").replace("\0", "&").casefold()


#: A kept term whose German word shares its stem: "Profile" is German as
#: well, as "Profil" (ein Profil, die Profile, den Profilen, des Profils).
#: Keeping the English word broke the grammar ("ein Profile", "das aktive
#: LLM-Profile"); the German stem keeps the term recognisable.
KEPT_STEMS = {"Profile": "Profil"}


#: What Spanish and Polish keep: product names and what has no word of its own.
#: They translate "bookmark", "pane", "profile" and the rest into their own words.
KEEP_ENGLISH_ES_PL = ("FUSE", "Shell")


def kept_terms_missing(source: str, translation: str, terms=KEEP_ENGLISH) -> list[str]:
    """The *terms* (KEEP_ENGLISH) in *source* that *translation* lost."""
    import re

    src, dst = _bare(source), _bare(translation)
    return [term for term in terms
            if re.search(rf"\b{re.escape(term.casefold())}(?:s|es|'s)?\b", src)
            and KEPT_STEMS.get(term, term).casefold() not in dst]


def test_happy_a_kept_term_survives_translation():
    assert kept_terms_missing("&Close Pane", "Pane &schließen") == []
    assert kept_terms_missing("Unmount FUSE", "FUSE unmounten") == []


def test_happy_profile_may_be_the_german_profil():
    """German grammar: "ein Profil", "das aktive LLM-Profil", "des Profils"."""
    assert kept_terms_missing("Delete profile", "Profil löschen") == []
    assert kept_terms_missing("the active LLM profile", "das aktive LLM-Profil") == []
    assert kept_terms_missing("No saved profiles.", "Keine gespeicherten Profile.") == []
    assert kept_terms_missing("the profile's endpoint", "der Endpoint des Profils") == []


def test_sad_profile_translated_away_is_still_reported():
    assert kept_terms_missing("Delete profile", "Eintrag löschen") == ["Profile"]


def test_edge_no_german_text_says_ein_profile():
    """The English plural in a German sentence ("ein Profile", "je
    Profile", "aus Profile") was the grammar bug of review round 4."""
    import json
    import re

    path = Path(__file__).resolve().parent.parent / "resources/i18n/de.json"
    bad = {k: v for k, v in json.loads(path.read_text(encoding="utf-8")).items()
           if re.search(r"\b(ein|eines|einem|das|dem|des|dieses|diesem|kein|je|sein|"
                        r"seinem|aus|Neuer Tab aus|jedes)\s+(\S+-)?&?Profiles?\b", v)
           or re.search(r"[A-Za-z]-Profiles\b|\bProfiles\b", v)}
    assert bad == {}, "\n".join(f"{k!r} -> {v!r}" for k, v in bad.items())


def test_sad_a_translated_term_is_reported():
    assert kept_terms_missing("&Close Pane", "Fenster &schließen") == ["Pane"]
    assert kept_terms_missing("Th&eme", "&Farbschema") == ["Theme"]


def test_edge_mnemonics_and_case_do_not_count():
    assert kept_terms_missing("&Bookmark This Directory", "Verzeichnis als B&ookmark") == []
    assert kept_terms_missing("Save && Quit", "Speichern && beenden") == []
    # a term only matches at a word start: "Spanel" names no panel
    assert kept_terms_missing("Spanel", "Etwas") == []


def test_edge_a_term_matches_the_whole_word_not_a_longer_one():
    """"configure" and "mounting" are no Config and no Mount: matching only
    the word start forced "Config der MCP-Server bearbeiten" and "per
    Config eingetragen" where German says "einrichten" and "eingetragen"."""
    assert kept_terms_missing("Configure the MCP servers", "MCP-Server einrichten") == []
    assert kept_terms_missing("mounting a disk image", "das Einhängen eines Images") == []
    assert kept_terms_missing("Two Panes", "Zwei Fenster") == ["Pane"]  # the plural still counts
    assert kept_terms_missing("the Pane's path", "der Pfad des Fensters") == ["Pane"]


def test_sad_no_shipped_catalogue_translates_an_it_term():
    """Every catalogue that ships, not only German."""
    import json

    base = Path(__file__).resolve().parent.parent / "resources/i18n"
    if not base.exists():
        import pytest

        pytest.skip("no catalogue directory in this checkout")
    lost = {}
    for path in sorted(base.glob("*.json")):
        terms = KEEP_ENGLISH_ES_PL if path.stem in ("es", "pl") else KEEP_ENGLISH
        for source, translation in json.loads(path.read_text(encoding="utf-8")).items():
            if isinstance(translation, dict):
                translation = " ".join(translation.values())
            missing = kept_terms_missing(source, translation, terms)
            if missing:
                lost[f"{path.stem}: {source!r} -> {translation!r}"] = missing
    assert lost == {}, "\n".join(f"{k} lost {v}" for k, v in lost.items())


# --------------------------------------------------------------------------
# Singular and plural (tr_n)
# --------------------------------------------------------------------------


def test_happy_tr_n_picks_singular_or_plural(tmp_path):
    """Product review: "0 duplicate group(s) covering 0 file(s)"."""
    from core import i18n

    assert i18n.tr_n(1, "{n} file", "{n} files") == "1 file"
    assert i18n.tr_n(0, "{n} file", "{n} files") == "0 files"
    assert i18n.tr_n(2, "{n} file in {where}", "{n} files in {where}", where="x") == "2 files in x"


def test_happy_tr_n_translates_each_form(tmp_path, monkeypatch):
    from core import i18n

    path = _catalogue(tmp_path, "de", {"{n} file": "{n} Datei", "{n} files": "{n} Dateien"})
    monkeypatch.setattr(i18n, "_ACTIVE", i18n.Translator("de", path))
    assert i18n.tr_n(1, "{n} file", "{n} files") == "1 Datei"
    assert i18n.tr_n(5, "{n} file", "{n} files") == "5 Dateien"
