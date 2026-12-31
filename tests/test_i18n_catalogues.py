"""The four shipped catalogues (de, en, es, pl): complete, consistent, informal.

* every key of de.json - and every literal ``tr()`` / ``tr_n()`` text in the
  code - has an entry in es.json and pl.json;
* the {placeholders} of a translation equal those of its key (and the
  ``&`` mnemonics, line breaks and edge whitespace);
* an entry identical to its English key is a name or a unit, listed in
  tests/data/i18n_identical_<lang>.json - never a forgotten translation;
* Polish ``tr_n`` entries carry the four CLDR forms; de, en, es the pair;
* the form of address is informal (du / ty / tu).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from core import i18n  # noqa: E402
from i18n_scan import scan_source  # noqa: E402

CATALOGUES = ROOT / "resources" / "i18n"
DATA = Path(__file__).resolve().parent / "data"
LANGS = ("de", "es", "pl")

_PLACEHOLDER = re.compile(r"\{[^{}]*\}|%[sdif]|%\(\w+\)\w")


def _load(lang: str) -> dict:
    return json.loads((CATALOGUES / f"{lang}.json").read_text(encoding="utf-8"))


def _mnemonics(text: str) -> int:
    return text.replace("&&", "").replace(" & ", "").count("&")


def _forms(value) -> list[str]:
    return [value] if isinstance(value, str) else list(value.values())


@pytest.fixture(scope="module")
def source():
    return scan_source(ROOT)


@pytest.fixture(scope="module", params=LANGS)
def lang(request):
    return request.param


@pytest.fixture(scope="module")
def catalogues():
    return {code: _load(code) for code in LANGS}


def test_happy_the_four_languages_are_offered_and_the_empty_ones_are_not():
    assert list(i18n.available_languages()) == ["de", "en", "es", "pl"]
    for code in ("fr", "sv", "nb"):
        assert _load(code) == {}  # left alone, empty, not offered


def test_happy_es_and_pl_have_exactly_the_keys_of_de(catalogues):
    keys = set(catalogues["de"])
    for code in ("es", "pl"):
        have = set(catalogues[code])
        assert sorted(keys - have)[:5] == [], f"{code}: {len(keys - have)} keys missing"
        assert sorted(have - keys)[:5] == [], f"{code}: {len(have - keys)} extra keys"


def test_happy_every_tr_call_site_text_has_an_entry(source, catalogues, lang):
    used, _pairs = source
    missing = sorted(k for k in used if k not in catalogues[lang])
    assert missing == [], f"{lang}: {len(missing)} call-site texts missing, e.g. {missing[:3]}"


def test_happy_no_empty_value_and_only_known_plural_forms(catalogues, lang):
    for key, value in catalogues[lang].items():
        if isinstance(value, dict):
            assert set(value) <= set(i18n.PLURAL_FORMS), key
        for form in _forms(value):
            assert isinstance(form, str) and form.strip(), f"{lang}: empty value for {key!r}"


def test_happy_placeholders_survive_exactly(catalogues, lang):
    bad = []
    for key, value in catalogues[lang].items():
        want = sorted(_PLACEHOLDER.findall(key))
        for form in _forms(value):
            if sorted(_PLACEHOLDER.findall(form)) != want:
                bad.append(key)
                break
    assert bad == [], f"{lang}: placeholders differ in {len(bad)} entries, e.g. {bad[:3]}"


def test_sad_the_placeholder_check_catches_a_difference():
    assert sorted(_PLACEHOLDER.findall("{n} files")) != sorted(_PLACEHOLDER.findall("{m} Dateien"))
    assert sorted(_PLACEHOLDER.findall("{n:,} bytes")) == sorted(_PLACEHOLDER.findall("{n:,} Bytes"))


def test_happy_mnemonics_newlines_and_edge_whitespace_survive(catalogues, lang):
    bad = []
    for key, value in catalogues[lang].items():
        for form in _forms(value):
            if (_mnemonics(key) != _mnemonics(form) or key.count("\n") != form.count("\n")
                    or key[:1].isspace() != form[:1].isspace()
                    or key[-1:].isspace() != form[-1:].isspace()):
                bad.append(key)
                break
    assert bad == [], f"{lang}: {len(bad)} entries lose a mnemonic, line break or space: {bad[:3]}"


def test_happy_identical_entries_are_listed_names(catalogues, lang):
    allow = set(json.loads((DATA / f"i18n_identical_{lang}.json").read_text(encoding="utf-8")))
    same = {k for k, v in catalogues[lang].items() if v == k}
    assert sorted(same - allow)[:5] == [], \
        f"{lang}: left untranslated: {sorted(same - allow)[:5]}"
    assert sorted(allow - same)[:5] == [], "the allow list names entries that differ"


def test_happy_every_tr_n_key_has_the_right_forms(source, catalogues):
    _used, pairs = source
    assert len(pairs) > 200
    for one, many in sorted(pairs):
        entry = catalogues["pl"][one]
        assert isinstance(entry, dict) and set(entry) == {"one", "few", "many", "other"}, one
        if many != one:  # (a few texts are their own plural: the dict serves both)
            assert isinstance(catalogues["pl"][many], str), many
        for code in ("de", "es"):
            assert isinstance(catalogues[code][one], str) and isinstance(catalogues[code][many], str)


def test_happy_polish_forms_read_right_in_use():
    i18n.install("pl")
    try:
        key = ("{n} file", "{n} files")
        words = {n: i18n.tr_n(n, *key) for n in (0, 1, 2, 4, 5, 12, 14, 22, 25, 112, 1.5)}
    finally:
        i18n.install(i18n.DEFAULT_LANGUAGE)
    if "{n} file" not in _load("pl"):
        pytest.skip("the shipped Polish catalogue has no '{n} file'")
    assert words[1].endswith("plik") and words[2].endswith("pliki") and words[4].endswith("pliki")
    assert words[0].endswith("plików") and words[5].endswith("plików") and words[12].endswith("plików")
    assert words[22].endswith("pliki") and words[25].endswith("plików") and words[112].endswith("plików")


# --------------------------------------------------------------------------
# The plural rule (CLDR) and the catalogue format
# --------------------------------------------------------------------------


@pytest.mark.parametrize("n, form", [
    (1, "one"), (0, "many"), (2, "few"), (3, "few"), (4, "few"), (5, "many"), (11, "many"),
    (12, "many"), (13, "many"), (14, "many"), (15, "many"), (21, "many"), (22, "few"),
    (24, "few"), (25, "many"), (31, "many"), (32, "few"), (100, "many"), (101, "many"),
    (102, "few"), (112, "many"), (1000, "many"), (1.5, "other"), (2.5, "other"), (2.0, "few"),
])
def test_happy_polish_follows_the_cldr_rules(n, form):
    assert i18n.plural_form("pl", n) == form


@pytest.mark.parametrize("lang_code", ["de", "en", "es"])
def test_happy_the_other_languages_know_one_and_other(lang_code):
    assert i18n.plural_form(lang_code, 1) == "one"
    for n in (0, 2, 5, 21, 100):
        assert i18n.plural_form(lang_code, n) == "other"


def test_happy_a_dict_of_forms_in_a_catalogue_is_used(tmp_path):
    (tmp_path / "pl.json").write_text(json.dumps({
        "{n} item": {"one": "{n} rzecz", "few": "{n} rzeczy", "many": "{n} rzeczy-m",
                     "other": "{n} rzeczy-o"},
        "{n} items": "{n} rzeczy-m",
    }), encoding="utf-8")
    i18n.install("pl", tmp_path)
    try:
        assert i18n.tr_n(1, "{n} item", "{n} items") == "1 rzecz"
        assert i18n.tr_n(3, "{n} item", "{n} items") == "3 rzeczy"
        assert i18n.tr_n(7, "{n} item", "{n} items") == "7 rzeczy-m"
        assert i18n.tr_n(2.5, "{n} item", "{n} items") == "2.5 rzeczy-o"
        # the plural key on its own is a plain string, as before
        assert i18n.tr("{n} items") == "{n} rzeczy-m"
    finally:
        i18n.install(i18n.DEFAULT_LANGUAGE)


def test_edge_the_old_pair_format_still_works(tmp_path):
    (tmp_path / "de.json").write_text(json.dumps({
        "{n} item": "{n} Eintrag", "{n} items": "{n} Einträge"}), encoding="utf-8")
    i18n.install("de", tmp_path)
    try:
        assert i18n.tr_n(1, "{n} item", "{n} items") == "1 Eintrag"
        assert i18n.tr_n(0, "{n} item", "{n} items") == "0 Einträge"
    finally:
        i18n.install(i18n.DEFAULT_LANGUAGE)


def test_sad_a_broken_forms_dict_falls_back_to_the_source_text(tmp_path):
    (tmp_path / "pl.json").write_text(json.dumps({"{n} item": {"one": "", "few": 3}}),
                                      encoding="utf-8")
    i18n.install("pl", tmp_path)
    try:
        assert i18n.tr_n(3, "{n} item", "{n} items") == "3 items"
    finally:
        i18n.install(i18n.DEFAULT_LANGUAGE)


# --------------------------------------------------------------------------
# The form of address: always informal
# --------------------------------------------------------------------------

#: German "Ihr..." that means "its / their" (about a noun), not "your".
_IHR_ITS = ("Ihr Profil", "Ihre Spalten", "Ihre Zeilen", "Ihr Rollback-Journal", "Ihr {n} Bookmark",
            "Ihre {n} Bookmarks", "Ihre Verbindung", "Ihr seid")


def test_happy_german_is_informal_du(catalogues):
    bad = []
    for key, value in catalogues["de"].items():
        for form in _forms(value):
            polite = re.search(r"\b[a-zäöüß]+(en|ern|eln) Sie\b", form) or re.search(
                r"\b(Haben|Möchten|Wollen|Können|Müssen|Dürfen|Sind|Werden) Sie\b", form)
            ihr = re.search(r"\bIhr(e|en|em|er|es|nen)?\b", form)
            if ihr and not any(its in form for its in _IHR_ITS):
                polite = True
            if re.search(r"\bIhnen\b", form):
                polite = True
            if polite:
                bad.append(form[:90])
    assert bad == [], bad[:5]


def test_happy_polish_is_informal_ty(catalogues):
    formal = re.compile(r"\b(Pan|Pani|Pana|Panu|Panią|Państwo|Państwa|Państwu)\b")
    bad = [f for v in catalogues["pl"].values() for f in _forms(v) if formal.search(f)]
    assert bad == [], bad[:5]


def test_happy_spanish_is_informal_tu(catalogues):
    bad = [f for v in catalogues["es"].values() for f in _forms(v)
           if re.search(r"\busted(es)?\b", f, re.I)]
    assert bad == [], bad[:5]


def test_happy_spanish_questions_open_with_an_inverted_mark(catalogues):
    bad = [f for v in catalogues["es"].values() for f in _forms(v)
           if f.rstrip().endswith("?") and "¿" not in f and len(f.split()) > 2]
    assert bad == [], bad[:5]


def test_happy_polish_quotes_are_the_low_high_pair(catalogues):
    """Polish quotes are „…” (U+201E ... U+201D): no English opening quote."""
    bad = [f for v in catalogues["pl"].values() for f in _forms(v)
           if "\u201c" in f or "\u00ab" in f]
    assert bad == [], bad[:5]


def test_happy_polish_fractions_take_the_genitive_singular(catalogues):
    pl = catalogues["pl"]
    assert pl["{n} file"]["other"] == "{n} pliku" and pl["{n} file"]["many"] == "{n} plików"
    assert pl["{n} item"]["other"] == "{n} elementu"
    assert pl["{n} folder"]["other"] == "{n} folderu"
    same = [k for k, v in pl.items() if isinstance(v, dict) and v["other"] == v["many"]]
    assert len(same) < 50, len(same)  # only where genitive singular and plural coincide, or no noun
    i18n.install("pl")
    try:
        assert i18n.tr_n(1.5, "{n} file", "{n} files") == "1.5 pliku"
    finally:
        i18n.install(i18n.DEFAULT_LANGUAGE)


def test_happy_the_polish_other_form_is_derived_by_the_script():
    import subprocess

    done = subprocess.run([sys.executable, str(ROOT / "scripts" / "i18n_pl_other.py"), "--check"])
    assert done.returncode == 0, "run scripts/i18n_pl_other.py"


def test_sad_no_tr_call_takes_an_fstring():
    """An f-string as the key can never match a catalogue entry."""
    from i18n_scan import scan_dynamic

    fstrings, others = scan_dynamic(ROOT)
    assert fstrings == [], f"tr(f\"...\") at {fstrings}"
    assert len(others) < 600  # calls with a name / call as text: not scannable, listed by scripts/i18n_scan.py


def test_happy_cli_messages_follow_the_language():
    import argparse

    import main as M

    args = argparse.Namespace(script="x.py", paths=["a"], profile=None, connection_manager=None,
                              mcp_server=False, mcp_http=None, mcp_list_tools=False, fetch_cli=False)
    text = {}
    for code in ("en", "de", "es", "pl"):
        i18n.install(code)
        try:
            text[code] = M.command_line_targets_problem(args, environ={})
        finally:
            i18n.install(i18n.DEFAULT_LANGUAGE)
    assert text["en"].startswith("--script runs a script")
    assert text["de"].startswith("--script führt") and text["es"].startswith("--script ejecuta")
    assert text["pl"].startswith("--script uruchamia")
    assert len(set(text.values())) == 4
