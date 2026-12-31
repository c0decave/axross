"""Set the Polish "other" (fraction) form of every plural entry to the genitive singular.

"1,5 pliku", "2,5 minuty": CLDR's "other" for Polish is used for fractions, which
take the genitive singular. Derived from the "many" form (genitive plural) by a
noun table; idempotent. ``python scripts/i18n_pl_other.py [--check]``.
"""
import json
import re
import sys
from pathlib import Path

PATH = Path(__file__).resolve().parent.parent / "resources" / "i18n" / "pl.json"
# genitive plural -> (genitive singular, gender m/f/n)
NOUNS = {
    "plików": ("pliku", "m"), "elementów": ("elementu", "m"), "wpisów": ("wpisu", "m"), "wierszy": ("wiersza", "m"),
    "folderów": ("folderu", "m"), "profili": ("profilu", "m"), "duplikatów": ("duplikatu", "m"), "dokumentów": ("dokumentu", "m"), "hostów": ("hosta", "m"),
    "transferów": ("transferu", "m"), "obrazów": ("obrazu", "m"), "wyników": ("wyniku", "m"), "skanów": ("skanu", "m"),
    "bajtów": ("bajtu", "m"), "dysków": ("dysku", "m"), "kroków": ("kroku", "m"), "znaków": ("znaku", "m"),
    "odbiorców": ("odbiorcy", "m"), "telefonów": ("telefonu", "m"), "załączników": ("załącznika", "m"),
    "serwerów": ("serwera", "m"), "shelli": ("shella", "m"), "konfliktów": ("konfliktu", "m"), "parametrów": ("parametru", "m"),
    "modeli": ("modelu", "m"), "grup": ("grupy", "f"), "instrukcji": ("instrukcji", "f"), "zmian": ("zmiany", "f"),
    "pól": ("pola", "n"), "dowiązań": ("dowiązania", "n"), "wiadomości": ("wiadomości", "f"), "kopii": ("kopii", "f"),
    "wersji": ("wersji", "f"), "rozmów": ("rozmowy", "f"), "połączeń": ("połączenia", "n"), "ostrzeżeń": ("ostrzeżenia", "n"),
    "trafień": ("trafienia", "n"), "wywołań": ("wywołania", "n"), "sesji": ("sesji", "f"), "źródeł": ("źródła", "n"),
    "nazw": ("nazwy", "f"), "tabel": ("tabeli", "f"), "części": ("części", "f"), "ustaleń": ("ustalenia", "n"),
    "aplikacji": ("aplikacji", "f"), "kart": ("karty", "f"), "gniazd": ("gniazda", "n"), "zakładek": ("zakładki", "f"),
    "zadań": ("zadania", "n"), "dni": ("dnia", "m"), "kolumn": ("kolumny", "f"), "ścieżek": ("ścieżki", "f"),
}
ADJ = ["oczekujących", "zaznaczonych", "ukrytych", "nowych", "zduplikowanych", "kolejnych", "identycznych",
       "niebezpiecznych", "czystych", "innych", "pasujących", "zapisanych", "nieprzeczytanych", "zaindeksowanych"]
OTHER = {"wierszach": "wierszu", "grupach": "grupie", "dowiązaniami": "dowiązaniem", "folderami": "folderem",
         "razy": "raza"}


#: Forms with an adjective alone (the noun is understood).
EXTRA = {"{count} nieprzeczytanych": "{count} nieprzeczytanej", "{n} z nich ukrytych": "{n} z nich ukrytego",
         "({n} ukrytych)": "({n} ukrytego)"}


def singular(text: str) -> str:
    if text in EXTRA:
        return EXTRA[text]
    def adj_noun(m):
        adj, noun = m.group(1), m.group(2)
        gen = NOUNS[noun][1]
        base = adj[:-2]  # strip "ch"
        return f"{base[:-1]}{'ej' if gen == 'f' else 'ego'} {NOUNS[noun][0]}"

    nouns = "|".join(map(re.escape, NOUNS))
    out = re.sub(rf"\b({'|'.join(ADJ)}) ({nouns})\b", adj_noun, text)
    out = re.sub(rf"\b({nouns})\b", lambda m: NOUNS[m.group(1)][0], out)
    return re.sub(rf"\b({'|'.join(OTHER)})\b", lambda m: OTHER[m.group(1)], out)


def convert(data: dict) -> int:
    changed = 0
    for value in data.values():
        if isinstance(value, dict):
            new = singular(value["many"])
            if value["other"] != new:
                value["other"] = new
                changed += 1
    return changed


if __name__ == "__main__":
    data = json.loads(PATH.read_text(encoding="utf-8"))
    n = convert(data)
    if "--check" in sys.argv:
        sys.exit(1 if n else 0)
    PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(n, "entries changed")
