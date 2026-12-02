"""The handbook (en, de, es) explains agent profiles - and holds what it
says to the code: every preset with its categories as the code has them,
the menu entries as they are on screen, the settings keys."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import agent_profiles as AP  # noqa: E402
from tests.doc_labels import on_screen  # noqa: E402

HEADINGS = {"USAGE.md": "**Agent profiles**", "USAGE_de.md": "**Agent-Profile**",
            "USAGE_es.md": "**perfiles de agente**"}


def _section(name: str) -> str:
    text = (ROOT / "docs" / name).read_text(encoding="utf-8")
    start = text.index(HEADINGS[name])
    end = text.index("**Sandboxes**", start)
    return text[start:end]


@pytest.mark.parametrize("name", HEADINGS)
def test_happy_every_preset_is_in_the_table_with_its_categories(name):
    section = _section(name)
    # The German guide names a preset as the German window shows it
    # (ui.agent_profile_dialog.profile_label, review round 6).
    german = (json.loads((ROOT / "resources/i18n/de.json").read_text(encoding="utf-8"))
              if name.endswith("_de.md") else {})
    for preset in AP.presets():
        shown = german.get(preset.name, preset.name)
        row = next((line for line in section.splitlines()
                    if line.startswith(f"| {shown} |")), None)
        assert row is not None, shown
        for category in preset.mcp_categories:
            assert f"*{category}*" in row, (preset.name, category)
        for server in preset.mcp_servers:
            assert f"*{server}*" in row, (preset.name, server)


def _path(name: str, *labels: str) -> str:
    """A menu path as the guide's reader sees it: German labels joined by
    "→" in the German guide (it wrote the English "Tools > New Agent Tab
    from Profile" for a menu that reads "Tools → Neuer Agent-Tab aus
    Profile"), the English ones joined by ">" elsewhere."""
    if name.endswith("_de.md"):
        german = json.loads((ROOT / "resources/i18n/de.json").read_text(encoding="utf-8"))
        def de(label: str) -> str:
            bare = label.strip("*")
            return label.replace(bare, german.get(bare, bare)).replace("&", "")

        return " → ".join(de(label) for label in labels)
    # The English guide joins menu paths with "→" too (UX review round 7).
    sep = " → " if name == "USAGE.md" else " > "
    return sep.join(label.replace("&", "") for label in labels)


@pytest.mark.parametrize("name", HEADINGS)
def test_happy_the_menu_entries_and_the_store_are_named_as_on_screen(name):
    section = " ".join(_section(name).split())  # a phrase may wrap
    for needle in (on_screen(name, "New Tab from Profile"), on_screen(name, "Apply Profile…"),
                   on_screen(name, "Edit Agent Profiles…"),
                   on_screen(name, "Install from Catalog…"),
                   # Tools ▸ Agent ▸ since Tools has submenus (UX audit of 2026-11-26)
                   _path(name, "Tools", "&Agent", "New Agent Tab from &Profile"),
                   _path(name, "Agent Settings", "**Profiles**"),
                   "(Preset)" if name.endswith("_de.md") else "(preset)",
                   on_screen(name, "*Copy*"),
                   "~/.config/axross/agent/settings.json", "`agent_profiles`",
                   "`agent_profile`", _path(name, "Agent Settings", "Access"),
                   on_screen(name, "*Category*")):
        assert needle in section, needle


@pytest.mark.parametrize("name", HEADINGS)
def test_sad_no_preset_or_category_is_named_that_the_code_does_not_have(name):
    section = _section(name)
    german = (json.loads((ROOT / "resources/i18n/de.json").read_text(encoding="utf-8"))
              if name.endswith("_de.md") else {})
    names = {german.get(p.name, p.name) for p in AP.presets()}
    rows = [line.split("|")[1].strip() for line in section.splitlines()
            if line.startswith("| ") and not line.startswith("| Preset")]
    assert set(rows) == names
    for word in section.split("*"):
        if word.startswith("Security: "):
            assert word in AP.HUB_CATEGORIES, word


def test_edge_the_german_handbook_keeps_the_it_terms():
    section = _section("USAGE_de.md")
    # "Katalog" is what the German window says (Aus dem Katalog
    # installieren…): the handbook names the labels as shown.
    for term in ("Preset", "Settings", "Sandbox", "Tool-Gruppen", "Mode"):
        assert term in section, term
    for german in ("Voreinstellung", "Vorlage", "Werkzeug"):
        assert german not in section, german
