"""Fetch app dialog: a repository-id change offers "forget the pin", not "download anyway"."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from PyQt6.QtWidgets import QApplication  # noqa: E402

from core.fetch_app import releases, settings  # noqa: E402
from tests import fetch_app_fixtures as F  # noqa: E402
from ui import fetch_app_dialog as D  # noqa: E402

QAPP = QApplication.instance() or QApplication([])


@pytest.mark.parametrize("forget", [True, False])
def test_the_dialog_forgets_the_pin_of_a_changed_repository_only_when_asked(tmp_path, monkeypatch, forget):
    monkeypatch.setattr(settings, "CONFIG_DIR", tmp_path / "cfg")
    dialog = D.FetchAppDialog(opener=F.FakeOpener({}), cache_root=tmp_path / "cache")
    dialog.source.setCurrentIndex(D.SOURCE_RELEASES)
    dialog._project = releases.parse_project("github:owner/proj")
    settings.add_pin(dialog.settings, "github:owner/proj", "ab" * 32, 3)
    asked = []
    monkeypatch.setattr(D, "ask_forget_pin", lambda parent, text: asked.append(text) or forget)
    monkeypatch.setattr(dialog, "download", lambda **k: pytest.fail("no 'download anyway' for this error"))
    dialog._fail(releases.RepoIdChanged("changed", "cd" * 32, "ab" * 32))
    assert len(asked) == 1
    assert ("github:owner/proj" in settings.load().pins) is (not forget)
    dialog.close()
