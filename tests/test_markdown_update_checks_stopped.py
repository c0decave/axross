"""A test that starts the Markdown reader's update checks (ui.markdown_app.build) leaves none behind: the
first check fired 5 s later in another test, with the environment set back, and where the network reaches
GitHub it left "axross-markdown 0.17.5 is available (this is 0.15.186)" up there (distro-native CI, run
47069218656: test_settings_matrix_network_llm, test_search_review_pane)."""
from __future__ import annotations

import pytest

pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")


def test_sad_a_started_controller_checks_nothing_after_its_test(monkeypatch):
    from tests.markdown_update_guard import stop_markdown_update_checks
    from core import markdown_update as MU
    from tests import test_markdown_update as TU
    from ui import markdown_update_ui as UI

    TU._app()
    monkeypatch.setenv(MU.NO_CHECK_ENV, "1")
    controller = UI.controller()
    started = []
    monkeypatch.setattr(controller.scheduler, "start", started.append)
    monkeypatch.setattr(controller.scheduler, "get_mode", lambda: "notify")
    monkeypatch.setattr(controller.scheduler, "get_last", lambda: None)
    controller.start()
    stop_markdown_update_checks()  # (what the autouse fixture does after every test)
    monkeypatch.delenv(MU.NO_CHECK_ENV)  # (the test's environment set back)
    assert not controller.timer.isActive()
    assert controller.scheduler.tick() is False and started == []
