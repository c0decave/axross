"""The Markdown reader's update controller stopped after a test (tests/conftest.py's
_markdown_update_checks_stopped)."""
from __future__ import annotations

import sys


def stop_markdown_update_checks() -> None:
    """The hourly timer of every started controller stopped, and its scheduler told the checks are off:
    the first check's single shot (5 s after start()) cannot be taken back - its tick then does nothing."""
    module = sys.modules.get("ui.markdown_update_ui")
    if module is None or not getattr(module, "_CONTROLLER", None):
        return
    try:
        from core import markdown_update as MU

        for controller in list(module._CONTROLLER):  # noqa: SLF001
            controller.timer.stop()
            controller.scheduler.environ = {MU.NO_CHECK_ENV: "1"}
    except RuntimeError:  # (deleted with the test's application objects)
        return
