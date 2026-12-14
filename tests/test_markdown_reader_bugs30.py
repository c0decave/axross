"""The thirtieth review of the Markdown reader as a program of its own.

* The log on the terminal: ``--verbose`` and ``--debug`` printed every line
  twice (logging.basicConfig's handler beside core.log_config's), and the
  plain one wrote a file's name with its control characters as they were.
* An exception that escaped was shown by a message box that guessed its
  text's format: one that read as rich text was rendered.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys

import pytest

#: How long a start test may take on a busy host (a wait, not a budget).
START_SECONDS = 120.0


def _start(tmp_path, *options: str) -> subprocess.CompletedProcess:
    page = tmp_path / "page.md"
    page.write_text("# A page\n", encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {name: value for name, value in os.environ.items() if not name.startswith(("AXROSS_", "XDG_"))}
    env.update(HOME=str(home), QT_QPA_PLATFORM="offscreen", AXROSS_SMOKE_MS="300",
               AXROSS_MARKDOWN_NO_UPDATE_CHECK="1", PYTHONPATH=os.pathsep.join(p for p in sys.path if p))
    return subprocess.run([sys.executable, "-m", "ui.markdown_app", *options, str(page)], env=env,
                          capture_output=True, text=True, timeout=START_SECONDS, check=False)


def test_bug_verbose_prints_a_log_line_once(tmp_path):
    pytest.importorskip("PyQt6.QtWidgets")
    done = _start(tmp_path, "--verbose")
    assert done.returncode == 0, done.stderr[-2000:]
    lines = [line for line in done.stderr.splitlines() if "Logging: overall" in line]
    assert len(lines) == 1, done.stderr[-2000:]
    log = tmp_path / "home" / ".local" / "state" / "axross-markdown" / "logs" / "axross-markdown.log"
    assert "Logging: overall" in log.read_text(encoding="utf-8")


def test_happy_without_verbose_an_error_still_reaches_standard_error(tmp_path, capsys):
    pytest.importorskip("PyQt6.QtWidgets")
    from core import log_config
    from ui import standalone_app

    root = logging.getLogger()
    level = root.level
    try:
        log_config.configure(tmp_path / "logs" / "tool.log")
        handler = standalone_app.log_on_stderr()
        assert handler is not None and handler in root.handlers
        logging.getLogger("ui.markdown_app").error("Cannot open %s", "a\x1b]52;c;aGk=\x07b\rc.md")
        said = capsys.readouterr().err
        assert "Cannot open a\\x1b]52;c;aGk=\\x07b\\x0dc.md" in said
        assert "\x1b" not in said and "\x07" not in said and "\r" not in said
        # (and once the terminal has the log - --verbose -, this handler is none: no line twice)
        log_config.configure(tmp_path / "logs" / "tool.log", verbose=True)
        assert standalone_app.log_on_stderr() is None
        assert handler not in root.handlers
        assert log_config.terminal_handler() is not None
    finally:
        for old in list(standalone_app._STDERR_LOG):
            root.removeHandler(old)
        standalone_app._STDERR_LOG.clear()
        log_config.teardown()
        root.setLevel(level)


def test_edge_no_standard_error_no_handler(monkeypatch):
    pytest.importorskip("PyQt6.QtWidgets")
    from ui import standalone_app

    root = logging.getLogger()
    before = list(root.handlers)
    monkeypatch.setattr(sys, "stderr", None)  # (a windowed program on Windows)
    assert standalone_app.log_on_stderr() is None
    assert root.handlers == before


def test_bug_an_escaped_exception_is_shown_as_written(monkeypatch):
    QtWidgets = pytest.importorskip("PyQt6.QtWidgets")
    from PyQt6.QtCore import Qt

    from ui import standalone_app

    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    shown = []
    monkeypatch.setattr(QtWidgets.QMessageBox, "critical",
                        staticmethod(lambda parent, title, text: shown.append(text)))
    hook = sys.excepthook
    try:
        standalone_app.install_excepthook("Tool")
        error = ValueError('<img src="/dev/zero"><a href="https://example.org">Click</a> ' + "x" * 5000)
        sys.excepthook(ValueError, error, None)
    finally:
        sys.excepthook = hook
    assert app is not None and len(shown) == 1
    text = shown[0]
    assert "<img" not in text and "<a " not in text and "&lt;img" in text
    assert len(text) < 3000
    assert Qt.mightBeRichText(text)  # (a rich-text block that holds the escaped text: nothing guessed)
