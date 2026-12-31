"""The question, the log window and the three checks behind them (GUI), with fakes only."""
from __future__ import annotations

import threading

import pytest
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QDialog, QLineEdit, QMainWindow, QPushButton, QVBoxLayout

from core import background_app
from core import background_net as BN
from core import open_limits as OL
from core import self_update as SU
from ui import background_net_ui as UI


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def _settings(tmp_path, monkeypatch):
    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    monkeypatch.delenv(SU.NO_CHECK_ENV, raising=False)
    monkeypatch.setattr(SU, "packaged_by_distribution", lambda marker=None: False)
    background_app.reset()


def cards(window):
    return [c for c in window.findChildren(UI.Card) if c.isVisibleTo(window)]


def until(app, what, seconds=10.0):
    import time

    end = time.monotonic() + seconds
    while not what():
        assert time.monotonic() < end
        app.processEvents()
        time.sleep(0.01)


@pytest.fixture
def window(app):
    w = QMainWindow()
    edit = QLineEdit()
    w.setCentralWidget(edit)
    w.resize(900, 600)
    w.show()
    w.activateWindow()
    edit.setFocus()
    app.processEvents()
    yield w
    w.close()
    w.deleteLater()


def gate():
    g = background_app.gate()
    g.set_asker(UI.ask)
    return g


def test_the_card_asks_without_taking_focus_or_blocking(app, window):
    ran = []
    before = QApplication.focusWidget()
    gate().request("update_check", lambda: ran.append(1), window=window)
    app.processEvents()
    assert ran == [] and len(cards(window)) == 1
    assert QApplication.focusWidget() is before
    assert QApplication.activeModalWidget() is None
    card = cards(window)[0]
    assert "api.github.com" in " ".join(label.text() for label in card.findChildren(type(card._label(""))))
    assert window.rect().contains(card.geometry())


@pytest.mark.parametrize("button,ran_want,policy", [
    (BN.ALWAYS, [1], BN.ALLOW), (BN.ONCE, [1], BN.ASK), (BN.NO, [], BN.ASK)])
def test_the_three_buttons(app, window, button, ran_want, policy):
    ran = []
    g = gate()
    g.request("update_check", lambda: ran.append(1), window=window)
    QTest.mouseClick(cards(window)[0].buttons[button], Qt.MouseButton.LeftButton)
    app.processEvents()
    assert ran == ran_want and g.policy("update_check") == policy and cards(window) == []


def test_the_corner_button_and_closing_the_window_mean_no(app):
    for how in ("corner", "window", "escape"):
        background_app.reset()
        g = gate()
        dialog = QDialog()
        QVBoxLayout(dialog)
        dialog.show()
        ran, refused = [], []
        g.request("companion_check", lambda: ran.append(1), window=dialog, on_refused=lambda: refused.append(1))
        if how == "corner":
            cards(dialog)[0].findChild(type(dialog).__mro__[0] and __import__(
                "PyQt6.QtWidgets", fromlist=["QToolButton"]).QToolButton).click()
        elif how == "window":
            dialog.close()
        else:
            QTest.keyClick(dialog, Qt.Key.Key_Escape)
        app.processEvents()
        assert ran == [] and refused == [1], how
        dialog.deleteLater()


def test_enter_in_a_dialog_answers_nothing(app):
    dialog = QDialog()
    box = QVBoxLayout(dialog)
    edit = QLineEdit()
    box.addWidget(edit)
    dialog.show()
    edit.setFocus()
    ran = []
    g = gate()
    g.request("update_check", lambda: ran.append(1), window=dialog)
    QTest.keyClick(edit, Qt.Key.Key_Return)
    app.processEvents()
    assert ran == [] and len(cards(dialog)) == 1
    dialog.close()
    dialog.deleteLater()


def test_one_card_at_a_time(app, window):
    g = gate()
    ran = []
    g.request("update_check", lambda: ran.append("u"), window=window)
    g.request("companion_check", lambda: ran.append("c"), window=window)
    app.processEvents()
    assert [c.pid for c in cards(window)] == ["update_check"]
    cards(window)[0].buttons[BN.ONCE].click()
    app.processEvents()
    assert [c.pid for c in cards(window)] == ["companion_check"]


def test_without_a_window_on_screen_nothing_is_asked(app):
    for top in QApplication.topLevelWidgets():
        top.hide()
    ran = []
    gate().request("update_check", lambda: ran.append(1))
    assert ran == []
    assert background_app.gate().log.entries()[-1]["result"] == "refused: no window to ask in"


def test_the_log_window_lists_and_changes(app, window):
    g = gate()
    g.log.add("reconnect", "server.example", 22, "ok", 0)
    g.log.add("update_check", "api.github.com", 443, "failed: URLError")
    dialog = UI.LogDialog(g, window)
    assert dialog.table.rowCount() == 2
    assert dialog.table.item(0, 2).text() == "api.github.com:443"
    combo = dialog.combos["update_check"]
    assert combo.currentData() == BN.ASK
    combo.setCurrentIndex(combo.findData(BN.NEVER))
    combo.activated.emit(combo.currentIndex())
    assert g.policy("update_check") == BN.NEVER and OL.read_setting("update_check_at_start") is False
    assert SU.check_at_start() is False
    dialog.clear_button.click()
    assert dialog.table.rowCount() == 0 and g.log.entries() == []
    dialog.deleteLater()


# -- the old switch ------------------------------------------------------------------------


@pytest.mark.parametrize("old,update,companion", [
    (None, BN.ASK, BN.ASK), (False, BN.NEVER, BN.NEVER), (True, BN.ALLOW, BN.ASK)])
def test_what_an_existing_installation_chose(old, update, companion):
    if old is not None:
        OL.write_setting("update_check_at_start", old)
    g = background_app.gate()
    assert (g.policy("update_check"), g.policy("companion_check")) == (update, companion)


def test_always_for_the_update_check_does_not_allow_the_others():
    g = background_app.gate()
    g.set_policy("update_check", BN.ALLOW)
    assert g.policy("companion_check") == BN.ASK and g.policy("packs_check") == BN.ASK


# -- the check at start --------------------------------------------------------------------


class Opener:
    """A stand-in for GitHub: every request noted, none sent."""

    def __init__(self):
        self.asked = []

    def open(self, request, timeout=None):
        import urllib.error

        self.asked.append(request.full_url)
        raise urllib.error.URLError("fake")


@pytest.fixture
def controller(app, window):
    from ui.update_ui import UpdateController

    opener = Opener()
    background_app.gate().set_asker(UI.ask)
    c = UpdateController(window)
    c.opener_factory = lambda: opener
    yield c, opener, window
    until(app, lambda: not c._check_job.running)


def test_the_start_check_waits_for_the_answer(app, controller):
    c, opener, window = controller
    assert c.start_check() is False
    app.processEvents()
    assert opener.asked == [] and [card.pid for card in cards(window)] == ["update_check"]
    cards(window)[0].buttons[BN.ONCE].click()
    until(app, lambda: opener.asked and not c._check_job.running)
    entry = background_app.gate().log.entries()[-1]
    assert (entry["purpose"], entry["host"], entry["result"]) == ("update_check", "api.github.com",
                                                                  "failed: UpdateError")


def test_no_at_start_sends_nothing(app, controller):
    c, opener, window = controller
    c.start_check()
    cards(window)[0].buttons[BN.NO].click()
    app.processEvents()
    assert opener.asked == [] and not c._check_job.running


def test_allowed_starts_at_once_and_a_click_is_not_logged(app, controller):
    c, opener, window = controller
    background_app.gate().set_policy("update_check", BN.ALLOW)
    assert c.start_check() is True
    until(app, lambda: not c._check_job.running)
    assert len(opener.asked) == 1 and len(background_app.gate().log.entries()) == 1
    assert c.check_now() is True
    until(app, lambda: not c._check_job.running)
    assert len(opener.asked) == 2 and len(background_app.gate().log.entries()) == 1


def test_a_click_is_never_asked_about(app, controller):
    c, opener, window = controller
    background_app.gate().set_policy("update_check", BN.NEVER)
    assert c.check_now() is True
    until(app, lambda: not c._check_job.running)
    assert opener.asked and cards(window) == []


@pytest.mark.parametrize("environ", [True, False])
def test_what_forbids_stays_stronger_than_allow(app, controller, monkeypatch, environ):
    c, opener, window = controller
    background_app.gate().set_policy("update_check", BN.ALLOW)
    if environ:
        monkeypatch.setenv(SU.NO_CHECK_ENV, "1")
    else:
        monkeypatch.setattr("core.security_mode.is_paranoid", lambda: True)
    assert c.start_check() is False
    assert opener.asked == [] and cards(window) == []
    assert background_app.gate().log.entries()[-1]["result"].startswith("refused: ")


# -- the packs of a one-file program -------------------------------------------------------


def test_the_features_window_asks_before_the_packs_check(app, monkeypatch):
    from core import packs as P
    from ui.features_dialog import FeaturesDialog

    asked = []
    done = threading.Event()

    def check(version, **_opts):
        asked.append(version)
        done.set()
        return None, []

    monkeypatch.setattr(P, "check_reissued", check)
    background_app.gate().set_asker(UI.ask)
    dialog = FeaturesDialog()
    dialog.show()
    dialog.check_packs()
    app.processEvents()
    assert asked == [] and [c.pid for c in cards(dialog)] == ["packs_check"]
    cards(dialog)[0].buttons[BN.ONCE].click()
    assert done.wait(10) and len(asked) == 1
    app.processEvents()
    dialog.close()
    dialog.deleteLater()


def test_a_window_destroyed_with_its_question_does_not_block_the_next(app, window):
    from PyQt6 import sip

    g = gate()
    other = QDialog()
    QVBoxLayout(other)
    other.show()
    ran = []
    g.request("companion_check", lambda: ran.append("c"), window=other)
    sip.delete(other)   # (no close event, no finished signal)
    g.request("update_check", lambda: ran.append("u"), window=window)
    app.processEvents()
    assert [c.pid for c in cards(window)] == ["update_check"] and ran == []


def test_the_waiting_question_of_a_closed_window_is_not_shown_elsewhere(app, window):
    g = gate()
    other = QDialog()
    QVBoxLayout(other)
    other.show()
    ran = []
    g.request("update_check", lambda: ran.append("u"), window=window)
    g.request("companion_check", lambda: ran.append("c"), window=other)
    other.close()
    cards(window)[0].buttons[BN.NO].click()
    app.processEvents()
    assert cards(window) == [] and ran == []
    other.deleteLater()


def test_the_features_window_s_own_start_asks_inside_it(app, window, monkeypatch):
    from core import features as F
    from core import packs as P
    from ui.features_dialog import FeaturesDialog

    monkeypatch.setattr(F, "is_frozen", lambda: True)
    monkeypatch.setattr(P, "check_reissued", lambda version, **_o: (None, []))
    background_app.gate().set_asker(UI.ask)
    dialog = FeaturesDialog(window)
    dialog.show()
    until(app, lambda: cards(dialog))
    assert cards(dialog)[0].parent() is dialog  # (not behind it, in the main window)
    dialog.close()
    dialog.deleteLater()
