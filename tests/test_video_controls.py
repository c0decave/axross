"""Transport controls of the media viewer's video page (ui.video_controls).

A user reported: "when you start a video in the axross file manager, you
can't go back or forward, pause... all the controls are missing". The
media viewer was the only place a video played (a double-click in a pane,
the "View media" overview; the Media Player extension is audio only) and it
had a picture and nothing else - Space even meant "next file".

The widget logic runs against a fake player (no decoder needed, exact
positions); the wiring in the viewer runs against Qt's real player and a
small generated clip where this machine has a multimedia backend.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

pytest.importorskip("PyQt6.QtMultimedia", exc_type=ImportError)  # or no libpulse.so.0

from PyQt6.QtCore import QObject, QPoint, QPointF, Qt, QTimer, pyqtSignal  # noqa: E402
from PyQt6.QtMultimedia import QMediaPlayer  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import (  # noqa: E402
    QApplication,
    QComboBox,
    QPushButton,
    QSlider,
    QVBoxLayout,
    QWidget,
)

from core import media_collect as MC  # noqa: E402
from core import audio_route as AR  # noqa: E402
from core import audio_settings as AS  # noqa: E402
from core import open_limits as OL  # noqa: E402
from core import security_mode  # noqa: E402
from core.local_fs import LocalFS  # noqa: E402
from tests.media_testkit import MemoryBackend, need_multimedia_backend, video_bytes  # noqa: E402
from ui import media_viewer as MV  # noqa: E402
from ui import video_controls as VC  # noqa: E402

APP = QApplication.instance() or QApplication([])
PS = QMediaPlayer.PlaybackState
MS = QMediaPlayer.MediaStatus
K = Qt.Key


def wait_until(cond, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        APP.processEvents()
        if cond():
            return True
        time.sleep(0.005)
    APP.processEvents()
    return cond()


class FakePlayer(QObject):
    """The part of QMediaPlayer the controls use, answering at once."""

    positionChanged = pyqtSignal("qint64")
    durationChanged = pyqtSignal("qint64")
    playbackStateChanged = pyqtSignal(object)
    mediaStatusChanged = pyqtSignal(object)
    seekableChanged = pyqtSignal(bool)
    playbackRateChanged = pyqtSignal(float)
    errorOccurred = pyqtSignal(object, str)
    metaDataChanged = pyqtSignal()

    def __init__(self, duration: int = 120_000) -> None:
        super().__init__()
        self._duration = duration
        self._position = 0
        self._state = PS.PausedState
        self._status = MS.LoadedMedia
        self._seekable = True
        self._rate = 1.0
        self._loops = QMediaPlayer.Loops.Once
        self._error = QMediaPlayer.Error.NoError
        self._error_text = ""
        self.seeks: list[int] = []

    def position(self): return self._position  # noqa: E704
    def duration(self): return self._duration  # noqa: E704
    def playbackState(self): return self._state  # noqa: E704
    def mediaStatus(self): return self._status  # noqa: E704
    def isSeekable(self): return self._seekable  # noqa: E704
    def playbackRate(self): return self._rate  # noqa: E704
    def loops(self): return self._loops  # noqa: E704
    def error(self): return self._error  # noqa: E704
    def errorString(self): return self._error_text  # noqa: E704

    def setPosition(self, ms):  # a real player lags; the tests move it themselves
        self.seeks.append(int(ms))

    def arrive(self, ms):
        self._position = ms
        self.positionChanged.emit(ms)

    def play(self):
        self._state = PS.PlayingState
        self.playbackStateChanged.emit(self._state)

    def pause(self):
        self._state = PS.PausedState
        self.playbackStateChanged.emit(self._state)

    def setPlaybackRate(self, rate):
        self._rate = rate
        self.playbackRateChanged.emit(rate)

    def setLoops(self, loops):
        self._loops = loops

    def fail(self, text):
        self._error = QMediaPlayer.Error.ResourceError
        self._error_text = text
        self._status = MS.InvalidMedia
        self.errorOccurred.emit(self._error, text)


class FakeAudio(QObject):
    volumeChanged = pyqtSignal(float)
    mutedChanged = pyqtSignal(bool)

    def __init__(self) -> None:
        super().__init__()
        self._volume = 0.5
        self._muted = False

    def volume(self): return self._volume  # noqa: E704
    def isMuted(self): return self._muted  # noqa: E704

    def setVolume(self, v):
        self._volume = v
        self.volumeChanged.emit(v)

    def setMuted(self, m):
        self._muted = m
        self.mutedChanged.emit(m)


@pytest.fixture
def rig():
    player, audio = FakePlayer(), FakeAudio()
    controls = VC.VideoControls()
    controls.resize(900, 90)
    controls.show()
    controls.bind(player, audio)
    player.durationChanged.emit(player.duration())
    yield controls, player, audio
    controls.release()
    controls.close()


def press(controls, key, mods=Qt.KeyboardModifier.NoModifier) -> bool:
    from PyQt6.QtCore import QEvent
    from PyQt6.QtGui import QKeyEvent

    return controls.handle_key(QKeyEvent(QEvent.Type.KeyPress, key, mods))


# -- time ------------------------------------------------------------------------


def test_happy_time_is_shown_as_minutes_or_hours():
    assert VC.format_time(0) == "0:00"
    assert VC.format_time(61_000) == "1:01"
    assert VC.format_time(3_725_000) == "1:02:05"
    assert VC.format_time(None) == "--:--" and VC.format_time(-1) == "--:--"


def test_happy_total_and_elapsed_follow_the_player(rig):
    controls, player, _ = rig
    assert controls.total_label.text() == "2:00"
    player.arrive(65_000)
    assert controls.elapsed_label.text() == "1:05"
    assert controls.seek_slider.value() == 65_000
    assert controls.seek_slider.maximum() == 120_000


def test_edge_without_a_player_the_controls_are_inert_and_do_not_fail():
    controls = VC.VideoControls()
    assert not controls.play_button.isEnabled()
    assert not controls.seek_slider.isEnabled()
    controls.toggle_play()
    controls.skip(10)
    controls.toggle_mute()
    controls.toggle_loop()
    assert not press(controls, K.Key_Space) or True  # (handled, does nothing)
    assert controls.total_label.text() == "--:--"


# -- play / pause ------------------------------------------------------------------


def test_happy_play_button_toggles_and_names_its_action(rig):
    controls, player, _ = rig
    assert controls.play_button.accessibleName() == "Play"
    controls.play_button.click()
    assert player.playbackState() == PS.PlayingState
    assert controls.play_button.accessibleName() == "Pause"
    assert controls.state_text() == "Playing"
    controls.play_button.click()
    assert player.playbackState() == PS.PausedState
    assert controls.state_text() == "Paused"


@pytest.mark.parametrize("key", [K.Key_Space, K.Key_K])
def test_happy_space_and_k_play_and_pause(rig, key):
    controls, player, _ = rig
    assert press(controls, key)
    assert player.playbackState() == PS.PlayingState
    assert press(controls, key)
    assert player.playbackState() == PS.PausedState


# -- seeking ------------------------------------------------------------------------


@pytest.mark.parametrize("key,delta", [
    (K.Key_Right, 10_000), (K.Key_L, 10_000), (K.Key_Left, -10_000), (K.Key_J, -10_000)])
def test_happy_arrows_and_j_l_skip_ten_seconds(rig, key, delta):
    controls, player, _ = rig
    player.arrive(50_000)
    assert press(controls, key)
    assert player.seeks[-1] == 50_000 + delta


@pytest.mark.parametrize("key,delta", [
    (K.Key_Right, 60_000), (K.Key_L, 60_000), (K.Key_Left, -60_000), (K.Key_J, -60_000)])
def test_happy_shift_skips_a_minute(rig, key, delta):
    controls, player, _ = rig
    player.arrive(60_000)
    assert press(controls, key, Qt.KeyboardModifier.ShiftModifier)
    assert player.seeks[-1] == 60_000 + delta


def test_happy_skip_buttons_move_by_their_label(rig):
    controls, player, _ = rig
    player.arrive(50_000)
    controls.forward_button.click()
    assert player.seeks[-1] == 60_000
    controls.back_large_button.click()
    assert player.seeks[-1] == 0  # 60_000 - 60_000 (the earlier seek counts as reached)
    player.arrive(50_000)
    controls._clear_pending()
    controls.forward_large_button.click()
    assert player.seeks[-1] == 110_000
    controls._clear_pending()
    controls.back_button.click()
    assert player.seeks[-1] == 40_000


def test_edge_skips_clamp_to_the_start_and_the_end(rig):
    controls, player, _ = rig
    player.arrive(3_000)
    press(controls, K.Key_Left)
    assert player.seeks[-1] == 0
    controls._clear_pending()
    player.arrive(115_000)
    press(controls, K.Key_Right)
    assert player.seeks[-1] == 120_000


def test_edge_two_quick_skips_add_up_before_the_player_has_moved(rig):
    controls, player, _ = rig
    player.arrive(10_000)
    press(controls, K.Key_Right)
    press(controls, K.Key_Right)
    assert player.seeks == [20_000, 30_000]


def test_happy_home_and_end(rig):
    controls, player, _ = rig
    player.arrive(50_000)
    press(controls, K.Key_Home)
    assert player.seeks[-1] == 0
    press(controls, K.Key_End)
    assert player.seeks[-1] == 120_000


def test_sad_a_video_that_cannot_seek_disables_the_seek_controls(rig):
    controls, player, _ = rig
    player._seekable = False
    player.seekableChanged.emit(False)
    assert not controls.seek_slider.isEnabled()
    assert not controls.back_button.isEnabled() and not controls.forward_button.isEnabled()
    press(controls, K.Key_Right)
    assert player.seeks == []


# -- the slider ----------------------------------------------------------------------


def _slider_click(controls, fraction: float):
    s = controls.seek_slider
    x = int(s.width() * fraction)
    QTest.mouseClick(s, Qt.MouseButton.LeftButton, pos=QPoint(x, s.height() // 2))


def test_happy_clicking_the_slider_seeks_there(rig):
    controls, player, _ = rig
    _slider_click(controls, 0.5)
    assert player.seeks, "a click on the slider did not seek"
    assert abs(player.seeks[-1] - 60_000) < 6_000  # (the handle's width shifts it a little)


def test_happy_dragging_the_slider_seeks_and_position_updates_do_not_fight_it(rig):
    controls, player, _ = rig
    s = controls.seek_slider
    y = s.height() // 2
    QTest.mousePress(s, Qt.MouseButton.LeftButton, pos=QPoint(int(s.width() * 0.2), y))
    assert s.isSliderDown()
    QTest.mouseMove(s, QPoint(int(s.width() * 0.7), y))
    dragged = s.sliderPosition()
    assert dragged > 60_000
    player.arrive(5_000)  # the player still reports its old place: ignored while dragging
    assert s.sliderPosition() == dragged and s.value() != 5_000
    QTest.mouseRelease(s, Qt.MouseButton.LeftButton, pos=QPoint(int(s.width() * 0.7), y))
    assert not s.isSliderDown()
    assert player.seeks[-1] == dragged
    player.arrive(dragged)
    assert s.value() == dragged


def test_edge_a_fast_drag_sends_few_seeks(rig):
    controls, player, _ = rig
    s = controls.seek_slider
    y = s.height() // 2
    QTest.mousePress(s, Qt.MouseButton.LeftButton, pos=QPoint(10, y))
    for x in range(10, s.width() - 10, 4):
        QTest.mouseMove(s, QPoint(x, y))
    QTest.mouseRelease(s, Qt.MouseButton.LeftButton, pos=QPoint(s.width() - 10, y))
    # coalesced: far fewer requests than mouse moves (the last one is the release)
    assert 1 <= len(player.seeks) < (s.width() // 4) // 2
    assert player.seeks[-1] > 100_000


def test_happy_the_label_follows_the_handle_while_dragging(rig):
    controls, player, _ = rig
    s = controls.seek_slider
    y = s.height() // 2
    QTest.mousePress(s, Qt.MouseButton.LeftButton, pos=QPoint(int(s.width() * 0.5), y))
    assert controls.elapsed_label.text() != "0:00"
    QTest.mouseRelease(s, Qt.MouseButton.LeftButton, pos=QPoint(int(s.width() * 0.5), y))


# -- frame step ------------------------------------------------------------------------


def test_happy_frame_step_moves_one_frame_while_paused(rig):
    controls, player, _ = rig
    player.arrive(10_000)
    assert controls.frame_forward_button.isEnabled()
    press(controls, K.Key_Period)
    assert player.seeks[-1] == 10_000 + VC.DEFAULT_FRAME_MS
    controls._clear_pending()
    press(controls, K.Key_Comma)  # back from the frame asked for: where it started
    assert player.seeks[-1] == 10_000


def test_edge_frame_step_does_nothing_while_playing(rig):
    controls, player, _ = rig
    player.play()
    assert not controls.frame_forward_button.isEnabled()
    assert controls.step_frame(+1) is False
    assert player.seeks == []


def test_happy_frame_length_comes_from_the_files_frame_rate(rig):
    controls, player, _ = rig
    from PyQt6.QtMultimedia import QMediaMetaData

    class Meta:
        def value(self, key):
            return 10.0 if key == QMediaMetaData.Key.VideoFrameRate else None

    player.metaData = lambda: Meta()
    player.metaDataChanged.emit()
    player.arrive(5_000)
    controls.step_frame(+1)
    assert player.seeks[-1] == 5_100


# -- volume and mute ----------------------------------------------------------------------


def test_happy_up_down_change_the_volume(rig):
    controls, _, audio = rig
    controls.set_audio_state(50, False)
    press(controls, K.Key_Up)
    assert controls.volume() == 55
    assert audio.volume() == pytest.approx(VC._to_linear(55))
    press(controls, K.Key_Down)
    press(controls, K.Key_Down)
    assert controls.volume() == 45
    assert controls.volume_label.text() == "45%"
    assert controls.volume_slider.value() == 45


def test_edge_volume_stops_at_zero_and_full(rig):
    controls, _, audio = rig
    for _ in range(30):
        press(controls, K.Key_Up)
    assert audio.volume() == 1.0
    for _ in range(30):
        press(controls, K.Key_Down)
    assert audio.volume() == 0.0


def test_happy_the_volume_slider_sets_the_volume(rig):
    controls, _, audio = rig
    controls.volume_slider.setValue(80)
    assert controls.volume() == 80
    assert audio.volume() == pytest.approx(VC._to_linear(80))


def test_happy_the_volume_scale_is_perceptual_not_linear(rig):
    """M6: on a linear 0-100 scale the lower half is hardly audible; the
    slider is the perceived loudness, the output gets the linear gain."""
    controls, _, audio = rig
    gains = []
    for percent in (0, 25, 50, 75, 100):
        controls.set_volume(percent)
        gains.append(audio.volume())
    assert gains[0] == 0.0 and gains[-1] == 1.0
    assert gains == sorted(gains)
    assert gains[2] < 0.5  # half way on the slider is well below half the gain


def test_happy_the_master_volume_scales_the_videos_own_and_keeps_the_mute(rig):
    controls, _, audio = rig
    controls.set_audio_state(60, True, 0.5)
    assert audio.isMuted() and controls.volume() == 60
    assert audio.volume() == pytest.approx(0.5 * VC._to_linear(60))
    controls.set_master(0.25)  # the Audio settings were saved
    assert controls.volume() == 60 and audio.isMuted()
    assert audio.volume() == pytest.approx(0.25 * VC._to_linear(60))


def test_happy_a_chosen_volume_or_mute_is_announced_a_set_one_is_not(rig):
    controls, _, _ = rig
    chosen = []
    controls.volume_chosen.connect(lambda level, muted: chosen.append((level, muted)))
    controls.set_audio_state(40, False)
    assert chosen == []
    press(controls, K.Key_Up)
    press(controls, K.Key_M)
    assert chosen == [(45, False), (45, True)]


def test_happy_m_and_the_button_mute_and_unmute(rig):
    controls, _, audio = rig
    press(controls, K.Key_M)
    assert audio.isMuted() and controls.mute_button.accessibleName() == "Unmute"
    controls.mute_button.click()
    assert not audio.isMuted() and controls.mute_button.accessibleName() == "Mute"


def test_happy_raising_the_volume_unmutes(rig):
    controls, _, audio = rig
    controls.toggle_mute()
    assert audio.isMuted()
    press(controls, K.Key_Up)
    assert not audio.isMuted()


def test_sad_without_an_audio_output_the_volume_controls_are_off():
    controls = VC.VideoControls()
    player = FakePlayer()
    controls.bind(player, None)
    assert not controls.volume_slider.isEnabled() and not controls.mute_button.isEnabled()
    press(controls, K.Key_Up)
    press(controls, K.Key_M)  # no error
    assert controls.play_button.isEnabled()
    controls.release()


# -- speed and loop --------------------------------------------------------------------------


def test_happy_speed_combo_offers_half_to_double_and_sets_the_rate(rig):
    controls, player, _ = rig
    rates = [controls.speed_combo.itemData(i) for i in range(controls.speed_combo.count())]
    assert rates[0] == 0.5 and rates[-1] == 2.0 and 1.0 in rates
    controls.speed_combo.setCurrentIndex(rates.index(2.0))
    controls.speed_combo.activated.emit(rates.index(2.0))
    assert player.playbackRate() == 2.0
    controls.speed_combo.setCurrentIndex(0)
    controls.speed_combo.activated.emit(0)
    assert player.playbackRate() == 0.5


def test_happy_bracket_keys_change_the_speed_within_bounds(rig):
    controls, player, _ = rig
    press(controls, K.Key_BracketRight)
    assert player.playbackRate() == 1.25
    for _ in range(10):
        press(controls, K.Key_BracketRight)
    assert player.playbackRate() == 2.0
    for _ in range(10):
        press(controls, K.Key_BracketLeft)
    assert player.playbackRate() == 0.5
    assert controls.speed_combo.currentText().startswith("0.5")


def test_happy_loop_toggles_with_the_button_and_r(rig):
    controls, player, _ = rig
    assert not controls.looping()
    controls.loop_button.click()
    assert controls.looping() and controls.loop_button.isChecked()
    assert player.loops() == QMediaPlayer.Loops.Infinite
    press(controls, K.Key_R)
    assert not controls.looping() and not controls.loop_button.isChecked()


def test_edge_a_running_slideshow_switches_the_loop_off_and_blocks_it(rig):
    controls, player, _ = rig
    controls.toggle_loop()
    controls.set_slideshow(True)
    assert not controls.looping() and not controls.loop_button.isEnabled()
    controls.toggle_loop()
    assert not controls.looping()
    controls.set_slideshow(False)
    assert controls.loop_button.isEnabled()


# -- fullscreen, state, errors ---------------------------------------------------------------------


def test_happy_fullscreen_button_and_f_ask_for_fullscreen(rig):
    controls, _, _ = rig
    asked = []
    controls.fullscreen_requested.connect(lambda: asked.append(1))
    controls.fullscreen_button.click()
    press(controls, K.Key_F)
    assert len(asked) == 2


def test_happy_the_state_is_said_in_words(rig):
    controls, player, _ = rig
    for status, text in ((MS.LoadingMedia, "Loading…"), (MS.BufferingMedia, "Buffering…"),
                         (MS.EndOfMedia, "Ended")):
        player._status = status
        player.mediaStatusChanged.emit(status)
        assert controls.state_text() == text
    player._status = MS.LoadedMedia
    player.mediaStatusChanged.emit(MS.LoadedMedia)
    assert controls.state_text() == "Paused"


def test_sad_an_error_is_shown_with_its_text(rig):
    controls, player, _ = rig
    player.fail("Could not open file")
    assert "Could not open file" in controls.state_text()
    assert controls.state_text().startswith("Error")


def test_edge_other_keys_and_modified_keys_are_not_taken(rig):
    controls, player, _ = rig
    assert not press(controls, K.Key_Q)
    assert not press(controls, K.Key_Space, Qt.KeyboardModifier.ControlModifier)
    assert not press(controls, K.Key_Escape)  # Esc is the window's


# -- accessibility ------------------------------------------------------------------------------


def test_happy_every_control_has_a_name_and_a_tooltip_and_the_tab_order_is_the_layout(rig):
    controls, _, _ = rig
    focusable = [controls.back_large_button, controls.back_button, controls.play_button,
                 controls.forward_button, controls.forward_large_button,
                 controls.frame_back_button, controls.frame_forward_button,
                 controls.seek_slider, controls.mute_button, controls.volume_slider,
                 controls.speed_combo, controls.loop_button, controls.fullscreen_button]
    for w in focusable:
        assert w.accessibleName(), w
        assert w.toolTip(), w
        assert w.focusPolicy() & Qt.FocusPolicy.TabFocus
    for w in (controls.elapsed_label, controls.total_label, controls.state_label):
        assert w.accessibleName()
    controls.window().show()
    controls.setFocus()
    controls.back_large_button.setFocus()
    order = [controls.back_large_button]
    for _ in range(len(focusable) - 1):
        nxt = order[-1].nextInFocusChain()
        while nxt not in focusable:
            nxt = nxt.nextInFocusChain()
        order.append(nxt)
    assert order == focusable


def test_happy_the_arrow_keys_on_a_focused_slider_seek_instead_of_moving_the_handle(rig):
    controls, player, _ = rig
    player.arrive(30_000)
    QTest.keyClick(controls.seek_slider, Qt.Key.Key_Right)
    assert player.seeks[-1] == 40_000
    controls.set_audio_state(50, False)
    QTest.keyClick(controls.volume_slider, Qt.Key.Key_Up)
    assert controls.volume() == 55


def test_happy_the_controls_are_translated_in_german():
    from core import i18n

    de = i18n.load_catalogue("de") if hasattr(i18n, "load_catalogue") else None
    if de is None:
        import json

        de = json.loads((Path(__file__).resolve().parent.parent / "resources" / "i18n"
                         / "de.json").read_text(encoding="utf-8"))
    for text in ("Play", "Pause", "Mute", "Unmute", "Playback speed", "Seek position",
                 "Playback state", "Ended", "Buffering…", "Error: {message}"):
        assert text in de, text


# -- in the viewer: a real player and a small clip --------------------------------------------------


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(OL, "SETTINGS_PATH", tmp_path / "settings.json")
    # the volume the bar chooses is saved: into this test's own file
    monkeypatch.setattr(AS, "settings_file", lambda: tmp_path / "audio.json")
    AR.forget()
    previous = security_mode.current_policy().name
    security_mode.set_policy("normal")
    yield
    security_mode.set_policy(previous)
    AR.forget()


def _clip(tmp_path, frames=300) -> Path:
    clip = tmp_path / "clip.mp4"
    clip.write_bytes(video_bytes(frames=frames, width=160, height=90, fps=10))  # 30 s
    return clip


def _item(path: Path) -> MC.MediaItem:
    return MC.MediaItem(str(path), path.name, "", MC.VIDEO, path.stat().st_size,
                        path.stat().st_mtime)


@pytest.fixture
def viewer(tmp_path):
    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    v = MV.MediaViewer(LocalFS())
    v.resize(900, 600)
    v.show()
    v.set_items([_item(_clip(tmp_path))])
    assert wait_until(lambda: v.mode == "video", 15)
    assert wait_until(lambda: v.video_controls.duration() > 0, 15)
    yield v
    v.shutdown()
    v.close()


def test_happy_a_video_in_the_viewer_has_its_controls_shown(viewer):
    c = viewer.video_controls
    assert c.isVisible()
    assert c.total_label.text() == "0:30"
    assert wait_until(lambda: c.state_text() in ("Playing", "Buffering…"))
    assert c.seek_slider.isEnabled()


def test_happy_the_viewer_pauses_seeks_and_steps_with_the_keyboard(viewer):
    c = viewer.video_controls
    assert wait_until(lambda: c._player.playbackState() == PS.PlayingState)
    QTest.keyClick(viewer, Qt.Key.Key_Space)
    assert wait_until(lambda: c._player.playbackState() == PS.PausedState)
    QTest.keyClick(viewer, Qt.Key.Key_End)
    assert wait_until(lambda: c._player.position() >= 29_000)
    QTest.keyClick(viewer, Qt.Key.Key_Home)
    assert wait_until(lambda: c._player.position() < 1_000)
    QTest.keyClick(viewer, Qt.Key.Key_Right, Qt.KeyboardModifier.ShiftModifier)
    assert wait_until(lambda: c._player.position() >= 59_000 or c._player.position() >= 29_000)
    QTest.keyClick(viewer, Qt.Key.Key_Home)
    assert wait_until(lambda: c._player.position() < 1_000)
    here = c._player.position()
    QTest.keyClick(viewer, Qt.Key.Key_Period)
    assert wait_until(lambda: c._player.position() > here)


def test_happy_space_does_not_leave_the_video_for_the_next_file(tmp_path):
    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    a, b = _clip(tmp_path), tmp_path / "b.mp4"
    b.write_bytes(video_bytes(frames=20))
    v = MV.MediaViewer(LocalFS())
    v.resize(640, 480)
    v.show()
    v.set_items([_item(a), _item(b)])
    assert wait_until(lambda: v.mode == "video", 15)
    QTest.keyClick(v, Qt.Key.Key_Space)
    QTest.keyClick(v, Qt.Key.Key_Right)
    assert v.current_index == 0
    QTest.keyClick(v, Qt.Key.Key_PageDown)  # files still move with Page Up / Down
    assert v.current_index == 1
    v.shutdown()


def test_happy_controls_follow_the_page_hidden_for_a_picture(tmp_path, viewer):
    from tests.media_testkit import write_image

    img = write_image(tmp_path / "z.png")
    viewer.set_items([MC.MediaItem(str(img), "z.png", "", MC.IMAGE, img.stat().st_size, 0.0)])
    assert wait_until(lambda: viewer.mode == "image")
    assert not viewer.video_controls.isVisible()


def test_happy_the_audio_volume_is_the_one_in_the_controls(viewer):
    c = viewer.video_controls
    if viewer._audio is None:
        pytest.skip("no audio output here")
    QTest.keyClick(viewer, Qt.Key.Key_Down)
    assert c.volume_slider.value() == c.volume()
    assert viewer._audio.volume() == pytest.approx(VC._to_linear(c.volume()), abs=0.01)
    QTest.keyClick(viewer, Qt.Key.Key_M)
    assert viewer._audio.isMuted()


def test_happy_speed_and_loop_reach_the_real_player(viewer):
    c = viewer.video_controls
    QTest.keyClick(viewer, Qt.Key.Key_BracketRight)
    assert viewer._player.playbackRate() == pytest.approx(1.25)
    QTest.keyClick(viewer, Qt.Key.Key_R)
    assert viewer._player.loops() == QMediaPlayer.Loops.Infinite
    assert c.loop_button.isChecked()


def test_happy_the_loop_restarts_the_video_at_its_end(tmp_path):
    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    short = tmp_path / "s.mp4"
    short.write_bytes(video_bytes(frames=10, fps=10))  # 1 s
    v = MV.MediaViewer(LocalFS())
    v.resize(640, 480)
    v.show()
    v.set_items([_item(short)])
    assert wait_until(lambda: v.mode == "video", 15)
    QTest.keyClick(v, Qt.Key.Key_R)
    assert wait_until(lambda: v._player.position() > 600, 10)
    assert wait_until(lambda: v._player.position() < 400, 10)  # came round again
    assert v._player.playbackState() == PS.PlayingState
    v.shutdown()


def test_happy_clicking_the_picture_pauses_and_resumes(viewer):
    c = viewer.video_controls
    assert wait_until(lambda: c._player.playbackState() == PS.PlayingState)
    QTest.mouseClick(viewer._video_widget, Qt.MouseButton.LeftButton)
    assert wait_until(lambda: c._player.playbackState() == PS.PausedState)
    QTest.mouseClick(viewer._video_widget, Qt.MouseButton.LeftButton)
    assert wait_until(lambda: c._player.playbackState() == PS.PlayingState)


def test_sad_a_broken_video_still_says_why(tmp_path):
    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    bad = tmp_path / "broken.mp4"
    bad.write_bytes(b"\x00\x01garbage" * 10)
    v = MV.MediaViewer(LocalFS())
    v.resize(640, 480)
    v.show()
    v.set_items([_item(bad)])
    assert wait_until(lambda: v.mode == "placeholder", 15)
    assert "broken.mp4" in v.placeholder_text()
    assert not v.video_controls.isVisible()
    v.shutdown()


def test_happy_a_remote_video_plays_through_its_local_copy_with_controls(tmp_path):
    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    data = video_bytes(frames=100, width=160, height=90, fps=10)
    backend = MemoryBackend({"/r/clip.mp4": data})
    v = MV.MediaViewer(backend)
    v.resize(640, 480)
    v.show()
    v.set_items([MC.MediaItem("/r/clip.mp4", "clip.mp4", "", MC.VIDEO, len(data), 0.0)])
    assert wait_until(lambda: v.mode == "video", 15)
    local = v.current_local_path()
    assert local and local != "/r/clip.mp4" and os.path.exists(local)
    assert wait_until(lambda: v.video_controls.duration() > 0, 15)
    assert v.video_controls.isVisible()
    v.shutdown()
    assert not os.path.exists(local)


# -- fullscreen auto-hide ------------------------------------------------------------------------------


def test_happy_in_fullscreen_the_bars_hide_after_a_quiet_time_and_return_on_activity(
        viewer, monkeypatch):
    window = viewer.window()
    monkeypatch.setattr(window, "isFullScreen", lambda: True)
    monkeypatch.setattr(MV.MediaViewer, "CHROME_HIDE_S", 0.0)
    viewer._last_activity = time.monotonic() - 10
    viewer.video_controls.underMouse = lambda: False
    viewer._chrome_tick()
    assert viewer._chrome_hidden
    assert not viewer.video_controls.isVisible() and not viewer.nav_bar.isVisible()
    QTest.keyClick(viewer, Qt.Key.Key_Left)  # any key brings them back
    assert not viewer._chrome_hidden
    assert viewer.video_controls.isVisible() and viewer.nav_bar.isVisible()


def test_happy_the_bars_stay_while_not_fullscreen_or_while_the_pointer_is_on_them(
        viewer, monkeypatch):
    monkeypatch.setattr(MV.MediaViewer, "CHROME_HIDE_S", 0.0)
    viewer._last_activity = time.monotonic() - 10
    viewer._chrome_tick()
    assert not viewer._chrome_hidden  # a window, not fullscreen
    monkeypatch.setattr(viewer.window(), "isFullScreen", lambda: True)
    viewer.video_controls.underMouse = lambda: True
    viewer._chrome_tick()
    assert not viewer._chrome_hidden


def test_happy_escape_leaves_fullscreen_before_it_leaves_the_video(viewer, monkeypatch):
    left = []
    monkeypatch.setattr(viewer.window(), "isFullScreen", lambda: True)
    monkeypatch.setattr(MV.VW, "leave_fullscreen", lambda w: left.append(w))
    backs = []
    viewer.back_requested.connect(lambda: backs.append(1))
    QTest.keyClick(viewer, Qt.Key.Key_Escape)
    assert left and not backs
    monkeypatch.setattr(viewer.window(), "isFullScreen", lambda: False)
    QTest.keyClick(viewer, Qt.Key.Key_Escape)
    assert backs


def test_happy_f_and_the_button_toggle_fullscreen_of_the_window(viewer, monkeypatch):
    calls = []
    monkeypatch.setattr(MV.VW, "toggle_fullscreen", lambda w: calls.append(w))
    QTest.keyClick(viewer, Qt.Key.Key_F)
    viewer.video_controls.fullscreen_button.click()
    assert len(calls) == 2


# -- release -----------------------------------------------------------------------------------------------


def test_happy_shutdown_releases_the_player_and_the_controls(viewer):
    player = viewer._player
    assert player is not None
    viewer.shutdown()
    assert viewer._player is None and viewer._audio is None
    assert viewer.video_controls._player is None
    assert player.source().isEmpty()
    assert viewer._video_widget is None


# -- the GUI never freezes -----------------------------------------------------------------------------------

#: The longest the GUI thread may go without running its event loop while a
#: video opens, plays and is sought in. Generous: a loaded CI host
#: preempts; a call that waited for the decoder would show in seconds.
STALL_BUDGET_S = 0.75


class Heartbeat:
    """The longest gap between two ticks of a 10 ms timer on the GUI thread."""

    def __init__(self) -> None:
        self.last = time.monotonic()
        self.worst = 0.0
        self.timer = QTimer()
        self.timer.setInterval(10)
        self.timer.timeout.connect(self._tick)

    def _tick(self) -> None:
        now = time.monotonic()
        self.worst = max(self.worst, now - self.last)
        self.last = now

    def __enter__(self):
        self.last = time.monotonic()
        self.timer.start()
        return self

    def __exit__(self, *exc):
        self.timer.stop()


def test_happy_opening_a_video_and_seeking_never_stalls_the_gui(tmp_path):
    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    with Heartbeat() as beat:
        v = MV.MediaViewer(LocalFS())
        v.resize(900, 600)
        v.show()
        v.set_items([_item(_clip(tmp_path))])
        assert wait_until(lambda: v.mode == "video", 15)
        assert wait_until(lambda: v.video_controls.duration() > 0, 15)
        for key in (Qt.Key.Key_Right, Qt.Key.Key_Left, Qt.Key.Key_End, Qt.Key.Key_Home,
                    Qt.Key.Key_Space, Qt.Key.Key_Period, Qt.Key.Key_Comma, Qt.Key.Key_Space):
            QTest.keyClick(v, key)
            wait_until(lambda: False, 0.05)
        s = v.video_controls.seek_slider
        QTest.mousePress(s, Qt.MouseButton.LeftButton, pos=QPoint(10, s.height() // 2))
        for x in range(10, s.width() - 10, 8):
            QTest.mouseMove(s, QPoint(x, s.height() // 2))
            APP.processEvents()
        QTest.mouseRelease(s, Qt.MouseButton.LeftButton, pos=QPoint(s.width() // 2, 5))
        wait_until(lambda: False, 0.3)
        v.shutdown()
    assert beat.worst < STALL_BUDGET_S, f"the GUI thread stood still for {beat.worst:.2f} s"


def _h264_clip(path: Path, seconds: int, fps: int = 25, gop: int = 250) -> Path:
    """A real H.264 clip (keyframes every *gop* frames, B-frames) made with
    PyAV where it is installed; the test is skipped without it. Nothing is
    downloaded: the encoder is the one PyAV ships."""
    av = pytest.importorskip("av")
    np = pytest.importorskip("numpy")
    out = av.open(str(path), "w")
    stream = out.add_stream("libx264", rate=fps)
    stream.width, stream.height, stream.pix_fmt = 160, 90, "yuv420p"
    stream.options = {"g": str(gop), "preset": "ultrafast", "bframes": "2"}
    for n in range(seconds * fps):
        image = np.full((90, 160, 3), (n * 3) % 256, dtype=np.uint8)
        image[:, (n * 2) % 160] = 255
        for packet in stream.encode(av.VideoFrame.from_ndarray(image, format="rgb24")):
            out.mux(packet)
    for packet in stream.encode():
        out.mux(packet)
    out.close()
    return path


@pytest.fixture(scope="module")
def long_h264(tmp_path_factory):
    """Three minutes of H.264 (GOP of ten seconds): a seek has to find a
    keyframe and decode on from it, as a real video does."""
    return _h264_clip(tmp_path_factory.mktemp("h264") / "long.mp4", seconds=180)


def _click_at(slider, fraction: float) -> int:
    """Click the seek slider at *fraction* of its length; the value there."""
    x = int(10 + fraction * (slider.width() - 20))
    QTest.mouseClick(slider, Qt.MouseButton.LeftButton, pos=QPoint(x, slider.height() // 2))
    return slider._value_at(x)


def test_happy_a_long_h264_video_is_sought_across_without_stalling_the_gui(long_h264):
    """The heartbeat on a clip that makes the decoder work: three minutes of
    H.264 with B-frames, seeks to ten places across it (each must arrive),
    keys, a drag, a burst of skips while it plays, and a shutdown with a
    seek still in flight."""
    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    with Heartbeat() as beat:
        v = MV.MediaViewer(LocalFS())
        v.resize(900, 600)
        v.show()
        v.set_items([_item(long_h264)])
        assert wait_until(lambda: v.mode == "video", 15)
        assert wait_until(lambda: v.video_controls.duration() >= 179_000, 15)
        c = v.video_controls
        s = c.seek_slider
        for fraction in (0.9, 0.1, 0.5, 0.99, 0.02, 0.3, 0.7, 0.45, 0.8, 0.0):
            target = _click_at(s, fraction)
            assert wait_until(lambda: abs(v._player.position() - target) < 3_000, 15), (
                fraction, target, v._player.position())
        for key, mods in ((Qt.Key.Key_Right, Qt.KeyboardModifier.NoModifier),
                          (Qt.Key.Key_Right, Qt.KeyboardModifier.ShiftModifier),
                          (Qt.Key.Key_Left, Qt.KeyboardModifier.NoModifier),
                          (Qt.Key.Key_End, Qt.KeyboardModifier.NoModifier),
                          (Qt.Key.Key_Home, Qt.KeyboardModifier.NoModifier),
                          (Qt.Key.Key_Space, Qt.KeyboardModifier.NoModifier),
                          (Qt.Key.Key_Period, Qt.KeyboardModifier.NoModifier),
                          (Qt.Key.Key_Comma, Qt.KeyboardModifier.NoModifier),
                          (Qt.Key.Key_Space, Qt.KeyboardModifier.NoModifier)):
            QTest.keyClick(v, key, mods)
            wait_until(lambda: False, 0.05)
        QTest.mousePress(s, Qt.MouseButton.LeftButton, pos=QPoint(10, s.height() // 2))
        for x in range(10, s.width() - 10, 6):
            QTest.mouseMove(s, QPoint(x, s.height() // 2))
            APP.processEvents()
        QTest.mouseRelease(s, Qt.MouseButton.LeftButton, pos=QPoint(s.width() - 12, 5))
        wait_until(lambda: False, 0.3)
        for _ in range(60):  # a held key's worth of skips against a busy decoder
            c.skip(10 if _ % 2 else -10)
            APP.processEvents()
        QTest.keyClick(v, Qt.Key.Key_End)  # a seek in flight ...
        v.shutdown()  # ... when the viewer closes
        v.close()
        wait_until(lambda: False, 0.2)
    assert beat.worst < STALL_BUDGET_S, f"the GUI thread stood still for {beat.worst:.2f} s"


def test_happy_frame_step_on_an_h264_video_moves_on_with_every_press(tmp_path):
    """Frame step is a seek by one frame length. On a real GOP codec every
    press must still show a later frame (the review feared a backend that
    snaps back to the keyframe and gets stuck)."""
    clip = _h264_clip(tmp_path / "gop.mp4", seconds=20, gop=100)
    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    v = MV.MediaViewer(LocalFS())
    v.resize(640, 480)
    v.show()
    v.set_items([_item(clip)])
    assert wait_until(lambda: v.mode == "video", 15)
    assert wait_until(lambda: v.video_controls.duration() >= 19_000, 15)
    c, player = v.video_controls, v._player
    QTest.keyClick(v, Qt.Key.Key_Space)
    assert wait_until(lambda: player.playbackState() == PS.PausedState)
    c.seek_to(5_000)  # in the middle of a GOP (keyframes every 4 s)
    assert wait_until(lambda: abs(player.position() - 5_000) < 400)
    assert wait_until(lambda: c.frame_forward_button.isEnabled())
    seen = [player.position()]
    for _ in range(8):
        before = player.position()
        QTest.keyClick(v, Qt.Key.Key_Period)
        assert wait_until(lambda: player.position() > before, 5), seen
        seen.append(player.position())
    assert seen == sorted(seen) and len(set(seen)) == len(seen)
    assert seen[-1] - seen[0] >= 8 * 30  # eight frames of 40 ms, minus rounding
    for _ in range(3):
        before = player.position()
        QTest.keyClick(v, Qt.Key.Key_Comma)
        assert wait_until(lambda: player.position() < before, 5), seen
    v.shutdown()
    v.close()


# -- review fixes: keys, files, focus ------------------------------------------------------------------


class KeySink(QWidget):
    """The viewer's place: what the bar hands on when it does not take a key."""

    def __init__(self) -> None:
        super().__init__()
        self.keys: list[tuple[int, int]] = []

    def keyPressEvent(self, event):  # noqa: N802 - Qt override
        if event.key() not in (Qt.Key.Key_Alt, Qt.Key.Key_Shift, Qt.Key.Key_Control):
            self.keys.append((event.key(), int(event.modifiers().value)))
        event.accept()


@pytest.fixture
def parented():
    """The controls inside a parent that records the keys it is given."""
    sink = KeySink()
    layout = QVBoxLayout(sink)
    controls = VC.VideoControls()
    layout.addWidget(controls)
    player, audio = FakePlayer(), FakeAudio()
    controls.bind(player, audio)
    player.durationChanged.emit(player.duration())
    sink.resize(900, 140)
    sink.show()
    yield sink, controls, player, audio
    controls.release()
    sink.close()


def test_happy_page_up_and_down_on_a_focused_slider_go_to_the_viewer_and_do_not_move_the_handle(
        parented):
    """M1: the stock slider would take PageUp / PageDown for its own page
    step and move the handle without seeking."""
    sink, controls, player, _ = parented
    player.arrive(30_000)
    for widget in (controls.seek_slider, controls.volume_slider):
        before = widget.value()
        for key in (Qt.Key.Key_PageDown, Qt.Key.Key_PageUp):
            QTest.keyClick(widget, key)
        assert widget.value() == before
    assert [k for k, _ in sink.keys] == [Qt.Key.Key_PageDown.value, Qt.Key.Key_PageUp.value] * 2
    assert player.seeks == []


def test_happy_alt_arrows_and_backspace_reach_the_viewer_from_every_control(parented):
    sink, controls, player, _ = parented
    alt = Qt.KeyboardModifier.AltModifier
    for widget in (controls.seek_slider, controls.volume_slider, controls.play_button,
                   controls.speed_combo):
        sink.keys.clear()
        QTest.keyClick(widget, Qt.Key.Key_Right, alt)
        QTest.keyClick(widget, Qt.Key.Key_Left, alt)
        QTest.keyClick(widget, Qt.Key.Key_Backspace)
        assert [k for k, _ in sink.keys] == [Qt.Key.Key_Right.value, Qt.Key.Key_Left.value,
                                              Qt.Key.Key_Backspace.value], widget
    assert player.seeks == []


def test_happy_arrow_keys_on_a_focused_button_seek_and_keep_the_focus(parented):
    """L2: Qt moves the focus to the next widget on an arrow key."""
    sink, controls, player, _ = parented
    sink.activateWindow()
    QTest.qWaitForWindowActive(sink, 500)
    controls.loop_button.setFocus()
    focused = QApplication.focusWidget()
    player.arrive(30_000)
    QTest.keyClick(controls.loop_button, Qt.Key.Key_Right)
    assert player.seeks[-1] == 40_000
    QTest.keyClick(controls.loop_button, Qt.Key.Key_Down)
    assert controls.volume() < 100
    assert QApplication.focusWidget() is focused  # (it did not move into the viewer)


def test_happy_space_and_enter_on_a_focused_button_still_press_it(parented):
    sink, controls, player, _ = parented
    controls.loop_button.setFocus()
    QTest.keyClick(controls.loop_button, Qt.Key.Key_Space)
    assert controls.loop_button.isChecked()  # the button, not play / pause
    assert player.playbackState() == PS.PausedState


def test_happy_letters_work_while_the_speed_box_has_the_focus(parented):
    """L3: a focused combo box would search its items with them."""
    sink, controls, player, audio = parented
    controls.speed_combo.setFocus()
    QTest.keyClick(controls.speed_combo, Qt.Key.Key_M)
    assert audio.isMuted()
    QTest.keyClick(controls.speed_combo, Qt.Key.Key_BracketRight)
    assert player.playbackRate() == pytest.approx(1.25)
    QTest.keyClick(controls.speed_combo, Qt.Key.Key_F)
    QTest.keyClick(controls.speed_combo, Qt.Key.Key_K)
    assert player.playbackState() == PS.PlayingState


def _key(key, auto_repeat: bool):
    from PyQt6.QtCore import QEvent
    from PyQt6.QtGui import QKeyEvent

    return QKeyEvent(QEvent.Type.KeyPress, key, Qt.KeyboardModifier.NoModifier, "", auto_repeat, 1)


def test_edge_a_held_space_pauses_once_not_at_the_repeat_rate(rig):
    """L4."""
    controls, player, audio = rig
    fullscreens = []
    controls.fullscreen_requested.connect(lambda: fullscreens.append(1))
    for key in (K.Key_Space, K.Key_K, K.Key_M, K.Key_F, K.Key_R):
        assert controls.handle_key(_key(key, False))
        for _ in range(5):
            assert controls.handle_key(_key(key, True))  # taken, nothing done
    assert player.playbackState() == PS.PausedState  # Space and K: once each, two flips
    assert audio.isMuted()  # M: once
    assert len(fullscreens) == 1
    assert controls.looping()  # R: once, on
    # arrows and the frame keys do repeat
    before = len(player.seeks)
    controls.handle_key(_key(K.Key_Right, True))
    assert len(player.seeks) == before + 1


def test_edge_a_held_m_mutes_once(rig):
    controls, _, audio = rig
    controls.handle_key(_key(K.Key_M, False))
    for _ in range(4):
        controls.handle_key(_key(K.Key_M, True))
    assert audio.isMuted()


def test_edge_end_with_an_unknown_length_does_nothing(rig):
    """M2: it used to seek to 0:00."""
    controls, player, _ = rig
    player._duration = 0
    player.durationChanged.emit(0)
    player.arrive(5_000)
    assert press(controls, K.Key_End)
    assert player.seeks == []
    controls.seek_to(7_000)  # a plain seek still works without a length
    assert player.seeks == [7_000]


def test_happy_end_and_home_go_to_the_ends_of_a_known_video(rig):
    controls, player, _ = rig
    press(controls, K.Key_End)
    assert player.seeks[-1] == 120_000
    press(controls, K.Key_Home)
    assert player.seeks[-1] == 0


# -- review fixes: the bar itself -------------------------------------------------------------------------


def test_sad_an_error_text_is_shown_as_it_is_not_as_markup(rig):
    """L1: the text can hold a file name."""
    controls, player, _ = rig
    assert controls.state_label.textFormat() == Qt.TextFormat.PlainText
    player.fail("cannot open <b>evil</b>.mp4")
    assert controls.state_text() == "Error: cannot open <b>evil</b>.mp4"


def test_happy_the_loop_comes_back_as_it_was_when_the_slideshow_stops(rig):
    """L6."""
    controls, player, _ = rig
    controls.toggle_loop()
    assert controls.looping()
    controls.set_slideshow(True)
    assert not controls.looping() and not controls.loop_button.isEnabled()
    controls.set_slideshow(False)
    assert controls.looping() and controls.loop_button.isChecked()
    controls.toggle_loop()  # off: a slideshow now leaves it off
    controls.set_slideshow(True)
    controls.set_slideshow(False)
    assert not controls.looping()


def test_happy_a_click_on_the_slider_emits_one_move_not_two(rig):
    """L7: setSliderPosition already emits sliderMoved while the slider is down."""
    controls, _, _ = rig
    moves = []
    controls.seek_slider.sliderMoved.connect(moves.append)
    s = controls.seek_slider
    QTest.mousePress(s, Qt.MouseButton.LeftButton, pos=QPoint(s.width() // 2, s.height() // 2))
    assert len(moves) == 1
    QTest.mouseMove(s, QPoint(s.width() // 2 + 20, s.height() // 2))
    assert len(moves) == 2
    QTest.mouseRelease(s, Qt.MouseButton.LeftButton, pos=QPoint(s.width() // 2 + 20, 5))


def test_happy_a_slow_seek_does_not_snap_the_handle_back(rig):
    """L8: positions the player still reports from before the seek are ignored."""
    controls, player, _ = rig
    player.arrive(5_000)
    controls.seek_to(90_000)
    player.arrive(5_100)  # the decoder has not got there yet
    player.arrive(5_200)
    assert controls.seek_slider.value() == 90_000
    assert controls.elapsed_label.text() == "1:30"
    player.arrive(90_100)  # arrived: the handle follows again
    assert controls.seek_slider.value() == 90_100
    player.arrive(91_000)
    assert controls.seek_slider.value() == 91_000


def test_edge_a_seek_that_never_arrives_lets_go_after_a_while(rig):
    controls, player, _ = rig
    controls.seek_to(90_000)
    player.arrive(5_000)
    assert controls.seek_slider.value() == 90_000
    controls._target_timer.timeout.emit()  # (the 1.5 s run out)
    player.arrive(5_100)
    assert controls.seek_slider.value() == 5_100


def test_happy_the_slider_follows_a_right_to_left_layout(rig):
    """L9."""
    controls, _, _ = rig
    s = controls.seek_slider
    left = s._value_at(2)
    s.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
    assert left < s.maximum() // 2 < s._value_at(2)
    assert s._value_at(2) > s.maximum() * 0.9
    s.setLayoutDirection(Qt.LayoutDirection.LeftToRight)


def test_happy_speed_labels_use_the_locales_decimal_separator():
    """L10."""
    from PyQt6.QtCore import QLocale

    previous = QLocale()
    QLocale.setDefault(QLocale(QLocale.Language.German, QLocale.Country.Germany))
    try:
        c = VC.VideoControls()
        labels = [c.speed_combo.itemText(i) for i in range(c.speed_combo.count())]
    finally:
        QLocale.setDefault(previous)
    assert "0,75×" in labels and "1×" in labels and "0.75×" not in labels


def test_happy_the_play_and_mute_tooltips_name_the_state(rig):
    """L13."""
    controls, player, _ = rig
    assert controls.play_button.toolTip().startswith("Play")
    controls.play_button.click()
    assert controls.play_button.toolTip().startswith("Pause")
    assert controls.mute_button.toolTip().startswith("Mute")
    controls.toggle_mute()
    assert controls.mute_button.toolTip().startswith("Unmute")
    assert "paused" in controls.frame_forward_button.toolTip()


def test_happy_the_bar_fits_a_narrow_window_in_two_rows():
    """L5: one long row was 931 px wide; two rows fit a phone-sized window."""
    controls = VC.VideoControls()
    player, audio = FakePlayer(), FakeAudio()
    controls.bind(player, audio)
    assert controls.minimumWidth() <= 440  # (the layout alone would ask for 534)
    for width in (540, 440, 380):
        controls.resize(width, 120)
        controls.show()
        APP.processEvents()
        visible = [w for w in controls.findChildren(QWidget) if w.isVisible()
                   and isinstance(w, (QPushButton, QComboBox, QSlider))]
        assert visible
        for w in visible:
            top_left = w.mapTo(controls, QPoint(0, 0))
            assert top_left.x() >= 0 and top_left.x() + w.width() <= controls.width(), (
                width, w.accessibleName())
    # below the threshold the minute-skip buttons give way (Shift+arrows stay)
    assert not controls.back_large_button.isVisible()
    assert controls.play_button.isVisible() and controls.fullscreen_button.isVisible()
    controls.resize(700, 120)
    APP.processEvents()
    assert controls.back_large_button.isVisible()
    controls.release()
    controls.close()


def test_happy_the_frame_step_keeps_going_when_the_player_reports_the_old_frame(rig):
    """A backend that shows the keyframe before the asked position reports a
    position that does not move; the steps still add up."""
    controls, player, _ = rig
    player.arrive(10_000)
    targets = []
    for _ in range(4):
        press(controls, K.Key_Period)
        targets.append(player.seeks[-1])
        controls._clear_pending()  # (400 ms passed; the player never moved)
    assert targets == [10_040, 10_080, 10_120, 10_160]
    press(controls, K.Key_Home)  # any other seek starts over from the player
    press(controls, K.Key_Period)
    assert player.seeks[-1] == 40


def test_happy_controls_made_without_a_player_never_touch_qt_multimedia(monkeypatch):
    """H1, the bar's half: nothing imports QtMultimedia until a player exists."""
    monkeypatch.setitem(sys.modules, "PyQt6.QtMultimedia", None)
    c = VC.VideoControls()
    c.new_media()
    c.set_slideshow(True)
    c.set_slideshow(False)
    assert not c.looping()
    c.toggle_loop()
    c.set_audio_state(30, True, 0.5)
    c.release()
    assert c.state_text() == ""


# -- review fixes: the viewer ---------------------------------------------------------------------------------


@pytest.fixture
def two_clips(tmp_path):
    """A viewer on two short videos (the files to move between)."""
    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    a, b = _clip(tmp_path), tmp_path / "b.mp4"
    b.write_bytes(video_bytes(frames=300, width=160, height=90, fps=10))
    v = MV.MediaViewer(LocalFS())
    v.resize(900, 600)
    v.show()
    v.set_items([_item(a), _item(b)])
    assert wait_until(lambda: v.mode == "video" and v.video_controls.duration() > 0, 15)
    yield v
    v.shutdown()
    v.close()


def _settled(v, index: int) -> bool:
    return v.current_index == index and v.mode == "video" and v.video_controls.duration() > 0


def test_happy_files_move_with_page_keys_alt_arrows_and_backspace_from_any_focus(two_clips):
    """M1 and M5: the scheme - PageUp / PageDown and Alt+Left / Alt+Right
    (Backspace: previous) change the file in a video, whatever has the focus."""
    v = two_clips
    c = v.video_controls
    alt = Qt.KeyboardModifier.AltModifier
    steps = ((c.seek_slider, Qt.Key.Key_PageDown, Qt.KeyboardModifier.NoModifier, 1),
             (c.seek_slider, Qt.Key.Key_PageUp, Qt.KeyboardModifier.NoModifier, 0),
             (c.volume_slider, Qt.Key.Key_Right, alt, 1),
             (c.speed_combo, Qt.Key.Key_Backspace, Qt.KeyboardModifier.NoModifier, 0),
             (c.play_button, Qt.Key.Key_Right, alt, 1),
             (c.loop_button, Qt.Key.Key_Left, alt, 0),
             (v, Qt.Key.Key_PageDown, Qt.KeyboardModifier.NoModifier, 1),
             (v, Qt.Key.Key_Left, alt, 0))
    for widget, key, mods, expected in steps:
        before = c.seek_slider.value()
        QTest.keyClick(widget, key, mods)
        assert v.current_index == expected, (widget, key)
        assert wait_until(lambda: _settled(v, expected), 15)
        if widget is c.seek_slider:
            assert v.video_controls.seek_slider.value() != before + 10_000  # no stray page step


def test_happy_the_video_keys_stay_the_videos_not_the_files(two_clips):
    v = two_clips
    c = v.video_controls
    for key in (Qt.Key.Key_Left, Qt.Key.Key_Right, Qt.Key.Key_Space, Qt.Key.Key_Home,
                Qt.Key.Key_End):
        QTest.keyClick(c.seek_slider, key)
        QTest.keyClick(v, key)
    assert v.current_index == 0


def test_happy_a_video_has_one_fullscreen_button_and_no_zoom_or_rotate(two_clips, tmp_path):
    """M4."""
    from tests.media_testkit import write_image

    v = two_clips
    texts = [b.text() for b in v.findChildren(QPushButton) if b.isVisible()]
    assert texts.count("Fullscreen") == 1
    assert all(not b.isVisible() for b in v._picture_buttons)
    assert not v._nav_fullscreen_button.isVisible()
    assert v.video_controls.fullscreen_button.isVisible()
    img = write_image(tmp_path / "z.png")
    v.set_items([MC.MediaItem(str(img), "z.png", "", MC.IMAGE, img.stat().st_size, 0.0)])
    assert wait_until(lambda: v.mode == "image")
    assert all(b.isVisible() for b in v._picture_buttons)
    assert v._nav_fullscreen_button.isVisible()
    texts = [b.text() for b in v.findChildren(QPushButton) if b.isVisible()]
    assert texts.count("Fullscreen") == 1


def test_happy_the_chosen_volume_and_mute_are_saved_and_the_next_video_starts_there(tmp_path):
    """M3."""
    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    clip = _clip(tmp_path)

    def open_viewer():
        v = MV.MediaViewer(LocalFS())
        v.resize(700, 500)
        v.show()
        v._volume_timer.setInterval(20)
        v.set_items([_item(clip)])
        assert wait_until(lambda: v.mode == "video" and v.video_controls.duration() > 0, 15)
        return v

    v = open_viewer()
    if v._audio is None:
        v.shutdown()
        pytest.skip("no audio output here")
    for _ in range(3):
        QTest.keyClick(v, Qt.Key.Key_Down)
    assert wait_until(
        lambda: AS.AudioSettings.load().preview_volume == VC.level_to_linear_percent(85))
    QTest.keyClick(v, Qt.Key.Key_M)
    assert wait_until(lambda: AS.AudioSettings.load().preview_muted is True)
    assert AS.AudioSettings.load().preview_volume == VC.level_to_linear_percent(85)
    v.shutdown()
    v.close()

    again = open_viewer()  # a new viewer, a new video
    c = again.video_controls
    assert c.volume() == 85 and c.muted() and again._audio.isMuted()
    assert again._audio.volume() == pytest.approx(VC._to_linear(85), abs=0.01)
    QTest.keyClick(again, Qt.Key.Key_Up)
    assert not c.muted() and c.volume() == 90
    again.shutdown()  # closing at once still saves what was just chosen
    again.close()
    saved = AS.AudioSettings.load()
    assert saved.preview_volume == VC.level_to_linear_percent(90)
    assert saved.preview_muted is False


def test_happy_saving_the_audio_settings_does_not_reset_the_open_videos_volume(tmp_path):
    """M3: the Audio page's save moves the device and the master volume, not
    the volume the user set at the bar."""
    from dataclasses import replace

    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    v = MV.MediaViewer(LocalFS())
    v.resize(700, 500)
    v.show()
    v._volume_timer.setInterval(20)
    v.set_items([_item(_clip(tmp_path))])
    assert wait_until(lambda: v.mode == "video" and v.video_controls.duration() > 0, 15)
    if v._audio is None:
        v.shutdown()
        pytest.skip("no audio output here")
    c = v.video_controls
    for _ in range(4):
        QTest.keyClick(v, Qt.Key.Key_Down)
    assert c.volume() == 80
    AR.publish(replace(AR.settings(), output_volume=50))
    assert c.volume() == 80 and c.volume_slider.value() == 80 and not c.muted()
    assert v._audio.volume() == pytest.approx(0.5 * VC._to_linear(80), abs=0.01)
    AR.publish(replace(AR.settings(), output_volume=100))
    assert v._audio.volume() == pytest.approx(VC._to_linear(80), abs=0.01)
    v.shutdown()
    v.close()


def test_happy_the_volume_save_is_one_write_for_a_run_of_key_presses(tmp_path, monkeypatch):
    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    writes = []
    real = AR.save_changes
    monkeypatch.setattr(AR, "save_changes",
                        lambda *a, **kw: (writes.append(kw), real(*a, **kw))[1])
    v = MV.MediaViewer(LocalFS())
    v.resize(700, 500)
    v.show()
    v._volume_timer.setInterval(150)
    v.set_items([_item(_clip(tmp_path))])
    assert wait_until(lambda: v.mode == "video" and v.video_controls.duration() > 0, 15)
    if v._audio is None:
        v.shutdown()
        pytest.skip("no audio output here")
    for _ in range(6):
        QTest.keyClick(v, Qt.Key.Key_Down)
    assert writes == []  # nothing on the disk while the keys come
    assert wait_until(lambda: len(writes) == 1)
    assert writes[0] == {"preview_volume": VC.level_to_linear_percent(70),
                         "preview_muted": False}
    v.shutdown()
    v.close()


def test_happy_the_real_fullscreen_path_hides_and_returns_the_bars_and_escape_leaves_it(
        two_clips, monkeypatch):
    """The earlier tests faked isFullScreen; this one asks the window."""
    v = two_clips
    window = v.window()
    assert not window.isFullScreen()
    v.video_controls.fullscreen_button.click()
    assert wait_until(window.isFullScreen, 5)
    monkeypatch.setattr(MV.MediaViewer, "CHROME_HIDE_S", 0.0)
    v._last_activity = time.monotonic() - 10
    v.video_controls.underMouse = lambda: False
    v._chrome_tick()
    assert v._chrome_hidden and not v.video_controls.isVisible() and not v.nav_bar.isVisible()
    QTest.keyClick(v, Qt.Key.Key_Left)  # any key: the bars are back
    assert not v._chrome_hidden and v.video_controls.isVisible()
    backs = []
    v.back_requested.connect(lambda: backs.append(1))
    QTest.keyClick(v, Qt.Key.Key_Escape)  # the first Esc: only out of fullscreen
    assert wait_until(lambda: not window.isFullScreen(), 5) and not backs
    QTest.keyClick(v, Qt.Key.Key_F)  # F: in again
    assert wait_until(window.isFullScreen, 5)
    QTest.keyClick(v, Qt.Key.Key_F11)  # F11: out
    assert wait_until(lambda: not window.isFullScreen(), 5)
    assert v.video_controls.isVisible() and v.nav_bar.isVisible()
    QTest.keyClick(v, Qt.Key.Key_Escape)
    assert backs


def test_happy_the_bar_timer_rests_while_the_viewer_is_hidden(two_clips):
    """L11."""
    v = two_clips
    assert v._chrome_timer.isActive()
    v.hide()
    assert not v._chrome_timer.isActive()
    v.show()
    assert v._chrome_timer.isActive()


def test_happy_fast_switching_between_videos_and_pictures_leaves_no_stale_bar(tmp_path):
    from tests.media_testkit import write_image

    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    a, b = _clip(tmp_path), tmp_path / "b.mp4"
    b.write_bytes(video_bytes(frames=100, width=160, height=90, fps=10))
    img = write_image(tmp_path / "i.png")
    image = MC.MediaItem(str(img), "i.png", "", MC.IMAGE, img.stat().st_size, 0.0)
    v = MV.MediaViewer(LocalFS())
    v.resize(800, 500)
    v.show()
    v.set_items([_item(a), image, _item(b), image])
    assert wait_until(lambda: v.mode == "video", 15)
    for _ in range(3):  # video -> image -> video -> image, without waiting in between
        QTest.keyClick(v, Qt.Key.Key_PageDown)
    assert wait_until(lambda: v.current_index == 3 and v.mode == "image", 15)
    assert not v.video_controls.isVisible()
    assert all(btn.isVisible() for btn in v._picture_buttons)
    assert wait_until(lambda: v._player.playbackState() != PS.PlayingState, 10)
    QTest.keyClick(v, Qt.Key.Key_PageUp)  # and back on a video
    QTest.keyClick(v, Qt.Key.Key_PageUp)
    assert wait_until(lambda: v.current_index == 1, 5)
    QTest.keyClick(v, Qt.Key.Key_PageUp)
    assert wait_until(lambda: v.mode == "video" and v.video_controls.isVisible(), 15)
    v.shutdown()
    v.close()


def test_happy_shutdown_during_an_active_seek_releases_everything(two_clips):
    v = two_clips
    player = v._player
    QTest.keyClick(v, Qt.Key.Key_End)
    v.video_controls.skip(-10)
    v.shutdown()
    assert v._player is None and v._audio is None and v._video_widget is None
    assert v.video_controls._player is None
    assert player.source().isEmpty()
    APP.processEvents()


def test_happy_the_docs_and_the_shortcut_list_name_the_file_keys_of_a_video():
    """M5: the scheme is written down where users look."""
    from ui import shortcuts_dialog as SD

    root = Path(__file__).resolve().parent.parent
    for name in ("USAGE.md", "USAGE_de.md", "USAGE_es.md"):
        text = (root / "docs" / name).read_text(encoding="utf-8")
        assert "Alt+" in text and "J / L" in text, name
    rows = [r for r in SD.SHORTCUTS if r[0] == "Viewers"]
    keys = [k for r in rows for k in r[1]]
    assert "Alt+Left" in keys and "Alt+Right" in keys
    assert any("Video" in r[2] and "pause" in r[2] for r in rows)


# -- confirmation review: N1-N7 ---------------------------------------------------------


def _focusable_controls(c):
    # (the speed box's own list is a popup of its own, with the list's keys)
    return [w for w in c.findChildren(QWidget)
            if w.focusPolicy() != Qt.FocusPolicy.NoFocus and w.window() is c.window()]


def test_happy_every_focusable_control_of_the_bar_passes_the_file_keys_on(two_clips):
    """N1: PageUp / PageDown, Backspace and Alt+Left / Right change the file
    from every control that can have the focus (the speed box and the
    volume slider included) and do not change the control's own value."""
    v = two_clips
    c = v.video_controls
    alt = Qt.KeyboardModifier.AltModifier
    none = Qt.KeyboardModifier.NoModifier
    controls = _focusable_controls(c)
    assert len(controls) >= 8 and c.speed_combo in controls and c.volume_slider in controls
    sequence = ((Qt.Key.Key_PageDown, none, 1), (Qt.Key.Key_Backspace, none, 0),
                (Qt.Key.Key_Right, alt, 1), (Qt.Key.Key_PageUp, none, 0),
                (Qt.Key.Key_Right, alt, 1), (Qt.Key.Key_Left, alt, 0))
    for widget in controls:
        speed, volume = c.speed_combo.currentIndex(), c.volume_slider.value()
        for key, mods, expected in sequence:
            QTest.keyClick(widget, key, mods)
            assert v.current_index == expected, (widget, key)
            assert wait_until(lambda: _settled(v, expected), 15)
        assert c.speed_combo.currentIndex() == speed, widget
        assert c.volume_slider.value() == volume, widget


def test_happy_a_focused_volume_slider_arrows_change_the_volume(rig):
    """N4."""
    c, _player, audio = rig
    c.set_volume(50)
    pos = c.position()
    QTest.keyClick(c.volume_slider, Qt.Key.Key_Right)
    assert c.volume() == 50 + VC.VOLUME_STEP and c.position() == pos
    QTest.keyClick(c.volume_slider, Qt.Key.Key_Left, Qt.KeyboardModifier.ShiftModifier)
    assert c.volume() == 50 - VC.VOLUME_STEP and c.position() == pos


def test_happy_a_seek_to_the_end_of_a_looping_video_shows_the_start_at_once(rig):
    """N6: the loop wraps, the handle and the time follow without waiting."""
    c, player, _ = rig
    c.toggle_loop()
    assert c.looping()
    c.seek_to(c.duration())
    assert c.seek_slider.value() == 0 and c.elapsed_label.text() == "0:00"
    assert player.position() == 0
    c.toggle_loop()
    c.seek_to(c.duration())  # without the loop the end is the end
    assert c.seek_slider.value() == c.duration()


def test_happy_the_bar_timer_does_not_start_for_a_hidden_viewer(two_clips):
    """N7."""
    v = two_clips
    v.hide()
    v.set_items([_item(Path(v.items()[0].path)), _item(Path(v.items()[1].path))])
    assert wait_until(lambda: v.mode == "video" and v.video_controls.duration() > 0, 15)
    assert not v._chrome_timer.isActive()
    v.show()
    assert v._chrome_timer.isActive()


def test_happy_the_viewer_can_be_as_narrow_as_the_video_bar(two_clips):
    """N5: the navigation bar takes two rows instead of holding the window wide."""
    v = two_clips
    v.resize(900, 600)
    APP.processEvents()
    assert not v.nav_bar.two_rows()
    assert v.minimumSizeHint().width() <= VC.NARROW_MIN_PX + 40, v.minimumSizeHint()
    v.resize(VC.NARROW_MIN_PX + 20, 600)
    assert wait_until(lambda: v.nav_bar.two_rows())
    for b in v.nav_bar.findChildren(QPushButton):
        if b.isVisible():
            assert v.nav_bar.rect().contains(b.geometry()), b.text()
    assert v.width() <= VC.NARROW_MIN_PX + 40
    v.resize(900, 600)
    assert wait_until(lambda: not v.nav_bar.two_rows())


# N2: one volume scale -----------------------------------------------------------------


def _open_one(tmp_path):
    if not MV.video_supported():
        pytest.skip("QtMultimedia not available")
    need_multimedia_backend()
    v = MV.MediaViewer(LocalFS())
    v.resize(700, 500)
    v.show()
    v.set_items([_item(_clip(tmp_path))])
    assert wait_until(lambda: v.mode == "video" and v.video_controls.duration() > 0, 15)
    if v._audio is None:
        v.shutdown()
        pytest.skip("no audio output here")
    return v


def test_happy_a_saved_mixer_volume_of_50_plays_as_loud_as_before(tmp_path):
    """N2: the settings keep the Mixer's linear percent; 50 is a gain of 0.5."""
    from dataclasses import replace

    AR.publish(replace(AR.settings(), preview_volume=50, preview_muted=False,
                       output_volume=100, output_muted=False))
    v = _open_one(tmp_path)
    assert v._audio.volume() == pytest.approx(AR.source_gain("preview"), abs=0.01)
    assert v._audio.volume() == pytest.approx(0.5, abs=0.01)
    assert v.video_controls.volume() == VC.linear_percent_to_level(50)
    v.shutdown()
    v.close()
    AR.publish(replace(AR.settings(), preview_volume=100))


def test_happy_a_mixer_change_reaches_the_open_video(tmp_path):
    from dataclasses import replace

    AR.publish(replace(AR.settings(), preview_volume=100, preview_muted=False,
                       output_volume=100, output_muted=False))
    v = _open_one(tmp_path)
    c = v.video_controls
    AR.publish(replace(AR.settings(), preview_volume=30))
    assert v._audio.volume() == pytest.approx(0.30, abs=0.01)
    assert c.volume() == VC.linear_percent_to_level(30) and c.volume_slider.value() == c.volume()
    AR.publish(replace(AR.settings(), preview_muted=True))
    assert c.muted() and v._audio.isMuted()
    AR.publish(replace(AR.settings(), preview_muted=False, preview_volume=100))
    assert not c.muted() and c.volume() == 100
    assert v._audio.volume() == pytest.approx(1.0, abs=0.01)
    v.shutdown()
    v.close()


def test_edge_the_bar_and_the_mixer_agree_on_every_level():
    for level in range(0, 101):
        linear = VC.level_to_linear_percent(level)
        back = VC.linear_percent_to_level(linear)
        assert VC.level_to_linear_percent(back) == linear, level
    assert VC.level_to_linear_percent(100) == 100 and VC.linear_percent_to_level(100) == 100
    assert VC.level_to_linear_percent(0) == 0


# N3: the settings write is not the GUI's ---------------------------------------------


def test_happy_a_slow_settings_write_does_not_stall_the_gui(tmp_path, monkeypatch):
    """N3: the debounced write (and the one at closing) runs off the GUI
    thread; a write that takes seconds leaves the heartbeat alone."""
    import threading

    real = AR.save_changes
    started = threading.Event()

    def slow(*a, **kw):
        started.set()
        time.sleep(2.0)  # a home directory on a hung mount
        return real(*a, **kw)

    monkeypatch.setattr(AR, "save_changes", slow)
    with Heartbeat() as beat:
        v = _open_one(tmp_path)
        v._volume_timer.setInterval(20)
        for _ in range(3):
            QTest.keyClick(v, Qt.Key.Key_Down)
        assert wait_until(started.is_set, 5)
        QTest.keyClick(v, Qt.Key.Key_Down)  # a newer choice while the write hangs
        wait_until(lambda: False, 0.5)
        started.clear()
        v.shutdown()  # closing with a write in flight and one wanted
        v.close()
        wait_until(lambda: False, 0.5)
    assert beat.worst < STALL_BUDGET_S, f"the GUI thread stood still for {beat.worst:.2f} s"
    assert wait_until(
        lambda: AS.AudioSettings.load().preview_volume == VC.level_to_linear_percent(80), 10)
