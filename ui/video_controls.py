"""Transport controls for a video: one widget for every place a video plays.

The media viewer (ui.media_viewer) is where axross plays a video - from a
double-click in a pane, from the "View media" overview, a local file or a
remote one fetched to a private copy first. :class:`VideoControls` is the
bar under the picture: play / pause, a seek slider with the elapsed and
the total time, skip back and forward, frame step, volume and mute, speed,
loop and fullscreen - and :meth:`VideoControls.handle_key`, the keyboard.

Nothing here waits for the media backend: every call is a setter on
QMediaPlayer / QAudioOutput (an asynchronous request) or a read of the
last value the player reported; the widget follows the player's signals.
While the slider is dragged the player's position updates are ignored,
and the seeks it asks for are coalesced (:data:`SEEK_COALESCE_MS`) so a
fast drag cannot queue up requests behind a slow decoder.

The player and the audio output are *bound*, not owned (:meth:`bind`):
the viewer creates them and releases them; ``bind(None, None)`` lets go.
QtMultimedia is imported only where a player exists (the controls are made
only when it imports at all, and every method works without a player).

Keys (:meth:`VideoControls.handle_key`): Space / K play and pause, Left /
Right / J / L skip, Up / Down volume, M mute, F fullscreen, Home / End the
start and the end of the video, , / . one frame, [ / ] speed, R loop. The
files stay with the viewer: PageUp / PageDown, Alt+Left / Alt+Right and
Backspace move to the previous / next file, also while a slider or a
button of the bar has the focus.
"""

from __future__ import annotations

import logging

from PyQt6.QtCore import QEvent, QLocale, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QKeyEvent
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSlider,
    QStyle,
    QStyleOptionSlider,
    QVBoxLayout,
    QWidget,
)

from core.i18n import tr

log = logging.getLogger(__name__)

#: Seconds a skip button or a Left / Right (J / L) press moves, and with Shift.
SKIP_SMALL_S = 10
SKIP_LARGE_S = 60
#: Volume change of one Up / Down press, in percent.
VOLUME_STEP = 5
#: Playback speeds offered.
SPEEDS = (0.5, 0.75, 1.0, 1.25, 1.5, 2.0)
#: A frame's length when the file does not say its frame rate.
DEFAULT_FRAME_MS = 40
#: Seek requests of a slider drag are sent at most this often.
SEEK_COALESCE_MS = 60
#: A slider handle or label holds the place asked for until the player
#: reports a position this close to it (or this long has passed), so a slow
#: seek does not snap the handle back to where the video still is.
SEEK_TARGET_MS = 1500
SEEK_NEAR_MS = 1000
#: Below this width the bar drops the +/-60 s buttons and the percentage
#: (Shift+Left / Right still skip a minute), and it never asks for more
#: than NARROW_MIN_PX: a phone-sized or tiled window is usable.
NARROW_PX = 540
NARROW_MIN_PX = 380
#: A seek already asked for counts as the position for this long, so two
#: quick presses of "skip" add up instead of both starting from the
#: position the player has not reached yet.
PENDING_SEEK_MS = 400


def _qmp():
    """QMediaPlayer, imported when a player exists (never at construction)."""
    from PyQt6.QtMultimedia import QMediaPlayer

    return QMediaPlayer


def _to_linear(percent: int) -> float:
    """The volume slider (a perceived loudness, 0-100) as the linear gain
    QAudioOutput wants: the lower half of a linear slider is hardly heard."""
    from PyQt6.QtMultimedia import QAudio

    return float(QAudio.convertVolume(
        max(0, min(100, percent)) / 100.0, QAudio.VolumeScale.LogarithmicVolumeScale,
        QAudio.VolumeScale.LinearVolumeScale))


def level_to_linear_percent(level: int) -> int:
    """The slider's level as the linear percent the audio settings (and the
    Audio Mixer) store for a source: 50 on the Mixer plays as it always did."""
    return max(0, min(100, round(_to_linear(level) * 100)))


def linear_percent_to_level(percent: int) -> int:
    """The slider level whose gain is the Mixer's linear *percent*."""
    from PyQt6.QtMultimedia import QAudio

    if percent >= 100:
        return 100  # (Qt's conversion of 1.0 is 0.99...)
    linear = max(0, int(percent)) / 100.0
    return max(0, min(100, round(QAudio.convertVolume(
        linear, QAudio.VolumeScale.LinearVolumeScale,
        QAudio.VolumeScale.LogarithmicVolumeScale) * 100)))


def format_time(ms: int | None) -> str:
    """``m:ss`` or ``h:mm:ss``; ``--:--`` for an unknown time."""
    if ms is None or ms < 0:
        return "--:--"
    seconds = int(ms) // 1000
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes}:{secs:02d}"


class SeekSlider(QSlider):
    """A horizontal slider that jumps to where it is clicked and then
    follows the drag (the stock slider pages towards the click)."""

    def __init__(self, parent=None) -> None:
        super().__init__(Qt.Orientation.Horizontal, parent)

    def _value_at(self, x: int) -> int:
        opt = QStyleOptionSlider()
        self.initStyleOption(opt)
        groove = self.style().subControlRect(
            QStyle.ComplexControl.CC_Slider, opt, QStyle.SubControl.SC_SliderGroove, self)
        handle = self.style().subControlRect(
            QStyle.ComplexControl.CC_Slider, opt, QStyle.SubControl.SC_SliderHandle, self)
        span = max(1, groove.width() - handle.width())
        pos = x - groove.x() - handle.width() // 2
        # opt.upsideDown is the inverted appearance and a right-to-left layout
        return QStyle.sliderValueFromPosition(
            self.minimum(), self.maximum(), max(0, min(pos, span)), span, opt.upsideDown)

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt override
        if event.button() != Qt.MouseButton.LeftButton or not self.isEnabled():
            super().mousePressEvent(event)
            return
        self.setSliderDown(True)  # (sliderPressed)
        value = self._value_at(int(event.position().x()))
        self.setSliderPosition(value)  # (emits sliderMoved while the slider is down)
        event.accept()

    def mouseMoveEvent(self, event) -> None:  # noqa: N802 - Qt override
        if not self.isSliderDown():
            super().mouseMoveEvent(event)
            return
        value = self._value_at(int(event.position().x()))
        if value != self.sliderPosition():
            self.setSliderPosition(value)
        event.accept()

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt override
        if event.button() != Qt.MouseButton.LeftButton or not self.isSliderDown():
            super().mouseReleaseEvent(event)
            return
        self.setValue(self.sliderPosition())
        self.setSliderDown(False)  # (sliderReleased)
        event.accept()


#: Keys a focused slider would use itself; here they are the bar's (or the
#: viewer's), never a silent move of the handle.
_SLIDER_KEYS = frozenset({Qt.Key.Key_Left, Qt.Key.Key_Right, Qt.Key.Key_Up, Qt.Key.Key_Down,
                          Qt.Key.Key_PageUp, Qt.Key.Key_PageDown, Qt.Key.Key_Home,
                          Qt.Key.Key_End})
_ARROW_KEYS = frozenset({Qt.Key.Key_Left, Qt.Key.Key_Right, Qt.Key.Key_Up, Qt.Key.Key_Down})
#: Keys a focused speed box keeps (opening the list, focus, closing).
_COMBO_OWN_KEYS = frozenset({Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_Enter,
                             Qt.Key.Key_Tab, Qt.Key.Key_Backtab, Qt.Key.Key_Escape})
#: One press only: a held key must not flip play / pause or mute at the
#: keyboard's repeat rate.
_ONE_SHOT_KEYS = frozenset({Qt.Key.Key_Space, Qt.Key.Key_K, Qt.Key.Key_M, Qt.Key.Key_F,
                            Qt.Key.Key_R})


class VideoControls(QWidget):
    """The transport bar of a video (see the module doc)."""

    #: The fullscreen button, F and a double-click ask the window for it.
    fullscreen_requested = pyqtSignal()
    #: Any use of the controls (a key, a click): the viewer keeps them shown.
    activity = pyqtSignal()
    #: The user chose a volume (0-100) or a mute: the viewer remembers it.
    volume_chosen = pyqtSignal(int, bool)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._player = None
        self._audio = None
        self._duration = 0
        self._frame_ms = DEFAULT_FRAME_MS
        self._pending: int | None = None
        self._seek_target: int | None = None
        self._step_cursor: int | None = None
        self._narrow = False
        self._slideshow = False
        self._loop_before_slideshow: bool | None = None
        #: The volume of the slider (0-100, perceived loudness), the mute,
        #: and the master factor of the audio settings (0.0-1.0).
        self._level = 100
        self._muted = False
        self._master = 1.0
        self._pending_timer = QTimer(self)
        self._pending_timer.setSingleShot(True)
        self._pending_timer.setInterval(PENDING_SEEK_MS)
        self._pending_timer.timeout.connect(self._clear_pending)
        self._target_timer = QTimer(self)
        self._target_timer.setSingleShot(True)
        self._target_timer.setInterval(SEEK_TARGET_MS)
        self._target_timer.timeout.connect(self._clear_target)
        self._drag_timer = QTimer(self)
        self._drag_timer.setSingleShot(True)
        self._drag_timer.setInterval(SEEK_COALESCE_MS)
        self._drag_timer.timeout.connect(self._send_drag_seek)
        self._build()
        self.setMinimumWidth(NARROW_MIN_PX)
        self._refresh_all()

    # -- construction -----------------------------------------------------------
    def _build(self) -> None:
        def button(text: str, name: str, tip: str, slot) -> QPushButton:
            b = QPushButton(text)
            b.setToolTip(tip)
            b.setAccessibleName(name)
            b.setFocusPolicy(Qt.FocusPolicy.TabFocus)
            b.clicked.connect(slot)
            b.installEventFilter(self)  # the arrow keys seek, they do not move the focus
            return b

        root = QVBoxLayout(self)
        root.setContentsMargins(4, 2, 4, 2)
        root.setSpacing(2)

        seek_row = QHBoxLayout()
        self.elapsed_label = QLabel("0:00")
        self.elapsed_label.setAccessibleName(tr("Elapsed time"))
        self.seek_slider = SeekSlider()
        self.seek_slider.setRange(0, 0)
        self.seek_slider.setSingleStep(1000)
        self.seek_slider.setPageStep(10000)
        self.seek_slider.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.seek_slider.setAccessibleName(tr("Seek position"))
        self.seek_slider.setToolTip(tr("Seek: click or drag"))
        self.seek_slider.sliderMoved.connect(self._slider_moved)
        self.seek_slider.sliderReleased.connect(self._slider_released)
        self.seek_slider.installEventFilter(self)
        self.total_label = QLabel("--:--")
        self.total_label.setAccessibleName(tr("Total time"))
        seek_row.addWidget(self.elapsed_label)
        seek_row.addWidget(self.seek_slider, stretch=1)
        seek_row.addWidget(self.total_label)
        root.addLayout(seek_row)

        # Two rows (transport, then sound / speed / loop / fullscreen): the
        # bar needs about half the width of one long row.
        row = QHBoxLayout()
        self.back_large_button = button(
            "−60 s", tr("Back 60 seconds"), tr("Back 60 s (Shift+Left, Shift+J)"),
            lambda: self.skip(-SKIP_LARGE_S))
        self.back_button = button(
            "−10 s", tr("Back 10 seconds"), tr("Back 10 s (Left, J); Shift: 60 s"),
            lambda: self.skip(-self._skip_seconds()))
        self.play_button = button(
            "", tr("Play"), tr("Play (Space, K)"), self.toggle_play)
        self.forward_button = button(
            "+10 s", tr("Forward 10 seconds"), tr("Forward 10 s (Right, L); Shift: 60 s"),
            lambda: self.skip(self._skip_seconds()))
        self.forward_large_button = button(
            "+60 s", tr("Forward 60 seconds"), tr("Forward 60 s (Shift+Right, Shift+L)"),
            lambda: self.skip(SKIP_LARGE_S))
        self.frame_back_button = button(
            "◀|", tr("Previous frame"),
            tr("One frame back (,); only while the video is paused"),
            lambda: self.step_frame(-1))
        self.frame_forward_button = button(
            "|▶", tr("Next frame"),
            tr("One frame forward (.); only while the video is paused"),
            lambda: self.step_frame(+1))
        row.addStretch(1)
        for b in (self.back_large_button, self.back_button, self.play_button,
                  self.forward_button, self.forward_large_button,
                  self.frame_back_button, self.frame_forward_button):
            row.addWidget(b)
        row.addStretch(1)
        root.addLayout(row)

        row2 = QHBoxLayout()
        self.mute_button = button(
            "", tr("Mute"), tr("Mute (M)"), self.toggle_mute)
        self.volume_slider = QSlider(Qt.Orientation.Horizontal)
        self.volume_slider.setRange(0, 100)
        self.volume_slider.setFixedWidth(90)
        self.volume_slider.setSingleStep(VOLUME_STEP)
        self.volume_slider.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.volume_slider.setAccessibleName(tr("Volume"))
        self.volume_slider.setToolTip(tr("Volume (Up / Down)"))
        self.volume_slider.valueChanged.connect(self._volume_slider_changed)
        self.volume_slider.installEventFilter(self)
        self.volume_label = QLabel("100%")
        self.volume_label.setAccessibleName(tr("Volume level"))
        self.speed_combo = QComboBox()
        for rate in SPEEDS:
            self.speed_combo.addItem(f"{QLocale().toString(rate, 'g', 3)}×", rate)
        self.speed_combo.setCurrentIndex(SPEEDS.index(1.0))
        self.speed_combo.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.speed_combo.setAccessibleName(tr("Playback speed"))
        self.speed_combo.setToolTip(
            tr("Playback speed ([ slower, ] faster); the pitch may change with it, "
               "depending on the multimedia backend"))
        self.speed_combo.activated.connect(self._speed_chosen)
        self.speed_combo.installEventFilter(self)  # letters stay shortcuts here
        self.loop_button = button(
            tr("Loop"), tr("Loop"), tr("Repeat the video (R)"), self.toggle_loop)
        self.loop_button.setCheckable(True)
        self.fullscreen_button = button(
            tr("Fullscreen"), tr("Fullscreen"), tr("Fullscreen (F, F11); Esc leaves it"),
            self.fullscreen_requested.emit)
        row2.addStretch(1)
        for w in (self.mute_button, self.volume_slider, self.volume_label,
                  self.speed_combo, self.loop_button, self.fullscreen_button):
            row2.addWidget(w)
        row2.addStretch(1)
        root.addLayout(row2)

        self.state_label = QLabel("")
        self.state_label.setTextFormat(Qt.TextFormat.PlainText)  # errors carry file names
        self.state_label.setProperty("role", "muted")
        self.state_label.setAccessibleName(tr("Playback state"))
        self.state_label.setWordWrap(True)
        root.addWidget(self.state_label)

        # Tab order: transport, slider, volume, speed, loop, fullscreen.
        order = (self.back_large_button, self.back_button, self.play_button,
                 self.forward_button, self.forward_large_button, self.frame_back_button,
                 self.frame_forward_button, self.seek_slider, self.mute_button,
                 self.volume_slider, self.speed_combo, self.loop_button,
                 self.fullscreen_button)
        for first, second in zip(order, order[1:]):
            QWidget.setTabOrder(first, second)

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(event)
        narrow = event.size().width() < NARROW_PX
        if narrow != self._narrow:
            self._narrow = narrow
            for w in (self.back_large_button, self.forward_large_button, self.volume_label):
                w.setVisible(not narrow)  # (Shift+arrow still skips a minute)

    # -- binding ------------------------------------------------------------------
    def bind(self, player, audio) -> None:
        """Follow *player* (a QMediaPlayer) and *audio* (its QAudioOutput, or
        None for a machine without one); ``bind(None, None)`` lets go. The
        volume and mute the bar holds are put on the new output."""
        old = self._player
        if old is not None:
            for sig, slot in self._player_connections(old):
                try:
                    sig.disconnect(slot)
                except (TypeError, RuntimeError):
                    pass
        self._player, self._audio = player, audio
        self._pending = None
        self._seek_target = None
        self._step_cursor = None
        self._duration = 0
        if player is not None:
            for sig, slot in self._player_connections(player):
                sig.connect(slot)
        self._apply_audio()
        self._refresh_all()

    def _player_connections(self, player):
        return [
            (player.positionChanged, self._position_changed),
            (player.durationChanged, self._duration_changed),
            (player.playbackStateChanged, self._state_changed),
            (player.mediaStatusChanged, self._status_changed),
            (player.seekableChanged, self._seekable_changed),
            (player.playbackRateChanged, self._rate_changed),
            (player.errorOccurred, self._error),
            (player.metaDataChanged, self._meta_changed),
        ]

    # -- reading the player ---------------------------------------------------------
    def _playing(self) -> bool:
        return (self._player is not None
                and self._player.playbackState() == _qmp().PlaybackState.PlayingState)

    def _paused(self) -> bool:
        return (self._player is not None
                and self._player.playbackState() == _qmp().PlaybackState.PausedState)

    def _seekable(self) -> bool:
        return self._player is not None and bool(self._player.isSeekable())

    def duration(self) -> int:
        return self._duration

    def position(self) -> int:
        """Where the video is: a seek just asked for counts as reached."""
        if self._pending is not None:
            return self._pending
        return int(self._player.position()) if self._player is not None else 0

    # -- player signals ----------------------------------------------------------------
    def _position_changed(self, ms: int) -> None:
        if self.seek_slider.isSliderDown():
            return  # the drag decides the handle while it lasts
        if self._seek_target is not None:
            if abs(int(ms) - self._seek_target) > SEEK_NEAR_MS:
                return  # a slow seek: the handle stays where it was sent
            self._clear_target()
        self.seek_slider.blockSignals(True)
        self.seek_slider.setValue(int(ms))
        self.seek_slider.blockSignals(False)
        self.elapsed_label.setText(format_time(ms))

    def _duration_changed(self, ms: int) -> None:
        self._duration = max(0, int(ms))
        self.seek_slider.setRange(0, min(self._duration, 2**31 - 1))
        self.total_label.setText(format_time(self._duration if self._duration else None))
        self._refresh_enabled()

    def _state_changed(self, _state=None) -> None:
        self._step_cursor = None
        self._refresh_play()
        self._refresh_enabled()
        self._refresh_state_text()

    def _status_changed(self, _status=None) -> None:
        self._refresh_state_text()
        self._refresh_enabled()

    def _seekable_changed(self, _seekable=None) -> None:
        self._refresh_enabled()

    def _rate_changed(self, rate: float) -> None:
        index = min(range(len(SPEEDS)), key=lambda i: abs(SPEEDS[i] - rate))
        if abs(SPEEDS[index] - rate) < 1e-6:
            self.speed_combo.setCurrentIndex(index)

    def _error(self, _error=None, text: str = "") -> None:
        self._refresh_state_text(text)

    def _meta_changed(self) -> None:
        """The frame rate, when the file says it (frame step length)."""
        try:
            from PyQt6.QtMultimedia import QMediaMetaData

            rate = float(self._player.metaData().value(QMediaMetaData.Key.VideoFrameRate) or 0)
        except Exception:  # noqa: BLE001 - no meta data: the default frame length
            rate = 0.0
        self._frame_ms = max(1, round(1000 / rate)) if 1.0 <= rate <= 240.0 else DEFAULT_FRAME_MS

    # -- refresh -------------------------------------------------------------------------
    def _refresh_all(self) -> None:
        self._refresh_play()
        self._refresh_volume()
        self._refresh_enabled()
        self._refresh_state_text()
        if self._player is None:
            self._duration = 0
            self.seek_slider.setRange(0, 0)
            self.seek_slider.setValue(0)
            self.elapsed_label.setText(format_time(0))
            self.total_label.setText(format_time(None))
        else:
            self._duration_changed(self._player.duration())
            self._position_changed(self._player.position())
            self._rate_changed(self._player.playbackRate())
            self._sync_loop_button()

    def _icon(self, which):
        return self.style().standardIcon(which)

    def _refresh_play(self) -> None:
        playing = self._playing()
        self.play_button.setIcon(self._icon(
            QStyle.StandardPixmap.SP_MediaPause if playing else QStyle.StandardPixmap.SP_MediaPlay))
        name = tr("Pause") if playing else tr("Play")
        self.play_button.setAccessibleName(name)
        self.play_button.setToolTip(
            tr("Pause (Space, K)") if playing else tr("Play (Space, K)"))

    def _refresh_volume(self) -> None:
        have = self._audio is not None
        for w in (self.mute_button, self.volume_slider, self.volume_label):
            w.setEnabled(have)
        if not have:
            self.volume_label.setText("—")
            self.mute_button.setIcon(self._icon(QStyle.StandardPixmap.SP_MediaVolumeMuted))
            self.mute_button.setToolTip(tr("No audio output"))
            return
        percent, muted = self._level, self._muted
        self.volume_slider.blockSignals(True)
        self.volume_slider.setValue(percent)
        self.volume_slider.blockSignals(False)
        self.volume_label.setText(f"{percent}%")
        self.mute_button.setIcon(self._icon(
            QStyle.StandardPixmap.SP_MediaVolumeMuted if muted or percent == 0
            else QStyle.StandardPixmap.SP_MediaVolume))
        self.mute_button.setAccessibleName(tr("Unmute") if muted else tr("Mute"))
        self.mute_button.setToolTip(tr("Unmute (M)") if muted else tr("Mute (M)"))

    def _refresh_enabled(self) -> None:
        have = self._player is not None
        seekable = self._seekable()
        self.play_button.setEnabled(have)
        self.seek_slider.setEnabled(seekable and self._duration > 0)
        for b in (self.back_button, self.back_large_button, self.forward_button,
                  self.forward_large_button):
            b.setEnabled(seekable)
        frames = seekable and self._paused()
        for b in (self.frame_back_button, self.frame_forward_button):
            b.setEnabled(frames)
        self.speed_combo.setEnabled(have)
        self.loop_button.setEnabled(have and not self._slideshow)
        self.loop_button.setToolTip(
            tr("Not while a slideshow runs") if self._slideshow else tr("Repeat the video (R)"))
        self.fullscreen_button.setEnabled(True)

    def state_text(self) -> str:
        return self.state_label.text()

    def _refresh_state_text(self, error: str = "") -> None:
        player = self._player
        if player is None:
            self.state_label.setText("")
            return
        MP = _qmp()
        status = player.mediaStatus()
        MS = MP.MediaStatus
        if player.error() != MP.Error.NoError or status == MS.InvalidMedia:
            text = tr("Error: {message}").format(
                message=error or player.errorString() or tr("unsupported or broken video"))
        elif status in (MS.LoadingMedia, MS.NoMedia):
            text = tr("Loading…")
        elif status in (MS.StalledMedia, MS.BufferingMedia):
            text = tr("Buffering…")
        elif status == MS.EndOfMedia:
            text = tr("Ended")
        elif self._playing():
            text = tr("Playing")
        elif self._paused():
            text = tr("Paused")
        else:
            text = tr("Stopped")
        self.state_label.setText(text)
        self.state_label.setAccessibleDescription(text)

    # -- actions ------------------------------------------------------------------------
    def toggle_play(self) -> None:
        if self._player is None:
            return
        if self._playing():
            self._player.pause()
        else:
            self._player.play()
        self.activity.emit()

    def play(self) -> None:
        if self._player is not None:
            self._player.play()

    def pause(self) -> None:
        if self._player is not None:
            self._player.pause()

    def _clear_pending(self) -> None:
        self._pending = None

    def _clear_target(self) -> None:
        self._seek_target = None
        self._target_timer.stop()

    def _asked(self, ms: int) -> None:
        """A position was asked of the player: it counts as the position for
        a moment, and the handle holds it until the player gets there."""
        self._pending = ms
        self._pending_timer.start()
        self._seek_target = ms
        self._target_timer.start()

    def seek_to(self, ms: int) -> None:
        """Ask the player for *ms* (clamped to the video); never waits."""
        if self._player is None or not self._seekable():
            return
        top = self._duration if self._duration > 0 else max(0, ms)
        ms = max(0, min(int(ms), top))
        self._step_cursor = None
        if self._duration > 0 and ms >= self._duration and self.looping():
            ms = 0  # the end of a looping video is its start: the handle follows at once
        self._asked(ms)
        self._player.setPosition(ms)
        if not self.seek_slider.isSliderDown():
            self.seek_slider.blockSignals(True)
            self.seek_slider.setValue(ms)
            self.seek_slider.blockSignals(False)
            self.elapsed_label.setText(format_time(ms))
        self.activity.emit()

    def skip(self, seconds: int) -> None:
        self.seek_to(self.position() + int(seconds) * 1000)

    @staticmethod
    def _skip_seconds() -> int:
        shift = QApplication.keyboardModifiers() & Qt.KeyboardModifier.ShiftModifier
        return SKIP_LARGE_S if shift else SKIP_SMALL_S

    def step_frame(self, direction: int) -> bool:
        """One frame back (-1) or forward (+1) while paused. Qt has no frame
        step: this seeks by one frame length (the file's frame rate, else
        25 fps). A backend may show the keyframe before the asked position,
        so the steps count from the position the last step asked for, not
        from the one the player reports - repeated steps always go on.
        False when the video is not paused or cannot seek."""
        if not (self._paused() and self._seekable()):
            return False
        base = self._step_cursor if self._step_cursor is not None else self.position()
        self.seek_to(base + (self._frame_ms if direction > 0 else -self._frame_ms))
        self._step_cursor = self._pending
        return True

    # -- volume ------------------------------------------------------------------------------
    def volume(self) -> int:
        return self._level

    def muted(self) -> bool:
        return self._muted

    def set_audio_state(self, level: int, muted: bool, master: float = 1.0) -> None:
        """Take the volume (the slider's 0-100) and mute, and the master
        factor of the audio settings, without telling anyone it was a choice."""
        self._level = max(0, min(100, int(level)))
        self._muted = bool(muted)
        self._master = max(0.0, min(1.0, float(master)))
        self._apply_audio()
        self._refresh_volume()

    def set_master(self, master: float) -> None:
        """The audio settings' master volume changed; the video's own volume
        and mute stay as the user left them."""
        self._master = max(0.0, min(1.0, float(master)))
        self._apply_audio()

    def _apply_audio(self) -> None:
        if self._audio is None:
            return
        try:
            self._audio.setVolume(self._master * _to_linear(self._level))
            self._audio.setMuted(self._muted)
        except Exception:  # noqa: BLE001 - a broken output must not break the bar
            log.warning("the audio output refused the volume", exc_info=True)

    def set_volume(self, percent: int) -> None:
        if self._audio is None:
            return
        self._level = max(0, min(100, int(percent)))
        if self._level > 0:
            self._muted = False
        self._apply_audio()
        self._refresh_volume()
        self.volume_chosen.emit(self._level, self._muted)
        self.activity.emit()

    def change_volume(self, delta: int) -> None:
        if self._audio is None:
            return
        self.set_volume(self._level + delta)

    def _volume_slider_changed(self, value: int) -> None:
        self.set_volume(value)

    def toggle_mute(self) -> None:
        if self._audio is None:
            return
        self._muted = not self._muted
        self._apply_audio()
        self._refresh_volume()
        self.volume_chosen.emit(self._level, self._muted)
        self.activity.emit()

    # -- speed and loop ---------------------------------------------------------------------------
    def set_speed(self, rate: float) -> None:
        if self._player is not None:
            self._player.setPlaybackRate(float(rate))
        self.activity.emit()

    def _speed_chosen(self, index: int) -> None:
        self.set_speed(float(self.speed_combo.itemData(index)))

    def change_speed(self, direction: int) -> None:
        index = self.speed_combo.currentIndex() + (1 if direction > 0 else -1)
        index = max(0, min(index, len(SPEEDS) - 1))
        self.speed_combo.setCurrentIndex(index)
        self.set_speed(SPEEDS[index])

    def speed(self) -> float:
        return float(SPEEDS[self.speed_combo.currentIndex()])

    def toggle_loop(self) -> None:
        if self._player is None or self._slideshow:
            self._sync_loop_button()
            return
        MP = _qmp()
        looping = self._player.loops() != MP.Loops.Once
        self._player.setLoops(MP.Loops.Once if looping else MP.Loops.Infinite)
        self._sync_loop_button()
        self.activity.emit()

    def looping(self) -> bool:
        return self._player is not None and self._player.loops() != _qmp().Loops.Once

    def _sync_loop_button(self) -> None:
        self.loop_button.setChecked(self.looping())

    def set_slideshow(self, running: bool) -> None:
        """A running slideshow moves on at the end of a video, so a loop
        would hold it for good: the loop is off and cannot be set then (and
        is back as it was when the slideshow stops)."""
        running = bool(running)
        if running and not self._slideshow:
            self._loop_before_slideshow = self.looping()
            if self._loop_before_slideshow:
                self._player.setLoops(_qmp().Loops.Once)
        elif not running and self._slideshow:
            if self._loop_before_slideshow and self._player is not None:
                self._player.setLoops(_qmp().Loops.Infinite)
            self._loop_before_slideshow = None
        self._slideshow = running
        self._sync_loop_button()
        self._refresh_enabled()

    def new_media(self) -> None:
        """A new video was loaded into the bound player: state of the old one
        (a pending seek, the slider) is dropped."""
        self._pending = None
        self._step_cursor = None
        self._pending_timer.stop()
        self._clear_target()
        self._drag_timer.stop()
        self._frame_ms = DEFAULT_FRAME_MS
        self._refresh_all()

    # -- the slider ----------------------------------------------------------------------
    def _slider_moved(self, value: int) -> None:
        self.elapsed_label.setText(format_time(value))
        if not self._drag_timer.isActive():
            self._drag_timer.start()
        self.activity.emit()

    def _send_drag_seek(self) -> None:
        if self._player is not None and self.seek_slider.isSliderDown():
            self._step_cursor = None
            self._asked(self.seek_slider.sliderPosition())
            self._player.setPosition(self._pending)

    def _slider_released(self) -> None:
        self._drag_timer.stop()
        self.seek_to(self.seek_slider.sliderPosition())

    # -- the keyboard ------------------------------------------------------------------------
    def handle_key(self, event: QKeyEvent) -> bool:
        """Act on a video key; True when it was one (and was acted on).
        Space / K play-pause, Left / Right and J / L skip 10 s (Shift: 60 s),
        Up / Down volume, M mute, F fullscreen, Home / End the start and the
        end of the video (End does nothing while the length is unknown),
        , / . frame step while paused, [ / ] speed, R loop. A held key does
        not repeat Space, K, M, F or R. Esc, PageUp / PageDown, Backspace and
        any key with Ctrl, Alt or Meta are the viewer's (files, window)."""
        key = event.key()
        mods = event.modifiers()
        if mods & (Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.AltModifier
                   | Qt.KeyboardModifier.MetaModifier):
            return False
        K = Qt.Key
        if event.isAutoRepeat() and key in _ONE_SHOT_KEYS:
            return True  # taken, and nothing done
        shift = bool(mods & Qt.KeyboardModifier.ShiftModifier)
        step = SKIP_LARGE_S if shift else SKIP_SMALL_S
        if key in (K.Key_Space, K.Key_K):
            self.toggle_play()
        elif key in (K.Key_Left, K.Key_J):
            self.skip(-step)
        elif key in (K.Key_Right, K.Key_L):
            self.skip(step)
        elif key == K.Key_Up:
            self.change_volume(VOLUME_STEP * (2 if shift else 1))
        elif key == K.Key_Down:
            self.change_volume(-VOLUME_STEP * (2 if shift else 1))
        elif key == K.Key_M:
            self.toggle_mute()
        elif key == K.Key_F:
            self.fullscreen_requested.emit()
        elif key == K.Key_Home:
            self.seek_to(0)
        elif key == K.Key_End:
            if self._duration > 0:  # an unknown length has no end to go to
                self.seek_to(self._duration)
        elif key == K.Key_Comma:
            self.step_frame(-1)
        elif key == K.Key_Period:
            self.step_frame(+1)
        elif key == K.Key_BracketLeft:
            self.change_speed(-1)
        elif key == K.Key_BracketRight:
            self.change_speed(+1)
        elif key == K.Key_R:
            self.toggle_loop()
        else:
            return False
        self.activity.emit()
        return True

    def _forward_key(self, event) -> None:
        """A key the bar does not take but a focused slider or button would
        swallow (PageUp / PageDown, Alt+arrows): the viewer gets it."""
        parent = self.parentWidget()
        if parent is not None:
            QApplication.sendEvent(parent, event)

    @staticmethod
    def _is_file_key(event) -> bool:
        """PageUp / PageDown, Backspace and Alt+Left / Right: the viewer's
        (previous / next file), whichever control of the bar has the focus."""
        key, mods = event.key(), event.modifiers()
        if key in (Qt.Key.Key_PageUp, Qt.Key.Key_PageDown, Qt.Key.Key_Backspace):
            return True
        return bool(mods & Qt.KeyboardModifier.AltModifier) and key in (
            Qt.Key.Key_Left, Qt.Key.Key_Right)

    def eventFilter(self, obj, event) -> bool:  # noqa: N802 - Qt override
        if event.type() != QEvent.Type.KeyPress:
            return super().eventFilter(obj, event)
        key = event.key()
        if obj not in self._focus_controls():
            return super().eventFilter(obj, event)
        if self._is_file_key(event):
            self._forward_key(event)  # (the control would step its own value)
            return True
        mods = event.modifiers()
        plain = not mods & (Qt.KeyboardModifier.ControlModifier
                            | Qt.KeyboardModifier.AltModifier | Qt.KeyboardModifier.MetaModifier)
        if obj is self.volume_slider and plain and key in (Qt.Key.Key_Left, Qt.Key.Key_Right):
            step = VOLUME_STEP * (2 if mods & Qt.KeyboardModifier.ShiftModifier else 1)
            self.change_volume(step if key == Qt.Key.Key_Right else -step)
            return True
        if obj is self.speed_combo:
            if key in _COMBO_OWN_KEYS:
                return False
            return self.handle_key(event)  # (letters and [ ] are not a search here)
        if obj in (self.seek_slider, self.volume_slider):
            keys = _SLIDER_KEYS  # the slider would move its handle without seeking
        else:
            keys = _ARROW_KEYS  # the arrows would move the focus out of the bar
        if key not in keys:
            return False
        if not self.handle_key(event):
            self._forward_key(event)
        return True

    def _focus_controls(self) -> list:
        """Every control of the bar that can take the keyboard focus."""
        return [w for w in self.findChildren(QWidget)
                if w.focusPolicy() != Qt.FocusPolicy.NoFocus]

    def release(self) -> None:
        """Let go of the player (the viewer is closing)."""
        self._pending_timer.stop()
        self._target_timer.stop()
        self._drag_timer.stop()
        self.bind(None, None)


__all__ = ["VideoControls", "SeekSlider", "format_time", "SPEEDS", "SKIP_SMALL_S",
           "SKIP_LARGE_S", "VOLUME_STEP"]
