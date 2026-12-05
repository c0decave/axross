"""The Messages window's settings, in ``settings.json`` beside the others:

* ``messages_notify`` - a desktop notification when a message arrives and
  its conversation is not the one in front (default on);
* ``messages_notify_text`` - the notification shows the message's text
  (default off: only who wrote; a notification can be read over a
  shoulder, and some desktops keep a history of them);
* ``messages_private`` - the presentation mode (names, numbers and texts
  hidden), for every Messages window, kept until it is switched off
  (default off);
* ``messages_companion_apk`` - a local companion APK to install instead of
  the release's (development; core.messages_companion);
* ``messages_companion_auto_update`` - a verified newer companion release
  (core.messages_companion_update) is installed by itself when a phone
  connects, once the window is idle (default off: it is offered);
* ``messages_companion_update_check`` - when companion releases were last
  asked for, and what came of it (``{"time": ..., "text": ...}``; the
  automatic check runs at most once a day).

A value of the wrong type reads as the default.
"""

from __future__ import annotations

from core import open_limits as OL

NOTIFY = "messages_notify"
NOTIFY_TEXT = "messages_notify_text"
PRIVATE = "messages_private"
COMPANION_AUTO_UPDATE = "messages_companion_auto_update"
COMPANION_UPDATE_CHECK = "messages_companion_update_check"
DEFAULT_COMPANION_AUTO_UPDATE = False
DEFAULT_NOTIFY = True
DEFAULT_NOTIFY_TEXT = False


def _bool(key: str, default: bool) -> bool:
    value = OL.read_setting(key, default)
    return value if type(value) is bool else default


def notify() -> bool:
    return _bool(NOTIFY, DEFAULT_NOTIFY)


def set_notify(on: bool) -> None:
    if type(on) is not bool:
        raise ValueError("notify must be true or false")
    OL.write_setting(NOTIFY, on)


def notify_text() -> bool:
    return _bool(NOTIFY_TEXT, DEFAULT_NOTIFY_TEXT)


def set_notify_text(on: bool) -> None:
    if type(on) is not bool:
        raise ValueError("notify text must be true or false")
    OL.write_setting(NOTIFY_TEXT, on)


def private() -> bool:
    return _bool(PRIVATE, False)


def set_private(on: bool) -> None:
    if type(on) is not bool:
        raise ValueError("private must be true or false")
    OL.write_setting(PRIVATE, on)


def companion_auto_update() -> bool:
    return _bool(COMPANION_AUTO_UPDATE, DEFAULT_COMPANION_AUTO_UPDATE)


def set_companion_auto_update(on: bool) -> None:
    if type(on) is not bool:
        raise ValueError("companion auto update must be true or false")
    OL.write_setting(COMPANION_AUTO_UPDATE, on)


__all__ = ["COMPANION_AUTO_UPDATE", "COMPANION_UPDATE_CHECK", "DEFAULT_COMPANION_AUTO_UPDATE",
           "DEFAULT_NOTIFY", "DEFAULT_NOTIFY_TEXT", "NOTIFY", "NOTIFY_TEXT", "PRIVATE",
           "companion_auto_update", "notify", "notify_text", "private",
           "set_companion_auto_update", "set_notify", "set_notify_text", "set_private"]
