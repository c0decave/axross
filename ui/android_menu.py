"""The right-click menu's Android submenu (ui.file_pane).

On a phone's pane (an ADB connection) a first-level "Android" submenu
opens the Android Device window (ui.android_device) on the tab asked
for - Info, Apps, SMS, Logcat, Screenshot, Reboot to… (Boot & Unlock) -,
Messages… opens the Messages window (ui.messages_window, when it is
there) and Fastboot… the Android Devices window (ui.android_hub). On a
phone connected for file transfer (MTP), which has no device tools, the
submenu says how to get them (USB debugging) and opens the Android
Devices window, which explains it too.
"""

from __future__ import annotations

from core.i18n import tr

#: (tab, label, tooltip) of the entries that open a tab.
TABS = (
    ("info", "Info", "Model, Android version, serial, battery, storage"),
    ("apps", "Apps", "The installed apps: start, stop, uninstall, install, back up"),
    ("sms", "SMS", "The messages of the phone's SMS store"),
    ("logcat", "Logcat", "The phone's log, filtered and searchable"),
    ("screenshot", "Screenshot", "The phone's screen"),
)


def is_mtp(backend) -> bool:
    """Whether *backend* is a phone connected for file transfer (MTP)."""
    return any(cls.__name__ == "MtpSession" for cls in type(backend).__mro__)


def _main_window(pane):
    window = pane.window()
    return window if hasattr(window, "_panes") else window.parent() if window.parent() else window


def open_hub_from(pane, prefer: tuple | None = None):
    from ui.android_hub import open_hub

    return open_hub(_main_window(pane), prefer=prefer)


def messages_window_exists() -> bool:
    """Whether the Messages window (ui.messages_window) is there."""
    import importlib.util

    try:
        return importlib.util.find_spec("ui.messages_window") is not None
    except (ImportError, ValueError):
        return False


def open_messages(pane, backend):
    from ui.messages_window import open_for_adb

    return open_for_adb(backend, pane.window())


def build_menu(pane, submenu):
    """The Android submenu for *pane* (``submenu(label)`` makes a QMenu),
    None when the pane is not a phone."""
    from ui.android_device import is_android, open_for
    from ui.icon_provider import icon

    backend = getattr(pane, "_backend", None)
    if backend is None:
        return None
    if is_android(backend):
        sub = submenu(tr("Android"))
        for tab, label, tip in TABS:
            action = sub.addAction(tr(label))
            action.setToolTip(tr(tip))
            action.setProperty("axCommand", f"android-{tab}")
            action.triggered.connect(
                lambda _checked=False, t=tab: open_for(backend, pane.window(), tab=t))
            if tab == "sms" and messages_window_exists():
                messages = sub.addAction(tr("Messages…"))
                messages.setToolTip(tr("The phone's conversations in the Messages window"))
                messages.setProperty("axCommand", "android-messages")
                messages.triggered.connect(lambda _checked=False: open_messages(pane, backend))
        sub.addSeparator()
        reboot = sub.addAction(tr("Reboot to…"))
        reboot.setToolTip(tr("Restart into the bootloader, fastbootd, recovery or sideload; the "
                             "bootloader lock and verified boot"))
        reboot.setProperty("axCommand", "android-boot")
        reboot.triggered.connect(lambda _checked=False: open_for(backend, pane.window(), tab="boot"))
        fastboot = sub.addAction(tr("Fastboot…"))
        fastboot.setToolTip(tr("The Android Devices window: phones in fastboot – flash, unlock, "
                               "slots"))
        fastboot.setProperty("axCommand", "android-fastboot")
        fastboot.triggered.connect(
            lambda _checked=False: open_hub_from(pane, prefer=("connection", id(backend))))
    elif is_mtp(backend):
        sub = submenu(tr("Android"))
        hint = sub.addAction(tr("Device Tools Need USB Debugging…"))
        hint.setToolTip(tr("This phone is connected for file transfer (MTP); its apps, log, "
                           "screen and fastboot need ADB"))
        hint.setProperty("axCommand", "android-mtp-hint")
        hint.triggered.connect(lambda _checked=False: explain_mtp(pane))
    else:
        return None
    sub.menuAction().setIcon(icon("android"))
    sub.menuAction().setProperty("axIcon", "android")
    sub.menuAction().setProperty("axCommand", "android-menu")
    return sub


def explain_mtp(pane) -> bool:
    """How an MTP phone gets the device tools; True when the user opened
    the Android Devices window from it."""
    from PyQt6.QtWidgets import QMessageBox

    from ui.plain_text import plain_message

    box = plain_message(pane, QMessageBox.Icon.Information, tr("Android Device Tools"), tr(
        "This phone is connected for file transfer (MTP): axross sees its files, not the phone. "
        "Its apps, SMS, log, screen, bootloader and fastboot need ADB:\n\n"
        "1. On the phone: Settings ▸ About phone, tap “Build number” seven times.\n"
        "2. Settings ▸ System ▸ Developer options ▸ switch on USB debugging.\n"
        "3. Plug the phone in again and allow this computer on its screen.\n\n"
        "The Android Devices window then shows it; Connect… opens it as an ADB pane."),
        QMessageBox.StandardButton.Close)
    show = box.addButton(tr("Android Devices…"), QMessageBox.ButtonRole.AcceptRole)
    box.exec()
    if box.clickedButton() is show:
        open_hub_from(pane)
        return True
    return False


__all__ = ["build_menu", "explain_mtp", "is_mtp"]
