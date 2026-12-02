"""The Boot & Unlock tab of the Android Device window (ui.android_device):
what the running phone says about its bootloader and verified boot, and
the restarts into the bootloader (fastboot), fastbootd, recovery and
sideload.

Read with ``getprop`` (no root): ``ro.boot.verifiedbootstate`` (green,
yellow, orange, red), ``ro.boot.flash.locked``,
``ro.boot.vbmeta.device_state``, ``sys.oem_unlock_allowed`` (Developer
options ▸ OEM unlocking), ``ro.oem_unlock_supported``, dm-verity, the
bootloader and baseband versions, the slot, A/B and dynamic partitions,
the build, encryption and Samsung's warranty bit. A restart asks first
(with the window's countdown and production gate); after one into the
bootloader or fastbootd the Android Devices window (ui.android_hub) opens
on the phone so flashing and unlocking go on from there.
"""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QComboBox, QFormLayout, QHBoxLayout, QLabel, QPushButton

from core.i18n import tr
from ui.android_device import _Tab, _changes_allowed

#: (property, label) in the order shown.
PROPS = (
    ("ro.boot.verifiedbootstate", "Verified boot"),
    ("ro.boot.flash.locked", "Bootloader"),
    ("ro.boot.vbmeta.device_state", "Device state (vbmeta)"),
    ("sys.oem_unlock_allowed", "OEM unlocking"),
    ("ro.oem_unlock_supported", "OEM unlocking supported"),
    ("ro.boot.veritymode", "dm-verity"),
    ("ro.bootloader", "Bootloader version"),
    ("gsm.version.baseband", "Baseband version"),
    ("ro.boot.slot_suffix", "Active slot"),
    ("ro.build.ab_update", "A/B updates"),
    ("ro.boot.dynamic_partitions", "Dynamic partitions"),
    ("ro.build.type", "Build type"),
    ("ro.build.tags", "Build keys"),
    ("ro.debuggable", "Debuggable build"),
    ("ro.crypto.state", "Encryption"),
    ("ro.boot.warranty_bit", "Warranty bit (Samsung Knox)"),
)
#: Restart targets: (core.adb_device reboot mode, label).
REBOOTS = (("bootloader", "Bootloader (fastboot)"), ("fastboot", "Fastbootd (userspace fastboot)"),
           ("recovery", "Recovery"), ("sideload", "Sideload (recovery waits for an update)"),
           ("system", "Android"))
#: Restarts after which the phone is in fastboot.
INTO_FASTBOOT = ("bootloader", "fastboot")


def explain(prop: str, value: str) -> str:
    """*value* of *prop* in words."""
    value = (value or "").strip()
    if not value:
        return tr("not readable")
    if prop == "ro.boot.verifiedbootstate":
        return {"green": tr("green – locked, the phone's own system"),
                "yellow": tr("yellow – locked, a system signed with its own key"),
                "orange": tr("orange – the bootloader is unlocked, the system is not checked"),
                "red": tr("red – the system failed verification")}.get(value.lower(), value)
    if prop == "ro.boot.flash.locked":
        return {"1": tr("locked"), "0": tr("unlocked")}.get(value, value)
    if prop == "sys.oem_unlock_allowed":
        return {"1": tr("allowed – the bootloader may be unlocked (erases all data)"),
                "0": tr("off – switch on Developer options ▸ OEM unlocking before unlocking")
                }.get(value, value)
    if prop in ("ro.oem_unlock_supported", "ro.build.ab_update", "ro.boot.dynamic_partitions",
                "ro.debuggable"):
        return {"1": tr("yes"), "true": tr("yes"), "0": tr("no"), "false": tr("no")}.get(value, value)
    if prop == "ro.boot.slot_suffix":
        return value.lstrip("_").upper()
    if prop == "ro.boot.warranty_bit":
        return {"0": tr("0 – never tripped"), "1": tr("1 – tripped (an unofficial system ran)")
                }.get(value, value)
    return value


class BootTab(_Tab):
    """Boot & Unlock: the lock and verified-boot state, the restarts."""

    def __init__(self, window) -> None:
        super().__init__(window)
        form = QFormLayout()
        self.values: dict[str, QLabel] = {}
        self.props: dict[str, str] = {}
        self.loaded = False
        for prop, label in PROPS:
            value = QLabel("–", self)
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            value.setWordWrap(True)
            value.setToolTip(prop)
            self.values[prop] = value
            form.addRow(tr(label), value)
        self.layout_.addLayout(form)
        hint = QLabel(tr("Flashing, unlocking and locking happen in fastboot: restart into the "
                         "bootloader, then the Android Devices window shows the phone."), self)
        hint.setWordWrap(True)
        hint.setProperty("role", "muted")
        self.layout_.addWidget(hint)
        row = QHBoxLayout()
        self.refresh_button = QPushButton(tr("Refresh"), self)
        self.refresh_button.clicked.connect(lambda _checked=False: self.refresh())
        row.addWidget(self.refresh_button)
        self.hub_button = QPushButton(tr("All Android Devices…"), self)
        self.hub_button.setToolTip(tr("Every phone: over ADB, in fastboot, in sideload"))
        self.hub_button.clicked.connect(lambda _checked=False: self.open_hub())
        row.addWidget(self.hub_button)
        row.addStretch(1)
        self.reboot_mode = QComboBox(self)
        for mode, label in REBOOTS:
            self.reboot_mode.addItem(tr(label), mode)
        row.addWidget(self.reboot_mode)
        self.reboot_button = QPushButton(tr("Reboot…"), self)
        self.reboot_button.clicked.connect(lambda _checked=False: self.reboot())
        row.addWidget(self.reboot_button)
        self.layout_.addLayout(row)
        self.layout_.addStretch(1)
        self.finish_layout()
        if not _changes_allowed():
            self.reboot_button.setEnabled(False)
            self.reboot_button.setToolTip(tr("The paranoid security mode turns changes on a device off."))

    def showEvent(self, event) -> None:  # noqa: N802 - Qt override: read when first shown
        super().showEvent(event)
        if not self.loaded and not self.job.running:
            self.refresh()

    def refresh(self) -> None:
        names = [p for p, _label in PROPS] + ["ro.serialno"]
        self.run(lambda tools: tools.getprops(names), self._show)

    def _show(self, props: dict) -> None:
        self.loaded = True
        self.props = props
        for prop, _label in PROPS:
            self.values[prop].setText(explain(prop, props.get(prop, "")))

    def select_reboot(self, mode: str) -> None:
        index = self.reboot_mode.findData(mode)
        if index >= 0:
            self.reboot_mode.setCurrentIndex(index)

    def reboot(self) -> None:
        mode = self.reboot_mode.currentData()
        label = self.reboot_mode.currentText()
        action = tr("reboot the device into {mode}").format(mode=label)
        question = tr("Reboot the device into {mode}? Every app ends and unsaved work is lost; "
                      "the connection drops.").format(mode=label)
        if mode in INTO_FASTBOOT:
            question += " " + tr("The Android Devices window then shows the phone in fastboot.")
        if not self.confirm(tr("Reboot"), question, action, countdown=True):
            return
        from ui.android_hub import backend_serial

        # The serial the connection is bound to; the phone's own word only
        # when the connection took the first phone on USB.
        serial = backend_serial(self.window_.backend) or self.props.get("ro.serialno", "")

        def done(_out) -> None:
            self.note.setText(tr("The device is restarting. Close this connection and connect "
                                 "again once it is up."))
            if mode in INTO_FASTBOOT:
                self.open_hub(("fastboot", serial) if serial else None)

        self.run(lambda tools: tools.reboot({"mode": mode}), done)

    def open_hub(self, prefer: tuple | None = None):
        from ui.android_hub import open_hub

        return open_hub(self.window_.parent(), prefer=prefer)


__all__ = ["BootTab", "explain"]
