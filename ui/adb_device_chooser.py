"""Which phone? - asked when an ADB connection to "any phone" finds
several (core.adb_client / core.adb_server raise ``several`` with the
phones in ``devices``): a list of model, serial, Android version (where
the adb server could ask the phone), USB port and state. axross never
takes the first one found; the connection goes to the phone chosen here,
by its serial (ui.main_window connects again with it).
"""

from __future__ import annotations

from PyQt6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.i18n import tr
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon


def several_phones(exc: BaseException | None):
    """The phones an ADB "several" error names (its ``devices``), else ()."""
    seen = 0
    while exc is not None and seen < 8:
        if getattr(exc, "kind", "") == "several" and getattr(exc, "devices", None):
            return tuple(exc.devices)
        exc = exc.__cause__ or exc.__context__
        seen += 1
    return ()


class AdbDeviceChooser(QDialog):
    """The list of *devices* (core.adb_server.ServerDevice); :attr:`serial`
    is the one chosen."""

    def __init__(self, devices, parent: QWidget | None = None, *, versions=None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Choose the Android Phone"))
        set_window_icon(self, "phone")
        self.serial = ""
        self._devices = [d for d in devices]
        layout = QVBoxLayout(self)
        note = QLabel(tr("Several phones are connected. Which one should this connection use?"))
        note.setWordWrap(True)
        layout.addWidget(note)
        self.table = QTableWidget(len(self._devices), 5, self)
        self.table.setHorizontalHeaderLabels(
            [tr("Model"), tr("Serial"), tr("Android"), tr("USB port"), tr("State")])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        versions = versions or {}
        for row, device in enumerate(self._devices):
            cells = [device.model.replace("_", " ") or "?", device.serial,
                     versions.get(device.serial, "") or tr("(shown once connected)"),
                     device.usb or "-", device.state]
            for col, text in enumerate(cells):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()
        self.table.itemDoubleClicked.connect(lambda _item: self.accept())
        layout.addWidget(self.table)
        from ui.adb_pane_switch import _reason

        waiting = [d for d in self._devices if d.state != "device"]
        for row, device in enumerate(self._devices):
            if device.state != "device":
                for col in range(5):
                    self.table.item(row, col).setToolTip(_reason(device.state))
        #: Why phones cannot be picked; all of them when none is ready.
        self.why = QLabel("")
        self.why.setWordWrap(True)
        if waiting:
            lines = [f"{d.serial}: {_reason(d.state)}" for d in waiting[:8]]
            head = (tr("None of these phones can be used yet:") if len(waiting) == len(self._devices)
                    else tr("Not every phone can be used yet:"))
            self.why.setText(head + "\n" + "\n".join(lines))
        self.why.setVisible(bool(waiting))
        layout.addWidget(self.why)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                                   | QDialogButtonBox.StandardButton.Cancel, self)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        self._ok = buttons.button(QDialogButtonBox.StandardButton.Ok)
        self._ok.setEnabled(False)
        self.table.itemSelectionChanged.connect(self._selected)
        layout.addWidget(buttons)
        self.resize(640, 280)
        add_close_corner(self)

    def _selected(self) -> None:
        rows = {index.row() for index in self.table.selectedIndexes()}
        device = self._devices[min(rows)] if rows else None
        usable = device is not None and device.state == "device"
        self._ok.setEnabled(usable)
        self.serial = device.serial if usable else ""

    def accept(self) -> None:  # noqa: D102 - only a usable phone
        if self.serial:
            super().accept()


def choose(devices, parent: QWidget | None = None, *, versions=None) -> str:
    """The serial of the phone the user chose among *devices*, "" for none."""
    dialog = AdbDeviceChooser(devices, parent, versions=versions)
    return dialog.serial if dialog.exec() == QDialog.DialogCode.Accepted else ""
