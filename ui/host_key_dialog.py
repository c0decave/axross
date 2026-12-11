"""Host Key Changed: the question when a server shows another host key than
the one known_hosts holds for it (core.ssh_client.HostKeyMismatchError).

Cancel stays the answer of Enter and Escape. "Remove old key and trust
the new one" opens once "I checked the new fingerprint" is ticked, and
answers core.host_key_change.REPLACE_HOST_KEY: the connect then takes the
old keys out of known_hosts (a backup kept) and connects again, accepting
only the key shown here.
"""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QCheckBox, QMessageBox, QWidget

from core.host_key_change import REPLACE_HOST_KEY
from core.i18n import tr


def changed_key_details(error) -> str:
    """What the question shows: host and port, the route, the old keys
    with file and line, the new key - fingerprints as OpenSSH prints them."""
    lines = [tr("Host: {host}, port {port}").format(host=error.hostname, port=error.port)]
    if getattr(error, "via", ""):
        lines.append(tr("Through: {via}").format(via=error.via))
    lines.append("")
    old_keys = getattr(error, "old_keys", ()) or ()
    lines.append(tr("Old key (stored):") if len(old_keys) == 1 else tr("Old keys (stored):"))
    for key in old_keys:
        lines.append(f"  {key.key_type} SHA256:{key.fingerprint}")
        lines.append("  " + tr("in {path}, line {line}").format(path=key.path, line=key.line))
    lines.append(tr("New key (shown by the server now):"))
    lines.append(f"  {error.key_type} SHA256:{error.fingerprint_sha256}")
    return "\n".join(lines)


class ChangedHostKeyDialog(QMessageBox):
    """The question; :meth:`answer` after it closed."""

    def __init__(self, error, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._error = error
        self.setIcon(QMessageBox.Icon.Warning)
        self.setWindowTitle(tr("Host Key Changed"))
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setText(tr("The host key of {host} has changed since the last connection.").format(
            host=error.hostname))
        self.setInformativeText(
            changed_key_details(error) + "\n\n"
            + tr("Replace the old key if the server was reinstalled or its keys were "
                 "rotated and you know about it. Otherwise it can be an attack: check the "
                 "new fingerprint with the server's administrator first.") + "\n\n"
            + tr("Replacing removes the old key of this host and port from known_hosts "
                 "(a backup is kept beside it), trusts the new key and connects again."))
        # (the fingerprints can be selected and copied to compare them)
        self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.cancel_button = self.addButton(QMessageBox.StandardButton.Cancel)
        self.replace_button = self.addButton(
            tr("Remove old key and trust the new one"), QMessageBox.ButtonRole.DestructiveRole)
        self.replace_button.setAutoDefault(False)
        self.replace_button.setEnabled(False)
        # (a child from the start: the box owns it, Python never deletes it twice)
        self.checked_box = QCheckBox(tr("I checked the new fingerprint"), self)
        self.checked_box.toggled.connect(self.replace_button.setEnabled)
        self.setCheckBox(self.checked_box)
        # Enter and Escape: Cancel, never the replacement.
        self.setDefaultButton(self.cancel_button)
        self.setEscapeButton(self.cancel_button)

    def answer(self) -> str | bool:
        """REPLACE_HOST_KEY when the replacement was chosen (with the box
        ticked), else False."""
        if self.clickedButton() is self.replace_button and self.checked_box.isChecked():
            return REPLACE_HOST_KEY
        return False


def ask_changed_host_key(parent: QWidget | None, error) -> str | bool:
    """Ask on the GUI thread; REPLACE_HOST_KEY or False. A No marks
    *error* declined (core.user_errors words it as the user's choice)."""
    box = ChangedHostKeyDialog(error, parent)
    try:
        box.exec()
        answer = box.answer()
    finally:
        box.deleteLater()
    error.declined = answer != REPLACE_HOST_KEY
    return answer
