"""New Shell ▾ - a terminal pane's header menu: a local shell, or a shell
on a host that is open anywhere in this axross right now.

The user: "when shells are open as panes, a dropdown there should open a
shell on a host that is open anyway - via a shell, SFTP or telnet".

* The list is built as the menu opens (``aboutToShow``), from the file
  panes and the terminal panes of every workspace, detached ones too:
  one entry per host (core.terminal_here.group_shell_hosts), with its
  protocol, ``user@host`` and where it is open.
* A shell opens exactly as *Open Terminal Here* opens one: a new channel
  on the SSH transport the ConnectionManager already holds - no new
  login, no password asked or passed anywhere - or, for Telnet (Cisco
  too), rsh (rlogin), ADB and WinRM, a shell of core.remote_shell with
  the credentials the open session holds (nothing asked) - in a new
  terminal pane beside this one. From a file pane it starts in that
  pane's folder (core.terminal_here.remote_cd_command, sent by the shell
  itself; WinRM: Set-Location); from a terminal pane in the folder that
  one was sent to. The new pane takes its own reference on the saved
  connection and gives it back when it closes
  (TerminalPaneWidget._hold_live_session / shutdown).
* One entry per SSH transport or remote-shell opener (one per session,
  core.terminal_here.group_shell_hosts): a click opens on that one or not
  at all - never on another that happened to share a profile name or a
  label.
* Connections without a shell (FTP, WebDAV, S3, WMI, ...) are listed
  disabled, the reason as tooltip: a host the user sees open in a pane
  but not in the menu would look like a bug, so the menu says why.
* The same list is the toolbar's *Terminal Pane on Host* submenu (also in
  the Pane menu, so the keyboard reaches it).
* Nothing here goes on the network: the list reads attributes, and
  paramiko's ``is_active()`` is a flag, as is a remote-shell opener's. A connection that closed after
  the menu was built is checked again at the click; when every place it
  was open is gone, a message says so and nothing opens.
"""

from __future__ import annotations

import logging
import re
import weakref
from pathlib import Path

from PyQt6 import sip
from PyQt6.QtWidgets import QMenu, QMessageBox

from core import remote_shell as RS
from core import terminal_here as TH
from core.i18n import tr

log = logging.getLogger(__name__)

#: The longest folder a menu entry shows (its end: the last folders).
PLACE_FOLDER_CHARS = 32


#: The widest a menu entry gets, in average characters of the menu's
#: font; the tooltip keeps the whole of it.
MENU_TEXT_CHARS = 64

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _menu_text(text: str, metrics=None) -> str:
    """*text* as a QAction shows it: one line, a tab or another control
    character as a space (after a tab Qt draws a fake shortcut column),
    cut in its middle to MENU_TEXT_CHARS, an ``&`` as itself."""
    from PyQt6.QtCore import Qt

    from ui.plain_text import one_line

    text = _CONTROL.sub(" ", one_line(_CONTROL.sub(" ", text)))
    if metrics is not None:
        room = metrics.averageCharWidth() * MENU_TEXT_CHARS
        text = metrics.elidedText(text, Qt.TextElideMode.ElideMiddle, room)
    elif len(text) > MENU_TEXT_CHARS:
        half = (MENU_TEXT_CHARS - 1) // 2
        text = text[:half] + "…" + text[-half:]
    return text.replace("&", "&&")


def _short_folder(folder: str) -> str:
    if len(folder) <= PLACE_FOLDER_CHARS:
        return folder
    return "…" + folder[-(PLACE_FOLDER_CHARS - 1):]


def _weak(obj):
    try:
        return weakref.ref(obj)
    except TypeError:  # (no weak reference: held for the menu's life)
        return lambda: obj


class _Origin:
    """Where a source is open: the pane, held weakly, and for a file pane
    the backend it showed (a pane may be switched to another one)."""

    __slots__ = ("pane", "backend")

    def __init__(self, pane, backend=None) -> None:
        self.pane = weakref.ref(pane)
        self.backend = _weak(backend) if backend is not None else None


def _transport_live(transport) -> bool:
    try:
        return transport is not None and bool(transport.is_active())
    except Exception:  # noqa: BLE001 - a broken transport has no shell
        return False


def collect_sources(win, current=None) -> list[TH.ShellSource]:
    """Every place a host is open in *win* (the main window): its file
    panes, then its remote terminal panes - those in *current*'s workspace
    (else the one on screen) first. *current*: the pane the menu is for
    (a terminal pane's New Shell, the focused pane for the toolbar's)."""
    several = len(getattr(win, "_workspaces", ())) > 1
    here = win.workspace_of(current) if current is not None else None
    if here is None:
        here = getattr(win, "_current_ws", None)

    def where(pane, text: str) -> str:
        ws = win.workspace_of(pane) if several else None
        if ws is not None and ws is not here:
            return tr("{place} in {workspace}").format(place=text, workspace=ws.name)
        return text

    def first_here(panes):
        return sorted(panes, key=lambda p: win.workspace_of(p) is not here)

    sources: list[TH.ShellSource] = []
    profiles = getattr(win, "_pane_profiles", {})
    # When each place was opened (the window's lists keep that order,
    # whatever workspace shows): numbers alike entries the same way always.
    opened = {id(p): n for n, p in enumerate([*win._panes, *win._terminal_panes])}
    for pane in first_here(list(win._panes)):
        backend = pane.backend
        profile = profiles.get(pane)
        described = TH.describe_backend(backend, profile)
        if described is None:
            continue  # (a local folder, a RAM disk: Local Shell is the entry)
        protocol, user, host, port = described
        transport = TH.shell_transport(backend)
        folder = pane.current_path or ""
        place = tr("file pane {folder}").format(folder=_short_folder(folder)) if folder \
            else tr("file pane")
        sources.append(TH.ShellSource(
            _Origin(pane, backend), protocol=protocol, user=user, host=host, port=port,
            profile_name=getattr(profile, "name", "") or "",
            transport=transport,
            reason="" if transport is not None else TH.host_no_shell_reason(backend, protocol),
            place=where(pane, place), order=opened.get(id(pane), 0)))
    for term in first_here(list(win._terminal_panes)):
        if term.is_local:
            continue
        transport = term.transport
        if not _transport_live(transport):
            continue  # (connecting, or down: it reconnects itself)
        profile = term.profile
        described = TH.describe_backend(None, profile) if profile is not None else None
        if described is None and RS.is_opener(transport):
            described = TH.describe_backend(transport.backend, None)
        place = tr("this terminal") if term is current else tr("terminal")
        if described is not None:
            protocol, user, host, port = described
            target = ""
        else:
            protocol, user, host, port = "ssh", "", "", 0
            label = term.session_label
            target = label.split(": ", 1)[1] if label.startswith("SSH: ") else label
        sources.append(TH.ShellSource(
            _Origin(term), protocol=protocol, user=user, host=host, port=port,
            profile_name=getattr(profile, "name", "") or "",
            transport=transport, place=where(term, place), target_text=target,
            order=opened.get(id(term), 0)))
    return sources


def fill_menu(win, anchor, menu: QMenu) -> list[TH.ShellHost]:
    """Fill *menu* (cleared by the caller) for *anchor* - the terminal pane
    whose New Shell it is, or the focused pane for the toolbar's Terminal
    Pane on Host (None: no pane): Local Shell, the hosts with a shell,
    then those without one, disabled, their reason as tooltip. Returns
    the hosts listed."""
    from ui.menu_tips import set_enabled

    metrics = menu.fontMetrics()
    local = menu.addAction(tr("Local Shell"))
    local.setToolTip(tr("A local shell in your home folder"))
    local.triggered.connect(lambda _c=False, w=win, a=anchor: open_local(w, a))
    hosts = TH.group_shell_hosts(collect_sources(win, anchor))
    menu.addSeparator()
    shells = [h for h in hosts if h.has_shell]
    if not shells:
        set_enabled(menu.addAction(tr("No open connection with a shell")), False,
                    tr("No SSH (SFTP / SCP), Telnet, rsh, ADB or WinRM connection is open in "
                       "axross: connect to a host first."))
    for host in shells:
        action = menu.addAction(_menu_text(host.label(), metrics))
        tip = [host.label(), _how_it_opens(host.lead.transport)]
        if len(host.places) > 1:
            tip.append(tr("Open in: {places}").format(places=", ".join(host.places)))
        lead = host.lead
        if lead.profile_name:
            tip.append(tr("Saved connection: {name}").format(name=lead.profile_name))
        action.setToolTip(_tooltip(tip))
        action.triggered.connect(lambda _c=False, w=win, h=host, a=anchor: open_on_host(w, h, a))
    without = [h for h in hosts if not h.has_shell]
    if without:
        menu.addSeparator()
        for host in without:
            text = tr("{entry} – no shell").format(entry=host.label())
            action = menu.addAction(_menu_text(text, metrics))
            set_enabled(action, False, _tooltip([text, host.reason]))
            action.setStatusTip(host.reason)
    return hosts


def _how_it_opens(transport) -> str:
    """A menu entry's tooltip line: how its shell is opened - and when the
    connection is cleartext, that it is."""
    if not RS.is_opener(transport):
        return tr("A new shell on this connection (no new login), in a new terminal pane.")
    text = transport.short_tip()
    if transport.unencrypted():
        text += "\n" + tr("Unencrypted: anyone on the network can read what is typed and "
                          "shown.")
    return text


def _tooltip(lines: list[str]) -> str:
    """*lines* as a plain-text tooltip, a control character in one (a tab
    in a server's folder name) a space."""
    from ui.plain_text import plain_tooltip

    return plain_tooltip("\n".join(_CONTROL.sub(" ", line) for line in lines))


def _beside(win, anchor):
    """*anchor* when it is still one of the window's panes (file or
    terminal), else None (the new pane then goes where a new terminal goes)."""
    if anchor is None or sip.isdeleted(anchor):
        return None
    if anchor in win._terminal_panes or anchor in win._panes:
        return anchor
    return None


def open_local(win, anchor=None):
    """Local Shell: a new local shell at home, beside *anchor*."""
    return win._open_terminal_pane_at(None, str(Path.home()), beside=_beside(win, anchor))


def open_on_host(win, host: TH.ShellHost, anchor=None):
    """A new terminal pane on *host*'s own SSH transport (or remote-shell
    opener) beside *anchor*,
    from a place still open on it: a file pane's (in its folder now),
    else a terminal pane's (in the folder that one was sent to). Never
    from another transport. None, and a message, when that transport or
    every place on it is gone."""
    from ui.file_pane import FilePaneWidget
    from ui.terminal_pane import TerminalPaneWidget

    beside = _beside(win, anchor)
    transport = host.lead.transport
    if transport is not None and _transport_live(transport):
        for source in host.openers():
            origin = source.ref
            pane = origin.pane() if isinstance(origin, _Origin) else None
            if pane is None or sip.isdeleted(pane):
                continue
            if isinstance(pane, FilePaneWidget):
                backend = origin.backend() if origin.backend is not None else None
                if pane not in win._panes or backend is None or pane.backend is not backend:
                    continue
                if TH.shell_transport(backend) is not transport:
                    continue
                new = win._open_terminal_pane_at(pane, pane.current_path or None,
                                                 beside=beside if beside is not None else pane)
                if new is not None:
                    return new
            elif isinstance(pane, TerminalPaneWidget):
                if pane not in win._terminal_panes or pane.transport is not transport:
                    continue
                return win._reopen_terminal_pane(pane, beside=beside)
    log.info("New Shell: %s is no longer open", host.target())
    from ui.plain_text import as_written

    parent = beside.window() if beside is not None else win
    QMessageBox.information(
        parent, tr("New Shell"),
        as_written(tr("The connection to {host} is closed: no shell was opened. Connect to it "
                      "again (or pick another host) and try once more.").format(
                          host=host.target())))
    return None
