"""Loading extensions into the main window and the API they get.

See :mod:`core.extensions` for what an extension is and where it lives.
The host imports an extension only when it is switched on and the
security mode allows scripts, calls its ``activate(api)`` and keeps track
of everything that ``api`` registered, so switching it off (or a failing
``activate``) removes all of it again.

Every call into extension code - ``activate``, ``deactivate``, menu and
context callbacks, event handlers, background results - goes through one
guard: an exception is logged, shown in the status bar and recorded as the
extension's error (Extensions > Manage Extensions… shows it); it never
reaches Qt, which would abort the application.
"""

from __future__ import annotations

import importlib
import importlib.machinery
import logging
import re
import sys
import threading
import time
import traceback
import types
import weakref
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from PyQt6 import sip
from PyQt6.QtCore import QObject, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QAction, QKeySequence
from PyQt6.QtWidgets import QDockWidget, QMenu, QWidget

from core import extensions as EX
from core.thread_relay import GuiCall

log = logging.getLogger(__name__)

#: What extension code may raise and axross takes as the extension's error:
#: every exception - ``sys.exit()`` (SystemExit) in an extension would end
#: axross, at every start when it runs in activate(), and so did any other
#: BaseException (asyncio's CancelledError). Ctrl+C (KeyboardInterrupt)
#: stays the user's: the guards re-raise it (_user_interrupt).
_EXTENSION_ERRORS = BaseException


def _user_interrupt(exc: BaseException) -> None:
    """Re-raise *exc* when it is the user's Ctrl+C, no error of the extension."""
    if isinstance(exc, KeyboardInterrupt):
        raise exc


def _exc_text(exc: BaseException) -> str:
    """``Type: message`` of *exc* - also when its ``__str__`` raises (a
    message set in an ``__init__`` that never ran): the report of the
    failure must not fail in turn."""
    try:
        message = str(exc)
    except Exception:  # noqa: BLE001 - the extension's own __str__
        message = "<the exception's message cannot be shown>"
    return f"{type(exc).__name__}: {message}"


def _exc_traceback(exc: BaseException) -> str:
    try:
        return "".join(traceback.format_exception(exc)).rstrip()
    except Exception:  # noqa: BLE001 - a broken __str__ or __repr__ in it
        return _exc_text(exc)

#: A failure of extension code repeated (the same handler, the same
#: exception type) updates the status bar and the manager at most this often.
ERROR_REPEAT_SECONDS = 5.0


def _handler_key(fn) -> str:
    """Which handler failed, stable across calls (lambdas too: by where
    their code is). "" when unknown."""
    if fn is None:
        return ""
    target = getattr(fn, "__func__", fn)
    code = getattr(target, "__code__", None)
    name = getattr(target, "__qualname__", None) or type(target).__name__
    if code is not None:
        return f"{code.co_filename}:{code.co_firstlineno}:{name}"
    return f"{getattr(target, '__module__', '')}.{name}"

#: Events an extension can subscribe to with ``api.on``.
EVENTS = ("selection_changed", "path_changed", "pane_activated")
#: The order a resumed extension gets the events it missed: the pane,
#: then its folder, then the selection in that folder.
_CATCH_UP_ORDER = ("pane_activated", "path_changed", "selection_changed")
#: What a context action can apply to (``applies_to``).
APPLIES_TO = ("any", "folder", "selection", "files", "folders", "single_file", "single_folder")
#: An agent tool's own name (the agent sees ``ext_<module>__<name>``).
_AGENT_TOOL_NAME = re.compile(r"^[a-z][a-z0-9_]{0,31}$")

_ACTIVE_HOST: weakref.ReferenceType | None = None


@dataclass(frozen=True)
class ExtensionContext:
    """What a context action or an event handler is about: the active
    pane's backend, its folder and the selected paths."""

    backend: Any
    folder: str
    paths: tuple[str, ...]
    items: tuple = ()
    pane: Any = None

    @property
    def is_local(self) -> bool:
        from core.local_fs import LocalFS

        return isinstance(self.backend, LocalFS)


def context_of(pane) -> ExtensionContext:
    items = tuple(pane.selected_file_items())
    return ExtensionContext(
        backend=pane.backend,
        folder=pane.current_path,
        paths=tuple(pane.selected_items()),
        items=items,
        pane=pane,
    )


@dataclass
class _Registered:
    actions: list[QAction] = field(default_factory=list)
    context: list[tuple[str, Callable, str, tuple[str, ...], str | None]] = field(default_factory=list)
    docks: list[QDockWidget] = field(default_factory=list)
    handlers: dict[str, list[Callable]] = field(default_factory=dict)
    agent_tools: list = field(default_factory=list)
    agent_topics: list = field(default_factory=list)
    agent_handlers: list[Callable] = field(default_factory=list)


class ExtensionAPI:
    """The object an extension's ``activate(api)`` receives."""

    def __init__(self, host: ExtensionHost, info: EX.ExtensionInfo) -> None:
        from core import scripting

        self._host = host
        self.info = info
        #: The whole scripting API (``axross.*`` in scripts).
        self.axross = scripting
        self.log = logging.getLogger(f"axross.ext.{info.module_name}")
        self._reg = _Registered()
        self._pause_action: QAction | None = None

    @property
    def window(self):
        """The main window - an escape hatch; prefer the calls below."""
        return self._host.window

    # -- registering --------------------------------------------------------
    def add_menu_action(
        self, label: str, callback: Callable[[], Any], *, shortcut: str | None = None,
        icon: str | None = None,
    ) -> QAction:
        """An entry in the Extensions menu; *icon* names one of
        ui.icon_provider's icons (the window or panel it opens)."""
        # Through tr(): a bundled extension's label has its entry in the
        # language catalogues (resources/i18n), anyone else's stays as is.
        action = QAction(_tr(str(label)), self._host.window)
        if icon:
            from ui.icon_provider import icon as _icon

            action.setIcon(_icon(str(icon)))
            action.setProperty("axIcon", str(icon))
        if shortcut:
            action.setShortcut(QKeySequence(shortcut))
        action.triggered.connect(lambda _checked=False: self._host.call(self, callback))
        self._host.menu_section().addAction(action)
        self._reg.actions.append(action)
        return action

    def add_context_action(
        self,
        label: str,
        callback: Callable[[ExtensionContext], Any],
        *,
        applies_to: str = "any",
        extensions: tuple[str, ...] | list[str] = (),
        icon: str | None = None,
    ) -> None:
        """An entry in the file pane's right-click menu.

        *applies_to*: ``any`` (always), ``folder`` (nothing selected: the
        folder itself), ``selection`` (anything selected), ``files`` /
        ``folders`` (only files / only folders selected), ``single_file`` /
        ``single_folder`` (exactly one file / one folder selected).
        *extensions* (``(".md", ".txt")``) limits file entries by name.
        *icon* names the entry's icon in ui.icon_provider - the icon of the
        window the entry opens, so the entry and its window look alike
        (None: no icon).
        """
        if applies_to not in APPLIES_TO:
            raise ValueError(f"applies_to must be one of {APPLIES_TO}, not {applies_to!r}")
        if isinstance(extensions, str):
            # One suffix (".md"), not its characters: those matched every
            # name ending in "m" or "d".
            extensions = (extensions,)
        suffixes = tuple(str(e).lower() for e in extensions)
        self._reg.context.append((str(label), callback, applies_to, suffixes,
                                  str(icon) if icon else None))

    def add_dock(self, title: str, widget: QWidget, *, icon: str = "extensions") -> QDockWidget:
        """A panel docked on the right, with the title bar of the built-in
        panels (float, [x], close all in this area) and a Send to Workspace
        button; its show/hide entry goes into the Extensions menu, which
        also reopens it after [x].

        The panel is on all workspaces (the dock area) until the user
        moves it to one, where it is laid out like a pane
        (ui.extension_panels); a panel that was on a workspace when the
        extension was switched off goes back there. The returned dock and
        *widget* stay the same objects wherever the panel is. *icon* names
        the panel's own icon in ui.icon_provider (title bar, menu entry,
        floating window); the puzzle piece only for a panel without one."""
        from ui.extension_panels import (
            EXTENSION_DOCK_PREFIX,
            ExtensionDock,
            ExtensionPanelTitleBar,
        )

        if not isinstance(widget, QWidget):
            # Before the dock is made: a dock left without its widget stayed
            # in the window after the extension was switched off.
            raise TypeError(f"add_dock() needs a QWidget, not {type(widget).__name__}")
        window = self._host.window
        ext_id = self.info.ext_id
        title = _tr(str(title))
        dock = ExtensionDock(title, window, ext_id)
        dock.setObjectName(f"{EXTENSION_DOCK_PREFIX}{ext_id}-{len(self._reg.docks)}")
        bar = ExtensionPanelTitleBar(title, dock, icon_name=str(icon))
        dock.setTitleBarWidget(bar)
        dock.setWidget(widget)
        window.addDockWidget(Qt.DockWidgetArea.RightDockWidgetArea, dock)
        toggle = dock.toggleViewAction()
        from ui.icon_provider import icon as _icon

        toggle.setIcon(_icon(str(icon)))
        toggle.setProperty("axIcon", str(icon))
        listed = {entry[1] for entry in getattr(window, "TOOLBAR_EXTENSIONS", ())}
        if ext_id not in listed:
            # A tool the window lists itself (Media Player, Folder Treemap,
            # Drives Overview: toolbar button and menu entry) is not listed
            # a second time under its panel's title.
            self._host.menu_section().addAction(toggle)
        self._reg.actions.append(toggle)
        self._reg.docks.append(dock)
        reveal = getattr(window, "reveal_extension_panel", None)
        if callable(reveal):
            # Shown from the menu: on a workspace, that one comes to the front.
            toggle.triggered.connect(lambda checked, d=dock: reveal(d) if checked else None)
        drop = getattr(window, "_on_pane_drop", None)
        if callable(drop):
            dock.pane_drop_requested.connect(drop)
        added = getattr(window, "extension_panel_added", None)
        if callable(added):
            added(dock)
        if ext_id in self._host._loaded:  # a panel added after activate()
            self._host._offer_pause(self)
        return dock

    def on(self, event: str, callback: Callable[[ExtensionContext], Any]) -> None:
        """Call *callback(context)* on ``selection_changed``, ``path_changed``
        or ``pane_activated`` of the active pane."""
        if event not in EVENTS:
            raise ValueError(f"unknown event {event!r}; known: {', '.join(EVENTS)}")
        self._reg.handlers.setdefault(event, []).append(callback)
        if self.info.ext_id in self._host._loaded:  # subscribed after activate()
            self._host._offer_pause(self)

    # -- the agent ------------------------------------------------------------
    def add_agent_tool(
        self,
        name: str,
        description: str,
        handler: Callable[[dict], Any],
        *,
        parameters: dict | None = None,
        required: tuple[str, ...] | list[str] = (),
        writes: bool = False,
    ) -> str:
        """A tool for the agent, named ``ext_<module>__<name>`` there.

        *parameters* are the JSON-schema properties of its arguments,
        *required* the names that must be given. *handler(args)* runs on
        the agent's thread (not the GUI's) and returns a string or anything
        JSON can hold; an exception becomes an error the model reads. With
        *writes* every call asks the user first (as in Ask mode). A tab
        offers the tool when "ext:<this extension>" is ticked in its Tools
        list - tabs started with :meth:`run_agent` tick it.
        """
        from core.agent import FunctionTool

        if not isinstance(name, str) or not _AGENT_TOOL_NAME.fullmatch(name):
            raise ValueError(
                f"an agent tool name is 1-32 of a-z, 0-9 and _, starting with a letter: {name!r}"
            )
        props = parameters if parameters is not None else {}
        if not isinstance(props, dict) or not all(isinstance(v, dict) for v in props.values()):
            raise ValueError("parameters must map argument names to JSON schemas")
        missing = [r for r in required if r not in props]
        if missing:
            raise ValueError(f"required names no parameter: {missing}")
        full = f"ext_{self.info.module_name}__{name}"[:64]
        tool = FunctionTool(
            name=full, description=f"[{self.info.name}] {description}"[:2000],
            schema={"type": "object", "properties": dict(props), "required": list(required)},
            handler=handler, write=bool(writes), always_ask=bool(writes),
            alive=lambda: self._host.is_live(self),
        )
        self._reg.agent_tools = [t for t in self._reg.agent_tools if t.name != full] + [tool]
        self._host.agent_tools_changed.emit()
        return full

    def add_agent_topic(self, title: str, task: str, *, description: str = "",
                        mode: str | None = None, needs: tuple[str, ...] = ()) -> None:
        """A prepared task in every Agent tab's Topics menu (core.agent_topics:
        ``{folder}`` and ``{backend}`` are filled in)."""
        from core.agent_topics import Topic

        self._reg.agent_topics.append(Topic(str(title)[:80], str(task), str(description)[:200],
                                            mode, tuple(needs), source=self.info.ext_id))
        self._host.agent_tools_changed.emit()

    def on_agent_event(self, callback: Callable[[str, dict], Any]) -> None:
        """Call *callback(session id, event)* on the GUI thread for every
        event of every Agent tab: run_started, reasoning (the model's
        thinking), assistant, tool_call, tool_result, confirmation, usage,
        connection (a request to the LLM: trying, connected, failed,
        cancelled), run_finished, ..."""
        self._reg.agent_handlers.append(callback)

    def _agent_dock(self):
        dock = getattr(self._host.window, "_agent_dock", None)
        if dock is None:
            raise RuntimeError("this window has no Agent panel")
        return dock

    def run_agent(self, task: str, *, folder: str | None = None, mode: str | None = None,
                  on_done: Callable[[str, str], Any] | None = None) -> str:
        """Start *task* in a new Agent tab (with this extension's tools) and
        return the tab's session id. *on_done(answer, error)* runs on the GUI
        thread when the task ends ("" for the one that is not there)."""
        done = None
        if on_done is not None:
            def done(answer, error, _cb=on_done):
                # A task outlives a switch-off or Reload: the old callback
                # touched its deleted panel (run_in_background's drops it too).
                if self._host.is_live(self):
                    self._host.call(self, _cb, answer, error)
        tab = self._agent_dock().start_task(str(task), folder=folder, mode=mode,
                                            groups=(f"ext:{self.info.ext_id}",), on_done=done)
        return tab.session.id

    def open_agent_tab(self, task: str = "", *, folder: str | None = None) -> str:
        """A new Agent tab with *task* typed in but not sent; its session id."""
        dock = self._agent_dock()
        dock.show()
        tab = dock.new_tab(task=str(task) or None, folder=folder)
        return tab.session.id

    # -- helpers --------------------------------------------------------------
    def current(self) -> ExtensionContext | None:
        """The active pane's context, or None without a file pane."""
        pane = getattr(self._host.window, "_active_pane", None)
        return context_of(pane) if pane is not None else None

    def drop_context(self, mime) -> ExtensionContext | None:
        """What a drag & drop of *mime* onto an extension's widget is about:
        for a file pane drag the source pane's backend and the dragged paths
        (a local pane that has closed meanwhile still means the local disk;
        a remote one's connection is gone: None), for ``file://`` URLs from
        another program the local disk. None for anything else. Parsing
        only - no filesystem call, safe in drop handlers."""
        import os

        from core.local_fs import LocalFS
        from ui.file_pane import decode_transfer_payload

        if mime is None:
            return None
        payload = decode_transfer_payload(mime)
        if payload is not None:
            paths = tuple(payload["paths"])
            if not paths:
                return None
            find = getattr(self._host.window, "_pane_by_id", None)
            pane = find(payload["source_pane_id"]) if callable(find) else None
            if pane is not None:
                return ExtensionContext(backend=pane.backend, folder=pane.current_path,
                                        paths=paths, pane=pane)
            if payload.get("filesystem") == "Local":
                return ExtensionContext(backend=LocalFS(), folder=os.path.dirname(paths[0]),
                                        paths=paths)
            return None
        if mime.hasUrls():
            paths = tuple(u.toLocalFile() for u in mime.urls() if u.isLocalFile())
            if paths:
                return ExtensionContext(backend=LocalFS(), folder=os.path.dirname(paths[0]),
                                        paths=paths)
        return None

    def notify(self, text: str, timeout_ms: int = 5000) -> None:
        bar = self._host.window.statusBar()
        if bar is not None:
            bar.showMessage(f"{self.info.name}: {text}", timeout_ms)

    def run_in_background(
        self,
        work: Callable[[], Any],
        *,
        on_done: Callable[[Any], Any] | None = None,
        on_error: Callable[[BaseException], Any] | None = None,
    ) -> None:
        """Run *work()* on a worker thread; *on_done(result)* or
        *on_error(exc)* then run on the GUI thread. Without *on_error* a
        failure is reported like any other extension error. Results that
        arrive after the extension was switched off are dropped."""
        self._host.run_in_background(self, work, on_done, on_error)

    # -- host side ------------------------------------------------------------
    def _remove_all(self) -> None:
        had_agent = bool(self._reg.agent_tools or self._reg.agent_topics)
        # A dock or action the extension deleted itself (a dock with
        # WA_DeleteOnClose closed by its [x]) is gone already: touching it
        # raised RuntimeError, and the rest stayed - a menu entry that still
        # ran the extension's code, the extensions after it never unloaded.
        docks = [d for d in self._reg.docks if not sip.isdeleted(d)]
        own_toggles = set()
        for dock in docks:
            try:
                own_toggles.add(id(dock.toggleViewAction()))
            except RuntimeError:
                pass
        for action in self._reg.actions:
            if sip.isdeleted(action):
                continue
            try:
                for widget in action.associatedObjects():
                    if isinstance(widget, QMenu) and not sip.isdeleted(widget):
                        widget.removeAction(action)
                if id(action) not in own_toggles:
                    # A menu or Pause action is a child of the window: only
                    # taken out of the menu, it stayed alive with its lambda,
                    # which holds the API and the extension's whole module.
                    # (A dock's toggle action goes with its dock.)
                    try:
                        action.triggered.disconnect()
                    except TypeError:  # nothing connected (any more)
                        pass
                    action.deleteLater()
            except RuntimeError:  # deleted meanwhile
                log.debug("extension action already gone", exc_info=True)
        removed = getattr(self._host.window, "extension_panel_removed", None)
        for dock in docks:
            try:
                if callable(removed):
                    removed(dock)  # out of its workspace, its place kept
                self._host.window.removeDockWidget(dock)
                dock.deleteLater()
            except RuntimeError:  # deleted meanwhile
                log.debug("extension dock already gone", exc_info=True)
        self._reg = _Registered()
        self._pause_action = None
        if had_agent:
            self._host.agent_tools_changed.emit()


class ExtensionHost(QObject):
    """Loads the switched-on extensions into *window*."""

    #: An extension added or lost agent tools or topics.
    agent_tools_changed = pyqtSignal()

    def __init__(self, window, menu: QMenu) -> None:
        super().__init__(window)
        global _ACTIVE_HOST
        self.window = window
        self.menu = menu
        self._fixed = list(menu.actions())  # Manage / Open folder / Reload
        self._separator = menu.addSeparator()
        self._loaded: dict[str, tuple[Any, ExtensionAPI]] = {}
        self._errors: dict[str, str] = {}
        #: Paused extensions (persisted in extensions.json) and the events
        #: each one missed while paused, for the catch-up on resume.
        self._paused: set[str] = EX.paused_ids()
        self._missed: dict[str, set[str]] = {}
        #: Extensions skipped at this start, for the notice once the window
        #: is up; suspensions that could not be saved (still honoured now).
        self._pending_notices: list[EX.ExtensionInfo] = []
        self._unsaved_suspended: set[str] = set()
        # run_in_background's threads report through this, not through a
        # signal of the host: the host goes with the main window (at quit)
        # while an extension's work may still run (core/thread_relay.py).
        self._result = GuiCall(self._deliver)
        _ACTIVE_HOST = weakref.ref(self)

    # -- state ----------------------------------------------------------------
    def menu_section(self) -> QMenu:
        return self.menu

    def module(self, ext_id: str):
        entry = self._loaded.get(ext_id)
        return entry[0] if entry else None

    def error(self, ext_id: str) -> str:
        """Why *ext_id* is not loaded, in the interface language ("" when
        nothing is wrong); the fixed reasons of this module are catalogue
        entries, an extension's own text stays as it is."""
        from core.i18n import tr

        return tr(self._errors.get(ext_id, ""))

    def docks(self, ext_id: str) -> list[QDockWidget]:
        entry = self._loaded.get(ext_id)
        return list(entry[1]._reg.docks) if entry else []

    def loaded_ids(self) -> list[str]:
        return list(self._loaded)

    def actions(self, ext_id: str) -> list[QAction]:
        """The menu entries the loaded extension *ext_id* registered (its
        own and its panels' show/hide entries); [] when it is not loaded."""
        entry = self._loaded.get(ext_id)
        if entry is None:
            return []
        api = entry[1]
        return [a for a in api._reg.actions
                if a is not api._pause_action and not sip.isdeleted(a)]

    def context_action(self, ext_id: str, label: str):
        """``(api, callback)`` of the right-click entry *label* the loaded
        extension *ext_id* registered (the pane's double-click calls the
        media player's "Play in Media Player"), or None."""
        entry = self._loaded.get(ext_id)
        if entry is None:
            return None
        api = entry[1]
        for registered, callback, _applies, _suffixes, _icon in api._reg.context:
            if registered == label:
                return api, callback
        return None

    def is_live(self, api: ExtensionAPI) -> bool:
        """*api*'s extension is loaded, and not reloaded since: a callback
        to it may run. Every call into an extension that comes later than
        its registration (a result, a task's end, a menu kept open) asks."""
        return self._loaded.get(api.info.ext_id, (None, None))[1] is api

    # -- pause ------------------------------------------------------------------
    def is_paused(self, ext_id: str) -> bool:
        return ext_id in self._paused

    def set_paused(self, ext_id: str, paused: bool) -> bool:
        """Hold back (or deliver again) the pane events of a loaded
        extension, so its panel stops reloading on every folder or
        selection change. Resuming sends each event it missed once, with
        the active pane's current state. The state is kept in
        extensions.json; False if *ext_id* is not loaded."""
        from core.i18n import tr

        if ext_id not in self._loaded:
            return False
        paused = bool(paused)
        if paused != (ext_id in self._paused):
            if paused:
                self._paused.add(ext_id)
            else:
                self._paused.discard(ext_id)
            try:
                EX.set_paused(ext_id, paused)
            except OSError as exc:
                log.warning("Pause state of %s not saved: %s", ext_id, exc)
                bar = self.window.statusBar()
                if bar is not None:
                    bar.showMessage(
                        tr("Pause state not saved: {error}").format(error=exc), 10000
                    )
        self._show_paused(ext_id)
        if not paused:
            self._catch_up(ext_id)
        return True

    def _show_paused(self, ext_id: str) -> None:
        entry = self._loaded.get(ext_id)
        if entry is None:
            return
        api = entry[1]
        paused = ext_id in self._paused
        for dock in api._reg.docks:
            bar = dock.titleBarWidget()
            if hasattr(bar, "set_paused"):
                bar.set_paused(paused)
        if api._pause_action is not None:
            api._pause_action.setChecked(paused)

    def _catch_up(self, ext_id: str) -> None:
        missed = self._missed.pop(ext_id, set())
        pane = getattr(self.window, "_active_pane", None)
        entry = self._loaded.get(ext_id)
        if not missed or pane is None or entry is None:
            return
        api = entry[1]
        context = context_of(pane)
        for event in _CATCH_UP_ORDER:
            if event in missed:
                for handler in list(api._reg.handlers.get(event, ())):
                    if not self.is_live(api):
                        return  # a handler switched it off
                    self.call(api, handler, context)

    def _offer_pause(self, api: ExtensionAPI) -> None:
        """Pause in the title bars of its panels and "Pause <name>" in the
        Extensions menu - only for an extension that subscribed to pane
        events (:meth:`ExtensionAPI.on`). Pausing holds back exactly those;
        on a panel that follows no folder or selection (the Media Player)
        the button did nothing, and "Pause Media Player" read as if it
        stopped the music. Safe to call again: adds what is missing."""
        if not api._reg.handlers:
            return
        ext_id = api.info.ext_id
        for dock in api._reg.docks:
            bar = dock.titleBarWidget()
            if hasattr(bar, "enable_pause") and getattr(bar, "_pause_btn", None) is None:
                bar.enable_pause(
                    lambda paused, e=ext_id: self.set_paused(e, paused),
                    paused=self.is_paused(ext_id),
                )
        if api._pause_action is None:
            self._add_pause_action(api)
        self._show_paused(ext_id)

    def _add_pause_action(self, api: ExtensionAPI) -> None:
        """A checkable "Pause <name>" in the Extensions menu."""
        from core.i18n import tr

        ext_id = api.info.ext_id
        action = QAction(tr("Pause {name}").format(name=tr(api.info.name)), self.window)
        action.setCheckable(True)
        action.setChecked(ext_id in self._paused)
        action.setProperty("axPauseExtension", ext_id)
        action.setToolTip(tr("No folder and selection changes reach it while paused"))
        action.triggered.connect(lambda checked: self.set_paused(ext_id, bool(checked)))
        self.menu_section().addAction(action)
        api._reg.actions.append(action)
        api._pause_action = action

    # -- load / unload ----------------------------------------------------------
    def load_enabled(self, *, user_request: bool = False) -> None:
        """Load the switched-on extensions. At the start (the default) an
        extension an earlier start stopped in (core.extensions' startup
        guard) is skipped with a notice once the window is up, and safe
        mode loads none. *user_request* (Reload) loads them all, a
        suspended one included: that is the user's new try."""
        enabled = EX.enabled_ids()
        if not user_request:
            self._suspend_stale(enabled)
        suspended = EX.suspended_ids() | self._unsaved_suspended
        skipped: list[EX.ExtensionInfo] = []
        safe = EX.safe_mode() and not user_request
        if safe:
            # Before discover(): safe mode must not even parse a source - a
            # manifest that breaks the parser is what it is there to get past.
            for ext_id in enabled:
                if ext_id not in self._loaded:
                    self._errors[ext_id] = "not loaded: safe mode (--safe-mode)"
        for info in () if safe else EX.discover(ids=enabled):  # the others are not parsed
            if info.ext_id not in enabled or info.ext_id in self._loaded:
                continue
            if info.ext_id in suspended and not user_request:
                self._errors[info.ext_id] = (
                    "not loaded: an earlier start stopped while activating it "
                    "(it hung or crashed); Try Again in the notice, or Reload, loads it"
                )
                skipped.append(info)
                continue
            if info.ext_id in suspended:
                self._unsuspend(info.ext_id)
            self.load(info)
        if safe and enabled:
            from core.i18n import tr

            log.info("Safe mode: no extension loaded (%d switched on)", len(enabled))
            self._status(tr("Safe mode: no extension was loaded."), 10000)
        if skipped:
            self._pending_notices.extend(skipped)
            # Once the event loop runs: the window is shown by then.
            QTimer.singleShot(0, self._show_start_notices)

    def _suspend_stale(self, enabled: set[str]) -> None:
        """Turn the markers of earlier processes into suspensions."""
        for entry in EX.collect_stale_activations():
            ext_id = entry["ext_id"]
            if ext_id not in enabled:
                log.info("Startup guard: %s was switched off since process %s stopped in it",
                         ext_id, entry["pid"])
                continue
            what = ("ended (hung and was killed, or crashed) while activating"
                    if entry["reason"] == "ended" else
                    f"still runs, but has been activating for more than "
                    f"{EX.HUNG_ACTIVATION_SECONDS:g} s")
            log.warning(
                "Startup guard: process %s %s the extension %s (%s), activation started "
                "%s; it stays switched on but is not loaded at the start until tried again",
                entry["pid"], what, entry["name"], ext_id,
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(entry["started"])),
            )
            try:
                EX.set_suspended(ext_id, True)
            except OSError as exc:
                log.warning("Suspension of %s not saved: %s", ext_id, exc)
                self._unsaved_suspended.add(ext_id)

    def _unsuspend(self, ext_id: str) -> None:
        self._unsaved_suspended.discard(ext_id)
        try:
            EX.set_suspended(ext_id, False)
        except OSError as exc:
            log.warning("Suspension of %s not cleared: %s", ext_id, exc)

    def _status(self, text: str, timeout_ms: int) -> None:
        bar = self.window.statusBar()
        if bar is not None:
            bar.showMessage(text, timeout_ms)

    def _show_start_notices(self) -> None:
        """One non-modal notice per extension skipped at this start."""
        from PyQt6.QtWidgets import QMessageBox

        from core.i18n import tr

        pending, self._pending_notices = self._pending_notices, []
        for info in pending:
            box = QMessageBox(self.window)
            box.setObjectName("axExtensionStartNotice")
            box.setIcon(QMessageBox.Icon.Warning)
            box.setWindowTitle(tr("Extension not loaded"))
            box.setText(
                tr("{name} was not loaded on this start: an earlier start of axross stopped "
                   "while activating it (it hung or crashed). It stays switched on.").format(
                       name=info.name)
            )
            box.setInformativeText(
                tr("Try Again loads it now – if it hangs again, the next start skips it again. "
                   "Keep Off switches it off; Extensions → Manage Extensions… switches it on "
                   "again. Details are in the log.")
            )
            retry = box.addButton(tr("Try Again"), QMessageBox.ButtonRole.AcceptRole)
            keep_off = box.addButton(tr("Keep Off"), QMessageBox.ButtonRole.DestructiveRole)
            box.addButton(tr("Later"), QMessageBox.ButtonRole.RejectRole)
            box.setWindowModality(Qt.WindowModality.NonModal)
            box.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)

            def answered(button, ext_id=info.ext_id, retry=retry, keep_off=keep_off):
                if button is retry:
                    self.retry(ext_id)
                elif button is keep_off:
                    self.switch_off(ext_id)

            box.buttonClicked.connect(answered)
            box.show()

    def retry(self, ext_id: str) -> bool:
        """Try Again for an extension skipped at the start: load it now
        (with its marker, so a new hang is caught by the next start)."""
        info = next((e for e in EX.discover() if e.ext_id == ext_id), None)
        if info is None or ext_id in self._loaded:
            return ext_id in self._loaded
        self._unsuspend(ext_id)
        self._errors.pop(ext_id, None)
        return self.load(info)

    def reload(self) -> None:
        """Unload everything and load the switched-on extensions anew, from
        their current source - every one run anew, none of their old
        namespaces used again (:data:`_SPARE` is for switching on and off)."""
        self.unload_all()
        _SPARE.clear()
        self._errors.clear()
        self.load_enabled(user_request=True)

    def switch_off(self, ext_id: str) -> bool:
        """Keep Off: :meth:`set_enabled` off, a settings file that cannot be
        written told in the window instead of the error dialog. Returns
        whether it was stored."""
        try:
            self.set_enabled(ext_id, False)
        except OSError as exc:
            text = _tr("not switched off: {error}").format(error=exc)
            self._errors[ext_id] = text
            log.warning("Extension %s %s", ext_id, text)
            bar = getattr(self.window, "statusBar", None)
            if callable(bar):
                bar().showMessage(_tr("{ext} could not be switched off: {error}").format(
                    ext=ext_id, error=exc), 8000)
            return False
        return True

    def set_enabled(self, ext_id: str, on: bool) -> None:
        EX.set_enabled(ext_id, on)  # clears a suspension too
        self._unsaved_suspended.discard(ext_id)
        if on:
            info = next((e for e in EX.discover() if e.ext_id == ext_id), None)
            if info is not None and ext_id not in self._loaded:
                self._errors.pop(ext_id, None)
                self.load(info)
        else:
            self.unload(ext_id)
            self._errors.pop(ext_id, None)

    def load(self, info: EX.ExtensionInfo) -> bool:
        if info.error:
            self._errors[info.ext_id] = info.error
            return False
        if not EX.extensions_allowed():
            self._errors[info.ext_id] = "blocked by the paranoid security mode"
            return False
        api = ExtensionAPI(self, info)
        module_name = f"axross_extension_{info.source}_{info.module_name}"
        from core import log_config

        log_config.prepare_logger(module_name)  # its level before its code logs
        # The startup guard: a marker while the extension's code runs, so
        # a hang or crash in it is found by the next start.
        marker = EX.begin_activation(info)
        started = time.monotonic()
        try:
            module = _exec_source(module_name, info.path)
            module.activate(api)
        except _EXTENSION_ERRORS as exc:  # noqa: BLE001 - extension code
            _user_interrupt(exc)
            _forget_modules(module_name)
            api._remove_all()
            self._record(api, exc)
            return False
        finally:
            EX.end_activation(marker)
            took = time.monotonic() - started
            if took > EX.SLOW_ACTIVATE_SECONDS:
                log.warning("Extension %s took %.2f s to activate (more than %g s)",
                            info.ext_id, took, EX.SLOW_ACTIVATE_SECONDS)
        self._loaded[info.ext_id] = (module, api)
        self._offer_pause(api)
        log.info("Extension loaded: %s (%s) in %.3f s", info.name, info.ext_id, took)
        if api._reg.agent_tools or api._reg.agent_topics:
            # What activate() registered counts only now that it is loaded.
            self.agent_tools_changed.emit()
        return True

    def unload(self, ext_id: str) -> None:
        entry = self._loaded.pop(ext_id, None)
        if entry is None:
            return
        module, api = entry
        self._missed.pop(ext_id, None)
        deactivate = getattr(module, "deactivate", None)
        if callable(deactivate):
            self.call(api, deactivate, api)
        api._remove_all()
        module_name = f"axross_extension_{api.info.source}_{api.info.module_name}"
        _forget_modules(module_name)
        _keep_spare(module_name, module)
        log.info("Extension unloaded: %s", ext_id)

    def unload_all(self) -> None:
        for ext_id in list(self._loaded):
            try:
                self.unload(ext_id)
            except Exception:  # noqa: BLE001 - the others are unloaded anyway
                log.exception("Unloading extension %s failed", ext_id)

    # -- calling extension code ------------------------------------------------
    def call(self, api: ExtensionAPI, fn: Callable, *args) -> Any:
        try:
            return fn(*args)
        except _EXTENSION_ERRORS as exc:  # noqa: BLE001 - extension code
            _user_interrupt(exc)
            self._record(api, exc, fn)
            return None

    def _record(self, api: ExtensionAPI, exc: BaseException, fn: Callable | None = None) -> None:
        """Report a failure of extension code: the full traceback once per
        (extension, handler, exception type); a repeat - a selection handler
        that raises on every click - is counted at DEBUG, and the status bar
        and the manager's error text follow at most every
        :data:`ERROR_REPEAT_SECONDS` (50 clicks logged 101 tracebacks)."""
        text = _exc_text(exc)
        key = (_handler_key(fn), type(exc))
        seen = api.__dict__.setdefault("_error_repeats", {})
        now = time.monotonic()
        entry = seen.get(key)
        if entry is not None:
            entry["count"] += 1
            log.debug("Extension %s failed again (%d times): %s",
                      api.info.ext_id, entry["count"], text)
            if now - entry["shown"] < ERROR_REPEAT_SECONDS:
                return
            entry["shown"] = now
            self._errors[api.info.ext_id] = text
            self._show_failure(api, text, entry["count"])
            return
        seen[key] = {"count": 1, "shown": now}
        self._errors[api.info.ext_id] = text
        log.error(
            "Extension %s failed: %s\n%s",
            api.info.ext_id,
            text,
            _exc_traceback(exc),
        )
        self._show_failure(api, text, 1)

    def _show_failure(self, api: ExtensionAPI, text: str, count: int) -> None:
        bar = self.window.statusBar()
        if bar is None:
            return
        from core.i18n import tr, tr_n

        if count > 1:
            message = tr_n(count, "Extension {name} failed {n} time: {error}",
                           "Extension {name} failed {n} times: {error}",
                           name=api.info.name, error=text)
        else:
            message = tr("Extension {name} failed: {error}").format(
                name=api.info.name, error=text)
        bar.showMessage(message, 10000)

    def emit(self, event: str, pane) -> None:
        """Tell every subscribed extension about *event* on *pane*."""
        if not self._loaded or pane is None:
            return
        context = None
        for ext_id, (_module, api) in list(self._loaded.items()):
            handlers = api._reg.handlers.get(event, ())
            if handlers and ext_id in self._paused:
                self._missed.setdefault(ext_id, set()).add(event)
                continue
            for handler in list(handlers):
                if not self.is_live(api):
                    break  # an earlier handler switched it off
                if context is None:
                    context = context_of(pane)
                self.call(api, handler, context)

    # -- the agent ------------------------------------------------------------------
    def emit_agent_event(self, session_id: str, event: dict) -> None:
        for _module, api in list(self._loaded.values()):
            for handler in list(api._reg.agent_handlers):
                if not self.is_live(api):
                    break  # an earlier handler switched it off
                self.call(api, handler, session_id, dict(event))

    def agent_tool_owners(self) -> list[tuple[str, str]]:
        """``(ext_id, name)`` of the loaded extensions with agent tools."""
        return [
            (ext_id, api.info.name)
            for ext_id, (_m, api) in self._loaded.items()
            if api._reg.agent_tools
        ]

    def agent_tools(self, ext_ids) -> list:
        wanted = set(ext_ids)
        return [t for ext_id, (_m, api) in self._loaded.items() if ext_id in wanted
                for t in api._reg.agent_tools]

    def agent_topics(self) -> list:
        return [t for _m, api in self._loaded.values() for t in api._reg.agent_topics]

    def run_in_background(self, api, work, on_done, on_error) -> None:
        def runner():
            try:
                value, failed = work(), False
            except _EXTENSION_ERRORS as exc:  # noqa: BLE001 - extension code
                # Ctrl+C belongs to the main thread: here it is the work's end too.
                value, failed = exc, True
            self._result(api, (on_done, on_error), value, failed)

        threading.Thread(target=runner, name=f"ext-{api.info.module_name}", daemon=True).start()

    def _deliver(self, api, callbacks, value, failed) -> None:
        if not self.is_live(api):
            return  # switched off (or reloaded) meanwhile
        on_done, on_error = callbacks
        if failed:
            if on_error is not None:
                self.call(api, on_error, value)
            else:
                self._record(api, value)
        elif on_done is not None:
            self.call(api, on_done, value)

    # -- the pane's right-click menu ----------------------------------------------
    def add_context_actions(self, pane, menu: QMenu) -> None:
        entries = []
        context = None
        for _module, api in self._loaded.values():
            for label, callback, applies_to, suffixes, icon_name in api._reg.context:
                if context is None:
                    context = context_of(pane)
                if _applies(context, applies_to, suffixes):
                    entries.append((api, label, callback, icon_name))
        if not entries:
            return
        from ui.icon_provider import icon as _icon

        menu.addSeparator()
        # A few entries stay at the end of the menu; more go into
        # Extensions ▸, so the right-click menu stays one short column.
        target = menu
        if len(entries) > EXTENSION_ENTRIES_INLINE:
            target = menu.addMenu(_tr("Exten&sions"))
            target.setToolTipsVisible(True)
            target.menuAction().setProperty("axCommand", "extensions-menu")
        for api, label, callback, icon_name in entries:
            action = target.addAction(_tr(label))
            if icon_name:
                action.setIcon(_icon(icon_name))
                action.setProperty("axIcon", icon_name)
            # The menu is open a while: the extension may be gone by the click.
            action.triggered.connect(
                lambda _checked=False, a=api, cb=callback, c=context:
                    self.call(a, cb, c) if self.is_live(a) else None
            )


#: Extension entries shown directly in the right-click menu; more than
#: this go into an Extensions submenu.
EXTENSION_ENTRIES_INLINE = 3


def _tr(text: str) -> str:
    from core.i18n import tr

    return tr(text)


def _forget_modules(module_name: str) -> None:
    """Drop an extension's module and, for a package, every submodule it
    imported: a cached ``<package>.words`` kept running the old source
    after Reload."""
    prefix = module_name + "."
    for name in [n for n in sys.modules if n == module_name or n.startswith(prefix)]:
        sys.modules.pop(name, None)


_MODULE_PREFIX = "axross_extension_"


class _SourceOnlyLoader(importlib.machinery.SourceFileLoader):
    """A package extension's submodule, compiled from its current source:
    no ``__pycache__`` is read (a stale one ran the old code after Reload)
    and none is written into the user's extension folder."""

    def get_code(self, fullname):
        from core import extension_code_cache as ECC

        path = self.get_filename(fullname)
        return ECC.compile_source(self.get_data(path), path)

    def set_data(self, path, data, *, _mode=0o666):  # noqa: ARG002 - no byte code
        return None


class _ExtensionSubmoduleFinder:
    """Finds ``axross_extension_<x>.<sub>`` like the normal path finder
    (within the package's ``__path__``) but loads it with
    :class:`_SourceOnlyLoader`."""

    @classmethod
    def find_spec(cls, fullname, path=None, target=None):
        if path is None or "." not in fullname or not fullname.startswith(_MODULE_PREFIX):
            return None
        spec = importlib.machinery.PathFinder.find_spec(fullname, path, target)
        if spec is not None and isinstance(spec.loader, importlib.machinery.SourceFileLoader):
            spec.loader = _SourceOnlyLoader(fullname, spec.origin)
            spec.cached = None
        return spec

    @classmethod
    def invalidate_caches(cls) -> None:
        return None


if not any(f is _ExtensionSubmoduleFinder for f in sys.meta_path):
    sys.meta_path.insert(0, _ExtensionSubmoduleFinder)


class _Alive:
    """Lives exactly as long as the namespace of the extension module that
    holds it (``__axross_alive__``): module -> namespace -> this -> module
    is a cycle the garbage collector frees once nothing else holds it."""

    __slots__ = ("module", "key", "__weakref__")

    def __init__(self, module: types.ModuleType, key: str) -> None:
        self.module = module
        self.key = key


#: Single-file extensions switched off whose namespace may still be alive:
#: module name -> (source key, weak reference to its :class:`_Alive`). Work
#: still running after the switch-off holds its callbacks and with them the
#: namespace (the Media Player's audio probe runs for seconds in a thread;
#: a thread of the extension's own); running the same source again then
#: made a second copy each time - about 2.9 MB per off/on cycle of all
#: bundled extensions. A namespace that is still alive is used again when
#: the source is unchanged; one that nothing holds is freed as before.
_SPARE: dict[str, tuple[str, weakref.ReferenceType]] = {}
_SPARE_STATE = {"collected": True}


def _keep_spare(module_name: str, module) -> None:
    alive = getattr(module, "__dict__", {}).get("__axross_alive__")
    if isinstance(alive, _Alive) and alive.module is module:
        _SPARE[module_name] = (alive.key, weakref.ref(alive))
        _SPARE_STATE["collected"] = False


def _collect_spares() -> None:
    """Free the spare namespaces nothing holds (once per batch of loads),
    so whether a namespace is used again does not depend on when the
    garbage collector last ran."""
    if _SPARE and not _SPARE_STATE["collected"]:
        import gc

        gc.collect()
        _SPARE_STATE["collected"] = True
    for name, (_key, ref) in list(_SPARE.items()):
        if ref() is None:
            del _SPARE[name]


def _exec_source(module_name: str, path: str) -> types.ModuleType:
    """Run the extension's current source as a module.

    Compiled from the file's current bytes, never from ``__pycache__``: a
    source rewritten within the same second at the same size kept its old
    byte code, so Reload ran the previous version. The compiled code is
    kept by the SHA-256 of the source (core.extension_code_cache), so an
    unchanged source is not compiled again and a changed one never finds
    the old code. No byte code is written into the user's extension folder
    either - neither for the module nor, in a package, for its submodules
    (:class:`_ExtensionSubmoduleFinder`). A single-file extension switched
    off whose namespace is still alive is used again when its source is
    unchanged (:data:`_SPARE`).
    """
    from core import extension_code_cache as ECC

    source = Path(path).read_bytes()
    key = ECC.source_key(source, path)
    package = path.endswith("__init__.py")
    spare = None if package else _SPARE.get(module_name)
    if spare is not None:
        _collect_spares()
        spare = _SPARE.pop(module_name, None)
        alive = spare[1]() if spare is not None else None
        if alive is not None and alive.key == key and getattr(alive.module, "__file__", None) == path:
            sys.modules[module_name] = alive.module
            return alive.module
    module = types.ModuleType(module_name)
    module.__file__ = path
    if package:
        module.__path__ = [str(Path(path).parent)]  # its own submodules import
        module.__package__ = module_name
        _forget_modules(module_name)  # no submodule of an earlier load is reused
        importlib.invalidate_caches()  # a submodule added since is found
    sys.modules[module_name] = module
    code = ECC.compile_source(source, path, key=key)
    exec(code, module.__dict__)  # noqa: S102
    if not package:
        module.__dict__["__axross_alive__"] = _Alive(module, key)
    return module


def _applies(ctx: ExtensionContext, applies_to: str, suffixes: tuple[str, ...]) -> bool:
    items = [i for i in ctx.items if getattr(i, "name", "") not in (".", "..")]
    files = [i for i in items if not i.is_dir]
    folders = [i for i in items if i.is_dir]
    if suffixes and files and not all(i.name.lower().endswith(suffixes) for i in files):
        return False
    if applies_to == "any":
        return True
    if applies_to == "folder":
        return not items
    if applies_to == "selection":
        return bool(items)
    if applies_to == "files":
        return bool(files) and not folders
    if applies_to == "folders":
        return bool(folders) and not files
    if applies_to == "single_file":
        return len(files) == 1 and not folders
    if applies_to == "single_folder":
        return len(folders) == 1 and not files
    return False


def add_context_actions(pane, menu: QMenu) -> None:
    """Called by the file pane at the end of its right-click menu."""
    host = _ACTIVE_HOST() if _ACTIVE_HOST is not None else None
    if host is not None:
        try:
            host.add_context_actions(pane, menu)
        except Exception:  # noqa: BLE001 - the menu must open regardless
            log.warning("Extension context actions failed", exc_info=True)


__all__ = [
    "APPLIES_TO",
    "EVENTS",
    "ExtensionAPI",
    "ExtensionContext",
    "ExtensionHost",
    "add_context_actions",
    "context_of",
]
