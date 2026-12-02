"""How a phone is named where several may be connected: its model, its
serial (a long one by head and tail) and the way it is reached.

core.adb_client names a session with it (``AdbSession.display_name``) and
ui.adb_pane_switch its header menu - here, so that core never imports the
ui package (the standalone MCP export ships core without it)."""

from __future__ import annotations


def short_serial(serial: str) -> str:
    """A long serial by its head and its tail (``3516…00AB``): phones of one
    production batch share the head, their tails tell them apart (the full
    serial is in the tooltip)."""
    return serial if len(serial) <= 10 else serial[:4] + "…" + serial[-4:]


def phone_label(model: str, serial: str, transport: str, *, full: bool = False) -> str:
    """``Pixel 7 (1A2B…34CD) · USB``; without a model ``1A2B…34CD · USB``;
    *full*: the whole serial."""
    model = (model or "").replace("_", " ").strip()
    ident = short_serial(serial) if transport == "USB" and not full else serial
    return f"{model} ({ident}) · {transport}" if model else f"{ident} · {transport}"


__all__ = ["phone_label", "short_serial"]
