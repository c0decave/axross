"""axross's own gate for background connections (core.background_net): its
settings (settings.json, "background_connections") and its log
(background-net.log beside it, 0600)."""

from __future__ import annotations

from core import background_net as BN
from core import open_limits as OL

LOG_NAME = "background-net.log"
#: The older switch of Settings > Updates (core.self_update.SETTING_CHECK).
OLD_CHECK = "update_check_at_start"
_GATE: list[BN.Gate] = []


def _stored() -> dict:
    value = OL.read_setting(BN.SETTING, {})
    return value if isinstance(value, dict) else {}


def _load(pid: str):
    return _stored().get(pid)


def _save(pid: str, value: str) -> None:
    values = {**_stored(), pid: value}
    if pid == "update_check":
        # The switch is about axross's own check: what the others say now (an old "off" says
        # never for them too) is written down before the old switch changes.
        for other in ("companion_check", "packs_check"):
            values.setdefault(other, _legacy(other) or BN.ASK)
    OL.write_setting(BN.SETTING, values)
    if pid == "update_check":
        # An older axross reads only this switch: "never" keeps it quiet too.
        OL.write_setting(OLD_CHECK, {BN.ALLOW: True, BN.NEVER: False}.get(value))


def _legacy(pid: str):
    """An explicit "off" stays "never". The update check switched on by hand
    (a stored true - the default was never written) stays allowed; the others
    are asked once."""
    old = OL.read_setting(OLD_CHECK, None)
    if old is False and pid in ("update_check", "companion_check", "packs_check"):
        return BN.NEVER
    if old is True and pid == "update_check":
        return BN.ALLOW
    return None


def _blocked(_pid: str) -> str:
    """What forbids every check axross starts by itself, whatever the settings say."""
    from core import self_update as SU

    return SU.blocked_reason().split(" (")[0]


def log_path():
    return OL.SETTINGS_PATH.parent / LOG_NAME


def gate() -> BN.Gate:
    """One a process. Without a window's asker (command line, MCP, headless,
    scripts) only an allowed purpose runs."""
    if not _GATE:
        _GATE.append(BN.Gate(_load, _save, BN.ConnectionLog(log_path), legacy=_legacy,
                             blocked=_blocked))
    return _GATE[0]


def reset() -> None:
    """A new gate at the next use (tests)."""
    _GATE.clear()


__all__ = ["LOG_NAME", "gate", "log_path", "reset"]
