"""What a terminal's shell keeps of its command history: Off, Session only
or Full (docs/OPSEC.md).

* **Off** - nothing: no history file, and no history in the shell either
  (Up and Ctrl+R recall nothing). What axross always sent before 0.15.186.
* **Session only** - Up, Down and Ctrl+R work in this shell (its history
  in memory stays on), nothing is written to disk: no history file
  (``HISTFILE=/dev/null``, zsh ``SAVEHIST=0``, fish's ``fish_history``
  empty), ``less`` keeps none, and what the shell had loaded from an
  earlier session is cleared first.
* **Full** (the default of local and of remote shells) - the shell's own
  history, saved as it saves it: nothing is sent. A shell behaves as one
  opened in a terminal or with ``ssh host``: Up and Ctrl+R find the
  commands of earlier sessions too.

The script is typed into the shell right after it starts. A local shell is
known by its program (bash, zsh, fish, dash / busybox sh, PowerShell); a
remote one is not, and gets the POSIX variant, which bash, zsh, ksh and
dash / busybox sh all take (a knob a shell does not know is silent).

Which mode a shell gets, first match wins:

1. a connection profile's ``shell_history`` (the older
   ``suppress_shell_history`` still counts: True Off, False Full);
2. the start menu's choice (the Shell History menus and the Terminal Panel's
   History list), stored as ``terminal_shell_history`` in settings.json: it
   applies to local and remote shells alike until "Default" is chosen;
3. Settings > Terminal: ``terminal_shell_history_local`` and
   ``terminal_shell_history_remote``, both Full when unset. (0.15.186 gave
   a remote shell Session only when unset: its Up and Ctrl+R did not know
   the commands of earlier logins. A remote default chosen and saved in
   Settings stays.)

A ``terminal_shell_history`` stored by an earlier 0.15.186 build, when it was
the one default, is the start menu's choice now: it keeps applying to both
kinds until Settings > Terminal is saved (which clears it) or "Default" is
chosen.
"""

from __future__ import annotations

import os

OFF = "off"
SESSION = "session"
FULL = "full"
MODES = (OFF, SESSION, FULL)
#: What a local and a remote shell get when nothing is chosen: nothing is
#: sent, the shell keeps its history as it would in any terminal.
DEFAULT_LOCAL = FULL
DEFAULT_REMOTE = FULL
#: settings.json keys: the start menu's choice (both kinds), the two defaults.
SETTING = "terminal_shell_history"
SETTING_LOCAL = "terminal_shell_history_local"
SETTING_REMOTE = "terminal_shell_history_remote"

#: Commands an in-session history keeps when the shell had none set.
SESSION_SIZE = 1000

#: The labels (through tr() where shown) and what each mode means.
LABELS = {OFF: "Off", SESSION: "Session only", FULL: "Full"}
TIPS = {
    OFF: "No history at all: no history file, and Up / Ctrl+R recall nothing",
    SESSION: "Up, Down and Ctrl+R work in this shell; nothing is written to disk",
    FULL: "The shell's own history, saved to its history file as usual",
}


def valid(mode) -> bool:
    return mode in MODES


def override_mode() -> str:
    """The start menu's choice, or "" when there is none (the two defaults
    of Settings > Terminal apply)."""
    from core import open_limits as OL

    value = OL.read_setting(SETTING, "")
    return value if valid(value) else ""


def kind_default(remote: bool) -> str:
    """The Settings > Terminal default of local or remote shells (without
    the start menu's choice)."""
    from core import open_limits as OL

    fallback = DEFAULT_REMOTE if remote else DEFAULT_LOCAL
    value = OL.read_setting(SETTING_REMOTE if remote else SETTING_LOCAL, fallback)
    return value if valid(value) else fallback


def default_mode(remote: bool) -> str:
    """The mode of a shell nothing else decides: the start menu's choice,
    else the stored default of its kind."""
    return override_mode() or kind_default(remote)


def set_override(mode: str) -> None:
    """The start menu's choice for the shells started from now on; "" lets
    the two defaults apply again."""
    if mode != "" and not valid(mode):
        raise ValueError(f"shell history must be one of {', '.join(MODES)}, not {mode!r}")
    from core import open_limits as OL

    OL.write_setting(SETTING, mode)


def set_kind_defaults(local: str | None, remote: str | None) -> None:
    """Store the defaults given (Settings > Terminal; None leaves that one as
    it is); the start menu's choice, which would hide them, is cleared."""
    for mode in (local, remote):
        if mode is not None and not valid(mode):
            raise ValueError(f"shell history must be one of {', '.join(MODES)}, not {mode!r}")
    from core import open_limits as OL

    if local is not None:
        OL.write_setting(SETTING_LOCAL, local)
    if remote is not None:
        OL.write_setting(SETTING_REMOTE, remote)
    OL.write_setting(SETTING, "")


def profile_mode(profile) -> str:
    """What *profile* asks for, or "" (the default): its ``shell_history``
    when set, else the older ``suppress_shell_history`` when it was saved
    away from its default (False: Full)."""
    if profile is None:
        return ""
    mode = getattr(profile, "shell_history", "") or ""
    if valid(mode):
        return mode
    if getattr(profile, "suppress_shell_history", True) is False:
        return FULL
    return ""


def stricter(*modes) -> str:
    """The most private of *modes* (Off before Session only before Full);
    invalid ones are left out, Full when none is valid. Another shell like
    one that keeps no history never keeps more."""
    order = {OFF: 0, SESSION: 1, FULL: 2}
    valid_modes = [m for m in modes if valid(m)]
    return min(valid_modes, key=order.__getitem__) if valid_modes else FULL


def mode_for(profile=None, default: str | None = None, *, remote: bool = False) -> str:
    """The mode a terminal starts with: the profile's, else *default* (a
    mode given by the caller), else the stored default of its kind."""
    chosen = profile_mode(profile)
    if chosen:
        return chosen
    if default is not None and valid(default):
        return default
    return default_mode(remote)


def shell_kind(path: str | None) -> str:
    """``bash``, ``zsh``, ``fish``, ``powershell``, ``posix`` (dash, ash,
    busybox sh, ksh, sh) - or ``posix`` for a shell not known."""
    name = os.path.basename(path or "").lower()
    if name.endswith(".exe"):
        name = name[:-4]
    if name in ("bash", "rbash"):
        return "bash"
    if name == "zsh":
        return "zsh"
    if name == "fish":
        return "fish"
    if name in ("pwsh", "powershell"):
        return "powershell"
    return "posix"


# -- the scripts -----------------------------------------------------------------------------
#
# Each ends in a newline and prints nothing. ``unset HISTFILE`` comes first
# in the POSIX ones, so the commands after it are not logged. ``command set``:
# dash has no history option, and a special builtin's error would end the
# whole line there (a remote shell's start line goes on with its ``cd``).

_POSIX_OFF = (
    "unset HISTFILE; "
    "export HISTFILE=/dev/null HISTSIZE=0 HISTFILESIZE=0 LESSHISTFILE=/dev/null; "
    "command set +o history 2>/dev/null; "
    "setopt HIST_IGNORE_SPACE 2>/dev/null; "
    "true\n"
)

# No HISTSIZE=0 and no ``set +o history``: the shell keeps what is typed.
# The history loaded from disk is dropped (bash ``history -c``, zsh ``fc -p``
# starts an empty list without a file), so Up shows this session only.
_POSIX_SESSION = (
    "unset HISTFILE; "
    "export HISTFILE=/dev/null LESSHISTFILE=/dev/null; "
    "SAVEHIST=0; "
    f'[ "${{HISTSIZE:-0}}" -gt 0 ] 2>/dev/null || HISTSIZE={SESSION_SIZE}; '
    "command set -o history 2>/dev/null; "
    "history -c 2>/dev/null; "
    "true\n"
)

_ZSH_OFF = (
    "unset HISTFILE; SAVEHIST=0; HISTSIZE=1; "
    "export LESSHISTFILE=/dev/null; "
    "fc -p; unset HISTFILE; true\n"
)

# ``fc -p`` without a file: a new, empty history list that is never saved.
_ZSH_SESSION = (
    "fc -p; unset HISTFILE; SAVEHIST=0; "
    f'[ "${{HISTSIZE:-0}}" -gt 1 ] || HISTSIZE={SESSION_SIZE}; '
    "export LESSHISTFILE=/dev/null; true\n"
)

# fish: an empty fish_history keeps history in memory only. fish has no
# switch for no history at all: Off also clears this session's list (what
# it typed before the script), so Up starts empty.
_FISH_SESSION = (
    "set -g fish_history ''; set -gx LESSHISTFILE /dev/null; "
    "builtin history clear-session 2>/dev/null; true\n"
)
_FISH_OFF = (
    "set -g fish_history ''; set -gx LESSHISTFILE /dev/null; "
    "set -g fish_private_mode 1; builtin history clear-session 2>/dev/null; true\n"
)

# PowerShell: PSReadLine keeps the session's history in memory; its save
# style decides the file.
_PWSH_SESSION = "try { Set-PSReadLineOption -HistorySaveStyle SaveNothing } catch {}\r\n"
_PWSH_OFF = (
    "try { Set-PSReadLineOption -HistorySaveStyle SaveNothing -MaximumHistoryCount 1; "
    "Clear-History } catch {}\r\n"
)

_SCRIPTS = {
    ("posix", OFF): _POSIX_OFF, ("posix", SESSION): _POSIX_SESSION,
    ("bash", OFF): _POSIX_OFF, ("bash", SESSION): _POSIX_SESSION,
    ("zsh", OFF): _ZSH_OFF, ("zsh", SESSION): _ZSH_SESSION,
    ("fish", OFF): _FISH_OFF, ("fish", SESSION): _FISH_SESSION,
    ("powershell", OFF): _PWSH_OFF, ("powershell", SESSION): _PWSH_SESSION,
}


def script(mode: str, shell: str | None = None) -> bytes:
    """What to type into a just-started shell for *mode*: b"" for Full.
    *shell* is the program (a path or a name); None for a remote shell:
    the POSIX variant."""
    if mode == FULL:
        return b""
    if not valid(mode):
        mode = OFF  # (a mode not known: the safest)
    kind = shell_kind(shell) if shell else "posix"
    return _SCRIPTS[(kind, mode)].encode("utf-8")


__all__ = [
    "DEFAULT_LOCAL", "DEFAULT_REMOTE", "FULL", "LABELS", "MODES", "OFF", "SESSION",
    "SESSION_SIZE", "SETTING", "SETTING_LOCAL", "SETTING_REMOTE", "TIPS", "default_mode",
    "kind_default", "mode_for", "override_mode", "profile_mode", "script", "set_kind_defaults",
    "set_override", "shell_kind", "valid",
]
