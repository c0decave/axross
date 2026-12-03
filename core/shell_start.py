"""How a terminal's shell is started: like a normal login, in colour.

Three switches of Settings > Terminal, stored in settings.json, each on
unless switched off:

* **Start shells like a normal login** (``terminal_login_shell``). A local
  shell starts as the platform's own terminal starts it: an interactive
  shell that reads its start files (bash ``~/.bashrc``, zsh ``~/.zshrc``,
  fish ``config.fish``); on macOS a login shell (``-zsh``), as Terminal.app
  does. A remote (SSH) shell is the server's login shell, as ``ssh host``
  opens it. Switched off: no start files - bash ``--noprofile --norc``,
  zsh ``-f``, fish ``--no-config``, sh / dash / ksh without ``ENV`` - and a
  local shell gets a clean environment (:data:`CLEAN_ENV_KEEP`); a remote
  one is opened with an ``exec`` of the same (a fish login shell still reads
  its configuration for that one command; a Windows server gets its shell
  as before).
* **Colours as in my shell** (``terminal_shell_colours``). ``TERM`` is
  ``xterm-256color`` - locally in the environment, remotely in the pty
  request - and ``COLORTERM=truecolor`` (remotely an ``env`` request, which
  the server takes where its ``AcceptEnv`` lists it, as ``SendEnv`` does).
  The terminal shows the 16, 256 and 24-bit colours, bold, italic,
  underline and reverse video. Switched off: ``TERM=xterm``, no
  ``COLORTERM``, and the terminal shows text without colours (as before
  0.15.187).
* **Alt+letter goes to the shell** (``terminal_alt_is_meta``). Alt+B,
  Alt+F, Alt+. reach the shell as ESC b, ESC f, ESC . (readline's and
  zle's Meta keys), as in a terminal; switched off, Alt+letter opens the
  window's menus (Alt+F: File). Never on macOS, where Option types
  characters.

The history a shell keeps is core.shell_history's.
"""

from __future__ import annotations

import os
import sys

from core import shell_history as SH

#: settings.json keys.
SETTING_LOGIN = "terminal_login_shell"
SETTING_COLOURS = "terminal_shell_colours"
SETTING_ALT_META = "terminal_alt_is_meta"

#: TERM of a terminal with colours, and of one without (before 0.15.187).
TERM_COLOURS = "xterm-256color"
TERM_PLAIN = "xterm"
COLORTERM = "truecolor"

#: What a local shell started without its start files keeps of axross's
#: environment: who and where the user is, the display, the locale.
CLEAN_ENV_KEEP = (
    "HOME", "USER", "LOGNAME", "SHELL", "PATH", "LANG", "LANGUAGE", "TZ", "TMPDIR",
    "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "SYSTEMROOT",
    "COMSPEC", "PATHEXT", "WINDIR", "USERPROFILE", "TEMP", "TMP",
)

#: The remote command of a shell started without its start files. It is run
#: by the user's login shell as ``$SHELL -c``: a plain ``sh -c '...'`` that
#: bash, zsh, fish, ksh and csh all parse alike; sh then starts the user's
#: shell interactively without its files.
REMOTE_NO_RC_COMMAND = (
    "exec /bin/sh -c 's=${SHELL:-/bin/sh}; case ${s##*/} in "
    "bash|rbash) exec \"$s\" --noprofile --norc -i;; "
    "zsh) exec \"$s\" -f -i;; "
    "fish) exec \"$s\" --no-config -i;; "
    "*) unset ENV; exec \"$s\" -i;; esac'"
)


def _flag(key: str) -> bool:
    from core import open_limits as OL

    value = OL.read_setting(key, True)
    return value if isinstance(value, bool) else True


def login_shell() -> bool:
    """Start shells like a normal login (their start files read)."""
    return _flag(SETTING_LOGIN)


def shell_colours() -> bool:
    """TERM=xterm-256color, COLORTERM and the terminal's colours."""
    return _flag(SETTING_COLOURS)


def alt_is_meta() -> bool:
    """Alt+letter goes to the shell, not to the window's menus."""
    return _flag(SETTING_ALT_META) and sys.platform != "darwin"


def set_flags(*, login: bool | None = None, colours: bool | None = None,
              alt_meta: bool | None = None) -> None:
    """Store the switches given (Settings > Terminal)."""
    from core import open_limits as OL

    for key, value in ((SETTING_LOGIN, login), (SETTING_COLOURS, colours),
                       (SETTING_ALT_META, alt_meta)):
        if value is not None:
            OL.write_setting(key, bool(value))


def term(colours: bool) -> str:
    return TERM_COLOURS if colours else TERM_PLAIN


# -- a local shell ---------------------------------------------------------------------------


def local_argv(shell: str, login: bool, *, macos: bool | None = None) -> list[str]:
    """The argv a local *shell* is started with. *login*: like the
    platform's terminal (macOS: a login shell, "-zsh"; elsewhere an
    interactive shell, which reads ~/.bashrc, ~/.zshrc, config.fish);
    else without any start file."""
    macos = sys.platform == "darwin" if macos is None else macos
    kind = SH.shell_kind(shell)
    if login:
        if macos and kind != "powershell":
            return ["-" + os.path.basename(shell)]
        return [shell]
    if kind == "bash":
        return [shell, "--noprofile", "--norc"]
    if kind == "zsh":
        return [shell, "-f"]
    if kind == "fish":
        return [shell, "--no-config"]
    if kind == "powershell":
        return [shell, "-NoProfile"]
    return [shell]  # sh, dash, ksh: their file is $ENV, gone from the environment


def local_env(base: dict, *, colours: bool, login: bool) -> dict:
    """The environment of a local shell made from *base* (already cleaned
    of axross's own, core.subprocess_env): TERM and COLORTERM for
    *colours*; without *login* only :data:`CLEAN_ENV_KEEP` and the locale
    (LC_*), and no ENV / BASH_ENV."""
    env = dict(base)
    if not login:
        env = {k: v for k, v in env.items() if k in CLEAN_ENV_KEEP or k.startswith("LC_")}
    env["TERM"] = term(colours)
    if colours:
        env["COLORTERM"] = COLORTERM
    else:
        env.pop("COLORTERM", None)
    return env


# -- a remote shell --------------------------------------------------------------------------


def remote_env(colours: bool) -> dict:
    """Sent as ``env`` requests before the shell (the server takes what its
    AcceptEnv lists, the rest is dropped without a word)."""
    return {"COLORTERM": COLORTERM} if colours else {}


def remote_command(login: bool, *, windows: bool = False) -> str | None:
    """None: the server's login shell (``invoke_shell``); else the command
    that starts the user's shell without its start files. A Windows server
    gets its shell either way."""
    if login or windows:
        return None
    return REMOTE_NO_RC_COMMAND


__all__ = [
    "CLEAN_ENV_KEEP", "COLORTERM", "REMOTE_NO_RC_COMMAND", "SETTING_ALT_META",
    "SETTING_COLOURS", "SETTING_LOGIN", "TERM_COLOURS", "TERM_PLAIN", "alt_is_meta",
    "local_argv", "local_env", "login_shell", "remote_command", "remote_env", "set_flags",
    "shell_colours", "term",
]
