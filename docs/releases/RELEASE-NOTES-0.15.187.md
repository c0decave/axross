# axross 0.15.187 - release notes

The notes of the GitHub release of axross 0.15.187 (the asset
`RELEASE-NOTES-0.15.187.md`). `scripts/assemble_release.py --changelog`
takes the section below; the short entry is in [CHANGELOG.md](../../CHANGELOG.md).

## 0.15.187 - 2026-12-03

0.15.187 makes a terminal's shell behave as one opened normally: Up, Down
and Ctrl+R find your history, the shell's colours are shown, Alt+B / Alt+F
reach the shell, and a shell starts with its start files - each of these a
switch in *Edit → Settings… → Terminal*, all on by default. It also fixes
Telnet and SCP on servers whose shell warns about its locale, and Messages
installs axross-android-companion 0.2.1. The downloads are the same set as
for 0.15.186 (Linux, AppImages, macOS, Windows, packs, wheel and sdist,
signed `SHA256SUMS`); installed binaries update to it. No dependency was
added or changed. The Markdown reader is that of axross-markdown 0.17.5.

**In short** (the update dialog shows the start of these notes):

- **Your shell history in the terminal**: remote shells keep their history
  again (*Full*, as `ssh host` does), so Up and Ctrl+R find the commands of
  earlier logins; *Session only* and *Off* stay to be chosen.
- **Colours as in your shell**: `ls` colours, coloured prompts, vim, htop
  and `git diff` - 16, 256 and 24-bit colours, bold, italic, underline and
  more (`TERM=xterm-256color`).
- **Start shells like a normal login** and **Alt+letter goes to the
  shell** (word back, word on, last argument).
- **Telnet and SCP**: a folder you may not open is no longer reported as
  missing on a server whose shell warns about its locale.
- **Messages** installs companion 0.2.1; phones with 0.1.1 to 0.2.0 keep
  working.

### The terminal

Three switches in *Edit → Settings… → Terminal*, all on by default, and the
remote shell history default changed:

- **Shell history: remote shells now keep theirs (Full), as `ssh host`
  does.** 0.15.186 gave a remote shell *Session only*, which drops the
  history it loaded: Up and Ctrl+R knew none of the commands of earlier
  logins. *Session only* and *Off* stay to be chosen (Settings, the Shell
  History menus, a connection's own `shell_history`); on a box you are
  visiting, choose one of them (docs/OPSEC.md). A remote default saved in
  Settings ▸ Terminal stays as saved; saving the page now writes only the
  box that was changed.
- **Colours as in my shell.** The terminal ignored every colour sequence
  and announced `TERM=xterm`: no `ls` colours, and Debian's `~/.bashrc` -
  which colours its prompt only for `*-256color` - gave a plain prompt. Now
  `TERM=xterm-256color` and `COLORTERM=truecolor` (on SSH in the pty
  request and as an `env` request, taken where the server's `AcceptEnv`
  lists it), and the terminal draws the 16, 256 and 24-bit colours, bold,
  dim, italic, underline, strike-through and reverse video, erased cells in
  the current background (vim, htop, top, `git diff`), in GNOME Terminal's
  Tango palette. Off: `TERM=xterm` and plain text, as before.
- **Start shells like a normal login.** On: a local shell reads its start
  files (on macOS it is a login shell, as Terminal.app starts it), a remote
  one is the server's login shell - as before. Off, new: no start files at
  all (`bash --noprofile --norc`, `zsh -f`, `fish --no-config`, sh without
  `ENV`), and a local shell gets a clean environment.
- **Alt+letter goes to the shell.** Alt+B / Alt+F / Alt+. are the shell's
  word back, word on and last argument; Alt+F opened the File menu instead.
  Off: Alt+letter opens the menus as before. Alt+Left / Alt+Right stay Back
  and Forward; not on macOS, where Option types characters.
- A local terminal started without `$SHELL` (from a service, a container,
  some launchers) ran `/bin/sh` - dash on Debian, which has no line
  editing, so Up and Ctrl+R did nothing. It runs your login shell from
  `/etc/passwd` now (a user only in a directory service - LDAP, SSSD -
  still gets `/bin/sh`: no lookup that could wait).
- The colours and the Alt key change in the open terminals when Settings is
  saved; the other switches apply to the shells started from then on.
- **The colours never hold the window.** Drawing them keeps the window
  free: a flood of 20 000 coloured lines takes about a quarter of a second
  of CPU, drawn at most 60 times a second. Leaving the alternate screen
  (vim, less) colours the newest lines at once and older ones when you
  scroll to them, instead of redrawing the whole coloured scrollback each
  time; output that erases or scrolls the whole screen over and over is
  taken in small pieces between the window's other work; a colour number
  past 255 is ignored, as in xterm.

### Telnet and SCP

- **A folder you may not open is no longer "not there" on a server whose
  shell warns about its locale.** bash on a host without the session's
  locale (Fedora) prints "cannot change locale (...): No such file or
  directory" before the real answer, and that was read as "the file does
  not exist" - the go-ahead a no-overwrite copy takes. Such a warning is
  not read any more; the refusal stays a refusal. axross-headless-mcp
  0.15.187 carries the same fix for its file tools.

### Android

- **Logcat: F3 to a line the view has not taken in yet stays on that
  line.** While a long log was still being taken in, the cursor jumped on
  to the last line read once the line arrived, and a Follow read in between
  could scroll to the end instead.

### Messages

- **Messages installs axross-android-companion 0.2.1** (0.15.186 installed
  0.1.3; the APK is pinned by its SHA-256). It speaks the same protocol 2
  to axross; what is new in it - the screen, input and messenger switches
  for axross-android-buddy - is off until the phone's user turns it on in
  the app. A phone that still has companion 0.1.1 to 0.2.0 keeps working.

### Linux distributions

- axross installs and passes its tests with the Python libraries of
  Debian 13 and Fedora 44/45 again: the file
  `build/requirements-standalone-markdown.txt` is in the public source,
  and a test no longer needs a distribution's package to list its files.
- The README lists every way to install axross: the single-file programs,
  pip, the APT and DNF repositories, Homebrew, and the headless MCP server
  on PyPI and ghcr.io.
