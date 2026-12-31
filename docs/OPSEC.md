# OpSec — What the Axross Client Reveals to the Server

Most threat modelling asks "what does an attacker send *to* me?" This
document asks the mirror question: when an Axross user connects to a
remote server, what does the **client** give away about itself — its
identity, its software stack, its local environment — to that server
and to any on-path observer?

The intended audience is someone who wants to use Axross from a
sensitive position (red-team C2, investigation work, journalism on a
hostile network) and needs to know which signals are inherent to the
protocol vs. avoidable fingerprints Axross leaves on top.

## Threat model

**In scope:**

- Application-layer fingerprints an observer can attribute to Axross
  specifically (distinct from any generic Python/OpenSSH/rsync
  client).
- Metadata that survives a transfer and lets the server correlate the
  upload to the client machine (local UIDs, mtimes, umask).
- Local-host information that leaks over auxiliary channels (DNS,
  env-var forwarding, banner strings).

**Out of scope:**

- OS-level network fingerprints (TCP timestamps, TTL, MSS, window
  scaling). That's an OS/kernel discipline — run Axross behind a
  platform that normalises these if you need it.
- TLS JA3/JA4 fingerprints of Python's stdlib `ssl` module. These
  are determined by OpenSSL's cipher list and Python's
  `ssl.create_default_context()`, not by Axross. Mitigation lives
  in the interpreter + OpenSSL build.
- User error (password typed into the wrong profile, hostname auto-
  completed from shell history, keys reused across identities).
- Whatever the server decides to log from what you legitimately send
  (your username, filenames you browse, paths you chmod).

## Design principle: blend in, don't randomise

Before describing the findings, one cross-cutting rule that drove the
mitigation choices below:

> **Constant randomisation is itself a fingerprint.**

A real Windows machine does not change its `WorkstationName` on every
SMB session. A real terminal does not pick new NAWS dimensions each
telnet connect. A real OpenSSH client doesn't jitter its keepalive
interval. If Axross **randomises**, it produces a signal that stands
out against the baseline of ordinary clients: "this endpoint's
identity drifts in a suspiciously non-human pattern".

The better play is to **blend into the dominant plurality**:

- Pick the single most common value (80×24 for NAWS, `OpenSSH_9.6p1`
  for SSH banner, `WORKSTATION` for SMB).
- Let the user **override per profile** when they know the target
  expects something specific. Overrides that the user consciously
  sets to match a cover story are low-risk; a tool that auto-rolls
  the dice is high-risk.
- When a value truly must be unique per install (e.g. an ADB pub
  key), make it as **uninformative as possible** — a fixed neutral
  comment, not `user@hostname`.

Only two places randomise by design: `secrets.token_hex(6)` for
atomic temp files (already unavoidable — you need per-write
uniqueness) and TLS session keys (protocol-mandated). Everything
else aims for boring and uniform.

## SSH keepalive

SSH keepalive is off by default (profile field `ssh_keepalive_interval`
= 0, as OpenSSH's own default): a fixed cadence on an idle connection
is a cross-session fingerprint. axross sends a keepalive request only on
demand - when an SFTP request or a command it runs on the server (the
checksum after an upload, a server-side copy) has heard nothing for the
profile's SFTP time-out (60 s by default). It is the request OpenSSH's
`ServerAliveInterval` sends (`keepalive@openssh.com`, want-reply), once
per silence, to tell a slow server from a dead network. Any packet from
the server counts as the answer. A server that drops the request
unanswered (some appliances) gets, half-way through the wait, a channel
open of the type `keepalive@openssh.com`, which no server offers and every
server must refuse - a message OpenSSH's own client does not send.

## Shell history in terminals

A terminal's shell keeps a history of what is typed: in memory (Up,
Ctrl+R) and usually in a file (`~/.bash_history`, zsh's `HISTFILE`,
fish's history, PowerShell's PSReadLine file). On a box you are visiting,
that file outlives the session and tells whoever reads it what you ran.
axross types one line into every shell it starts, before you type, to
choose what is kept (`core/shell_history.py`):

| Mode | In memory (Up, Ctrl+R) | On disk | What is sent (POSIX form) |
|---|---|---|---|
| **Off** | nothing | nothing | `unset HISTFILE; export HISTFILE=/dev/null HISTSIZE=0 HISTFILESIZE=0 LESSHISTFILE=/dev/null; command set +o history` |
| **Session only** | this session's commands | nothing | `unset HISTFILE; export HISTFILE=/dev/null LESSHISTFILE=/dev/null; SAVEHIST=0;` a non-zero `HISTSIZE`; `command set -o history; history -c` |
| **Full** (default of local and remote shells) | the shell's own | the shell's own | nothing |

Session only drops what the shell had loaded from earlier sessions
(bash `history -c`, zsh `fc -p`, fish `history clear-session`), so the
arrow keys show this session only. A local shell gets the form for its
program: bash, zsh (`fc -p`, `SAVEHIST=0`), fish (an empty `fish_history`;
Off also sets `fish_private_mode`), PowerShell (`Set-PSReadLineOption
-HistorySaveStyle SaveNothing`); dash and busybox sh keep no history file
and take the POSIX form silently. A remote shell (SSH) is not known: it
gets the POSIX form, which bash, zsh, ksh, dash and busybox sh accept (a
knob a shell does not know is ignored); fish and csh print errors and keep
their history. Telnet's automation shell, which axross uses for file
operations and not as a terminal, keeps getting the Off set.

A Telnet, rlogin or ADB terminal types the POSIX form only at a prompt
ending in `$`, `#` or `%`, as two lines: the history script, then the
`cd` to the start folder and a marker that the shell prints only once
`HISTFILE` is `/dev/null`, so neither the folder nor the marker reaches
a history file that is written line by line (zsh `INC_APPEND_HISTORY`,
`SHARE_HISTORY`). Each line starts with a blank (`ignorespace`) and an
expansion csh/tcsh refuses, so a csh runs none of it; the missing marker
then says *history not applied*. The history line itself is read before
it takes effect, so such a shell (and ksh93, which keeps the file it
opened at start) records that one line - it holds no secret. With Full
only the `cd` line is sent, without a marker; without `ignorespace` it
is in the history like any command.

The defaults are set in Settings ▸ Terminal, one for **Local shells**
and one for **Remote shells**, both Full unless changed. The Shell History
menu where terminals are started (and the Terminal Panel's History list)
overrides both for the shells started from then on, until its *Default*
entry hands the choice back; a profile's `shell_history` overrides that
for its connection. A single default stored by an earlier 0.15.186 build
(`terminal_shell_history`) counts as that menu choice - for both kinds -
until Settings ▸ Terminal is saved, which clears it. Up to 0.15.185 every
remote shell got Off, a local shell nothing; 0.15.186 gave a remote shell
Session only. Since 0.15.187 a remote shell, too, keeps its own history
(Full), as with `ssh host`: Up and Ctrl+R find the commands of earlier
logins, and what you type ends up in the server's `~/.bash_history`.
**On a box you are visiting, choose Session only or Off for Remote
shells** (or for that connection). A 0.15.186 build that saved Settings ▸
Terminal wrote the remote default as it was shown (Session only); that
stored choice is kept. The line is typed and echoed like any command,
and it shows up in process accounting and audit logs (`auditd`'s TTY
logging records keystrokes regardless of the shell's history).

How a shell starts (Settings ▸ Terminal, `core/shell_start.py`, all on by
default): *Start shells like a normal login* runs the shell's start files
- locally `~/.bashrc` and the like, remotely the server's login shell with
its profile, as `ssh host` does; whatever they run (a `history -r`, a
logger) runs. Switched off, a local shell starts without them and with a
clean environment (no tokens or proxies of axross's environment), and a
remote one is started by an `exec` without them (`bash --noprofile
--norc`, `zsh -f`, `fish --no-config`; the login shell runs that one
`exec` itself, so fish still reads its configuration for it and a bash
built to read `~/.bashrc` for an ssh command (Debian's) reads it -
non-interactively - first; a Windows server gets its shell as before).
*Colours as in my shell* sends `TERM=xterm-256color` in the pty request
and `COLORTERM=truecolor` as an `env` request - as `ssh` does where its
`SendEnv` lists `COLORTERM`; the server logs it where it logs env requests.
Nothing typed is stored by axross itself.

## Connections axross starts by itself

axross asks before it connects somewhere you did not send it. The question is a
card in the window - **Always**, **Yes** (this once), **No** - and closing it is
No. Nothing goes out before the answer. Without a window (command line, MCP
server, headless, scripts) only a purpose set to *Always allow* connects.

| Purpose | Host | What is sent |
|---|---|---|
| New version of axross, at start (once per start) | `api.github.com`; with *Download updates automatically* also the release download hosts | a request for the latest release, User-Agent `axross/<version> (update check)`; GitHub sees your address and the time |
| New version of the phone companion app, when a phone connects in Messages (at most once a day) | `api.github.com`, release download hosts | a request for the releases; a newer app is downloaded. Nothing about the phone |
| Packs re-issued, when a one-file binary's *Features* window opens | `api.github.com`, release download hosts | a request for this version's release |
| New version of axross-markdown, once a day | `api.github.com`, release download hosts | a request for the latest release |

**Help > Background Connections…** holds each purpose's setting (*Ask every
time* / *Always allow* / *Never*) and the log. A check you switched off earlier
is *Never*. `AXROSS_NO_UPDATE_CHECK=1`, a distribution package and the paranoid
security mode (`AXROSS_SECURITY_MODE=paranoid`) forbid these checks whatever
the setting says. A click (*Check for Updates…*, *Check Now*) is never asked
about. The requests go through the default proxy when one is set.

**Not asked, but logged** - what you set up or opened and runs unattended: the
reconnect of a dropped session, a chat with *Connect when axross starts*, a
scheduled job (without its name), a mail dock's timer, and the Agent dock's
reachability check of an LLM on another computer (only one you consented to).

**Not listed:** keep-alives of sessions you opened; `adb` on `127.0.0.1`;
installed extensions, which are your own code and can connect as they like; a
PAC script your proxy settings name, fetched before a request that needs it.

The log (`~/.config/axross/background-net.log`, axross-markdown:
`~/.local/state/axross-markdown/background-net.log`) holds time, purpose, host,
port, result and bytes - no address path, no file name, no token. It is `0600`,
keeps the last 1000 entries at most and has a *Clear Log* button.

## Credential testing

The `core.cred_attack` module (exposed as `axross.bruteforce`,
`axross.spray`, `axross.enumerate_users`) is intrusive by definition —
the OpSec framing for it is in [docs/CRED_ATTACK.md](CRED_ATTACK.md),
not here. Two cross-cutting points worth knowing without leaving this
file:

* The whole surface refuses to run unless the caller passes
  `authorized=True`. There is no env-var override and no remembered
  consent.
* `AXROSS_SECURITY_MODE=paranoid` blocks credential testing entirely.
  If you've set paranoid mode for the rest of your work, switch it off
  *for the assessment box* before invoking these functions — don't try
  to bypass per-call.
