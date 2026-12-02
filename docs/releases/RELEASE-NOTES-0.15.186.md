# axross 0.15.186 - release notes

The notes of the GitHub release of axross 0.15.186 (the asset
`RELEASE-NOTES-0.15.186.md`). `scripts/assemble_release.py --changelog`
takes the section below; the entry in [CHANGELOG.md](../../CHANGELOG.md)
has every detail.

## 0.15.186 - 2026-12-02

0.15.186 is a large release: terminals open as panes among the files, a
SQLite browser, a phone's SMS, MMS and contacts in a Messages window, Android
phones in fastboot with flashing and unlocking, ADB over a USB cable several
times faster, every file opening the same on a server, a phone or the local
disk, a command palette, and paths and saved connections from the command
line. Ten rounds of release review went over it; most of what they found is
about one thing: **nothing waits on the window's thread any more** - not a
locked keyring, a hung network folder, a slow server, a hostile page or font,
or a long search. The downloads are the same set as for 0.15.185 (Linux,
AppImages, macOS, Windows, packs, wheel and sdist, signed `SHA256SUMS`);
installed binaries update to it. axross-headless-mcp 0.15.186 carries the MCP
changes. The Markdown reader is that of axross-markdown 0.17.5; Messages
installs axross-android-companion 0.1.3.

**In short** (the update dialog shows the start of these notes):

- **Terminal panes**: *Open Terminal Here* and the new **Open Terminal**
  (Ctrl+Shift+T) open a shell as a pane beside the files - local, or on an
  SFTP / SCP pane's own SSH connection - as many as you like; shell history
  **Off, Session only or Full**, chosen per kind of shell.
- **A SQLite browser**: local databases read and written in one pending
  transaction with a backup, remote ones read from a private copy; a
  database from elsewhere is treated as hostile.
- **Messages** (Ctrl+Alt+M): a phone's SMS, MMS and contacts over USB (with
  the open-source companion app) or Bluetooth - read, written, sent,
  exported and backed up; a message is never sent twice and never called
  "not sent" without proof.
- **Android**: several phones at once, each by its serial; ADB over USB
  several times faster; fastboot, flashing, slots and unlocking in an
  Android Devices window that asks before every change; *Install on ▸* for
  APKs; a Logcat search.
- **Every file opens the same everywhere** - pictures, archives, videos,
  sound, fonts, office documents - and *Open Rendered (Safe)* shows an HTML
  page without loading anything it names.
- **A command palette (Ctrl+K)**, every extension in the Extensions menu
  even while it is off, a Search menu, menu tooltips that say why an entry
  is greyed out, and What's New after an update.
- **The command line**: `axross PATH ...`, `axross --profile=NAME -- PATH`
  and `axross --connection-manager [NAME]`.
- **No wait holds the window**: the keyring, connects, saves, mounts and
  searches run in the background with a note and Cancel; keys typed
  meanwhile reach the text.
- **Linux distributions** can package axross with their own Python
  libraries (Debian 13, Fedora 44/45); pip keeps the security floors.

### Terminals as panes

- *Open Terminal Here* (right-click in a file pane, now on the first level
  of the menu) opens a terminal pane beside that pane, in its folder: a
  local shell, or on an SFTP / SCP pane a shell on the same SSH connection.
  *Settings ▸ Terminal ▸ Open Terminal Here opens* brings back the Terminal
  Panel at the bottom for whoever prefers it.
- **Open Terminal** (the `>_` toolbar button, the Pane and View menus,
  Ctrl+Shift+T) opens a terminal for the focused pane: its folder, on its
  SSH connection; a local shell at home when nothing fits. *Terminal Pane on
  Host…* in the button's arrow keeps the list of hosts.
- Several terminals share the workspace evenly; a full row puts the next one
  below, and when no row and no column has room left a terminal opens in a
  workspace of its own (the status bar says so) - terminals never push the
  window past the screen. Closing the focused terminal leaves the keyboard
  in a pane of the same window, also in a detached workspace window.
- A terminal pane's title says the shell, its folder (a local shell's
  follows its `cd`) and the history mode. The layout keeps a remote
  terminal's folder, and Reconnect opens a fresh shell there; nothing typed,
  no screen content and no history is stored.
- **Shell history: Off, Session only or Full.** Remote (SSH) shells get
  *Session only* by default - Up, Down and Ctrl+R work, nothing is written to
  disk; local shells get *Full*, their shell's own history, as before.
  Settings ▸ Terminal has one choice for each kind; the Shell History menus
  of Open Terminal, Open Terminal Here and a terminal's right-click, and the
  Terminal Panel's History list, choose for the shells started from then
  on; a saved connection's `shell_history` wins for its terminals, in the
  Terminal Panel too. The commands are right for bash, zsh, fish and
  PowerShell (docs/OPSEC.md).
- **Safe on a dropped link and on Windows servers.** Open Terminal on an
  SSH pane whose connection is down opens nothing and asks to reconnect: it
  never starts a local shell in its place, where commands meant for the
  server would run on this computer. A Windows server's folder is not sent
  to its shell when its name holds a cmd.exe operator (`&`, `|`, `%`, ...)
  or a quote PowerShell ends a string at (`'`, `‘`, `’`, ...); a Windows
  server is also told by its SSH banner (Bitvise and the like). fish gets
  folder names quoted its way. A folder that is not sent is said
  in the terminal.
- Local shells no longer inherit each other's terminals: closing one hangs
  it up at once and its Full history is saved; closing or quitting never
  waits on the window (ten shells held Quit 4.6 s). Open Terminal Here, a
  terminal bookmark and Open External Terminal Here no longer look at the
  folder on the window's thread, where a hung network folder held it.

### The SQLite browser

A double-click or Enter on a SQLite database - told by its first bytes, not
its name - opens it in a window of its own (*Open With ▸ Open as SQLite
Database* opens any file; F3 opens it read-only): tables, views, indexes and
triggers; the rows a page at a time, sorted and filtered by SQLite itself,
with each value's storage class; the schema; a SQL editor with history,
parameters and Explain Query Plan; integrity and foreign-key checks; CSV
import and export as CSV, JSON or an SQL dump.

- **Local databases** are edited in place - cells, rows, tables, columns,
  indexes and what the SQL editor does - in one pending transaction until
  *Commit*; *Revert* drops it all. A backup is written beside the file
  before the first change (the newest three are kept; a `.bak` of your own
  is never touched); a row is changed only while it still holds what was
  read; *Save a Copy…* writes the database as shown, pending changes
  included. Changes SQLite rolls back by itself (a full disk at Commit) are
  said at once and come back as a script; Commit never reports what it did
  not write, and refuses a file that was renamed over, moved or deleted.
  One limit, as SQLite's own: do not let another program copy a file over a
  database while it is open here.
- **Remote databases** (SFTP, S3, WebDAV, ADB, an MTP phone, a network or
  FUSE mount, ...) are read from a private copy; writing them back is planned
  for a later release. A file that cannot be written, a profile flagged
  production and a database from an archive open read-only.
- **A database from elsewhere is treated as hostile**: no unsafe functions
  or extensions in its views and triggers, nothing attached, every statement
  can be stopped, reads bounded in memory, chains deep enough to crash SQLite
  refused. Everything runs on a worker thread - a hanging mount never holds
  the window. Settings: *Files & Panes → SQLite browser*.

### Every file opens the same everywhere

- What a double-click, Enter or F3 opens is decided from the file alone (its
  name, else its first bytes), never from where it lies: a picture, a ZIP, a
  `.tar.gz` or a `.docx` on a phone or a server opens in the image viewer or
  the archive view as a local one does, Prev / Next included. Those viewers
  get a private copy (yours only, removed when no longer needed), fetched in
  the background with progress and Cancel, after a question past 64 MB.
- Videos open in the media viewer, sound files play in the media player,
  fonts open in a new font preview, a picture without an extension opens as
  a picture; office documents and HEIC pictures go to the desktop's
  application with a note. *Open With ▸ Open with the System Application…*
  hands any file to the desktop; launchers, scripts, programs and
  installers never go there (by the shared MIME database and by content,
  even after a Yes).
- *Open With ▸ Open Rendered (Safe)* draws an HTML file without loading
  anything it names. Pages are laid out and painted in a child process with
  time, CPU and memory limits and shown in tiles decoded as they scroll into
  view; a link says where it would lead; *Copy Text* copies the text. The
  Markdown Preview, the Handbook, the release notes and the mail project's
  view load nothing either: a hostile page can no longer show local
  pictures, hang the window on a FIFO or end axross on `/dev/zero`.
- The font preview draws its samples and glyphs itself in a child process
  with limits and registers the font nowhere - a font named like the
  interface's could replace it in every window, and a 3.8 KB font froze
  axross for minutes.
- A remote file dragged into another program arrives as its local copy.
  Find Files opens a remote archive too.

### Messages

*Tools ▸ Messages…* (Ctrl+Alt+M), the Android Device window's SMS tab and the
Bluetooth panel open a window of the phone's conversations: names and photos
from its contacts, unread counts and a search; a chat with the day, the time
and the delivery state; MMS pictures inline; older messages read as you
scroll. *New Message* takes names or numbers (several after a question); a
counter says GSM-7 or UCS-2 and the parts; two SIMs are offered. Export as
text, HTML or CSV; back up every message to one JSON Lines file and restore
it. One window per phone, also for two of the same model.

- **Over USB** with axross-android-companion, a small open-source app axross
  installs: exactly the pinned release 0.1.3, its SHA-256 checked against
  the one built into axross, the release's sums and GitHub's digest (0.1.1
  and 0.1.2 are still spoken to and offered an update). The companion
  proves it knows a fresh token before it is sent anything, and answers only
  through ADB. Without it the messages are read through the shell where
  Android allows, and Send opens the phone's SMS app.
- **Over Bluetooth** through BlueZ's obexd (MAP for the messages, PBAP for
  the contacts).
- **A send goes once, and its state is the truth.** A send gets its id when
  you press *Send* and is noted in an outbox on this computer before
  anything goes; every retry goes under that id, across reconnects and
  restarts, so the companion never sends it twice. A send whose answer was
  lost is "**?** may have been sent", never "not sent" - only a refusal the
  phone answered, or proof that it never left, is. A message that was not
  sent is never lost: its conversation is marked *Not sent* until it is sent
  again or forgotten. Sending is always yours; a production profile and the
  paranoid mode only read; nothing of a message or a number is logged.
- Thousands of messages, 100,000 contacts or a burst of new numbers never
  hold the window; pictures are decoded in the background, bounded, and only
  JPEG, PNG, GIF, WebP and BMP. *Hide Names, Numbers and Texts*
  (Ctrl+Shift+P) for screenshots, in every window, notification and
  question.

### Android phones

- **Several phones at once.** Each ADB connection is bound to one phone by
  its serial; "any phone" with several plugged in asks which one (model,
  serial, Android version, USB port) and stays with it across a replug; two
  phones with one serial are refused with the reason. The pane header names
  the phone, and its right-click switches the pane to another one.
- **ADB over a USB cable is fast**: a folder of 500 small files 16 s → 3.3 s
  to the computer and 30 s → 7 s to the phone (pipelined batches), a
  thumbnail grid of 200 pictures 33 s → 6 s (the camera's EXIF thumbnail),
  the SMS list 24 s → 1.2 s; commands run on a kept shell; a download no
  longer holds the one USB connection, and Cancel ends that transfer alone.
  The shared connection holds up: a time-out ends its own stream, a broken
  packet closes the link instead of being read as file content.
- **Fastboot, flashing and unlocking**: *Tools ▸ Android Device…*
  (Ctrl+Alt+A) and the Android toolbar button open the pane's phone or the
  new *Android Devices* window - every phone over ADB, in the bootloader,
  fastbootd or sideload. For a phone in fastboot: its variables, lock and
  secure-boot state, slots and versions; reboot to any mode, set the active
  slot, flash an image (one slot or both), boot an image once, erase,
  format, `flashing unlock / lock` and `oem unlock / lock`; an OTA package by
  `adb sideload`. **Nothing changes a phone without asking**: each change
  names the phone, the partition and the file; wiping and firmware changes
  want the serial typed; an image that cannot fit the partition is refused;
  the phone is checked again right before the change runs; Stop and Quit
  ask first and never cut a write in the middle (*Quit, Let It Finish*
  reports the result at the next start). The Android Device window gains a
  Boot & Unlock tab, and a phone's pane an Android submenu.
- **Install on ▸** in the right-click menu of one or more `.apk` files, on
  this computer or any connection: every phone attached, or all of them,
  with *replace* and *allow downgrade*, progress and each phone's result.
- **Logcat** has a search (Ctrl+F): text or a regular expression, marked,
  only the matching lines or hidden, F3 from hit to hit, also while Follow
  reads; a regular expression runs in a separate process with a time limit,
  so no pattern and no log of long lines in any script freezes the window.

### Finding features

- **A command palette: Ctrl+K** (Help ▸ Command Palette…, and on the
  toolbar). A few letters of any command - "dupfi" finds the Duplicate Finder
  - and Enter runs it: every menu entry with its path and shortcut, the
  toolbar, the right-click commands for the selection, the Settings pages
  and the extensions that are off. An entry that cannot run now says why;
  the English name finds a command in German too.
- **Extensions are found while they are off**: the Extensions menu lists
  them under *Switch On ▸*, after a question; Settings ▸ Extensions shows
  the chosen one in full, and its table sorts by any column.
- **Menus sorted for finding**: a Search menu (Find Files, Find in Index,
  Index Active Folder, Find on Network Hosts, Tagged Files); Tools in
  sections with Agent ▸, Mail ▸, Audio ▸ and Devices ▸; *New ▸* in the
  right-click menu; Open says what opens the file ("Open in SQLite
  Browser"). Menu tooltips are shown, and a greyed-out entry says why.
- **What's New** after an update, each item with *Show Me*; Help ▸ What's
  New… shows it again. New shortcuts: Compare Panes Ctrl+Alt+C, Disk Usage
  Ctrl+Alt+U, Scheduled Jobs Ctrl+Alt+J, Text Editor Ctrl+Alt+W.
- Adding or closing a pane shares the workspace's room evenly; a restored
  session keeps its saved sizes.

### The command line

- `axross PATH ...` shows each file or folder in a pane of its own, selected
  in its folder (up to 8 panes; more are shown by folder, the rest said in
  the status line); `axross --profile=NAME -- /remote/path` opens a path on
  a saved connection; `axross --connection-manager [NAME]` opens the
  Connection Manager with that connection loaded. Paths are taken literally
  after `--`; they are looked at together for a second at most, so a hung
  mount never stops the window from coming; a missing path or connection
  ends with exit code 2 and a message.
- Qt gets the program's name only: Qt's own options on the command line
  (`-reverse`, `-stylesheet`, `-platform`) are paths now, also after `--`.
- The keyring is read on a worker for `--profile` and
  `--connection-manager`; the window takes input meanwhile.

### MCP (axross-headless-mcp 0.15.186)

- `list_remote_profiles` reads no secret: `needs_secret` is `true`, `false`
  or `null` (unknown - an SSH key, or a keyring entry), each profile has
  `protocol_name`, and `protocols` lists every protocol axross has a backend
  for. It comes in pages of at most 1000 (`offset`, `limit`, `next_offset`,
  `total`), says `incomplete` when the profile file could not be read whole,
  and in an agent sandbox counts only profiles of allowed hosts.
- A profile whose stored name differs from its `name`, or whose name holds
  control, invisible or bidi characters, is neither listed nor opened.
- Remote-profile connects: a cancel, a time-out or a close gives a connect
  up and frees its slot at once; given-up connects still count toward the
  limits (8 open profiles, 32 connects in the server) until their thread
  ends; ten opens at once give exactly eight; an open of the same profile
  takes a given-up connect up; a cancel that comes after the connect
  registered its connection returns it instead of "was given up".

### Linux distributions and the security floors

- axross installs and runs with the Python libraries Debian 13 and Fedora
  44/45 ship, so the distributions can package it: their packages lower the
  version floors in their own build (the distributions backport security
  fixes into the versions they ship). **The PyPI package keeps the security
  floors** - the first releases free of the known advisories (Pillow 13.0.0,
  pypdf 6.21.4, urllib3 2.8.0, cryptography 50.0.0, paramiko 5.0, Pygments
  2.20.0, requests 2.33.0, dulwich 1.2.9, pymongo 4.18.3; dnspython rises to
  2.9.2). A library older than its floor that pip did not install for axross
  is said at the start in the status bar and the log, with the `pip install
  -U` to run; a distribution's own libraries never are.
- A distribution package installs `/etc/axross/no-update-check`: no update
  check at the start, and the update window points to the package manager
  (not on Windows). A missing optional library is named by the
  distribution's package (`sudo apt install python3-boto3`). Desktop entry,
  AppStream metadata and icon are in `packaging/linux/`.
- PyQt6 has no upper bound any more: 6.12 has no QtPdf, so PDFs open in the
  generic viewer unless PyQt6-Pdf is installed. The one-file builds keep
  PyQt6 6.11 with the PDF viewer.
- With older libraries: py7zr before 1.0 is treated as not installed, pypdf
  before 5.0 reads but does not clean; Remove Metadata cleans PDFs with
  pypdf 5.0 to 6.6; ZIP names in DOS code pages read right with chardet 6; a
  PDF named like a picture shows without Qt's PDF image plugin; SCP verifies
  a known RSA host key with a SHA-2 signature, as SFTP does (Fedora's crypto
  policy refuses SHA-1).

### No wait holds the window

- **The keyring is never read or written on the window's thread.**
  Connecting from a bookmark, Quick Connect, a restored session, the
  Connection Manager, saving or deleting a connection, imports, the proxy and
  SMTP passwords, LLM API keys and MCP servers' secrets use one keyring
  worker, in order; a locked keyring shows a note with Cancel instead of
  holding the window until it is unlocked. Saving a connection is all or
  nothing. Lists (Quick Connect, View All Profiles, Export Profiles) read
  profiles without their secrets.
- **Waits run in the background with a note and Cancel**, and only their own
  window is off meanwhile: the editors' save, reload and conflict check,
  Deploy Key, batch rename, links, encrypt and decrypt, Open as root, FUSE
  mount and unmount, permissions, diagnostics, the phone search, a restored
  remote pane's connect (it says "Connecting…") and every other wait for a
  server after 1.5 s. Cancel never skips a safety check; a write that cannot
  be taken back says so, and how it ended is said either way.
- **Keys go where you type.** After Ctrl+S, New Symlink and the pane's other
  background actions the keyboard stays where it was; keys typed during a
  big save, paste or undo go in once it is done; F3 presses during a
  background search follow it, and Esc, Cancel or a tab switch drop the ones
  still waiting; an input method's characters keep their place. *Close
  Anyway* on a hung save gives up that tab only and asks about the others; a
  tab saved while you typed on stays modified, even after an undo past the
  save.
- The first right-click after the start imports nothing heavy on the
  window's thread (0.5-1 s before); the Handbook opens in about a quarter of
  a second; the Android Devices window opens at once also when a folder on
  the PATH hangs; Rich text never asks for `name@2x.png` files on a scaled
  screen (five pictures on a stale mount held the window 5.1 s).
- Child processes that draw pages and fonts get no tokens, proxy password,
  display or session bus, and no network where Linux allows it.

### Smaller fixes

- axross no longer crashes at the end of a quit while its start-up
  preparation of the Handbook still runs.
- Closing the Disk Usage dialog while it measures no longer aborts axross;
  Bluetooth's Add Device starts its scan also when the adapter is switched
  on while it still answers the switch.
- A window, page, thumbnail view, log dock or Android Device window that
  goes away no longer risks a crash during its clean-up, and a closed
  rich-text view no longer crashes axross later.
- A window deleted without a close no longer takes its running transfers
  with it (Qt aborted the process).
- A save given up by *Close Anyway* never replaces a newer save of the file;
  an encoding or line ending chosen during a save is kept; a second Ctrl+S
  during a save saves again once it has ended.
- Quit waits for a pane's FUSE unmount and asks when one cannot be
  unmounted; Quit while a save hangs offers *Close Anyway*.
- The Connection Manager's buttons are no longer cut off; the last
  untranslated German texts are translated; "1 phone", "1 line" and grouped
  numbers.
- The Arcade games are in the wheel again (they raised ModuleNotFoundError
  on a pip install).

### The Markdown reader

The reader is that of axross-markdown 0.17.5: a zoom out keeps the place
read; raw HTML tables, pages of images, long emphasis runs, flattened lists
or many headings no longer hold the window; the first screen of a long text
comes before the rest, and Find goes on into the part shown later;
right-to-left text goes by its own direction, and Find matches across
Unicode's normal forms.
