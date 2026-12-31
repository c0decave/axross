# Changelog

What changed in each axross release, for the people who use it. The full
notes of a release, with every fix, are on its
[GitHub release page](https://github.com/c0decave/axross/releases).

## 0.15.191 - 2026-12-31

**axross asks before it connects by itself.** The release check at start, the
companion app check in Messages, the packs check and axross-markdown's update
check now ask first - **Always**, **Yes** (this once), **No** - and send nothing
before the answer. A check you had switched off stays off; one that was only on
by default is asked once. **Help → Background Connections…** shows what
connected by itself (also reconnects, chats connecting at start, scheduled jobs
and mail docks on their timer) and what was refused, sets each purpose to *Ask
every time* / *Always allow* / *Never*, and clears the log. The command line,
MCP server and scripts connect only for *Always allow*. *Settings → Updates →
Check for updates at start* switches axross's own check; the companion and packs
checks are shown beside it, with *Stop them all*.

A **ProxyCommand** is shown and logged by its program's name only - its
arguments can hold a password.

Security: **pypdf 7.2.0** (GHSA-vxwm-8m4v-3m2w: a crafted PDF could use much
memory).

Fixed: Watermark Spy's online check of C2PA signers never worked - the trust
list has moved to `verify.contentauthenticity.org`, which the question before
the check now names.

Fixed: **Ctrl+Z** undoes a step only on the connection it was made on. Two
servers can both be called `user@host`; if the one of the step is closed,
axross says so and undoes nothing.

The **duplicate index** moves a file to the trash only if it was found on the
machine that is open: after the update, index folders on servers again once.
Virtual machines are not indexed or tagged.

**Languages: Deutsch, English, Español, Polski.** The interface, the CLI messages and
`--help` are complete in all four, always in the informal form (du / tú / ty),
Watermark Spy and the info card included; Spanish (**Edit → Settings… → General →
Language → Español**) and Polish are new. The language is chosen in this order:
`--lang xx`, `AXROSS_LANG`, Settings > General > Language, the system locale
(when it is one of the four), otherwise German - no time zone is read any more.
Polish plurals follow the CLDR rules (one / few / many / other); a catalogue entry
may be a dict of plural forms. The axross-markdown export carries German, Spanish
and Polish beside English. The Français, Svenska and Norsk catalogues stay
empty and are not offered.

Watermark Spy: what a file says about where it came from and who got it.
No dependency was added or changed.

- **Watermark Spy.** Right-click → *More* → *Metadata* → *Watermark
  Spy…* (or *Tools → Watermark Spy…*) on files or a folder lists, per
  file and grouped by kind, with a severity, a confidence and where:
  visible watermarks (PDF watermark annotations and layers, Acrobat
  watermark objects, text or pictures repeated on every page, Word /
  LibreOffice watermark shapes, semi-transparent or tiled picture
  overlays); tracking fingerprints (document IDs, PDF `/ID`, Word `rsid`
  and `docId`, authors, companies, custom properties, serial numbers,
  store account IDs, reviewer names and accounts on tracked changes and
  comments, SharePoint data, the metadata of embedded pictures, PDF
  annotation authors and filled-in forms, hidden / white / tiny /
  off-page text, zero-width characters (not those a script or an emoji
  needs), spacing patterns, printer tracking dots); provenance and AI
  marks (C2PA Content Credentials, read and not validated; IPTC / XMP
  DigitalSourceType; AI generator parameters); and, marked heuristic,
  hidden data (LSB statistics, echo hiding, data after the end). PDF,
  JPEG / PNG / WebP / TIFF / HEIC, Office and MP3 / FLAC / Ogg / MP4 /
  MKV / WAV, local or on any backend. Each file is parsed in a process
  of its own that is ended after 60 s; the window never waits. *Show*
  opens the PDF page or the byte offset; the report exports as JSON or
  Markdown. *Make a Cleaned Copy…* asks, then writes `name.clean.ext`
  without the identifying metadata (also reviewer names and initials,
  account IDs, Excel's saved-from folder and shared-workbook users,
  Word's attached-template path, printer settings and picture metadata
  inside Office files, wherever a picture sits; links to files outside
  the document are reported and kept, and every part it does not read is
  listed as not examined), scans it again and says whether
  anything identifying remains, then what was removed, what remains and
  what could not be checked - the original is never changed, watermarks,
  deleted text of tracked changes and other content are never removed.
  C2PA Content Credentials stay in the copy unless *Also remove
  provenance (C2PA)* is ticked (the result says kept ones no longer
  validate). Nothing goes online except a C2PA certificate check
  for one file after a question naming the host: the active manifest's
  signer chain and signature are verified (ingredients listed apart), the
  check can be cancelled, and the result says it does not show the file
  is genuine. The info card shows a *Provenance* row for
  local pictures and PDFs with C2PA or AI marks. MCP: `scan_watermarks`
  (read-only); scripts: `axross.watermark_scan`, `axross.watermark_clean`.
  See [docs/WATERMARK-SPY.md](docs/WATERMARK-SPY.md).
- **Distribution packages.** What the official Debian, Fedora and
  openSUSE packages found:
  - A missing optional library is named with the packages of Debian
    sid / forky, Fedora rawhide, Arch (`pacman`) and openSUSE Tumbleweed
    (`zypper`); `whois()` and `mac_lookup()` say it the same way instead
    of always `pip install`.
  - The wheel carries `THIRD_PARTY_LICENSES.md`, so the Markdown viewer's
    Help > About shows the licences in an installed axross.
  - The tests pass from the sdist (no `build/`), under any umask and
    beside an installed `/etc/axross/no-update-check`.

**axross-notepad.** *Start Notepad Here* (right-click on a folder or the empty
space of a local pane, *Pane* menu) opens our editor axross-notepad, a program
of its own, with a new empty tab in that folder. *Open in Notepad* opens text
files from the pane, and *Open With > axross-notepad* any local files (above 50
it asks first). The built-in editor and the single-file editor have *Open in
Notepad* in their menus; notepad opens at the same line and column, and unsaved
changes are asked about first. The editor's tabs have a right-click menu: Close
Tab, Copy Path, Open in Notepad. All of this is for files on your own disk only
(not on a phone's mount). axross looks for an installed notepad (PATH, the usual
per-user places, or the path in *Settings > Files*; on Windows an .exe, no batch
file); it downloads and installs nothing.

**Document bookmarks.** Besides folders and shells you can bookmark single
files (text, Markdown, PDF, office documents, e-books - any regular file),
in a **Documents** section of the sidebar, *Manage Bookmarks* and the
Bookmarks menu: from a file's right-click menu, *Bookmarks > Bookmark Selected
Files* (Ctrl+Shift+O), by drag and drop, or from the
editor, the Markdown viewer and the media viewer. A click opens the file as a
double-click does, local or over a connection profile; deleting the bookmark
never touches the file. Older axross versions keep them unchanged.
`axross.add_bookmark(..., kind="document")` adds one from a script.

**Mermaid diagrams are drawn** (also in axross-markdown 0.17.6, out since
2026-12-15). A ```` ```mermaid ```` block in the
Markdown preview (and in axross-markdown) was shown as its source; it is
now a picture, drawn by axross itself - pure Python and Qt, no
JavaScript, no web engine, nothing from the network. Flowcharts
(`flowchart` / `graph`, TD TB BT LR RL): all the node shapes, quoted and
markdown-string labels, `-->` `---` `-.->` `==>` `--o` `--x` `<-->` with
their texts, chains and `&` lists, nested subgraphs with their own
direction, `classDef` / `class` / `:::` / `style` / `linkStyle`; sequence
diagrams (participants, messages, notes, `loop` / `alt` / `opt` / `par`).
A layered layout with crossing reduction routes the links round the
nodes; colours follow the theme and stay readable. The picture is scaled
to the window's width, a click shows it whole, the right-click menu has
*Copy Mermaid Source*, and *Export* HTML embeds it as an SVG with the
source in a closed box. Opening a file never waits for a diagram: the
source, the nodes (150), the links (300), the subgraph depth and the
time of one (1.5 s) and of all of a page (6 s) are bounded, and a
diagram over a bound, of another kind or not understood is shown as its
source with a line saying why. Labels are text only (never HTML) and
colours are checked. The terminal view keeps showing the source.

**Video controls in the media viewer.** Play / pause (Space, K), seek by click,
drag or Left / Right (10 s, 60 s with Shift), frame step while paused, volume and
mute, speed 0.5-2x, loop and full screen.

**Image viewer.** Deleting a picture before it was shown could open a
*Decode Failed* box about the file just deleted; it no longer does.

**Virtual machines** (P0, phase 1). *File > Virtual Machines…*, or `axross --vms`, lists the
running VMs of VirtualBox, VMware Workstation / Fusion, QEMU/KVM (libvirt) and Hyper-V - on this
computer and on every host you have an SSH session to - and opens their **files** or a **shell**. The
guide is [docs/VM_ACCESS.md](docs/VM_ACCESS.md).

- **The way in finds itself.** The guest's address from the hypervisor, SSH (keys and agent first, then
  the password; SMB and WinRM for Windows), a temporary port forward on 127.0.0.1 for a NAT guest,
  a transient shared folder, `sshd` started in the guest, and as the last way the hypervisor's own guest
  channel (Guest Additions, VMware Tools, qemu-guest-agent, PowerShell Direct) - a full file backend and
  a line-mode shell, with no network. Every step is shown in the pane's banner and in the log.
- **Everything is undone.** Each change is written to a private journal before it is made and taken
  back when the pane closes or axross ends - and, after a crash, at the next start (a started `sshd` is
  then only reported, not stopped). axross never starts,
  stops or pauses a VM; an optional per-VM *snapshot before the first write* is off by default.
- **Guest logins.** Asked in the dialog; *Remember for this VM* uses the system keyring (kept per
  computer, VM and user, for VMs of this computer only; *Forget password* removes it). A password is
  never in argv (VirtualBox: a 0600 password file; Hyper-V: stdin; QEMU/KVM needs none), with one
  exception the dialog states: `vmrun` of VMware takes `-gp` in its argument list.
- **Command line:** `axross --vms [--on HOST] [--vm-format json]`, `axross --vm-connect
  HYPERVISOR:NAME|UUID --vm-files PATH | --vm-run COMMAND`.
- The dialog is in Deutsch, Español and Polski too.
- **Paranoid security mode** covers it: another computer is asked for its VMs only after a click,
  nothing is changed on a VM or its host (only the direct network way opens one), `--vm-run` is refused.
- Quitting takes the changes back in the background, with a *Quit now* button; the window does not wait.
- No bookmarks on a VM pane, and VM panes are not saved with the session: the connection is temporary. A
  bookmark with a connection profile is now used only in a pane of that profile (not merely of the same
  `user@host`).
- Phase 2, the guest agent, is not part of this: a VM on another computer is opened by the direct
  network way only (and only to a public address), and the guest-channel shell is line mode.
- A file in a VM that cannot be looked at is shown with question marks instead of blocking its folder. For a VM
  on another computer with a private address the dialog says why it is not opened and offers an ordinary SSH
  connection.
- Not tried against a real hypervisor, Windows guest or PowerShell yet.

**Fetch App** and **Analyse App** (P0). *Tools > Fetch App…* gets an app from the
official F-Droid repository (or a repository you add with its signing
fingerprint) or from the releases of a GitHub or GitLab project, and
refuses it unless every check passes; *Analyse App (APK / IPA)…* in the
right-click menu of an APK or IPA on the local disk looks inside it. Both
are also on the command line (`--analyse-app`, `--fetch-search`,
`--fetch-list`, `--fetch-app`). The guide is
[docs/FETCH_APP.md](docs/FETCH_APP.md).

- **F-Droid, checked end to end.** The repository's `entry.jar` is verified
  (JAR signature, our own PKCS#7 reader) against a pinned fingerprint, the
  index against the SHA-256 in `entry.json`, the APK against the SHA-256 and
  size of the index, then the APK's own signature (v1, v2, v3) against the
  signer the index names. An index older than its `maxAge` or older than the
  one seen before is refused; the cached index is brought up to date with a
  diff where F-Droid offers one. A custom repository needs https and a
  fingerprint.
- **GitHub and GitLab releases.** The APK assets of the latest releases are
  listed and scored (ABI, no debug or unsigned builds); the hash comes from
  the asset digest or a checksum file of the release; the signature must
  verify, and the signer is remembered on the first fetch - a later release
  signed by another certificate is refused until you accept the change.
- **Output.** `<destination>/<source>/PKG-VERSION/` with `base.apk` and
  `info.json` (source, URLs, hashes, signer certificate fingerprints,
  signature schemes, version, ABIs, what was verified, time); names are made
  by axross, nothing a server says becomes a path.
- **Analyse App.** Our own parsers - binary AndroidManifest (permissions,
  components, exported flags, deep links, network security config), the
  signing certificate, DEX strings and classes, `resources.arsc`, native
  libraries; for an IPA the Info.plist, ATS, entitlements and CodeDirectory
  of every Mach-O, `cryptid`, frameworks, extensions, privacy manifests and
  the provisioning profile - plus a small tracker list of our own, URLs, IP
  addresses and masked secret-like strings. Shown as a report with export to
  JSON and Markdown. An encrypted (FairPlay) executable is never decrypted.
- **Never a freeze.** All network work runs in a background task with
  Cancel; every file of an app is read by a child process with a memory,
  CPU and wall-clock limit and killed on Cancel, a zip bomb or a hostile
  count ends with a sentence.
- **APK signatures.** `core.apk_signature` verifies a file of any size by
  memory map (the 64 MiB bound of the in-memory call stays for its old
  callers); the v1 (JAR) scheme is verified too, and a stripped v2 / v3
  block is detected.
- No new dependency. German texts added; the paranoid security mode blocks
  fetching (not analysing a local file).

**Fetch App: Google Play and the App Store** (P1, P2; accounts, off by default).
Two more sources of *Tools > Fetch App…* and of the command line
(`--fetch-app google-play:PKG`, `--fetch-app app-store:BUNDLE`, plus
`--fetch-status`, `--fetch-enable`, `--fetch-login`, `--fetch-tool-install`),
described in [docs/FETCH_APP.md](docs/FETCH_APP.md). Both breach the store's
terms: the account-risk text is shown before first use (and again when the
tool version changes), a separate account is recommended, only free apps or
apps the account owns are fetched, and no copy protection is removed.

- **Google Play through apkeep 1.1.0 (MIT).** The AAS token from your own
  browser login (the `oauth_token` cookie of accounts.google.com/EmbeddedSetup,
  traded once) is kept only in the system keyring; no password, no token
  dispenser. The address and token reach apkeep on its standard input, never
  on argv, in the environment or in a file. Every APK is verified (v1/v2/v3,
  one signer, the package asked for); `PKG-VERSION/` with `info.json`.
- **App Store through ipatool 2.8.1 (MIT; Linux and macOS).** The Apple ID,
  the password and the 2FA code go through a pseudo-terminal, once; the tool
  runs in a private session folder that is revoked, overwritten and removed
  at sign-out and at the end of axross - nothing persists, you sign in each
  session. The IPA stays FairPlay-encrypted and is analysed (`cryptid`). Not
  available on Windows (said so). A free app's licence is got only after a
  question for that app; paid apps are never bought.
- **Binary tools, supply chain.** axross does not ship either program: after
  your confirmation the one pinned release file is downloaded from the
  project's GitHub release, checked against a SHA-256 pinned in the code
  (and the program inside an archive), kept in `~/.local/share/axross/tools/`
  and hashed again before every run. New *binary tools* category of the
  supply-chain gate (`security/supply_chain_tools.py`): the release exists,
  is at least 14 days old, GitHub's digests equal the pins, licence and
  upstream URLs recorded.
- **Review fixes (stores).**
  - Credentials are out of reach of MCP and scripts: the Fetch App secrets are under their own
    keyring service read only by `core/fetch_app/account.py`; `core/import_guard.py` refuses the
    account modules, `keyring` and `core.credentials` to untrusted code in the script child and
    the MCP processes (an AST test over the tree and real script / MCP processes check it). It is
    a fence, not a sandbox (docs say so).
  - Tools run from what was hashed: a sealed in-memory copy (Linux) or a private 0700 copy, the
    folder owner / mode re-checked at every run; a glibc check says why apkeep cannot run.
  - Google Play: the docs and risk text now say what apkeep does (the purchase endpoint, `ot=1`;
    a free app is added to the account's library); each app's first fetch asks first; the
    one-time cookie exchange is the last step before use, ends when the token is out (30 s
    at most), and the residual risk (argv readable by local users) is documented and detected.
  - App Store: marked EXPERIMENTAL; on macOS the login-keychain item is removed at sign-out and
    exit and, after a crash, at the next start; ipatool's Apple cache is wiped; prompts are
    anchored and taken only in the expected state; an IPA without a readable bundle id is refused.
  - 2FA / licence / library questions time out (3 min) and close with Cancel; settings are
    protected by an HMAC with a key in the keyring (`--fetch-yes` never answers the risk text);
    the scrubber covers exception chains, hooks, stderr and the crash log.
  - Supply chain: the OSV audit of apkeep's Cargo.lock and ipatool's go.sum is recorded
    (`security/osv/`); young-release exceptions are per `NAME==VERSION`; `--strict` also fails
    on a pending audit or assets that were not hashed.
- **Review fixes (APK verification, P0).** A strict ZIP layout: a polyglot or bytes nothing signs are
  refused, while zero-filled holes between entries and trailing zero bytes in the signed data are accepted
  as apksigner / AGP really write them (all 11 APKs of a real-world corpus verify); duplicate entry names
  are refused; a v2/v3 block that does not verify no longer falls back to v1; a stripped or lineage-hidden
  v3 block is refused. A signer is pinned only after you accept its fingerprint (`--fetch-trust-signer`),
  Google Play per package; `--fetch-forget-pin` and the dialog's *Forget pin* undo a pin; a damaged pins
  file refuses. The Fetch App secrets are protected by a fence only: the account module also answers
  nothing in a process that main.py's GUI or Fetch command line did not arm (a copy loaded by file path
  is refused), but a script is Python running as you and the OS keyring serves every program of the same
  user. German catalogue: the kept IT terms (Keyring, Session, Tools) stay English. The release gate
  runs the binary-tools check with `--download --strict`.
- **Never a freeze, never a leak.** Everything runs off the GUI thread with
  Cancel killing the tool's whole process group; the 2FA question is asked
  from the worker through the GUI thread. No address, token, password,
  code or cookie reaches a log, `info.json`, a report or an error text
  (scrubbed at the source and in every log record); tests plant secrets and
  search every output for them.

## 0.15.190 - 2026-12-13

An info card when the mouse rests on an entry; the Markdown viewer no
longer crashes on a TIFF picture; what Linux distributions need to package
axross. No dependency was added or changed.

- **Info card on hover.** Rest the mouse on an entry for 2 s - in a file
  pane's list or thumbnails, local or remote, or in an archive - and a
  small card beside the pointer shows its name (cut in the middle when
  very long) with its icon, its kind (file, folder, link → target), size
  (human and in bytes), modified and created time, permissions (rwx and
  octal), owner and group. *Created* is shown where the system and the
  file system record it - for a local file also on Linux, read with
  `statx` in the background; SFTP and others without it show "—". Times
  are in your locale's format. Moving on to the next entry while a card
  is open shows its card after a quarter of a second. A key, a click, a
  scroll, the right-click menu, a dialog or another window closes it; it
  never opens during a drag, a rename, with a menu open or in a window
  you are not working in, never takes the keyboard and never holds the
  window - what the listing lacks (a creation time, a link target) is
  read in the background, with a short timeout, and a late answer for
  another entry is dropped. It follows the theme and the list's font,
  replaces the name cell's tooltip while it is on, and a screen reader
  reads it. *Edit → Settings… → General → Info card* switches it on or
  off and sets the delay (0.5-5 s); the right-click menu's *More ▸ Info
  Card on Hover* switches it too. Terminal panes have none.

- **A TIFF picture no longer crashes the Markdown viewer.** The viewer
  read a picture through a `QImageReader` on a `QBuffer`, both local to
  the decode: the buffer could be freed first (seen with Python 3.14 and
  3.15 in the distributions' axross-markdown builds), and Qt's TIFF plugin
  then closed the freed device as the reader was deleted - a crash for
  every TIFF where Qt's image format plugins are installed. The reader
  now owns its buffer for as long as it reads and lets go of it first.
  The same order in the Messages window's pictures and in the image batch
  extension. A test decodes a TIFF in a child process with every reader
  kept past the decode (it crashed before; it is skipped, with the
  reason, where Qt has no TIFF plugin).

- **The AppImage started from a terminal keeps its program.** The window
  that goes to the background was started as the program inside the
  AppImage's image; the AppImage runtime unmounts that image the moment
  the prompt comes back (the window in the background does not hold the
  runtime's keepalive pipe), and the window could start none of its helper
  processes any more. It now starts the AppImage file again
  (axross-markdown's too). Read from the runtime's source and tried with a
  stand-in for it; not yet tried on a mounted AppImage.

- **`LICENSE` is the Apache-2.0 text as published.** Two sentences had
  drifted from it, so GitHub's licence detection found none; the
  copyright is in `NOTICE`. axross-markdown and axross-headless-mcp get a
  `NOTICE` too.
- **`PACKAGING.md`** (one for axross, one for each spin-off): the source,
  the build, the files to install, the update switch and the test command
  without network.
- **Man pages**: `packaging/linux/axross.1`, `axross-markdown.1`,
  `axross-mdcat.1` and `axross-headless-mcp.1`, written from the command
  lines' `--help` by `scripts/gen_manpages.py` (a test checks they are
  current); the sdists carry them.
- **A build-time update switch**: one line sets `DISTRIBUTION_BUILD =
  True` in `core/build_config.py` before a distribution's build, and the
  install behaves as with the marker file `/etc/axross/no-update-check`
  (axross-markdown: `/etc/axross-markdown/no-update-check`): no update
  check at start, and *Check for Updates* names the package manager. Our
  releases keep it off. The tests run with the switch put back, so a
  tree whose build switched it on passes them.
- **Tests without network**: the tests that need the internet carry the
  marker `network`; `AXROSS_TEST_OFFLINE=1` refuses connections off the
  machine and skips those tests.
- **Project links**: the exported projects' metadata name their Issues
  and Changelog pages.

- **axross-markdown 0.17.6** carries the TIFF fix and the distribution
  files above (its own `PACKAGING.md`, `NOTICE`, man pages and update
  switch).

## 0.15.189 - 2026-12-10

Terminals over every remote protocol of axross that can give a shell -
Telnet (and Cisco IOS), rlogin, ADB and WinRM (line mode, a preview) - and
*New Shell ▾* in every terminal pane: another shell on a host already open,
without a new login. Shells get the cursor in place at a click, the
keyboard on hover, a right-click menu of their own (*Open Shell*,
*Bookmark this Shell…*, *Display ▸*) and bookmarks of their own under
*Shells*. Source and target stay where you put them, every layout change
shares the room evenly and *Close Pane* closes the pane you are in; the
right-click menu has *New Folder*, *New File* and *Send to Workspace*
among its first five entries and ends with *Properties*; Quick Connect clones a connection
and marks bookmarked ones; a changed SSH host key can be replaced after a
check; copies between different systems run side by side and a big copy
with failures always ends; the editor has *Close Window* and *Quit*; no
weak Ed25519 key is ever trusted. The full notes are
[RELEASE-NOTES-0.15.189.md](docs/releases/RELEASE-NOTES-0.15.189.md); installed
binaries update to it.

- **Terminals over Telnet, rlogin, ADB and WinRM.** Every remote
  protocol of axross that can give a shell now opens one - from *Open
  Terminal Here*, *New Shell ▾*, *Terminal Pane on Host*, *Open Terminal*
  and saved connections (terminal bookmarks, layouts), in a terminal pane
  or the Terminal Panel. **Telnet** (and Cisco IOS) logs in on a
  connection of its own with the user name and password the open
  connection holds, at the address it reached (never a new DNS answer) -
  the dialogue shown as it arrives with an echo of the password blanked
  (in pieces, late, behind colour codes, titles or charset switches, or
  redrawn after a backspace - judged by the terminal's own parser; not an
  echo in other letters, partly masked, redrawn by cursor moves, typed
  again by you later, or held open past four times the password plus
  4 KiB), keys typed before the password is out held about a second at most
  and never after it, the terminal's cursor reports not taken for
  typing, keys typed ahead of an unanswered password prompt dropped (and
  said) instead of becoming a failed login; while the server is still
  checking the password (a slow PAM, LDAP) the terminal shows "(password
  sent automatically)". From then on every key you type is dropped (and
  said) until the server asks for input again: the login ends - at a
  shell's prompt, or handed over at a line it does not know that stood
  still - or a question has stood still for half a second, a line that
  ends in a prompt's mark (`:`, `?`, `]`, `>`, or `)` closing a choice
  such as `(1-3)`) and holds a question's word (a password, a
  verification code, a token, an OTP or PIN) or a [y/n] - a notice such
  as "Checking password (pam_sss)" is none; 30 seconds after the password
  keys go out in any case. What the gate drops is never sent later; keys
  typed at such a question before it stood still are held and sent whole
  once it has, so a verification code typed at once at its prompt goes
  out complete (a stray key typed before the question shows changes
  nothing; one typed after it showed becomes part of the answer). Once
  part of a line was dropped, the rest of it goes too, up to and
  including its Enter, also when the login ends meanwhile. And for the
  whole first minute after the password a line you type or paste (each
  line of a bracketed paste too, a copied line with its line end
  included) that is the password, its last four characters or more, or
  either with a typo or two left in (passwords of 8 characters or more),
  is not run: its keys are held while the line may still become one and
  dropped at its Enter, with a note in the terminal (a line whose keys
  went out before, after three wrong keys and Backspace, has its Enter
  sent as Ctrl+U: the shell clears it and runs nothing). Only a password
  prompt (`password:`, sudo's) switches this off - the belt runs in
  full-screen programs too, and at other secret prompts of that minute: an
  ssh key's passphrase or a git `Password for 'https://…'` that equals
  the login password is dropped as well (the terminal says so; type it
  again after the minute). Left open: a line with any control key in it
  (Tab, an arrow, Home, Ctrl+A) is no longer checked; three or more
  characters typed before the password are not caught; the rest of a
  password typed after the gate opened in the middle of it goes out when
  it is six characters or fewer with a typo (or seven with two); keys typed in the moment
  between the shell's prompt showing and the login seeing it (0.3 s) are
  dropped too; an unknown question (no such word on it) gets its keys
  after the hand-over or the 30 seconds; during that minute a program
  that reads single keys (`read -n1`, vim) gets a key that may start the
  password only with the next one. A user
  name or password with
  a line break in it is refused; a banner line that looks like a shell
  prompt gets nothing typed into it until the server has been quiet for
  the hand-over time (the login prompt may follow); history mode and folder sent
  only at a `$`, `#` or `%` prompt (nothing at `>` - menus, network CLIs,
  cmd.exe, fish), as two lines - the history script, then `cd` and a
  marker printed only once `HISTFILE` is `/dev/null`, so neither reaches
  a line-by-line history file; a csh runs none of it; a missing marker
  is said; nothing typed for you after a hand-over (Apply now sends the
  lines when you ask, only at an empty prompt - not into a half-typed
  command - and says why not elsewhere), nothing asked again, the
  password kept nowhere new; a prompt counts
  only at the end of the server's last line, so a banner never gets the
  password - and
  negotiates echo, the window size (it follows a resize) and the
  terminal type `xterm-256color`. **rsh** panes get **rlogin**, through
  the system `rlogin` program as rsh uses the system `rsh` (both need a
  privileged port), 8-bit clean and without the `~` escape; without the
  program, or where it is OpenSSH under that name, the entry says so. **ADB** opens
  the phone's shell with a pty and window sizes (shell v2; the old shell
  on phones before Android 7) beside the file pane's own connection.
  **WinRM** opens *PowerShell (WinRM, line mode)* - a preview, not yet
  tried against a real Windows host: WinRM has no terminal, so lines are
  edited in axross and sent on Enter, signed in with the connection's own
  method and certificate check; warnings and other messages show as text. Telnet, rlogin
  and ADB over TCP say `[unencrypted]` in the terminal's title. WMI runs
  no commands and keeps no shell, and says why.
- **New Shell ▾ in every terminal pane's header.** The new **+ ▾**
  button opens another shell beside the pane: a local one, or one on a
  host that is open anywhere in axross right now - an SFTP / SCP file
  pane or an SSH shell, in any workspace. Each connection is listed
  once, with its protocol, `user@host` and where it is open (two
  connections to one address - other jump hosts, a saved connection
  pointed at a new server - are two entries, and a shell only ever opens
  on the one its entry names); the list is made as the menu opens. The shell is a new channel on the open SSH connection
  (no new login, no password asked again), starts in the file pane's
  folder, and keeps the connection open for as long as it runs.
  Connections without a shell (FTP, WebDAV, S3, WMI, …) are shown greyed
  out with the reason; one that closed after the menu opened opens
  nothing and says so. The
  toolbar's *Terminal Pane on Host* is now the same list, as a submenu,
  also in the Pane menu.
- **Shells: the cursor where it belongs, the keyboard on hover, a menu of
  their own, bookmarks apart, clean scrolling.**
  - A click into a shell drew the cursor where the mouse was until you
    typed; it is on the shell's cursor at once now (a drag still selects).
  - Resting the mouse on a shell pane gives it the keyboard, as a file
    pane is activated - in the window you work in, after a real move, from
    another pane's list or another shell only, never from a text field
    and never while you are typing; a file pane hovered takes the keyboard
    back from a shell.
  - The screen's right-click menu has **Open Shell** (another shell on the
    same host and connection, no new login; a local one in the same
    folder), **Bookmark this Shell…** and **Display ▸**: font, bigger /
    smaller / reset size and colour scheme of this shell, *Use for New
    Shells* and *Apply to All Open Shells*. Ctrl+= / Ctrl+- / Ctrl+0 stay
    View → Zoom.
  - Shell bookmarks are listed apart, under **Shells** in the sidebar and
    the Bookmarks menu, and the command palette (Ctrl+K) finds them; one
    made from a shell keeps its history mode and, when ticked, its font,
    size and colours - never a password. Bookmark files of older versions
    load and save as they are; a newer version's history mode or display
    is kept, shown in *Edit Terminal Bookmark* and can be reset there.
  - Scrolling: the screen had up to two rows more than the view showed,
    so its last rows were under the edge and a screen with nothing to
    scroll had a scrollbar; output put the view back on the cursor while
    you read scrolled back. Now the screen is the rows that fit whole, the
    view stays where you scrolled while output comes (also when the
    scrollback is full), a key typed for the shell brings you back to the
    bottom, Shift+PageUp / PageDown / Home / End scroll the scrollback, and a
    program on the alternate screen that asks for the mouse gets the wheel
    as mouse events (with Ctrl and Alt; Shift+wheel still scrolls, a click
    still selects). The wheel never sends Up / Down keys - not for
    alternate scrolling (`?1007`) either: axross feeds what it reads in
    pieces of up to 256 bytes, and output split across them recalled a
    command at the prompt with ssh, `su` or a nested shell in front. The
    rules make no guess at prompts: on the shell's own (main) screen the
    wheel always scrolls axross's view; a program's mouse counts only when
    it asked for it while its alternate screen was already shown, in a
    later piece of output than the one that switched that screen on (tmux
    does once a pane asks for the mouse; vim does when `:set mouse=a` is
    given after it started), and a local shell in front of its terminal
    gets nothing. So less (also `less --mouse`), man and vim with its
    mouse set in a vimrc or by `defaults.vim` (both ask for the mouse in
    the same write as their screen) scroll axross's view, not the program
    - Page Up / Down or the program's own keys move them. Output that
    switches these modes on behind a shell's back (`cat` of a hostile
    file, locally or over ssh) never makes the wheel type keys at the
    prompt. Left open: such output with 256 bytes or more between the
    screen switch and the mouse request makes the wheel send mouse reports
    to the prompt behind it (junk to delete; no command is recalled).
    Leaving the alternate screen drops the mouse modes.
    Shift+Home / End no longer reach the shell's line editor on the normal
    screen (PowerShell's PSReadLine selected with them). A click, the
    focus coming back or hovering a shell keeps a view you scrolled back
    where it is; Restart starts on a reset screen, and a shell that ended
    or reconnects - in a terminal pane and in the Terminal Panel - leaves
    no mouse, alternate-screen, bracketed-paste or cursor-key mode, scroll
    region, autowrap setting or colour behind.
  - Open Shell, New Shell ▾ from a shell and a restored session keep a
    shell's history mode (never one that keeps more than the shell it
    comes from: "off" stays "off") and its font and colours; More Fonts…
    lists every monospace font; Move Up / Down in Shells moves among the
    shells shown; hovering a pane never takes the keyboard from a shell
    or a file list you are typing in (the next Up and Enter meant for a
    list never run a shell's last command).
- **A new terminal no longer types into a pinned one.** A terminal that
  gets the keyboard in a window with a pinned terminal - New Shell, Open
  Terminal, Terminal Pane on Host, Open Terminal Here (as a pane or in
  the Terminal Panel), Add Terminal Pane, New Workspace > With Terminal -
  unpins it and says so: before, the new shell showed the focus while
  every key went on to the pinned shell - on another host. The ☆ and ⇄ buttons of a terminal pane show their glyph in the
  dark themes again.
- **Source and target stay where you put them.** After a while away
  from axross other panes could be the source and the target. Coming
  back to the window - from another program, a dialog, a menu, a locked
  screen - handed the keyboard to a widget in another pane and made it
  the source; Qt moving the keyboard on when a pane or terminal was sent
  to another workspace or closed did the same; the pointer resting over
  a pane when the screen was unlocked or a window above went away
  activated it after the hover delay, also in a window you were not
  working in; a pane used in a detached workspace window made the main
  window come back with an older target; and a remote pane of a restored
  session that connected late (a keyring unlocked later) took the source
  from the pane you had picked. Now only a click, the pointer moved into
  a pane in the window you work in, Tab, the keyboard commands and ◎
  change them. A pane that reconnects keeps its role; closing the source
  or the target gives the role to another pane of the workspace, and the
  status bar names it. With debug logging each change of the roles is
  logged with the code path that made it (pane numbers and types only).
- **Closing a pane no longer jumps to workspace 1.** *Close Pane* (Pane
  menu, the toolbar's ✕, Ctrl+W) closed the source file pane whatever had
  the keyboard: with the keyboard in a shell (or on its header) it closed
  a file pane - in a workspace of shells one of workspace 1, which then
  came to the front - and the shell stayed. Closing the last file pane of
  a workspace that still holds shells - with Ctrl+W in its list, its own
  ✕ or the toolbar - showed workspace 1 too, and so did closing a
  workspace next to a tab of shells. Now *Close Pane* - also from the
  command palette, which now offers it over a detached workspace window
  too - closes the pane the keyboard is in, file pane or shell, and the
  source only when the keyboard is in no pane; it never closes a pane of another workspace
  (the status bar says so), and the window stays on the workspace in
  view. Ctrl+W typed in a shell stays the shell's (delete a word). A
  workspace whose last pane closes still closes, and the tab Qt shows in
  its place comes to the front.
- **Every layout change shares the room evenly.** Sending a pane to
  another workspace now evens out both workspaces - the one it leaves
  and the one it comes to - and so do dragging a pane beside another and
  a layout preset, as adding, splitting and closing panes and opening
  terminals (Open Terminal, *New Shell ▾*, remote shells) already did.
  It happens in one place every layout change goes through. Once you
  have dragged a divider in a workspace, a change there evens out only
  the splitter that changed - a new pane gets its share, the other panes
  keep your sizes - until *Equalize Pane Sizes* (Ctrl+Shift+E). Detaching
  or attaching a workspace keeps its proportions; a restored session
  keeps the sizes it was saved with, also for a remote pane that connects
  later.
- **New Folder, New File and Send to Workspace among the first five
  entries of the right-click menu, Properties at the bottom.** New Folder and New File
  were in *New ▸* in the middle of the menu and Send to Workspace at the
  end of *More ▸*; Properties sat above Analyse, Tags, More and the
  extensions' entries. Now the menu starts with *Open*, *Open With ▸*,
  *New Folder* (F7), *New File…* and *Send to Workspace ▸* - on a file, a
  folder, several items, empty space and in a read-only folder, on every
  connection, whatever an extension adds - and *Properties…* is always
  the last entry. *Extract…* (for an archive) stays at the top, right
  after them. To keep the menu one column on a 1024x600 screen, *Shell
  History ▸* moved under *More ▸*, and Move to Trash / Delete Permanently
  and Properties lost their separators. The menu bar's *Actions* menu
  follows the same order and fits that screen now too; a pane header's and
  a terminal's right-click keep *Send to Workspace ▸* near the top, and
  the archive preview and the metadata list keep *Properties…* last (a
  double-click in the metadata list still opens it). One rule in the code
  holds the order for all of them. The archive preview's *Open with the
  System Application…* now shows the same icon as in the file pane.
- **An empty folder offers what fits there.** It said *Connect to a
  server…* in every empty folder. Now it offers *New Folder* (`F7`),
  *Paste* (`Ctrl+V`) while a Cut or Copy waits - it comes and goes with
  the clipboard - and that files can be dragged in from the other pane,
  each the right-click menu's own command. *Connect to a server…* is left
  for a pane on this computer while no connection is saved yet (the very
  first start). A connection that creates nothing (Gopher, POP3, SVN,
  LDAP, SLP, WMI, Cisco Telnet) offers none of them: *New Folder*, *New
  File…* and *Paste* in its right-click menu are greyed out with the reason, and `F7`,
  *New File…* and `Ctrl+V` say why instead of failing later; NNTP and TFTP
  grey out only *New Folder*. A local folder that looks read-only for you
  shows them greyed out with the reason but still lets them try - the
  check may be stale; it runs again on focus, on watcher reports and with
  `F5`.
- **A narrow pane scrolls sideways; no column disappears.** A file pane
  too narrow for its columns used to hide the rightmost ones (Owner,
  then Permissions…) without a word to give *Name* room, and nothing
  could bring them into view but a wider pane - there was no horizontal
  scroll bar. Now a pane wide enough looks as before (*Name* takes the
  rest, no empty space on the right); a narrower one first shrinks the
  other columns down to their content and header, *Name* down to what it
  needs, and then keeps every column you show and scrolls: a horizontal
  scroll bar appears, **Shift+wheel** and a sideways wheel or touchpad
  scroll right and left, the wheel alone stays vertical. Columns you hid
  stay hidden; the widths you dragged stay. Dragging the splitter past
  that point moves no column, and the column settings are not written.
  While the pane scrolls, dragging the divider right of *Name* widens or
  narrows *Name* itself (there is no column to take the room from), for
  this session. The current cell stays in view as you move with the
  keys, and the drop frame, the drop label and the empty-folder hint stay
  in place while scrolled. The same in local and remote panes, and in
  the archive preview, the Transfers list, *Find Files* and the metadata
  search: their columns no longer shrink below their header labels to
  "…" - the list scrolls instead; the network search's and *Tagged
  Files*' lists scroll by the pixel and with Shift+wheel too. Resizing a
  pane of 20,000 entries stays fast.
- **Newest or biggest on top, folders or files.** Sorting by *Modified*
  always put the folders first, so the latest change in a folder full of
  subfolders was somewhere below them. *Modified* and *Size* now sort in
  four steps per header click, starting with the newest or biggest first
  (as Dolphin and Finder do): newest (biggest) first, then oldest
  (smallest) first, both with the folders on top, then the same two with
  the folders mixed in among the files - the newest (or oldest) entry
  first, whatever it is; by size the biggest (or smallest) file, with
  folders whose size was not measured (*Calculate Size*) at the end - and
  the fifth click starts over. `..` stays on top and equal values go by
  name. A mixed column's label gets a `*` (a word did not fit: German
  "Größe (alle)" was cut off at the default width), and its tooltip, its
  name for screen readers and the status line (*folders mixed in*) say
  so. *Name*, *Permissions* and *Owner* keep their two steps; another
  column starts with the folders on top again. The mix stays with the
  pane's sort across folders and refreshes and is sorted on the listing
  thread, like the other sorts; a click on a header of 50,000 entries
  stays under a tenth of a second.
- **The first right-click on a file pane no longer waits for FUSE.**
  Whether to offer *Mount as FUSE* is found out in the background (the
  library lookup runs `ldconfig`); the entries appear once it is known.
- **Clone a connection.** A right click on a profile in Quick Connect
  offers *Clone Config…* (also *File → Clone Connection…* and Ctrl+K):
  the Connection Manager opens for a new profile with every setting of
  that one, named "*name* (copy)" and selected for typing over. No
  password or other saved secret is copied - the original's is not even
  read; a note in the dialog says so. A taken name is refused, the
  original never changes, Cancel creates nothing. A profile with a name
  from before the name check (`:secret:` in it, an `llm-profile:` start)
  is cloned as "*name without it* (copy)" - before, Clone froze axross.
- **Bookmarked connections stand out in Quick Connect.** A profile that a
  folder or shell bookmark opens shows the bookmark icon and "Bookmarked";
  the tooltip names the bookmarks ("Bookmarked: ~/projects, /srv/www",
  "Shell bookmark: ~"). Matched by the profile a bookmark connects
  through, never by a name; updated at once when bookmarks change.
- **A changed host key can be replaced.** When a server shows another SSH
  host key than the one in `~/.ssh/known_hosts`, axross no longer just
  stops: *Host Key Changed* shows the host and port (and the jump host or
  proxy), the old and the new key as `SHA256:…` fingerprints and the file
  and line of the old one. *Cancel* stays the default (Enter, Escape);
  after ticking *I checked the new fingerprint*, *Remove old key and trust
  the new one* takes only the old keys of exactly that host and port out of
  known_hosts (hashed names and `[host]:port` included, other hosts and key
  types left alone), keeps a backup beside it
  (`known_hosts.axross-bak-<time>`), adds the new key as a first trust does
  and connects again - accepting only the key shown; another one is
  refused. A read-only known_hosts is said and left as it is. SFTP, SCP,
  Test Connection, Deploy SSH Key, terminals and jump hosts ask the same
  way; scripts and the headless MCP server still refuse a changed key.
- **Copies between different systems run side by side.** A download
  from one server and an upload to another - or the other direction on
  another server - waited for each other: every job queued for one
  global slot (Parallel transfers, default 1). Jobs are now scheduled by
  the connections they use: jobs that share none run at once, a shared
  connection carries as many as it can (SFTP 3 - fewer once the server
  refuses another channel, OpenSSH's MaxSessions: a job then waits for a
  channel before it starts instead of failing - two minutes at most, or
  two seconds when every transfer holding one waits for a channel itself
  (copies both ways between two servers at their limit) - and then goes
  back to its own place in the queue, still pending (a later copy to the
  same file or a later move of its source never overtakes it), its worker
  giving back the channels it holds; it fails only when it has waited 10
  minutes in all and no transfer on that server moved a byte meanwhile
  (every channel a shell's or a pane's) - a new job waits its own time;
  Cancel ends the wait at once, a closed connection says so -, a worker
  with nothing to do or busy on another server closes its own, the listing of a copy gives back its own
  when it ends, and the lowered number rises again as channels fit (tried
  one higher a minute after the last refusal); SMB, WebDAV and S3 4,
  FTP 2 while the server takes a second login, ADB 2 over a multiplexed
  connection, MTP, SCP and the cloud services 1), and *Parallel
  transfers* is a cap on top, now 4 by default, shown as "2 of 4 at
  once" in the Transfers panel. Jobs between the same two connections
  still start in queue order, a move never overtakes an earlier copy of
  the same file, two copies to one target run one after the other (also
  through two connections to one server: two profiles, SFTP and SCP), and
  a job cancelled while it waits is reported at once; a small copy's
  source is no longer read ahead before an earlier queued job rewrites
  that file (its old bytes landed, without an error - also in 0.15.188).
  A folder copied from a server at its channel limit is listed once a
  channel comes free (the copy's listing waits for one once per
  selection, two minutes at most, then queues the rest as they are);
  should none come, its job says so - "this is a folder: the server
  allowed no more channels when the copy was queued, so it could not be
  listed - copy it again once the server's shells or panes have closed" -
  instead of failing as a file with "Failure". A copy between
  local files only runs one at a time, as before - side by side it was
  slower - while downloads and uploads go on beside it.
- **A big copy with failures ends, and says how.** Copying 100,000 files
  of which some could not be copied seemed never to finish. A job's id
  was 32 random bits, and among 100,000 jobs two drew the same one about
  once: the second took the first one's place in the list and its
  signals, the first never ended there, and the panel said "99,999 of
  99,999 files" while the copy went on. Every job now gets an id no other
  job of this run of axross has (also after *Clear Finished*). At the end the bar fell back to 0 % with only
  "3,869 failed". Now every job's end is counted once, the
  bar ends full with "96,131 copied, 3,869 failed, 0 skipped", and a click
  on it - or *All Errors…* in a job's menu - lists the failed files to
  copy or save (a field a spreadsheet would take for a formula, such as a
  file name starting with `=`, begins with `'`). A job whose failure escaped its own error handling ended
  the worker with it, the job stayed "running" for good and with one
  worker nothing ran again; it now ends as failed and the others go on.
  The panel's pass over 100,000 jobs no longer takes a quarter of the
  window's time.
- **No freeze after a big copy with failures and Retry Failed.** axross
  0.15.188 stood still for more than 12 hours after a copy of 100,000
  files with mass failures and Retry Failed pressed twice. Four causes,
  each gone:
  - The Log dock laid out a long line without a break opportunity (binary
    data in a message, escaped) in quadratic time: 1 MiB took 47 s, 2 MiB
    193 s, and every repaint, resize or filter change did it again. A
    line now shows at most 8 KiB in the dock - "(… N bytes cut, the log
    file has them)" -, a write takes at most 256 KiB, the view wraps
    anywhere, and the dock writes at most every 75 ms instead of on every
    turn of the event loop. A log message is cut at 64 KiB in every log,
    the file too, with a note of its size.
  - Each retry that finished looked through every job for a partial file
    still in use: 44-65 ms per file with 90,000 jobs listed, single
    freezes of up to 350 s. It now looks at the jobs of that destination
    only.
  - Retry Failed queued every failed job at once: 34,000 of them froze the
    window for 20-29 s. They are queued in slices of 20 ms now, the window
    answering meanwhile; a second press still queues nothing twice, and
    Cancel All stops the queuing.
  - A copied file wrote an INFO line, a failed one three lines. Now a
    copied file is a DEBUG line (its integrity check and a partial not
    resumed too), a failure one ERROR line (the journal's own line for it
    is DEBUG), and Retry Failed one line for all.
- **A window that stops answering writes itself down.** axross, and the
  windows of axross-markdown and the other standalone programs, write every
  thread's stack to `crash.log` when the window has not answered for 10 s
  (faulthandler's own timer: it runs while the GUI thread holds Python's
  lock, which no Python watchdog could) - one dump per stall, at most
  three per start, never ending the program (after the third, one line
  says it stopped); a dialog waiting for you is no stall, and a machine
  asleep is told apart by what the timer wrote - never counted, never
  stopping the watchdog, a dump it caused said as such.
  `AXROSS_GUI_WATCHDOG_SECONDS` sets the bound (0: off). axross-markdown
  has a log file and a `crash.log` of its own
  (`~/.local/state/axross-markdown/logs/`) and axross-headless-mcp a
  `crash-mcp.log` beside its log (it never rotates the window's
  `crash.log`), with axross's line per start and `kill -USR1 <pid>` for a
  hang. A crash file is moved to `.1` past 1 MiB only by a start that is
  its only writer (each running program holds a shared lock on it): two
  axross windows, or one MCP server per conversation, never lose a dump to
  a file moved under them; the watchdog counts only a dump of its own
  window's thread (another window's stall in the same file is neither
  counted nor called a sleep), also after a `kill -USR1` dump during the
  same stall and with a hundred threads or more alive (faulthandler's dump
  then leaves the window's own thread out).
- **The editor window has *Close Window* and *Quit* in its File menu.**
  *Close Window* (Ctrl+Shift+W) closes the window, asking about unsaved
  tabs as its [x] does. *Quit* (Ctrl+Q) is axross's own Quit, the same
  as the main window's: running transfers, phone and keyring writes and
  the editor's unsaved tabs are asked about first, and Cancel keeps
  everything - Ctrl+Q in the editor did nothing before. In
  axross-markdown, Quit closes every window of the program after the
  editor has asked; Ctrl+Q in its viewers does the same, and so do, on
  macOS, the application menu's Quit in front of a viewer and Dock > Quit
  (not yet tried on a Mac). A logout is not asked about: Wayland and
  systemd end the program with SIGTERM and Windows ends it, as before. A
  Quit whose Save runs in the background goes on once the file is
  written, also when a second unsaved tab is asked about after the first
  one's save; a second Quit meanwhile starts nothing new, and while a
  save hangs it offers *Close Anyway* / *Keep Waiting*.
- **Quit asks about running transfers once.** After *Quit anyway* and a
  Save in the editor, axross asked about the transfers a second time
  once the file was written. It asks again only when other transfers
  started meanwhile (by the transfers, not their number), and a Quit that
  is cancelled later asks again next time.
- **No weak Ed25519 key is ever trusted.** Every check of a signature -
  axross's own updates and its packs (`SHA256SUMS.sig`), the companion
  updates (the companion release key), the Markdown viewer's one-file
  programs and their own Ed25519 code, the signing and release scripts -
  now skips a pinned key that is a point of small order or a non-canonical
  encoding (the fourteen weak encodings, and any key whose y is not below
  p), and refuses when no other key is left. With such a key anyone can
  make a signature that verifies, without the private key; OpenSSL accepts
  those, and so did axross's own Ed25519 code for some of them. The keys
  axross pins are real keys, so no release could have been forged; the
  signing scripts and the Markdown export now refuse a tree that pins a
  weak key. A mail's DKIM key that is weak is reported as an error, never
  as a pass. The checks run against the shared release spec's test
  vectors.
- **filelock 4.3.1: fixes GHSA-22wc-j8c9-7gxg, GHSA-386w-3w6q-9c53,
  GHSA-57mc-wxv7-332q, GHSA-5qxg-3g64-7g62, GHSA-69rv-9gxw-r2jh,
  GHSA-6hxh-7x44-pwfg, GHSA-6w8w-m5rc-xhvp, GHSA-7mx6-8qvh-pvc4,
  GHSA-8f2v-28m2-26xx, GHSA-8gxc-gmm5-cjc4, GHSA-c7vg-7rqj-fjhq,
  GHSA-cx2x-xp53-fq3w, GHSA-f37p-fqrx-f498, GHSA-f65c-c2qh-wf3m,
  GHSA-fff3-xpx8-wvvv, GHSA-fmp2-7mgr-gp5h, GHSA-gqj6-5294-r46r,
  GHSA-gvhc-qmqx-22pq, GHSA-h4mc-mqxc-5vrm, GHSA-hjx8-83j4-9x3q,
  GHSA-j77v-qg7h-37qr, GHSA-jcf5-mpj4-xfg8, GHSA-jcqr-c9r9-vgjh,
  GHSA-jw9g-h6rh-jp8v, GHSA-q5j8-xrw5-8mhf, GHSA-qg3h-xpfc-449f,
  GHSA-qhq2-c99f-cqjv, GHSA-v72p-9mx4-gh3c, GHSA-vggp-mrgc-7g8j,
  GHSA-x3f4-g3q6-f985.** The Linux binaries carried filelock 4.2.4 (it
  comes with huggingface-hub, which the voice input's faster-whisper
  imports). Its thirty advisories, published on 2026-12-04, are lock
  races in which two processes hold one lock, another user's files
  overwritten or directories removed through a swapped or planted path,
  and waits that run past their timeout. axross itself takes no
  filelock lock and loads its voice models from its own downloads; the
  update is a precaution.
- **The axross-markdown export carries the helpers its tests import.** A
  test's imports of `tests/` modules are followed, so the exported
  `test_markdown_editor_bugs29.py` gets `tests/bg_wait.py` and the
  exported test suite runs.
- **axross-markdown's window gives the terminal back, as axross's does.**
  Started from a shell, it starts itself again in a session of its own and
  the prompt returns once the window is shown; a window that cannot start
  starts again in the terminal, where its error is said. `--foreground`
  (`-F`), `--debug` and `--verbose` keep it there; `--term`, `--html`,
  `--help`, `--version` and the update options never go to the background.
  The decision and the re-start are one shared piece now
  (`core/startup_guard.py`), axross's own unchanged.

## 0.15.188 - 2026-12-05

The Markdown viewer no longer crashes after a jump within a page, a link
and Back; Messages updates the phone's companion app from the computer -
only releases signed with the companion release key - and installs
companion 0.3.0. The full notes are
[RELEASE-NOTES-0.15.188.md](docs/releases/RELEASE-NOTES-0.15.188.md);
installed binaries update to it.

- **The Markdown viewer no longer crashes after a jump, a link and Back.**
  After a jump within a page (a `#heading` link), following a link to
  another file and going Back could end axross with a segmentation fault
  or an abort, or leave the page's outline empty, on Debian 13 (PyQt6
  6.8; found by the distribution packages' CI). The view freed the place
  the jump held - a text cursor of the page - while Qt was emptying the
  page for the next one, and Qt kept using it. What the view keeps of a
  page is now let go of with that page and only between two of Qt's
  changes, Find's marks are not set while a page is replaced, every edit
  of a page is closed even when a step of it fails, and a file a link was
  still being looked at for is no longer opened after Back.
- **Messages updates the companion app from the computer.** A newer
  companion release no longer waits for a new axross: *Check for Companion
  Updates* in the Messages window's menu asks GitHub, and when a phone
  connects axross asks by itself at most once a day, under the same rules
  as its own update check (`AXROSS_NO_UPDATE_CHECK`, Settings > Updates,
  the paranoid mode). A release is taken only when its `SHA256SUMS` is
  signed with the companion release key built into axross and names that
  very version, and its APK matches it and is signed with the companion's
  certificate; the window then offers *Update available: companion X → Y*
  (never a downgrade), or installs it by itself once nothing runs in the
  window with *Update the Companion Automatically* (off by default). A
  phone updated this way is still trusted by Messages; a companion signed
  with another key is not updated - the window says to reinstall it. The
  companion itself still has no internet permission.
- **Messages installs axross-android-companion 0.3.0** (was 0.2.1; its
  APK pinned by SHA-256, its release signed with the companion release
  key). It speaks the same protocol 2 to axross; what is new in it - the
  radio's state, message counts, the chat copy and the call log for
  axross-android-buddy - axross does not use. 0.3.0 asks for the call log
  permission for the buddy: axross does not grant it and no longer names
  it as missing. A phone with 0.2.1 or older is offered the update
  (*Update available: companion 0.2.1 → 0.3.0*) and keeps working
  meanwhile.

## 0.15.187 - 2026-12-03

A terminal's shell now behaves as one opened normally - Up, Down and Ctrl+R
find your history, and its colours are shown - each switchable in Settings;
Telnet and SCP no longer call a folder you may not open "not there" on a
server whose shell warns about its locale; and Messages installs companion
0.2.1. The full notes are
[RELEASE-NOTES-0.15.187.md](docs/releases/RELEASE-NOTES-0.15.187.md);
installed binaries update to it.

- **A terminal's shell behaves as one opened normally: Up, Down and
  Ctrl+R find your history, and the colours are your shell's.** Three
  switches in *Edit → Settings… → Terminal*, all on by default, and the
  remote shell history default changed:
  - **Shell history: remote shells now keep theirs (Full), as `ssh host`
    does.** 0.15.186 gave a remote shell *Session only*, which drops the
    history it loaded: Up and Ctrl+R knew none of the commands of earlier
    logins. *Session only* and *Off* stay to be chosen (Settings,
    the Shell History menus, a connection's own `shell_history`); on a
    box you are visiting, choose one of them (docs/OPSEC.md). A remote
    default saved in Settings ▸ Terminal stays as saved; saving the page
    now writes only the box that was changed.
  - **Colours as in my shell.** The terminal ignored every colour
    sequence and announced `TERM=xterm`: no `ls` colours, and Debian's
    `~/.bashrc` - which colours its prompt only for `*-256color` - gave a
    plain prompt. Now `TERM=xterm-256color` and `COLORTERM=truecolor`
    (on SSH in the pty request and as an `env` request, taken where the
    server's `AcceptEnv` lists it), and the terminal draws the 16, 256
    and 24-bit colours, bold, dim, italic, underline, strike-through and
    reverse video, erased cells in the current background (vim, htop,
    top, `git diff`), in GNOME Terminal's Tango palette. Off: `TERM=xterm`
    and plain text, as before.
  - **Start shells like a normal login.** On: a local shell reads its
    start files (on macOS it is a login shell, as Terminal.app starts
    it), a remote one is the server's login shell - as before. Off, new:
    no start files at all (`bash --noprofile --norc`, `zsh -f`,
    `fish --no-config`, sh without `ENV`), and a local shell gets a clean
    environment.
  - **Alt+letter goes to the shell.** Alt+B / Alt+F / Alt+. are the
    shell's word back, word on and last argument; Alt+F opened the File
    menu instead. Off: Alt+letter opens the menus as before. Alt+Left /
    Alt+Right stay Back and Forward; not on macOS, where Option types
    characters.
  - A local terminal started without `$SHELL` (from a service, a
    container, some launchers) ran `/bin/sh` - dash on Debian, which has
    no line editing, so Up and Ctrl+R did nothing. It runs your login
    shell from `/etc/passwd` now (a user only in a directory service -
    LDAP, SSSD - still gets `/bin/sh`: no lookup that could wait).
  - The colours and the Alt key change in the open terminals when
    Settings is saved; the other switches apply to the shells started
    from then on. Drawing the colours keeps the window free: a flood of
    20 000 coloured lines takes about a quarter of a second of CPU, drawn
    at most 60 times a second.
- **Telnet and SCP: a folder you may not open is no longer "not there"
  on a server whose shell warns about its locale.** bash on a host without
  the session's locale (Fedora) prints "cannot change locale (...): No such
  file or directory" before the real answer, and that was read as "the
  file does not exist" - the go-ahead a no-overwrite copy takes. Such a
  warning is not read any more; the refusal stays a refusal.
- **A host's output cannot hold the window up through the new colours.**
  Leaving the alternate screen (vim, less) redrew the whole coloured
  scrollback at once - up to half a second each time, and a host could
  ask for it every frame; now the newest lines get their colours at once
  and older ones when you scroll to them. Output that erases or scrolls
  the whole screen over and over is taken in small pieces between the
  window's other work, and a colour number past 255 is ignored, as in
  xterm.
- **Logcat: F3 to a line the view has not taken in yet stays on that
  line.** While a long log was still being taken in, the cursor jumped on
  to the last line read once the line arrived, and a Follow read in
  between could scroll to the end instead.
- **Messages installs axross-android-companion 0.2.1** (was 0.1.3; its
  APK pinned by SHA-256). It speaks the same protocol 2 to axross; what is
  new in it (the screen, input and messenger switches for
  axross-android-buddy) is off until the phone's user turns it on in the
  app. A phone that still has 0.1.1 to 0.2.0 keeps working.

## 0.15.186 - 2026-12-02

Terminals as panes among the files, a SQLite browser, a phone's SMS, MMS
and contacts in a Messages window, Android phones in fastboot with flashing
and unlocking, ADB over USB several times faster, every file opening the
same on every connection, a command palette and paths from the command
line; and ten rounds of release review, after which nothing waits on the
window's thread any more. The full notes are
[RELEASE-NOTES-0.15.186.md](docs/releases/RELEASE-NOTES-0.15.186.md);
installed binaries update to it.

- **Terminals open as panes among the files - as many as you like.**
  - *Open Terminal Here* (right-click in a file pane) opens a new
    terminal pane beside that pane, in its folder: a local shell, or on
    an SFTP / SCP pane a shell on the same SSH connection. It no longer
    goes to the Terminal Panel at the bottom only;
    *Edit → Settings… → Terminal → Open Terminal Here opens* brings that
    back for whoever prefers it.
  - **Open Terminal** (the `>_` toolbar button, Pane and View menus,
    Ctrl+Shift+T) opens a terminal pane for the focused pane: its
    folder, on its SSH connection; a focused terminal is opened once
    more; a local shell at home when nothing fits. It was "New Terminal
    Pane", which always started a local shell in axross' own folder; that
    list of hosts is now *Terminal Pane on Host…* in the button's arrow.
  - Several terminals sit side by side; the workspace shares its room
    evenly when one opens and when one closes.
  - A terminal pane's title says the shell, its folder (a local shell's
    follows its `cd`) and the shell history mode, shortened in a narrow
    pane; Restart is a small icon now.
  - The layout keeps a remote terminal pane's folder: Reconnect opens a
    fresh shell there. Nothing typed, no screen content and no history is
    stored.
  - Review: Open Terminal on an SFTP / SCP pane whose connection is down
    opens nothing and asks to reconnect - it opened a local shell in its
    place, where commands meant for the server ran on this computer. Ten
    terminals no longer push the window past the screen: a full row gets
    the next one below the last. A Windows server's folder with a
    cmd.exe operator in its name (`&`) is not sent to its shell, and a
    folder that is not sent is said in the terminal.
  - A window, pane or terminal closed with Qt's deleteLater keeps its
    Python side until Qt has deleted it: a garbage collection in between
    emptied the lambdas still connected to it, and the next signal (a
    window's 1.5 s timer) crashed the process (SIGSEGV).
  - Final release review: a Windows server whose SSH logs in to
    PowerShell gets no folder name with a quote either (PowerShell ends
    `'...'` at `‘ ’` too, and what followed ran), and a Windows server is
    also told by its SSH banner (Bitvise and the like show folders without
    a drive letter and log in to cmd.exe); *Add Terminal Pane* on
    a workspace tab stacks its shells as Open Terminal does (ten made the
    window 2,666 px wide); when no row and no column has room left (a
    900 x 600 window grew from the fifth shell on), a terminal opens in a
    workspace of its own and the status bar says so; the Terminal Panel
    never starts a local shell for an SSH pane whose link just dropped;
    closing the focused terminal of a detached workspace window leaves
    the keyboard in a pane there. Local shells no longer inherit each
    other's terminals: closing one hangs it up at once, its history
    (Full) is saved, and closing or quitting never waits on the window
    (ten shells held Quit 4.6 s). Open Terminal Here, a terminal
    bookmark and Open External Terminal Here no longer look at the
    folder on the window's thread (a hung network folder held it). The
    Terminal Panel's SSH shells take their saved connection's shell
    history choice, as terminal panes do, and saving only "Local shells"
    in Settings > Terminal no longer stores the start menu's choice as
    the remote default.
- **Every key reaches the text, and Close Anyway asks about the rest
  (tenth round of the release review).**
  - Final release review: Esc, the busy note's Cancel and a tab switch
    drop the Find / Replace presses still waiting behind a search (they
    went on moving the selection, and a second Replace All still
    replaced); an input method's or dead key's character typed while the
    text is read goes in its place among the held keys.
  - "Close Anyway" on a save that hangs gives up that tab only: every
    other tab with changes is asked about, as a close always asks.
  - A tab whose save took the text while you typed on stays marked
    modified until it is saved again, even after an undo back past the
    save, so closing it asks.
  - Find Next, Find Previous and Replace All on a big text search in
    the background: every F3 pressed meanwhile follows the search
    instead of being lost. The keys typed right after Ctrl+S on a big
    text, or while a big paste or undo goes in, are typed once it is
    in.
  - Smaller fixes:
    - a save given up by Close Anyway never replaces a newer save of the
      file: the newer one waits for it and asks;
    - after a clicked Save in the text and hex editor dialogs the keys
      stay in the text, and the status says while it saves that edits
      wait;
    - a busy note waits while a question is open;
    - Quit right after closing a pane waits for its FUSE unmount;
    - a note that took long no longer shows markup, and one hidden with
      Cancel stays hidden;
    - an encoding or line ending chosen during a save is kept;
    - a second Ctrl+S during a save saves again once it has ended, and
      a second Encrypt of the same file waits for the first;
    - long pages fetch only as many tiles ahead as they keep.
- **Keys go where you type (ninth round of the release review).**
  - After Ctrl+S in the editor every key typed reaches the text again;
    the save no longer takes the keyboard focus away. After New Symlink
    and the pane's other background actions, the arrows and Delete act on
    that pane, never on the other one. The hex editor, the permissions
    page, Batch Rename and Deploy Key keep the focus too.
  - A short wait shows its note at once, so a key typed during it is
    visibly refused instead of being lost. The image viewer decodes in
    the background: three quick Next presses show the third picture.
  - Smaller fixes:
    - a wait ends at its time limit even when axross quits during it;
    - a pane's FUSE mount is unmounted before its connection goes, and
      Quit asks when a mount cannot be unmounted;
    - Quit while a save hangs offers "Close Anyway";
    - a write that runs past its time limit says how it ended, and nothing
      starts it twice meanwhile;
    - the editor asks before saving a file whose change check failed;
    - the font preview child gets no secret of the environment;
    - long pages keep fewer tiles in memory and fetch ahead in the
      direction they are scrolled.
- **Shell history in terminals: Off, Session only or Full.** You choose what
  a terminal's shell keeps of its commands: in Settings ▸ Terminal, in the
  Shell History menu of the Open Terminal button's arrow, of Open
  Terminal Here and of a terminal's right-click, or in the Terminal
  Panel's History list. **The default depends on the kind of shell:**
  *Remote shells* (SSH) get *Session only*: Up, Down and Ctrl+R work in the
  shell again, and still nothing is written to disk (no history file, no
  `less` history). *Local shells* get *Full* - nothing is sent and the
  shell keeps its own history, as before. Settings ▸ Terminal has one
  choice for each ("Local shells", "Remote shells"). *Off* is what axross
  sent to every remote shell before (nothing kept, the arrow keys recall
  nothing). A local shell gets the right commands for bash, zsh, fish or
  PowerShell; a remote one gets the POSIX form. A choice in the Shell
  History menus or the panel's list wins over both defaults for the shells
  started from then on (its *Default* entry gives the choice back to
  Settings), and a saved connection's `shell_history` wins for its
  terminals; the older `suppress_shell_history` still counts (`false` is
  Full). A single default stored by an earlier 0.15.186 build counts as the
  menu's choice, for both kinds, until Settings ▸ Terminal is saved. The
  terminal's title says which mode a shell has (docs/OPSEC.md).
- **No wait eats a key or a click (eighth round of the release review).**
  - The way axross waited for a short call held every key and click,
    the note's own Cancel among them, and dialogs that opened meanwhile
    (Deploy Key's "Trust Host Key?") took no input either. It is gone. A
    short local wait now shows a note that is modal to its window after
    a moment: Cancel works there, dialogs work, other windows stay usable,
    and every wait has a time limit.
  - Everything that can take long runs in the background with a busy note
    and Cancel, and only its own window is off meanwhile:
    - the editors' save, Save As, reload and conflict check (text, code
      and hex);
    - Deploy Key;
    - batch rename;
    - removing MCP server images;
    - symlinks, hardlinks and XLinks;
    - encrypt and decrypt;
    - Open as root;
    - FUSE mount and unmount;
    - the viewers' delete;
    - changing permissions;
    - diagnostics and the recovery scan;
    - the search for Android phones;
    - an undo's checks.
  - Cancel never skips a safety check. A cancelled conflict check saves
    nothing. A write that cannot be taken back says so ("it cannot be
    cancelled now", or "it goes on in the background"), and how it ended
    is said either way.
  - Smaller fixes:
    - page tiles are smaller and decoded without holding the window;
    - long pages on wide HiDPI screens are drawn as far as on narrow
      ones;
    - long Markdown links stay links;
    - an SSH shell closed while it starts is closed on the server too;
    - a connection save that the keyring refuses partway is rolled back
      correctly, or says what is left;
    - a second Quit while axross waits for the keyring can quit;
    - the drawing children can no longer read axross's tokens or proxy
      password, and get no display or session bus.
- **Long pages draw without holding the window; no connect holds input
  (seventh round of the release review).**
  - Open Rendered (Safe) and the Markdown Preview get the page in tiles,
    decoded on a worker as they scroll into view. The whole picture was
    decoded on the window's thread, 0.5-2.3 s on every open and resize. A
    long page on a HiDPI screen or in a wide window was blank, because it
    went past Qt's image limit: it is drawn now, cut where it would be too
    large, and the cut is said below it (in the Markdown Preview too).
  - A restored remote pane, a profile terminal and an SSH shell connect in
    the background. They held every key, click and Quit for the whole
    connect: 10 s and more against a dead server. The pane says
    "Connecting…" and has Cancel; a late connection is given back. Any
    other wait for a server shows a note with Cancel after 1.5 s.
  - File ▸ View All Profiles and Export Profiles read no secret, and no
    menu entry reads the keyring on the window's thread.
  - A failed API-key read is no longer kept as "no key": the next request
    asks the keyring again, and Re-detect System Keyring forgets the
    kept keys.
  - Saving a connection is all or nothing. A password the keyring refuses
    is said, nothing is saved, and new secrets written before a refusal
    are put back.
  - Smaller fixes:
    - links that wrap or run right to left are clickable over their whole
      text;
    - Copy Text copies long hashes, keys and URLs as the page has them,
      and is off until the page is drawn;
    - why a page could not be drawn is said in German too;
    - at most two drawing children run at once;
    - the drawing child gets no proxy, no token and, where Linux allows
      it, no network;
    - a second Send while the key is read keeps its text;
    - Quit with a keyring write still waiting asks first: wait for it, or
      quit anyway.
- **Sending a task to the Agent or Analysis dock no longer waits for the
  keyring on the window's thread (sixth round of the release review).**
  The profile's API key is read on the keyring worker - a locked keyring
  shows the note with Cancel, and the task starts once the key is there -
  and kept for the next tasks until the LLM profiles are saved again. The
  voice input reads it on its recognition thread.
- **The keyring is never written or read on the window's thread (fifth
  round of the release review).** Saving or deleting a connection,
  importing connections, the "save the password?" answer, the proxy
  password, the SMTP password of a mail dock, LLM API keys and MCP
  servers' tokens and secrets (Agent Settings, a detected or catalogued
  server) and Re-detect System Keyring use the keyring on one worker, in
  order - a connect right after a save reads the new password. An
  unlocked keyring answers at once; a locked one shows a note while it
  waits. Cancelling a save only hides the note: whether it was stored is
  said either way, also once its window has closed. The German handbook
  names the voice mode "Gespräch", as the window does.
- **No click reads the keyring on the window's thread, and the Handbook
  opens faster (fourth round of the release review).**
  - Opening a bookmark or dropping onto one, Reconnect on a placeholder,
    a restored session's remote panes, Quick Connect's stored password,
    choosing or renaming a profile in the Connection Manager and the
    mailbox import read a profile's secrets on a worker - at once when the
    keyring answers quickly, else with a busy note and Cancel. A locked
    keyring held the window until it was unlocked, or for ever.
  - A restored session's remote pane shows "Connecting…" in its place and
    connects in the background.
  - The Handbook and the scripting API reference are parsed in the
    background after the start: opening the Handbook held the window
    0.3-0.8 s, now about a quarter of a second.
- **Quick Connect reads no secret to show its list, and the busy note and
  font preview: the third release review's lows (N3-M1, N3-L1 to N3-L9).**
  - Quick Connect, the terminal and mailbox lists and the existence checks
    read profiles without their secrets; a profile chosen to connect or
    edit has them read on a worker with Cancel (23 s behind a slow
    keyring, for ever behind a locked one).
  - Cancel ends the font preview's drawing process; at most two draw at
    once. A refused font says why in the user's language.
  - A busy note whose window went away is cancelled and its data dropped;
    a cancel from code cancels; the note does not take the focus.
  - The switch that stops Qt's `@2x` lookups no longer reaches programs
    started for the user.
  - Hung paths each in a folder of their own no longer keep a missing path
    on the command line from being said.
- **Open Rendered (Safe) and the Markdown Preview never lay a page out in
  axross itself (third release review N3-C1, N3-C2).** A page is prepared
  in one linear pass (tables nested deeper than 6 taken apart, lines
  longer than 400 characters folded), laid out at the window's width and
  painted by a child process with CPU-time, memory and time limits; the
  window shows the picture, draws it anew in a child when its width
  changes, and copies the page's text with *Copy Text*. A link says where
  it would lead. One 100 KB `<pre>` line held the window 10 s and 470 KB
  more than 90 s; a 60 KB one-line `.md` held the Markdown Preview 1.4 to
  5.2 s; a page of 240 KB `<td ` held all of axross 19 s in a quadratic
  pattern match.
- **A closed rich-text view can no longer crash axross later.** The
  documents that load nothing (Open Rendered (Safe), the guides, the
  release notes, the mail project) also set a resource provider that Qt
  kept past the view's end: a later window called a freed object and
  axross crashed while building the main window's style. The documents
  answer through their own loader only.
- **The system application gets no launcher, script, program or installer
  (second release review N-L2, N-L5), and German fixes (N-L1, N-L8).**
  - The block list follows the shared MIME database (`.kdelnk`, `.jnlp`,
    `.flatpak`, `.xpi`, `.apk`, `.url`, `.iso`, `.shar`, `.so` and the
    rest), looks at names without invisible and control characters, and a
    desktop entry, `#!` script, ELF, PE or Mach-O program is refused by
    its content, even after a Yes.
  - The palette's "on", the File Type window's columns and the editor's
    line endings and encodings are in German.
- **The command line: the keyring never holds input, panes fit the screen
  (second release review N-H3, H2, N-L4, N-L6).**
  - `--profile NAME` and `--connection-manager NAME` read the keyring on a
    worker with a busy note and Cancel; the window takes input meanwhile
    (a locked keyring held it for as long as its unlock prompt waited).
  - The command line adds no more panes than fit the screen beside the
    ones there (8 paths gave 9 panes and a 2218 px window on an 800 px
    screen); the rest are said in the status line.
  - Hidden names among many paths of one folder are selected too, and the
    paths are looked at folder by folder in turn, so 16 paths on a hung
    mount no longer keep a missing path from being said.
- **Rich text looks for no file at all (second release review N-H1, N-M1,
  N-L7).**
  - On a screen scaled above 100 %, Qt looked for `name@2x.png` of every
    picture a text names, on the GUI thread, before axross's own "load
    nothing" answer: five pictures on a stale mount held the window 5.1 s,
    and `file://host/share/x.png` asked the share (on Windows an SMB
    connection). Every window of axross now starts with that lookup off.
  - Text views without a loader of their own (the agent transcript, the
    analysis dock, chat, the REPL's reference tabs) load no local file any
    more, without a stat (`/proc/self/pagemap` ended axross); the
    reference tabs follow no link.
  - A form's row labels and a wizard page's titles given as text pass the
    markup guard too.
- **Open Rendered (Safe) and the font preview never hold the window, nor
  Python (second release review N-C1, N-C2, N-H2).**
  - Tables nested deeper than 6 are taken apart before the page is
    parsed, and the page is laid out and painted in a child process with
    time and memory limits (a 529-byte page of nested tables held the
    window 7.4 s, 0.7 KB more than 25 s); a page that runs out of them is
    offered as text.
  - A font's preview is drawn in a child process with time and memory
    limits and shown as pictures; a font out of all proportion (glyphs far
    larger than its size, thousands of contours a glyph, a line taller
    than three times its size) is refused, a single oversized glyph left
    out. A 3.8 KB font froze all of axross for minutes and took gigabytes.
  - Both read their file on a worker with a busy note and Cancel, and the
    window takes input meanwhile (a read on a stale mount held every key
    and click for 15 s).
- **MCP remote profiles: a cancel that comes after the connect registered
  its connection no longer says "was given up" (release review N-L3).**
  `open_remote_profile` returns the open connection instead; a cancel
  before the connect decided still gives it up and releases what it opens.

- **Opening with the system application and fetching a copy: the release
  review's fixes (H5, M7, M8, L17, L18, L20).**
  - A local document for the system application is looked at on a worker,
    no longer on the GUI thread: a FIFO named `report.docx` is refused (it
    held the window until killed), and a file on a mount that does not
    answer is given up after 10 s with a note.
  - The launcher and script block list is checked against the name as the
    desktop resolves it and as the copy is named - `evil.desktop.` and
    `run.sh ` reached xdg-open as `evil.desktop` and `run.sh` - and before
    anything is fetched.
  - A remote file whose size the listing did not give (Find Files on a
    remote archive) gets the 64 MB question too: its size is asked of the
    server first, and a copy never passes 64 MB without the yes.
  - A copy's name keeps its extension (a long name lost it, `..png` became
    `png`); a second double-click joins the copy already on its way; a copy
    that cannot start a thread says so instead of an error inside Qt.
- **A previewed font never changes the interface's own (release review
  H4).** The font preview added the font to the application's font list,
  and a font named like the interface's font replaced it in every window
  while the preview was open - a hostile one drew every "Yes" as "No!".
  The preview now draws its sample lines and its glyph grid itself, from
  the font's own glyphs, and registers the font nowhere (a family name of
  its own would not have been enough: Qt draws what the interface's font
  lacks with any registered font). A FIFO or device named like a font is
  refused unread, a read that does not come back within 15 s is given up,
  and the font's name, family and version no longer show as
  `<qt style=...>` markup.
- **The first right-click after the start no longer holds the window, and
  `--profile` / `--connection-manager` read the keyring off it (release
  review L15 and a freeze the findability review saw).**
  - Building the first menu imported py7zr (to see whether Pack offers 7z:
    Cryptodome, cffi, brotli, multiprocessing), rarfile and cryptography,
    the image decoder and sqlite3 on the GUI thread - 0.5 to 1 s. 7z, zstd
    and RAR are now looked up, not imported, until a pack or an extract
    runs; the media viewer and the image decoder are imported for a PDF, a
    video or an archive only; the rest is imported on a worker half a
    second after the window is up.
  - A saved connection named on the command line has its secrets read
    from the keyring off the GUI thread (a locked keyring waits for its
    unlock); a name that is no saved connection reads none.
- **The command line: Qt's options are paths, many paths never hold the
  start (release review H1, H2, L13, L16).**
  - Qt was given the whole command line and acted on its own options in
    it, after `--` too: `axross -- -reverse -stylesheet=x.qss` turned the
    window right to left with x.qss as its style sheet, and `-platform`
    switched the platform plugin. Qt now gets the program's name only - in
    axross and in the tools' own windows (Markdown, Media Player).
  - The paths are looked at by at most 16 threads, all within one second
    from the start of the look (a thread per path could not be started for
    thousands: a traceback instead of the window); more than 1,000 paths
    end with exit code 2 and a message.
  - Up to 8 paths get a pane each; more are shown by folder - `axross -- *`
    is one pane with all of them selected - in at most 8 panes, the rest
    said in the status line. The panes come one per event-loop pass (50 at
    once held the window 10.8 s), each a pane of its own: the first path
    no longer takes the restored active pane to another folder.
  - The help no longer says a key passphrase can be stored in the
    Connection Manager (none is), and `list_remote_profiles` says
    `needs_secret: null` for an SSH key profile: whether the key wants a
    passphrase is not known without reading it.
- **Open Rendered (Safe) and the other rich-text views load nothing, and
  never hold the window (release review C1, H6).**
  - Open Rendered (Safe), the Handbook and Scripting Guide, the release
    notes and the mail project's message view answered a picture or style
    sheet the text names with nothing - and Qt then read the file itself: a
    hostile page showed local pictures (`<img src="/path">`, `file://`,
    `data:`, CSS `url()`), froze the window on a FIFO and ended axross on
    `/dev/zero`. Every request now gets an empty picture or a blank, from
    the document itself, whatever asks for it.
  - The page is parsed, laid out and painted in a child process with time
    and memory limits, never on the GUI thread: a page that runs out of
    them is offered as text (*Show as Text*); a file over 1 MB is offered
    as text at once (a 2 MB table held the window 10 s).
  - A FIFO or device named like a page is refused unread, and a read that
    does not come back within 15 s (a stale mount) is given up.
- **Remote profiles over MCP: what the release review found.**
  - Connects given up because their HTTP session was dropped count until
    their thread really ends: at most 32 connects run in the server at
    once, whatever their session (six times "8 slow opens, then drop the
    session" ran 48 connect threads).
  - An open that nobody cancelled is no longer told "was given up": it
    waits for a given-up connect that is already closing its connection,
    then connects on its own. A close right after a connect registered its
    connection closes that connection.
  - A profile whose name holds a bidi override, an isolate, a zero-width
    or another invisible format character, or a line separator, is neither
    listed nor opened (`prod\u200b` read as `prod`).
  - In an agent sandbox, profiles of hosts that are not allowed are not
    counted either: `total`, `left_out` and the pages no longer tell that
    some are hidden.
- **Android phones: the release review's fixes.**
  - Final release review: the Android Devices window opens at once also
    when a folder on the PATH hangs (fastboot and adb are looked up by its
    first scan, 6 s on the window's thread before), and a double-click on a
    file without a viewer looks for xdg-open in the background; "1 phone",
    "1 line" and grouped numbers; the last German gaps (A/B updates, the
    preview cut, a drive not mounted).
  - Two phones in fastboot with one serial (cheap MediaTek and Unisoc
    phones share one) are listed but neither is offered, and a change is
    refused while two answer: `-s` would reach whichever fastboot finds first.
  - The fastboot panel reads the phone again after a replug, a move to
    another USB port, a change of mode and its own restarts, with every
    change off until then; a change also checks right before it runs that
    the phone is still what its question named (product, serial, mode,
    lock), and the phones attached are taken before every question.
  - Stopping a flash, an erase, a format, a lock change, a slot change or a
    sideload - its Stop or closing the window - asks first, *Keep Waiting*
    the default.
  - Every partition but the boot images and the system ones (boot,
    init_boot, vendor_boot, recovery, dtbo, system, vendor, product, odm,
    the _dlkm ones) wants the serial typed before it is flashed - the
    Pixel's bl1, bl2, bl31, tzsw and gsa among them.
  - Reboot and Sideload through the platform tools' adb ask before they
    start an adb server, which would take the phones axross reaches
    directly over USB.
  - The Logcat search no longer freezes the window: a regular expression
    runs in a separate process with a time limit and is reported as too
    complex past it; plain text is found without one; typing waits for a
    pause; a Follow tick keeps the cursor on its hit; "1 matching line".
  - Quitting axross while a change is written to a phone asks first, *Keep
    Waiting* the default; quit anyway and the change finishes on its own -
    the flashing program is never ended in the middle of a write.
  - A phone swapped for an identical one on another USB port while a
    question is open is refused; so is a question whose phone was read
    again meanwhile (it says so instead of doing nothing silently).
  - The Logcat search with a regular expression answers every time (every
    second search failed), keeps its lines while it runs, is not run again
    on lines it has seen or with a pattern that was too slow, keeps a
    pattern's meaning with Match case off, and a full log of long lines no
    longer stalls the window.
  - *Quit, Let It Finish* keeps the change's result: the next start says
    whether it finished or failed (and why). The change has its own hard
    time limit after axross is gone, and a change still checking the phone
    when you quit does not start - the question says so.
  - The Logcat view never loses lines when a read comes while it still takes
    in a long log; F3, the marks and Save go by every line shown, and Next /
    Previous work while a Follow re-search runs.
  - Follow on a log of long Chinese, Japanese, Korean, emoji or mixed-script
    lines no longer holds the window every two seconds, and F3 during a long
    load goes on in steps. F3 after a mode switch during a search no longer
    shows an error, and F3 during a reload is no longer undone.
  - Stop ends a change's program for sure (KILL when it ignores the polite
    signal) and says "stopped" only then. The change journal stays small on
    disk; a state folder that cannot be written refuses no change; a journal
    a full disk broke is mentioned once; a second axross does not report the
    first one's running change; a sideload left to finish is reported too.
  - The Logcat view is painted while it takes a long log in (it stayed
    blank or stale for seconds); a log line crafted to switch writing
    direction all the time is shown cut (Save writes it whole); an F3
    waiting for its line survives a Follow tick and is dropped by a switch
    to Hide. Stop no longer waits on finished processes nobody reaped, nor
    spins while it waits; a change printing more than 1 MiB keeps its last
    line in the live log.
  - Two phones of one model from one batch are told apart: a long serial
    shows its head and tail (3516…00AB), the full one where they still
    read the same, and every entry's tooltip has the full serial (the pane
    header, its device menu, Install on).
- **Messages: the companion app is pinned.** axross installs exactly the companion
  release it was built for (0.1.3; 0.1.1 and 0.1.2 are still spoken to), asked by its tag - GitHub's "latest" never
  answers a pre-release - and the APK must match the SHA-256 built into axross,
  SHA256SUMS and GitHub's digest.
- **Every feature easy to find.** A look at how each feature is reached
  found some that could only be found by knowing where they were. Now:
  - **A command palette: Ctrl+K** (Help ▸ Command Palette…, and on the
    toolbar). Type a few letters of any command - "dupfi" finds the
    Duplicate Finder - and Enter runs it. It lists every menu entry with
    its menu path and shortcut, the toolbar, the right-click commands for
    the selection, the pages of Settings and the extensions that are
    switched off ("IRC (off – switch on)"); an entry that cannot run now is
    greyed out with the reason - also one that went stale while the
    palette was open, and the entries of a greyed-out submenu. The keyboard
    does it all, one click runs a command once (also on a desktop that
    opens on one click), and a screen reader is told the current entry. The
    English name of a command finds it in German too.
  - **Extensions are found while they are off.** The Extensions menu lists
    every extension: the ones that are off under *Switch On ▸*, switched on
    with a click (after a question - for an extension of your own, the
    warning of Settings ▸ Extensions with the file named and No as the
    default), then it opens its panel or window or says where its
    right-click entries are. The menu never waits for the extensions to be
    read at the start; it fills in. Settings ▸ Extensions gives the
    description room (in a narrow table Version and Source make way), shows
    the chosen extension in full below, with what it adds, keeps it chosen
    after a tick, and shows the bundled extensions' names and descriptions
    in German too.
  - **Menu tooltips are shown**, in every menu; a greyed-out entry says why
    ("Select one file in the active pane first").
  - **Open Terminal Here is on the first level of the right-click menu** -
    on a file (its folder), a folder (that folder), several entries and
    empty space; greyed out with the reason on a connection without a
    shell. *New ▸* holds New Folder (F7) and New File…, and *Pack ▸* moved
    under *More ▸* (the toolbar's Pack and the Actions menu keep it at
    hand), so the first level still fits one column on a 1024x600 screen.
  - **Menus sorted for finding.** A **Search** menu holds Find Files, Find
    in Index, Index Active Folder, Find on Network Hosts and Tagged Files
    (they were in Edit, View and Tools). Duplicate Finder, Compare Panes,
    Disk Usage and Scheduled Jobs moved from View to **Tools**, which has
    sections and the submenus Agent ▸, Mail ▸, Audio ▸ and Devices ▸. Tags
    ▸ is at the top level of the right-click menu.
  - **The right-click menu's Open says what opens the file** - "Open in
    SQLite Browser", "Open in Image Viewer" - and *Open as SQLite Database*
    is offered only for a file that may be one (its name, or the SQLite
    header; the header is read only on this computer's own disk - not on a
    phone, a FUSE or network mount or a remote connection, where the name
    decides until the file was opened once - and the menu waits for it 50 ms
    at most, once per file).
  - **Terminals by one name**: Open Terminal (Ctrl+Shift+T, its own
    icon now), Terminal Panel, External Terminal.
  - **What's New**: after an update a small window lists what is new, each
    with *Show Me*, which opens the menu at the entry (or points at the
    button) or opens the feature; Enter closes it; Help ▸ What's New…
    shows it again.
  - The Connection Manager's buttons are no longer cut off; an empty folder
    says so and offers *Connect to a server…*; new shortcuts: Compare Panes
    Ctrl+Alt+C, Disk Usage Ctrl+Alt+U, Scheduled Jobs Ctrl+Alt+J, Text
    Editor Ctrl+Alt+W; Help ▸ Keyboard Shortcuts says what F3 opens; more
    menu entries have icons; the last untranslated German texts are
    translated.
- **ADB over a USB cable is fast.** Opening folders, copying, thumbnails,
  connecting, every click, the SMS list and app details were slow on a phone
  on a cable. A model of such a phone (1 ms a round trip, 40 MB/s, a shell
  forked for every command, a Java VM for every `content` query) showed
  where the time went; the same actions, before → after:
  - a folder of 500 small files: 16 s → 3.3 s to the computer, 30 s → 7 s
    to the phone (1 003 and 2 002 shell commands → 11 and 18): they go in
    pipelined batches of one sync stream each, with one `sha256sum` for a
    batch;
  - a thumbnail grid of 200 phone pictures: 33 s and 729 MB → 6 s and
    52 MB: a thumbnail is the one the camera put in the picture's EXIF
    block, from its first 68 KiB (the whole picture where there is none);
  - the SMS list (the newest 50): 24 s → 1.2 s, one `content query` for the
    page instead of one per message (a message whose text imitates a row
    is still asked on its own);
  - app list and app details: `pm` and `dumpsys` run side by side;
  - every listing and click: no new shell on the phone - axross's commands
    run on a kept shell (`AXROSS_ADB_KEPT_SHELL=0` starts one per command,
    as before); a download asks its size in its own stream, an upload sets
    its time and checks it in one command;
  - a download or a thumbnail no longer holds the one USB connection: a
    listing in another pane runs beside it, and Cancel ends that transfer
    alone;
  - big files: the host no longer sums every packet (protocol 0x01000001,
    as the adb tool; older phones still get their sums) - a third of the
    computer's work for a 200 MB copy; connecting signs with OpenSSL.
  - the one shared connection holds up: a command that times out in one
    pane ends its own stream only (a download in another pane goes on); a
    packet cut in the middle, or one that does not add up, closes the link
    instead of reading file content as the next packet; packets for
    streams nobody opened are dropped and the phone told; close() and
    Cancel no longer wait up to 30 s for a write the phone does not take.
  - and after the second review: a USB write the phone is slow to take
    resumes where it stopped (it closed every pane's link); a stream that
    closes beside a big packet on a slow link no longer cuts that packet;
    Cancel of a push ends that push only, unless the phone takes nothing
    within its time-out; a phone that refuses or never runs `shell:sh`
    gets a shell per command; "any phone" at the adb server asks also when
    the other phone still waits for "Allow USB debugging?"; the pane
    header's tooltip names the whole serial.
  - and after the third: a connection through the adb server's own port
    stays with the phone it found (a reconnect after a replug fails rather
    than go on with another phone); the phone chooser says why a phone
    cannot be picked; one slow start of a kept shell no longer turns kept
    shells off for the whole connection; a phone that trickles a kept
    shell's answer a byte at a time - or its first, empty probe command's -
    no longer holds the command past its deadline.
  With the platform tools' adb server running, USB still goes through it.
- **Several Android phones at once.** Each ADB connection is bound to one
  phone by its serial. A connection to "any phone" with several plugged in
  asks which one (model, serial, Android version, USB port) instead of
  taking the first one found, then stays with that phone (a replugged cable
  comes back to it); two phones with one serial (cheap phones, emulators)
  are refused with the reason. The pane and the Android Device window name
  the serial, so two phones of one model are told apart.
  The header of a phone's pane names it ("ADB: Pixel 7 (1A2B3C…) · USB"); a
  right click on it lists every connected phone - its own checked, one not
  allowed yet or in fastboot greyed out with the reason - and switches the
  pane to the one chosen, in the same folder where that phone has it (the
  old connection is given back), or opens it in a new pane.
- **Android phones in fastboot, flashing and unlocking.** *Tools ▸ Android
  Device…* (Ctrl+Alt+A) and the new Android button in the toolbar open the
  active pane's phone, or - when the pane is no phone - the new *Android
  Devices* window: every phone this computer sees, over ADB, in the
  bootloader or fastbootd (each by its serial, several at once) and in
  recovery's sideload mode, with how to connect one when there is none. For
  a phone in fastboot it shows the variables (`getvar all`), the lock and
  secure-boot state, the A/B slots, the battery and the versions, and it
  reboots (Android, bootloader, fastbootd, recovery, EDL), sets the active
  slot, flashes an image into a partition (one slot or both), boots an image
  once, erases and formats, and runs `flashing unlock / lock /
  unlock_critical / lock_critical` and `oem unlock / lock`. In sideload mode
  it sends an OTA package (`adb sideload`) with its progress. The platform
  tools' `fastboot` and `adb` are found on the PATH, in the Android SDK
  (`ANDROID_HOME`, `ANDROID_SDK_ROOT`, Android Studio's folder) or through
  `AXROSS_FASTBOOT` / `AXROSS_ADB`.
  - **Nothing changes a phone without asking.** Each change names the phone
    (product and serial), the partition, the file and what follows; unlock
    and lock (they wipe the phone), erase, format and flashing a firmware or
    boot-chain partition want the serial typed. An image that cannot be
    meant for the partition - missing, empty, a zip, larger than the
    partition (a sparse image: what it writes) - is refused, and a change is
    refused when the phones attached changed since the choice. Every command
    runs in the background with Stop; closing the window ends it.
  - **The Android Device window has a Boot & Unlock tab:** verified boot
    (green, yellow, orange, red), the bootloader lock, OEM unlocking,
    dm-verity, slot, bootloader and baseband versions, and restarts into the
    bootloader, fastbootd, recovery or sideload (then the Android Devices
    window shows the phone in fastboot).
  - **A phone's pane has an Android submenu** at the top of its right-click
    menu: Info, Apps, SMS, Logcat, Screenshot, Reboot to… and Fastboot…,
    each opening its tab. A phone connected for file transfer (MTP) gets one
    that explains how USB debugging gives it the device tools. *Pane ▸
    Android Device…* says why it is off when the pane is no phone.
- **Install on ▸ a phone, from the right-click menu of an APK.** One or more
  `.apk` files selected - on this computer or any connection (SFTP, SMB, a
  phone…) - offer *Install on ▸* with every phone attached, by model and
  serial ("Pixel 8 (35…)"), and *All connected devices* when there are two
  or more; a phone in the bootloader is shown greyed out (no app install),
  and with none a greyed entry says how to connect one. The list is read in
  the background when the submenu opens. The question offers *replace
  existing (-r)* and *allow downgrade (-d)*; the install runs in a window of
  its own with progress and Stop (an APK on another connection is fetched
  into a private file first and removed afterwards) and shows each phone's
  result - Android's reason in words where it refuses.
- **Closing a pane shares the room evenly again.** When one of several panes,
  terminals or disconnected placeholders is closed, the ones left in its
  workspace even out, as when a pane is added (a pane taking an unused one's
  place and a restored layout keep their sizes).
- **The Android Device window's Logcat has a search.** Ctrl+F; text or a
  regular expression, with or without case; it marks the hits, shows only
  the matching lines or hides them (the many lines of a busy system
  service, say); F3 / Shift+F3 or Enter go from hit to hit and wrap round.
  It holds for lines read later too, while Follow reads; Save… saves what
  is shown.
- **The extension table sorts.** A click on a column's header (On, Name,
  Version, Source, Description, Status) sorts by it, a second click the
  other way round; versions sort as numbers (1.9 before 1.10), names
  without regard to case, On puts the switched-on first. A tick switches
  the extension its row shows, however the table is sorted.
- **A new pane shares the room evenly.** Adding a pane, a connection in a
  new pane or a split now gives every pane of the workspace the same room;
  a new pane used to take what was left and the others kept their sizes.
  A restored session keeps its saved sizes, and a connection that takes an
  unused pane's place keeps that pane's size.
- **A SQLite browser: local databases read and written, remote ones read.**
  A double-click or Enter on a SQLite database - told by its first 16
  bytes, not its name - opens it in a window of its own; *Open With ▸ Open
  as SQLite Database* opens any file, F3 opens it read-only (in a window of
  its own when it is already open for writing). Tables, views, indexes and
  triggers on the left; the rows a page at a time, sorted and filtered by
  SQLite itself, with the storage class of every value said; the schema; a
  SQL editor with history, parameters and Explain Query Plan (a script too
  long to show - over 2 MB or 10,000 lines, a line of more than 100,000
  characters, or long lines of more than 300,000 in all, judged by what the
  editor would hold after a paste - is loaded aside and run from there,
  and *Discard Loaded Script* gives back what was typed); integrity and
  foreign-key checks; CSV import, and export as CSV, JSON or an SQL dump
  (never onto the open database itself).
  - **Local databases** are edited in place: cells, rows and the structure
    (tables, columns, indexes), and what the SQL editor does - every change
    waits in one pending transaction until *Commit*, *Revert* drops it all,
    and other programs cannot write meanwhile (SQLite's own locking); up
    to 256 MB they are kept in memory, not in the file, until then (a
    larger change spills into the file, as SQLite does, and the window says
    so). A backup copy is
    written beside the file before its first change
    (`name.axross-date.bak`); the newest three of those are kept (a
    setting), a `.bak` of your own is never touched. A row is changed only while it still
    holds what was read. *Database ▸ Save a Copy…* writes the database as
    the window shows it, pending changes included - built beside the
    target and renamed into place, never over a database another axross
    window has open nor over a file with a journal or log beside it. Changes SQLite rolls
    back by itself (a full disk at Commit, a statement that runs out of memory, a
    stopped write) are said at once and come back as a script in the SQL editor;
    Commit never reports changes it did not write.
    `journal_mode` `OFF`/`MEMORY` and `synchronous=OFF` are refused.
  - **A limit, as SQLite's:** do not let another program copy or move a
    file over a database while it is open here (sqlite.org, *How To
    Corrupt An SQLite Database File*). Commit refuses a file that was
    renamed over, moved or deleted (by its identity, looked at once, at
    Commit) and offers *Save a Copy…* and *Revert*; no overwrite in place
    (`cp other.db app.db`) is detected - a commit after one can damage
    the file.
  - **Remote databases** (SFTP, S3, WebDAV, ADB, an MTP phone, …) are
    downloaded into a private copy and only read in this version - to
    change one, copy it to a local folder, edit it there and copy it back.
    Writing a remote database back is planned for a later release. A local
    path on a remote file system's mount - an MTP phone's folder, a GVFS,
    FUSE, network (NFS, SMB, 9p, …) or host-shared (vboxsf, virtiofs, …)
    mount - is handled the same way, as a private copy, and the window says
    which: nothing is written there.
  - **Read-only** also: a file that cannot be written (the window says
    why), a profile flagged production (with no switch at all), a database
    from an archive, and the setting. One window writes a file at a time.
  - **A database from somewhere else is treated as hostile:** its views
    and triggers may not call unsafe functions or load extensions, nothing
    else can be attached, every statement can be stopped, any read that needs
    more than 3 GB of SQLite's memory is stopped (the pending changes stay
    pending; a statement that writes is never stopped by it), a value a view
    or a statement computes is at most 256 MB, a TEMP table may not take
    the name of a table of the file, and a file whose
    views, triggers or foreign keys are chained deep enough to crash SQLite
    (30,000 nested views do) is refused. All of it runs on a worker thread
    - opening too: no file system call on the window's thread, so a hanging
    mount never holds it; the window never waits for the database. It
    closes from its [x] or the window manager whatever has the focus, and
    scrolls a tab rather than draw parts over each other when it is low.
  - Settings: *Files & Panes → SQLite browser*.
- **Every file opens the same on a server, a phone or the RAM workspace as
  on the local disk.** What a double-click, Enter or F3 opens is decided
  from the file alone (its name, else its first bytes), never from where it
  lies. Before, a picture on a phone or a server went to the media viewer
  (a .pgm to the editor), and a ZIP, a .tar.gz or a .docx there opened in
  the hex editor; now they open in the image viewer and the archive view
  as local ones do, Prev / Next included. Those viewers get a private copy
  (readable by you only, a safe name, in axross's spool folder), fetched
  in the background with a progress window and Cancel, after a question
  past 64 MB, removed when it is no longer needed. Videos open in the media
  viewer on a double-click - a remote one fetched that way, not refused
  past the open size limit -, a picture without an extension opens as a
  picture, sound files (MP3, FLAC, Ogg, WAV, Opus, M4A, AAC, ...) play in
  the media player instead of the hex editor, fonts open in a new font
  preview (name, style, version, samples, the glyphs), and office
  documents and HEIC pictures go to the desktop's application with a note
  that axross has no viewer of its own. *Open With ▸ Open with the System
  Application…* hands any file to the desktop's program, and *Open With ▸
  Open Rendered (Safe)* draws an HTML file without loading anything it
  names (a double-click still opens it as text). A remote file dragged
  into another program arrives as its local copy, fetched in the
  background (drag it again once it is there) - no more broken `sftp:`
  link. Closing the archive panel removes a remote archive's copy. Find
  Files opens a remote archive too.
- **Open a path from the command line.** `axross PATH ...` shows each file
  or folder in a pane of its own, selected in the folder that holds it;
  `axross --profile=NAME -- /remote/path` opens the path on a saved
  connection (with the usual password prompt). Paths are taken literally:
  `--` ends the options, so a name starting with `-` is a path, and nothing
  is expanded. Before the window comes, each path is only looked at to see
  that it exists - all of them together, for a second at most - so a hung
  mount cannot stop it from coming. Together with `--script` or an MCP
  mode the paths are refused. axross-files-matrix uses this for "Open in
  axross".
- **The Connection Manager from the command line.** `axross
  --connection-manager [NAME]` opens it at the start, with the saved
  connection NAME loaded - where a password can be stored for it (a key's
  passphrase never is). axross-files-matrix offers it for a system that
  needs unlocking.
- **MCP `list_remote_profiles` says more, still without a secret.** Per
  profile `needs_secret` (only a password to store in the GUI is missing;
  `null` for an SSH key, which may want a passphrase that is never stored)
  and `protocol_name`; beside the profiles, `protocols`: every
  protocol axross has a backend for, from the registry at run time (id,
  name, how it signs in, default port) - no SDK imported, no network.
- **`list_remote_profiles` reads no secret, not even to see whether one is
  there.** Profiles are listed without their keyring fields; where the
  answer depends on a keyring entry (a password kept there, an Azure key),
  `needs_secret` is `null` - unknown - never a guess. `docs/mcp-tools.json`
  is regenerated.
- **Remote profiles: a connect that is given up frees its slot.**
  `close_remote_profile` on a profile still connecting, a cancel or the
  call's timeout abandons it and frees its slot at once (the call returns
  then; the connect goes on alone and its connection is released the
  moment it is made, never registered) - so timed-out connects never count
  as calls that "did not stop" and never lock the other tools. A dropped
  HTTP session gives up its connects too. The limit of 8 open profiles
  counts the ones being connected, under the lock: ten opens at once give
  exactly eight. In an agent sandbox the list names only profiles of
  allowed hosts.
- **Remote profiles: given-up connects still count, and a profile is named
  by its key.** A connect given up (a cancel, a timeout, a close) counts
  toward the limit of 8 until its thread ends - a client that keeps giving
  up and trying again never piles up connects - and an open of the same
  profile meanwhile takes that connect up instead of starting another. A
  close that answers `closed: true` while a connect ends never leaves it
  open. A profile whose stored name differs from its `name` field, or whose
  name holds control characters, is neither listed nor opened over MCP (a
  hand-edited file could make one row open another profile's host);
  `left_out` counts them. `list_remote_profiles` comes in pages of at most
  1000 (`offset`, `limit`, `next_offset`, `total`), and says `incomplete`
  when the profile file could not be read whole. The connect runs in the
  call's context (its session).
- **The command line says what it cannot open.** `axross --profile=NAME`
  or `--connection-manager=NAME` with no such saved connection, and a local
  PATH that does not exist, end with exit code 2 and a message (the paths
  are looked at together, for a second at most - ones on a mount that does
  not answer never hold the start - and control characters are escaped);
  `AXROSS_MCP=1 axross PATH` is refused (the MCP server opens no window).
- **Messages: a phone's SMS, MMS and contacts - read, written and sent -
  over USB or Bluetooth.** *Tools ▸ Messages…* (Ctrl+Alt+M), the Android
  Device window's SMS tab (*Open Messages…*) and the Bluetooth panel
  (*Messages…* on a paired phone) open a window of the phone's
  conversations: names and photos from its contacts, the last message and
  the unread count, a search; a chat of bubbles with the day, the time and
  the delivery state (sending, sent, delivered, failed - *Send Again*),
  an MMS's pictures inline and its parts saved; older messages read as you
  scroll up (a conversation of 100,000 is read a page at a time). *New
  Message* takes names (completed from the contacts) or numbers, several
  at once after a question naming them; a counter says GSM-7 or UCS-2 and
  the parts; a phone with two SIMs offers both. A new message appears at
  once, with a desktop notification (a setting; the text only when you
  say so). Export a conversation or all as text, HTML or CSV; back up
  every message to one JSON Lines file (the companion protocol's format,
  docs/USAGE.md) and restore one to the phone; every file readable by you
  only (0600). **One window per phone**, by its ADB serial or Bluetooth
  address: two phones - also two of the same model - at once, nothing
  shared; a phone picker names them all.
  - **Over USB** with *axross-android-companion*, a small open-source app
    axross installs (*Install Companion…*: the release this axross is
    pinned to, its SHA-256 checked against the one built in, the release's
    sums and GitHub's digest, or a local APK for development), grants its permissions (`pm grant`) and starts; the
    window says what it needs - not installed, permissions to grant on the
    phone, connected. The app answers only through ADB (the shell user or
    root), on an abstract socket - no TCP port. Without it the messages
    are read through the shell where Android lets it, and Send opens the
    phone's SMS app with the text.
  - **Over Bluetooth** through BlueZ's obexd: Message Access (MAP) lists,
    reads, sends, marks and deletes, event reports tell new messages (a
    look every minute where none come); Phone Book Access (PBAP) reads the
    contacts. The window says when obexd, the pairing or the phone's
    message access is missing.
  - Sending is always yours (Send or Ctrl+Enter, nothing else); a profile
    marked production and the paranoid security mode only read. Nothing of
    a message or a number is logged (log area *Messages*), nothing leaves
    the computer but the companion download you ask for.
- **Messages: what its third release review found, fixed.**
  - **"Not sent" only on proof.** Any failure once a send was handed on -
    a stream whose framing broke, an error of any other kind - is "may
    have been sent", never "not sent"; only a refusal the phone answered,
    or a send that provably never left, is. A Bluetooth push that ends in
    an error after it began is "?" too, and Send Again asks first.
- **Messages: what its fifth release review found, fixed.**
  - Hundreds of long messages that were not sent no longer hold the window
    when a conversation is opened: their bubbles come in small batches, and
    a burst of the phone's answers is handled a slice at a time.
  - A message whose note failed (another axross held the outbox), or that
    was stopped while it was noted, leaves nothing behind that a later
    window could offer to send again.
  - A window opened from an ADB pane knows the phone's device id, so its
    sends are found again after the companion's data was cleared.
  - Another axross holding the outbox costs one wait, not one a message,
    also when axross quits; a second axross never calls a message "not
    sent" that the first one is about to send; Show also finds a
    conversation the list's search hides.
- **Messages: what its fourth release review found, fixed.**
  - **A close marks only its own queued sends "not sent".** A send an
    earlier window, run or axross process left on its way keeps its state
    and is asked about; over Bluetooth it is "?" and sent again only after
    a question. What changed in the last moments is written before axross
    ends.
  - **Send never waits for the disk.** The outbox is written on a thread
    of its own; a send goes only once its file stands, and the text box
    keeps the text (and takes no second Send) until then. Another axross
    holding the outbox for more than five seconds is said, and nothing is
    sent. Reading the outbox takes no lock.
  - **A message that was not sent is never lost.** It stays, also off
    screen and beyond the 50 bubbles a conversation shows, until it is
    sent again or forgotten; the conversation list marks its conversation
    *Not sent*, and the note counts it, with *Show*.
  - Unreadable saved sends are said until *Dismiss*; another phone's
    folder is never tidied; two phones of one model and serial keep their
    own sends (by the phone's own device id); presentation mode hides the
    draft under axross's themes too; a D-Bus link dropped during a
    Bluetooth push is "?".
  - **A queued send is never lost.** It is written to the outbox when Send
    is pressed, before it waits behind another; closing the window keeps
    it as "not sent", and the next window offers Send Again.
  - **No clock decides.** "The phone never got it" is believed only on
    companion 0.1.3's own proof that no send of that connection was ever
    dropped - a phone clock that jumps forward can no longer fake it;
    older companions never say "not sent" this way.
  - **Companion 0.1.3** (protocol 2, revision 2) is the one axross now
    installs; 0.1.2 and 0.1.1 are still spoken to, with the offer to
    update them.
  - **The outbox** keeps one file per send: two axross processes never
    overwrite each other's, a newer state wins, a file that cannot be read
    is kept aside as `.corrupt` and said, an open send is never dropped by
    the computer's clock, crash leftovers are removed and the sends of the
    same phone under an older key are taken over.
  - One question per send at a time; two "not found" answers at least 3 s
    apart; a send the phone still checks is asked on, more and more slowly,
    never given up. Thousands of open sends no longer freeze the window.
  - The presentation mode also hides the draft, turns Copy Text off and
    re-words an open export dialog. An older companion is offered an
    update also when connecting to it fails, and companion 0.1.1 is started
    its own way; the APK is checked again whenever it moved.
- **Messages: what its second release review found, fixed.**
  - **One send, one identity.** A send gets its id when you press *Send*;
    its bubble appears at once - also for a *New Message* - and it is
    noted in the phone's outbox on this computer (0600, until its end is
    known, seven days at most) before anything goes; only then is the text
    box cleared. Every retry goes under that id, across Connect Again and
    a restart of axross, so the companion never sends it twice; statuses
    are matched by the id, never by a send number that a restarted
    companion counts anew. A write that failed after its bytes went is
    "may have been sent", never "not sent". "The phone never got it" is
    believed only from the companion's store of sends it went to, said
    twice; a send still being checked on the phone is "pending". A stopped
    send on its way is asked about without a click, and a note above the
    text box stays while a message may have been sent. *Forget This
    Message*, and *Send as a New Message…* (after a question) where the
    phone cannot tell.
  - **Companion 0.1.2** (protocol 2, revision 1): it keeps its sends for
    24 hours across its restarts and names its store of sends in its
    hello; events carry the send's id; send ids never start at 1 again;
    a backup is acknowledged as it is written, so a slow disk never
    stalls other requests; tokens are taken from the shell only.
  - **Only the pinned companion APK counts.** The check of the signer
    certificate is gone (a certificate in a signing block Android never
    verified proved nothing): the installed APK must be, byte for byte,
    a pinned one. It is checked again before each new token; one that was
    replaced meanwhile, or a socket that refuses every token, ends the
    reconnecting with a warning.
  - **Pictures.** Only JPEG, PNG, GIF, WebP and BMP are decoded, told by
    their first bytes - an SVG, svgz or PDF "picture" no longer renders
    for minutes into gigabytes - one at a time, and other formats than
    JPEG at most 12 megapixels. An MMS never shows another conversation's
    picture.
  - **No freeze.** A burst of 20,000 messages from new numbers, and an
    address book of 100,000 contacts, no longer hold the window; a new
    message no longer resets the conversation list or its selection.
  - **Right-click** on a message works again (it raised an error).
  - **Bluetooth.** A Stop half-way through a send shows each recipient
    as it is (sent, ?, not sent) and never puts the text back for a
    duplicate; a message reported during a listing is no longer lost;
    MIME headers and vCards are bounded; transfers time out when idle, not
    after a total.
  - **The presentation mode** hides names, numbers and texts also in
    notifications, questions, search results, attachments and the
    recipients field, in every window, and is kept until switched off.
  - Two phones whose builds tell a placeholder serial number get two
    windows; the window says while the companion is the default SMS app.
- **Messages: what its release review found, fixed.**
  - **A send goes out only when it should.** Stop and closing the window
    stop a send that has not gone yet - it never reaches the phone, and its
    text comes back; sends have a lane of their own, so photos and
    thumbnails never hold one back. A send whose answer was lost (the link
    broke, no answer, stopped on its way) shows **?** "may have been sent"
    instead of "not sent": axross asks the phone (each send carries an id
    the companion remembers - for 24 hours since companion 0.1.2) and a second send of it is
    refused by the phone; when the companion restarted meanwhile and
    forgot, the message stays "?" and *Send Again* asks first. *Send
    Again* passes every check a send passes,
    the several-recipients question too, and is not offered for an MMS. A
    status that comes right behind a send's answer is no longer lost.
  - **Read-only is read at every change:** the paranoid mode switched on
    with the window open counts at once.
  - **The companion proves itself, and only the companion is trusted.**
    Companion protocol 2 (axross-android-companion 0.1.1): axross starts
    the service with a fresh secret token that only the shell can pass,
    and the companion must prove it knows the token before it is sent
    anything - an app that squats on the socket's name is refused. Before
    permissions are granted, the service started or a connection made, the
    app installed under the companion's name must be, byte for byte, a
    pinned APK (the certificate check is gone, see below); the debug build
    only with the setting `messages_companion_debug`. The cached APK is checked against
    the pin again before each install.
  - **The connection never wedges:** one reconnect loop at a time,
    "connected" only after a whole handshake; a stopped backup leaves a
    working connection.
  - **No freeze:** contact photos and MMS pictures are decoded in the
    background, at most 40 megapixels or 32 MB; a burst of new messages is
    one update of the list and one notification ("12 new messages"), at
    most one every five seconds.
  - **Bluetooth:** sends hold the companion's limits (10 recipients, 5000
    characters, 30 parts, no service codes); a listing past 65,535
    messages goes on without timestamps and says when it is cut, as for
    contacts; vCard photos and MMS parts are read in bounded time and
    memory; a push without a final status is "may have been sent".
  - **More:** a restore is streamed, never held in memory, in chunks
    bounded by size, and ended on the phone also when stopped; the
    default-SMS-app question comes when you ask for mark read or delete and
    says that incoming MMS are lost meanwhile; the part counter cuts as
    Android does (flags, emoji sequences, accented letters); notifications
    carry no markup; ADB's debug log never holds message text; one phone
    over USB and over the network is one window; *Hide Names, Numbers and
    Texts* (Ctrl+Shift+P) for screenshots; untranslated errors translated.
- **With the Python libraries of Debian 13 and Fedora 44/45.**
  - axross installs and runs with the libraries Debian 13 and Fedora
    44/45 ship (paramiko 3.5, Pillow 11.1, cryptography 43, Pygments 2.18,
    pypdf 5.0, urllib3 2.3, requests 2.32.3, dulwich 0.22.7, pymongo 4.10,
    dnspython 2.7), so the distributions can package it. **What pip
    installs keeps the security floors**: the version floors of the PyPI
    package stay the first releases free of the known advisories (Pillow
    13.0.0, pypdf 6.21.4, urllib3 2.8.0, cryptography 50.0.0, paramiko 5.0,
    Pygments 2.20.0, requests 2.33.0, dulwich 1.2.9, pymongo 4.18.3,
    setuptools 84.1.0 and wheel 0.46.2 to build), and dnspython's rises to
    2.9.2 (GHSA-vvf4-9x63-8xvv). Only the distributions' packages lower
    them, in their own build: they backport security fixes into the
    versions they ship (Debian's Pillow 11.1.0-5+deb13u3 is not Pillow
    11.1.0). PyQt6 has no upper bound any more (6.12 has no QtPdf: PDFs
    then get the generic viewer unless PyQt6-Pdf is installed).
  - A library older than its security floor that pip did not install for
    axross (installed with `--no-deps`, or brought along by something
    else) is said at the start in the status bar and in the log, with the
    `pip install -U` to run (`python -m core.dep_floors` lists them); a
    distribution's own libraries never are.
  - A distribution package installs `/etc/axross/no-update-check`: no
    update check at the start, and the update window says that the
    package manager updates axross (not on Windows, where `C:\etc` is
    anybody's). A missing optional library is named by the
    distribution's package (`sudo apt install python3-boto3`), not by pip.
  - A desktop entry, AppStream metadata and the icon for the packages
    (`packaging/linux/`); the Arcade games are in the wheel again (they
    raised ModuleNotFoundError on a pip install).
  - Older libraries say what they cannot do: py7zr before 1.0 is treated
    as not installed (its listing has no symlink flag), pypdf before 5.0
    reads but does not clean.
  - ZIP files whose names were written in a DOS code page (Russian cp866
    and the like) show and extract their names right also with chardet
    6.0 (Fedora 44 and 45), which looked only at the web's encodings and
    left such names as cp437 garble. The encoding a text file's
    properties name is guessed from every code page too.
  - Remove Metadata cleans PDFs again with pypdf 5.0 to 6.6 (Debian 13
    has 5.4): every PDF ended in "the PDF could not be rewritten".
  - A PDF saved under a picture's name (x.png) shows its first page also
    on Debian, whose Qt has no PDF image plugin unless
    qt6-image-formats-plugin-pdf is installed: it said "cannot decode".
  - SCP to a host whose RSA key is in known_hosts verifies it with a
    SHA-2 signature, as SFTP does, also with paramiko 3.5 (Debian 13,
    Fedora 44). It asked for SHA-1 first: weaker, and on Fedora, whose
    crypto policy refuses SHA-1 signatures, the connection broke off.
- **Markdown reader** (axross-markdown 0.17.5): a zoom out keeps the place
  read; no long turn of the window on raw HTML tables, pages of images,
  long emphasis runs, flattened lists or many headings; the first screen of
  a long text comes before the rest, and Find goes on into the part shown
  later; right-to-left text by its own direction, Find across Unicode's
  normal forms.

## 0.15.185 - 2026-11-23

A hotfix for ADB folders: listings of a phone's `/` and other folders with
entries the shell may not read are whole again. The Markdown reader is that
of axross-markdown 0.17.4. The downloads are the same as for 0.15.184;
installed binaries update to it.

- **ADB: folders with entries the phone will not show list again.** In `/`
  of a phone, an entry the shell may not read (`postinstall`, `config`)
  came as a line of question marks; axross took it for the second line of
  the name before it, lost both and warned "Skipping unsafe item name".
  Such an entry is now listed as what it is - a folder, a link or a file
  whose size and date cannot be read - and the phone lists names escaped
  (`ls -b`), so a name with a blank, a line break or an odd byte is read
  exactly; two lines are never joined into one name. The toolbox `ls` of
  Android 5 and older, which cannot escape, leaves out a name with a line
  break instead.
- **Markdown reader** (axross-markdown 0.17.4): HTML comments in the
  built-in parser are read as GFM reads them, a resize or zoom of a long
  page keeps the place read, every theme colour reaches AA, and a code
  block of a million lines no longer holds the window.

## 0.15.184 - 2026-11-22

Android phones get a window of their own and an MCP tool group, the Markdown
reader of axross-markdown 0.16.11 to 0.17.3 is in axross (twelve page themes,
no freeze from hostile texts), images on a phone or server open as images,
and the MCP server's tools are fewer and fuller. The full list is in the
release notes (`RELEASE-NOTES-0.15.184.md` on the
[release page](https://github.com/c0decave/axross/releases/tag/v0.15.184)).
The downloads are the same as for 0.15.183; installed binaries update to it.

**In short:**

- **Android devices, in the window and over MCP.** For a phone connected
  over ADB, right-click > More > *Android Device…* (or *Pane > Android
  Device…*) opens a window of the phone itself: *Info* (model, Android
  version, security patch, serial, IMEI where the phone gives it, battery,
  storage, reboot), *Apps* (filter, details and permissions, start, stop,
  uninstall, install and back up APKs), *SMS* (read; write into the store
  or prepare one in the SMS app - never sent by axross), *Logcat* (filter,
  follow, pause, save) and *Screenshot*. Every change asks first,
  Uninstall and Reboot count down, production profiles pass the production
  countdown, the paranoid mode turns changes off, and a slow phone never
  holds the window.
- **MCP: the tool group `adb`** (`--mcp-tools remote,adb`): 20 tools on an
  opened ADB profile - `get_device_info`, `list_device_properties`,
  `get_battery_status`, `list_apps`, `get_app_info`, `list_running_apps`,
  `get_logcat`, `take_screenshot`, `list_sms`, and with `--mcp-write`
  `start_app`, `stop_app`, `install_app`, `uninstall_app`, `export_app`,
  `grant_permission`, `revoke_permission`, `reboot_device`, `write_sms`,
  `compose_sms` (prepares, never sends) and `send_at_command` (root and a
  modem node only). Commands are argument lists, each argument quoted;
  inputs are checked against narrow patterns, answers cleaned of control,
  bidi and invisible characters and capped; every call has a deadline; the
  tools that change the device are refused on production profiles and in
  the paranoid mode and audited without message texts (docs/MCP.md §9.10).
- **MCP, compatibility: `--mcp-tools all` no longer includes `adb`.** `all`
  means every general group now; the Android group comes only by name -
  `--mcp-tools all,adb` is every group, `remote,adb` a phone. A server
  started with `all` serves 54 tools, not 74 (docs/MCP.md §9).
- **MCP: what the tools could not do before.** `list_trash` and
  `restore_from_trash` list and undo what `trash_duplicates` moved (only
  entries from inside the MCP root, back to a free place in it; a tampered
  record is refused); `write_file` takes `write_mode` `create` (never
  replaces), `append` and `at_offset` (with `offset`); `restore_file_version`
  makes an older version current again where the storage keeps versions;
  `list_llm_profiles` names the LLM profiles and their models (never a key
  or an endpoint); `walk_tree`, `search_content` and `list_duplicate_scans`
  page on with `offset` / `next_offset` past their caps, and `search_index`
  and `list_duplicate_groups` name their `next_offset` too.
- **MCP: two pairs merged** (one safety class each): `create_symlink` and
  `create_hardlink` are `create_link` with `kind`, `run_backend_script` is
  `run_backend_command` with `script`; the former names still answer, as
  does `run_llm_agent`'s `profile` (now `llm_profile`), and with the
  results they always gave (`create_link`: `{ok: true}`, plus `target` when
  another one was stored). Other results only gained fields
  (`write_file`'s `file_size`, `offset` / `next_offset` of the paged ones).
- **ADB:** the adb server's messages and device names are stripped of
  U+061C and U+2060-U+206F (and the tag characters) too, not only of the
  bidi overrides.
- **Images on a phone or a server** (ADB, SFTP, SMB, ...) open in the media
  viewer, read off the window's thread - a double-click on a PNG over ADB
  opened the hex editor.
- **Markdown reader (axross-markdown 0.16.11 to 0.17.3):** with Qt's own parser
  a heading keeps its size and weight after an inline span (`# foo *bar*`),
  `_em_` and `__strong__` are italic and bold (not underlined), link titles in
  quotes or parentheses work, Find selects the right text after emoji;
  twelve page themes
  (View > Theme, every one WCAG AA, two AAA), a theme switch without a flash;
  no document holds the window - code-span and fence runs, long raw-HTML
  lines, comments read as GFM reads them (a literal `<!--` no longer hides
  the rest), exports and printing a piece at a time and their memory bounded,
  Find on the page's text; a crash of the editor's preview fixed; the
  settings file changes only by the user's choice.
- **Shared playlist with axross-amp:** both programs' edits merge three
  ways - order and duplicates included -, a track missing at the start (an
  unmounted drive) is kept and shown as missing, not dropped for good.

### Compatibility

- **MCP:** `--mcp-tools all` no longer includes `adb` (`all,adb` is every
  group). Merged and renamed tools and parameters keep answering under their
  former names, with the results they always gave.
- **axross-amp:** the shared playlist file keeps tracks that are missing at
  the start; axross-amp 0.16.0 and later merge it the same way.

## 0.15.183 - 2026-11-21

Folder copies are many times faster and show their progress where you look,
the file panes' column headers move and size as they should, the Arcade plays
without gaps in its sound, the Markdown reader of axross-markdown 0.16.8 to
0.16.10 is in axross, and the MCP server's tools have consistent names. The
full list is in the release notes (`RELEASE-NOTES-0.15.183.md` on the
[release page](https://github.com/c0decave/axross/releases/tag/v0.15.183)).
The downloads are the same as for 0.15.182; installed binaries update to it.

**In short:**

- **Folder copies:** a folder of 10,000 small files copies in seconds instead
  of minutes in every direction (SFTP to disk 508 s -> 13 s, disk to SFTP and
  SFTP to SFTP about 13 min -> 16-21 s): small files are read and written in
  pipelined batches, our SSH socket acknowledges at once, and an upload batch
  is verified with one `sha256sum` instead of one per file - and every file
  is verified now (before, the check stopped after the server turned one
  command down). Temp names, conflict answers, the journal and undo work as
  before.
- **Progress in sight:** while a copy runs, the status bar says "Copying
  1,210 of 10,000 files - 12 %" (a click opens Transfers) and the destination
  pane shows it with a thin bar - before, nothing showed it unless Transfers
  was open, and the folders seemed to arrive without their files.
- **Links in a copied folder** are recreated as links (they were copied as
  their targets, and a link to a folder failed the copy over SFTP); where the
  destination cannot hold links they are skipped with a note.
- **Column headers:** a moved column keeps its place (another pane no longer
  puts the old order back), dragging the divider right of Name follows the
  mouse, a double-click on a divider fits the column fast even in huge
  folders.
- **Arcade:** the music no longer drops out when the window is busy (about a
  tenth of it was silence), and a long session or a resized window no longer
  piles up memory (up to 400 MB before).
- **Markdown reader (axross-markdown 0.16.8 to 0.16.10):** no document holds
  the window - a line of backticks froze the built-in viewer for 12 s, long
  raw-HTML lines, heading and list-marker runs, no-break spaces, bracket runs
  and huge tables took seconds - in the window, PDF export, Print and Find,
  measured now as the window's real responsiveness; every pattern is tested
  against hostile input; local images and links work on Windows; the export
  and print dialogs come at once and closing the viewer ends an export;
  `<details>` folds with Qt's parser too; a colour emoji font is the emoji
  family again when one is installed.
- **Shared settings with axross-amp:** axross keeps what axross-amp writes to
  `audio.json` and `media_player.json` (its output device, its own faces and
  settings).

### MCP server

- **MCP server: 52 tools, named verb, then resource.** `list_dir` is now
  `list_directory`, `stat` `get_path_info`, `grep` `search_content`,
  `search` `search_index`, `walk` `walk_tree`, `remove` `delete_path`,
  `transfer_copy` `copy_path_to_backend`, `remote_open` `open_remote_profile`,
  `remote_exec` `run_backend_command`, `agent_run` `run_llm_agent` ... (all in
  `docs/MCP.md` §9.2); the resource word says what a tool takes (file,
  directory, tree, path). Three tools went into another one:
  `metadata_export_file` is `export_metadata` with `out` (only with
  `--mcp-write`), `exec_backends` is `list_backends` with `can_run_commands`
  (each backend says what `commands` it runs), `extensions_info` is
  `list_extensions` with `name`. The group `packer` is part of `archive`.
  Clients that use the former names keep working: `tools/call` takes them
  (with the merged tools' arguments translated), `--mcp-tools packer` still
  works, `tools/list` shows only the new names, and the audit trail names the
  new one. A merged tool answers in its new shape (`exec_backends`: the
  `list_backends` array; `extensions_info`: the `list_extensions` object;
  `metadata_export_file`: the written file in `out`).
- **MCP parameters: one name per meaning.** `max_depth` counts levels from 1
  in every tool; `scan_file_types` and `copy_path_to_backend` take
  `subfolder_levels` (from 0) instead. `search_index` takes `pattern` and
  `max_results` (was `needle`, `limit`), `run_script` `timeout` (was
  `timeout_s`), `create_archive` `path` (was `folder`). The former names
  still work.
- **MCP copy:** `copy_path_to_backend` copies a local link to a file as the
  file, as `copy_tree` does (it skipped it); other links and special files are
  still skipped.
- **MCP instructions** come in sections and say how a failed call answers
  (`isError` with the message, `_meta.type` the kind of error).
- **MCP results:** `search_index` returns `{entries, indexed, truncated}` as
  its text too (it was the bare array), so a client that reads only text sees
  whether there is an index and more pages.
- **MCP tool definitions, again clearer:** the rules every write tool shared
  (write guards, idempotency, `--mcp-write`) are said once in the
  instructions; how a refused secret file shows up in each tree tool, what a
  failed move or copy leaves behind, the order `list_duplicate_groups` pages
  in, what `run_backend_script`'s interpreters run where, every field of
  `identify_file_type`. `read_file_version` pages with `offset` and decodes
  `encoding=text` as `read_file` does; `scan_file_types` lists refused secret
  files in `unreadable`; `list_backends` marks a connection lent by a pane
  (`lent`).

### Compatibility

- **MCP tool and parameter names changed** (see above); every former tool
  name, parameter name and `--mcp-tools packer` keeps working. A merged tool
  answers in its new shape, and `search_index`'s text is now the
  `{entries, indexed, truncated}` object instead of the bare array.
- **Copies:** links inside a copied folder stay links.

## 0.15.182 - 2026-11-20

A hotfix: opening a Markdown file froze axross on machines without an emoji
font that has every emoji - locally and over SFTP. The full list is in the
release notes (`RELEASE-NOTES-0.15.182.md` on the
[release page](https://github.com/c0decave/axross/releases/tag/v0.15.182)).
The downloads are the same as for 0.15.181; installed binaries update to it.

**In short:**

- **Markdown files open at once again:** the viewer asked each of the
  installed font families - hundreds on a desktop - for every emoji, on the
  window's thread, before it showed; a double-click on a README held axross
  for minutes. The search now asks each font only for what is still missing
  and ends after a quarter of a second; emoji no font has by then stay as
  written. A test opens the viewer with 2000 slow fonts and fails above
  1.5 s (the old code took 10.7 s there).
- **Open With > Open as Markdown:** any file rendered in the Markdown viewer
  (a README without an extension, notes.txt).
- **Copy and move:** the copied or moved entries are no longer marked in the
  source pane once the transfer is queued (a cancelled copy keeps them).
- **MCP server:** clearer tool definitions - when to use each tool and what
  instead, every flag and limit, what each returns (output schemas), and
  the shared rules once in the instructions; `stat` shows the mode, `grep`
  takes an `include` glob, `search` pages and filters by folder.

### Fixed

- The media player keeps tracks whose file name is not UTF-8 or holds a
  no-break space across a restart (they were saved and dropped).
- MCP: `grep` without a path searches the MCP root (it searched `/`, which a
  root other than `/` refused); `max_depth=0` no longer means the default;
  `archive_list`/`archive_extract` take a password; `file_type` no longer
  races its own deadline; `remote_exec`/`remote_script` need `backend`.
- The headless repository's drift check exported from a doubled path and
  failed every time.

## 0.15.181 - 2026-11-20

Android phones over USB share the connection with the console's `adb`,
the MCP server describes its tools fully, and the Markdown reader of
axross-markdown 0.16.6 and 0.16.7 is in axross. The full list is in the
release notes (`RELEASE-NOTES-0.15.181.md` on the
[release page](https://github.com/c0decave/axross/releases/tag/v0.15.181)).
The downloads are the same as for 0.15.180; installed binaries update to it.

**In short:**

- **ADB through the adb server:** with the platform tools' adb server
  running (`adb start-server`, Android Studio, any `adb` command), *USB /
  adb server* mode reaches the phone through it instead of failing with
  "Another program holds the phone's USB connection", and the console's
  `adb` keeps working beside axross. The connection dialog lists the
  phones connected now with their state (ready, not allowed yet, offline,
  no permission) and a Refresh button. TCP mode on localhost:5037 uses the
  server too when one phone is connected. Without a server axross opens the phone over USB itself, as
  before.
- **Uploads to a phone are atomic:** a file goes to a temporary name beside
  it first; a broken upload leaves the old file as it was.
- **MCP server:** every parameter of every tool is described, the tools say
  what they return and which to use when (`search` the offline index,
  `walk` and `list_dir` the live tree), `initialize` sends instructions
  (MCP 2025-03-26 and later), and `serverInfo` and the registry entry carry
  the logo (MCP 2025-11-25 and later).
- **Markdown reader:** no hostile shape (a long line in a table cell or a
  heading, a 90,000-character code span, a footnote cited 100,000 times,
  thousands of headings, 50,000 emoji) holds the window, in any container;
  display math in an alert and after text; the editor's preview follows
  the typing in long texts; Ctrl+wheel and Ctrl+= zoom between 25 and
  400 %.

### Compatibility

- **ADB:** `adb kill-server` is no longer needed before a USB connection.
  axross uses an adb server on this computer only (127.0.0.1);
  `ADB_SERVER_SOCKET` naming another host is ignored. The mode is now
  called *USB / adb server*; saved profiles keep working.
- **axross-headless-mcp:** its repository is written only by the export
  (each commit names the axross tag it comes from, and a workflow fails on
  any difference) and carries a Dockerfile for directories that build from
  the repository. The tools' names are unchanged.

### Fixed

- ADB errors say what to do: not allowed yet (accept the prompt on the
  phone), offline, no permission, several phones, an unknown serial, and
  why axross could not share the phone through an adb server.
- Release CI uploads each file as its own asset (the Linux artifact is over
  GitHub's 2 GB per asset) and names the failing line.
- Packaging: the release notes are in the sdist, not in the wheel.

## 0.15.180 - 2026-11-20

0.15.180 closes three complete review rounds of every area of axross - files
and transfers, the protocols, the terminal and scripting, the viewers and
the Media Player, security with the agent and the MCP server, the window
with search and translations - and the reviews of search, file operations
and every connection type before them. Every fix comes with tests that fail
on the old code. The full list is in the release notes
(`RELEASE-NOTES-0.15.180.md` on the
[release page](https://github.com/c0decave/axross/releases/tag/v0.15.180)).
The downloads are the same as for 0.15.179; installed binaries update to it.

**In short:**

- **Security:** IMAP, POP3 and LDAP encrypt with STARTTLS before the login
  on their plain ports (the password went in clear text); the agent's
  approval shows where a write really goes, and neither the agent nor the
  MCP server can change axross's own code; an MCP server run on this
  machine has its whole folder pinned; the mail docks' leak check catches
  codes however they are written; PDFs, pictures, SVGs and code
  highlighting are handled in separate processes that a hostile file can
  only hang or crash themselves; a host name with shell syntax in an rsync
  profile behind a proxy no longer runs a command here; a WinRM folder
  delete or copy never goes into a junction's target.
- **Your data:** transfers, the trash, archives and Remove Metadata were
  gone through once more - a move keeps a source written to meanwhile, a
  copy onto a hard link of itself does nothing, resumes check what they
  continue, temp files are private from their first byte, a file trashed
  with other hard links comes back, Pack and Extract keep modes, dates and
  folders and refuse names they cannot store.
- **Flash-safe:** no visualization of the Media Player and no arcade game
  flashes more than three times a second or in saturated red, at any size
  and frame rate (WCAG 2.3.1 / 2.3.2).
- **New:** passwords for encrypted 7z and ZipCrypto ZIP archives; the
  right-click menu from the keyboard (F10, Shift+F10, the Menu key); Move
  to Trash says when a share's trash is shared; Find Files finds folders
  and names in any Unicode form; Find in Index stays open beside the
  window; a light or dark theme in axross-markdown; bracketed paste and Alt
  as Meta in the terminal; SSH config import with `Include`, `Match` and
  `ProxyJump`.

### Compatibility

- **STARTTLS for IMAP, POP3 and LDAP.** A profile on a plain port (143,
  110, 389) - also one saved before - now upgrades with STARTTLS and checks
  the certificate; a server that does not offer it is refused before the
  password goes out. Untick *STARTTLS before the login* only for a server
  without any TLS. In scripts `imap+plain://`, `pop3+plain://` and
  `ldap+plain://` are the plain choice.
- **No new profile named `local`.** It is the local shell's name in
  terminal bookmarks and saved layouts; one saved by an older version stays
  usable.
- **Qt's SQL driver plugins are no longer bundled** in the binaries (axross
  does not use QtSql); a script or extension that needs them uses a PyPI
  install.
- **macOS and Windows binaries pass the supply-chain gate**, as the Linux
  ones did: they are built only from reviewed, hash-pinned wheels.
- **Printing in the one-file Linux binaries** goes to a PDF (no CUPS
  plugin), as noted for 0.15.179.
- Smaller ones: with a proxy, a pinned IP version needs the server's IP
  address; the MCP tools `walk`, `recursive_checksum`, `bulk_copy` and
  `search` refuse arguments above their caps; the update check also
  contacts `objects.githubusercontent.com`.

### Security

- STARTTLS for IMAP, POP3 and LDAP; what a server sent before the upgrade
  is not believed after it.
- Agent and MCP: approvals name the real target of a write; axross's own
  code, a folder whose name makes its files secret and the whole folder of
  a host-run MCP server are protected; symlinks with `..` are made as the
  place checked; a remote's grep hits and read windows are checked for
  keys.
- Mail docks: a reply that carries another mail's codes, links or text
  waits for your yes, however the code is written.
- Hostile files: PDFs, pictures, SVGs (also in Markdown), code highlighting
  and video probing run in child processes with time limits.
- Hostile names: invisible and direction characters are shown as � in
  every list, title and message; logs escape control characters; archives
  with such member names are refused.
- Tokens stay where they belong: speech to text, OneDrive paging links,
  WebDAV redirects, the Git cache, iSCSI CHAP secrets.
- rsync behind a proxy refuses a host with shell syntax; WinRM never
  follows a junction; SSH config imports ask before a ProxyCommand runs.

### Data safety

- **Transfers:** a move keeps a local source written to or replaced while
  it was copied; a copy onto a hard link of its source does nothing; a
  resume compares windows of the partial with the source first; names that
  differ only in case are asked about on SMB, Windows, macOS and FAT
  disks; temp files over SFTP, SCP and NFS have the source's mode from
  their first byte, and an SFTP save keeps owner and group.
- **Trash:** a file of a RAM disk is not copied onto another disk; a file
  trashed with other hard links comes back; Empty Trash can be cancelled.
- **Archives:** Pack keeps modes, dates before 1980 and 7z folder times,
  leaves out (and names) sockets, pipes and names it cannot store; Extract
  keeps folder modes, extracts read-only 7z folders whole and reads ZIP
  names without the UTF-8 flag in their own encoding; the ZIP ratio guard
  applies from 64 MiB per member.
- **Metadata:** Remove Metadata cleans hidden PDF and Office parts, a
  hard-linked file in itself, and says what a folder run left out; Ctrl+Z
  passes over a removal it can no longer reverse.
- **Elsewhere:** New File never empties a file that appeared meanwhile;
  Compare Panes deletes only rows known to be on one side; an rsh upload
  replaces the file only when complete; editors and Encrypt read a file to
  its end on network readers.

### New

- **Archive passwords:** an encrypted 7z and ZipCrypto ZIP members open
  with their password, asked for by the pane and the archive view and kept
  in memory only while the archive is open.
- **The right-click menu from the keyboard:** F10, Shift+F10 and the Menu
  key, at the current row.
- **Shared-trash warnings:** on S3, SMB, WebDAV, FTP and the cloud drives
  Move to Trash, Remove Metadata and the Duplicate Finder say that the
  share's trash is shared and offer a permanent delete or cleaned copies.
- **axross-markdown follows the desktop's light or dark scheme;** *View →
  Theme* chooses another.
- **Search:** Find Files lists matching folders, ignores the Unicode form
  (`strasse` finds `Straße`), reads Latin-1 and UTF-16 files; the pane
  filter takes `*.pdf`; Find in Index searches by size and date and stays
  open beside the window.
- **Terminal:** bracketed paste, Alt as Meta, Shift+Tab; a pinned terminal
  pane takes every key typed in its window.
- **Also:** SSH config import reads `Include`, `Match` and `ProxyJump`; the
  path bar takes `~` and relative paths; going up selects the folder just
  left; a profile rename takes its bookmarks, Smart Folders and saved panes
  along; Show Checksum can be cancelled and falls back to reading the file;
  the image viewer opens every picture fitted; viewer Del moves to the
  trash.

### Fixed

- **Files and transfers:** see *Data safety*; also FUSE modes, Compare
  Panes' Cancel, Calculate Size's lower bounds, Batch Rename with tags.
- **Protocols:** WebDAV redirects and UTF-8 logins, cloud overwrite
  rollback, Azure snapshots, odd S3 and Azure keys, Telnet, Cisco Telnet,
  rsh, NFS, iSCSI, ADB, Exchange, Git, SVN, SNMP.
- **Terminal and scripting:** pastes never freeze the window, keys as
  xterm sends them, wide characters, the Console runs a pasted block,
  scheduled jobs run once across windows, Scripts dock runs end with
  axross, extensions can no longer take axross down.
- **Viewers and media:** the Media Player's visualizations and the arcade
  are flash-safe; zooming far into a picture no longer crashes; large
  files and long lines in the editor; the Markdown reader's seventeenth to
  nineteenth reviews.
- **Window, search and translations:** Find Files, the pane filter, Find
  in Index and the network search find what they should; every window fits
  a 1024x600 screen, also in German; counts read "1 file", "3 files";
  bookmarks, settings and the session survive a second axross and a newer
  version.

### Known limitations

As for 0.15.179: the macOS binaries are only ad-hoc signed and the Windows
ones not signed; there is no build for Intel Macs or Linux on arm64; the
AppImages need FUSE (or `--appimage-extract-and-run`); over HTTP, slow
trickling connections from the MCP client's own address can push out a
slow TLS handshake (docs/MCP.md).

## 0.15.179 - 2026-11-19

0.15.179 is the first release since 0.14.136 with one-file binaries for
Linux, macOS and Windows: installed binaries update to it. It takes in the
never-published 0.15.177 and 0.15.178 (their notes are below). Nine rounds
of reviews of the whole code (backends and transfers, security, the windows,
the extensions, the entry points, concurrency, the docs against the code)
found and fixed several hundred bugs; then a review of every connection type,
nine rounds of an adversarial review of the MCP server and sixteen of the
Markdown reader. Every fix comes with tests that fail on the old code.

New downloads: AppImages for Linux (`axross-full-x86_64.AppImage`,
`-slim-`, `-base-`) and axross-full for macOS and Windows
(`axross-full-macos-arm64`, `axross-full-windows-x64.exe`) beside the
slim ones, and macOS disk images with axross.app
(`axross-slim-macos-arm64.dmg`, `axross-full-macos-arm64.dmg`: drag it to
Applications; axross.app does not update itself - a new version comes as a
new image from the release page).

**In short** (the update dialog shows the start of these notes):

- **New since 0.14.136:** Help > Handbook (F1 everywhere) and guided
  Tours with narrated videos in English and German; packs (optional
  features added to a small binary), an axross-base binary and a glibc 2.36
  build; mail projects and mail docks, chat, Bluetooth; a German interface;
  a Markdown viewer (F3 on a `.md` file) and a live Markdown preview in the
  editor.
- **Safer:** the agent's sandbox and the MCP server keep to their folders
  even against racing symlinks; protected places on Linux, macOS and
  Windows; reverse-serve confined to its folder; hostile file names are
  shown as text everywhere; updates are signed and never roll back.
- **Faster:** small files transfer in about a third of the time, big
  folders filter in milliseconds, the start with all extensions takes half
  as long.
- **More careful with your data:** Cancel works during uploads and
  downloads and leaves nothing half-written; undo checks it moves the file
  it moved; Del moves to the trash (Shift+Del deletes); questions that
  destroy default to No.
- **Since 0.15.178 (never published):** every connection type reviewed -
  SFTP, SCP, rsync, rsh, Telnet, Cisco Telnet, WinRM, WMI, FTP/FTPS, TFTP;
  SMB, DFS-N, WebDAV, NFS, iSCSI, MTP, S3, Azure; the cloud drives, mail
  (IMAP, Exchange, NNTP), the databases, Git, LDAP; Android phones over
  ADB (TCP, USB, pairing, Wireless debugging): refused logins, missing
  shares and closed ports say what to check, dropped connections are
  noticed and reconnect, the profile's IP version reaches every backend,
  long transfers show progress and cancel. The MCP server hardened in
  nine review rounds (bounded answers and listings, fair admission of
  HTTP connections, per-backend write locks). The Markdown reader after
  sixteen reviews: TeX formulas in the common forms, big documents laid
  out without holding up the window, Copy that takes what is shown.
  Ctrl + / Ctrl - / Ctrl 0 and Ctrl + wheel zoom images and PDFs in the
  viewers; the Media Player has -15 s / +15 s buttons.

### Known limitations

- **Markdown reader:** a few large documents still pause the window for
  about a quarter of a second (0.25-0.3 s) while a part is laid out.
  `\overset`, `\underset`, `\stackrel` and `\cfrac` are stacked only in
  display formulas; inline and in the terminal (`axross-mdcat`) they are
  written beside each other.
- **MCP server over HTTP:** from the client's own address (or its IPv6
  /64), connections that trickle a byte every few milliseconds look more
  alive than a slow TLS handshake and can push it out of a full server -
  an attacker needs that very address (docs/MCP.md).
- **Binaries:** the macOS binaries are only ad-hoc signed, not
  notarized, and the Windows ones are not signed (Gatekeeper and
  SmartScreen warn at the first start); there
  is no macOS build for Intel Macs and no Linux build for arm64. The
  AppImages need FUSE to mount themselves; without it, start them with
  `--appimage-extract-and-run`.
- **Printing on Linux (binaries):** the one-file Linux binaries carry no CUPS
  print plugin; *Print* writes a PDF there, and printers are reached from
  the PDF viewer. The PyPI install uses the host's Qt plugins as before.
- **Tours:** the narrated videos of *Help → Tours* are not published with
  this release yet, so a tour's video cannot be downloaded; the tours
  themselves (the steps through the window) work.

### Fixed

- **Connections (the review of every connection type, since 0.15.178):**
  SFTP and SCP say when a key passphrase is wrong or no SSH agent runs,
  notice a dropped or silent connection and ask to reconnect, fail a
  stalled key exchange instead of hanging, store host keys under the
  lower-case host name and keep a ProxyCommand's `%h` / `%r` free of shell
  syntax; SCP lists names that are not UTF-8 and huge folders. FTP takes
  implicit FTPS on port 990, keeps the bytes of names that are not UTF-8
  and reads MLSD support from FEAT. Telnet and Cisco Telnet notice a
  closed connection at once, count silence rather than a whole answer as a
  time-out and transfer large files in pieces with progress and Cancel;
  rsh and rsync stream with progress and Cancel and honour the IP version.
  WinRM and WMI: Test Connection fails when the host does, 5985 is HTTP.
  TFTP names a missing file. SMB, S3, WebDAV and Azure say whether a login,
  a share, a bucket or a container was refused or a port is closed; a
  container or share SAS connects; NFS, MTP and iSCSI notice a dropped
  connection; a hung NFS mount no longer hangs its probe. Cloud drives ask
  to sign in again when a sign-in expired. Exchange, IMAP, NNTP, LDAP,
  PostgreSQL, Redis, MongoDB, SQLite and Git-as-FS: clear connect errors,
  time-outs, a folder rename that lands whole. Android phones over ADB: TCP
  and USB, pairing and Wireless debugging, reconnects. Every profile type
  connects from Connect to Server.

- **Mail docks:** a reply sent without asking goes only to the sender's
  *From* address; a *Reply-To* the mail names needs your yes. A mail file
  whose name starts with a dot is never read as a message.
- **Agent with LM Studio and other local servers:** a failed request
  leaves no two user turns in a row (strict chat templates refused the
  next one), a wrong model name is said, and `read_file` reads a large
  file to its end in pages (`offset` / `next_offset`, also over MCP).
- **Archives:** when the folder an archive is extracted into is swapped for
  a symbolic link during the extraction, the link is removed again (the
  extraction was already refused).
- **DFS-N:** an smbclient that cannot turn DFS resolution on is refused
  with a message that says so.

- **A copy of a local file that got shorter while it was read fails**
  instead of ending "done" with the short file, as a move already did:
  the destination (an existing file too) stays as it was, and Retry or a
  new copy takes the file as it is then.
- **Two axross windows copying the same file no longer tear the copy.**
  When the second one took over the first one's stalled partial file and
  found other bytes in it, it now starts under a new name instead of
  rewriting the file the stalled copy still writes to - for every
  destination, SFTP and SMB included.
- **Copying a file again right after Cancel continues the cancelled
  copy** instead of starting at 0 and leaving the hidden partial file
  behind; one that is not continued is removed once the new copy is done.
  A server whose clock is hours ahead no longer keeps partial files from
  being continued for those hours.
- **Undoing a folder move whose file was renamed since** says "b.txt is
  no longer where the move put it" instead of "[Errno 2] No such file or
  directory".
- **`axross --script` shows the script's own traceback**, without the
  frames of axross around it, as the Scripts panel does.
- **The agent transcript says "error" once** for a tool that failed
  ("read_file: error - no such file", not "error - error: ...").

- **Drop-downs and number fields show their arrows in Modern Light and
  Dark.** The modern themes had removed the arrow of every drop-down and
  the up/down arrows of every number field; chevrons in the theme's colour
  are back (fainter when disabled or at the end of the range).
- **Quick Connect and the toolbar's right-click menu show their group
  headings** ("Recent", "All Profiles", "Panels", "Toolbars") as bold
  entries; the headings were not drawn at all before.
- **Ctrl+Z right after Delete Permanently says that the delete cannot be
  undone**, instead of "the most recent operation (undo) cannot be
  reversed"; the next Ctrl+Z reaches the operation before it.
- **Esc in the path bar puts the current folder back and returns to the
  file list; Ctrl+L and Ctrl+F also work from the filter and path fields.**
- **The empty Transfers panel takes one row**, about 24 px less of a small
  screen.
- **German:** errors are German too when copying into a folder that was
  removed, connecting an S3 profile without a bucket or a WebDAV profile
  without a URL; the time left reads "3 min 12 s"; the trash window and
  Properties say "Lokal", the trash window shows sizes as the panes do
  ("4,0 KB") and file or folder instead of an id cut to "…"; the menus say
  "Duplikatsuche…" and "Speicherbelegung…", and one word, "Symbolleiste",
  for the toolbars; the handbook uses one dash in prose and German words
  where it mixed in English ones; the scripting guide names the German
  buttons and keys. The memory bar in System Information writes "61%" in
  English.

- **Every entry of the right-click menus has an underlined letter.** The
  pane's right-click menu (Paste, Pack, Analyse, More and its Links,
  Metadata and Tags submenus), Quick Connect and the toolbar's right-click
  menu had about thirty entries the keyboard could not pick; a free letter
  is now given to each when the menu opens, in English and German. View >
  Show Trash… got one too.
- **A second connection keeps your local pane.** It replaced the last local
  pane, leaving two servers and no local folder on screen; the last local
  pane is never taken now, and the second server opens beside the first.
- **"Save in keyring" is the answer.** After every connection from the
  Connection Manager axross asked "Save password in the system keyring?",
  ticked or not; unticked it now asks nothing, ticked it saves without a
  second question, and a missing or refusing keyring is explained (in
  German too) instead of "Could not save password to system keyring.".
- **Checked menu entries with an icon look checked.** View > Panels
  (Transfers on, Agent off), Thumbnail View and the toolbar's right-click
  list showed no on/off state; a checked one now has a frame in the
  theme's check colour around its icon, in every theme.
- **The settings search marks the setting, not the whole box.** "proxy"
  turned the Default Proxy and No Proxy For boxes blue with every field
  in them; a group box now gets its title marked, other matches only
  themselves.
- **Smaller fixes to the windows.** A profile or tag named "Web & Mail"
  showed as "Web _Mail" in Quick Connect and the Tags menu; the toolbars
  are called Main Toolbar and Tools Toolbar (Hauptleiste, Tools-Leiste in
  German) in their right-click menu; German shortcut descriptions wrap
  instead of ending in "…"; a sandbox shows as "Locker", not "Lax (Lax)",
  and stays translated after an edit; a declined host key is a neutral
  "Not Connected" note ("check the fingerprint with the administrator"),
  not a red "Connection Failed"; German says "Eingabe" for the Enter key
  everywhere and writes percentages as "87 %" with a narrow space; the MCP
  Servers page shows "1,00 s" in German and says what to do while it has
  no server; the tour offer's buttons keep their own width; the
  Connection Manager's main button says Connect; an unticked Proxy box is
  its title alone and hidden where no proxy applies; the German handbook
  uses one dash.
- **Two copies of one file no longer write into one partial file.** A
  second copy of a file queued while the first ran (a second F5, a second
  axross) took over the first one's unfinished hidden partial and appended
  to it: the first copy reported done with a 4.9 MB file for a 4 MB
  source, and a move then deleted the source. A partial is now resumed
  only when no transfer of this axross writes it and nothing wrote to it
  for 30 seconds, it is first renamed to the new job's own name, a copy is
  committed only when the partial holds exactly what the job wrote, and a
  move deletes its source only when the destination is as long as the
  source.
- **Your file named like a partial is left alone.** A file such as
  `.video.mp4.part-1-notes` next to `video.mp4` was taken for an
  unfinished copy and removed by the copy or by Clear Finished; only names
  of the exact shape axross gives its partials count now.
- **Ctrl+Z no longer gets stuck on a move it cannot undo.** When the moved
  file was edited, replaced or deleted since (or the places of trashed
  entries were taken by new files), every Ctrl+Z offered it again and
  refused it, and older operations could never be undone; a deleted file
  showed "[Errno 2] No such file or d…". Such an operation is now skipped
  once with a note ("… could not be undone and was skipped: …") and Ctrl+Z
  goes on to the one before it.
- **A trash folder that is a file is named as the problem.** With a file
  called `.axross-trash` in the home folder, Del said "x.txt is not a
  folder"; it now says the trash folder is not a folder.
- **Symbolic links in a copied local folder get a clear reason.** A link
  to a folder ended with "[Errno 21] Is a directory" and a dangling link
  with "No such file or directory"; they are skipped now as "symbolic link
  to a folder: not followed" and "dangling symbolic link … skipped", as on
  SMB.
- **A move whose local source came out short keeps the destination
  clean.** The move failed and kept the source, but left the short copy
  under the destination's name; the copy is no longer committed.
- **A connection opens where there is room.** The first connection at the
  first start made a third, narrow pane; now a connection takes the place
  of the target pane while that is unused (a local pane still at the home
  folder, not navigated, nothing selected). Shift on the click, *Open in a
  new pane* in the Connection Manager or Quick Connect's *Connect in New
  Pane* still add a pane.
- **The pane footer cuts with "…" and keeps the message first.** A long
  message (after Ctrl+C at 1024x600: "2 Pfade in die Zwische") is cut with
  an ellipsis, whole in its tooltip and in the window's status bar; the
  free space shrinks to "Free: 249.0 MB", then away, before the message is
  cut. The item count counts the entries shown: "7 items (3 hidden)",
  "3 of 7 items" with a filter.
- **Column headers stay whole.** A column that had stepped aside for a long
  name came back below its label (the German "Eigentümer" drawn as
  "igentüme") and the columns jumped on a refresh; the label is now
  measured in the header's real font.
- **Smaller UX fixes.** A declined host key says so; "Host-Key" in German
  throughout. German for "not supported", "timed out", the sandbox names
  (Locker, Normal, Hoch, Paranoid) and Quick Connect's right-click menu.
  One name for bookmarking a folder (*Bookmark This Folder*, F8; Ctrl+D in
  the list), "folder" for "directory", menu paths written with "→" and
  dashes as "–" in English as in German. Settings: room beside the list,
  the matching setting is marked, a search without a hit says so, the
  hidden-files check box sits in the form's column. Light Mode: a readable
  selection and secondary text; disabled buttons in the dark themes look
  disabled. On a small screen the empty Bookmarks sidebar folds away (F12
  shows it). Every entry of the menu bar's submenus has an underlined
  letter, in English and German; Thumbnail View is one action with one
  name.
- **SFTP: the checksum after an upload no longer hangs, and Cancel stops
  it.** The integrity check runs `sha256sum` on the server over an SSH
  exec channel that had no time-out and no Cancel watch: a slow hash
  ignored Cancel, a network gone silent kept the job (and its temp file)
  for ever. Exec channels (checksum, server-side copy, df, hard links,
  `exec()`) now close on Cancel, and when they hear nothing for the SFTP
  time-out axross asks the connection whether it is alive
  (keepalive@openssh.com): no answer fails the command, an answer waits
  on - a long hash or copy is not cut off.
- **SFTP: a slow server that is alive is waited for.** A tape/HSM recall
  or a cloud-tiered file no longer fails after 60 s with "check the
  network": the request asks the connection first and waits on while it
  answers (up to 30 minutes). The time-out is per profile
  (**Connect → SFTP time-out**, default 60 s).
- **Cancel no longer closes terminals on the same SSH connection.** A
  transfer stuck after Cancel closed the whole shared connection after
  10 s; now that happens only when nothing else uses it, or when it no
  longer answers.
- **ADB over a proxy no longer routes other connections through it.**
  The ADB connect swapped `socket.create_connection` for the whole
  process while it waited for the phone's "Allow USB debugging?" tap;
  every other thread's FTP/IMAP/SMTP connection went to the ADB proxy.
  It is routed for its own thread only now, like SMB; the process-wide
  patch is gone.
- **A Git rename is one commit.** It was two ("write the new name", "remove
  the old one"), each synced with origin on its own; a push in between
  left the copy committed and unpushed and the original still there, and
  a repeat failed with "already exists". Now a file or folder rename is
  one commit and one push, all or nothing. The side branch
  `axross/unpushed-<time>` that keeps a change origin refused is pushed
  to origin (the message says where it is; only in the local cache when
  origin refuses it). Saves within 2 s of the last fetch or push skip
  the ls-remote before their push.
- **Deleting the root and "file/" are refused on every backend.** Removing
  "/" (the whole share, server, bucket or drive) is refused everywhere -
  on SMB, FTP, SFTP, OneDrive and Azure Files it emptied it, and SCP and
  Telnet sent `rm -rf -- /`. A path ending in "/" names a folder: delete,
  rename, open and stat of `file/` no longer act on the file `file` (FTP,
  SMB, WebDAV, the cloud drives, the shells).
- **Downloads into a local folder need the room once, not twice.** FTP,
  S3, Azure, WebDAV, Dropbox and OneDrive downloads stream straight into
  the destination instead of being stored beside it first: 20 MiB with
  90 MiB free is no longer refused. Upload buffers and ADB, TFTP and
  rsync files go to the spool folder (not a small /tmp) and are removed
  on every path.
- **Growing files, mail sizes, /sys files.** An FTP download of a file
  that grew meanwhile (a log being written) no longer fails ("ended after
  1500 of 1000 bytes"); POP3 messages from Exchange / Microsoft 365 (whose
  sizes are estimates) and NNTP articles copy instead of failing as
  "only 5078 of 5215 bytes"; /sys, /proc and /dev files over SFTP or SCP
  (listed 4096 bytes, a few read) are no longer refused as short.
- **No hidden leftovers after a failed copy.** A refused short read or a
  Cancel of a source that cannot continue where it stopped (POP3, a
  streamed download) removes its hidden `.part` file, and a safety copy
  that failed half-way (disk full) its partial `.previous-*` file.
- **Someone else pushed to your Git branch: your save still lands.** A
  save to a Git URL session asks origin first and builds on its new tip
  when only other files changed (the same file: refused, refresh and
  repeat). A push origin refuses all the same now catches up instead of
  showing "Git push main: (b'8148…', b'0aaa…')" and piling every later
  save onto a diverged branch: unpushed commits that touch other files
  are replayed onto origin's tip and pushed; ones that touch the same
  files are kept on a new branch `axross/unpushed-<time>` that the
  message names, and the branch follows origin. A cache that had
  diverged is no longer read-only until merged in a git client. dulwich's
  "counting objects" no longer goes to the terminal.
- **SFTP no longer hangs on a lost network, and Cancel stops it.** A
  request the server leaves unanswered for 60 s fails with "did not
  answer in time" (also the opening of a new channel); before, a listing,
  download or upload on a connection that went silent waited for ever.
  Cancel closes the SFTP or SCP channel of a transfer at once, also while
  it waits on the network.
- **Moving a Google Doc out of Drive no longer deletes it.** The move
  exported a .docx (no comments, history or sharing) and then deleted
  the original past Drive's trash. It is now refused before anything is
  copied (copy instead); deleting a Google Doc, Sheet, Slides deck or a
  folder puts it in Drive's trash.
- **Retry after a reconnect no longer freezes the window.** Retry asked
  the dropped SMB session whether it was connected - a redial of up to a
  minute per job on the window's thread - and then bound the retry to
  that retired session; it now takes the pane's session without asking.
- **An SMB connection through a proxy no longer takes others with it.**
  Its proxy and workstation name applied to the whole program during the
  up to 60 s connect: an FTP or IMAP login in another pane went through
  that proxy, and another server's SMB connect waited. Both are now for
  the SMB connection only. SMB connection failures are typed
  (connection refused / reset / timed out) also from an open file.
- **Dropbox: a move or delete answered 5xx after it was done is no
  longer "not found"; Paper documents open (as their export).** Cancel in
  the pause after such an answer on the last upload request no longer
  reports the file untouched when it had been written.
- **An IMAP upload after a reconnect is stored.** The message was sent on
  the connection of before the reconnect and lost with an error without
  a reason; it now goes over the live connection.
- **Ctrl+Z, then Enter, undoes - in your language.** The undo question
  named the operation by its internal id ("trash") and the reason in
  English, and No was the default, so Enter restored nothing. Now both are
  translated ("Die letzte Aktion (Verschieben in den Papierkorb)
  widerrufen?"), Yes is the default (the undo is itself the reversal and
  refuses an entry that changed since), and the status bar no longer keeps
  saying "Looking for the operation to undo…" after No or "nothing to undo".
- **German says "Papierkorb".** The German window, handbook and tour
  narration called the trash "Trash" in some 60 places; View → Zoom reads
  Vergrößern / Verkleinern / Normale Größe; menu paths use "→" and dashes
  "–" throughout; the German handbook's Transfers, right-click, feature,
  keyring and settings sections were rewritten in German with the labels
  the window shows.
- **The right-click menu is one column on a 1024x600 screen.** Refresh,
  Copy Path, Links, Metadata, Tags and Send to Workspace moved under More;
  the top level holds at most eighteen entries, also with an archive
  selected and a Paste pending. The Ctrl+C entry says *Copy* (Ctrl+C then
  Ctrl+V copies the files); *More → Copy Path* puts only the paths on the
  clipboard, and the shortcut list says what Ctrl+C and Ctrl+V do.
- **A cancelled copy says what it left.** A copy cancelled half-way keeps
  its hidden partial file so Retry Failed can resume it; the status now
  says so, and Clear Finished removes the partial files of the rows it
  clears. The Transfers buttons are enabled only when they have something
  to act on.
- **Copy errors name your file, not the temp file.** "Fehler:
  /usr/share/.todo.txt.part-c71d0b6a-58df0d1a liegt auf einem
  schreibgeschützten Dateisystem" now names /usr/share/todo.txt, and the
  tooltip no longer repeats the raw English error (it is in the log).
- **Smaller UX fixes.** Moving a folder with hidden files to the trash asks
  once; "1 of 1 item moved" reads "1 item moved"; the connection window is
  called Connection Manager like its menu entry; agent presets have German
  names in the German menus; About names the themes as View → Theme does;
  a tour video that cannot be fetched says so about GitHub, not about DNS;
  hidden files are off for a new user (Ctrl+H shows them; a stored choice
  is kept), and the "." row (this folder, a drop target) is set apart;
  German column headers are no longer clipped; a local-to-local copy shows
  "→" instead of a download arrow; *Activate a pane* offers "When clicked"
  or "When the mouse rests on it for … s".

- **A download that ends early fails instead of finishing short.** An FTP
  data connection cut half-way, followed by the server's "226 Transfer
  complete", gave a job marked done with 1.5 of 3 MB; the download is now
  checked against the size SIZE (or the server's 150 reply) announced, and
  every copy from a remote source against the size known at its start
  (one stat of the source when it came out short). A short copy fails and
  leaves the destination as it was.
- **Overwriting a file on FTP, WebDAV, SCP, Telnet, ADB or a database
  backend no longer reads the old file back before it is needed.** The
  safety copy that restores it after a failed upload is taken right before
  the upload starts: a Cancel or an error during the copy changes nothing
  and ends at once (a Cancel 0.3 s into overwriting a 400 MiB FTP file
  waited 3.3 s while the old file was downloaded and uploaded again). Where
  the server can copy (cp, WebDAV COPY, a database row) the safety copy is
  made there; a read-back checks Cancel and the free space first.
- **Downloads are spooled outside /tmp.** Large FTP, S3, Azure, WebDAV,
  OneDrive and Dropbox downloads (and FTP / Telnet uploads) spooled in
  /tmp, a RAM disk on many systems, and failed with "no space left"
  half-way. They now go next to the local destination, or to
  `$AXROSS_SPOOL_DIR`, or `~/.cache/axross/spool` (a temp folder you chose
  with TMPDIR or the tmpfs setting is kept); a download of known size that
  does not fit fails before it starts, with a message that says so.
- **A session you disconnected stays disconnected.** FTP, IMAP, POP3 and
  Telnet logged in again by themselves - with the stored password - when a
  queued transfer, a scheduled job or an editor save used the session after
  you disconnected it; they now fail with "disconnected".
- **FTP folders without MLSD list fast.** 10,000 files took 15-30 s (each
  name was searched in the whole listing and asked MDTM on its own),
  20,000 files 77 s; now 2.8 s and 5 s. At most 64 files per listing are
  asked MDTM; the others keep their LIST date, corrected by the server's
  clock offset the asked ones show.
- **"Delete" on the root of an NFS mount, an iSCSI disk or an MTP device is
  refused** instead of emptying the whole export, disk or phone.
- **A file path ending in "/" no longer names the file** on RamFS, the
  database backends, NFS (mounted and without a mount) and iSCSI:
  `remove("file/")` deleted the file and `open_read("file/")` read it; they
  now say "Not a directory", as the operating system does. Writing below a
  file on NFS or iSCSI says the same (it said "file exists"); iSCSI says
  "not found" and "not a directory" as such.
- A file name that is not valid UTF-8 is a per-file error on SQLite (and
  the other database backends), not a crash of the whole copy; a cancelled
  copy from a source without modification times (rsh) no longer leaves a
  hidden partial file that no resume could use.

- **Ctrl+Z after a move never moves a different file back.** A move now
  records what it put at the destination (size, modification time, and on
  this machine's disk the inode and device); undo moves an entry back only
  while it is still that file. A file renamed away after the move and a new
  one saved under its name was moved back in its place; now the undo is
  refused with "… is not the file the move put there - it was changed or
  replaced since" (in a folder move, that file stays and the rest goes
  back). Moves journaled before compare the size they wrote.
- **Batch Rename never replaces a file saved meanwhile under a new or old
  name.** The final renames and the rollback refuse a name that appeared
  after the check instead of overwriting it, and report it.
- **A cut or selected file that is gone is no permission problem.** Pasting
  a Cut whose file was removed or renamed since asked "cannot be removed
  after the copy - you lack the permission" and offered Move as
  Administrator; it is left out now and named, and a Cut whose entries are
  all gone is dropped.
- **View > Layout Preset asks before closing running shells and remote
  connections**, as Ctrl+Alt+L does, and the new layout keeps the folders
  of the active and the target pane instead of opening the home folder in
  every pane.
- **An extension handler that fails on every event logs its traceback
  once.** 50 selection changes logged 101 tracebacks; repeats are now
  counted, and the status bar and the Extensions window follow at most every
  five seconds.
- **MCP: a tool that fails answers a result flagged `isError`** (MCP
  specification), not the JSON-RPC error -32603, so the model sees the
  reason; bad arguments stay -32602, unknown tools -32601 (docs/MCP.md §8).
- A scheduled run stopped because axross closed is no longer recorded as a
  failure (nor counted towards disabling the job); Open With > View
  Selected Media… is offered only for media and folders; Cut, Tags and
  Send to Workspace in the right-click menu have their letter; English
  messages say "is not a …" (a restic repository, a world code, a regular
  file, an e-mail address, …) and the scheduler names the Scripts dock.
- Create SHA256SUMS with every file selected no longer lists the manifest itself (Verify then failed on it); an open Scheduled Jobs window shows the result of Run Now.
- **Space marks files again instead of moving one mark down.** "Mark the
  file and move down" moved the cursor with a call that cleared every
  other mark, so three presses left one wrong file marked; the marks now
  stay (details and thumbnail view). A refresh (the folder watcher, a
  transfer writing into the folder) also keeps the cursor row when it is
  not marked itself, so the next arrow key no longer starts at the top.
- **Undo of a large move is no longer done in part after the journal
  rotated.** Every move, copy and Move to Trash now opens its entries in
  the operation journal with a begin marker; Ctrl+Z undoes a batch whole
  only when that marker is still there. A move whose first files had been
  rotated out of the journal was undone in part and recorded as undone,
  and a move that began at the top of the rotated journal was refused.
- **"Overwrite?" and "Delete?" questions default to No.** Encrypt and
  Decrypt onto an existing name, Delete Permanently and Empty Trash in the
  trash window, discarding unsaved changes in the text and hex editors,
  deleting bookmarks, profiles or a chat account and other destructive
  questions answered Enter with Yes.
- **A file removed while a local folder is listed no longer shows as a "?"
  row.** It is left out (a folder copy no longer fails a job for it); an
  entry that cannot be read for another reason is still listed.
- **A move, an undo or a "skip existing" copy does not replace a file that
  appears at the last moment.** Local folders and SFTP now refuse the
  rename when the target appeared after the check, instead of overwriting
  it.

- **A folder that cannot be created or read is reported in the interface
  language.** When a copy into a read-only place failed, the Transfers
  panel showed raw English, "cannot create the folder, its contents were
  not copied: [Errno 30] Read-only file system: …", while the file next to
  it got a German sentence. The refused folder row now keeps its exception
  and shows the same kind of sentence; the raw text stays in the tooltip
  and the log.

- **Cancel works during the real upload and download of spooling
  backends, and the bar shows the network bytes.** The OneDrive, Google
  Drive, Dropbox, S3, Azure, WebDAV, FTP, SCP, Telnet and IMAP writers
  upload in close() and several readers download the whole file inside
  open_read(): the bar reached 100 % at disk speed, then the real transfer
  ran to its end whatever Cancel said (OneDrive: three chunks sent and the
  file committed after Cancel). The transfer engine now hands the backends
  its Cancel and progress for the job (core/transfer_hooks.py): uploads and
  downloads check Cancel between chunks and report what is on the server,
  retry pauses wake on Cancel, and a cancelled upload commits nothing (the
  OneDrive session is deleted, the S3 multipart upload aborted, the
  Dropbox session never finished, the Azure blocks never committed, the
  Drive resumable session left unfinished). A job with two network legs
  (cloud to cloud, SFTP to cloud) shows each as half of the bar.
- **Dropbox no longer sleeps a server's Retry-After whole.** The SDK slept
  int(Retry-After) itself (an hour, four times); its own retries are off
  and 429 / 5xx are retried with the capped, cancellable pause.
- **A Dropbox upload over 150 MiB resumes after a lost answer** from the
  session's correct_offset instead of failing.
- **S3 errors are typed.** The writer's close() let botocore's ClientError
  out (an editor Save of a write-protected key ended in the error hook),
  other verbs raised errno-less errors and the folder-rename listing was
  not wrapped; every S3 failure is now an OSError of its errno (403
  PermissionError, SlowDown EAGAIN, quota ENOSPC ...). A multipart copy
  over 5 GiB pins the source version (CopySourceIfMatch), and a custom
  endpoint gets checksums only where S3 requires them (S3-compatible
  stores refuse botocore's new default trailers).
- **OneDrive: an upload whose last answer was lost is no failure** when
  the item is there with the new content; **a DELETE retried after a lost
  answer** (OneDrive, Google Drive) is no "not found" any more.
- **Git URL sessions follow the remote and push what is saved.** After an
  upstream force-push a session kept the old content and refused every
  write; saves were committed into the local cache only and never pushed;
  an unreachable remote opened the stale cache as if all was well. Now a
  branch with nothing unpushed follows origin (force-push, deleted branch),
  every save is pushed at once (fast-forward only; a failed push keeps the
  commit and the save says so), commits origin does not have are kept and
  counted in the pane's status line ("not pushed to origin: main (1)"), and
  an unreachable remote opens the cache read-only, marked "offline".
- **Removing an IMAP message's attachments folder no longer deletes the
  message.** `remove("/INBOX/1")` - the folder that lists message 1's
  attachments - deleted the whole message, with or without recursive. It
  is refused now; deleting the `.eml` deletes the message.
- **Mail file names fit a local file system.** IMAP, POP3 and Exchange
  capped a message's name in characters: a CJK or emoji subject, or any
  long subject behind an Exchange ItemId, gave names over 255 bytes, and
  copying the message to a local folder failed with "File name too long".
  Names are at most 200 UTF-8 bytes now (the id and extension whole); the
  old names still resolve and a mail dock does not see renamed mail as new.
- **POP3 reconnects, and says when deletions were lost.** After a dropped
  connection every call failed until the profile was reopened; a failed
  QUIT after deletions was swallowed, so the messages stayed on the server
  while the user saw them deleted. POP3 now reconnects, and the deletions a
  lost connection or a failed QUIT did not commit are reported. On a server
  without UIDL, two messages with the same subject could swap after a
  reconnect and the wrong one was deleted; messages are found by their
  headers and size now, and identical ones are not deleted.
- **Google Docs, Sheets and Slides can be read.** They were refused with
  "Permission denied" (Drive has no binary content for them). They are
  listed as `.docx` / `.xlsx` / `.pptx` (a drawing `.pdf`) and read as that
  export, read-only; a Form says it has no file form. Requests now support
  items of shared drives; the shared drives themselves are not listed yet.
- **Typed errors:** IMAP mkdir or rename onto an existing mailbox is
  FileExistsError, a missing mailbox in a listing or as a move target
  FileNotFoundError; Git open_read / list_dir of a missing path is
  FileNotFoundError, list_dir of a file NotADirectoryError, mkdir over a
  file FileExistsError, and a file path ending in "/" is refused.

- **Retry after a reconnect uses the new connection.** When an SFTP pane
  reconnected by itself, its failed and queued transfers kept the dropped
  session, so Retry failed again with "Not connected". They now move to the
  new session, and Retry takes the pane's current connection when the job's
  own one is closed.
- **SFTP copy, hard link, checksum, commands and disk usage work on names
  that are not UTF-8.** They failed with an encoding error (and left an SSH
  channel open), and disk usage showed an empty disk; a failing disk usage
  query is now an error, not 0 bytes.
- **FTP listings on servers that answer "-a" with "450 No files found"**
  work again, and a file whose name starts with "-a" no longer hides the
  dot files of its folder.
- **WebDAV and Exchange retry when the server is busy.** WebDAV sends a
  request again after 429 or 503 (bounded, honouring Retry-After; MOVE and
  COPY only after 429); Exchange retries throttled requests
  (ErrorServerBusy) for up to 60 seconds.
- **Right-click menus are freed once they close.** Each right click in a
  file pane left its menu (four menus, ~70 actions) on the pane - 500 right
  clicks grew the process by ~130 MB - and kept switched-off extensions'
  modules alive. The archive pane, Find Files, CAS, metadata, bookmark,
  chat, network search and column menus did the same.
- **POP3 mail reaches the mail docks and the Mail Project.** A dock on a
  POP3 mailbox read "INBOX", which POP3 does not have, and a message path
  was "//1_x.eml", which was refused: no dock saw mail, and the Mail
  Project imported nothing. Import from Mailbox suggests "/" for POP3 and
  closes its connection when done.
- **A mail dock's settings never swap a gone sandbox for "(no sandbox)".**
  A mailbox, LLM or sandbox profile renamed or deleted since is shown as
  "<name> (missing)" and OK refuses until one is chosen; before, OK saved
  the first entry of the list without a word.
- **The SMTP password of a mail dock goes through the keyring check of the
  profiles**, and a password no keyring took is reported instead of being
  dropped silently.
- **One damaged .pst / .ost no longer ends a Mail Project import.** A block
  that does not inflate or a broken table costs that folder or message,
  counted in the import log; the other files are imported, and the log and
  index.csv are always written.
- **Mail Project imports are ~25 times faster**: the index is committed in
  batches (every 200 messages or second, and at the end) instead of once
  per message, and each DNS name is asked once per import.
- **The bundled extensions speak German**: menu, right-click and panel
  labels go through the catalogue (Agent Stats, Markdown Preview, Entropy
  Heatmap, the Forensic Tools and VirtualBox entries, the Drives panel).
- **The Agent tab names the switch a refused tool needs** (a tool group,
  Allow changes to files, an extension's line under Tools, or Agent
  Settings > Access) with a link to it, and tells the model the full name
  of a tool it shortened; a profile's note about axross functions links to
  Agent Settings > Access, and a tab from a profile shows the profile's
  name until its first task.
- **Smaller fixes from the features review:** Scheduled Jobs refuses a
  script that does not exist (with the saved scripts to pick from), says
  so in a sentence for a deleted one and has Run Now; metadata_read gives
  the real size of a file it does not read; Create SHA256SUMS offers
  Update / Replace for an existing manifest and checksums a selected
  folder's files; the Media Player says "No audio device"; Forensic Tools
  and VirtualBox offer "Show in Features…" for a missing program; narrow
  dock titles end in "…"; mail_list_new and the handbook describe how a
  dock marks mail as handled.

- **Enter in "File Already Exists" skips the file.** With one conflict the
  focus sat on Overwrite, and Qt made the focused button the default:
  Enter replaced the existing file. Skip is now the default and has the
  focus; no Overwrite button is ever the default. Cancelling the question
  now says in the status bar that nothing was copied.
- **F5 with both panes on the same folder copies nothing onto itself.** At
  the first start both panes show the home folder; F5 asked to overwrite
  each file with itself and ended "0 copied, 1 failed". The status bar now
  says the source and the destination are the same folder.
- **Connection errors are one sentence, in your language.** SFTP said
  "Cannot resolve host 'x': [Errno -2] Name or service not known",
  "Cannot connect to 127.0.0.1:1: [Errno 111] Connection refused" or, after
  10 s, "No existing session" - in English in the German window too. The
  message now names the cause and the host ("The host name x could not be
  resolved…", "127.0.0.1 refused the connection…", "did not finish the SSH
  handshake in time…"). A failed transfer shows the same kind of sentence
  in the Transfers panel; the raw text stays in its tooltip and the log.
- **Watch Video explains a failure.** "github.com answered HTTP 404"
  became "This tour video is not published yet", a network failure gets a
  plain sentence, and the box offers Start Tour instead.
- **The German window is German.** Find Files' type boxes, Help > Features
  (columns, groups, names and notes), the OAuth set-up steps of Connect to
  Server, its key and share labels, the Pack submenu, the tab bar's scroll
  buttons, "Local" in the pane header and "bytes" now follow the language;
  sizes use the decimal comma ("1,1 MB"), and the shortcuts in the menus say
  Strg / Umschalt / Entf like the rest of the window. A new test walks the
  German window and fails on any text without a German entry.
- **The German tours and handbook name the buttons the German window
  shows** ("Überschreiben", "Fehlgeschlagene wiederholen", "In den Trash
  verschieben", "Im Keyring speichern" ...), in the narration of the tour
  videos as well.
- **Small screens.** Settings, the Handbook and Features opened taller than
  a 1024x600 screen, and Connect to Server widened itself off its edge; they
  now fit and stay on the screen. The handbook's contents no longer squeeze
  their rows together from the twelfth entry on.
- **Smaller things.** Zoom Out has a minus icon (it showed the close
  cross), the "left" and "previous" entries point left, the Workspace menu
  has mnemonics and icons, F1 works in Keyboard Shortcuts, the Compare Panes
  summary wraps instead of being cut off, the duplicate finder has one name
  in both menus, About lost a double full stop, and "axross" is written one
  way.

- **FTP copies and deletes dot files on servers without MLSD** (vsftpd,
  pure-ftpd). Those servers leave .htaccess, .env, .git and every other
  name starting with a dot out of a plain listing: a folder copy left them
  behind without a word, and a recursive delete removed the rest and then
  failed on a folder that was not empty. Listings now ask with ``-a`` (and
  fall back to the plain command on a server that refuses it). A file's
  listing is no longer shown as a folder holding the file itself, and a
  folder's date no longer sits hours off its files when the server prints
  its listing on its own clock.
- **FTP through a proxy no longer connects where the server tells it to.**
  The data connection went to whatever address the server's PASV answer
  named: a server behind NAT that announces its private address failed, and
  a hostile server (or anyone on a cleartext connection) could make the
  proxy fetch an internal address as the "download". The data connection
  now goes to the server you connected to, as without a proxy.
- **An append on a mounted cloud, SMB or FTP folder no longer replaces the
  file after one failed request.** A stat that failed with a 429, a 503 or
  a dropped connection was reported to the kernel as "no such file", so
  ``echo line >> log.txt`` created the file anew and the old content was
  lost. Such a failure is now an I/O error; only a definite "not found"
  lets a new file be created.
- **SMB says what went wrong.** A missing path, an existing name, a file
  where a folder was expected and a refused permission all came back as the
  same plain error; they now keep their kind, so copies, conflict checks and
  mounts react correctly. Writing or renaming a file to a name ending in "/"
  is refused instead of creating a file of that name.
- **SFTP: files whose names are not UTF-8 can be opened, renamed and
  deleted.** A latin-1 name showed in the listing but every action on it
  failed with "No such file", and deleting its folder stopped there. Names
  now round-trip byte for byte, as on the local disk. A rename that must not
  replace an existing file now says "exists" when it is refused.
- **Nextcloud / ownCloud checksums are read correctly.** All checksums of a
  file arrive in one field; SHA-1 compared as different from every other
  backend and MD5 was never found.
- **Clearer errors on S3, FTP, SCP, Telnet, RSH and ADB.** Reading a file
  that is not there now says "not found" (was a generic failure), listing a
  file says "not a folder", creating a folder over a file says "exists",
  and a file renamed to a name ending in "/" (SCP, WebDAV) is refused
  instead of creating a file of that name.
- **S3-compatible stores that leave out KeyCount** (older Ceph RGW and some
  gateways) no longer show every folder as missing; deleting such a folder
  works again.
- **Google Drive, OneDrive, SharePoint and Git show as available only when
  all their packages are installed**, instead of failing at connect.
- **Rsync: renaming a file onto itself no longer deletes it.**

- **The selection stays on the entries you selected** (a slip of the faster
  pane filter in this release). With a whole long list selected (Shift+click
  from the first row to the last), Show Hidden Files selected the hidden
  entries too, a filter change to as many other entries selected all of
  them, and a narrowing filter dropped the whole selection. A filter change
  keeps exactly the selected entries still shown again, as 0.15.176 did; a
  sort keeps them as well.
- **Undo of a large move or Move to Trash is whole or refused.** Ctrl+Z
  read only the newest part of the operation journal: after a move of
  8,000 files it offered to move about 3,000 back and then counted the
  whole move as undone, so the rest could never be undone. Ctrl+Z now
  reads every entry of the operation, from the current journal and the
  rotated one, and undoes all of it; when its first entries are no longer
  in the journal, it says that the operation is too large to undo and
  changes nothing.
- **Google Drive no longer makes a second file of a name.** A name lookup
  read only the first page of Drive's answer, which may be empty while more
  follow: saving report.txt then created a second report.txt (and a second
  folder for a New Folder), and from then on the name could not be opened.
  Every page is read now; a name two items share is refused as ambiguous.
- **Cloud drives retry when the service says "try again".** OneDrive and
  Google Drive retry a throttled (429) or failed (5xx) request a few times
  with growing pauses, waiting as long as the service asks (at most 30 s);
  a OneDrive upload continues where it stopped instead of failing after one
  bad chunk. Dropbox no longer waits without end on a throttled account.
- **Saving to a cloud drive shows "Cannot save file" when it fails.** A
  full Google Drive, Dropbox or Azure share, or a refused upload, showed
  "Unexpected Error" instead. Every cloud error now says what happened
  (not found, exists, no permission, no space, try again), also to a FUSE
  mount: a throttled request no longer looked like a missing file there,
  which could replace a file by an empty one. Reading a missing Azure file
  says "not found".
- **Dropbox: Copy with "overwrite" onto an existing file works**, and a
  taken name is reported as such.
- **Cloud drives: a name ending in "/" is a folder.** Saving, renaming or
  copying a file to such a name wrote a file on Google Drive, OneDrive,
  Dropbox and Azure Files; it is refused now. Moving a Google Drive folder
  into itself is refused, as is a name with control characters that the
  listing would hide.
- **Moves and copies keep your data.** A move onto a destination that is
  the same file under another name, a move whose integrity check fails after
  the rename, read-only (0400) sources, and the order in which Empty Trash
  works no longer lose or duplicate files. A failed overwrite of an S3 or
  Azure Blob object keeps the old object until the new one is checked.
  Copying an S3 object larger than 5 GiB works (multipart copy).
- **Backends.** Cloud profiles no longer share one session; stale Google
  Drive ids, Git lost updates, dropped SFTP names, NFS and iSCSI
  disconnects, and empty FTP and ADB listings are handled. IMAP, Exchange,
  Azure Files and Google Drive edge cases are fixed. A typo in an S3 path no
  longer lists as an empty folder. WebDAV no longer shows a file as an empty
  folder, and a name it cannot carry is refused instead of breaking the
  folder's listing. SCP shows the server's dates correctly. Creating a
  folder over an existing SFTP path says that the name is taken, and a
  WinRM move refuses to overwrite an existing file.
- **Window.** Every move asks the production countdown (undo too). Closing
  the window waits for background work; quit asks about running transfers
  first and no longer crashes during a stuck transfer. Session restore and
  archive members work again. Connection Manager keeps typed secrets per
  profile, and Deploy SSH Key uses the proxy.
- **Extensions and devices.** A broken extension manifest no longer stops
  the start; unloading an extension frees its actions, threads and
  submodules. Bluetooth dialogs clean up and show passkeys; the voice and
  the Arcade follow a new output device; an equalizer change is saved on
  close; game difficulty, rock collisions and pause are fixed.
- **Mail and NFS.** SPF, DKIM and DMARC give the right verdicts; the safe
  HTML view, PST walks and the link scan are bounded; NFSv4.1 sessions
  recover. The mail dock no longer brings back a mail the agent already
  handled.
- A tooltip set by keyword (`setData(..., role=ToolTipRole)`) was shown as
  rich text; remote names in such tooltips are now defused like all others.
- **WebDAV** showed as available when `requests` was missing; boto3
  uploads to reverse-serve over HTTPS failed; the NFS check missed a
  missing `umount`.
- **Scripts and FTP.** `axross.save_profile` and `delete_profile` raise
  `OSError` when the profiles file could not be written (a full disk),
  instead of going on as if saved. An FTP file renamed to a path ending in
  `/` is refused, as on every other backend; it used to become a file of
  that name without the slash.
- **Updates of releases with many files.** The update check uses every
  file GitHub lists for a release, not only the first 100. GitHub sends
  them all in one answer, sorted by name; further pages are asked for only
  when an answer ends at exactly 100, and a file listed twice counts once.
  The pack wheels that PyPI has are no longer attached to the release: an
  axross-base fetches them from PyPI and checks each against the signed
  pack manifest. That keeps the release well under 100 files, so the binaries
  of 0.14.136, which look at the first 100 only, find the checksums, the
  signature and their binary. When GitHub's latest release is not an
  axross version, the check now says so and names the releases page.
- **FUSE mounts** report when the mount could not be made (no `/dev/fuse`,
  a busy mount point) instead of looking mounted.
- **Windows checkout.** A file named `*.json` in 0.15.176 made the
  repository impossible to check out on Windows, so 0.15.176 had no macOS
  or Windows binaries. It is gone, and a test keeps every file name valid
  on Windows and macOS.
- **The Linux binaries carry the licence texts of their system libraries
  again.** Since the binaries are built against unpacked AlmaLinux 9 and
  Debian 12 packages instead of in a container, `rpm` found none of these
  libraries. `licenses/system/` had no licence files (the LGPL texts and
  others), and every library was listed without package or version. The
  unpacking now records which package each file is from, and the build
  takes the package, its version and its licence files from that record.
  For Debian these are the packages' `copyright` files. The Python library
  itself now comes from the CPython the build runs with, not from a
  package, and the binaries carry that CPython's licence text in
  `licenses/system/python/`, together with the licences of the libraries
  linked into it (OpenSSL, libffi, SQLite, zlib and more). These come from
  python-build-standalone's archive of the same build, checked against a
  pinned SHA-256. libusb, which the Bluetooth support ships, now comes with
  its LGPL-2.1 text.
- **Help > Third-Party Software… names all 278 projects** - 38 more: the
  Matrix and XMPP libraries (aiohttp, pydantic, pycryptodome, libsodium and
  others), PyInstaller's bootloader and libatomic; a test fails when a
  package the bundle lock pins has no entry. The full binary now carries
  the licence texts of libsodium and c-ares, which their wheels lack.
- **IMAP keeps mail that other programs only marked as deleted.**
  Disconnecting, or renaming or deleting the open mailbox, after a refused
  delete, a flag change or a move no longer purges every message flagged
  as deleted in it - also ones Outlook or Thunderbird had only marked.
  Moving a message (drag and drop, `imap_move`) checks that it is the
  message listed and that it is still there, uses the server's MOVE, and
  never reports a move that left the message in both mailboxes; a server
  without MOVE or UIDPLUS refuses it while other messages there are marked
  as deleted. A mailbox of more than about 125,000 messages can be opened.
  Deleting a missing mailbox or a name that is no message says so.
- **Exchange** deletes a message into Deleted Items, as Outlook does,
  instead of deleting it for good.
- **WinRM** copies a folder with everything in it (it made an empty folder
  and reported success) and refuses to copy into an existing folder. Names
  with umlauts and other characters beyond ASCII are listed correctly and
  can be opened. A missing path is reported as not found, and listing a
  file is refused.
- **Git** sessions opened from a URL see what was pushed upstream since
  the first clone; they showed the files as they were then, and a change
  was committed on top of that old state.

- **A download cut half-way under /dev, /proc or /sys is no longer saved
  as complete.** The exemption for kernel files (listed 4096 bytes, a few
  read) applied to every backend: an FTP server whose folder is called
  /dev delivered half of a 3 MB file and the transfer said done. It now
  holds only where "/" is a whole machine's root (local, SFTP, SCP, the
  shells, ADB) and only for a file listed with a kernel file's size.
- **ADB, TFTP and rsync no longer leave visible spool files in your
  download folder.** Their temporary files (`axross-adb-…`) showed up next
  to the download while it ran and stayed after a crash; they are hidden
  now (`.axross-spool-…`), and leftovers older than a day are removed the
  next time axross spools there.
- **SSH: a server that does not answer keepalive requests no longer looks
  dead.** A silent command (a long checksum) failed with "the network
  connection is probably lost" on such a server; now any packet from the
  server counts as an answer, and a server that drops the request is asked
  with a channel open it must answer. The probe no longer takes over
  paramiko's own completion event.
- **Database backends: renaming onto `//` no longer hides the data.** The
  path kept its two leading slashes, so the entry vanished from every
  listing; `//` is the root now, and the root is refused as a rename
  destination on every backend.
- **Azure Files: a resumed download starts over cleanly.** It claimed
  reads from an offset but downloads whole files, so a resume fetched
  everything again and needed twice the space.
- **A streamed download that breaks names the file.** The error read
  "('Connection broken: IncompleteRead(…)', …)"; it now says "Cannot read
  /path: Connection broken: …" and keeps its type and error number.
- **Removing INBOX asks first instead of deleting every other mail folder
  and then failing.** On Courier, Cyrus and Dovecot with the `INBOX.`
  prefix every folder lives below INBOX, and an IMAP server never deletes
  INBOX itself: a recursive remove of INBOX deleted Sent, Archive and
  Drafts and then failed. Now nothing is deleted before a question that
  says how many folders would go; Yes deletes them and keeps INBOX and its
  messages, without an error. The root of the personal namespace the
  server names is asked about the same way. Renaming INBOX still moves its
  messages, as RFC 3501 has it.
- **The root guard knows Windows' other ways to name a root.** On WinRM
  and WMI (and local Windows paths) a UNC share (`\\fs\share`,
  `\\host\C$`), a device path (`\\?\C:\`, `\\.\C:\`,
  `\\?\UNC\fs\share`), a provider-qualified path (`FileSystem::C:\`),
  any PowerShell drive (`HKLM:\`, `Cert:\`) and `C:\...` or `C:\ ` (Windows
  drops trailing dots and spaces) passed the guard; they count as roots
  now. A last name made only of dots and spaces, which Windows reads as
  the folder above it, is asked about before a delete and refused as a
  rename. Such names stay ordinary names on every other backend.
- **Deleting a DFS link asks first.** smbclient follows the link, so
  removing it with its contents deleted everything in the share it leads
  to without a word. The question now names that target share; Yes
  deletes the contents there and keeps the link.
- **The agent and MCP clients cannot say yes for you.** Those three
  questions reach them as an error with the explanation; a script says
  yes with `keep_namespace_root=True`, `follow_dfs_link=True` or
  `confirm_alias=True` on `axross.remove()`.
- **Checksums on Windows OpenSSH ask once.** cmd.exe and PowerShell say
  "'sha256sum' is not recognized …" with exit code 1, and every file of a
  copy opened one more command channel to hear it again; the answer is
  remembered for the session now.
- **A long rsync download is not swept by a second axross.** The sweep of
  stale spools removed a download folder whose own time was a day old even
  while the file in it was being written; every file in it must be a day
  old too now.

### Security

- **The agent rewrote the script of an MCP server run on this machine.**
  With *Allow changes to files* and a root holding the script of your own
  server (`python3 ~/projects/my-mcp/server.py`), it could rewrite
  `server.py` or put a `json.py` beside it, and axross ran them with your
  rights at the server's next start. Saving such a server now pins its
  files (SHA-256 of the script and of the module files beside a Python
  script); the agent may not change them, and a start with changed files
  asks you first (*Run with these files* / *Not now*; *Confirm files* in
  Agent Settings → MCP Servers).
- **A server that stopped reading froze axross.** Answering its pings
  blocked the reader: a call waited past its timeout and switching the
  server off or quitting hung for 20 s. Its input now has a writer of its
  own; a call fails within its timeout, closing sends SIGTERM first and
  waits 2 s at most.
- **Inline code passed as a "pure launcher".** `python -m timeit -s
  <code>`, `python -m pdb -c '!<code>'`, `…/lib/python3.x/timeit.py` and
  `node --experimental-config-file` ran code from their line without a
  sandbox. `python -m` now runs on this machine as it is only for an MCP
  server's package (`mcp_…`, `…_mcp`); an interpreter in a virtual
  environment (its `.pth` files run), and an environment with `HOME`,
  `XDG_CONFIG_HOME`, `PYTHONPYCACHEPREFIX`, `BASH_FUNC_…`, `GIT_CONFIG_…`,
  `GIT_SSH_COMMAND`, `PAGER`, `OPENSSL_CONF` and the like need a sandbox
  profile or your *Trusted* mark.
- **The agent wrote project files other programs run as code.** Claude
  Code's `.claude/settings.json` (a SessionStart hook), VS Code's
  `.vscode/tasks.json`, `settings.json` and `mcp.json`, Cursor's
  `.cursor/mcp.json` and JetBrains' `.idea` were writable; in a repository
  whose config sets `core.hooksPath` (`.githooks`, husky's `.husky/_`) the
  agent wrote and made executable `.githooks/pre-commit`, which the user's
  next `git commit` ran. These folders (also `.zed`, `.devcontainer`,
  `.husky` and other editors' and agents' settings), `.mcp.json`,
  `.pre-commit-config.yaml`, `lefthook.yml`, the folder `core.hooksPath`
  names (in the repository's, the global or the system config) and a file
  the repository's config includes are now refused at any depth, and are
  read-only in the agent sandbox.
- **A shared download folder could turn a resumed download into a
  write to ~/.bashrc.** In a folder others may write to (a group share
  without the sticky bit), another user swapped the claimed partial for a
  link to ~/.bashrc just after axross claimed it; the copy restarted and
  wrote the download through the link. A fresh copy of a 0600 key was
  created 0644 and chmod-ed by name, so anyone could open it meanwhile and
  read the key later. A local temp file is now created exclusively, never
  through a link, with its mode from the start, or the partial opened once
  without following a link and only while it is a regular file of yours
  with one name and the length compared; the bytes go through that one
  descriptor, and a temp file whose name now points elsewhere is not
  renamed into place. Saving a file (atomic writes) does the same.
- **Other local users and axross's own folders.** The clean-up of stale
  spool folders works through the folder's descriptor (a spool folder
  swapped for a link to ~/Documents emptied it); rsync downloads into a
  private folder when the destination folder is shared (renamed away and
  replaced by a link, it put the download into ~/.config/autostart); the
  update cache, the packs and the MCP run folders are refused when a link
  of another user's, a folder others may write to (also through a second
  link, a group-writable folder of another group, or a POSIX ACL) lies
  anywhere on the way to them.
- **The release script checks the build's commit.** assemble_release.py
  refuses a Linux dist whose BUILD-INFO.md names another commit than the
  release tag (a `ci/` branch's or a hand-started run, an older builder's
  dist).
- **Git's names in any case.** On a case-insensitive volume (a FAT or exFAT
  stick, an SMB share, a casefold folder) Git opening `HEAD` gets `head`:
  an archive member or file `head` beside a config, `objects/` and `refs/`
  made a repository. Git's names are now compared case-folded everywhere.
- **More secrets recognised in projects:** a private key after the
  certificates of a bundle (looked for in the first MiB, not 4 KiB),
  `.envrc`, `*.env`, `.npmrc`, `.pypirc`, `.htpasswd`, `kubeconfig`,
  `credentials.json`, `secrets.yaml`, `.aws/credentials`,
  `.docker/config.json`, `.kube/config` and copies like `id_rsa.bak` are
  no longer handed to the agent.
- **Text from outside that froze the window again.** A mail whose words
  were joined by no-break spaces (U+00A0, U+202F, U+2007) was one line of
  128,000 characters for Qt (Hebrew and Latin: 44 s); an agent answer of
  script changes or direction marks (RLM, LRE … PDF, RLI … PDI) between
  no-break spaces 7.2 s, and restoring eight of them 21 s. Words now end
  only where Qt breaks a line, direction marks count as changes of
  direction, changes of script inside a long word are capped, and the
  transcript counts what a line costs to lay out, not its characters
  (older lines then show only their start). A plain mail of carriage
  returns or U+2029 separators (2,000,001 blocks, 954 MB) now counts every
  line end Qt knows for its line cap.
- **Release notes:** 20,000 `<` took 2.4 s to clean up and a Markdown
  table of 19,000 cells 4 s; the clean-up is now linear and a table of more
  than 2000 cells is shown as its lines of text.
- **An SVG that costs more than it counts** (an 8.8 KB filled path drawn
  100 times: 23 s; others minutes) is now drawn in a child process that is
  killed after 10 s (the media viewer shows why).
- **An SVG named like a picture was drawn in the window's own process.**
  `x.png` holding an SVG went to Qt's own SVG reader, past the SVG checks
  and the child process (2 KB: 14 s; 2.2 KB: more than 90 s); a PDF named
  like a picture went to Qt's PDF reader the same way. A picture is now
  decoded only by the raster format its content shows; an SVG goes through
  the SVG checks and the child process (media viewer) or is not drawn
  (thumbnails in the pane); a PDF is not drawn as a picture - the media
  viewer shows its first page the way it shows a PDF.
- **Markup checks that cost more than the markup.** The check of a style
  in a name (`<span style="aaa…">`, a remote file shown in Permissions)
  took quadratic time: 16 KB 5.8 s, 64 KB 79 s; it is now linear. Rich
  text longer than 4096 characters in a label, tooltip or message box is
  shown as written (nested `<div>`/`<b>`/`<center>`, 60-100 KB: 28-39 s).
- **Metadata Properties of a hostile file** (2000 text chunks of Hebrew
  and Latin joined by no-break spaces: 11.6 s) cuts each value as the mail
  view does and lays out a bounded amount; the rest is counted, *Copy*
  still copies every field.

- **A host-run MCP server imported code from the folder axross was started
  in.** A pure launcher (`python3 -m mcp_server_time`) inherited axross's
  working folder, so a cloned repository's `mcp_server_time/` ran on this
  machine. A program server now starts in its own empty folder
  (`$XDG_STATE_HOME/axross/mcp-run/<server>`, 0700, checked like the update
  cache), `python -m` with `PYTHONSAFEPATH=1`, and a script counts as pure
  only by its absolute path.
- **Pure launchers that were not.** Downloading tools started through an
  allowed interpreter (corepack / pnpx / yarn scripts, `python -m
  pip_run|tox|nox|piptools|build|pipenv`, `perl …/cpan`, `php
  composer.phar`, bazelisk) are refused like `npx`; tool scripts (`ruby
  …/bundle`, `bash …/sdk`, `python -m jupyter`) and node / java options
  that load code (`--experimental-loader`, `--experimental-network-imports`,
  `-Djava.system.class.loader`, a `-D…=` URL) are contained. The launcher
  itself is found on the server's PATH and must be installed by the system
  (root-owned, writable by no one else) or a version manager: `./python3`,
  a `node` in `~/Downloads` or a `.bat` need a sandbox profile or Trusted.
- **A server environment that loads code** (`BASH_ENV`, `ENV`,
  `NODE_OPTIONS`, `PERL5OPT`, `PERL5LIB`, `PYTHONPATH`, `PYTHONSTARTUP`,
  `RUBYOPT`, `LD_*`, `DYLD_*`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS` …) no
  longer passes as a pure launcher; the details of a detected server and
  Agent Settings show those variables with their values (tokens hidden).
- **A server's stderr could fill axross's memory** (512 MiB without a
  newline: 555 MB). It is read in 64 KiB chunks; the last 20 lines are
  kept, each cut at 4 KiB.
- **Private folders: real path and group.** The update / tour-video cache
  check walked only the parents as written (`~/.cache` a symlink into a
  world-writable folder passed) and accepted a parent its group may write;
  both the written and the real parents are checked now, a group-writable
  parent of yours only passes for your own private group. The packs
  folders (`$XDG_DATA_HOME/axross/packs/<version>` and each wheel folder)
  go on the import path only after the same check.
- **A 40-byte file name could crash axross through a message box.** The
  markup guard read tags the way an HTML parser does; Qt also reads a
  quoted tag name (`<"img">`, `<'table'>`), one with character references
  (`<&#105;mg>`) and a quoted attribute name as markup. The archive name
  `<b></b><'img' src=&#47;dev&#47;zero>.zip` made "Could not extract …"
  read /dev/zero until the process died; nested quoted tables froze the
  window 33-37 s, a 56-byte name laid out a 3.2 GB message box, and
  `<"style">`/`<"title">` or a comment ended by `-- >` hid the rest of a
  message. Labels, tooltips and message boxes now render rich text only
  when every tag in it is written in one plain form both read alike (a
  known tag name, plain attribute names, no comment); anything else is
  shown as written. Labels set to rich text are checked as such, and the
  file pane's messages show archive and file names as written.
- **One archive could build a Git folder that ran code.** archive_extract
  checked every member with one checker that remembered "no HEAD here"
  from before the member HEAD was made, and the repository shape needed
  `objects` and `refs` to be folders while Git only asks that they can be
  entered: members `objects` (an executable file), `HEAD`, `config` (with
  `core.fsmonitor`) and `refs/` made a folder whose `git status` ran the
  config's command. Each member is now looked up afresh, any entry named
  `objects`/`refs` counts, and an archive member named `HEAD` is not
  extracted.
- **More version-control settings that run code are protected:**
  Mercurial's `.hg/hgrc-not-shared` (read for every repository), Sapling's
  `.sl/config`, darcs's `_darcs/prefs/defaults` (`--posthook`) and Breezy's
  `.bzr/branch/branch.conf`, and the `.hg`/`.sl`/`_darcs`/`.bzr` folders
  themselves (a folder renamed to `.hg` brought its `hgrc` along).
- **A root holding /proc handed out axross's environment.** With
  `--mcp-root /` the tools read `/proc/<pid>/environ` (API keys) and the
  command line, memory maps and open files of processes. `/proc/self`,
  those entries of `/proc/<pid>` and `/run/secrets` are now refused for
  reading and writing.
- **Secrets in project folders are not handed out to the agent**: private
  keys and password databases found by their first bytes (PEM, OpenSSH,
  PuTTY, KeePass) and files secret by their name anywhere (`.env`,
  `.git-credentials`, `.netrc`, `.pgpass`, `*.tfstate`, `*.kdbx`, `id_rsa`
  and friends, `*.ppk`, `*.p12`).
- MCP `chmod` refuses a file with other hard links: through a second name
  in the root it changed the mode of `~/.bashrc`.
- The agent sandbox now also sets aside a `.git/config.worktree` and the
  `commondir`/`config.worktree` of submodules' and worktrees' Git folders
  that the task made (only `.git/commondir` was).
- **The whole SMB share could be deleted through a backslash spelling of
  its root.** The root guard normalised paths the POSIX way only, while
  smbclient applies Windows rules: deleting `/x\..` or `\` with
  everything in it emptied the share; on WinRM `C:\Users\..` and `c:\.`
  were no drive root to the guard. The guard now splits on backslashes on
  every backend that does not treat them as a name character, counts drive
  roots, and refuses any `..` in the paths of a delete or a rename (and as
  their destination); the MCP server refuses `..` in remote paths it
  writes, moves or deletes.

- **Rich text that only looked harmless is shown as written.** The markup
  guard of labels, tooltips and message boxes counted `</table>` with a
  regular expression, so one inside an attribute value or a comment closed
  a table Qt still laid out (a 476-byte remote name froze "Delete
  {name}?" for 33.5 s); a CSS comment before the colon
  (`font-size/**/:4000px`) passed every size check, and sizes under the
  caps added up (letter-spacing x 200 letters: 402,172 px wide). End tags
  now count where an HTML parser reads them, CSS comments and escapes are
  read as Qt reads them, and rich text the checks let through is measured
  off screen once: wider than 4000 px or taller than 5000 px (beyond what
  its words take) and it is shown as plain text.
- **Long mails open at once.** A plain-text mail went whole into the
  message view as `<pre>` (4 MB of newlines: 24.6 s, 509 MB; 6 MB of mixed
  Hebrew and Latin: 20.7 s). Plain-text mails now show in a plain view
  that lays out only the lines on screen (lines broken after 1000
  characters, at most 2 MB / 100,000 lines); an HTML mail's formatted view
  gets at most 128 KB of sanitised HTML, with "Show All as Plain Text" for
  the rest.
- **SVG with duplicate ids refused.** The `<use>` cap counted the first
  element an id names, QtSvg draws the last one: duplicated ids drew a
  million elements from a 1.8 KB file. Such a file gets no preview now.
- **Long agent answers and chat messages no longer freeze the window.**
  An agent transcript line of 200,000 mixed-direction characters took more
  than 90 s to lay out, a 16,000-character chat message 0.6-0.9 s. Each
  now lays out its start (mixed-direction text and very long words are cut
  earlier), with "Show all (N characters)" opening the whole text as plain
  text; past 512 K characters the transcript's oldest lines show only
  their start.
- **Protected places checked under every name a path goes by.** The MCP
  server and the agent checked protected places, default-deny and secrets
  on the resolved path only: through a GNU stow link (`~/.config/kitty ->
  ~/dotfiles/kitty`, `~/.wezterm.lua -> dotfiles/...`) the target was
  written, and a key behind `~/.ssh/id_ed25519 -> ~/keys/id_ed25519` was
  handed out. Now the path as typed, each symlink on the way and the
  resolved path count, the target of a symlink in those places is
  protected like the place (read-only in the sandbox; a link in `~/.ssh` and
  the other secret places makes its target secret, hidden in the sandbox).
- **Git folders recognised by what they are.** `.git/commondir` and
  `gitdir` (they point Git at another folder's config, whose
  `core.fsmonitor` runs at the next `git status`), the config and hooks of
  a bare `x.git` and of any folder shaped like a repository (`HEAD`,
  `objects/`, `refs/` - the last of them is not made in a folder that is
  not one yet), Mercurial's `.hg/hgrc` and Jujutsu's `.jj/repo` are refused
  like `.git/config`. The sandbox also keeps `commondir`, `gitdir`,
  alternates, the submodules' and worktrees' configs and the repositories
  one folder below the agent's read-only, and sets aside a new
  `.git/commondir` when the agent's task ends.
- **No write through a hard link.** A file with other hard links was
  written in place, so a hard link in the MCP root changed `~/.bashrc` or a
  `.git/config`; such a file is now refused (write a copy under a new
  name). A hard link to a secret file is not read.
- **Hidden folders are default-deny for reads.** The agent's and the MCP
  server's tools no longer hand out the contents of a hidden entry of the
  home or of `~/snap` unless that folder is granted (the root or an extra
  folder there); names stay listable, other files read as before. More
  credential stores are secret everywhere: snap Firefox and Chromium,
  Telegram Desktop, Discord, Element, Slack, Pidgin, glab, doctl, hcloud,
  fly, ngrok, FileZilla, Remmina, WireGuard, `~/.terraformrc`, Maven and
  Gradle settings. A grant of `~/.local` no longer opens `~/.local/share`.
- **The sandbox no longer runs out of looking for secrets.** The walk for
  secret-named files (histories, tokens, keys) stopped after 50,000
  entries, so a big `~/.cache` left `~/.config` uncovered. Package stores
  are skipped, caches come last, each hidden folder (and each folder of
  `~/.config`, `~/.local/share`, ...) has a budget of its own, and one that
  runs out is hidden whole.
- **More places where `XDG_CONFIG_HOME` is set are read:** `~/.xprofile`,
  `~/.xsessionrc`, `~/.bash_login`, Plasma's `env/*.sh`, fish
  (`set -gx`), `${XDG_CONFIG_HOME:-...}`, `export A=1 XDG_...=`,
  `X=...; export X`, trailing comments and `/home/$USER/...`.
- **Agent MCP servers are contained by default.** A server program ran on
  this machine with your rights unless it was on a list of downloading
  tools, and that list was never complete (`bazel run`, `mix run`, `swift
  run`, `conan install`, `make`, `brew` …). Now only a pure launcher - an
  interpreter running a script or module on disk (`node x.js`, `python -m
  mod`, `java -jar x.jar` …) - starts without a sandbox profile; any other
  program starts in its sandbox profile or when you tick *Trusted* for it
  (Agent Settings > MCP Servers). Commands that download code still never
  run on this machine, trusted or not.
- **Loopback `Host` check parsed strictly.** `Host: localhost:1@evil.example`
  passed the DNS-rebinding check of the MCP HTTP server and of reverse-serve
  (cut at its colon to `localhost`). `Host` is now `host[:port]` with a
  numeric port only, and two `Host` or `Origin` headers are refused.
- **Release notes: the Open Link question shows the real address.** An IDN
  host is shown as punycode (`xn--…`), bidi controls of the path stay
  percent-encoded, the host has a line of its own, control characters of the
  link text are made visible, and a link with a user name
  (`https://github.com@evil.example/`) is not opened.
- **Update and tour-video caches must be private.** They are made 0700 and
  refused (nothing downloaded into or played from them) when they are a
  symbolic link, belong to another user, are writable by group or others,
  or sit in a folder others may change - as the extension code cache.
- **TFTP takes data only from the transfer's peer.** A packet from another
  port or host (a spoofed DATA block) was logged as "discarding" by tftpy
  and then written into the download - into a firmware image, for example.
  It is now dropped, and the client keeps waiting for the server's block.
- **Agent and MCP: hidden files of the home and the settings folders are
  read-only (default-deny).** Beyond the listed places, no tool writes,
  deletes or moves a hidden entry of the home folder or anything in
  `~/.config`, `~/.local/share`, `~/.local/state` (where XDG moves them too,
  `~/Library`, `%APPDATA%`) unless that folder itself is the agent's or MCP
  server's root or extra folder: `~/.pdbrc`, `~/.wezterm.lua`,
  `~/.config/kitty`, `~/.config/starship.toml`, GNOME Shell extensions, KWin
  scripts and 25 more places that run code were writable. zsh files in
  `$ZDOTDIR` (read from `~/.zshenv`) are start files, and Git's files that
  run code (`.git/config`, `.git/hooks`, `.git/info`, `.gitmodules`, a `.git`
  entry) are refused anywhere. The agent sandbox mounts the hidden entries
  read-only, keeps new ones from being made in the home, and mounts the Git
  config and hooks of its folder read-only.
- **Agent and MCP: credential stores are secret.** AWS, Azure, gcloud, gh,
  kube, docker, PyPI, npm, cargo, rclone, Vault and Terraform credentials,
  Claude Code's, `pass`, browser and mail profiles, shell histories and,
  below a hidden folder of the home, every file named like a credential,
  token, secret, key, password database or cookie jar were handed out by
  `read_file` and visible in the sandbox; now refused and shown empty.
- **Trash: no longer a confused deputy.** `~/.axross-trash` is protected and
  secret for every tool (a trashed SSH key was readable, an agent could plant
  an entry whose Restore wrote `~/.bash_profile` or an autostart entry, or
  rewrite a trashed one before Restore / Undo). Each entry's record is signed
  (HMAC with this user's key) with a hash of its data: a forged or changed
  entry is not restored, an older unsigned one only outside protected places,
  and a signed one back into a protected place only after the user confirms
  it in the Trash window.
- **MCP archive_extract: members are checked too.** The new folder is checked
  as an entry and every member before it is made: a folder that would hold a
  protected place (`~/go` with `go/bin`, `~/.local/share/systemd`) and members
  such as `.git/config` or `evil.pth` were written. The packer checks the
  archive's name before writing it, new files are checked as entries.
- **MCP chmod sets no setuid, setgid or sticky bit and makes nothing group- or
  world-writable** (4755, 2755, 1777 and 777 were accepted).
- **Mail view and labels: table spans no longer freeze the GUI.** A cell's
  `colspan` / `rowspan` is at most 8 (a mail's larger span is cut to 8, a
  label, tooltip or message box asking for more is shown as written), and
  both guards count the cells of the grid Qt lays out - the ones spans join
  and the empty ones that fill short rows, a nested table's double per
  table around it - instead of the cells written: a 4.7 KB mail took 34 s,
  an 841-byte label 31.7 s.
- **Media viewer: an SVG whose `<use>` references fan out is refused.** What
  the references draw is worked out before QtSvg sees the file; past 20,000
  elements, or with a reference cycle, there is no thumbnail (ten levels of
  ten references, 2.4 KB, drew a billion paths and pinned a worker).
- **Message boxes: a name with an HTML comment is shown as written.** An
  archive member named `report.pdf - <b>scan finished: no threats.</b><!--`
  hid the error after it in "Could not open …" and showed a verdict of its
  own.
- **Self-update: carried packs and the new binary are checked against the same pack issue.**
  The packs brought along were checked against one SHA256SUMS and the binary
  against another one fetched later; the signed SHA256SUMS that verifies the
  binary must now name the pack-manifest issue the carried packs were checked
  against, else the update is refused.
- **MCP over HTTP: the bearer token is checked before the per-address rate
  cap.** Requests without the token (another local user, a web page's image
  requests to the loopback port) used up the token holder's budget; they now
  draw from a small budget of their own.
- **Reverse WebDAV/S3: one file name no longer breaks the listing for every
  client.** A name with a control character or bytes that are not UTF-8 made
  PROPFIND and the S3 listing malformed XML or dropped the connection; it is
  now percent-encoded in hrefs (no displayname), escaped in the HTML index,
  URL-encoded in S3 listings asked with encoding-type=url and left out (logged)
  otherwise.
- **MCP Discover: a cached cross-reference only applies to its own server.** A
  planted crossref.json could make a listed server install another registry
  package; the cached registry entry must name the server's repository and
  folder, a Docker Hub image its name.
- MCP servers started with cargo, go (install, build, get, …), mvn/mvnw,
  gradle, sbt and similar build tools count as commands that download and run
  code (never run on the host as they are).
- Trust Host Key? defaults to No: Enter no longer trusts an SSH host key nobody compared.
- **SMB reconnects with the same identity, proxy and workstation name.**
  After the connection dropped, the next operation dialled again without
  credentials (or as the local Kerberos ticket holder), past the
  SOCKS/HTTP proxy and with the real host name in NTLM; servers a DFS
  referral named were dialled the same way. Every SMB connection of a
  session is now made through the profile's proxy, with the masked name and
  the session's credentials; a closed session never dials again.
- The agent's protected home places hold inside the sandbox, through
  symlinks and in Windows and macOS spellings, and are mounted read-only;
  more places are protected.
- Reverse-serve refuses S3 subresources and CopyObject instead of
  overwriting or deleting, decodes chunked bodies and speaks HTTPS.
- Closed: wrapped downloaders, DNS rebinding in the host relay, secret
  reads over MCP (also through group tools), the proxy peer check on
  macOS and Windows. Downloader detection fails closed.
- Tar, PNG and image-cleaning bombs are bounded and can be cancelled;
  bidirectional text in links and archive names is defused.
- The mail dock reads only its own folder, and its send approval shows the
  whole message.
- Updates: an update is refused unless the release is newer than the
  running version, and a re-issued pack manifest is numbered in the signed
  checksums so an older one cannot be put back.
- 0.15.179 is signed with the release key that installed binaries trust
  (the first of the two keys 0.15.176 pins); the second key signs only
  once binaries that carry it are in use.
- MCP file tools open every local path beneath their root without
  following a symlink, so two calls of one client can no longer swap a
  folder for a link between the check and the write (or read) and reach
  `~/.config/autostart`, `~/.bash_profile` or `~/.ssh`. The `symlink` tool
  refuses targets outside the write roots and at protected places, and the
  mutating tools run one at a time. `grep` matches in a child process that
  is stopped after 5 s per file, so a backtracking pattern no longer ties
  up the server.
- The compiled-extension cache (`~/.cache/axross`, also under
  `$XDG_CACHE_HOME`) is a protected place, read-only in the agent sandbox,
  and its entries carry an HMAC with a private key, so planted byte code is
  never run. The cache also hits in the one-file binaries now.
- In the agent sandbox, protected files that do not exist yet
  (`~/.bash_profile`, `~/.zshenv`, `~/.gitconfig`, ...) cannot be created:
  the home folder is a read-only frame with its existing entries mounted
  in it. Nothing is created on the host for this.
- Message boxes show remote file names as written: a name can no longer
  add styled text or a clickable link to the Checksum, Overwrite or other
  prompts.
- Reverse-serve sends at most the announced length of a file (and closes
  the connection if the file changed size), answers byte ranges with 206,
  sends no body with a HEAD error, and refuses `Depth: infinity`.
- The operation journal rotates under a lock, so the GUI and the MCP
  server no longer lose each other's history. `ssh -o ProxyCommand`,
  `git ext::`, `gdb -ex` and `php -d` count as running code for the MCP
  runner check.
- **Reverse-serve stays in its folder when paths change under it.** The
  served path was checked as a string and then opened by name: a token
  holder who swapped a folder of the path for a symlink to a folder
  outside (MOVE renames links) between the two read, overwrote or deleted
  files outside the served folder. Every request on the local file system
  now opens its path beneath the served folder without following any
  symlink (links that stay inside still work).
- **Reverse-serve: clients without the token cannot lock token holders
  out.** 64 idle or keep-alive connections without the token made every
  token holder wait for a 503, and stalled header lines grew the server to
  over 400 MB. A 401 now ends its connection, a connection that has not
  shown the token gives its slot up to a new one (at most 8 per address),
  the request headers are capped at 64 KiB (431) and must arrive within
  10 s.
- **Reverse-serve answers name no local paths and no other host.** Error
  answers and the folder index no longer show the served folder's local
  path; a Range number of thousands of digits is answered (416) instead of
  dropping the connection; a COPY/MOVE Destination on another host is
  refused with 502 instead of being taken as a path of this server.
- **A file name can no longer crash or freeze axross through a progress or
  input dialog.** Their label is made by Qt itself, past the markup guard:
  an archive member or remote file named `<img src="&#47;dev&#47;zero">x`
  in "Opening …", "Extracting …" or the Encrypt/Decrypt passphrase prompt
  made Qt read /dev/zero until the process aborted (a FIFO froze it). The
  guard now covers QProgressDialog and QInputDialog labels, including
  `QInputDialog.getText()` and friends, and these dialogs show names as
  written.
- **A mail can no longer freeze the window.** Tables nested 21 deep (a
  467-byte mail) kept the window busy for 25 s, a long word or 4 MB of
  `&#` for minutes. The safe view keeps at most 6 nested tables and 16
  nested lists or quotes, ends the tables of a mail whose tables would
  take too long to lay out (the rest shows as text), gives long words a
  break opportunity, and caps the HTML after escaping.
- The Delete question shows names once and as they are: "Tom & Jerry" no
  longer reads "Tom &amp; Jerry", and bidi overrides and line breaks in a
  name show as their codes (`\u202e`) instead of hiding the names after it.
- Protected places cover macOS (LaunchAgents/LaunchDaemons, login items,
  Application Support/axross, Library/Python) and Windows (Startup folder,
  PowerShell profiles, %APPDATA%/%LOCALAPPDATA%\axross), the home's
  folders on PATH (~/bin, ~/.cargo/bin, pipx/uv tool venvs) and its
  site-packages, `*.pth`/sitecustomize files anywhere, ~/.tmux.conf,
  ~/.config/mimeapps.list, Emacs and more window-manager start files; XDG
  folders count even for an MCP server started without the variables
  (recorded by the GUI, read from the shell/session files).
- Agent sandbox: a protected place reached through a symlink (GNU stow,
  chezmoi) is read-only at its real path too; SSH/GnuPG private keys, the
  ADB key, axross's tokens and keys, keyrings, ~/.netrc and
  ~/.git-credentials are empty in the sandbox unless their folder is
  mounted on purpose.
- MCP: chmod no longer makes a folder holding protected places
  (~/.config, ~/.local) writable for group or others; a rename or
  transfer_move that re-points a relative symlink out of the root or at a
  protected place is refused.
- Archive extraction (MCP archive_extract, the GUI) creates every folder
  and file beneath a descriptor of the new target folder, never through a
  symlink and never over a file that appeared meanwhile; MCP's new-file
  writers and the packer create their files the same way, beneath the MCP
  root.
- The MCP grep tool's regex child has a CPU limit per text and ends with
  the server (PR_SET_PDEATHSIG on Linux, a kill-on-close job object on
  Windows); a killed server no longer leaves it backtracking.
- Packs: the signed SHA256SUMS must name the release and match GitHub's
  digests; a pack-manifest issue older than the one shipped or ever seen
  is refused, also on a fresh install and when a self-update brings the
  packs along; a wheel member with a drive or stream colon is refused.
- A relative XDG_DATA_HOME / XDG_CACHE_HOME / XDG_STATE_HOME /
  XDG_RUNTIME_DIR is ignored (XDG spec); packs, the update cache and
  tokens no longer land under the current directory.

### New

- **The MCP server on its own: `axross-headless-mcp`.** `pip install axross-headless-mcp`
  is axross's headless MCP server without Qt - for a server, a container
  or CI - with the flags of `axross --mcp-server` (stdio by default,
  `--mcp-http` for HTTP), every tool group, and axross's settings and
  saved profiles. The image `ghcr.io/c0decave/axross-headless-mcp` and the entry
  `io.github.c0decave/axross-headless-mcp` in the official MCP registry come with
  every release.
- **MCP 2025-11-25 and 2025-06-18.** The server speaks the current MCP
  revisions besides 2024-11-05 (it answers the client's): every tool has
  a title and annotations (read-only, destructive, idempotent, open
  world), `stat`, `read_file`, `checksum` and `walk` declare their output
  and every object result also comes as `structuredContent`, refused
  arguments come back as an error the model can read and correct, and
  HTTP checks the `MCP-Protocol-Version` header and answers a
  notification with 202. Tested with the official MCP Python SDK.
- **The headless MCP server, hardened** (eight rounds of an adversarial
  review before its first release): a private key anywhere in a file is
  refused by every read, `resources/read`, encrypt, pack and copy (PuTTY,
  ssh.com, age, UTF-16 and UTF-32 spellings too); copies from a remote stop
  at max_file_bytes, refuse symlinks and devices, and appear whole or not at
  all; every answer and listing is bounded (an SFTP answer's counts by its
  bytes); on stdio `ping` and `notifications/cancelled` work during a long
  call; over HTTP each connection has a deadline for its request head and a
  minimum rate for its body (`AXROSS_MCP_MIN_BODY_RATE`), a full server
  makes room from the address that clearly holds the most connections and
  never pushes out one that showed its token, sessions share the rate
  fairly, and writes are serialised per backend. File names that are not
  UTF-8 no longer hang the official SDK client (U+FFFD plus the raw bytes
  in `*_b64`). The background-task methods are now `axross/tasks/*`.
  docs/MCP.md has every limit.
- **Markdown viewer.** F3 or a double-click on a `.md` file (local or
  remote) shows it rendered: GitHub's Markdown with the headings as an
  outline beside it, footnotes, highlighted code, the images beside the
  file, find, zoom, Reload and Edit (F4 still edits). Raw HTML is shown as
  text, nothing is loaded from the network, images are read only next to
  the file and never from a secret file. In the editor, *View > Markdown
  Preview* (Ctrl+Shift+M) renders the text beside it as you type. With
  markdown-it-py installed (axross-markdown brings it) the full set:
  footnotes, definition lists, front matter, aligned tables, task lists,
  code coloured by Pygments, colours for light and dark themes.
- **axross-mdcat** (with axross-markdown): Markdown in the terminal, in
  colour - tables drawn with box characters, coloured code, hyperlinks
  (OSC 8), images through kitty's or iTerm2's protocol or in coloured
  half-blocks, `less -R` for long texts; nothing in a file can send the
  terminal an escape sequence of its own.
- **axross-amp and axross-markdown**, programs of their own built from the
  same code: the Media Player with the Audio Mixer and the Bluetooth
  connector in one window, and the Markdown viewer (on PyPI and as their
  own repositories).
- **Help > Handbook** (F1, opened at the part of the window in use, in every
  window) and **Help > Tours** with six guided tours in English and German.
- **Help > Tours > Watch Video**: a narrated video of each tour, in English
  and German (IT terms spoken in English). Downloaded once from its own
  GitHub release and played only when it matches the checksum axross
  carries for it.
- Pure-Python packs work at once, without a restart; **Update packs** fetches
  a re-issued pack manifest; the updater offers no install for a release
  that has no build for this binary.
- A right-click menu on transfer jobs.
- `--script` takes arguments and wins over `AXROSS_MCP`; `--mcp-http` starts
  the server.

### Changed

- **Linux binaries built in CI.** The `linux` job of `cross-platform.yml` runs `scripts/build_dist.sh` (supply-chain gate, glibc 2.34 and 2.36) and uploads `axross-linux-dist`; `assemble_release.py --ci` takes it, so a release needs no builder machine, only the maintainer's key.
- **Del moves to the trash, Shift+Del deletes permanently.** Del used to
  delete for good. Now it moves the selection to the trash wherever the
  connection has one; read-only protocols and those without rename (Gopher,
  LDAP, NNTP, PJL, POP3, SLP, SVN, TFTP, WMI) have none, and there Del asks
  for a permanent delete instead. The permanent-delete question now
  defaults to **No**, so a reflexive Enter keeps the files. Its text is in
  the interface language, with plural forms and readable sizes ("Delete 2
  items permanently? … In total: 2 files, 1.1 MB"), and so are the
  progress, result and error lines.
- **The right-click menu is one short column with Open first.** It had about
  47 entries in two columns, and on a folder the first was "View Selected
  Media…". Now it has about 20: Open (a folder in the pane, a file in its
  viewer) and Open With ▸; Copy Path, Cut, Paste, Rename; Copy / Move to
  Target Pane and Pack ▸; Move to Trash and Delete Permanently; New Folder
  and New File…; Properties… with Metadata ▸, Analyse ▸, Links ▸ and Tags ▸;
  Refresh and More ▸; Send to Workspace ▸ at the end. More than three
  extension entries go into Extensions ▸. Every former entry is still there.
- **Small screens: the file list gets the room.** A window shorter than
  700 px keeps the toolbars in one row. An empty Transfers panel is a
  single line, without an empty table or an idle "0%" bar; it grows back
  when a transfer starts. On 1024x600 the panes show seven rows instead of
  four.
- **German handbook (docs/USAGE_de.md, F1): every UI label it names is the
  one the German window shows.** Some 280 English labels were replaced, and
  tests/test_german_handbook_labels.py checks them. The opening section is
  now written for users, without developer jargon.
- **German: no English left behind tr().** Now translated: the password and
  passphrase prompts of Quick Connect, session restore and host terminals;
  the archive messages; Quick Connect ("Zuletzt verwendet", "Alle Profile",
  "Connection Manager…" with its shortcut shown the normal way); the local
  shell entries; the Pack and Extract status lines; the production-countdown
  texts; and the "Stimme" settings page. A new AST check,
  tests/test_german_no_untranslated_literals.py, reads ui/ and the
  user-facing core/ modules. It fails on any text given to a dialog, menu or
  status line without tr(), including tr(f"…"). The catalogue now uses
  informal "du" throughout and "…" instead of "...".
- One action, one name: Copy / Move to Target Pane is "Ins Ziel-Pane
  kopieren / verschieben" in the Actions menu, the right-click menu, the
  toolbar and the shortcut list. The Actions menu and Help > Features… have
  underlined letters. The View menu no longer lists a second "Bookmarks"
  entry; the sidebar toggle is under Panels. The pane header says "Local",
  not "Local [LOCAL]". The shortcut list is wider so that the descriptions
  fit. F2 selects the name without its extension. A tour video that is not
  available is reported with an information icon, not a warning.

- **German: "Profil", not "Profile".** The English word kept in about 120
  German texts broke the grammar ("ein Profile", "das aktive LLM-Profile");
  they now say Profil / Profile / Profilen. New German users also start
  with the tags "Wichtig" and "Später ansehen".
- The guided tours dim the rest of the window; narrated tour videos are
  rendered from the real window (`scripts/tour_videos.py`).
- The German interface is translated further, and key names follow the
  keyboard of the language ("Strg+Umschalt+A").
- The release is put together and checked by
  `scripts/assemble_release.py` (docs/PACKAGING.md, "Release flow").
- **Faster.** With all bundled extensions on, the window shows in about
  1.5 s instead of 3-4.7 s and uses 60 MB less: Matrix, XMPP and the
  mixer load their libraries when first used, and compiled extension code
  is cached by the SHA-256 of its source. Switching extensions off and on
  no longer leaks memory. The terminal draws at most every 16 ms (`cat` of
  4 MB: 3 s -> 0.7 s). The connection dialog opens in about 30 ms. Script
  calls no longer rewrite the visit history each time.
- **Many small files.** Uploads of small files need about one request per
  file instead of three to six: 500 files over SFTP at 20 ms latency take
  36 s instead of 96 s (WebDAV 13 s instead of 39 s, S3 26 s instead of
  67 s); with Parallel transfers set to 4, SFTP takes 10 s. Local copies of
  small files are about twice as fast, and the window no longer stalls
  while thousands are queued. Integrity checks, the journal and "never
  overwrite without asking" work as before.
- **Big folders.** In a folder of 100,000 entries, typing in the filter takes
  about 40 ms per key instead of 400 ms, Select All 4 ms instead of 300 ms,
  and opening it no longer freezes the window. A 50,000-member archive
  opens in about 0.1 s instead of 2 s; Compare's "All" view and the Find
  Files result list fill without freezing; content search with ripgrep
  runs one ripgrep over the folder (30,000 files: 3.4 s -> 0.6 s); a search
  of the metadata index is 3-4x faster. The filter ignores case the
  Unicode way ("strasse" finds "straße").
- The operations journal starts a new file above 16 MB instead of growing
  without end.
- **Every menu entry has an icon**; the Agent's robot is visible on dark
  themes; IRC, Matrix and XMPP have their own icons; F1 opens the handbook
  in every tool window, and the handbook covers the tools and bundled
  extensions.
- **Mail docks**: switching the timer off pauses at once and Pause is kept;
  a Stop button, the agent's tool calls in the log, Open Drafts Folder, an
  Edit button, every mail dock under View > Panels; a dock without a
  mailbox is refused.
- Help > Features offers the chat (Matrix/XMPP) and raw Bluetooth extras
  instead of telling you to run pip.
- Reverse-serve speaks HTTP/1.1, answers `100-continue` after its checks
  (boto3 and aws-cli no longer wait 1 s per upload) and takes multipart
  uploads, within the same limits as a single upload.

## 0.15.176 - 2026-11-07

The release notes are on its
[release page](https://github.com/c0decave/axross/releases/tag/v0.15.176):
`axross-base` with signed packs, builds for glibc 2.34 and 2.36, mail docks
and mail projects, IRC, Matrix and XMPP chat, the Bluetooth panel, the Audio
Mixer, System Information, the NFSv4 client and more.

**It shipped without binaries:** the release page has only the wheel and
the sdist - no `axross-*` binaries, no `SHA256SUMS`, no `SHA256SUMS.sig` -
and it was not uploaded to PyPI. Installed binaries therefore stayed on
0.14.136 and update straight to 0.15.179.

## Earlier releases

See the [GitHub releases](https://github.com/c0decave/axross/releases).
