# axross 0.15.191 - release notes

The notes of the GitHub release of axross 0.15.191 (the asset
`RELEASE-NOTES-0.15.191.md`). `scripts/assemble_release.py --changelog`
takes the section below; the short entry is in [CHANGELOG.md](../../CHANGELOG.md).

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

**In short** (the update dialog shows the start of these notes):

- **Asks first**: no release check or companion check before you said so;
  *Help → Background Connections…* shows the log.
- **Virtual machines**: open the files or a shell of a running VM.
- **Fetch App and Analyse App**, **Watermark Spy**, video controls.
- **Bookmarks for documents**, *Start Notepad Here*, Spanish and Polish.

### Watermark Spy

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
### Linux distributions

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

### Editor and notepad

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

### Bookmarks

**Document bookmarks.** Besides folders and shells you can bookmark single
files (text, Markdown, PDF, office documents, e-books - any regular file),
in a **Documents** section of the sidebar, *Manage Bookmarks* and the
Bookmarks menu: from a file's right-click menu, *Bookmarks > Bookmark Selected
Files* (Ctrl+Shift+O), by drag and drop, or from the
editor, the Markdown viewer and the media viewer. A click opens the file as a
double-click does, local or over a connection profile; deleting the bookmark
never touches the file. Older axross versions keep them unchanged.
`axross.add_bookmark(..., kind="document")` adds one from a script.

### Viewers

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

### Virtual machines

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

### Fetch App and Analyse App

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
