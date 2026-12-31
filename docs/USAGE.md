# Using axross

This guide covers what you can do once axross is running. For
installation see [INSTALL.md](../INSTALL.md); the German manual is
[USAGE_de.md](USAGE_de.md).

Languages: **English** · [Deutsch](USAGE_de.md) · [Español](USAGE_es.md)

## At a glance

axross is a file manager for more than 30 protocols, in the style of Total
Commander: you work with servers, cloud storage and mailboxes (SFTP, SMB,
WebDAV, S3, IMAP, …) just as with the files on your computer - in the same
window, with the same keys.

- **As many panes as the window holds.** Split the window side by side or one
  above the other; every pane has its own connection - your computer on
  the left, a server on the right, a cloud bucket below. F5 copies from
  one pane to the other, F6 moves.
- **The same features on every connection.** The trash, safe saving (a
  file is never left half written), encrypted files, earlier versions of
  a file and the search for duplicate files work everywhere - also on
  servers that cannot do this themselves.
- **An AI program can help.** axross can run without a window as an MCP
  server; an LLM program such as Claude Desktop then reaches your
  connections through axross. At first it may only read - you allow
  writing explicitly with `--mcp-write` (see [MCP server](#mcp-server)).

## Handbook and tours

- **Help → Handbook** (**F1**) shows this guide inside axross, in the
  interface language (German and Spanish have their own; every other
  language gets the English one): the contents on the left, a find field
  above (Return finds the next match), links between its sections. It
  loads no image or other resource and shows raw HTML as text; links to
  the other documents open them on GitHub in the browser.
- **F1 opens the section of the area you are in**: a file pane opens
  *Multi-pane layout*, its address or filter field *Path bar*, the
  Transfers dock *Transfers*, the Agent dock *Agent dock*, the
  *Connection Manager* opens *Connections*, and in *Edit → Settings…* F1 opens the part
  about the page shown (*Logging*, *Updates*, the Agent's pages …; the
  rest *Settings*). Anywhere else F1 opens the contents. The keyboard
  shortcut list is **Ctrl+F1** (*Help → Keyboard Shortcuts*).
- **Help → Tours…** lists guided tours over the real window: *Getting
  started*, *Connect to a server*, *Copy and sync safely*, *Find and
  organize*, *Automate* and *Extensions and features*. A tour dims the
  window around the part it explains and frames it - that part stays
  usable - and a box beside it says *Step k of n* with **Back**, **Next**
  and **End Tour**; **Esc** ends the tour too. A step whose part is not in
  the window (a dock or extension switched off, a pane closed, a toolbar
  hidden) is skipped, and the next step says which were skipped; a closed
  Agent, Scripts or Console dock is opened for its step and closed again
  when the tour ends.
- **The first start** offers the *Getting started* tour once, as a notice
  in the status bar (*Take the Getting Started Tour*, *No Thanks*) - never
  a dialog. *Edit → Settings… → General → Tours* offers it again at the
  next start, or not at all (`offer_tour_at_start` in `settings.json`).

## Connections

The Connection Manager (Ctrl+Shift+N) is where you create profiles;
Quick Connect (Ctrl+N) opens a saved one. Each
profile selects a protocol and stores host / username / auth /
proxy / per-protocol options. Sensitive fields (passwords, OAuth
secrets, Azure connection strings) go to the OS keyring; profile
JSON itself never carries plaintext credentials. A right click on a
profile in Quick Connect (or on the profile list of the Connection
Manager) offers *Delete Connection Config…*: after a question the
profile goes, with its stored password. Saving a profile under a new
name moves its bookmarks, terminal bookmarks, Smart Folders and saved
panes to the new name. A profile renamed in one axross stays renamed when
another axross quits. A new profile cannot be named `local` - that is the
local shell's name in terminal bookmarks and saved layouts.

- **Where a connection opens.** While the target pane is unused - a local
  pane still at your home folder, not navigated, nothing selected, no
  filter typed - a new connection opens in its place; at the first start
  the server so gets the right half of the window instead of a third,
  narrow pane. The last local pane is never replaced: a second connection
  opens beside the first. Otherwise it opens in a new pane at the right.
  To always get a new pane, hold **Shift** when you click the connection
  (or *Connect*),
  tick *Open in a new pane* in the Connection Manager, or right-click a
  profile in Quick Connect and choose *Connect in New Pane*.

- **Clone a connection.** Right-click a profile in Quick Connect and
  choose *Clone Config…* (or *File → Clone Connection…*, also found as
  "Clone Connection" with Ctrl+K): the Connection Manager opens for a new
  profile with every setting of that one - host, user, port, key file,
  proxy, protocol options - named "*name* (copy)" and selected, so you
  type the new name straight away. No password or other saved secret is
  copied, and the original's is not even read: a copy usually goes to
  another host, where that password has no business. Type the copy's own
  (with *Save in keyring* it is kept for the copy), or keep using the
  original. *Save* or *Connect* creates the new profile - a name that is
  taken is refused, the original never changes; *Cancel* creates nothing.
  Trusted host keys stay per host and port.
- **Bookmarked connections.** In Quick Connect a profile that a bookmark
  opens - a folder bookmark or a shell bookmark (the *Shells* section) -
  shows the bookmark icon (with its security symbol in the corner) and
  "Bookmarked" at the right; its tooltip names the bookmarks
  ("Bookmarked: ~/projects, /srv/www", "Shell bookmark: ~"). A bookmark
  counts for the profile a click on it connects through - never for
  another profile with a similar name - and the list follows a bookmark
  change at once, even while it is open.

- **How a connection is protected.** An icon next to every connection -
  the pane's header, the workspace tab (its weakest connection), bookmarks,
  Quick Connect - shows cleartext, signed only, TLS (with a weakness), SSH
  encrypted or end-to-end; its tooltip says exactly what, and whether that
  was negotiated on the live connection or only configured (FTP cleartext,
  FTPS TLS 1.3 with a verified certificate, SMB 3.1.1 encrypted or signing
  only, WebDAV http vs https, NFS AUTH_SYS cleartext, IMAP, POP3 and LDAP
  with STARTTLS ...); WinRM over HTTP (5985) or with an unchecked
  certificate shows TLS with a weakness.

- **Missing features.** *Help → Features…* lists every optional
  feature - connections, file analysis and archives, external tools
  such as ripgrep, rsync or the forensic and VirtualBox extensions'
  qemu-img, Sleuth Kit, TestDisk / PhotoRec and VBoxManage - as
  installed or missing, with how to get
  it. *Install Selected* runs `python -m pip install …` in the Python
  that runs axross after a question naming the command (the output in
  the log, no restart needed for most); a frozen build links the
  axross-full download of the same release; a tool shows this system's
  package command to copy. Choosing a backend whose dependencies are
  missing, or analysing a file without sift, offers the same window.
- **Host-key verification.** First-time SSH targets show a SHA-256
  fingerprint dialog before the connection completes; trusted keys
  persist to `~/.ssh/known_hosts`. A key that changed since the last
  connection shows *Host Key Changed*: host and port (and the jump host or
  proxy), the old and the new fingerprint (`SHA256:…`) and the file and
  line of the old key. *Cancel* is the default (Enter and Escape). After a
  server reinstall or a key rotation you know about, tick *I checked the
  new fingerprint* and choose *Remove old key and trust the new one*: the
  old keys of exactly this host and port leave known_hosts (a backup
  `known_hosts.axross-bak-<time>` stays beside it), the new key is added
  and axross connects again, accepting only that key. Otherwise check the
  fingerprint with the server's administrator first. Scripts and the
  headless MCP server never replace a key; a read-only known_hosts is left
  as it is.
- **OAuth flows.** OneDrive / SharePoint / Google Drive / Dropbox
  open a browser for the consent step (Dropbox then asks for the code it
  shows in a window). The connection dialog names, per service, what to
  create where; Google's client file fills both fields (Import Client JSON…).
  Tokens are cached at
  `~/.config/axross/<provider>_token.json` with `0o600` from birth.
  Profile proxies cover axross-owned API/token traffic; the external
  browser consent page may use browser or system proxy settings.
  See [OAUTH_SETUP.md](../OAUTH_SETUP.md) for the per-provider app
  registration recipe. An expired or revoked sign-in says "Your sign-in to …
  expired or was revoked. Reconnect to sign in again." - only Connect or
  Reconnect opens the browser, and its sign-in must be done within 5 minutes.
- **Proxy support.** SOCKS4/4a, SOCKS5, HTTP CONNECT and HTTPS proxies
  (TLS to the proxy), with Basic, NTLM and Negotiate authentication,
  per profile or as one global default (*Edit → Settings… → Network &
  Proxy*, also *Tools → Network & Proxy…*) with
  a bypass list and a PAC script. SOCKS5 resolves hostnames at the proxy
  (no DNS leak); SOCKS4 sends host names as SOCKS4a, rsync's too. With a
  proxy, *IP Version* IPv4 or IPv6 needs the server's IP address: with a
  host name SFTP and SCP refuse to connect, because the proxy resolves
  names; an rsync host with shell characters is refused. A "Test proxy"
  button reports which stage fails, and each pane shows its route.
  Backends that cannot be proxied fail closed instead of going direct.
  See [PROXY_SUPPORT.md](PROXY_SUPPORT.md).
- **Production servers.** *Production (confirm destructive operations
  with a countdown)* in the Connection group of the Connection Manager marks
  the profile: the first delete, move, rename or overwrite on it in a
  pane waits a few seconds with a countdown that Cancel or Esc stops.
  See [DAILY_DRIVER.md](DAILY_DRIVER.md#production-tarpit).
- **OpSec overrides.** Profile fields control SSH keepalive, SMB
  workstation name, Telnet NAWS, rsync metadata stripping. See
  [OPSEC.md](OPSEC.md) for the threat model.
- **SFTP on a lost network, and slow servers.** When the server sends
  nothing for 60 s, axross asks the SSH connection whether it is still
  alive (one keepalive request, only then - no fixed cadence, see
  [OPSEC.md](OPSEC.md)). No answer: the request fails with "did not
  answer in time" instead of waiting for ever (Wi-Fi gone, a VPN down);
  the next action opens a new channel. An answer: the server is alive but
  slow (a tape or HSM recall, a cloud-tiered file) and axross waits on,
  up to 30 minutes for one request. The same holds for the commands axross
  runs on the server - the checksum after every upload, a server-side
  copy: a long one is waited for, a dead network ends it. The 60 s are
  per profile: **Connect → SFTP time-out** (*Default (60 s)*, up to
  3600 s). Cancel stops an SFTP or SCP transfer at once, also while it
  waits on the network or on the checksum; a transfer stuck behind a dead
  link closes the connection after 10 s more (reconnect then) - unless
  terminals or other panes use the connection and it still answers: then
  only the transfer's channel is closed.
- **Google Drive: Docs, Sheets, Slides and shared drives.** A Google
  Doc is listed as `<name>.docx`, a Sheet as `.xlsx`, a Slides deck as
  `.pptx`, a drawing as `.pdf` - without a size - and read (opened,
  copied) as that export; Google exports at most 10 MB of a document.
  They are read-only here: writing over one is refused, save under
  another name. Moving one out of Drive is refused before anything is
  copied - the export lacks comments, suggestions, version history and
  sharing, and the move would delete the original: copy it instead.
  Deleting a Google Doc, Sheet or Slides deck, or a folder, puts it in
  Drive's trash (restorable there for 30 days); a plain file is deleted.
  A Form or a Site has no file form and says so on reading. Items of a shared drive that are reachable from My Drive
  (shared with you, a shortcut's folder) work as any other; the shared
  drives themselves are not listed (there is no `/Shared drives/<name>`
  folder yet) - open them in the browser or add a shortcut to My Drive;
  uploads, new folders and shares work on such items too. A cancelled
  OneDrive or Google Drive overwrite whose last part may already have
  reached the server is rolled back like any interrupted write, so the
  old file is restored.
- **Mail as files (IMAP, POP3, Exchange).** A message is
  `<id>_<subject>.eml`, the whole name at most 200 UTF-8 bytes (the id
  and `.eml` whole, a long subject cut at a character), so it can be
  copied to any local folder; an attachment name keeps its extension.
  Names that were longer before (CJK or emoji subjects, Exchange's long
  ItemIds) are shorter now; IMAP and POP3 still accept the old name, and
  a mail dock does not take the renamed message for new. The folder
  `<uid>` beside an IMAP message lists its attachments; it cannot be
  removed by itself - delete the `.eml` to delete the message. POP3
  reconnects after a dropped connection; deletions it had sent on that
  connection are not committed (POP3 commits on QUIT only) and an error
  says so, as it does when the QUIT on disconnect fails. On a POP3
  server without UIDL a message is found again by its headers and size
  after a reconnect; when two are identical a delete is refused.
- **Git repositories by URL.** A `git+https://` (ssh, git, file) session
  is a cached clone that follows the remote: opening fetches, a branch
  with nothing unpushed follows origin (also after a force-push or a
  deletion), and every save is committed and pushed at once (fast-forward
  only). A push that fails keeps the commit in the cache and the save
  reports it; the pane's status line shows "not pushed to origin:
  main (1)" until the next save pushes it. When someone else pushed to
  the branch, a save first catches up: changes to other files are kept
  and yours goes on top; if they changed the same file the save is
  refused (refresh and repeat it). Commits not pushed yet are replayed
  onto origin's new tip when they touch other files; otherwise they are
  kept on a new branch `axross/unpushed-<date>-<time>` - the message names
  it - and the branch shows origin's version: open that branch to copy
  your files back. That branch is pushed to origin under the same name,
  so it survives a deleted cache; when origin refuses it the message says
  it lives only in the local cache (`~/.cache/axross/git/...`) - copy the
  files out soon. Nothing is lost either way. Files under a folder named
  `.git` (any case) cannot be saved or moved into a repository, and a new
  branch needs a valid git branch name. A rename (a file or a
  whole folder) is one commit and one push: it lands completely or not at
  all. Saves in quick succession (within 2 s of the last fetch or push)
  skip asking origin first; their push still refuses to overwrite
  someone else's work and catches up as above. When the remote cannot be reached
  the cached copy opens read-only and the status line says "offline".
  Scripts can pass `auto_push=False` and push with `axross.git_push()`.

- **Databases, directories and more in Connect to Server.** SQLite
  (*Database file*), Git (*Repository*: a URL, `user@host:path` or a local
  path), PostgreSQL and MongoDB (*Database*: a name), Redis (*Database*: a
  number, *Use TLS*), LDAP (Bind DN, *LDAPS*), SLP (*Scope*) and Exchange
  (*Server* - empty autodiscovers from the *E-mail address*, which cannot
  be combined with a proxy) connect from a saved profile; SVN takes a
  *Repository URL* with optional user name and password. The TLS boxes of
  IMAP, POP3, NNTP and LDAP move the port between 993/143, 995/110,
  563/119 and 636/389; an imported profile without a port gets its
  protocol's own; *IP Version* is shown only where the protocol honours it.
  Without SSL/TLS, IMAP, POP3 and LDAP encrypt with STARTTLS (STLS,
  StartTLS) before the login and check the certificate; a server that does
  not offer it, or a network that removes it, is refused before the
  password goes out, and what the server sent before the upgrade is not
  believed after it. Untick *STARTTLS before the login* only for a server
  with no TLS at all: the password then travels in clear text. Profiles
  saved earlier use STARTTLS too. In scripts `imap://`, `pop3://` and
  `ldap://` upgrade, `imap+plain://`, `pop3+plain://` and `ldap+plain://`
  are plain, `ldaps://` is TLS on 636.
  Waits: Git 15 s to connect and 60 s per answer (HTTP(S), SSH, git://),
  PostgreSQL 10 s to connect, Redis 10 s / 30 s per command, MongoDB 10 s
  / 60 s per answer - a URL's own options win. An NNTP connection the
  server dropped while idle is opened again by itself. Exchange gives up a
  busy server after 60 s in total, a wrong password fails at once (it is
  not retried towards an account lockout), its autodiscover cache is in
  `~/.cache/axross/exchangelib`, and a forwarded mail attached as an item
  downloads as its `.eml` source. LDAP never follows a referral (it would
  carry the password to another host).

- **SSH, FTP and shell connections.** *IP Version* is honoured by SFTP,
  SCP, FTP, FTPS, rsync, Telnet, Cisco Telnet and rsh (TFTP is IPv4 only).
  FTPS on port 21 is explicit (AUTH TLS), on 990 implicit; *Verify the
  server's TLS certificate* (FTPS, WinRM) is on by default. WinRM: port 5985
  is HTTP, 5986 HTTPS (*Use HTTPS*); reads of any size, uploads up to
  32 MiB. rsh needs no user name, and rsh and WMI work as profiles (WMI takes
  `DOMAIN\user`, an account with remote WMI rights; *Test Connection*
  really logs in). TFTP lists only the files named in *Files* that the
  server has, up to *Largest file*. SCP transfers run beside browsing, list
  folders of about 300 000 entries and take names that are no UTF-8; SCP
  gives up a stalled handshake after 10 s. An unanswered keepalive shows an
  SSH connection as disconnected; host keys are matched in lower case;
  agent login needs a running ssh-agent with keys; a ProxyCommand's `%h` /
  `%r` refuse shell characters and a leading `-`. Importing an SSH config
  reads `Match` blocks no longer as part of the host above them, turns
  `ProxyJump` into the matching ProxyCommand (`ssh -J … -W %h:%p`), which
  is asked for on Connect like any imported ProxyCommand, and skips
  negated patterns (`!host`); *Deploy SSH Key* asks before running an
  imported ProxyCommand. The import also reads the files a config
  `Include`s (relative to `~/.ssh`, at most 16 deep), takes the first
  value of a setting as ssh does, and expands `%h` in HostName; *Deploy
  SSH Key* reads a remote `authorized_keys` of up to 4 MiB. rsync over SSH needs a
  key or the agent (no password can be typed) and a host key trusted once
  through an SFTP profile; port 873 or empty means 22 in SSH mode and the
  other way round; downloads stream and can be cancelled, uploads finish
  as one block. rsh and Telnet stream transfers with progress and Cancel
  (Telnet in pieces when the server has `dd` and `wc`). An rsh upload goes
  to a temporary file beside the target and is moved onto it only once
  all the data has arrived, so a cancelled or failed upload leaves the
  file on the server unchanged, with its permissions. A Telnet command
  times out after 30 s without output, not 30 s in total, and ends the
  connection (the next action logs in again). Cisco Telnet
  reports a wrong password at once; show commands may take up to 300 s.
  An FTP listing stops at 300 000 entries. Cisco Telnet answers the
  `[confirm]` of clear counters. Without base64, uuencode or xxd on the
  server a Telnet upload takes only text without control characters (tabs
  included). An NFSv3 kernel mount finds mountd through rpcbind, as mount
  does. On S3 and Azure an object whose key holds an empty, `.` or `..`
  part (such as `a//x`) is listed under a name with a replacement
  character; it cannot be opened, copied or changed in axross, and a
  folder copy lists it as not usable instead of leaving it out. WinRM: a
  folder copy copies a junction or symbolic link inside it as the link,
  with the same target, never what it points to; a folder delete removes a junction or symbolic link inside it as the link,
  never what it points to; a folder with entries is deleted only
  recursively; a name ending in a dot or a blank is refused; a command
  stops at its time-out (exec) or after an hour. ADB: a command's answer
  is at most 64 MiB, and exec stops at its time-out. Exchange sends every
  request through the profile's proxy. The Git cache under
  `~/.cache/axross/git` is private (0700) and keeps no password or token
  of the remote URL. iSCSI with CHAP needs root, or sudo allowed to run
  `cat` and `tee` on `/etc/iscsi/nodes`; the secret is never passed on a
  command line. SNMP: `snmp_get` of a missing object raises
  `FileNotFoundError`; SNMPv3 knows SHA-224 to SHA-512 and AES-192/256,
  and an unknown protocol name is an error.

- **Shares, devices and object stores.** SMB and DFS-N have a
  *Workstation* row (the NTLM workstation name; WORKSTATION by default,
  never the real host name); a missing or refused share says so. MTP has
  no host or port but *Device* (the number the mounter lists, 1 is the
  first) and *Mounter* (Automatic, jmtpfs, simple-mtpfs or go-mtpfs).
  Azure has one *Account* row; a SAS token for one container or share
  connects (it needs the List permission). WebDAV waits up to 10 minutes
  for the server's work after a PUT, MOVE, COPY or DELETE (a Nextcloud
  assembling a big upload); with two-factor login use an app password.
  For an upload, delete, rename or new folder WebDAV follows a redirect
  only to the same address (a trailing slash, http to https); any other
  redirect - a login page, another host - is an error naming where it
  pointed, and nothing is done there. User names and passwords go as
  UTF-8, so passwords with €, umlauts or Cyrillic letters work. Deleting
  or renaming an Azure blob that has snapshots deletes its snapshots too.
  NFS without root or password-less sudo: set a machine name or UID in the
  profile to use the built-in client, which needs no mount; a kernel mount
  whose server is gone shows as disconnected after about 10 s. Wrong
  passwords, missing buckets or containers and closed ports are named as
  such, and a phone unplugged, an NFS server or iSCSI session gone is
  noticed, so Reconnect opens a new session.

- **Android phones (ADB).** Two modes in the profile. *TCP / Wi-Fi*:
  connect the phone by USB once, enable USB debugging, run
  `adb tcpip 5555`, then use the phone's IP and port 5555 (a SOCKS or HTTP
  proxy can be used). *USB / adb server*: the phone on the cable. The Device list (Refresh
  lists again) shows the phones connected now with their state - ready,
  not allowed yet (accept the prompt on the phone), offline, no permission;
  choosing one fills in its serial (as `adb devices` shows it), an empty
  serial means the only phone on USB. When the adb server of the platform
  tools runs on 127.0.0.1:5037 (`adb start-server`, Android Studio or any
  `adb` command starts it), axross reaches the phone through it and shares
  it with the console's `adb` - phones the server has over Wi-Fi
  (`adb connect`) can be chosen too; without a server axross opens the
  phone over USB itself. TCP mode pointed at localhost:5037 uses the
  server as well. axross uses an adb server on this computer only:
  `ADB_SERVER_SOCKET` naming another host is ignored.
  There is no login: axross uses the adb tool's key `~/.android/adbkey`
  and creates it when missing; the phone learns no user or host name of
  this computer. On the first connection the phone asks "Allow USB
  debugging?" - unlock it and tap Allow within a minute (axross says
  "Check the phone" while it waits) and tick "Always allow from this
  computer"; without that tick every new connection asks again, and a
  transfer then shares the one connection, so browsing waits for it.
  Android 11's *Wireless debugging* (pairing code, random port, TLS) is
  not supported - use `adb tcpip 5555`. USB on Linux needs libusb-1.0
  from the system (`pip install 'axross[adb]'` brings the Python side);
  a program other than an adb server that holds the phone is named, and
  without permission to the device add a udev rule for Android devices,
  your user to the `plugdev` group and replug the phone. After a dropped
  connection the next action reconnects by itself; long actions on the
  phone (a checksum, a copy or move there, deleting a big folder, an APK
  install) are waited for up to an hour; uploads get `rw-r--r--`, keep the source's modification time and go
  to a temporary name beside the file first, which replaces it when
  complete - a broken upload leaves the old file as it was.

- **The Android Device window.** On an ADB pane, right-click > More >
  *Android Device…* (or *Pane > Android Device…* in the menu bar) opens a
  window of the phone itself, one per connection. *Info*: maker, model,
  Android version, security patch, serial, the IMEI where the phone gives
  it to the shell, battery and free storage; *Reboot…* into Android,
  recovery or the bootloader. *Apps*: the installed apps, filtered by name
  and kind; *Details…* shows an app's version, install times and
  permissions (*Grant…*, *Revoke…*); *Start*, *Stop*, *Uninstall…*,
  *Install APK…* and *Back Up APK…* (the APK files into a folder, under
  fresh names). *SMS*: the messages of a box, where Android lets the shell
  read them; *Write into Store…* stores a message without sending it,
  *Prepare SMS…* opens the phone's SMS app with number and text - axross
  never sends one, a person at the phone taps Send. *Logcat*: the newest
  lines by priority, tag or app, *Follow* reads them every two seconds,
  *Pause* holds the view, *Save…* writes them to a file. *Screenshot*: the
  screen, *Save…* as PNG. Every change asks first; Uninstall and Reboot
  count down three seconds (Esc stops them), and on a profile marked
  production every change passes the production countdown. In the
  paranoid security mode the changes are off. The phone is asked in the
  background: a slow one never holds the window. The same tools are the
  MCP server's `adb` group (docs/MCP.md, §9.10).

## Multi-pane layout

- Add panes by splitting with **Ctrl+Shift+H** /
  **Ctrl+Shift+V**, close with **Ctrl+W**; the keyboard stays in the file
  list (after closing, in the active pane's list). **Close Pane** (Ctrl+W,
  the Pane menu, the toolbar's ✕) closes the pane the keyboard is in -
  a file pane or a terminal pane - and the source when the keyboard is in
  no pane; never one of another workspace, and the window stays on the
  workspace in view. Ctrl+W typed in a terminal goes to the shell.
- Active pane gets a blue border; the **target** pane (where copies
  land) gets a green border. Last-focused pane becomes target.
- A pane becomes the active one when the mouse rests in it for 0.5 s.
  **Edit → Settings… → General → Activate a pane** sets 0.5, 1, 2 or 3 s
  (*When the mouse rests on it for … s*), or **When clicked**. Keyboard
  focus follows only from another pane's file list, never out of a text
  field.
- **Info card**: rest the mouse on an entry for 2 s - in the details
  list, the thumbnails or an archive - and a small card beside the
  pointer shows its name (cut in the middle when very long) with its
  icon, its kind (file, folder, link → target), size (human and in
  bytes), modified and created time, permissions (rwx and octal), owner
  and group. *Created* is there where the system and the file system
  record it (a local file); SFTP and others without it show "—". Times
  are written as your locale writes them. Moving on to another entry
  while the card is open shows the next one after a quarter of a second.
  A key, a click, a scroll, the right-click menu, a dialog or another
  window closes it; it never opens during a drag or a rename, while a
  menu is open or in a window you are not working in, and it never takes
  the keyboard. What it has to read (a local file's creation time, a
  link's target) is read in the background: the card shows "…" until
  then and never holds the window. While the card is on it replaces the
  name cell's tooltip; a screen reader reads it as the list's
  description. **Edit → Settings… → General → Info card** switches it
  on or off and sets the delay (0.5, 1, 2, 3 or 5 s); the right-click
  menu's **More ▸ Info Card on Hover** switches it too. Terminal panes
  have none.
- Source and target change only by your hand: a click, the pointer
  moved into a pane (in the window you work in), Tab, the keyboard
  commands, ◎. Coming back to the window - from another program, a
  dialog, a menu, a locked screen - keeps them, and so does a pane that
  reconnects. A pointer that merely rests where it was (the screen
  unlocked, a window above gone) activates nothing until it crosses into
  a pane. Closing the source or the target gives the role to another
  pane of the workspace, and the status bar names it.
- **Alt+Left / Alt+Right** walk through pane history; **Tab** /
  **Shift+Tab** in a file list cycle the panes.
- **Ctrl+F6** / **Ctrl+Shift+F6** (View → Focus Next Area / Focus
  Previous Area) move the keyboard focus to the next / previous area of
  the window: the panes, Transfers and every other panel in view. Tab
  never stops in a panel tabbed away behind another one.
- Drag-and-drop between panes initiates a transfer (works for
  local↔remote, remote↔remote, cross-protocol). **Ctrl+X** / **Ctrl+V**
  cut and paste entries between any two folders (see Transfers).
- **Names.** A name no folder can hold that an SFTP, SCP or SVN server
  lists (`../x`, `a/b`) is an unusable row - shown, never acted on,
  listed as not usable by a folder copy. *Rename*, *New Folder*, *New
  File…* and *Batch Rename…* take a backslash in a local name on
  Linux/macOS, as copies do.
- **Compare Panes** (*Tools → Compare Panes…*): *Delete…* removes only
  entries known to exist on one side; a row whose other side could not
  be read is left alone.

### Terminals among the panes

A terminal opens as a pane of its own among the file panes - several at
once, each with its own folder and connection:

- **Open Terminal Here** (right-click in a file pane, on the first level)
  opens a new terminal pane to the right of that pane: a local shell in
  the folder (a selected folder, otherwise the folder shown), or on an
  SFTP / SCP pane a shell on the same SSH connection that changes into
  the folder - on a Telnet, rsh, ADB or WinRM pane a shell of that
  protocol (see *Shells over Telnet, rlogin, ADB and WinRM* below). Opened again, the next shell joins the row after the ones
  before. A folder name that cannot be sent to a remote shell safely (a
  control character; on a Windows server, whose shell is cmd.exe or
  PowerShell, an operator such as `&` or a quote such as `'` or `‘`; a backslash before a quote, which fish reads as
  an escape) is not sent: the shell stays in its login folder
  and says so.
- **Open Terminal** - the `>_` button of the main toolbar, **Pane → Open
  Terminal**, **View → Open Terminal** or **Ctrl+Shift+T** - opens a new
  terminal pane for the focused pane: a file pane's folder, on its
  connection when that gives a shell (SSH, Telnet, rsh, ADB, WinRM); with a terminal pane focused, the same
  shell again (a local one in the folder its shell is in now, a remote
  one on the same connection). With no pane, or on a connection without a
  shell (WebDAV, S3, …), a local shell opens in your home folder and the
  status bar says why. An SFTP / SCP pane whose connection is down opens
  no shell - not a local one in its place, where commands meant for the
  server would run: the status bar asks to reconnect first (so does a
  Telnet, rsh, ADB or WinRM pane whose connection is closed). The button's
  arrow has **Terminal Pane on Host ▸** (also in the **Pane** menu, for
  the keyboard: the same list as a terminal pane's **New Shell**, below)
  and the *Shell History* menu.
- Every pane of the workspace gets the same room when a terminal opens,
  and again when one closes (its **✕**); **Equalize Pane Sizes** evens it
  out by hand. A row with no room left for one more pane gets the next
  terminal below the last one opened there, and when no column has room
  either it opens in a new workspace of its own (the status bar says so):
  shells never push the window past the screen.
- The title says the shell (the connection for a remote one), its folder
  and its shell history mode, e.g. `Local Shell · ~/src · History: Full`;
  a local shell's folder follows its `cd`. In a narrow pane the history
  mode goes first and the folder is cut at its start; the tooltip has it
  all. The header buttons: **+ ▾** New Shell, ☆ bookmark, ⇄ Send to
  Workspace, the pin, restart (a fresh shell in the folder it started in)
  and ✕ close.
- Right-click the screen: Copy, Paste, Select All, *Send to Workspace ▸*,
  Shell History, then
  **Open Shell** - another shell on the same host and connection (a new
  channel on the same SSH connection, or the same Telnet, rlogin, ADB or
  WinRM connection: no new login), a local shell in the folder this one
  is in; a connection that is down opens nothing and the status bar says
  so - **Bookmark this Shell…** and **Display ▸**: the font (the monospace
  fonts of the system; *More Fonts…* lists every one, searchable),
  Bigger / Smaller / Reset Size (to the size new shells start with) and
  the colour scheme of this shell. *Use for New Shells* makes them the
  default of every shell opened afterwards, *Apply to All Open Shells*
  gives them to the shells open now. Ctrl+= / Ctrl+- / Ctrl+0 stay View →
  Zoom (all of axross). A shell opened with Open Shell or New Shell ▾
  from a shell, and a shell of a restored session, keeps its font,
  colours and history mode - never a history that keeps more than the
  shell it comes from.
- A click into the screen puts the keyboard there with the cursor where
  the shell has it (a drag selects). Resting the mouse on a shell pane
  gives it the keyboard, as a file pane is activated (Edit → Settings… →
  General → Activate a pane) - from another pane's list or another shell
  only, never from a text field, and never from a shell you are typing in
  (a key in the last second). A click or the focus coming back leaves a
  view you scrolled back where it is; Shift+click selects from the last
  click.
- Scrolling: the wheel scrolls the scrollback, three lines a notch (a
  touchpad's small steps add up), and so do Shift+PageUp / PageDown /
  Home / End. While you are scrolled back new output does not move the
  view; a key typed for the shell brings you back to the bottom. On the
  alternate screen a program that asks for the mouse gets the wheel as
  mouse events (with Ctrl and Alt) - Shift+wheel still scrolls the view,
  and a click still selects text here. On the shell's own screen the
  wheel always scrolls the view, and it never sends Up / Down keys. A
  program's mouse counts only when it asked for it while its alternate
  screen was already shown, in a later piece of output (axross reads in
  pieces of up to 256 bytes): tmux does once a pane asks for the mouse,
  vim when `:set mouse=a` is given after it started - output that
  switches these modes on (`cat` of a hostile file) cannot make the wheel
  type keys at the prompt. less (also `less --mouse`), man and vim with
  its mouse set in a vimrc or by `defaults.vim` ask for the mouse in the
  same write as their screen: there the wheel scrolls axross's view, not
  the program - use Page Up / Down or the program's keys. Shift+Home / End no longer reach the shell's line
  editor on the normal screen (PowerShell's PSReadLine selects to the
  start / end of the line with them); a full-screen program still gets
  them. Restart starts the new shell on a reset screen, and a shell that
  ended or reconnects leaves no mode of its programs behind. The screen
  is as many rows as fit whole, so its last row is never under the edge.
- **New Shell** (the **+ ▾** button in a terminal pane's header) opens
  another shell beside that pane: **Local Shell**, or one on a host that
  is open anywhere in axross right now - an SFTP / SCP, Telnet, rsh, ADB
  or WinRM file pane or a shell on one, in any workspace, detached ones
  included. Each connection is
  listed once, with its protocol, `user@host` and where it is open, e.g.
  `sftp · alice@nas · file pane /srv/www (+1 more)`; two saved
  connections to the same account (other jump hosts) carry their names,
  two alike without a name a number ([1], [2] - in the order they were
  opened).
  The list is made each time the menu opens. On SSH the shell is a new
  channel on the connection already open: no new login, no password asked
  or stored anywhere new; on the other protocols it is a login of its own
  with what the open connection already holds (below). From a file pane it starts in the pane's folder
  (the `cd` of *Open Terminal Here*), from a terminal pane in the folder
  that one was sent to. The new pane keeps the connection open while it
  runs, even when the file pane closes, and the connection closes with
  the last pane that uses it. Each entry is one connection: two
  connections - a saved connection pointed at a new server, two routers
  at one address behind other jump hosts - are two entries, and a shell
  only ever opens on the connection its entry names. Connections without
  a shell - FTP, WebDAV, S3, WMI, … - and those whose shell cannot open
  now (an SSH or Telnet link that is down, rsh without the rlogin
  program) are shown greyed out at the end with the reason as tooltip,
  so an open host missing from the list is never a mystery. A connection
  that closed after the menu opened opens nothing: a message says so. A
  pinned terminal of the window is unpinned whenever a new terminal gets
  the keyboard (New Shell, Open Terminal, Terminal Pane on Host, Open
  Terminal Here as a pane or in the Terminal Panel, **Workspace → Add
  Terminal Pane**, **Workspace → New Workspace → With Terminal**), and
  the status bar says so: otherwise what you type into the new shell
  would go to the pinned one.
- **Shells over Telnet, rlogin, ADB and WinRM.** Each opens in a terminal
  pane (or the Terminal Panel) from **Open Terminal Here**, **New Shell**,
  **Terminal Pane on Host**, a saved connection (a terminal bookmark, a
  restored layout) and **Open Terminal**; each keeps the connection open
  while it runs, as an SSH shell does. The title (in the Terminal Panel:
  the entry's name) says what it is, and `[unencrypted]` after the name -
  with how the connection is protected in the tooltip - for a cleartext
  one (Telnet, rlogin, ADB over TCP):
  - **Telnet** (also *Cisco IOS / IOS-XE*): a connection of the
    terminal's own (the file pane's one session runs the pane's
    commands), through the profile's proxy and IP version, with the
    options a terminal needs - the server echoes, the window size goes
    along and follows a resize, the terminal type is `xterm-256color` -
    and the login answered with the user name and password the open
    connection holds, at the address that connection reached - never a
    new DNS answer (through a proxy, the proxy resolves the name, as for
    the pane): while the file pane's link is down there is no Telnet
    terminal (reconnect first). Nothing is asked, the password is
    kept nowhere new and never logged, and should a server echo it back,
    the echo is blanked for the whole login and a few seconds after - in
    pieces, late, behind colour codes, control characters, charset
    switches or escape strings such as a window title, or with a
    backspace and the character drawn again; what counts as drawn is
    decided by the terminal's own parser. Not covered: an echo in other
    letters or case, a partly masked one (`hu*****`), one redrawn by
    cursor moves elsewhere on the screen, the password typed again by you
    after that tail, and a run held open past the cap (four times the
    password plus 4 KiB of output that draws nothing) - shown then,
    blanked when it is half the password or more. The
    dialogue shows in the terminal as it arrives. A prompt counts only at the end of the server's last line
    once it has gone quiet - a banner that mentions "password:" or
    "login:", or a `####` banner, never gets an answer; German, Spanish,
    French, Dutch and Portuguese prompts (`Benutzername:`, `Passwort:`, `Kennwort:`,
    `contraseña:` …) are known too - and the password goes only to a
    password prompt. The keyboard is never held long: keys you type
    before the password is sent wait for it at most one second after the
    first key - at most one second longer while a user or password prompt
    is on the screen and not yet quiet, so that it is answered. When the login is
    handed over before its password went out (the user name sent, the
    password prompt not answered), the keys you typed are **dropped**, not
    sent - they would be taken as the password, a failed login - and the
    terminal says so. Keys typed after the password are **dropped**
    (and said) until the server asks for input again - the login ends at
    a shell's prompt or hands an unknown line over, or a question has
    stood still half a second: a line ending in a prompt's mark (`:` `?`
    `]` `>`, or `)` closing a choice such as `(1-3)`) with a question's
    word (password, code, token, OTP, PIN) or a [y/n] on it - "Checking
    password (pam_sss)" is a notice, no question; after 30 seconds they go
    out in any case - and a line partly dropped is dropped up to its
    Enter. Keys typed at such a question before it stood still are held
    and sent whole once it has: a code typed at once at its prompt goes
    out complete (a key typed after the question showed becomes part of
    the answer; one typed before it changes nothing). For the whole first minute a line you type or paste
    (each line of a paste too) that is the password, its last four
    characters or more, or either with a typo or two left in, is not run
    either (a note says so); only a password prompt (`password:`, sudo's)
    switches that off - so in that minute an ssh key passphrase or a git
    password equal to the login password is dropped too, and the belt
    holds single keys in full-screen programs until the next one. Not
    caught: a line with a control key in it (Tab, an arrow, Home,
    Ctrl+A), three or more characters before the password, a rest of it of
    six characters or fewer typed with a typo (seven with two) after the
    gate opened. The
    terminal's own answers to the server (a cursor position report) are
    no typing. Anything after the password that the login does not know -
    a one-time code, an unknown prompt such as `➜  ~` - is yours within a
    second; only a blank line (PAM, a message of the day under way) is
    waited at. The history mode and the start folder go out only when the
    automatic login ended at a prompt ending in `$`, `#` or `%` - quiet
    for 0.3 s, unless you typed. A prompt ending in `>` (a menu, a network
    CLI, `cmd.exe`, PowerShell, fish) gets nothing. They go as two lines:
    the history script, then the `cd` and an invisible marker the shell
    prints back only once the history mode is in force
    (`HISTFILE=/dev/null`) - read after the history file is gone, so a
    shell that writes each line as it reads it (zsh `INC_APPEND_HISTORY`,
    `SHARE_HISTORY`) keeps neither the folder nor the marker. Each line
    begins with a blank (`ignorespace`) and an expansion csh and tcsh
    refuse to parse, so a csh (whose prompt also ends in `%` or `#`) runs
    none of it. With history Full only the `cd` goes, without a marker
    (without `ignorespace` that line is in the history). When the marker
    does not come back within five seconds - a question in `.profile` read
    a line, a csh, or rarely a false alarm: `printf` missing on a minimal
    device, tmux started before the prompt, a link slower than that - the
    terminal says so. In all those cases nothing is typed for you, then or
    later: the title says *history not applied*, the status bar why (with
    history Off, what you type may be kept on the server), and **Apply
    now** in the header sends those lines when you press it - only at an
    empty prompt: the cursor's line ends in `$`, `#` or `%`, nothing
    follows the cursor, and you have typed nothing since your last Enter,
    Ctrl+C or Ctrl+U (keys in a full-screen program count: press Enter or
    Ctrl+U at the prompt first). Anywhere else (your half-typed command, a
    password or sudo prompt, a menu, a program) it types nothing and says
    why. A server that hangs up right after the password counts as a
    program) it types nothing and says why. A server that hangs up right after the password counts as a
    refused login. A
    terminal from a saved connection that is not open asks for the
    password once, as Quick Connect does, when none is saved. A refused
    login, a server that closes the connection or a drop is said in the
    terminal. Cisco: just a terminal on the device - `enable` is yours;
    no `cd` and no history script are sent there.
  - **rlogin** on an rsh pane: rsh itself runs single commands only; its
    terminal is rlogin (port 513), run as the system `rlogin` program
    (Debian: `rsh-client`) in a local terminal - like rsh, rlogin must
    connect from a privileged port, which only the system program's
    setuid wrapper can. It runs with `-8` (umlauts and other 8-bit
    characters pass) and `-E` (no `~.` escape that drops the line or
    stops rlogin), and with the profile's IP version where the program
    takes one (inetutils). Host-based trust (`.rhosts`) as for rsh: when
    rlogin's output ends at a `$`, `#` or `%` prompt, the history and
    folder lines go out at once (keys you type wait at most a second for
    it; typed ahead of the server's own password prompt they are dropped);
    a server that asks for a password asks in the terminal, and then
    nothing is typed for you (**Apply now**, as for Telnet). Without the program -
    or where `rlogin` (or `rsh`) is OpenSSH registered under that name -
    the entry is greyed out and says so.
  - **ADB**: a shell on the phone (`shell,v2,TERM=xterm-256color,pty:`)
    on the pane's own connection to it - through the adb server, a
    connection of its own to the phone, or USB - with window sizes; a
    phone without shell v2 (before Android 7) gets the old shell, without
    window sizes. The file pane keeps working beside it. A phone that
    sends a packet larger than the shell protocol allows (1 MiB) ends
    the shell with a message.
  - **WinRM** (a preview - not yet tried against a real Windows host, as
    its tooltip says): *PowerShell (WinRM, line mode)* - WinRM has no terminal,
    so it is a line-mode console: what you type is edited and echoed in
    axross and goes out when you press **Enter** (Backspace, Ctrl+U and
    Ctrl+C clear, Ctrl+D on an empty line ends it); PowerShell runs each
    complete statement (an open `{` waits for more lines, `>>`) and
    prompts `PS folder>`. It signs in with the connection's own method
    and certificate check (never weaker) on a connection of its own, and
    starts in the pane's folder (`Set-Location -LiteralPath`). Warnings,
    verbose, debug and information messages are shown as text (`WARNING:
    …`), progress bars are left out. Full-screen programs do not work
    there, prompts (`Read-Host`, confirmations) fail at once, a program
    that reads its input takes the lines you type, Ctrl+C cannot stop a
    running command (closing the terminal does), and the shell keeps no
    history. A shell left behind when axross ends is closed by Windows
    after 10 minutes.

  WMI runs no commands at all (it reads file information): its pane has
  no shell, and says that a WinRM connection gives one.
- The keyboard: **Ctrl+F6** / **Ctrl+Shift+F6** move between the panes,
  terminals included; inside a terminal Tab and the arrows belong to the
  shell. Dragging the title moves the pane, as a file pane's header does.
- **Edit → Settings… → Terminal → Open Terminal Here opens** chooses *A new
  Terminal Pane beside the files* (the default) or *The Terminal Panel at
  the bottom* (the dock, as before). Open Terminal always opens a pane;
  the Terminal Panel stays at **View → Panels → Terminal**.
- The *Shell History* choice (Off / Session only / Full) applies to a
  terminal pane as to every shell: a saved connection's own choice for
  its terminals, else the start menu's, else *Edit → Settings… →
  Terminal*.
- The layout keeps terminal panes: on the next start a local one is a
  fresh shell in the folder the old shell was in, a remote one of a saved
  connection a placeholder whose **Reconnect** opens a fresh shell sent
  to the folder it was opened in. Nothing typed is replayed: no command,
  no screen content and no history is stored in the layout.

### Workspaces — several layouts, on several screens

A workspace is a named pane layout of its own. **Workspace → New
Workspace → With File List** (**Ctrl+Alt+N**) opens one with a local pane,
**With Terminal** (**Ctrl+Alt+Shift+N**) one with a local shell; from the
second on, the workspaces show as tabs above the panes. **Ctrl+Alt+PgDown /
PgUp** switch them, and each one keeps its own source and target pane.

- **Several shells:** **Workspace → Add Terminal Pane** (also in the
  tab's right-click menu) puts another local shell into the workspace,
  side by side with the panes already there. A pinned terminal pane
  (**Ctrl+Shift+P**) takes every key typed in its window, whatever has the
  focus; dialogs, menus and the terminal's own search bar keep their keys.
- **Rename:** double-click the tab, its right-click menu, or **Workspace
  → Rename Workspace…**.
- **Detach to Window** (Workspace menu or the tab's right-click menu)
  puts the workspace on a window of its own — move it to another
  screen. Closing that window brings the workspace back as a tab.
- **Send a pane to another workspace:** right-click the pane and choose
  **Send to Workspace** - in a file pane's list (on a file or on the
  empty area, among the first five entries), on a pane's header, or in a
  terminal - and
  pick a workspace or **New Workspace**. The workspaces are numbered as
  their tabs stand (**1: Workspace 1**, **2: Logs**; a detached one says
  *(window)*), and for 1 to 9 the digit picks the entry while the menu
  is open.
  **Workspace → Send Pane to Workspace** does the same for the active
  pane, or drag a pane's header onto a pane of another workspace or
  window. File panes and terminal panes drag alike (a terminal pane's ⇄
  button sends it too); a workspace whose last pane leaves closes;
  hold a dragged pane over a workspace tab for half a second and that
  tab opens, so a pane reaches a workspace in the background.
- **Extension panels** (Media Player, Drives Overview, Markdown Preview,
  …) and the **Agent** dock are on all workspaces until you put one on a
  workspace: the ⇄
  button in its title bar (or a right click on the title bar, *Send to
  Workspace*) offers every workspace (the one it is on ticked), **New
  Workspace** and **All Workspaces**, and
  **Workspace → Add Extension Panel** (also in the tab's right-click
  menu) brings a panel into a workspace. There it is a pane: it shows
  only with its workspace, goes along when the workspace is detached,
  drags by its title bar onto another pane and takes dragged panes, is
  resized by the splitter and evened out by **Equalize Pane Sizes**.
  Its [x] takes it out of the workspace; showing it again from the
  **Extensions** menu puts it back. Closing the workspace parks its
  panels on All Workspaces (hidden, with their state); switching the
  extension off takes its panels out and switching it on puts them back.
- **Show Only on Workspace** keeps a dock a dock but ties it to one
  workspace - any dock: the Agent, Log, Transfers, Terminal, Console,
  Scripts, Bookmarks and Analysis docks as well as the extension panels
  in the dock area (Media Player, Bluetooth …). The pin in its title
  bar (or a right click on the title bar) offers **All Workspaces**,
  every workspace and **New Workspace**; the pin is lit while the dock is
  bound and its tooltip names the workspace. A bound dock keeps its
  place but shows only while its workspace is the one in the window (a
  detached workspace: while it is the current one); opening it on
  another workspace (View → Panels, its toolbar button) brings its
  workspace to the front. Closed on its own workspace it stays closed;
  closing the workspace puts it back on all of them. The binding comes
  back on the next start.
- **Close Workspace** closes it with its panes (it asks first); the
  last pane of a workspace closing closes the workspace. One workspace
  always stays.
- **Equalize Pane Sizes** (**Ctrl+Shift+E**) evens out the workspace on
  screen — also one that holds only terminals or extension panels.
  Every change of a layout evens its workspace out by itself: a pane or
  terminal added, closed, split or dragged, a pane sent to another
  workspace (the one it leaves and the one it comes to), a layout
  preset. Once you have dragged a divider in a workspace, a change there
  evens out only the part that changed: a new pane gets its share, the
  others keep the sizes you gave them, until **Equalize Pane Sizes**.
  Detaching or attaching a workspace keeps its proportions, and a
  restored session the sizes it was saved with.
- A layout preset (**View → Layout Preset**) replaces the panes of the
  current workspace only.
- All workspaces — names, order, the current one, layouts with their
  terminals, folders and extension panels, which are detached and where
  their windows are — come back on the next start (see below).

### The layout comes back on start

Closing axross saves the layout to `session.json`; the next start
rebuilds it automatically:

- the splitter tree with its sizes, the window geometry, the dock
  layout (which docks are open and where, and which tabs axross made
  itself) and the theme;
- local panes on their folders — a folder deleted since then opens
  the home folder instead, without a dialog;
- local terminal panes as a fresh shell in the same place, in the
  folder the old shell was in (home when that folder is gone); a remote
  terminal pane keeps the folder it was opened in. No command and no
  screen content is kept: a restored shell starts empty.

**A start never connects.** A pane or terminal of a saved connection
profile comes back as a placeholder, *Not connected — &lt;profile&gt;*,
with a **Reconnect** button. For a file pane, Reconnect connects
exactly like opening the profile from Quick Connect (password prompt,
host-key check) and puts the pane where the placeholder was, on its
saved folder. For a terminal it opens the profile's terminal the way a
layout preset does (stored password, no prompt). The restore runs no
scripts and no extensions, and Paranoid Security Mode is unchanged by
it.

*Restore the layout of the last session on start* (**Edit → Settings… →
General**, on by default) switches this off; the choice is stored in
`session.json` at once and a start then shows
the default single pane. A missing, unreadable or invalid
`session.json` also starts with the default layout; the reason is in
the log. A `session.json` that reads but cannot be restored is kept as
`session.json.unrestorable-<time>-<id>` next to it before the default
layout replaces it; one that cannot be read at all (not JSON, not UTF-8)
is set aside as `session.json.unreadable-<time>-<id>`, and one over 1 MB is
never written again. A layout of more than 256 entries comes back as far
as it fits: the first workspaces in order. Preferences
stored in one axross are kept when another one quits, and a terminal of a
profile that no longer exists comes back as a placeholder that says so,
never as a local shell. **File → Restore Last Session** (**Ctrl+Shift+R**) still
rebuilds the saved layout on demand, and there remote file panes do
connect.

### Docks: the right column and automatic tabs

- The right dock column (Analysis, Agent, detached conversations,
  extension panels such as the Media Player) reaches down to the
  window's bottom edge; the bottom area (Transfers, Terminal, Log,
  Console, Scripts) is as wide as the panes and the Bookmarks column.
  The Bookmarks column stops above the bottom area, which keeps the
  bottom area's tables and terminal lines wide.
- When the docks of a column need more height than the column has -
  each a useful part of its content (200 px, or all of it when it
  needs less), not only its title bar - neighbouring docks are tabbed
  together until they fit; the tabs sit at the bottom of the group.
  Nothing overlaps, also when a window manager holds the window
  smaller (tiling, maximized).
- When there is room again (a larger window, a dock closed, floated or
  moved away), the docks axross tabbed go back to being stacked where
  they were. Docks you tabbed yourself stay tabbed, and a dock you take
  out of an automatic tab group is not tabbed again for that - only
  when the column could not even hold the docks' title bars.
- Nothing moves while a mouse button is down (a separator or a dock
  being dragged); the check runs once the resize settled. Panels laid
  out on a workspace are panes there and are not part of a column.
- Which tabs axross made is kept in `session.json` with the dock
  layout, so after a restart they come apart again when there is room.

## Transfers

Before a copy or move (F5, F6, drag & drop) is queued, axross checks
the destination in the background and asks about every name that is
already there: Overwrite, Overwrite if Newer, Skip, Rename
(`name (1).ext`), each optionally for all remaining conflicts, or
Cancel (nothing is copied). Folders merge; the names inside them are
asked about. On a destination that does not tell names apart by case
(SMB, Windows, macOS, a FAT or exFAT disk) a name that differs only in
case is asked about too. A skipped move keeps its source, and a file that appears
at the destination after the prompt fails its job instead of being
overwritten. A move removes its source only when the source still has
the size it had before it was copied; one that changed meanwhile (a log
still being written) fails its job and is kept. A copy or move onto a
hard link of its source does nothing and says so; both names stay. A
move keeps a local source that was written to or replaced while it was
copied, even at the same size.

**Cut and Paste.** *Cut* (Ctrl+X, or right-click → Cut) only remembers
the selected entries - nothing is removed, they are drawn dimmed while
the cut waits. *Paste* (Ctrl+V, or right-click → Paste, also on empty
space) in any pane - another folder, another connection - moves them
into that pane's folder as a move through the transfer queue: the same
name check as above, and each source is removed only after its own copy
completed and was checked, so a failed, cancelled or partial transfer
leaves it where it was. A cut that is never pasted removes nothing: a
new Cut replaces it, Esc in its pane drops it, closing the pane or
changing its connection drops it. Pasting into the folder the entries
came from does nothing; a folder pasted into itself is refused. The
cut is cleared once its move is queued.

Every cross-pane copy or move enters the transfer queue. The dock
at the bottom shows progress, throughput, and ETA. Transfers run on
worker threads and survive a refused dialog or a closed pane. Quitting
axross while transfers run or wait asks first (quitting cancels them);
a folder that cannot be read during the walk becomes a failed row in the
list, and a walk that stops part-way says how much was queued.

- **Atomic semantics.** Every write goes to a hidden sibling temp
  file (`.<name>.part-<job>-<fingerprint>`) and is renamed into place
  at the end. On
  S3 / Azure / Dropbox / GDrive / OneDrive / IMAP / Rsync the
  underlying upload is already atomic; on the rest the rename is
  the commit point.
- **Resume.** Failed transfers can be resumed; partial bytes on the
  destination are picked up where they left off. A transfer that
  failed because the destination is full removes its partial file.
  Before a partial is continued, its first and last 64 KiB and windows
  spread through it (one per 256 MiB, at least one) are compared with
  the source. On the local disk the partial is continued only while it is a regular
  file of yours with one name (never through a link someone put in its
  place in a shared folder), and every temp file is written through the
  one descriptor it was opened with, created with the source's mode
  (a 0600 key is never readable by others, not for a moment) - also
  over SFTP, SCP and on an NFS mount, where the temp file is created
  with that mode.
- **Retry.** "Retry Failed" replays every error-state transfer in
  the queue, each failed transfer once.
- **Cancel All** also stops a copy or move whose folder walk is
  still running: none of its files is queued.
- **While it runs.** A folder copy first lists the folders and makes them
  at the destination, then queues every file, then copies them: the
  folders can appear long before their files. The status bar says so
  until the copy has ended, also with the Transfers dock closed -
  "Preparing: 3,210 files queued…", then "Copying 1,210 of 10,000 files
  – 12 %"; a click on it opens the Transfers dock. The destination pane's
  status line shows "Copy in progress: 1,210 of 10,000" with a thin bar,
  and the dock's overall bar "12 % – 1,210 of 10,000 files".
- **When it ends.** Failed, skipped and cancelled files count as through
  in "x of y files", so the bar reaches the end whatever happened; then it
  stays full and says how the batch ended - "Done – 10,000 copied, 0
  failed, 0 skipped", or "98,312 copied, 1,688 failed, 0 skipped" in the
  error colour. A click on it (or *All Errors…* in a job's right-click
  menu) opens the failed transfers in a list of their own - file, source,
  destination, error - to read, *Copy All* or *Save As…* a tab-separated
  file. A job whose failure escapes its own error handling still ends
  as failed ("internal error: …"), and the other jobs go on.
- **Many small files.** To and from SFTP the small files of a folder go
  in batches (up to 64 files of at most 64 KiB, their requests on the
  wire together): every file is still written to its own hidden temp
  file, its size checked, the destination looked at right before the
  rename (an answer such as "do not replace" holds for a file that
  appeared meanwhile), renamed into place and journaled on its own; one
  that fails, fails alone. axross acknowledges what the server sends at
  once (TCP_QUICKACK on Linux), so a server that holds its second answer
  for an acknowledgement (Nagle) does not wait 40 ms for it. A folder of
  10,000 files of a few bytes copies in seconds, not minutes - also from
  one SFTP server to another. The integrity check of a batch hashes all
  its files with one `sha256sum` on the server (every name quoted, long
  batches split), not one command per file; a file whose line in the
  answer is not clear is hashed on its own.
- **Links inside a folder.** A symbolic link inside a copied folder is
  copied as the link, with the same target - to a file, a folder or
  nothing, inside the copied folder or outside it: what it points to is
  neither read nor followed, and a move moves the link. Where one side
  cannot hold symbolic links (S3 and other object stores, FTP, WebDAV,
  an SFTP server that does not read links) the link is skipped with a
  note in the Transfers dock ("skipped: symbolic link not copied …"); the
  copy goes on. A link you select on its own is copied as before: a link
  to a file as that file, a link to a folder is refused with a reason.
- **Moves within one server.** A move whose source and destination are
  on the same connection (a drop onto a folder in the same pane, F6
  between two panes of one connection, Cut and Paste) renames each file
  on the server (SFTP RENAME, FTP RNFR/RNTO, WebDAV MOVE, SMB, an S3
  server-side copy): no byte passes through axross. A name the conflict
  answers allow to be overwritten, a link, or a rename the server
  refuses takes the normal copy instead.
- **Modification times.** A copy keeps its source's modification time
  on local disks, SFTP (whole seconds), SMB and FTP servers that announce
  `MFMT`. WebDAV and S3 cannot set it: the copy there carries the upload
  time, which Compare Panes and *Overwrite if Newer* read as the newer
  one. *Overwrite if Newer* compares whole seconds.
- **What happened.** When a copy or move has ended, the status bar sums
  it up: "2 copied, 1 skipped (destination kept)", "3 skipped
  (destinations not older)", failures counted. The dock's overall bar
  ends on *Done* only when every job of the batch ended well, otherwise
  on "N failed" / "N cancelled" in red.
- **Undo.** *Edit → Undo Last Operation* (`Ctrl+Z`) reverses the newest
  move or Move to Trash whose connection is open, as a whole: one F5 /
  F6 / drop / Paste, or one Move to Trash of a selection, is one
  operation and one question. A moved folder goes back with its folders
  (those the move created are removed when empty, the source folders
  made again) and with its tags; a name that is there again stops the
  undo before anything moves, and entries that could not be put back
  stay for the next `Ctrl+Z`. A copy cannot be undone.
- **Production connections.** Every write that overwrites or deletes on
  a connection marked *production* waits for its countdown first: F5 /
  F6 / drag & drop / Paste with an overwrite, a move off or onto it, and
  Compare Panes → *Sync* for each side the sync overwrites.
- **Verify.** A per-job `verify_checksum` flag re-hashes the
  destination after the upload and rejects on mismatch.
- **Parallel transfers.** Jobs are scheduled by the connections they
  use, not one after the other. Each job holds its source and its
  destination connection (this machine's disk counts as one, whichever
  pane); jobs that share no connection run side by side - a download
  from server A next to an upload to server B, or the other direction
  on another server. Jobs that share a connection follow its own limit:
  SFTP 3 (SSH channels on one connection; servers allow 10 per
  connection, OpenSSH `MaxSessions`, shared with panes and terminals;
  when the server refuses one more, a job waits up to two minutes for a
  channel before it starts, then goes back to its own place in the
  queue - it fails only after waiting 10 minutes in all with no byte
  moved on that server; a folder from such a server is listed once a
  channel comes free - the listing waits once per selection, two minutes
  at most - else its job says so),
  SMB, WebDAV and S3 4, FTP 2 while the server accepts a second login
  for each transfer (1 once it refused one), ADB 2 over a multiplexed
  connection, local files and RAM workspaces no limit of their own, and
  1 for MTP, SCP, the cloud services and every other protocol. A copy
  between local files or RAM workspaces only (no network on either
  side) runs one at a time: it has no round trip to hide, and several
  side by side were slower; downloads and uploads still run beside it. A -> B
  and B -> A use both connections and follow both limits. On top of
  that *Edit → Settings… → Files & Panes → Parallel transfers* (1–8,
  default 4) caps the jobs that run at once; the Transfers panel shows
  "2 of 4 at once" beside the overall bar. Jobs between the same two
  connections start in queue order; a job never starts before an
  earlier one it depends on (a move after a copy of the same file, two
  copies to one target), and two jobs never write the same destination
  at once. Conflict questions (overwrite / skip) are asked before the
  jobs are queued, one copy at a time. A change of the cap applies to
  the jobs that start after it.

## Filesystem feature layer

These primitives work on **any** backend, even the ones whose
native protocol doesn't support them.

| Module | What it gives you |
|---|---|
| `core.atomic_io` | `atomic_write(backend, path, data)` — native-atomic on S3 / Azure / Dropbox / GDrive / OneDrive / IMAP / Rsync; tmp-then-rename elsewhere. A file saved over SFTP keeps its owner and group; the temp file gets them before the first byte (a local file its group). |
| `core.atomic_recovery` | Crash-recovery sweep for orphaned `.tmp-*.tmp` files. Per-pane navigate hook removes >1 h-old leftovers. Legacy `.axross-atomic-*.tmp` prefix still recognised. |
| `core.server_ops` | `server_side_copy` / `server_side_move` with automatic fallback to `open_read` + `open_write` when the backend has no native copy. |
| `core.watch` | File-watching API. Native inotify on LocalFS (with watchdog); polling everywhere else. Toggle in the path bar. |
| `core.trash` | Universal recycle bin: `trash` / `list_trash` / `restore` / `empty_trash`. Per-entry sidecar metadata, no central manifest. |
| `core.xlink` | Cross-protocol symlinks via `.axlink` JSON pointer files. |
| `core.encrypted_overlay` | AES-256-GCM at-rest encryption with PBKDF2-HMAC-SHA256 (200 k iterations). |
| `core.cas` | Content-addressable layer: SQLite index of `(backend, path) → checksum`, duplicate detection, `ax-cas://<algo>:<hex>` URLs. |
| `core.snapshot_browser` | Uniform timeline view across S3, Dropbox, GDrive, OneDrive, Azure Blob. |
| `core.metadata_index` | Offline SQLite search by name / ext / size / mtime. One file: `$AXROSS_METADATA_DB`, else `$XDG_DATA_HOME/axross/metadata.sqlite`, else `~/.local/share/axross/metadata.sqlite` (an index already at that old place stays in use). Filled only by *Index Active Folder…* (not by browsing) — see *The offline index* under *Find Files*. |
| `core.file_search` | The Find Files engine: name / type / content / size / date over folders of any backend, inside archives, streaming and cancellable; `fd` / `rg` locally when installed. |
| `core.file_categories` | The type presets of Find Files (Images, Disk & VM images, Crypto wallets, Keys & certificates, …) by name, folder and content markers. |
| `core.previews` | Local image thumbnailer with strict MIME allow-list, size caps, and a Qt-allocation gate. F3 / double-click. |
| `core.archive` | Safe extraction of zip / tar / 7z and single compressed files (`.zip .xpi .jar .war .apk .epub .docx .xlsx .odt .tar .tar.gz .tgz .tar.bz2 .tbz2 .tar.xz .txz .tar.zst .tzst .7z .gz .bz2 .xz .zst`). Zip-slip / bomb / lying-metadata guards; symlink and hardlink members (tar, and ZIP symlinks) are left out - never created or followed - and the result names them; `.7z` needs the `[archive]` extra, zstd Python 3.14 or that extra. An archive whose member names hold control characters or direction overrides (a name that would show as `invoiceexe.jpg` while it ends in `.exe`) is refused. An encrypted 7z and ZIP members encrypted with ZipCrypto open with their password: the pane and the archive view ask for it and keep it in memory only while the archive is open; a wrong one is said and asked again; an AES-encrypted ZIP member is named - open it with 7-Zip. ZIP names stored without the UTF-8 flag are read as unzip and 7-Zip read them: UTF-8 when valid, else the code page found across all names, else cp437. A 7z whose folders are stored read-only or closed (0000) is extracted whole; one with more members than the cap is refused before it is listed. Cancel stops a 7z, a RAR or a single compressed file while its data is written. With a password given, a 7z that needs none or is damaged before its encrypted part says so instead of "wrong password". A ZIP folder entry ending in a backslash is a folder; a tar that holds a file more than once extracts the last copy, as tar does. Names Windows does not allow (CON, NUL, COM1.txt, a:b, a trailing dot or space) are refused on Windows and when the target is on a Windows share, an NTFS or a FAT disk. |
| `core.packer` | Right-click → **Pack**: zip, tar.gz / .zst / .xz / .bz2, 7z (optionally AES-256 with encrypted file names), or one file as .gz / .zst / .xz / .bz2 — from any backend, never overwriting (`name (2).zip`), never leaving a half-written archive. While it is written the archive is a hidden `.tmp-….tmp` file in the folder; one a killed pack leaves behind is removed by the folder's cleanup once it is an hour old. The archive gets a new file's usual mode (0666 less the umask); when it holds a file or folder the group or others cannot read, it is kept from them too. A name inside a packed folder that cannot be an archive member (a server's `../x`) is left out and counted. A local source is read as it was listed: one replaced by a link or by another file meanwhile fails the pack. A pack takes at most 200 000 files and folders together. A 7z keeps a file's permission bits without setuid, setgid or sticky, as ZIP and tar do. |
| `core.elevated_io` | `pkexec`-gated local read for `/etc/shadow` etc. — axross never holds the privilege itself. "Open as root…" context-menu entry. |
| `core.fuse_mount` | FUSE mount any FileBackend. Read-only by default; `writeable=True` enables create / write / unlink / mkdir / rename. Files and folders show the permission bits the connection reports (without setuid and setgid; without write bits on a read-only mount). On a read-write mount a new file has the mode it was created with from its first byte, and chmod works. Optional `[fuse]` extra. |
| `core.mcp_server` | Stdio-framed JSON-RPC MCP server exposing the configured backend as tools. `--mcp-write` adds mutating tools, capped to a path-traversal-safe root. |

## Right-click actions

The right-click menu is one column; **F10**, **Shift+F10** and the Menu key open it from the keyboard, at the current row. Its first five entries are always, where they apply: **Open**, which says what opens the file - *Open in SQLite Browser*, *Open in Image Viewer* (a folder opens in the pane, a file in its viewer, as `Enter` and a double-click do) - then *Open With ▸* (as text, as hex, as Markdown, as SQLite database, with the system application, as root, View Selected Media…, Preview Archive), *New Folder* (`F7`), *New File…* and *Send to Workspace ▸* for the pane itself; on empty space or with several items selected the ones that apply move up. Then, for an archive on the local disk, *Extract…* (bold), and *Open Terminal Here* (on a file the folder that holds it, on a folder that folder; greyed out with the reason on a connection without a shell); *Copy* (`Ctrl+C`), *Cut*, *Paste*, *Rename*, *Copy to Target Pane*, *Move to Target Pane*; *Move to Trash* (`Del`) and *Delete Permanently* (`Shift+Del`); *Analyse ▸* (file type, disk image, checksum, versions, size, sift, Duplicate Finder, Find in This Folder), *Tags ▸* and *More ▸*: *Refresh*, view mode, View Media…, bookmark, Show Trash…, *Pack ▸*, *Copy Path*, *Links ▸* (link target, new symlink / hardlink / XLink), *Metadata ▸*, Open External Terminal Here, *Shell History ▸*, FUSE, Permissions…, encrypt / decrypt, the agent. Extension entries come next - more than three go into *Extensions ▸* - and *Properties…* is always the last entry. The top level stays one column even on a 1024x600 screen. The same order holds in the menu bar's *Actions* menu, a pane header's and a terminal's right-click (*Send to Workspace ▸* near the top) and the archive preview (*Properties…* last). The table names each entry by its label.

An empty folder says *This folder is empty.* and offers what fits there:
*New Folder* (`F7`), *Paste* (`Ctrl+V`) while a Cut or Copy waits, and that
files can be dragged in from the other pane - each the right-click menu's
own command. *Connect to a server…* (`Ctrl+Shift+N`) appears only in a pane
on this computer while no connection is saved (the very first start); a
pane of a closed connection shows *Reconnect* instead. The keys work from
the file list (`Tab` there switches panes); the hint's tooltip lists them.
A connection that creates nothing (Gopher, POP3, SVN, LDAP, SLP, WMI, Cisco
Telnet) offers none of them: *New Folder*, *New File…* and *Paste* are
greyed out there with the reason, and `F7`, *New File…* and `Ctrl+V` say why. NNTP and TFTP post
and upload files but have no folders: only *New Folder* is greyed out. A
folder on this computer that looks read-only for you shows *New Folder* and
*Paste* greyed out with the reason, but they still try - the check may be
stale (a `chmod` or remount since): the operation says what failed. It is
checked again when the pane gets the focus, on the folder watcher's
reports and with `F5`.

| Action | Trigger | What it does |
|---|---|---|
| Disk Image… | Right-click (one `.img .raw .dd .iso .qcow2 .vdi .vmdk .vhd(x) .e01 …` file) | The container (qcow2, VDI, VMDK, VHD/VHDX, E01), the partition table (MBR with logical partitions, GPT) and each volume's file system and label, read in plain Python through any backend. A local image mounts one volume through a loop device over exactly its bytes: `udisksctl` without a prompt first (where polkit allows it), then `sudo`, then `pkexec`, then `udisksctl` letting polkit ask. The sudo password is asked once and kept in memory while axross runs (never on disk, never on a command line); *Remember the sudo password* (*Edit → Settings… → Security*) switches that off, which restores the order `udisksctl` (polkit asks), `pkexec`, `sudo` asked every time. Paranoid Security Mode never remembers it. sudo, pkexec and udisksctl are run only from root-owned system folders, never from `$PATH`. **Read-only** unless *Allow writing* is ticked and confirmed. The mounted folder opens in a new pane; *Unmount* gives the loop device back. Mounts made by axross are remembered across restarts (`~/.config/axross/mounts.json`, only those still mounted come back). *Identify File Type…* recognises disk images by content too (GPT, MBR, virtual disks) and offers *Disk Image…* for such a row, whatever its name. qcow2 / dynamic VDI / VMDK need converting (`qemu-img convert -O raw`) first; a fixed VDI mounts directly. |
| New Folder | Right-click | `backend.mkdir(path)` on every writeable backend. |
| Tags ▸ | Right-click a selection | Tick a coloured tag (Important and Review later exist; New Tag… adds one) for every selected file on any backend; dots in the Name column, the tags in its tooltip; `tag:<name>` in the filter field shows only those files; *Search → Tagged Files…* lists every tag's files; *Go to File* shows the file selected in a pane (a closed connection is opened like a bookmark, on the file's folder). Stored in `~/.config/axross/tags.json`. |
| New File… | Right-click | Zero-byte file via `backend.open_write(path).write(b"")`; it never replaces a file of that name (also one saved meanwhile). |
| New Symlink… | Right-click | Two prompts. Visible only on `supports_symlinks=True` backends. |
| New Hardlink… | Right-click | Same shape; cross-device hardlinks surface as `OSError(EXDEV)`. |
| Find in Index | `Ctrl+Shift+F` | Search the offline metadata index by name / ext / size. |
| Find in This Folder… | Right-click (also on empty space) | Find Files with this folder (or the selected one) ticked — see *Find Files*. |
| Duplicate Finder | Tools menu, `Ctrl+Shift+D` | Groups indexed files by content hash and moves extra copies to the trash — see *Duplicate Finder* under *Tools*. |
| View Media… / View Selected Media… | Right-click, View menu | Images, PDFs and videos of the folder (optionally recursive) or the selection as overview grid, click-through viewer or slideshow — see *Editors and viewers*. |
| Show / Remove / Export Metadata… | Right-click | EXIF / GPS / XMP / IPTC, Office properties, PDF info, audio / video tags of the selection — or of the whole folder when nothing is selected (subfolders optional) — see *File metadata*. |
| Calculate Size (N folders) | Right-click on folders | Total size, file and folder count of each selected folder, walked in the background through the connection (*Cancel* in the status line); the result table sorts, and the sizes show in the pane's Size column until the folder is reloaded. **Hidden files count**: dotfiles, hidden folders and entries a backend flags hidden are summed like every other entry — as `du` does — whether or not the pane shows them. A link counts with its own size and is never followed; a folder that cannot be read is named in the result and skipped, and an entry whose size cannot be read makes the total a lower bound (the note says how many). |
| Identify Files in This Folder… | Right-click (also on empty space); the button of the *Identify File Type* window | Every file directly in the folder (a selected folder, else the folder shown; subfolders are counted, not entered; hidden files included) identified like *Identify File Type…*, in the background and through the connection, so remote panes work too. Bounded: at most 2000 files, 64 KiB read per file, a 15 s timeout per read, *Cancel*; `file(1)` is not asked. The columns sort: name, detected type, MIME type, the *mismatch* verdict, size, a note — for a disk image its container, partition table and partition count (`Raw disk image, MBR, 2 partitions, 4.0 MiB`; at most 4 MiB read for it) — and, for local files when the `sift` extra is installed, sift's kind. A row opens *Disk Image…* (disk images) or *Properties…*; a double-click picks the one that fits. |
| Analyse with sift / Analyse Folder with sift | Right-click (the folder entry also on empty space), the Actions menu, *Tools → Analyse with sift* | Opens the *Analysis (sift)* dock (sift's sieve icon, `Ctrl+Shift+I`) and explains the file there without a model. Several selected files, or a folder (the selected one, else the folder shown), are offered as one batch for the active LLM profile; *Tools → Analyse with sift* takes the selection, or the folder shown when nothing is selected. sift's own directory summary (`sift --dir-summary`, sift 0.1.96 and later) is not part of the dock: a folder is analysed file by file. Without sift (axross-slim, or a source install without the `sift` extra) every entry says that sift comes with axross-full or the `axross[sift]` extra and links *Help → Features…*. |
| Identify File Type… | Right-click (selection) | One row per entry: the real type from the content (magic bytes via Qt's MIME database, puremagic, a built-in signature table), the MIME type, what the extension claims and a highlighted *mismatch* when they disagree, size, and for text the encoding and line endings. Reads at most 64 KiB per file through the backend, off the GUI thread, with a 15 s timeout per file — a dead remote gives a "timed out" row. Local files also show `file(1)`'s description when it is installed. Scripting: `axross.file_type(b, path)`. |
| Open Terminal Here | Right-click (also on empty space) | Opens a shell in a new terminal pane beside the pane (or in the Terminal Panel, when *Edit → Settings… → Terminal* says so) in the folder: a selected folder, otherwise the folder shown. Local panes get a local shell started in that folder; SFTP / SCP panes get a shell on the same SSH connection followed by `cd -- '<folder>'` (quoted with `shlex.quote`); Telnet, rsh (rlogin), ADB and WinRM panes a shell of their own protocol in the folder (WinRM: `Set-Location`; Cisco IOS: no folder) - see *Terminals among the panes*. Disabled, with the reason as tooltip, on protocols without a shell. |
| Open External Terminal Here | Right-click (local panes) | Starts `$TERMINAL`, else the first installed of x-terminal-emulator, gnome-terminal, konsole, xfce4-terminal, alacritty, kitty, foot, wezterm, xterm — with the folder as working directory, detached, no shell involved. |
| Copy / Cut / Paste | Right-click (Paste also on empty space), `Ctrl+C` / `Ctrl+X` / `Ctrl+V` | Copy remembers the selection for Paste and puts its paths on the clipboard as text for other programs; Cut remembers the selection and removes nothing (the entries are dimmed); Paste in any pane copies the copied entries, or moves the cut ones, into its folder through the transfer queue - see *Transfers*. A cut never pasted leaves everything in place. *More ▸ Copy Path* puts only the paths on the clipboard. |
| Move to Trash | Right-click, `Del` | Universal recycle bin (a folder `.axross-trash` in the connection's home, so it works wherever the connection can rename; read-only protocols and ones without rename - Gopher, LDAP, NNTP, PJL, POP3, SLP, SVN, TFTP, WMI - have none, and there `Del` asks for a permanent delete instead). Runs like Delete Permanently: in the background, with the same second question for hidden entries. A file on a RAM disk (`/run/user`, `/dev/shm`) is not moved into a trash on another disk; delete it permanently. On this machine's disk and over SFTP the trash is a folder only you can open (0700); on S3, SMB, WebDAV, FTP and the cloud backends it is the folder `.axross-trash` at the top of the share, where what you trash has that folder's permissions - Move to Trash, Remove Metadata and the Duplicate Finder say so before they put anything there, and offer *Delete Permanently* or cleaned copies instead. |
| Delete Permanently | Right-click, `Shift+Del` | First counts what will go (folders, files, size, hidden entries) off the GUI thread, then asks - with **No** as the default button, so `Enter` keeps the files. A selected folder that holds hidden entries (dotfiles, or a backend's hidden flag) - or one the check could not fully read - needs a second OK whose default is No. The removal runs in the background: the status line shows the progress, Cancel stops at the next entry - also inside a folder being deleted on a local path, SMB, SFTP or FTP (SFTP removes a folder's files in batches of 16 requests at once and stops after the running batch), and the status line then says how much of that folder went (removed entries stay removed; a server that deletes a whole folder in one request, such as WebDAV or S3, finishes that folder first) - failures are listed per entry, and the folder is reloaded at the end. A path that is already being deleted is refused, also from the other pane. Three deletes ask once more, each with its own explanation and **No** as the default: INBOX on an IMAP server whose folders all live below it (Courier, Cyrus, Dovecot with the `INBOX.` prefix) - Yes deletes those folders, INBOX and its messages stay, because no IMAP server deletes INBOX; a DFS link on SMB - Yes deletes the contents of the share it leads to (named in the question), the link itself stays; and on WinRM/WMI a name made only of dots and spaces, which Windows reads as the folder above it. No deletes nothing. A script says yes with `keep_namespace_root=True`, `follow_dfs_link=True` or `confirm_alias=True`; the agent and MCP clients cannot, they get the explanation and tell you. |
| Show Trash… | Right-click | Restore / permanently-delete dialog. |
| Show Versions… | Right-click | Snapshot browser — Save Version As, Restore as Current. |
| Show Checksum… | Right-click | Native checksum (S3 ETag, Drive md5, ssh sha256sum…) with stream-hash fallback; a local file is hashed with progress and *Cancel*, and where the server's own checksum fails, SHA-256 by reading the file is offered. |
| Extract… | Right-click on a supported archive on the local disk (the entry after *Send to Workspace ▸*) | Same-named sibling folder, cancellable, with the `core.archive` safety guards. Local backends only. |
| Open a member | `Enter` / double-click in the archive view | A member whose content is an Office / OpenDocument file, PDF, e-book, picture, sound or video opens in the system application; anything else in the hex view. *Open with the System Application…* asks first; launchers and scripts are never handed over. |
| Extract Selected | Button in the archive view | On a folder it takes the folder with everything in it - its stored permissions and empty subfolders too. |
| Encrypt / Decrypt with passphrase | Right-click | AES-256-GCM. Decrypt writes a new plain-text file only you can read (0600). |
| Open as root… | Right-click | Local-only; routes through `pkexec`. Hidden when polkit/pkexec are missing. |
| Create XLink… | Right-click | Cross-protocol pointer file. |
| Mount as FUSE (read-only / read-write)… | Right-click | Two menu entries so the mount mode is upfront. Toggles to "Unmount FUSE" while mounted. Files and folders show the permission bits the connection reports (without setuid and setgid; without write bits on a read-only mount). On a read-write mount a new file has the mode it was created with from its first byte, and chmod works. |
| Batch Rename… | Right-click (multi-select) | Find/Replace or regex with live preview + atomic rename. |
| Permissions… | Right-click | chmod dialog with checkbox grid + octal input. setuid, setgid and sticky show as `ls -l` does (`-rwsr-xr-x  (4755)`) in the Permissions column, *Properties…* and *Permissions…*. |

## Find Files

**Search → Find Files…** (`Alt+F7` or `Ctrl+Alt+F`; a pane's right-click
*Find in This Folder…*) searches folders on every open connection at once
— local, SFTP, SMB, S3, … — and optionally the offline index. `Ctrl+F`
stays the pane's live filter.

| Field | What it does |
|---|---|
| Name | Text without `*` or `?` matches anywhere in the name, brackets included (`report` finds `Q3-report.pdf`, `Song [Remix]` finds itself); a pattern (`*.jpg`, `IMG_????.*`, `IMG_[0-9]*`) the whole name, where `[0-9]` is a set. Case and the Unicode form are ignored (`strasse` finds `Straße`, a Mac-written `Ärger` is found). A name search also lists matching folders (category *Folder*), unless Contains, Size or Types is set. *Regex* takes a regular expression instead. |
| Contains | Text inside the file, line by line, in the first 32 MiB of each file - UTF-8, UTF-16 with a byte order mark, and for plain text (not *Regex*) also Latin-1 / Windows-1252; *Regex* and *Case-sensitive* as usual. |
| Types | Any of the ticked presets: Images, Videos, Audio, Documents, Archives, Disk & VM images (dd / raw / img, ISO, qcow2, VDI, VMDK, VHD(X), E01 / AFF, DMG, LUKS…), Crypto wallets (Bitcoin Core / Litecoin `wallet.dat`, Electrum, Ethereum `UTC--…` keystores, Exodus, Monero, MultiBit / Armory, Wasabi, Atomic, Ledger Live, MetaMask / Phantom / … browser wallets), Keys & certificates (PEM / DER, `.p12` / `.pfx`, Java key stores, SSH and PuTTY keys, KeePass), Source code, Email, Databases. Decided by name and folder; for local files whose extension says nothing (`blob`, `wallet.dat`, `UTC--…`) also by the first bytes, and by `sift` when the `sift` extra is installed (`axross[sift]`). Types name file *kinds* — nothing looks for passwords or keys inside files. |
| Size / Modified | `10K`, `1.5M` (or `1,5M`), `2G`; a date range, both days included. |
| Inside archives | Also look into zip, tar, tar.gz / .bz2 / .xz / .zst, single .gz / .bz2 / .xz / .zst files and archives nested in them (3 levels); 7z and rar by member name. A hit reads `archive.zip!/folder/file.txt`. Bounded: 10 000 members and 1 GiB decompressed per archive, 64 MiB per nested archive, the extraction's 100:1 zip-bomb ratio for members of 64 MiB or more (smaller members are not ratio-checked, so a ZIP of a disk image full of zeros extracts); a remote archive is copied (at most 256 MiB) to a private temporary file first. |
| Tag | Only files that carry the chosen tag (right-click → *Tags*); a tagged archive counts for its members. A Smart Folder keeps the tag. Offline-index hits are filtered too. |
| *Hidden files*, *Skip .git, node_modules, caches*, depth | What the walk includes. Symlinked folders are never followed. |
| Look in | Every open pane's folder (the active one ticked), *Add Folder…*, and *Also search the offline index* (names, sizes, dates; no content). |

Results stream in while the search runs (at most 5000; a file below two
ticked folders is listed once); *Stop* or closing the window
cancels it. The columns sort; double-click or `Enter` shows the file
selected in a pane (an archive member opens the archive view), and the
right-click menu has *Open*, *Reveal in Pane*, *Copy Path* and *Send to
Agent*. When the pane's filter or the hidden-files setting would hide the
revealed entry, the reveal clears the filter or shows hidden entries in
that folder (until the pane goes to another one), and the status line
says so.

On a local folder the search uses [`fd`](https://github.com/sharkdp/fd)
to list files and [`ripgrep`](https://github.com/BurntSushi/ripgrep)
(`rg`) to search their content when they are installed (on `PATH`, `fdfind`
on Debian / Ubuntu, or `bin/` next to a frozen build); without them a
built-in walker gives the same results, more slowly. Remote folders are
walked through the connection.

**Save as Smart Folder…** keeps the search in the bookmarks (sidebar and
Bookmarks menu, with a magnifier icon); a click runs it again on the
folders whose connection is open. It is stored in `bookmarks.json` with
the other bookmarks.

**Search → Index Active Folder…** records names, sizes and dates below the
active pane's folder in the offline index — the only way it is filled.
*Search → Find in Index…* (`Ctrl+Shift+F`) searches it in a window that stays
open beside the main window (Ctrl+Shift+F again brings it to the front); the window shows the
index file.

### The offline index

- **What it stores.** One SQLite file with one row per file and folder:
  the connection, the full path, name, size, folder or not, extension,
  modification time and when it was indexed. No file content and no
  checksums — those are the duplicate index (`cas.sqlite`, next to it).
- **Where.** `$AXROSS_METADATA_DB`; else `$XDG_DATA_HOME/axross/metadata.sqlite`
  when `XDG_DATA_HOME` is an absolute path; else
  `~/.local/share/axross/metadata.sqlite`. An index made at that old place
  stays in use as long as there is none at the new one, so setting
  `XDG_DATA_HOME` orphans nothing. `cas.sqlite` follows the same rules
  (`$AXROSS_CAS_DB`). *Edit → Settings… → Search* shows both paths.
- **How it is filled and updated.** *Search → Index Active Folder…* (or
  *Index Current Pane…* in *Find in Index*) walks the active pane's folder
  recursively through its connection — any backend, hidden entries
  included, at most 50 levels and 1 000 000 entries per run, written in
  batches of 500, cancellable (what was indexed is kept). Browsing never
  indexes. Indexing the same folder again updates its rows in place and
  drops the rows of files deleted since — only after a complete walk: a
  cancelled run, or one that hit the entry limit, removes nothing, and rows
  under a folder whose listing failed stay. The MCP tool `build_index` only
  adds; with `prune` it also asks the backend for every indexed path under
  the folder and drops the rows whose file is gone.
- **How it is searched.** Name substring (case-insensitive for every
  script: "ärger" finds `Ärger.txt`, "strasse" finds `Straße.pdf` - also in
  the MCP `search_index` tool), extension, size range, date range, one
  connection. Extension, size and date use SQLite indexes; a name
  substring (`LIKE '%…%'`) cannot use one and reads every row. The search
  runs in the background and the window lists the first 5000 matches (it
  says when there are more).
- **How fast — measured** on the development machine with `/usr` (290 872
  entries, local disk, the machine under other load): first run 125 s
  (about 2 300 entries/s), second run over the same tree 53 s, index file
  98 MiB; a name search 0.4–1.2 s (every row is read; many hits take
  longer), an extension search 37 ms. Good for "where was that file" across
  connections that are offline now; it is no content search (that is
  *Find Files → Contains*, live).

### Find Files and sift

sift (the optional `sift` extra) is a file *analyser*, not a
search engine: it builds no index and has no search — its command line
and API summarise files, and its only store is a cache of summaries keyed
by the file's content hash. Searching folders, by type and inside
archives, is axross' own Find Files (`core.file_search`,
`core.file_categories`, `core.archive`).

- **What Find Files uses sift for.** With the `sift` extra installed, the
  *Types* filter asks `sift.detect` about local files whose name says
  nothing (no extension a preset claims) and maps its kind — image, pdf,
  docx, archive, sqlite, email, source code, … — to a preset. Remote
  files and archive members are typed by name and folder only. There is
  no switch: Find Files uses sift when it is there.
- **Inside archives.** sift lists an archive's members in its summary
  (the Analysis dock) but does not search them. *Find Files → Inside
  archives* does: zip, tar.*, single-file compressors and archives nested
  in them (3 levels), 7z and rar by member name.
- **Where sift's options and features are.** *View → Panels → Analysis (sift)*
  (`Ctrl+Shift+I`; right-click → *Analyse with sift*) explains the selected file: without a model
  automatically, with the active LLM profile on *Analyse with LLM*. The
  dock's *LLM…* button opens *Edit → Settings… → LLM Profiles*, where the
  model servers are set; *Edit → Settings… → Analysis (sift)* holds sift's
  own options (automatic analysis, read limit, time budget, vision,
  context, tags, categories, the cache) and the profile analysis uses. *Help → Features…* shows whether the sift extra
  is installed and offers to install it (`pip install axross[sift]`; a
  frozen build offers the axross-full download instead).
  *Identify Files in This Folder…* shows sift's kind of local files as a
  column of its own.

## Path bar

- **Auto-refresh ◉** subscribes the pane to `core.watch`; debounced
  refresh on backend changes. On by default for local folders (inotify
  through watchdog, or a cheap local poll when the inotify limit is
  reached); off for remote ones, where it would list the
  folder again every 2 seconds - one click turns it on for that pane.
- **Live filter** types into the path bar to filter the listing in
  real time. **Ctrl+F** jumps to the filter field; **Esc** there clears
  the filter and goes back to the list. Esc in the list stops a running
  load first, then clears an active filter, then the selection, then
  drops a pending Cut of that pane.
- **Ctrl+L** jumps to the path field - from the filter field too, and
  Ctrl+F from there back to the filter; **Esc** in the path field drops
  what was typed, shows the current folder again and goes back to the list.
  In a local pane `~` is the home folder and a relative path is below the
  folder shown; a folder that cannot be opened leaves the bar on the folder
  shown (a typed path stays while the bar has the focus). A path holding a
  bidi override or an invisible character stays as it is in the bar, with
  an orange flag at its end; its tooltip names the path as the list shows
  it (such a character as �).
- **Bookmarks** (left dock, or the toolbar's bookmark button) for
  one-click navigation; F8 bookmarks the current path (name, icon,
  colour and group are chosen in the dialog), F12 toggles the dock.
  Bookmarks can be grouped (groups nest and fold on click; the
  Bookmarks menu shows them as hover submenus), reordered by drag &
  drop or Move Up / Down in the right-click menu, and given an icon
  from the built-in SVG set plus a colour. Folders dragged from a pane
  onto the dock (empty space, a group, or between entries) become
  bookmarks there, remote ones with their connection profile. Files
  and folders dropped *onto* a bookmark are moved into its folder (Ctrl
  copies), through the same existing-name check as F5 / F6; a folder
  that is gone or a remote that does not answer is reported and nothing
  is queued, and a remote bookmark without an open connection connects
  first, then transfers. Ctrl+click and Shift+click select several
  entries: they drag together, and the right-click menu moves them
  (*Move to Group*) or deletes them after one question. A group's
  right-click menu sorts it (*Sort* by name, path, name + path or age,
  each also reversed; groups stay first, the order is saved; bookmarks
  from before the creation time was recorded sort last).
  **View → Bookmarks → Manage Bookmarks…** shows the same tree with each
  entry's location and connection and does the same with buttons:
  Edit…, Rename… (F2), New Group…, New Terminal Bookmark…, Move Up /
  Down / to Top, Move to Group, Sort, Delete… (Del, for a selection).
  It works on the same store, so the sidebar and the menu change at once.
  Bookmark groups nest up to 16 levels; a group any deeper is refused.
  A bookmark made by a newer axross whose kind this version does not know
  opens as a folder and is saved as it is, with every field this version
  does not know. Entries that cannot be read are kept in
  `bookmarks.json.unreadable-<time>-<id>` before the next save.
- **Document bookmarks** keep one file (`.txt`, `.md`, `.pdf`, office
  documents, e-books - any regular file). Add them with *Bookmark
  Document* in a file's right-click menu (*More ▸*, also for several
  selected files), with *Bookmarks → Bookmark Selected Files* (Ctrl+Shift+O)
  for the files selected in the active pane, by dragging files into the sidebar (empty space, a
  group or the **Documents** section), with *File → Bookmark Document* (Ctrl+Shift+O there too) in
  the editor, *View → Bookmark Document* in the Markdown viewer, or the
  *Bookmark Document* button of the media viewer (PDF). The same file is
  not bookmarked twice. They are listed under **Documents** in the sidebar,
  *Manage Bookmarks* and the Bookmarks menu (the menu shows 25 entries a level, then
  how many more there are). A click opens the file in the
  viewer a double-click uses - it is never run. The right-click menu has
  *Open*, *Edit File*, *Show in Folder*, *Copy Path*, *Rename…*, *Bookmark
  Properties…* (icon, colour, group) and *Delete Bookmark*, which removes
  the bookmark only, never the file. A document on a server connects
  through its profile first (without a saved connection it is not
  bookmarked); no password and no temporary copy's path is stored. A file that is missing or moved is reported when you open it, with
  *Show Folder*, *Choose File Again…* and *Delete Bookmark* - drawing the
  list never looks at the files. A PDF opens at its first page. Older
  axross versions keep document bookmarks as they are; a click there
  reports that the path is no folder.
- **Terminal bookmarks** open a shell instead of a folder: a local
  shell, one on an SSH (SFTP/SCP), Telnet, rsh (rlogin), ADB or WinRM
  profile, or one on a bare host —
  *SSH Host (no profile)*: host or IP address, port (22), user, an
  optional key file — optionally changing into a working folder. Make one
  with the ☆ button of a terminal pane (*Bookmark this Terminal*) or
  *New Terminal Bookmark…* in the sidebar's right-click menu; a click
  opens a terminal pane beside the active pane. A bookmark never holds a
  credential: a profile bookmark names the profile; a host bookmark
  connects like Quick Connect — in the background, asking whether to
  trust an unknown host key (known_hosts, never accepted silently), using
  the key file or else a running ssh-agent, asking the password when
  neither gets in and the key's passphrase when the key is encrypted;
  nothing typed is stored, and the proxy of *Settings → Network & Proxy*
  applies. A profile that is gone or has no shell, or a host that is no
  host name, is reported and nothing opens. A host bookmark's shell is
  not part of the saved layout. Terminal bookmarks are listed apart from
  the folders, under **Shells** in the sidebar and the Bookmarks menu (with
  their groups); a bookmark made from a shell keeps its shell history mode
  and - when ticked - its font, size and colour scheme. The store is the
  same file as before: an older bookmark file shows its shells there as
  it is.
- **Folders load in the background**: opening a folder, going up /
  back / forward, refreshing or typing a path keeps the current
  listing usable; the status line shows *Loading …* with a Cancel
  button (Esc works too), and a new click replaces a load that is
  still running. A failed or cancelled load leaves you where you
  were. Auto-refresh updates quietly and never interrupts you.
- **File list**: **Backspace**, the Up button and `..` open the parent
  folder with the folder just left selected, so Return goes back into it;
  invisible characters in names (zero width space, line separators, tag
  characters) are shown as �, right-to-left marks stay; hovering a name
  shows it in full (in the info card while that is on); dragging from
  empty space draws a selection box (Ctrl adds); dragging a column
  header moves the column, and every pane opened later shows the new
  order; the divider right of *Name* moves space between *Name* and the
  next column, down to the width *Name* needs; a double-click on a
  divider fits the column to its entries (the
  rows in view and the longest ones of the folder, fast in any folder;
  on *Name*'s divider it only widens *Name*, taking the room from the
  next column); the right-click menu on the header lists the columns in
  their order to show or hide them; the back / forward mouse buttons walk
  the folder history and a wheel click opens the row under the pointer.
- **Sorting**: a click on a column header sorts by it, the next click
  the other way round; `.` and `..` stay on top and the folders before
  the files. **Size** and **Modified** start with the biggest or newest
  first and have two more steps: the third and fourth click mix the
  folders in with the files - by *Modified* the newest (then the oldest)
  entry comes first, folder or file, by *Size* the biggest (then the
  smallest) file, with folders whose size was not measured (*Calculate
  Size*) at the end. `..` stays on top and equal values go by name. The
  header's label then gets a `*`, its tooltip, the screen reader's name
  of the column and the status line say *folders mixed in*, and the
  fifth click starts over. Another column
  starts with the folders on top again; *Name*, *Permissions* and
  *Owner* keep their two steps. The sort stays while the pane is open,
  also in other folders.
- **Columns in a narrow pane**: the columns fill the pane, *Name* taking
  what the others leave. In a narrower pane the other columns shrink
  down to their content and header first, then *Name* down to what it
  needs; narrower still, no column is hidden - the pane scrolls
  sideways. A horizontal scroll bar appears, **Shift+wheel** and a
  sideways wheel or touchpad scroll right and left, the wheel alone
  scrolls up and down, and moving with the arrow keys keeps the current
  cell in view. Columns you hid stay hidden and widths you dragged stay;
  resizing the pane writes nothing to the column settings. While the
  pane scrolls, the divider right of *Name* (dragged or double-clicked)
  widens *Name* itself, for this session. The archive preview, the
  Transfers list and the search results scroll the same way instead of
  cutting their columns below the header labels.

## Editors and viewers

Every viewer, editor, dialog and extra window has its own title bar: its
icon and name, then `_` (put it into the dock bar), the maximize button
and [x]. The window manager draws none of its own (the window is
frameless): a drag on the title bar moves the window, a double-click
maximizes or restores it, and the thin edges resize it. *Settings →
Appearance → axross's own title bars* switches back to the window
manager's title bar and buttons, for open windows at once.
[x] closes the window, the button left of it maximizes it over the whole
screen and restores the size it had before. `Ctrl+M` does the same, and so does
the title bar's Maximize button. In a dialog, a left drag on the rest of
that top row moves the dialog, and a left drag on a floating panel's
title bar moves the panel - also where the window manager draws no title
bar (spectrwm, other tiling setups) or keeps the window maximized
(spectrwm's `fullscreen` layout), and on Wayland: axross then asks the
window manager to move it. A double-click on a floating panel's title
bar docks it again.

What a double-click (or `Enter`, *Open*) opens depends on the file
alone, never on where it lies: Markdown in the Markdown viewer, a
picture in the image viewer, a PDF or a video in the media viewer, a
sound file in the media player, a font in the font preview, an archive
(ZIP, tar) in the archive view, a SQLite database (told by its first
bytes) in the SQLite browser, an office document or a HEIC picture in the
desktop's application (axross has no viewer of its own for them; *Open
With ▸ Preview Archive* still lists a .docx), other binaries in hex, text
(HTML too; *Open With ▸ Open Rendered (Safe)* draws it without loading
anything it names) in the editor; a file whose name says nothing is told by its first bytes (a
PNG without an extension opens as a picture), a known text name is text.
F3 opens the same, the editors read-only. On a server, a phone or the
RAM workspace the image viewer, the archive view, the font preview, a
video and the desktop's application get a private copy (only you can read it,
in axross's spool folder) fetched with a progress window and Cancel;
larger than 64 MB it is fetched after a question. The system
application's copy is read-only: what that program saves is not written
back to the server (copy the file to a local pane to edit it there). The
text and hex editors and the SQLite browser write back themselves, after
a look whether the file changed meanwhile. The copy goes when the
picture is decoded, when the archive view closes or shows another
archive, and at the latest when axross exits. A remote file dragged into
another program arrives as such a copy: the first drag fetches it in the
background, the next one hands it over. A security mode without previews opens
pictures, PDFs, videos and databases in the editors, everywhere alike.

- **Text editor** (built-in) — every file opened for editing is a tab
  of one editor window (F4 or *Open With ▸ Open as Text* in a pane, local or remote): syntax
  highlighting (Pygments; the language by name or `#!` line, changeable
  in the status bar), line numbers, find and replace with regex, case
  and whole word (Ctrl+F / Ctrl+H, F3), go to line (Ctrl+G), wrap, zoom,
  line endings (LF / CRLF / CR) and encoding (UTF-8, UTF-8 BOM, Latin-1,
  UTF-16) under *Format*, Save / Save All. *File → New* (Ctrl+N) starts
  an untitled tab, *Open…* (Ctrl+O) picks local files (remote files open
  from their pane), *Save As…* (Ctrl+Shift+S) writes a local tab to a
  local file and a remote tab to a path on its own backend, asking
  before it replaces a file; Save All is Ctrl+L. Enter keeps the line's
  indentation, one level more after `:` (Python, YAML) or `{` (brace
  languages). *Tools → Text Editor* opens the window without a file.
  Highlighting runs in a separate process: a file that cannot be
  coloured within 60 seconds stays plain text until another language or
  file is chosen, and the window never waits for it more than a second.
  A save keeps every untouched
  line's own ending, a BOM and no-break spaces, writes atomically and
  asks first when the file changed since it was opened; the pane showing
  the folder refreshes. Closing a tab or the window with unsaved
  changes asks Save / Discard / Cancel; closing the last tab closes the
  window, and its menu bar carries the maximize and [x] buttons.
  *File → Close Window* (Ctrl+Shift+W) closes the window, *File → Quit*
  (Ctrl+Q) quits axross as the main window's Quit does - asking about
  running transfers and unsaved tabs first, Cancel keeps everything; in
  axross-markdown it closes every window of the program. A line
  longer than 200 000 characters opens wrapped; past 1 000 000 the file
  also opens read-only, with a note and *Edit Anyway*. A line with no
  place to break is wrapped anywhere; opened without the main window, the
  file is read in the background ("Loading…").
- **Hex editor** — useful for triage on remote files.
- **Open size limit** — the text / hex viewers read the whole file,
  so there is a cap: 32 MB by default, changeable under
  *Edit → Settings… → Files & Panes* (1–4096 MB, stored in `settings.json`).
- **SQLite browser** — a double-click or Enter on a SQLite database opens
  it in a window of its own: its tables, views, indexes and triggers on the
  left, the rows of the chosen one on the right. A database is told by its
  first 16 bytes, not its name: a file called `.db` that is none still
  opens in the hex viewer, and *Open With ▸ Open as SQLite Database* (also
  *Pane → Open as SQLite Database*) opens any file. F3 opens it read-only
  (in a window of its own when it is already open for writing).
  - **Local and remote.** A local file is opened where it is, read and
    written. A file on any other connection (SFTP, S3, WebDAV, ADB, an MTP
    phone, …) is downloaded into a private temporary copy (asked first above
    64 MB) and, in this version, only read: the window says *Remote
    database: read-only in this version* and offers no switch - to change
    one, copy it to a local folder, edit it there and copy it back. Writing
    a remote database back is planned for a later release. A local path
    that is a remote file system's mount is handled the same way - copied
    into a private copy and only read, nothing written there (not even
    SQLite's `-shm`) - and the window says which: an MTP phone's folder
    (axross's own or a desktop's `gvfs/mtp:` one), any other GVFS mount, a
    FUSE mount (sshfs, rclone, *Mount as FUSE*), a network file system (NFS,
    SMB/CIFS, 9p, Ceph, …), a folder shared with a host or a virtual machine
    (vboxsf, virtiofs, WSL's drvfs, …); a FUSE file system on a local disk (NTFS,
    exFAT) is a local disk. Until the path has been looked at, the window
    says *OPENING…*. (An upload an earlier version left unfinished is reported
    once, with every file it may have left on the server and how to put the
    old state back; nothing is done about it automatically.) The copy is
    removed when the window closes.
  - **Data.** Rows come a page at a time (200; *Settings → Files & Panes →
    SQLite browser*), more as you scroll - never a whole table. A click on
    a header sorts, the cell above each column filters (`abc` contains,
    `=abc`, `<>abc`, `<5`, `>=5`, `NULL`, `!NULL`), *Go to* (Ctrl+G) starts
    at a rowid - all of it done by SQLite, not in memory. The row count is
    read in the background. A cell shows what is stored: `NULL` in grey, a
    BLOB as its size and first bytes, and the status line names the storage
    class (SQLite types values, not columns: a text in an INTEGER column
    is shown as text, and said). A double-click on a BLOB or a long text
    opens the cell: the text to edit, a hex dump, a picture where the BLOB
    is one, *Save to File…* and *Load from File…* (a text the editor would
    hand back changed - CRLF line ends, a no-break space, a line separator -
    is shown, not edited: *Store as NULL* still applies, another text is
    set with an UPDATE in the SQL editor). A change of the cell window that
    is not stored - the row changed meanwhile, by an earlier change of its
    own, a trigger or another program - opens the window again with what
    was typed and what of the row differs (where the row is no longer
    shown, the text goes to the clipboard). The right-click menu acts on
    the row of the table it was opened on, or says it is no longer there
    (*Open Cell…*, *Filter by This Value*, *Sort by This Column* - sorting
    from the keyboard -, *Duplicate Row*); *Set to NULL* and *Delete Rows…*
    act on the selection - *Delete Rows…* at most 2,000 rows at once, *Set
    to NULL* at most 200 rows (2,000 cells), and it says so when it stops
    there - and do nothing when the rows were read again while the menu
    was open. *Set to NULL* is one change for all its rows: it leaves out
    the INTEGER PRIMARY KEY, a WITHOUT ROWID table's key and NOT NULL
    columns (said under the grid), and a row it cannot set takes the whole
    change back, said once. *Copy* takes at most 5,000 rows and 8 MB of
    text (it says when it stops there); a large copy is made in the
    background, said under the grid, and is dropped when other text is
    copied, another table is shown or the window closes meanwhile. Of a
    table with more
    than 256 columns, *Columns…* chooses which are shown.
  - **Changes wait for Commit.** Edit a cell in place, *Add Row…*
    (Insert), *Duplicate* (Ctrl+D: the selected rows, at most 200, as one
    change; the current row when none is selected), *Delete…* (Delete),
    *Set NULL* (Ctrl+0): every change joins one pending transaction. The bar shows
    how many wait, the *Changes* tab lists them with their statements,
    *Undo Last* (Ctrl+Z) takes the newest back, *Revert* all of them, and
    *Commit* (Ctrl+S) writes them. Until then other programs see the database as it
    was - and cannot write to it: the window holds its write lock while
    changes are pending (after a large change they may not even read it),
    so commit or revert soon. A row is changed only while it still holds
    what was read: changed by another program meanwhile, the edit is
    refused and the rows are read again; through a view, only when exactly
    one row of the view holds those values. Other SQLite programs are kept
    in order by SQLite's own locking.
  - **Do not let another program copy or move a file over a database while
    it is open here** - SQLite itself requires that (sqlite.org,
    *How To Corrupt An SQLite Database File*). axross refuses to commit
    when the file was renamed over, moved or deleted (it looks at the
    file's identity, at Commit), and offers *Save a Copy…* and *Revert*.
    No overwrite in place (`cp other.db app.db`) is detected: a commit
    after one writes into the other file and can damage it. A pending change
    is kept in memory, not in the file, up to 256 MB; a file moved over the
    database meanwhile is not damaged by it. A larger change is partly
    written into the file before Commit, as SQLite does, and the line under
    the bar says so: until Commit or Revert, a file another program moves
    over the database is then damaged when it is next opened. Commit or
    revert before another program replaces the file. *Refresh* (Ctrl+R) of
    a working copy fetches the file again, once nothing is pending. *Database ▸ Save a Copy…* writes the database as the
    window shows it - the pending changes included - to a new file at any
    time (with nothing pending, SQLite's own page copy, exact): built under a
    temporary name beside it and renamed into place,
    never over a database another axross window has open, nor over a file
    with a journal or log beside it (the next program would play that into
    the copy). *Refresh* (Ctrl+R) opens the file that has the name now,
    once nothing is pending. Should SQLite roll the pending changes back by
    itself - at Commit on a full disk, at a statement that runs out of
    memory, at a stopped write - the window says so at once, and what they
    were is put into the SQL editor as a script, to run again once the
    cause is gone; Commit never reports changes it did not write.
  - **Backups.** Before the first change of a local file a backup copy is
    written beside it (`name.axross-date.bak`, written under a temporary
    name and renamed when whole; a setting); only the newest three of
    those are kept (*Backups kept per database*, 0 keeps all) - a `.bak` of
    your own is never touched. A backup that cannot be written (a full
    disk) asks whether to change the database without one. A database with triggers says so
    first - they run when rows are written.
  - **Schema.** Columns, types, keys, defaults, foreign keys, indexes,
    triggers and the `CREATE` statement; *Create Table…*, *Rename Table…*,
    *Add / Rename / Drop Column…*, *Create Index…*, *Drop…*. What SQLite
    cannot alter in place (a column that is indexed or part of a key) is
    said; the browser does not rebuild tables.
  - **SQL.** An editor with highlighting, a history per database, values
    for `?` and `:name`, *Explain Query Plan*. F5 or Ctrl+Return runs the
    script (or the selected part), *Stop* interrupts it. A script too long
    for the editor - over 2,000,000 characters or 10,000 lines, a line over
    100,000 characters, or long lines of over 300,000 in all, judged by what
    the editor would hold after a paste - is loaded aside: its start is
    shown, Run runs all of it, more pastes join it, and *Discard Loaded
    Script* gives the editor back as it was before (nothing typed is lost;
    closing asks while such a script was not run). A script from the history
    replaces the editor's text as one edit Ctrl+Z takes back. A script that
    changes the database runs inside the pending transaction and asks first
    when it drops something, deletes or updates every row, or is more than
    one statement. `ATTACH`, `VACUUM`, transaction statements and the
    pragmas that weaken a protection are refused - `journal_mode` `OFF` or
    `MEMORY` and `synchronous=OFF` too: they give up atomic commit, and
    Revert could leave half a change in the file. Stopping a statement
    that writes makes SQLite roll back the whole pending transaction, not
    only that statement: with changes pending, the window asks first.
  - **Database.** Page size, encoding, journal mode, journal files, the
    protections in force, and *Integrity Check*, *Quick Check*, *Foreign
    Key Check*. *Database ▸ Import CSV…* (a preview with guessed delimiter,
    encoding and types) and *Export…* (the shown rows or result as CSV,
    JSON or SQL; the whole database as an SQL script, with its
    `user_version` and `application_id` and its FTS and R*Tree tables) -
    never onto the open database itself.
  - **Read-only** is how a database opens when the file cannot be written
    or the setting says so; the badge shows it and the button beside it
    switches (the line under the bar says why when there is none). A
    database of a profile flagged production, or one opened from an
    archive, is only read here, with no switch at all: take the flag off
    the profile, or export a copy. An empty file opens read-only, as no
    database yet: *Make Writable…* turns it into one with the first change.
    A database in WAL mode only looked at is opened read-only as SQLite
    opens it for any reader, and the `-wal` and `-shm` that makes are
    removed again at close when no other program uses them; only where
    its folder takes no such file is it opened *immutable*, and read anew
    once another program has written it. One window writes a file at a
    time. In a
    narrow window what does not fit goes into *More* (*Go to rowid…* too),
    and below 640 pixels the schema list folds away (*Database ▸ Schema
    List* or Ctrl+F brings it back; folded by you, it stays folded); in a
    low one the tab scrolls. The state of the database - production, a
    remote or read-only file, a working copy - stays in at most two lines
    under the bar, *Details…* says all of it. Escape empties a field with
    text, else closes the window (in the SQL editor it does nothing).
  - **A database from somewhere else is treated as hostile.** The SQL in
    its views and triggers may not call functions with side effects or
    load extensions, no other file can be attached, every statement has a
    Stop, any read - a page, a count, an export, a copy, a cell - that
    needs more than 3 GB of SQLite's memory is stopped (the pending changes
    stay; a statement that writes, a TEMP table too, is never stopped by
    it), a value a view, a statement of the SQL editor or a generated
    column computes or reads
    may be at most 256 MB - a table's stored value read through them too
    (read it in the table's own grid, which reads any value, or with
    `length()` or `substr()`) -, and a
    TEMP table or view may not take the name of a table of the file (it
    would take its place). One row is made whole before it can be
    stopped: its memory is bounded by 256 MB times its columns. (SQLite's
    `printf()` and `format()` give NULL for a longer value, not an error:
    such a value shows as NULL.) A pipe, a device or a folder by the name
    of the database, its journal, its WAL or its shared memory is refused
    in words - when it appears while the window is open, before the next
    read or change, which would wait on it for good. A file
    whose views, triggers or
    foreign keys are chained deep enough to crash SQLite is not opened. Nothing of it runs on the
    window's own thread.
- **Markdown viewer** — F3 / double-click on a `.md` / `.markdown` /
  `.mdown` / `.mkd` file, local or remote (F4 still edits it): GitHub's
  Markdown (tables, task lists, strike-through, autolinks, footnotes)
  with the headings in an outline beside it that follows the place you
  read, highlighted code, Mermaid flowcharts and sequence diagrams drawn
  as pictures (a click shows one whole; right-click *Copy Mermaid Source*;
  one the program cannot draw, or that is too big to lay out in 1.5 s, is
  shown as its source with a line saying why), zoom (Ctrl +/-/0), find (Ctrl+F marks every
  match and says which of how many; Enter or F3 the next, Shift+Enter or
  Shift+F3 the one before), Reload (F5) and Edit (F4). Ctrl+wheel, Ctrl++
  (or Ctrl+=) and Ctrl+- zoom the text between 25 % and 400 %; the button
  shows the level, and clicking it (or Ctrl+0) restores the original
  size. A local file is
  shown anew when it changes on disk, where you were stays. *Export*
  saves the page as HTML (its images inside it, nothing it could load
  from elsewhere) or PDF, or prints it (Ctrl+P) - the whole page, with
  progress and *Cancel*, while the window stays usable. In a PDF (and on
  paper) a box that crosses a page break (an alert, a code block) is
  drawn between the page margins on both pages. A long file shows its start at
  once and is laid out in parts while you read ("Rendering… 40 %"). A
  long text with inline footnotes (`^[...]`) is shown a part at a time,
  like other long texts (unless a note runs over a line end or holds
  code). A
  jump goes straight to its place - dropping the scroll bar, Find (from the
  top of what you see, also after scrolling away from the last match; its count reads "12+" until the page is complete),
  a link to a heading, Ctrl+End, a reload - and the parts in between
  appear as you scroll to them, without moving what you read. Select All,
  Export and Print take the whole page. A match or a `#…` link inside a
  folded `<details>` opens it; Find counts and reaches those matches in
  page order. A table too wide for the text grows past it and the page
  scrolls sideways instead of breaking its words. Reload (also when the file changes),
  folding, zoom and resizing keep the place you read, and a reload shows
  the old page until the new one is there; Find goes in page order and
  wraps round; Select All and Copy work at once, also on a long page, and copy exactly
  what the page shows (formulas as their TeX: `$$…$$` on a line of its own,
  `$…$` inline, a list item with its number or bullet, a table row with its
  cells tab-separated - dragging and the selection
  clipboard give the same); the outline lists
  every heading from the start. Below 700 px the outline hides itself
  (*Outline* brings it back); the window goes down to 440 px. Right-click a heading in the
  outline for *Copy Link to Heading*, a code block for *Copy Code Block*.
  Links open in the same window - another Markdown file at the heading
  its `#…` names, a folder's README, a text file as text, an image at
  its own size - and Back / Forward (Alt+Left / Alt+Right, the mouse's
  buttons) go through them. A link above the document's folder opens
  only after a question (No is the default), a secret file never. A web link opens in the browser (a `mailto:`
  link in the mail program) only after a question that shows its real
  address (and not at all in the `paranoid`
  security mode) - a look-alike host (Cyrillic, mixed or Latin look-alike letters) is shown
  and linked in punycode (`xn--…`), also as the text of a `www.…` or e-mail link
  and in the mail question; anything else (`file:`, an absolute path, a secret
  file) is named in the status line, not opened.
  What the file holds is shown, never run: of raw HTML only a short list
  of harmless tags is kept (`<p align>`, `<img>`, `<br>`,
  `<details>`/`<summary>` (folded unless it says `open`; a click on the
  summary opens or folds it), `<kbd>`, `<sub>`/`<sup>` and the like; scripts,
  styles and frames go with their contents, other tags go and their text
  stays), nothing is loaded from the network (a remote image or badge is a
  small "▣ alt text" chip (in the terminal "🖼 alt text"), its address in
  the tooltip; an image
  embedded as `data:` is shown), images are read only from the file's folder and
  the folders below it (no parent folder, no absolute path, no `file:`),
  only regular files, never a secret file, at most 8 MiB and 40 million
  pixels each and 200 per file. In the editor, *View → Markdown Preview*
  (Ctrl+Shift+M) shows the text rendered beside it and follows the
  typing (after a pause): the editor's preview keeps the line you type at
  in view, also in long texts and in texts without headings.
  With markdown-it-py installed (axross-markdown brings it), the viewer
  shows the full set - footnotes (numbered as on GitHub: a reference to a
  note that doesn't exist stays as written, each citation has its own way
  back), definition lists, front matter (simple `key: value` as a
  table, as on GitHub; other YAML in a labelled box), aligned
  tables, GitHub's alerts (`> [!NOTE]` …), math set like KaTeX (`$x^2$`:
  italic variables, upright function names, large sums and integrals with
  their limits, stacked fractions and binomials, stretching brackets,
  matrices and cases as grids, `\tag` numbers at the right (in `align` rows too),
  `\overset`, `\cfrac`, `\substack`, `\not`, `\boxed`, `\color`; without a maths font installed a serif
  face, and a formula nested too deeply or too long is shown in its line
  as text), emoji
  shortcodes (`:tada:`), bare `https://…`, `www.…` and e-mail addresses as
  links, code in GitHub's colours - for light and dark themes; without it
  Qt's own Markdown is used, with the same allowed HTML, alerts, emoji,
  reference links and math (also in code blocks of the language `math`), but `<details>` always shown open.
  Huge blocks (a log of 100 000 lines in a fence, thousands of formulas) never
  freeze the window, also inside a list item, quote, alert, definition or
  note, and raw HTML tables and lists: such a block stays where it is and is
  laid out in pieces as you scroll. A heading, table row or term with more
  than 100 formulas shows the rest as TeX, with a note. A heading's or a
  table cell's text longer than 2,000 characters is cut with "…" in the
  window (the notice says so); the editor shows the whole line. A
  footnote cited many times shows its first 20 ways back, followed by
  "and N more". Code longer than
  500 lines or 40 000 characters is shown on its grey ground without a box.
  Code blocks are coloured in a separate process; one that takes longer
  than 5 seconds is shown without colours.
  Lists nested deeper than 16 levels and quotes deeper than 8 are shown
  flatter ("Laid out flatter"), in every view. A long Copy runs in pieces
  ("Copying… 40 %"); a reload during it cancels it and says so. `<a id>` / `<a name>` anchors may hold digits and dots
  (`#26.8.0`), footnote labels match regardless of case, and GitHub's
  `` $`…`$ `` is a formula too, as is `$$ … $$` with spaces inside.
  `$$…$$` on lines of its own is a display formula, also right after a
  line of text or an alert's `[!NOTE]` line, as on GitHub. Math
  covers KaTeX's common symbols, single-token arguments (`\frac12`,
  `\sqrt5`), `\choose`, `\bigcup`, `\lbrace`, `\ket`, `\mathscr`,
  `\operatorname*` and nested scripts; `\cfrac`, `\overset`, `\underset` and `\stackrel` are stacked
  in display formulas only (inline and in the terminal they are written
  beside), and a command it does not know is shown as written. A file that
  is not UTF-8 is read as Windows-1252 / Latin-1. A text the parser cannot
  read (or that takes it too long) is shown as written, with a notice
  saying why - never a blank page or a hang. A file that cannot be read
  shows the reason in the page. A formula nested more than 64
  groups deep is shown as its TeX with the note "(nested more than 64 deep:
  shown as written)". An image whose address is not allowed (`file:`, or
  a `data:` address that is no image) is a box naming it, a file that is
  not text is said to be one, and an emoji shortcode no installed font can
  draw stays as written; Export HTML keeps relative links such as
  `notes.md`. In a terminal, `axross-mdcat FILE.md` (axross-markdown)
  shows the same in colour, with links and pictures where the terminal
  can show them; `--watch` shows the file anew when it changes (if the
  file does not exist, it says so and waits until it appears), `--toc`
  lists its headings; a long file is written as it is rendered; an
  ordered list of task items keeps its numbers (`1. ☐ a`). The
  standalone `axross-markdown [FILE…]` opens the viewer; `--term` (the
  terminal output, with mdcat's options), `--html FILE|-` (an HTML page),
  `--help` and `--version` start no Qt, and an unknown option is an error.
  On Windows, `axross-markdown.exe` opens no console window; the terminal
  view is `axross-mdcat.exe` (or `axross-markdown --term` from a console),
  and its output into a pipe or a file is UTF-8.
  When a system library the window needs is missing (libEGL on a minimal
  Linux), it names the library and the package that provides it and
  points to `--term` / `--html`. The viewer's *View → Theme* (Alt+V)
  colours the page - its ground, text, headings, links, code, quotes,
  tables, alerts and formulas - in one of twelve themes: Light, Dark,
  Sepia, Solar Light, Solar Dark, Arctic, Retro, Night Violet, Slate,
  Paper, High Contrast Light and High Contrast Dark. Every one of them
  keeps body text and links at WCAG AA contrast, and the two High
  Contrast themes at AAA. *Automatic (as axross)*, the default, follows
  axross's own theme, light or dark. The choice applies to every open
  viewer and the editor's preview, and axross keeps it in its settings.
  A switch is a single change, with no flash: the page keeps its old
  colours until it has been laid out in the new ones. The standalone
  axross-markdown has the same menu, keeps the choice in
  `~/.config/axross-markdown/settings.json`, and sets the window's own
  colours: there is one theme for the page and the window (Automatic
  follows the desktop's light or dark scheme; an old separate window
  theme is ignored). Its one-file programs update
  themselves from signed releases (*Help → Updates*: off, tell me, or
  install automatically; `--check-update`, `--update`).
  `axross-mdcat --theme NAME` uses the same themes in the terminal, and
  `--list-themes` lists them. In the terminal a link longer
  than 2083 characters is shown as its text, a table of more than 500 rows
  is drawn as it goes, and one of more than 64 columns is shown as written
  (the end of the output says so). axross-mdcat stops as soon as the
  program it writes into has ended (`… | head`); if its output cannot be
  written (a full disk), it says so and exits with status 1. It draws at
  most 200 pictures of a text, like the window; after that it says the
  rest are not drawn.
- **Image viewer** — F3 / double-click, MIME-allow-listed, size-
  capped to keep Qt's allocator happy. Ctrl + / Ctrl - (or `+` / `-`,
  Ctrl + wheel) zoom. Every picture opens fitted to the window and stays fitted when
  the window is resized, until you zoom; Ctrl+0 (or `0`) shows 100 %, `F` fits again.
- **PDF** — F3 / double-click opens the PDF on its own in the media
  viewer below (needs QtPdf; without it, or in the `paranoid` security
  mode, the hex editor opens instead and the log says why).
- **Media viewer** — *View → View Media…* or right-click → *View
  Media…* on the folder (*View Selected Media…* for a selection of
  files and folders). Choose the types (images incl. SVG, PDFs,
  videos via QtMultimedia), whether to include subfolders (depth
  1–32; at most 5000 files, symlinked folders are not followed,
  unreadable folders are skipped and counted) and how to start:
  **Overview first** (thumbnail grid with filter, sort by name /
  date / folder and a size slider; Enter or double-click opens an
  item), **Start slideshow** or **Click through**. In the viewer:
  Left / Right / PageUp / PageDown / Space go to the previous / next
  file (stopping at the first and last item; also inside a PDF, and
  the slideshow only turns pages of a PDF opened on its own; holding an
  arrow key turns at most three pictures or pages a second). **A video** has its
  own bar under the picture (play / pause, a seek slider with the elapsed
  and total time, -60 / -10 / +10 / +60 s, frame step while paused, volume
  and mute, speed 0.5-2x, loop, fullscreen) and its own keys, so Left /
  Right / Space do not leave it: Space or K pauses, Left / Right (or J / L)
  skip 10 s, Shift 60 s, Up / Down change the volume (Shift: by 10), M
  mutes, Home / End jump to the start / end of the video, `,` / `.` step one
  frame while paused, `[` / `]` change the speed, R repeats, F or F11 is
  fullscreen (the bars hide after 3 s of quiet there; Esc leaves
  fullscreen first). **PageUp / PageDown, Alt+Left / Alt+Right and
  Backspace (previous) always go to the previous / next file**, also while
  a slider or button of the bar has the focus; a click on the picture
  pauses, a double-click toggles fullscreen. The volume and mute you
  choose are kept (Settings > Audio, "Media preview") and the next
  video starts there; the slider is perceptual (the lower half is not
  silent). Ctrl+F1 lists the keys. A PDF is
  opened and drawn in a separate process: a page that takes longer than
  15 seconds, or makes it crash, is shown as the reason, and the other
  pages are still drawn; a page that could not be drawn is tried once
  more when you turn back to it. Pictures are decoded in a separate
  process too (a few kept running for the next ones): a picture that
  takes longer than 30 seconds, or makes the decoder crash, is shown as
  the reason. The image viewer and the pane's Thumbnail View decode the
  same way. Before a video plays, ffprobe (when installed) opens it in a
  separate process: a video whose check crashes or does not finish in
  10 seconds is not played, and the reason is shown. A PDF with more than one
  page gets a page control `← n / m →` in the button bar; Up / Down
  turn its pages. Home / End, F11 fullscreen, Ctrl+M
  maximize / restore (the window remembers its last size, position
  and maximized state for the next open), wheel (on a PDF Ctrl + wheel),
  Ctrl + / Ctrl - or `+` / `-` zoom (on a fitted PDF from the size it is
  shown at), Ctrl+0 100 %, `F` fit, `1` 100 %, `R` rotate, `S` slideshow
  (interval in seconds; the slideshow loops, a video plays to its
  end), Esc back to the overview, Esc again closes. **Delete**
  moves the shown file (or the selected tile) to the trash after a
  question where its connection has one (on a share whose trash sits at
  its top it says so, as the pane does); **Shift+Delete** deletes it
  permanently after its own question (default *No*);
  dragging the image or a tile onto a pane moves it there, Ctrl
  copies - the same as a drag out of the pane the viewer came from
  (a zoomed-in image pans instead). The image viewer does both too.
  Works on every
  backend: remote files are copied to a private temp directory up
  to the *Open Size Limit* and removed afterwards; an item that is
  too large, encrypted or broken shows the reason instead. SVG is
  rendered only when it has no DOCTYPE/entities, scripts or
  references outside the file, and in a separate process that is
  stopped after 10 seconds - also an SVG named like a picture
  (`x.png`); the pane's Thumbnail View draws SVGs the same way, and the
  first page of a PDF; its thumbnails are cached in
  `~/.cache/axross/thumbnails`, readable by you alone, at most 20 000 of
  them (the least recently used go first). In a Markdown file
  an SVG picture goes through the same checks and process (30 seconds for
  all of a document's SVGs together), and a "picture" that is really a PDF
  or PostScript is not shown, in the terminal either. `paranoid` mode blocks the viewer.
  `I` (or the *Info* button) shows the current item's metadata in a
  side panel, with *Remove metadata* — in the image viewer too.
- **Media Player** (bundled extension; its toolbar button or
  *Extensions → Media Player* offers to switch it on) — a dock that plays MP3, WAV, Ogg Vorbis, FLAC, Opus,
  AAC and more - and internet radio: *URL…* adds a stream by its
  http / https address (a radio station's .m3u playlist names them too;
  a stream has no position to seek to). Add tracks with right-click →
  *Play in Media Player*, *Add…*, or by dropping files and folders from a file pane or the
  desktop onto the playlist (folders add their audio files sorted, at
  most 2000, 6 levels deep, links to folders followed once; .m4b,
  .wv, .webm and other formats the engine plays count; what gives no
  track - not audio, unreadable, nested too deep - is counted in the
  note, files beside found tracks such as covers are no news; remote files are copied to a temporary folder off the
  GUI thread, at most 512 MB each and 2 GB per drop). Drag rows to
  reorder; the playing track (bold, play icon, named in the dock
  title) keeps playing. Seek with the position slider (click or drag,
  `1:23 / 4:56`). ⏮ restarts the track after 3 s, else goes back;
  shuffle plays every track once per round, repeat is off / all /
  one. An unplayable track is marked and skipped - also one that makes
  ffprobe (when installed) crash or hang when it checks the track first;
  such a track is not loaded when the player starts again. *M3U* → *Load Playlist…* /
  *Save Playlist…* read and write M3U / M3U8 playlists (UTF-8, relative paths for
  tracks under the playlist's folder, `#EXTINF` titles and lengths;
  http / https streams are kept, other URLs, missing or non-audio entries are skipped, files over 1 MiB
  or with NUL bytes are refused; temporary copies of remote tracks
  are not saved). The list, the current track and position, volume,
  mute, shuffle and repeat come back on the next start
  (`~/.config/axross/media_player.json`, mode 0600). Volume follows a
  perceptual (cubic) curve; mute button. The output device and the
  output volume of *Edit → Settings… → Audio* apply on top (a change
  there reaches a playing track at once). When audio does not start,
  the panel says why: *Try Again* checks once more and starts the
  player when audio answers, *Audio Settings…* opens the Audio page
  (another backend or device). Keys while the player has
  the focus: Space play/pause, Enter play the selected row, Delete
  remove the selected rows, Left / Right seek 5 s (with Shift 30 s),
  Ctrl+Left / Ctrl+Right previous / next, M mute, + / - volume; the
  buttons beside Play skip 15 s back and forth (past the end the track
  ends as usual). With
  numpy: 10-band equalizer with presets (the arrow left of *Equalizer*
  folds the band sliders away and gives the playlist the room; it is
  axross's one equalizer - the Agent's voice goes through it too, it is
  kept in `audio.json` and comes back on the next start). The **…**
  button right of the volume: *Output* plays the Media Player on its own
  device (*Same as the output*, or e.g. the headset while the voice stays
  on the speakers - its channel of the Audio Mixer), *Sleep Timer* pauses
  after 15 to 90 minutes, fading out over the last 8 seconds, or at the
  end of the track (the time left shows next to the volume), and *Audio
  Mixer…* opens the mixer. There is also an
  animated visualization: spectrum, mirrored spectrum, radial spectrum,
  oscilloscope, stereo VU meter, line spectrum (log frequency axis),
  waterfall (spectrogram), polar spectrum, stereo scope (goniometer: L
  against R), a starfield that speeds up with the bass, an LED equalizer
  (blocks with a falling peak block), particle columns (dots, with sparks
  rising from the beat), a wave ribbon that twists with the beat,
  ridgelines (the spectrum's history in depth under a striped sun), a
  spectrum terrain (the history as a wireframe landscape), a 3D ring of
  bars, a kaleidoscope (mirrored petals from bass, middle and treble) or
  bell curves (a bump per band) - a click on it switches to the next.
  Every visualization is photosensitivity-safe: whatever the sound does (a
  gated synth, radio static), no area of the picture flashes more than
  three times a second and none flashes in saturated red (WCAG 2.3.1 /
  2.3.2). This holds at any size and frame rate and with any music - a
  gated synth, noise that differs left and right, short bursts: the bars
  turn together at most five times a second and otherwise hold where they
  turned, the oscilloscope keeps its points 3 px apart, the stereo scope
  draws dots, and a small window shows fewer, wider bell curves and fewer
  terrain rows.
  Its right-click menu lists every visualization
  and colour scheme (Classic, Fire, Ice, Neon, Mono, *Follow the theme*,
  *Custom*), the bar count and the frame rate cap; *Visualizer
  Settings…* (also *Extensions → Media Player Visualizer…*) adds the
  custom colours (background, quiet and loud bars, peaks - a peak colour
  without 3:1 contrast on the background is adjusted), peak fall speed
  and smoothing. *Fullscreen* (menu, double-click or F11 on the
  visualization) shows it alone on the screen like a screensaver - Esc,
  F11 or a double-click leaves, the mouse pointer hides after 2.5 s
  without a move (can be switched off); *Detach into a Window* puts it
  into a window of its own of any size that keeps playing, *Attach to
  the Panel* or closing that window brings it back. The arrow left of
  *Playlist* (or *Show Playlist* in the menu) folds the playlist away:
  the panel is then the controls and the visualization, the keys work
  and files dropped onto the panel still land in the playlist. The
  visualization, its colours and options and the folded equalizer and
  playlist come back on the next start.
- **Chat** (bundled extensions IRC, Matrix and XMPP: switch them on under
  *Extensions → Manage Extensions…*, then the Extensions menu shows and
  hides each one's panel; Matrix and XMPP need the `chat` extra, which
  *Help → Features…* offers) — the account editor offers known public servers in an
  editable list (type your own any time): a snapshot ships with axross,
  *Refresh list* fetches the public directories (irssi's network list,
  joinmatrix.org, the XMPP Providers list) through the proxy and caches
  them. When connected, *Channel List* / *Room Directory* / *Group Chats*
  opens the server's public channels on the right - filter, sort,
  double-click joins (IRC LIST in batches, at most 100 000 channels). A lock
  next to every account and conversation shows how it is protected: TLS to
  the server, end-to-end encrypted (all keys verified or not) or cleartext.
- **Bluetooth** (bundled extension; *Tools → Devices → Bluetooth* offers to
  switch it on) — a panel to connect speakers, headphones and other
  Bluetooth devices through BlueZ (`bluetoothd`) on the system D-Bus; no
  program is started. It shows the adapter (several: pick one) with a
  *Powered* switch, and *Scan* lists what is in range: name, address,
  type (speaker, headset, phone, keyboard, watch, tag, sensor …), radio
  (Classic, BLE or both), signal strength in dBm while scanning, the
  vendor a BLE device advertises, battery where the device reports it,
  when it was last heard (*now*, *12 s ago*) and Connected / Paired /
  Trusted. **Add Device…** adds a new device in one go: it switches the
  adapter on when you say so, scans while open, lists the new devices
  nearby (named ones first, strongest signal on top, *Show unnamed* for
  beacons) and *Add* pairs, trusts and connects the chosen one and - for
  a speaker or headset with *Use as audio output* ticked - makes it
  axross's output, each step ticked off or failing with the reason;
  *Cancel* stops a pairing, closing stops the scan it started. Next to
  *Scan* you pick what a scan looks for - *Classic +
  BLE*, *Classic only* (speakers, phones, keyboards) or *BLE only*
  (watches, trackers, sensors) - and the weakest signal it lists (*-70
  dBm or stronger* keeps to the devices nearby); a running scan keeps
  its choice. The row below filters the list without a new scan: words
  matched against name, address, type, vendor and services, *All
  radios* / *Classic* / *BLE*, and *Named only* (hides the nameless
  beacons and trackers a BLE scan finds by the dozen). A device's
  tooltip names its services. *Details…* (or a double-click) opens
  everything BlueZ knows of a device - address and its type, kind,
  radio, vendor, class and appearance, signal and transmit power,
  battery, when it was last heard, its state and the raw advertising
  data - and, on *Services*, the services and profiles it offers. For a
  BLE device that is connected (*Connect* is right there) it maps the
  GATT services BlueZ resolved with their characteristics: *Read* or
  *Read All* fetches their values, *Watch* shows each new value of one
  that notifies (a heart rate, a sensor) until *Stop Watching* or the
  dialog closes. Known values are decoded (device name, battery level,
  appearance, heart rate, temperature, humidity, pressure), others show
  as text or hex. The *Map* tab next to *List* draws the devices nearby
  around this computer at their estimated distance - from the signal
  and, where a device advertises it, its transmit power, smoothed over
  the last readings; rings mark 1, 3, 10 and 30 m. Bluetooth tells no
  direction, so a device's angle is only its fixed place on the map.
  Colour is the radio (Classic, BLE, both), a filled dot a paired
  device, a ring a connected one; the nearest named devices are labelled,
  hovering shows any device's signal and distance, a click selects it in
  the list and a double-click opens its details (whose *Signal history*
  graphs the last readings). The filter row applies to the map too. A
  distance is a rough guess - walls and bodies easily halve or double
  it. *Test…* (or the details' *Connection* tab) has the connection
  options and tests: connect or disconnect one profile on its own (*Audio
  playback (A2DP)*, *Headset with microphone (HFP)*, *Media controls*,
  HID, PAN, serial port - those the device offers); *Reconnect
  automatically when the connection drops* (axross connects it again
  after 2, 5, 15, 30 and 60 s while it runs; a disconnect you ask for is
  not a drop; kept in `~/.config/axross/bluetooth.json`); *Test
  Connection* - connects if needed and reports, each timed: the
  connection, the services resolving, the round trip of a few GATT reads
  (BLE) and, for a speaker or headset, its audio output appearing; for a
  speaker or headset *Play Test Sound* (two short tones on the device's
  own output, whatever axross's output is) and *Test Microphone* (a
  level meter for 5 s - a headset's microphone exists only in its
  headset profile, the panel says which to connect). A scan stops by
  itself after 2 minutes. For the
  selected device: *Pair* (*Cancel Pairing* while it runs), *Trust* /
  *Untrust* (a trusted device may reconnect by itself), *Connect*,
  *Disconnect*, *Remove* (after a confirmation). Speakers and headphones
  usually pair without a question; when a device asks for a passkey
  confirmation, a PIN or a passkey, a dialog asks you - nothing is
  accepted without your answer, and closing the dialog is a no.
  *Use as Audio Output* connects a speaker or headset if needed, waits
  up to 20 s for its output to appear in the sound server and makes it
  the output of *Edit → Settings… → Audio*, which the Media Player and
  the other players follow at once; when no output appears (the A2DP
  profile is not available, e.g. PipeWire's or PulseAudio's Bluetooth
  support is missing) the panel says so and offers *Audio Settings…*.
  BlueZ's errors become sentences (adapter off, blocked by rfkill, wrong
  PIN, device out of range, profile unavailable). Without the system
  D-Bus, without a running `bluetoothd` or without an adapter the panel
  says so and offers nothing else; it notices when the service starts
  or an adapter is plugged in. Linux only.
- **Audio Mixer** (bundled extension, **Tools → Audio → Audio Mixer** offers to
  switch it on) — every sound setting in one panel. *axross*: the master
  volume with its mute and output device, and a channel per source —
  Media Player, Agent voice, media preview — with its own volume, mute
  and output (*Same as the output* or a device of its own: the voice on
  the headset, the music on the speakers). *Equalizer*: axross's one
  10-band equalizer with presets (the Media Player's equalizer row shows
  the same setting, the Agent's voice goes through it; numpy is needed to
  hear it). *System*: the sound server through `pactl` (PipeWire or
  PulseAudio) — outputs and inputs with volume (up to 150 %), mute and
  *Default*, the programs playing and recording with their volume and
  the device they use (choose another to move them; axross's own streams
  are marked), and each card's profile (a Bluetooth headset: A2DP for
  music, the headset profile for its microphone). Without `pactl` or a
  sound server the tab says why and offers *Try Again*. Everything is
  saved in `audio.json` like **Edit → Settings… → Audio** (which keeps
  the backend, the input device and the tests) and running players
  follow at once.
- **System Information** (bundled extension) — see *System Information*
  under *Bundled extensions*.
- **SSH terminal** — tabbed dock next to the transfer queue. Local
  PTY (`pty.fork()`) and remote SSH-over-paramiko are both
  available; the SSH variant reuses the existing connection rather
  than dialling a new one.

## File metadata

Right-click → **Show Metadata…**, **Remove Metadata…** or **Export
Metadata…** acts on the selected files and folders, or on the folder
itself when nothing is selected. The metadata window shows one row per
file with its fields one after another as `key: value`; a double-click
or right-click → *Properties…* opens every field of that file, grouped
and one per line (a file with very many or very long fields shows the
first ones and says how many more there are; *Copy* copies them all),
and right-click → *Remove Metadata* cleans only the
selected files. It has a filter, *Copy* (the fields of the selected
files as text), *Export…* (JSON or CSV) and *Remove Metadata* for every
file listed. Folders are read flat;
tick *Include subfolders* to go deeper (at most 5000 files, depth 8,
symlinked folders not followed). Hidden files and folders are included.
Whatever a run leaves out is named in the status line, with the paths in
its tooltip: folders that could not be read, folders deeper than 8
levels, subfolders while *Include subfolders* is off, the 5000-file
limit, folder links, and files of types that carry metadata axross
cannot clean (HEIC, AVIF, RAW such as DNG / CR2 / NEF, SVG, PSD, `.doc` /
`.xls` / `.ppt`, EPUB …) - those are left as they are. Reading and
removing run in the background with progress and *Cancel*. In the image and media viewers
`I` opens the same information as a side panel.

| Kind | Read | Removed | Kept |
|---|---|---|---|
| JPEG, PNG, WebP, GIF | built in | EXIF (GPS, camera, serial numbers, times, author, software), embedded thumbnails, XMP, IPTC, comments, PNG text chunks, data after the image | EXIF orientation, ICC colour profile; the pixels are never re-encoded and are checked to be identical |
| TIFF | built in | the same, through a lossless re-save | orientation, ICC profile; JPEG-compressed TIFF is refused |
| docx / xlsx / pptx, odt / ods / odp | built in | `docProps/core.xml`, `app.xml`, `custom.xml` (found by their relationships, in any letter case, Strict OOXML too), every ODF `meta.xml` including an embedded object's `Object N/meta.xml`, the zip comment, entry comments and extra fields (user ids, times) | every other part, decompressing to the same bytes; the entries' dates |
| PDF | pypdf, else QtPdf | Info dictionary, XMP and PieceInfo wherever they are (catalog, pages, images, forms), earlier revisions and objects nothing uses (full rewrite) | — needs the `[metadata]` extra (`pip install 'axross[metadata]'`) |
| Audio / video | `ffprobe` | all tags and chapters, data streams (camera GPS tracks), the cover picture of audio files (`ffmpeg -c copy`, no re-encoding) | the streams |

**Not removed** (they are content, not metadata, or cannot be taken out
without changing it): in Office files comments and their authors,
tracked changes, `people.xml`, the template path, custom XML parts,
`absPath`, pictures inside with their own EXIF / GPS, the thumbnail,
embedded documents' properties, ODF printer and host names, and the zip
entries' dates; in PDFs annotations and their authors, attachments, the
trailer `/ID` and EXIF / GPS inside embedded JPEGs; in pictures the ICC
profile (with a PNG profile's name); in videos the cover and MKV
attachments. A local file with other hard links is cleaned in the file
itself, so every name holds the cleaned content; the trash keeps a copy
of its own of the original. The cleaned copy is made in a private folder
beside the file, not in the system temp folder.

**How removal writes** — *Edit → Settings… → Metadata* (*Tools →
Metadata Settings…* opens it):

- **In place** (default): the file is replaced atomically and its
  original is kept in the axross trash. One run — a single file or a
  whole folder — is one entry for *Edit → Undo Last Operation*
  (`Ctrl+Z`), which puts every original back byte for byte, but only
  while the file still holds what the removal wrote; `Ctrl+Z` passes
  over a Remove Metadata it can no longer reverse (the file edited since,
  the trash emptied) and says why. The original stays
  in the axross trash - on local and SFTP connections a folder only you
  can open (0700), the copy with the original's permissions - until the trash is emptied; delete it
  there (*Show Trash…*) when the original must not be kept at all.
- **Cleaned copy**: `name.clean.ext` next to the original
  (`name.clean (1).ext` if that exists); nothing is overwritten.

No confirmation is asked unless *Ask before removing metadata* is
ticked there. Remote files go through a private temp copy bounded by
the *Open Size Limit* and back through the backend's atomic write; a
connection whose trash cannot be written gets a cleaned copy instead,
and the result says so. A file that changes while it is being cleaned is
left alone. In `paranoid` mode reading and removing work, except for
audio / video: that would run ffprobe / ffmpeg on the file's contents.
Scripts: `axross.metadata`, `axross.remove_metadata`,
`axross.export_metadata` (see [SCRIPTING.md](SCRIPTING.md)).

### Watermark Spy

Right-click → *More* → *Metadata* → **Watermark Spy…** (or *Tools →
Watermark Spy…*) looks at the selected files, or the folder, for
four kinds of marks and lists them per file, grouped by kind, with a
severity, a confidence and where they are:

- **visible watermarks**: PDF watermark annotations and layers,
  Acrobat watermark objects, text or pictures repeated on every page
  (rotated or semi-transparent rated higher), Word / LibreOffice
  watermark shapes, semi-transparent or tiled overlays in pictures;
- **tracking fingerprints**: document and instance IDs (XMP, the PDF
  `/ID`, Word `docId` and `rsid`), authors, companies, template paths,
  custom properties, serial numbers, store account IDs in music files,
  reviewer names and accounts on tracked changes and comments, SharePoint
  data and the metadata of pictures inside Office files, PDF annotation
  authors and filled-in forms, hidden / white / tiny / off-page text,
  zero-width and other invisible characters (not those a script or an
  emoji needs), two-valued spacing patterns, printer tracking dots in
  scans;
- **provenance and AI marks**: C2PA Content Credentials (read, not
  validated), IPTC / XMP DigitalSourceType, AI generator parameters and
  names;
- **hidden data** (heuristic, with a confidence): LSB statistics of
  lossless pictures and WAV / FLAC audio, echo hiding, data after the
  end of a file.

Each file is parsed in a separate process that is ended after 60 s;
pictures, PDFs and Office files are read up to 256 MiB (or the *Open
Size Limit*, when higher); remote files are copied into a private temp
folder and removed afterwards. *Show* opens a PDF at the page or
the hex viewer at the byte offset; *Export JSON…* / *Export
Markdown…* save the report. **Make a Cleaned Copy…** asks first, then
writes `name.clean.ext` next to the original without the identifying
*metadata* (and with a new random PDF `/ID`, without Word's `rsid` /
`docId`, reviewer names, account IDs, SharePoint data and picture
metadata, without PDF annotation authors), scans the copy again and
says whether anything identifying remains, then lists what was removed,
what remains and - when that scan did not finish - what is not
confirmed; the result stays on a *Cleaned copy* row under the file. The
original is never changed, and visible watermarks, hidden text, deleted
text of tracked changes (accept all changes to remove it), comments and
other content are never removed. For a file with C2PA Content
Credentials the question offers *Also remove provenance (C2PA)*: they
can prove where a picture, video or PDF comes from, and they can
identify its creator; kept ones no longer validate once other metadata
is removed, and the result says so. Nothing goes online, except *Check Certificate
Online…* for one file after a question that names the host
(`verify.contentauthenticity.org`); its result says whether the signer of the
active manifest is on the C2PA trust list and whether its signature was
verified (signers of earlier, ingredient manifests are listed apart) -
not whether the file is genuine. Cancel ends it at once. With the info card on, a local picture
or PDF whose first and last bytes show C2PA or AI marks gets a
*Provenance* row (*Badge in the info card* switches it; cloud
placeholders and network mounts are not read for it). Design,
detectors and limits: [WATERMARK-SPY.md](WATERMARK-SPY.md). MCP:
`scan_watermarks`; scripts: `axross.watermark_scan`,
`axross.watermark_clean`.

## Tools

Windows of the *View* and *Tools* menus that are no panel. **F1** in each
of them opens its part of this section.

### Duplicate Finder

*Tools → Duplicate Finder…* (`Ctrl+Shift+D`; right-click → *Analyse →
Duplicate Finder…* in a pane) works on the duplicate index (`cas.sqlite`,
see *The offline index*).
It groups indexed files by content hash, largest waste first: each group shows the space it would free, the status line the total. Empty files and groups that are only hard links of one file are hidden unless *Empty files* / *Hard links* is ticked. *Filter* (text, or patterns like `*.jpg *.png`; `Ctrl+F`), *At least* (a size) and *Sort* (space to reclaim, size, copies, name, folder) narrow the list; the copies of a group stay in survivor order (the first is kept). *Rebuild from Active Pane…* hashes the folder in the background with counts, bytes and *Cancel*: unchanged files are not hashed again, files gone since the last scan leave the index, and the report names files that could not be read, folders that could not be listed and FIFOs, sockets or devices that were skipped (never read: that could hang). A backend without a content checksum (SMB, plain FTP, WebDAV with ETags only) has its files read instead — only those that share their size with another file, and only as far as their first 64 KiB match; an ETag never counts as a hash. *Mark All Duplicates (keep first)* keeps the oldest copy; *Mark, Keeping…* (also in the right-click menu) keeps the newest copy, the shortest path or a copy inside a folder, or marks the copies inside a folder; a hard link of a kept copy is never marked, and hard links do not count as space to reclaim. *Move Selected to Trash…* (`Del`) moves the marked copies to the axross trash after a live re-check that a genuine other copy survives. `Enter` opens the containing folder, the line under the list shows the current row in full (exact size, hash, hard links; a long path wraps, right-click copies the line), and `ax-cas://…` URLs can be copied. Thousands of groups appear a chunk at a time while the window stays usable.

*Tools → Duplicate Index & History…* shows the index on its own: every
rebuild is recorded as a scan, listed with its folder, backend, start and
end, the files indexed, the files still in the index, the duplicate
groups and its status. *Show Duplicates* opens the Duplicate Finder on
that scan's groups, *Re-scan* walks the same folder on the same backend
again in the background (with *Cancel*; a new scan is recorded), *Remove
from Index…* forgets that scan's rows and *Clear Whole Index…* every row -
the files themselves stay where they are. Rows indexed before scans were
recorded form one *earlier* entry: it can be shown and removed, not
re-scanned (its folder is unknown).

### Fetch App and Analyse App

*Tools → Fetch App…* gets an app from F-Droid (the official repository, or one you add with
its signing fingerprint) or from the releases of a GitHub or GitLab project and files it as
`PKG-VERSION/` with an `info.json`; the hash, the signature (APK v1, v2, v3) and the signer
are checked and a file that fails is deleted. *Analyse → Analyse App (APK / IPA)…* in the
right-click menu of an APK or IPA on the local disk reads it with our own parsers in a
separate process with limits and shows permissions, components, signature, trackers and
URLs (or the plists, entitlements and code signature of an IPA), with export to JSON and
Markdown. On the command line: `--analyse-app`, `--fetch-search`, `--fetch-list`,
`--fetch-app`. The whole guide: [FETCH_APP.md](FETCH_APP.md).


### Disk Usage

*Tools → Disk Usage…* is a table of the capacity of every open connection
(each connection once, however many panes show it): backend, protocol,
total, used, free and a bar of the share in use. The probes run off the
GUI thread with a timeout each. A connection that reports no capacity
(IMAP, LDAP, most cloud object stores) or did not answer in time reads
*not supported* and gets no bar - nothing was measured, which is not
0 %; the line below counts them. *Refresh* measures again.

### Scheduled Jobs

*Tools → Scheduled Jobs…* runs a saved script (the *Scripts* dock) on an
interval: give the job a name, the script's name and an interval (5
minutes, 15 minutes, 1 hour, 6 hours, 1 day, or a custom one of at least
300 s) and *Add*. The table shows each job's script, interval, last run,
status, next run and the detail of its last run; *Enable / disable* and
*Remove* act on the selected job. *Run Now* records the start of the run
as the job's last run. Jobs run only while axross runs (it
checks once a minute), each in a child process like a run from the
Scripts dock, not interactive (a question is refused instead of waiting),
at most 24 hours and 1 000 000 characters on stdout and as many on stderr
per run. A job still running is not started again - also not by a second
axross, or after a crash while its script still runs (a lease in
`~/.local/state/axross/jobs.leases/`); slots missed while axross was closed give
one run, not a backlog; after 10 failures in a row a job disables itself
and says why (*Enable / disable* switches it on again); the detail of a
failure is the end of the script's last error line, at most 500
characters. A last run recorded more than an interval ahead (the clock was
set back) makes the job due at once. The paranoid security mode starts no
job and counts none as failed. Scripts that a job runs are marked
`[scheduled]` in the Scripts dock. The jobs are kept in
`~/.local/state/axross/jobs.json`, beside the operation journal
(`AXROSS_OPERATION_JOURNAL` moves both). A job row that cannot be read is
kept in `jobs.json.unreadable-<time>-<id>` before the next save.

### Diagnostics and Recovery Scan

- **Tools → Run Active Pane Diagnostics…** checks the active pane's
  connection: its home folder, a listing and a stat of the folder shown
  and - after a question, never in the paranoid security mode - a probe
  that writes, renames and deletes a small `.axross-diagnostic-*` file
  there. The report lists each check as `[OK]` or `[FAIL]` with its
  detail, with passwords and tokens left out; it runs off the GUI thread.
- **Tools → Recovery Scan…** lists what can be recovered in the active
  pane's folder: temporary files an interrupted atomic write left behind
  (`.tmp-*.tmp`, also the older `.axross-atomic-*.tmp`) and the entries of
  that connection's axross trash with their original path and size. It
  removes nothing: *Show Trash…* restores, and leftovers older than an
  hour are removed when a pane opens their folder.

### Messages

**Tools → Messages…** (Ctrl+Alt+M) opens a phone's SMS and MMS, its
conversations and its contacts in a window of its own - read, written and
sent - over USB (ADB, with the companion app) or Bluetooth. It also opens
from the Android Device window (*SMS → Open Messages…*) and from the
Bluetooth panel (*Messages…* on a paired phone). **One window per phone:**
a window belongs to one phone for its life - the phone's own serial
number (one phone over USB and over the network is one window) or its
Bluetooth address - and two phones, also two of the same model, have two
windows that share nothing. The *Phone* list at the top names every phone
connected now (model, serial or profile name, and the way it is reached);
choosing another one opens that phone's window.

- **Conversations and the chat.** The left side lists the conversations
  (photo or initials, name, the last message, its time, the unread
  count), filtered by the search field as you type; Enter in it searches
  the messages on the phone. *Contacts* lists the address book; Enter or
  a double-click writes to a contact. The right side is the chat:
  received messages on the left, yours on the right with their state
  (… being sent, ✓ sent, ✓✓ delivered, ⚠ failed - right-click *Send
  Again*; ? may have been sent - right-click *Ask the Phone*, or *Forget
  This Message* once you looked on the phone),
  a line for each day, an MMS's pictures inline (double-click: *Save
  Attachments…*). Older messages are read as you scroll up - a
  conversation of 100,000 messages is read a page at a time, never whole.
  Right-click a conversation: *Mark Read*, *Mark Unread*, *Export
  Conversation…*, *Delete Conversation…*; a message: *Copy Text*, *Save
  Attachments…*, *Delete…* (asks; Android lets only the default SMS app
  change messages - see below).
- **Writing.** Type below the chat; Ctrl+Enter or *Send* sends - nothing
  else does. *New Message* (Ctrl+N) takes recipients by name (completed
  from the contacts) or number, several separated by commas; more than
  one asks first, naming them, and each gets an SMS of its own (over the
  companion at most 10 recipients a send, 5000 characters, 30 parts, and
  20 messages a minute, 100 an hour - its limits). The line
  under the text counts as the phone does: GSM-7 (160 characters a part,
  153 when split; `€ [ ] { } \ ^ ~ |` count twice) or UCS-2 (70, 67 when
  split; an emoji counts twice, and a part never ends inside a flag, an
  emoji sequence or a letter with its accents, as Android cuts) and the
  parts. A phone with two SIMs shows a SIM list. Every send passes the
  same checks - the several-recipients question too - also *Send Again*,
  which is offered for an SMS only (an MMS's pictures would be lost).
- **Was it sent?** A send is one message for its whole life: when you
  press *Send* it gets an id, its bubble appears (also for a *New
  Message*) and it is noted in the phone's outbox on this computer before
  anything goes - only then is the text box cleared. *Stop* stops a send
  that has not gone yet: it never reaches the phone, and its text comes
  back. When the end of a send is not clear - the cable pulled while it
  went, its answer lost, stopped while it was on its way - the message
  shows **?** "may have been sent", a note above the text box says so,
  and axross asks the phone by the send's id (at once, after a reconnect,
  after axross was started again) until the phone tells: never "not
  sent" for a message that may have gone: any failure once a send was
  handed on - of whatever kind - is "?", and only a refusal the phone
  answered (or a send that provably never left) is "not sent". The
  companion keeps the ids of its sends for 24 hours, across its own
  restarts, and refuses an id twice, so a send that is tried again never
  arrives twice. "The phone never got it" is believed only on the
  companion's own proof (0.1.3: no send of that connection was ever
  dropped from its store - no clock takes part, so a phone clock that
  jumps cannot fake it), said twice at least three seconds apart; then
  *Send Again* sends it under its own id. A recipient the network
  refused, and a message the phone can no longer tell about (an older
  companion, its app data cleared, older than a day, any Bluetooth push
  that ended unclear - also one that ended in an error after it began),
  is sent again only as a *new* message after a question - look on the
  phone first, it may arrive twice. Over Bluetooth a send stopped
  half-way shows each recipient as it is: sent, ? (the push that was on
  its way), or not sent. A send waiting behind another when the window
  closes did not go: the next window of the phone shows it as not sent,
  with *Send Again*. Only such a send - one this window queued - becomes
  "not sent" by a close; a send an earlier window left on its way keeps
  its state and is asked about again. A message that was not sent stays,
  in its conversation and in the outbox, until you send it again or
  forget it: the conversation list marks its conversation *Not sent*, and
  the note above the text box counts it, with *Show*.
- **New messages** appear at once (the companion's report, Bluetooth's
  event report - or a look every minute where the phone sends none), with
  a desktop notification when the window or the conversation is not in
  front - at most one every five seconds ("12 new messages, from …").
  *Messages → Notify of New Messages* turns it off; *Show the Text in
  Notifications* (off by default) puts the text in it - otherwise it names
  only the sender. Contact photos and MMS pictures are decoded in the
  background, one at a time; only JPEG, PNG, GIF, WebP and BMP are
  decoded, told by their first bytes (never by the type a sender
  declared - an SVG, svgz or PDF "picture" is never rendered), and a JPEG
  of more than 40 megapixels, another picture of more than 12, or a file
  of more than 32 MB shows initials or a placeholder instead.
- **The outbox.** The sends whose end is not known yet are kept in
  `~/.config/axross/messages-outbox/` (a folder per phone, mode 0700, with
  one file per send, readable by you only, mode 0600) with their
  recipients and text, so a message that may not have gone is not lost
  when axross closes - it is written when you press *Send*, before it
  goes (in the background: the window never waits for the disk; the text
  box keeps the text until the file stands). A send's file goes as soon as
  its end is known or you choose *Forget This Message*; one whose end is
  not known, or that was not sent and you have not dealt with, is never
  dropped by itself, whatever the computer's clock says. Two axross
  windows or processes never overwrite each other's sends; when another
  axross holds a phone's outbox for more than five seconds (stopped, hung),
  *Send* says so and sends nothing. A file that cannot be read is kept
  aside (ending in `.corrupt`) and every window says so until you choose
  *Dismiss* (it stays, as `.corrupt.seen`); the leftovers of a crash are
  removed when the outbox is opened, and the sends kept under an older
  companion of the same phone - the same phone by its own device id, not
  only by its model and serial - are taken over.
- **Hide Names, Numbers and Texts** (*Messages* menu, Ctrl+Shift+P): a
  presentation mode for screenshots and screen shares - everyone is
  "Contact 1", "Contact 2", no photos, texts are dots, attachments show
  only their kind, the window's title names no phone, the recipients field
  shows dots and offers no contacts, the draft is not drawn (also under
  axross's themes), *Copy Text*
  is off, search results, questions, open export dialogs and desktop
  notifications name nobody. It holds for every Messages window and stays
  on until you switch it off (setting `messages_private`).
- **Export and backup.** *Messages → Export…* writes this conversation or
  all as text, an HTML page (no script, no outside resource) or CSV
  (a cell that would start a formula gets a `'`). *Back Up All
  Messages…* writes every message, MMS parts included, to one file (the
  format below). *Restore a Backup to the Phone…* (companion only) writes
  a backup's SMS back after the phone's user tapped *Restore* there. Every
  file is readable by you only (mode 0600) and appears only when complete.
- **Read-only.** A phone whose connection profile is marked production, and
  every phone in the paranoid security mode, is only read: no send, no
  delete, no mark read, no restore, no companion install - checked again
  at every change, so switching the mode on with the window open counts
  at once.
- **Nothing leaves the computer.** Messages and contacts are never logged
  (log area *Messages*, which logs only counts and error codes) and never
  sent anywhere; the only network use is downloading the companion APK
  when you ask for it, and looking for a newer companion (below).

**Over USB (ADB): the companion app.** Android lets a computer read SMS
over ADB only on some builds and never send one. *axross-android-companion*
(an open-source app of the axross project) holds the SMS and contacts
permissions on the phone and speaks to axross over an abstract local
socket reached through ADB only - it accepts only the shell user (ADB) or
root, never another app, and no TCP port is opened. Both sides prove
themselves: axross starts the companion's service with a fresh secret
token (`am start-foreground-service … --es token`; the service can be
started by the shell only, not by an app), and the companion must show it
knows the token in its first answer (an HMAC over two random numbers)
before axross sends it anything - an app that took the socket's name while
the companion was not running is refused ("Something else answers on the
companion's socket"); so is one that refuses every token it is given.
Before axross grants the app permissions, starts it, connects to it or
gives it a token - again before each new token, hours later too - it
checks that the app installed under the companion's name *is* the
companion: its APK is, byte for byte, the release axross is pinned to (or
an earlier pinned one, or your own APK under `messages_companion_apk`).
Anything else - an app that merely bears the name, whoever signed it - is
refused and gets no permission; reinstall the companion from axross. The debug build
(`io.github.c0decave.axross.companion.debug`) counts only with the setting
`messages_companion_debug` set to `true` in `settings.json`. The window
shows what the companion needs:

- *not installed* - **Install Companion…** installs the companion release
  this axross is pinned to (by its tag, never "the newest"): its SHA-256
  must be the one built into axross, and the release's `SHA256SUMS` and
  GitHub's digest must agree; the cached APK is checked again before each
  install. The setting `messages_companion_apk` names an APK of your own
  instead (development: it is not checked against the pin, and the window
  says so). Then `adb install` and `pm grant`;
- *needs permissions* - **Grant Permissions** (`pm grant`); what the phone
  refuses over ADB (some vendors' "USB debugging (security settings)") you
  grant in the app: **Open the App on the Phone**;
- *connected* - the companion's service is started by axross
  (`am start-foreground-service`; where Android refuses that, through the
  companion's start activity, which only the shell may open), shows
  "axross is connected" on the phone and stops five minutes after the last
  window closed.

**Companion updates from the computer.** The companion has no internet
permission; axross looks for a newer companion release on GitHub for it.
**Messages ▸ Check for Companion Updates** asks at once; when a phone
connects, axross asks by itself at most once a day, and only where its own
update check at start may run (not with `AXROSS_NO_UPDATE_CHECK=1`, Settings
▸ Updates' check switched off, a distribution package or the paranoid
security mode). A release is taken only when its `SHA256SUMS.sig` verifies
with the companion release key built into axross, its `SHA256SUMS` names
exactly the release's version (`# axross-android-companion X.Y.Z`) and the
APK, the APK has that SHA-256 (and GitHub's digest) and is signed with the
companion's certificate. It is kept in axross's private cache and checked
again every time it is used; from then on a phone running it is the
companion for Messages too. The window then says **Update available:
companion X → Y** with **Update Companion…** (`pm install -r`, never a
downgrade, never the same version). An installed companion signed with
another key cannot be updated: the window says to uninstall it on the
phone and install the companion again - axross never uninstalls by itself.
With **Messages ▸ Update the Companion Automatically** (setting
`messages_companion_auto_update`, off by default) a verified newer
companion is installed by itself when the phone connects - only once
nothing runs in the window (no send under way, nothing typed, no request
pending), and the window says so afterwards.

Mark read and delete need the companion as the phone's default SMS app
(Android's rule; only a tap on the phone makes it so). When you ask for
one of them, the window says so and offers **Open Default Apps on the
Phone** and **Check Again**. **While the companion is the default SMS app,
MMS that arrive are not received and chat (RCS) messages stop** - make
your own messaging app the default again right after; the window says so
while the companion holds the role. A restore makes the
companion the default for its time and the phone reminds you to switch
back. **Without the companion**
(*Read Without It*) the messages are read through `content query` where
Android lets the shell, and *Send* becomes *Open on the Phone*: the phone's
SMS app opens with the number and text, and a person taps Send there.

**Over Bluetooth: MAP and PBAP.** A paired phone is reached through
BlueZ's OBEX service (`obexd`, package `bluez-obexd` or part of `bluez`):
Message Access (MAP) lists, reads and sends (*PushMessage*) the messages,
marks them read and deletes them; Phone Book Access (PBAP) reads the
contacts with their photos. No app is needed on the phone; the phone asks
once whether this computer may see its messages and contacts (on Android:
Bluetooth settings → the computer → allow *Text messages* and
*Contacts*). MAP has no conversations - axross groups the messages by the
other party - and no delivery report: ✓ means the phone took the
message. The window names what is missing: no obexd, the phone not
paired, no Message Access on the phone.

#### Messages backup format

A backup is the companion protocol's backup file: **JSON Lines**, UTF-8.
Line 1 is the header,

```json
{"format": "axross-sms-backup", "version": 1, "created": 1764150000000, "device": {"label": "Pixel 7 · 1A2B3C4D · USB"}, "app_version": "0.1.0", "transport": "adb"}
```

then one message object per line, exactly as the companion's protocol
describes it (its docs/PROTOCOL.md, section 6): `kind` (`sms` or `mms`),
`id`, `thread_id`, `date` and `date_sent` (milliseconds since 1970, UTC),
`box` (`inbox`, `sent`, `draft`, `outbox`, `failed`, `queued`), `read`,
`sub_id`; an SMS has `address`, `body` and `status` (`none`, `complete`,
`pending`, `failed`); an MMS has `addresses` (`address`, `role`: `from`,
`to`, `cc`, `bcc`), `subject`, `text` and `parts` (`part_id`, `mime`,
`name`, and the data as `"data": {"base64": "...", "mime": "..."}`). A
backup made over Bluetooth has the same shape (its ids are numbered).
Unknown fields are to be ignored by a reader.

## Bundled extensions

axross ships extensions in `resources/extensions/`; every one starts
switched off, and *Extensions → Manage Extensions…* switches them on and
off. A toolbar button (Media Player, Folder Treemap, Drives Overview) and
the entries *Tools → Audio → Audio Mixer*, *Tools → Devices → Bluetooth* and *Tools → Devices →
System Information…* offer to switch their extension on when it is off.
Media Player, Chat, Bluetooth and Audio Mixer are described under
*Editors and viewers*, Agent Stats under *Agent dock*. The others: Drives
Overview and Markdown Preview are panels, Checksum Manifest (*Create
SHA256SUMS*), Forensic Tools (disk images: hashes, qemu-img, The Sleuth
Kit, TestDisk, PhotoRec) and VirtualBox add right-click entries. How
extensions are trusted, paused and written - and the `api` they get - is
in [EXTENSIONS.md](EXTENSIONS.md). An extension that calls `sys.exit()` is
shown as failed; it never ends axross.

### Arcade

*Extensions → Arcade…* opens a window with axross's own four small games:
**Byte Chase** (collect every bit of a maze while four daemons hunt you;
a root key turns them for a while), **Tilt Maze** (100 levels in 10
worlds on an isometric board, Space jumps over the daemons and pits),
**Rockfall** (40 caves in 5 worlds: dig for crystals under falling rocks,
then reach the exit in time) and **Trail Runner** (riders leave walls
behind them; 1-3 computer riders or two players on one keyboard, Space
boosts). The games never flash red: when Byte is caught the screen dims,
and nothing blinks more than three times a second. In the picker the arrows or W A S D choose and Enter or a click
starts; a game offers *Start at level 1*, *Continue at level n* and a
*world code* that opens a world reached before. In a game: arrows or
W A S D steer, `P` pauses, `M` mutes, `R` starts again once the game is
over, Esc goes back to the picker and, from there, closes the window.
Every level is generated, music and sounds are synthesised and follow the
output of the Audio Mixer; best scores and progress are kept in
`~/.config/axross/arcade.json` and `arcade-progress.json`.

### Folder Treemap

A panel (the toolbar's *Folder Treemap* button or *Extensions → Folder
Treemap*) that draws the active pane's folder as boxes whose area is the
size: files and subfolders, the subfolders summed in the background
through the connection - at most 20 000 entries and 12 levels, links to
folders not followed. A sum that stopped there is marked *(at least)* in
the tooltip, which names the box and its size. A double-click on a folder
box opens it in the pane; a folder left before its walk finished stops
that walk. The pause button in the panel's title bar stops it following
the pane.

### Entropy Heatmap

Right-click one file → *Entropy Heatmap…*: the Shannon entropy of every
4 KiB block of its first 16 MiB as a colour strip - blue for text, tables
and padding, red for compressed or encrypted data - with the average and
the highest value in bits per byte and a verdict (*looks compressed or
encrypted throughout*, the share of such blocks, *low entropy* or *mixed
content*). The file is read in the background through its connection, so
remote files work too.

### Backup Repositories

Right-click a folder (or nothing, for the folder shown) → *Backup
Repository Info…* tells what a **restic**, **Borg** or **duplicity**
repository holds, without a password and on any backend, from its layout
alone: restic's snapshot, key, index and pack counts; Borg's plain
`config` (version, id, segment settings, append-only, repokey or keyfile)
and segment count; every duplicity backup chain with its full and
incremental backups, their times, volumes, size and encryption.
*Unlock…* asks for the password (and a Borg key file when the repository
has one) and lists the snapshots or archives through the tool itself
(`restic snapshots`, `borg list`, `duplicity collection-status`) - local
repositories only. The password goes to the tool's environment or to
gpg's input, never onto a command line, and is not stored; nothing is
written to the repository.

### Image Batch

Select images (`.png .jpg .jpeg .webp .bmp .gif .tif .tiff`), right-click
→ *Resize / Convert Images…*: the longest edge in pixels (0 keeps the
size; never enlarged) and the format to write (PNG, JPEG or WebP). The
copies go into a `resized` subfolder of the folder, `name (2).jpg` when a
name is taken - nothing is overwritten and the originals stay untouched.
Photos are turned upright by their EXIF orientation first; a JPEG gets
transparent parts on white. Images over 64 MiB, and files that are no
image, are skipped and counted. Works on every backend; the pane is
reloaded when the batch is done.

### System Information

**System Information** (bundled extension, **Tools → System
Information…** offers to switch it on; then also *Extensions → System
Information…*) — a window with everything about the computer axross
runs on. *Overview*: the computer's name, maker, model and OS with its
key figures (CPU threads, memory, storage, displays), and tiles with
rings for CPU load, memory, swap, the root file system and the battery
(charge and health), the hottest temperatures on a colour scale
(green up to 60 °C, amber, orange from 80 °C or the sensor's own high
mark, red from 90 °C or critical), graphics with the connected
displays and the network interfaces with their live throughput; CPU
and memory have a sparkline of the last two minutes. A click on a tile
opens its page. The list on the left has a page each for *CPU*
(use per logical CPU, P- and E-cores, frequencies, caches, instruction
set features as chips, the kernel's view of the CPU vulnerabilities),
*Memory* (in use, cache and free as one bar, swap), *Storage* (a bar
per disk with its partitions, mount points and use; disks and file
systems as tables), *Graphics & Displays* (adapters, outputs with the
monitor's name, resolution, refresh rate and size from its EDID, a
sketch of the screens), *Network* (interfaces with kind, state, speed
or Wi-Fi signal, driver and traffic; Bluetooth adapters; radio
switches), *Audio* (sound cards, codecs, PCM devices), *USB &
Peripherals* (the USB tree and the input devices), *PCI* (the PCI
tree, names from `pci.ids`), *Battery & Power*, *Sensors*
(temperatures, fans, voltages), *System & OS* (maker, model, firmware,
Secure Boot, kernel, desktop, versions) and *Virtualisation* (bare
metal, a virtual machine or a container, with what gave it away).
Everything is read from `/proc` and `/sys` without root and without
starting a program (on Windows and macOS less: what Python and the
optional psutil tell); every source has a deadline, and a section that
cannot be read says why - the others are not held up. The search field
(`/`) filters all pages at once and the list counts the hits per page.
*Copy Section*, *Copy All* and *Save Report…* (text or JSON) export
what is gathered; *JSON Export* saves everything as a JSON file or
copies everything / the page shown as JSON (every value, table and raw
reading). Serial numbers, MAC and IP addresses and UUIDs are
hidden on screen and in every copy until *Show identifiers* is ticked -
such reports get pasted in public. Live values are read once a second
while the window is on screen, never while it is hidden; *Refresh*
gathers everything again. The window keeps its size.

## Transfers, terminal, log dock

- The bottom strip has three tabs: **Transfers**, **Terminal**,
  **Log**. Each flashes amber when something happens off-screen
  (new transfer state, shell output, log line). Click clears the
  indicator.
- Right-click a transfer for **Cancel** (this job), **Retry** (a
  failed or cancelled job) and **Open destination folder** (the pane on
  its connection shows the folder, the file selected).
- The Log dock filters by level and by area: *Areas* next to the level
  is a list of the logging areas to tick (an area takes its sub-areas;
  *Other* is anything outside them, *All Areas* the default). Either
  filter shows the lines received so far again. What is logged at all is
  set in *Edit → Settings… → Logging* (see [Logging](#logging)).
- The terminal (dock and terminal pane) is a VT100 / xterm screen:
  carriage return, cursor moves, erase, scroll regions and the
  alternate screen work, so zsh prompts, line editing, `less`, `top`
  and editors draw where they should. The shell's terminal size is the
  size of the terminal area and follows every resize (`stty size`
  shows it). Colours are not shown. Programs' pictures and other long
  control strings (imgcat, sixel, a large OSC 52 copy) are dropped and
  never appear as text; writing over half of a wide character erases all
  of it, as in xterm.
- Keys typed in the terminal go to the shell: Ctrl+letter (on macOS
  the Control key), function keys, arrows and editing keys — so Ctrl+W,
  Ctrl+Q or F6 there never close a pane, quit or move files. Alt+key
  acts as Meta (Alt+B, Alt+F, Alt+. reach the shell, except where axross
  has an Alt shortcut such as Alt+Left / Right), and Shift+Tab and
  Ctrl / Shift with the cursor keys reach it too. Paste with
  Ctrl+Shift+V (macOS: Command+V), a middle click or the context menu;
  the text goes to the shell; a shell that asks for bracketed paste
  (bash 5.1+, zsh, fish) gets it as one edit instead of running it line
  by line. A large paste into a busy shell - local, SSH, or on Windows -
  waits in a queue (up to 16 MiB) and goes out as the shell reads; the
  window never freezes. Command shortcuts on macOS and the zoom
  keys stay with axross.
- **Shell history** decides what a terminal's shell keeps of its commands:
  *Off* (nothing: no history file, Up and Ctrl+R recall nothing),
  *Session only* (Up, Down and Ctrl+R work in this shell,
  nothing is written to disk – no history file, no `less` history, and
  the history of earlier sessions is not shown) or *Full* (the shell's own
  history, saved as usual: Up and Ctrl+R find the commands of earlier
  sessions too; the default of local and remote shells, as in any
  terminal or `ssh host`). Choose the two
  defaults in *Edit → Settings… → Terminal* (*Local shells*, *Remote
  shells*), or a choice for both in
  the *Shell History* menu of the Open Terminal button's arrow, of a
  file pane's right-click *More ▸* and of a terminal's right-click, or in the Terminal
  Panel's *History* list; it applies to the shells started from then on,
  and the terminal's title (the panel's status) says which one a shell
  has. A saved connection's own `shell_history` (`off`, `session`, `full`;
  the older `suppress_shell_history`: `false` is Full) wins for its
  terminals. A local shell gets the form for bash, zsh, fish or
  PowerShell; a remote shell is not known and gets the POSIX form (bash,
  zsh, ksh, dash, busybox sh). See [OPSEC.md](OPSEC.md#shell-history-in-terminals).
- **A shell starts as in any terminal.** Three switches in *Edit →
  Settings… → Terminal*, all on by default, apply to the shells started
  from then on:
  - *Start shells like a normal login*: a local shell reads its start
    files (bash `~/.bashrc`, zsh `~/.zshrc`, fish `config.fish`; on macOS
    it is a login shell, as Terminal.app starts it) and a remote one is
    the server's login shell, as `ssh host` opens it - your aliases,
    prompt and completion are there. Off: no start files (bash
    `--noprofile --norc`, zsh `-f`, fish `--no-config`, sh without `ENV`),
    and a local shell gets a clean environment (who you are, `PATH`, the
    locale and the display only).
  - *Colours as in my shell*: `TERM=xterm-256color` and
    `COLORTERM=truecolor` (on SSH in the pty request and as an `env`
    request, which a server takes where its `AcceptEnv` lists it), and the
    terminal draws the 16, 256 and 24-bit colours, bold (the 8 basic
    colours bright), italic, underline, strike-through and reverse video
    in the palette of GNOME Terminal (Tango): `ls --color`, a coloured
    prompt, `git diff`, vim, htop and top look as they do elsewhere. Off:
    `TERM=xterm` and text without colours, as before 0.15.187.
  - *Alt+letter goes to the shell*: Alt+B, Alt+F, Alt+. reach the shell
    (a word back, a word on, the last argument). Off: Alt+letter opens the
    window's menus (Alt+F: File). Alt+Left / Alt+Right stay Back and
    Forward. (macOS: Option types characters; not available.)
  The colours and the Alt key also change in the terminals open when
  Settings is saved. Started without `$SHELL`, a local terminal runs your
  login shell from `/etc/passwd` (it ran `/bin/sh`, which on
  Debian is dash, without line editing; a user only in LDAP or SSSD
  still gets `/bin/sh`).
- While a file drag is over a pane, the row the drop goes into gets a
  frame and a note beside the cursor names the folder: *Move to …* or,
  with Ctrl, *Copy to …*. The `..` row means the folder above.

## Scripting & embedded REPL

axross ships a curated Python surface (``axross.*``) of 124 public
names: 113 functions covering every backend, plus 11 classes (the
result types of the network, grep and archive helpers, and
NonInteractiveError). Same
source of truth across all three entry points:

- **Console dock** (View menu) — embedded REPL with multi-line
  input, history, tab completion, and a side panel listing every
  function with its docstring. Tab completes there, so **Esc** takes
  the focus back to the file pane. A pasted block of several statements
  runs one statement after the other, as at the prompt; the first error
  stops the rest. The history keeps such a block as one entry, and Up
  brings it back whole after a restart.
- **Headless** — ``axross --script myscript.py`` runs your Python
  in the same namespace; ideal for cron / CI / one-shot batching.
  Words after the file are the script's ``sys.argv[1:]``
  (``axross --script mirror.py /srv/data``); the paranoid security
  mode, also when chosen in *Settings*, refuses it.
- **MCP** — when ``--mcp-allow-scripts`` is set, the REPL surface
  is also reachable via MCP tool calls.
- **Help → Scripting Guide** — the scripting guide inside axross
  (SCRIPTING.md, in the interface language where there is one) and,
  on its second tab, the API reference (the text of `axross.docs()`),
  with contents and a find field (Return finds the next match).

Quick examples (drop into the Console or a ``.py`` file for
``--script``):

```python
b = axross.localfs()
items = b.list_dir("/var/log")[:10]
hits = axross.grep(b, "/var/log", r"kernel:.*panic")

src = axross.open("my-sftp")           # named profile from Connection Manager
dst = axross.localfs()
axross.copy(src, "/etc/hosts", dst, "/tmp/hosts.bak")

probe = axross.http_probe("https://example.com")
print(probe.status_code, probe.redirect_chain)
ips = axross.dns_resolve("example.com")
```

### Browsing the API

- ``axross.help()`` — printed cheat-sheet, grouped by category.
- ``axross.docs("backend")`` / ``axross.docs("scripts")`` /
  ``axross.docs("slash")`` — per-topic Markdown reference.
- Tab-complete on ``axross.<TAB>`` in the REPL.
- ``docs/SCRIPTING_REFERENCE.md`` — every verb and result class
  with full signature + docstring.

### REPL slash commands

| Command | Effect |
|---|---|
| ``.help`` | List slash-commands |
| ``.scripts`` | Saved scripts in ``~/.config/axross/scripts/`` |
| ``.save <name>`` | Save THIS session's submitted source; an existing script of that name is never replaced (``.delete`` it first), nor one whose name differs only in case |
| ``.load <name>`` | Print the source of a saved script |
| ``.run <name>`` | Execute a saved script in the live namespace |
| ``.delete <name>`` | Remove a saved script |
| ``.open`` | Print the script directory path |

### UI helpers — message / confirm / toast

Scripts and REPL sessions can show modal dialogs and toasts that
**fall back gracefully to stdout/stdin** when there's no Qt event
loop (so the same script runs in cron / CI):

```python
# Modal info dialog (Qt) → stdout one-liner (headless)
axross.message("Backup completed (123 files copied)",
               level="success")

# Yes/No (Qt) → y/n stdin prompt (headless)
if axross.confirm("Delete 47 files? Cannot be undone.",
                  default_yes=False):
    for p in doomed:
        backend.remove(p)

# Non-modal toast in the bottom-right (Qt) → stdout (headless)
axross.toast("Connection lost — retrying", level="error")
axross.toast("Saved 1.2 MB to /tmp/dump.json",
             level="success", timeout=2)
```

Levels: ``"info"`` (blue), ``"success"`` (green), ``"warning"``
(yellow), ``"error"`` (red). Each renders with a coloured SVG state
icon; the bundled axross glyph is the dialog's window-icon.

The headless ``confirm()`` prompt only asks when stdin is a terminal.
Without a human — cron, a pipe, the Scripts dock's child process, an
MCP ``run_script`` call, or ``AXROSS_NONINTERACTIVE=1`` — it raises
``axross.NonInteractiveError`` instead of answering its default; pass
``assume_yes=True`` to answer yes without asking there.

A Scripts dock run ends with axross also when axross is killed or crashes,
together with what it started (Linux, macOS).

### Proxy support in scripts

Both ``axross.open(profile_name)`` and ``axross.open_url(url, **kw)``
now thread proxy configuration through the same ConnectionManager
plumbing the GUI uses. ``open()`` reads the proxy fields from the
saved profile; ``open_url()`` accepts them as kwargs:

```python
b = axross.open_url(
    "sftp://alice@gateway.example.com/",
    password="hunter2",
    proxy_type="socks5",          # "socks5" / "socks4" / "http" / "https" (+ "+ntlm" ...)
    proxy_host="proxy.example.com",
    proxy_port=1080,
    proxy_username="puser",       # optional
    proxy_password="ppass",       # optional
)
```

When `proxy_type` is not `"none"`, `proxy_host` and a non-zero
`proxy_port` are required. Half-configured proxies fail closed instead
of falling back to direct traffic. Without any `proxy_*` keyword,
`open_url` uses the default proxy from *Tools → Network & Proxy…* (its
bypass list and PAC script apply); a PAC script that cannot be evaluated
raises `ProxyResolutionError` rather than connecting directly.

Supported for: sftp, scp, ftp/ftps, smb/dfsn, webdav, rsync,
telnet, cisco-telnet, imap, pop3, nntp, gopher, pjl, adb-tcp,
azure_blob/files, onedrive, sharepoint, gdrive, dropbox, winrm, s3,
svn, postgres, redis, mongodb, ldap, git, and (NFSv4 / iSCSI through a
loopback tunnel). HTTP-only libraries (botocore, svn) are fronted by a
loopback shim, so SOCKS, HTTPS and NTLM work for them too. Rsync uses
OpenBSD `nc`; `proxy_username` can be passed, but `proxy_password`
is rejected because `nc` has no safe non-interactive password flag.
Requests-based SDK sessions controlled by axross ignore process-level
`HTTP_PROXY` / `HTTPS_PROXY`; the profile proxy is the route source of
truth. OAuth browser consent pages are external to axross and may follow
browser/system proxy settings.
Unsupported backends warn: ramfs/sqlite (local/in-process),
nfs/iscsi/mtp (kernel/USB transports), tftp/slp (UDP),
rsh/svn/git/wmi and the DB drivers without a clean socket hook.

`open_url()` also accepts a few practical aliases: `http://` /
`https://` are treated as WebDAV endpoints, `gophers://` and
`nntps://` select TLS variants, `git+local://` opens a local Git
repository path, and `sftp+key://` / `sftp+agent://` select SSH auth
mode.

### Categories (every public name: `axross.api_schema()`)

| Group | Verbs |
|---|---|
| Connect / backend | ``open``, ``open_url``, ``localfs``, ``ramfs``, ``list_backends``, ``available_backends`` |
| Profiles | ``list_profiles``, ``get_profile``, ``save_profile``, ``delete_profile`` |
| File I/O | ``copy``, ``move``, ``checksum``, ``read_bytes`` / ``write_bytes`` / ``read_text`` / ``write_text``, ``hash_bytes`` / ``hash_file`` |
| Crypto / archives | ``encrypt``, ``decrypt``, ``extract_archive``, ``is_archive``, ``archive_inspect`` |
| Bookmarks | ``list_bookmarks``, ``add_bookmark``, ``remove_bookmark`` |
| Scripts | ``script_dir``, ``list_scripts``, ``save_script``, ``load_script``, ``delete_script``, ``run_script`` |
| Per-protocol | ``find_tftp_files``, ``slp_discover``, ``nntp_post``, ``git_push``, ``exec``, ``interactive_shell``, ``query``, ``tables``, ``imap_search`` / ``imap_move`` / ``imap_set_flags``, ``share``, ``ldap_search`` |
| DNS / Net | ``dns_resolve`` / ``dns_records`` / ``dns_reverse``, ``port_open``, ``port_scan``, ``subnet_hosts`` |
| Network helpers | ``ping`` / ``PingResult``, ``mac_lookup`` / ``OuiInfo``, ``whois`` / ``WhoisInfo``, ``time_skew`` / ``TimeSkew``, ``tcp_banner``, ``tls_cert`` / ``TlsCert``, ``ssh_hostkey`` / ``SshHostKey``, ``http_probe`` / ``HttpProbe`` |
| SNMP | ``snmp_get``, ``snmp_walk``, ``snmp_set``, ``SnmpVar`` |
| Cross-backend search | ``find_files``, ``grep`` / ``GrepHit``, ``diff_files`` |
| File metadata | ``metadata``, ``remove_metadata``, ``export_metadata`` |
| UI helpers | ``message``, ``confirm``, ``toast`` (modal + toast with SVG state icons; stdout/stdin fallback when headless), ``is_interactive``, ``NonInteractiveError`` |
| Reference | ``help``, ``docs``, ``api_schema`` (the API as JSON, for machines) |

## SSH / SCP terminal multiplexing

When you connect via SSH or SCP, axross opens **one** TCP connection
+ paramiko Transport. Subsequent operations multiplex onto that
transport:

- **SFTP / file ops** ride a dedicated channel.
- **Open Terminal Here** (a terminal pane, or the terminal dock)
  allocates an additional channel
  with a PTY — full interactive shell, no second login prompt, no
  second key challenge. Works the same for SSH and SCP backends.
- The transport is exposed as ``session.transport`` on both
  ``SSHSession`` and ``SCPSession`` so the terminal dock can wire
  itself up automatically.

This means an SCP pane gets the same "open a remote shell here"
right-click as an SSH pane, on the same connection.

## Keyring auto-detect & re-detect

Saved passwords go to the OS keyring (Secret-Service / KWallet /
Windows Credential Locker / macOS Keychain / KeePassXC's Secret-
Service plug-in). axross probes for a working backend on first
use. Any other keyring backend works as well, as long as it needs
no terminal input (for example keyring-pass or keyrings.cryptfile set
up through ``keyringrc.cfg``); when several are installed, the one
keyring itself ranks first is used. Clear-text files
(``PlaintextKeyring``) and keyrings.alt's ``EncryptedKeyring``, which
asks for its master password on the terminal, are not used. On
systems with no usable backend, "Save in keyring" is disabled with an
actionable hint:

- **Arch:** ``sudo pacman -S gnome-keyring`` (or kwallet, or keepassxc)
- **Debian:** ``sudo apt install gnome-keyring``
- **Fedora:** ``sudo dnf install gnome-keyring``

If you start a daemon **after** axross is already running, use
**File → Re-detect System Keyring** (or just try Save again — the
next ``store_password`` auto-rechecks).

## MCP server

axross can run as a Model Context Protocol server so an LLM client
(Claude Desktop, Cline, a custom agent) can drive any configured
backend through a JSON-RPC tool surface.

```bash
axross --mcp-server                                  # read-only, stdio
axross --mcp-server --mcp-write --mcp-root ~/data    # add write tools (capped to that root)
axross --mcp-server --mcp-http 127.0.0.1:7331        # HTTP, loopback
```

The read-only file tools (`list_directory`, `get_path_info`, `read_file`, `compute_file_checksum`,
`search_index`, `walk_tree`, `search_content`, …), the write tools when `--mcp-write` is
set, the capability groups of `--mcp-tools` (`axross --mcp-list-tools`
prints every tool a set of flags serves), `resources/*` endpoints,
`notifications/message` log forwarding, per-tool timeouts,
per-session token-bucket rate limits, HTTP sessions with SSE
progress streaming, optional multi-backend routing.

Full reference: **[docs/MCP.md](MCP.md)** (EN) · [MCP_de.md](MCP_de.md) (DE) · [MCP_es.md](MCP_es.md) (ES).
For LLM clients: [LLM_GUIDE.md](LLM_GUIDE.md).

## Agent dock — a local LLM works with axross

Tools → Agent → Start Agent, *New Agent Tab Here* in a pane's right-click menu
(a new tab for that folder) or View → Panels → Agent (Ask the Agent:
Ctrl+Shift+K; Ctrl+Shift+A in a file list inverts the selection)
open a chat with an LLM profile
(the profiles of the Analysis dock: LM Studio, Ollama, vLLM, llama.cpp
or any OpenAI-compatible server; LLM… manages them). The model works
with the same tools as the MCP server, in the folder shown at the top
(the active pane's, when it shows local files).

**Ollama** runs a model with a context of 4096 tokens unless told
otherwise, and the agent's instructions and tools alone take 2,000 to
5,000 tokens (5,259 with *Allow changes to files*). Start the server
with `OLLAMA_CONTEXT_LENGTH=16384`, or set `PARAMETER num_ctx 16384` in
a Modelfile: Ollama cuts a request that does not fit without a word,
and its OpenAI-compatible API takes no context size. When an answer
filled the context, the tab says so.

**Tabs.** Every tab is a conversation of its own with its own model,
protection mode, sandbox, folder and tools: "+" or Ctrl+T opens one,
a double-click renames it. With *Keep tabs* on (Tools → Agent
Settings…) each tab is one JSON file in `~/.config/axross/agent/sessions/`
(`0o600`) and comes back at the next start. Ctrl+Enter sends, Esc
or Stop ends the task at once - also while the model is still writing
its answer (the request is cut, the server stops generating) - and
Up/Down bring back earlier tasks. A reasoning model that writes its
whole answer only into its reasoning (Qwen3 on LM Studio does at times)
gets that shown, marked as such; a model that ends without any answer
is said so.

**Conversations in panels of their own.** Right-click a tab and choose
**Detach as Panel** - or drag the tab well away from the tab bar - and
the conversation becomes a panel of its own; **Tools → New Agent
Window** (or ⧉ beside "+") opens a new conversation directly as one.
**Send to Workspace** in the same tab menu does it in one step: the
conversation is detached and laid out on the workspace you pick, or with
**New Workspace** alone on a new workspace, where it is the main view
- right-click that workspace's tab and choose **Detach to Window** to
give it a window of its own.
The same conversation moves: a running task keeps going and its
questions still come, nothing restarts. Such a panel is placed like an
extension panel: on **All Workspaces** (the window's dock area) or, from
the ⇄ button or a right click on its title bar (*Send to Workspace*) or
**Workspace → Add Extension Panel**, on one workspace, where it is a
pane - dragged by its title bar, resized, taken along when the workspace
is detached. ⇲ (or *Attach to Agent Dock* in the right-click menu) puts
it back as a tab. Its [x] closes the conversation as closing its tab
does: when there is a conversation it asks first, then it is deleted.
Closing its workspace leaves it on All Workspaces; *close all panels in
this area* puts it back into the Agent dock. Each panel has its own
lamp; the voice works for the conversation it was started in, else the
one you were last typing in; settings, profiles and extensions reach
every conversation. With *Keep tabs* on, detached conversations come
back after a restart on their workspace or All Workspaces; one whose
workspace does not come back (the layout is not restored) is a tab
again.

**Thinking.** What a reasoning model thinks before it answers or calls a
tool (`reasoning_content` or `reasoning` beside the answer, or
`<think>…</think>` at the start of it) is shown apart from the answer: a
grey, italic **▸ Thinking** line with its first sentence. Click
*Thinking* to open the whole text, click again to close it. Only the
answer is read aloud. Kept tabs keep the thinking, closed.

**The lamp** in the dock's title bar says whether the tab's LLM answers:
**green** - the last request to its endpoint (a model listing, or a
request of a task) succeeded; **orange** - one is on its way; **red** -
it failed, no profile is set up, or the endpoint is remote and has no
consent yet (it is not asked before the first task). Its tooltip names
the endpoint, the model and the reason; a click checks again. The check
lists the server's models in the background, only while the dock is
shown.

**Protection modes** (per tab):

- **Ask** — every change and every remote command waits for Yes in a
  dialog that shows the tool and its arguments (passphrases masked).
- **Plan** — the agent only reads and writes a plan; *Run this plan*
  then runs it in Ask mode.
- **Auto** — changes run without asking; remote commands
  and tools of an MCP server set to "always" still ask.
- **Bypass** — nothing asks. Only offered when switched on in Agent
  Settings, never in the paranoid security mode, and marked red.

**Giving it files.** The "+" menu attaches the active pane's selection
or folder, files from a dialog or a path from the clipboard; drag files
from a pane onto the tab, or use *Send to Agent* in the pane's
right-click menu. A local file outside the tab's folder makes its
folder readable (read-only) for that tab.

**Tools** (Tools ▸ in the tab): the file tools, the ticked groups
(metadata, file types, archives, …), *Allow changes to files*, *Allow
remote commands*, one line `mcp:<name>` per MCP server and `ext:<id>`
per extension with agent tools. Always there: `ask_user` (the agent
asks you something) and `update_plan` (a checklist above the task
field).

**Never changed by the agent**, whatever its root and access: axross's
own settings and data (`~/.config/axross`, `~/.local/share/axross`,
`~/.local/state/axross` - its rights, its MCP servers), shell start files
(`~/.bashrc`, `~/.profile`, `~/.zshrc`, …), `~/.config/autostart`,
`~/.config/systemd`, `~/.ssh` and `~/.gnupg`, commands on PATH
(`~/.local/bin`) and Python start hooks (`~/.local/lib`), Git, pip and npm
settings, editor and window-manager start files, and other LLM clients'
settings and MCP servers (`~/.claude`, Claude Desktop, Cursor, VS Code),
in their default and their XDG locations: changed, each would run code
or widen the agent's rights without a question. Also the folders on your
PATH inside the home (`~/bin`, `~/.cargo/bin`, the pipx and uv tool
venvs), site-packages in the home and any `.pth` / `sitecustomize.py`
file, `~/.tmux.conf`, `~/.config/mimeapps.list`, Emacs and other window
managers' start files; on macOS `~/Library/LaunchAgents`, login items and
`~/Library/Application Support/axross`; on Windows the Startup folder,
the PowerShell profiles and `%APPDATA%\axross` / `%LOCALAPPDATA%\axross`.
XDG folders count where your session sets them even when an MCP server is
started without the variables (axross remembers the ones it ran with, and
reads them from `~/.profile`, `~/.pam_environment`, `environment.d`). A
folder holding one of them is not deleted or moved, nor made writable for
others (chmod); a symlink does not lead around them, and a relative
symlink moved elsewhere is checked again. In the sandbox the existing
ones, and the missing folders among them, are mounted read-only - a
symlinked one (GNU stow, chezmoi) at its real path too; a protected file
with hard links stays writable in the sandbox through its other names (a
known limit; the tools themselves write no file with more names).
The agent also does not read axross's own tokens or private SSH and
GnuPG keys (`--mcp-allow-secret-reads` lifts that for the MCP server); in
the sandbox they, `~/.ssh` as a whole, the ADB key, the desktop keyrings,
`~/.netrc` and `~/.git-credentials` are empty unless you mount the folder
itself for the agent.

**Hidden files are read-only for the agent and MCP.** Beyond that list, no
agent or MCP tool writes, deletes or moves a hidden entry of your home
folder (`~/.pdbrc`, `~/.wezterm.lua`, `~/.aliases`, `~/.jupyter`, …) or
anything in `~/.config`, `~/.local/share` and `~/.local/state` (also where
XDG moves them, `~/Library` on macOS, `%APPDATA%` on Windows): too many
programs run code from there to list them. To let the agent change one of
those folders, grant that folder itself - make it the agent's (or the MCP
server's) root or an extra folder (`~/.config/myapp`); the places listed
above stay protected inside it, and granting the whole home lifts nothing.
zsh files in `$ZDOTDIR` (read from `~/.zshenv`) count as start files, and
Git's files that run code - a repository's `.git/config`, `.git/hooks`,
`.git/info`, `.git/commondir` (it points Git at another folder's config and
hooks), `gitdir`, `.gitmodules`, a `.git` entry itself - are refused anywhere,
also in a bare repository (`x.git/hooks`) and in any folder Git would take
for a repository (`HEAD`, `objects/` and `refs/`; the last of the three is
not made in a folder that is not one yet - an `objects` or `refs` file
counts as much as a folder, and an archive member named `HEAD` is not
extracted); likewise Mercurial's `.hg/hgrc` and `.hg/hgrc-not-shared`,
Sapling's `.sl/config`, Jujutsu's `.jj/repo`, darcs's
`_darcs/prefs/defaults` and Breezy's `.bzr/branch/branch.conf` (and the
`.hg`, `.sl`, `_darcs`, `.bzr` folders themselves). These names count in
any case (`head`, `.GIT`): on a FAT or exFAT stick, an SMB share or a
casefold folder Git opening `HEAD` gets `head`. Project files other
programs run code from are refused at any depth as well: the folders
`.claude`, `.vscode`, `.cursor`, `.idea`, `.zed`, `.devcontainer`,
`.husky`, `.fleet`, `.gemini`, `.codex`, `.windsurf`, `.roo`, `.kiro`,
`.amazonq`, `.continue`, `.theia` (hooks, tasks run on folder open, MCP
servers, launch and dev-container commands) and the files `.mcp.json`,
`.devcontainer.json`, `*.code-workspace`, `.pre-commit-config.yaml`,
`lefthook.yml` (and its variants) and `.overcommit.yml`; so are the
folder a repository's `core.hooksPath` names (`.githooks`, husky's
`.husky/_`; also set in `~/.gitconfig`, `/etc/gitconfig` or
`GIT_CONFIG_*`) and a file its config includes (`include.path =
../.gitconfig`) - the next `git commit` runs them. To let the agent change
such a folder (`.vscode` of one project), make that folder itself its root
or an extra folder: only the names below a granted folder count. Every name a path goes by counts: as
typed, after each symlink on the way, and resolved - and the target of a
symlink in those places (GNU stow: `~/.config/kitty -> ~/dotfiles/kitty`)
is protected like the place itself, unless you grant that target. A file
with other hard links is not written (the other names would change too;
write a copy under a new name). In the sandbox the hidden entries of a
writable home are mounted read-only and no new one can be made, the
targets of such symlinks are read-only; the Git config, hooks, info and
`commondir` of the agent's folder and of the repositories one folder below
it are read-only too, as are the project settings and hooks folders above
that exist there, and a `.git/commondir` the agent makes there is set
aside (renamed `commondir.set-aside-by-axross-<time>`) when its task ends,
like a `.git/config.worktree` and the `commondir` and `config.worktree` of
the submodules' and worktrees' Git folders (`.git/modules/<name>`,
`.git/worktrees/<name>`) made during the task. A new repository the agent
makes in its folder is not covered (the documented limit of a compromised
worker). MCP `set_permissions` sets no setuid, setgid or sticky bit,
makes nothing group- or world-writable and does not change a file that has
other hard links (its mode belongs to every name).

**Secrets the agent does not read**, besides axross's own: the credential
stores of common tools (`~/.aws`, `~/.kube`, `~/.docker/config.json`,
`~/.config/gh`, `~/.config/gcloud`, `~/.azure`, `~/.pypirc`, `~/.npmrc`,
cargo, rclone, Vault, Terraform, Claude Code's credentials, `pass`),
browser and mail profiles (Firefox, Chrome, Chromium, Brave, Edge,
Thunderbird; the macOS keychains), and below a hidden folder of the home
every file whose name says credential, token, secret, key (`*.pem`,
`*.key`, `id_*`, `*key*.json`), password database (`*.kdbx`), cookies or
history (shell and REPL histories hold typed tokens). Their names stay
listable; the sandbox shows them empty. axross's trash (`~/.axross-trash`)
is secret and read-only for every tool as well: a trashed key is still a
key, and what is restored from the trash is put back with axross's rights.
A link to a secret (`~/.ssh/id_ed25519 -> ~/keys/id_ed25519`) makes its
target secret, and a hard link to a secret file is not read either.
The agent does not change the code of the axross that runs (its packages,
resources and scripts from a source folder, and no Python code - `.py`,
`.pyc` or a compiled module - anywhere below that folder; in the sandbox
nothing new is made at its top level; a one-file build's binary, the venv's
settings and programs), and a symlink it makes with `..` in its
target points at the checked place itself, so nothing re-pointed later
makes it lead elsewhere.
Anywhere - also in a project folder - the agent does not read a private key
or password database found by its contents (`-----BEGIN … PRIVATE KEY-----`
in the first MiB, also after the certificates of a bundle, an OpenSSH or
PuTTY key, a KeePass database) or files that by their name hold
credentials (`.env`, `.env.*` but not `.env.example`/`.sample`/
`.template`, `*.env`, `.envrc`, `.netrc`, `.git-credentials`, `.pgpass`,
`.npmrc`, `.pypirc`, `.htpasswd`, `*.tfstate`, `*.kdbx`,
`id_rsa`/`id_ed25519`/`id_ecdsa` and their copies (`id_rsa.bak`),
`*.ppk`, `*.p12`, `*.pfx`, `kubeconfig`, `credentials.json`,
`client_secret*.json`, `secrets.yaml`, `secrets.json`, `.aws/credentials`,
`.docker/config.json`, `.kube/config`). A folder whose name makes its files
secret (`.aws`, `.docker`, `.kube`; on a remote also `.ssh` and `.gnupg`)
is not renamed or moved whole, and backup copies such as
`.aws/credentials.bak` or `config~` are secret too.
With a root that holds `/proc` (`--mcp-root /`) a process's environment,
command line, memory, maps and open files (`/proc/<pid>/environ`, …,
`/proc/self`) and `/run/secrets` are not read either. The sandbox hides
only the home's secrets; project files stay visible to commands there.
The trash records each entry with a signature: an entry whose record or
data was changed is not restored - except a file trashed with other names
(hard links) and edited through one of them: the same file, it goes back
(into a protected place only after you confirm). The message says whether
the record or the data changed. An entry that goes back into a protected
place (a start file, an autostart entry) is restored from the Trash window
only after you confirm it. Once axross has its key, a record without a
signature counts as changed and is not restored; only records older than
the key count as older ones.

**Hidden folders are not read without a grant.** The agent's and the MCP
server's tools do not hand out the contents of a hidden entry of your home
(`~/.config/<app>`, `~/.mozilla`, `~/.local/share/TelegramDesktop`, …) or
of `~/snap` (snap packages keep their Firefox and Chromium profiles
there; also `~/Library` and `%APPDATA%`): too many programs keep sessions,
tokens and keys there to list them all. Names stay listable, and your
other files are read as before. For a task that needs such a file
(*Review a config folder*), grant that folder - the agent's or the MCP
server's root or an extra folder (read-only is enough), e.g.
`~/.config/myapp`; the secrets in it stay unread. Granting the whole home
lifts nothing; `--mcp-allow-secret-reads` lifts this for the MCP server
along with the secrets.

**Files read-only** (in the tab's top row, and for every tab in Agent
Settings → Access): the agent reads files but changes none - no
writing, deleting or moving, no remote commands (a command can change
files), extra folders read-only, no writing tools of MCP servers or
extensions, and a sandbox mounts nothing writable. It is enforced where
the agent's tools are built and again at every call, not only in the
dialog. One exact exception: an MCP server that cannot change your
files keeps its tools — a container server on axross's own podman line
(installed from a catalog) with `--network=none` and only read-only
folders (`:ro`). Its *Asks* still applies: with "Every call asks" each
call waits for your Yes. Any other server (network, a writable folder, a
program on this machine, an HTTP server, a hand-written podman line)
offers only the tools it marks read-only, and none when it asks before
every call.

**Topics ▸** fills the task field with a prepared task — System
inventory, Install or update software (in Plan mode), Service status,
Collect logs, Disk usage, Summarise a folder, Read data out, Review a
config folder, Free disk space (with the Duplicate Finder tools) — for
you to complete and send. Extensions can add their own.

**Your own topics** ("work prompts"): Topics ▸ *+ New Topic…* opens an
empty form, *Save This Task as Topic…* starts from the task field, and
*Edit or Delete My Topics…* changes or removes them. A topic stores a
title, a slash command,
the prompt (`{folder}` and `{backend}` are filled in), the mode it
suggests, what it needs and the tool groups it ticks, in
`~/.config/axross/agent/work_prompts.json`. Every topic has a command:
type `/` in the task field to pick one (`/free-space`, `/review-config`,
your own); text after the command is kept below the prompt. A command
fills the field — you read it and send it.

**Prompts** (*Edit → Settings… → Agent → Prompts*): the system prompt
(the rules the model gets first) and the user prompt (a template for
every task: `{task}` becomes what you typed, text without `{task}` goes
in front of it, empty sends the task as typed) as named profiles.
*Default* is axross's own prompt and cannot be changed or deleted —
*Duplicate* it to change a copy. *Prompt profile of new requests* picks
the one the next request of every tab uses; the tab still adds its
folder, Plan mode and read-aloud rules. Stored in
`~/.config/axross/agent/settings.json`.

**axross functions** are the tools axross runs itself on the agent's
behalf — outside the agent's sandbox, with axross's own rights: *Remote
files* (the connections open in the panes, backend `pane:<name>`),
*Saved connections* (saved profiles the agent opens itself), *Remote
commands* (SSH/WinRM/… hosts), *MCP servers* and *extension tools*.
They are a way out of a sandbox, so a master switch guards them and is
**off by default**. A production profile refuses every change.

**What a tab may reach** — two layers, both must allow it:

- *Agent Settings → Access* is the ceiling of every tab: the master
  switch *Let agents use axross functions* and each function. Off there
  means off in every tab.
- *Access…* in the tab (or *Agent Settings → Sessions* for all tabs at
  once) is the tab's own choice within it: its master switch and
  functions, its **network** and its **folders**. A new tab starts with
  the master switch as Agent Settings has it.

| Network of a tab | Meaning |
|---|---|
| As the sandbox profile says | the profile's level and allowed hosts (no sandbox: no limit) |
| None | no host at all |
| Only these hosts | the tab's own `host:port` list |
| All hosts | lax sandbox or no sandbox only |

The sandbox level stays the ceiling: a tab only narrows what its level
can do (paranoid offers only *None*, normal and high no *All*). The
network gates the sandbox's own connections, remote work in axross and
http MCP servers alike, and is checked at every connection. A tab's
**folders** are read-only or read-write; read-write only where the
level lets extra folders be (lax, normal) and with *Allow changes to
files*. The tab's *Access…* tooltip sums it up.

**Agent profiles** set up a tab in one go: the LLM profile, the prompt
profile, the protection mode, the sandbox, the tool groups, the axross
functions (master switch, functions, network), *Files read-only*,
*Allow changes to files* / *Allow remote commands* and the MCP servers
it offers — chosen **by category** (the catalog category a server was
installed from, e.g. *Security: Reverse Engineering*; *Category* in
Agent Settings → MCP Servers sets one by hand) and/or **by name** (or by
the catalog entry it came from, so a renamed server still matches).
The arrow beside "+" in the Agent dock offers **New Tab from Profile**,
**Apply Profile…** (also in a tab's right-click menu) and **Edit Agent
Profiles…**; Tools → Agent → New Agent Tab from Profile opens one for the active
pane's folder. *Apply Profile…* shows first what the tab would get; it
changes the tab's settings, the folder and the conversation stay, and a
tab with a running task refuses it (stop the task first — the running
task keeps the settings it started with). The tab names its profile
(*Profile: …*) and lists what the ceiling cut or what is missing, with
**Install from Catalog…** (the catalog opens on that category, or
searches the server's name).

A profile **never widens Agent Settings → Access**: with axross
functions off there, a profile's MCP servers are not offered and the tab
says so; Bypass only where it may be chosen; a sandbox profile that does
not exist is kept and refused, never quietly "no sandbox". Under *Files
read-only* a server whose *Asks* is "Every call asks" offers no tool at
all unless it is a container without network and with read-only folders
(see *Files read-only* above) — the tab names each such server and why.

Built-in **presets** (read-only, marked *(preset)*; *Copy* makes an
editable profile of one):

| Preset | What it sets up |
|---|---|
| Files Assistant | axross's file tools, the open remote connections; changes ask; no MCP servers |
| Reverse Engineering | categories *Security: Reverse Engineering* and *Security: Firmware & Forensics*; sandbox *High* |
| Forensics read-only | category *Security: Firmware & Forensics*; files read-only |
| Network & Web Recon | categories *Security: Network Recon*, *Security: Web*, *Security: OSINT*; mode Ask |
| Code & Secrets | servers *git* and *filesystem*, category *Security: Code & Secrets* |
| Remote Ops | remote files, saved connections, remote commands (each one asks); mode Ask |
| Research | servers *fetch*, *memory*, *sequentialthinking*; not files read-only (fetch needs network), *Allow changes to files* off |

A preset whose servers are not installed still sets up the rest of the
tab. Agent Settings → **Profiles** edits your own profiles (New, Copy,
Delete), previews what a tab gets within the Access page and picks the
**profile of new tabs**. Stored in `~/.config/axross/agent/settings.json`
(`agent_profiles`, `agent_profile`); a hand-edited entry is checked like
the rest of the file (unknown keys dropped, wrong types take their
default, a taken name — also a preset's — drops the entry).

**Sandboxes** (Agent Settings → Sandboxes): a tab can run its agent in
bubblewrap, podman or docker. A sandbox profile has a level:

| Level | Network | Folder | Extra folders |
|---|---|---|---|
| lax | the host's | as set | as set |
| normal | allowed hosts only | as set | as set |
| high | allowed hosts only | as set | read-only |
| paranoid | only the LLM | read-only | read-only |

*lax* with bubblewrap reaches the internet through a network namespace
of its own when passt's `pasta` is installed; without it the sandbox
shares the host's network - its abstract sockets (the X server, D-Bus)
too - and the log says so. An MCP server found in a project's
`.mcp.json` (or another client's settings) that runs a program asks
before it is switched on, naming the whole command and the file it came
from.

The model's requests, the API key and the consent stay outside: the
sandbox has no network of its own, axross sends for it. Allowed hosts
(`host:port`) are reached through axross and checked on every
connection — a change applies at once. Remote connections, saved
profiles, MCP servers and extension tools also run in axross, outside
the sandbox, so their credentials never enter it; the sandbox's level
and allowed hosts decide whether the agent may use them (paranoid:
none), and so do the axross functions of the tab (above). The level's memory, task and CPU limits hold for podman and
docker; bubblewrap gets them from a systemd user scope (without one only
the memory, through `prlimit`). podman and docker need the image:
`scripts/axross-podman.sh agent-image` ([PACKAGING.md](PACKAGING.md)).

**MCP servers** (Agent Settings → MCP Servers): further MCP servers —
a program (stdio) or an http endpoint — whose tools a tab may offer as
`<server>__<tool>`. *Test* lists their tools. A server set to "always"
asks for every call; "writes" lets tools the server marks read-only run
without asking. A program can run in a sandbox profile; one without
says *runs on this machine, not in a container*. **Contained by
default:** without a sandbox profile only a pure launcher starts - an
interpreter running a script or a module already on disk (`node
/srv/server.js`, `python3 -u /srv/server.py`, `python -m mcp_server_git`,
`java -jar /srv/x.jar`, `dotnet /srv/x.dll`, `bash /srv/x.sh`,
`ruby`/`perl`/`php` with a script). The script is named by its absolute
path and is no script of Python's own library (`…/lib/python3.x/timeit.py`
reads code from its line); `python -m` names an MCP server's package
(`mcp_…`, `…_mcp`, `…_mcp_server`) - any other module (`-m timeit -s`,
`-m pdb -c`, `-m http.server` …) is contained. The interpreter is found on
the server's PATH and must be installed by the system (owned by root,
writable by no one else) or a version manager (`~/.nvm`, `~/.pyenv`,
`~/.asdf`, mise, Homebrew …) - not `./python3`, a `node` in `~/Downloads`
or the interpreter of a virtual environment (a `pyvenv.cfg` beside or above
it: its packages run first; the venv axross itself runs from counts as
installed). A server whose environment loads code (`BASH_ENV`,
`NODE_OPTIONS`, `PERL5OPT`, `PYTHONPATH`, `RUBYOPT`, `LD_PRELOAD`,
`JAVA_TOOL_OPTIONS`, `HOME`, `XDG_CONFIG_HOME`, `PYTHONPYCACHEPREFIX`,
`BASH_FUNC_…`, `GIT_CONFIG_…`, `GIT_SSH_COMMAND`, `GIT_EXEC_PATH`, `PAGER`,
`OPENSSL_CONF` …; the details show their values, tokens hidden) is no
pure launcher, and neither is a package or build tool run
by an interpreter (`ruby …/bundle`, `python -m jupyter`; the downloading
ones - `python -m tox`, `node …/yarn/lib/cli.js`, `perl …/cpan`,
`php composer.phar` - are refused like `npx`). A program server run on
this machine starts in its own empty folder
(`$XDG_STATE_HOME/axross/mcp-run/<server>`, 0700), never in the folder
axross was started from, and `python -m` with `PYTHONSAFEPATH=1`; of its
stderr the last 20 lines, each cut at 4 KiB, are kept. **Its files are
pinned:** saving a program server that runs a file of yours on this
machine records the SHA-256 of every file in the script's folder
(`"pin"`): sub-packages, data files, `node_modules` and folders linked
from it included. A folder of more than 10 000 entries, 256 MB or 32
levels is not pinned: the server does not start, and the message says to
move the script into a folder of its own. The agent may not write
anything below that folder, and for a Node server nothing in a
`node_modules` folder above it, where Node looks up a module the server's
own folder lacks; in a sandbox the folders of host-run servers are
mounted read-only; the refusal, and in *Ask* mode the question,
names the MCP server that runs it on this machine. Python servers keep
their byte code in a private folder of axross's state, never beside the
script. A server that writes its own logs or database into its folder is
asked about again at its next start.
When they changed anyway - you edited the script, or something else did -
the server does not start and axross asks *Run the MCP server with changed
files?*, listing them: *Run with these files* confirms them, *Not now*
leaves it off; *Confirm files* (beside *Trusted*) does the same in the
settings. Switching a server off or quitting never waits for a server
that stopped reading: it gets SIGTERM, then SIGKILL, and a call to it
fails within its timeout.
Any other program - a binary, a build tool (`bazel run`, `make`, `mix
run`, `swift run` …), a package manager - says *not started: needs a
sandbox profile or Trusted* and is refused at its start until it runs in
a sandbox profile or you tick *Trusted: runs on this machine as it is*
(then it runs with your rights; the mark is saved as `"trusted": true`) -
your decision, also for an interpreter in a venv, a `python -m` module or
an environment that loads code.
Trusted never lets a command that downloads code onto this machine
(below). An http server's token
is kept in the keyring. A typed command that downloads code (`npx …`,
`uvx …`, `docker run …`) is never saved as a program on this machine:
*Install in a Container* builds it in rootless podman (no network), or
the reason it cannot be is shown. A hand-edited settings file with such
a command does not start it either (the server is left out, with a log
line), and a container line with widening flags (`--privileged`,
`--cap-add`, host namespaces, other mounts) is refused.

*Tools → Agent → MCP Servers…* opens this page (Edit → Settings… → Agent → MCP
Servers). **Add from Catalog…** searches the *MCP sources* and installs a
server into **rootless podman**; nothing of it runs on the host:

- **Sources** (Agent Settings → MCP Sources, each switchable): the
  built-in catalog (works offline: the MCP reference servers fetch,
  filesystem, git, memory, sequentialthinking, time and everything; the
  vendors' own servers for GitHub - read-only, repositories, issues and
  pull requests - Playwright, MarkItDown and Brave Search; DuckDuckGo
  search; three security servers, vuln-nist, shodan and rea. Images are
  pinned by digest and taken only from Docker's curated `mcp/*` namespace
  and GitHub's own `ghcr.io/github/github-mcp-server`; npm and PyPI
  packages are pinned to an exact version), Docker Hub's `mcp`
  namespace, the official MCP Registry
  (`registry.modelcontextprotocol.io`), and catalog files or `https://`
  URLs of your own. *Check* reads one and names what it holds or why it
  is refused (wrong schema, larger than 1 MiB, not JSON, an entry
  without a pinned digest …). What a source says is shown as plain text.
- **c0decave MCP Hub** (on by default): a catalog of the same schema at
  `https://raw.githubusercontent.com/c0decave/axross-mcp-hub/main/catalog.json`.
  Only images under `ghcr.io/c0decave/` pinned by a real `sha256` digest
  are taken from it; any other entry (another registry, npm, pypi,
  remote, no digest) is refused with its reason. While the hub does not
  answer, the status line says *not reachable or not published yet* and
  the other sources work as before.
- **Discover** (on by default): curated awesome-lists to browse -
  [R00T-Kim/awesome-offensive-mcp](https://github.com/R00T-Kim/awesome-offensive-mcp)
  (CC0; a snapshot ships with axross, so Discover works offline) and
  [wong2/awesome-mcp-servers](https://github.com/wong2/awesome-mcp-servers)
  (MIT; read live only). Their README is read as untrusted text: category,
  name, description and the GitHub repository link, nothing else - no
  markup, no other link. An entry is **installable via MCP Registry** or
  **installable via Docker Hub** only when that source names the same
  repository (checked in the background, at most 300 requests a run,
  cached for 24 h); otherwise it is **link only**: *Open Repository*, no
  install - axross never builds from a bare GitHub repository.
  *Refresh* reads the lists and checks again.
- **Install**: an image is pulled by digest (Docker Hub's tag digest is
  looked up first; others are pinned to the digest podman reports). An
  npm or pypi package is installed in a container of a pinned
  `node:24-slim` / `python:3.13-slim` image (`npm --ignore-scripts`,
  `pip --only-binary=:all:`) whose only network is the package registry,
  then committed as `localhost/axross-mcp:<name>-<version>` - never npx,
  uvx, npm or pip on the host. A remote (Streamable HTTP, https) server
  becomes an http server. Progress is shown, *Cancel Install* stops it;
  the server is then tested (initialize, tools/list) and switched on if
  the test passed. **Save** keeps it.
- **How it runs**: `podman run --rm -i --init --pull=never` without
  capabilities, with no new privileges, a read-only root, a small
  noexec `/tmp`, process and memory limits. Network **None** by default;
  **Allowlist** reaches only the `host:port` entries given, through a
  proxy in axross (for programs that honour `HTTPS_PROXY`; others get no
  route at all - Node's own `fetch` only with `NODE_USE_ENV_PROXY=1`,
  which the Brave Search entry sets); **Full** any host. Folders only as
  you choose them, read-only unless *Writable* is ticked. Environment
  values and secrets (kept in the keyring) reach the container through a
  pipe, never on the command line or in a file.
- **Uninstall** removes the server and, on Save, its image by ID
  (`podman rmi`, never forced: an image in use, tagged otherwise or there
  before the install stays). **Check for Update** shows a newer digest
  or version; nothing is updated by itself.

**Detected on this machine** (Agent Settings → MCP Servers, and the
Tools list of every Agent tab): MCP servers that are already set up here
are offered with one checkbox, no command to type - the servers of
Claude Desktop (`claude_desktop_config.json`), Claude Code
(`~/.claude.json`, also per project, and `.mcp.json` of the tab's
folder), VS Code (`settings.json` →
`mcp.servers`, `mcp.json`, `.vscode/mcp.json`) and Cursor
(`~/.cursor/mcp.json`, `.cursor/mcp.json`), plus podman images axross
installed (also when the settings lost the server). A tick in Agent
Settings adds the server switched on (Save keeps it), an untick removes
it; a tick on a `detected:<name>` line of a tab adds it, saves the
settings and ticks `mcp:<name>` in that tab, so the model gets its tools
right away. It is then a server like any other (the same confirm modes,
"always" by default). **What is downloaded runs in a container, never on
this machine:** a command that fetches code at start (`npx`, `bunx`,
`pnpm dlx`, `yarn dlx`, `npm exec`, `uvx`, `uv tool run`, `pipx run`,
`docker`/`podman run` …) is installed the contained way on the tick - the
npm or pypi package built in the pinned `node`/`python` container (the
latest exact version when the command names none), an image pulled and
run with axross's hardened podman line, no network; the flags of a
`docker run` line (`--privileged`, `--network=host`, volumes,
`--cap-add`, `--device`, host namespaces, `--security-opt` …) are not
taken over, and the details name what was dropped. What cannot be
converted (a git URL, `--package`, `uv run`, an unknown option …) is
shown but cannot be ticked, with the reason. A program already on disk
runs as it is, in the sandbox profile of new tabs (Agent Settings) or of
the tab where it was ticked, and says so: *runs on this machine, not in
a container*; one that is not on this machine cannot be ticked. Without
a sandbox profile only a pure launcher starts (contained by default,
above): a detected binary needs a sandbox profile or *Trusted*. The
files are read only, as untrusted data (regular files up to 8 MiB, JSON
or TOML, nothing run). Environment values that look like secrets (by
name - TOKEN, PASSWORD, API_KEY … - or shape) and Bearer tokens are
never written to a log or `agent.json`: switching the server on asks
first and stores them in the keyring. Programs on PATH are not detected:
nothing identifies an MCP server there without running it or guessing
from its name.

A catalog file of your own (schema `axross-mcp-catalog`, version 1):

```json
{"schema": "axross-mcp-catalog", "version": 1, "title": "My servers",
 "entries": [{"id": "nvd", "name": "nvd", "title": "NVD lookups",
   "description": "CVE lookups", "category": "Security", "tags": ["cve"],
   "repository": "https://github.com/...", "license": "MIT",
   "kind": "oci", "image": "docker.io/mcp/vuln-nist-mcp-server", "tag": "latest",
   "digest": "sha256:<64 hex digits>",
   "network": "allowlist", "hosts": ["services.nvd.nist.gov:443"],
   "env": [{"name": "API_KEY", "secret": true, "required": false}],
   "mounts": [{"target": "/data", "description": "a folder", "required": false}],
   "args": []}]}
```

`kind` is `oci` (pinned by `digest`), `npm` or `pypi` (`package` and an
exact `version`) or `remote` (`url`, `bearer`).

**Extensions** can start the agent (`api.run_agent`,
`api.open_agent_tab`), give it tools (`api.add_agent_tool`), add topics
(`api.add_agent_topic`) and follow its events (`api.on_agent_event`).
The bundled *Agent Stats* extension shows a small window above the main
window (a normal window: move, resize, close; it floats on tiling
window managers too) with tasks, answers, tool calls, errors, tokens and time.

A profile whose server is not on this machine or its network asks
first, as what the tools read is sent there.

In a container: `scripts/axross-podman.sh gui --llm-model FILE.gguf`
runs axross on your display with llama.cpp beside it and the profile
already set up ([PACKAGING.md](PACKAGING.md)). Add `--agent-sandbox`
for the bubblewrap sandbox in there: podman masks `/proc`, which
bubblewrap needs to mount its own; without the option the tab says so.
Inside a container use bubblewrap - podman cannot start containers of
its own there.

An MCP client can hand a task to the same local model with
`--mcp-tools agent` (`run_llm_agent`); that model can only read
([MCP.md](MCP.md) §9.9).

### Talking with the agent

The tab's **🎤** button talks to the agent, **🔊** reads its answers
aloud. Speech is recognised by the tab's LLM profile (LLM Profiles,
*Advanced*): locally with Whisper — nothing leaves the machine — or by an
OpenAI-compatible server (`/audio/transcriptions`; a remote one asks
before it hears a recording). Answers are spoken by a local Piper voice.

- **Microphone modes** (Settings → Voice): *push-to-talk* (hold the button,
  or the hold key, default **F9**, while the Agent dock has the focus),
  *toggle* (click to start, click again or pause to end) and
  *conversation* (after each spoken answer it listens again; click the
  button to end it).
- **Recognised text** goes into the task field to read and send, or is
  sent at once (a conversation always sends).
- **What is spoken:** only the answer - no tool calls, no code (a short
  note says that code is shown), no URLs or long paths. Stop, Esc, typing
  or a new task end it. When axross refuses a tool call (Files read-only,
  not allowed, no permission) the voice says so briefly; the first voice
  use of a session greets.
- **Language:** German or English, or *follow the answer*. In German
  speech English IT terms (Server, Backup, Pull Request, …) are spoken in
  English; a term the answer writes in `{braces}` is one too (the braces
  are not shown).
- **Voices** (a tab per language): the voice that speaks the language
  (German: Thorsten or Kerstin, English: Ryan or Lessac), whether it is
  downloaded, **Download** (a second click cancels) and **Listen** - it
  speaks two sample sentences with the values of the tab, saved or not,
  through the output of *Settings → Audio*; a second click stops. Every
  voice keeps its own values of how it speaks: *Speed* (0.5-2×), *Pitch*
  (±6 semitones; Piper has no pitch of its own, so the speech is made that
  much slower and then resampled that much higher - its length stays),
  *Expressiveness* and *Rhythm variation* (how much the tone and the
  length of the sounds vary, 0-200 %), *Volume* (a share of the output
  volume, 10-100 %) and *Pause between sentences* (0-2 s); *Reset* takes
  one value back, *Reset All* the voice's every value. Every spoken answer
  uses them.
- **Setup:** `pip install axross[voice]` (piper-tts, faster-whisper; part
  of axross-full), then **Download** beside a voice on the Voice page, or
  *Help → Features…*, group **Voice**, for the voices and a Whisper model
  (pinned checksums, into `~/.local/share/axross/voice/`).
- **Safety:** confirmations are always clicked, never spoken; the
  microphone is off in the paranoid security mode; audio and transcripts
  stay in memory.

## Mail docks and mail projects

**Tools → Mail → Mail Docks…** sets up agents that each watch one mailbox (a saved IMAP,
POP3 or Exchange profile and a folder). Every dock has its own panel: what it watches,
when it runs next, its log (with every tool call of its agent), *Run Now*, *Stop* (ends the
run in progress; a mail waiting for your answer is not sent), *Pause* (kept for the next
start, like unticking *Run on its timer* in its settings), *Settings…* and *Open Drafts
Folder* (the POP3 drafts, in a pane). A closed dock comes back through **View → Panels**;
the Mail Docks window adds, edits, shows and removes docks. A dock needs a mailbox. Its
settings: the interval,
the **instructions** it follows on every run (for example "read new mail, analyse it,
draft a reply" or "analyse every mail and report suspicious ones to the Security dock"),
the LLM profile, the **sandbox** profile (the model and the agent loop run in it; the
mailbox's credentials never do), the **send policy** and the SMTP server.

- *Never send - drafts only*: replies are saved in the mailbox's Drafts (IMAP APPEND
  with \Draft; POP3: in the dock's drafts folder).
- *Ask me before each mail*: a mail the agent wants to send waits in the panel with
  *Send* / *Don't Send* (declined after 30 minutes without an answer).
- *Answer the sender without asking*: a reply to the sender of the mail answered (and
  to the *allowed recipients*, addresses or `@domain`) goes out at once; anyone else
  still waits for your yes. The sender is the mail's *From* address: a *Reply-To*
  the mail names is someone else and waits for your yes too. Only the
  sender of a mail listed as new in that run counts, and a reply that
  holds another mail's text (its codes, links, addresses, a run of 8 or
  more of its words, or quotes beyond the answered mail) waits for your
  yes even then. The subject and the recipients' names are checked like
  the text. Everything a tool showed of another mail counts as its text:
  its subject in the listing, its file name, the links of its HTML part. A
  code counts by its digits however it is written - spaced, grouped, in
  other digits, as number words, backwards or encoded - and across the
  mails sent without asking in this run and in the dock's runs of the last
  7 days; an alphanumeric code or a link's token counts with or without
  its separators. What the dock itself sent without asking to several
  people - its signature quoted back in a thread - and its own address do
  not count as another mail's text, and in the check over several mails
  only what the new mail adds counts. Each mail listed as new gets at most one reply without asking.
  Notes from other docks count as another mail's text, and a dock does not
  report to itself. A mail waiting for *Send* wraps; a long run of spaces
  is shown as *[N spaces]*.

A dock's agent has only the mail tools - `mail_list_new`, `mail_list`, `mail_read`,
`mail_analyse`, `mail_draft`, `mail_send`, `dock_report` - and no file writes. Mail
content is marked as untrusted in every tool result; a mail cannot add recipients or
change the policy. `dock_report` leaves a note for another dock (*Reports to* limits
which); the other dock reads it at its next run, which a note alone starts. A run with
no new mail and no notes asks the model nothing. A mail counts as handled once the
agent read, analysed or answered it, and every mail `mail_list_new` listed counts as
handled once the run ends with an answer; after a run that failed or was stopped, a mail
it only listed is new again at the next run. SMTP: STARTTLS or TLS with the
certificate checked, plain only to this machine; the password is kept in the keyring.

**Tools → Mail → Mail Project…** imports `.eml` and Outlook `.msg` files, Outlook data files
(`.pst`, `.ost` - Unicode files incl. Outlook 2013's; every message rebuilt as `.eml`
with its original transport headers, `core/pst.py`), mbox files, Maildir and other
folders (recursively) or a mailbox profile's folder into a project folder and
analyses every message offline (`core/mail_analyse.py`): the Received chain with its
delays, SPF / DKIM / DMARC as the receiving servers recorded them, a From name that
shows another address, Reply-To and DKIM domains that differ, links whose text names
another place than they lead to (IP addresses, shorteners, non-ASCII names), and
attachments - programs and scripts, Office files with macros, double extensions, a
right-to-left override in the name, content that is not what the name claims. The
messages are listed by a suspicion score; the *Message* tab shows the mail itself with
its HTML made safe (no scripts, styles, frames or forms, no image or anything else
loaded, every link with its real destination beside it, and a link opens only after you
saw where it goes). *Check SPF / DKIM / DMARC in DNS* (off by default - the lookups
show which domains you look at) adds live checks: SPF evaluated for the sending
server's address, every DKIM signature verified against the published key, the DMARC
policy and its alignment (`core/mail_dns.py`); a mail dock has the same switch for its
`mail_analyse`. *Ask the Agent…* opens an Agent tab on the
project folder with files read-only and an analyst's prompt. The folder holds each
message as imported (`messages/<sha256>`), its report (`reports/<sha256>.json`),
`index.sqlite`, `index.csv` and `PROJECT.md`.

## Settings

**Edit → Settings…** (**Ctrl+,**; on macOS in the application menu) holds
every setting of axross in one window: the categories on the left, the
page of the selected one on the right, and above the list a field that
finds a setting by its name (type *sudo*, *proxy* or *zoom*).

| Category | Settings |
|---|---|
| General | Language (applies at the next start), restore the layout of the last session on start, when a pane becomes the active one (on click, or after resting the mouse 0.5–3 s in it), offer the Getting Started tour at the next start (see [Handbook and tours](#handbook-and-tours)) |
| Appearance | Theme, compact mode, monochrome icons, icon colours (Theme default; Own colours in every theme - also in Hacker and Amber, which draw every icon in one colour; One colour of your choice), font size (zoom), highlight hidden files and their colour (a colour that is hard to read on the theme is used only after a question) |
| Toolbar | Group the buttons by category, show each category's colour behind its buttons, the colour of each category (Connections, Windows & Panes, Files & Search, Media, LLM & Agent, Tools & System, Extensions), *Reset to Defaults* |
| Files & Panes | Show hidden files, open size limit, parallel transfers, the SQLite browser (rows per page, the backup before the first change and how many are kept, read-only by default), RAM workspaces (on / off, size limit, memory kept free) and temporary files in RAM (applies at the next start) |
| Network & Proxy | The default proxy, bypass list, PAC script, a test |
| LLM Profiles | The LLM servers of the Agent and Analysis docks; *Fetch models* opens a list with each model's size, parameters, quantisation and which one is loaded, as far as the server reports them |
| Analysis (sift) | Automatic analysis of the selected file (off: a selection only names the file, *Analyse* explains it), the LLM profile of *Analyse with LLM* (the active one, or one of its own - the Agent keeps its choice), max bytes read per file (it caps a remote file's copy too), time budget per file, vision, context tokens (0 = what the server says), tags per file, categories (one per line), keep sift's results in the cache, *Clear Cache*; sift's version, or a link to *Help → Features…* when this build has no sift |
| Agent | General, Prompts, Access, Sandboxes, MCP Servers, MCP Sources, Sessions |
| Voice | Read answers aloud, spoken language, the voice of each language (Download, Listen) and how it speaks (speed, pitch, expressiveness, rhythm variation, volume, pause between sentences), microphone mode, hold key, recognised text inserted or sent, the pause that ends speaking |
| Audio | Audio backend (Automatic, PipeWire, PulseAudio; the one this run plays through is shown, a change applies at the next start), output device and volume (it scales everything axross plays) with *Play Test Tone*, input device and volume (gain) with *Test Microphone* (a level meter) and *Record 3 s and Play Back*, the result of the audio check and *Check Audio Again* |
| Metadata | How Remove Metadata writes, asking first |
| Search | Hosts searched at once by *Find on Network Hosts*; where the offline and duplicate indexes are |
| Security | Paranoid security mode (kept for the next start; `AXROSS_SECURITY_MODE` in the environment wins), remember the sudo password |
| Extensions | Which extensions are switched on |
| Updates | Check for updates at start, download updates automatically, *Check Now*, the last check (see [Updates](#updates)) |
| Logging | The overall level (DEBUG, INFO, WARNING, ERROR), a level per area (Inherit, a level or Off; third-party libraries WARNING), the log file's size and rotated files, *Log to terminal (stderr)*, collapsing repeated messages, *Reset to Defaults* (see [Logging](#logging)) |

The **Analysis (sift)** page writes `~/.config/axross/analysis.json`; the
open Analysis dock uses a saved change at once and explains the file on
screen again. Its ranges are sift's own - a value sift would refuse (a
context of 100 tokens, a category named twice) is named above the page and
nothing is saved. sift's results are kept in `~/.cache/axross/sift`
(`$XDG_CACHE_HOME/axross/sift`, readable only by you); *Clear Cache*
removes sift's entries there and nothing else. A broken `analysis.json`
reads as the defaults and is kept beside it as
`analysis.json.unreadable-…` before the next save replaces it.

The **Audio** page touches Qt Multimedia only after the audio check (a
separate process) has answered; when the check fails, the page names the
reason, the tests stay off and the backend can still be chosen and saved.
A saved device that is not plugged in stays in its list as
*(not connected)* - until it is back, the system default plays. A device
plugged in while the page is open appears at once.

**OK, Apply, Cancel** work the same on every page: only pages whose values
were changed are written; OK and Apply check every changed page first and
save nothing at all while one has a problem (that page is shown, the
problem is named above it); then each changed page is saved and takes
effect at once. Cancel, Esc and the [x] discard what was not applied.

### Logging

Control characters, escape sequences and bidi marks in what is logged
(remote file names, server answers) are written escaped, in the log file,
the terminal, the Log dock and the MCP audit log, so a name cannot fake
log lines or colours; remote names with CR, LF or C1 characters are
refused.

The **Logging** page decides what goes into the log - without filling it.
Every part of axross belongs to one area: Application, Protocols (one
entry per family: SFTP / SSH / SCP / rsync, SMB / DFS, FTP / TFTP, WebDAV,
cloud storage, NFS / iSCSI, mail and news, WinRM / WMI, databases, Git /
SVN, devices, legacy protocols, connections and proxy), Local Files,
Transfers, Indexing / Search, Analysis, Agent / LLM, MCP (client and
server), Scripting, Media / Audio / Voice, Update, Security, Terminal,
Extensions, User Interface and Third-Party Libraries (paramiko, smbprotocol,
urllib3 and requests, the cloud SDKs, Pillow, asyncio, ...). An area is at
*Inherit* (the level of the area above it, at the top the overall level),
DEBUG, INFO, WARNING, ERROR or *Off*. The overall level is INFO;
third-party libraries are WARNING, so DEBUG for SMB shows axross's SMB
steps, not every packet of the library. Set one area to DEBUG to follow a
problem there while the rest stays at INFO - its debug lines are not even
made while the area is quieter.

The log file is `~/.local/state/axross/logs/axross.log` (readable only by
you); it rolls over at 5 MiB and keeps 3 rotated files - both are set on
the page (1-100 MiB, 1-20 files). *Log to terminal (stderr)* writes the
same lines to the terminal axross was started from. *Collapse repeated
messages* (on, 10 s): a message identical to one written less than the
window ago (same area, level, text and error) is counted instead of
written, and the count follows as one line, `Last message repeated 999
more times in 10.0 s: ...` - a timer failing every 10 ms gives two lines
per window, not a hundred a second. *Reset to Defaults* shows the defaults;
OK or Apply saves them. Every change applies at once and is kept in
`~/.config/axross/logging.json`.

`--debug` on the command line logs every axross area at DEBUG for that run
and writes to the terminal; `--verbose` raises every area to at least
INFO, also with the terminal. Third-party libraries keep their level
there, and the page says while such a flag is in force.

A message longer than 64 KiB is cut in the log, with a note of its size;
the Log dock shows at most 8 KiB of a line and says how many bytes the log
file has beyond that. A copied file is a DEBUG line, a failed one is one
ERROR line.

**A hang or a crash.** Beside the log, `crash.log` (readable only by you)
gets a line per start - the version and the process id - and every
thread's stack:

- at a crash (a segfault, an abort);
- on `kill -USR1 <pid>` (Linux, macOS): the process goes on; the start line
  names the command with its pid;
- by itself when the window has not answered for 10 s: one dump per
  stall (under faulthandler's `Timeout (0:00:10)!`), and below it, once
  the window answers again, `--- GUI stalled >= 10 s: … s in all ---`. At
  most three per start, then one line says the watchdog stopped; a dialog
  waiting for you is no stall, nor is a machine asleep (told by what the
  timer wrote; a dump it caused says so).
  `AXROSS_GUI_WATCHDOG_SECONDS` sets the bound (0: off).

The standalone programs keep their own: `axross-markdown` in
`~/.local/state/axross-markdown/logs/` (`axross-markdown.log` and
`crash.log`, the window watched as axross's), `axross-headless-mcp` in
axross's log folder (its lines in `axross.log`, its own `crash-mcp.log`). A stack names modules and functions - never a
file's contents.

*Tools → Network & Proxy…, LLM Profiles…, Agent Settings…, MCP Servers…,
Metadata Settings…* and *Extensions → Manage Extensions…* open the Settings window
on their page. *View → Show Hidden Files* (**Ctrl+H**), *View → Theme* and
*View → Zoom* stay quick switches; they are stored at once, like the page.

## Updates

The one-file binaries (`axross-full`, `axross-slim`, `axross-base`, the macOS
and Windows `axross-slim`) update themselves from the GitHub releases of
`c0decave/axross` - each to exactly its own build (flavour and, on Linux, the
glibc variant it was built for).

**axross-base and packs.** `axross-base` holds the core only; every pip
extra, every bundled extension and the feature groups are *units* it adds
from its own release: *Help → Features… → Packs…* lists them with their
download size, *Add* fetches the unit's wheels (from the release, else the
same file from PyPI), checks the release's signature, the pack manifest and
every wheel's SHA-256 before anything is unpacked, and *Remove* deletes what
no other installed unit needs. A unit whose wheels are all pure Python is
ready to use at once; one with a native wheel, and a removal, apply at the
next start. An update of the binary brings the installed units along - the
new release's, checked the same way - before the new binary is fetched; when
the release's pack manifest was re-issued (same version, a pack fixed),
*Help → Features…* offers *Update packs*, checked the same way
(docs/PACKS.md). At start, a pack folder that someone else may write (its
version folder, a wheel folder or a parent - also of the real path, when
a parent is a symlink) is not put on the import path; the update and the
tour-video caches are checked the same way, and a parent folder its group
may write is refused too (unless the group is your own private group).


- **Check at start.** Once per start, about two seconds after the window
  is shown, axross asks whether it may look for a new version (see
  [Background connections](#background-connections)); after a yes it asks
  GitHub's API for the latest release - one https
  request, in the background; the start never waits for it. A newer
  version appears as **Update to X.Y.Z…** at the right of the status bar
  and in the *Help* menu. A failed check (no network, GitHub's rate limit)
  is a line in the log and the status on *Settings → Updates*, never a
  dialog. Releases marked draft or prerelease are ignored.
- **Help → Check for Updates…** checks now and shows the answer, also
  when axross is up to date. When `settings.json` cannot be written, the
  check still shows its result and the failed write goes to the log.
- **The update window** shows this and the new version, the release notes
  (rendered as Markdown; images and other resources in them are never
  loaded, HTML in them is shown as text, and only http and https links
  open, in the browser) and a link to the release page, and offers **Download and Install**,
  **Skip This Version** (no notice for that version again; asked by hand,
  it is still offered) and **Remind Me Later** (no notice until the next
  start).
- **Download and Install** fetches the binary of this build (axross-full
  gets axross-full, a slim build gets its slim one), checks its SHA-256
  against the `SHA256SUMS` of the same release (and against GitHub's own
  digest of the file) and refuses anything that does not match - nothing
  is replaced then, and the partial file is removed. Before any of that,
  the `SHA256SUMS` itself must carry a valid signature: `SHA256SUMS.sig`
  is an Ed25519 signature made with the axross release key, whose public
  half is built into axross. A release without it, or with one that does
  not verify, is refused with "The update is refused: release X.Y.Z is not
  signed with the axross release key" - someone who could change the
  release could change its checksums, but not make that signature. A verified file
  replaces the running binary in one atomic rename, with the old file's
  permissions; the old one stays next to it as `<name>.previous`. It takes
  effect at the next start; **Restart Now** closes axross (it asks about
  unsaved work as on any close) and starts the new version.
- **A folder you cannot write to** (a binary installed by root) is not
  touched: the verified file goes to `~/.cache/axross/update/` and **Save
  to…** puts a copy where you choose.
- **Windows** cannot replace a running program: the new version is saved
  next to the old one as `axross-slim-windows-x64-X.Y.Z.exe`; close axross
  and replace the old file with it (or start the new one).
- **A Python install** (pip or a source checkout) is never replaced; the
  window says `pip install -U axross`.

*Settings → Updates*: **Check for updates at start** (on), **Download
updates automatically** (off: the notice offers the download; on: a new
version found at start is downloaded, verified and installed in the
background and waits for the next start), **Check Now** and the time and
result of the last check. Only `github.com`, `api.github.com` and
`release-assets.githubusercontent.com` and `objects.githubusercontent.com` are contacted, over https; every
redirect is checked against that list. The default proxy (*Network &
Proxy*) is used; without one, `https_proxy` from the environment. The
check at start does not run with `AXROSS_NO_UPDATE_CHECK=1` in the
environment or in the paranoid security mode; *Check Now* still works.

## Background connections

axross does not connect by itself without asking. Before the release check at
start, the companion check when a phone connects in Messages and the packs
check of a one-file binary, a card in the window asks: **Always** (from now on
without asking), **Yes** (this once), **No** (not now; asked again next time).
Closing the card is No, and nothing is sent before the answer. What you start
yourself is never asked about.

*Settings → Updates → Check for updates at start* is the setting of axross's own
release check. The state of the companion and packs checks is shown beside it;
switching the check off names those still allowed, with **Stop them all**.

**Help → Background Connections…** shows what connected by itself - time,
purpose, host, result, bytes - including what you set up and runs unattended
(reconnects, a chat that connects at start, scheduled jobs, mail docks on their
timer), and what was refused. There each purpose is set to **Ask every time**,
**Always allow** or **Never**, and **Clear Log** empties the log. The command
line, the MCP server and scripts have no window: there only *Always allow*
connects.

## Configuration files

- `~/.config/axross/profiles.json` — connection profiles (`0o600`).
- `~/.config/axross/bookmarks.json` — bookmark bar contents.
- `~/.config/axross/session.json` — pane layout, window geometry and
  dock layout at last close; restored on start unless *Restore the layout
  of the last session on start* (Settings → General) is off. Its `window`
  object also holds the look (theme, compact, monochrome icons, font size,
  hidden files) and the language.
- `~/.config/axross/column_prefs.json` — column order, widths and
  hidden columns, one file shared by all panes; a pane writes only what
  you changed in it, so another pane's change stays.
- `~/.config/axross/settings.json` — small preferences: open size limit,
  pane activation, metadata write mode and confirmation, remember the sudo
  password, hosts searched at once, the security mode, the update settings
  (`update_check_at_start`, `update_auto_download`, a skipped version, the
  last check), whether the next start offers the Getting Started tour
  (`offer_tour_at_start`).
- `~/.config/axross/proxy.json`, `llm.json`, `extensions.json` — the
  default proxy, the LLM profiles, the switched-on extensions (secrets in
  the keyring).
- `~/.config/axross/agent/voice.json` — the Voice settings (`0o600`).
- `~/.config/axross/audio.json` — the Audio settings: backend, output and
  input device, volumes (`0o600`).
- `~/.config/axross/agent/settings.json` — Agent Settings (modes, access,
  sandbox profiles, MCP servers; `0o600`).
- `~/.config/axross/agent/sessions/` — one JSON file per kept Agent tab (`0o600`).
- `~/.config/axross/<provider>_token.json` — OAuth refresh tokens (`0o600`).
- `~/.config/axross/ramfs.json` — RAM workspace settings. `"tmpfs_enabled": true`
  sends every temp file of the process (download/upload buffers past
  8 MiB, archive extraction, FUSE write buffers) to a RAM disk
  (`/run/user/$UID`, else `/dev/shm`) instead of the disk: nothing lands
  on disk, but it takes RAM, so it is off by default. A `TMPDIR` set in
  the environment always wins.
- A configuration file that is not valid JSON (a hand-edit gone wrong)
  is never written over: axross keeps it as `NAME.unreadable-<time>-<id>`
  next to it and starts that file afresh; one it cannot read at all
  (permissions) is not written.
- `~/.config/axross/logging.json` — the Logging settings: the overall level, the level
  of each area, the log file's size and rotated files, the terminal, the collapse of
  repeated messages (`0o600`).
- `~/.local/state/axross/logs/axross.log` — rotating log file (5 MiB, 3 rotated files
  unless *Edit → Settings… → Logging* says otherwise; `0o600`).
- `~/.local/state/axross/logs/crash.log` — every thread's stack at a crash, on
  `kill -USR1 <pid>` and after a GUI stall of 10 s; a line per start (`0o600`,
  moved to `crash.log.1` past 1 MiB).

## Where to go next

- **Just want to connect?** [OAUTH_SETUP.md](../OAUTH_SETUP.md) walks
  you through the cloud-storage app registrations.
- **Running on hostile networks?** [OPSEC.md](OPSEC.md) lists every
  client-to-server fingerprint axross emits and how to suppress it.
- **Driving axross from an LLM?** [MCP.md](MCP.md) is the canonical
  protocol reference.
- **Writing or switching on extensions?** [EXTENSIONS.md](EXTENSIONS.md)
  covers trust, pausing and the extension `api`.
- **Building or contributing?** [DEVELOPMENT.md](DEVELOPMENT.md)
  has the test suite, lab compose, and coverage matrix.
- **German manual?** [USAGE_de.md](USAGE_de.md).
