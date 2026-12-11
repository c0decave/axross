# axross 0.15.189 - release notes

The notes of the GitHub release of axross 0.15.189 (the asset
`RELEASE-NOTES-0.15.189.md`). `scripts/assemble_release.py --changelog`
takes the section below; the short entry is in [CHANGELOG.md](../../CHANGELOG.md).

## 0.15.189 - 2026-12-10

0.15.189 opens a terminal on every remote protocol of axross that can give
a shell - Telnet (and Cisco IOS), rlogin, ADB and WinRM (line mode, a
preview) - and adds *New Shell ▾* to every terminal pane: another shell on
a host already open, without a new login. Shells get the cursor in place
at a click, the keyboard on hover, a right-click menu of their own (*Open
Shell*, *Bookmark this Shell…*, *Display ▸*) and a bookmarks section of
their own. Source and target stay where you put them, every layout change
shares the room evenly and *Close Pane* closes the pane you are in. The
right-click menu has *New Folder*, *New File* and *Send to Workspace*
among its first five entries and ends with *Properties*; an empty folder offers what fits
there. Quick Connect clones a connection and marks the bookmarked ones;
a changed SSH host key can be replaced after a check (*Host Key Changed*).
Copies between different systems run side by side, and a big copy with
failures always ends with an accurate summary. The editor window has *Close Window* and *Quit*. No weak Ed25519 key is
ever trusted. The downloads are the same set as for 0.15.188
(Linux, AppImages, macOS, Windows, packs, wheel and sdist, signed
`SHA256SUMS`); installed binaries update to it. No dependency was added or
changed.

**In short** (the update dialog shows the start of these notes):

- **Terminals over Telnet, rlogin, ADB and WinRM**, from every place a
  terminal opens; Telnet logs in with the open connection's credentials
  and blanks the password's echo.
- **New Shell ▾** in each terminal pane's header and **Open Shell** in a
  shell's right-click menu: another shell on the same host and
  connection.
- **Shells**: the cursor where it belongs at once, the keyboard on hover,
  font / size / colours per shell, shell bookmarks under *Shells*, clean
  scrolling, and the wheel as mouse events for programs that ask for it.
- **Panes**: source and target only change when you change them; every
  layout change evens out the room; *Close Pane* never jumps to
  workspace 1.
- **Narrow panes scroll sideways**: no column disappears any more; a
  horizontal scroll bar and Shift+wheel bring the rest into view.
- **Right-click menu**: *New Folder*, *New File*, *Send to Workspace* in
  the first five entries, *Properties* last; an empty folder offers *New
  Folder*, *Paste* and a drag hint.
- **Sorting**: *Modified* and *Size* start newest / biggest first and mix
  the folders in on the third and fourth click - the newest or biggest
  entry on top, folder or file.
- **Connections**: *Clone Config…* in Quick Connect's right-click menu,
  a bookmark icon on bookmarked hosts, and *Host Key Changed* - the old
  key replaced only after you confirm the new fingerprint.
- **Transfers**: scheduled by the connections they use - a download from
  one server and an upload to another run at once (*Parallel transfers*
  is now a cap, 4 by default); a copy of 100,000 files with failures ends
  with a full bar, "N copied, M failed", and *All Errors…* lists them.
- **No freeze after a big copy with failures**: the Log dock, Retry Failed
  and the retries' bookkeeping no longer hold the window; a window that
  stops answering writes every thread's stack to `crash.log` by itself.
- **Editor**: *File > Close Window* (Ctrl+Shift+W) and *File > Quit*
  (Ctrl+Q).
- **Security**: every Ed25519 check skips the fourteen weak key encodings;
  filelock 4.3.1 fixes thirty advisories of 4.2.4.
- **axross-markdown**, started from a terminal, gives the prompt back once
  its window is shown.

### Terminals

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

### Panes and workspaces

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

### The file pane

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

### Connections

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

### Transfers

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

### The editor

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

### Security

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

### axross-markdown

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
