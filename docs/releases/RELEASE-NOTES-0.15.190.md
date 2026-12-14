# axross 0.15.190 - release notes

The notes of the GitHub release of axross 0.15.190 (the asset
`RELEASE-NOTES-0.15.190.md`). `scripts/assemble_release.py --changelog`
takes the section below; the short entry is in [CHANGELOG.md](../../CHANGELOG.md).

## 0.15.190 - 2026-12-13

0.15.190 shows an info card when the mouse rests on an entry, fixes a
crash of the Markdown viewer on TIFF pictures, and carries what Linux
distributions need to package axross. The downloads are the same set as
for 0.15.189 (Linux, AppImages, macOS, Windows, packs, wheel and sdist,
signed `SHA256SUMS`); installed binaries update to it. No dependency was
added or changed.

**In short** (the update dialog shows the start of these notes):

- **Info card on hover**: rest the mouse on a file or folder for 2 s and
  a card shows its kind, size, modified and created time, permissions and
  owner; *Edit → Settings… → General → Info card* sets it.
- **TIFF pictures** no longer crash the Markdown viewer where Qt's image
  plugins are installed.
- **Linux distributions**: the Apache-2.0 licence text as published,
  `PACKAGING.md`, man pages and a build-time switch that keeps the update
  checks off.

### The file pane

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

### Pictures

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

### The AppImages

- **The AppImage started from a terminal keeps its program.** The window
  that goes to the background was started as the program inside the
  AppImage's image; the AppImage runtime unmounts that image the moment
  the prompt comes back (the window in the background does not hold the
  runtime's keepalive pipe), and the window could start none of its helper
  processes any more. It now starts the AppImage file again
  (axross-markdown's too). Read from the runtime's source and tried with a
  stand-in for it; not yet tried on a mounted AppImage.

### Linux distributions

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

### axross-markdown

- **axross-markdown 0.17.6** carries the TIFF fix and the distribution
  files above (its own `PACKAGING.md`, `NOTICE`, man pages and update
  switch).
