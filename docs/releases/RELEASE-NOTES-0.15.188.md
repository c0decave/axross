# axross 0.15.188 - release notes

The notes of the GitHub release of axross 0.15.188 (the asset
`RELEASE-NOTES-0.15.188.md`). `scripts/assemble_release.py --changelog`
takes the section below; the short entry is in [CHANGELOG.md](../../CHANGELOG.md).

## 0.15.188 - 2026-12-05

0.15.188 fixes a crash of the Markdown viewer after a jump within a page, a
link and Back, and lets the Messages window update the phone's companion
app from the computer - only a companion release signed with the companion
release key built into axross. Messages installs axross-android-companion
0.3.0. The downloads are the same set as for 0.15.187 (Linux, AppImages,
macOS, Windows, packs, wheel and sdist, signed `SHA256SUMS`); installed
binaries update to it. No dependency was added or changed.

**In short** (the update dialog shows the start of these notes):

- **The Markdown viewer no longer crashes** after a `#heading` jump, a link
  to another file and Back (Debian 13's PyQt6 6.8 to PyQt6 6.10).
- **Companion updates from the computer**: *Check for Companion Updates*
  in the Messages window's menu, *Update available: companion X → Y*, and
  *Update the Companion Automatically* (off by default). Only a release
  whose `SHA256SUMS` is signed with the companion release key, names its
  own version and lists an APK signed with the companion's certificate is
  taken; never a downgrade.
- **Messages installs companion 0.3.0**; phones with 0.1.1 to 0.2.1 keep
  working and are offered the update.

### The Markdown viewer

- **No crash after a jump, a link and Back.** After a jump within a page
  (a `#heading` link), following a link to another file and going Back
  could end axross with a segmentation fault or an abort ("double free",
  "corrupted double-linked list"), or leave the page's outline empty - on
  Debian 13 (PyQt6 6.8; found by the distribution packages' CI) and with
  every PyQt6 from 6.8.0 to 6.10.2. Qt empties a page with its text cursors
  put aside; the scroll bar moved meanwhile, and the view let go of the
  place the jump held - a cursor of that page - right then: Qt kept using
  the freed cursor. What the view keeps of a page is now let go of with
  that page and freed only between two of Qt's changes; Find's marks are
  not set while a page is replaced; every edit of a page (and of the text
  editor's, the script editor's and the SQL tab's) is closed even when a
  step of it fails; and a file a link was still being looked at for is no
  longer opened after Back. The distribution packages carried this fix
  already (patch axross-0005).

### Messages

- **The companion app is updated from the computer.** A newer companion
  release no longer waits for a new axross. *Check for Companion Updates*
  in the Messages window's ☰ menu asks GitHub; when a phone connects,
  axross asks by itself at most once a day, under the same rules as its own
  update check at start (`AXROSS_NO_UPDATE_CHECK`, *Settings > Updates*, a
  distribution's package, the paranoid security mode). A release is taken
  only when
  - its `SHA256SUMS.sig` verifies `SHA256SUMS` with the companion release
    key built into axross (`jfmDbzqo13iUeawcYcjjApMkEsEdRgEWpuVbPldNyJw=`,
    the public half; the companion repository's
    `security/release-keys.txt`),
  - `SHA256SUMS` names that very version
    (`# axross-android-companion X.Y.Z`) - an older signed file under a new
    tag is refused,
  - and its APK has the signed checksum and GitHub's, and is signed with
    the companion's certificate (`fa7336c9…b110d`, APK Signature Scheme v2
    / v3, checked by axross itself).

  The window then offers *Update available: companion X → Y* - never a
  downgrade, never the debug build - or, with *Update the Companion
  Automatically* (off by default), installs it by itself once nothing runs
  in the window: no send, no read, nothing typed. The app on the phone must
  carry the companion's certificate (Android takes no update over another
  key): otherwise the window says to uninstall and install it anew, which
  axross never does by itself. A phone updated this way stays trusted by
  Messages. The companion itself still has no internet permission; the
  messages never leave the computer.
- **Messages installs axross-android-companion 0.3.0** (0.15.187 installed
  0.2.1; the APK is pinned by its SHA-256, `4c045e0b…2a96`). It speaks the
  same protocol 2 (revision 5) to axross; what is new in it - the radio's
  state, message counts, the chat copy and the call log for
  axross-android-buddy, each a request axross does not make - changes
  nothing here, and conversations whose messages Android keeps outside its
  threads table are now listed. 0.3.0 asks for the call log permission
  (READ_CALL_LOG) for the buddy: axross neither grants it nor names it as
  missing. A phone with companion 0.1.1 to 0.2.1 keeps working and is
  offered the update; *Check for Companion Updates* no longer calls such a
  phone up to date.
- *Settings > Updates*: the tooltip of *Check for updates at start* names
  the companion's check too.
