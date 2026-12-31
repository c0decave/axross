# Fetch App and Analyse App

*Tools > Fetch App…* gets an Android app from **F-Droid** or from the **releases of a
GitHub or GitLab project**, checks it and files it in a folder. *Analyse App (APK / IPA)…*
in the right-click menu of an `.apk` or `.ipa` on the local disk shows what is inside.
Neither needs an account. Google Play and the App Store are further sources that
need an account of yours; they are off by default (see the last chapters).

Deutsch: [FETCH_APP_de.md](FETCH_APP_de.md) - Español: [FETCH_APP_es.md](FETCH_APP_es.md)

## Fetch App…

1. Choose the **source**.
   - *F-Droid*: type an app name or a package name (`org.fdroid.fdroid`) and press
     *Search*; pick the app, then a version. The official repository is built in;
     *Add repository…* adds another one - it needs an `https://` address and the
     SHA-256 fingerprint of the repository's signing certificate, and only an index
     signed with exactly that certificate is ever accepted.
   - *GitHub / GitLab releases*: type the address of the project
     (`https://github.com/owner/repo`, `https://gitlab.com/group/project`) and press
     *List releases*; every APK in the latest releases is listed (debug and unsigned
     builds are left out, the best match for your ABI comes first).
2. Choose the **destination folder** and press *Download*. *Analyse the app after the
   download* writes `analysis.json` and `analysis.md` next to the app and shows the report.
3. The window stays usable the whole time; *Cancel* stops the work at once.

### What is checked, and what fails closed

| Step | F-Droid | GitHub / GitLab |
|---|---|---|
| The list | `entry.jar` JAR signature, signer = pinned fingerprint, not older than `maxAge`, not older than the index seen before | the project's API over https, asset hosts of the project only |
| The index | SHA-256 and size from the signed `entry.json`; a diff when F-Droid offers one for the cached state | - |
| The file | SHA-256 and size from the index | SHA-256 of the asset (`digest`) or of a checksum file of the release; none published = said in `info.json` |
| The signature | APK v1, v2, v3 verified; the signer must be one the index names | APK v1, v2, v3 verified; the signer is pinned on first use, a change is refused until you accept it |

The official F-Droid fingerprint is `43238D51...CCAB` (see `core/fetch_app/consts.py`
for the whole value and where it was read). A file that fails any step is deleted,
never kept.

### The result

```
<destination>/<source>/PKG-VERSION/
    base.apk
    info.json        source, URLs, SHA-256, signer certificate fingerprints,
                     signature schemes, version, ABIs, what was verified, time
    analysis.json    (with "analyse after download")
    analysis.md
```

Names come from axross (letters, digits, `.`, `_`, `+`, `-`), never from a server. A
folder that exists is not overwritten: the same file is reported as fetched already,
another one gets `-2`.

## Analyse App

The file is read by **our own parsers in a separate process** with a memory, CPU and
time limit; Cancel (or closing the window) kills it, and a zip bomb, a damaged
structure or an absurd count ends with a sentence. Nothing is run or installed.

**APK**: package, versions, SDK levels; debuggable, backup and cleartext flags; the
network security config; permissions (normal, dangerous, special); activities, services,
receivers and providers with their exported state and intent filters; deep links; the
signature schemes and the signer certificate (debug certificates are flagged); native
libraries with SHA-256; DEX class prefixes, URLs, hosts, IP addresses and masked
secret-like strings; known trackers.

**IPA**: Info.plist (identity, versions, URL schemes, permission texts, ATS), every Mach-O
(architectures, `cryptid`, linked libraries, code signature: identifier, team id,
CodeDirectory hash, entitlements, signer certificates), frameworks and extensions, privacy
manifests, the embedded provisioning profile when there is one. An App Store executable is
FairPlay-encrypted: it is **not decrypted** and its code is not analysed - the report says so.

The tracker list is a small one of our own (package prefixes, hosts, iOS framework names);
a hit means the SDK is present, not that it is active. *Export JSON…* and *Export
Markdown…* save the report. Every string of an app is cleaned before it is shown or
exported.

## On the command line

```
axross --analyse-app app.apk [--app-format json|markdown]
axross --fetch-search "Fennec"
axross --fetch-list fdroid:org.fdroid.fdroid
axross --fetch-app fdroid:org.fdroid.fdroid[@VERSIONCODE] [--fetch-abi arm64-v8a] [--fetch-output DIR] [--fetch-analyse]
axross --fetch-app github:owner/repo[@TAG]           # also gitlab:group/project or an address
axross --fetch-search x --fetch-repo https://repo.example.org/repo --fetch-fingerprint SHA256
```

Exit code 0 on success, 1 when a check or the network failed (the sentence is on
stderr), 2 on a usage error. `--fetch-accept-signer-change` accepts a changed GitHub /
GitLab (or Google Play) signer.

Signer pins (GitHub, GitLab and Google Play, key `google-play:PACKAGE`): the first fetch
shows the signer's SHA-256 fingerprint and pins it only after you accept exactly that
fingerprint (`--fetch-trust-signer FP`, a yes on a terminal, or the dialog). Google signs
nothing per user, so the Play signer is the developer's; it is pinned per package the same
way and its APKs are verified in the limited child process. Ctrl-D at a prompt is an abort.
`axross --fetch-forget-pin SOURCE` (`github:o/r`, an address or `google-play:PKG`) or the
dialog's *Forget pin* (offered when a repository's numeric id changed: a renamed or
re-registered project) makes the next fetch a first use again. Pins carry the time of the
decision: an older window never overwrites a newer pin, and a forgotten pin stays forgotten.

## Security notes

- The paranoid security mode blocks fetching (the network); analysing a local file works.
- The settings (`~/.config/axross/fetch_app.json`, mode 0600) hold the destination, your
  extra repositories and the signer pins - no token, no password.
- The cached F-Droid index is in `~/.cache/axross/fetch_app/`.
- Only `https`, only the hosts of the source (F-Droid: the repository's own host;
  GitHub: `github.com`, `api.github.com` and its two asset hosts; GitLab: `gitlab.com`).

## Google Play and the App Store (accounts, off by default)

Two more sources need an account of yours and are **off until you turn them on**. Both
break the terms of service of the store (see the text below); both use a program that
axross does not ship and downloads only after you say yes. Only **free apps, or apps the
account already owns** are fetched; nothing is bought (the one exception: the free
licence of a free App Store app, after a question for that very app) and no copy
protection is removed.

> Downloading apps this way breaks the terms of service of Google Play / the Apple App
> Store. Google and Apple may suspend or lock the account you use, including everything
> bought or stored with it (mail, photos, purchases). Use a separate account created
> only for this, with no payment method and no important data, never your main account.
> axross never stores your password; it keeps a Google token in your system keyring
> (Apple: nothing, for this session only). Only free apps, or apps this account already
> owns, are downloaded, and axross never removes copy protection. You are responsible
> for what you download and how you use it.

You see this text, with the box *I understand and use a separate account*, the first
time you use a store, and again whenever the pinned tool version changes. A one-line
reminder stays above the store's controls.

### The tools (supply chain)

| Store | Tool | Version | Licence | Platforms |
|---|---|---|---|---|
| Google Play | [apkeep](https://github.com/EFForg/apkeep) | 1.1.0 | MIT | Linux x86_64 / aarch64 (glibc 2.38+), Windows x86_64 (upstream ships no macOS build) |
| App Store | [ipatool](https://github.com/majd/ipatool) | 2.8.1 | MIT | Linux, macOS (not Windows) |

*Install tool…* downloads the one pinned release file from the project's own GitHub
release after you confirmed (name, version, licence, size, URL and SHA-256 are shown),
checks its SHA-256 against the value pinned in axross (`core/fetch_app/tool_pins.py`),
and puts it in `~/.local/share/axross/tools/` (mode 0700). Before every run the folder's owner and
mode (yours, 0700, no link) and the file's are checked again, and the file is opened
once: its bytes are copied **while they are hashed** into a sealed in-memory file (Linux
`memfd`, run as `/proc/self/fd/N`) or, where that is not available (macOS), into a private
0700 copy that is hashed again from its descriptor - what runs is what was hashed, never
the file name that something could swap in between. A changed file is never run. The
Linux builds of apkeep need glibc 2.38 or newer; an older system or musl gets a clear
message instead of a failed run. Install steps use staging files of their own, so two
installs cannot delete each other's. There is no automatic update: a new version is a
new pin that passes the supply-chain gate (age of at least 14 days, the release exists,
GitHub's digests equal the pins - `python3 -I security/supply_chain_tools.py check`).
ipatool 2.8.3 is too young for that rule today, so 2.8.1 is pinned.

The tools run with an argument list (no shell), a minimal environment (a private HOME,
no variable of yours except the proxy and certificate ones), their own process group, a
time limit, and Cancel kills the whole group.

### Google Play

1. Choose *Google Play*, press *Turn on…*, read the text, tick the box.
2. *Sign in…*: log in with an ordinary browser, on the **separate** account, at
   `https://accounts.google.com/EmbeddedSetup` (accept the terms if shown), open the
   browser's developer tools, tab *Network*, pick the last request to
   `accounts.google.com`, tab *Cookies*, and copy the value of the cookie
   **`oauth_token`** (it starts with `oauth2_4/`). Paste it with the address of the
   account. axross hands it to apkeep once to get the long-lived **AAS token**
   (`aas_et/...`) and keeps only that token (and the address apkeep needs) in the
   **system keyring**. The cookie works only once and for a short time. If you already
   have an AAS token you can paste that instead. Your password is never asked for, and a
   token of a "token dispenser" (`ya29...`) is refused. Without a usable keyring the
   token is kept in memory until axross ends, and the window says so. *Sign out* deletes it.
3. Type the package name (`com.example.app`) and press *Use package*, then *Download*.
   Google Play offers only the latest version.

How the token travels: apkeep reads the address and the AAS token from **standard
input** when they are not on its command line, so for every download they are written
to the pipe - never on the command line (visible to other processes), never in the
environment, never in a file (its `apkeep.ini` is not used: HOME is an empty private
folder). The one-time exchange of the cookie is the exception, and there is no way
around it: apkeep (1.1.0, checked in its source) takes `--oauth-token` and the address
on the **command line only** - no standard input, no environment variable, no ini file is
read for them. What axross does about that: the tool is installed and verified *before*
the cookie is asked for, so the exchange starts the moment you press OK; the process does
nothing else, lives in a private folder and its own session, is stopped the moment the
AAS token is printed, and is given 30 s at most. **Residual risk**: during that time any
local user who can list processes can read the cookie and the address from the process
list (`/proc/PID/cmdline` on Linux, `ps` on macOS), and could exchange it first; on Linux
a `hidepid=2` mount of `/proc` prevents that and cannot be relied on to be set. The
sign-in window says whether this computer has other users and whether `hidepid` is on.
On a computer shared with other people, paste an AAS token you already have instead (it
only ever goes through standard input). Downloads never put anything on the command line.

**What "free only" really is.** apkeep requests the app through Google Play's *purchase*
(acquire) endpoint with offer type 1 (`ot=1`) - the same request for every app, free or
paid. Neither apkeep nor its library compares a price. A **paid** app fails only because
Google Play answers without a delivery token when no payment is confirmed (apkeep sends
no checkout parameters); an app that is not available for the account's country or for
the device profile fails the same way ("Invalid app response", said in words). So safety
rests on the server's behaviour, not on a check in axross. A **free** app is **added to the
account's Google Play library** by that request. Hence: before the first fetch of each app
axross asks "this adds *APP* to your Google library"; an app already fetched (a folder of it
in the destination) is not asked again. apkeep has no details or price output (its `-l` only
says Google Play offers no older versions), so there is **no price pre-check**; use an
account with no payment method. A region-locked app has to be fetched once from a region where
it is available. axross also requires apkeep's exit status 0 and its exact success line;
anything that mentions billing or checkout, or contains the success text inside other text,
is a failure.

Options (device profile `px_9a` for arm64-v8a or `google_kiwi_x86_64`, locale, time zone,
split APKs, OBB files, the `.dm` file, a device-properties file you exported yourself,
at least 3 s between requests, accepting Google's Terms of Service) are validated before
they reach the tool; the device-profile data of the GPL-licensed projects is not
included in axross. apkeep delivers all split APKs Google Play lists for the profile.

The result is `<destination>/google-play/PKG-VERSION/` with `base.apk`, `split_*.apk`,
OBB files if asked for, and `info.json` (store `google-play`, the tool name, version and
SHA-256, the kind of account `google-account-aas-token` - never the address). Every APK
is checked with the same verifier as the other sources (v1/v2/v3), all APKs must have
one signer, and the package name must be the one asked for. Google Play publishes no
hash; `info.json` says so.

### App Store

1. Choose *App Store*, press *Turn on…*, then *Sign in…* (this offers the tool download
   first if needed). Not available on Windows - the login needs a pseudo-terminal, and
   the window says so.
2. Give the Apple ID and the password of the **separate** account; a question for the
   2FA code follows (also when a code was wrong). The first login can take a few minutes.
3. Search by name or bundle id, pick the app, press *Download*. A paid app cannot be
   chosen. A free app this account has no licence for asks once, for that app, whether
   to get the free licence.

**The App Store login is EXPERIMENTAL**: it was built against ipatool 2.8.1's source and a
stand-in program, and has not yet been run against Apple by the maintainers. It is marked so in
the window, the risk text and the command line, and stays so until someone has verified it live.

**axross stores no Apple password.** The Apple ID and the password are typed to ipatool's own
prompts through a pseudo-terminal, once: not on the command line, not in the
environment, not logged. ipatool keeps the password in *its* keychain for re-logins. What is
left, where and for how long:

| | Linux | macOS |
|---|---|---|
| ipatool's keychain | a file in a private 0700 session folder (`$XDG_RUNTIME_DIR` or the temp folder, `axross-ipatool-*`), protected by a random per-session passphrase; the Secret Service is made unreachable for the tool | **your login keychain**: ipatool's backends are Keychain, Secret Service, File in that order and it has no flag or variable to choose another (cmd/common.go); the Keychain API ignores a private HOME, and a temporary keychain would mean changing your default keychain, which axross does not do. Items: service `ipatool-auth.service`, accounts `account` and `kbsync-v1` (the Apple password / session) |
| from | the login | the login |
| removed by | *Sign out*, the end of axross: `auth revoke`, files overwritten, folder removed | the same, and right after, `security delete-generic-password` for both items |
| after a crash / `kill -9` | the folder stays until the next start of the App Store code (a marker file per session says who owns it; it is wiped when that axross is gone) or, as a fallback, a day | the item stays **until the next time axross starts the App Store code** (or *Sign out* / `--fetch-logout apple`); if you never start axross again it stays |
| if you already use ipatool yourself | untouched (separate folder) | the login is **refused** while a login of yours is in the keychain (axross would overwrite and then delete it); `--fetch-logout apple` removes it by explicit request |

ipatool's own Apple asset cache (`tools/ipatool-cache`; the first login downloads a large
Apple data file from Apple's CDN, and ipatool runs Apple's FairPlay code under emulation for
request signing - it never decrypts an IPA) is wiped at sign-out and at exit, so the next login
downloads it again. The tool's network is therefore not limited to GitHub: it talks to Apple's
hosts. Only one ipatool runs at a time per session (they share the keychain).

The IPA stays **FairPlay-encrypted**: nothing decrypts it. It is analysed
(`analysis.json`, `analysis.md`, with `cryptid`) and filed as
`<destination>/app-store/BUNDLE-VERSION/` with `app.ipa` and `info.json` (store
`app-store`, tool, `fairplay_encrypted`, the account kind `apple-id-session` - never the
Apple ID; the Apple ID that ipatool writes into the IPA's `iTunesMetadata.plist` is not
copied into the report).

### Privacy

No address, token, password, code or cookie appears in a log, a crash report, `info.json`,
the report, a setting, an error text or the MCP / headless surfaces: every text is
scrubbed of the token shapes (`aas_et/`, `oauth2_4/`, `ya29.`) and of the values in use
before it is logged or shown. The scrubbing covers log records (also the exception chain,
`__cause__` / `__context__`, and every `args` item), uncaught exceptions of any thread,
warnings, text written to `sys.stderr`, and the crash log at exit; secrets of any length
(a short password too) and the 2FA codes are forgotten after the login. The tests plant
secrets and search every log and file for them.

**MCP and scripts.** The Google token, the address, the key that signs the store settings and
everything else of the stores is under the keyring service `axross-fetch-app`, which only
`core/fetch_app/account.py` reads, for the Fetch App account code (the caller's module is
checked on every call; `core.credentials` refuses every entry named `fetch-app-*`). A runtime
fence (`core/import_guard.py`), installed before any user code in the script child (the Scripts
dock, `script_run`, the scheduler, `axross --script`) and in the MCP server processes, refuses
the import of the account modules (`play`, `appstore`, `exttool`, `store_settings`,
`cli_stores`, `privacy`, `account`, the Fetch window's module) by every route (`import`,
`from`, `__import__`, `importlib`, the finders), and of `keyring` / `core.credentials` to code
that is not axross's own. Tests check it from an AST walk over the whole tree and every MCP and
scripting entry point, and from real script and MCP processes. **What it is not**: a sandbox. A
script is Python running as *you*; anything the same user can do (read memory, run another
program, ask the OS keyring directly) it can do, and the OS keyring itself serves every program of
the same user. The account module also answers nothing until axross's own GUI or Fetch command line
entry has armed it (`account.arm`, called from `main.py` through `core/fetch_app/cli.py`, refused in a
process whose fence is installed), so a copy of the file loaded by path is a fresh, un-armed module; a
script that sets the flag in that copy's globals defeats this, which is why it is a fence and not a
sandbox. The fence keeps every honest path closed and the secrets out of the processes
that run untrusted text; do not run scripts you do not trust.

**Settings cannot be forged by writing the file.** Whether a store is on is not the file's
word alone: the flags carry an HMAC whose key is a random secret in the keyring
(`settings_key`). A hand-edited or script-written `fetch_app_stores.json` (an `enabled: true`
with a copied acknowledgement) fails the check and the store is off. Without a usable keyring
the confirmation lives in that one run only. `--fetch-yes` never answers the risk text.

### Command line

```
axross --fetch-status
axross --fetch-enable google|apple            # prints the risk text, asks
axross --fetch-tool-install apkeep|ipatool    # shows URL and SHA-256, asks
axross --fetch-login google                   # asks for address and token on the terminal
axross --fetch-list google-play:com.example.app
axross --fetch-app google-play:com.example.app [--fetch-no-splits] [--fetch-obb] [--fetch-locale en_US]
        [--fetch-timezone UTC] [--fetch-abi arm64-v8a|x86_64] [--fetch-accept-tos] [--fetch-output DIR]
axross --fetch-app app-store:com.example.app [--fetch-platform iphone|ipad]   # asks Apple ID, password, 2FA
axross --fetch-search "name" --fetch-store app-store
axross --fetch-logout google
```

Passwords and tokens are only ever read on the terminal (no option takes them);
`--fetch-yes` answers the confirmations of the tool download, of a Google Play app's first fetch
and of a free App Store app's licence - **not** the account-risk text of `--fetch-enable`, which
is always typed on a terminal. An App Store command signs in for its own run and signs out at
its end. `--fetch-logout apple` cleans what a crashed run left (on macOS it also removes an
ipatool login of your own).

### Open points

- **The App Store login is experimental** (see above): not yet verified live. Not verified
  either: that ipatool honours the private state folder on every OS, and which of its files hold
  the session (the folder is wiped whole); the Secret Service neutralisation on Linux.
- **macOS and the keychain**: the login keychain item exists from the login until sign-out /
  exit / the next start (see the table). No better way exists in ipatool 2.8.1.
- **apkeep's cookie on its command line** for the length of the exchange (see Google Play).
- A free app fetched from Google Play is added to the account's library (asked first).
- Dependency audit: the OSV review of apkeep's `Cargo.lock` and ipatool's `go.sum` is recorded in
  `security/osv/` and the gate baseline; open items are the TLS-trust advisories of rustls /
  webpki and of Go's `crypto/x509`, which matter only to a network attacker holding a certificate
  for Google's or Apple's hosts. Bumping a pin repeats the audit.
- apkeep has no macOS build; the Linux builds need glibc 2.38 or newer.
- The OpenPGP `.sig` files published next to apkeep's assets are recorded, not checked: the
  pinned SHA-256 is the trust anchor.
- A 2FA code, licence or "add to library" question closes by itself after 3 minutes (answer: no)
  and closes at once when you press Cancel.
