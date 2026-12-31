"""Google Play through the pinned ``apkeep`` binary.

* **Account**: the user logs in with a normal browser (apkeep's own guide:
  accounts.google.com/EmbeddedSetup, copy the ``oauth_token`` cookie once);
  axross trades that one-time cookie for the long-lived AAS token with
  ``apkeep --oauth-token`` and keeps *only* the AAS token (and the address,
  which apkeep needs) in the OS keyring, under a service of its own
  (:mod:`core.fetch_app.account`). No password is ever asked for, no token
  dispenser is used (a ``ya29.`` token is refused). Without a usable keyring the
  token lives in memory until axross ends.
* **Token channel**: apkeep reads its address and AAS token from **stdin**
  when they are missing from the command line; that is what is used for every
  download, so neither is on argv, in the environment or in a file (HOME is an
  empty private folder, so no ``apkeep.ini`` is read or written). The one-time
  exchange is different and has no alternative: apkeep takes ``--oauth-token``
  (and ``-e``) on argv only - no stdin, environment variable or ini file is read
  for it (checked in apkeep 1.1.0's source). What is done about it: the tool is
  verified *before* the cookie is asked for; the exchange is the only thing the
  process does, in a private folder and its own session, stops the moment the AAS
  token is printed, and is allowed 30 s at most. Local users who can list processes
  can still read the cookie for that time (:func:`argv_exposure_note`).
* **What "free only" really is**: apkeep asks Play for the app through the *purchase*
  (acquire) endpoint with offer type 1 (``ot=1``) - the same request for every app, free
  or paid. Nothing in apkeep or its library checks the price: a paid app fails because
  Play answers without a delivery token when no payment is confirmed, an app that is
  not available to the account / region / device profile fails the same way. A *free*
  app is added to the account's Google Play library by that request. So: axross asks
  the user before each app's first fetch (``confirm_acquire``); apkeep has no
  details / price output to check beforehand (``-l`` only prints that Play has no old
  versions), so there is no price pre-check.
* **Output**: the tool writes into a private folder; its output is parsed
  strictly and only files with the names it is known to produce are taken;
  every APK is verified (v1 / v2 / v3, one signer), then the usual
  ``PKG-VERSION/`` folder with info.json is built.
"""

from __future__ import annotations

import os
import re
import stat
import threading
from collections.abc import Callable
from pathlib import Path

from core.fetch_app import account as keys
from core.fetch_app import (
    apk_verify,
    consts,
    exttool,
    layout,
    privacy,
    store_settings,
    tool_pins,
)
from core.fetch_app import settings as fetch_settings
from core.fetch_app.model import Cancelled, FetchError, VerifyError
from core.fetch_app.releases import SignerChanged, SignerUnknown

SOURCE = "google-play"
#: Names of the entries in the Fetch App keyring service (core.fetch_app.account).
TOKEN_ENTRY, EMAIL_ENTRY = "google_aas_token", "google_email"
#: The one-time exchange's longest life (seconds): it ends sooner, when the token is out.
EXCHANGE_TIMEOUT = 30.0
_PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
_AAS = re.compile(r"^aas_et/[A-Za-z0-9_\-./=+]{16,4096}$")
_OAUTH = re.compile(r"^oauth2_4/[A-Za-z0-9_\-./=+]{16,4096}$")
_EMAIL = re.compile(r"^[^@\s,;<>\"'\\]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,63}$")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-_]")
_SPLIT = re.compile(r"^[A-Za-z0-9_.\-]{1,100}$")
_OBB = re.compile(r"^(main|patch)\.(\d{1,10})\.([A-Za-z0-9_.]{1,200})\.obb$")

#: Held when the keyring cannot be used: gone when axross ends.
_session: dict[str, str] = {}
_session_lock = threading.Lock()

Progress = Callable[[int, int], None]


# -- the account --------------------------------------------------------------------------------
def check_package(package: str) -> str:
    package = (package or "").strip()
    if len(package) > 200 or not _PACKAGE.fullmatch(package):
        raise FetchError("a Google Play package name looks like com.example.app")
    return package


def check_email(email: str) -> str:
    email = (email or "").strip()
    if not _EMAIL.fullmatch(email):
        raise FetchError("that is not an e-mail address")
    return email


def check_aas_token(token: str) -> str:
    token = (token or "").strip()
    if token.startswith("ya29."):
        raise FetchError("an AUTH token (ya29...) from a token dispenser is not accepted; "
                         "use the AAS token of your own account")
    if not _AAS.fullmatch(token):
        raise FetchError("an AAS token starts with aas_et/ (apkeep prints it when you give it "
                         "the oauth_token cookie)")
    return token


def check_oauth_token(token: str) -> str:
    token = (token or "").strip()
    if token.startswith("ya29."):
        raise FetchError("an AUTH token (ya29...) from a token dispenser is not accepted")
    if not _OAUTH.fullmatch(token):
        raise FetchError("the oauth_token cookie starts with oauth2_4/")
    return token


def keyring_usable() -> bool:
    return keys.available()


def sign_in(email: str, aas_token: str) -> str:
    """Keep the account: ``"keyring"`` or ``"session"`` (memory only) - where."""
    email, aas_token = check_email(email), check_aas_token(aas_token)
    privacy.install_log_scrubber()
    privacy.register(email, aas_token)
    if keyring_usable() and keys.store(TOKEN_ENTRY, aas_token) and keys.store(EMAIL_ENTRY, email):
        with _session_lock:
            _session.clear()
        return "keyring"
    with _session_lock:
        _session.update(email=email, aas_token=aas_token)
    return "session"


def account() -> tuple[str, str] | None:
    """(address, AAS token) of the signed-in account, or None."""
    with _session_lock:
        if _session.get("aas_token") and _session.get("email"):
            found = (_session["email"], _session["aas_token"])
            privacy.register(*found)
            return found
    try:
        token = keys.get(TOKEN_ENTRY)
        email = keys.get(EMAIL_ENTRY)
    except Exception:
        return None
    if token and email and _AAS.fullmatch(token) and _EMAIL.fullmatch(email):
        privacy.register(email, token)
        return email, token
    return None


def signed_in() -> bool:
    return account() is not None


def sign_out() -> None:
    """Delete the token from the keyring and from memory."""
    held = account()
    with _session_lock:
        _session.clear()
    for name in (TOKEN_ENTRY, EMAIL_ENTRY):
        try:
            keys.remove(name)
        except Exception:
            pass
    if held:
        privacy.forget(*held)


# -- the tool -------------------------------------------------------------------------------------
def _private_home(staging: Path) -> Path:
    home = staging / "home"
    home.mkdir(mode=0o700)
    return home


argv_exposure_note = exttool.argv_exposure_note


def exchange_oauth_token(email: str, oauth_token: str, *, tool_path=None,
                         cancel: threading.Event | None = None,
                         timeout: float = EXCHANGE_TIMEOUT) -> str:
    """Trade the one-time ``oauth_token`` cookie for the AAS token (apkeep prints it).

    Call it right after the cookie was entered and the tool is installed: the process
    lives only until the token is printed (or *timeout*, at most 30 s)."""
    email, oauth_token = check_email(email), check_oauth_token(oauth_token)
    store_settings.require_ready("google")
    privacy.install_log_scrubber()
    privacy.register(email, oauth_token)
    timeout = max(1.0, min(float(timeout), EXCHANGE_TIMEOUT))
    import tempfile

    with tempfile.TemporaryDirectory(prefix="axross-apkeep-") as scratch:
        work = Path(scratch)
        os.chmod(work, 0o700)
        home = _private_home(work)
        with exttool.launcher(tool_pins.APKEEP, tool_path) as launch:
            result = exttool.run([launch.path, "-e", email, "--oauth-token", oauth_token],
                                 env=exttool.minimal_env(home), cwd=work, timeout=timeout,
                                 cancel=cancel, secrets=(email, oauth_token),
                                 pass_fds=launch.pass_fds,
                                 stop_when=lambda out: any(_AAS.fullmatch(x.strip()) for x in out.split("\n")[:-1]))
    for line in (result.stdout + "\n" + result.stderr).splitlines():
        line = line.strip()
        if _AAS.fullmatch(line):
            privacy.register(line)
            return line
    raise FetchError(_failure_text(result.stdout + "\n" + result.stderr, "", default=(
        "Google did not hand out a token for that cookie. The cookie works once and for a "
        "short time: log in at accounts.google.com/EmbeddedSetup again and copy a fresh one")))


# -- parsing apkeep's output -----------------------------------------------------------------------
def _failure_text(output: str, package: str, *, default: str) -> str:
    low = output.lower()
    if "invalid app response" in low:
        return ("Google Play did not hand this app out to this account: it is paid, not "
                "available for the account's country or for the device profile, or the "
                "package name is wrong. Only free apps (or apps the account already owns) can "
                "be fetched; a region-locked app must first be got once from a region where "
                "it is available")
    if "terms of service" in low or "tos" in low and "accept" in low:
        return ("Google Play wants the account to accept its Terms of Service. Accept them "
                "for this account in a browser or allow it in the Fetch App options")
    if "could not log in" in low or "login" in low and "fail" in low:
        return ("Google Play refused the sign-in: the token is invalid, expired or the account "
                "is locked. Sign out and sign in again with a fresh token")
    if "permission denied" in low:
        return "the tool could not write its output file (permission denied)"
    if "error has occurred" in low or "skipping" in low:
        return "Google Play or the tool reported an error for this app; try again later"
    return default


def parse_output(output: str, package: str, returncode: int = 0) -> None:
    """Return when apkeep said it downloaded *package* and exited with 0; FetchError (in words)
    otherwise. Success is a line that is exactly the tool's success line - never a line that
    merely contains it, and never any billing / purchase / checkout wording."""
    if returncode == 0:
        for line in _ANSI.sub("", output).splitlines():
            if line.strip() == f"{package} downloaded successfully!":
                return
    raise FetchError(privacy.scrub(_failure_text(
        output, package, default="the tool finished without downloading the app (unexpected "
        "output); nothing was kept")))


def collect_files(root: Path, package: str, *, want_obb: bool, want_dm: bool) -> list[tuple[str, str, str]]:
    """``(path relative to root, final name, role)`` of what apkeep wrote, strictly: only
    the file names it is known to make, regular files only, bounded sizes."""
    found: list[tuple[str, str, str]] = []
    folders = [root, root / package]
    total = 0
    for folder in folders:
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        for name in names:
            full = folder / name
            info = os.lstat(full)
            if stat.S_ISDIR(info.st_mode) and folder == root and name == package:
                continue
            if not stat.S_ISREG(info.st_mode):
                raise VerifyError(f"the tool produced something that is not a plain file ({name[:40]!r})")
            total += info.st_size
            if info.st_size > consts.MAX_APK_DOWNLOAD or total > 2 * consts.MAX_APK_DOWNLOAD:
                raise VerifyError("the downloaded files are larger than the limit")
            rel = str(full.relative_to(root))
            if name == f"{package}.apk":
                found.append((rel, "base.apk", "base"))
            elif name == f"{package}.dm":
                if not want_dm:
                    raise VerifyError("the tool wrote a file that was not asked for")
                found.append((rel, "base.dm", "dm"))
            elif name.startswith(f"{package}.") and name.endswith(".apk") \
                    and _SPLIT.fullmatch(name[len(package) + 1:-4]):
                found.append((rel, "split_" + layout.safe_name(name[len(package) + 1:-4], "split")
                              + ".apk", "split"))
            elif (m := _OBB.fullmatch(name)) and m.group(3) == package:
                if not want_obb:
                    raise VerifyError("the tool wrote a file that was not asked for")
                found.append((rel, name, "obb"))
            else:
                raise VerifyError(f"the tool produced a file name that is not accepted ({name[:40]!r})")
    if not any(role == "base" for _r, _n, role in found):
        raise VerifyError("the tool wrote no base APK")
    names = [n for _r, n, _role in found]
    if len(set(names)) != len(names):
        raise VerifyError("the tool wrote the same file twice")
    return found


# -- fetching ----------------------------------------------------------------------------------------
def apkeep_options(opts: store_settings.GoogleOptions) -> str:
    opts = store_settings.check_google(opts)
    parts = [f"device={store_settings.device_profile(opts)}", f"locale={opts.locale}",
             f"timezone={opts.timezone}", f"split_apk={'true' if opts.splits else 'false'}"]
    if opts.profile_file:
        parts.append(f"device_properties_file={opts.profile_file}")
    if opts.include_obb:
        parts.append("include_additional_files=true")
    if opts.include_dex_metadata:
        parts.append("include_dex_metadata=true")
    return ",".join(parts)


def acquire_question(package: str) -> str:
    """What the user is asked before an app's first fetch from Google Play."""
    return (f"Fetching {package} sends Google Play its purchase request for the app. If the app is "
            "free it is ADDED TO THIS GOOGLE ACCOUNT'S LIBRARY (it will show in its purchase "
            "history); a paid app is refused by Google Play (axross cannot check the price "
            "beforehand). Continue?")


def previously_fetched(output_dir, package: str) -> bool:
    """True when ``<output_dir>/google-play/`` already holds a folder of *package* (it was
    acquired - and confirmed - before)."""
    try:
        base = Path(output_dir).expanduser() / SOURCE
        return any(p.is_dir() and p.name.startswith(package + "-") for p in base.iterdir())
    except OSError:
        return False


def fetch(package: str, output_dir, *, cfg: store_settings.StoreSettings | None = None,
          tool_path=None, cancel: threading.Event | None = None, progress: Progress | None = None,
          timeout: float = 1800.0, identify=None,
          confirm_acquire: Callable[[str], bool] | None = None,
          pins: fetch_settings.FetchSettings | None = None, accept_signer: str = "",
          accept_signer_change: bool = False, acquired: bool = False, verify=None,
          save_pins=None) -> Path:
    """Download the latest version of *package* from Google Play into
    ``<output_dir>/google-play/PKG-VERSION/`` (verified); the folder.

    *confirm_acquire(package)* must say yes before the first fetch of an app (a free app is
    added to the account's library); there is no default: without it only an app fetched
    before is fetched again. *identify(path)* returns the manifest's ``{package, versionName,
    versionCode}`` (default: the Fetch app child process).

    The APKs are verified in the limited child process (``verify(path)``, default
    :func:`apk_verify.verify_apk_isolated`). Google signs nothing per user: the signer is
    the developer's, and it is pinned per package on first use like a GitHub project
    (key ``google-play:PACKAGE`` in the Fetch app settings), explicitly: a first fetch
    is refused with :class:`SignerUnknown` (the fingerprint) unless *accept_signer* is
    exactly that fingerprint; a changed signer with :class:`SignerChanged` unless
    *accept_signer* is the new one or *accept_signer_change*. A damaged pins file refuses.
    *acquired* says the account's acquisition was confirmed already (a retry after the
    signer question)."""
    package = check_package(package)
    cfg = store_settings.require_ready("google", cfg)
    opts = store_settings.check_google(cfg.google_options)
    held = account()
    if held is None:
        raise FetchError("not signed in to Google Play: give axross your AAS token first "
                         "(Fetch App > Google Play > Sign in)")
    email, token = held
    privacy.install_log_scrubber()
    pins = pins if pins is not None else fetch_settings.load()
    if pins.damaged:
        raise FetchError("the pins file is damaged, so a signer cannot be checked against "
                         f"what was trusted before: {pins.damaged}. Repair or remove it (a "
                         "copy was kept); nothing is fetched until then.")
    if not acquired and not previously_fetched(output_dir, package):
        if confirm_acquire is None or not confirm_acquire(package):
            raise Cancelled(f"{package} was not confirmed: nothing was requested from Google Play")
    out = layout.ensure_output(output_dir, SOURCE)
    staging = layout.stage(out)
    try:
        drop = staging.path / "apkeep-out"
        drop.mkdir(mode=0o700)
        home = _private_home(staging.path)
        argv = ["", "-a", package, "-d", "google-play", "-o", apkeep_options(opts),
                "--sleep-duration", str(opts.min_interval_s * 1000), "-r", "1"]
        if opts.accept_tos:
            argv.append("--accept-tos")
        argv.append(str(drop))
        last = [0]

        def tick() -> None:
            if progress is None:
                return
            size = 0
            for sub, _dirs, files in os.walk(drop):
                for f in files:
                    try:
                        size += os.lstat(os.path.join(sub, f)).st_size
                    except OSError:
                        pass
            if size != last[0]:
                last[0] = size
                progress(size, 0)

        with exttool.launcher(tool_pins.APKEEP, tool_path) as launch:
            argv[0] = launch.path
            tool_sha = launch.sha256
            result = exttool.run(argv, env=exttool.minimal_env(home), cwd=staging.path,
                                 stdin_data=f"{email}\n{token}\n".encode(), timeout=timeout,
                                 cancel=cancel, secrets=(email, token), tick=tick,
                                 pass_fds=launch.pass_fds)
        parse_output(result.stdout + "\n" + result.stderr, package, result.returncode)
        files = collect_files(drop, package, want_obb=opts.include_obb, want_dm=opts.include_dex_metadata)
        return _finish(package, out, staging, files, opts, tool_sha, identify, cancel, pins=pins,
                       accept_signer=accept_signer, accept_signer_change=accept_signer_change,
                       verify=verify, save_pins=save_pins)
    except BaseException:
        staging.discard()
        raise


def _finish(package, out, staging, files, opts, tool_sha, identify, cancel, *, pins, accept_signer,
            accept_signer_change, verify, save_pins) -> Path:
    from core.fetch_app import worker

    base = staging.file("apkeep-out/" + next(r for r, _n, role in files if role == "base"))
    ident = (identify or (lambda p: worker.run("identify", {"path": str(p)}, cancel=cancel)))(base)
    if ident.get("package") != package:
        raise VerifyError("the APK's package name is not the one asked for: refused")
    version = str(ident.get("versionName") or "") or "unknown"
    code = int(ident.get("versionCode") or 0)
    infos: list[dict] = []
    signers: set[str] = set()
    schemes: set[int] = set()
    warnings: list[str] = []
    verify = verify or (lambda p: apk_verify.verify_apk_isolated(p, cancel=cancel))
    scheme_text = ""
    for rel, name, role in files:
        full = staging.file("apkeep-out/" + rel)
        digest = exttool.file_sha256(full)
        if role in ("base", "split"):
            verification = verify(full)
            scheme_text = verification.scheme_text
            signers.add(verification.certificate_sha256)
            schemes.update(verification.verified_schemes)
            warnings.extend(verification.warnings)
        infos.append({"name": name, "size": full.stat().st_size, "sha256": digest, "role": role})
    if len(signers) != 1:
        raise VerifyError("the APKs of the app are signed by different certificates: refused")
    fingerprint = next(iter(signers)).lower()
    key = f"google-play:{package.lower()}"
    pinned = pins.pins.get(key)
    accepted = (accept_signer or "").strip().lower().replace(":", "")
    new_pin = changed = False
    if pinned and pinned != fingerprint:
        if not (accept_signer_change or accepted == fingerprint):
            raise SignerChanged(
                f"{package} was signed with another certificate before ({pinned[:16]}...) than "
                f"this download ({fingerprint[:16]}...): refused. A changed signer can mean a "
                "different developer or a tampered app.", fingerprint, pinned)
        warnings.append("the signer changed since the last fetch and was accepted")
        new_pin = changed = True
    elif not pinned:
        if accepted != fingerprint:
            raise SignerUnknown(
                f"first fetch of {package} from Google Play: its signing certificate has the "
                f"SHA-256 fingerprint {fingerprint.upper()}. Google Play does not vouch for it "
                "per user; compare it with a fingerprint you can check elsewhere (the "
                "developer's page, a trusted earlier copy) and accept it only then.",
                fingerprint, scheme_text)
        new_pin = True

    def store_pin() -> None:
        if new_pin:
            fetch_settings.set_pin(pins, key, fingerprint)
            (save_pins or fetch_settings.save)(pins)

    base_sha = next(i["sha256"] for i in infos if i["role"] == "base")
    already = layout.existing_match(out, package, f"{version}+{code}" if code else version, base_sha)
    if already is not None:
        staging.discard()
        store_pin()
        return already
    info = layout.info_json(
        source=SOURCE, package=package, version_name=version, version_code=code,
        source_url=f"https://play.google.com/store/apps/details?id={package}", files=infos,
        signer_sha256=next(iter(signers)), schemes=sorted(schemes),
        verified={"index_sig": False, "file_hash": False,
                  "apk_sig": True, "signer_pinned": bool(pinned) and not changed,
                  "signer_first_use_accepted": not pinned, "signer_change_accepted": changed, "note": "Google Play publishes no hash; the APK signatures "
                  "were verified and all APKs share one signer"},
        abis=[opts.abi], variant=("base + splits" if any(i["role"] == "split" for i in infos)
                                  else "single APK"),
        warnings=sorted(set(warnings)),
        extra={"tool": {"name": "apkeep", "version": tool_pins.APKEEP.version,
                        "sha256": tool_sha if tool_sha != "0" * 64 else "",
                        "licence": tool_pins.APKEEP.licence},
               "account": {"kind": "google-account-aas-token"},
               "device_profile": {"id": store_settings.device_profile(opts), "abi": opts.abi},
               "locale": opts.locale, "timezone": opts.timezone})
    moves = [("apkeep-out/" + rel, name) for rel, name, _role in files]
    folder = layout.commit(out, staging, package, f"{version}+{code}" if code else version, moves, info)
    store_pin()
    return folder


__all__ = ["SOURCE", "Cancelled"]
