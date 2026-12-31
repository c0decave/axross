"""The command-line modes of the two account stores (P1 Google Play, P2 App Store).

    axross --fetch-status                       tools, stores, accounts (no secret)
    axross --fetch-enable google|apple          shows the account-risk text, asks, turns the store on
    axross --fetch-disable google|apple
    axross --fetch-tool-install apkeep|ipatool  downloads the pinned release after a confirmation
    axross --fetch-login google                 asks (on the terminal) for the address and the token
    axross --fetch-logout google|apple
    axross --fetch-list google-play:PKG | app-store:TEXT
    axross --fetch-app  google-play:PKG | app-store:BUNDLE-ID   [--fetch-output DIR]

The App Store login lasts for the one run of the command (nothing is kept): the
command asks for the Apple ID, the password and the 2FA code itself, on the terminal,
when it needs them. Secrets are only ever read with getpass, never from an argument.
"""

from __future__ import annotations

import argparse
import getpass
import sys
import threading

from core.fetch_app import appstore, exttool, play, privacy, store_settings, tool_pins
from core.i18n import tr
from core.fetch_app import settings as fetch_settings
from core.fetch_app.model import Cancelled, FetchError

STORE_SPECS = ("google-play:", "app-store:")


class Terminal:
    """The few things the commands ask on the terminal (tests replace it)."""

    def interactive(self) -> bool:
        return sys.stdin.isatty() and sys.stdout.isatty()

    def ask(self, prompt: str) -> str:
        return input(prompt)

    def secret(self, prompt: str) -> str:
        return getpass.getpass(prompt)


TERMINAL = Terminal()


def add_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("Fetch app: Google Play and App Store (accounts, off by default)")
    group.add_argument("--fetch-status", action="store_true",
                       help=tr("Show the pinned tools, which stores are on and who is signed in (no secrets)"))
    group.add_argument("--fetch-enable", metavar="STORE", choices=("google", "apple"), default=None,
                       help=tr("Turn Google Play (google) or the App Store (apple) on after the account-risk text"))
    group.add_argument("--fetch-disable", metavar="STORE", choices=("google", "apple"), default=None,
                       help=tr("Turn a store off"))
    group.add_argument("--fetch-tool-install", metavar="TOOL", choices=sorted(tool_pins.PINS), default=None,
                       help=tr("Download the pinned apkeep / ipatool release (asks first)"))
    group.add_argument("--fetch-login", metavar="STORE", choices=("google",), default=None,
                       help=tr("Sign in to Google Play: asks on the terminal for the address and the token"))
    group.add_argument("--fetch-logout", metavar="STORE", choices=("google", "apple"), default=None,
                       help=tr("Delete the stored Google token (the App Store keeps nothing)"))
    group.add_argument("--fetch-yes", action="store_true",
                       help=tr("Answer the confirmations of --fetch-tool-install, of a Google Play app's "
                       "first fetch (it is added to the account's library) and of a free App Store "
                       "app's licence with yes. NOT the account-risk text of --fetch-enable: that "
                       "is always typed on a terminal"))
    group.add_argument("--fetch-accept-tos", action="store_true",
                       help=tr("Google Play: let apkeep accept Google's Terms of Service for the account"))
    group.add_argument("--fetch-no-splits", action="store_true", help=tr("Google Play: no split APKs"))
    group.add_argument("--fetch-obb", action="store_true", help=tr("Google Play: also the OBB expansion files"))
    group.add_argument("--fetch-dex-metadata", action="store_true", help=tr("Google Play: also the .dm file"))
    group.add_argument("--fetch-locale", metavar="en_US", default="", help=tr("Google Play locale"))
    group.add_argument("--fetch-timezone", metavar="UTC", default="", help=tr("Google Play timezone"))
    group.add_argument("--fetch-profile-file", metavar="FILE", default="",
                       help=tr("Google Play: a device.properties file you exported yourself"))
    group.add_argument("--fetch-platform", choices=store_settings.APPLE_PLATFORMS, default="iphone",
                       help=tr("App Store: iphone or ipad"))
    group.add_argument("--fetch-store", choices=("fdroid", "app-store"), default="fdroid",
                       help=tr("Where --fetch-search looks"))


def requested(args) -> bool:
    return any(getattr(args, n, None) for n in ("fetch_status", "fetch_enable", "fetch_disable",
                                                "fetch_tool_install", "fetch_login", "fetch_logout"))


def is_store_spec(text: str | None) -> bool:
    return bool(text) and text.lower().startswith(STORE_SPECS)


def wants(args) -> bool:
    return requested(args) or is_store_spec(args.fetch_app) or is_store_spec(args.fetch_list) \
        or (getattr(args, "fetch_search", None) and getattr(args, "fetch_store", "fdroid") == "app-store")


def _confirm(args, question: str, out) -> bool:
    if args.fetch_yes:
        print(tr("{question} yes (--fetch-yes)").format(question=question), file=out)
        return True
    if not TERMINAL.interactive():
        raise FetchError("this needs a confirmation: run it on a terminal or add --fetch-yes")
    return TERMINAL.ask(f"{question} [y/N] ").strip().lower() in ("y", "yes")


def _opts(args, cfg: store_settings.StoreSettings) -> None:
    g = cfg.google_options
    g.accept_tos = g.accept_tos or args.fetch_accept_tos
    if args.fetch_no_splits:
        g.splits = False
    g.include_obb = g.include_obb or args.fetch_obb
    g.include_dex_metadata = g.include_dex_metadata or args.fetch_dex_metadata
    if args.fetch_locale:
        g.locale = args.fetch_locale
    if args.fetch_timezone:
        g.timezone = args.fetch_timezone
    if args.fetch_profile_file:
        g.profile_file = args.fetch_profile_file
    if getattr(args, "fetch_abi", ""):
        g.abi = args.fetch_abi
    store_settings.check_google(g)
    cfg.apple_options.platform = args.fetch_platform


def _tool_confirm(args, out):
    def confirm(info: exttool.ToolDownload) -> bool:
        print(tr("{name} {version} ({licence}) will be downloaded from\n  {url}\n"
                 "  {mib} MiB, SHA-256 {sha}\n  and checked against that pin.").format(
                     name=info.name, version=info.version, licence=info.licence, url=info.url,
                     mib=info.size >> 20, sha=info.sha256), file=out)
        return _confirm(args, tr("Download it?"), out)

    return confirm


def _status(out) -> None:
    cfg = store_settings.load()
    for pin in tool_pins.PINS.values():
        st = exttool.status(pin)
        print(f"{pin.name} {pin.version} ({pin.licence}): {st.detail} [{st.platform}]", file=out)
    for store in store_settings.STORES:
        f = cfg.flags(store)
        print(tr("{store}: {state}, risk text {acknowledged}").format(
            store=store, state=tr("on") if f.enabled else tr("off"),
            acknowledged=tr("acknowledged") if f.acknowledged(store) else tr("not acknowledged")), file=out)
    print(tr("google account: {state}").format(
        state=tr("signed in") if play.signed_in() else tr("not signed in")), file=out)
    print(tr("apple account: signs in per run (nothing is kept by axross; EXPERIMENTAL, not yet "
             "verified against Apple)"), file=out)
    if appstore.is_macos():
        print(tr("apple on macOS: ipatool's login sits in your login keychain while a session runs; "
                 "--fetch-logout apple removes any leftover"), file=out)


def run(args, *, out, err, cancel: threading.Event, opener=None) -> int | None:
    """The exit code, or None when *args* is not for this module."""
    if not wants(args):
        return None
    privacy.install_log_scrubber()
    store_settings.warm()                       # the integrity key (keyring): this is a command line, it may wait
    cfg = store_settings.load()
    if args.fetch_status:
        _status(out)
        return 0
    if args.fetch_enable:
        store = args.fetch_enable
        print(store_settings.risk_text(store), file=out)
        # --fetch-yes does not stand in for reading this: it is typed on a terminal, always
        if not TERMINAL.interactive():
            raise FetchError("--fetch-enable shows the account-risk text and asks on a terminal "
                             "(--fetch-yes does not answer it); run it on one")
        if TERMINAL.ask(store_settings.RISK_CHECKBOX + "? [y/N] ").strip().lower() not in ("y", "yes"):
            raise Cancelled("not turned on")
        cfg.flags(store).enabled = True
        cfg.acknowledge(store)
        store_settings.save(cfg)
        print(tr("{store} is on").format(store=store), file=out)
        return 0
    if args.fetch_disable:
        cfg.flags(args.fetch_disable).enabled = False
        store_settings.save(cfg)
        return 0
    if args.fetch_tool_install:
        pin = tool_pins.PINS[args.fetch_tool_install]
        path = exttool.install(pin, confirm=_tool_confirm(args, out), opener=opener, cancel=cancel)
        print(tr("{name} {version} installed: {path}").format(name=pin.name, version=pin.version, path=path),
              file=out)
        return 0
    if args.fetch_logout:
        if args.fetch_logout == "google":
            play.sign_out()
            print(tr("the Google token is deleted"), file=out)
        else:
            done = appstore.sweep_stale(force_keychain=True)
            appstore.wipe_cache()
            for line in done:
                print(line, file=out)
            print(tr("the App Store keeps nothing between runs; leftovers of a crashed run are cleaned")
                  + (" " + tr("(on macOS this also removes an ipatool login of your own)")
                     if appstore.is_macos() else ""), file=out)
        return 0
    if args.fetch_login:
        return _login_google(args, cfg, out, cancel)
    _opts(args, cfg)
    if args.fetch_search:
        return _apple_search(args, cfg, out, cancel)
    spec = args.fetch_app or args.fetch_list
    store, _, ident = spec.partition(":")
    output = args.fetch_output or fetch_settings.load().output_dir
    if store.lower() == "google-play":
        if args.fetch_list:
            print("latest\t(Google Play offers no older versions)", file=out)
            return 0
        folder = _play_fetch(args, ident, output, cfg, err, cancel)
        print(folder, file=out)
        return 0
    return _apple(args, cfg, ident, output, out, err, cancel)


def _play_fetch(args, package, output, cfg, err, cancel):
    """Google Play: the signer is pinned per package on first use like a GitHub project;
    the first use is explicit (``--fetch-trust-signer FP`` or a yes on a terminal)."""
    from core.fetch_app.releases import SignerUnknown

    accept = (getattr(args, "fetch_trust_signer", "") or "").strip().lower().replace(":", "")
    acquired = False
    while True:
        def confirm(p):
            nonlocal acquired
            acquired = _confirm(args, play.acquire_question(p), err)
            return acquired

        try:
            return play.fetch(package, output, cfg=cfg, cancel=cancel, confirm_acquire=confirm,
                              accept_signer=accept, acquired=acquired,
                              accept_signer_change=bool(getattr(args, "fetch_accept_signer_change", False)))
        except SignerUnknown as exc:
            if accept or not TERMINAL.interactive():
                raise FetchError(
                    f"{exc} Repeat with --fetch-trust-signer {exc.fingerprint} to pin it.") from None
            print(f"axross: {exc}", file=err)
            try:
                answer = TERMINAL.ask(tr("Pin this signer for this app? [y/N] "))
            except EOFError:                    # (Ctrl-D: a clean "no")
                print(file=err)
                answer = ""
            if answer.strip().lower() not in ("y", "yes"):
                raise FetchError("the signer was not accepted; nothing was fetched") from None
            accept = exc.fingerprint


def _login_google(args, cfg, out, cancel) -> int:
    store_settings.require_ready("google", cfg)
    if not TERMINAL.interactive():
        raise FetchError("--fetch-login asks on the terminal; run it on one")
    print(tr("Log in with a normal browser at https://accounts.google.com/EmbeddedSetup, then copy the\n"
             "'oauth_token' cookie (starts with oauth2_4/). It works once. Or paste an AAS token\n"
             "(aas_et/...) you already have. Nothing is echoed."), file=out)
    email = play.check_email(TERMINAL.ask(tr("Google account address: ")))
    token = TERMINAL.secret(tr("oauth_token or AAS token: ")).strip()
    if token.startswith("oauth2_4/"):
        token = play.exchange_oauth_token(email, token, cancel=cancel)
    where = play.sign_in(email, token)
    print(tr("the token is kept in the system keyring") if where == "keyring"
          else tr("the token is kept in the memory of this run only (no usable keyring)"), file=out)
    return 0


def _apple_login(session: appstore.AppleSession, cancel) -> None:
    if session.signed_in:
        return
    if not TERMINAL.interactive():
        raise FetchError("the App Store login asks on the terminal; run it on one")
    email = TERMINAL.ask(tr("Apple ID: ")).strip()
    password = TERMINAL.secret(tr("Password: "))

    def ask_code(wrong: bool) -> str | None:
        text = TERMINAL.ask((tr("That code was wrong. ") if wrong else "") + tr("2FA code (empty to cancel): ")).strip()
        return text or None

    print(tr("signing in (the first login may take a few minutes)..."), file=sys.stderr)
    try:
        session.login(email, password, ask_code, cancel=cancel)
    finally:
        password = ""


def _apple_search(args, cfg, out, cancel) -> int:
    store_settings.require_ready("apple", cfg)
    session = appstore.AppleSession()
    try:
        _apple_login(session, cancel)
        for app in session.search(args.fetch_search, cfg.apple_options.platform, cancel=cancel):
            print(f"{app.bundle_id}\t{app.name}\t{app.version}\t{'free' if app.free else f'{app.price:g}'}",
                  file=out)
    finally:
        session.sign_out()
    return 0


def _apple(args, cfg, ident, output, out, err, cancel) -> int:
    store_settings.require_ready("apple", cfg)
    session = appstore.AppleSession()
    try:
        _apple_login(session, cancel)
        platform = cfg.apple_options.platform
        found = [a for a in session.search(ident, platform, 25, cancel=cancel) if a.bundle_id == ident]
        if not found:
            raise FetchError(f"the App Store has no app with the bundle identifier {ident}")
        app = found[0]
        if args.fetch_list:
            print(f"{app.bundle_id}\t{app.version}\t{'free' if app.free else f'{app.price:g}'}", file=out)
            return 0

        def confirm_purchase(a: appstore.AppleApp) -> bool:
            return _confirm(args, f"{a.name} is free but this account has no licence for it yet. "
                            "Get the licence?", err)

        folder = session.download(app, output, platform=platform, confirm_purchase=confirm_purchase,
                                  cancel=cancel)
        print(folder, file=out)
        return 0
    finally:
        session.sign_out()
