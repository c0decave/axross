"""The settings of the two account stores (Google Play, App Store): both are
off until the user turns them on *and* has seen the account-risk text.

``~/.config/axross/fetch_app_stores.json`` (0600) holds flags and options
only - never a token, a password or an address. The acknowledgement names
the adapter it was given for (``apkeep-1.1.0``): a new pin asks again.

**Integrity.** Whether a store is on is not taken from the file alone: the flags
carry an HMAC-SHA256 whose key is a random secret in the OS keyring
(:mod:`core.fetch_app.account`, a service of its own that scripts and MCP cannot
reach). A file edited by anything else - a script, another program, a forged
``enabled: true`` with a copied acknowledgement - fails the check and the store is
off. Without a usable keyring the confirmation lives in this process only (the next
run asks again): nothing a file can say turns a store on.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path

from core.fetch_app import account, settings, tool_pins
from core.fetch_app.layout import now_utc, write_private
from core.fetch_app.model import FetchError

STORES = ("google", "apple")
MAX_FILE = 1 << 16

#: The text shown before first use (and again after an adapter bump). Shown as it is.
RISK_TEXT = (
    "Downloading apps this way breaks the terms of service of Google Play / the Apple App "
    "Store. Google and Apple may suspend or lock the account you use, including everything "
    "bought or stored with it (mail, photos, purchases). Use a separate account created only "
    "for this, with no payment method and no important data, never your main account. axross "
    "never stores your password; it keeps a Google token in your system keyring (Apple: no "
    "password is kept by axross, see below). Paid apps are not bought: Google Play refuses "
    "them, and axross never buys on the App Store. But a free app you fetch IS added to this "
    "account's library (Google Play: through the store's purchase request; App Store: the "
    "free licence, after a question). axross never removes copy protection. You are "
    "responsible for what you download and how you use it.")
#: Added per store to the risk text (shown, and part of what the user acknowledges).
STORE_NOTES = {
    "google": (
        "Google Play: axross runs the tool apkeep, which asks Google Play for an app with the "
        "store's purchase request (offer type 1) - free apps are added to the account's "
        "library; a paid app fails because Play refuses it without a payment step. Before "
        "each app's first fetch axross asks you again. The one-time sign-in cookie is on the "
        "tool's command line for a few seconds: on a computer shared with other people, "
        "other users may be able to read it (see docs/FETCH_APP.md)."),
    "apple": (
        "App Store (EXPERIMENTAL - not yet verified against Apple by the maintainers): the tool "
        "ipatool keeps the Apple password in its own keychain. On Linux that is a private "
        "file that is wiped at sign-out and at exit. On macOS ipatool can only use your login "
        "keychain: the item 'ipatool-auth.service' is in it from the login until sign-out or "
        "the end of axross, and after a crash until the next start of axross. The first "
        "login downloads a large Apple data file into a cache that stays until sign-out."),
}
RISK_CHECKBOX = "I understand and use a separate account"


def risk_text(store: str) -> str:
    """The full text the user is shown (and acknowledges) for *store*."""
    return RISK_TEXT + "\n\n" + STORE_NOTES.get(store, "")


#: The App Store login stays marked experimental until a maintainer has run it live.
EXPERIMENTAL = {"google": False, "apple": True}

_LOCALE = re.compile(r"^[a-z]{2,3}_[A-Z]{2}$")
_TZ = re.compile(r"^[A-Za-z0-9_+\-]+(/[A-Za-z0-9_+\-]+){0,2}$")
_PROFILE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
ABIS = {"arm64-v8a": "px_9a", "x86_64": "google_kiwi_x86_64"}
APPLE_PLATFORMS = ("iphone", "ipad")


def adapter_id(store: str) -> str:
    pin = tool_pins.APKEEP if store == "google" else tool_pins.IPATOOL
    return f"{pin.name}-{pin.version}"


@dataclass
class StoreFlags:
    enabled: bool = False
    ack_at: str = ""
    ack_adapter: str = ""
    ack_mac: str = ""             # HMAC of the three above, keyed by a secret in the keyring

    def acknowledged(self, store: str) -> bool:
        return bool(self.ack_at) and self.ack_adapter == adapter_id(store)


@dataclass
class GoogleOptions:
    abi: str = "arm64-v8a"
    locale: str = "en_US"
    timezone: str = "UTC"
    profile_file: str = ""        # a device.properties the user exported (never bundled)
    accept_tos: bool = False
    splits: bool = True
    include_obb: bool = False
    include_dex_metadata: bool = False
    min_interval_s: int = 3


@dataclass
class AppleOptions:
    platform: str = "iphone"


@dataclass
class StoreSettings:
    google: StoreFlags = field(default_factory=StoreFlags)
    apple: StoreFlags = field(default_factory=StoreFlags)
    google_options: GoogleOptions = field(default_factory=GoogleOptions)
    apple_options: AppleOptions = field(default_factory=AppleOptions)

    def flags(self, store: str) -> StoreFlags:
        if store not in STORES:
            raise FetchError(f"unknown store {store!r}")
        return getattr(self, store)

    def acknowledge(self, store: str) -> None:
        flags = self.flags(store)
        flags.ack_at = now_utc()
        flags.ack_adapter = adapter_id(store)


# -- integrity ---------------------------------------------------------------------------------
_key_lock = threading.Lock()
_key_cache: bytes | None = None
_key_looked_up = False
_gui_thread: int | None = None
#: store -> the flags this process confirmed (used when no key can be kept: nothing a file says counts).
_memory_flags: dict[str, tuple[bool, str, str]] = {}


def mark_gui_thread() -> None:
    """The calling thread never waits for the keyring (the GUI's): it uses the cached key only."""
    global _gui_thread
    _gui_thread = threading.get_ident()


def forget_key() -> None:
    """Drop the cached key and this process's confirmations (tests; sign-out of everything)."""
    global _key_cache, _key_looked_up
    with _key_lock:
        _key_cache, _key_looked_up = None, False
        _memory_flags.clear()


def _key(create: bool) -> bytes | None:
    global _key_cache, _key_looked_up
    with _key_lock:
        if _key_looked_up and (_key_cache is not None or not create):
            return _key_cache
        if threading.get_ident() == _gui_thread:
            return _key_cache
        raw = account.get("settings_key")
        if raw and re.fullmatch(r"[0-9a-f]{64}", raw):
            _key_cache = bytes.fromhex(raw)
        elif create and account.available():
            fresh = secrets.token_hex(32)
            if account.store("settings_key", fresh):
                _key_cache = bytes.fromhex(fresh)
        _key_looked_up = True
        return _key_cache


def warm() -> bool:
    """Read (or make) the integrity key; call from a worker thread. True when one is kept."""
    return _key(True) is not None


def _mac(key: bytes, store: str, flags: StoreFlags) -> str:
    text = f"axross-fetch-flags-v1\n{store}\n{int(flags.enabled)}\n{flags.ack_adapter}\n{flags.ack_at}"
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()


def _verified(store: str, flags: StoreFlags, key: bytes | None) -> bool:
    if not flags.enabled:
        return True
    if key is not None and flags.ack_mac and hmac.compare_digest(flags.ack_mac, _mac(key, store, flags)):
        return True
    return _memory_flags.get(store) == (True, flags.ack_adapter, flags.ack_at)


def path() -> Path:
    return settings.settings_path().parent / "fetch_app_stores.json"


def check_google(options: GoogleOptions) -> GoogleOptions:
    """*options* validated (FetchError): nothing odd reaches the tool's option string."""
    if options.abi not in ABIS:
        raise FetchError(f"the ABI must be one of {', '.join(ABIS)}")
    if not _LOCALE.fullmatch(options.locale):
        raise FetchError("the locale looks like en_US")
    if not _TZ.fullmatch(options.timezone):
        raise FetchError("the timezone looks like UTC or Europe/Berlin")
    if options.profile_file:
        p = options.profile_file
        if "," in p or "\x00" in p or not os.path.isabs(p) or not os.path.isfile(p):
            raise FetchError("the device profile must be the absolute path of an existing file "
                             "(no comma in the name)")
    if not 0 <= options.min_interval_s <= 600:
        raise FetchError("the spacing between requests is 0 to 600 seconds")
    return options


def device_profile(options: GoogleOptions) -> str:
    return "default" if options.profile_file else ABIS[options.abi]


def load() -> StoreSettings:
    result = StoreSettings()
    try:
        p = path()
        if p.stat().st_size > MAX_FILE:
            return result
        data = json.loads(p.read_text("utf-8"))
    except (OSError, ValueError, RecursionError):
        return result
    if not isinstance(data, dict):
        return result
    for store in STORES:
        raw = data.get(store)
        if isinstance(raw, dict):
            flags = result.flags(store)
            flags.enabled = raw.get("enabled") is True
            at, ad = raw.get("ack_at"), raw.get("ack_adapter")
            flags.ack_at = at if isinstance(at, str) and len(at) <= 40 else ""
            flags.ack_adapter = ad if isinstance(ad, str) and len(ad) <= 40 else ""
            mac = raw.get("ack_mac")
            flags.ack_mac = mac if isinstance(mac, str) and re.fullmatch(r"[0-9a-f]{64}", mac) else ""
    key = _key(False)
    for store in STORES:
        flags = result.flags(store)
        if flags.enabled and not _verified(store, flags, key):
            flags.enabled = False                 # not confirmed by this program: the file's word is not enough
            flags.ack_at = flags.ack_adapter = flags.ack_mac = ""
    g = data.get("google_options")
    if isinstance(g, dict):
        base = GoogleOptions()
        for key in asdict(base):
            if key in g and type(g[key]) is type(getattr(base, key)):
                setattr(base, key, g[key])
        try:
            result.google_options = check_google(base)
        except FetchError:
            result.google_options = GoogleOptions()
    a = data.get("apple_options")
    if isinstance(a, dict) and a.get("platform") in APPLE_PLATFORMS:
        result.apple_options.platform = a["platform"]
    return result


def save(cfg: StoreSettings) -> None:
    key = _key(True)
    for store in STORES:
        flags = cfg.flags(store)
        flags.ack_mac = ""
        if flags.enabled and flags.ack_at:
            _memory_flags[store] = (True, flags.ack_adapter, flags.ack_at)
            if key is not None:
                flags.ack_mac = _mac(key, store, flags)
        else:
            _memory_flags.pop(store, None)
    data = {"google": asdict(cfg.google), "apple": asdict(cfg.apple),
            "google_options": asdict(check_google(cfg.google_options)),
            "apple_options": asdict(cfg.apple_options)}
    p = path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        write_private(p, (json.dumps(data, indent=2, sort_keys=True) + "\n").encode())
        os.chmod(p, 0o600)
    except OSError as exc:
        raise FetchError(f"the settings cannot be saved: {exc.strerror or exc}") from None


def require_ready(store: str, cfg: StoreSettings | None = None) -> StoreSettings:
    """FetchError unless the store is on, its risk text acknowledged and the
    security mode lets the network be used."""
    from core.security_mode import is_paranoid

    if is_paranoid():
        raise FetchError("the security mode 'paranoid' blocks fetching apps from the network")
    cfg = cfg or load()
    flags = cfg.flags(store)
    name = "Google Play" if store == "google" else "the App Store"
    if not flags.enabled:
        raise FetchError(f"{name} is off. Turn it on in Fetch App (Settings) after reading the "
                         "account-risk text, or with --fetch-enable " + store)
    if not flags.acknowledged(store):
        raise FetchError(f"the account-risk text for {name} has not been acknowledged for "
                         f"{adapter_id(store)}; read and accept it first")
    return cfg
