"""One plain sentence for an exception, with what to do next.

Message boxes and status lines showed ``str(exc)``: "[Errno 13] Permission
denied: '/srv/x'", "ValueError: Profile name ...", or a bare class name when
the exception carried no text - and next to it a guess that blamed the wrong
thing ("keyring unavailable?" for a reserved profile name). :func:`describe`
turns the common failures into a sentence a user can act on:

* file system errors by their errno (not found, permission, disk full,
  read-only, busy, exists, name too long, ...);
* time-outs of any library (socket, asyncio, concurrent.futures,
  subprocess, requests);
* a refused, reset or unreachable connection and an unknown host name;
* a refused login (paramiko and the other clients) and a key that needs its
  passphrase;
* SSH host keys: new, changed, revoked;
* keyring failures;
* refusals whose text is written for the user (classes named ``*Refused`` /
  ``*Denied``, ``ValueError`` of a validation) - that text, unchanged.

Anything else keeps its own message; a class name is never the message.
Library classes are recognised by name along the MRO, so this module
imports neither paramiko nor keyring.
"""

from __future__ import annotations

import errno

from core.i18n import tr

__all__ = ["describe"]


def _names(exc: BaseException) -> set[str]:
    return {cls.__name__ for cls in type(exc).__mro__}


def _subject(exc: BaseException, what: str) -> str:
    if what:
        return what
    for attr in ("filename", "host", "hostname"):
        value = getattr(exc, attr, None)
        if isinstance(value, (str, bytes)) and value:
            return value.decode("utf-8", "replace") if isinstance(value, bytes) else value
    return ""


def _own_text(exc: BaseException) -> str:
    """The exception's message without the "[Errno n]" decoration."""
    if isinstance(exc, OSError) and exc.strerror:
        return exc.strerror
    text = str(exc).strip()
    if text.startswith("[Errno") and "]" in text:
        text = text.split("]", 1)[1].strip()
    return text


_TIMEOUT_NAMES = {"TimeoutError", "timeout", "TimeoutExpired", "ReadTimeout",
                  "ConnectTimeout", "ConnectTimeoutError", "ReadTimeoutError", "Timeout"}
_AUTH_NAMES = {"AuthenticationException", "BadAuthenticationType", "AuthenticationError",
               "LoginError", "LogonRefused", "SMBAuthenticationError", "LoginFailure",
               "InvalidCredentials", "Unauthorized",
               # smbprotocol: STATUS_LOGON_FAILURE / _WRONG_PASSWORD / _PASSWORD_EXPIRED
               "LogonFailure", "WrongPassword", "PasswordExpired"}
_KEYRING_NAMES = {"KeyringError", "NoKeyringError", "KeyringLocked", "InitError",
                  "PasswordSetError", "PasswordDeleteError"}
_DROPPED_NAMES = {"ConnectionResetError", "ConnectionAbortedError", "BrokenPipeError",
                  "EOFError", "IncompleteRead", "RemoteDisconnected", "NoValidConnectionsError"}


def _by_errno(exc: OSError, subject: str) -> str | None:
    code = exc.errno
    name = subject or tr("the item")
    if code == errno.ENOENT:
        return tr("{name} was not found. It may have been moved or deleted; "
                  "refresh the folder and check the path.").format(name=name)
    if code in (errno.EACCES, errno.EPERM):
        return tr("Permission denied for {name}. Your account has no rights to it there; "
                  "choose another place or ask its owner for access.").format(name=name)
    if code == errno.ENOSPC:
        return tr("There is no space left on the disk. Free some space and try again.")
    if code == getattr(errno, "EDQUOT", -1):
        return tr("The disk quota is used up. Free some space, or ask for a larger quota.")
    if code == errno.EROFS:
        return tr("{name} is on a read-only file system: nothing can be written there. "
                  "Choose a folder on another drive or share.").format(name=name)
    if code == errno.EEXIST:
        return tr("{name} already exists. Choose another name, or remove the old one first."
                  ).format(name=name)
    if code == errno.ENOTEMPTY:
        return tr("The folder {name} is not empty.").format(name=name)
    if code == errno.EISDIR:
        return tr("{name} is a folder, not a file.").format(name=name)
    if code == errno.ENOTDIR:
        return tr("{name} is not a folder.").format(name=name)
    if code == errno.ENAMETOOLONG:
        return tr("The name is too long for this file system. Choose a shorter one.")
    if code == errno.EBUSY:
        return tr("{name} is in use. Close the programs and shells that use it, "
                  "then try again.").format(name=name)
    if code in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ENETDOWN):
        return tr("The host cannot be reached over the network. "
                  "Check the network connection and the address.")
    return None


def _chain(exc: BaseException) -> list[BaseException]:
    """*exc* and the exceptions it was raised from (``raise ... from``) or
    while handling, outermost first: "Cannot connect to h:22: [Errno 111]
    ..." is a ``ConnectionError`` whose cause is the ConnectionRefusedError
    that says what happened."""
    chain: list[BaseException] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen and len(chain) < 8:
        chain.append(current)
        seen.add(id(current))
        if current.__cause__ is not None:
            current = current.__cause__
        elif not current.__suppress_context__ and _wraps_its_context(current):
            current = current.__context__
        else:
            current = None
    return chain


def _wraps_its_context(exc: BaseException) -> bool:
    """A connection error raised inside an ``except`` (paramiko's "Error
    reading SSH protocol banner") is about that error. A ValueError raised
    there is a message of its own and keeps it."""
    return isinstance(exc, OSError) or "SSHException" in _names(exc)


def describe(exc: BaseException, what: str = "") -> str:
    """One sentence for *exc*, with a next step. *what* names the thing the
    failed operation was about (a path, a host); without it the exception's
    own file name or host is used where it has one.

    A wrapper whose cause is known ("Cannot resolve host 'x': [Errno -2]
    ...", raised from the socket.gaierror) gets the cause's sentence; only
    when nothing in the chain is recognised is the outer text shown. A
    refusal written for the user (``*Refused`` / ``*Denied``) keeps its
    own text."""
    chain = [exc] if _written_for_user(exc) else _chain(exc)
    subject = what or next((s for s in (_subject(e, "") for e in chain) if s), "")
    for link in chain:
        text = _classify(link, subject)
        if text:
            return text
    own = _own_text(exc)
    if own:
        return own
    return tr("The operation failed without saying why. The Log panel may show more.")


def _written_for_user(exc: BaseException) -> bool:
    return any(n.endswith(("Refused", "Denied")) for n in _names(exc))


def _adb_sentence(exc: BaseException, names: set[str], host: str) -> str | None:
    """The sentence for an ADB connect failure (core.adb_client), or None."""
    if "AdbAuthTimeout" in names:
        return tr("The phone did not allow the connection. Unlock it, answer \"Allow USB "
                  "debugging?\" with Allow (tick \"Always allow from this computer\") and "
                  "try again.")
    if "AdbNeedsApproval" in names:
        return tr("The phone no longer accepts this computer. Connect again and allow USB "
                  "debugging on the phone.")
    if "AdbTlsPortError" in names:
        return tr("This is the port of Android's \"Wireless debugging\", which needs pairing "
                  "and TLS; axross does not support it. Connect the phone by USB once, run "
                  "\"adb tcpip 5555\" and use port 5555.")
    if "AdbNotAdbError" in names:
        return tr("{host} did not answer as an Android device (ADB). Check the address and "
                  "the port: \"adb tcpip\" uses 5555 unless told otherwise.").format(host=host)
    if "AdbServerError" in names:
        return _adb_server_sentence(exc)
    if "AdbUsbError" in names:
        kind = getattr(exc, "kind", "")
        serial = getattr(exc, "serial", "")
        if kind == "missing-package":
            return tr("ADB over USB needs the Python package libusb1: install axross with "
                      "pip install 'axross[adb]' (it brings it along).")
        if kind == "missing-library":
            return tr("ADB over USB needs the libusb-1.0 library. Install it from your "
                      "system's packages (e.g. libusb-1.0-0) and try again.")
        if kind == "not-found" and serial:
            return tr("No Android device with the serial {serial} was found on USB. Plug in "
                      "the phone, unlock it and turn on USB debugging in the developer "
                      "options.").format(serial=serial)
        if kind == "not-found":
            return tr("No Android device was found on USB. Plug in the phone, unlock it and "
                      "turn on USB debugging in the developer options.")
        if kind == "busy":
            return _adb_busy_sentence(exc)
        if kind == "access":
            return tr("No permission to open the phone's USB device. Add a udev rule for "
                      "Android devices (51-android.rules), add your user to the plugdev "
                      "group, then plug the phone in again.")
        if kind == "several":
            return tr("Several phones are on USB ({serials}). Pick one in the device list and "
                      "try again.").format(serials=_device_list(exc))
        if kind == "duplicate":
            return tr("Several phones on USB answer with the same serial {serial} (cheap "
                      "phones and emulators do): axross cannot tell them apart. Unplug all "
                      "but one of them.").format(serial=serial)
    return None


def _device_list(exc: BaseException) -> str:
    """"model serial, ..." of the phones an error names (``devices``)."""
    rows = []
    for device in getattr(exc, "devices", ()) or ():
        label = getattr(device, "label", None)
        rows.append(label() if callable(label) else str(getattr(device, "serial", device)))
    return ", ".join(rows[:8]) or getattr(exc, "detail", "") or "?"


def _adb_busy_sentence(exc: BaseException) -> str:
    """The phone's USB device is held by another program: why axross did
    not share it through the adb server (core.adb_client, server_note)."""
    note = getattr(exc, "server_note", "")
    address = getattr(exc, "server_address", "") or "127.0.0.1:5037"
    if note == "refused":
        return tr("Another program holds the phone's USB connection. axross could share it "
                  "through the adb server, but {setting} does not name this computer (axross "
                  "uses an adb server on 127.0.0.1 only). Correct the setting or close the "
                  "other program, and try again.").format(
                      setting=getattr(exc, "server_detail", "") or "ADB_SERVER_SOCKET")
    if note == "not-adb":
        return tr("Another program holds the phone's USB connection, and what answers on "
                  "{address} is not an adb server, so axross cannot share the phone through "
                  "it. Close the other program and try again.").format(address=address)
    return tr("Another program holds the phone's USB connection, and no adb server answers "
              "on {address} through which axross could share it. Start one with \"adb "
              "start-server\" (axross then works beside the console's adb) or close the other "
              "program, and try again.").format(address=address)


def _adb_server_sentence(exc: BaseException) -> str | None:
    """The sentence for an AdbServerError (core.adb_server), or None."""
    kind = getattr(exc, "kind", "")
    serial = getattr(exc, "serial", "")
    detail = getattr(exc, "detail", "")
    address = getattr(exc, "address", "") or "127.0.0.1:5037"
    via_port = getattr(exc, "via_port", False)
    if kind == "unauthorized":
        return tr("The phone {serial} has not allowed this computer's adb server yet. Unlock "
                  "it and answer \"Allow USB debugging?\" with Allow, then try again.").format(
                      serial=serial)
    if kind == "offline":
        return tr("The adb server lists the phone {serial} as offline. Unplug it and plug it "
                  "in again, or run \"adb reconnect\", and try again.").format(serial=serial)
    if kind == "no-permissions":
        return tr("The adb server may not open the phone {serial} on USB (no permissions). Add "
                  "a udev rule for Android devices (51-android.rules), add your user to the "
                  "plugdev group, then plug the phone in again.").format(serial=serial)
    if kind == "several" and via_port:
        return tr("{address} is the adb server, not a phone, and several phones are connected "
                  "to it ({serials}). Choose the mode \"USB / adb server\" and pick the phone "
                  "in the device list.").format(address=address, serials=detail)
    if kind == "several":
        return tr("Several phones are connected to the adb server ({serials}). Pick one in the "
                  "device list and try again.").format(serials=detail)
    if kind == "duplicate":
        return tr("Several phones at the adb server answer with the same serial {serial} "
                  "(cheap phones and emulators do): axross cannot tell them apart. Unplug all "
                  "but one of them.").format(serial=serial)
    if kind == "not-found" and via_port:
        return tr("{address} is the adb server, not a phone, and it sees no phone. Plug in the "
                  "phone, allow USB debugging, then choose the mode \"USB / adb server\".").format(
                      address=address)
    if kind == "not-found" and serial and detail:
        return tr("The adb server does not see a phone with the serial {serial}; it sees "
                  "{serials}. Pick one of them in the device list.").format(
                      serial=serial, serials=detail)
    if kind == "not-found" and serial:
        return tr("The adb server does not see a phone with the serial {serial}. Plug in the "
                  "phone, unlock it and turn on USB debugging in the developer options.").format(
                      serial=serial)
    if kind == "not-found":
        return tr("The adb server sees no phone on USB. Plug in the phone, unlock it and turn "
                  "on USB debugging in the developer options.")
    if kind == "protocol":
        return tr("What answers on {address} is not an adb server (its answer breaks the adb "
                  "protocol). Restart the server with \"adb kill-server\" and \"adb "
                  "start-server\".").format(address=address)
    if kind == "refused":
        return tr("The adb server setting names another computer; axross uses an adb server "
                  "on this computer (127.0.0.1) only.")
    if kind == "failed" and detail:
        return tr("The adb server refused: {detail}").format(detail=detail)
    return None


_SSH_HANDSHAKE_TEXTS = ("No existing session", "Negotiation timed out", "Negotiation failed")


def _classify(exc: BaseException, subject: str) -> str | None:
    """The sentence for one exception of the chain, or None."""
    names = _names(exc)
    host = subject or tr("The server")

    # --- SSH host keys (core.ssh_client), most specific first -------------
    if "RevokedHostKeyError" in names:
        return tr("The host key of {host} is marked revoked in known_hosts. Do not connect; "
                  "ask the server's administrator.").format(host=getattr(exc, "host", host))
    if "HostKeyChangedAgainError" in names:
        return tr("{host} showed yet another host key after the old one was replaced. axross "
                  "did not connect and trusts only the key you confirmed. Check the "
                  "fingerprint with the server's administrator.").format(
                      host=getattr(exc, "host", host))
    if "HostKeyMismatchError" in names and getattr(exc, "declined", False):
        # Cancel in "Host Key Changed": the question was just asked.
        return tr("Not connected: the host key of {host} changed and the old key was kept. "
                  "If you know why it changed (the server was reinstalled, its keys "
                  "rotated), connect again and replace it.").format(
                      host=getattr(exc, "host", host))
    if "HostKeyMismatchError" in names or "BadHostKeyException" in names:
        return tr("The host key of {host} has changed since the last connection. That can "
                  "be an attack: check the new fingerprint with the server's administrator "
                  "before you trust it.").format(host=getattr(exc, "host", host))
    if "UnknownHostKeyError" in names and getattr(exc, "declined", False):
        # The user said No to "Trust Host Key?" a moment ago: "Use Connect
        # to review its fingerprint" read as if nothing had been asked
        # (UX review round 7).
        return tr("Not connected: you did not trust the host key of {host}. To connect, "
                  "try again and check the fingerprint with the server's administrator "
                  "before you trust it.").format(host=getattr(exc, "host", host))
    if "UnknownHostKeyError" in names:
        return tr("{host} has a new host key that axross has not seen yet. Use Connect to "
                  "review its fingerprint and trust it.").format(host=getattr(exc, "host", host))

    # --- Android (core.adb_client) -------------------------------------------
    adb_text = _adb_sentence(exc, names, host)
    if adb_text:
        return adb_text

    # --- logins -----------------------------------------------------------
    if "PasswordRequiredException" in names and str(exc).startswith("Wrong passphrase"):
        # core.ssh_client: the key did not decrypt with the passphrase given -
        # "Enter the passphrase" read as if none had been typed.
        return tr("The passphrase is wrong for this key. Type it again, or choose "
                  "another key file.")
    if "PasswordRequiredException" in names:
        return tr("The key file is protected by a passphrase. Enter the passphrase and "
                  "try again.")
    if "CloudSignInExpired" in names:
        return tr("Your sign-in to {service} expired or was revoked. Reconnect to sign in "
                  "again.").format(service=getattr(exc, "service", "") or tr("the service"))
    if "ProxyAuthError" in names:
        return tr("The proxy refused the login. Check the proxy user name and password.")
    if names & _AUTH_NAMES:
        return tr("The server refused the login. Check the user name and the password or "
                  "key, then try again.")

    # --- keyring ----------------------------------------------------------
    if names & _KEYRING_NAMES:
        return tr("The keyring did not store or return the secret ({reason}). Start or "
                  "unlock your keyring (SecretService, KWallet, KeePassXC) and try again."
                  ).format(reason=_own_text(exc) or tr("no keyring answered"))

    # --- SSH handshake (paramiko.SSHException by its text) ----------------
    if "SSHException" in names:
        text = str(exc)
        if text.startswith(_SSH_HANDSHAKE_TEXTS):
            # paramiko's start_client(timeout=...) returns at the time-out
            # without an error; the next call then says "No existing session".
            return tr("{host} did not finish the SSH handshake in time. Check that an SSH "
                      "server listens on that port and the network connection, then try "
                      "again.").format(host=host)
        if text.startswith("Error reading SSH protocol banner") and not (
            exc.__cause__ or exc.__context__
        ):
            return tr("{host} did not answer as an SSH server. Check the port and that an "
                      "SSH server runs there.").format(host=host)

    # --- time-outs --------------------------------------------------------
    if "SlowServerTimeout" in names:
        return tr("{host} is still connected but did not answer for a long time; it may "
                  "be busy or stuck. Try again later.").format(host=host)
    if names & _TIMEOUT_NAMES and "NewConnectionError" not in names:
        # urllib3's NewConnectionError subclasses ConnectTimeoutError, but
        # it is raised for every failed dial: what failed is its cause (a
        # refused port, an unknown host) further down the chain.
        return tr("{host} did not answer in time. Check the network connection and that "
                  "the server is running, then try again.").format(host=host)

    # --- connections ------------------------------------------------------
    if isinstance(exc, ConnectionRefusedError) or getattr(exc, "errno", None) == errno.ECONNREFUSED:
        return tr("{host} refused the connection. Check the host name and the port, and "
                  "that the service runs there.").format(host=host)
    if "gaierror" in names or (
        isinstance(exc, ConnectionError) and str(exc).startswith("Cannot resolve host")
    ):
        if subject:
            return tr("The host name {host} could not be resolved. Check its spelling and "
                      "the network connection (DNS).").format(host=subject)
        return tr("The host name could not be resolved. Check its spelling and the "
                  "network connection (DNS).")
    if names & _DROPPED_NAMES:
        return tr("The connection was closed by the other side. Reconnect and try again.")
    if "SSLCertVerificationError" in names:
        return tr("The server's certificate could not be verified ({reason}). Check the "
                  "host name; trust the certificate only if you know it."
                  ).format(reason=_own_text(exc))

    # --- file system --------------------------------------------------------
    if isinstance(exc, OSError) and exc.errno is not None:
        return _by_errno(exc, subject)
    return None
