"""A known RSA host key is verified with a SHA-2 signature, over SCP as over SFTP.

Measured on Fedora 44 (paramiko 3.5): every SCP connect to a host whose RSA key
known_hosts holds ended in EOFError. paramiko's SSHClient puts the recorded key's
type first, "ssh-rsa" - a SHA-1 signature - and the server, which still offered it,
had to sign the key exchange with SHA-1, which Fedora's crypto policy refuses. SFTP
already put rsa-sha2-512/256 first (and paramiko 4 does it in SSHClient itself); SCP
now orders them so too, just before its key exchange. Here the server refuses SHA-1
as Fedora's OpenSSL does.
"""

from __future__ import annotations

import paramiko
import pytest

from core.profiles import ConnectionProfile
from core.scp_client import SCPSession
from core.ssh_client import SSHSession, prefer_host_key_algorithms
from core.telnet_client import SHELL_ENV
from tests.sftp_testkit import SftpServer, _host_key


@pytest.fixture
def server(tmp_path):
    (tmp_path / "srv").mkdir()
    srv = SftpServer(str(tmp_path / "srv"))
    try:
        yield srv
    finally:
        srv.close()


@pytest.fixture
def no_sha1_signatures(monkeypatch):
    """The server's RSA key signs no SHA-1 (Fedora's DEFAULT crypto policy)."""
    real = paramiko.RSAKey.sign_ssh_data
    asked: list = []

    def sign(self, data, algorithm=None):
        asked.append(algorithm)
        if algorithm in (None, "ssh-rsa"):
            raise ValueError("SHA1 signatures are disabled by the crypto policy")
        return real(self, data, algorithm)

    monkeypatch.setattr(paramiko.RSAKey, "sign_ssh_data", sign)
    return asked


def _known_hosts(tmp_path, srv):
    kh = tmp_path / "known_hosts"
    kh.write_text(f"[127.0.0.1]:{srv.port} ssh-rsa {_host_key().get_base64()}\n")
    return kh


def _profile(srv, protocol: str) -> ConnectionProfile:
    return ConnectionProfile(name="t", protocol=protocol, host="127.0.0.1", port=srv.port,
                             username="u")


def _posix_shell(cmd, timeout=None, stdin_data=None):
    if cmd.startswith(SHELL_ENV + " "):
        cmd = cmd[len(SHELL_ENV) + 1:]
    word = cmd.split()[0]
    if word == "echo":
        return "/home/u\n" if "$HOME" in cmd else cmd.split(" ", 1)[1], 0
    if word == "uname":
        return "Linux", 0
    return "", 0


def _connected(kind, srv, kh, monkeypatch):
    if kind == "scp":
        monkeypatch.setattr(SCPSession, "_exec_raw", lambda self, *a, **k: _posix_shell(*a, **k))
        sess = SCPSession(_profile(srv, "scp"))
    else:
        sess = SSHSession(_profile(srv, "sftp"))
    sess._known_hosts_path = kh
    sess.connect(password="pw", on_unknown_host=lambda err: False)
    return sess


@pytest.mark.parametrize("kind", ["scp", "sftp"])
def test_sad_a_known_rsa_key_connects_where_sha1_signatures_are_refused(
    kind, server, tmp_path, monkeypatch, no_sha1_signatures
):
    sess = _connected(kind, server, _known_hosts(tmp_path, server), monkeypatch)
    try:
        assert sess.connected
        assert sess.transport.host_key_type in ("rsa-sha2-512", "rsa-sha2-256")
    finally:
        sess.disconnect()
    assert "ssh-rsa" not in no_sha1_signatures


class _Options:
    def __init__(self, key_types):
        self.key_types = list(key_types)


class _Transport:
    def __init__(self, key_types):
        self.options = _Options(key_types)

    def get_security_options(self):
        return self.options


def test_happy_sha2_goes_before_the_sha1_type_sshclient_put_first():
    t = _Transport(["ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512",
                    "rsa-sha2-256"])
    prefer_host_key_algorithms(t, ("ssh-rsa",))
    assert t.options.key_types == ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-ed25519",
                                   "ecdsa-sha2-nistp256"]


def test_edge_other_key_types_keep_their_order_and_nothing_is_dropped():
    offered = ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]
    t = _Transport(offered)
    prefer_host_key_algorithms(t, ("ecdsa-sha2-nistp256",))
    assert t.options.key_types == ["ecdsa-sha2-nistp256", "ssh-ed25519", "rsa-sha2-512",
                                   "rsa-sha2-256", "ssh-rsa"]
    t = _Transport(offered)
    prefer_host_key_algorithms(t, ())
    assert t.options.key_types == offered
    t = _Transport(["ssh-ed25519", "rsa-sha2-512"])  # paramiko 4+: no SHA-1 at all
    prefer_host_key_algorithms(t, ("ssh-rsa",))
    assert t.options.key_types == ["rsa-sha2-512", "ssh-ed25519"]
