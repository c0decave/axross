"""A changed host key can be replaced: "Remove old key and trust the new one".

The user's report: adding an SFTP host, axross said the host key of
192.168.56.104 had changed and stopped - no way to say "the server was
reinstalled, take the new key". Now the GUI's host-key question
(core.host_key_change.asks_about_changed_host_keys) is asked about a
changed key too; its REPLACE_HOST_KEY takes the old keys of exactly this
host and port out of known_hosts (backup first, one atomic rename, mode
kept), adds the new key as a first trust does, and connects again
accepting only that very key. Every other caller - a script's ``lambda e:
True``, the headless MCP server's None - still gets HostKeyMismatchError
and known_hosts stays as it is.

Every test uses a temporary known_hosts file, never ~/.ssh.
"""

from __future__ import annotations

import logging
import os
import shlex
import stat
import sys

import paramiko
import pytest

from core import host_key_change
from core.host_key_change import (
    REPLACE_HOST_KEY,
    KnownHostsWriteRefused,
    asks_about_changed_host_keys,
    old_host_keys,
    replace_known_host_key,
    stored_host_keys,
)
from core.profiles import ConnectionProfile
from core.scp_client import SCPSession
from core.ssh_client import (
    HostKeyChangedAgainError,
    HostKeyMismatchError,
    SSHSession,
    UnknownHostKeyError,
)
from tests import sftp_testkit
from tests.sftp_testkit import SftpServer, _host_key
from tests.test_ssh_known_hosts_file_is_kept import _posix_shell

_OLD_RSA = paramiko.RSAKey.generate(1024)
_THIRD_RSA = paramiko.RSAKey.generate(1024)
_ECDSA = paramiko.ECDSAKey.generate()
_ECDSA_384 = paramiko.ECDSAKey.generate(bits=384)
_OTHER_HOST_KEY = paramiko.ECDSAKey.generate()


def _line(host: str, key: paramiko.PKey) -> str:
    return f"{host} {key.get_name()} {key.get_base64()}\n"


def _fp(key: paramiko.PKey) -> str:
    return host_key_change.fingerprint_sha256(key)


def _backups(path):
    return sorted(p for p in path.parent.iterdir() if ".axross-bak-" in p.name)


def _leftovers(path):
    return sorted(p for p in path.parent.iterdir() if p.name.startswith(f".{path.name}.axross-"))


@asks_about_changed_host_keys
def _replace(err):
    _replace.asked.append(err)
    return REPLACE_HOST_KEY


@asks_about_changed_host_keys
def _cancel(err):
    _cancel.asked.append(err)
    return False


@pytest.fixture(autouse=True)
def _reset_answers():
    _replace.asked = []
    _cancel.asked = []


# -- known_hosts editing (no server) -------------------------------------------


def _replace_file(path, aliases, new_key):
    shown = old_host_keys(stored_host_keys(path, aliases), new_key)
    return replace_known_host_key(path, aliases, new_key, shown)


def test_happy_plain_host_only_its_line_changes_and_a_backup_is_written(tmp_path):
    kh = tmp_path / "known_hosts"
    original = (
        "# kept comment\n"
        + _line("other.example", _OLD_RSA)
        + _line("192.168.56.104", _OLD_RSA)
        + _line("192.168.56.105", _OTHER_HOST_KEY)
    )
    kh.write_text(original)
    os.chmod(kh, 0o640)
    backup = _replace_file(kh, ["192.168.56.104"], _host_key())
    assert kh.read_text() == (
        "# kept comment\n"
        + _line("other.example", _OLD_RSA)
        + _line("192.168.56.105", _OTHER_HOST_KEY)
        + _line("192.168.56.104", _host_key())
    )
    assert backup.read_text() == original
    assert _backups(kh) == [backup]
    assert stat.S_IMODE(kh.stat().st_mode) == 0o640
    assert _leftovers(kh) == []


def test_happy_hashed_entries_are_found_and_the_new_one_is_hashed(tmp_path):
    kh = tmp_path / "known_hosts"
    other = _line(paramiko.HostKeys.hash_host("other.example"), _OLD_RSA)
    ours = _line(paramiko.HostKeys.hash_host("server.example"), _OLD_RSA)
    kh.write_text(other + ours)
    _replace_file(kh, ["server.example"], _host_key())
    lines = kh.read_text().splitlines(keepends=True)
    assert lines[0] == other and len(lines) == 2
    name, key_type, blob = lines[1].split()
    assert name.startswith("|1|") and name != ours.split()[0]
    assert paramiko.HostKeys.hash_host("server.example", name) == name
    assert (key_type, blob) == (_host_key().get_name(), _host_key().get_base64())


def test_happy_bracketed_port_only_that_port_is_touched(tmp_path):
    kh = tmp_path / "known_hosts"
    port22 = _line("h.example", _OLD_RSA)
    other_port = _line("[h.example]:2200", _OLD_RSA)
    kh.write_text(port22 + _line("[h.example]:2222", _OLD_RSA) + other_port)
    _replace_file(kh, ["[h.example]:2222"], _host_key())
    assert kh.read_text() == port22 + other_port + _line("[h.example]:2222", _host_key())


def test_edge_other_key_types_stay_while_one_of_the_new_type_is_on_record(tmp_path):
    kh = tmp_path / "known_hosts"
    ecdsa = _line("h.example", _ECDSA)
    kh.write_text(_line("h.example", _OLD_RSA) + ecdsa)
    _replace_file(kh, ["h.example"], _host_key())
    assert kh.read_text() == ecdsa + _line("h.example", _host_key())


def test_edge_without_a_key_of_the_new_type_every_old_type_mismatches(tmp_path):
    # The server was offered the stored types first and showed none of them.
    kh = tmp_path / "known_hosts"
    keep = _line("other.example", _ECDSA)
    kh.write_text(_line("h.example", _ECDSA) + keep + _line("h.example", _ECDSA_384))
    shown = old_host_keys(stored_host_keys(kh, ["h.example"]), _host_key())
    assert [(k.line, k.key_type) for k in shown] == [
        (1, _ECDSA.get_name()), (3, _ECDSA_384.get_name())]
    replace_known_host_key(kh, ["h.example"], _host_key(), shown)
    assert kh.read_text() == keep + _line("h.example", _host_key())


def test_edge_a_line_naming_more_hosts_keeps_the_others(tmp_path):
    kh = tmp_path / "known_hosts"
    kh.write_text(f"h.example,10.0.0.7 {_OLD_RSA.get_name()} {_OLD_RSA.get_base64()} c@x\n")
    _replace_file(kh, ["h.example"], _host_key())
    assert kh.read_text() == (
        f"10.0.0.7 {_OLD_RSA.get_name()} {_OLD_RSA.get_base64()} c@x\n"
        + _line("h.example", _host_key()))


def test_edge_marker_lines_and_comments_are_left_alone(tmp_path):
    kh = tmp_path / "known_hosts"
    revoked = f"@revoked * {_line('', _THIRD_RSA).strip()}\n"
    ca = f"@cert-authority h.example {_line('', _ECDSA).strip()}\n"
    kh.write_text("# c\n" + revoked + ca + _line("h.example", _OLD_RSA))
    _replace_file(kh, ["h.example"], _host_key())
    assert kh.read_text() == "# c\n" + revoked + ca + _line("h.example", _host_key())


def test_edge_host_names_match_regardless_of_case(tmp_path):
    kh = tmp_path / "known_hosts"
    kh.write_text(_line("Server.Example", _OLD_RSA))
    _replace_file(kh, ["server.example", "Server.Example"], _host_key())
    assert kh.read_text() == _line("server.example", _host_key())


def test_edge_a_symlinked_known_hosts_stays_a_symlink(tmp_path):
    real = tmp_path / "dotfiles" / "known_hosts"
    real.parent.mkdir()
    real.write_text(_line("h.example", _OLD_RSA))
    link = tmp_path / "known_hosts"
    link.symlink_to(real)
    _replace_file(link, ["h.example"], _host_key())
    assert link.is_symlink()
    assert real.read_text() == _line("h.example", _host_key())


def test_sad_a_read_only_file_is_refused_and_nothing_changes(tmp_path):
    kh = tmp_path / "known_hosts"
    original = _line("h.example", _OLD_RSA)
    kh.write_text(original)
    os.chmod(kh, 0o444)
    with pytest.raises(KnownHostsWriteRefused, match="read-only"):
        _replace_file(kh, ["h.example"], _host_key())
    assert kh.read_text() == original
    assert _backups(kh) == [] and _leftovers(kh) == []


def test_sad_a_file_without_write_bits_is_refused_even_for_root(tmp_path, monkeypatch):
    """root may write to anything (access() says yes): a file its owner made
    read-only still stays as it is."""
    kh = tmp_path / "known_hosts"
    original = _line("h.example", _OLD_RSA)
    kh.write_text(original)
    os.chmod(kh, 0o444)
    monkeypatch.setattr(host_key_change.os, "access", lambda *_a, **_k: True)
    with pytest.raises(KnownHostsWriteRefused, match="read-only"):
        _replace_file(kh, ["h.example"], _host_key())
    assert kh.read_text() == original and _backups(kh) == []


def test_edge_a_line_already_holding_the_new_key_stays_where_it_is(tmp_path):
    # paramiko uses the first key of a type: the old one, a mismatch.
    kh = tmp_path / "known_hosts"
    new_line = _line("h.example", _host_key())
    tail = _line("x.example", _ECDSA)
    kh.write_text(_line("h.example", _OLD_RSA) + new_line + tail)
    shown = old_host_keys(stored_host_keys(kh, ["h.example"]), _host_key())
    assert [k.line for k in shown] == [1]
    replace_known_host_key(kh, ["h.example"], _host_key(), shown)
    assert kh.read_text() == new_line + tail


def test_sad_a_file_changed_since_the_question_is_refused(tmp_path):
    kh = tmp_path / "known_hosts"
    kh.write_text(_line("h.example", _OLD_RSA))
    shown = old_host_keys(stored_host_keys(kh, ["h.example"]), _host_key())
    changed = _line("x.example", _ECDSA) + _line("h.example", _OLD_RSA)
    kh.write_text(changed)  # (the old key moved to line 2 meanwhile)
    with pytest.raises(KnownHostsWriteRefused, match="changed since"):
        replace_known_host_key(kh, ["h.example"], _host_key(), shown)
    assert kh.read_text() == changed and _backups(kh) == []


def test_sad_a_failed_rename_leaves_no_trace(tmp_path, monkeypatch):
    kh = tmp_path / "known_hosts"
    original = _line("h.example", _OLD_RSA)
    kh.write_text(original)

    def boom(*_a, **_k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(host_key_change.os, "replace", boom)
    with pytest.raises(KnownHostsWriteRefused, match="could not be written"):
        _replace_file(kh, ["h.example"], _host_key())
    assert kh.read_text() == original
    assert _backups(kh) == [] and _leftovers(kh) == []


# -- through a connect (a paramiko server) -------------------------------------


@pytest.fixture
def server(tmp_path):
    (tmp_path / "srv").mkdir()
    srv = SftpServer(str(tmp_path / "srv"))
    try:
        yield srv
    finally:
        srv.close()


def _alias(srv) -> str:
    return f"[127.0.0.1]:{srv.port}"


def _session(kind, srv, kh, monkeypatch, **profile):
    fields = dict(name="t", protocol=kind, host="127.0.0.1", port=srv.port, username="u")
    fields.update(profile)
    if kind == "scp":
        monkeypatch.setattr(SCPSession, "_exec_raw", lambda self, *a, **k: _posix_shell(*a, **k))
        sess = SCPSession(ConnectionProfile(**fields))
    else:
        sess = SSHSession(ConnectionProfile(**fields))
    sess._known_hosts_path = kh
    return sess


def _connect(kind, srv, kh, answer, monkeypatch, **profile):
    sess = _session(kind, srv, kh, monkeypatch, **profile)
    try:
        sess.connect(password="pw", on_unknown_host=answer)
        return sess.transport.get_remote_server_key()
    finally:
        sess.disconnect()


KINDS = ["sftp", "scp"]


@pytest.mark.parametrize("kind", KINDS)
def test_e2e_replace_removes_the_old_key_and_connects(kind, server, tmp_path, monkeypatch,
                                                      caplog):
    kh = tmp_path / "known_hosts"
    keep = _line("other.example", _OLD_RSA)
    kh.write_text(keep + _line(_alias(server), _OLD_RSA))
    with caplog.at_level(logging.INFO, logger="core.ssh_client"):
        assert _connect(kind, server, kh, _replace, monkeypatch) == _host_key()
    (err,) = _replace.asked
    assert isinstance(err, HostKeyMismatchError)
    assert (err.hostname, err.port, err.via) == ("127.0.0.1", server.port, "")
    assert [(k.path, k.line, k.fingerprint) for k in err.old_keys] == [(str(kh), 2, _fp(_OLD_RSA))]
    assert err.fingerprint_sha256 == _fp(_host_key())
    assert kh.read_text() == keep + _line(_alias(server), _host_key())
    assert len(_backups(kh)) == 1
    replaced = [r.getMessage() for r in caplog.records if "Replaced" in r.getMessage()]
    assert len(replaced) == 1
    assert _fp(_OLD_RSA) in replaced[0] and _fp(_host_key()) in replaced[0]
    assert str(tmp_path) not in replaced[0]
    # The next connect is a plain verified one: nothing asked.
    assert _connect(kind, server, kh, _replace, monkeypatch) == _host_key()
    assert len(_replace.asked) == 1


@pytest.mark.parametrize("kind", KINDS)
def test_sad_cancel_changes_nothing(kind, server, tmp_path, monkeypatch):
    kh = tmp_path / "known_hosts"
    original = _line(_alias(server), _OLD_RSA)
    kh.write_text(original)
    with pytest.raises(HostKeyMismatchError) as info:
        _connect(kind, server, kh, _cancel, monkeypatch)
    assert len(_cancel.asked) == 1 and info.value.declined is True
    assert kh.read_text() == original and _backups(kh) == []


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("answer", [None, lambda err: True, lambda err: REPLACE_HOST_KEY],
                         ids=["no-question", "unmarked-true", "unmarked-replace"])
def test_sad_a_question_without_the_mark_is_never_asked(kind, answer, server, tmp_path,
                                                         monkeypatch):
    """Scripts, the MCP server (None) and callbacks written for unknown keys
    keep the refusal: no silent replacement by a ``lambda e: True``."""
    kh = tmp_path / "known_hosts"
    original = _line(_alias(server), _OLD_RSA)
    kh.write_text(original)
    with pytest.raises(HostKeyMismatchError) as info:
        _connect(kind, server, kh, answer, monkeypatch)
    assert not getattr(info.value, "declined", False)
    assert kh.read_text() == original and _backups(kh) == []


@pytest.mark.parametrize("kind", KINDS)
def test_sad_a_marked_question_answering_true_does_not_replace(kind, server, tmp_path,
                                                                monkeypatch):
    kh = tmp_path / "known_hosts"
    original = _line(_alias(server), _OLD_RSA)
    kh.write_text(original)
    with pytest.raises(HostKeyMismatchError):
        _connect(kind, server, kh, asks_about_changed_host_keys(lambda err: True), monkeypatch)
    assert kh.read_text() == original


@pytest.mark.parametrize("kind", KINDS)
def test_sad_a_third_key_on_the_retry_is_refused(kind, server, tmp_path, monkeypatch):
    kh = tmp_path / "known_hosts"
    kh.write_text(_line(_alias(server), _OLD_RSA))
    presented = [_host_key(), _THIRD_RSA]
    monkeypatch.setattr(sftp_testkit, "_host_key",
                        lambda: presented.pop(0) if len(presented) > 1 else presented[0])
    with pytest.raises(HostKeyChangedAgainError) as info:
        _connect(kind, server, kh, _replace, monkeypatch)
    assert info.value.fingerprint_sha256 == _fp(_THIRD_RSA)
    assert len(_replace.asked) == 1  # never asked about the third key
    # What the user confirmed is stored, the third key is not.
    assert kh.read_text() == _line(_alias(server), _host_key())


@pytest.mark.parametrize("kind", KINDS)
def test_sad_a_read_only_known_hosts_fails_the_connect_and_changes_nothing(
        kind, server, tmp_path, monkeypatch):
    from core.user_errors import describe

    kh = tmp_path / "known_hosts"
    original = _line(_alias(server), _OLD_RSA)
    kh.write_text(original)
    os.chmod(kh, 0o400)
    with pytest.raises(KnownHostsWriteRefused) as info:
        _connect(kind, server, kh, _replace, monkeypatch)
    assert "read-only" in describe(info.value)
    assert kh.read_text() == original and _backups(kh) == []


@pytest.mark.parametrize("kind", KINDS)
def test_happy_the_jump_host_route_is_shown_and_replaced_through_it(kind, server, tmp_path,
                                                                     monkeypatch):
    """A ProxyCommand (a jump host: ``ssh -J``) reaches the host; the question
    names the route and the retry goes through it again."""
    relay = (
        "import os, socket, threading\n"
        f"s = socket.create_connection(('127.0.0.1', {server.port}))\n"
        "def up():\n"
        "    while True:\n"
        "        d = os.read(0, 65536)\n"
        "        if not d:\n"
        "            break\n"
        "        s.sendall(d)\n"
        "threading.Thread(target=up, daemon=True).start()\n"
        "while True:\n"
        "    d = s.recv(65536)\n"
        "    if not d:\n"
        "        break\n"
        "    os.write(1, d)\n"
    )
    command = shlex.join([sys.executable, "-c", relay])
    kh = tmp_path / "known_hosts"
    kh.write_text(_line("[target.example]:2222", _OLD_RSA))
    key = _connect(kind, server, kh, _replace, monkeypatch, host="target.example", port=2222,
                   proxy_command=command)
    assert key == _host_key()
    (err,) = _replace.asked
    # (the program's name only: the arguments of a ProxyCommand can hold a password)
    assert err.via and os.path.basename(sys.executable) in err.via
    assert "create_connection" not in err.via and sys.executable not in err.via
    assert (err.hostname, err.port) == ("target.example", 2222)
    assert kh.read_text() == _line("[target.example]:2222", _host_key())


def test_sad_the_headless_connect_refuses_without_asking(server, tmp_path, monkeypatch):
    """The MCP server connects with on_unknown_host=None (core.mcp_groups):
    a changed key stays a HostKeyMismatchError, known_hosts untouched."""
    from core.connection_manager import ConnectionManager

    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    kh = tmp_path / ".ssh" / "known_hosts"
    kh.parent.mkdir()
    original = _line(_alias(server), _OLD_RSA)
    kh.write_text(original)
    profile = ConnectionProfile(name="t", protocol="sftp", host="127.0.0.1", port=server.port,
                                username="u")
    with pytest.raises(HostKeyMismatchError):
        ConnectionManager().connect(profile, password="pw", on_unknown_host=None)
    assert kh.read_text() == original and _backups(kh) == []


def test_edge_an_unknown_host_is_still_the_trust_question(server, tmp_path, monkeypatch):
    kh = tmp_path / "known_hosts"
    asked = []
    _connect("sftp", server, kh, lambda err: asked.append(err) or True, monkeypatch)
    assert [type(e) for e in asked] == [UnknownHostKeyError]
    assert kh.read_text() == _line(_alias(server), _host_key())


# -- release review of 0.15.189: mutation survivors HK11, HK14, HK12, HK7 ---------------------------


@pytest.mark.parametrize("stored, asked", [("Server.Example", "server.example"),
                                           ("server.example", "SERVER.EXAMPLE")])
def test_edge_one_spelling_of_the_alias_finds_a_line_in_another_case(tmp_path, stored, asked):
    """HK11: OpenSSH compares plain host names without regard to case - with
    one alias only (the other test's list held both spellings)."""
    kh = tmp_path / "known_hosts"
    kh.write_text(_line(stored, _OLD_RSA))
    assert [k.line for k in stored_host_keys(kh, [asked])] == [1]


def test_edge_a_revoked_key_is_not_among_the_keys_replaced(tmp_path):
    """HK14: a host line whose key is @revoked is trusted by nobody: it is
    not shown as an old key, and the replacement leaves it alone."""
    kh = tmp_path / "known_hosts"
    revoked = f"@revoked * {_line('', _THIRD_RSA).strip()}\n"
    kh.write_text(revoked + _line("h.example", _THIRD_RSA) + _line("h.example", _OLD_RSA))
    stored = stored_host_keys(kh, ["h.example"])
    assert [k.line for k in stored] == [3]
    _replace_file(kh, ["h.example"], _host_key())
    assert kh.read_text() == revoked + _line("h.example", _THIRD_RSA) + _line("h.example",
                                                                               _host_key())


def test_sad_a_write_by_someone_else_during_the_replacement_is_refused(tmp_path, monkeypatch):
    """HK12: known_hosts changed after it was read and the new file written
    (another ssh adding a host): the rename would drop that line - refused,
    the other writer's file stays, no backup and no temp file are left."""
    kh = tmp_path / "known_hosts"
    kh.write_text(_line("h.example", _OLD_RSA))
    real_backup = host_key_change._backup
    theirs = _line("h.example", _OLD_RSA) + _line("added.example", _ECDSA)

    def backup_then_someone_writes(real, data, st):
        made = real_backup(real, data, st)
        real.write_text(theirs)
        return made

    monkeypatch.setattr(host_key_change, "_backup", backup_then_someone_writes)
    with pytest.raises(KnownHostsWriteRefused, match="changed while"):
        _replace_file(kh, ["h.example"], _host_key())
    assert kh.read_text() == theirs
    assert _backups(kh) == [] and _leftovers(kh) == []


def test_sad_the_pinned_retry_asks_nobody_even_when_the_entry_is_gone(tmp_path):
    """HK7: on the retry after a replacement only the confirmed key is
    accepted and nobody is asked - also when its known_hosts line is gone
    meanwhile (the trust question would else come up)."""
    from core.ssh_client import KnownHosts, verify_server_host_key

    kh = tmp_path / "known_hosts"
    kh.write_text("")
    profile = ConnectionProfile(name="p", host="h.example", port=22)

    class Session:
        _profile = profile
        _known_hosts_path = kh
        _pinned_host_key = _host_key()

        def _host_key_aliases(self):
            return ["h.example"]

        def trust_current_host_key(self):
            pytest.fail("trusted without a question")

    asked = []
    with pytest.raises(UnknownHostKeyError):
        verify_server_host_key(Session(), _host_key(), KnownHosts(), lambda e: asked.append(e)
                               or True)
    assert asked == []
