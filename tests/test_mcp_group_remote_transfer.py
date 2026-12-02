"""MCP capability groups ``remote`` and ``transfer``.

remote: remote_profiles (no secrets), remote_open (a saved profile becomes
an extra backend every tool can address with ``backend``), remote_close,
list_backends. Credentials come from the keyring only when the profile
stores them; anything that would need a prompt fails with a clear error.

transfer: transfer_copy / transfer_move between backends (mutating),
optionally resumable.

Remote ends are a RamFS profile (in-process memory) and the in-process
paramiko SFTP server from tests/sftp_testkit.py; no keyring is touched.
"""

from __future__ import annotations

import base64
import json
import os
import threading
import time

import pytest

from core import credentials
from core import mcp_server as M
from core import profiles as P
from core import security_mode
from core.local_fs import LocalFS
from core.profiles import ConnectionProfile
from tests import mcp_group_testkit as T

PW = "sftp-password-must-not-leak"
SAS = "SAS-TOKEN-must-not-leak"


@pytest.fixture(autouse=True)
def _no_keyring(monkeypatch):
    # core.credentials would swap the null keyring for SecretService; the
    # tests must never reach a real keyring.
    monkeypatch.setattr(credentials, "_keyring_checked", True)
    monkeypatch.setattr(credentials, "_keyring_usable", False)


@pytest.fixture(autouse=True)
def _fresh_connections():
    # One ConnectionManager per registry; close what a test left open.
    yield
    from core import mcp_groups

    for registry in list(mcp_groups.RemoteRegistry._live):
        registry.close_all()


def _write_profiles(path, profiles: list[dict]) -> None:
    path.write_text(json.dumps({p["name"]: p for p in profiles}))


@pytest.fixture
def saved(tmp_path, monkeypatch):
    path = tmp_path / "profiles.json"
    monkeypatch.setattr(P, "PROFILES_FILE", path)
    ram = ConnectionProfile(name="ram1", protocol="ramfs").to_dict()
    ram2 = ConnectionProfile(name="ram2", protocol="ramfs").to_dict()
    prod = ConnectionProfile(name="prod", protocol="ramfs", production=True).to_dict()
    drive = ConnectionProfile(name="drive", protocol="gdrive").to_dict()
    legacy = ConnectionProfile(name="old-ftp", protocol="ftp", host="127.0.0.1", port=1).to_dict()
    azure = ConnectionProfile(name="az", protocol="azure_blob", username="acct").to_dict()
    azure["azure_sas_token"] = SAS
    profiles = [ram, ram2, prod, drive, legacy, azure]
    _write_profiles(path, profiles)
    return path, profiles


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "root"
    r.mkdir()
    (r / "a.txt").write_bytes(b"alpha bytes\n")
    (r / "dir").mkdir()
    (r / "dir" / "x.txt").write_text("x\n")
    (r / "dir" / "sub").mkdir()
    (r / "dir" / "sub" / "y.txt").write_text("y\n")
    (tmp_path / "outside.txt").write_text("outside\n")
    return r


def _remote(root, write=False, extra=()):
    return T.build(root, {"remote", *extra}, allow_write=write)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


# -- remote: gating and listing ---------------------------------------------------


def test_happy_remote_tools_without_write(root, saved):
    tools = _remote(root)
    assert {"remote_profiles", "remote_open", "remote_close", "list_backends"} <= set(tools)
    assert "write_file" not in tools
    assert tools["list_backends"].group == "remote"
    assert "backend" in tools["list_dir"].schema["properties"]
    assert "backend" not in tools["remote_profiles"].schema["properties"]


def test_happy_profiles_are_listed_without_secrets(root, saved):
    out = T.call(_remote(root), "remote_profiles", {})
    by_name = {p["name"]: p for p in out["profiles"]}
    assert set(by_name) == {"ram1", "ram2", "prod", "drive", "old-ftp", "az"}
    assert by_name["ram1"]["protocol"] == "ramfs" and by_name["ram1"]["openable"] is True
    assert by_name["drive"]["openable"] is False and "browser" in by_name["drive"]["reason"]
    assert by_name["prod"]["production"] is True
    text = json.dumps(out)
    assert SAS not in text and "sas" not in text.lower()
    allowed = {"name", "protocol", "host", "port", "username", "auth_type", "store_password",
               "production", "open_as", "openable", "reason", "needs_secret", "protocol_name"}
    assert all(set(p) <= allowed for p in out["profiles"])


def test_happy_every_registered_protocol_is_listed_without_secrets(root, saved):
    from core.backend_registry import all_backends

    out = T.call(_remote(root), "remote_profiles", {})
    listed = {p["protocol"]: p for p in out["protocols"]}
    # every backend of the registry, as it is at run time - none left out
    assert set(listed) == {b.protocol_id for b in all_backends()}
    assert {"sftp", "nfs", "s3", "imap", "sqlite", "git", "ramfs"} <= set(listed)
    assert listed["sftp"]["credential"] == "ssh" and listed["sftp"]["default_port"] == 22
    assert all(set(p) == {"protocol", "name", "credential", "default_port", "is_local"}
               for p in out["protocols"])
    by_name = {p["name"]: p for p in out["profiles"]}
    assert by_name["ram1"]["protocol_name"] == listed["ramfs"]["name"]
    assert by_name["ram1"]["needs_secret"] is False
    assert SAS not in json.dumps(out)


def test_sad_a_profile_without_its_stored_password_needs_a_secret(root, tmp_path, monkeypatch):
    path = tmp_path / "profiles.json"
    monkeypatch.setattr(P, "PROFILES_FILE", path)
    locked = ConnectionProfile(name="box", protocol="sftp", host="h", username="u",
                               auth_type="password", store_password=False).to_dict()
    keyed = ConnectionProfile(name="keyed", protocol="sftp", host="h", username="u",
                              auth_type="key").to_dict()
    _write_profiles(path, [locked, keyed])
    out = T.call(_remote(root), "remote_profiles", {})
    by_name = {p["name"]: p for p in out["profiles"]}
    assert by_name["box"]["needs_secret"] is True and by_name["box"]["openable"] is False
    # (a key's passphrase: not known without reading the key, never stored - review L13)
    assert by_name["keyed"]["needs_secret"] is None


def test_edge_no_profiles_file(root, tmp_path, monkeypatch):
    monkeypatch.setattr(P, "PROFILES_FILE", tmp_path / "none.json")
    out = T.call(_remote(root), "remote_profiles", {})
    assert out["profiles"] == [] and out["protocols"]


# -- remote_open / addressing ------------------------------------------------------


def test_happy_open_and_address_a_profile(root, saved):
    tools = _remote(root, write=True)
    opened = T.call(tools, "remote_open", {"profile": "ram1"})
    bid = opened["backend"]
    assert bid == "profile:ram1" and opened["protocol"] == "ramfs" and opened["writable"] is True
    backends = {b["id"]: b for b in T.call(tools, "list_backends", {})}
    assert backends["local"]["is_default"] is True and backends["local"]["remote"] is False
    assert backends[bid]["remote"] is True and backends[bid]["profile"] == "ram1"
    # Remote paths are not confined to --mcp-root ...
    T.call(tools, "write_file", {"backend": bid, "path": "/note.txt", "content_b64": _b64(b"hi")})
    got = T.call(tools, "read_file", {"backend": bid, "path": "/note.txt"})
    assert base64.b64decode(got["content_b64"]) == b"hi"
    assert [e["name"] for e in T.call(tools, "list_dir", {"backend": bid, "path": "/"})] == [
        "note.txt"
    ]
    # ... the local backend still is.
    with pytest.raises(T.RpcError) as err:
        T.call(tools, "read_file", {"backend": "local", "path": str(root.parent / "outside.txt")})
    assert "escapes" in err.value.message


def test_edge_open_twice_reuses_the_backend(root, saved):
    tools = _remote(root)
    first = T.call(tools, "remote_open", {"profile": "ram1"})
    second = T.call(tools, "remote_open", {"profile": "ram1"})
    assert first["backend"] == second["backend"] and second["reused"] is True


def test_happy_close_forgets_the_backend(root, saved):
    tools = _remote(root)
    bid = T.call(tools, "remote_open", {"profile": "ram1"})["backend"]
    assert T.call(tools, "remote_close", {"backend": bid}) == {"backend": bid, "closed": True}
    with pytest.raises(T.RpcError) as err:
        T.call(tools, "list_dir", {"backend": bid, "path": "/"})
    assert "unknown backend" in err.value.message
    with pytest.raises(T.RpcError):
        T.call(tools, "remote_close", {"backend": bid})


def test_sad_unknown_profile_and_bad_args(root, saved):
    tools = _remote(root)
    with pytest.raises(T.RpcError) as err:
        T.call(tools, "remote_open", {"profile": "nope"})
    assert "nope" in err.value.message
    for args in ({}, {"profile": ""}, {"profile": 1}, {"profile": "ram1", "url": "sftp://x"}):
        with pytest.raises(T.RpcError) as err:
            T.call(tools, "remote_open", args)
        assert err.value.code == M.ERR_INVALID_PARAMS


def test_sad_oauth_profile_is_refused_before_connecting(root, saved, monkeypatch):
    from core.connection_manager import ConnectionManager

    monkeypatch.setattr(ConnectionManager, "connect", lambda *a, **k: pytest.fail("connected"))
    with pytest.raises(T.RpcError) as err:
        T.call(_remote(root), "remote_open", {"profile": "drive"})
    assert "interactive" in err.value.message


def test_sad_paranoid_mode_refuses_legacy_protocols(root, saved):
    security_mode.set_policy("paranoid")
    try:
        with pytest.raises(T.RpcError) as err:
            T.call(_remote(root), "remote_open", {"profile": "old-ftp"})
        assert "paranoid" in err.value.message
    finally:
        security_mode.set_policy("normal")


def test_sad_a_profile_that_opens_the_local_disk_is_refused(root, saved, monkeypatch):
    from core.connection_manager import ConnectionManager

    monkeypatch.setattr(ConnectionManager, "connect", lambda self, *a, **k: LocalFS())
    with pytest.raises(T.RpcError) as err:
        T.call(_remote(root), "remote_open", {"profile": "ram1"})
    assert "--mcp-root" in err.value.message
    assert [b["id"] for b in T.call(_remote(root), "list_backends", {})] == ["local"]


def test_sad_production_profile_is_read_only_over_mcp(root, saved, caplog):
    T.capture_audit(caplog)
    tools = _remote(root, write=True)
    opened = T.call(tools, "remote_open", {"profile": "prod"})
    assert opened["production"] is True and opened["writable"] is False
    assert T.call(tools, "list_dir", {"backend": opened["backend"], "path": "/"}) == []
    with pytest.raises(T.RpcError) as err:
        T.call(tools, "mkdir", {"backend": opened["backend"], "path": "/x"})
    assert "production" in err.value.message
    assert any("tool=create_directory outcome=refused" in ln for ln in T.audit_lines(caplog))


def test_edge_backends_are_scoped_per_http_session(root, saved):
    tools = _remote(root)
    bid = T.call(tools, "remote_open", {"profile": "ram1"}, session_id="A")["backend"]
    T.call(tools, "list_dir", {"backend": bid, "path": "/"}, session_id="A")
    with pytest.raises(T.RpcError):
        T.call(tools, "list_dir", {"backend": bid, "path": "/"}, session_id="B")
    assert [b["id"] for b in T.call(tools, "list_backends", {}, session_id="B")] == ["local"]


def test_edge_open_backend_cap(root, saved, monkeypatch):
    from core import mcp_groups

    monkeypatch.setattr(mcp_groups, "MAX_REMOTE_BACKENDS", 1)
    tools = _remote(root)
    T.call(tools, "remote_open", {"profile": "ram1"})
    with pytest.raises(T.RpcError) as err:
        T.call(tools, "remote_open", {"profile": "ram2"})
    assert "close_remote_profile" in err.value.message


def test_sad_archive_tools_refuse_a_remote_backend(root, saved):
    tools = _remote(root, write=True, extra=("archive",))
    bid = T.call(tools, "remote_open", {"profile": "ram1"})["backend"]
    with pytest.raises(T.RpcError) as err:
        T.call(tools, "archive_list", {"backend": bid, "path": "/x.zip"})
    # The local disk only: the tool takes no backend argument at all.
    assert "'backend' was unexpected" in err.value.message


# -- SFTP: credentials from the keyring, never a prompt ----------------------------


@pytest.fixture
def sftp(tmp_path, monkeypatch, saved):
    pytest.importorskip("paramiko")
    from tests.sftp_testkit import SftpServer, _host_key

    served = tmp_path / "served"
    served.mkdir()
    (served / "remote.txt").write_text("over sftp\n")
    server = SftpServer(str(served))
    path, profiles = saved
    profile = ConnectionProfile(
        name="sftp1", protocol="sftp", host="127.0.0.1", port=server.port, username="u",
        auth_type="password", store_password=True,
    ).to_dict()
    nopw = dict(profile, name="sftp-nopw", store_password=False)
    _write_profiles(path, [*profiles, profile, nopw])
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    try:
        yield server, home, _host_key()
    finally:
        server.close()


def _trust(home, server, key) -> None:
    line = f"[127.0.0.1]:{server.port} {key.get_name()} {key.get_base64()}\n"
    (home / ".ssh" / "known_hosts").write_text(line)


def test_sad_sftp_without_a_stored_password_fails_clearly(root, sftp):
    server, home, key = sftp
    _trust(home, server, key)
    with pytest.raises(T.RpcError) as err:
        T.call(_remote(root), "remote_open", {"profile": "sftp-nopw"})
    assert "password" in err.value.message and "GUI" in err.value.message


def test_sad_sftp_unknown_host_key_is_refused_not_prompted(root, sftp, monkeypatch):
    monkeypatch.setattr(ConnectionProfile, "get_password", lambda self: PW)
    with pytest.raises(T.RpcError) as err:
        T.call(_remote(root), "remote_open", {"profile": "sftp1"})
    assert "host key" in err.value.message and PW not in err.value.message
    assert not (sftp[1] / ".ssh" / "known_hosts").exists()  # nothing was trusted


def test_happy_sftp_with_keyring_password_and_known_host(root, sftp, monkeypatch, caplog):
    server, home, key = sftp
    _trust(home, server, key)
    monkeypatch.setattr(ConnectionProfile, "get_password", lambda self: PW)
    T.capture_audit(caplog)
    tools = _remote(root)
    opened = T.call(tools, "remote_open", {"profile": "sftp1"})
    listing = T.call(tools, "list_dir", {"backend": opened["backend"], "path": "/"})
    assert [e["name"] for e in listing] == ["remote.txt"]
    assert PW not in json.dumps(opened) + json.dumps(listing)
    assert not any(PW in ln for ln in T.audit_lines(caplog))


# -- transfer -------------------------------------------------------------------


def _tr(root, write=True):
    return T.build(root, {"remote", "transfer"}, allow_write=write)


def test_happy_transfer_tools_only_with_write(root, saved):
    assert not {"transfer_copy", "transfer_move"} & set(_tr(root, write=False))
    tools = _tr(root)
    assert "backend" not in tools["transfer_copy"].schema["properties"]
    assert {"src_backend", "dst_backend"} <= set(tools["transfer_copy"].schema["properties"])


def test_happy_copy_a_file_to_a_remote_and_back(root, saved, caplog):
    T.capture_audit(caplog)
    tools = _tr(root)
    bid = T.call(tools, "remote_open", {"profile": "ram1"})["backend"]
    out = T.call(
        tools, "transfer_copy", {"src": str(root / "a.txt"), "dst_backend": bid, "dst": "/a.txt"}
    )
    assert out["copied"] == 1 and out["entries"][0]["action"] == "copied"
    back = T.call(
        tools, "transfer_copy", {"src_backend": bid, "src": "/a.txt", "dst": str(root / "b.txt")}
    )
    assert back["copied"] == 1
    assert (root / "b.txt").read_bytes() == b"alpha bytes\n"
    lines = T.audit_lines(caplog)
    assert any("tool=copy_path_to_backend outcome=ok" in ln and "copied=1" in ln for ln in lines)


def test_happy_copy_a_tree_and_skip_existing(root, saved):
    tools = _tr(root)
    bid = T.call(tools, "remote_open", {"profile": "ram1"})["backend"]
    args = {"src": str(root / "dir"), "dst_backend": bid, "dst": "/dir"}
    first = T.call(tools, "transfer_copy", args)
    assert first["copied"] == 2
    names = {e["name"] for e in T.call(tools, "walk", {"backend": bid, "path": "/dir"})["entries"]}
    assert names == {"x.txt", "sub", "y.txt"}
    again = T.call(tools, "transfer_copy", args)
    assert again["copied"] == 0 and {e["reason"] for e in again["entries"]} == {"exists"}
    forced = T.call(tools, "transfer_copy", {**args, "overwrite": True})
    assert forced["copied"] == 2


def test_edge_tree_copy_caps_files(root, saved):
    tools = _tr(root)
    bid = T.call(tools, "remote_open", {"profile": "ram1"})["backend"]
    out = T.call(
        tools,
        "transfer_copy",
        {"src": str(root / "dir"), "dst_backend": bid, "dst": "/d", "max_files": 1},
    )
    assert out["copied"] == 1 and out["truncated"] is True


def test_happy_move_from_remote_to_local(root, saved):
    tools = _tr(root)
    bid = T.call(tools, "remote_open", {"profile": "ram1"})["backend"]
    T.call(tools, "write_file", {"backend": bid, "path": "/m.txt", "content_b64": _b64(b"moved")})
    out = T.call(
        tools, "transfer_move", {"src_backend": bid, "src": "/m.txt", "dst": str(root / "m.txt")}
    )
    assert out["bytes"] == 5
    assert (root / "m.txt").read_bytes() == b"moved"
    assert T.call(tools, "list_dir", {"backend": bid, "path": "/"}) == []


def test_sad_transfer_confinement_and_refusals(root, saved):
    tools = _tr(root)
    bid = T.call(tools, "remote_open", {"profile": "ram1"})["backend"]
    with pytest.raises(T.RpcError) as err:
        T.call(
            tools,
            "transfer_copy",
            {"src": str(root.parent / "outside.txt"), "dst_backend": bid, "dst": "/o"},
        )
    assert "escapes" in err.value.message
    T.call(tools, "write_file", {"backend": bid, "path": "/r.txt", "content_b64": _b64(b"r")})
    with pytest.raises(T.RpcError) as err:
        T.call(
            tools,
            "transfer_copy",
            {"src_backend": bid, "src": "/r.txt", "dst": str(root.parent / "planted.txt")},
        )
    assert "escapes" in err.value.message
    assert not (root.parent / "planted.txt").exists()
    with pytest.raises(T.RpcError) as err:
        T.call(
            tools,
            "transfer_copy",
            {"src": str(root / "a.txt"), "dst_backend": "profile:nope", "dst": "/a"},
        )
    assert "unknown backend" in err.value.message
    with pytest.raises(T.RpcError) as err:
        T.call(
            tools, "transfer_move", {"src": str(root / "dir"), "dst_backend": bid, "dst": "/dir"}
        )
    assert "file" in err.value.message
    assert (root / "dir").is_dir()
    with pytest.raises(T.RpcError) as err:
        T.call(tools, "transfer_copy", {"src": str(root / "a.txt"), "dst": str(root)})
    assert "root" in err.value.message


def test_sad_transfer_to_a_production_profile(root, saved):
    tools = _tr(root)
    bid = T.call(tools, "remote_open", {"profile": "prod"})["backend"]
    with pytest.raises(T.RpcError) as err:
        T.call(
            tools, "transfer_copy", {"src": str(root / "a.txt"), "dst_backend": bid, "dst": "/a"}
        )
    assert "production" in err.value.message


class _CancelAfter(threading.Event):
    """An event that reads as set from the *n*-th is_set() call on."""

    def __init__(self, n: int) -> None:
        super().__init__()
        self.calls = 0
        self.n = n

    def is_set(self) -> bool:
        self.calls += 1
        return self.calls >= self.n or super().is_set()


def test_happy_resumable_copy_resumes_after_a_cancel(root, saved):
    big = os.urandom(9 * 1024 * 1024)  # three 4 MiB segments
    (root / "big.bin").write_bytes(big)
    tools = _tr(root)
    args = {"src": str(root / "big.bin"), "dst": str(root / "copy.bin"), "resumable": True}
    with pytest.raises(M.CancelledError):
        T.run_handler(tools, "transfer_copy", args, cancel=_CancelAfter(4))
    # The partial copy sits beside the destination, never under its name
    # (round-3 review: a failing copy left the final name truncated).
    assert not (root / "copy.bin").exists()
    partial = [p for p in root.iterdir() if p.name.endswith(".axross-resume.part")]
    assert len(partial) == 1 and 0 < partial[0].stat().st_size < len(big)
    out = T.call(tools, "transfer_copy", args)
    entry = out["entries"][0]
    assert entry["action"] == "copied" and entry["resumed_segments"] >= 1
    assert (root / "copy.bin").read_bytes() == big
    assert not partial[0].exists()


# -- an ended HTTP session closes its connections -------------------------------------


def test_happy_ending_a_session_closes_its_profiles(root, saved):
    from core import mcp_groups

    tools = _remote(root)
    bid = T.call(tools, "remote_open", {"profile": "ram1"}, session_id="S1")["backend"]
    T.call(tools, "remote_open", {"profile": "ram2"}, session_id="S2")
    assert mcp_groups.RemoteRegistry.close_session("S1") == 1
    with pytest.raises(T.RpcError):
        T.call(tools, "list_dir", {"backend": bid, "path": "/"}, session_id="S1")
    assert [b["id"] for b in T.call(tools, "list_backends", {}, session_id="S2")][
        -1
    ] == "profile:ram2"


def test_edge_closing_an_unknown_session_is_a_no_op(root, saved):
    from core import mcp_groups

    _remote(root)
    assert mcp_groups.RemoteRegistry.close_session("never-opened") == 0


@pytest.mark.parametrize("how", ["drop", "evict"])
def test_happy_http_session_end_releases_remote_backends(how, monkeypatch):
    from core import mcp_groups
    from core import mcp_http

    ended: list[str] = []
    monkeypatch.setattr(
        mcp_groups.RemoteRegistry, "close_session", staticmethod(lambda sid: ended.append(sid) or 0)
    )
    sessions = mcp_http._SessionRegistry(idle_seconds=0.0 if how == "evict" else 60.0)
    sess = sessions.create()
    if how == "drop":
        assert sessions.drop(sess.session_id) is True
    else:
        assert sessions.evict_idle() == [sess.session_id]
    assert ended == [sess.session_id]


def test_happy_the_list_reads_no_secret_at_all(root, tmp_path, monkeypatch):
    path = tmp_path / "profiles.json"
    monkeypatch.setattr(P, "PROFILES_FILE", path)
    many = [ConnectionProfile(name=f"key{i}", protocol="sftp", host="h", username="u",
                              auth_type="key").to_dict() for i in range(200)]
    kept = ConnectionProfile(name="kept", protocol="sftp", host="h", username="u",
                             auth_type="password", store_password=True).to_dict()
    asked = ConnectionProfile(name="asked", protocol="sftp", host="h", username="u",
                              auth_type="password", store_password=False).to_dict()
    blob = ConnectionProfile(name="blob", protocol="azure_blob", username="acct").to_dict()
    proxied = ConnectionProfile(name="proxied", protocol="sftp", host="h", username="u",
                                auth_type="password", store_password=True,
                                store_proxy_password=True).to_dict()
    _write_profiles(path, many + [kept, asked, blob, proxied])
    reads = []
    # Every way a secret is read is trapped, with the keyring USABLE (with
    # it unusable, core.credentials never asks it, and a list that read
    # every password would pass): keyring itself, core.credentials, and
    # the names core.profiles bound at import (ConnectionProfile.
    # get_password() calls those, never core.credentials.get_password).
    import keyring

    monkeypatch.setattr(credentials, "_keyring_usable", True)

    def trap(*args, **kwargs):
        reads.append(args)
        raise AssertionError(f"a secret was read: {args!r}")

    monkeypatch.setattr(keyring, "get_password", trap)
    monkeypatch.setattr(keyring, "get_credential", trap)
    for module in (credentials, P):
        for fn in ("get_password", "get_secret", "get_proxy_password"):
            if hasattr(module, fn):
                monkeypatch.setattr(module, fn, trap)
    # (the trap itself traps: a profile's own reads reach it)
    with pytest.raises(AssertionError):
        P.ConnectionProfile.from_dict(kept).get_password()
    reads.clear()
    out = T.call(_remote(root), "remote_profiles", {})
    by_name = {p["name"]: p for p in out["profiles"]}
    assert len(by_name) == 204
    assert reads == [], "no keyring read, not even for presence"
    # a password kept in the keyring: whether it is there is not known
    assert by_name["kept"]["needs_secret"] is None and by_name["kept"]["openable"] is True
    # one never kept: it needs one, known without the keyring
    assert by_name["asked"]["needs_secret"] is True and by_name["asked"]["openable"] is False
    assert by_name["blob"]["needs_secret"] is None
    assert by_name["key0"]["needs_secret"] is None  # (whether its key wants a passphrase)


def test_sad_ten_opens_at_once_get_exactly_the_slots(root, tmp_path, monkeypatch):
    from core import mcp_groups
    from core.connection_manager import ConnectionManager

    path = tmp_path / "profiles.json"
    monkeypatch.setattr(P, "PROFILES_FILE", path)
    _write_profiles(path, [ConnectionProfile(name=f"r{i}", protocol="ramfs").to_dict()
                           for i in range(10)])
    real = ConnectionManager.connect
    gate = threading.Barrier(10, timeout=10)

    def slow_connect(self, *a, **k):
        try:
            gate.wait()
        except threading.BrokenBarrierError:
            pass
        return real(self, *a, **k)

    monkeypatch.setattr(ConnectionManager, "connect", slow_connect)
    tools = _remote(root)
    results = []

    def one(i):
        try:
            T.call(tools, "remote_open", {"profile": f"r{i}"})
            results.append("ok")
        except Exception as exc:  # noqa: BLE001 - counted
            results.append(str(exc))

    threads = [threading.Thread(target=one, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert results.count("ok") == mcp_groups.MAX_REMOTE_BACKENDS, results
    assert sum("at most" in r for r in results) == 10 - mcp_groups.MAX_REMOTE_BACKENDS


def test_sad_a_connect_given_up_is_closed_when_it_finishes(root, saved, monkeypatch):
    from core import mcp_groups
    from core.connection_manager import ConnectionManager

    release = threading.Event()
    started = threading.Event()
    real = ConnectionManager.connect
    released = []

    def slow_connect(self, *a, **k):
        started.set()
        release.wait(10)
        return real(self, *a, **k)

    real_release = ConnectionManager.release

    def watch_release(self, profile):
        released.append(profile.name)
        return real_release(self, profile)

    monkeypatch.setattr(ConnectionManager, "connect", slow_connect)
    monkeypatch.setattr(ConnectionManager, "release", watch_release)
    registry = mcp_groups.RemoteRegistry()
    errors = []

    def opener():
        try:
            registry.open("ram1")
        except Exception as exc:  # noqa: BLE001 - the given-up open
            errors.append(exc)

    t = threading.Thread(target=opener)
    t.start()
    assert started.wait(10)
    # given up while it connects: its slot is free at once
    assert registry.close("profile:ram1") is True
    release.set()
    t.join(10)
    assert errors and "given up" in str(errors[0])
    assert released == ["ram1"], "its late connection is closed"
    assert registry.entries() == []


def _slow_connects(monkeypatch):
    """ConnectionManager.connect held until the returned event is set;
    the names released are recorded."""
    from core.connection_manager import ConnectionManager

    release = threading.Event()
    started = threading.Event()
    released: list = []
    real = ConnectionManager.connect
    real_release = ConnectionManager.release

    def slow_connect(self, *a, **k):
        started.set()
        release.wait(20)
        return real(self, *a, **k)

    def watch_release(self, profile):
        released.append(profile.name)
        return real_release(self, profile)

    monkeypatch.setattr(ConnectionManager, "connect", slow_connect)
    monkeypatch.setattr(ConnectionManager, "release", watch_release)
    return started, release, released


def test_sad_a_cancel_or_the_time_limit_frees_the_slot_at_once(root, saved, monkeypatch):
    from core import mcp_groups
    from core.mcp_server import CancelledError

    started, release, released = _slow_connects(monkeypatch)
    registry = mcp_groups.RemoteRegistry()
    cancel = threading.Event()
    box = []

    def opener():
        try:
            registry.open("ram1", cancel=cancel)
        except Exception as exc:  # noqa: BLE001 - the cancelled open
            box.append(exc)

    t = threading.Thread(target=opener)
    t.start()
    assert started.wait(10)
    # the client's cancel (or the server's own time limit: the same event)
    t0 = time.monotonic()
    cancel.set()
    t.join(5)
    assert not t.is_alive() and time.monotonic() - t0 < 2.0, "the call returns at once"
    assert box and isinstance(box[0], CancelledError)
    # no longer being connected for the client; still counted until the
    # connect ends
    assert registry._connecting.get(registry._scope(), {}) == {}
    assert registry.in_flight() == 1
    release.set()
    deadline = time.monotonic() + 10
    while "ram1" not in released and time.monotonic() < deadline:
        time.sleep(0.05)
    assert released == ["ram1"], "the late connection is closed, never registered"
    assert registry.entries() == []


def test_sad_timed_out_connects_never_lock_the_other_tools(root, saved, monkeypatch):
    from core import mcp_groups, mcp_server

    started, release, _released = _slow_connects(monkeypatch)
    registry = mcp_groups.RemoteRegistry()
    threads = []
    for k in range(mcp_server.MAX_ABANDONED_WORKERS):
        cancel = threading.Event()

        def opener(c=cancel):
            try:
                registry.open("ram1", cancel=c)
            except Exception:  # noqa: BLE001 - every one given up
                pass

        t = threading.Thread(target=opener)
        t.start()
        if k == 0:
            assert started.wait(10)
        else:
            time.sleep(0.1)
        cancel.set()
        t.join(5)
        assert not t.is_alive()
        threads.append(t)
    # (each open again joined the first connect, still running: one
    # connect, not one a try)
    assert registry.in_flight() == 1
    # no call was left as a worker that "did not stop": local work goes on
    assert mcp_server._ABANDONED.refusal("list_dir", {"path": "/"}) is None
    # (the late connection ends, released, before the next test)
    release.set()
    deadline = time.monotonic() + 15
    while not _released and time.monotonic() < deadline:
        time.sleep(0.05)
    assert _released == ["ram1"]
    deadline = time.monotonic() + 5
    while registry.in_flight() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert registry.in_flight() == 0


def test_sad_a_dropped_session_gives_up_its_connects(root, saved, monkeypatch):
    from core import mcp_groups

    started, release, released = _slow_connects(monkeypatch)
    registry = mcp_groups.RemoteRegistry()
    errors = []

    def opener():
        try:
            registry.open("ram1")
        except Exception as exc:  # noqa: BLE001 - the given-up open
            errors.append(exc)

    t = threading.Thread(target=opener)
    t.start()
    assert started.wait(10)
    scope = registry._scope()
    mcp_groups.RemoteRegistry.close_session(scope)
    t.join(5)
    assert errors, "the waiting open ends with the session"
    release.set()
    deadline = time.monotonic() + 10
    while "ram1" not in released and time.monotonic() < deadline:
        time.sleep(0.05)
    assert released == ["ram1"]
    assert registry.entries() == []


@pytest.fixture
def many_ram(tmp_path, monkeypatch):
    path = tmp_path / "profiles.json"
    monkeypatch.setattr(P, "PROFILES_FILE", path)
    _write_profiles(path, [ConnectionProfile(name=f"r{i:02}", protocol="ramfs").to_dict()
                           for i in range(12)])
    return path


def test_sad_given_up_connects_still_count_toward_the_limit(root, many_ram, monkeypatch):
    from core import mcp_groups
    from core.connection_manager import ConnectionManager

    started, release, released = _slow_connects(monkeypatch)
    calls = []
    slow = ConnectionManager.connect
    monkeypatch.setattr(ConnectionManager, "connect",
                        lambda self, *a, **k: (calls.append(1), slow(self, *a, **k))[1])
    registry = mcp_groups.RemoteRegistry()
    refused = []
    # opens, each given up after 20 ms - more than the limit of them
    for i in range(12):
        cancel = threading.Event()
        threading.Timer(0.02, cancel.set).start()
        try:
            registry.open(f"r{i:02}", cancel=cancel)
        except Exception as exc:  # noqa: BLE001 - given up, or refused
            if "at most" in str(exc):
                refused.append(i)
    alive = [t for t in threading.enumerate() if t.name.startswith("mcp-connect-")]
    assert len(alive) <= mcp_groups.MAX_REMOTE_BACKENDS, len(alive)
    assert registry.in_flight() == mcp_groups.MAX_REMOTE_BACKENDS
    assert refused == list(range(mcp_groups.MAX_REMOTE_BACKENDS, 12))
    # once they end, the slots are free again
    release.set()
    deadline = time.monotonic() + 15
    while registry.in_flight() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert registry.in_flight() == 0
    assert sorted(released) == [f"r{i:02}" for i in range(mcp_groups.MAX_REMOTE_BACKENDS)]
    assert registry.open("r11")[0] == "profile:r11"
    assert len(calls) == mcp_groups.MAX_REMOTE_BACKENDS + 1


def test_happy_an_open_again_joins_its_given_up_connect(root, saved, monkeypatch):
    from core import mcp_groups
    from core.connection_manager import ConnectionManager

    started, release, released = _slow_connects(monkeypatch)
    calls = []
    slow = ConnectionManager.connect
    monkeypatch.setattr(ConnectionManager, "connect",
                        lambda self, *a, **k: (calls.append(1), slow(self, *a, **k))[1])
    registry = mcp_groups.RemoteRegistry()
    cancel = threading.Event()
    threading.Timer(0.05, cancel.set).start()
    with pytest.raises(Exception, match="given up"):
        registry.open("ram1", cancel=cancel)
    # tried again while the first connect still runs: it is taken up
    threading.Timer(0.2, release.set).start()
    bid, opened, reused = registry.open("ram1")
    assert bid == "profile:ram1" and not reused
    assert len(calls) == 1, "one connect"
    assert released == []
    assert [b for b, _ in registry.entries()] == ["profile:ram1"]


def test_sad_a_close_racing_the_end_of_a_connect_never_leaves_it_open(root, saved, monkeypatch):
    from core import mcp_groups
    from core.mcp_server import CancelledError

    registry = mcp_groups.RemoteRegistry()
    said = []
    real = mcp_groups._bound_remote_io

    def close_meanwhile(backend):
        # (the close comes after the connect, before it is registered)
        said.append(registry.close("profile:ram1"))
        return real(backend)

    monkeypatch.setattr(mcp_groups, "_bound_remote_io", close_meanwhile)
    with pytest.raises(CancelledError):
        registry.open("ram1")
    assert said == [True]
    assert registry.entries() == [], "closed means closed"


def test_sad_a_profile_named_unlike_its_key_is_neither_listed_nor_opened(root, tmp_path,
                                                                        monkeypatch):
    path = tmp_path / "profiles.json"
    monkeypatch.setattr(P, "PROFILES_FILE", path)
    a = ConnectionProfile(name="prod-db", protocol="ramfs").to_dict()
    b = ConnectionProfile(name="prod-db", protocol="ramfs", production=True).to_dict()
    c = ConnectionProfile(name="nas", protocol="ramfs").to_dict()
    # a hand-made file: key "keyA" says it is "prod-db"; a key with an
    # escape that reads as "nas"
    path.write_text(json.dumps({"keyA": a, "prod-db": b, "na\u001bs": c, "nas": c}))
    tools = _remote(root)
    out = T.call(tools, "remote_profiles", {})
    rows = {p["name"]: p for p in out["profiles"]}
    assert set(rows) == {"prod-db", "nas"}
    assert rows["prod-db"]["production"] is True, "the row is the profile its name opens"
    assert out["left_out"] == 2
    for name in ("keyA", "na\x1bs"):
        with pytest.raises(T.RpcError):
            T.call(tools, "remote_open", {"profile": name})
    assert T.call(tools, "remote_open", {"profile": "prod-db"})["production"] is True


def test_edge_the_profile_list_comes_in_pages(root, tmp_path, monkeypatch):
    from core import mcp_groups

    path = tmp_path / "profiles.json"
    monkeypatch.setattr(P, "PROFILES_FILE", path)
    n = mcp_groups.PROFILE_PAGE * 2 + 500
    _write_profiles(path, [ConnectionProfile(name=f"p{i:05}", protocol="ramfs").to_dict()
                           for i in range(n)])
    tools = _remote(root)
    names, offset, pages = [], 0, 0
    while offset is not None:
        out = T.call(tools, "remote_profiles", {"offset": offset})
        assert len(json.dumps(out)) < 2 * 1024 * 1024, "a page stays small"
        assert ("protocols" in out) == (pages == 0)
        assert out["total"] == n
        names += [p["name"] for p in out["profiles"]]
        offset = out["next_offset"]
        pages += 1
    assert pages == 3 and names == sorted(names) and len(names) == n
    with pytest.raises(T.RpcError):
        T.call(tools, "remote_profiles", {"max_profiles": mcp_groups.PROFILE_PAGE + 1})


def test_sad_a_profile_file_too_big_to_read_is_said(root, tmp_path, monkeypatch):
    path = tmp_path / "profiles.json"
    monkeypatch.setattr(P, "PROFILES_FILE", path)
    path.write_text("{" + " " * (P.MAX_PROFILES_FILE_BYTES + 10) + "}")
    out = T.call(_remote(root), "remote_profiles", {})
    assert out["profiles"] == [] and out["incomplete"] is True


# -- release review 0.15.186: M3, L10, L12, L14 --------------------------------------------------


def _connect_threads() -> int:
    return sum(t.name.startswith("mcp-connect-") for t in threading.enumerate())


def test_sad_dropped_sessions_never_pile_up_connects_past_the_process_cap(root, many_ram,
                                                                         monkeypatch):
    # (review M3: a client that opens 8 slow connects, drops its HTTP session
    # and starts a new one, six times, left 48 connect threads running - the
    # dropped session's given-up connects stopped counting while they ran)
    from core import mcp_groups

    started, release, _released = _slow_connects(monkeypatch)
    registry = mcp_groups.RemoteRegistry()
    before = _connect_threads()
    refused: list[str] = []
    try:
        for k in range(6):
            sid = f"churn-{k}-{time.monotonic_ns()}"
            waiting = []

            def opener(i, sid=sid):
                M._current_session_id.set(sid)
                try:
                    registry.open(f"r{i:02}", cancel=threading.Event())
                except Exception as exc:  # noqa: BLE001 - given up, or refused
                    if "at most" in str(exc):
                        refused.append(str(exc))

            for i in range(mcp_groups.MAX_REMOTE_BACKENDS):
                t = threading.Thread(target=opener, args=(i,), daemon=True)
                t.start()
                waiting.append(t)
            time.sleep(0.2)
            mcp_groups.RemoteRegistry.close_session(sid)  # the client drops its session
            for t in waiting:
                t.join(5)
            running = _connect_threads() - before
            assert running <= mcp_groups.MAX_RUNNING_CONNECTS, (
                f"{running} connect threads after {k + 1} dropped sessions")
        assert refused and all("connects may run" in r for r in refused), refused[:3]
        assert mcp_groups.running_connects() == mcp_groups.MAX_RUNNING_CONNECTS
    finally:
        release.set()
    deadline = time.monotonic() + 15
    while mcp_groups.running_connects() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert mcp_groups.running_connects() == 0, "counted until they really ended - then free"
    M._current_session_id.set(None)
    assert registry.open("r00")[0] == "profile:r00"


def test_sad_an_open_after_a_given_up_connect_decided_is_never_told_given_up(root, saved,
                                                                             monkeypatch):
    # (review L10: an open nobody cancelled joined a given-up connect that had
    # already decided to release its connection, and failed "was given up")
    from core import mcp_groups
    from core.connection_manager import ConnectionManager
    from core.mcp_server import CancelledError

    go, releasing, release_go = threading.Event(), threading.Event(), threading.Event()
    real_connect, real_release = ConnectionManager.connect, ConnectionManager.release
    connects = []

    def connect(self, *a, **k):
        connects.append(1)
        go.wait(10)
        return real_connect(self, *a, **k)

    def slow_release(self, profile):
        releasing.set()
        release_go.wait(10)  # (a close over the network)
        return real_release(self, profile)

    monkeypatch.setattr(ConnectionManager, "connect", connect)
    monkeypatch.setattr(ConnectionManager, "release", slow_release)
    registry = mcp_groups.RemoteRegistry()
    cancel = threading.Event()
    threading.Timer(0.05, cancel.set).start()
    with pytest.raises(CancelledError):
        registry.open("ram1", cancel=cancel)
    go.set()
    assert releasing.wait(10), "the given-up connect releases what it opened"
    box = []

    def second():
        try:
            box.append(registry.open("ram1", cancel=threading.Event()))
        except Exception as exc:  # noqa: BLE001 - what the test is about
            box.append(exc)

    t = threading.Thread(target=second)
    t.start()
    time.sleep(0.2)
    monkeypatch.setattr(ConnectionManager, "release", real_release)
    release_go.set()
    t.join(10)
    assert box and isinstance(box[0], tuple), box
    assert box[0][0] == "profile:ram1" and len(connects) == 2, "a connect of its own"
    assert [b for b, _ in registry.entries()] == ["profile:ram1"]


def test_sad_a_cancel_after_the_connect_registered_is_never_told_given_up(root, saved,
                                                                         monkeypatch):
    # (review N-L3: the cancel came after the connect had registered its
    # connection, before its thread ended - the open said "was given up" and
    # the connection stayed open and registered)
    from core import mcp_groups
    from core.mcp_server import CancelledError

    cancel, seen = threading.Event(), threading.Event()

    class Box(dict):
        def __setitem__(self, key, value):
            if key == "ok":  # (registered: the cancel comes now, before done)
                cancel.set()
                assert seen.wait(10), "the waiting open saw the cancel"
            super().__setitem__(key, value)

    class Slot(mcp_groups._Connecting):
        def __init__(self, cancel=None):
            super().__init__(cancel)
            self.box = Box()

        @property
        def abandoned(self):
            given_up = super().abandoned
            if given_up and self.decided:
                seen.set()
            return given_up

    monkeypatch.setattr(mcp_groups, "_Connecting", Slot)
    registry = mcp_groups.RemoteRegistry()
    try:
        bid, opened, reused = registry.open("ram1", cancel=cancel)
    except CancelledError as exc:
        pytest.fail(f"told given up for a connection it registered: {exc}")
    assert (bid, reused) == ("profile:ram1", False)
    assert [(b, o) for b, o in registry.entries()] == [("profile:ram1", opened)]
    deadline = time.monotonic() + 10
    while mcp_groups.running_connects() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert mcp_groups.running_connects() == 0 and registry.in_flight() == 0, "nothing lingers"
    assert registry.close("profile:ram1") is True and registry.entries() == []
    # (a cancel before the connect decided still gives it up)
    monkeypatch.setattr(mcp_groups, "_Connecting", mcp_groups._Connecting)
    early = threading.Event()
    early.set()
    with pytest.raises(CancelledError):
        registry.open("ram1", cancel=early)
    deadline = time.monotonic() + 10
    while mcp_groups.running_connects() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert registry.entries() == [] and registry.in_flight() == 0
    assert mcp_groups.running_connects() == 0


def test_sad_a_close_right_after_a_connect_registered_closes_it(root, saved, monkeypatch):
    # (a close after the connect registered its connection, before its thread
    # ended, gave up the slot and said "closed" - the connection stayed open)
    from core import mcp_groups
    from core.connection_manager import ConnectionManager

    registry = mcp_groups.RemoteRegistry()
    said, released = [], []
    real_release = ConnectionManager.release
    monkeypatch.setattr(ConnectionManager, "release",
                        lambda self, p: (released.append(p.name), real_release(self, p))[1])

    class Box(dict):
        def __setitem__(self, key, value):
            if key == "ok":  # (registered: the thread is about to end)
                said.append(registry.close("profile:ram1"))
            super().__setitem__(key, value)

    class Slot(mcp_groups._Connecting):
        def __init__(self, cancel=None):
            super().__init__(cancel)
            self.box = Box()

    monkeypatch.setattr(mcp_groups, "_Connecting", Slot)
    registry.open("ram1")
    assert said == [True]
    assert registry.entries() == [], "closed means closed"
    assert released == ["ram1"]


@pytest.mark.parametrize("name", ["prod\u200b", "evil\u202egnp.exe", "a\u2066b\u2069",
                                  "x\u200dy", "soft\u00adhyphen", "line\u2028sep"])
def test_sad_a_profile_name_that_reads_as_another_is_neither_listed_nor_opened(
        root, tmp_path, monkeypatch, name):
    # (review L12: bidi and zero-width characters passed: "prod\u200b" listed as "prod")
    path = tmp_path / "profiles.json"
    monkeypatch.setattr(P, "PROFILES_FILE", path)
    _write_profiles(path, [ConnectionProfile(name=name, protocol="ramfs").to_dict(),
                           ConnectionProfile(name="plain", protocol="ramfs").to_dict()])
    tools = _remote(root)
    out = T.call(tools, "remote_profiles", {})
    assert [p["name"] for p in out["profiles"]] == ["plain"]
    assert out["left_out"] == 1
    with pytest.raises(T.RpcError, match="bidi or zero-width"):
        T.call(tools, "remote_open", {"profile": name})


def test_sad_profiles_a_sandbox_hides_are_not_counted_nor_cut_a_page_short(root, tmp_path,
                                                                           monkeypatch):
    # (review L14: the gate ran after paging - total and left_out told how many
    # were hidden, and a page came back short with a next_offset)
    from core import mcp_groups

    path = tmp_path / "profiles.json"
    monkeypatch.setattr(P, "PROFILES_FILE", path)
    rows = [ConnectionProfile(name=f"hidden{i}", protocol="sftp", host="secret.example",
                              username="u", auth_type="key").to_dict() for i in range(5)]
    rows += [ConnectionProfile(name=f"shown{i}", protocol="ramfs").to_dict() for i in range(3)]
    rows.append(ConnectionProfile(name="hiddenbad", protocol="sftp", host="secret.example",
                                  username="u", auth_type="key").to_dict())
    rows[-1]["name"] = "other"  # (also a key problem: still not counted - it is hidden)
    path.write_text(json.dumps({**{r["name"]: r for r in rows[:-1]}, "hiddenbad": rows[-1]}))

    def gate(profile):
        if getattr(profile, "host", "") == "secret.example":
            raise PermissionError("not an allowed host")

    tools = T.build(root, {"remote"}, remote_registry=mcp_groups.RemoteRegistry(gate=gate))
    first = T.call(tools, "remote_profiles", {"max_profiles": 2})
    assert [p["name"] for p in first["profiles"]] == ["shown0", "shown1"]
    assert first["total"] == 3 and first["left_out"] == 0 and first["next_offset"] == 2
    second = T.call(tools, "remote_profiles", {"offset": 2, "max_profiles": 2})
    assert [p["name"] for p in second["profiles"]] == ["shown2"]
    assert second["next_offset"] is None
    assert "secret.example" not in json.dumps([first, second])
