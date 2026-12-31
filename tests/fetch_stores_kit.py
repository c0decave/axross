"""Shared set-up of the Google Play / App Store tests: the fake apkeep and ipatool
programs (tests/fixtures/fetch_app), a fake keyring, isolated settings and tool
folders. No store, no real tool and no network is ever used.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

import contextlib

from core.fetch_app import account, exttool, play, settings, store_settings
from tests import fetch_app_fixtures as F
from tests.apk_signing import make_signer

REAL_GLIBC_PROBLEM = exttool.glibc_problem
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "fetch_app"

#: Planted: these must never show up in a log, a file or an output of Fetch app.
EMAIL = "planted.user@example.org"
TOKEN = "aas_et/PLANTEDTOKEN0123456789abcdefghij"
OAUTH = "oauth2_4/PLANTEDOAUTH0123456789abcdefghij"
PASSWORD = "PLANTED-pw-7f3a9c"
APPLE_ID = "planted.apple@example.com"
CODE = "123456"


class FakeTool:
    """A copy of a fake program in a temp folder, with its shebang pointing at this Python."""

    def __init__(self, folder: Path, which: str, scenario: dict) -> None:
        text = (FIXTURES / f"fake_{which}.py").read_text()
        self.path = folder / which
        self.path.write_text(f"#!{sys.executable}\n" + text.split("\n", 1)[1])
        self.path.chmod(self.path.stat().st_mode | stat.S_IXUSR)
        self.scenario(scenario)

    def scenario(self, data: dict) -> None:
        Path(str(self.path) + ".json").write_text(json.dumps(data))

    def runs(self) -> list[dict]:
        try:
            return [json.loads(line) for line in Path(str(self.path) + ".log").read_text().splitlines()]
        except OSError:
            return []

    def stdin(self) -> str:
        try:
            return Path(str(self.path) + ".stdin").read_text()
        except OSError:
            return ""

    def child_pid(self) -> int:
        return int(Path(str(self.path) + ".child").read_text())


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:        # a zombie of ours is not alive
        with open(f"/proc/{pid}/stat") as handle:
            return handle.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return True


class FakeKeyring:
    def __init__(self) -> None:
        self.data: dict[tuple[str, str], str] = {}

    def install(self, monkeypatch, usable: bool = True) -> None:
        monkeypatch.setattr(account, "available", lambda: usable)
        monkeypatch.setattr(account, "store",
                            lambda n, v: usable and (self.data.__setitem__(n, v) or True))
        monkeypatch.setattr(account, "get", lambda n: self.data.get(n) if usable else None)
        monkeypatch.setattr(account, "remove", lambda n: self.data.pop(n, None) is not None)


@pytest.fixture(scope="module")
def dev():
    return make_signer("stores developer")


@pytest.fixture(scope="module")
def other_dev():
    return make_signer("another developer")


@pytest.fixture()
def env(tmp_path, monkeypatch):
    """Settings, data and keyring in the temp folder; privacy state cleared."""
    from core.fetch_app import privacy

    cfg = tmp_path / "cfg"
    cfg.mkdir()
    monkeypatch.setattr(settings, "CONFIG_DIR", cfg)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.delenv("AXROSS_SECURITY_MODE", raising=False)
    monkeypatch.setattr(exttool, "glibc_problem", lambda pin, version_text=None: "")   # any build host
    from core import security_mode as SM

    monkeypatch.setattr(SM, "_CURRENT", SM.NORMAL)
    ring = FakeKeyring()
    ring.install(monkeypatch)
    play._session.clear()
    privacy.forget_all()
    store_settings.forget_key()
    store_settings._gui_thread = None
    yield tmp_path
    play._session.clear()
    privacy.forget_all()
    store_settings.forget_key()
    store_settings._gui_thread = None


def turn_on(store: str = "google") -> store_settings.StoreSettings:
    cfg = store_settings.load()
    cfg.flags(store).enabled = True
    cfg.acknowledge(store)
    store_settings.save(cfg)
    return cfg


def apk_file(folder: Path, name: str, signer, **kw) -> str:
    kw.setdefault("package", "org.demo.app")
    kw.setdefault("version_name", "3.1")
    kw.setdefault("version_code", 31)
    path = folder / name
    path.write_bytes(F.make_apk(signer, schemes=(1, 2, 3), **kw))
    return str(path)


def use_fakes(monkeypatch, **tools: FakeTool) -> None:
    """Make exttool hand out the fake programs instead of the pinned downloads."""
    real = exttool.prepare

    @contextlib.contextmanager
    def fake(pin, path=None):
        if pin.name in tools:
            yield exttool.Launch(str(tools[pin.name].path), "0" * 64)
        else:
            with real(pin, path) as launch:
                yield launch

    monkeypatch.setattr(exttool, "prepare", fake)


def accepting_fetch(*args, **kwargs):
    """play.fetch as a user who looks at the first-use fingerprint and accepts it."""
    from core.fetch_app.releases import SignerUnknown

    kwargs.setdefault("confirm_acquire", lambda package: True)
    try:
        return play.fetch(*args, **kwargs)
    except SignerUnknown as exc:
        return play.fetch(*args, **{**kwargs, "accept_signer": exc.fingerprint, "acquired": True})
