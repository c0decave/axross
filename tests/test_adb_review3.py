"""ADB after the third release review of 0.15.186 (each test failed before
its fix):

* R3-M2 - a connection to the adb server's own port (127.0.0.1:5037, "any
  phone" through the server) was not bound to the phone it found: after a
  replug a reconnect went on with whichever phone the server had then - a
  delete in a listing of phone A ran on phone B. Now it is bound as USB
  connections are: the reconnect reaches that phone or fails saying so;
* R3-L5 - with several phones and none ready, the chooser offered only
  rows it would not take and did not say why;
* R3-L6 - one kept-shell probe that did not answer (a phone busy right
  after boot) turned kept shells off for the connection's life; now a
  refusal does, a probe that does not answer only on its second time;
* the review-2 test of a stream closing beside a slow pull expected the
  close to come in step, which a slow link could make fail: the close now
  waits for 2 s of silence, not 2 s in all, while the link brings packets.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

adb = pytest.importorskip("core.adb_client")
if not adb.ADB_SHELL_AVAILABLE:  # pragma: no cover - optional dependency
    pytest.skip("adb-shell not installed", allow_module_level=True)

from core import adb_wire  # noqa: E402
from tests.adb_script_phone import Phone, Script, device, install, pkt  # noqa: E402
from tests.fake_adb_server import FakeAdbServer  # noqa: E402
from tests.fake_adbd import FakeAdbd, make_device_tree  # noqa: E402

USB = "usb:1-{n} product:panther model:Pixel_7 device:panther"


@pytest.fixture()
def key(tmp_path):
    path = tmp_path / "adbkey"
    adb.ensure_adb_key(str(path))
    return str(path)


# -- R3-M2 -----------------------------------------------------------------------------------

@pytest.fixture()
def two_phones(tmp_path, monkeypatch):
    phones = {}
    for serial, name in (("AAAA1111", "a"), ("BBBB2222", "b")):
        root = tmp_path / name
        make_device_tree(str(root))
        (root / "storage/emulated/0/Download" / f"only-on-{name}.txt").write_text(name)
        phones[serial] = FakeAdbd(str(root))
    server = FakeAdbServer([("AAAA1111", "device", phones["AAAA1111"], USB.format(n=1))])
    for k, v in server.env.items():
        monkeypatch.setenv(k, v)
    yield server, phones
    server.stop()
    for phone in phones.values():
        phone.stop()


def test_sad_a_reconnect_through_the_server_port_never_goes_to_another_phone(two_phones, key):
    server, phones = two_phones
    s = adb.AdbSession("127.0.0.1", server.port, adb_key_path=key)
    try:
        assert "only-on-a.txt" in [i.name for i in s.list_dir("/sdcard/Download")]
        # Phone A unplugged, phone B plugged in; the link to A is lost.
        server.devices = [("BBBB2222", "device", phones["BBBB2222"], USB.format(n=2))]
        s._dead = True
        with pytest.raises(OSError) as info:
            s.list_dir("/sdcard/Download")
        assert "AAAA1111" in str(info.value) and "another phone" in str(info.value)
        # A back: the session goes on with it.
        server.devices = [("AAAA1111", "device", phones["AAAA1111"], USB.format(n=1)),
                          ("BBBB2222", "device", phones["BBBB2222"], USB.format(n=2))]
        s._dead = True
        assert "only-on-a.txt" in [i.name for i in s.list_dir("/sdcard/Download")]
    finally:
        s.close()


# -- R3-L5 -----------------------------------------------------------------------------------

def test_sad_the_chooser_says_why_no_phone_can_be_picked():
    from PyQt6.QtWidgets import QApplication

    from core.adb_server import ServerDevice
    from ui.adb_device_chooser import AdbDeviceChooser

    app = QApplication.instance() or QApplication([])
    assert app is not None
    chooser = AdbDeviceChooser([ServerDevice("AAAA1111", "unauthorized", usb="1-1"),
                                ServerDevice("BBBB2222", "offline", usb="1-2")])
    try:
        text = chooser.why.text()
        assert not chooser.why.isHidden()
        assert "None of these phones can be used yet" in text
        assert "accept the USB debugging prompt" in text and "plug it in again" in text
        assert "unauthorized" in chooser.table.item(0, 0).toolTip()
    finally:
        chooser.close()


# -- R3-L6 -----------------------------------------------------------------------------------

class _BusyAtBoot(Phone):
    """The first shell:sh takes its input and never runs it (a phone busy
    right after its boot); every later one works."""

    def __init__(self, *a, **k) -> None:
        super().__init__(*a, **k)
        self.kept_opened = 0

    def _on(self, s, name, a0, a1, body):
        if name == "OPEN" and body == b"shell:sh\0":
            self.kept_opened += 1
            if self.kept_opened == 1:
                self.streams[a0] = {"mine": 1000 + a0, "kind": b"busy", "okay": None, "buf": b""}
                self.feed(pkt("OKAY", 1000 + a0, a0))
                return
        st = self.streams.get(a0)
        if st is not None and st["kind"] == b"busy":
            if name == "WRTE":
                self.feed(pkt("OKAY", st["mine"], a0))
            elif name == "CLSE":
                self.feed(pkt("CLSE", st["mine"], a0))
            return
        return super()._on(s, name, a0, a1, body)


def test_sad_one_slow_probe_does_not_turn_kept_shells_off(key, monkeypatch):
    phone = _BusyAtBoot(file_size=10, block_delay=0)
    install(adb, phone, monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=key, transport_timeout=1.5)
    try:
        assert s._shell("echo one").strip() == "one-shot"  # on a stream of its own
        assert not s._device.kept_off
        assert s._shell("echo two").strip() == "ok"  # a kept shell again
        assert s._shell("echo three").strip() == "ok"
        assert phone.kept_opened == 2 and not s._device.kept_off
    finally:
        s.close()


# -- the close in step on a slow link ----------------------------------------------------------

def test_sad_a_close_in_step_waits_while_the_link_brings_another_streams_packet():
    """Stream Y closes in step while stream X's 300 KB packet takes 3 s
    ahead of Y's CLSE: the link is not silent, so the close waits for it and
    comes in step (it gave up after 2 s in all before)."""
    s = Script()
    s.handler = lambda sc, name, a0, a1, body: sc.feed(pkt("OKAY", 200 + a0, a0)) \
        if name == "OPEN" else None
    d = device(s, timeout=30.0)
    x = d._open(b"sync:", 30.0, 30.0, None)
    y = d._open(b"sync:", 30.0, 30.0, None)
    packet = pkt("WRTE", x.remote_id, x.local_id, b"z" * 300_000)

    def trickle():
        for start in range(0, len(packet), 10_000):
            s.feed(packet[start:start + 10_000])
            time.sleep(0.1)  # 3 s in all
        s.feed(pkt("CLSE", y.remote_id, y.local_id))

    threading.Thread(target=trickle, daemon=True).start()
    assert adb_wire._drain(d, y)
    assert d.available and not d._io_manager.out_of_step
    cmd, _a0, _a1, data = d._io_manager.read([b"WRTE"], x)
    assert cmd == b"WRTE" and len(data) == 300_000


def test_sad_a_close_in_step_on_a_silent_link_gives_up_in_2_s():
    s = Script()
    s.handler = lambda sc, name, a0, a1, body: sc.feed(pkt("OKAY", 200 + a0, a0)) \
        if name == "OPEN" else None
    d = device(s, timeout=30.0)
    y = d._open(b"sync:", 30.0, 30.0, None)
    started = time.monotonic()
    assert not adb_wire._drain(d, y)  # the phone never answers its CLSE
    assert time.monotonic() - started < 4
