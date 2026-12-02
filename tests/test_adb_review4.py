"""ADB after the fourth release review of 0.15.186 (R4-L6, the kept-shell
part; the test failed before its fix).

A kept shell held back the last 38 bytes of an answer (the end mark may
be among them) and handed nothing to its caller until more had come: a
phone that trickled a byte a second held a command whose deadline was 3 s
for 36 s, one byte every 2.5 s for 90 s. The caller now sees every packet,
so the command's deadline holds; the close that follows waits 8 s at most
(core.adb_wire.DRAIN_MAX_S). Other panes' commands go on meanwhile and
close() of the session does not wait.
"""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

adb = pytest.importorskip("core.adb_client")
if not adb.ADB_SHELL_AVAILABLE:  # pragma: no cover - optional dependency
    pytest.skip("adb-shell not installed", allow_module_level=True)

from tests.adb_script_phone import Phone, install, pkt  # noqa: E402


class _Trickle(Phone):
    """A command holding the word "trickle" is answered one byte at a time,
    without end, on the kept shell; the phone never answers our CLSE."""

    gap = 1.0

    def _on(self, s, name, a0, a1, body):
        st = self.streams.get(a0)
        if name == "WRTE" and st is not None and st["kind"] == b"shell" and b"trickle" in body:
            self.feed(pkt("OKAY", st["mine"], a0))
            st["kind"] = b"evil"

            def drip():
                while not self.closed:
                    self.feed(pkt("WRTE", st["mine"], a0, b"."))
                    time.sleep(self.gap)

            threading.Thread(target=drip, daemon=True).start()
            return
        if st is not None and st["kind"] == b"evil":
            return  # neither OKAY nor CLSE is answered
        return super()._on(s, name, a0, a1, body)


@pytest.fixture()
def key(tmp_path):
    path = tmp_path / "adbkey"
    adb.ensure_adb_key(str(path))
    return str(path)


def test_sad_a_trickling_kept_shell_answer_keeps_to_the_command_deadline(key, monkeypatch):
    phone = _Trickle(file_size=10, block_delay=0)
    install(adb, phone, monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=key)
    try:
        assert s._shell("echo hi").strip() == "ok"
        done: dict = {}

        def victim():
            started = time.monotonic()
            try:
                with adb._command_timeout(3):
                    s._shell("trickle")
            except BaseException as exc:  # noqa: BLE001 - told below
                done["error"] = exc
            done["took"] = time.monotonic() - started

        others: list = []

        def pane_b():
            while "took" not in done:
                started = time.monotonic()
                assert s._shell("echo b").strip() == "ok"
                others.append(time.monotonic() - started)
                time.sleep(0.3)

        threads = [threading.Thread(target=victim), threading.Thread(target=pane_b)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(60)
        assert isinstance(done.get("error"), OSError)
        # The 3 s deadline, then the close's 8 s at most - not 36 s.
        assert done["took"] < 3 + 8 + 2, done["took"]
        assert others and max(others) < 2  # the other pane went on
        started = time.monotonic()
        s.close()
        assert time.monotonic() - started < 0.5
    finally:
        s.close()


class _TrickleProbe(Phone):
    """The kept shell's first, empty command (``( true ) ...``) is answered
    one byte a second, without end; everything else as usual."""

    def _on(self, s, name, a0, a1, body):
        st = self.streams.get(a0)
        if name == "WRTE" and st is not None and st["kind"] == b"shell" and b"( true )" in body:
            self.feed(pkt("OKAY", st["mine"], a0))
            st["kind"] = b"evil"

            def drip():
                while not self.closed and st["kind"] == b"evil":
                    self.feed(pkt("WRTE", st["mine"], a0, b"."))
                    time.sleep(1.0)

            threading.Thread(target=drip, daemon=True).start()
            return
        if st is not None and st["kind"] == b"evil":
            return  # neither OKAY nor CLSE is answered
        return super()._on(s, name, a0, a1, body)


def test_sad_a_trickling_answer_to_the_kept_shell_probe_is_a_probe_that_failed(key, monkeypatch):
    """R5-L7: the probe has a wall-clock deadline (PROBE_TIMEOUT, 5 s), so a
    phone trickling its answer no longer holds the connection's commands
    until close(); the command runs on a stream of its own."""
    phone = _TrickleProbe(file_size=10, block_delay=0)
    install(adb, phone, monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=key)
    try:
        done: dict = {}

        def first():
            started = time.monotonic()
            try:
                done["answer"] = s._shell("echo hi").strip()
            except BaseException as exc:  # noqa: BLE001 - told below
                done["error"] = exc
            done["took"] = time.monotonic() - started

        th = threading.Thread(target=first)
        th.start()
        th.join(30)
        assert not th.is_alive(), "the probe held the command"
        assert done.get("answer") == "one-shot", done
        assert done["took"] < 5 + 8 + 3  # the probe's 5 s, the close's 8 s at most
        assert s.connected
    finally:
        s.close()
