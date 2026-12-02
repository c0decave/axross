"""A private D-Bus with the fake BlueZ (tests/fake_bluez.py) *and* the fake
OBEX daemon (tests/fake_obexd.py) on it - one bus that stands in for both
the system bus (``org.bluez``) and the session bus (``org.bluez.obex``).

``FakeObexdBus`` is tests/bluez_testkit.FakeBluezBus with a second service:
:meth:`obex` steers the OBEX fake as :meth:`command` steers BlueZ's. Skips
(pytest.skip) where dbus-daemon, jeepney or PyQt6.QtDBus is missing.
"""

from __future__ import annotations

import json
import os
import select
import subprocess
import sys
from pathlib import Path

from bluez_testkit import FakeBluezBus, _die_with_parent, wait_until

HERE = Path(__file__).resolve().parent
FAKE_OBEXD = HERE / "fake_obexd.py"


class FakeObexdBus(FakeBluezBus):
    def __init__(self, ready_timeout: float = 10) -> None:
        self.obexd: subprocess.Popen | None = None
        super().__init__(ready_timeout=ready_timeout)
        try:
            self.start_obexd()
        except BaseException:
            self.close()
            raise

    def start_obexd(self) -> None:
        env = dict(os.environ, DBUS_SESSION_BUS_ADDRESS=self.address)
        self.obexd = subprocess.Popen([sys.executable, str(FAKE_OBEXD)], env=env, text=True,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      preexec_fn=_die_with_parent)
        ready, _w, _x = select.select([self.obexd.stdout], [], [], self.ready_timeout)
        line = self.obexd.stdout.readline().strip() if ready else ""
        if line != "ready":
            err = self.obexd.stderr.read() if self.obexd.poll() is not None else ""
            self.kill_obexd()
            raise RuntimeError(f"the fake obexd did not start: {line!r} {err}")

    def kill_obexd(self) -> None:
        """obexd dies (or was never started)."""
        if self.obexd is not None and self.obexd.poll() is None:
            self.obexd.kill()
            self.obexd.wait(5)

    def obex(self, op: str, timeout: float = 60, **kw):
        from jeepney import DBusAddress, MessageType, new_method_call

        msg = new_method_call(DBusAddress("/org/axross/test", "org.bluez.obex",
                                          "org.axross.test.FakeObexd"),
                              "Command", "s", (json.dumps({"op": op, **kw}),))
        reply = self.control().send_and_get_reply(msg, timeout=timeout)
        if reply.header.message_type == MessageType.error:
            raise RuntimeError(f"fake obexd command {op} failed: {reply.body}")
        return json.loads(reply.body[0])

    def obex_calls(self, member: str | None = None) -> list[dict]:
        return [c for c in self.obex("calls") if member is None or c["member"] == member]

    def close(self) -> None:
        self.kill_obexd()
        if self.obexd is not None:
            for stream in (self.obexd.stdout, self.obexd.stderr):
                if stream is not None:
                    stream.close()
        super().close()


__all__ = ["FakeObexdBus", "wait_until"]
