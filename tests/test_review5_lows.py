"""Release review 0.15.186, round 5: the lows.

* N5-L1: a tile decode on the worker held Python's lock (a PNG decode):
  the tiles are deflated pixels now, small, and inflating lets go of it.
* N5-L2: an SSH shell that arrived after its session closed stayed open
  on the server.
* N5-L3: a save's roll-back took an unreadable keyring entry for an absent
  one (and deleted it), and did not check its own writes.
* N5-L4: "Wait, Then Quit" with a keyring that never answers left no way
  to quit.
* N5-L5: a fold broke long Markdown links; Copy Text ate a space after the
  page's own zero-width space.
* N5-L6: the drawing child could read the parent's tokens in
  /proc/<ppid>/environ; it kept the display and the session bus.
* N5-L7: a wide HiDPI window cut a long page at ~6 500 px.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import QApplication  # noqa: E402

import ui  # noqa: E402,F401 - installs ui.markup_guard, as the program does

APP = QApplication.instance() or QApplication([])
ROOT = Path(__file__).resolve().parents[1]


def pump(until, seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        APP.processEvents()
        if until():
            return True
        time.sleep(0.005)
    return bool(until())


# -- N5-L1 -----------------------------------------------------------------------------------


def test_sad_a_dense_tile_is_inflated_on_the_worker_without_holding_pythons_lock():
    from core import rich_render as RR
    from ui.rendered_page import decode_tile

    # A dense page: every pixel different (coloured noise is what made a
    # PNG decode long).
    cells = "".join(f"<span style='background:#{(n * 2654435761) & 0xFFFFFF:06x}'>"
                    f"&#9608;</span>" for n in range(6000))
    result = RR.render("html", f"<p style='font-size:2px'>{cells}</p>" * 3, width=1000, dpr=2.0)
    tiles = result["tiles"]
    assert tiles and all(len(t) == 4 for t in tiles)
    assert all(t[3][0] * t[3][1] <= RR.TILE_PIXELS * 1.05 for t in tiles)  # small tiles
    # Inflated on a thread while this one counts: the counter hardly stops.
    ticks: list[float] = []
    done = threading.Event()

    def decode_all() -> None:
        for _ in range(5):
            for tile in tiles:
                assert not decode_tile(tile, 2.0).isNull()
        done.set()

    worker = threading.Thread(target=decode_all)
    worker.start()
    last = time.perf_counter()
    worst = 0.0
    while not done.is_set():
        now = time.perf_counter()
        worst = max(worst, now - last)
        last = now
        ticks.append(now)
        time.sleep(0.002)
    worker.join()
    assert worst < 0.1, f"this thread was held {worst:.3f} s by a decode"


# -- N5-L2 -----------------------------------------------------------------------------------


def test_sad_a_shell_closed_while_it_starts_is_closed_on_the_server_without_reads():
    from tests.test_terminal_here import FakeTransport
    from ui.terminal_widget import SSHTerminalSession

    class Slow(FakeTransport):
        def open_session(self):
            time.sleep(0.2)
            return super().open_session()

    transport = Slow()
    session = SSHTerminalSession(transport)
    session.start()
    session.close()  # (the pane closes: its read timer stops, nobody reads again)
    time.sleep(0.6)
    assert len(transport.channels) == 1 and transport.channels[0].closed
    # and closed already there, when it came before the close
    transport2 = FakeTransport()
    session2 = SSHTerminalSession(transport2)
    session2.start()
    assert pump(lambda: session2._start_box and "channel" in session2._start_box, 5)
    session2.close()
    assert transport2.channels[0].closed


# -- N5-L3 -----------------------------------------------------------------------------------


@pytest.fixture
def keyring_store(monkeypatch, tmp_path):
    keyring = pytest.importorskip("keyring")
    from core import credentials
    from core import profiles as P

    store: dict = {}
    state = {"fail_reads": 0, "lock_after": None, "writes": 0, "refuse": set()}

    def get(service, entry):
        if state["fail_reads"]:
            state["fail_reads"] -= 1
            raise RuntimeError("org.freedesktop.DBus.Error.NoReply")
        return store.get(entry)

    def put(service, entry, value):
        state["writes"] += 1
        if entry in state["refuse"] or (state["lock_after"] is not None
                                        and state["writes"] > state["lock_after"]):
            raise RuntimeError("the keyring is locked")
        store[entry] = value

    def delete(service, entry):
        if state["lock_after"] is not None and state["writes"] > state["lock_after"]:
            raise RuntimeError("the keyring is locked")
        store.pop(entry, None)

    monkeypatch.setattr(credentials, "_ensure_non_interactive_keyring", lambda: None)
    monkeypatch.setattr(credentials, "_keyring_usable", True)
    monkeypatch.setattr(keyring, "get_password", get)
    monkeypatch.setattr(keyring, "set_password", put)
    monkeypatch.setattr(keyring, "delete_password", delete)
    monkeypatch.setattr(P, "PROFILES_FILE", tmp_path / "profiles.json")
    return store, state


def test_sad_an_unreadable_entry_stops_the_save_before_anything_is_written(keyring_store):
    from core.credentials import secret_entry
    from core.profiles import ConnectionProfile, ProfileManager

    store, state = keyring_store
    manager = ProfileManager()
    old = ConnectionProfile(name="az", protocol="azure_blob", host="h", username="u",
                            azure_connection_string="OLD-CONN")
    manager.add(old, password=None)
    store["az"] = "OLD-PW"
    before = dict(store)
    new = ConnectionProfile(name="az", protocol="azure_blob", host="h", username="u",
                            azure_connection_string="NEW-CONN", azure_sas_token="SAS",
                            store_password=True)
    state["fail_reads"] = 1  # (one D-Bus NoReply on a read)
    with pytest.raises(RuntimeError, match="could not be read"):
        manager.add(new, password="NEW-PW")
    assert store == before  # nothing written, nothing deleted
    assert store["az"] == "OLD-PW" and store[secret_entry("az", "azure_connection_string")] \
        == "OLD-CONN"


def test_sad_a_keyring_that_locks_midway_is_said_to_hold_a_part_of_the_new_secrets(
        keyring_store):
    from core.profiles import ConnectionProfile, ProfileManager

    store, state = keyring_store
    manager = ProfileManager()
    store["box"] = "OLD-PW"
    new = ConnectionProfile(name="box", protocol="azure_blob", host="h", username="u",
                            azure_connection_string="NEW-CONN", store_password=True)
    state["lock_after"] = state["writes"] + 1  # the first write goes in, then it locks
    with pytest.raises(RuntimeError) as caught:
        manager.add(new, password="NEW-PW")
    assert "holds a part of the new secrets" in str(caught.value)
    assert "box" in str(caught.value)  # (the entry that could not be put back, named)


# -- N5-L4 -----------------------------------------------------------------------------------


def test_sad_a_second_quit_while_it_waits_for_the_keyring_asks_again_and_can_quit(
        tmp_path, monkeypatch):
    from unittest import mock

    from PyQt6.QtWidgets import QMessageBox

    from ui import background_task as BT
    from ui import main_window as MW

    with mock.patch("pathlib.Path.home", return_value=tmp_path):
        win = MW.MainWindow()
    win._reconnect_timer.stop()
    win._quit_with_transfers = True
    never = threading.Event()
    task = BT.keyring_task(win, lambda: never.wait(30), write=True, text="Saving x…")
    asked: list[str] = []
    answers = iter(["Wait, Then Quit", "Quit Anyway"])

    def exec_box(box):
        asked.append(box.text())
        wanted = next(answers)
        box._clicked = next(b for b in box.buttons() if b.text().replace("&", "") == wanted)
        return 0

    monkeypatch.setattr(QMessageBox, "exec", exec_box)
    monkeypatch.setattr(QMessageBox, "clickedButton", lambda box: box._clicked)
    try:
        win.show()
        win.close()
        assert win.isVisible() and len(asked) == 1
        win.close()  # File > Quit again: asked again, Quit Anyway quits
        assert len(asked) == 2 and "still waits" in asked[1]
        assert pump(lambda: not win.isVisible(), 5)
    finally:
        never.set()
        if task is not None:
            task._finish()
        win.deleteLater()


# -- N5-L5 -----------------------------------------------------------------------------------


def test_sad_a_long_markdown_link_stays_a_link_and_copy_keeps_the_pages_own_marks():
    from core import rich_prep as RP
    from core import rich_render as RR

    url = "https://bucket.example.invalid/object?X-Amz-Signature=" + "a1" * 330  # ~700 chars
    text = (f"[the file]({url}) and <{url}> and [ref][r]\n\n[r]: {url}\n\n"
            "zero​ width")
    prepared = RP.prepare_markdown(text)
    assert url in prepared.split("](")[1]  # (the destination kept whole)
    assert f"<{url}>" in prepared and f"[r]: {url}" in prepared
    result = RR.render("markdown", text, width=600)
    hrefs = {link[4] for link in result["links"]}
    assert hrefs == {url}, hrefs  # all three are links, to the whole URL
    assert "zero​ width" in result["text"]  # the page's own mark, its space kept
    long_run = "x" * 3000
    assert RP.FOLD_MARK in RP.prepare_markdown(long_run)  # (a long run still folds)


# -- N5-L6 -----------------------------------------------------------------------------------


def test_sad_the_parents_secrets_are_not_in_its_proc_environ_and_the_child_has_no_display():
    script = (
        "import os, subprocess, sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from core import rich_render as RR\n"
        "RR.render('html', '<p>x</p>', width=100)\n"
        "proc = open(f'/proc/{os.getpid()}/environ', 'rb').read()\n"
        "print('secret' if b'sk-very-secret' in proc or b':hunter2@' in proc else 'clean')\n"
        "print(os.environ['AXR_API_TOKEN'], os.environ['https_proxy'])\n"
        "env = RR.child_env()\n"
        "print(sorted(k for k in ('DISPLAY', 'WAYLAND_DISPLAY', 'XAUTHORITY', 'XDG_RUNTIME_DIR',"
        " 'AXR_API_TOKEN', 'https_proxy') if k in env))\n"
    )
    env = dict(os.environ, AXR_API_TOKEN="sk-very-secret",
               https_proxy="http://user:hunter2@proxy.invalid:3128",
               DISPLAY=":99", XAUTHORITY="/tmp/x", XDG_RUNTIME_DIR="/run/user/1")
    if not sys.platform.startswith("linux"):
        pytest.skip("/proc/<pid>/environ is Linux's")
    out = subprocess.run([sys.executable, "-c", script, str(ROOT)], env=env, capture_output=True,
                         text=True, timeout=120)
    lines = out.stdout.strip().splitlines()
    assert lines[0] == "clean", out.stderr[-2000:]
    assert lines[1] == "sk-very-secret http://user:hunter2@proxy.invalid:3128"  # still usable
    assert lines[2] == "[]"


# -- N5-L7 -----------------------------------------------------------------------------------


def test_sad_a_wide_hidpi_window_draws_as_much_of_a_long_page_as_a_narrow_one():
    from core import rich_render as RR

    page = "".join(f"<p>Paragraph {n} of a long page.</p>" for n in range(3000))
    result = RR.render("html", page, width=2500, dpr=2.0)
    # (cut at the tallest page, MAX_HEIGHT_PX - not at 6 500 px for its pixels)
    assert result["height"] >= RR.MAX_HEIGHT_PX - 1
