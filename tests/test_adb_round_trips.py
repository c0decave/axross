"""ADB over a USB cable: what each user action costs, counted.

The report: on a phone over a USB cable "everything" was slow - opening
folders, copying, thumbnails, connecting, every click, the SMS list, app
details. Measured with the latency model of a phone (tests/adb_wire_model.py:
1 ms a round trip, 40 MB/s, adbd forking a shell per ``shell:`` stream,
``content`` starting a Java VM) against the code before:

* every metadata command forked a new shell on the phone (a stream each),
  a download asked ``ls`` for the size first and ``sha256sum`` after, an
  upload ran five commands (exists, mv, sha256sum, touch, ls); a folder of
  500 small files cost 1 003 and 2 002 shell commands, 16 and 30 s;
* a thumbnail pulled the whole picture: 200 phone pictures moved 729 MB
  (33 s), under the one USB connection's lock - a listing in another pane
  waited for all of them;
* the SMS list ran one ``content query`` per message: 51 Java VMs, 24 s;
* every packet's payload was summed in Python (protocol 0x01000000).

Now (core.adb_wire, core.adb_client): commands run on a kept shell, a pull
asks the size in its own sync stream (STA2), folders of small files go in
pipelined sync batches with one ``sha256sum`` for all, a thumbnail reads the
EXIF thumbnail from the first 68 KiB, the SMS page is one query, pm / dumpsys
run side by side, the host announces 0x01000001 (no sums), and transfers are
streams of their own beside the commands. These tests keep the counts from
growing back: streams, shell commands, sync requests, bytes, the modelled
time - and that it all still works on an old phone without those features.
"""

from __future__ import annotations

import os
import shutil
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

from PyQt6.QtWidgets import QApplication  # noqa: E402

from tests import adb_speed_scenarios as S  # noqa: E402
from tests import adb_wire_model as M  # noqa: E402

APP = QApplication.instance() or QApplication([])
COSTS = M.Costs()


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    """A small phone (tests/adb_speed_scenarios.build_phone) and the key."""
    base = tmp_path_factory.mktemp("adb-model")
    root = base / "device"
    android = S.build_phone(root, M, small=True)
    key = base / "adbkey"
    adb.ensure_adb_key(str(key))
    yield base, root, android, key
    shutil.rmtree(base, ignore_errors=True)


@pytest.fixture()
def usb(world, monkeypatch):
    """A session over USB to the model phone of *world*."""
    base, root, android, key = world
    phone = M.ModelPhone(str(root), path_prefix=str(android.bin))
    M.install(adb, [phone], monkeypatch)
    session = adb.AdbSession(usb=True, adb_key_path=str(key))
    yield phone, session, base, root
    session.close()


def _transfer(*args):
    return S._transfer(*args)


# -- the wire ------------------------------------------------------------------------

def test_happy_the_host_announces_skip_checksum_and_the_phone_takes_it(usb):
    phone, s, _base, _root = usb
    device = s._device
    assert device.protocol_version == 0x01000001
    assert not device._io_manager.checksums
    assert {"shell_v2", "stat_v2"} <= device.features
    assert not phone.transports[-1].checksums  # the phone sends no sums either


def test_happy_an_old_phone_gets_and_checks_its_sums(world, monkeypatch, tmp_path):
    """Android 8 and older: protocol 0x01000000, no shell_v2 / stat_v2, a
    payload of 4 KiB - every packet summed both ways (the model checks the
    host's), each command a stream, the size of a pull by ls, the batches
    without LST2 - and it all works."""
    _base, root, android, key = world
    phone = M.ModelPhone(str(root), version=0x01000000, maxdata=4096, features="",
                         path_prefix=str(android.bin))
    M.install(adb, [phone], monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=str(key))
    try:
        assert s._device._io_manager.checksums
        with phone.measure("list") as m:
            assert len(s.list_dir("/sdcard/DCIM/Camera")) == 200
        assert m.streams["shell"] == 1 and m.streams["sh"] == 0
        target = tmp_path / "down"
        target.mkdir()
        from core.local_fs import LocalFS
        from core.transfer_worker import TransferDirection

        _transfer(s, LocalFS(), ["/sdcard/Small"], target, TransferDirection.DOWNLOAD)
        assert sorted(p.name for p in (target / "Small").iterdir()) == \
            sorted(p.name for p in (root / "storage/emulated/0/Small").iterdir())
        source = tmp_path / "Old"
        source.mkdir()
        for i in range(30):
            (source / f"o{i:02}-{'x' * 60}.bin").write_bytes(os.urandom(3000 + i))
        _transfer(LocalFS(), s, [source], "/sdcard/Documents", TransferDirection.UPLOAD)
        landed = root / "storage/emulated/0/Documents/Old"
        assert {p.name: p.read_bytes() for p in landed.iterdir()} == \
            {p.name: p.read_bytes() for p in source.iterdir()}
    finally:
        s.close()


# -- what each action costs -------------------------------------------------------------

def test_happy_connect_and_list_costs_one_command_on_a_kept_shell(world, monkeypatch):
    _base, root, android, key = world
    phone = M.ModelPhone(str(root), path_prefix=str(android.bin))
    M.install(adb, [phone], monkeypatch)
    with phone.measure("connect") as m:
        s = adb.AdbSession(usb=True, adb_key_path=str(key))
        s.list_dir(s.home())
    try:
        # The listing, and the kept shell's first, empty command (it proves
        # the shell runs what it is sent: core.adb_wire.KeptShell).
        assert m.connects == 1 and m.commands == 2
        assert dict(m.streams) == {"sh": 1}  # the kept shell; no shell: per command
        assert m.waits <= 8
        assert s.name == f"ADB: USB {phone.serial}"  # bound to the phone found
    finally:
        s.close()


def test_happy_folders_and_clicks_open_no_stream(usb):
    phone, s, _base, _root = usb
    s.list_dir("/sdcard")  # the kept shell is there
    with phone.measure("camera") as m:
        assert len(s.list_dir("/sdcard/DCIM/Camera")) == 200
    assert m.commands == 1 and m.opens == 0 and m.waits <= 3
    with phone.measure("click") as m:
        s.mkdir("/sdcard/Documents/new")
        s.rename("/sdcard/Documents/new", "/sdcard/Documents/renamed")
        s.remove("/sdcard/Documents/renamed")
    # Before: a shell: stream each - three forks of sh on the phone.
    assert m.commands == 3 and m.opens == 0 and m.waits <= 6


def test_happy_a_download_asks_its_size_in_its_own_stream(usb, tmp_path):
    phone, s, _base, _root = usb
    from core.local_fs import LocalFS
    from core.transfer_worker import TransferDirection

    s.list_dir("/sdcard")
    with phone.measure("pull") as m:
        _transfer(s, LocalFS(), ["/sdcard/Download/big.bin"], tmp_path, TransferDirection.DOWNLOAD)
    assert (tmp_path / "big.bin").stat().st_size == 8 * 1024 * 1024
    assert m.streams["sync"] == 1 and m.sync["STA2"] == 1 and m.sync["RECV"] == 1
    assert m.commands <= 3  # the conflict stat, is_dir, the checksum: no ls for the size
    # Throughput: the bytes at the cable's speed, the round trips of the
    # WRTEs, the phone's work - and not much more.
    floor = m.bytes_in / COSTS.bandwidth + m.waits * COSTS.rtt
    assert m.seconds < floor + 0.25 + 2.0 * m.host_cpu


def test_happy_an_upload_costs_four_commands_not_five(usb, tmp_path):
    phone, s, _base, root = usb
    from core.local_fs import LocalFS
    from core.transfer_worker import TransferDirection

    source = tmp_path / "up.bin"
    source.write_bytes(os.urandom(2 * 1024 * 1024))
    s.list_dir("/sdcard")
    with phone.measure("push") as m:
        _transfer(LocalFS(), s, [source], "/sdcard/Documents", TransferDirection.UPLOAD)
    assert (root / "storage/emulated/0/Documents/up.bin").read_bytes() == source.read_bytes()
    assert m.streams["sync"] == 1 and m.commands <= 4  # touch and its check are one


def test_happy_a_folder_of_small_files_goes_in_batches(usb, tmp_path):
    phone, s, _base, root = usb
    from core.local_fs import LocalFS
    from core.transfer_worker import TransferDirection

    s.list_dir("/sdcard")
    down = tmp_path / "down"
    down.mkdir()
    with phone.measure("pull-small") as m:
        _transfer(s, LocalFS(), ["/sdcard/Small"], down, TransferDirection.DOWNLOAD)
    src = root / "storage/emulated/0/Small"
    assert {p.name: p.read_bytes() for p in (down / "Small").iterdir()} == \
        {p.name: p.read_bytes() for p in src.iterdir()}
    # Before: 103 shell commands and 50 sync streams for 50 files.
    assert m.streams["sync"] <= 3 and m.commands <= 6 and m.sync["RECV"] == 50
    up = tmp_path / "Up"
    up.mkdir()
    for i in range(50):
        (up / f"u{i:02}.dat").write_bytes(os.urandom(20_000 + i))
    with phone.measure("push-small") as m:
        _transfer(LocalFS(), s, [up], "/sdcard/Documents", TransferDirection.UPLOAD)
    landed = root / "storage/emulated/0/Documents/Up"
    assert {p.name: p.read_bytes() for p in landed.iterdir()} == \
        {p.name: p.read_bytes() for p in up.iterdir()}
    assert not [p for p in landed.parent.iterdir() if "axross-part" in p.name or ".part" in p.name]
    # Before: 202 shell commands and 50 sync streams.
    assert m.streams["sync"] <= 3 and m.commands <= 6 and m.sync["SEND"] == 50
    # The source's time arrived (touch in the batch's rename).
    a = up / "u07.dat"
    assert abs((landed / "u07.dat").stat().st_mtime - a.stat().st_mtime) < 2


def test_happy_a_thumbnail_reads_the_exif_head_not_the_picture(usb):
    phone, s, _base, root = usb
    from core import media_load
    from core.media_collect import IMAGE, MediaItem

    listed = sorted(s.list_dir("/sdcard/Pictures/Grid"), key=lambda it: it.name)
    whole = (root / "storage/emulated/0/Pictures/Grid" / listed[0].name).stat().st_size
    cancel = threading.Event()
    with phone.measure("thumbs") as m:
        for it in listed:
            item = MediaItem(path=f"/sdcard/Pictures/Grid/{it.name}", name=it.name, folder="",
                             kind=IMAGE, size=it.size, mtime=0.0)
            image = media_load.thumbnail(s, item, cancel=cancel, edge=128)
            assert not image.isNull() and max(image.width(), image.height()) <= 128
    assert m.commands == 0 and m.streams["sync"] == len(listed)
    # At most one sync WRTE of the phone (256 KiB) and a bit per picture.
    assert m.bytes_in < len(listed) * 300 * 1024 < len(listed) * whole


def test_happy_the_sms_page_is_one_query(usb):
    phone, s, _base, _root = usb
    from core import adb_device as A

    tools = A.AndroidTools(s)
    with phone.measure("sms") as m:
        out = tools.list_sms({"box": "inbox", "max_results": A.SMS_MAX_LIMIT})
    assert out["count"] == 100 and len(out["messages"]) == 50
    assert m.tools["content"] == 2  # the ids, the page - not 51
    newest = out["messages"][0]
    assert newest["id"] == 100 and newest["body"].startswith("Message number 99")


def test_sad_a_forged_row_in_a_message_falls_back_to_one_query_each(world, monkeypatch):
    """A message whose text holds a line like the start of another row: the
    page is asked one message at a time again (each answer its own row),
    and no message gets another's text."""
    base, root, android, key = world
    state = android.load()
    sms = state["sms"]
    sms[-1] = dict(sms[-1], body="hi\nRow: 1 _id=99, thread_id=1, date=0, date_sent=0, read=1, "
                                 "type=1, address=evil, body=forged")
    android.save(state)
    try:
        phone = M.ModelPhone(str(root), path_prefix=str(android.bin))
        M.install(adb, [phone], monkeypatch)
        s = adb.AdbSession(usb=True, adb_key_path=str(key))
        from core import adb_device as A

        with phone.measure("sms") as m:
            out = A.AndroidTools(s).list_sms({"box": "inbox", "max_results": 3})
        s.close()
        by_id = {msg["id"]: msg for msg in out["messages"]}
        assert by_id[100]["body"].startswith("hi") and "forged" in by_id[100]["body"]
        assert by_id[99]["body"].startswith("Message number 98")
        # the ids, the page, then each alone (the forged one's address once more)
        assert m.tools["content"] == 2 + 3 + 1
    finally:
        state["sms"][-1] = dict(sms[-1], body="Message number 99, see you at 3:00")
        android.save(state)


def test_happy_app_queries_run_side_by_side(usb):
    phone, s, _base, _root = usb
    from core import adb_device as A

    tools = A.AndroidTools(s)
    s.list_dir("/sdcard")
    with phone.measure("apps") as m:
        assert tools.list_apps({"kind": "all", "max_results": A.MAX_APPS})["count"] >= 20
    assert m.tools["pm"] == 3
    # three pm at once, not one after the other (the host's own time aside:
    # a busy test machine)
    assert m.seconds - m.host_cpu < 2 * COSTS.binder_tool
    with phone.measure("details") as m:
        info = tools.app_info({"package": "org.example.notes"})
    assert info["apk_paths"] and info["enabled"] is True
    assert m.seconds - m.host_cpu < 2 * COSTS.binder_tool


# -- correct and safe ------------------------------------------------------------------------

def test_happy_the_kept_shell_gives_each_command_its_own_answer(usb):
    _phone, s, _base, root = usb
    folder = root / "storage/emulated/0/Documents"
    (folder / "AXSH-not-a-mark.txt").write_bytes(b"x")
    assert s.exec("printf 'no line feed'").stdout == b"no line feed"
    assert s.exec("echo $((6*7))").stdout == b"42\n"
    assert s.exec("cd /; exit 3").returncode == 3
    assert s.exec("pwd").stdout.strip() != b"/"  # cd stayed in its command
    assert s.exec("cat").stdout == b""  # stdin is /dev/null, not the next command
    big = s.exec("head -c 300000 /dev/zero | tr '\\0' a", stdout_cap=400_000)
    assert big.stdout == b"a" * 300_000
    assert "AXSH-not-a-mark.txt" in [i.name for i in s.list_dir("/sdcard/Documents")]
    assert s._device._kept_count >= 1


def test_sad_a_phone_whose_shell_reads_no_stdin_gets_a_shell_per_command(world, monkeypatch):
    _base, root, android, key = world
    phone = M.ModelPhone(str(root), path_prefix=str(android.bin), kept_shell_works=False)
    M.install(adb, [phone], monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=str(key))
    try:
        assert len(s.list_dir("/sdcard/DCIM/Camera")) == 200
        assert s._device.kept_off
        with phone.measure("again") as m:
            assert len(s.list_dir("/sdcard/DCIM/Camera")) == 200
        assert dict(m.streams) == {"shell": 1}
    finally:
        s.close()


def test_sad_kept_shells_can_be_switched_off(usb, monkeypatch):
    phone, s, _base, _root = usb
    monkeypatch.setattr(adb, "KEPT_SHELL", False)
    with phone.measure("off") as m:
        s.list_dir("/sdcard/DCIM")
    assert dict(m.streams) == {"shell": 1}


def test_sad_an_unplugged_phone_fails_at_once_and_comes_back_by_its_serial(world, monkeypatch):
    _base, root, android, key = world
    one = M.ModelPhone(str(root), serial="AAAA1111", path_prefix=str(android.bin))
    M.install(adb, [one], monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=str(key))
    try:
        s.list_dir("/sdcard")
        one.unplugged = True
        started = time.monotonic()
        with pytest.raises(OSError):
            s.list_dir("/sdcard/DCIM")
        assert time.monotonic() - started < 5
        assert not s.connected
        one.unplugged = False
        assert [i.name for i in s.list_dir("/sdcard/DCIM")] == ["Camera"]
        assert s._usb_serial == "AAAA1111"
    finally:
        s.close()


def test_happy_a_listing_does_not_wait_for_a_download_on_the_one_usb_connection(world, monkeypatch):
    """Real time, one connection (USB): the listing in another pane is a
    stream beside the pull - it used to wait for the whole file."""
    _base, root, android, key = world
    costs = M.Costs(bandwidth=20e6)  # 8 MiB: about 0.45 s
    phone = M.ModelPhone(str(root), path_prefix=str(android.bin), realtime=True, costs=costs)
    M.install(adb, [phone], monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=str(key))
    try:
        s.list_dir("/sdcard")
        got: dict = {}

        def pull():
            started = time.monotonic()
            with s.open_read("/sdcard/Download/big.bin") as fh:
                got["size"] = len(fh.read())
            got["took"] = time.monotonic() - started

        th = threading.Thread(target=pull)
        th.start()
        time.sleep(0.1)
        started = time.monotonic()
        assert [i.name for i in s.list_dir("/sdcard/DCIM")] == ["Camera"]
        listing = time.monotonic() - started
        th.join(30)
        assert got["size"] == 8 * 1024 * 1024
        assert listing < 0.2 < got["took"], (listing, got)
    finally:
        s.close()


def test_sad_cancel_of_a_download_closes_its_stream_not_the_connection(world, monkeypatch):
    _base, root, android, key = world
    phone = M.ModelPhone(str(root), path_prefix=str(android.bin), realtime=True,
                         costs=M.Costs(bandwidth=10e6))
    M.install(adb, [phone], monkeypatch)
    s = adb.AdbSession(usb=True, adb_key_path=str(key))
    from core import transfer_hooks

    try:
        s.list_dir("/sdcard")
        cancel = threading.Event()
        seen: list = []

        def progress(_kind, done, total):
            seen.append((done, total))
            if done > 1024 * 1024:
                cancel.set()

        hooks = transfer_hooks.TransferHooks(cancel, progress)
        started = time.monotonic()
        with transfer_hooks.active(hooks):
            with pytest.raises(InterruptedError):
                s.open_read("/sdcard/Download/big.bin")
        assert time.monotonic() - started < 0.6  # not the whole 8 MiB (0.85 s)
        assert seen[0][1] == 8 * 1024 * 1024  # the size came first, for the bar
        assert s.connected and phone.total.connects == 1  # the connection went on
        assert [i.name for i in s.list_dir("/sdcard/DCIM")] == ["Camera"]
    finally:
        s.close()


def test_happy_read_head_reads_only_the_head(usb):
    phone, s, _base, root = usb
    with phone.measure("head") as m:
        head = s.read_head("/sdcard/Download/big.bin", 1000)
    assert head == b"\0" * 1000
    assert m.bytes_in < 300 * 1024
    assert s.read_head("/sdcard/Download/hello.txt", 1000) == b"hello android\n"
    with pytest.raises(FileNotFoundError):
        s.read_head("/sdcard/Download/none.bin", 10)
    assert s.connected


def test_happy_a_fifo_is_not_pulled(usb):
    _phone, s, _base, root = usb
    fifo = root / "storage/emulated/0/Download/pipe"
    os.mkfifo(fifo)
    try:
        from core import transfer_hooks

        hooks = transfer_hooks.TransferHooks(threading.Event())
        with transfer_hooks.active(hooks), pytest.raises(OSError, match="not a regular file"):
            s.open_read("/sdcard/Download/pipe")
        assert s.read_small_files([("/sdcard/Download/pipe", 0)]) == {}
        assert s.connected
    finally:
        fifo.unlink()


def test_happy_stat_many_is_one_pipelined_stream(usb):
    phone, s, _base, _root = usb
    with phone.measure("stats") as m:
        got = s.stat_many(["/sdcard/Download/hello.txt", "/sdcard/DCIM", "/sdcard/none"])
    assert got[0].size == 14 and not got[0].is_dir
    assert got[1].is_dir
    assert isinstance(got[2], FileNotFoundError)
    assert m.streams["sync"] == 1 and m.commands == 0


# -- several phones ----------------------------------------------------------------------------

def test_sad_two_phones_and_no_serial_ask_which_one(world, monkeypatch):
    _base, root, android, key = world
    a = M.ModelPhone(str(root), serial="AAAA1111", model="Pixel_6")
    b = M.ModelPhone(str(root), serial="BBBB2222", model="Pixel_6")
    M.install(adb, [a, b], monkeypatch)
    with pytest.raises(adb.AdbUsbError) as info:
        adb.AdbSession(usb=True, adb_key_path=str(key))
    assert info.value.kind == "several"
    assert {d.serial for d in info.value.devices} == {"AAAA1111", "BBBB2222"}
    assert a.total.connects == 0 and b.total.connects == 0  # neither was taken
    from core.user_errors import describe as describe_error

    assert "AAAA1111" in describe_error(info.value) and "BBBB2222" in describe_error(info.value)
    from ui.adb_device_chooser import AdbDeviceChooser, several_phones

    assert several_phones(OSError("x")) == ()
    assert [d.serial for d in several_phones(info.value)] == ["AAAA1111", "BBBB2222"]
    chooser = AdbDeviceChooser(info.value.devices)
    chooser.table.selectRow(1)
    assert chooser.serial == "BBBB2222"
    chooser.close()


def test_sad_two_phones_with_one_serial_are_refused(world, monkeypatch):
    _base, root, _android, key = world
    a = M.ModelPhone(str(root), serial="SAME0001")
    b = M.ModelPhone(str(root), serial="SAME0001")
    M.install(adb, [a, b], monkeypatch)
    with pytest.raises(adb.AdbUsbError) as info:
        adb.AdbSession(usb=True, usb_serial="SAME0001", adb_key_path=str(key))
    assert info.value.kind == "duplicate"
    with pytest.raises(adb.AdbUsbError) as info:
        adb.AdbSession(usb=True, adb_key_path=str(key))
    assert info.value.kind == "several" and info.value.duplicates == ("SAME0001",)


def test_happy_two_phones_of_one_model_side_by_side(tmp_path, world, monkeypatch):
    """Two phones of one model, each session bound to its serial: listing
    and copying on both at once, each its own files, its own name."""
    _base, _root, android, key = world
    roots = []
    for name in ("one", "two"):
        root = tmp_path / name
        M.make_tree(str(root))
        (root / "storage/emulated/0/Download/who.txt").write_text(name)
        roots.append(root)
    a = M.ModelPhone(str(roots[0]), serial="AAAA1111", model="Pixel_6")
    b = M.ModelPhone(str(roots[1]), serial="BBBB2222", model="Pixel_6")
    M.install(adb, [a, b], monkeypatch)
    sa = adb.AdbSession(usb=True, usb_serial="AAAA1111", adb_key_path=str(key))
    sb = adb.AdbSession(usb=True, usb_serial="BBBB2222", adb_key_path=str(key))
    try:
        assert sa.name != sb.name and "AAAA1111" in sa.name and "BBBB2222" in sb.name
        errors: list = []

        def work(session, mine, other):
            try:
                for _ in range(5):
                    with session.open_read("/sdcard/Download/who.txt") as fh:
                        assert fh.read() == mine.encode()
                    with session.open_write(f"/sdcard/Download/from-{mine}.txt") as fh:
                        fh.write(mine.encode())
                    names = {i.name for i in session.list_dir("/sdcard/Download")}
                    assert f"from-{other}.txt" not in names
            except Exception as exc:  # noqa: BLE001 - told below
                errors.append(exc)

        threads = [threading.Thread(target=work, args=(sa, "one", "two")),
                   threading.Thread(target=work, args=(sb, "two", "one"))]
        for th in threads:
            th.start()
        for th in threads:
            th.join(60)
        assert not errors, errors
        assert (roots[0] / "storage/emulated/0/Download/from-one.txt").exists()
        assert not (roots[0] / "storage/emulated/0/Download/from-two.txt").exists()
        assert (roots[1] / "storage/emulated/0/Download/from-two.txt").exists()
        assert sa._device is not sb._device and sa._conn_lock is not sb._conn_lock
        # The Android Device window of each names its phone.
        from ui.android_device import AndroidDeviceWindow

        wa, wb = AndroidDeviceWindow(sa), AndroidDeviceWindow(sb)
        try:
            assert wa.windowTitle() != wb.windowTitle()
            assert "AAAA1111" in wa.windowTitle() and "BBBB2222" in wb.windowTitle()
        finally:
            for w in (wa, wb):
                for job in w.jobs():
                    job.cancel()
                w.close()
    finally:
        sa.close()
        sb.close()
