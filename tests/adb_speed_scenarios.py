"""The ADB actions of a user on a phone over a USB cable, run through the
real code (core.adb_client, the transfer engine, the thumbnailer, the
Android tools) against the latency model (tests/adb_wire_model.py).

``python tests/adb_speed_scenarios.py [--code DIR] [--json OUT]`` prints a
table: per action the modelled time, the round trips the host waited for,
the streams opened, the shell command lines, the sync requests and the
bytes. *--code* runs another checkout's code (the "before" of a change);
the model is always this one. tests/test_adb_round_trips.py runs the same
actions with bounds.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import struct
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

#: The sizes of the actions (the user's report).
CAMERA_FILES = 2000
SUBFOLDERS = 50
BIG_FILE = 200 * 1024 * 1024
SMALL_FILES = 500
SMALL_SIZE = 50 * 1024
GRID_IMAGES = 200
SMS_COUNT = 1000
APP_COUNT = 200
SERIAL = "MODEL0001"


def _load_model():
    import importlib.util

    spec = importlib.util.spec_from_file_location("adb_wire_model", HERE / "adb_wire_model.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["adb_wire_model"] = module
    spec.loader.exec_module(module)
    return module


# -- the phone's contents ----------------------------------------------------------

def exif_app1(thumb: bytes, orientation: int = 1) -> bytes:
    """An EXIF block (``Exif\\0\\0`` + TIFF) with the orientation and an
    embedded JPEG thumbnail, as a camera writes it."""
    ifd0 = [(0x0112, 3, 1, struct.pack("<HH", orientation, 0))]
    ifd0_off = 8
    ifd1_off = ifd0_off + 2 + 12 * len(ifd0) + 4
    thumb_off = ifd1_off + 2 + 12 * 3 + 4
    out = bytearray(b"II*\x00" + struct.pack("<I", ifd0_off))
    out += struct.pack("<H", len(ifd0))
    for tag, kind, count, value in ifd0:
        out += struct.pack("<HHI", tag, kind, count) + value
    out += struct.pack("<I", ifd1_off)
    out += struct.pack("<H", 3)
    out += struct.pack("<HHIHH", 0x0103, 3, 1, 6, 0)
    out += struct.pack("<HHII", 0x0201, 4, 1, thumb_off)
    out += struct.pack("<HHII", 0x0202, 4, 1, len(thumb))
    out += struct.pack("<I", 0)
    out += thumb
    return b"Exif\x00\x00" + bytes(out)


def camera_jpeg(width: int = 3000, height: int = 2000, *, thumb_edge: int = 160,
                orientation: int = 1) -> bytes:
    """A camera picture: a few MB of JPEG with a 160 px EXIF thumbnail."""
    from PIL import Image

    noise = Image.effect_noise((width, height), 40).convert("L")
    image = Image.merge("RGB", (noise, Image.linear_gradient("L").resize((width, height)), noise))
    small = image.copy()
    small.thumbnail((thumb_edge, thumb_edge))
    tbuf = io.BytesIO()
    small.save(tbuf, "JPEG", quality=80)
    buf = io.BytesIO()
    image.save(buf, "JPEG", quality=92, exif=exif_app1(tbuf.getvalue(), orientation))
    return buf.getvalue()


def build_phone(root: Path, model, *, small: bool = False):
    """The phone's folders and state; *small*: fewer and smaller things
    (the regression tests)."""
    from tests.fake_android import APPS, Phone

    model.make_tree(str(root))
    prim = root / "storage" / "emulated" / "0"
    camera = prim / "DCIM" / "Camera"
    n_camera = 200 if small else CAMERA_FILES
    for i in range(n_camera):
        f = camera / f"IMG_20260{i % 9 + 1}{i % 28 + 1:02}_{i:06}.jpg"
        with open(f, "wb") as fh:
            fh.truncate(3_000_000 + i)  # sparse
    projects = prim / "Documents" / "Projects"
    for i in range(SUBFOLDERS):
        (projects / f"project-{i:02}").mkdir(parents=True)
    big = prim / "Download" / "big.bin"
    with open(big, "wb") as fh:
        fh.truncate((8 if small else 200) * 1024 * 1024)
    smalls = prim / "Small"
    smalls.mkdir()
    n_small = 50 if small else SMALL_FILES
    blob = os.urandom(SMALL_SIZE)
    for i in range(n_small):
        (smalls / f"f{i:03}.dat").write_bytes(blob[i:] + blob[:i])
    grid = prim / "Pictures" / "Grid"
    grid.mkdir(parents=True)
    sample = root.parent / "sample.jpg"
    if not sample.exists():
        sample.write_bytes(camera_jpeg(1600, 1200) if small else camera_jpeg())
    for i in range(20 if small else GRID_IMAGES):
        os.link(sample, grid / f"P{i:04}.jpg")
    # The Android state: SMS, apps.
    phone_dir = root.parent / "android"
    apps = {}
    for i in range(20 if small else APP_COUNT):
        name = f"com.example.app{i:03}"
        apps[name] = {"version_code": i + 1, "uid": 10100 + i, "installer": "com.android.vending",
                      "system": i % 3 == 0, "path": f"/data/app/~~x{i}==/{name}-y==/base.apk",
                      "requested": ["android.permission.INTERNET"], "runtime": {}}
    apps.update(APPS)
    sms = [{"_id": str(i + 1), "thread_id": str(i % 40 + 1), "date": str(1_760_000_000_000 + i * 60_000),
            "date_sent": str(1_760_000_000_000 + i * 60_000 - 3000), "read": "1", "type": "1",
            "address": f"+4917{i:07}", "body": f"Message number {i}, see you at {i % 24}:00"}
           for i in range(100 if small else SMS_COUNT)]
    android = Phone(phone_dir).install(apps=apps, sms=sms)
    return android


# -- the actions -------------------------------------------------------------------

def _transfer(source, dest, paths, dest_dir, direction, timeout: float = 900.0):
    from PyQt6.QtWidgets import QApplication

    from core.transfer_manager import TransferManager
    from core.transfer_worker import TransferStatus

    app = QApplication.instance() or QApplication([])
    mgr = TransferManager(max_parallel=1)
    done: dict = {}
    mgr.transfer_files_in_background(source, dest, [str(p) for p in paths], str(dest_dir),
                                     direction, on_done=lambda jobs: done.setdefault("jobs", jobs))
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        app.processEvents()
        if done.get("jobs") is not None and mgr.unfinished() == 0:
            break
        time.sleep(0.001)
    jobs = done.get("jobs") or []
    mgr.shutdown()
    bad = [(j.source_path, j.status, j.error_message) for j in jobs
           if j.status is not TransferStatus.DONE]
    if not jobs or bad:
        raise RuntimeError(f"transfer failed: {bad[:3] or 'no jobs'}")
    return jobs


def run_actions(workdir: Path, *, small: bool = False, only=None) -> list:
    """Every action, measured: a list of Measure rows."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    model = _load_model()
    from PyQt6.QtWidgets import QApplication

    QApplication.instance() or QApplication([])
    from core import adb_client as adb
    from core import adb_device as A
    from core.local_fs import LocalFS

    workdir.mkdir(parents=True, exist_ok=True)
    root = workdir / "device"
    android = build_phone(root, model, small=small)
    phone = model.ModelPhone(str(root), serial=SERIAL, path_prefix=str(android.bin))
    restore = model.install(adb, [phone])
    key = workdir / "adbkey"
    adb.ensure_adb_key(str(key))
    local = LocalFS()
    results = []

    def want(name):
        return only is None or name in only

    try:
        with phone.measure("connect (session and the first listing of /sdcard)") as m:
            session = adb.AdbSession(usb=True, usb_serial=SERIAL, adb_key_path=str(key))
            session.list_dir(session.home())
        results.append(m)
        if want("camera"):
            with phone.measure(f"open /sdcard/DCIM/Camera ({200 if small else CAMERA_FILES} files)") as m:
                items = session.list_dir("/sdcard/DCIM/Camera")
            assert len(items) == (200 if small else CAMERA_FILES), len(items)
            results.append(m)
        if want("folders"):
            with phone.measure(f"open a folder of {SUBFOLDERS} subfolders") as m:
                assert len(session.list_dir("/sdcard/Documents/Projects")) == SUBFOLDERS
            results.append(m)
        if want("click"):
            with phone.measure("a click: new folder, rename it, delete it") as m:
                session.mkdir("/sdcard/Documents/new")
                session.rename("/sdcard/Documents/new", "/sdcard/Documents/renamed")
                session.remove("/sdcard/Documents/renamed")
            results.append(m)
        from core.transfer_worker import TransferDirection

        size_mb = 8 if small else 200
        if want("pull-big"):
            target = workdir / "down"
            target.mkdir()
            with phone.measure(f"copy one {size_mb} MB file phone -> computer") as m:
                _transfer(session, local, ["/sdcard/Download/big.bin"], target,
                          TransferDirection.DOWNLOAD)
            assert (target / "big.bin").stat().st_size == size_mb * 1024 * 1024
            results.append(m)
        if want("push-big"):
            source = workdir / "up-big.bin"
            with open(source, "wb") as fh:
                fh.truncate(size_mb * 1024 * 1024)
            with phone.measure(f"copy one {size_mb} MB file computer -> phone") as m:
                _transfer(local, session, [source], "/sdcard/Documents", TransferDirection.UPLOAD)
            assert (root / "storage/emulated/0/Documents/up-big.bin").stat().st_size == size_mb * 1024 * 1024
            source.unlink()
            results.append(m)
        n_small = 50 if small else SMALL_FILES
        if want("pull-small"):
            target = workdir / "down-small"
            target.mkdir()
            with phone.measure(f"copy a folder of {n_small} files of 50 KB phone -> computer") as m:
                _transfer(session, local, ["/sdcard/Small"], target, TransferDirection.DOWNLOAD)
            assert len(list((target / "Small").iterdir())) == n_small
            results.append(m)
        if want("push-small"):
            source = workdir / "Upload"
            source.mkdir()
            blob = os.urandom(SMALL_SIZE)
            for i in range(n_small):
                (source / f"u{i:03}.dat").write_bytes(blob[i:] + blob[:i])
            with phone.measure(f"copy a folder of {n_small} files of 50 KB computer -> phone") as m:
                _transfer(local, session, [source], "/sdcard/Documents", TransferDirection.UPLOAD)
            assert len(list((root / "storage/emulated/0/Documents/Upload").iterdir())) == n_small
            results.append(m)
        n_grid = 20 if small else GRID_IMAGES
        if want("thumbs") or want("preview"):
            from core import media_load
            from core.media_collect import IMAGE, MediaItem

            listed = session.list_dir("/sdcard/Pictures/Grid")
            media = [MediaItem(path=f"/sdcard/Pictures/Grid/{it.name}", name=it.name, folder="",
                               kind=IMAGE, size=it.size, mtime=it.modified.timestamp())
                     for it in sorted(listed, key=lambda it: it.name)]
        if want("thumbs"):
            cancel = threading.Event()
            with phone.measure(f"a thumbnail grid of {n_grid} pictures") as m:
                for item in media:
                    image = media_load.thumbnail(session, item, cancel=cancel, edge=128)
                    assert not image.isNull()
            results.append(m)
        if want("preview"):
            from core import previews as P
            from core import remote_open
            from core.local_fs import LocalFS as _Local

            with phone.measure("preview one picture") as m:
                copy = remote_open.fetch(session, media[0].path, media[0].name,
                                         limit=P.MAX_INPUT_SIZE, size=media[0].size)
                try:
                    image = P.decode_image(_Local(), copy.path)
                finally:
                    copy.cleanup()
                assert not image.isNull()
            results.append(m)
        tools = A.AndroidTools(session)
        if want("info"):
            with phone.measure("the Info tab (identity, battery, storage)") as m:
                tools.device_info()
                tools.battery()
                tools.run("df", "/data", timeout=20.0, cap=64 * 1024)
            results.append(m)
        if want("sms"):
            n_sms = 100 if small else SMS_COUNT
            with phone.measure(f"the SMS list (inbox of {n_sms}, the newest 50)") as m:
                out = tools.list_sms({"box": "inbox", "max_results": A.SMS_MAX_LIMIT})
            assert out["count"] == n_sms and len(out["messages"]) == 50, (out["count"], len(out["messages"]))
            results.append(m)
        if want("apps"):
            with phone.measure(f"the app list ({20 if small else APP_COUNT} apps and more)") as m:
                out = tools.list_apps({"kind": "all", "max_results": A.MAX_APPS})
            assert out["count"] >= (20 if small else APP_COUNT)
            results.append(m)
            with phone.measure("one app's details") as m:
                info = tools.app_info({"package": "org.example.notes"})
            assert info["package"] == "org.example.notes"
            results.append(m)
        session.close()
    finally:
        restore()
    return results


def table(rows: list) -> str:
    head = ("| action | modelled s | waits (round trips) | streams | shell cmds | sync requests "
            "| WRTE in/out | MB in/out | host CPU s |")
    lines = [head, "|" + "---|" * 9]
    for m in rows:
        streams = ", ".join(f"{k} {v}" for k, v in sorted(m.streams.items())) or "-"
        sync = ", ".join(f"{k} {v}" for k, v in sorted(m.sync.items())) or "-"
        lines.append(f"| {m.name} | {m.seconds:.3f} | {m.waits} | {streams} | {m.commands} | {sync} "
                     f"| {m.wrte_in}/{m.wrte_out} | {m.bytes_in / 1e6:.1f}/{m.bytes_out / 1e6:.1f} "
                     f"| {m.host_cpu:.3f} |")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--code", help="the checkout whose core/ runs (default: this one)")
    parser.add_argument("--work", default=os.path.join(os.environ.get("TMPDIR", "/tmp"), "adb-model"))
    parser.add_argument("--json", help="write the rows here")
    parser.add_argument("--small", action="store_true")
    parser.add_argument("--only", nargs="*")
    args = parser.parse_args(argv)
    code = Path(args.code).resolve() if args.code else HERE.parent
    sys.path.insert(0, str(code))
    import shutil

    work = Path(args.work)
    shutil.rmtree(work, ignore_errors=True)
    try:
        rows = run_actions(work, small=args.small, only=set(args.only) if args.only else None)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(table(rows))
    if args.json:
        Path(args.json).write_text(json.dumps([m.row() for m in rows], indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
