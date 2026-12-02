"""Every file type opens in the same viewer on every backend (the open matrix).

Rows are file types, columns are backends, a cell is what a double-click
(and F3) opens. The rule is the whole test: the opener of every backend
is the opener of the local disk. Before, the pane asked "is this file
local?" at several turns, and a PNG on a phone went to the media viewer
(a .pgm to the hex editor), a ZIP or a .docx on a server to the hex
editor, while the same files on the local disk opened in the image viewer
and the archive view.

The backends are the in-process ones tests/test_backend_conformance.py
builds (LocalFS, the RAM workspace, SFTP over tests/sftp_testkit.py, ADB
over the local shell, the S3 fake, WebDAV over axross' own server, SMB
over tests/smb_fake_client.py, FTP over a threaded server), plus a slow
and a read-only wrapper. Where a remote file reaches its viewer another
way by design - the image viewer's decoder and the archive view need a
file of the local disk - the cell says so ("image+copy"), and the test
checks that copy: the same bytes, private (0600 in a 0700 folder of
axross' spool area), a safe name, removed when the viewer is done.

``python -m tests.test_open_matrix`` prints the matrix.
"""

from __future__ import annotations

import io
import os
import stat
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6.QtWidgets", reason="PyQt6 not installed")

from PyQt6.QtWidgets import QApplication  # noqa: E402

APP = QApplication.instance() or QApplication([])

#: The backends of the matrix: tests/test_backend_conformance.py's makers.
BACKENDS = ("local", "ramfs", "sftp", "adb", "s3", "webdav", "smb", "ftp", "mtp", "nfs",
            "gdrive", "onedrive", "dropbox", "azure_blob", "azure_files")


# -- the files ---------------------------------------------------------------------------------


def _png() -> bytes:
    from PIL import Image

    out = io.BytesIO()
    Image.new("RGB", (8, 6), (200, 30, 30)).save(out, format="PNG")
    return out.getvalue()


def _image(fmt: str, **kw) -> bytes:
    from PIL import Image

    out = io.BytesIO()
    Image.new("RGB", (8, 6), (20, 130, 30)).save(out, format=fmt, **kw)
    return out.getvalue()


def _gray_pgm() -> bytes:
    from PIL import Image

    out = io.BytesIO()
    Image.new("L", (8, 6), 128).save(out, format="PPM")  # P5: a gray map
    return out.getvalue()


def _gif_animated() -> bytes:
    from PIL import Image

    frames = [Image.new("P", (8, 6), n) for n in (1, 2, 3)]
    out = io.BytesIO()
    frames[0].save(out, format="GIF", save_all=True, append_images=frames[1:], duration=50, loop=0)
    return out.getvalue()


def _pdf(tmp: Path) -> bytes:
    from tests.media_testkit import write_pdf

    return write_pdf(tmp / "made.pdf", pages=1).read_bytes()


def _sqlite(tmp: Path) -> bytes:
    import sqlite3

    path = tmp / "made.sqlite"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t(a)")
    conn.execute("INSERT INTO t VALUES (1)")
    conn.commit()
    conn.close()
    return path.read_bytes()


def _zip(*members) -> bytes:
    import zipfile

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        for name, data in members:
            zf.writestr(name, data)
    return out.getvalue()


def _targz() -> bytes:
    import tarfile

    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tf:
        data = b"hello from the tar\n"
        info = tarfile.TarInfo("inner.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    return out.getvalue()


def files(tmp: Path) -> dict[str, bytes]:
    """name -> content: every row of the matrix."""
    png = _png()
    return {
        "photo.png": png,
        "photo.jpg": _image("JPEG"),
        "anim.gif": _gif_animated(),
        "photo.webp": _image("WEBP"),
        "drawing.svg": b'<svg xmlns="http://www.w3.org/2000/svg" width="8" height="6">'
                       b'<rect width="8" height="6" fill="red"/></svg>\n',
        "pic.bmp": _image("BMP"),
        "scan.tiff": _image("TIFF"),
        "gray.pgm": _gray_pgm(),
        "phone.heic": b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic" + b"\x00" * 64,
        "doc.pdf": _pdf(tmp),
        "notes.md": b"# Notes\n\nSome *Markdown*.\n",
        "utf8.txt": "Grüße, 你好\n".encode(),
        "latin1.txt": "Grüße aus Köln\n".encode("latin-1"),
        "utf16.txt": "Grüße\n".encode("utf-16"),
        "main.py": b"print('hello')\n",
        "data.json": b'{"a": 1}\n',
        "conf.yaml": b"a: 1\n",
        "feed.xml": b"<?xml version='1.0'?><feed/>\n",
        "table.csv": b"a,b\n1,2\n",
        "page.html": b"<!doctype html><title>x</title><p>hi</p>\n",
        "shop.sqlite": _sqlite(tmp),
        "bundle.zip": _zip(("inner.txt", b"hello from the zip\n")),
        "bundle.tar.gz": _targz(),
        "song.mp3": b"ID3\x04\x00\x00\x00\x00\x00\x00" + b"\xff\xfb\x90\x00" * 64,
        "song.flac": b"fLaC\x00\x00\x00\x22" + b"\x00" * 64,
        "song.ogg": b"OggS\x00\x02" + b"\x00" * 64,
        "song.wav": b"RIFF\x24\x00\x00\x00WAVEfmt " + b"\x00" * 64,
        "song.opus": b"OggS\x00\x02" + b"\x00" * 22 + b"OpusHead" + b"\x00" * 32,
        "song.m4a": b"\x00\x00\x00\x18ftypM4A \x00\x00\x02\x00M4A mp42" + b"\x00" * 32,
        "song.aac": b"\xff\xf1\x50\x80" + b"\x00" * 64,
        "font.otf": b"OTTO\x00\x0a\x00\x80" + b"\x00" * 64,
        "font.woff2": b"wOF2\x00\x01\x00\x00" + b"\x00" * 64,
        "sheet.xlsx": _zip(("[Content_Types].xml", b"<Types/>"), ("xl/workbook.xml", b"<w/>")),
        "letter.odt": _zip(("mimetype", b"application/vnd.oasis.opendocument.text")),
        "clip.mp4": b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2" + b"\x00" * 64,
        "clip.webm": b"\x1a\x45\xdf\xa3" + b"\x00" * 64,
        "font.ttf": b"\x00\x01\x00\x00\x00\x0a\x00\x80" + b"\x00" * 64,
        "report.docx": _zip(("[Content_Types].xml", b"<Types/>"), ("word/document.xml", b"<w/>")),
        "program.exe": b"MZ\x90\x00" + b"\x00" * 64,
        "picture": png,                      # no extension, PNG content
        "png-named.txt": png,                # a known text name: text, whatever it holds
        "empty.txt": b"",
        "empty": b"",
        "huge.log": b"x" * (2 * 1024 * 1024),  # past the (lowered) open size limit
        "unknown-text": b"plain words\n",
        "blob": b"\x00\x01\x02binary",
    }


#: Lowered for the matrix: huge.log is past it, everything else within.
OPEN_LIMIT = 1024 * 1024


# -- recording what opens ----------------------------------------------------------------------


class _FakeImageViewer:
    """Stands in for ui.image_viewer.ImageViewerDialog: records what it got."""

    def __init__(self, record, backend, path, siblings=None, parent=None, *, source_pane=None,
                 prefetched=None):
        copy = (prefetched or {}).get(path)
        record.append(("image+copy" if copy is not None else "image", path, copy))
        self.loaded = False
        self.opening = False  # (the real one decodes in the background: shown while it opens)

    def deleteLater(self):  # noqa: N802 - Qt's name
        pass


class _Window:
    """The pane's main window, as far as opening asks it."""

    def __init__(self, record):
        self.record = record

    def open_archive_pane(self, path, *, remote=None, copy=None):
        self.record.append(("archive+copy" if copy is not None else "archive", path, copy))

    def play_in_media_player(self, backend, paths, *, pane=None):
        # (the media player copies a remote track itself: tests/test_media_player*)
        self.record.append(("audio", paths[0], None))
        return True

    def parentWidget(self):  # noqa: N802 - Qt's name
        return None


def _media_kind(options) -> str:
    kinds = sorted(getattr(options, "kinds", ()))
    return "media-" + "+".join(kinds)


def record_openers(monkeypatch, pane) -> list:
    """Every opener of *pane* replaced by a recorder; returns the record."""
    from PyQt6.QtWidgets import QMessageBox

    from ui import image_viewer, markdown_viewer, sqlite_browser

    record: list = []
    monkeypatch.setattr(pane, "_open_hex_editor",
                        lambda path, read_only=False: record.append(("hex", path, None)))
    monkeypatch.setattr(pane, "_open_editor",
                        lambda path, read_only=False: record.append(("text", path, None)))
    monkeypatch.setattr(pane, "open_media_viewer",
                        lambda options, only_names=None, prefetched=None: record.append(
                            (_media_kind(options) + ("+copy" if prefetched else ""),
                             sorted(only_names or ()),
                             next(iter(prefetched.values())) if prefetched else None)))
    from ui import file_pane as FP
    from ui import font_viewer

    monkeypatch.setattr(font_viewer, "open_font_preview",
                        lambda parent, path, name, copy=None: record.append(
                            ("font+copy" if copy is not None else "font", path, copy)))
    monkeypatch.setattr(FP, "_system_app_available", lambda: True)

    def system_app(path, name, *, parent=None, ask=False, probed=None):
        from core import remote_open as RO

        folder = os.path.dirname(path)
        copy = RO.PrivateCopy(folder, path, 0) if folder in RO.live_folders() else None
        record.append(("system+copy" if copy is not None else "system", path, copy))
        return True

    monkeypatch.setattr(FP, "_open_with_system_app", system_app)
    monkeypatch.setattr(markdown_viewer, "open_markdown_viewer",
                        lambda backend, path, parent=None, **kw: record.append(
                            ("markdown", path, None)))
    monkeypatch.setattr(sqlite_browser, "open_sqlite_browser",
                        lambda backend, path, parent=None, **kw: record.append(
                            ("sqlite", path, None)))
    monkeypatch.setattr(image_viewer, "ImageViewerDialog",
                        lambda *a, **kw: _FakeImageViewer(record, *a, **kw))
    window = _Window(record)
    monkeypatch.setattr(pane, "window", lambda: window)
    for kind in ("information", "warning", "critical"):
        monkeypatch.setattr(QMessageBox, kind,
                            lambda *a, _k=kind, **kw: record.append(("box", str(a[1:2]), None)))
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **kw: QMessageBox.StandardButton.Yes)
    return record


def wait_for(condition, seconds: float = 20.0) -> bool:
    end = time.monotonic() + seconds
    while not condition():
        APP.processEvents()
        if time.monotonic() > end:
            return False
        time.sleep(0.002)
    return True


# -- the backends ------------------------------------------------------------------------------


class Wrapped:
    """A backend seen through another class: *delay* seconds before every
    read (a slow server), or every write refused (a read-only share). Not a
    LocalFS and not in the registry: a remote backend to the pane."""

    def __init__(self, inner, *, delay: float = 0.0, read_only: bool = False):
        self._inner, self._delay, self._read_only = inner, delay, read_only

    def __getattr__(self, name):
        if self._read_only and name in ("open_write", "remove", "rename", "mkdir", "chmod",
                                        "copy", "symlink", "hardlink"):
            def refused(*_a, **_k):
                raise PermissionError("read-only")
            return refused
        return getattr(self._inner, name)

    @property
    def name(self):
        return f"wrapped {getattr(self._inner, 'name', '?')}"

    def list_dir(self, path):
        if self._delay:
            time.sleep(self._delay)
        return self._inner.list_dir(path)

    def open_read(self, path, *args, **kwargs):
        if self._delay:
            time.sleep(self._delay)
        handle = self._inner.open_read(path, *args, **kwargs)
        delay = self._delay

        class _Slow:
            def read(self, size=-1):
                if delay:
                    time.sleep(delay / 4)
                return handle.read(size)

            def close(self):
                handle.close()

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.close()

        return _Slow()


def make_backend(name: str, tmp_path: Path):
    """``(Target, cleanup)`` of tests/test_backend_conformance.py's maker
    *name* (``slow-X`` / ``ro-X``: X seen through :class:`Wrapped`)."""
    from tests.test_backend_conformance import MAKERS

    base = name.split("-", 1)[1] if name.startswith(("slow-", "ro-")) else name
    tmp_path.mkdir(parents=True, exist_ok=True)
    target = MAKERS[base](tmp_path)
    if base == "azure_blob" and not hasattr(target.backend, "_container_name"):
        target.backend._container_name = "c"  # (the pane's title names it)
    if name.startswith("slow-"):
        target.backend = Wrapped(target.backend, delay=0.05)
    elif name.startswith("ro-"):
        target.backend = Wrapped(target.backend, read_only=True)
    return target


def seed(target, contents: dict[str, bytes]) -> str:
    """The files in a folder ``m`` of *target*; returns the folder."""
    backend = getattr(target.backend, "_inner", target.backend)  # (a read-only one too)
    folder = backend.join(target.root, "m")
    backend.mkdir(folder)
    for name, data in contents.items():
        with backend.open_write(backend.join(folder, name)) as fh:
            fh.write(data)
    return folder


# -- one column --------------------------------------------------------------------------------


def column(monkeypatch, target, folder: str, names, *, intent: str = "open",
           check_copy=None) -> dict[str, str]:
    """name -> what *intent* opens, for every name in *names*, through a
    real file pane on *target*'s backend."""
    from ui import file_pane as FP

    monkeypatch.setattr(FP, "max_open_bytes", lambda: OPEN_LIMIT)
    pane = FP.FilePaneWidget(target.backend)
    try:
        pane.navigate(folder)
        record = record_openers(monkeypatch, pane)
        model = pane._model
        items = {i.name: i for i in (model.get_item(r) for r in range(model.rowCount()))
                 if i is not None}
        cells = {}
        for name in names:
            before = len(record)
            item = items[name]
            if intent == "open":
                pane._open_item(item)
            else:
                monkeypatch.setattr(pane, "selected_file_items", lambda i=item: [i])
                pane._view_selected()
            if not wait_for(lambda: len(record) > before):
                cells[name] = "nothing"
                continue
            kind, _what, copy = record[before]
            if copy is not None:
                if check_copy is not None:
                    check_copy(target, folder, name, copy)
                copy.cleanup()
            cells[name] = kind
        return cells
    finally:
        pane.shutdown()
        pane.deleteLater()


def check_private_copy(target, folder, name, copy) -> None:
    """The copy a remote file reached its viewer as: the same bytes, 0600
    in a 0700 folder of the spool area, a safe name."""
    from core import read_spool
    from core import remote_open as RO

    with target.backend.open_read(target.backend.join(folder, name)) as fh:
        assert Path(copy.path).read_bytes() == fh.read()
    # 0400: the system application's copy, read-only (nothing is written back)
    assert stat.S_IMODE(os.stat(copy.path).st_mode) in (0o600, 0o400)
    assert stat.S_IMODE(os.stat(copy.folder).st_mode) == 0o700
    assert os.path.basename(copy.folder).startswith(read_spool.spool_name_prefix(RO.TAG))
    assert os.path.basename(copy.path) == RO.safe_name(name)


def matrix(monkeypatch, tmp_path, backends=BACKENDS, intent="open", check_copy=None):
    contents = files(tmp_path)
    result = {}
    for name in backends:
        target = make_backend(name, tmp_path / name)
        try:
            folder = seed(target, contents)
            result[name] = column(monkeypatch, target, folder, sorted(contents), intent=intent,
                                  check_copy=check_copy)
        finally:
            for done in target.cleanup:
                try:
                    done()
                except Exception:  # noqa: BLE001 - cleanup only
                    pass
    return result


def same_as_local(result: dict) -> list[str]:
    """The cells that differ from the local column, ``""`` for a copy."""
    local = result["local"]
    wrong = []
    for backend, cells in result.items():
        for name, opened in cells.items():
            if opened.replace("+copy", "") != local[name]:
                wrong.append(f"{name} on {backend}: {opened}, locally {local[name]}")
    return wrong


def render(result: dict) -> str:
    backends = list(result)
    names = sorted(result[backends[0]])
    width = max(len(n) for n in names)
    lines = [" " * width + " | " + " | ".join(backends)]
    for name in names:
        lines.append(name.ljust(width) + " | " + " | ".join(result[b][name] for b in backends))
    return "\n".join(lines)


# -- the tests ---------------------------------------------------------------------------------


@pytest.fixture
def scratch_home(tmp_path, monkeypatch):
    """Spools (the copies) in a folder of the test's own."""
    from core import read_spool

    spool = tmp_path / "spool"
    monkeypatch.setenv(read_spool.SPOOL_DIR_ENV, str(spool))
    return spool


#: What the local disk opens - the expected cell of every backend.
EXPECTED_LOCAL = {
    "anim.gif": "image", "blob": "hex", "bundle.tar.gz": "archive", "bundle.zip": "archive",
    "clip.mp4": "media-video", "clip.webm": "media-video", "conf.yaml": "text",
    "data.json": "text", "doc.pdf": "media-pdf", "drawing.svg": "text", "empty": "text",
    "empty.txt": "text", "feed.xml": "text", "font.ttf": "font", "gray.pgm": "image",
    "huge.log": "box", "latin1.txt": "text", "main.py": "text", "notes.md": "markdown",
    "page.html": "text", "phone.heic": "system", "photo.jpg": "image", "photo.png": "image",
    "photo.webp": "image", "pic.bmp": "image", "picture": "image", "png-named.txt": "text",
    "program.exe": "hex", "report.docx": "system", "scan.tiff": "image", "shop.sqlite": "sqlite",
    "song.flac": "audio", "song.mp3": "audio", "song.ogg": "audio", "song.wav": "audio",
    "song.opus": "audio", "song.m4a": "audio", "song.aac": "audio",
    "font.otf": "font", "font.woff2": "font", "sheet.xlsx": "system", "letter.odt": "system",
    "table.csv": "text", "unknown-text": "text", "utf16.txt": "text", "utf8.txt": "text",
}


def _media_available(expected: dict) -> dict:
    """EXPECTED_LOCAL as this installation can open it: without QtPdf or Qt
    Multimedia a PDF or video goes to the hex editor (everywhere alike)."""
    from ui import media_viewer as MV

    from ui.file_pane import heif_readable

    out = dict(expected)
    if heif_readable():
        out["phone.heic"] = "image"
    for name, cell in expected.items():
        if cell == "media-pdf" and not MV.pdf_supported() or \
                cell == "media-video" and not MV.video_supported():
            out[name] = "hex"
    return out


def test_happy_every_type_opens_alike_on_every_backend(monkeypatch, tmp_path, scratch_home):
    result = matrix(monkeypatch, tmp_path, check_copy=check_private_copy)
    assert result["local"] == _media_available(EXPECTED_LOCAL), render(result)
    assert same_as_local(result) == [], render(result)
    # By design the remote picture and archive reached their viewers as private copies.
    for backend in BACKENDS:
        if backend in ("local", "mtp"):  # paths of the local disk (MTP: its FUSE mount)
            assert result[backend]["photo.png"] == "image"
            continue
        assert result[backend]["photo.png"] == "image+copy"
        assert result[backend]["bundle.zip"] == "archive+copy"
        assert result[backend]["clip.mp4"] in ("media-video+copy", "hex")
        assert result[backend]["sheet.xlsx"] == "system+copy"
        assert result[backend]["font.ttf"] == "font+copy"
    from core import remote_open as RO

    assert RO.live_folders() == []  # every copy removed


def test_happy_f3_views_alike_on_every_backend(monkeypatch, tmp_path, scratch_home):
    result = matrix(monkeypatch, tmp_path, backends=("local", "ramfs", "sftp", "s3"),
                    intent="view")
    assert same_as_local(result) == [], render(result)
    expected = _media_available(EXPECTED_LOCAL)
    expected["huge.log"] = "text"  # F3: the editor says it is too large, read-only
    assert result["local"] == expected, render(result)


def test_happy_slow_and_read_only_backends_open_alike(monkeypatch, tmp_path, scratch_home):
    result = matrix(monkeypatch, tmp_path, backends=("local", "slow-ramfs", "ro-sftp"))
    assert same_as_local(result) == [], render(result)


def test_edge_the_paranoid_mode_opens_alike_on_every_backend(monkeypatch, tmp_path,
                                                             scratch_home):
    """A security mode without previews: no picture, PDF, video or database
    viewer on any backend - the editors, the same everywhere (policy, not a
    backend's difference)."""
    from core import security_mode as SM

    monkeypatch.setattr(SM, "current_policy", lambda: SM.PARANOID)
    result = matrix(monkeypatch, tmp_path, backends=("local", "ramfs", "sftp", "adb"))
    assert same_as_local(result) == [], render(result)
    local = result["local"]
    assert local["photo.png"] == local["doc.pdf"] == local["shop.sqlite"] == "hex"
    assert local["picture"] == "hex" and local["notes.md"] == "markdown"
    assert local["bundle.zip"] == "archive"  # listing an archive decodes nothing


if __name__ == "__main__":  # pragma: no cover - the matrix for a person
    import tempfile

    class _Patch:
        def __init__(self):
            self.undo = []

        def setattr(self, obj, name, value):
            self.undo.append((obj, name, getattr(obj, name)))
            setattr(obj, name, value)

        def setenv(self, name, value):
            os.environ[name] = value

    patch = _Patch()
    with tempfile.TemporaryDirectory(prefix="open-matrix-") as tmp:
        os.environ["AXROSS_SPOOL_DIR"] = os.path.join(tmp, "spool")
        print(render(matrix(patch, Path(tmp))))
