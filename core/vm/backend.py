"""The file backend on a guest channel (step 6 of the ladder): the files of a running VM through its
hypervisor, when no network way in exists.

Slow, because every operation is one command in the guest or one file copy - but a full file
backend: list, stat, create folders, delete, rename, read, write. A read copies the file out of the
guest into a private temporary file (0700 folder) and hands out that; a write goes to one and is
copied into the guest when the handle is closed. Both stop at :data:`MAX_FILE_BYTES`. Where a transient
shared folder is up (step 3) a big file goes through it instead of the hypervisor's copy command.

It also runs one command at a time for the *line mode* shell of a terminal pane (:meth:`run_command`):
command in, output out - no terminal, no programs that need one.
"""

from __future__ import annotations

import errno
import io
import logging
import ntpath
import os
import posixpath
import shlex
import shutil
import stat as stat_mod
import threading
import uuid as uuidlib
from collections.abc import Callable

from core.backend import SessionLifecycle
from core.i18n import tr
from core.security_mode import is_paranoid
from core.vm import guestops
from core.vm.guestchannel import GuestChannel, copy_timeout
from core.vm.hostexec import drop_tempdir, private_tempdir
from models.file_item import FileItem

log = logging.getLogger(__name__)

#: The biggest file the backend reads or writes (a file this size is a copy of this size in the host's temp folder).
MAX_FILE_BYTES = 512 << 20
#: From this size a transient shared folder, when there is one, carries the copy.
ACCELERATE_FROM = 256 * 1024
#: The most output of one line-mode command that is kept.
MAX_COMMAND_OUTPUT = 4 << 20


class _TempReader(io.BufferedReader):
    """A read handle on a private copy; the copy goes when the handle is closed."""

    def __init__(self, path: str, folder: str) -> None:
        super().__init__(io.FileIO(path, "rb"))
        self._folder = folder

    def close(self) -> None:
        try:
            super().close()
        finally:
            drop_tempdir(self._folder)


class _TempWriter(io.BufferedWriter):
    """A write handle on a private file; closing copies it into the guest (and says if that failed).
    A write that is given up (:meth:`discard`, an exception in ``with``, a handle nobody closed)
    or that failed copies nothing: what is in the guest stays."""

    def __init__(self, path: str, folder: str, upload: Callable[[str], None]) -> None:
        super().__init__(io.FileIO(path, "wb"))
        self._path, self._folder, self._upload = path, folder, upload
        self._done = False
        self._failed = False
        self._written = 0

    def write(self, data) -> int:
        try:
            if self._written + len(data) > MAX_FILE_BYTES:
                raise OSError(errno.EFBIG, tr("the file is larger than the guest channel can take ({size} MiB)").format(size=MAX_FILE_BYTES >> 20))
            count = super().write(data)
        except OSError:
            self._failed = True
            raise
        self._written += len(data)
        return count

    def close(self) -> None:
        if self._done:
            return
        self._done = True
        try:
            super().close()
            if self._failed:
                raise OSError(errno.EIO, tr("writing failed: the file in the VM was left as it was"))
            self._upload(self._path)
        finally:
            drop_tempdir(self._folder)

    def discard(self) -> None:
        """Give the write up: nothing is copied into the guest."""
        if self._done:
            return
        self._done = True
        try:
            super().close()
        finally:
            drop_tempdir(self._folder)

    def __exit__(self, kind, value, traceback):
        if kind is not None:
            self.discard()
        else:
            self.close()

    def __del__(self) -> None:
        if not getattr(self, "_done", True):
            self.discard()


def _copy_stage(source: str, target: str) -> None:
    """Copy to or from a file in the shared folder. The guest writes there too: a link it puts in
    the place of one is not followed, only a plain file is read."""
    nofollow = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    read = os.open(source, os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(read, "rb") as src:
        if not stat_mod.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise OSError(errno.EIO, tr("the shared folder holds something that is not a file"), source)
        write = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
        with os.fdopen(write, "wb") as dst:
            shutil.copyfileobj(src, dst)


class SharedFolderAccelerator:
    """A transient shared folder seen from both sides: *host_dir* on this computer, *guest_dir* in the guest."""

    def __init__(self, host_dir: str, guest_dir: str) -> None:
        self.host_dir = host_dir
        self.guest_dir = guest_dir


class VmGuestChannelBackend(SessionLifecycle):
    """Files of a VM through its guest channel. See the module."""

    supports_symlinks = False
    supports_hardlinks = False
    #: The terminal pane starts a line-mode shell on a backend that has this (core.remote_shell).
    line_mode_shell = True

    #: A listed entry with a stat_error is not copied (core.transfer_manager): nobody knows what it is.
    refuses_unreadable = True

    def __init__(self, channel: GuestChannel, *, on_close: Callable[[], None] | None = None,
                 accelerator: SharedFolderAccelerator | None = None) -> None:
        self.channel = channel
        self.vm = channel.vm
        self._on_close = on_close
        self._accelerator = accelerator
        self._home: str | None = None
        self._closed = False
        self._lock = threading.Lock()
        self._path = ntpath if channel.windows else posixpath
        #: The shell's folder in line mode.
        self.shell_cwd: str | None = None

    # -- identity ------------------------------------------------------------------------
    @property
    def name(self) -> str:
        return tr("{name} ({hypervisor}, guest channel)").format(
            name=self.vm.name, hypervisor=self.vm.hypervisor_label)

    @property
    def connected(self) -> bool:
        return not self._closed

    def disconnect(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            callback, self._on_close = self._on_close, None
        if callback is not None:
            try:
                callback()
            except Exception:  # noqa: BLE001 - the undo reports its own failures
                log.warning("VM guest channel: the clean-up after closing failed", exc_info=True)

    def _check_open(self) -> None:
        if self._closed:
            raise OSError(errno.ENOTCONN, tr("the connection to the VM was closed"))

    # -- paths ---------------------------------------------------------------------------
    @property
    def windows(self) -> bool:
        return self.channel.windows

    def separator(self) -> str:
        return "\\" if self.windows else "/"

    def join(self, *parts: str) -> str:
        return self._path.join(*parts)

    def parent(self, path: str) -> str:
        return self._path.dirname(path.rstrip("\\/")) or (self.separator() if not self.windows else path)

    def normalize(self, path: str) -> str:
        if not path:
            return self.home()
        return self._path.normpath(path)

    def prefetch_home(self) -> None:
        """Ask the guest for the home folder now (on a worker), so :meth:`home` answers at once."""
        try:
            self.home()
        except OSError as exc:
            log.info("VM guest channel: no home folder (%s)", type(exc).__name__)
            self._home = "C:\\" if self.windows else "/"

    def home(self) -> str:
        if self._home is None:
            self._check_open()
            script = guestops.ps_home() if self.windows else guestops.posix_home()
            text = self.channel.sh(script).decode("utf-8", "surrogateescape").strip("\r\n")
            self._home = text or ("C:\\" if self.windows else "/")
        return self._home

    # -- listing and stat ----------------------------------------------------------------
    def list_dir(self, path: str) -> list[FileItem]:
        self._check_open()
        script = guestops.ps_list(path) if self.windows else guestops.posix_list(path)
        out = self.channel.sh(script, path=path)
        return guestops.parse_listing(out.decode("utf-8", "surrogateescape"), path, self.windows)

    def stat(self, path: str) -> FileItem:
        self._check_open()
        script = guestops.ps_stat(path) if self.windows else guestops.posix_stat(path)
        out = self.channel.sh(script, path=path)
        items = guestops.parse_listing(out.decode("utf-8", "surrogateescape"), self.parent(path), self.windows)
        if not items:
            raise OSError(errno.ENOENT, tr("No such file or directory"), path)
        return items[0]

    def is_dir(self, path: str) -> bool:
        try:
            return self.stat(path).is_dir
        except FileNotFoundError:
            return False
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                return False
            raise

    def exists(self, path: str) -> bool:
        try:
            self.stat(path)
            return True
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                return False
            raise

    # -- changes -------------------------------------------------------------------------
    def mkdir(self, path: str) -> None:
        self._check_open()
        self.channel.sh(guestops.ps_mkdir(path) if self.windows else guestops.posix_mkdir(path), path=path)

    def remove(self, path: str, recursive: bool = False) -> None:
        self._check_open()
        self.channel.sh(guestops.ps_remove(path, recursive) if self.windows
                        else guestops.posix_remove(path, recursive), path=path)

    def rename(self, src: str, dst: str) -> None:
        self._check_open()
        self.channel.sh(guestops.ps_rename(src, dst) if self.windows else guestops.posix_rename(src, dst), path=src)

    def chmod(self, path: str, mode: int) -> None:
        if self.windows:
            raise OSError(errno.ENOTSUP, tr("Windows has no such permissions"), path)
        self._check_open()
        self.channel.sh(guestops.posix_chmod(path, mode), path=path)

    def readlink(self, path: str) -> str:
        if self.windows:
            raise OSError(errno.EINVAL, tr("not a symbolic link"), path)
        self._check_open()
        return self.channel.sh(guestops.posix_readlink(path), path=path).decode("utf-8", "surrogateescape").rstrip("\r\n")

    def symlink(self, target: str, link_path: str) -> None:
        raise OSError(errno.ENOTSUP, tr("the guest channel cannot make links"), link_path)

    hardlink = symlink

    def copy(self, src: str, dst: str) -> None:
        raise OSError(errno.ENOTSUP, tr("the guest channel cannot copy inside the VM"))

    # -- file content --------------------------------------------------------------------
    def _private_dir(self) -> str:
        return private_tempdir("file")

    def _download(self, path: str, size: int, dest: str) -> None:
        """Copy the guest file into *dest*; fewer bytes than its *size* is a failure."""
        self._fetch(path, size, dest)
        if not os.path.isfile(dest) or os.path.getsize(dest) < size:
            raise OSError(errno.EIO, tr("the file was not fully copied out of the VM"), path)

    def _fetch(self, path: str, size: int, dest: str) -> None:
        acc = self._accelerator
        if acc is not None and size >= ACCELERATE_FROM:
            stage = "x" + uuidlib.uuid4().hex
            guest_stage = self._path.join(acc.guest_dir, stage)
            try:
                if self.windows:
                    self.channel.sh(f"Copy-Item -LiteralPath {guestops.ps_str(path)} -Destination "
                                    f"{guestops.ps_str(guest_stage)} -Force", path=path)
                else:
                    self.channel.sh(f"cp -f -- {shlex.quote(path)} {shlex.quote(guest_stage)}", path=path)
                _copy_stage(os.path.join(acc.host_dir, stage), dest)
                return
            except OSError as exc:
                log.info("VM shared folder transfer failed (%s); using the hypervisor's copy", type(exc).__name__)
            finally:
                try:
                    os.unlink(os.path.join(acc.host_dir, stage))
                except OSError:
                    pass
        self.channel.copy_from(path, dest, timeout=copy_timeout(size))

    def _upload(self, local: str, path: str) -> None:
        """Copy *local* into the guest and check that all of it arrived."""
        size = os.path.getsize(local)
        self._send(local, size, path)
        script = (f"Write-Output (Get-Item -LiteralPath {guestops.ps_str(path)} -Force).Length" if self.windows
                  else f"stat -L -c %s -- {shlex.quote(path)} 2>/dev/null || stat -L -f %z {shlex.quote(path)}")
        said = self.channel.sh(script, path=path).strip()
        if not said.isdigit() or int(said) != size:
            raise OSError(errno.EIO, tr("the file did not fully arrive in the VM"), path)

    def _send(self, local: str, size: int, path: str) -> None:
        acc = self._accelerator
        if acc is not None and size >= ACCELERATE_FROM:
            stage = "x" + uuidlib.uuid4().hex
            host_stage = os.path.join(acc.host_dir, stage)
            try:
                _copy_stage(local, host_stage)
                guest_stage = self._path.join(acc.guest_dir, stage)
                if self.windows:
                    self.channel.sh(f"Move-Item -LiteralPath {guestops.ps_str(guest_stage)} -Destination "
                                    f"{guestops.ps_str(path)} -Force", path=path)
                else:
                    # cat, not cp: the file gets the guest's usual mode, not the shared folder's
                    self.channel.sh(f"cat < {shlex.quote(guest_stage)} > {shlex.quote(path)} && "
                                    f"rm -f -- {shlex.quote(guest_stage)}", path=path)
                return
            except OSError as exc:
                log.info("VM shared folder transfer failed (%s); using the hypervisor's copy", type(exc).__name__)
            finally:
                try:
                    os.unlink(host_stage)
                except OSError:
                    pass
        self.channel.copy_to(local, path, timeout=copy_timeout(size))

    def open_read(self, path: str):
        self._check_open()
        item = self.stat(path)
        if item.stat_error:
            raise OSError(errno.EACCES, tr("not copied: what it is could not be read in the virtual machine"), path)
        if item.is_dir:
            raise IsADirectoryError(errno.EISDIR, tr("Is a directory"), path)
        if item.size > MAX_FILE_BYTES:
            raise OSError(errno.EFBIG, tr("the file is larger than the guest channel can take ({size} MiB)").format(size=MAX_FILE_BYTES >> 20),
                          path)
        folder = self._private_dir()
        local = os.path.join(folder, "content")
        try:
            self._download(path, item.size, local)
            if not os.path.isfile(local):
                raise OSError(errno.EIO, tr("the file was not copied out of the VM"), path)
            return _TempReader(local, folder)
        except BaseException:
            drop_tempdir(folder)
            raise

    def open_write(self, path: str, append: bool = False):
        self._check_open()
        base = self._path.basename(path.rstrip("\\/"))
        if not base:
            raise OSError(errno.EINVAL, tr("not a file name"), path)
        folder = self._private_dir()
        # named like the guest file: the hypervisors' copy commands keep the name
        local = os.path.join(folder, base if base not in (".", "..") else "file")
        try:
            if append:
                try:
                    item = self.stat(path)
                    if item.size > MAX_FILE_BYTES:
                        raise OSError(errno.EFBIG, tr("the file is too large to add to"), path)
                    self._download(path, item.size, local)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    if exc.errno != errno.ENOENT:
                        raise
            upload = lambda p: self._upload(p, path)  # noqa: E731
            if append and os.path.exists(local):
                return _AppendWriter(local, folder, upload)
            return _TempWriter(local, folder, upload)
        except BaseException:
            drop_tempdir(folder)
            raise

    # -- the line-mode shell ---------------------------------------------------------------
    def run_command(self, command: str, cwd: str | None = None, *, timeout: float = 120.0) -> tuple[bytes, int, str]:
        """Run one command line in the guest, in *cwd*; returns (its output, its exit status, the folder it
        ended in). Output past MAX_COMMAND_OUTPUT is cut."""
        self._check_open()
        if is_paranoid():  # also a pane opened before the mode was switched on
            raise PermissionError(tr("Paranoid security mode runs no command in a virtual machine."))
        if self.windows:
            go = f"Set-Location -LiteralPath {guestops.ps_str(cwd)}\n" if cwd else ""
            script = (go + command + "\n$axs = $?\nWrite-Output \"`n@@AXCWD:$((Get-Location).Path)@@\"\n"
                      "if (-not $axs -and -not $LASTEXITCODE) { $global:axrc = 1 }")
        else:
            go = f"cd -- {shlex.quote(cwd)} 2>/dev/null\n" if cwd else ""
            script = f"{go}{command}\n__axrc=$?\nprintf '\\n@@AXCWD:%s@@\\n' \"$PWD\"\nexit $__axrc"
        out = self.channel.run_script(script, timeout=timeout)
        data = out.out
        new_cwd = cwd or ""
        at = data.rfind(b"\n@@AXCWD:")
        if at >= 0:
            tail = data[at + len(b"\n@@AXCWD:"):]
            end = tail.find(b"@@")
            if end >= 0:
                new_cwd = tail[:end].decode("utf-8", "surrogateescape")
                data = data[:at]
        if len(data) > MAX_COMMAND_OUTPUT:
            data = data[:MAX_COMMAND_OUTPUT] + ("\n" + tr("[output cut]") + "\n").encode()
        if out.truncated:
            data += ("\n" + tr("[output cut]") + "\n").encode()
        if out.err:
            data += (b"\n" if data and not data.endswith(b"\n") else b"") + out.err.encode("utf-8", "replace")
        return data, out.rc, new_cwd


class _AppendWriter(_TempWriter):
    """:class:`_TempWriter` that opens the downloaded copy for appending."""

    def __init__(self, path: str, folder: str, upload) -> None:
        io.BufferedWriter.__init__(self, io.FileIO(path, "ab"))
        self._path, self._folder, self._upload = path, folder, upload
        self._done = False
        self._failed = False
        self._written = os.path.getsize(path)
