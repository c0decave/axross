"""Where a SQLite browser's database file lives: in place, or a working copy.

SQLite reads and writes a file through the operating system - pages, locks,
a journal beside it. A **local** file is therefore opened where it is. A
file on any other backend (SFTP, S3, ADB, ...) cannot be: it is fetched into
a private working copy, opened there, and written back as a whole when the
user saves (:class:`WorkingCopy`).

**The copy.** A folder of its own (0700) in axross's spool area
(core.read_spool), the file in it 0600; removed when the window closes, and
swept by the next run when axross crashed. The journal files beside the
remote database come along: a ``-wal`` holds committed transactions the main
file does not have yet, a ``-journal`` the pages to roll an interrupted one
back - SQLite applies either when it opens the copy, exactly as it would
have on the server. The ``-shm`` is an index SQLite builds again. What was
fetched is remembered (:class:`Fingerprint`: size and time of each file), and
the files are looked at again after the download: a database written
meanwhile is fetched again, and said to be busy when it does not hold still.

**Writing back.** Never the working file itself - a snapshot
(core.sqlite_browser.Session.snapshot: SQLite's backup, refused while a
transaction is open, taken after a checkpoint), so no upload ever carries
half a transaction, a hot journal or pages still in a write-ahead log. Before
it goes up the remote files are compared with what was fetched
(:meth:`WorkingCopy.remote_state`: size, time and the header bytes every
write changes): changed since, or a journal there now, and the caller asks
first. The upload (:meth:`WorkingCopy.upload`) goes to a temporary name, is
checked, and only then takes the database's place by a rename; the server's
stale ``-wal`` / ``-shm`` are renamed aside just before and removed just
after - whatever breaks before the rename, the server holds what it held.

**The backup before the first change** of a local file
(:func:`backup_beside`): a consistent copy next to it, made by SQLite's
backup - never a plain file copy, which could catch a write half way.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from core.i18n import tr

log = logging.getLogger(__name__)

#: Whether a remote database may be written back at all. Off in axross
#: 0.15.186: a database on another connection is opened read-only, and no
#: upload is reachable from the window - the write-back below (its state
#: machine and its tests) stays, for a later release to switch on once a
#: review passes it.
WRITE_BACK_ENABLED = False
#: A remote database larger than this is downloaded only after a question.
ASK_ABOVE = 64 * 1024 * 1024
#: The journal files fetched with a database (the -shm is rebuilt).
FETCHED_SIDECARS = ("-wal", "-journal")
#: The journal files looked at before an upload.
WATCHED_SIDECARS = ("-wal", "-journal", "-shm")
#: The name of the database inside its working folder.
COPY_NAME = "database.sqlite"
#: Bytes read and written at a time.
CHUNK = 1024 * 1024
#: How often a download is tried again when the database changed meanwhile.
FETCH_TRIES = 3


class TransferStopped(Exception):
    """The download or upload was cancelled."""


def is_local(backend) -> bool:
    """Whether *backend* is this computer's file system (SQLite can open
    the file in place). An MTP device mounted as a folder (jmtpfs) is not:
    MTP has no byte-range locks and such a mount writes a file back whole
    when it is closed, so SQLite's locking and its journal cannot be relied
    on there (review 3, L9) - it is handled as a remote database."""
    from core.previews import _is_local_backend

    if any(cls.__name__ == "MtpSession" for cls in type(backend).__mro__):
        return False
    return bool(_is_local_backend(backend))


def unfinished_text(intent: "UploadIntent") -> str:
    """What the window says of an upload an earlier version or a crash left
    half done (nothing is done about it automatically): what may be on the
    server, every file the upload left there, and how to put the old state
    back by hand (review 4, L9)."""
    data = intent.data
    name = intent.remote
    lines = [tr("An earlier upload of {name} did not finish. On the server it may be the old "
                "file, the new one, or the old one without its write-ahead log.").format(
                    name=name)]
    temp = data.get("temp")
    if temp:
        lines.append(tr("The new file may still lie there under a temporary name: {temp}. It "
                        "can be deleted.").format(temp=temp))
    replaced = data.get("replaced")
    if replaced:
        lines.append(tr("The old file may lie there as {old}: rename it back to {name} to "
                        "have the old state again.").format(old=replaced, name=name))
    for original, moved in data.get("aside", []):
        if original.endswith("-shm"):
            continue          # an index SQLite makes anew: nothing to put back (review 5, L14)
        lines.append(tr("The old file's log was moved to {moved}: rename it back to "
                        "{original} (with the old file in place) to have the old state "
                        "again.").format(moved=moved, original=original))
    lines.append(tr("This version does nothing about it by itself; look at the files on the "
                    "server before you rely on the database. This note is shown once."))
    return "\n".join(lines)


def mark_reported(intent: "UploadIntent") -> None:
    """The leftover record was shown: it is kept on disk, but not shown
    again on the next opening (review 4, L9)."""
    if intent.data.get("reported"):
        return
    intent.data["reported"] = True
    try:
        intent.save()
    except OSError as exc:
        log.info("the upload record could not be marked as shown: %s", exc)


#: Path parts of a folder that is a remote file system's mount, though it is
#: reached as a local path: axross's own MTP mounts, a desktop's GVFS mounts.
_MTP_MOUNT_PREFIX = "axross-mtp-"


#: File system types (mountinfo) of a network file system: sqlite.org warns of
#: their locking, and a file there is shared with other machines (review 5, M12).
NETWORK_FS = frozenset({"nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "ceph", "afs",
                        "glusterfs", "lustre", "davfs", "coda", "ncpfs", "gpfs"})
#: ... and of a folder shared with a host or a virtual machine, which the other
#: system may write at the same time (locking over vboxsf is known to fail:
#: review 6, L3).
HOST_SHARED_FS = frozenset({"vboxsf", "virtiofs", "drvfs", "prl_fs", "vmhgfs"})
_MTP_FOLDER = re.compile(re.escape(_MTP_MOUNT_PREFIX) + r"[a-z0-9_]{8}")
_GVFS_MOUNT = re.compile(r"[a-z][a-z0-9+.-]*:[^/]*=[^/]*")


def mount_reason(path: str) -> str:
    """Why the local *path* is handled as a remote database - opened as a
    private copy, only read ("" when it is not): it lies on an MTP phone's
    mount (axross's own ``axross-mtp-XXXXXXXX`` folder, a desktop's GVFS
    ``mtp:host=…`` path), any other GVFS mount, a FUSE file system (sshfs,
    rclone, axross's own Mount as FUSE: mountinfo's type ``fuse`` /
    ``fuse.*``) or a network file system (NFS, SMB/CIFS, 9p, …). There
    SQLite's locks and its journal are only as good as the mounter's - an
    MTP mount writes a file back whole when it is closed (review 4, M4). A
    FUSE file system on a local disk (``fuseblk``: NTFS, exFAT) is a local
    disk. The real path is looked at (a link into a mount is the mount: review
    5, L8), and only names a mounter gives (a folder called
    ``axross-mtp-backup`` is none: L9). Runs on a worker thread: it reads
    mountinfo and resolves links."""
    from core.tmpfs_detect import fs_type

    real = os.path.realpath(path)
    try:
        from core.mtp_client import live_mount_dirs

        mounts = [os.path.realpath(d) for d in live_mount_dirs()]
    except ImportError:          # pragma: no cover - a build without MTP
        mounts = []
    if any(real.startswith(d.rstrip(os.sep) + os.sep) for d in mounts):
        return tr("An MTP phone's mount")         # a live MTP session's folder, by any name
    parts = real.split(os.sep)
    for index, part in enumerate(parts[:-1]):
        if _MTP_FOLDER.fullmatch(part):
            return tr("An MTP phone's mount")
        if part in ("gvfs", ".gvfs") and index + 1 < len(parts) - 1 \
                and _GVFS_MOUNT.fullmatch(parts[index + 1]):
            scheme = parts[index + 1].split(":", 1)[0].lower()
            return tr("An MTP phone's mount") if scheme == "mtp" else tr(
                "A desktop mount ({kind})").format(kind=scheme)
    kind = fs_type(path)
    if kind == "fuse" or kind.startswith("fuse."):
        return tr("A FUSE mount ({kind})").format(kind=kind)
    if kind in NETWORK_FS:
        return tr("A network file system ({kind})").format(kind=kind)
    if kind in HOST_SHARED_FS:
        return tr("A folder shared with another system ({kind})").format(kind=kind)
    return ""


def remote_lock_text(what: str) -> str:
    """The state strip's note for a remote database (*what*: where it is)."""
    text = tr("Remote database: read-only in this version – to change it, copy it to a "
              "local folder, edit it there, and copy it back.")
    return f"{what}. {text}" if what else text


def local_mode(path: str) -> dict:
    """How the local database *path* can be opened - on the worker, never on
    the GUI thread (``os.access`` on a hanging mount does not return - review
    4, M5): ``{"remote": why it is handled as remote or "", "writable": bool,
    "immutable": bool}``."""
    reason = mount_reason(path)
    if reason:
        return {"remote": reason, "writable": False, "immutable": False}
    writable = local_writable(path)
    return {"remote": "", "writable": writable,
            "immutable": (not writable) and immutable_needed(path)}


def is_production(backend) -> bool:
    """Whether *backend* belongs to a profile flagged production."""
    from core.safety_tarpit import is_production as flagged

    return flagged(getattr(backend, "_axross_profile", None))


def local_writable(path: str) -> bool:
    """Whether the local database *path* can be written: the file itself
    and - for the journal SQLite makes beside it - its folder."""
    folder = os.path.dirname(os.path.abspath(path)) or "."
    return os.access(path, os.W_OK) and os.access(folder, os.W_OK | os.X_OK)


def immutable_needed(path: str) -> bool:
    """Whether the local database *path* can only be opened ``immutable``:
    it is in write-ahead-log mode, has no log to read, and its folder takes
    no ``-shm`` file - SQLite then cannot open it even read-only. Nothing is
    lost that way (an empty or missing log holds no transaction); what
    another program writes while it is open is not seen by SQLite, so the
    session is read anew once one did (core.sqlite_browser.Session.check_fresh)."""
    folder = os.path.dirname(os.path.abspath(path)) or "."
    if os.access(folder, os.W_OK | os.X_OK):
        return False
    try:
        with open(path, "rb") as fh:
            header = fh.read(20)
    except OSError:
        return False
    if len(header) < 20 or header[18] != 2:   # the file format's write version: 2 is WAL
        return False
    try:
        if os.path.getsize(path + "-wal") > 0:
            return False     # a log with content: immutable would hide its transactions
    except OSError:
        pass
    return not os.path.exists(path + "-shm")


@dataclass
class Fingerprint:
    """What a remote database and its journals were when they were fetched:
    size, modification time and birth time of each file, and the bytes of
    their headers that every write changes - the database's file change
    counter, page count and version-valid-for number (offsets 24, 28, 92),
    the write-ahead log's checkpoint sequence and salts (offsets 12-24).
    Size and time alone miss most changes: an UPDATE rarely changes the
    size, and many backends round the time to the second or the minute. A
    file that is not there is absent."""

    files: dict[str, tuple[int, float]] = field(default_factory=dict)
    headers: dict[str, bytes] = field(default_factory=dict)
    born: float | None = None        # the database file's birth time, where reported
    #: SHA-256 of the content of the database and its -wal as fetched (N5: in WAL
    #: mode another client's change keeps size, minute and header the same).
    digests: dict[str, str] = field(default_factory=dict)

    def differs(self, other: "Fingerprint", suffixes=("",)) -> bool:
        return (self.born != other.born and "" in suffixes) or any(
            self.files.get(s) != other.files.get(s)
            or self.headers.get(s) != other.headers.get(s) for s in suffixes)


#: (start, end) of the header bytes compared, per file.
HEADER_PARTS = {"": ((24, 32), (92, 96)), "-wal": ((12, 24),)}


def _header_marks(backend, path: str, suffix: str) -> bytes:
    """The compared bytes of the header of *path* (b"" when it is too short)."""
    parts = HEADER_PARTS.get(suffix)
    if not parts:
        return b""
    with backend.open_read(path) as fh:
        head = fh.read(100)
    if len(head) < max(end for _start, end in parts):
        return b""
    return b"".join(head[start:end] for start, end in parts)


def _stat(backend, path: str) -> tuple[int, float] | None:
    try:
        item = backend.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError:
        try:
            if not backend.exists(path):
                return None
        except OSError:
            pass
        raise
    if item is None:
        return None
    try:
        stamp = item.modified.timestamp()
    except (AttributeError, OSError, OverflowError, ValueError):
        stamp = 0.0
    return int(item.size or 0), float(stamp)


def _born(backend, path: str) -> float | None:
    """The birth time a backend reports for *path* (a file put in another's
    place has a new one); None when it reports none."""
    try:
        created = getattr(backend.stat(path), "created", None)
        return created.timestamp() if created is not None else None
    except (OSError, AttributeError, OverflowError, ValueError):
        return None


def fingerprint(backend, path: str, suffixes=("",) + WATCHED_SIDECARS) -> Fingerprint:
    """The :class:`Fingerprint` of the database *path* on *backend*. A
    journal file that cannot be asked about counts as absent."""
    files, headers = {}, {}
    for suffix in suffixes:
        try:
            found = _stat(backend, path + suffix)
        except OSError:
            if not suffix:
                raise
            found = None
        if found is None:
            continue
        files[suffix] = found
        if suffix in HEADER_PARTS and found[0] > 0:
            try:
                headers[suffix] = _header_marks(backend, path + suffix, suffix)
            except FileNotFoundError:
                continue
            except OSError:
                if not suffix:
                    raise
    born = _born(backend, path) if "" in files else None
    return Fingerprint(files, headers, born)


@dataclass
class RemoteState:
    """What the server holds now, against what was fetched."""

    missing: bool = False          # the database is gone
    changed: bool = False          # it was written since the fetch
    journal: bool = False          # a rollback journal with content lies beside it
    wal: bool = False              # a write-ahead log with content lies beside it
    stale_sidecars: list[str] = field(default_factory=list)   # -wal / -shm to remove

    @property
    def clean(self) -> bool:
        return not (self.missing or self.changed or self.journal or self.wal)


class WorkingCopy:
    """The private copy of one remote database; see the module."""

    def __init__(self, backend, remote_path: str, folder: str, fetched: Fingerprint) -> None:
        self.backend = backend
        self.remote_path = remote_path
        self.folder = folder
        self.path = os.path.join(folder, COPY_NAME)
        self.fetched = fetched
        #: The journals that came with it: {"-wal": bytes, ...}.
        self.sidecars: dict[str, int] = {}
        #: The database was being written while it was fetched.
        self.busy = False
        #: SHA-256 of what came down, by suffix ("" and "-wal").
        self.digests: dict[str, str] = {}
        #: The record of an upload that did not finish (an earlier version's, a
        #: crash's): reported, never settled when the file is opened.
        self.unfinished: UploadIntent | None = None
        self._snapshots = 0

    # -- fetching -----------------------------------------------------------

    @staticmethod
    def new_folder() -> str:
        """A new private folder (0700) for a working copy."""
        from core import read_spool

        directory = read_spool.named_spool_dir()
        folder = tempfile.mkdtemp(prefix=read_spool.spool_name_prefix("sqlite"), dir=directory)
        os.chmod(folder, 0o700)
        return folder

    @classmethod
    def fetch(cls, backend, remote_path: str, *, cancelled=None, progress=None) -> "WorkingCopy":
        """Download *remote_path* and its journals. ``progress(done, total)``
        in bytes; ``cancelled()`` true stops it (TransferStopped, nothing
        left behind)."""
        from core import read_spool

        # an upload an earlier version left half done is only reported: opening a file
        # never writes the server (review 3, R4) - not even to finish or undo that
        unfinished = UploadIntent.load(backend, remote_path)
        if unfinished is not None and unfinished.data.get("reported"):
            unfinished = None         # said once already (review 4, L9)
        before = fingerprint(backend, remote_path)
        if "" not in before.files:
            raise FileNotFoundError(tr("The database is no longer there."))
        read_spool.ensure_spool_room(read_spool.named_spool_dir(),
                                     sum(size for size, _t in before.files.values()))
        folder = cls.new_folder()
        copy = cls(backend, remote_path, folder, before)
        copy.unfinished = unfinished
        try:
            for attempt in range(FETCH_TRIES):
                copy._download(before, cancelled, progress)
                after = fingerprint(backend, remote_path)
                if not after.differs(before, ("",) + FETCHED_SIDECARS):
                    copy.busy = False
                    break
                # written while it was read: what came down may be half of
                # a transaction. Again, from what is there now.
                log.info("%s changed while it was fetched (try %d)", remote_path, attempt + 1)
                copy.busy = True
                before = after
                if "" not in before.files:
                    raise FileNotFoundError(tr("The database is no longer there."))
            before.digests = dict(copy.digests)
            copy.fetched = before
            copy.recover()
        except BaseException:
            copy.cleanup()
            raise
        return copy

    def _download(self, state: Fingerprint, cancelled, progress) -> None:
        from core.local_fs import create_private_file

        total = sum(size for suffix, (size, _t) in state.files.items()
                    if suffix == "" or suffix in FETCHED_SIDECARS)
        done = 0
        self.sidecars = {}
        self.digests = {}
        for suffix in ("",) + FETCHED_SIDECARS + ("-shm",):
            try:
                os.remove(self.path + suffix)
            except OSError:
                pass
        for suffix in ("",) + FETCHED_SIDECARS:
            if suffix not in state.files:
                continue
            if suffix and state.files[suffix][0] == 0:
                continue   # an empty journal holds nothing
            try:
                source = self.backend.open_read(self.remote_path + suffix)
            except FileNotFoundError:
                if not suffix:
                    raise
                continue   # the journal went meanwhile: the look after the download says so
            digest = hashlib.sha256()
            with source, create_private_file(self.path + suffix, 0o600) as target:
                while True:
                    if cancelled is not None and cancelled():
                        raise TransferStopped()
                    data = source.read(CHUNK)
                    if not data:
                        break
                    digest.update(data)
                    target.write(data)
                    done += len(data)
                    if progress is not None:
                        progress(done, max(total, done))
            self.digests[suffix] = digest.hexdigest()
            if suffix:
                self.sidecars[suffix] = os.path.getsize(self.path + suffix)

    def recover(self) -> None:
        """Let SQLite finish what the fetched journals describe, in the copy:
        an interrupted transaction is rolled back from the ``-journal``, the
        committed ones of the ``-wal`` are written into the file. Done once,
        read-write, before the browser opens the copy (a read-only open
        cannot roll a journal back). A file SQLite cannot read is left as it
        is: opening it says why."""
        if not self.sidecars:
            return
        import sqlite3

        from core import sqlite_browser as SB

        try:
            conn, guard, _report = SB.connect(self.path, read_only=False, timeout=1.0)
        except SB.BrowserError as exc:
            log.info("the working copy of %s could not be recovered: %s", self.remote_path, exc)
            return
        try:
            with SB.trusted(guard):
                conn.execute("SELECT count(*) FROM sqlite_master").fetchall()
                if "-wal" in self.sidecars:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        except sqlite3.Error as exc:
            log.info("the working copy of %s could not be recovered: %s", self.remote_path, exc)
        finally:
            conn.close()

    # -- writing back -------------------------------------------------------

    def remote_state(self, cancelled=None) -> RemoteState:
        """Compare the server with what was fetched (see the module)."""
        now = fingerprint(self.backend, self.remote_path)
        state = RemoteState()
        if "" not in now.files:
            state.missing = True
            return state
        state.changed = now.differs(self.fetched, ("",) + FETCHED_SIDECARS)
        if not state.changed and self.fetched.digests:
            # the content itself, read once more (an upload sends all of it anyway)
            state.changed = remote_digests(self.backend, self.remote_path, cancelled=cancelled
                                           ) != self.fetched.digests
        state.journal = now.files.get("-journal", (0, 0.0))[0] > 0
        state.wal = now.files.get("-wal", (0, 0.0))[0] > 0
        state.stale_sidecars = [s for s in ("-wal", "-shm") if s in now.files]
        return state

    def snapshot_path(self) -> str:
        """A new name in the working folder for the snapshot to upload."""
        self._snapshots += 1
        return os.path.join(self.folder, f"upload-{self._snapshots}.sqlite")

    def local_clean(self) -> str:
        """"" when the working copy has no journal with content beside it;
        else what is in the way. Checked before a snapshot goes up."""
        for suffix in ("-journal", "-wal"):
            try:
                if os.path.getsize(self.path + suffix) > 0:
                    return tr("The working copy still has a {suffix} file with content: a "
                              "transaction is not finished.").format(suffix=suffix)
            except OSError:
                continue
        return ""

    def upload(self, snapshot: str, *, cancelled=None, progress=None,
               remove_sidecars: bool = False) -> Fingerprint:
        """Put the snapshot file *snapshot* in the remote database's place -
        the write-back state machine of :func:`write_back` (see there). The
        snapshot is removed afterwards; the new :class:`Fingerprint` is kept
        and returned. OSError (UploadUnresolved when the server could not be
        looked at again: a log is parked, the window says where) when it did
        not go up; TransferStopped when stopped before it was in place."""
        try:
            write_back(self.backend, self.remote_path, snapshot, cancelled=cancelled,
                       progress=progress, move_logs=remove_sidecars)
        finally:
            try:
                os.remove(snapshot)
            except OSError:
                pass
        try:
            self.fetched = fingerprint(self.backend, self.remote_path)
            self.fetched.digests = remote_digests(self.backend, self.remote_path)
        except OSError as exc:
            # in place, but not looked at again: the next upload asks first
            log.info("%s could not be looked at after the upload: %s", self.remote_path, exc)
            self.fetched = Fingerprint()
        return self.fetched

    # -- the folder ---------------------------------------------------------

    def keep_alive(self) -> None:
        """Mark the working folder as in use (the sweep of crashed runs'
        leftovers goes by the files' age)."""
        now = time.time()
        try:
            for name in os.listdir(self.folder):
                os.utime(os.path.join(self.folder, name), (now, now))
            os.utime(self.folder, (now, now))
        except OSError as exc:
            log.debug("could not touch %s: %s", self.folder, exc)

    def cleanup(self) -> None:
        """Remove the working folder and everything in it."""
        folder, self.folder = self.folder, ""
        if folder:
            shutil.rmtree(folder, ignore_errors=True)


def _mb(size: int) -> str:
    return f"{size / (1024 * 1024):.0f} MB"


# ---------------------------------------------------------------------------
# The write-back: an upload intent, settled by what the server holds (N2)
# ---------------------------------------------------------------------------

#: Bytes of a file's start whose SHA-256 is part of its signature.
SIGNATURE_BYTES = 1024 * 1024
#: Bytes of a write-ahead log's header compared to tell the old log (salts).
WAL_HEAD = 32


class UploadUnresolved(OSError):
    """The write-back broke off and the server could not be looked at again:
    what it holds is not known. Its intent is kept (:func:`intent_dir`) and
    is settled before the next upload or fetch of the same database."""


class UploadRefused(OSError):
    """The write-back was not started: it could not be done safely."""


def intent_dir() -> Path:
    """Where unfinished write-backs are written down (a private folder in
    axross's settings folder): they survive a crash or a kill."""
    from core import i18n

    return Path(i18n.SETTINGS_FILE).parent / "sqlite-uploads"


def _intent_key(backend, remote: str) -> str:
    profile = getattr(getattr(backend, "_axross_profile", None), "name", "") or ""
    ident = "\x00".join((type(backend).__name__, str(getattr(backend, "name", "") or ""),
                         str(profile), remote))
    return hashlib.sha256(ident.encode("utf-8", "surrogatepass")).hexdigest()[:32]


class UploadIntent:
    """The record of one write-back, kept on disk from before its first step
    to after its last: its route, the signatures of the new file and of the
    file it replaces, the old log's header, the temporary name and every log
    moved aside (each written down BEFORE the move). Whatever stopped it - a
    broken connection, a lost reply, a kill - :func:`settle` finishes or
    undoes it from what the server holds then."""

    def __init__(self, backend, remote: str, data: dict | None = None) -> None:
        self.backend = backend
        self.remote = remote
        self.path = intent_dir() / f"{_intent_key(backend, remote)}.json"
        self.data = data if data is not None else {}

    @classmethod
    def load(cls, backend, remote: str) -> "UploadIntent | None":
        intent = cls(backend, remote)
        try:
            data = json.loads(intent.path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):  # a file nested too deep: no intent
            return None
        if not isinstance(data, dict) or data.get("remote") != remote:
            return None
        intent.data = data
        return intent

    def save(self) -> None:
        folder = self.path.parent
        folder.mkdir(parents=True, exist_ok=True)
        os.chmod(folder, 0o700)
        part = folder / f".{self.path.name}.{secrets.token_hex(4)}"
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(part, self.path)

    def remove(self) -> None:
        try:
            os.remove(self.path)
        except FileNotFoundError:
            pass

    def parked(self) -> list[str]:
        """The server's logs moved aside and not yet back or removed."""
        return [moved for _orig, moved in self.data.get("aside", [])]


def local_signature(path: str) -> dict:
    """Size, first 100 bytes and the SHA-256 of the first SIGNATURE_BYTES
    of the local file *path* - what a file on the server is told by."""
    with open(path, "rb") as fh:
        start = fh.read(SIGNATURE_BYTES)
    return {"size": os.path.getsize(path), "head": start[:100].hex(),
            "digest": hashlib.sha256(start).hexdigest()}


def remote_signature(backend, path: str) -> dict | None:
    """The same of *path* on *backend*; None when it is not there."""
    found = _stat(backend, path)
    if found is None:
        return None
    with backend.open_read(path) as fh:
        start = b""
        while len(start) < SIGNATURE_BYTES:
            data = fh.read(SIGNATURE_BYTES - len(start))
            if not data:
                break
            start += data
    return {"size": found[0], "head": start[:100].hex(),
            "digest": hashlib.sha256(start).hexdigest()}


def remote_digests(backend, path: str, cancelled=None) -> dict[str, str]:
    """SHA-256 of the whole content of the database *path* and its -wal on
    *backend* (the -wal only when it has content), read in pieces."""
    out = {}
    for suffix in ("",) + FETCHED_SIDECARS:
        found = _stat(backend, path + suffix) if suffix else True
        if suffix and (found is None or found[0] == 0):
            continue
        digest = hashlib.sha256()
        try:
            with backend.open_read(path + suffix) as fh:
                while True:
                    if cancelled is not None and cancelled():
                        raise TransferStopped()
                    data = fh.read(CHUNK)
                    if not data:
                        break
                    digest.update(data)
        except FileNotFoundError:
            if not suffix:
                raise
            continue
        out[suffix] = digest.hexdigest()
    return out


def _wal_head(backend, path: str) -> str:
    """The first WAL_HEAD bytes of the log *path* as hex ("" when absent or empty)."""
    found = _stat(backend, path)
    if found is None or found[0] == 0:
        return ""
    with backend.open_read(path) as fh:
        return fh.read(WAL_HEAD).hex()


def upload_route(backend) -> str:
    """How a database is put back on *backend*: "rename" (a temporary file
    renamed over it - SFTP, SMB, WebDAV, Dropbox, …), "atomic" (a write that
    replaces it whole or not at all - S3, Azure Blob, rsync) or "in_place"
    (written over - TFTP: not atomic, said before)."""
    from core import atomic_io as AIO

    if not AIO._cannot_rename(backend):
        return "rename"
    if AIO._is_native_atomic(backend):
        return "atomic"
    return "in_place"


def write_back(backend, remote: str, snapshot: str, *, cancelled=None, progress=None,
               move_logs: bool = False) -> None:
    """Put the local database *snapshot* in the place of *remote* on
    *backend*, safely whatever breaks (N2). A small state machine whose
    record (:class:`UploadIntent`) is on disk from before its first step:

    1. **writing** - the snapshot goes to a temporary name beside the
       database (route "rename"), or straight over it (routes "atomic" and
       "in_place", which may not move a log: a log with content beside the
       database refuses them);
    2. **verified** - the temporary file is read back: size, header, the
       SHA-256 of its start;
    3. **aside** - each of the server's ``-wal`` / ``-shm`` is renamed to a
       name SQLite never reads, the name written down before the rename;
    4. **renamed** - the temporary file is renamed over the database;
    5. **settled** - :func:`settle` looks at what the server holds and
       finishes: the moved logs (and an old log left under its own name)
       removed, the record dropped.

    Any failure is followed by :func:`settle` too: a lost reply is decided
    by reading the server again, never assumed. The new file there: the
    upload went through. The old file there and the temporary one complete:
    it is finished (the user asked for it). Else it is undone - the logs put
    back where they were. A server that cannot be read keeps the record
    (UploadUnresolved): the next upload or fetch settles it first."""
    from core.sqlite_browser import is_sqlite_header

    pending = UploadIntent.load(backend, remote)
    if pending is not None:
        outcome = settle(backend, pending)
        if outcome == "conflict":
            raise UploadUnresolved(_conflict_text(pending))
    route = upload_route(backend)
    snap = local_signature(snapshot)
    if not is_sqlite_header(bytes.fromhex(snap["head"])[:16]):
        raise OSError(tr("The snapshot is no SQLite database; nothing was uploaded."))
    old = remote_signature(backend, remote)
    wal_head = _wal_head(backend, remote + "-wal")
    if wal_head and route != "rename":
        raise UploadRefused(tr(
            "A write-ahead log with content lies beside the database on the server, and this "
            "connection cannot move it aside safely: written over in its place, the new file "
            "would get the old log's pages. Nothing was uploaded. Let the program that uses "
            "the database on the server finish its log (a checkpoint), then upload again."))
    if wal_head and not move_logs:
        raise UploadRefused(tr(
            "A write-ahead log with content lies beside the database on the server: it has "
            "to be moved aside for the new file to be read right. Nothing was uploaded."))
    mode = None
    if old is not None:
        try:
            mode = int(getattr(backend.stat(remote), "permissions", 0) or 0) & 0o7777 or None
        except OSError:
            mode = None
    intent = UploadIntent(backend, remote, {
        "remote": remote, "route": route, "step": "writing", "snapshot": snap, "old": old,
        "old_wal": wal_head, "temp": None, "aside": [], "move_logs": bool(move_logs),
        "replaced": None, "mode": mode})
    intent.save()

    try:
        if route == "rename":
            _rename_route(backend, intent, snapshot, cancelled, progress)
        else:
            _direct_route(backend, intent, snapshot, cancelled, progress)
        outcome = settle(backend, intent)
    except BaseException as exc:
        try:
            outcome = settle(backend, intent)
        except OSError as again:
            raise UploadUnresolved(_parked_text(intent, again)) from exc
        if outcome == "rolled back":
            raise
        if outcome == "damaged":
            raise OSError(tr(
                "The upload broke off while the database on the server was written over in "
                "place (this connection cannot rename): it is damaged now. Upload again to "
                "put the whole file there.")) from exc
        if outcome == "conflict":
            raise UploadUnresolved(_conflict_text(intent)) from exc
        log.info("%s: the write-back's reply was lost, and it went through", remote)
    if outcome != "uploaded":
        raise UploadUnresolved(_parked_text(intent))


def _stream(backend, target: str, snapshot: str, total: int, cancelled, progress,
            *, direct: bool = False) -> None:
    from core import atomic_io as AIO

    with open(snapshot, "rb") as fh:
        class _Reader:
            def read(_self, size: int = CHUNK) -> bytes:
                if cancelled is not None and cancelled():
                    raise TransferStopped()
                return fh.read(size)

        def on_chunk(done: int) -> None:
            if progress is not None:
                progress(done, total)

        if direct:
            AIO.atomic_write_stream(backend, target, _Reader(), chunk_size=CHUNK,
                                    on_chunk=on_chunk)
            return
        done = 0
        reader = _Reader()
        with backend.open_write(target) as out:
            while True:
                data = reader.read(CHUNK)
                if not data:
                    break
                out.write(data)
                done += len(data)
                on_chunk(done)


def _rename_route(backend, intent: UploadIntent, snapshot: str, cancelled, progress) -> None:
    """Steps 1-4 on a backend that can rename, each written down first."""
    from core import atomic_io as AIO

    data, remote = intent.data, intent.remote
    temp = AIO._temp_sibling(backend, remote)
    data.update(temp=temp, step="writing")
    intent.save()
    _stream(backend, temp, snapshot, data["snapshot"]["size"], cancelled, progress)
    data["step"] = "written"
    intent.save()
    if remote_signature(backend, temp) != data["snapshot"]:
        raise OSError(tr("The uploaded file is not what was sent; the database on the server "
                         "was left as it was."))
    if cancelled is not None and cancelled():
        raise TransferStopped()
    data["step"] = "verified"
    intent.save()
    mode = data.get("mode")
    if mode and hasattr(backend, "chmod"):
        try:
            backend.chmod(temp, mode)
        except (OSError, NotImplementedError) as exc:
            log.info("%s keeps its own mode: %s", temp, exc)
    if data.get("move_logs"):
        _move_logs_aside(backend, intent)
    data["step"] = "aside"
    intent.save()
    _final_rename(backend, intent)


def _final_rename(backend, intent: UploadIntent) -> None:
    """Step 4: the temporary file over the database. A backend that will
    not rename onto an existing name gets the old file renamed aside first
    - that name, too, written down before."""
    data, remote, temp = intent.data, intent.remote, intent.data["temp"]
    try:
        backend.rename(temp, remote)
    except OSError as exc:
        try:
            from core.server_ops import _is_destination_exists_error, _replacement_backup_path
        except ImportError:  # pragma: no cover - a program without the transfers
            raise exc from None
        if not _is_destination_exists_error(exc) or not backend.exists(remote):
            raise
        data["replaced"] = _replacement_backup_path(backend, remote)
        intent.save()
        backend.rename(remote, data["replaced"])
        backend.rename(temp, remote)
    data["step"] = "renamed"
    intent.save()


def _direct_route(backend, intent: UploadIntent, snapshot: str, cancelled, progress) -> None:
    """A backend that cannot rename: an atomic put (S3, Azure Blob, rsync)
    or a write in place (TFTP); then the file read back."""
    data, remote = intent.data, intent.remote
    data["step"] = "writing"
    intent.save()
    _stream(backend, remote, snapshot, data["snapshot"]["size"], cancelled, progress,
            direct=True)
    data["step"] = "renamed"
    intent.save()


def _move_logs_aside(backend, intent: UploadIntent) -> None:
    """Rename the server's -wal and -shm to names SQLite never reads; each
    name written down BEFORE its rename (a lost reply is found by it)."""
    token = secrets.token_hex(6)
    remote = intent.remote
    for suffix in ("-wal", "-shm"):
        original = remote + suffix
        if not backend.exists(original):
            continue
        moved = f"{original}.{token}.old"
        intent.data["aside"].append([original, moved])
        intent.save()
        backend.rename(original, moved)


def settle(backend, intent: UploadIntent) -> str:
    """Finish or undo the write-back *intent* from what the server holds -
    each step idempotent, each decision made on a fresh look (OSError when
    the server cannot be read: the record stays). Returns "uploaded",
    "rolled back", "damaged" (written over in place and broken off) or
    "conflict" (the database there is neither the old nor the new one:
    nothing is touched)."""
    data = intent.data
    remote, snap, old = intent.remote, data.get("snapshot"), data.get("old")
    temp, replaced = data.get("temp"), data.get("replaced")
    main = remote_signature(backend, remote)
    if main is not None and main == snap:
        _finish(backend, intent)
        return "uploaded"
    # the old file renamed aside by the last step, the new one not yet in its place
    old_parked = bool(main is None and replaced and backend.exists(replaced)
                      and remote_signature(backend, replaced) == old)
    temp_ready = bool(data.get("route") == "rename" and temp and data.get("step") in (
        "verified", "aside", "renamed") and backend.exists(temp)
        and remote_signature(backend, temp) == snap)
    if (main == old or old_parked) and temp_ready:
        # the new file is complete beside the old one: finish what was asked for
        if data.get("move_logs"):
            planned = {orig: moved for orig, moved in data.get("aside", [])}
            for suffix in ("-wal", "-shm"):
                original = remote + suffix
                if original in planned:
                    if backend.exists(original) and not backend.exists(planned[original]):
                        backend.rename(original, planned[original])
                elif backend.exists(original):
                    moved = f"{original}.{secrets.token_hex(6)}.old"
                    data["aside"].append([original, moved])
                    intent.save()
                    backend.rename(original, moved)
        if old_parked:
            backend.rename(temp, remote)
            data["step"] = "renamed"
            intent.save()
        else:
            _final_rename(backend, intent)
        if remote_signature(backend, remote) != snap:
            raise OSError(tr("The database on the server is not what was uploaded."))
        _finish(backend, intent)
        return "uploaded"
    if main == old or old_parked:
        # undone: the database and every log back under their names, no temporary file
        if old_parked:
            backend.rename(replaced, remote)
        for original, moved in reversed(data.get("aside", [])):
            if backend.exists(moved) and not backend.exists(original):
                backend.rename(moved, original)
        if temp and backend.exists(temp):
            backend.remove(temp)
        intent.remove()
        return "rolled back"
    if data.get("route") == "in_place":
        # written over in place and broken off: the file there is damaged; only
        # the database was ever written, so a new upload puts it right
        intent.remove()
        return "damaged"
    # someone else's file is there now: nothing more is touched, the parked logs
    # (named in the message) are left where SQLite never reads them
    intent.remove()
    return "conflict"


def _finish(backend, intent: UploadIntent) -> None:
    """The new file is in place: the moved logs removed, an old log still
    under its own name removed (never left beside the new file), the
    temporary file gone, the record dropped. A log that cannot be removed
    is an error - never a success."""
    data = intent.data
    remote = intent.remote
    for _original, moved in data.get("aside", []):
        if backend.exists(moved):
            backend.remove(moved)
    old_wal = data.get("old_wal") or ""
    if old_wal and _wal_head(backend, remote + "-wal") == old_wal:
        backend.remove(remote + "-wal")          # the old log: it would replay old pages
    for leftover in (data.get("temp"), data.get("replaced")):
        if leftover and backend.exists(leftover):
            backend.remove(leftover)
    intent.remove()


def _parked_text(intent: UploadIntent, error: BaseException | None = None) -> str:
    parked = intent.parked()
    text = tr("The upload of {name} broke off and the server could not be looked at "
              "again{error}. Nothing is assumed: the next Upload (or opening it again) looks "
              "first and finishes or undoes it.").format(
        name=intent.remote, error=f" ({error})" if error else "")
    if parked:
        text += " " + tr("The server's log is parked as: {names}.").format(
            names=", ".join(parked))
    return text


def _conflict_text(intent: UploadIntent) -> str:
    parked = intent.parked()
    text = tr("An upload of {name} broke off, and the database on the server is now neither "
              "the old file nor the new one: another program changed it meanwhile. Nothing "
              "more was touched.").format(name=intent.remote)
    if parked:
        text += " " + tr("The server's old log is parked as: {names} – it belongs to the old "
                         "file; do not put it back beside this one.").format(
            names=", ".join(parked))
    return text


def settle_pending(backend, remote: str) -> str | None:
    """Settle an unfinished write-back of *remote* (from a broken
    connection, a crash or a kill) before anything else is done with it;
    what came of it (None: there was none)."""
    intent = UploadIntent.load(backend, remote)
    if intent is None:
        return None
    return settle(backend, intent)


def atomic_rename_possible(backend) -> bool:
    """Whether a file can be put in place on *backend* by a rename (an
    upload is then atomic); False for a backend without rename (TFTP)."""
    from core import atomic_io as AIO

    return not AIO._cannot_rename(backend)


def backup_name(path: str, now: float | None = None) -> str:
    """The backup's name beside *path*: ``data.db.axross-20261124-153000.bak``
    - marked as axross's own: only such files are ever pruned (a user's own
    ``data.db.<date>.bak`` was deleted: review 5, M1)."""
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    return f"{path}.axross-{stamp}.bak"


_BACKUP_RE = r"\.axross-(\d{8})-(\d{6})(?:-(\d+))?\.bak"


#: The end of a backup's name while it is written (renamed when it is whole).
PART = ".part"


def _backups(path: str) -> list[str]:
    """axross's backups beside *path* (``<name>.axross-<stamp>[-N].bak``),
    oldest first - by their stamp, then N as a number (a name sort put
    ``-1.bak`` before ``.bak`` and took the newest for the oldest)."""
    folder, name = os.path.split(os.path.abspath(path))
    pattern = re.compile(re.escape(name) + _BACKUP_RE)
    try:
        entries = os.listdir(folder or ".")
    except OSError:
        return []
    found = []
    for entry in entries:
        match = pattern.fullmatch(entry)
        if match:
            found.append(((match.group(1), match.group(2), int(match.group(3) or 0)), entry))
    return [os.path.join(folder, entry) for _key, entry in sorted(found)]


def prune_backups(path: str, keep: int, *, made: str = "") -> list[str]:
    """Remove all but the newest *keep* of axross's backups beside *path*
    (never *made*, the one just written), and parts of backups a kill left
    behind; what was removed (review 4, L1, L6; review 5, M1)."""
    folder, name = os.path.split(os.path.abspath(path))
    removed = []
    stale = re.compile(re.escape(name) + _BACKUP_RE + re.escape(PART)
                       + r"(?:-journal|-wal|-shm)?")
    try:
        entries = os.listdir(folder or ".")
    except OSError:
        entries = []
    for entry in entries:
        if stale.fullmatch(entry):
            full = os.path.join(folder, entry)
            try:
                if time.time() - os.lstat(full).st_mtime > 60:     # not one being written now
                    os.remove(full)
                    removed.append(full)
            except OSError:
                pass
    backups = [b for b in _backups(path) if not made or os.path.abspath(b) != os.path.abspath(made)]
    keep_others = max(0, keep - 1) if made else keep
    for old in backups[:max(0, len(backups) - keep_others)] if keep > 0 else []:
        try:
            os.remove(old)
            removed.append(old)
        except OSError as exc:
            log.info("an old backup %s could not be removed: %s", old, exc)
    return removed


def _next_backup_name(path: str) -> str:
    """The name of a new backup of *path*: this second's stamp, numbered above
    every backup (or part of one) of the same second there is - a pruned
    name taken again sorted as the oldest, and the newest was pruned next
    (review 6, L5)."""
    plain = backup_name(path)
    folder, name = os.path.split(os.path.abspath(plain))
    stem = name[:-len(".bak")]
    pattern = re.compile(re.escape(stem) + r"(?:-(\d+))?\.bak(?:" + re.escape(PART)
                         + r")?(?:-journal|-wal|-shm)?")
    try:
        entries = os.listdir(folder or ".")
    except OSError:
        entries = []
    numbers = [int(m.group(1) or 0) for m in map(pattern.fullmatch, entries) if m]
    if not numbers:
        return plain
    return os.path.join(folder, f"{stem}-{max(numbers) + 1}.bak")


def backup_beside(session, keep: int | None = None) -> str:
    """A consistent copy of the open local database next to it, before its
    first change; its path. The callable core.sqlite_browser.Session asks
    for (``backup_before_write``). Written under a ``.part`` name and renamed
    when whole - a kill left an empty file with a real backup's name (review
    4, L1); then only the newest *keep* backups are kept (0: all; None: the
    session's ``backups_kept``)."""
    from core.sqlite_browser import copy_database

    dest = _next_backup_name(session.path)
    part = dest + PART
    guard = getattr(session, "guard", None)
    report = getattr(guard, "report", None)
    try:
        page = int(session.conn.execute("PRAGMA page_size").fetchone()[0])
    except Exception:  # noqa: BLE001 - only for the headway's numbers
        page = 4096

    def progress(done: int, total: int) -> None:
        if report is not None:
            report(done, total, tr("Writing a backup ({done} of {total})").format(
                done=_mb(done * page), total=_mb(total * page)))

    try:
        copy_database(session.conn, part, cancelled=getattr(guard, "cancelled", None),
                      progress=progress, guard=guard)
        try:
            os.chmod(part, os.stat(session.path).st_mode & 0o666)
        except OSError as exc:
            log.debug("the backup %s keeps mode 0600: %s", dest, exc)
        os.replace(part, dest)
    except BaseException:
        for leftover in (part, part + "-journal", part + "-wal", part + "-shm"):
            try:
                os.remove(leftover)
            except OSError:
                pass
        raise
    log.info("Backup before the first change: %s", dest)
    if keep is None:
        keep = getattr(session, "backups_kept", 0)
    prune_backups(session.path, keep, made=dest)    # (keep 0: only the parts are swept)
    return dest


__all__ = [
    "ASK_ABOVE", "Fingerprint", "RemoteState", "TransferStopped", "WorkingCopy",
    "backup_beside", "backup_name", "fingerprint", "immutable_needed", "is_local",
    "is_production", "local_writable", "atomic_rename_possible", "UploadIntent",
    "UploadRefused", "UploadUnresolved", "intent_dir", "local_signature", "remote_digests",
    "remote_signature", "settle", "settle_pending", "upload_route", "write_back",
    "WRITE_BACK_ENABLED", "unfinished_text", "mark_reported", "mount_reason", "local_mode",
    "prune_backups", "remote_lock_text", "NETWORK_FS",
]
