"""The cleaned copy: identifying metadata stripped, the original untouched (no Qt).

:func:`clean_local` runs in a cleaning child (it parses the file):
core.metadata_formats' cleaners first (images at the container level,
Office property parts, PDF Info / XMP / PieceInfo / old revisions, audio /
video tags through ffmpeg), then what Watermark Spy strips on top:

* PDF: the trailer /ID is replaced by a random one;
* Word: the ``rsid*`` revision IDs, the ``rsids`` list and the
  ``w14:docId`` / ``w15:docId`` document IDs (by namespace, in every
  ``word/**.xml`` part); ZIP entry times are set to 1980-01-01.

C2PA Content Credentials are **kept** unless ``remove_provenance``: they
can prove where a file comes from (and can name its creator). Kept in
pictures (JPEG APP11, PNG caBX, WebP C2PA, TIFF tag 52545), in MP4 / MOV /
M4A (the top-level ``uuid`` box is carried over after ffmpeg's remux) and
in PDF attachments; removed from all of them on request.

Visible watermarks, hidden text, invisible characters and anything else
in the content are kept: changing content is not what this does.

:func:`make_clean_copy` (the parent) copies a remote file in first, has a
child clean it into a private temp folder, scans the result again,
writes it next to the original as ``name.clean.ext`` (never over
anything) and says per finding of the original whether it was removed,
remains, or could not be checked (the rescan did not finish). Locally the
original's SHA-256 is compared before and after.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import stat
import tempfile
import threading
import zipfile
from dataclasses import dataclass, field

from core.watermark import model as M
from core.watermark import scan as SC

#: ZIP entry time of every member of a cleaned Office file (no save times).
ZIP_TIME = (1980, 1, 1, 0, 0, 0)


class CleanError(Exception):
    """The copy could not be made; the text says why."""


def _is_word_part(name: str) -> bool:
    lower = name.lower()
    return lower.startswith("word/") and lower.endswith(".xml")


def _rel_prefixes(data: bytes) -> bytes:
    """A regex alternation of the prefixes *data* binds to the relationships namespace."""
    import re

    from core.watermark import identities as ID
    from core.watermark import office

    return b"|".join(re.escape(p) for p in office._prefixes(data, ID.REL_NS, b"r"))


def _unlink_ids(data: bytes, ids: dict[str, str]) -> bytes | None:
    """*data* (a part) without its references to the relationship IDs *ids*
    (ID to "printer" or "template"): ``r:id`` taken off ``pageSetup``, Word's
    ``attachedTemplate`` element dropped. None when a reference stays (the
    relationship must then stay too)."""
    import re

    from core.watermark import identities as ID

    text, codec = ID._as_utf8(data)
    prefixes = _rel_prefixes(text)
    for rid, what in ids.items():
        value = re.escape(rid.encode())
        attr = re.compile(rb"\s(?:" + prefixes + rb"):id\s*=\s*(?:\"" + value + rb"\"|'"
                          + value + rb"')")
        if what == "printer":
            text = re.sub(rb"<(?:[A-Za-z_][\w.-]{0,63}:)?pageSetup\s[^<>]{0,65536}>",
                          lambda m, attr=attr: attr.sub(b"", m.group()), text)
        else:
            text = re.sub(rb"<(?:[A-Za-z_][\w.-]{0,63}:)?attachedTemplate\s[^<>]{0,65536}/>",
                          lambda m, attr=attr: b"" if attr.search(m.group()) else m.group(),
                          text)
        if re.search(rb"\s(?:" + prefixes + rb"):[\w.-]{1,64}\s*=\s*(?:\"" + value + rb"\"|'"
                     + value + rb"')", text):
            return None
    if codec is None:
        return text
    bom = b"\xff\xfe" if codec == "utf-16-le" else b"\xfe\xff"
    return bom + text.decode("utf-8").encode(codec)


def _cut(data: bytes, spans: list[tuple[int, int]]) -> bytes:
    """*data* (a ``.rels`` part) without the relationship tags at *spans*."""
    from core.watermark import identities as ID

    text, codec = ID._as_utf8(data)
    out, pos = [], 0
    for a, b in sorted(spans):
        out.append(text[pos:a])
        pos = b
    out.append(text[pos:])
    text = b"".join(out)
    if codec is None:
        return text
    bom = b"\xff\xfe" if codec == "utf-16-le" else b"\xfe\xff"
    return bom + text.decode("utf-8").encode(codec)


def _drop_overrides(data: bytes, parts: set[str]) -> bytes:
    """``[Content_Types].xml`` without the Override entries of *parts*."""
    from core.watermark import identities as ID

    def keep(m):
        name = ID._PART_NAME.search(m.group())
        if name and (name.group(1) or name.group(2)).decode("utf-8", "replace").lstrip(
                "/").lower() in parts:
            return b""
        return m.group()

    return ID._OVERRIDE.sub(keep, data)


def _plan_drops(zin: zipfile.ZipFile, roles: dict[str, str], limit: int):
    """What an OOXML copy leaves out: printer settings parts and Word's
    attached template (an external path). ``(dropped parts (lower case),
    {.rels part: [tag spans]}, {part: rewritten data}, printer parts dropped,
    templates dropped)``. A relationship is dropped only when every
    reference to it can be taken out; a printer part only when every
    relationship to it is dropped. Nothing is dropped when a ``.rels`` part
    cannot be read."""
    from core.watermark import identities as ID

    printers = {n.lower() for n, r in roles.items() if r == "printer"}
    rels: dict[str, list] = {}
    for info in zin.infolist():
        if info.filename.lower().endswith(".rels"):
            if info.file_size > limit:
                return set(), {}, {}, 0, 0
            with zin.open(info) as fin:
                rels[info.filename] = ID.relationships(fin.read(limit + 1))
    by_source: dict[str, dict[str, str]] = {}
    wanted: dict[str, list] = {}
    for name, items in rels.items():
        for rel in items:
            if rel.external and rel.type == "attachedTemplate":
                what = "template"
            elif not rel.external and ID.rel_target(name, rel.target).lower() in printers:
                what = "printer"
            else:
                continue
            by_source.setdefault(ID.rels_source(name), {})[rel.id] = what
            wanted.setdefault(name, []).append((rel, what))
    names = {n.lower(): n for n in zin.namelist()}
    edited: dict[str, bytes] = {}
    failed: set[str] = set()
    for source, ids in by_source.items():
        real = names.get(source.lower())
        if real is None:
            continue  # nothing refers to the IDs
        info = zin.getinfo(real)
        if info.file_size > limit:
            failed.add(source)
            continue
        with zin.open(info) as fin:
            new = _unlink_ids(fin.read(limit + 1), ids)
        if new is None:
            failed.add(source)
        else:
            edited[real] = new
    spans: dict[str, list] = {}
    kept_targets: set[str] = set()
    templates = 0
    for name, items in wanted.items():
        if ID.rels_source(name) in failed:
            kept_targets.update(ID.rel_target(name, r.target).lower() for r, w in items
                                if w == "printer")
            continue
        spans[name] = [(r.start, r.end) for r, _w in items]
        templates += sum(w == "template" for _r, w in items)
    dropped = printers - kept_targets
    return dropped, spans, edited, len(dropped), templates


def _clean_office_parts(src: str, dst: str, keep_c2pa: bool = True) -> dict[str, int]:
    """Rewrite the zip *src* to *dst* without rsid values and document IDs,
    with neutral reviewer names and no account IDs, SharePoint columns
    emptied, the metadata of embedded pictures removed (pictures found by
    name, content type or first bytes), printer settings and Word's
    attached-template path dropped, every entry dated 1980-01-01; the number
    of parts changed per kind. Entries keep their order and compression;
    the text is not changed."""
    from core import metadata_formats as MF
    from core.watermark import identities as ID
    from core.watermark import office
    from core.watermark.limits import MAX_STREAM_XML

    changed = {"ids": 0, "names": 0, "custom": 0, "pictures": 0, "printer": 0, "template": 0}
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
        types: dict[str, str] = {}
        defaults: dict[str, str] = {}
        ooxml = "[Content_Types].xml" in zin.namelist()
        if ooxml:
            with zin.open("[Content_Types].xml") as fin:
                head = fin.read(MAX_STREAM_XML + 1)
            types, defaults = ID.content_types(head), ID.default_types(head)
        roles = {}
        for info in zin.infolist():
            lower = info.filename.lower()
            if ooxml:
                leaf = lower.rpartition("/")[2]
                roles[info.filename] = office.part_role(
                    info.filename, types.get(lower, ""),
                    defaults.get(leaf.rpartition(".")[2], "") if "." in leaf else "")
            else:
                roles[info.filename] = office.odf_role(info.filename)
            if roles[info.filename] == "other" and info.file_size \
                    and office.sniff_part(zin, info):
                roles[info.filename] = "picture"
        dropped, spans, edited = set(), {}, {}
        if ooxml:
            dropped, spans, edited, changed["printer"], changed["template"] = _plan_drops(
                zin, roles, MAX_STREAM_XML)
        for info in zin.infolist():
            if info.filename.lower() in dropped:
                continue
            out = zipfile.ZipInfo(info.filename, date_time=ZIP_TIME)
            out.compress_type = info.compress_type
            out.external_attr = info.external_attr
            out.create_system = info.create_system
            ctype = types.get(info.filename.lower(), "")
            what = ID.kind_of(info.filename, ctype)
            role = roles[info.filename]
            word = _is_word_part(info.filename)
            if role == "picture" and info.file_size <= office.MAX_PICTURE_BYTES:
                with zin.open(info) as fin:
                    data = fin.read(office.MAX_PICTURE_BYTES + 1)
                new = data
                if MF.sniff_image(data[:64]) is not None:
                    try:
                        new = MF.image_clean(data, keep_c2pa=keep_c2pa)
                    except Exception:  # noqa: BLE001 - kept as it was: the rescan lists it
                        new = data
                changed["pictures"] += new != data
                zout.writestr(out, new)
                continue
            special = info.filename in edited or info.filename in spans \
                or (dropped and info.filename == "[Content_Types].xml") \
                or (not ooxml and role == "settings")
            if not word and what not in ("review", "custom") and not special:
                with zin.open(info) as fin, zout.open(out, "w") as fout:
                    shutil.copyfileobj(fin, fout, 1024 * 1024)  # streamed, never whole
                continue
            if info.filename in edited:
                data = edited[info.filename]
            else:
                with zin.open(info) as fin:
                    data = fin.read(MAX_STREAM_XML + 1)
            if len(data) > MAX_STREAM_XML:
                raise CleanError(f"{info.filename} is larger than {MAX_STREAM_XML} bytes")
            if info.filename in spans:
                data = _cut(data, spans[info.filename])
            elif info.filename == "[Content_Types].xml" and dropped:
                data = _drop_overrides(data, dropped)
            elif not ooxml and role == "settings":
                new = office.strip_odf_printer(data)
                changed["printer"] += new != data
                data = new
            new = office.strip_word_ids(data) if word else data
            changed["ids"] += new != data
            if what == "review":
                named = ID.strip_part(info.filename, new, ctype)
                changed["names"] += named != new
                new = named
            elif what == "custom" and ID.SHAREPOINT_NS in new[:4096]:
                emptied = ID.empty_root(new)
                changed["custom"] += emptied != new
                new = emptied
            zout.writestr(out, new)
    return changed


def _is_c2pa_spec(spec) -> bool:
    """Whether a PDF file specification is a C2PA manifest attachment."""
    try:
        spec = spec.get_object()
        name = str(spec.get("/UF") or spec.get("/F") or "")
        relation = str(spec.get("/AFRelationship", ""))
        ef = spec.get("/EF")
        stream = ef.get_object().get("/F").get_object() if ef is not None else None
        subtype = str(stream.get("/Subtype", "")) if stream is not None else ""
    except Exception:  # noqa: BLE001 - an unreadable spec is not touched
        return False
    return "C2PA" in relation or "c2pa" in subtype.lower() or name.lower().endswith(".c2pa")


def _drop_pdf_c2pa(writer) -> int:
    """Remove C2PA manifest attachments from the PDF *writer* (the name tree
    and /AF); the number removed."""
    from pypdf.generic import ArrayObject, NameObject

    root = writer._root_object
    removed = 0
    af = root.get("/AF")
    if af is not None:
        kept = ArrayObject(x for x in af.get_object() if not _is_c2pa_spec(x))
        removed += len(af.get_object()) - len(kept)
        root[NameObject("/AF")] = kept
    names = root.get("/Names")
    tree = names.get_object().get("/EmbeddedFiles") if names is not None else None
    stack, seen = ([tree.get_object()] if tree is not None else []), set()
    while stack and len(seen) < 10_000:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        for kid in node.get("/Kids", []) or []:
            stack.append(kid.get_object())
        arr = node.get("/Names")
        if arr is None:
            continue
        arr = arr.get_object()
        kept = ArrayObject()
        for i in range(0, len(arr) - 1, 2):
            if _is_c2pa_spec(arr[i + 1]):
                removed += 1
            else:
                kept += [arr[i], arr[i + 1]]
        node[NameObject("/Names")] = kept
    return removed


def _drop_annotation_authors(writer) -> int:
    """Remove the author (/T) of every markup annotation (not of form
    widgets, where /T is the field's name); the number removed."""
    from pypdf.generic import NameObject

    from core.watermark.pdf import _NO_AUTHOR

    removed = 0
    for page in writer.pages:
        for annot in (page.get("/Annots") or [])[:20000]:
            try:
                obj = annot.get_object()
                if str(obj.get("/Subtype", "")) in _NO_AUTHOR or "/T" not in obj:
                    continue
                del obj[NameObject("/T")]
                removed += 1
            except Exception:  # noqa: BLE001 - left as it was: the rescan lists it
                continue
    return removed


def _new_pdf_id(src: str, dst: str, remove_provenance: bool) -> tuple[int, int]:
    """Write *src* to *dst* with a random /ID, without annotation authors
    (and without C2PA attachments when *remove_provenance*); ``(attachments
    removed, authors removed)``."""
    from pypdf import PdfReader, PdfWriter

    writer = PdfWriter(clone_from=PdfReader(src, strict=False))
    if not hasattr(writer, "generate_file_identifiers"):
        raise CleanError("this pypdf cannot write a new document ID")
    removed = _drop_pdf_c2pa(writer) if remove_provenance else 0
    authors = _drop_annotation_authors(writer)
    if removed:
        # Cloned again from the root: the removed attachments' streams are no
        # longer reachable and stay behind (pypdf's own orphan removal kept them).
        import io

        buf = io.BytesIO()
        writer.write(buf)
        buf.seek(0)
        writer = PdfWriter(clone_from=PdfReader(buf, strict=False))
    # Cleared under both names (pypdf 7.2 renamed _ID): a writer that still holds the source's
    # pair keeps its first identifier, and the copy stays traceable to the original.
    writer._ID = writer._file_identifiers = None
    writer.generate_file_identifiers()
    writer.metadata = None
    with open(dst, "xb") as fh:
        writer.write(fh)
    return removed, authors


def _private_file(folder: str, name: str) -> str:
    path = os.path.join(folder, name)
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    return path


def _fresh(folder: str, ext: str) -> str:
    """A name in *folder* that does not exist yet (nothing is created)."""
    return os.path.join(folder, f"work-{secrets.token_hex(8)}{ext}")


def _publish(work: str, dst: str) -> None:
    """Give the finished *work* file the name *dst* atomically, never over
    anything (a link, then the work name removed; a rename where links are
    not supported)."""
    try:
        os.link(work, dst)
    except FileExistsError:
        raise CleanError("the cleaned copy's temporary name is taken") from None
    except OSError:
        if os.path.lexists(dst):
            raise CleanError("the cleaned copy's temporary name is taken") from None
        os.rename(work, dst)
        return
    os.unlink(work)


def _bmff_c2pa_boxes(path: str, size: int) -> list[bytes]:
    """The top-level C2PA ``uuid`` boxes of an MP4 / MOV / M4A file."""
    from core.watermark import c2pa as C
    from core.watermark import isobmff as ISO
    from core.watermark.limits import MAX_BOX_READ

    out = []
    with open(path, "rb") as fh:
        boxes, _last, _error = ISO.walk(fh, size)
        for box in boxes:
            if box.depth == 0 and box.kind == b"uuid" and ISO.uuid_of(fh, box) == C.ISOBMFF_UUID:
                if box.size > MAX_BOX_READ:
                    raise CleanError("the C2PA box is too large to carry over")
                fh.seek(box.offset)
                out.append(fh.read(box.size))
    return out


def clean_local(src: str, dst: str, kind: str, *, remove_provenance: bool = False) -> list[str]:
    """Write the cleaned *src* to *dst* (which must not exist); the steps
    done. Raises :class:`CleanError` (or core.metadata_formats' errors)
    when it cannot. The work is done under a fresh name in *dst*'s folder
    and linked to *dst* only when complete."""
    from core import metadata_formats as MF
    from core.watermark.limits import CLEAN_SECONDS

    if os.path.lexists(dst):
        raise CleanError("the target of the cleaned copy exists")
    steps: list[str] = []
    folder = os.path.dirname(dst)
    ext = os.path.splitext(dst)[1].lower()
    work = _fresh(folder, ext)
    keep = not remove_provenance
    try:
        if kind == SC.IMAGE:
            with open(src, "rb") as fh:
                data = fh.read()
            if MF.sniff_image(data[:64]) is None:
                raise CleanError("HEIC / AVIF pictures cannot be cleaned without re-encoding")
            cleaned = MF.image_clean(data, keep_c2pa=keep)
            with open(_private_file(folder, os.path.basename(work)), "wb") as out:
                out.write(cleaned)
            steps.append("picture metadata removed at the container level (pixels copied)")
        elif kind == SC.OFFICE:
            first = os.path.join(folder, "step1.zip")  # (the folder is private)
            MF.office_clean(src, first)
            steps.append("document properties emptied")
            changed = _clean_office_parts(first, _private_file(folder, os.path.basename(work)),
                                          keep)
            os.unlink(first)
            if changed["ids"]:
                steps.append(f"Word revision and document IDs removed from {changed['ids']} "
                             "part(s)")
            if changed["names"]:
                steps.append(f"reviewer and comment author names and account IDs replaced by "
                             f"\"Author\" in {changed['names']} part(s)")
            if changed["custom"]:
                steps.append(f"SharePoint data emptied in {changed['custom']} customXml part(s)")
            if changed["pictures"]:
                steps.append(f"metadata removed from {changed['pictures']} embedded picture(s)")
            if changed["template"]:
                steps.append("attached template's path removed (Word opens the document "
                             "without it)")
            if changed["printer"]:
                steps.append(f"printer settings removed ({changed['printer']} part(s))")
        elif kind == SC.PDF:
            problem = MF.pypdf_cleaning_problem() if MF.have_pypdf() else "pypdf is not installed"
            if problem:
                raise CleanError(f"PDFs cannot be cleaned: {problem}")
            first = _private_file(folder, "step1.pdf")
            MF.pdf_clean(src, first)
            steps.append("Info, XMP, PieceInfo and earlier revisions removed")
            removed, authors = _new_pdf_id(first, work, remove_provenance)
            os.unlink(first)
            steps.append("document ID (/ID) replaced by a random one")
            if authors:
                steps.append(f"author names removed from {authors} annotation(s)")
            if removed:
                steps.append(f"{removed} C2PA manifest attachment(s) removed")
        elif kind in (SC.AUDIO, SC.VIDEO):
            carry = []
            if keep:
                from core.watermark import media

                with open(src, "rb") as fh:
                    fmt = media._sniff(fh.read(64))
                if fmt == "mp4":
                    carry = _bmff_c2pa_boxes(src, os.path.getsize(src))
            # ffmpeg writes a fresh name (-n refuses an existing one); its own
            # time is a little below the cleaning child's.
            from core.watermark.media import _for_child

            MF.av_clean(_for_child(src), work, kind, timeout=max(30.0, CLEAN_SECONDS - 30.0),
                        die_with_parent=True)
            steps.append("tags, chapters and data streams removed by ffmpeg (streams copied)")
            if carry:
                with open(work, "ab") as out:
                    for box in carry:
                        out.write(box)
                steps.append("C2PA Content Credentials carried over (a top-level uuid box)")
        else:
            raise CleanError("not a file type Watermark Spy cleans")
        _publish(work, dst)
    finally:
        if os.path.lexists(work):
            os.unlink(work)
    return steps


# -- the parent ------------------------------------------------------------------------------


#: How the original was confirmed unchanged (CleanResult.original_check).
CHECK_SHA256 = "sha256"          # local: SHA-256 of the whole file before and after
CHECK_CHECKSUM = "checksum"      # remote: the server's own checksum before and after
CHECK_SIZE_DATE = "size+date"    # remote without one: only size and modification time


@dataclass
class CleanResult:
    path: str
    output: str = ""
    error: str = ""
    steps: list[str] = field(default_factory=list)
    removed: list[M.Finding] = field(default_factory=list)
    remains: list[M.Finding] = field(default_factory=list)
    #: Findings of the copy with no match in the original (the cleaner's own random
    #: /ID is info, "replaced by a random value").
    new: list[M.Finding] = field(default_factory=list)
    #: Findings of the original the copy's rescan did not get to (it stopped
    #: early, or a detector failed): neither "removed" nor "remains" is known.
    unverified: list[M.Finding] = field(default_factory=list)
    #: Why the comparison is incomplete (empty when it is complete).
    notes: list[str] = field(default_factory=list)
    original_unchanged: bool | None = None
    #: How *original_unchanged* was decided: CHECK_SHA256 / CHECK_CHECKSUM /
    #: CHECK_SIZE_DATE.
    original_check: str = ""
    sha256: str = ""
    #: "kept" or "removed": what happened to C2PA Content Credentials (the
    #: user's choice; kept by default).
    provenance: str = "kept"
    #: Whether the original had C2PA Content Credentials at all (the choice
    #: is reported only then).
    c2pa_present: bool = False

    def to_dict(self) -> dict:
        return {
            "path": self.path, "output": self.output, "error": self.error,
            "steps": list(self.steps), "sha256": self.sha256,
            "original_unchanged": self.original_unchanged,
            "original_check": self.original_check,
            "provenance": self.provenance if self.c2pa_present else "none",
            "c2pa_note": self.c2pa_text(),
            "summary": self.summary(),
            "notes": list(self.notes),
            "removed": [f.to_dict() for f in self.removed],
            "remains": [f.to_dict() for f in self.remains],
            "new": [f.to_dict() for f in self.new],
            "unverified": [f.to_dict() for f in self.unverified],
        }

    def c2pa_text(self) -> str:
        """What happened to C2PA Content Credentials ("" when the original
        had none): kept ones say that they no longer validate."""
        if not self.c2pa_present:
            return ""
        if self.provenance == "removed":
            return "C2PA Content Credentials: removed (as asked)."
        text = "C2PA Content Credentials: kept (the default)."
        if self.removed or self.steps:
            text += (" Kept Content Credentials no longer match this copy (its other metadata "
                     "changed); a validator will report them as invalid.")
        return text

    def summary(self) -> str:
        """One line: whether the copy's rescan found anything identifying.
        Never an all-clear unless the rescan finished and found nothing."""
        if self.error:
            return ""
        left = self.left()
        if self.unverified or self.notes:
            return ("The copy's rescan did not finish: what it did not check is listed as "
                    "not confirmed.")
        if left:
            return (f"The copy still holds {len(left)} finding(s) that can identify a person, "
                    f"a device or a copy: see {self.left_lists()}.")
        return "The rescan of the copy found nothing identifying."

    def left(self) -> list[M.Finding]:
        """What the copy still holds above info (the cleaner's own random
        values are info: they identify nothing)."""
        return [f for f in self.remains + self.new if f.severity != M.INFO]

    def left_lists(self) -> str:
        """The list(s) :meth:`left` comes from, as the result names them."""
        names = [name for name, items in (("\"Remains in the copy\"", self.remains),
                                          ("\"New in the copy\"", self.new))
                 if any(f.severity != M.INFO for f in items)]
        return " and ".join(names)

    def original_text(self) -> str:
        """One line on whether the original is unchanged, worded by how
        that was checked."""
        if self.original_unchanged is None:
            return "The original could not be confirmed unchanged."
        if not self.original_unchanged:
            return "The original changed while the copy was made (not by Watermark Spy)."
        if self.original_check == CHECK_SHA256:
            return "The original is unchanged (SHA-256 before and after)."
        if self.original_check == CHECK_CHECKSUM:
            return "The original is unchanged (the server's checksum before and after)."
        return "The original's size and date are unchanged (its content was not hashed)."


#: Kinds whose value the cleaner replaces (a random new /ID): matched by
#: value, so the old one is "removed" and the new one "new".
REPLACED_KINDS = frozenset({"pdf.trailer_id"})


def _place(f: M.Finding) -> tuple:
    """Where a finding is, without the byte offset (which shifts)."""
    return (f.kind, tuple(sorted((k, v) for k, v in f.location.items() if k != "offset")))


def rescan_complete(before: M.FileReport, after: M.FileReport) -> list[str]:
    """Why the copy's rescan cannot vouch for "removed" (empty: it can)."""
    why = []
    if after.error:
        why.append(f"the rescan failed: {after.error}")
    if after.stopped:
        why.append("the rescan stopped early (time or finding limit)")
    if after.incomplete:
        why.append("detectors of the rescan did not finish: " + ", ".join(after.incomplete))
    missing = [a for a in before.analysed if a not in after.analysed]
    if missing:
        why.append("the rescan did not run: " + ", ".join(missing))
    return why


def compare(before: M.FileReport, after: M.FileReport) -> tuple[list, list, list, list]:
    """``(removed, remains, new, unverified)`` of *before*'s findings against
    *after*'s. A finding is "removed" only when the rescan finished every
    detector that the original's scan ran and listed every finding of its
    kind (a kind at the per-kind limit: unverified); otherwise what it did
    not see is "unverified". Metadata findings match by kind and place first (their
    evidence may change: 12 rsids, then 2)."""
    complete = not rescan_complete(before, after)
    after_keys = {f.key() for f in after.findings}
    after_kinds = {f.kind for f in after.findings}
    after_places = {_place(f) for f in after.findings}
    removed, remains, unverified = [], [], []
    matched_places = set()
    for f in before.findings:
        same = f.key() in after_keys
        if not same and f.removable and f.kind not in REPLACED_KINDS \
                and _place(f) in after_places:
            same = True  # the same metadata, its value changed
        # Heuristic findings of the content keep their kind but their
        # evidence wording may differ slightly; content is not changed.
        if not same and not f.removable and f.kind in after_kinds:
            same = True
        if same:
            remains.append(f)
            matched_places.add(_place(f))
        else:
            (removed if complete and f.kind not in after.capped else unverified).append(f)
    before_keys = {f.key() for f in before.findings}
    kept_kinds = {f.kind for f in remains}
    new = [_replaced(f) if f.kind in REPLACED_KINDS else f for f in after.findings
           if f.key() not in before_keys and f.kind not in kept_kinds
           and _place(f) not in matched_places]
    return removed, remains, new, unverified


def _replaced(f: M.Finding) -> M.Finding:
    """A value the cleaner wrote itself (a random /ID): info, said so."""
    return M.Finding(f.category, f.kind, f.title + " – replaced by a random value",
                     severity=M.INFO, confidence=f.confidence, evidence=f.evidence,
                     location=dict(f.location), heuristic=f.heuristic, removable=False,
                     detector=f.detector)


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _checksum(backend, path: str) -> str:
    """The backend's cheap checksum of *path* ("" when it has none)."""
    try:
        value = backend.checksum(path, "sha256") if hasattr(backend, "checksum") else ""
    except Exception:  # noqa: BLE001 - no checksum: the weaker check is used
        return ""
    return str(value or "")[:200]


def make_clean_copy(backend, path: str, before: M.FileReport | None = None, *,
                    cancel=None, options: dict | None = None,
                    remove_provenance: bool = False) -> CleanResult:
    """Write a cleaned copy of *path* next to it; never raises for the file.
    C2PA Content Credentials are kept unless *remove_provenance*."""
    from core import metadata_tools as MT
    from core.watermark import worker as W

    result = CleanResult(path=path, provenance="removed" if remove_provenance else "kept")
    if before is not None:
        result.c2pa_present = any(f.kind.startswith("c2pa.") for f in before.findings)
    name = W._name(backend, path)
    kind = SC.kind_of(name)
    local = W._is_local(backend)
    if local:
        try:  # the content decides, as for the scan
            kind = SC.by_content(SC.head_of(path), name) or kind
        except OSError:
            pass
    if kind is None:
        result.error = "not a file type Watermark Spy cleans"
        return result
    W.sweep_once()
    signature: tuple = ()
    checksum_before = ""
    cancel_event = threading.Event()

    def cancelled() -> bool:
        if cancel is not None and cancel():
            cancel_event.set()
        return cancel_event.is_set()

    tmpdir = tempfile.mkdtemp(prefix=W.temp_prefix("clean"))
    try:
        if local:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
            try:
                st = os.fstat(fd)
            finally:
                os.close(fd)
            if not stat.S_ISREG(st.st_mode):
                result.error = "not a regular file"
                return result
            source = path
            identity = SC.identity_of(st)
            digest_before = _sha256(path)
            mode_bits = st.st_mode & 0o777  # no setuid / setgid / sticky on the copy
        else:
            from core.file_analysis import Target, copy_bounded

            size = int(getattr(backend.stat(path), "size", 0) or 0)
            limit = W._limit_for(kind)
            if size > limit:
                result.error = W._too_large(size, limit)
                return result
            signature = _remote_signature(backend, path)
            checksum_before = _checksum(backend, path)
            done = threading.Event()

            def watch() -> None:
                while not done.wait(0.1):
                    if cancelled():
                        return

            threading.Thread(target=watch, name="watermark-clean-cancel", daemon=True).start()
            try:
                copy = copy_bounded(Target(backend, path, name, size, 0.0), limit, cancel_event,
                                    W.COPY_TIMEOUT, prefix=W.temp_prefix())
            finally:
                done.set()
            if copy.status != "ok":
                copy.cleanup()
                result.error = copy.error or copy.status
                return result
            source = os.path.join(tmpdir, "source" + os.path.splitext(name)[1])
            shutil.move(copy.path, source)
            copy.cleanup()
            mode_bits = None
            identity = SC.identity_of(os.stat(source))
            kind = SC.by_content(SC.head_of(source), name) or kind
        if before is None:
            before = W.scan_local_in_child(source, name, path,
                                           {**(options or W.default_options()),
                                            "identity": identity}, cancelled)
            result.c2pa_present = any(f.kind.startswith("c2pa.") for f in before.findings)
        dst = os.path.join(tmpdir, "cleaned" + os.path.splitext(name)[1].lower())
        answer = W.clean_in_child(source, dst, kind, cancelled,
                                  remove_provenance=remove_provenance, identity=identity)
        if answer.get("error"):
            result.error = str(answer["error"])
            return result
        result.steps = [M.excerpt(s, 200) for s in answer.get("steps", [])][:50]
        if result.c2pa_present:
            result.steps.append("C2PA Content Credentials removed (asked for)"
                                if remove_provenance
                                else "C2PA Content Credentials kept (the default)")
        after = W.scan_local_in_child(dst, name, dst, options or W.default_options(), cancelled)
        if after.error:
            result.error = f"the cleaned copy could not be checked: {after.error}"
            return result
        result.notes = rescan_complete(before, after)
        if before.stopped or before.incomplete or before.error:
            result.notes.append("the original's scan was incomplete: findings it did not list "
                                "are not compared")
        result.removed, result.remains, result.new, result.unverified = compare(before, after)
        result.sha256 = _sha256(dst)
        result.output = MT._write_copy(backend, path, dst, mode_bits)
        if local:
            result.original_unchanged = _sha256(path) == digest_before
            result.original_check = CHECK_SHA256
        else:
            now = _remote_signature(backend, path)
            checksum_after = _checksum(backend, path) if checksum_before else ""
            if checksum_before and checksum_after:
                result.original_unchanged = checksum_after == checksum_before and now == signature
                result.original_check = CHECK_CHECKSUM
            else:
                result.original_unchanged = bool(signature) and now == signature
                result.original_check = CHECK_SIZE_DATE
    except Exception as exc:  # noqa: BLE001 - reported, the original is left alone
        result.error = M.excerpt(f"{type(exc).__name__}: {exc}", 300)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    return result


def _remote_signature(backend, path: str) -> tuple:
    try:
        item = backend.stat(path)
        return (int(item.size or 0), str(getattr(item, "modified", "")))
    except Exception:  # noqa: BLE001
        return ()
