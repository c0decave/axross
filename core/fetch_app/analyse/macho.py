"""Mach-O files (iOS executables, frameworks): header, load commands, code
signature. Own bounded reader; nothing is mapped or executed.

:func:`parse_slice` reads one architecture from the bytes of its header and
load commands. The pieces of a file are fetched by the caller (the IPA reader
reads them from a ZIP entry in passes), so a 200 MB executable is never held:
what is needed is the first MiB, and the code-signature range the load
commands name.
"""

from __future__ import annotations

import hashlib
import struct

MH_MAGIC, MH_CIGAM = 0xFEEDFACE, 0xCEFAEDFE
MH_MAGIC_64, MH_CIGAM_64 = 0xFEEDFACF, 0xCFFAEDFE
FAT_MAGIC, FAT_MAGIC_64 = 0xCAFEBABE, 0xCAFEBABF

LC_REQ_DYLD = 0x80000000
LC_LOAD_DYLIB = 0x0C
LC_ID_DYLIB = 0x0D
LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD
LC_REEXPORT_DYLIB = 0x1F | LC_REQ_DYLD
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x23 | LC_REQ_DYLD
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_UUID = 0x1B
LC_RPATH = 0x1C | LC_REQ_DYLD
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_IPHONEOS = 0x25

HEAD_READ = 1 << 20
MAX_LOAD_COMMANDS = 2048
MAX_FAT_ARCHS = 16
MAX_SIGNATURE = 16 << 20

CPU = {7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64", 0x0200000C: "arm64_32"}
FILETYPE = {1: "object", 2: "execute", 6: "dylib", 7: "dylinker", 8: "bundle", 11: "dsym"}
PLATFORM = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS", 6: "Mac Catalyst",
            7: "iOS simulator", 11: "visionOS"}

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_ENTITLEMENTS = 0xFADE7171
CSMAGIC_DER_ENTITLEMENTS = 0xFADE7172
CSMAGIC_BLOBWRAPPER = 0xFADE0B01
HASH_TYPES = {1: "sha1", 2: "sha256", 3: "sha256-truncated", 4: "sha384", 5: "sha512"}


class MachOError(ValueError):
    """The data is no (sane) Mach-O file."""


def fat_archs(head: bytes) -> list[dict] | None:
    """The architectures of a fat file's header, or None for a thin file."""
    if len(head) < 8:
        raise MachOError("the file is too short for a Mach-O header")
    magic = struct.unpack_from(">I", head, 0)[0]
    if magic not in (FAT_MAGIC, FAT_MAGIC_64):
        return None
    count = struct.unpack_from(">I", head, 4)[0]
    if count == 0 or count > MAX_FAT_ARCHS:
        raise MachOError(f"a fat file with {count} architectures is not taken")
    big = magic == FAT_MAGIC_64
    size = 32 if big else 20
    if 8 + count * size > len(head):
        raise MachOError("the fat header runs past the data read")
    archs = []
    for i in range(count):
        at = 8 + i * size
        if big:
            cpu, sub, off, length, _align, _res = struct.unpack_from(">iiQQII", head, at)
        else:
            cpu, sub, off, length, _align = struct.unpack_from(">iiIII", head, at)
        archs.append({"cputype": cpu & 0xFFFFFFFF, "subtype": sub & 0xFFFFFF, "offset": off,
                      "size": length})
    return archs


def parse_slice(head: bytes) -> dict:
    """One architecture: *head* starts with its Mach-O header and holds its
    load commands. The dict has cpu, filetype, uuid, dylibs, rpaths, platform,
    min_os, sdk, encryption (cryptid, offset, size) and the code-signature
    range (``codesig``: offset, size) relative to the slice."""
    if len(head) < 28:
        raise MachOError("the Mach-O header is cut short")
    raw_magic = struct.unpack_from("<I", head, 0)[0]
    if raw_magic in (MH_MAGIC_64, MH_MAGIC):
        end = "<"
    elif raw_magic in (MH_CIGAM_64, MH_CIGAM):
        end = ">"
    else:
        raise MachOError("the file is no Mach-O")
    is64 = raw_magic in (MH_MAGIC_64, MH_CIGAM_64)
    hdr = 32 if is64 else 28
    if len(head) < hdr:
        raise MachOError("the Mach-O header is cut short")
    cputype, _sub, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(end + "iiIIII", head, 4)
    cputype &= 0xFFFFFFFF
    if ncmds > MAX_LOAD_COMMANDS:
        raise MachOError(f"{ncmds} load commands are not taken")
    if sizeofcmds > len(head) - hdr:
        raise MachOError("the load commands run past the data read")
    result: dict = {"cpu": CPU.get(cputype, f"cpu-0x{cputype:x}"), "bits": 64 if is64 else 32,
                    "filetype": FILETYPE.get(filetype, str(filetype)), "flags": flags,
                    "dylibs": [], "rpaths": [], "encryption": None, "codesig": None,
                    "uuid": "", "platform": "", "min_os": "", "sdk": ""}
    pos = hdr
    limit = hdr + sizeofcmds
    for _ in range(ncmds):
        if pos + 8 > limit:
            raise MachOError("a load command runs past the load commands")
        cmd, cmdsize = struct.unpack_from(end + "II", head, pos)
        if cmdsize < 8 or pos + cmdsize > limit:
            raise MachOError("a load command's size is wrong")
        body = pos + 8
        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB,
                   LC_LOAD_UPWARD_DYLIB, LC_ID_DYLIB) and cmdsize >= 24:
            name_off = struct.unpack_from(end + "I", head, body)[0]
            name = _cstring(head, pos + name_off, pos + cmdsize) if 24 <= name_off < cmdsize else ""
            if cmd == LC_ID_DYLIB:
                result["install_name"] = name
            else:
                result["dylibs"].append(name)
        elif cmd == LC_RPATH and cmdsize >= 12:
            off = struct.unpack_from(end + "I", head, body)[0]
            if 12 <= off < cmdsize:
                result["rpaths"].append(_cstring(head, pos + off, pos + cmdsize))
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            off, size, cryptid = struct.unpack_from(end + "III", head, body)
            result["encryption"] = {"cryptid": cryptid, "offset": off, "size": size}
        elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            off, size = struct.unpack_from(end + "II", head, body)
            result["codesig"] = {"offset": off, "size": size}
        elif cmd == LC_UUID and cmdsize >= 24:
            result["uuid"] = head[body:body + 16].hex()
        elif cmd == LC_BUILD_VERSION and cmdsize >= 24:
            platform, minos, sdk = struct.unpack_from(end + "III", head, body)
            result["platform"] = PLATFORM.get(platform, str(platform))
            result["min_os"], result["sdk"] = _version(minos), _version(sdk)
        elif cmd == LC_VERSION_MIN_IPHONEOS and cmdsize >= 16:
            minos, sdk = struct.unpack_from(end + "II", head, body)
            result["platform"] = result["platform"] or "iOS"
            result["min_os"], result["sdk"] = _version(minos), _version(sdk)
        pos += cmdsize
    return result


def _version(v: int) -> str:
    return f"{v >> 16}.{(v >> 8) & 0xFF}.{v & 0xFF}"


def _cstring(data: bytes, start: int, stop: int) -> str:
    stop = min(stop, start + 1024)
    end = data.find(b"\x00", start, stop)
    return data[start:end if end >= 0 else stop].decode("utf-8", "replace")


def parse_signature(blob: bytes) -> dict:
    """The embedded code signature (a SuperBlob, big endian): the CodeDirectory
    fields, the entitlements (XML text and DER length), the signer certificates
    of the CMS blob (DER, for the caller), and what the blob holds."""
    if len(blob) < 12:
        raise MachOError("the code signature is cut short")
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise MachOError("the code signature is no SuperBlob")
    if length > len(blob) or count > 64 or 12 + count * 8 > length:
        raise MachOError("the code signature's blob index is wrong")
    out: dict = {"blobs": [], "code_directory": None, "entitlements_xml": None,
                 "entitlements_der": False, "cms": None, "requirements": False}
    for i in range(count):
        slot, off = struct.unpack_from(">II", blob, 12 + i * 8)
        if off + 8 > length:
            raise MachOError("a blob of the code signature lies outside it")
        bmagic, blength = struct.unpack_from(">II", blob, off)
        if blength < 8 or off + blength > length:
            raise MachOError("a blob of the code signature runs past its end")
        body = blob[off:off + blength]
        out["blobs"].append({"slot": slot, "magic": f"0x{bmagic:08x}", "size": blength})
        if bmagic == CSMAGIC_CODEDIRECTORY and out["code_directory"] is None:
            out["code_directory"] = _code_directory(body)
        elif bmagic == CSMAGIC_ENTITLEMENTS:
            out["entitlements_xml"] = body[8:]
        elif bmagic == CSMAGIC_DER_ENTITLEMENTS:
            out["entitlements_der"] = True
        elif bmagic == CSMAGIC_BLOBWRAPPER:
            out["cms"] = body[8:]
        elif bmagic == CSMAGIC_REQUIREMENTS:
            out["requirements"] = True
    return out


def _code_directory(cd: bytes) -> dict:
    if len(cd) < 44:
        raise MachOError("the CodeDirectory is cut short")
    (_magic, length, version, flags, hash_off, ident_off, n_special, n_code, code_limit,
     hash_size, hash_type, platform, page_size) = struct.unpack_from(">IIIIIIIIIBBBB", cd, 0)
    team = ""
    if version >= 0x20200 and len(cd) >= 52:
        team_off = struct.unpack_from(">I", cd, 48)[0]
        if team_off and team_off < len(cd):
            team = _cstring(cd, team_off, len(cd))
    ident = _cstring(cd, ident_off, len(cd)) if 0 < ident_off < len(cd) else ""
    algo = HASH_TYPES.get(hash_type, f"type-{hash_type}")
    cdhash = ""
    name = {"sha1": "sha1", "sha256": "sha256", "sha256-truncated": "sha256", "sha384": "sha384",
            "sha512": "sha512"}.get(algo)
    if name:
        cdhash = hashlib.new(name, cd[:length]).hexdigest()[:40]
    return {"version": f"0x{version:x}", "flags": f"0x{flags:x}", "identifier": ident,
            "team_id": team, "hash_type": algo, "hash_size": hash_size, "code_slots": n_code,
            "special_slots": n_special, "code_limit": code_limit, "page_size": 1 << page_size
            if 0 < page_size < 31 else 0, "platform": platform, "cdhash": cdhash,
            "adhoc": bool(flags & 0x2)}
