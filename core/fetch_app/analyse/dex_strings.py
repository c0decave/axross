"""DEX files: the string table and the class names, read with bounds.

Only the header, ``string_ids`` and ``type_ids`` are read - no code is
decoded, nothing is executed. The strings are MUTF-8 (a ULEB128 length and
the bytes up to a NUL); a string is cut at :data:`MAX_STRING_BYTES`, the
number of strings read at :data:`MAX_STRINGS`.

Memory bounds, independent of the OS: the header's counts are held to the
format's own maxima (a DEX with more strings, types or methods is refused at
once, DexError), a string is decoded once per index however many type ids
point at it, and what is decoded or kept is charged to a
:class:`~core.fetch_app.analyse.limits.Budget` (``dex_scan``: characters
scanned, ``dex_names``: characters kept in class names, 64 per name for the
object itself); an exhausted budget ends the work early and is reported in
the report's ``limits``.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator

from core.fetch_app.analyse.limits import Budget

#: The DEX format's own maxima: type and method ids are 16 bit in code;
#: strings are bounded here by what a real app holds.
MAX_STRINGS = 1_000_000
MAX_TYPES = 65_536
MAX_METHODS = 65_536
MAX_STRING_BYTES = 4096
HEADER_SIZE = 0x70
#: Characters one DEX scan may decode / class-name characters one APK may keep.
SCAN_BUDGET = 512 << 20
NAMES_BUDGET = 256 << 20
NAME_OVERHEAD = 64


def new_budget() -> Budget:
    return Budget(dex_scan=SCAN_BUDGET, dex_names=NAMES_BUDGET)


class DexError(ValueError):
    """The data is no (sane) DEX file."""


def header(data: bytes) -> dict:
    if len(data) < HEADER_SIZE or data[:4] != b"dex\n" or data[7:8] != b"\x00":
        raise DexError("the data is no DEX file")
    version = data[4:7].decode("ascii", "replace")
    if not version.isdigit():
        raise DexError("the DEX version is malformed")
    (file_size, hdr_size, endian, _ls, _lo, _mo, strings_n, strings_off, types_n,
     types_off) = struct.unpack_from("<IIIIIIIIII", data, 32)
    if endian != 0x12345678:
        raise DexError("a DEX file of the other byte order is not taken")
    if hdr_size < HEADER_SIZE:
        raise DexError("the DEX header is too small")
    classes_n, classes_off = struct.unpack_from("<II", data, 96)
    methods_n = struct.unpack_from("<I", data, 88)[0]
    if strings_n > MAX_STRINGS:
        raise DexError(f"the DEX file claims {strings_n} strings (at most {MAX_STRINGS})")
    if types_n > MAX_TYPES:
        raise DexError(f"the DEX file claims {types_n} types (at most {MAX_TYPES})")
    if methods_n > MAX_METHODS:
        raise DexError(f"the DEX file claims {methods_n} methods (at most {MAX_METHODS})")
    if classes_n > MAX_TYPES:
        raise DexError(f"the DEX file claims {classes_n} classes (at most {MAX_TYPES})")
    return {"version": version, "file_size": file_size, "strings": strings_n,
            "strings_off": strings_off, "types": types_n, "types_off": types_off,
            "classes": classes_n, "classes_off": classes_off, "methods": methods_n}


def _string_at(data: bytes, off: int) -> str:
    # ULEB128 utf16 length, then MUTF-8 up to NUL
    pos = off
    for _ in range(5):
        if pos >= len(data):
            return ""
        byte = data[pos]
        pos += 1
        if not byte & 0x80:
            break
    stop = data.find(b"\x00", pos, pos + MAX_STRING_BYTES)
    if stop < 0:
        stop = min(len(data), pos + MAX_STRING_BYTES)
    return data[pos:stop].decode("utf-8", "replace")


def iter_strings(data: bytes, info: dict | None = None,
                 budget: Budget | None = None) -> Iterator[str]:
    """The strings of the DEX *data* (at most MAX_STRINGS), until *budget*'s
    ``dex_scan`` characters are used up."""
    info = info or header(data)
    budget = budget or new_budget()
    count = min(info["strings"], MAX_STRINGS)
    at = info["strings_off"]
    if at + count * 4 > len(data) or at < HEADER_SIZE:
        raise DexError("the string table runs past the file")
    offsets = struct.unpack_from(f"<{count}I", data, at)
    done: set[int] = set()
    for off in offsets:
        if off < len(data) and off not in done:
            done.add(off)
            text = _string_at(data, off)
            if not budget.take("dex_scan", len(text) + 1):
                return
            yield text


def class_names(data: bytes, info: dict | None = None,
                budget: Budget | None = None) -> list[str]:
    """The type descriptors (``Lcom/example/Foo;``) as dotted class names, until
    *budget*'s ``dex_names`` / ``dex_scan`` characters are used up."""
    info = info or header(data)
    budget = budget or new_budget()
    n_str = info["strings"]
    count = min(info["types"], MAX_TYPES)
    at = info["types_off"]
    if at + count * 4 > len(data) or at < HEADER_SIZE:
        raise DexError("the type table runs past the file")
    s_at = info["strings_off"]
    if s_at + min(n_str, MAX_STRINGS) * 4 > len(data):
        raise DexError("the string table runs past the file")
    out = []
    decoded: dict[int, str | None] = {}      # string index -> class name (decoded once)
    for idx in struct.unpack_from(f"<{count}I", data, at):
        if idx >= n_str or idx >= MAX_STRINGS:
            continue
        if idx in decoded:
            name = decoded[idx]
        else:
            off = struct.unpack_from("<I", data, s_at + idx * 4)[0]
            if off >= len(data):
                decoded[idx] = None
                continue
            text = _string_at(data, off)
            if not budget.take("dex_scan", len(text) + 1):
                break
            name = text[1:-1].replace("/", ".") if text.startswith("L") and text.endswith(";") \
                else None
            decoded[idx] = name
        if name is None:
            continue
        if not budget.take("dex_names", len(name) + NAME_OVERHEAD):
            break
        out.append(name)
    return out
