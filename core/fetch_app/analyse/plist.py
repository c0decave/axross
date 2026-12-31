"""Property lists (binary and XML) through the standard library, bounded."""

from __future__ import annotations

import plistlib

MAX_PLIST = 16 << 20


class PlistError(ValueError):
    """The data is no (sane) property list."""


def load(data: bytes):
    """The value of the plist *data* (binary ``bplist00`` or XML)."""
    if len(data) > MAX_PLIST:
        raise PlistError("the property list is larger than allowed")
    try:
        return plistlib.loads(data)
    except RecursionError:
        raise PlistError("the property list is nested too deeply") from None
    except Exception as exc:  # noqa: BLE001 - plistlib raises many kinds on hostile input
        raise PlistError(f"the property list cannot be read: {type(exc).__name__}") from None


def load_embedded(data: bytes):
    """The XML plist inside a CMS blob (``embedded.mobileprovision``)."""
    start = data.find(b"<?xml")
    end = data.find(b"</plist>", start + 1) if start >= 0 else -1
    if start < 0 or end < 0:
        raise PlistError("the blob holds no property list")
    return load(data[start:end + len(b"</plist>")])
