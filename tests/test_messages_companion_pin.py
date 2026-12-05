"""The companion pins of this axross against the real companion release.

tests/data/companion_release_0.3.0 holds the SHA256SUMS of the published
axross-android-companion 0.3.0 (github.com/c0decave/
axross-android-companion/releases/tag/v0.3.0) as it was downloaded, and
:data:`SIGNATURE` its SHA256SUMS.sig (base64 here: no binary file): the
pinned release key (core.messages_companion.COMPANION_RELEASE_KEYS) must
verify them with axross's own checker (core.messages_companion_update), the
signed version line must name 0.3.0, and the APK entry must be the APK pin
(COMPANION_APK_SHA256) - the update path and the install path agree on the
same bytes. The earlier pin (0.2.1) stays trusted.
"""

from __future__ import annotations

import base64
import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import messages_companion as MC  # noqa: E402
from core import messages_companion_update as CU  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "companion_release_0.3.0"
#: The release's SHA256SUMS.sig (64 bytes, sha256 96f6a6aa...5c75), base64.
SIGNATURE = "lGuaLDpHyIsh3RLDbFwb7+As7cBXTao6bCxEXUHxfeecMWZpTk/ESYOx8HXk9FLPTf5csHUm7dZ+tkE/Chg7Dw=="


def _files() -> tuple[bytes, bytes]:
    signature = base64.b64decode(SIGNATURE)
    assert hashlib.sha256(signature).hexdigest() == \
        "96f6a6aaf109759e90d63c59983e79c973eab0775effe6cc68a9122e4b8a5c75"
    return (DATA / "SHA256SUMS").read_bytes(), signature


def test_happy_the_pinned_key_verifies_the_real_companion_release():
    sums, signature = _files()
    version, entries = CU.verify_sums(sums, signature)   # (the pinned keys)
    assert version == MC.COMPANION_VERSION == "0.3.0"
    assert entries[CU.apk_name(version)] == MC.COMPANION_APK_SHA256
    assert MC.COMPANION_APK_SHA256 in MC.trusted_digests()


def test_happy_the_earlier_pin_stays_trusted():
    assert "d66ccee8439594c6f1ec503477e4c537f3869d1104ef8c3bc04b8f55d8bd40f0" in \
        MC.PREVIOUS_APK_SHA256   # 0.2.1
    assert MC.COMPANION_APK_SHA256 not in MC.PREVIOUS_APK_SHA256


@pytest.mark.parametrize("change", ["signature", "sums", "version"])
def test_sad_a_changed_byte_of_the_real_release_is_refused(change):
    sums, signature = _files()
    if change == "signature":
        signature = bytes([signature[0] ^ 1]) + signature[1:]
    elif change == "sums":
        sums = sums.replace(MC.COMPANION_APK_SHA256.encode(), b"0" * 64)
    else:
        sums = sums.replace(b"# axross-android-companion 0.3.0", b"# axross-android-companion 0.3.1")
    with pytest.raises(CU.CompanionUpdateError):
        CU.verify_sums(sums, signature)


# -- companion 0.3.0 (protocol 2, revision 5) as axross's client sees it ------------------

ADA = "+4915112340001"
EVE = "+4916012340009"


def _companion(phone):
    from core import messages_adb as MA
    from tests.fake_companion import serve_pair

    transport = MA.CompanionTransport(None, open_stream=lambda: serve_pair(phone),
                                      start_service=phone.start_service)
    transport.open()
    return transport


def test_happy_a_revision_5_companion_is_spoken_to_as_before():
    """0.3.0's additions are ignored: its hello (revision 5, capabilities of
    methods axross never asks for, READ_CALL_LOG not granted) gives the same
    capabilities and no "not granted" note; an orphan thread reads as any
    thread; MMS carry m_type."""
    from tests.fake_companion import FakePhone

    phone = FakePhone()
    assert phone.revision == 5 and phone.permissions["READ_CALL_LOG"] is False
    phone.add_sms(ADA, "Hello")
    phone.add_mms(ADA, "Picture", [("image/png", "a.png", b"PNG" * 10)])
    orphan = phone.add_orphan(EVE, "Written by another app")
    transport = _companion(phone)
    try:
        assert transport.hello.revision == 5 and transport.hello.app_version == "0.3.0"
        assert {"read", "send", "contacts", "mms", "events", "sims", "search",
                "backup"} <= transport.capabilities
        assert transport.note == "" and transport.missing_permissions == ()
        threads = {t.id: t for t in transport.threads()}
        assert threads[str(orphan)].addresses == (EVE,)
        page = transport.messages(threads[str(orphan)])
        assert [m.body for m in page.items] == ["Written by another app"]
        ada = next(t for t in threads.values() if t.addresses == (ADA,))
        assert len(transport.messages(ada).items) == 2
    finally:
        transport.close()


def test_sad_a_permission_axross_uses_is_still_named():
    from tests.fake_companion import FakePhone

    phone = FakePhone()
    phone.permissions["SEND_SMS"] = False
    transport = _companion(phone)
    try:
        assert "send" not in transport.capabilities
        assert transport.missing_permissions == ("SEND_SMS",)
        assert "SEND_SMS" in transport.note and "READ_CALL_LOG" not in transport.note
    finally:
        transport.close()
