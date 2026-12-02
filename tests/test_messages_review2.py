"""Messages: the second release review's findings (review-0.15.186-messages-2),
each a test that fails without its fix.

Named by the review's ids (N-H1 ... N-L14). The fake companion keeps the
timing of a real phone (tests/fake_companion.py): answers out of order,
events right behind an answer, a link that breaks before an answer and its
reports, a service that restarts - and, before protocol 2's revision 1, one
that forgets its sends and counts its send ids from 1 again.
"""

from __future__ import annotations

import hashlib
import os
import struct
import threading
import time
import zipfile
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QBuffer, QByteArray, QIODevice, Qt  # noqa: E402
from PyQt6.QtGui import QColor, QImage  # noqa: E402
from PyQt6.QtWidgets import QApplication, QMenu, QMessageBox  # noqa: E402

from core import adb_stream  # noqa: E402
from core import messages_adb as MA  # noqa: E402
from core import messages_companion as MC  # noqa: E402
from core import messages_model as M  # noqa: E402
from core import messages_outbox as MO  # noqa: E402
from core import messages_protocol as P  # noqa: E402
from core import messages_transport as MT  # noqa: E402
from tests import fake_companion as FC  # noqa: E402
from tests.fake_companion import FakePhone, serve_pair  # noqa: E402
from tests.test_messages_review import (  # noqa: E402,F401 - the shared fixtures
    ADA, APP, BEN, CLEO, TARGET, ImpostorShell, Notes, answers, bubble_states, isolated,
    make_phone, pump, select, transport_for, wait_for)
from ui import messages_views as V  # noqa: E402
from ui import messages_window as W  # noqa: E402


def open_window(phone: FakePhone, target=TARGET, *, opener=None) -> W.MessagesWindow:
    """A window on *phone*; *opener()* the stream (default: a socket pair)."""
    def factory(target_, cancel, fallback=False):
        transport = MA.CompanionTransport(None, open_stream=opener or (lambda: serve_pair(phone)),
                                          start_service=phone.start_service)
        reason = W.read_only_reason(target_)
        if reason:
            transport.set_read_only(reason)
        transport.open(cancel)
        return transport

    window = W.MessagesWindow(target, phones=lambda cancel: [target], transport_factory=factory,
                              notifier=Notes())
    window.resize(1000, 700)
    window.show()
    assert wait_for(lambda: window.stage == "connected" and window.threads_model.rowCount() >= 2)
    wait_for(lambda: len(window.book.contacts) >= len(phone.contacts), 5)   # (they may follow)
    return window


def _menu_on(window, message) -> None:
    """The chat menu opened on *message* - found again by its id after the
    pump: the list may change meanwhile (a message comes in, bubbles are
    put in by batches), and a row number taken before would open the menu
    of its neighbour (N5-L7)."""
    def row_of():
        return next(n for n, m in enumerate(window.chat_model.items) if m.id == message.id)

    window.chat.scrollTo(window.chat_model.index(row_of()))
    pump(0.05)
    index = window.chat_model.index(row_of())
    window.chat.doItemsLayout()
    window.chat.scrollTo(index)
    assert window.chat.indexAt(window.chat.visualRect(index).center()).row() == index.row()
    window._chat_menu(window.chat.visualRect(index).center())


def menu_of(window, message) -> list[str]:
    """The texts of the chat menu on *message* (its actions not run)."""
    seen: list[str] = []
    # The descriptor itself: QMenu.exec read from the class is an unbound
    # builtin, and put back it no longer binds - every later menu.exec(pos)
    # of the process raised TypeError (tests/test_pane_context_menu_layout.py
    # failed after this file on the same xdist worker).
    original = QMenu.__dict__["exec"]
    QMenu.exec = lambda menu, *a, **k: seen.extend(a.text() for a in menu.actions())
    try:
        _menu_on(window, message)
    finally:
        QMenu.exec = original
    return seen


def trigger(window, message, text: str) -> None:
    # The descriptor itself: QMenu.exec read from the class is an unbound
    # builtin, and put back it no longer binds - every later menu.exec(pos)
    # of the process raised TypeError (tests/test_pane_context_menu_layout.py
    # failed after this file on the same xdist worker).
    original = QMenu.__dict__["exec"]

    def run(menu, *a, **k):
        for action in menu.actions():
            if action.text() == text:
                action.trigger()
                return
        raise AssertionError(f"no {text!r} in {[a.text() for a in menu.actions()]}")

    QMenu.exec = run
    try:
        _menu_on(window, message)
    finally:
        QMenu.exec = original


def pending_bubbles(window) -> list[M.Message]:
    return [m for m in window.chat_model.items if m.id.startswith("pending:")]


class OkayLost(FC.SocketStream):
    """A stream whose write of an sms.send reaches the phone, then raises
    what core.adb_stream.PacketStream raises when the phone's CLSE beats its
    OKAY (or no OKAY comes in time)."""

    armed = False

    def write(self, data):
        super().write(data)
        if OkayLost.armed and b'"sms.send"' in data:
            OkayLost.armed = False
            self.close()
            raise adb_stream.StreamClosed("the phone closed the stream")


def okay_lost_opener(phone):
    def opener():
        client, server = FC.socket_conn()
        threading.Thread(target=phone.serve, args=(server,), daemon=True).start()
        return OkayLost(client.sock)
    return opener


# ---------------------------------------------------------------------------
# N-H1 - only the exact pinned APK is the companion
# ---------------------------------------------------------------------------

def _apk_with_block(path: Path, cert: bytes) -> Path:
    """An APK whose v2 signing block names *cert* - and signs nothing."""
    raw = path.with_suffix(".zip")
    with zipfile.ZipFile(raw, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"\x03\x00manifest")
    data = raw.read_bytes()
    eocd = data.rfind(b"PK\x05\x06")
    cd_offset, = struct.unpack_from("<I", data, eocd + 16)

    def lp(blob: bytes) -> bytes:
        return struct.pack("<I", len(blob)) + blob

    signer = lp(lp(b"") + lp(lp(cert)) + lp(b"")) + lp(b"") + lp(b"key")
    value = lp(lp(signer))
    pair = struct.pack("<QI", len(value) + 4, 0x7109871A) + value
    size = len(pair) + 8 + 16
    block = struct.pack("<Q", size) + pair + struct.pack("<Q", size) + b"APK Sig Block 42"
    tail = bytearray(data[eocd:])
    struct.pack_into("<I", tail, 16, cd_offset + len(block))
    path.write_bytes(data[:cd_offset] + block + data[cd_offset:eocd] + bytes(tail))
    return path


def test_sad_nh1_the_companions_certificate_in_an_unverified_block_proves_nothing(tmp_path):
    """An impostor signed with its own key that carries the companion's
    certificate in a block Android never looks at is refused, and is given
    no permission and no token."""
    apk = _apk_with_block(tmp_path / "impostor.apk", b"THE-COMPANIONS-CERT")
    shell = ImpostorShell(apk, sha="ab" * 32)
    state = MC.probe(shell)
    with pytest.raises(MC.CompanionNotTrusted):
        MC.verify(shell, state)
    with pytest.raises(MC.CompanionNotTrusted):
        MC.grant(shell, state)
    assert not any("pm grant" in c for c in shell.commands)
    assert not hasattr(MC, "apk_signers") and not hasattr(MC, "COMPANION_CERT_SHA256")


def test_happy_nh1_without_sha256sum_the_apk_is_pulled_and_hashed_here(tmp_path, monkeypatch):
    apk = _apk_with_block(tmp_path / "companion.apk", b"x")
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    monkeypatch.setattr(MC, "COMPANION_APK_SHA256", digest)
    shell = ImpostorShell(apk, sha="")          # (a phone without sha256sum)
    shell.fake.rules = [r for r in shell.fake.rules if not r[0].pattern.startswith("^sha256sum")]
    assert MC.verify(shell, MC.probe(shell)) == digest
    other = ImpostorShell(_apk_with_block(tmp_path / "other.apk", b"y"), sha="")
    other.fake.rules = [r for r in other.fake.rules if not r[0].pattern.startswith("^sha256sum")]
    with pytest.raises(MC.CompanionNotTrusted):
        MC.verify(other, MC.probe(other))


def test_happy_nh1_an_earlier_pinned_apk_counts(tmp_path, monkeypatch):
    monkeypatch.setattr(MC, "PREVIOUS_APK_SHA256", frozenset({"cd" * 32}))
    shell = ImpostorShell(tmp_path / "unused.apk", sha="cd" * 32)
    assert MC.verify(shell, MC.probe(shell)) == "cd" * 32


# ---------------------------------------------------------------------------
# N-H2 - a write that failed after the frame went is "may have been sent"
# ---------------------------------------------------------------------------

def test_sad_nh2_a_write_that_failed_after_it_went_is_uncertain_never_not_sent():
    phone = make_phone()
    transport = MA.CompanionTransport(None, open_stream=okay_lost_opener(phone),
                                      start_service=phone.start_service)
    transport.open()
    OkayLost.armed = True
    with pytest.raises(MT.SendUncertain) as err:
        transport.send((ADA,), "Picnic once", client_ref="picnic-once")
    assert "not sent" not in str(err.value).lower()
    assert err.value.ref == "picnic-once" and err.value.store == phone.store
    assert wait_for(lambda: transport.client.connected, 15)
    again = transport.send((ADA,), "Picnic once", client_ref="picnic-once")
    assert again.duplicate and len(phone.sent) == 1
    transport.close()


def test_sad_nh2_the_window_keeps_the_ref_and_never_sends_twice(answers):
    phone = make_phone()
    window = open_window(phone, opener=okay_lost_opener(phone))
    select(window, ADA)
    OkayLost.armed = True
    window.compose.text.setPlainText("Picnic once")
    window.send()
    assert wait_for(lambda: bubble_states(window) and bubble_states(window)[0] != "pending", 10)
    assert not any("not sent" in str(a).lower() for a in answers)
    assert wait_for(lambda: bubble_states(window) in (["sent"], ["delivered"]), 20)
    assert len(phone.sent) == 1
    refs = {s["client_ref"] for s in phone.sent}
    assert refs == set(window._sends)


def test_happy_nh2_a_write_with_no_stream_at_all_is_not_sent_and_says_so_once():
    phone = make_phone()
    transport = transport_for(phone)
    transport.client.close()
    with pytest.raises(MT.MessagesError) as err:
        transport.send((ADA,), "Picnic", client_ref="r1")
    assert str(err.value).lower().count("not sent") <= 1
    assert phone.sent == []


# ---------------------------------------------------------------------------
# N-H3 - one send, one identity: across Connect Again, restarts, axross
# ---------------------------------------------------------------------------

def _lost_answer(window, phone, text="Picnic once"):
    phone.drop_before_answer.add("sms.send")
    window.compose.text.setPlainText(text)
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["unknown"], 10)
    phone.drop_before_answer.clear()


def test_sad_nh3_connect_again_after_the_companion_forgot_never_says_not_sent(answers):
    """A companion of 0.1.1 (no store of sends) restarted and forgot: a new
    transport (Connect Again) must not take its "not found" for "not sent"."""
    phone = make_phone()
    phone.revision = 0
    window = open_window(phone)
    select(window, ADA)
    _lost_answer(window, phone)
    phone.restart_service()
    window.connect()                                   # Connect Again
    assert wait_for(lambda: window.stage == "connected", 10)
    assert wait_for(lambda: any(j.forgotten for j in window._sends.values()), 20)
    assert bubble_states(window) == ["unknown"]
    assert not any(s == "unsent" for j in window._sends.values() for s in j.states)
    bubble = pending_bubbles(window)[0]
    assert "Send Again" not in menu_of(window, bubble)
    assert len(phone.sent) == 1


def test_happy_nh3_a_send_survives_a_restart_of_the_companion_and_connect_again(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    _lost_answer(window, phone)
    phone.restart_service()                # revision 1: its store of sends stays
    window.connect()
    assert wait_for(lambda: bubble_states(window) in (["sent"], ["delivered"]), 20)
    assert len(phone.sent) == 1


def test_happy_nh3_the_outbox_brings_an_open_send_back_after_axross_restarted(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    phone.method_delay["sms.status"] = 30.0      # (it is not answered in this run)
    _lost_answer(window, phone, "Picnic after the restart")
    ref = next(iter(window._sends))
    window.close()
    pump(0.3)
    box = MO.Outbox(f"companion:{phone.store}")
    box.load()
    saved = [s for s in box.entries() if s.ref == ref]
    assert saved and saved[0].text == "Picnic after the restart"
    assert os.stat(box.dir / f"{ref}.json").st_mode & 0o077 == 0
    phone.method_delay.pop("sms.status")
    again = open_window(phone)              # axross started anew
    select(again, ADA)
    assert wait_for(lambda: bubble_states(again) in (["sent"], ["delivered"]), 20)
    assert len(phone.sent) == 1
    assert wait_for(lambda: not (box.dir / f"{ref}.json").exists(), 5)


def test_sad_nh3_a_wiped_store_makes_not_found_unknown_not_unsent(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    _lost_answer(window, phone)
    phone.wipe_store()
    window.connect()
    assert wait_for(lambda: any(j.forgotten for j in window._sends.values()), 20)
    assert bubble_states(window) == ["unknown"]


# ---------------------------------------------------------------------------
# N-H4 - a lost answer of a New Message keeps the text and says so lastingly
# ---------------------------------------------------------------------------

def test_sad_nh4_a_new_messages_lost_answer_leaves_a_bubble_and_a_notice(answers):
    phone = make_phone()
    window = open_window(phone)
    window.start_new_message()
    window.compose.recipients.setText(CLEO)
    phone.drop_before_answer.add("sms.send")
    window.compose.text.setPlainText("the text for a new contact")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["unknown"], 10)
    assert [m.body for m in pending_bubbles(window)] == ["the text for a new contact"]
    assert wait_for(lambda: window.send_banner.isVisible(), 5)
    assert "may have been sent" in window.send_banner.text.text()
    phone.drop_before_answer.clear()
    assert wait_for(lambda: all(s in ("sent", "delivered")
                                for j in window._sends.values() for s in j.states), 20)
    assert len(phone.sent) == 1
    assert wait_for(lambda: not window.send_banner.isVisible(), 5)


def test_edge_nh4_the_compose_box_is_cleared_only_once_the_bubble_stands(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    seen = []
    original = window.compose.clear_text

    def clear_text():
        seen.append([m.body for m in pending_bubbles(window)])
        original()

    window.compose.clear_text = clear_text
    window.compose.text.setPlainText("Bubble first")
    window.send()
    assert wait_for(lambda: seen, 10)          # (once noted: N4-M2)
    assert seen == [["Bubble first"]]


# ---------------------------------------------------------------------------
# N-H5 - a right-click on every kind of bubble
# ---------------------------------------------------------------------------

def test_sad_nh5_the_menu_opens_on_every_kind_of_bubble(answers):
    phone = make_phone()
    phone.add_sms(ADA, "Sent one", box="sent", status="complete")
    phone.add_sms(ADA, "Failed one", box="failed", status="failed")
    phone.add_mms(ADA, "a picture", [("image/png", "p.png", b"\x89PNG\r\n\x1a\n")])
    window = open_window(phone)
    select(window, ADA)
    window.compose.text.setPlainText("Pending one")
    window.send()
    assert wait_for(lambda: bubble_states(window) and bubble_states(window)[0] != "pending", 10)
    errors = []
    for ident in [m.id for m in window.chat_model.items]:
        message = window.chat_model.message_by_id(ident)
        try:
            texts = menu_of(window, message)
        except Exception as exc:  # noqa: BLE001 - what the test looks for
            errors.append((message.body, repr(exc)))
            continue
        assert "Copy Text" in texts
        if message.attachments:
            assert "Save Attachments…" in texts
        if message.body == "Failed one":
            assert "Send Again" in texts
        if message.kind == "mms":
            assert "Send Again" not in texts
    assert not errors, errors


# ---------------------------------------------------------------------------
# N-H6 / N-M3 - only real raster formats, sniffed; limits before decoding
# ---------------------------------------------------------------------------

def _svgz(size=96, depth=4000) -> bytes:
    import gzip

    inner = "".join(f'<g transform="scale(1.0001)"><circle r="{n}"/>' for n in range(depth))
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}">' + inner +
           "</g>" * depth + "</svg>").encode()
    return gzip.compress(svg)


def _png(width, height) -> bytes:
    image = QImage(width, height, QImage.Format.Format_RGB32)
    image.fill(QColor("steelblue"))
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG", 9)
    return bytes(buffer.data())


@pytest.mark.parametrize("name, data", [
    ("svg", b'<svg xmlns="http://www.w3.org/2000/svg" width="96" height="96"><rect '
            b'width="96" height="96"/></svg>'),
    ("svgz", None),
    ("pdf", b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF"),
    ("tiff", b"II*\x00" + b"\x00" * 64),
    ("text", b"just text, labelled image/jpeg"),
])
def test_sad_nh6_what_is_no_raster_picture_is_never_decoded(name, data):
    data = _svgz() if data is None else data
    started = time.monotonic()
    assert V.decode_image(data, 256) is None
    assert time.monotonic() - started < 0.2
    assert V.image_format(data) == ""


def test_happy_nh6_jpeg_png_gif_bmp_are_known_by_their_bytes():
    gif = (b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\x00\x00\x00\x00\x00!\xf9\x04\x01\x00"
           b"\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")
    assert V.image_format(gif) == "gif" and V.decode_image(gif, 32) is not None
    for kind in ("JPEG", "PNG", "BMP"):
        image = QImage(64, 48, QImage.Format.Format_RGB32)
        image.fill(QColor("tomato"))
        buffer = QBuffer()
        buffer.open(QIODevice.OpenModeFlag.WriteOnly)
        assert image.save(buffer, kind)
        data = bytes(buffer.data())
        assert V.image_format(data) == kind.lower()
        out = V.decode_image(data, 32)
        assert out is not None and max(out.width(), out.height()) == 32


def test_sad_nm3_a_big_png_is_refused_from_its_header_before_it_is_decoded():
    data = _png(4000, 3500)                  # 14 MP: a few hundred KiB, 56 MB decoded
    import tracemalloc

    tracemalloc.start()
    started = time.monotonic()
    assert V.decode_image(data, 256) is None
    took = time.monotonic() - started
    tracemalloc.stop()
    assert took < 0.2
    assert V.decode_image(_png(3000, 3000), 256) is not None     # 9 MP: shown


def test_edge_nh6_an_svgz_mms_labelled_jpeg_in_the_window_never_stalls_it(answers):
    from tests import markdown_heartbeat as HB

    phone = make_phone()
    phone.add_mms(ADA, "a bomb", [("image/jpeg", "IMG_1.jpg", _svgz(depth=6000))])
    phone.add_mms(ADA, "a real one", [("image/png", "p.png", _png(40, 30))])
    window = open_window(phone)
    beat = HB.Heartbeat()
    select(window, ADA)
    for _ in range(40):
        window.chat.viewport().grab()
        pump(0.02)
    turn, _gap = beat.stop()
    keys = [k for k, pix in window.chat_model.thumbs.items() if not pix.isNull()]
    assert len(keys) == 1                    # the PNG; the svgz shows as a placeholder
    HB.assert_turn(turn, "an svgz MMS")


# ---------------------------------------------------------------------------
# N-H7 - a burst from numbers with no conversation never freezes the window
# ---------------------------------------------------------------------------

def test_edge_nh7_twenty_thousand_messages_from_two_thousand_new_numbers(answers):
    from tests import markdown_heartbeat as HB

    phone = make_phone()
    window = open_window(phone)
    beat = HB.Heartbeat()
    for n in range(20000):
        number = f"+49152{n % 2000:07d}"
        window._received(M.Message(f"sms:{900000 + n}", f"{700000 + n % 2000}", (number,),
                                   f"burst {n}", M.now_ms() + n, "inbox", False))
    assert wait_for(lambda: window.threads_model.rowCount() >= 2002 and not window._incoming, 60)
    pump(0.2)
    turn, _gap = beat.stop()
    assert window.threads_model.rowCount() == 2002
    HB.assert_turn(turn, "a burst of 20,000 from new numbers")


# ---------------------------------------------------------------------------
# N-H8 / N-L10 - a send stopped half-way says exactly what went
# ---------------------------------------------------------------------------

class HalfwayTransport(MT.Transport):
    """A transport whose send to three is stopped during the second push:
    the first went, the second may have, the third did not."""

    kind = "bluetooth"
    capabilities = frozenset({"read", "send"})
    address = "00:11:22:33:44:55"

    def __init__(self):
        super().__init__()
        self.sends = []

    def threads(self, cancel=MT.never, progress=None):
        return [M.Thread("t-ada", (ADA,), "", 1, 0, 1), M.Thread("t-group", (ADA, BEN, CLEO), "",
                                                                  2, 0, 1)]

    def messages(self, thread, cursor=None, limit=100, cancel=MT.never):
        return M.Page((), None, 0)

    def send(self, recipients, text, sim=None, cancel=MT.never, *, client_ref=""):
        self.sends.append((tuple(recipients), text, client_ref))
        idents = tuple(f"{client_ref}:{n}" for n in range(len(recipients)))
        raise MT.SendUncertain("1 of 3 went, 1 may have gone, 1 did not.", client_ref,
                               idents=idents, states=("sent", "unknown", "unsent"))


def _bt_window(transport):
    target = MT.PhoneTarget("bluetooth", "bt:00:11:22:33:44:55", "BT phone")
    window = W.MessagesWindow(target, phones=lambda c: [target],
                              transport_factory=lambda t, c, fallback=False: transport,
                              notifier=Notes())
    window.show()
    assert wait_for(lambda: window.stage == "connected" and window.threads_model.rowCount() == 2)
    return window


def test_sad_nh8_a_stop_half_way_shows_what_went_and_keeps_the_text_out(answers):
    transport = HalfwayTransport()
    window = _bt_window(transport)
    row = window.threads_model.row_of("t-group")
    window.thread_list.setCurrentIndex(window.threads_model.index(row))
    pump(0.2)
    window.compose.text.setPlainText("Group picnic")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["sent", "unknown", "failed"], 10)
    assert window.compose.text.toPlainText() == ""        # never back: it went in part
    assert not any("nothing was sent" in str(a).lower() for a in answers)
    job = next(iter(window._sends.values()))
    assert job.states == ["sent", "unknown", "unsent"]


def test_sad_nl10_send_again_of_an_unclear_bluetooth_push_asks_then_sends_anew(answers):
    transport = HalfwayTransport()
    window = _bt_window(transport)
    row = window.threads_model.row_of("t-group")
    window.thread_list.setCurrentIndex(window.threads_model.index(row))
    pump(0.2)
    window.compose.text.setPlainText("Group picnic")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["sent", "unknown", "failed"], 10)
    unclear = next(m for m in pending_bubbles(window) if m.status == "unknown")
    assert "Send as a New Message…" in menu_of(window, unclear)
    answers.clear()
    trigger(window, unclear, "Send as a New Message…")
    assert wait_for(lambda: len(transport.sends) == 2, 5)
    assert any("may arrive twice" in str(a) for a in answers)
    assert transport.sends[1][0] == (BEN,)


# ---------------------------------------------------------------------------
# N-H9 - one message's picture never shows in another's bubble
# ---------------------------------------------------------------------------

def test_sad_nh9_thumbnails_are_keyed_by_message_and_part():
    model = V.ChatModel()
    red, blue = QImage(8, 8, QImage.Format.Format_RGB32), QImage(8, 8, QImage.Format.Format_RGB32)
    red.fill(QColor("red"))
    blue.fill(QColor("blue"))
    ada = M.Message("bt:ada", "t1", (ADA,), "", 1, "inbox", True,
                    attachments=(M.Attachment(id="1", mime="image/png", name="a.png"),))
    ben = M.Message("bt:ben", "t2", (BEN,), "", 2, "inbox", True,
                    attachments=(M.Attachment(id="1", mime="image/png", name="b.png"),))
    model.reset(None)
    model.add_newest(ada)
    model.set_thumb_image(V.thumb_key(ada, ada.attachments[0]), red)
    model.reset(None)              # another conversation
    model.add_newest(ben)
    assert V.thumb_key(ben, ben.attachments[0]) not in model.thumbs
    model.set_thumb_image(V.thumb_key(ben, ben.attachments[0]), blue)
    pix = model.thumbs[V.thumb_key(ben, ben.attachments[0])]
    assert pix.toImage().pixelColor(2, 2) == QColor("blue")


# ---------------------------------------------------------------------------
# N-M1 - send ids that start again at 1 never land on an old bubble
# ---------------------------------------------------------------------------

def test_sad_nm1_a_new_runs_send_id_never_lands_on_yesterdays_bubble(answers):
    phone = make_phone()
    phone.revision = 0                   # 0.1.1: ids from 1 in every run
    window = open_window(phone)
    select(window, ADA)
    window.compose.text.setPlainText("A: yesterday's message")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["delivered"], 10)
    phone.restart_service()
    assert wait_for(lambda: window.transport.client.connected, 20)
    phone.event_gap = 0                  # B's report right behind its answer
    phone.fail_send = "no_service"
    window.compose.text.setPlainText("B: today's message")
    window.send()
    assert wait_for(lambda: bubble_states(window) == ["delivered", "failed"], 10)
    pump(0.5)
    assert bubble_states(window) == ["delivered", "failed"]     # A keeps its own state
    assert [s["send_id"] for s in phone.sent] == [1, 1]


def test_happy_nm1_status_events_carry_the_ref():
    phone = make_phone()
    transport = transport_for(phone)
    events = []
    transport.set_event_sink(events.append)
    transport._refs.clear()         # (even with no send id known: the ref names it)
    phone.event_gap = 0.3
    transport.send((ADA,), "Picnic", client_ref="by-ref")
    transport._refs.clear()
    assert wait_for(lambda: any(e.ident == "by-ref:0" and e.status == "delivered"
                                for e in events), 10)
    transport.close()


# ---------------------------------------------------------------------------
# N-M2 - placeholder serials never merge two phones
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("serial", ["0123456789ABCDEF", "unknown", "", "0000000000"])
def test_sad_nm2_placeholder_serials_never_merge_two_phones(serial):
    from tests.test_adb_device import FakeShell, getprops

    class Session:
        def __init__(self, adb_serial, model):
            self.serial = adb_serial
            props = {"ro.product.manufacturer": "Acme", "ro.product.model": model,
                     "ro.serialno": serial}
            self.fake = FakeShell([(r"getprop", getprops(props))])

        def exec(self, *a, **k):
            return self.fake.exec(*a, **k)

    one = MA.describe(Session(serial or "0123456789ABCDEF", "One"))
    two = MA.describe(Session(serial or "0123456789ABCDEF", "One"))
    assert one.key != two.key


def test_happy_nm2_two_models_with_one_serial_are_two_phones():
    from tests.test_adb_device import FakeShell, getprops

    class Session:
        def __init__(self, model):
            self.serial = "R58M12345"
            self.fake = FakeShell([(r"getprop", getprops({
                "ro.product.manufacturer": "Acme", "ro.product.model": model,
                "ro.serialno": "R58M12345"}))])

        def exec(self, *a, **k):
            return self.fake.exec(*a, **k)

    assert MA.describe(Session("One")).key != MA.describe(Session("Two")).key


# ---------------------------------------------------------------------------
# N-M4 - the presentation mode hides everywhere, in every window, kept
# ---------------------------------------------------------------------------

SECRETS = ("Ada", "Lindqvist", "Ben", "Okafor", ADA, BEN, "Hello Ada", "Invoice paid",
           "secret-plan.pdf")


def _visible_texts(window) -> list[str]:
    from PyQt6.QtWidgets import QAbstractButton, QComboBox, QLabel, QLineEdit, QListView, QWidget

    out = [window.windowTitle()]
    for widget in window.findChildren(QWidget):
        if not widget.isVisible():
            continue
        out += [widget.toolTip(), widget.accessibleName(), widget.accessibleDescription()]
        if isinstance(widget, QLabel):
            out.append(widget.text())
        if isinstance(widget, QAbstractButton):
            out.append(widget.text())
        if isinstance(widget, QLineEdit):
            out.append(widget.displayText())
        if isinstance(widget, QComboBox):
            out += [widget.itemText(i) for i in range(widget.count())]
        if isinstance(widget, QListView) and widget.model() is not None:
            model = widget.model()
            for row in range(min(model.rowCount(), 200)):
                index = model.index(row, 0)
                for role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole,
                             Qt.ItemDataRole.AccessibleTextRole,
                             Qt.ItemDataRole.AccessibleDescriptionRole):
                    value = model.data(index, role)
                    if isinstance(value, str):
                        out.append(value)
    return [t for t in out if t]


def _leaks(texts) -> list[tuple[str, str]]:
    return [(needle, text) for text in texts for needle in SECRETS if needle in text]


def test_sad_nm4_the_presentation_mode_leaks_nothing(answers, monkeypatch):
    from core import messages_settings as MS

    phone = make_phone()
    phone.add_mms(ADA, "Hello Ada", [("application/pdf", "secret-plan.pdf", b"%PDF-")])
    monkeypatch.setattr(MS, "notify", lambda: True)
    monkeypatch.setattr(MS, "notify_text", lambda: True)
    window = open_window(phone)
    window.set_private(True)
    select(window, ADA)
    window.chat.viewport().grab()
    pump(0.2)
    # what is shown, said to a screen reader, offered on hover
    assert not _leaks(_visible_texts(window))
    # what the bubbles paint
    painted = []
    from PyQt6.QtGui import QPainter

    original = QPainter.drawText
    descriptor = QPainter.__dict__["drawText"]  # (what binds again, see menu_of)

    def record(painter, *args):
        painted.append(next((a for a in args if isinstance(a, str)), ""))
        return original(painter, *args)

    monkeypatch.setattr(QPainter, "drawText", record)
    window.chat.viewport().grab()
    window.thread_list.viewport().grab()
    monkeypatch.setattr(QPainter, "drawText", descriptor)
    assert not _leaks(painted), _leaks(painted)
    # the recipients field and its completion
    window.start_new_message()
    window.compose.recipients.setText("Ad")
    window.compose.recipients._edited("Ad")
    assert not window.compose.recipients._completer.popup().isVisible()
    window._contact_activated(window.contacts_model.index(0))
    assert not _leaks([window.compose.recipients.displayText()])
    # the several-recipients question
    answers.clear()
    window._confirm_recipients((ADA, BEN))
    assert answers and not _leaks(str(a) for a in answers)
    # the search results
    window.found_model.set_found([M.Message("sms:1", "", (BEN,), "Invoice paid", 1, "inbox",
                                            True)], window.threads_model)
    index = window.found_model.index(0)
    assert not _leaks([window.found_model.data(index), window.found_model.data(
        index, Qt.ItemDataRole.AccessibleTextRole)])
    # the notifications
    window.notifier.sent.clear()
    window._notify_pending = [M.Message("sms:9", "", (ADA,), "Hello Ada", 1, "inbox", False)]
    window._notify()
    window._notify_pending = [M.Message("sms:9", "", (ADA,), "Hello Ada", 1, "inbox", False),
                              M.Message("sms:10", "", (BEN,), "Invoice paid", 2, "inbox", False)]
    window._notify()
    assert len(window.notifier.sent) == 2 and not _leaks(str(n) for n in window.notifier.sent)


def test_sad_nm4_the_presentation_mode_holds_for_every_window_and_is_kept(answers):
    from core import messages_settings as MS

    phone_a, phone_b = make_phone(), make_phone()
    one = open_window(phone_a)
    two = open_window(phone_b, MT.PhoneTarget("adb", "adb:REVIEW-2", "Second phone"))
    one.set_private(True)
    assert two.threads_model.privacy.on and MS.private()
    two.close()
    pump(0.1)
    three = open_window(make_phone(), MT.PhoneTarget("adb", "adb:REVIEW-3", "Third phone"))
    assert three.threads_model.privacy.on
    assert not _leaks(_visible_texts(three))
    one.set_private(False)
    assert not three.threads_model.privacy.on and not MS.private()


# ---------------------------------------------------------------------------
# N-M5 - a big address book never freezes the window as it opens
# ---------------------------------------------------------------------------

def test_edge_nm5_a_hundred_thousand_contacts_open_without_a_freeze(answers):
    from tests import markdown_heartbeat as HB

    phone = make_phone()
    for n in range(100_000):
        phone.contacts.append({"id": 50_000 + n, "lookup_key": f"k{n}", "name": f"Person {n:06d}",
                               "starred": False, "has_photo": False,
                               "numbers": [{"number": f"+4917{n:09d}", "normalized": None,
                                            "type": "mobile", "label": None}]})
    beat = HB.Heartbeat()
    window = open_window(phone)
    assert wait_for(lambda: window.contacts_model.rowCount() >= 100_000, 60)
    pump(0.2)
    turn, _gap = beat.stop()
    HB.assert_turn(turn, "100,000 contacts")


# ---------------------------------------------------------------------------
# Lows
# ---------------------------------------------------------------------------

def test_sad_nl1_a_non_ascii_proof_is_an_impostor_not_a_type_error():
    phone = make_phone()
    original = phone.m_hello

    def hello(session, params, ok, fail):
        def bent(result):
            result["auth"]["proof"] = "ä" * 64
            ok(result)
        original(session, params, bent, fail)

    phone.m_hello = hello
    client = P.CompanionClient(lambda: serve_pair(phone), token=P.new_token(), reconnect=False)
    phone.start_service(client._token)
    with pytest.raises(P.CompanionImpostor):
        client.connect()
    client.close()


def test_sad_nl2_a_socket_that_refuses_every_token_given_is_said_and_given_up(answers):
    phone = make_phone()
    window = open_window(phone)
    starts = []
    transport = window.transport
    original = transport._start_service

    def start(token):
        starts.append(token)
        original(token)

    transport._start_service = start
    phone.handshake = "unknown_token"
    phone.drop_sessions()
    assert wait_for(lambda: "Something else answers" in window.banner.text.text(), 40)
    pump(0.5)
    count = len(starts)
    pump(1.5)
    assert len(starts) == count <= MA.MAX_TOKEN_REFUSALS
    assert not transport.client.reconnecting


def test_sad_nl4_a_slow_backup_writer_never_stalls_other_requests():
    phone = make_phone()
    for n in range(4000):
        phone.add_sms(ADA, f"old {n}")
    transport = transport_for(phone)

    class SlowWriter:
        def wire(self, item, blobs):
            time.sleep(0.004)

    done = []
    threading.Thread(target=lambda: done.append(transport.backup(SlowWriter())),
                     daemon=True).start()
    assert wait_for(lambda: any(m == "backup.ack" for m, _p in phone.requests), 10)
    started = time.monotonic()
    assert transport.client.request("ping", {}, 5)["time"] > 0
    assert time.monotonic() - started < 1.0
    assert wait_for(lambda: done, 60) and done[0] >= 4000
    transport.close()


def test_sad_nl5_a_send_still_checked_on_the_phone_is_never_not_sent(answers):
    phone = make_phone()
    transport = transport_for(phone)
    phone.send_check_delay = 1.5
    threading.Thread(target=lambda: transport.send((ADA,), "Picnic", client_ref="slow-check"),
                     daemon=True).start()
    assert wait_for(lambda: "slow-check" in phone.checking, 5)
    assert transport.send_status("slow-check", store=phone.store,
                                 sent_ms=M.now_ms()) == "pending"
    assert wait_for(lambda: phone.sent, 5)
    states = transport.send_status("slow-check", store=phone.store, sent_ms=M.now_ms())
    assert states and states[0][0] == "slow-check:0"
    transport.close()


def test_sad_nl5_not_found_is_believed_only_when_said_twice(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    asked = []
    original = window.transport.send_status

    def status(*a, **k):
        asked.append(1)
        return None if len(asked) == 1 else original(*a, **k)

    window.transport.send_status = status
    phone.drop_before_answer.add("sms.send")
    window.compose.text.setPlainText("Picnic once")
    window.send()
    assert wait_for(lambda: len(asked) >= 1, 10)
    pump(0.3)
    assert bubble_states(window) == ["unknown"]          # one "not found" is not enough
    phone.drop_before_answer.clear()
    assert wait_for(lambda: bubble_states(window) in (["sent"], ["delivered"]), 20)


def test_sad_nl8_the_companion_is_checked_again_before_its_token_is_given(monkeypatch):
    checks = []
    monkeypatch.setattr(W, "REVERIFY_S", 0.0)

    class Session:
        def open_stream(self, destination):
            raise ConnectionRefusedError

    from core import messages_companion as MCm

    state = MCm.CompanionState(installed=True)
    monkeypatch.setattr(MCm, "probe", lambda session, cancel=None: state)
    monkeypatch.setattr(MCm, "verify", lambda *a, **k: checks.append(1))
    monkeypatch.setattr(MCm, "start_service", lambda *a, **k: None)
    monkeypatch.setattr(MCm, "apk_path", lambda *a, **k: "/data/app/x/base.apk")
    target = MT.PhoneTarget("adb", "adb:X", "X", handle=Session())
    with pytest.raises(Exception):
        W.default_transport(target, lambda: False)
    assert len(checks) >= 2      # at the connect, and again before the token went


def test_sad_nl8_an_app_replaced_meanwhile_gets_no_token_and_stops_the_loop():
    phone = make_phone()
    gave = []

    def start(token):
        if gave:
            raise MC.CompanionNotTrusted("replaced")
        gave.append(token)
        phone.start_service(token)

    transport = MA.CompanionTransport(None, open_stream=lambda: serve_pair(phone),
                                      start_service=start)
    transport.open()
    states = []
    transport.set_event_sink(lambda e: states.append(e.detail) if e.kind == "state" else None)
    phone.restart_service()
    assert wait_for(lambda: "impostor" in states, 20)
    assert len(gave) == 1
    transport.close()


def test_happy_nl9_the_window_says_while_the_companion_is_the_default_sms_app(answers):
    phone = make_phone()
    phone.default_sms_app = True
    window = open_window(phone)
    assert window.banner.isVisible() and "default SMS app now" in window.banner.text.text()


def test_sad_nl11_a_new_message_keeps_the_selection_and_the_open_conversation(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, BEN)
    opened = window.thread
    reloads = []
    window.chat_model.modelReset.connect(lambda: reloads.append(1))
    for n in range(5):
        window._received(M.Message(f"sms:{8000 + n}", f"{6000 + n}", (f"+4915700000{n:02d}",),
                                   "hi", M.now_ms() + n, "inbox", False))
    assert wait_for(lambda: window.threads_model.rowCount() == 7, 5)
    current = window.threads_model.thread_at(window.thread_list.currentIndex().row())
    assert current is not None and current.id == opened.id
    assert window.thread.id == opened.id and not reloads


def test_sad_nl12_a_stopped_send_on_its_way_is_asked_without_a_click(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    phone.method_delay["sms.send"] = 0.8
    window.compose.text.setPlainText("Picnic?")
    window.send()
    assert wait_for(lambda: any(m == "sms.send" for m, _p in phone.requests), 5)
    asked = []
    original = window._ask_send
    window._ask_send = lambda job: (asked.append(job.ref), original(job))
    window.worker.cancel_all()
    assert wait_for(lambda: bubble_states(window) == ["unknown"], 5)
    assert wait_for(lambda: asked, 10)            # nobody clicked
    assert wait_for(lambda: bubble_states(window) in (["sent"], ["delivered"]), 15)


def test_sad_nl12_a_stopped_send_keeps_its_text_when_the_box_holds_another(answers):
    phone = make_phone()
    window = open_window(phone)
    select(window, ADA)
    phone.method_delay["sms.send"] = 1.0
    window.compose.text.setPlainText("first")
    window.send()
    window.compose.text.setPlainText("second, queued")
    window.send()
    window.compose.text.setPlainText("a third, being typed")
    window.worker.cancel_all()
    pump(2.0)
    bodies = [m.body for m in pending_bubbles(window)]
    assert "second, queued" in bodies
    assert window.compose.text.toPlainText() == "a third, being typed"


def test_sad_nl14_a_pending_bubble_survives_the_first_page_coming_after_send(answers):
    phone = make_phone()
    window = open_window(phone)
    phone.method_delay["messages.list"] = 0.8
    phone.event_gap = 2.0
    row = next(n for n, t in enumerate(window.threads_model.shown) if t.addresses == (ADA,))
    window.thread_list.setCurrentIndex(window.threads_model.index(row))
    pump(0.1)
    window.compose.text.setPlainText("Before the page")
    window.send()
    assert wait_for(lambda: window.chat_model.rowCount() >= 2, 5)
    assert [m.body for m in pending_bubbles(window)] == ["Before the page"]


# ---------------------------------------------------------------------------
# The outbox itself
# ---------------------------------------------------------------------------

def test_happy_the_outbox_keeps_open_sends_privately_one_file_each(tmp_path):
    box = MO.Outbox("companion:" + "a" * 32, path=tmp_path / "outbox" / "phone")
    open_one = MO.Sent("r-open", (ADA, BEN), "Picnic", 2, M.now_ms(), via="adb",
                       store="a" * 32, states=["sent", "unknown"])
    ended = MO.Sent("r-ended", (ADA,), "Done", None, M.now_ms(), states=["delivered"])
    for sent in (open_one, ended):
        box.put(sent)
    box.flush()
    assert sorted(p.name for p in box.dir.glob("*.json")) == ["r-open.json"]
    assert os.stat(box.dir / "r-open.json").st_mode & 0o777 == 0o600
    assert os.stat(box.dir).st_mode & 0o777 == 0o700
    again = MO.Outbox("x", path=box.dir)
    again.load()
    got = again.get("r-open")
    assert got.numbers == (ADA, BEN) and got.states == ["sent", "unknown"] and got.sim == 2
    got.states = ["sent", "delivered"]
    again.put(got)
    again.flush()
    assert not list(box.dir.glob("*.json"))                         # ended: its file is gone


def test_happy_an_older_companion_is_spoken_to_and_its_update_offered(answers, monkeypatch):
    phone = make_phone()
    phone.revision = 0                       # it says 0.1.1
    monkeypatch.setattr(MC, "COMPANION_VERSION", "0.1.2")
    window = open_window(phone)
    assert window.banner.isVisible() and "older" in window.banner.text.text()
    assert window.can("send")
