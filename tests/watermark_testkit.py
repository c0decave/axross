"""Files for the Watermark Spy tests, generated on the spot (nothing checked in).

Identifying values carry the marker ``SPYMARK`` so a test can assert with
one byte search that a cleaned copy holds none of them. PDFs and media
containers are written by hand, pictures by Pillow (segments spliced in),
Office files by zipfile, the C2PA manifest store by a small CBOR / JUMBF
writer with a self-signed certificate.
"""

from __future__ import annotations

import datetime
import io
import struct
import zipfile
import zlib

MARK = b"SPYMARK"

# -- CBOR / JUMBF / C2PA -----------------------------------------------------------------


def cbor(value) -> bytes:
    def head(major: int, n: int) -> bytes:
        if n < 24:
            return bytes([major << 5 | n])
        if n < 256:
            return bytes([major << 5 | 24, n])
        if n < 65536:
            return bytes([major << 5 | 25]) + struct.pack(">H", n)
        return bytes([major << 5 | 26]) + struct.pack(">I", n)

    if value is None:
        return b"\xf6"
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return head(3, len(raw)) + raw
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(v) for v in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    if isinstance(value, tuple) and value[0] == "tag":
        return head(6, value[1]) + cbor(value[2])
    raise TypeError(value)


def box(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", 8 + len(body)) + kind + body


def jumb(uuid: bytes, label: str, *content: bytes) -> bytes:
    jumd = box(b"jumd", uuid + b"\x03" + label.encode() + b"\x00")
    return box(b"jumb", jumd + b"".join(content))


C2PA_STORE = bytes.fromhex("6332706100110010800000aa00389b71")
C2MA = bytes.fromhex("63326d6100110010800000aa00389b71")
C2AS = bytes.fromhex("6332617300110010800000aa00389b71")
C2CL = bytes.fromhex("6332636c00110010800000aa00389b71")
C2CS = bytes.fromhex("6332637300110010800000aa00389b71")
CBOR_UUID = bytes.fromhex("63626f7200110010800000aa00389b71")
AI_SOURCE = "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"


def self_signed_der(cn: str = "SPYMARK Signer") -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1234)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


def c2pa_store(*, ai: bool = True, author: str = "SPYMARK Author", der: bytes | None = None,
               chain: list[bytes] | None = None, key=None, tamper: bool = False) -> bytes:
    """A manifest store; with *key* (an EC P-256 private key) the claim is
    really signed (COSE ES256 over the detached claim), *chain* the signer's
    certificates; *tamper* changes the claim after signing."""
    actions = {"actions": [{"action": "c2pa.created",
                            **({"digitalSourceType": AI_SOURCE} if ai else {}),
                            "softwareAgent": {"name": "SPYMARK Generator"}}]}
    creative = {"@context": "https://schema.org", "@type": "CreativeWork",
                "author": [{"@type": "Person", "name": author}]}
    assertions = jumb(C2AS, "c2pa.assertions",
                      jumb(CBOR_UUID, "c2pa.actions.v2", box(b"cbor", cbor(actions))),
                      jumb(CBOR_UUID, "stds.schema-org.CreativeWork", box(b"cbor", cbor(creative))))
    claim = {"claim_generator_info": [{"name": "SPYMARK Tool", "version": "1.0"}],
             "dc:title": "photo.jpg", "dc:format": "image/jpeg",
             "instanceID": "xmp:iid:SPYMARK-1", "alg": "sha256"}
    der = der if der is not None else self_signed_der()
    protected = cbor({1: -7, 33: chain or [der]})
    claim_bytes = cbor(claim)
    signature = b"\x00" * 64
    if key is not None:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils

        from core.watermark.online import sig_structure

        r, s_ = utils.decode_dss_signature(key.sign(sig_structure(protected, claim_bytes),
                                                    ec.ECDSA(hashes.SHA256())))
        signature = r.to_bytes(32, "big") + s_.to_bytes(32, "big")
    if tamper:
        claim_bytes = cbor({**claim, "dc:title": "tampered.jpg"})
    sign1 = ("tag", 18, [protected, {}, None, signature])
    manifest = jumb(C2MA, "urn:c2pa:SPYMARK-manifest", assertions,
                    jumb(C2CL, "c2pa.claim.v2", box(b"cbor", claim_bytes)),
                    jumb(C2CS, "c2pa.signature", box(b"cbor", cbor(sign1))))
    return jumb(C2PA_STORE, "c2pa", manifest)


# -- pictures ------------------------------------------------------------------------------


def _picture(size=(96, 64), mode="RGB"):
    from PIL import Image

    im = Image.new(mode, size)
    px = im.load()
    for y in range(size[1]):
        for x in range(size[0]):
            v = (x * 3 + y * 5) % 256
            px[x, y] = (v, (v * 7) % 256, 255 - v) if mode == "RGB" else (
                (v, (v * 7) % 256, 255 - v, 255) if mode == "RGBA" else v)
    return im


XMP_TRACKING = (
    b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
    b'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
    b'<rdf:Description rdf:about="" xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/" '
    b'xmlns:Iptc4xmpExt="http://iptc.org/std/Iptc4xmpExt/2008-02-29/" '
    b'xmlns:xmp="http://ns.adobe.com/xap/1.0/" '
    b'xmpMM:DocumentID="xmp.did:SPYMARK-DOC" xmpMM:InstanceID="xmp.iid:SPYMARK-INST" '
    b'xmp:CreatorTool="Midjourney SPYMARK" '
    b'Iptc4xmpExt:DigitalSourceType="' + AI_SOURCE.encode() + b'"/>'
    b"</rdf:RDF></x:xmpmeta>"
)


def jpeg_with(*, xmp: bool = True, c2pa: bytes | None = None, trailer: bytes = b"") -> bytes:
    buf = io.BytesIO()
    _picture().save(buf, "JPEG", quality=90)
    data = buf.getvalue()
    segs = b""
    if xmp:
        payload = b"http://ns.adobe.com/xap/1.0/\x00" + XMP_TRACKING
        segs += b"\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload
    if c2pa:
        # JPEG XT: "JP", box instance 1, packet sequence 1, then the box.
        payload = b"JP" + struct.pack(">HI", 1, 1) + c2pa
        segs += b"\xff\xeb" + struct.pack(">H", len(payload) + 2) + payload
    return data[:2] + segs + data[2:] + trailer


def png_chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def png_with(*, parameters: bool = True, c2pa: bytes | None = None, im=None,
             trailer: bytes = b"") -> bytes:
    buf = io.BytesIO()
    (im or _picture()).save(buf, "PNG")
    data = buf.getvalue()
    extra = b""
    if parameters:
        extra += png_chunk(b"tEXt", b"parameters\x00SPYMARK cat, Steps: 20, Sampler: Euler a")
    if c2pa:
        extra += png_chunk(b"caBX", c2pa)
    iend = data.rfind(b"IEND") - 4
    return data[:iend] + extra + data[iend:] + trailer


def lsb_embed(im, rate: float = 1.0, seed: int = 7):
    """*im* with the lowest bit of a share *rate* of its samples random."""
    import random

    rnd = random.Random(seed)
    out = im.copy()
    px = out.load()
    w, h = out.size
    for y in range(h):
        for x in range(w):
            p = list(px[x, y])
            for c in range(3):
                if rnd.random() < rate:
                    p[c] = (p[c] & 0xFE) | rnd.getrandbits(1)
            px[x, y] = tuple(p)
    return out


def natural_picture(size=(256, 256), seed: int = 1):
    """A photo-like picture: smooth shapes with a little noise."""
    import random

    from PIL import Image, ImageFilter

    rnd = random.Random(seed)
    small = Image.new("RGB", (16, 16))
    small.putdata([tuple(rnd.randint(30, 225) for _ in range(3)) for _ in range(256)])
    im = small.resize(size, Image.Resampling.BICUBIC).filter(ImageFilter.GaussianBlur(3))
    px = im.load()
    for y in range(size[1]):
        for x in range(size[0]):
            r, g, b = px[x, y]
            n = rnd.randint(-2, 2)
            px[x, y] = (max(0, min(255, r + n)), max(0, min(255, g + n)), max(0, min(255, b + n)))
    return im


# -- PDF ------------------------------------------------------------------------------------


def pdf(pages: list[bytes], *, annots: dict | None = None, ocg_names=(), info: bytes = b"",
        ids: tuple[bytes, bytes] | None = (b"SPYMARKID0000001", b"SPYMARKID0000002"),
        attachments=(), open_action: bytes = b"", extgstate: bool = True,
        xobject: bytes | None = None, trailer: bytes = b"") -> bytes:
    """A PDF with one page per content stream in *pages* (Helvetica as F1,
    a semi-transparent graphics state GS1, an optional form XObject X1);
    *annots* maps a page index to annotation dictionaries."""
    objs: list[bytes] = []

    def add(body: bytes) -> int:
        objs.append(body)
        return len(objs)

    catalog = add(b"")
    pages_id = add(b"")
    font = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    gs = add(b"<< /Type /ExtGState /ca 0.3 /CA 0.3 >>")
    xobj = None
    if xobject is not None:
        xobj = add(b"<< /Type /XObject /Subtype /Form /BBox [0 0 100 100] /Length %d >>\nstream\n"
                   % len(xobject) + xobject + b"\nendstream")
    ocgs = [add(b"<< /Type /OCG /Name (%s) >>" % n) for n in ocg_names]
    files = []
    for name, data, relation, subtype in attachments:
        stream = add(b"<< /Type /EmbeddedFile /Subtype /%s /Length %d >>\nstream\n"
                     % (subtype, len(data)) + data + b"\nendstream")
        files.append((name, add(b"<< /Type /Filespec /F (%s) /UF (%s) /AFRelationship /%s "
                                b"/EF << /F %d 0 R >> >>" % (name, name, relation, stream))))
    kids = []
    for n, content in enumerate(pages):
        cid = add(b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream")
        annot_refs = []
        for annot in (annots or {}).get(n, []):
            annot_refs.append(add(annot))
        res = b"<< /Font << /F1 %d 0 R >>" % font
        if extgstate:
            res += b" /ExtGState << /GS1 %d 0 R >>" % gs
        if xobj:
            res += b" /XObject << /X1 %d 0 R >>" % xobj
        res += b" >>"
        page = (b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 612 792] /Resources " % pages_id
                + res + b" /Contents %d 0 R" % cid)
        if annot_refs:
            page += b" /Annots [" + b" ".join(b"%d 0 R" % a for a in annot_refs) + b"]"
        kids.append(add(page + b" >>"))
    objs[pages_id - 1] = (b"<< /Type /Pages /Kids [" + b" ".join(b"%d 0 R" % k for k in kids)
                          + b"] /Count %d >>" % len(kids))
    cat = b"<< /Type /Catalog /Pages %d 0 R" % pages_id
    if ocgs:
        refs = b" ".join(b"%d 0 R" % o for o in ocgs)
        cat += b" /OCProperties << /OCGs [" + refs + b"] /D << /ON [" + refs + b"] >> >>"
    if files:
        names = b" ".join(b"(%s) %d 0 R" % (n, f) for n, f in files)
        cat += b" /Names << /EmbeddedFiles << /Names [" + names + b"] >> >>"
        cat += b" /AF [" + b" ".join(b"%d 0 R" % f for _n, f in files) + b"]"
    if open_action:
        cat += b" /OpenAction " + open_action
    objs[catalog - 1] = cat + b" >>"
    info_id = add(info) if info else None
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    tr = b"<< /Size %d /Root %d 0 R" % (len(objs) + 1, catalog)
    if info_id:
        tr += b" /Info %d 0 R" % info_id
    if ids:
        tr += b" /ID [<%s> <%s>]" % (ids[0].hex().encode(), ids[1].hex().encode())
    out += b"trailer\n" + tr + b" >>\nstartxref\n%d\n%%%%EOF\n" % xref
    return bytes(out) + trailer


def text_op(text: bytes, x=72, y=700, size=12, extra: bytes = b"") -> bytes:
    return b"BT " + extra + b" /F1 %d Tf %d %d Td (%s) Tj ET\n" % (size, x, y, text)


WATERMARK_TEXT = (b"q /GS1 gs BT /F1 60 Tf 0.7071 0.7071 -0.7071 0.7071 150 300 Tm "
                  b"(CONFIDENTIAL SPYMARK) Tj ET Q\n")


def watermark_annot(page_ref_free: bool = True) -> bytes:
    return (b"<< /Type /Annot /Subtype /Watermark /Rect [0 0 612 792] "
            b"/Contents (SPYMARK watermark) /NM (wm1) >>")


# -- Office ---------------------------------------------------------------------------------

_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
CT = ('<?xml version="1.0" encoding="UTF-8"?><Types '
      'xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
      '<Default Extension="xml" ContentType="application/xml"/>'
      '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
      '</Types>')
RELS = ('<?xml version="1.0" encoding="UTF-8"?><Relationships '
        'xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
        'relationships/officeDocument" Target="word/document.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/'
        'relationships/metadata/core-properties" Target="docProps/core.xml"/>'
        '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
        'relationships/extended-properties" Target="docProps/app.xml"/>'
        '<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
        'relationships/custom-properties" Target="docProps/custom.xml"/></Relationships>')
CORE = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/'
        'core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">'
        "<dc:creator>SPYMARK Creator</dc:creator><cp:lastModifiedBy>SPYMARK Editor"
        "</cp:lastModifiedBy></cp:coreProperties>")
APP = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
       '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/'
       'extended-properties"><Company>SPYMARK Corp</Company>'
       "<Template>C:\\Users\\spymark\\AppData\\Normal.dotm</Template></Properties>")
CUSTOM = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
          '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/'
          'custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/'
          'docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" '
          'name="RecipientID"><vt:lpwstr>SPYMARK-0042</vt:lpwstr></property></Properties>')
ZWSP = "\u200b"


def document_xml(*, hidden=True, zero_width=True) -> str:
    runs = (f'<w:r w:rsidR="00A1B2C3"><w:t>Plain text{ZWSP * 4 if zero_width else ""} '
            "for everyone.</w:t></w:r>")
    if hidden:
        runs += ('<w:r w:rsidRPr="00D4E5F6"><w:rPr><w:vanish/></w:rPr>'
                 "<w:t>SPYMARK hidden copy 42</w:t></w:r>")
        runs += ('<w:r><w:rPr><w:color w:val="FFFFFF"/></w:rPr><w:t>SPYMARK white</w:t></w:r>')
    return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:document {_W}>'
            f'<w:body><w:p w:rsidR="00A1B2C3">{runs}</w:p></w:body></w:document>')


SETTINGS = (f'<?xml version="1.0" encoding="UTF-8"?><w:settings {_W} '
            'xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml">'
            '<w:rsids><w:rsidRoot w:val="00A1B2C3"/><w:rsid w:val="00D4E5F6"/></w:rsids>'
            '<w14:docId w14:val="5A5BCAFE"/></w:settings>')
HEADER = (f'<?xml version="1.0" encoding="UTF-8"?><w:hdr {_W} '
          'xmlns:v="urn:schemas-microsoft-com:vml"><w:p><w:r><w:pict>'
          '<v:shape id="PowerPlusWaterMarkObject357922611" type="#_x0000_t136">'
          '<v:textpath string="CONFIDENTIAL"/></v:shape></w:pict></w:r></w:p></w:hdr>')


def docx(*, hidden=True, zero_width=True, watermark=True) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", CT)
        zf.writestr("_rels/.rels", RELS)
        zf.writestr("docProps/core.xml", CORE)
        zf.writestr("docProps/app.xml", APP)
        zf.writestr("docProps/custom.xml", CUSTOM)
        zf.writestr("word/document.xml", document_xml(hidden=hidden, zero_width=zero_width))
        zf.writestr("word/settings.xml", SETTINGS)
        if watermark:
            zf.writestr("word/header1.xml", HEADER)
    return buf.getvalue()


def xlsx_hidden_sheet() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", CT)
        zf.writestr("_rels/.rels", RELS.replace("word/document.xml", "xl/workbook.xml"))
        zf.writestr("docProps/core.xml", CORE)
        zf.writestr("xl/workbook.xml", '<workbook><sheets><sheet name="Data" sheetId="1"/>'
                    '<sheet name="SPYMARK tracking" sheetId="2" state="veryHidden"/>'
                    "</sheets></workbook>")
    return buf.getvalue()


def odt(*, hidden=True) -> bytes:
    content = ('<?xml version="1.0" encoding="UTF-8"?><office:document-content '
               'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
               'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body>'
               "<office:text><text:p>Visible" + ZWSP * 3 + " text"
               + ('<text:hidden-text text:condition="ooow:1" '
                  'text:string-value="SPYMARK hidden"/>' if hidden else "")
               + "</text:p></office:text></office:body></office:document-content>")
    meta = ('<?xml version="1.0" encoding="UTF-8"?><office:document-meta '
            'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
            'xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" office:version="1.3"><office:meta>'
            "<meta:initial-creator>SPYMARK Initial</meta:initial-creator>"
            '<meta:user-defined meta:name="LicensedTo">SPYMARK customer 7</meta:user-defined>'
            "</office:meta></office:document-meta>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mimetype", "application/vnd.oasis.opendocument.text",
                    compress_type=zipfile.ZIP_STORED)
        zf.writestr("content.xml", content)
        zf.writestr("meta.xml", meta)
        zf.writestr("META-INF/manifest.xml", "<manifest:manifest/>")
    return buf.getvalue()


# -- audio / video --------------------------------------------------------------------------


def _syncsafe(n: int) -> bytes:
    return bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F])


def _id3_frame(fid: bytes, body: bytes) -> bytes:
    return fid + struct.pack(">I", len(body)) + b"\x00\x00" + body


def mp3() -> bytes:
    frames = (_id3_frame(b"TIT2", b"\x00A song")
              + _id3_frame(b"TENC", b"\x00SPYMARK Jane Doe")
              + _id3_frame(b"TXXX", b"\x00CustomerID\x00SPYMARK-cust-99")
              + _id3_frame(b"PRIV", b"AmazonDigitalMusic\x00SPYMARKPURCHASE")
              + _id3_frame(b"UFID", b"http://example.invalid\x00SPYMARK-UFID"))
    tag = b"ID3\x03\x00\x00" + _syncsafe(len(frames)) + frames
    frame = b"\xff\xfb\x90\x00" + b"\x00" * 413
    return tag + frame * 4


def _vorbis(vendor: bytes, entries: list[bytes]) -> bytes:
    out = struct.pack("<I", len(vendor)) + vendor + struct.pack("<I", len(entries))
    for e in entries:
        out += struct.pack("<I", len(e)) + e
    return out


VORBIS_ENTRIES = [b"TITLE=Song", b"ENCODED_BY=SPYMARK Person", b"PURCHASER=SPYMARK buyer"]


def flac() -> bytes:
    rate, ch, bits, total = 44100, 1, 16, 0
    v = (rate << 44) | ((ch - 1) << 41) | ((bits - 1) << 36) | total
    streaminfo = struct.pack(">HH", 4096, 4096) + b"\x00\x00\x00\x00\x00\x00" + v.to_bytes(8, "big") \
        + b"\x00" * 16
    blocks = [(0, streaminfo), (4, _vorbis(b"SPYMARK vendor", VORBIS_ENTRIES)),
              (2, b"SPYX" + b"SPYMARK-app-data")]
    out = b"fLaC"
    for n, (btype, body) in enumerate(blocks):
        last = 0x80 if n == len(blocks) - 1 else 0
        out += bytes([last | btype]) + len(body).to_bytes(3, "big") + body
    return out + b"\xff\xf8" + b"\x00" * 64


def _ogg_page(serial: int, seq: int, packet: bytes, flags: int = 0) -> bytes:
    lacing = []
    n = len(packet)
    while n >= 255:
        lacing.append(255)
        n -= 255
    lacing.append(n)
    head = (b"OggS\x00" + bytes([flags]) + struct.pack("<qII", 0, serial, seq)
            + b"\x00\x00\x00\x00" + bytes([len(lacing)]) + bytes(lacing))
    return head + packet


def ogg_opus(trailer: bytes = b"") -> bytes:
    head = b"OpusHead\x01\x01\x38\x01\x80\xbb\x00\x00\x00\x00\x00"
    tags = b"OpusTags" + _vorbis(b"SPYMARK libopus", VORBIS_ENTRIES)
    return (_ogg_page(1, 0, head, 2) + _ogg_page(1, 1, tags)
            + _ogg_page(1, 2, b"\x00" * 50, 4)) + trailer


def mp4(*, c2pa: bytes | None = None, trailer: bytes = b"") -> bytes:
    def data_atom(text: bytes) -> bytes:
        return box(b"data", struct.pack(">II", 1, 0) + text)

    ilst = box(b"ilst", box(b"\xa9too", data_atom(b"SPYMARK Lavf"))
               + box(b"apID", data_atom(b"spymark@example.invalid"))
               + box(b"\xa9nam", data_atom(b"Title")))
    hdlr = box(b"hdlr", b"\x00" * 8 + b"mdirappl" + b"\x00" * 9)
    meta = box(b"meta", b"\x00\x00\x00\x00" + hdlr + ilst)
    moov = box(b"moov", box(b"mvhd", b"\x00" * 100) + box(b"udta", meta))
    out = box(b"ftyp", b"M4A \x00\x00\x00\x00M4A mp42isom") + moov
    if c2pa:
        uuid = bytes.fromhex("d8fec3d61b0e483c92975828877ec481")
        out += box(b"uuid", uuid + b"\x00\x00\x00\x00manifest\x00" + b"\x00" * 8 + c2pa)
    out += box(b"mdat", b"\x00" * 128)
    return out + trailer


def _ebml(eid: int, body: bytes) -> bytes:
    idb = eid.to_bytes((eid.bit_length() + 7) // 8, "big")
    n = len(body)
    return idb + (0x01 << 56 | n).to_bytes(8, "big") + body


def mkv() -> bytes:
    header = _ebml(0x1A45DFA3, _ebml(0x4282, b"webm"))
    info = _ebml(0x1549A966, _ebml(0x73A4, b"SPYMARKSEGUID000") + _ebml(0x4D80, b"SPYMARK mux")
                 + _ebml(0x5741, b"SPYMARK writer"))
    simple = _ebml(0x67C8, _ebml(0x45A3, b"ENCODED_BY") + _ebml(0x4487, b"SPYMARK Person"))
    tags = _ebml(0x1254C367, _ebml(0x7373, simple))
    return header + _ebml(0x18538067, info + tags)


def wav(samples: list[int], rate: int = 8000, info: bool = True) -> bytes:
    data = struct.pack(f"<{len(samples)}h", *samples)
    fmt = struct.pack("<HHIIHH", 1, 1, rate, rate * 2, 2, 16)
    chunks = b"fmt " + struct.pack("<I", len(fmt)) + fmt
    if info:
        body = b"INFO" + b"ISFT" + struct.pack("<I", 12) + b"SPYMARK sw\x00\x00"
        chunks += b"LIST" + struct.pack("<I", len(body)) + body
    chunks += b"data" + struct.pack("<I", len(data)) + data
    return b"RIFF" + struct.pack("<I", 4 + len(chunks)) + b"WAVE" + chunks


def tone(n: int = 40000, seed: int = 3) -> list[int]:
    import math
    import random

    rnd = random.Random(seed)
    sound = [int(3000 * math.sin(i / 7.0) + 1500 * math.sin(i / 31.0) + rnd.gauss(0, 40))
             for i in range(n)]
    return sound + [0] * 8192 + sound[:8192]  # with digital silence in the middle


def lsb_samples(samples: list[int], seed: int = 5) -> list[int]:
    import random

    rnd = random.Random(seed)
    return [(s & ~1) | rnd.getrandbits(1) for s in samples]
