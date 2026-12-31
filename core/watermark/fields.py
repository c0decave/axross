"""Metadata fields → findings (no Qt).

core.metadata_formats reads the metadata of images, Office files and PDFs
as ``Field(group, name, value)``; the media readers here produce the same.
:func:`classify` turns the fields that identify a person, a device, a copy
or a generator into findings. All of them are metadata, so the cleaned
copy is expected to drop them (``removable``) - the copy's rescan checks.
"""

from __future__ import annotations

import re

from core.watermark import model as M
from core.watermark import textscan as T

_ID_NAMES = re.compile(
    r"(^|[:_\s])(documentid|instanceid|originaldocumentid|derivedfrom|documentancestors|"
    r"preservedfilename|ingredients)", re.I)
_SERIAL_NAMES = re.compile(
    r"(imageuniqueid|bodyserialnumber|lensserialnumber|serialnumber|internalserialnumber|"
    r"cameraserialnumber|uniquecameramodel|originatorreference|"
    r"segmentuid|apid|cnid|purchaseraccount)", re.I)
_PERSON_NAMES = re.compile(
    r"(^|[:_\s])(author|artist|creator|lastmodifiedby|last modified by|by-line|byline|"
    r"writer/editor|writer|initial-creator|initialcreator|captionwriter|"
    r"authorsposition|credit|contact|owner|encodedby|encoded_by|encoder settings|"
    r"purchaser|account|email|e-mail|user|username|cameraownername|ownername)\Z", re.I)
_ORG_NAMES = re.compile(r"(^|[:_\s])(company|manager|hostcomputer|template|organisation|"
                        r"organization|publisher|copyright owner)\Z", re.I)
#: Fields that name the program that made the file, not a person: PDF Info
#: /Creator (the authoring application), ID3 TENC / ENCODED_BY.
_PROGRAM_FIELDS = re.compile(r"(^|[:_\s])(encodedby|encoded_by|encoded by)\Z", re.I)
#: A value that names a program: a version number, a known producer.
_PROGRAM = re.compile(
    r"(\d+\.\d+|\bv\d|\bversion\b|lame|lav[fc]|ffmpeg|itunes|encoder|libav|x26[45]|"
    r"handbrake|audacity|adobe|microsoft|apple|google|\bword\b|latex|\btex\b|pdf|writer|"
    r"office|acrobat|indesign|illustrator|photoshop|chrom|mozilla|skia|quartz|ghostscript|"
    r"cairo|\bqt\b|libreoffice|openoffice|pages|keynote|powerpoint|excel|scribus|inkscape|"
    r"gimp|xetex|luatex|pandoc|prince|wkhtmltopdf|reportlab|fpdf|tcpdf|itext|crystal)", re.I)
#: Keys every copy of a file has from its producer or a public database:
#: they describe the program or the recording, not the recipient.
_PUBLIC_KEYS = re.compile(
    r"^(txxx:)?(musicbrainz|acoustid|replaygain|itunnorm|itunsmpb|itunes_cddb|barcode|"
    r"catalognumber|script|asin|artists|originalyear|originaldate|releasetype|releasestatus|"
    r"releasecountry|media|label|ptex\.|sourcemodified|contenttypeid|mediaserviceimagetags|"
    r"gts_pdfx|msip_label_\S+_(enabled|name|method|setdate|contentbits)\Z)", re.I)
#: Microsoft 365 sensitivity label: the tenant (organisation) ID.
_TENANT = re.compile(r"^msip_label_\S+_siteid\Z", re.I)
_TEMPLATE_STOCK = re.compile(r"^(normal|blank|default|empty)(\.dot[mx]?|\.pot[mx]?|\.xlt[mx]?)?\Z",
                             re.I)
_PUBLISHER = re.compile(r"(^|[:_\s])(publisher|label)\Z", re.I)
_TEMPLATE_PATH = re.compile(r"([A-Za-z]:\\Users\\[^\\]+|/home/[^/]+|/Users/[^/]+)")
_SOFTWARE_NAMES = re.compile(r"(^|[:_\s])(software|creatortool|producer|creator tool|"
                             r"generator|application|appversion|encoder|encoding_tool|"
                             r"originating program|processingsoftware|writingapp|muxingapp|"
                             r"handler_name|tool|©too)\Z", re.I)
_AI_KEYS = {"parameters", "prompt", "workflow", "dream", "sd-metadata", "invokeai_metadata",
            "negative_prompt", "generation_data", "ai_metadata", "aigc"}
_RECIPIENT_HINT = re.compile(
    r"(recipient|licen[cs]e|licensed|user|email|mail|serial|track|customer|client|order|"
    r"purchase|buyer|owner|account|copy|uid|guid|uuid|(^|[^a-z])id(\Z|[^a-z]))", re.I)
_RIGHTS_NAMES = re.compile(r"(^|[:_\s])(rights|copyright|copyright notice|usageterms|"
                           r"webstatement|license|licence)\Z", re.I)
_PROVENANCE_NAMES = re.compile(r"(^|[:_\s])(provenance)\Z", re.I)


def _finding(category, kind, title, field, severity, confidence, *, heuristic=False,
             detector="metadata", removable=True, evidence=None) -> M.Finding:
    return M.Finding(
        category, kind, title, severity=severity, confidence=confidence,
        evidence=f"{field.name} = {field.value}" if evidence is None else evidence,
        location={"field": f"{field.group}: {field.name}"[:120]},
        heuristic=heuristic, removable=removable and field.removable, detector=detector)


def classify_one(field, detector: str = "metadata") -> list[M.Finding]:
    group, name, value = str(field.group), str(field.name), str(field.value)
    low_name = name.lower()
    short = low_name.rsplit(":", 1)[-1]
    out: list[M.Finding] = []
    if not value or value.startswith("<") and value.endswith("bytes>"):
        return out
    if group.lower().startswith("gps") or short.startswith("gps") or "iso6709" in low_name:
        if short in ("gpsversionid",):
            return out
        out.append(_finding(M.TRACKING, "exif.gps", "GPS position or time", field, M.HIGH, 1.0,
                            detector=detector))
        return out
    if "digitalsourcetype" in short.replace(" ", "") or "digitalsourcetype" in value.lower():
        source = T.digital_source(value)
        if source is not None:
            out.append(_finding(M.PROVENANCE, "ai.digital_source_type",
                                f"Digital source type: {source[0]}", field, source[1], 0.95,
                                detector=detector))
            return out
    if short in _AI_KEYS or (group.lower().startswith("png") and short == "comment"
                             and ("steps" in value.lower() or "sampler" in value.lower())):
        out.append(_finding(M.PROVENANCE, "ai.parameters", "AI generation parameters",
                            field, M.HIGH, 0.9, detector=detector))
        return out
    if _PROVENANCE_NAMES.search(low_name):
        out.append(_finding(M.PROVENANCE, "c2pa.remote_manifest",
                            "Reference to a provenance manifest (not fetched)", field, M.MEDIUM,
                            0.8, detector=detector))
        return out
    if _SERIAL_NAMES.search(short):
        out.append(_finding(M.TRACKING, "meta.device_id", "Device serial number or unique ID",
                            field, M.HIGH, 0.95, detector=detector))
        return out
    if _ID_NAMES.search(low_name):
        sev = M.MEDIUM if "original" in short or "derived" in short else M.LOW
        out.append(_finding(M.TRACKING, "meta.document_id", "Document or instance ID",
                            field, sev, 0.6, detector=detector))
        return out
    program_field = (group == "PDF Info" and short == "creator") or bool(
        _PROGRAM_FIELDS.search(low_name) or _PROGRAM_FIELDS.search(short))
    if program_field and not _PROGRAM.search(value):
        # No program-like word: perhaps a person after all, but not sure.
        out.append(_finding(M.TRACKING, "meta.person", "Name of a person or account",
                            field, M.LOW, 0.4, heuristic=True, detector=detector))
        return out
    if program_field or _SOFTWARE_NAMES.search(low_name) or _SOFTWARE_NAMES.search(short):
        gen = T.ai_generator(value)
        if gen:
            out.append(_finding(M.PROVENANCE, "ai.generator", f"AI generator named: {gen}",
                                field, M.HIGH, 0.85, detector=detector))
        else:
            out.append(_finding(M.PROVENANCE, "meta.software", "Software that made the file",
                                field, M.INFO, 1.0, detector=detector))
        return out
    if _PUBLIC_KEYS.search(name):
        out.append(_finding(M.PROVENANCE, "meta.producer_detail",
                            "Producer or catalogue detail (the same in every copy)",
                            field, M.INFO, 0.9, detector=detector))
        return out
    if _TENANT.search(name):
        out.append(_finding(M.TRACKING, "meta.organisation",
                            "Organisation (Microsoft 365 tenant ID of a sensitivity label)",
                            field, M.MEDIUM, 0.75, detector=detector))
        return out
    custom = ("custom" in group.lower() or "user-defined" in group.lower()
              or "user defined" in group.lower())
    if custom and (_ORG_NAMES.search(low_name) or _ORG_NAMES.search(short)):
        custom = False  # a Company key among custom properties: an organisation
    if custom:
        hint = bool(_RECIPIENT_HINT.search(name) or T.unique_strings(value))
        out.append(_finding(M.TRACKING, "meta.custom_property",
                            "Custom property" + (" (looks like a recipient or ID)" if hint else ""),
                            field, M.HIGH if hint else M.MEDIUM, 0.8 if hint else 0.6,
                            detector=detector))
        return out
    if _PERSON_NAMES.search(low_name) or _PERSON_NAMES.search(short):
        out.append(_finding(M.TRACKING, "meta.person", "Name of a person or account",
                            field, M.MEDIUM, 0.8, detector=detector))
        return out
    if _ORG_NAMES.search(low_name) or _ORG_NAMES.search(short):
        path = _TEMPLATE_PATH.search(value)
        stock = short.endswith("template") and not path and (
            _TEMPLATE_STOCK.match(value.strip()) or not re.search(r"[\\/]", value))
        if stock or _PUBLISHER.search(low_name) or _PUBLISHER.search(short):
            out.append(_finding(M.PROVENANCE, "meta.producer_detail",
                                "Template name" if stock else "Publisher or label",
                                field, M.INFO, 0.9, detector=detector))
            return out
        out.append(_finding(M.TRACKING, "meta.organisation",
                            "User path in a template" if path else "Organisation or computer",
                            field, M.MEDIUM, 0.75, detector=detector))
        return out
    if _RIGHTS_NAMES.search(low_name) or _RIGHTS_NAMES.search(short):
        service = T.watermark_service(value)
        out.append(_finding(M.PROVENANCE, "meta.rights", "Rights or copyright statement",
                            field, M.INFO, 1.0, detector=detector))
        if service:
            out.append(_finding(M.OVERLAY, "meta.watermark_service",
                                f"Watermarking service named: {service}", field, M.LOW, 0.5,
                                heuristic=True, detector=detector))
        return out
    service = T.watermark_service(value) or T.watermark_service(name)
    if service:
        out.append(_finding(M.OVERLAY, "meta.watermark_service",
                            f"Watermarking service named: {service}", field, M.LOW, 0.5,
                            heuristic=True, detector=detector))
    gen = T.ai_generator(value) if group.lower() not in ("exif",) else None
    if gen and short in ("description", "imagedescription", "comment", "usercomment",
                         "caption/abstract", "dc:description", "title", "subject", "keywords"):
        out.append(_finding(M.PROVENANCE, "ai.generator", f"AI generator named: {gen}",
                            field, M.MEDIUM, 0.6, heuristic=True, detector=detector))
    for what, token in T.unique_strings(value):
        sev = M.MEDIUM if what == "e-mail address" else M.LOW
        out.append(_finding(M.TRACKING, "meta.unique_string", f"Unique string ({what})",
                            field, sev, 0.5, heuristic=True, detector=detector,
                            evidence=f"{name}: {token}"))
        if len(out) >= 4:
            break
    return out


def classify(fields, report: M.FileReport, detector: str = "metadata") -> None:
    """Add the findings of every field in *fields* to *report*."""
    seen = set()
    for field in fields:
        for finding in classify_one(field, detector):
            key = finding.key()
            if key in seen:
                continue
            seen.add(key)
            report.add(finding)
