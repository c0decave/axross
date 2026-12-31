# Watermark Spy

Watermark Spy looks for what a file carries about where it came from and
who received it: visible watermarks, tracking fingerprints, provenance and
AI marks, and signs of hidden data. It reports what it finds, where and how
sure it is, and on request writes a **cleaned copy** without the
identifying *metadata*. It never changes the original, and it never tries
to remove a visible or embedded watermark or to defeat a technical
protection.

* Pane: right-click ▸ More ▸ Metadata ▸ **Watermark Spy…** (one file, a
  selection, or a folder); menu bar: **Tools ▸ Watermark Spy…**.
* Headless / MCP: `scan_watermarks` (internal name `watermark_scan`; read-only,
  group `metadata`, never online, at most 5000 findings a call).
* Scripts: `axross.watermark_scan(path)` (a report; a folder gives a list)
  and `axross.watermark_clean(path, remove_provenance=False)` (the cleaned
  copy without a dialog, the same safety as the window) - see
  [SCRIPTING.md](SCRIPTING.md).
* Code: `core/watermark/` (no Qt), `ui/watermark_spy.py`.

## What it detects

Every finding has a **category**, a **kind** (a stable id such as
`pdf.watermark_annotation`), a **severity** (`info`, `low`, `medium`,
`high`: how much it can tell about the file's origin or recipient), a
**confidence** (0-1), a **location** (page, byte offset, part, box,
time) and an **evidence** excerpt (cut at 200 characters, control and
bidirectional characters removed). Findings of a heuristic are marked
*heuristic*.

### 1. Visible overlays

| Format | Detector | Limits / false positives |
|---|---|---|
| PDF | `/Annot /Subtype /Watermark` annotations, per page | exact; a watermark drawn as plain page content is not an annotation |
| PDF | optional content groups (layers) whose name says watermark (en, de, es, fr, it, nl, pt) | exact on the name; a layer can be named anything |
| PDF | Acrobat's watermark / background / header-footer artifacts (`/PieceInfo /ADBE_CompoundType /Private /Watermark`) | exact when the producer marks them |
| PDF | the same form XObject or image drawn on (almost) every page, more so with transparency or rotation | heuristic: a letterhead logo or a page frame matches too |
| PDF | the same text drawn on (almost) every page, turned against the page's own text or semi-transparent | heuristic: high only when turned **and** transparent, medium when large and diagonal (*Watermark-like text*) or large and transparent but upright (*Large semi-transparent text*: a faded heading is as likely); a diagonal direction is always "rotated", however much of the page's text runs in it (a watermark over a scan, a single page, a tiled watermark); only a square direction (0 / 90 / 180 / 270°) can be the page's upright one, so text that runs like the rest of its page (a landscape page drawn turned) is not "rotated"; ordinary running headers and footers make **one** info finding with the decoded lines and a page count |
| Office | Word / LibreOffice watermark shapes (`PowerPlusWaterMarkObject`, `WordPictureWatermark`) in headers; Excel header pictures | exact on the names the programs write |
| Images | a semi-transparent layer (an alpha channel that is mostly partly transparent) | heuristic |
| Images | a repeated (tiled) pattern - with numpy only | heuristic, low confidence: fabrics and tiles match; a period along one direction only (lines of text, ruled paper) is info at most 0.35 |
| All | names of watermarking services in the metadata (Digimarc, IMATAG, Steg.AI, SynthID, Truepic …) | a name says the service was involved, not that a mark is present |

### 2. Tracking fingerprints

* **Document and instance IDs**: XMP `xmpMM:DocumentID`, `InstanceID`,
  `OriginalDocumentID`, `DerivedFrom`; the PDF trailer `/ID`; Word's
  `w14:docId` / `w15:docId`; MKV `SegmentUID`; MP4 store IDs (`apID`,
  `ownr`, `cnID`, `purd`, …); ID3 `UFID`, `PRIV` (public database IDs
  such as MusicBrainz's, the same in every copy, are info) and `TXXX`
  (classified like a custom property: `CustomerID` is a recipient hint;
  MusicBrainz / ReplayGain keys are info).
* **People and organisations**: author, last modified by, company,
  manager, template paths (`C:\Users\<name>\…`; a stock `Normal.dotm`
  is info), camera owner (a person) and body serial number, EXIF
  `ImageUniqueID`, IPTC by-line. The program that made a file - PDF
  `/Creator`, ID3 `TENC`, encoder strings - is *software* (info), not a
  person; without a program-like word it is a low, heuristic name.
  Publisher / label tags and producer keys (`PTEX.Fullbanner`,
  `SourceModified`, `ContentTypeId`, sensitivity-label flags) are info; a
  sensitivity label's tenant ID names the organisation.
* **Reviewers and accounts** (Office): the authors and initials on
  tracked changes and comments (`w:author`, `w:initials`), `word/people.xml`
  with the reviewers' accounts and directory IDs, Excel / PowerPoint
  comment authors and persons, ODF annotation and change creators and
  their initials, SharePoint columns in `customXml` (who it was shared
  with), Excel's `absPath` (the folder it was saved in, often
  `C:\Users\<name>\…`) and `fileSharing userName`, Word's editing
  permissions (`w:permStart w:ed`, a user name; reported, kept), the users
  of a shared workbook (`xl/revisions/userNames.xml`, revision headers'
  `userName`). Parts are
  found by their content type in `[Content_Types].xml` as well as by name
  (openpyxl writes `xl/comments/comment1.xml`); Excel's `tc={…}`
  placeholder author is an ID, not a name. Deleted
  text that tracked changes keep and the comments themselves are listed
  too (content: they stay in a cleaned copy).
* **External targets** (Office): every `TargetMode="External"`
  relationship of every `.rels` part that is a file path (`file:`, drive
  letter, UNC, absolute or relative) or a non-hyperlink web address -
  Word's attached template (`word/_rels/settings.xml.rels`, written for
  every document based on a template other than Normal), Excel's linked
  workbooks, linked pictures and objects. High when it names a user's own
  folder (`C:\Users\<name>\…`, `/home/<name>`, OneDrive's
  `/personal/<name>`), medium for another absolute or UNC path. Hyperlinks
  to web addresses are content and not listed.
* **Printer settings** (Office): `*/printerSettings/*.bin` (found by name
  or content type; the printer named at the start of a Windows DEVMODE is
  shown) and OpenDocument's `PrinterName` / `PrinterSetup` in
  `settings.xml`: *Printer settings (binary, may name a printer /
  computer)*, medium when a printer name is read.
* **Embedded pictures** (Office): EXIF / XMP of every picture - found by
  name, by content type (`image/*`, also by extension) or by its first
  bytes, wherever it sits in the package - and of the thumbnail (owner,
  serial numbers, GPS; one finding per picture) and their C2PA manifests
  (author, signer). Everything that is not read - OLE objects and
  workbooks under `embeddings/`, ActiveX, SVG / EMF / WMF pictures,
  OpenDocument `Object N` sub-documents, and any other part that is
  neither XML nor a picture (fonts, `vbaProject.bin`, unknown binaries,
  OpenDocument macros) - makes one low finding *Embedded objects and parts
  not examined*, so the result is never "nothing identifying" while they
  are in the file.
* **PDF annotations and forms**: the author (`/T`) of notes and other
  markup annotations (one finding for the file with the names and their
  pages); filled-in form field values (content).
* **Position in a video**: QuickTime `©xyz` and the ISO 6709 location key
  of phone videos (GPS).
* **Custom properties**: Office custom properties, non-standard keys of
  the PDF Info dictionary, ODF user-defined fields - per-recipient
  distribution systems put their IDs there. Names that say recipient,
  user, licence, email, serial, tracking or ID are rated higher.
* **Revision IDs**: Word's `rsid` values (each editing session's random
  number, shared between copies of the same session).
* **Embedded unique strings**: GUIDs, e-mail addresses and long hex
  tokens in metadata values.
* **Hidden text**: PDF text drawn invisible (render mode 3), white, tiny
  (< 1 pt) or outside the page; Word hidden (`w:vanish`), white or 1 pt
  text; ODF hidden text and paragraphs; hidden Excel sheets, hidden slides.
  White text counts only where the ground under it is light: in PDFs the
  topmost area painted under it decides - a fill (near-white tints such as
  0.97 gray count as light, a later white box covers what was below; an
  even-odd frame leaves its middle empty), a picture or a shading (only
  inside its clip) - and stroked text (render mode 1) by its stroke colour;
  in Word a shaded cell, paragraph or run, a highlight or a
  page colour. A spot colour (`/Separation`, `DeviceN`) is never read as
  white - its `1` is the full tint. One finding per file with the pages,
  low. Table styles and gradients the scan does not resolve can still
  leave a false positive (it does not render pages).
* **Invisible Unicode**: zero-width characters (U+200B-U+200D, U+2060,
  U+FEFF inside text), Unicode tag characters (U+E0000-U+E007F), variation
  selectors after letters, and other format characters - the usual
  carriers of per-recipient text fingerprints. Rated by context: ZWJ /
  ZWNJ between letters of a script that needs them (Arabic, Persian,
  Syriac, the Indic scripts, Sinhala, Thai … Khmer, Mongolian), ZWJ inside
  an emoji sequence, ZWSP between words of Thai, Lao, Tibetan, Myanmar and
  Khmer (Chinese and Japanese are written without it, so it counts there),
  and tag characters of a subdivision flag are not counted. Runs of
  several invisible characters or several kinds mixed look like encoded
  bits (high, not heuristic); 32 or more single ones spread through the
  text (one every few words: presence coding) are high and heuristic;
  fewer scattered ones are a heuristic finding of lower confidence.
* **Spacing patterns** (heuristic): several kinds of space characters
  mixed in one text (U+0020 with U+2000-U+200A, U+202F, U+205F, U+3000,
  U+00A0; French no-break spaces before `! ? ; :`, inside guillemets and
  between thousands are spelling and not counted), trailing spaces and
  tabs at line ends (SNOW-style; not on text extracted from a PDF, whose
  extraction adds blanks), and in PDFs
  inter-word / inter-character adjustments (`TJ` offsets, `Tc`, `Tw`) that
  take exactly two close values many times - a way to encode bits in
  spacing. Justified text and kerning produce varied adjustments; only a
  two-valued, frequent pattern is reported, with low to medium confidence.
* **Printer tracking dots** (machine identification code, heuristic):
  in a scan or photo of a printed page, many isolated small yellow dots
  on a light background whose row and column positions repeat with a
  fixed period. Needs a resolution of about 300 dpi or more; a JPEG's
  colour subsampling and yellow paper or ink produce false positives and
  negatives. The code is not decoded.

### 3. Provenance and AI marks

* **C2PA Content Credentials**: the manifest store (a JUMBF box labelled
  `c2pa`) in JPEG (APP11), PNG (`caBX`), WebP (`C2PA` chunk), HEIC / AVIF
  / MP4 / MOV (`uuid` box), TIFF (tag 52545) and PDF (an embedded file
  related as `C2PA_Manifest` or of type `application/c2pa`). Reported:
  the claim generator, title, actions with their `digitalSourceType`,
  CreativeWork authors, identity assertions, ingredients count, the
  signer's certificate (subject, issuer, validity) - all **read, not
  validated**. An XMP `dcterms:provenance` reference to a remote manifest
  is reported too (and never fetched).
* **IPTC / XMP DigitalSourceType**: `trainedAlgorithmicMedia`,
  `compositeWithTrainedAlgorithmicMedia`, `algorithmicMedia`,
  `compositeSynthetic`, … in XMP, IPTC or a C2PA action.
* **AI generator metadata**: PNG `parameters` (Automatic1111 / Forge),
  `prompt` / `workflow` (ComfyUI), `Dream` / `sd-metadata` (InvokeAI),
  NovelAI's `Comment`, and the names of generators (Midjourney, DALL·E,
  Stable Diffusion, Firefly, Imagen, Flux, …) in `Software`, `Creator
  Tool`, description and comment fields.

### 4. Steganography in media (all heuristic)

Every result says *heuristic*, gives a confidence and the caveat that
noise, editing and compression produce false positives and that a
careful embedding produces false negatives. Nothing is extracted.

* **Images, LSB chi-square** (Westfeld & Pfitzmann): pairs of values that
  differ in the lowest bit become equally frequent when that bit carries
  a message. Run per channel over the whole image (Pillow's histogram);
  reported from a p-value of 0.95 on, and only when the pairs (2k, 2k+1)
  are clearly more alike than the shifted pairs (2k+1, 2k+2) - a smooth
  histogram has alike neighbours anyway, so without that control every
  photo "passed". It therefore mostly speaks for pictures with a spiky
  histogram; RS analysis is the main detector.
* **Images, RS analysis** (Fridrich, Goljan & Du): estimates the share of
  pixels whose lowest bit was overwritten, over a sample of at most
  512 × 512 pixels per channel; reported from an estimate of 0.12 on.
* Both only for lossless pictures (PNG, TIFF, lossless WebP, 8 bits per
  channel). JPEG and lossy WebP are skipped with a note: their pixel LSBs
  say nothing, and DCT-domain tools (JSteg, F5, OutGuess) are not
  analysed. HEIC is not decoded.
* **Appended data**: bytes after the end of a JPEG, PNG, PDF, MP4, Ogg,
  FLAC or Matroska structure; non-empty `free` / `skip` boxes.
* **Audio**: for 16-bit PCM WAV, and 16-bit FLAC decoded by ffmpeg when
  installed (not in the paranoid security mode; first channel, at most
  about 60 s): the LSB chi-square over the sample values (with the same
  shifted-pairs control), *digital silence* whose samples hold only 0 / 1
  (or -1 / 0) about half and half - what LSB replacement leaves in a
  silent passage, unlike dither, which has both signs - and an
  echo-hiding check (with numpy: the cepstrum of short frames peaks
  sharply at the same delay, 0.5-4 ms, in most of them; a room or an
  effect can do the same). Ordinary loud recordings with LSB embedding
  are usually missed: their histograms are smooth. Lossy formats (MP3, AAC,
  Opus, Vorbis) are not analysed for hidden data - their decoded samples'
  low bits say nothing - only for tags and appended data.
* Video is analysed for metadata, C2PA and appended data only.

## How a scan runs

* **Hostile input.** Every file is parsed in a separate child process
  (as the PDF and image workers): bounded by 60 s of wall time (the
  parent kills the child, and with it any ffmpeg it started - its own
  process group on POSIX, PR_SET_PDEATHSIG on Linux), a CPU budget and,
  on Linux, a data memory limit (RLIMIT_DATA, 1.5 GiB; macOS does not
  enforce it, Windows has none - see the size limits). A hang or a crash
  ends only that child and the report says so.
* **Each detector on its own** (`core.watermark.limits.isolate`): every
  detector (metadata, container, C2PA, each pixel check, PDF content,
  PDF text, Office parts, …) gets its own soft budget of 20 s, never
  past the scan's 45 s, and a timer behind it (SIGALRM on POSIX) that
  stops a loop which never checks its budget. A detector that fails or
  runs out of time is listed (`incomplete`, and a line in *Not
  analysed*); the others still run and their findings are reported, so
  a tiny hostile file never ends in the 60 s kill with nothing found.
* **Finding limit.** At most 500 findings a file and 100 of one kind;
  when full, a less severe finding makes room, so a high one is never
  dropped for low ones (per-page detectors report one finding for the
  file with a page list). A file that hit a limit is marked incomplete;
  a kind at its own limit is listed in `capped` (`stopped` stays false
  unless time, a read limit or the 500 stopped the scan), so a cleaned
  copy's rescan still confirms the removal of every other kind.
  The parsers themselves are linear: tag walks instead of backtracking
  regexes, a visited set on the PDF name tree, children indexed once in
  MP4 `ilst`, depth limits for Matroska segments, box lengths checked
  (a `uuid` box too short for its UUID is skipped).
* **Size limits** go by the sniffed content, not by the name (a PDF
  named `.mp4` is still read whole by pypdf): pictures (but HEIC /
  AVIF), PDFs and Office files are read whole up to 256 MiB
  (`worker.SCAN_LIMIT`: a scanned PDF or a 600 dpi TIFF is larger than the
  32 MiB open-size default, and the child is bounded on its own) or the
  open-size limit (Settings ▸ Files) when that is higher, never above
  512 MiB (`WHOLE_READ_CAP`); audio and video are read box by box at any size
  (the last 1 MiB for appended data). Pixel checks decode at most 40
  megapixels (`images.MAX_ANALYSE_PIXELS`), with Pillow's plugin for the
  sniffed format only. WAV: only the first channel is read, in pieces.
  A PDF content stream over 16 MiB is not interpreted. ZIP containers:
  at most 20 000 entries, 64 MiB per XML part read, compression ratio
  checked before reading (decompression bombs).
* **XML** is parsed with defusedxml when installed, else the standard
  parser behind a refusal of every DTD (no entity expansion, no external
  entities; also in a UTF-16 part, which a byte search alone misses) -
  `core.metadata_formats.parse_xml` / `has_dtd`.
* **The parent trusts the child's report only as far as it checks it**:
  a few MiB at most, every field of the expected type and range (page
  and offset 0 … 2⁶³-1, finite numbers, a known kind), online results
  never taken from a child.
* **No code** from a document is ever run (no macros, no JavaScript, no
  fonts rendered, no external tools except ffmpeg for FLAC samples -
  with `-f flac`, `-format_whitelist flac`, `-protocol_whitelist
  file,pipe`).
* **Local files** are opened by the child once and checked to be the file
  the parent chose (device and inode): on Linux the detectors then read
  `/proc/self/fd/N`, the same open file whatever is renamed or linked in
  its place; elsewhere the identity is checked again when the scan or the
  clean is done. A file replaced in between is refused, not followed.
* **File type** by content, the same rule for the scan and the cleaner
  (the first KiB: an MP3 after padding, raw ADTS AAC); a chosen file
  without a known extension is sniffed (a folder walk takes known
  extensions only).
* **Remote files** (any backend) are copied into a private temp folder
  (0700, the file 0600) up to the scan limit, scanned, and removed.
  The folders are named `axross-watermark-<pid>-…`: a later start
  removes those of a process that is gone (after a crash or a kill).
* **GUI**: scans run on a background job with progress and Cancel; the
  window stays responsive (no-freeze rule, GUI watchdog). Cancel kills
  the child.
* **GUI text**: everything a file can say - names, paths, evidence,
  errors - is shown as plain text (tooltips escaped, the status line and
  the questions in plain-text format): Qt never lays out markup a file
  chose (an `<img src=…>` would make it open that path on the GUI thread).
* **Hover badge**: with the info card on, a local file of a supported type
  gets a "Provenance" row when a *cheap* check (the first 256 KiB and the
  last 64 KiB, byte searches only, off the GUI thread) sees C2PA, an AI
  DigitalSourceType, AI generator parameters or a PDF watermark
  annotation. Cloud placeholders (OneDrive / Dropbox recall attributes,
  macOS dataless files) and files on network, FUSE or phone mounts are
  not read for it. It can be switched off in the Watermark Spy window.

## Online checks (opt-in, per file)

Nothing is sent anywhere by a scan. The one online check is **C2PA
certificate trust**: for a file whose manifest carries a signer
certificate, the button *Check certificate online…* asks first, naming
the exact host (`verify.contentauthenticity.org`) and what is fetched (the public
trust anchor list and allow-list of the C2PA interim trust list; nothing
from the file is sent). Only after **Yes** for that file are the two
lists fetched (https only, through the default proxy, at most 4 MiB, no
redirects, 60 s in all; the proxy is the one Settings ▸ Network & Proxy
chooses for that host - a bypass or PAC rule for another host does not
apply - and a proxy that cannot be used means no connection). Then,
offline:

* the verdict is the **active manifest's** - the last one of the store,
  the one that describes this file. An edited file carries its original's
  manifest as an ingredient; ingredient signers are listed below the
  verdict as such and never make it "trusted";
* the signer's chain is validated against the anchors: each certificate
  signed by the next, every issuer a CA (basic constraints, key usage,
  path length), the signer no CA and with a claim-signing extended key
  usage (emailProtection, documentSigning, C2PA claimSigning - not time
  stamping or OCSP signing) - or the signer's certificate is on the
  allow-list; a certificate of the chain that is not valid now (signer or
  issuer alike) makes it not trusted, with that reason (the time stamp
  that could show it was valid when signed is not checked);
* the claim's COSE signature (ES256/384/512, PS256/384/512, Ed25519) is
  verified with the signer's key over the claim as the file carries it.

The result says which of these held for the active manifest: *signer on
the C2PA trust list and its signature valid* (the only case with
`"trusted": true`), or - when the manifest carried no checkable
signature - *signer name only, not verified* (`"trusted": false`,
`"signer_listed": true`: a certificate is public and can be copied), or
*NOT on the trust list, or its signature invalid*, or that the active
manifest carries no signer certificate. Cancel ends the check at once
(the downloads run on their own thread) and nothing is recorded. It never says the file is
genuine: the hash bindings (whether the manifest belongs to this file's
content), revocation and the time stamp are not checked, and the result
says so. It is added to that file's report with the host and time
(window, status line and both exports). There is no setting that makes
it automatic, and neither the MCP tool nor the scripting API has an
online mode.

## The cleaned copy

*Make a cleaned copy…* is offered per file and asks first, naming the
copy. The copy is written next to the original as
`name.clean.ext` (`name.clean (1).ext` if taken, never overwriting) through
the backend's normal write path; the original is not opened for writing
(locally its SHA-256 is compared before and after, and the result says
so).

What is removed - identifying **metadata** only:

| Format | Removed | Kept |
|---|---|---|
| Images (JPEG, PNG, WebP, TIFF) | EXIF (but orientation), XMP, IPTC, comments, text chunks, private chunks, data after the end; the C2PA manifest only when asked | pixels (copied, not re-encoded), ICC profile, orientation; C2PA Content Credentials by default |
| PDF | Info dictionary, XMP everywhere, PieceInfo, earlier revisions, unused objects; the trailer `/ID` is replaced by a random one; the author (`/T`) of every markup annotation; C2PA manifest attachments (entry and data) only when asked | page content, annotations themselves and their text (also watermark annotations), filled-in form values, layers, other attachments; C2PA attachments by default |
| Office | core / app / custom properties, ODF meta; Word `rsid` values, the `rsids` list and `w14/w15:docId` in every `word/**.xml` part, matched by namespace (any prefix) and only inside tags (not inside CDATA or XML comments; UTF-16 parts are rewritten in UTF-16); reviewer and comment author names and initials (replaced by `Author` / `A`, as Word's own *remove personal information* does), account IDs, Word's `presenceInfo` (account and directory ID), Excel / PowerPoint comment authors and persons (parts found by content type), Excel's `absPath` (dropped) and `fileSharing userName`, ODF annotation and change creators and their initials, shared-workbook users (`userNames.xml`, revision headers); SharePoint columns in `customXml` (emptied); EXIF / XMP of embedded pictures wherever they sit and of the thumbnail (pixels copied); Word's attached-template path (the relationship and `w:attachedTemplate` dropped: Word opens the document without it, on its Normal template); printer settings parts (with their relationship, content-type entry and `pageSetup r:id`; kept when something else still refers to them) and ODF `PrinterName` / `PrinterSetup` (emptied); zip comments and extra fields; ZIP entry times (all 1980-01-01) | all content: text, **deleted text of tracked changes** (accept all changes in Word / LibreOffice to remove it - that rewrites the document, which is the author's call), the comments' text, hidden text, zero-width characters, watermark shapes; other `customXml` parts (they can feed content controls); comment and change dates; Word editing permissions (`w:ed`); Excel note texts (they often start with the author's name); Excel's `tc={…}` placeholder authors; embedded objects and other unread parts (OLE, embedded workbooks, SVG / EMF / WMF, ODF sub-documents, fonts, macros: passed through unread and listed as *not examined*); links to external files (Excel's linked workbooks, linked pictures, hyperlinks to files: removing them breaks the link; reported, high when the path names a user's folder); C2PA manifests of embedded pictures by default (removed with the provenance box); IDs under a namespace Word does not use |
| Audio / video (ffmpeg) | tags, chapters, data streams; cover art of audio files; the C2PA box only when asked | streams (copied, not re-encoded); in MP4 / MOV / M4A the top-level C2PA `uuid` box by default (carried over after the remux, at the end of the file) |

Not removed on purpose: visible watermarks, hidden or invisible text,
deleted text of tracked changes, comments, form values, zero-width
characters, spacing patterns, printer dots, steganographic payloads -
they are content, and changing content is outside what this
tool does. HEIC, MKV/WebM with attachments and anything ffmpeg cannot
remux are refused with the reason.

**C2PA Content Credentials are kept by default** (user decision of
2026-12-13). The copy question has an opt-in box *Also remove
provenance (C2PA)* with the trade-off: the credentials can prove where
a picture, video or PDF comes from, and removing them removes that
proof; keeping them can identify the creator or the device. Once
anything else is removed, a validator **will** report kept credentials
as no longer matching the file (their hash binding covers the bytes that
were removed). The box and the C2PA line of the result appear only for a
file that has C2PA; the result, the window and both exports then say
which choice was made (`provenance`: `kept` / `removed`; `none` without
C2PA) and, when kept, that the kept credentials no longer validate.

The copy is made in a private temp folder: the cleaners (and ffmpeg)
write a fresh name there, which is linked to the copy's name only when
complete; it is then written next to the original through the backend's
normal write path, without setuid / setgid / sticky bits. Cleaning runs
in its own child with up to 10 minutes (a long video's remux; ffmpeg
gets 30 s less), killed with ffmpeg on Cancel.

After writing, the copy is **scanned again** with the same detectors; the
result opens with one line - *the rescan of the copy found nothing
identifying* only when it finished and nothing but info findings is left,
otherwise how many identifying findings the copy still holds - then lists,
per finding of the original (`title: evidence`, the first 30 and "and N
more"), whether it was *removed*, *remains* in the copy, is *new* in it,
or is *not confirmed*. The copy's own random PDF `/ID` is listed as new
with "replaced by a random value" (info: it identifies nothing and is not
counted); the count names the list(s) it comes from: "removed" is said only when
that rescan finished every detector the original's scan ran (no time
stop, no failed detector, no finding cap). Metadata findings match by
kind and place first (12 rsids, then 2: it remains). The original is
confirmed unchanged by its SHA-256 locally; for a remote file by the
server's own checksum before and after where the backend has one,
otherwise the result says only "size and date unchanged".

## Export

JSON (`{"tool": "watermark-spy", "version": 1, "files": [...]}` with every
finding's fields) and Markdown (one section per file, findings grouped by
category, a table each; Markdown and HTML special characters escaped).
Exports never contain the file contents beyond the evidence excerpts
(the certificate chains and claim bytes the online check uses are left
out). In the window the result of a cleaned copy stays on a *Cleaned
copy* row under its file.

## Why no new dependency

Everything is read with what axross already has: the standard library,
Pillow (base install), cryptography (base: certificates), pypdf (the
`metadata` extra; without it PDFs get a byte search only), defusedxml
when installed, numpy when installed (the `media` extra: the tiled-pattern
and echo checks; skipped with a note without it), ffmpeg when installed.
For C2PA the official `c2pa-python` bindings were weighed against a small
own reader: the bindings are a large native (Rust) library with their
own network stack for remote manifests and OCSP, which would have to pass
the supply-chain gate and grow the bundles, for what is here *detection*
of a few boxes. The own JUMBF / CBOR reader (`core/watermark/c2pa.py`,
bounded depth / count / size, checked with damaged and hostile input in
the tests; any shape it does not expect is a "damaged store", never an
exception that stops the other detectors) reads the claim, the
assertions and the signer chain. Chain validation and the claim's
signature are part of the explicit online check (cryptography, already
a base dependency). If full validation (hash bindings, time stamps,
OCSP) is wanted later, `c2pa-python` can become an optional extra behind
the gate.

## Privacy

* Offline by default; no telemetry; the online check is per file, after a
  question that names the host.
* Temp copies are private and removed after the scan (also on cancel);
  what a crash or a kill left is removed at the next start.
* Reports stay in memory until exported; the evidence excerpts can
  contain personal data (names, e-mail addresses) - the export dialog
  says so.

## Tests

`tests/test_watermark_*.py` and `tests/test_mcp_watermark_scan.py` build
their fixtures in the test (`tests/watermark_testkit.py`) (PDFs with
watermark annotations, layers, hidden and repeated text and IDs; images
with XMP, IPTC, C2PA-like JUMBF boxes and LSB payloads; Office files with
custom properties, rsids, hidden text and zero-width characters; MP3 /
FLAC / Ogg / MP4 / Matroska tags), compare golden reports, round-trip the
cleaned copy (no identifiers left, the original byte for byte unchanged)
and drive the window (no freeze, Cancel, the consent question, markup in
file names and evidence shown verbatim). `tests/test_watermark_review1.py`
turns every High and Medium finding of the first security review into a
regression test (cyclic PDFs, quadratic regexes, hostile C2PA, forged
chains, a fake ffmpeg for the remux and Cancel);
`tests/test_watermark_recheck.py` covers the re-check (external targets,
shared-workbook users, printer settings, pictures outside `*/media/`,
unread parts, upright transparent text, the per-kind limit);
`tests/test_watermark_scripting.py` covers `axross.watermark_scan` /
`watermark_clean`. They run offline; the one test against the real trust
list is marked `network`, and the real-ffmpeg test is skipped without
ffmpeg.
