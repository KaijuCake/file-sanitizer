"""Scan and sanitize PDF documents.

Scanning counts risky PDF keywords straight from the bytes (like Didier Stevens' pdfid,
including names hidden with #xx hex escapes), then inspects the parsed document with pypdf.

Cleaning rebuilds the document page by page into a new file. The document catalog is not
copied, which drops OpenAction, document JavaScript, embedded files, XFA forms and metadata;
page and annotation actions that run code, launch programs or submit data are removed.
"""

from __future__ import annotations

import re
from collections import Counter
from io import BytesIO

from .injection import find_injection
from .report import FileReport, Severity
from .textfiles import report_unicode
from .unicode_clean import clean_unicode

try:
    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import ArrayObject, NameObject

    PYPDF_AVAILABLE = True
except ImportError:  # pragma: no cover
    PYPDF_AVAILABLE = False

KEYWORDS = {
    "/JavaScript": (Severity.HIGH, "JavaScript"),
    "/JS": (Severity.HIGH, "JavaScript action code"),
    "/Launch": (Severity.HIGH, "launch-program action"),
    "/OpenAction": (Severity.MEDIUM, "action that runs on open"),
    "/AA": (Severity.MEDIUM, "automatic actions"),
    "/EmbeddedFile": (Severity.MEDIUM, "an embedded file stream"),
    "/EmbeddedFiles": (Severity.MEDIUM, "a list of embedded files"),
    "/RichMedia": (Severity.MEDIUM, "Flash/rich media"),
    "/XFA": (Severity.MEDIUM, "XFA form (can hold scripts)"),
    "/SubmitForm": (Severity.MEDIUM, "form that submits data"),
    "/ImportData": (Severity.MEDIUM, "data import action"),
    "/GoToR": (Severity.LOW, "link to another file"),
    "/GoToE": (Severity.MEDIUM, "link into an embedded file"),
    "/JBIG2Decode": (Severity.LOW, "JBIG2 image (past exploit vector)"),
    "/AcroForm": (Severity.INFO, "interactive form"),
    "/URI": (Severity.INFO, "web links"),
    "/ObjStm": (Severity.INFO, "object streams (can hide objects from simple scanners)"),
    "/Encrypt": (Severity.INFO, "encryption"),
}
DANGEROUS_ACTIONS = {"/JavaScript", "/Launch", "/SubmitForm", "/ImportData", "/GoToR", "/GoToE", "/Rendition",
                     "/Sound", "/Movie", "/ResetForm", "/Hide", "/SetOCGState", "/RichMediaExecute"}
DROP_ANNOTS = {"/FileAttachment", "/RichMedia", "/Screen", "/Movie", "/Sound", "/3D"}
_NAME = re.compile(rb"/[A-Za-z0-9#]+")


def keyword_counts(data: bytes) -> tuple[Counter[str], bool]:
    counts: Counter[str] = Counter()
    obfuscated = False
    for m in _NAME.finditer(data):
        raw = m.group(0)
        name = raw
        if b"#" in raw:
            try:
                name = re.sub(rb"#([0-9A-Fa-f]{2})", lambda h: bytes([int(h.group(1), 16)]), raw)
            except ValueError:
                continue
        key = name.decode("latin-1")
        if key in KEYWORDS:
            counts[key] += 1
            if name != raw:
                obfuscated = True
    return counts, obfuscated


def scan(data: bytes, rep: FileReport) -> None:
    counts, obfuscated = keyword_counts(data)
    for key, count in counts.items():
        sev, label = KEYWORDS[key]
        rep.add(sev, "pdf-" + key.strip("/").lower(), f"PDF contains {label}", count=count)
    if obfuscated:
        rep.add(Severity.HIGH, "pdf-obfuscation", "PDF names are hex-escaped to hide them from scanners")
    eof = data.rfind(b"%%EOF")
    if eof != -1 and data[eof + 5:].strip(b"\r\n \t\x00"):
        rep.add(Severity.MEDIUM, "appended-payload", "Data after the final %%EOF marker",
                size=len(data) - eof - 5)
    if b" 3 Tr" in data or b"\n3 Tr" in data:
        rep.add(Severity.INFO, "invisible-text", "Invisible text layer (normal for scanned+OCR'd PDFs, but can hide "
                "text aimed at AI tools)")
    if not PYPDF_AVAILABLE:
        rep.add(Severity.INFO, "unsupported", "Install 'pypdf' for deeper PDF inspection and cleaning")
        return
    try:
        reader = PdfReader(BytesIO(data), strict=False)
        if reader.is_encrypted and not reader.decrypt(""):
            rep.add(Severity.MEDIUM, "encrypted", "PDF is password protected; contents can't be checked")
            return
        meta = reader.metadata
        if meta:
            fields = [k.strip("/") for k in meta.keys() if meta.get(k)]
            if fields:
                rep.add(Severity.LOW, "metadata", "Document information (author, software, dates)", fields=fields)
        if reader.xmp_metadata is not None:
            rep.add(Severity.LOW, "metadata", "XMP metadata stream")
        text = []
        for page in reader.pages[:100]:
            try:
                text.append(page.extract_text() or "")
            except Exception:  # noqa: BLE001 - extraction is best effort
                break
        joined = "\n".join(text)
        res = clean_unicode(joined)
        report_unicode(res, rep, "the text layer")
        hits = find_injection(res.cleaned)
        if hits:
            rep.add(Severity.MEDIUM, "prompt-injection", "Text that looks like instructions aimed at an AI model "
                    "(reported, not removed)", excerpts=hits)
    except Exception as e:  # noqa: BLE001 - malformed PDFs are common
        rep.add(Severity.MEDIUM, "malformed", f"PDF could not be parsed: {e}")


def clean(data: bytes, rep: FileReport) -> bytes:
    if not PYPDF_AVAILABLE:
        raise ValueError("pypdf is required to clean PDFs")
    reader = PdfReader(BytesIO(data), strict=False)
    if reader.is_encrypted and not reader.decrypt(""):
        raise ValueError("PDF is password protected")
    writer = PdfWriter()
    dropped_annots = stripped_actions = 0
    for page in reader.pages:
        writer.add_page(page)
    for page in writer.pages:
        if "/AA" in page:
            del page[NameObject("/AA")]
            stripped_actions += 1
        annots = page.get("/Annots")
        if not annots:
            continue
        kept = ArrayObject()
        for ref in annots.get_object():
            annot = ref.get_object()
            if annot.get("/Subtype") in DROP_ANNOTS:
                dropped_annots += 1
                continue
            action = annot.get("/A")
            if action is not None and action.get_object().get("/S") in DANGEROUS_ACTIONS:
                del annot[NameObject("/A")]
                stripped_actions += 1
            if "/AA" in annot:
                del annot[NameObject("/AA")]
                stripped_actions += 1
            kept.append(ref)
        page[NameObject("/Annots")] = kept
    writer.metadata = None
    out = BytesIO()
    writer.write(out)
    if dropped_annots or stripped_actions:
        rep.add(Severity.INFO, "rebuilt", "Removed risky annotations and actions",
                annotations=dropped_annots, actions=stripped_actions)
    return out.getvalue()
