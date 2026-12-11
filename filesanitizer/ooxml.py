"""Scan and sanitize Office Open XML documents (DOCX, XLSX, PPTX and macro-enabled variants).

Cleaning rebuilds the ZIP container: macros (vbaProject.bin), ActiveX controls, OLE objects,
external relationships (remote templates, remote images, linked frames) and DDE fields are
removed, document properties are reset, hidden Word text is removed and revision IDs that
can link copies together are stripped. Hyperlinks are kept and reported.
"""

from __future__ import annotations

import posixpath
import re
import zipfile
from io import BytesIO

from lxml import etree

from .injection import find_injection
from .report import FileReport, Severity
from .textfiles import report_unicode
from .unicode_clean import UnicodeResult, clean_unicode

MAX_TOTAL_UNCOMPRESSED = 512 * 1024 * 1024
MAX_RATIO = 200

NS_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
NS_R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
NS_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
NS_CT = "http://schemas.openxmlformats.org/package/2006/content-types"
HYPERLINK = NS_R + "/hyperlink"

MACRO_PARTS = re.compile(r"(^|/)(vbaProject\.bin|vbaData\.xml|vbaProjectSignature\.bin|"
                         r"vbaProjectSignatureAgile\.bin|vbaProjectSignatureV3\.bin)$", re.I)
ACTIVE_PARTS = re.compile(r"(^|/)(activeX/|embeddings/.*\.(bin|docm|xlsm|pptm|exe|dll|js|vbs|hta|lnk|ps1)$)", re.I)
MACRO_CT = {
    "application/vnd.ms-word.document.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
    "application/vnd.ms-word.template.macroEnabledTemplate.main+xml":
        "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
    "application/vnd.ms-excel.sheet.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
    "application/vnd.ms-excel.template.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml",
    "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
    "application/vnd.ms-powerpoint.slideshow.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml",
}
# Elements that only exist to point at a removed relationship: delete the element itself.
DANGLING_ELEMENTS = {"OLEObject", "control", "attachedTemplate", "subDoc", "oleObj", "altChunk", "frame"}
DDE = re.compile(r"\bDDE(?:AUTO)?\b", re.I)
RSID_ATTR = re.compile(r"^\{%s\}rsid" % re.escape(NS_W))
_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False,
                          remove_blank_text=False)

CORE_XML = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            b'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"'
            b' xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/"'
            b' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>')


def _rels_path_owner(rels_name: str) -> str:
    """'word/_rels/document.xml.rels' -> 'word/document.xml'; '_rels/.rels' -> ''."""
    d, f = posixpath.split(rels_name)
    base = posixpath.dirname(d)
    return posixpath.join(base, f[:-5]) if f != ".rels" else ""


def _check_zip(zf: zipfile.ZipFile, rep: FileReport) -> bool:
    total = 0
    for info in zf.infolist():
        total += info.file_size
        if info.compress_size and info.file_size / max(info.compress_size, 1) > MAX_RATIO and info.file_size > 10e6:
            rep.add(Severity.HIGH, "zip-bomb", "Archive member expands enormously (zip bomb)", member=info.filename)
            return False
        name = info.filename
        if name.startswith(("/", "\\")) or ".." in name.split("/") or ":" in name:
            rep.add(Severity.HIGH, "path-traversal", "Archive member with an unsafe path", member=name)
    if total > MAX_TOTAL_UNCOMPRESSED:
        rep.add(Severity.HIGH, "zip-bomb", "Archive expands to more than 512 MB", size=total)
        return False
    return True


def _scan_parts(zf: zipfile.ZipFile, rep: FileReport) -> dict:
    names = zf.namelist()
    state: dict = {"macros": [], "active": [], "external": [], "hyperlinks": 0, "dde": 0, "hidden": [],
                   "props": [], "custom_props": False, "rsid": False}
    for n in names:
        if MACRO_PARTS.search(n):
            state["macros"].append(n)
        elif ACTIVE_PARTS.search(n):
            state["active"].append(n)
    for n in names:
        if not n.endswith(".rels"):
            continue
        try:
            root = etree.fromstring(zf.read(n), _PARSER)
        except etree.XMLSyntaxError:
            rep.add(Severity.MEDIUM, "malformed", "Relationship part could not be parsed", part=n)
            continue
        for rel in root:
            if rel.get("TargetMode") == "External":
                if rel.get("Type") == HYPERLINK:
                    state["hyperlinks"] += 1
                else:
                    state["external"].append((n, rel.get("Type", "").rsplit("/", 1)[-1], rel.get("Target", "")))
    uni = UnicodeResult(cleaned="")
    visible_text: list[str] = []
    for n in names:
        if not n.endswith(".xml") or n.startswith("customXml/"):
            continue
        raw = zf.read(n)
        if n.startswith("docProps/"):
            if n.endswith("custom.xml"):
                state["custom_props"] = True
            elif n.endswith(("core.xml", "app.xml")):
                found = re.findall(rb"<(?:dc:creator|cp:lastModifiedBy|Company|Manager|Template|cp:keywords|"
                                   rb"dc:description|dc:title|dc:subject)>([^<]+)<", raw)
                if found:
                    state["props"].append(n)
            continue
        if b"rsid" in raw:
            state["rsid"] = True
        if DDE.search(raw.decode("utf-8", "ignore")) and (b"instrText" in raw or b"fldSimple" in raw or
                                                           b"ddeLink" in raw):
            state["dde"] += 1
        if n.startswith("word/") and b"vanish" in raw:
            try:
                root = etree.fromstring(raw, _PARSER)
                for run in root.iter(f"{{{NS_W}}}r"):
                    if run.find(f"{{{NS_W}}}rPr/{{{NS_W}}}vanish") is not None:
                        t = "".join(run.itertext()).strip()
                        if t:
                            state["hidden"].append(t)
            except etree.XMLSyntaxError:
                pass
        text = re.sub(r"<[^>]+>", " ", raw.decode("utf-8", "ignore"))
        r = clean_unicode(text)
        if r.changed:
            for k, v in r.zero_width.items():
                uni.zero_width[k] = uni.zero_width.get(k, 0) + v
            uni.bidi += r.bidi
            uni.tag_payloads += r.tag_payloads
            uni.vs_payloads += r.vs_payloads
            uni.homoglyph_words += r.homoglyph_words
        visible_text.append(r.cleaned)
    report_unicode(uni, rep)
    hits = find_injection(" ".join(" ".join(visible_text).split()))
    if hits:
        rep.add(Severity.MEDIUM, "prompt-injection", "Text that looks like instructions aimed at an AI model",
                excerpts=hits)
    return state


def scan(data: bytes, rep: FileReport) -> None:
    try:
        zf = zipfile.ZipFile(BytesIO(data))
    except zipfile.BadZipFile:
        rep.add(Severity.MEDIUM, "malformed", "Document is not a valid ZIP container")
        return
    with zf:
        if not _check_zip(zf, rep):
            return
        s = _scan_parts(zf, rep)
    if s["macros"]:
        rep.add(Severity.HIGH, "macros", "VBA macros (code that can run when the document opens)", parts=s["macros"])
    if s["active"]:
        rep.add(Severity.HIGH, "embedded-objects", "ActiveX controls or embedded OLE objects", parts=s["active"])
    if s["dde"]:
        rep.add(Severity.HIGH, "dde", "DDE field that can launch programs", parts=s["dde"])
    templates = [e for e in s["external"] if e[1] in ("attachedTemplate", "oleObject", "subDocument", "frame")]
    if templates:
        rep.add(Severity.HIGH, "remote-template", "Loads a template or object from the internet (template injection)",
                targets=[e[2] for e in templates][:5])
    others = [e for e in s["external"] if e not in templates]
    if others:
        rep.add(Severity.MEDIUM, "remote-resource", "Loads content from external locations (tracking or exploits)",
                targets=[f"{e[1]}: {e[2]}" for e in others][:10])
    if s["hyperlinks"]:
        rep.add(Severity.INFO, "hyperlinks", f"{s['hyperlinks']} hyperlinks (kept)")
    if s["hidden"]:
        inj = [t for t in s["hidden"] if find_injection(t)]
        rep.add(Severity.HIGH if inj else Severity.MEDIUM, "hidden-text", "Hidden (vanished) text in the document",
                excerpts=[t[:150] for t in (inj or s["hidden"])[:5]])
    if s["props"]:
        rep.add(Severity.LOW, "metadata", "Document properties (author, last editor, company, template)",
                parts=s["props"])
    if s["custom_props"]:
        rep.add(Severity.LOW, "metadata", "Custom document properties (often hold tracking IDs)")
    if s["rsid"]:
        rep.add(Severity.LOW, "tracking-id", "Word revision-session IDs (can link edited copies to one source)")


def clean(data: bytes, rep: FileReport) -> bytes:
    src = zipfile.ZipFile(BytesIO(data))
    with src:
        if not _check_zip(src, rep):
            raise ValueError("refusing to rebuild an unsafe archive")
        names = [i.filename for i in src.infolist() if not i.is_dir()]
        drop = {n for n in names if MACRO_PARTS.search(n) or ACTIVE_PARTS.search(n)}
        drop |= {n for n in names if n == "docProps/custom.xml" or n.startswith("customXml/")
                 and n.endswith((".bin",))}
        removed_ids: dict[str, set[str]] = {}  # owner part -> relationship ids removed
        parts: dict[str, bytes] = {}

        for n in names:
            if n in drop:
                continue
            raw = src.read(n)
            if n.endswith(".rels"):
                root = etree.fromstring(raw, _PARSER)
                owner = _rels_path_owner(n)
                owner_dir = posixpath.dirname(owner)
                for rel in list(root):
                    target = rel.get("Target", "")
                    external = rel.get("TargetMode") == "External"
                    resolved = posixpath.normpath(posixpath.join(owner_dir, target)).lstrip("/") \
                        if not external else ""
                    if target.startswith("/"):
                        resolved = target.lstrip("/")
                    if (external and rel.get("Type") != HYPERLINK) or resolved in drop:
                        removed_ids.setdefault(owner, set()).add(rel.get("Id", ""))
                        root.remove(rel)
                raw = etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)
            parts[n] = raw

        for n, raw in list(parts.items()):
            if n == "[Content_Types].xml":
                root = etree.fromstring(raw, _PARSER)
                for el in list(root):
                    ct = el.get("ContentType", "")
                    if ct in MACRO_CT:
                        el.set("ContentType", MACRO_CT[ct])
                    part = el.get("PartName", "").lstrip("/")
                    if part and part in drop:
                        root.remove(el)
                    elif el.get("Extension", "").lower() == "bin" and not any(p.endswith(".bin") for p in parts):
                        root.remove(el)
                parts[n] = etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)
            elif n == "docProps/core.xml":
                parts[n] = CORE_XML
            elif n == "docProps/app.xml":
                parts[n] = re.sub(rb"<(Company|Manager|Template|HyperlinkBase)>[^<]*</\1>", b"", raw)
            elif n.endswith(".xml") and not n.startswith("docProps/"):
                parts[n] = _clean_xml_part(n, raw, removed_ids.get(n, set()))

        out = BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
            order = ["[Content_Types].xml"] + [n for n in parts if n != "[Content_Types].xml"]
            for n in order:
                if n in parts:
                    dst.writestr(zipfile.ZipInfo(n, date_time=(1980, 1, 1, 0, 0, 0)), parts[n],
                                 compress_type=zipfile.ZIP_DEFLATED)
    return out.getvalue()


def _clean_xml_part(name: str, raw: bytes, removed_ids: set[str]) -> bytes:
    try:
        root = etree.fromstring(raw, _PARSER)
    except etree.XMLSyntaxError:
        return raw
    changed = False
    for el in list(root.iter()):
        if not isinstance(el.tag, str):
            continue
        parent = el.getparent()
        local = el.tag.rsplit("}", 1)[-1]
        # Attributes that point at a relationship we removed.
        for a, v in list(el.attrib.items()):
            if a.startswith(f"{{{NS_R}}}") and v in removed_ids:
                if local in DANGLING_ELEMENTS and parent is not None:
                    parent.remove(el)
                    changed = True
                    break
                del el.attrib[a]
                changed = True
            elif RSID_ATTR.match(a):
                del el.attrib[a]
                changed = True
        if el.getparent() is None and el is not root:
            continue
        if local in ("rsids",) and parent is not None:
            parent.remove(el)
            changed = True
            continue
        # Hidden (vanished) runs in Word documents.
        if el.tag == f"{{{NS_W}}}r" and el.find(f"{{{NS_W}}}rPr/{{{NS_W}}}vanish") is not None and parent is not None:
            parent.remove(el)
            changed = True
            continue
        # DDE field instructions.
        if local in ("instrText",) and el.text and DDE.search(el.text):
            el.text = ""
            changed = True
        if local == "fldSimple" and DDE.search(el.get(f"{{{NS_W}}}instr", "")):
            el.set(f"{{{NS_W}}}instr", "")
            changed = True
        if local == "ddeLink" and parent is not None:
            parent.remove(el)
            changed = True
            continue
        for attr in ("text", "tail"):
            val = getattr(el, attr)
            if val and not val.isascii():
                r = clean_unicode(val)
                if r.changed:
                    setattr(el, attr, r.cleaned)
                    changed = True
    if not changed:
        return raw
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)
