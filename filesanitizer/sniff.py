"""Work out what a file really is from its bytes, not its name."""

from __future__ import annotations

import zipfile
from io import BytesIO
from pathlib import Path

# Extensions we expect for each detected type.
EXTENSIONS: dict[str, set[str]] = {
    "jpeg": {".jpg", ".jpeg", ".jpe", ".jfif"},
    "png": {".png"},
    "gif": {".gif"},
    "webp": {".webp"},
    "tiff": {".tif", ".tiff"},
    "heif": {".heic", ".heif", ".avif"},
    "pdf": {".pdf"},
    "docx": {".docx", ".docm", ".dotx", ".dotm"},
    "xlsx": {".xlsx", ".xlsm", ".xltx", ".xltm"},
    "pptx": {".pptx", ".pptm", ".potx", ".potm"},
    "ole": {".doc", ".xls", ".ppt", ".msg", ".dot", ".xlt"},
    "zip": {".zip"},
    "html": {".html", ".htm", ".xhtml"},
    "markdown": {".md", ".markdown", ".mdown"},
    "text": {".txt", ".text", ".csv", ".tsv", ".log", ".json", ".xml", ".yaml", ".yml"},
    "svg": {".svg"},
    "executable": {".exe", ".dll", ".scr", ".com", ".sys", ".elf", ".so", ".dylib", ".bin"},
}

IMAGE_TYPES = {"jpeg", "png", "gif", "webp", "tiff", "heif"}
OOXML_TYPES = {"docx", "xlsx", "pptx"}
TEXT_TYPES = {"text", "markdown", "html", "svg"}

PREFERRED_EXT = {
    "jpeg": ".jpg", "png": ".png", "gif": ".gif", "webp": ".webp", "tiff": ".tiff",
    "heif": ".heic", "pdf": ".pdf", "docx": ".docx", "xlsx": ".xlsx", "pptx": ".pptx",
    "html": ".html", "markdown": ".md", "text": ".txt", "svg": ".svg",
}


def _ooxml_kind(data: bytes) -> str:
    try:
        with zipfile.ZipFile(BytesIO(data)) as zf:
            names = set(zf.namelist())
    except (zipfile.BadZipFile, ValueError, OSError):
        return "zip"
    if "[Content_Types].xml" not in names:
        return "zip"
    if any(n.startswith("word/") for n in names):
        return "docx"
    if any(n.startswith("xl/") for n in names):
        return "xlsx"
    if any(n.startswith("ppt/") for n in names):
        return "pptx"
    return "zip"


def _looks_text(data: bytes) -> bool:
    sample = data[:8192]
    if sample.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        return True
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        # A multi-byte character may be cut at the end of the sample.
        return e.start >= len(sample) - 4


def sniff_bytes(data: bytes, name: str = "") -> str:
    """Return a type label for ``data``. ``name`` only breaks ties between text types."""
    ext = Path(name).suffix.lower()
    head = data[:64]
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    if head[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if head[4:8] == b"ftyp" and head[8:12] in (b"heic", b"heix", b"mif1", b"msf1", b"hevc", b"heim", b"avif"):
        return "heif"
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"PK\x03\x04"):
        return _ooxml_kind(data)
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if head.startswith(b"MZ") or head.startswith(b"\x7fELF") or head[:4] in (
        b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe"
    ):
        return "executable"
    # PDF readers accept a header anywhere in the first 1 KB, which is a classic polyglot trick.
    if b"%PDF-" in data[:1024] and not _looks_text(data):
        return "pdf"
    if _looks_text(data):
        lowered = data[:4096].lower().lstrip(b"\xef\xbb\xbf \t\r\n")
        if ext == ".svg" or lowered.startswith(b"<svg") or (lowered.startswith(b"<?xml") and b"<svg" in lowered):
            return "svg"
        if ext in EXTENSIONS["html"] or lowered.startswith((b"<!doctype html", b"<html")):
            return "html"
        if ext in EXTENSIONS["markdown"]:
            return "markdown"
        return "text"
    return "unknown"


def extension_matches(detected: str, name: str) -> bool:
    ext = Path(name).suffix.lower()
    if detected in ("text", "unknown"):
        return True  # anything goes for plain text and unknown blobs
    allowed = EXTENSIONS.get(detected, set())
    if detected == "markdown":
        allowed = allowed | EXTENSIONS["text"]
    return ext in allowed
