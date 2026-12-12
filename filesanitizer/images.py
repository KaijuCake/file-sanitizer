"""Scan and sanitize images: JPEG, PNG, GIF, WebP, TIFF and HEIF/HEIC.

Scanning walks the file structure (segments, chunks, blocks) to find metadata, content
credentials (C2PA), AI-generation labels, appended payloads and embedded scripts.

Cleaning is content disarm and reconstruction: the pixels are decoded and written into a
brand-new file, so nothing from the original container survives except what we choose to
copy (the colour profile and, unless asked otherwise, an AI-generated label).
"""

from __future__ import annotations

import re
import struct
import warnings
import zlib
from dataclasses import dataclass, field
from io import BytesIO

from PIL import Image, ImageOps, ImageSequence, UnidentifiedImageError
from PIL.ExifTags import IFD, Base

from .report import FileReport, Severity

try:  # optional HEIF/HEIC support
    import pillow_heif  # type: ignore

    pillow_heif.register_heif_opener()
    HEIF_AVAILABLE = True
except ImportError:  # pragma: no cover - depends on environment
    HEIF_AVAILABLE = False

PAYLOAD_SIGNATURES = [
    (b"PK\x03\x04", "ZIP archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"MZ", "Windows executable"),
    (b"\x7fELF", "Linux executable"),
    (b"%PDF-", "PDF document"),
    (b"<?php", "PHP script"),
    (b"<script", "HTML script"),
    (b"<html", "HTML page"),
    (b"#!/", "shell script"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"\x89PNG", "PNG image"),
]
SCRIPT_MARKERS = re.compile(
    rb"<\?php|<script[\s>]|\beval\s*\(|base64_decode\s*\(|\bsystem\s*\(\s*\$_|"
    rb"powershell(?:\.exe)?\s+-|document\.write\s*\(|<%@?\s*(?:page|eval)|cmd\.exe\s*/c",
    re.IGNORECASE,
)
AI_SOURCE_TYPES = (b"trainedAlgorithmicMedia", b"compositeWithTrainedAlgorithmicMedia",
                   b"algorithmicMedia", b"compositeSynthetic")
AI_PNG_KEYS = {"parameters", "prompt", "workflow", "Dream", "sd-metadata", "invokeai_metadata",
               "generation_data", "negative_prompt"}
AI_SOFTWARE = re.compile(rb"midjourney|dall[\s\-\xb7]?e|stable diffusion|firefly|imagen|"
                         rb"novelai|comfyui|automatic1111|leonardo\.ai|ideogram|flux", re.I)
SENSITIVE_EXIF = {
    Base.Make: "camera make", Base.Model: "camera model", Base.Artist: "artist",
    Base.Copyright: "copyright notice", Base.Software: "software", Base.HostComputer: "host computer",
    Base.DateTimeOriginal: "date taken", Base.DateTime: "date modified",
    Base.BodySerialNumber: "camera serial number", Base.LensSerialNumber: "lens serial number",
    Base.CameraOwnerName: "camera owner", Base.ImageUniqueID: "unique image ID",
    Base.MakerNote: "maker note (vendor data)", Base.UserComment: "user comment",
    Base.ImageDescription: "image description", Base.XPAuthor: "author", Base.XPComment: "comment",
}
SDXL_WATERMARK_BITS = [int(b) for b in bin(0b101100111110110010010000011110111011000110011110)[2:]]


@dataclass
class ImageFacts:
    """What the structural scan learned, used by the cleaner."""

    c2pa: bool = False
    ai_source_type: str | None = None
    trailing: bytes = b""
    has_mpf: bool = False
    motion_photo: bool = False
    webp_lossless: bool = False
    notes: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- structure walkers

def _jpeg_walk(data: bytes, rep: FileReport, facts: ImageFacts) -> None:
    pos, n = 2, len(data)
    xmp_blobs: list[bytes] = []
    while pos + 4 <= n:
        if data[pos] != 0xFF:
            rep.add(Severity.MEDIUM, "malformed", "JPEG structure is broken; stray bytes between segments",
                    offset=pos)
            return
        marker = data[pos + 1]
        if marker == 0xFF:  # fill byte
            pos += 1
            continue
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker == 0xD9:
            facts.trailing = data[pos + 2:]
            return
        (length,) = struct.unpack(">H", data[pos + 2:pos + 4])
        payload = data[pos + 4:pos + 2 + length]
        if marker == 0xE1 and payload.startswith(b"http://ns.adobe.com/xap/1.0/\x00"):
            xmp_blobs.append(payload)
        elif marker == 0xE1 and payload.startswith(b"http://ns.adobe.com/xmp/extension/\x00"):
            xmp_blobs.append(payload)
        elif marker == 0xE2 and payload.startswith(b"MPF\x00"):
            facts.has_mpf = True
        elif marker == 0xEB and (b"jumb" in payload[:64] or b"c2pa" in payload):
            if b"c2pa" in payload:
                facts.c2pa = True
        elif marker == 0xED and payload.startswith(b"Photoshop 3.0"):
            rep.add(Severity.LOW, "metadata", "IPTC/Photoshop metadata block (can hold names, captions, locations)")
        elif marker == 0xFE:
            text = payload.decode("utf-8", errors="replace")
            rep.add(Severity.LOW, "metadata", "JPEG comment", text=text[:200])
        elif 0xE3 <= marker <= 0xEF and marker not in (0xEB, 0xEE, 0xED):
            rep.add(Severity.LOW, "metadata", f"Vendor-specific APP{marker - 0xE0} segment", size=len(payload))
        if marker == 0xDA:  # start of scan: skip entropy-coded data to the next real marker
            pos = pos + 2 + length
            while pos + 1 < n:
                if data[pos] == 0xFF and data[pos + 1] not in (0x00,) and not 0xD0 <= data[pos + 1] <= 0xD7:
                    break
                pos += 1
            continue
        pos += 2 + length
    for blob in xmp_blobs:
        _xmp_facts(blob, rep, facts)


def _png_walk(data: bytes, rep: FileReport, facts: ImageFacts) -> None:
    pos, n = 8, len(data)
    while pos + 8 <= n:
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + length]
        name = ctype.decode("latin-1")
        crc_ok = pos + 12 + length <= n and struct.unpack(">I", data[pos + 8 + length:pos + 12 + length])[0] == (
            zlib.crc32(ctype + body) & 0xFFFFFFFF)
        if not crc_ok:
            rep.add(Severity.MEDIUM, "malformed", f"PNG chunk {name!r} has a bad checksum", offset=pos)
        if name in ("tEXt", "zTXt", "iTXt"):
            key = body.split(b"\x00", 1)[0].decode("latin-1", errors="replace")
            if key == "XML:com.adobe.xmp":
                _xmp_facts(body, rep, facts)
            elif key in AI_PNG_KEYS:
                rep.add(Severity.INFO, "ai-metadata", f"AI image generator settings in PNG text chunk {key!r}",
                        excerpt=_png_text(name, body)[:200])
            else:
                rep.add(Severity.LOW, "metadata", f"PNG text chunk {key!r}", excerpt=_png_text(name, body)[:200])
        elif name == "eXIf":
            pass  # reported through Pillow's EXIF reader
        elif name == "caBX":
            facts.c2pa = True
        elif name == "tIME":
            rep.add(Severity.LOW, "metadata", "PNG modification time chunk")
        elif name == "IEND":
            facts.trailing = data[pos + 12 + length:]
            return
        elif name[0].islower() and name not in ("iCCP", "sRGB", "gAMA", "cHRM", "pHYs", "sBIT", "bKGD", "hIST",
                                                "tRNS", "sPLT", "acTL", "fcTL", "fdAT", "cICP", "mDCv", "cLLi"):
            rep.add(Severity.LOW, "metadata", f"Unknown private PNG chunk {name!r}", size=length)
        pos += 12 + length


def _png_text(kind: str, body: bytes) -> str:
    try:
        key, rest = body.split(b"\x00", 1)
        if kind == "tEXt":
            return rest.decode("latin-1")
        if kind == "zTXt":
            return zlib.decompress(rest[1:], bufsize=1 << 16).decode("latin-1", errors="replace")[:4096]
        flag, _method, rest2 = rest[0], rest[1], rest[2:]
        _lang, rest3 = rest2.split(b"\x00", 1)
        _tkey, text = rest3.split(b"\x00", 1)
        if flag:
            text = zlib.decompress(text, bufsize=1 << 16)
        return text.decode("utf-8", errors="replace")[:4096]
    except (ValueError, zlib.error, IndexError):
        return ""


def _webp_walk(data: bytes, rep: FileReport, facts: ImageFacts) -> None:
    riff_size = struct.unpack("<I", data[4:8])[0]
    end = 8 + riff_size
    facts.trailing = data[end:]
    pos = 12
    while pos + 8 <= min(end, len(data)):
        ctype, size = data[pos:pos + 4], struct.unpack("<I", data[pos + 4:pos + 8])[0]
        body = data[pos + 8:pos + 8 + size]
        if ctype == b"VP8L":
            facts.webp_lossless = True
        elif ctype == b"XMP ":
            _xmp_facts(body, rep, facts)
        elif ctype == b"C2PA":
            facts.c2pa = True
        elif ctype not in (b"VP8 ", b"VP8X", b"ALPH", b"ANIM", b"ANMF", b"ICCP", b"EXIF"):
            rep.add(Severity.LOW, "metadata", f"Unknown WebP chunk {ctype!r}", size=size)
        pos += 8 + size + (size & 1)


def _gif_walk(data: bytes, rep: FileReport, facts: ImageFacts) -> None:
    try:
        pos = 6
        flags = data[pos + 4]
        pos += 7
        if flags & 0x80:
            pos += 3 * (2 << (flags & 7))
        while pos < len(data):
            b = data[pos]
            if b == 0x3B:
                facts.trailing = data[pos + 1:]
                return
            if b == 0x21:
                label = data[pos + 1]
                pos += 2
                blocks = bytearray()
                while data[pos] != 0:
                    blocks += data[pos + 1:pos + 1 + data[pos]]
                    pos += 1 + data[pos]
                pos += 1
                if label == 0xFE:
                    rep.add(Severity.LOW, "metadata", "GIF comment", text=blocks[:200].decode("latin-1"))
                elif label == 0xFF:
                    app = bytes(blocks[:11])
                    if app.startswith(b"XMP DataXMP"):
                        _xmp_facts(bytes(blocks), rep, facts)
                    elif not app.startswith((b"NETSCAPE2.0", b"ANIMEXTS1.0")):
                        rep.add(Severity.LOW, "metadata", "GIF application extension",
                                app=app.decode("latin-1", errors="replace"))
            elif b == 0x2C:
                lflags = data[pos + 9]
                pos += 10
                if lflags & 0x80:
                    pos += 3 * (2 << (lflags & 7))
                pos += 1  # LZW minimum code size
                while data[pos] != 0:
                    pos += 1 + data[pos]
                pos += 1
            else:
                rep.add(Severity.MEDIUM, "malformed", "GIF structure is broken", offset=pos)
                return
    except IndexError:
        rep.add(Severity.MEDIUM, "malformed", "GIF ends unexpectedly")


def _xmp_facts(blob: bytes, rep: FileReport, facts: ImageFacts) -> None:
    label_only = (b"DigitalSourceType" in blob and len(blob) < 800
                  and blob.count(b"xmlns:") <= 3 and b"DocumentID" not in blob)
    if label_only:
        rep.add(Severity.INFO, "xmp-label-only", "XMP packet holding only the AI-generated label")
    else:
        rep.add(Severity.LOW, "metadata", "XMP metadata packet", size=len(blob))
    for t in AI_SOURCE_TYPES:
        if t in blob:
            facts.ai_source_type = "http://cv.iptc.org/newscodes/digitalsourcetype/" + t.decode()
            rep.add(Severity.INFO, "ai-label", "Image is labelled as AI-generated (IPTC DigitalSourceType)",
                    value=t.decode())
            break
    if b"c2pa" in blob.lower() and b"manifest" in blob.lower():
        facts.c2pa = True
    if b"MotionPhoto" in blob or b"MicroVideo" in blob:
        facts.motion_photo = True
    if AI_SOFTWARE.search(blob):
        rep.add(Severity.INFO, "ai-metadata", "XMP names an AI image generator")
    if re.search(rb"(?:DocumentID|InstanceID|OriginalDocumentID)", blob):
        rep.add(Severity.LOW, "tracking-id", "XMP document/instance IDs (link copies of a file together)")


def _classify_trailer(trailer: bytes, facts: ImageFacts, rep: FileReport) -> None:
    stripped = trailer.strip(b"\x00\r\n \t")
    if not stripped:
        if trailer:
            rep.add(Severity.INFO, "trailing-data", "Padding after the end of the image", size=len(trailer))
        return
    kind = next((label for sig, label in PAYLOAD_SIGNATURES if sig in stripped[:1024]), None)
    if (facts.has_mpf or facts.motion_photo) and stripped.startswith(b"\xff\xd8"):
        rep.add(Severity.LOW, "trailing-data", "Extra embedded images after the main picture (multi-picture/depth map)",
                size=len(trailer))
    elif facts.motion_photo and (b"ftyp" in stripped[:64]):
        rep.add(Severity.LOW, "trailing-data", "Embedded motion-photo video after the picture", size=len(trailer))
    else:
        rep.add(Severity.HIGH, "appended-payload",
                "Data hidden after the end of the image" + (f" (looks like a {kind})" if kind else ""),
                size=len(trailer), starts_with=stripped[:16].hex())


# ---------------------------------------------------------------- scanning

def _exif_findings(im: Image.Image, rep: FileReport) -> None:
    try:
        exif = im.getexif()
    except Exception:  # noqa: BLE001 - corrupt EXIF should not stop the scan
        rep.add(Severity.MEDIUM, "malformed", "EXIF block could not be parsed")
        return
    if not exif:
        return
    found: list[str] = []
    merged: dict[int, object] = dict(exif)
    for ifd in (IFD.Exif, IFD.IFD1):
        try:
            merged.update(exif.get_ifd(ifd))
        except Exception:  # noqa: BLE001
            pass
    for tag, label in SENSITIVE_EXIF.items():
        if tag in merged:
            found.append(label)
    try:
        gps = exif.get_ifd(IFD.GPSInfo)
    except Exception:  # noqa: BLE001
        gps = {}
    if gps:
        rep.add(Severity.LOW, "gps", "GPS location in EXIF (shows where the photo was taken)",
                tags=len(gps))
    try:
        has_exif_ifd = bool(exif.get_ifd(IFD.Exif))
    except Exception:  # noqa: BLE001
        has_exif_ifd = False
    if found or has_exif_ifd:  # TIFF files always carry baseline layout tags; those are not metadata
        rep.add(Severity.LOW, "metadata", "EXIF metadata", fields=found or ["camera/technical settings"])
    software = merged.get(Base.Software)
    if isinstance(software, str) and AI_SOFTWARE.search(software.encode("utf-8", "ignore")):
        rep.add(Severity.INFO, "ai-metadata", "EXIF software field names an AI image generator", value=software)


def _load_maxdct():
    """Load invisible-watermark's DWT-DCT codec without importing the whole package.

    The package's ``__init__`` also imports its neural-network codec, which pulls in heavy ML
    libraries that can crash on import. We only need the classic DWT-DCT decoder.
    """
    import importlib.util
    import os

    try:
        spec = importlib.util.find_spec("imwatermark")
    except (ImportError, ValueError):
        return None
    if spec is None or not spec.submodule_search_locations:
        return None
    path = os.path.join(list(spec.submodule_search_locations)[0], "maxDct.py")
    try:
        sub = importlib.util.spec_from_file_location("_fsan_maxdct", path)
        module = importlib.util.module_from_spec(sub)  # type: ignore[arg-type]
        sub.loader.exec_module(module)  # type: ignore[union-attr]
        return module.EmbedMaxDct
    except Exception:  # noqa: BLE001 - missing cv2/pywt etc.
        return None


def _invisible_watermark(im: Image.Image, rep: FileReport) -> None:
    """Optional: decode the open-source 'invisible-watermark' marks used by Stable Diffusion."""
    if im.width * im.height < 256 * 256:
        return
    embed_cls = _load_maxdct()
    if embed_cls is None:
        return
    import numpy as np  # type: ignore

    bgr = np.array(im.convert("RGB"))[:, :, ::-1].copy()
    try:
        bits = list(embed_cls(watermarks=[], wmLen=48).decode(bgr))
        agree = sum(int(int(a) == b) for a, b in zip(bits, SDXL_WATERMARK_BITS))
        if agree >= 44:
            rep.add(Severity.INFO, "invisible-watermark", "Stable Diffusion XL invisible watermark detected",
                    matching_bits=f"{agree}/48")
        raw = np.packbits(np.array(embed_cls(watermarks=[], wmLen=136).decode(bgr), dtype=np.uint8)).tobytes()
        if raw.startswith(b"StableDiffusion"):
            rep.add(Severity.INFO, "invisible-watermark", "Stable Diffusion v1/v2 invisible watermark detected")
    except Exception:  # noqa: BLE001 - decoder raises on odd sizes
        pass


def scan(data: bytes, kind: str, rep: FileReport) -> ImageFacts:
    facts = ImageFacts()
    walkers = {"jpeg": _jpeg_walk, "png": _png_walk, "webp": _webp_walk, "gif": _gif_walk}
    if kind in walkers:
        try:
            walkers[kind](data, rep, facts)
        except (struct.error, IndexError):
            rep.add(Severity.MEDIUM, "malformed", f"{kind.upper()} structure could not be fully parsed")
        _classify_trailer(facts.trailing, facts, rep)
    if facts.c2pa:
        rep.add(Severity.INFO, "c2pa", "Content Credentials (C2PA) provenance manifest present")

    # Scripts tucked into metadata or comments (image/webshell polyglots).
    head_area = data if kind not in ("jpeg",) else data[: data.find(b"\xff\xda") if b"\xff\xda" in data else len(data)]
    m = SCRIPT_MARKERS.search(head_area) or SCRIPT_MARKERS.search(facts.trailing)
    if m:
        rep.add(Severity.HIGH, "embedded-script", "Script code embedded in the image file",
                marker=m.group(0).decode("latin-1"))

    if kind == "heif" and not HEIF_AVAILABLE:
        rep.add(Severity.INFO, "unsupported", "Install 'pillow-heif' to inspect and clean HEIC/HEIF images")
        return facts
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(BytesIO(data)) as im:
                im.load()
                _exif_findings(im, rep)
                if im.info.get("icc_profile"):
                    rep.add(Severity.INFO, "icc-profile", "Colour (ICC) profile (kept when cleaning)")
                frames = getattr(im, "n_frames", 1)
                if frames > 1:
                    rep.add(Severity.INFO, "frames", f"{frames} frames/pages")
                _invisible_watermark(im, rep)
    except (Image.DecompressionBombError, Image.DecompressionBombWarning):
        rep.add(Severity.HIGH, "decompression-bomb", "Image claims an enormous size (decompression bomb)")
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as e:
        rep.add(Severity.MEDIUM, "malformed", f"Image could not be decoded: {e}")
    return facts


# ---------------------------------------------------------------- cleaning

def _xmp_label(source_type: str) -> bytes:
    return (
        '<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" xmlns:Iptc4xmpExt="http://iptc.org/std/Iptc4xmpExt/2008-02-29/">'
        f"<Iptc4xmpExt:DigitalSourceType>{source_type}</Iptc4xmpExt:DigitalSourceType>"
        '</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>'
    ).encode("utf-8")


def _fresh(frame: Image.Image) -> Image.Image:
    """Copy pixels into a new image object with no info/metadata attached."""
    mode = frame.mode
    if mode in ("P", "PA"):
        new = frame.copy()
        new.info = {k: v for k, v in frame.info.items() if k in ("transparency",)}
        return new
    new = Image.new(mode, frame.size)
    new.paste(frame)
    return new


def _repair_region(im: Image.Image, region: tuple[int, int, int, int]) -> Image.Image:
    """Inpaint a rectangular mask, using nearby pixels from the oriented image."""
    x, y, width, height = region
    right, bottom = x + width, y + height
    if not (0 <= x < right <= im.width and 0 <= y < bottom <= im.height):
        raise ValueError(f"watermark region lies outside the {im.width}x{im.height} image")
    if width == im.width and height == im.height:
        raise ValueError("watermark region must leave surrounding pixels for repair")
    if im.mode in ("1", "P", "PA") or "transparency" in im.info:
        im = im.convert("RGBA" if "transparency" in im.info or im.mode == "PA" else "RGB")
    if im.mode not in ("L", "LA", "RGB", "RGBA"):
        raise ValueError(f"watermark repair does not support {im.mode} images")
    try:
        import cv2
        import numpy as np
    except ImportError as exc:
        raise RuntimeError("install file-sanitizer[image-repair] to repair watermark regions") from exc

    # Inpaint only the patch and a border, keeping the rest of the raster intact.
    radius = 3
    left = max(0, x - radius)
    top = max(0, y - radius)
    patch = im.crop((left, top, min(im.width, right + radius), min(im.height, bottom + radius)))
    box = x - left, y - top, right - left, bottom - top
    mask = np.zeros((patch.height, patch.width), dtype=np.uint8)
    mask[box[1]:box[3], box[0]:box[2]] = 255
    bands = [Image.fromarray(cv2.inpaint(np.asarray(band), mask, radius, cv2.INPAINT_TELEA))
             for band in patch.split()]
    repaired = Image.merge(im.mode, bands)
    im.paste(repaired.crop(box), (x, y))
    return im


def clean(data: bytes, kind: str, facts: ImageFacts, *, keep_ai_label: bool = True,
          jpeg_quality: int = 95, keep_icc: bool = True,
          watermark_region: tuple[int, int, int, int] | None = None) -> tuple[bytes, str]:
    """Re-encode the image and return (bytes, type). Raises ValueError if it can't be decoded."""
    out = BytesIO()
    with Image.open(BytesIO(data)) as im:
        icc = im.info.get("icc_profile") if keep_icc else None
        xmp = _xmp_label(facts.ai_source_type) if keep_ai_label and facts.ai_source_type else None
        n_frames = getattr(im, "n_frames", 1)
        if watermark_region is not None and (n_frames != 1 or kind not in ("jpeg", "png", "webp")):
            raise ValueError("watermark repair requires a single-frame JPEG, PNG or WebP")

        def oriented(frame: Image.Image) -> Image.Image:
            frame = ImageOps.exif_transpose(frame)
            if watermark_region is not None:
                frame = _repair_region(frame, watermark_region)
            return frame

        if kind == "jpeg":
            img = _fresh(oriented(im))
            if img.mode not in ("RGB", "L", "CMYK"):
                img = img.convert("RGB")
            kwargs: dict = {"quality": jpeg_quality, "subsampling": 0, "optimize": True}
            if icc:
                kwargs["icc_profile"] = icc
            if xmp:
                kwargs["xmp"] = xmp
            img.save(out, "JPEG", **kwargs)
            return out.getvalue(), "jpeg"

        if kind == "png" and n_frames == 1:
            from PIL.PngImagePlugin import PngInfo

            img = _fresh(oriented(im))
            info = PngInfo()
            if xmp:
                info.add_itxt("XML:com.adobe.xmp", xmp.decode("utf-8"), zip=False)
            kwargs = {"pnginfo": info}
            if icc:
                kwargs["icc_profile"] = icc
            if "transparency" in img.info:
                kwargs["transparency"] = img.info["transparency"]
            img.save(out, "PNG", **kwargs)
            return out.getvalue(), "png"

        if kind in ("gif", "webp", "png", "tiff", "heif"):
            frames, durations = [], []
            for frame in ImageSequence.Iterator(im):
                f = frame.copy()
                durations.append(frame.info.get("duration", 100))
                if kind in ("webp", "png", "heif", "tiff"):
                    if f.mode not in ("RGB", "RGBA", "L", "LA", "I;16", "I", "F", "1", "CMYK"):
                        f = f.convert("RGBA")
                    f = _fresh(oriented(f) if n_frames == 1 else f)
                frames.append(f)
            first, rest = frames[0], frames[1:]
            if kind == "gif":
                kwargs = {"save_all": bool(rest), "append_images": rest, "loop": im.info.get("loop", 0),
                          "duration": durations, "disposal": 2}
                if "transparency" in im.info:
                    kwargs["transparency"] = im.info["transparency"]
                first.info = {}
                first.save(out, "GIF", **kwargs)
                return out.getvalue(), "gif"
            if kind == "webp":
                kwargs = {"lossless": facts.webp_lossless, "quality": 95 if not facts.webp_lossless else 100,
                          "save_all": bool(rest), "append_images": rest, "duration": durations,
                          "loop": im.info.get("loop", 0)}
                if icc:
                    kwargs["icc_profile"] = icc
                if xmp:
                    kwargs["xmp"] = xmp
                first.save(out, "WEBP", **kwargs)
                return out.getvalue(), "webp"
            if kind == "png":  # animated PNG
                first.save(out, "PNG", save_all=True, append_images=rest, duration=durations,
                           loop=im.info.get("loop", 0))
                return out.getvalue(), "png"
            if kind == "tiff":
                kwargs = {"save_all": bool(rest), "append_images": rest, "compression": "tiff_lzw"}
                if icc:
                    kwargs["icc_profile"] = icc
                first.save(out, "TIFF", **kwargs)
                return out.getvalue(), "tiff"
            if kind == "heif":
                first.save(out, "HEIF", quality=90, save_all=bool(rest), append_images=rest)
                return out.getvalue(), "heif"
    raise ValueError(f"cannot clean images of type {kind}")
