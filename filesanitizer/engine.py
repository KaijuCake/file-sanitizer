"""Tie the format handlers together: scan a file, clean it, then verify the result."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import images, llm_watermark, malware, ooxml, pdf, textfiles
from .report import FileReport, Severity
from .sniff import IMAGE_TYPES, OOXML_TYPES, PREFERRED_EXT, TEXT_TYPES, extension_matches, sniff_bytes

DEFAULT_MAX_SIZE = 200 * 1024 * 1024
CLEAN_TIME_NOTES = {"rebuilt", "c2pa-kept", "clamav", "yara", "llm-watermark", "frames", "hyperlinks",
                    "unsupported", "ai-label-kept"}
STRUCTURED_TEXT_EXTENSIONS = {".csv", ".tsv", ".json", ".xml", ".yaml", ".yml"}


@dataclass
class Options:
    strip_provenance: bool = False  # also remove C2PA manifests and AI-generated labels
    strip_remote: bool = True  # remove remote images/stylesheets in HTML and Markdown
    fix_homoglyphs: bool = True
    jpeg_quality: int = 95
    keep_icc: bool = True
    clamav: bool = False
    yara_rules: str | None = None
    watermark_key: str | None = None
    watermark_gamma: float = 0.25
    watermark_threshold: float = 4.0
    watermark_tokenizer: str = "words"
    max_size: int = DEFAULT_MAX_SIZE
    force: bool = False  # write cleaned files even if a serious finding survives cleaning
    image_watermark_region: tuple[int, int, int, int] | None = None
    strip_prompt_injection: bool = False
    llm_watermark_replacement: bytes | None = None
    image_watermark_mask: bytes | None = None
    image_repair_model: Path | None = None

    def text_options(self) -> textfiles.TextOptions:
        return textfiles.TextOptions(fix_homoglyphs=self.fix_homoglyphs, strip_remote=self.strip_remote,
                                     strip_prompt_injection=self.strip_prompt_injection)


def _scan(data: bytes, name: str, opts: Options, external: bool = True) -> tuple[FileReport, dict]:
    rep = FileReport(path=name)
    ctx: dict = {}
    kind = sniff_bytes(data, name)
    rep.detected_type = kind
    ctx["kind"] = kind
    if name and not extension_matches(kind, name):
        dangerous = kind in ("executable", "html", "svg", "ole") or (kind in OOXML_TYPES and Path(name).suffix.lower()
                                                                     in (".jpg", ".png", ".pdf", ".txt"))
        rep.add(Severity.HIGH if dangerous else Severity.MEDIUM, "type-mismatch",
                f"File extension {Path(name).suffix or '(none)'} doesn't match its real type ({kind})")
    malware.generic_checks(data, kind, name, rep)

    try:
        if kind in IMAGE_TYPES:
            ctx["facts"] = images.scan(data, kind, rep)
        elif kind in ("text", "markdown"):
            ctx["text_out"] = textfiles.process_text(data, kind, rep, opts.text_options())
        elif kind == "html":
            ctx["text_out"] = textfiles.process_html(data, rep, opts.text_options())
        elif kind == "svg":
            ctx["text_out"] = textfiles.process_svg(data, rep, opts.text_options())
        elif kind == "pdf":
            pdf.scan(data, rep)
        elif kind in OOXML_TYPES:
            ooxml.scan(data, rep)
        elif kind == "zip":
            rep.add(Severity.INFO, "unsupported", "Plain ZIP archives are not unpacked; scan their contents separately")
        elif kind == "unknown":
            rep.add(Severity.INFO, "unsupported", "Unrecognised file type")
    except Exception as e:  # noqa: BLE001 - a hostile file must never crash the scan
        rep.add(Severity.MEDIUM, "malformed", f"Could not parse file: {type(e).__name__}: {e}")
        ctx.pop("text_out", None)

    if opts.watermark_key and kind in ("text", "markdown", "html"):
        visible, _ = textfiles.decode_text(ctx.get("text_out", data) if kind == "html" else data)
        if kind == "html":
            import re

            visible = re.sub(r"<[^>]+>", " ", visible)
        try:
            res = llm_watermark.detect(visible, opts.watermark_key, opts.watermark_gamma, opts.watermark_threshold,
                                       llm_watermark.get_tokenizer(opts.watermark_tokenizer))
            ctx["watermark"] = res
            msg = ("Statistical AI-text watermark detected for this key" if res.detected
                   else "No AI-text watermark detected for this key")
            rep.add(Severity.INFO, "llm-watermark", msg, **res.to_dict())
        except (ValueError, RuntimeError) as e:
            rep.add(Severity.INFO, "llm-watermark", f"Watermark check failed: {e}")

    if external and opts.clamav:
        malware.clamav_scan(data, rep)
    if external and opts.yara_rules:
        malware.yara_scan(data, opts.yara_rules, rep)
    for f in rep.findings:
        f.removed = False  # handlers mark removals as they go; only a verified clean may claim them
    return rep, ctx


def scan_bytes(data: bytes, name: str = "", opts: Options | None = None) -> FileReport:
    return _scan(data, name, opts or Options())[0]


def scan_path(path: Path, opts: Options | None = None) -> FileReport:
    opts = opts or Options()
    size = path.stat().st_size
    if size > opts.max_size:
        rep = FileReport(path=str(path), action="skipped")
        rep.add(Severity.MEDIUM, "too-large", f"File is larger than the {opts.max_size // 2**20} MB limit")
        return rep
    rep = scan_bytes(path.read_bytes(), path.name, opts)
    rep.path = str(path)
    return rep


def clean_bytes(data: bytes, name: str, opts: Options | None = None) -> tuple[FileReport, bytes | None, str]:
    """Return (report, cleaned bytes or None, suggested output file name)."""
    opts = opts or Options()
    rep, ctx = _scan(data, name, opts)
    kind = ctx["kind"]
    out: bytes | None = None
    out_kind = kind
    region = opts.image_watermark_region
    mask = opts.image_watermark_mask
    repairing = region is not None or mask is not None
    replacement = opts.llm_watermark_replacement
    structured_text = kind == "text" and Path(name).suffix.lower() in STRUCTURED_TEXT_EXTENSIONS
    if repairing and kind not in IMAGE_TYPES:
        rep.action, rep.error = "skipped", "Watermark repair requires a single-frame JPEG, PNG or WebP"
        return rep, None, name
    if (repairing and replacement is not None) or (region is not None and mask is not None):
        rep.action, rep.error = "skipped", "Choose one watermark repair or replacement selection"
        return rep, None, name
    if opts.image_repair_model is not None and not repairing:
        rep.action, rep.error = "skipped", "A repair model requires an image watermark region or mask"
        return rep, None, name
    if structured_text and opts.strip_prompt_injection and rep.has("prompt-injection"):
        rep.action, rep.error = "skipped", "Removing text lines could invalidate this structured file"
        return rep, None, name
    try:
        if replacement is not None:
            if kind not in ("text", "markdown") or structured_text:
                raise ValueError("AI-text watermark replacement requires a plain text or Markdown input")
            if "watermark" not in ctx or not ctx["watermark"].detected:
                raise ValueError("the supplied watermark settings did not detect a watermark in the source")
            if sniff_bytes(replacement, name) != kind:
                raise ValueError("watermark replacement must be valid text of the same type as the source")
            out = textfiles.process_text(replacement, kind, FileReport(path=name), opts.text_options())
        elif kind in IMAGE_TYPES:
            facts: images.ImageFacts = ctx["facts"]
            if kind == "heif" and not images.HEIF_AVAILABLE:
                rep.action, rep.error = "skipped", "HEIC/HEIF support needs the 'pillow-heif' package"
                return rep, None, name
            if facts.c2pa and not opts.strip_provenance:
                if repairing:
                    rep.action, rep.error = "skipped", ("Watermark repair would invalidate Content Credentials. "
                                                       "Use --strip-provenance to allow the edit.")
                    return rep, None, name
                if rep.max_severity >= Severity.HIGH:
                    rep.action = "skipped"
                    rep.error = ("File has Content Credentials (C2PA) and a serious threat. Rebuilding it would remove "
                                 "the credentials; rerun with --strip-provenance to allow that.")
                    return rep, None, name
                rep.action = "kept"
                rep.add(Severity.INFO, "c2pa-kept", "Content Credentials kept, so the file was left unchanged "
                        "(use --strip-provenance to rebuild it without metadata)")
                return rep, data, _output_name(name, kind, kind)
            out, out_kind = images.clean(data, kind, facts, keep_ai_label=not opts.strip_provenance,
                                         jpeg_quality=opts.jpeg_quality, keep_icc=opts.keep_icc,
                                         watermark_region=region, watermark_mask=mask,
                                         repair_model=opts.image_repair_model)
            if facts.ai_source_type and not opts.strip_provenance and kind in ("jpeg", "png", "webp"):
                rep.add(Severity.INFO, "ai-label-kept", "Kept the AI-generated label (use --strip-provenance to "
                        "remove it)")
        elif kind in TEXT_TYPES:
            if "text_out" not in ctx:
                raise ValueError("text could not be parsed")
            out = ctx["text_out"]
        elif kind == "pdf":
            out = pdf.clean(data, rep)
        elif kind in OOXML_TYPES:
            out = ooxml.clean(data, rep)
        else:
            rep.action = "skipped"
            rep.error = {"executable": "Programs are never copied to the output",
                         "ole": "Legacy Office files can't be cleaned; convert them to DOCX/XLSX/PPTX first",
                         "zip": "Archives are not unpacked; extract them and clean the contents",
                         }.get(kind, "Unrecognised file type; not copied to the output")
            return rep, None, name
    except Exception as e:  # noqa: BLE001
        rep.action, rep.error = "error", f"Cleaning failed: {type(e).__name__}: {e}"
        return rep, None, name

    # Verify: scan the result and only claim removals the rescan confirms.
    out_name = _output_name(name, kind, out_kind)
    after, verified = _scan(out, out_name, opts, external=False)
    if replacement is not None:
        result = verified.get("watermark")
        if result is None or result.tokens_scored < llm_watermark.MIN_TOKENS or result.detected:
            rep.action, rep.error = "skipped", ("Could not verify the replacement. It must have enough distinct "
                                               "token pairs and fall below the watermark threshold.")
            return rep, None, name
    if (repairing or (opts.strip_prompt_injection and kind in TEXT_TYPES)) and after.has("malformed"):
        rep.action, rep.error = "skipped", "Could not parse the edited file for verification"
        return rep, None, name
    if opts.strip_prompt_injection and after.has("prompt-injection") and not opts.force:
        rep.action, rep.error = "skipped", ("Possible AI-directed instructions survived cleaning "
                                           "(use --force to write the file anyway)")
        return rep, None, name
    leftovers = [f for f in after.findings if f.severity >= Severity.HIGH]
    if leftovers and not opts.force:
        rep.action = "skipped"
        rep.error = "Serious findings survived cleaning: " + ", ".join(sorted({f.category for f in leftovers})) + \
                    " (use --force to write the file anyway)"
        return rep, None, name
    remaining = {(f.category, f.message) for f in after.findings}
    for f in rep.findings:
        if f.category == "llm-watermark" and replacement is not None:
            f.removed = True
        else:
            f.removed = (f.category, f.message) not in remaining and f.category not in CLEAN_TIME_NOTES
    if repairing:
        details = {"region": region} if region is not None else {"selection": "mask"}
        method = "LaMa" if opts.image_repair_model is not None else "local"
        rep.add(Severity.INFO, "watermark-region-repaired", f"Repaired selected image watermark pixels ({method})",
                **details)
    rep.action = "cleaned"
    return rep, out, out_name


def _output_name(name: str, kind: str, out_kind: str) -> str:
    p = Path(name or "output")
    ext = p.suffix.lower()
    preferred = PREFERRED_EXT.get(out_kind)
    if preferred is None:
        return p.name
    if kind != out_kind or not extension_matches(out_kind, p.name) or ext in (".docm", ".dotm", ".xlsm", ".xltm",
                                                                             ".pptm", ".potm"):
        return p.stem + preferred
    return p.name


def clean_path(path: Path, outdir: Path, opts: Options | None = None) -> FileReport:
    opts = opts or Options()
    if path.stat().st_size > opts.max_size:
        rep = FileReport(path=str(path), action="skipped", error="file too large")
        return rep
    rep, out, out_name = clean_bytes(path.read_bytes(), path.name, opts)
    rep.path = str(path)
    if out is None:
        return rep
    outdir.mkdir(parents=True, exist_ok=True)
    target = outdir / out_name
    i = 1
    while target.exists():
        target = outdir / f"{Path(out_name).stem}-{i}{Path(out_name).suffix}"
        i += 1
    if target.resolve() == path.resolve():
        rep.action, rep.error = "error", "refusing to overwrite the original file"
        return rep
    target.write_bytes(out)
    rep.output = str(target)
    return rep
