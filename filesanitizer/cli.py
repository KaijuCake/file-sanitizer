"""Command-line interface: ``file-sanitizer scan`` and ``file-sanitizer clean``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Iterator

from . import __version__
from .engine import Options, clean_path, scan_path
from .report import FileReport, Severity

COLORS = {Severity.HIGH: "\033[31m", Severity.MEDIUM: "\033[33m", Severity.LOW: "\033[36m", Severity.INFO: "\033[2m"}
RESET = "\033[0m"


def iter_files(paths: list[str], recursive: bool = True) -> Iterator[Path]:
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            it = p.rglob("*") if recursive else p.glob("*")
            for child in sorted(it):
                if child.is_file() and not child.is_symlink():
                    yield child
        elif p.is_file():
            yield p
        else:
            print(f"file-sanitizer: no such file: {raw}", file=sys.stderr)


def _print_report(rep: FileReport, color: bool, verbose: bool) -> None:
    head = f"{rep.path}  [{rep.detected_type}]"
    if rep.action in ("cleaned", "kept") and rep.output:
        head += f"  -> {rep.output}"
    elif rep.action in ("skipped", "error"):
        head += f"  ({rep.action.upper()})"
    print(head)
    shown = [f for f in rep.findings if verbose or f.severity > Severity.INFO or f.category in (
        "c2pa", "ai-label", "invisible-watermark", "llm-watermark", "c2pa-kept", "ai-metadata", "ai-label-kept",
        "watermark-region-repaired")]
    for f in sorted(shown, key=lambda f: -f.severity):
        sev = f"{f.severity.name:<6}"
        if color:
            sev = COLORS[f.severity] + sev + RESET
        tail = "  (removed)" if f.removed else ""
        print(f"  {sev} {f.message}{tail}")
        if verbose and f.detail:
            for k, v in f.detail.items():
                print(f"           {k}: {v}")
        elif f.category in ("hidden-unicode-text", "hidden-text", "llm-watermark") and f.detail:
            key = next((k for k in ("decoded", "excerpts", "z_score") if k in f.detail), None)
            if key:
                print(f"           {key}: {f.detail[key]}")
    if rep.error:
        print(f"  note: {rep.error}")
    if not shown and not rep.error:
        print("  nothing found")


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("paths", nargs="+", help="files or folders")
    p.add_argument("--json", action="store_true", help="print a JSON report instead of text")
    p.add_argument("-v", "--verbose", action="store_true", help="show informational findings and details")
    p.add_argument("--no-recursive", action="store_true", help="don't descend into sub-folders")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--clamav", action="store_true", help="also scan with ClamAV (clamdscan/clamscan) if installed")
    p.add_argument("--yara", metavar="RULES", help="also scan with a YARA rules file (needs yara-python)")
    p.add_argument("--max-size", type=int, default=200, metavar="MB", help="skip files larger than this (default 200)")
    g = p.add_argument_group("AI-text watermark detection (green-list scheme)")
    g.add_argument("--watermark-key", metavar="KEY", help="secret key the generator used")
    g.add_argument("--watermark-gamma", type=float, default=0.25, help="green-list fraction (default 0.25)")
    g.add_argument("--watermark-threshold", type=float, default=4.0, help="z-score needed to call it (default 4)")
    g.add_argument("--watermark-tokenizer", default="words", help="'words' or 'hf:<model>' (needs transformers)")


def _options(a: argparse.Namespace) -> Options:
    return Options(
        strip_provenance=getattr(a, "strip_provenance", False),
        strip_remote=not getattr(a, "keep_remote", False),
        fix_homoglyphs=not getattr(a, "no_homoglyph_fix", False),
        jpeg_quality=getattr(a, "jpeg_quality", 95),
        keep_icc=not getattr(a, "strip_icc", False),
        clamav=a.clamav, yara_rules=a.yara,
        watermark_key=a.watermark_key, watermark_gamma=a.watermark_gamma,
        watermark_threshold=a.watermark_threshold, watermark_tokenizer=a.watermark_tokenizer,
        max_size=a.max_size * 1024 * 1024, force=getattr(a, "force", False),
        image_watermark_region=getattr(a, "remove_image_watermark", None),
        image_repair_model=getattr(a, "image_repair_model", None),
        strip_prompt_injection=getattr(a, "strip_prompt_injection", False),
    )


def _parse_region(raw: str) -> tuple[int, int, int, int]:
    try:
        x, y, width, height = map(int, raw.split(","))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected X,Y,WIDTH,HEIGHT as four integers") from exc
    if min(x, y) < 0 or min(width, height) <= 0:
        raise argparse.ArgumentTypeError("region coordinates must be nonnegative and dimensions must be positive")
    return x, y, width, height


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="file-sanitizer",
        description="Find watermarks, hidden tracking and malware in photos and documents, and write clean copies.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="report what's in the files without changing anything")
    _add_common(s)
    c = sub.add_parser("clean", help="write sanitized copies to an output folder (originals are never changed)")
    _add_common(c)
    c.add_argument("-o", "--output", default="sanitized", help="output folder (default ./sanitized)")
    c.add_argument("--report", metavar="FILE", help="also save the JSON report to FILE")
    c.add_argument("--strip-provenance", action="store_true",
                   help="also remove Content Credentials (C2PA) and AI-generated labels")
    watermark = c.add_mutually_exclusive_group()
    watermark.add_argument("--remove-image-watermark", type=_parse_region, metavar="X,Y,WIDTH,HEIGHT",
                           help="repair a selected pixel region on supported still images")
    watermark.add_argument("--image-watermark-mask", type=Path, metavar="PNG",
                           help="repair white pixels in a grayscale PNG mask for one still image")
    c.add_argument("--image-repair-model", type=Path, metavar="ONNX",
                   help="use a local Carve LaMa model for the selected image pixels")
    watermark.add_argument("--llm-watermark-replacement", metavar="FILE",
                           help="use a supplied rewrite after checking it against --watermark-key")
    c.add_argument("--strip-prompt-injection", action="store_true",
                   help="remove text lines or attributes with suspected AI-directed instructions")
    c.add_argument("--keep-remote", action="store_true", help="keep remote images/stylesheets in HTML and Markdown")
    c.add_argument("--no-homoglyph-fix", action="store_true", help="don't replace look-alike letters")
    c.add_argument("--jpeg-quality", type=int, default=95, help="JPEG re-encode quality (default 95)")
    c.add_argument("--strip-icc", action="store_true", help="drop colour profiles too")
    c.add_argument("--force", action="store_true", help="write output even if a serious finding survives cleaning")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    a = parser.parse_args(argv)
    opts = _options(a)
    mask_path = getattr(a, "image_watermark_mask", None)
    if opts.image_repair_model is not None:
        if opts.image_watermark_region is None and mask_path is None:
            parser.error("--image-repair-model requires an image watermark region or mask")
        if not opts.image_repair_model.is_file():
            parser.error("image repair model file does not exist")
    if mask_path is not None:
        if len(a.paths) != 1 or not Path(a.paths[0]).is_file():
            parser.error("--image-watermark-mask requires one input image")
        try:
            with mask_path.open("rb") as source:
                opts.image_watermark_mask = source.read(max(0, opts.max_size) + 1)
        except OSError as exc:
            parser.error(f"could not read image watermark mask: {exc}")
        if len(opts.image_watermark_mask) > opts.max_size:
            parser.error("image watermark mask exceeds --max-size")
    if getattr(a, "llm_watermark_replacement", None) is not None:
        if not a.watermark_key or len(a.paths) != 1 or not Path(a.paths[0]).is_file():
            parser.error("--llm-watermark-replacement requires --watermark-key and one input file")
        try:
            with Path(a.llm_watermark_replacement).open("rb") as source:
                opts.llm_watermark_replacement = source.read(max(0, opts.max_size) + 1)
        except OSError as exc:
            parser.error(f"could not read watermark replacement: {exc}")
        if len(opts.llm_watermark_replacement) > opts.max_size:
            parser.error("watermark replacement exceeds --max-size")
    color = sys.stdout.isatty() and not a.no_color and not a.json
    reports: list[FileReport] = []
    for path in iter_files(a.paths, not a.no_recursive):
        if a.command == "scan":
            rep = scan_path(path, opts)
        else:
            out = Path(a.output)
            if out.resolve() in path.resolve().parents:
                continue  # don't re-clean our own output when it sits inside the input folder
            rep = clean_path(path, out, opts)
        reports.append(rep)
        if not a.json:
            _print_report(rep, color, a.verbose)
    data = [r.to_dict() for r in reports]
    if a.json:
        print(json.dumps(data, indent=2, default=str))
    if getattr(a, "report", None):
        Path(a.report).write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    if not reports:
        return 2
    if a.command == "scan":
        return 1 if any(r.max_severity >= Severity.HIGH for r in reports) else 0
    return 1 if any(r.action in ("skipped", "error") for r in reports) else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
