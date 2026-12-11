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
        "c2pa", "ai-label", "invisible-watermark", "llm-watermark", "c2pa-kept", "ai-metadata", "ai-label-kept")]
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
    g = p.add_argument_group("AI-text watermark detection (green-list scheme; detection only)")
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
    )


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
    c.add_argument("--keep-remote", action="store_true", help="keep remote images/stylesheets in HTML and Markdown")
    c.add_argument("--no-homoglyph-fix", action="store_true", help="don't replace look-alike letters")
    c.add_argument("--jpeg-quality", type=int, default=95, help="JPEG re-encode quality (default 95)")
    c.add_argument("--strip-icc", action="store_true", help="drop colour profiles too")
    c.add_argument("--force", action="store_true", help="write output even if a serious finding survives cleaning")
    return parser


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    opts = _options(a)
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
