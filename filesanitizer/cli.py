"""Command-line interface.

``file-sanitizer``                 guided mode (asks a few questions)
``file-sanitizer scan FILES``      report what's in the files, change nothing
``file-sanitizer clean FILES``     write clean copies to ./sanitized
``file-sanitizer watch FOLDER``    clean every new file that lands in a folder
``file-sanitizer explain [NAME]``  what each kind of finding means
``file-sanitizer gui``             desktop app with drag and drop
``file-sanitizer doctor``          which optional features are installed
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import sys
from pathlib import Path

from . import __version__, htmlreport
from .engine import Options, clean_path, scan_path
from .explain import all_categories
from .paths import iter_files, open_folder
from .report import FileReport, Severity
from .ui import THEMES, Display, wants_plain


def _add_display(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("display and accessibility")
    g.add_argument("--plain", "--screen-reader", dest="plain", action="store_true", default=None,
                   help="plain, linear text for screen readers and braille displays: no boxes, tables, icons "
                        "or colour (or set FILE_SANITIZER_PLAIN=1)")
    g.add_argument("--theme", choices=sorted(THEMES), default=os.environ.get("FILE_SANITIZER_THEME", "default"),
                   help="colour theme: high-contrast uses bold, bright colours; mono uses none")
    g.add_argument("--no-color", action="store_true", help="no colour (NO_COLOR is respected too)")
    g.add_argument("--ascii", action="store_true", help="only plain ASCII characters, for older terminals")
    g.add_argument("--no-explain", action="store_true", help="hide the 'why it matters' lines")
    g.add_argument("-v", "--verbose", action="store_true", help="show informational findings and details")


def _add_common(p: argparse.ArgumentParser, paths: bool = True) -> None:
    if paths:
        p.add_argument("paths", nargs="+", help="files or folders")
        p.add_argument("--json", action="store_true", help="print a JSON report instead of text")
        p.add_argument("--html-report", metavar="FILE", help="also save an accessible HTML report to FILE")
        p.add_argument("--no-recursive", action="store_true", help="don't descend into sub-folders")
    p.add_argument("--clamav", action="store_true", help="also scan with ClamAV (clamdscan/clamscan) if installed")
    p.add_argument("--yara", metavar="RULES", help="also scan with a YARA rules file (needs yara-python)")
    p.add_argument("--max-size", type=int, default=200, metavar="MB", help="skip files larger than this (default 200)")
    g = p.add_argument_group("AI-text watermark detection (green-list scheme; detection only)")
    g.add_argument("--watermark-key", metavar="KEY", help="secret key the generator used")
    g.add_argument("--watermark-gamma", type=float, default=0.25, help="green-list fraction (default 0.25)")
    g.add_argument("--watermark-threshold", type=float, default=4.0, help="z-score needed to call it (default 4)")
    g.add_argument("--watermark-tokenizer", default="words", help="'words' or 'hf:<model>' (needs transformers)")
    _add_display(p)


def _add_clean(c: argparse.ArgumentParser) -> None:
    c.add_argument("-o", "--output", default="sanitized", help="output folder (default ./sanitized)")
    c.add_argument("--strip-provenance", action="store_true",
                   help="also remove Content Credentials (C2PA) and AI-generated labels")
    c.add_argument("--keep-remote", action="store_true", help="keep remote images/stylesheets in HTML and Markdown")
    c.add_argument("--no-homoglyph-fix", action="store_true", help="don't replace look-alike letters")
    c.add_argument("--jpeg-quality", type=int, default=95, help="JPEG re-encode quality (default 95)")
    c.add_argument("--strip-icc", action="store_true", help="drop colour profiles too")
    c.add_argument("--force", action="store_true", help="write output even if a serious finding survives cleaning")


def _options(a: argparse.Namespace) -> Options:
    return Options(
        strip_provenance=getattr(a, "strip_provenance", False),
        strip_remote=not getattr(a, "keep_remote", False),
        fix_homoglyphs=not getattr(a, "no_homoglyph_fix", False),
        jpeg_quality=getattr(a, "jpeg_quality", 95),
        keep_icc=not getattr(a, "strip_icc", False),
        clamav=getattr(a, "clamav", False), yara_rules=getattr(a, "yara", None),
        watermark_key=getattr(a, "watermark_key", None), watermark_gamma=getattr(a, "watermark_gamma", 0.25),
        watermark_threshold=getattr(a, "watermark_threshold", 4.0),
        watermark_tokenizer=getattr(a, "watermark_tokenizer", "words"),
        max_size=getattr(a, "max_size", 200) * 1024 * 1024, force=getattr(a, "force", False),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="file-sanitizer",
        description="Find watermarks, hidden tracking and malware in photos and documents, and write clean copies. "
                    "Run with no arguments for guided mode.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")
    s = sub.add_parser("scan", help="report what's in the files without changing anything")
    _add_common(s)
    c = sub.add_parser("clean", help="write sanitized copies to an output folder (originals are never changed)")
    _add_common(c)
    _add_clean(c)
    c.add_argument("--report", metavar="FILE", help="also save the JSON report to FILE")
    c.add_argument("--open", action="store_true", help="open the output folder when done")
    w = sub.add_parser("watch", help="clean every new file that lands in a folder (e.g. Downloads)")
    w.add_argument("folder", help="folder to watch")
    _add_common(w, paths=False)
    _add_clean(w)
    w.add_argument("--interval", type=float, default=2.0, help="seconds between checks (default 2)")
    w.add_argument("--include-existing", action="store_true", help="also clean files already in the folder")
    w.add_argument("--no-recursive", action="store_true", help="don't watch sub-folders")
    e = sub.add_parser("explain", help="what each kind of finding means, in plain language")
    e.add_argument("name", nargs="?", help="a finding name such as gps or macros (omit to list them all)")
    _add_display(e)
    g = sub.add_parser("gui", help="open the desktop app (needs: pip install 'file-sanitizer[gui]')")
    g.add_argument("paths", nargs="*", help="files or folders to load straight away")
    wz = sub.add_parser("start", help="guided mode (the same as running with no arguments)")
    _add_display(wz)
    d = sub.add_parser("doctor", help="show which optional features are installed")
    _add_display(d)
    return parser


def make_display(a: argparse.Namespace) -> Display:
    plain = a.plain if getattr(a, "plain", None) is not None else wants_plain()
    color = False if getattr(a, "no_color", False) else None
    return Display(plain=bool(plain), theme=getattr(a, "theme", "default"), verbose=getattr(a, "verbose", False),
                   ascii_only=getattr(a, "ascii", False), explain=not getattr(a, "no_explain", False), color=color)


def _run_files(a: argparse.Namespace, d: Display) -> int:
    opts = _options(a)
    out = Path(a.output) if a.command == "clean" else None
    files = list(iter_files(a.paths, not a.no_recursive, skip=out,
                            on_missing=lambda raw: print(f"file-sanitizer: can't find {raw}. Check the spelling "
                                                         "or drag the file into the terminal.", file=sys.stderr)))
    reports: list[FileReport] = []
    if a.json:
        for path in files:
            reports.append(scan_path(path, opts) if out is None else clean_path(path, out, opts))
    else:
        with d.progress(len(files), "Cleaning" if out else "Checking") as step:
            for path in files:
                reports.append(scan_path(path, opts) if out is None else clean_path(path, out, opts))
                step(path.name)
        for i, rep in enumerate(reports, 1):
            d.file_report(rep, i, len(reports))
    data = [r.to_dict() for r in reports]
    html_path = str(htmlreport.write(a.html_report, reports, a.command, a.verbose)) if a.html_report else None
    if a.json:
        print(json.dumps(data, indent=2, default=str))
    elif reports:
        d.summary(reports, a.command, str(out) if out else None, html_path)
    if getattr(a, "report", None):
        Path(a.report).write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    if getattr(a, "open", False) and out and out.exists() and not open_folder(out):
        d.say(f"Couldn't open the folder automatically. It is {out}")
    if not reports:
        if not a.json:
            d.say("No files to check. Give a file or folder, for example: file-sanitizer scan photo.jpg")
        return 2
    if a.command == "scan":
        return 1 if any(r.max_severity >= Severity.HIGH for r in reports) else 0
    return 1 if any(r.action in ("skipped", "error") for r in reports) else 0


def _run_watch(a: argparse.Namespace, d: Display) -> int:
    from .watch import FolderWatcher
    folder = Path(a.folder).expanduser()
    if not folder.is_dir():
        d.say(f"{folder} isn't a folder I can find.")
        return 2
    out = Path(a.output).expanduser()
    count = {"n": 0}

    def show(rep: FileReport) -> None:
        count["n"] += 1
        d.file_report(rep)

    watcher = FolderWatcher(folder, out, _options(a), recursive=not a.no_recursive,
                            include_existing=a.include_existing, on_report=show)
    d.say(f"Watching {folder}. Clean copies of new files go to {out}. Press Ctrl+C to stop.")
    try:
        watcher.run(a.interval)
    except KeyboardInterrupt:
        pass
    d.say(f"Stopped watching. Cleaned {count['n']} file{'s' if count['n'] != 1 else ''}.")
    return 0


FEATURES = [
    ("pillow_heif", "HEIC/HEIF photos (iPhone)", "pip install 'file-sanitizer[heif]'"),
    ("imwatermark", "Stable Diffusion invisible watermark detection", "pip install 'file-sanitizer[watermark]'"),
    ("yara", "Custom YARA malware rules", "pip install 'file-sanitizer[yara]'"),
    ("transformers", "Model tokenizers for the AI-text watermark test", "pip install 'file-sanitizer[hf]'"),
    ("PySide6", "Desktop app (file-sanitizer gui)", "pip install 'file-sanitizer[gui]'"),
]


def _run_doctor(d: Display) -> int:
    d.say(f"File Sanitizer {__version__}, Python {sys.version.split()[0]}", "title")
    for mod, what, how in FEATURES:
        ok = importlib.util.find_spec(mod) is not None
        d.say(f"{'Installed' if ok else 'Not installed'}: {what}." + ("" if ok else f" To add it: {how}"),
              "tone.good" if ok else "muted")
    clam = shutil.which("clamdscan") or shutil.which("clamscan")
    d.say(f"{'Installed' if clam else 'Not installed'}: ClamAV antivirus (--clamav)."
          + ("" if clam else " Get it from your package manager or clamav.net"), "tone.good" if clam else "muted")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    argv = sys.argv[1:] if argv is None else argv
    a = parser.parse_args(argv)
    if a.command is None:
        if not sys.stdin.isatty():
            parser.print_help()
            return 2
        a = parser.parse_args(["start"])
    if a.command == "gui":
        from .gui import run as run_gui
        return run_gui(a.paths)
    d = make_display(a)
    if a.command == "start":
        from .wizard import Wizard
        return Wizard(d).run()
    if a.command == "explain":
        if a.name:
            d.explain_one(a.name)
        else:
            d.explain_list(all_categories())
        return 0
    if a.command == "doctor":
        return _run_doctor(d)
    if a.command == "watch":
        return _run_watch(a, d)
    return _run_files(a, d)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
