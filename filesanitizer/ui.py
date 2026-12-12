"""Terminal output: a rich, colourful view and a plain, screen-reader friendly view.

Both views say the same things in the same order. Meaning never depends on colour
alone: every severity and verdict is also spelled out in words, and the plain view
uses no box drawing, icons or tables so screen readers read it line by line.
"""

from __future__ import annotations

import os
import sys
from contextlib import contextmanager
from typing import IO, Iterator

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

from .explain import GROUP_LABELS, explain, safety_score, score_word, summarize, verdict
from .report import FileReport, Finding, Severity

THEMES = {
    "default": Theme({
        "sev.high": "bold red", "sev.medium": "bold yellow", "sev.low": "cyan", "sev.info": "dim",
        "tone.good": "bold green", "tone.warn": "bold yellow", "tone.bad": "bold red", "tone.neutral": "bold",
        "muted": "dim", "title": "bold", "accent": "bold magenta", "path": "underline",
    }),
    # Bright, bold colours only; no dim text, which is hard to read for low vision.
    "high-contrast": Theme({
        "sev.high": "bold bright_white on red", "sev.medium": "bold black on bright_yellow",
        "sev.low": "bold black on bright_cyan", "sev.info": "bold bright_white",
        "tone.good": "bold black on bright_green", "tone.warn": "bold black on bright_yellow",
        "tone.bad": "bold bright_white on red", "tone.neutral": "bold bright_white",
        "muted": "bright_white", "title": "bold bright_white", "accent": "bold bright_white", "path": "bold underline",
    }),
    "mono": Theme({k: "" for k in (
        "sev.high", "sev.medium", "sev.low", "sev.info", "tone.good", "tone.warn", "tone.bad", "tone.neutral",
        "muted", "title", "accent", "path")}),
}

SEV_WORD = {Severity.HIGH: "High", Severity.MEDIUM: "Medium", Severity.LOW: "Low", Severity.INFO: "Info"}
TONE_ICON = {"good": "✔", "warn": "⚠", "bad": "✖", "neutral": "•"}
TONE_ASCII = {"good": "OK", "warn": "!!", "bad": "XX", "neutral": "--"}
TYPE_NAMES = {
    "jpeg": "JPEG image", "png": "PNG image", "gif": "GIF image", "webp": "WebP image", "tiff": "TIFF image",
    "heif": "HEIC/HEIF image", "pdf": "PDF document", "docx": "Word document", "xlsx": "Excel workbook",
    "pptx": "PowerPoint deck", "zip": "ZIP archive", "ole": "legacy Office file", "executable": "program",
    "svg": "SVG drawing", "html": "web page", "markdown": "Markdown text", "text": "text file",
    "unknown": "unknown type",
}
# Provenance findings are always worth showing, even though they are "info".
ALWAYS_SHOW = {"c2pa", "c2pa-kept", "ai-label", "ai-label-kept", "ai-metadata", "invisible-watermark", "llm-watermark"}


def type_name(kind: str) -> str:
    return TYPE_NAMES.get(kind, kind)


def wants_plain(env: dict | None = None) -> bool:
    env = os.environ if env is None else env
    return env.get("FILE_SANITIZER_PLAIN", "").lower() in ("1", "true", "yes")


def visible_findings(rep: FileReport, verbose: bool) -> list[Finding]:
    shown = [f for f in rep.findings if verbose or f.severity > Severity.INFO or f.category in ALWAYS_SHOW]
    return sorted(shown, key=lambda f: (f.removed, -f.severity))


def _status(f: Finding, action: str) -> str | None:
    if action == "scanned":
        return None
    if f.removed:
        return "removed"
    if action in ("cleaned", "kept") and f.category in ALWAYS_SHOW | {"prompt-injection", "invisible-text"}:
        return "reported only"
    if action in ("cleaned", "kept", "skipped"):
        return "still there" if f.severity > Severity.INFO else "noted"
    return "noted"


def _all_details(f: Finding) -> list[str]:
    out = []
    for k, v in f.detail.items():
        if v in (None, "", []):
            continue
        if isinstance(v, (list, tuple)):
            v = "; ".join(str(x) for x in v)
        out.append(f"{k.replace('_', ' ')}: {v}")
    return out


def _key_detail(f: Finding) -> str | None:
    for k in ("decoded", "excerpts", "z_score", "fields", "signature", "rule"):
        if k in f.detail and f.detail[k] not in (None, "", []):
            v = f.detail[k]
            if isinstance(v, (list, tuple)):
                v = "; ".join(str(x) for x in v[:3])
            return f"{k.replace('_', ' ')}: {v}"
    return None


class Display:
    """Writes reports to a terminal in either the rich or the plain style."""

    def __init__(self, plain: bool = False, theme: str = "default", verbose: bool = False, ascii_only: bool = False,
                 explain: bool = True, file: IO[str] | None = None, color: bool | None = None, width: int | None = None):
        self.plain = plain
        self.verbose = verbose
        self.ascii = ascii_only
        self.explain = explain
        no_color = color is False or theme == "mono" or "NO_COLOR" in os.environ
        self.console = Console(
            file=file or sys.stdout, theme=THEMES["mono" if no_color else theme],
            no_color=no_color, highlight=False, emoji=False, width=width,
            force_terminal=None if file is None else False,
        )
        self.box = box.ASCII if ascii_only else box.ROUNDED

    # -- small helpers -----------------------------------------------------
    def _icon(self, tone: str) -> str:
        return (TONE_ASCII if self.ascii else TONE_ICON)[tone]

    def say(self, text: str, style: str = "") -> None:
        if self.plain:
            self.console.print(Text(text), soft_wrap=True)
        else:
            self.console.print(Text(text, style=style))

    def blank(self) -> None:
        self.console.print()

    # -- progress ----------------------------------------------------------
    @contextmanager
    def progress(self, total: int, verb: str = "Checking") -> Iterator:
        """Yields a function ``step(name)``. Silent in plain mode apart from one line."""
        if self.plain or total < 2 or not self.console.is_terminal:
            if self.plain and total > 1:
                self.say(f"{verb} {total} files.")
            yield lambda name: None
            return
        prog = Progress(SpinnerColumn(), TextColumn("[accent]{task.description}"), BarColumn(),
                        MofNCompleteColumn(), TimeElapsedColumn(), TextColumn("[muted]{task.fields[name]}"),
                        console=self.console, transient=True)
        with prog:
            task = prog.add_task(verb, total=total, name="")

            def step(name: str) -> None:
                prog.update(task, advance=1, name=name[-40:])
            yield step

    # -- one file ----------------------------------------------------------
    def file_report(self, rep: FileReport, index: int | None = None, total: int | None = None) -> None:
        (self._plain_file if self.plain else self._rich_file)(rep, index, total)

    def _plain_file(self, rep: FileReport, index: int | None, total: int | None) -> None:
        v = verdict(rep)
        score = safety_score(rep)
        pos = f"File {index} of {total}: " if index and total and total > 1 else "File: "
        self.say(f"{pos}{rep.path}, {type_name(rep.detected_type)}.")
        self.say(f"Verdict: {v.label}. {v.advice}")
        self.say(f"Safety score: {score} out of 100, {score_word(score)}.")
        shown = visible_findings(rep, self.verbose)
        if shown:
            self.say(f"Findings: {len(shown)}.")
            for i, f in enumerate(shown, 1):
                ex = explain(f.category)
                st = _status(f, rep.action)
                line = f"{i}. {SEV_WORD[f.severity]} severity{', ' + st if st else ''}. {f.message}."
                if self.explain and ex.why:
                    line += f" Why it matters: {ex.why}"
                self.say(line)
                for d in (_all_details(f) if self.verbose else [x for x in [_key_detail(f)] if x]):
                    self.say(f"   Detail, {d}")
        else:
            self.say("Findings: none.")
        if rep.output:
            self.say(f"Saved to: {rep.output}")
        if rep.error and rep.action != "error":
            self.say(f"Note: {rep.error}")
        self.blank()

    def _rich_file(self, rep: FileReport, index: int | None, total: int | None) -> None:
        v = verdict(rep)
        score = safety_score(rep)
        head = Text()
        head.append(f" {self._icon(v.tone)} {v.label} ", style=f"tone.{v.tone}")
        head.append(f"  {v.advice}")
        bar = Text()
        filled = round(score / 10)
        bar.append("Safety ", style="muted")
        bar.append(("#" if self.ascii else "█") * filled, style=f"tone.{'good' if score >= 70 else 'warn' if score >= 40 else 'bad'}")
        bar.append(("." if self.ascii else "░") * (10 - filled), style="muted")
        bar.append(f" {score}/100 ({score_word(score)})")
        parts: list = [head, bar]
        shown = visible_findings(rep, self.verbose)
        if shown:
            t = Table(box=None, show_header=True, header_style="title", pad_edge=False, expand=True)
            t.add_column("Level", no_wrap=True)
            t.add_column("What we found", ratio=3)
            if rep.action != "scanned":
                t.add_column("Status", no_wrap=True)
            for f in shown:
                ex = explain(f.category)
                what = Text(f.message, style="title" if f.severity >= Severity.MEDIUM else "")
                if self.explain and ex.why:
                    what.append(f"\n{ex.why}", style="muted")
                for d in (_all_details(f) if self.verbose else [x for x in [_key_detail(f)] if x]):
                    what.append(f"\n{d}", style="accent")
                status = _status(f, rep.action)
                row = [Text(SEV_WORD[f.severity].upper(), style=f"sev.{f.severity.name.lower()}"), what]
                if status:
                    row.append(Text(("[x] " if self.ascii else "✔ ") + status if status == "removed" else status,
                                    style="tone.good" if status == "removed" else "tone.bad"
                                    if status == "still there" else "muted"))
                t.add_row(*row)
            parts.append(t)
        else:
            parts.append(Text("Nothing found.", style="muted"))
        if rep.output:
            parts.append(Text.assemble(("Saved to ", "muted"), (rep.output, "path")))
        if rep.error and rep.action != "error":
            parts.append(Text(f"Note: {rep.error}", style="muted"))
        title = Text.assemble((f"{index}/{total}  " if index and total and total > 1 else "", "muted"),
                              (rep.path, "title"), (f"  {type_name(rep.detected_type)}", "muted"))
        self.console.print(Panel(Group(*parts), title=title, title_align="left", box=self.box,
                                 border_style=f"tone.{v.tone}" if v.tone != "neutral" else "muted", padding=(0, 1)))

    # -- end of run --------------------------------------------------------
    def summary(self, reports: list[FileReport], command: str, outdir: str | None = None,
                html_report: str | None = None) -> None:
        s = summarize(reports)
        n = s["files"]
        need = s["warn"] + s["bad"]
        files = f"{n} file{'s' if n != 1 else ''}"
        if command == "clean":
            headline = f"Done. Cleaned {files} and removed {s['removed']} item{'s' if s['removed'] != 1 else ''}."
        else:
            headline = f"Done. Checked {files}."
        detail = []
        if s["good"]:
            detail.append(f"{s['good']} look good")
        if need:
            detail.append(f"{need} need attention")
        if s["bad"]:
            detail.append(f"{s['bad']} may be dangerous")
        if s["neutral"]:
            detail.append(f"{s['neutral']} could not be checked or were skipped")
        tail = ", ".join(detail) + "." if detail else ""
        if self.plain:
            self.say(headline + (" " + tail[0].upper() + tail[1:] if tail else ""))
            if outdir and command == "clean":
                self.say(f"Clean copies are in: {outdir}")
            if html_report:
                self.say(f"Report saved to: {html_report}")
            if command == "scan" and need:
                self.say("Next step: run the clean command to make safe copies.")
            return
        if n > 1:
            t = Table(box=self.box, header_style="title", expand=False, title="Summary", title_style="title")
            t.add_column("File")
            t.add_column("Type", style="muted")
            t.add_column("Verdict")
            t.add_column("Score", justify="right")
            if command == "clean":
                t.add_column("Removed", justify="right")
            for r in reports:
                v = verdict(r)
                row = [Text(r.path, overflow="fold"), type_name(r.detected_type),
                       Text(f"{self._icon(v.tone)} {v.label}", style=f"tone.{v.tone}"), str(safety_score(r))]
                if command == "clean":
                    row.append(str(sum(1 for f in r.findings if f.removed)))
                t.add_row(*row)
            self.console.print(t)
        tone = "bad" if s["bad"] else "warn" if need else "good"
        msg = Text()
        msg.append(f" {self._icon(tone)} ", style=f"tone.{tone}")
        msg.append(headline, style="title")
        if tail:
            msg.append(" " + tail[0].upper() + tail[1:])
        if outdir and command == "clean":
            msg.append("\nClean copies: ", style="muted")
            msg.append(outdir, style="path")
        if html_report:
            msg.append("\nReport: ", style="muted")
            msg.append(html_report, style="path")
        if command == "scan" and need:
            msg.append("\nNext: ", style="muted")
            msg.append("file-sanitizer clean <files>", style="accent")
            msg.append(" makes safe copies. Your originals are never changed.", style="muted")
        self.console.print(msg)

    # -- explain -----------------------------------------------------------
    def explain_list(self, categories: list[str]) -> None:
        groups: dict[str, list[str]] = {}
        for c in categories:
            groups.setdefault(explain(c).group, []).append(c)
        for g in ("danger", "privacy", "hidden", "provenance", "info"):
            if g not in groups:
                continue
            if self.plain:
                self.say(f"{GROUP_LABELS[g]}:")
                for c in groups[g]:
                    ex = explain(c)
                    self.say(f"  {c}: {ex.title}. {ex.why} {ex.fix}")
                self.blank()
            else:
                t = Table(box=self.box, title=GROUP_LABELS[g], title_style="title", show_header=False, expand=True)
                t.add_column("Name", style="accent", no_wrap=True)
                t.add_column("Meaning", ratio=3)
                for c in groups[g]:
                    ex = explain(c)
                    t.add_row(c, Text.assemble((ex.title, "title"), "\n", ex.why, "\n", (ex.fix, "muted")))
                self.console.print(t)

    def explain_one(self, category: str) -> None:
        ex = explain(category)
        if self.plain:
            self.say(f"{ex.title} ({category}).")
            self.say(f"Why it matters: {ex.why}")
            self.say(f"What cleaning does: {ex.fix}")
            return
        self.console.print(Panel(Group(Text("Why it matters", style="title"), Text(ex.why), Text(""),
                                       Text("What cleaning does", style="title"), Text(ex.fix)),
                                 title=Text(f"{ex.title}  ({category})", style="title"), title_align="left",
                                 box=self.box, border_style="accent"))
