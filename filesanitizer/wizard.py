"""Guided mode: run ``file-sanitizer`` with no arguments and answer a few questions.

Every question has a sensible default (just press Enter), choices are numbered so
they can be answered with one key, and every prompt is a single line of plain text
so screen readers announce it fully. Type ``q`` at any question to quit.
"""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from . import htmlreport
from .engine import Options, clean_path, scan_path
from .paths import iter_files, open_folder, parse_dropped
from .ui import Display


class Quit(Exception):
    pass


class Wizard:
    def __init__(self, display: Display, ask: Callable[[str], str] = input, opts: Options | None = None,
                 can_open: bool = True):
        self.d = display
        self._ask = ask
        self.opts = opts or Options()
        self.can_open = can_open

    # -- prompts -------------------------------------------------------------
    def ask(self, prompt: str) -> str:
        try:
            ans = self._ask(prompt + " ")
        except EOFError as e:
            raise Quit from e
        if ans.strip().lower() in ("q", "quit", "exit"):
            raise Quit
        return ans.strip()

    def yes_no(self, prompt: str, default: bool) -> bool:
        hint = "Y/n" if default else "y/N"
        while True:
            ans = self.ask(f"{prompt} ({hint}):").lower()
            if not ans:
                return default
            if ans in ("y", "yes"):
                return True
            if ans in ("n", "no"):
                return False
            self.d.say("Please answer y for yes or n for no.")

    def choose(self, prompt: str, options: list[str], default: int = 1) -> int:
        self.d.say(prompt)
        for i, o in enumerate(options, 1):
            self.d.say(f"  {i}. {o}{'  (default)' if i == default else ''}")
        while True:
            ans = self.ask(f"Type a number from 1 to {len(options)}, or press Enter for {default}:")
            if not ans:
                return default
            if ans.isdigit() and 1 <= int(ans) <= len(options):
                return int(ans)
            self.d.say(f"That isn't one of the choices. Type a number from 1 to {len(options)}.")

    # -- flow ----------------------------------------------------------------
    def welcome(self) -> None:
        if self.d.plain:
            self.d.say("File Sanitizer, guided mode.")
            self.d.say("I'll check photos and documents for hidden tracking, watermarks and malware, "
                       "and can make clean copies. Your original files are never changed. Type q to quit at any time.")
        else:
            from rich.panel import Panel
            from rich.text import Text
            body = Text.assemble(
                ("File Sanitizer\n", "title"),
                "Checks photos and documents for hidden tracking, watermarks and malware, and makes clean copies.\n",
                ("Your original files are never changed. Type q to quit at any time.", "muted"))
            self.d.console.print(Panel(body, box=self.d.box, border_style="accent", padding=(1, 2)))
        self.d.blank()

    def get_paths(self) -> list[Path]:
        while True:
            raw = self.ask("Drag files or a folder into this window, or type a path, then press Enter:")
            if not raw:
                self.d.say("Tip: you can drag a file from your file manager straight into this window.")
                continue
            given = parse_dropped(raw)
            missing = [p for p in given if not Path(p).expanduser().exists()]
            if missing:
                self.d.say(f"I can't find {missing[0]}. Check the spelling, or drag the file in instead.")
                continue
            files = list(iter_files(given))
            if not files:
                self.d.say("That folder has no files in it. Try another one.")
                continue
            return [Path(p).expanduser() for p in given]

    def run_once(self) -> None:
        given = self.get_paths()
        files = list(iter_files(given))
        self.d.say(f"Found {len(files)} file{'s' if len(files) != 1 else ''}.")
        mode = self.choose("What would you like to do?",
                           ["Make clean copies (recommended)", "Just check them, change nothing"])
        outdir = None
        if mode == 1:
            first = given[0]
            default_out = (first if first.is_dir() else first.parent) / "sanitized"
            ans = self.ask(f"Where should the clean copies go? Press Enter for {default_out}:")
            outdir = Path(ans).expanduser() if ans else default_out
        save_html = self.yes_no("Also save a report you can open in a web browser?", default=False)
        self.d.blank()

        reports = []
        files = list(iter_files(given, skip=outdir))
        with self.d.progress(len(files), "Cleaning" if outdir else "Checking") as step:
            for f in files:
                rep = clean_path(f, outdir, self.opts) if outdir else scan_path(f, self.opts)
                reports.append(rep)
                step(f.name)
        for i, rep in enumerate(reports, 1):
            self.d.file_report(rep, i, len(reports))
        html_path = None
        if save_html:
            base = outdir or (given[0] if given[0].is_dir() else given[0].parent)
            html_path = str(htmlreport.write(Path(base) / "sanitizer-report.html", reports,
                                             "clean" if outdir else "scan"))
        self.d.summary(reports, "clean" if outdir else "scan", str(outdir) if outdir else None, html_path)
        self.d.blank()
        if outdir and self.can_open and outdir.exists() and self.yes_no("Open the folder with the clean copies?", True):
            if not open_folder(outdir):
                self.d.say(f"I couldn't open it from here. The folder is {outdir}")

    def run(self) -> int:
        try:
            self.welcome()
            while True:
                self.run_once()
                if not self.yes_no("Check more files?", default=False):
                    break
                self.d.blank()
        except (Quit, KeyboardInterrupt):
            self.d.blank()
        self.d.say("Bye. Your original files were not changed.")
        return 0
