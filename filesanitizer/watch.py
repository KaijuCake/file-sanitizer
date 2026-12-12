"""Watch a folder and write a clean copy of every new file that lands in it.

Uses simple polling so it works everywhere with no extra packages. A file is only
cleaned once its size and modification time have stopped changing, so half-written
downloads are left alone until they finish.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Callable

from .engine import Options, clean_path
from .paths import iter_files
from .report import FileReport


class FolderWatcher:
    def __init__(self, folder: Path, outdir: Path, opts: Options | None = None, recursive: bool = True,
                 include_existing: bool = False, on_report: Callable[[FileReport], None] | None = None):
        self.folder = Path(folder)
        self.outdir = Path(outdir)
        self.opts = opts or Options()
        self.recursive = recursive
        self.on_report = on_report or (lambda rep: None)
        self._pending: dict[Path, tuple[int, int]] = {}
        self._done: dict[Path, tuple[int, int]] = {}
        if not include_existing:
            for p, sig in self._snapshot().items():
                self._done[p] = sig

    def _snapshot(self) -> dict[Path, tuple[int, int]]:
        snap = {}
        for p in iter_files([self.folder], self.recursive, skip=self.outdir):
            try:
                st = p.stat()
            except OSError:
                continue
            snap[p] = (st.st_size, st.st_mtime_ns)
        return snap

    def poll(self) -> list[FileReport]:
        """Check once. Returns reports for files cleaned during this poll."""
        reports = []
        snap = self._snapshot()
        for p, sig in snap.items():
            if self._done.get(p) == sig:
                continue
            if self._pending.get(p) == sig:  # unchanged since last look: finished writing
                rep = clean_path(p, self.outdir, self.opts)
                self._done[p] = sig
                self._pending.pop(p, None)
                reports.append(rep)
                self.on_report(rep)
            else:
                self._pending[p] = sig
        for p in list(self._pending):
            if p not in snap:
                del self._pending[p]
        return reports

    def run(self, interval: float = 2.0, stop: Callable[[], bool] = lambda: False) -> None:
        while not stop():
            self.poll()
            time.sleep(interval)
