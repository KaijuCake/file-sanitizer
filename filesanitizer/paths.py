"""Finding files, understanding dragged-in paths, and opening folders."""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Iterable, Iterator
from urllib.parse import unquote, urlparse

# Files that are still downloading or are editor/OS clutter.
TEMP_SUFFIXES = (".part", ".crdownload", ".download", ".tmp", ".partial", ".swp")
TEMP_NAMES = {".DS_Store", "Thumbs.db", "desktop.ini"}


def is_temp(p: Path) -> bool:
    return p.name in TEMP_NAMES or p.name.startswith("~$") or p.name.lower().endswith(TEMP_SUFFIXES)


def iter_files(paths: Iterable[str | Path], recursive: bool = True, skip: Path | None = None,
               on_missing=None) -> Iterator[Path]:
    """Yield files under ``paths``; folders are walked, symlinks and temp files skipped."""
    skip_r = skip.resolve() if skip else None
    for raw in paths:
        p = Path(raw).expanduser()
        if p.is_dir():
            it = p.rglob("*") if recursive else p.glob("*")
            for child in sorted(it):
                if not child.is_file() or child.is_symlink() or is_temp(child):
                    continue
                if skip_r and (skip_r == child.resolve().parent or skip_r in child.resolve().parents):
                    continue  # don't re-clean our own output when it sits inside the input folder
                yield child
        elif p.is_file():
            yield p
        elif on_missing:
            on_missing(str(raw))


def _from_uri(token: str) -> str:
    if token.startswith("file://"):
        u = urlparse(token)
        path = unquote(u.path)
        if os.name == "nt" and len(path) > 2 and path[0] == "/" and path[2] == ":":
            path = path[1:]
        return path
    return token


def parse_dropped(text: str) -> list[str]:
    """Turn what a terminal or window pastes when files are dragged in into a list of paths.

    Handles quoted paths, backslash-escaped spaces (macOS/Linux terminals), file:// URIs
    (some file managers) and several paths on one line or on separate lines. A single
    unquoted path that exists as typed is returned as is, even if it contains spaces.
    """
    text = text.strip().strip("\x00")
    if not text:
        return []
    if Path(_from_uri(text)).expanduser().exists():
        return [_from_uri(text)]
    out: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if Path(_from_uri(line)).expanduser().exists():
            out.append(_from_uri(line))
            continue
        try:
            tokens = shlex.split(line, posix=os.name != "nt")
        except ValueError:
            tokens = [line]
        for t in tokens:
            if os.name == "nt":
                t = t.strip('"')
            out.append(_from_uri(t))
    return out


def open_folder(path: str | Path) -> bool:
    """Open a folder in the system file manager. Returns False if that isn't possible."""
    p = str(Path(path).resolve())
    try:
        if sys.platform.startswith("win"):
            os.startfile(p)  # type: ignore[attr-defined]  # noqa: S606
        elif sys.platform == "darwin":
            subprocess.Popen(["open", p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
                return False
            subprocess.Popen(["xdg-open", p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except (OSError, FileNotFoundError):
        return False
