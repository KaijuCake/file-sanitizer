"""Desktop app: ``file-sanitizer gui`` (needs ``pip install 'file-sanitizer[gui]'``).

Built on Qt (PySide6) because Qt exposes its widgets to screen readers on Windows
(UI Automation), macOS (VoiceOver) and Linux (AT-SPI/Orca). Everything works from
the keyboard, every control has an accessible name, meaning never depends on
colour alone, and there are light, dark and high-contrast themes plus adjustable
text size. Work runs on a background thread so the window never freezes.
"""

from __future__ import annotations

import sys
from html import escape
from pathlib import Path

try:
    from PySide6.QtCore import QObject, QSettings, Qt, QThread, QTimer, QUrl, Signal
    from PySide6.QtGui import (QAccessible, QAction, QColor, QDesktopServices, QFont, QKeySequence, QPalette,
                               QShortcut)
    from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QDialog, QDialogButtonBox,
                                   QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow,
                                   QMessageBox, QProgressBar, QPushButton, QSplitter, QStyleFactory,
                                   QTableWidget, QTableWidgetItem, QTextBrowser, QVBoxLayout, QWidget)
except ImportError:  # pragma: no cover - exercised only without the extra
    QObject = None  # type: ignore[assignment]

from . import __version__, htmlreport
from .engine import Options, clean_path, scan_path
from .explain import GROUP_LABELS, all_categories, explain, safety_score, score_word, summarize, verdict
from .paths import iter_files, open_folder
from .report import FileReport
from .ui import SEV_WORD, _key_detail, _status, type_name, visible_findings

APP = "File Sanitizer"

# Each theme: window, panel, text, muted, accent, accent-text, good, warn, bad, border, focus
THEMES = {
    "Light": dict(window="#f6f6fa", panel="#ffffff", text="#17171f", muted="#5a5a6e", accent="#5b3cc4",
                  accent_text="#ffffff", good="#0b7a3e", warn="#8a5a00", bad="#b3261e", border="#d6d6e2",
                  focus="#5b3cc4", drop="#efeafd"),
    "Dark": dict(window="#121219", panel="#1c1c27", text="#ececf3", muted="#a6a6bc", accent="#9d85ff",
                 accent_text="#111118", good="#6fe3a0", warn="#ffd27a", bad="#ff8f87", border="#33334a",
                 focus="#b9a6ff", drop="#231d3d"),
    # WCAG AAA-level contrast: pure black and white, yellow focus and selection, thick borders.
    "High contrast": dict(window="#000000", panel="#000000", text="#ffffff", muted="#ffffff", accent="#ffff00",
                          accent_text="#000000", good="#00ff66", warn="#ffff00", bad="#ff6666", border="#ffffff",
                          focus="#00ffff", drop="#000000"),
}
TONE_SYMBOL = {"good": "✔", "warn": "⚠", "bad": "✖", "neutral": "•"}


def _system_theme() -> str:
    try:
        scheme = QApplication.styleHints().colorScheme()
        return "Dark" if scheme == Qt.ColorScheme.Dark else "Light"
    except AttributeError:  # older Qt
        return "Light"


# ---------------------------------------------------------------------------
# Background work
# ---------------------------------------------------------------------------

if QObject is not None:
    class Worker(QObject):
        progress = Signal(int, int, str)
        file_done = Signal(object)
        finished = Signal(list)

        def __init__(self, files: list[Path], outdir: Path | None, opts: Options):
            super().__init__()
            self.files, self.outdir, self.opts = files, outdir, opts
            self._stop = False

        def stop(self) -> None:
            self._stop = True

        def run(self) -> None:
            reports = []
            for i, f in enumerate(self.files, 1):
                if self._stop:
                    break
                self.progress.emit(i, len(self.files), f.name)
                try:
                    rep = clean_path(f, self.outdir, self.opts) if self.outdir else scan_path(f, self.opts)
                except Exception as e:  # never let one bad file kill the run
                    rep = FileReport(path=str(f), action="error", error=f"{type(e).__name__}: {e}")
                reports.append(rep)
                self.file_done.emit(rep)
            self.finished.emit(reports)

    class DropZone(QFrame):
        """A big, focusable target. Drop files here, or press Enter/Space to choose them."""
        dropped = Signal(list)
        activated = Signal()

        def __init__(self):
            super().__init__()
            self.setObjectName("dropZone")
            self.setAcceptDrops(True)
            self.setFocusPolicy(Qt.StrongFocus)
            self.setAccessibleName("Drop zone")
            self.setAccessibleDescription("Drop files or folders here, or press Enter to choose files.")
            lay = QVBoxLayout(self)
            lay.setContentsMargins(24, 22, 24, 22)
            self.big = QLabel("Drop photos, documents or folders here")
            self.big.setObjectName("dropTitle")
            self.big.setAlignment(Qt.AlignCenter)
            self.small = QLabel("or press Enter to choose files. Your originals are never changed.")
            self.small.setObjectName("muted")
            self.small.setAlignment(Qt.AlignCenter)
            self.small.setWordWrap(True)
            lay.addWidget(self.big)
            lay.addWidget(self.small)

        def _hover(self, on: bool) -> None:
            self.setProperty("hover", on)
            self.style().unpolish(self)
            self.style().polish(self)

        def dragEnterEvent(self, e):  # noqa: N802
            if e.mimeData().hasUrls():
                e.acceptProposedAction()
                self._hover(True)

        def dragLeaveEvent(self, e):  # noqa: N802
            self._hover(False)

        def dropEvent(self, e):  # noqa: N802
            self._hover(False)
            paths = [u.toLocalFile() for u in e.mimeData().urls() if u.isLocalFile()]
            if paths:
                self.dropped.emit(paths)

        def keyPressEvent(self, e):  # noqa: N802
            if e.key() in (Qt.Key_Return, Qt.Key_Enter, Qt.Key_Space):
                self.activated.emit()
            else:
                super().keyPressEvent(e)

        def mouseReleaseEvent(self, e):  # noqa: N802
            self.activated.emit()

    # -----------------------------------------------------------------------
    # Main window
    # -----------------------------------------------------------------------

    class MainWindow(QMainWindow):
        COLS = ["File", "Type", "Verdict", "Safety", "Removed"]

        def __init__(self):
            super().__init__()
            self.settings = QSettings("file-sanitizer", "file-sanitizer")
            self.setWindowTitle(APP)
            self.setAccessibleName(APP)
            screen = QApplication.primaryScreen()
            avail = screen.availableGeometry() if screen else None
            self.resize(min(1180, avail.width() - 40) if avail else 1180, min(860, avail.height() - 40) if avail else 860)
            self.paths: list[str] = []
            self.reports: list[FileReport] = []
            self.last_command = "scan"
            self.thread: QThread | None = None
            self.worker = None
            self.base_pt = QApplication.font().pointSizeF() or 10.0
            self.scale = float(self.settings.value("text_scale", 1.0))
            self.theme_name = str(self.settings.value("theme", "System"))
            self._build()
            self._menus()
            self.apply_theme()
            self._refresh_paths()

        # -- layout ----------------------------------------------------------
        def _build(self) -> None:
            root = QWidget()
            self.setCentralWidget(root)
            outer = QVBoxLayout(root)
            outer.setContentsMargins(20, 16, 20, 12)
            outer.setSpacing(12)

            title = QLabel(APP)
            title.setObjectName("appTitle")
            tagline = QLabel("Finds hidden tracking, watermarks and malware in photos and documents, "
                             "and makes clean copies you can share.")
            tagline.setObjectName("muted")
            tagline.setWordWrap(True)
            outer.addWidget(title)
            outer.addWidget(tagline)

            self.drop = DropZone()
            self.drop.dropped.connect(self.add_paths)
            self.drop.activated.connect(self.choose_files)
            outer.addWidget(self.drop)

            row = QHBoxLayout()
            self.btn_files = QPushButton("&Add files…")
            self.btn_files.setAccessibleDescription("Choose files to check. Shortcut Control O.")
            self.btn_files.clicked.connect(self.choose_files)
            self.btn_folder = QPushButton("Add f&older…")
            self.btn_folder.setAccessibleDescription("Choose a folder to check. Shortcut Control Shift O.")
            self.btn_folder.clicked.connect(self.choose_folder)
            self.btn_clear = QPushButton("C&lear list")
            self.btn_clear.clicked.connect(self.clear)
            self.selected = QLabel()
            self.selected.setObjectName("muted")
            self.selected.setAccessibleName("Selected files")
            for w in (self.btn_files, self.btn_folder, self.btn_clear):
                row.addWidget(w)
            row.addWidget(self.selected, 1)
            outer.addLayout(row)

            # options
            opt = QFrame()
            opt.setObjectName("card")
            ol = QVBoxLayout(opt)
            ol.setContentsMargins(14, 10, 14, 10)
            orow = QHBoxLayout()
            out_label = QLabel("Save clean copies &to:")
            self.out_edit = QLineEdit(str(self.settings.value("outdir", str(Path.home() / "Sanitized"))))
            self.out_edit.setAccessibleName("Output folder")
            out_label.setBuddy(self.out_edit)
            btn_out = QPushButton("Bro&wse…")
            btn_out.setAccessibleName("Browse for output folder")
            btn_out.clicked.connect(self.choose_outdir)
            orow.addWidget(out_label)
            orow.addWidget(self.out_edit, 1)
            orow.addWidget(btn_out)
            ol.addLayout(orow)
            crow = QHBoxLayout()
            self.chk_prov = QCheckBox("&Keep Content Credentials and AI labels (recommended)")
            self.chk_prov.setChecked(self.settings.value("keep_provenance", True, type=bool))
            self.chk_prov.setAccessibleDescription(
                "Provenance records help people check where a file came from. Leave this on unless you have a reason.")
            self.chk_remote = QCheckBox("Block &remote images in web pages")
            self.chk_remote.setChecked(self.settings.value("strip_remote", True, type=bool))
            self.chk_glyph = QCheckBox("Fix look-alike &letters")
            self.chk_glyph.setChecked(self.settings.value("fix_homoglyphs", True, type=bool))
            for c in (self.chk_prov, self.chk_remote, self.chk_glyph):
                crow.addWidget(c)
            crow.addStretch(1)
            ol.addLayout(crow)
            outer.addWidget(opt)

            arow = QHBoxLayout()
            self.btn_scan = QPushButton("&Check files")
            self.btn_scan.setAccessibleDescription("Report what is in the files without changing anything. "
                                                   "Shortcut F5.")
            self.btn_scan.clicked.connect(lambda: self.start(False))
            self.btn_clean = QPushButton("&Make clean copies")
            self.btn_clean.setObjectName("primary")
            self.btn_clean.setDefault(True)
            self.btn_clean.setAccessibleDescription("Write clean copies to the output folder. Shortcut Control "
                                                    "Enter.")
            self.btn_clean.clicked.connect(lambda: self.start(True))
            self.btn_stop = QPushButton("Stop")
            self.btn_stop.setEnabled(False)
            self.btn_stop.clicked.connect(self.stop)
            self.progress = QProgressBar()
            self.progress.setAccessibleName("Progress")
            self.progress.setTextVisible(False)  # text lives in a label so it stays readable in every theme
            self.progress.setValue(0)
            self.progress_label = QLabel("Ready")
            self.progress_label.setObjectName("muted")
            pcol = QVBoxLayout()
            pcol.setSpacing(4)
            pcol.addWidget(self.progress_label)
            pcol.addWidget(self.progress)
            arow.addWidget(self.btn_scan)
            arow.addWidget(self.btn_clean)
            arow.addWidget(self.btn_stop)
            arow.addSpacing(8)
            arow.addLayout(pcol, 1)
            outer.addLayout(arow)

            self.banner = QLabel("Add some files to get started.")
            self.banner.setObjectName("banner")
            self.banner.setWordWrap(True)
            self.banner.setAccessibleName("Status")
            self.banner.setTextInteractionFlags(Qt.TextSelectableByKeyboard | Qt.TextSelectableByMouse)
            self.banner.setFocusPolicy(Qt.StrongFocus)
            outer.addWidget(self.banner)

            split = QSplitter(Qt.Horizontal)
            self.table = QTableWidget(0, len(self.COLS))
            self.table.setHorizontalHeaderLabels(self.COLS)
            self.table.setAccessibleName("Results")
            self.table.setAccessibleDescription("One row per file. Select a row to read its details.")
            self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
            self.table.setSelectionMode(QAbstractItemView.SingleSelection)
            self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
            self.table.verticalHeader().setVisible(False)
            self.table.setAlternatingRowColors(True)
            self.table.setTabKeyNavigation(False)
            self.table.setWordWrap(False)
            self.table.setSortingEnabled(True)
            h = self.table.horizontalHeader()
            h.setSortIndicator(3, Qt.AscendingOrder)  # worst files first
            h.setSortIndicatorShown(True)
            h.setSectionResizeMode(0, QHeaderView.Stretch)
            for i in range(1, len(self.COLS)):
                h.setSectionResizeMode(i, QHeaderView.ResizeToContents)
            self.table.itemSelectionChanged.connect(self.show_details)
            self.table.cellActivated.connect(self.open_selected)
            self.details = QTextBrowser()
            self.details.setOpenLinks(False)
            self.details.setOpenExternalLinks(False)
            self.details.setAccessibleName("Details")
            self.details.setPlaceholderText("Select a file to see what was found and what it means.")
            split.addWidget(self.table)
            split.addWidget(self.details)
            split.setSizes([560, 520])
            outer.addWidget(split, 1)

            brow = QHBoxLayout()
            self.btn_open = QPushButton("&Open clean folder")
            self.btn_open.setEnabled(False)
            self.btn_open.clicked.connect(self.open_outdir)
            self.btn_report = QPushButton("&Save report…")
            self.btn_report.setEnabled(False)
            self.btn_report.setAccessibleDescription("Save an accessible web page report. Shortcut Control S.")
            self.btn_report.clicked.connect(self.save_report)
            brow.addStretch(1)
            brow.addWidget(self.btn_open)
            brow.addWidget(self.btn_report)
            outer.addLayout(brow)

            self.statusBar().showMessage("Tip: press F1 for keyboard shortcuts.")
            self.setAcceptDrops(True)

            QShortcut(QKeySequence("Ctrl+Return"), self, activated=lambda: self.start(True))
            QShortcut(QKeySequence("Ctrl+Enter"), self, activated=lambda: self.start(True))
            QShortcut(QKeySequence("F5"), self, activated=lambda: self.start(False))
            QShortcut(QKeySequence("Escape"), self, activated=self.stop)
            QShortcut(QKeySequence("Ctrl+L"), self, activated=lambda: self.table.setFocus())
            QShortcut(QKeySequence("Ctrl+D"), self, activated=lambda: self.details.setFocus())

        def _menus(self) -> None:
            mb = self.menuBar()
            m = mb.addMenu("&File")
            self._act(m, "Add &files…", "Ctrl+O", self.choose_files)
            self._act(m, "Add f&older…", "Ctrl+Shift+O", self.choose_folder)
            m.addSeparator()
            self._act(m, "&Save report…", "Ctrl+S", self.save_report)
            self._act(m, "&Open clean folder", "Ctrl+Shift+E", self.open_outdir)
            m.addSeparator()
            self._act(m, "&Quit", "Ctrl+Q", self.close)
            v = mb.addMenu("&View")
            self._act(v, "&Bigger text", "Ctrl+=", lambda: self.zoom(1.1))
            self._act(v, "Bigger text", "Ctrl++", lambda: self.zoom(1.1), visible=False)
            self._act(v, "&Smaller text", "Ctrl+-", lambda: self.zoom(1 / 1.1))
            self._act(v, "&Reset text size", "Ctrl+0", lambda: self.zoom(None))
            v.addSeparator()
            tm = v.addMenu("&Theme")
            for name in ["System", *THEMES]:
                a = QAction(name, self, checkable=True)
                a.setChecked(name == self.theme_name)
                a.triggered.connect(lambda _=False, n=name: self.set_theme(n))
                tm.addAction(a)
            self.theme_actions = tm.actions()
            self._act(v, "&High contrast on or off", "Ctrl+Shift+H", self.toggle_contrast)
            hm = mb.addMenu("&Help")
            self._act(hm, "&Keyboard shortcuts", "F1", self.show_shortcuts)
            self._act(hm, "&What the findings mean", "Shift+F1", self.show_glossary)
            self._act(hm, "&About", None, self.show_about)

        def _act(self, menu, text, keys, fn, visible=True):
            a = QAction(text, self)
            if keys:
                a.setShortcut(QKeySequence(keys))
            a.triggered.connect(fn)
            if visible:
                menu.addAction(a)
            else:
                self.addAction(a)
            return a

        # -- theme and text size ---------------------------------------------
        def colors(self) -> dict:
            name = _system_theme() if self.theme_name == "System" else self.theme_name
            return THEMES[name]

        def set_theme(self, name: str) -> None:
            self.theme_name = name
            self.settings.setValue("theme", name)
            for a in self.theme_actions:
                a.setChecked(a.text() == name)
            self.apply_theme()
            self.announce(f"{name} theme.")

        def toggle_contrast(self) -> None:
            self.set_theme("System" if self.theme_name == "High contrast" else "High contrast")

        def zoom(self, factor: float | None) -> None:
            self.scale = 1.0 if factor is None else min(2.5, max(0.8, self.scale * factor))
            self.settings.setValue("text_scale", self.scale)
            self.apply_theme()
            self.announce(f"Text size {round(self.scale * 100)} percent.")

        def apply_theme(self) -> None:
            c = self.colors()
            hc = self.theme_name == "High contrast"
            pt = self.base_pt * self.scale
            f = QFont(QApplication.font())
            f.setPointSizeF(pt)
            QApplication.setFont(f)
            pal = QPalette()
            for role, key in ((QPalette.Window, "window"), (QPalette.Base, "panel"), (QPalette.AlternateBase,
                              "window"), (QPalette.Text, "text"), (QPalette.WindowText, "text"),
                              (QPalette.Button, "panel"), (QPalette.ButtonText, "text"),
                              (QPalette.Highlight, "accent"), (QPalette.HighlightedText, "accent_text"),
                              (QPalette.ToolTipBase, "panel"), (QPalette.ToolTipText, "text"),
                              (QPalette.PlaceholderText, "muted")):
                pal.setColor(role, QColor(c[key]))
            QApplication.setPalette(pal)
            bw = 2 if hc else 1
            self.setStyleSheet(f"""
                QWidget {{ color: {c['text']}; font-size: {pt:.1f}pt; }}
                QMainWindow, QWidget#root {{ background: {c['window']}; }}
                QLabel#appTitle {{ font-size: {pt * 2:.1f}pt; font-weight: 700; }}
                QLabel#muted {{ color: {c['muted']}; }}
                QLabel#dropTitle {{ font-size: {pt * 1.4:.1f}pt; font-weight: 600; }}
                QFrame#dropZone {{ background: {c['drop']}; border: {bw + 1}px dashed {c['accent']};
                                   border-radius: 14px; }}
                QFrame#dropZone[hover="true"] {{ border-style: solid; background: {c['panel']}; }}
                QFrame#dropZone:focus {{ border: 3px solid {c['focus']}; }}
                QFrame#card {{ background: {c['panel']}; border: {bw}px solid {c['border']}; border-radius: 10px; }}
                QLabel#banner {{ background: {c['panel']}; border: {bw}px solid {c['border']}; border-radius: 10px;
                                 padding: 10px 14px; font-weight: 600; }}
                QLabel#banner:focus {{ border: 3px solid {c['focus']}; }}
                QPushButton {{ background: {c['panel']}; border: {bw}px solid {c['border']}; border-radius: 8px;
                               padding: 7px 16px; }}
                QPushButton:hover {{ border-color: {c['accent']}; }}
                QPushButton:focus {{ border: 3px solid {c['focus']}; }}
                QPushButton:disabled {{ color: {c['muted']}; }}
                QPushButton#primary {{ background: {c['accent']}; color: {c['accent_text']}; font-weight: 700;
                                       border-color: {c['accent']}; }}
                QPushButton#primary:focus {{ border: 3px solid {c['focus'] if not hc else '#ffffff'}; }}
                QLineEdit, QTextBrowser, QTableWidget {{ background: {c['panel']}; border: {bw}px solid
                               {c['border']}; border-radius: 8px; padding: 4px; }}
                QLineEdit:focus, QTextBrowser:focus, QTableWidget:focus, QCheckBox:focus {{
                               border: 3px solid {c['focus']}; }}
                QCheckBox {{ padding: 4px; border: 3px solid transparent; border-radius: 6px; }}
                QHeaderView::section {{ background: {c['window']}; color: {c['text']}; padding: 6px;
                               border: none; border-bottom: {bw}px solid {c['border']}; font-weight: 600; }}
                QTableWidget {{ gridline-color: {c['border']}; selection-background-color: {c['accent']};
                               selection-color: {c['accent_text']}; }}
                QProgressBar {{ background: {c['panel']}; border: {bw}px solid {c['border']}; border-radius: 8px;
                               max-height: 10px; min-height: 10px; }}
                QProgressBar::chunk {{ background: {c['accent']}; border-radius: 4px; }}
                QMenuBar, QMenu, QStatusBar {{ background: {c['window']}; }}
                QMenu::item:selected, QMenuBar::item:selected {{ background: {c['accent']};
                               color: {c['accent_text']}; }}
            """)
            self.centralWidget().setObjectName("root")
            self._fill_table()
            self.show_details()

        # -- announcements -------------------------------------------------
        def announce(self, text: str) -> None:
            """Show a status message and ask screen readers to read it out."""
            self.statusBar().showMessage(text, 8000)
            try:
                from PySide6.QtGui import QAccessibleAnnouncementEvent  # Qt 6.8+
                QAccessible.updateAccessibility(QAccessibleAnnouncementEvent(self.banner, text))
            except Exception:  # noqa: BLE001 - older Qt or no accessibility bridge
                pass

        # -- choosing files --------------------------------------------------
        def choose_files(self) -> None:
            files, _ = QFileDialog.getOpenFileNames(self, "Choose files to check", str(Path.home()))
            if files:
                self.add_paths(files)

        def choose_folder(self) -> None:
            d = QFileDialog.getExistingDirectory(self, "Choose a folder to check", str(Path.home()))
            if d:
                self.add_paths([d])

        def choose_outdir(self) -> None:
            d = QFileDialog.getExistingDirectory(self, "Choose where clean copies go", self.out_edit.text())
            if d:
                self.out_edit.setText(d)

        def dragEnterEvent(self, e):  # noqa: N802
            if e.mimeData().hasUrls():
                e.acceptProposedAction()

        def dropEvent(self, e):  # noqa: N802
            self.add_paths([u.toLocalFile() for u in e.mimeData().urls() if u.isLocalFile()])

        def add_paths(self, paths: list[str]) -> None:
            new = [p for p in paths if p and p not in self.paths]
            self.paths.extend(new)
            self._refresh_paths()
            n = len(self._files())
            self.announce(f"Added {len(new)} item{'s' if len(new) != 1 else ''}. {n} file{'s' if n != 1 else ''} "
                          "ready. Press Control Enter to make clean copies, or F5 to just check.")

        def clear(self) -> None:
            self.paths = []
            self.reports = []
            self._refresh_paths()
            self._fill_table()
            self.details.clear()
            self.banner.setText("Add some files to get started.")
            self.announce("List cleared.")

        def _files(self, skip: Path | None = None) -> list[Path]:
            return list(iter_files(self.paths, skip=skip))

        def _refresh_paths(self) -> None:
            n = len(self._files())
            if not self.paths:
                self.selected.setText("No files yet")
            else:
                names = ", ".join(Path(p).name for p in self.paths[:3]) + ("…" if len(self.paths) > 3 else "")
                self.selected.setText(f"{n} file{'s' if n != 1 else ''} ready: {names}")
            for b in (self.btn_scan, self.btn_clean):
                b.setEnabled(n > 0 and self.thread is None)

        # -- running ---------------------------------------------------------
        def options(self) -> Options:
            return Options(strip_provenance=not self.chk_prov.isChecked(), strip_remote=self.chk_remote.isChecked(),
                           fix_homoglyphs=self.chk_glyph.isChecked())

        def start(self, clean: bool) -> None:
            if self.thread is not None:
                return
            outdir = Path(self.out_edit.text()).expanduser() if clean else None
            files = self._files(skip=outdir)
            if not files:
                self.announce("Add some files first.")
                return
            for k, v in (("outdir", self.out_edit.text()), ("keep_provenance", self.chk_prov.isChecked()),
                         ("strip_remote", self.chk_remote.isChecked()), ("fix_homoglyphs", self.chk_glyph.isChecked())):
                self.settings.setValue(k, v)
            self.last_command = "clean" if clean else "scan"
            self.reports = []
            self._fill_table()
            self.progress.setRange(0, len(files))
            self.progress.setValue(0)
            self.banner.setText(f"{'Cleaning' if clean else 'Checking'} {len(files)} files…")
            self.thread = QThread(self)
            self.worker = Worker(files, outdir, self.options())
            self.worker.moveToThread(self.thread)
            self.thread.started.connect(self.worker.run)
            self.worker.progress.connect(self.on_progress)
            self.worker.file_done.connect(self.on_file)
            self.worker.finished.connect(self.on_finished)
            self.worker.finished.connect(self.thread.quit)
            self.thread.finished.connect(self._thread_done)
            self._busy(True)
            self.thread.start()

        def stop(self) -> None:
            if self.worker:
                self.worker.stop()
                self.announce("Stopping after the current file.")

        def _busy(self, busy: bool) -> None:
            self.btn_stop.setEnabled(busy)
            for w in (self.btn_scan, self.btn_clean, self.btn_files, self.btn_folder, self.btn_clear, self.drop):
                w.setEnabled(not busy)

        def on_progress(self, i: int, n: int, name: str) -> None:
            self.progress.setValue(i - 1)
            text = f"{'Cleaning' if self.last_command == 'clean' else 'Checking'} {i} of {n}: {name}"
            self.progress_label.setText(text)
            self.progress.setAccessibleDescription(text)

        def on_file(self, rep: FileReport) -> None:
            self.reports.append(rep)
            self._add_row(rep)
            self.progress.setValue(len(self.reports))

        def on_finished(self, reports: list) -> None:
            self.reports = reports
            s = summarize(reports)
            need = s["warn"] + s["bad"]
            if self.last_command == "clean":
                msg = (f"Done. Cleaned {s['files']} files and removed {s['removed']} items. "
                       f"{s['good']} ready to share" + (f", {need} need attention." if need else "."))
            else:
                msg = (f"Done. Checked {s['files']} files. {s['good']} look good"
                       + (f", {need} need attention" if need else "")
                       + (f", {s['bad']} may be dangerous." if s['bad'] else ".")
                       + (" Press Make clean copies to fix them." if need else ""))
            self.banner.setText(msg)
            self.progress_label.setText("Done")
            self.progress.setValue(self.progress.maximum())
            self.btn_report.setEnabled(bool(reports))
            self.btn_open.setEnabled(self.last_command == "clean")
            self.announce(msg)
            if self.table.rowCount():
                self.table.selectRow(0)

        def _thread_done(self) -> None:
            self.thread.deleteLater()
            self.thread = None
            self.worker = None
            self._busy(False)
            self._refresh_paths()
            if getattr(self, "_close_when_done", False):
                QTimer.singleShot(0, self.close)

        # -- results ---------------------------------------------------------
        def _fill_table(self) -> None:
            self.table.setSortingEnabled(False)
            self.table.setRowCount(0)
            for i, rep in enumerate(self.reports):
                self._add_row(rep, i)
            self.table.setSortingEnabled(True)

        def _add_row(self, rep: FileReport, index: int | None = None) -> None:
            index = len(self.reports) - 1 if index is None else index
            sorting = self.table.isSortingEnabled()
            self.table.setSortingEnabled(False)
            c = self.colors()
            v = verdict(rep)
            score = safety_score(rep)
            r = self.table.rowCount()
            self.table.insertRow(r)
            removed = sum(1 for f in rep.findings if f.removed)
            cells = [Path(rep.path).name, type_name(rep.detected_type), f"{TONE_SYMBOL[v.tone]}  {v.label}",
                     score, removed if self.last_command == "clean" else "–"]
            for col, value in enumerate(cells):
                text = str(value)
                it = QTableWidgetItem()
                it.setData(Qt.DisplayRole, value)  # numbers sort as numbers
                if col == 0:
                    it.setData(Qt.UserRole, index)
                it.setToolTip(rep.path if col == 0 else v.advice if col == 2 else "")
                if col == 2:
                    it.setForeground(QColor(c[{"good": "good", "warn": "warn", "bad": "bad"}.get(v.tone, "text")]))
                    f = it.font()
                    f.setBold(True)
                    it.setFont(f)
                if col in (3, 4):
                    it.setTextAlignment(Qt.AlignCenter)
                # screen readers read this instead of the symbol
                it.setData(Qt.AccessibleTextRole, {2: f"Verdict {v.label}", 3: f"Safety score {score} out of 100",
                                                   }.get(col, text))
                self.table.setItem(r, col, it)
            self.table.setSortingEnabled(sorting)

        def current_report(self) -> FileReport | None:
            rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
            if not rows:
                return None
            return self._report_at(rows[0].row())

        def _report_at(self, row: int) -> FileReport | None:
            item = self.table.item(row, 0)
            idx = item.data(Qt.UserRole) if item else None
            return self.reports[idx] if isinstance(idx, int) and idx < len(self.reports) else None

        def show_details(self) -> None:
            rep = self.current_report()
            if rep is None:
                self.details.clear()
                return
            self.details.setHtml(self.details_html(rep))

        def details_html(self, rep: FileReport) -> str:
            c = self.colors()
            v = verdict(rep)
            score = safety_score(rep)
            tone = {"good": c["good"], "warn": c["warn"], "bad": c["bad"]}.get(v.tone, c["text"])
            out = [f"<h2 style='margin:0'>{escape(Path(rep.path).name)}</h2>",
                   f"<p style='color:{c['muted']}'>{escape(type_name(rep.detected_type))} · {escape(rep.path)}</p>",
                   f"<p><b style='color:{tone}'>{TONE_SYMBOL[v.tone]} {escape(v.label)}.</b> {escape(v.advice)}</p>",
                   f"<p>Safety score: <b>{score} out of 100</b> ({score_word(score)})</p>"]
            if rep.output:
                out.append(f"<p>Clean copy: {escape(rep.output)}</p>")
            if rep.error:
                out.append(f"<p>Note: {escape(rep.error)}</p>")
            shown = visible_findings(rep, False)
            if not shown:
                out.append("<p>Nothing found.</p>")
            for f in shown:
                ex = explain(f.category)
                st = _status(f, rep.action)
                sev_c = {"HIGH": c["bad"], "MEDIUM": c["warn"], "LOW": c["accent"]}.get(f.severity.name, c["muted"])
                out.append(f"<h3 style='margin-bottom:2px'><span style='color:{sev_c}'>{SEV_WORD[f.severity]}"
                           f"</span> · {escape(ex.title)}{' · ' + escape(st) if st else ''}</h3>")
                out.append(f"<p style='margin-top:2px'>{escape(f.message)}.<br>"
                           f"<span style='color:{c['muted']}'>Why it matters: {escape(ex.why)}<br>"
                           f"What cleaning does: {escape(ex.fix)}</span></p>")
                d = _key_detail(f)
                if d:
                    out.append(f"<p style='font-family:monospace'>{escape(d)}</p>")
            return "\n".join(out)

        def open_selected(self, row: int, _col: int) -> None:
            rep = self._report_at(row)
            if rep and rep.output:
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(Path(rep.output).parent)))

        def open_outdir(self) -> None:
            if not open_folder(self.out_edit.text()):
                QDesktopServices.openUrl(QUrl.fromLocalFile(self.out_edit.text()))

        def save_report(self) -> None:
            if not self.reports:
                return
            default = str(Path(self.out_edit.text()) / "sanitizer-report.html")
            path, _ = QFileDialog.getSaveFileName(self, "Save report", default, "Web page (*.html)")
            if path:
                htmlreport.write(path, self.reports, self.last_command)
                self.announce(f"Report saved to {path}")

        # -- help ------------------------------------------------------------
        def _text_dialog(self, title: str, html: str) -> None:
            dlg = QDialog(self)
            dlg.setWindowTitle(title)
            dlg.resize(720, 560)
            lay = QVBoxLayout(dlg)
            tb = QTextBrowser()
            tb.setAccessibleName(title)
            tb.setOpenLinks(False)
            tb.setHtml(html)
            lay.addWidget(tb)
            bb = QDialogButtonBox(QDialogButtonBox.Close)
            bb.rejected.connect(dlg.reject)
            lay.addWidget(bb)
            tb.setFocus()
            dlg.exec()

        def show_shortcuts(self) -> None:
            rows = [("Ctrl+O", "Add files"), ("Ctrl+Shift+O", "Add a folder"), ("Enter or Space on the drop zone",
                    "Choose files"), ("Ctrl+Enter", "Make clean copies"), ("F5", "Check files only"),
                    ("Esc", "Stop"), ("Ctrl+L", "Go to the results list"), ("Ctrl+D", "Go to the details"),
                    ("Ctrl+S", "Save a report"), ("Ctrl+Shift+E", "Open the clean folder"),
                    ("Ctrl+= and Ctrl+-", "Bigger and smaller text"), ("Ctrl+0", "Reset text size"),
                    ("Ctrl+Shift+H", "High contrast on or off"), ("Shift+F1", "What the findings mean"),
                    ("Alt + underlined letter", "Press that button"), ("Ctrl+Q", "Quit")]
            body = "".join(f"<tr><td><b>{escape(k)}</b></td><td>{escape(v)}</td></tr>" for k, v in rows)
            self._text_dialog("Keyboard shortcuts", f"<table cellpadding='6'><tr><th align='left'>Keys</th>"
                                                     f"<th align='left'>Does</th></tr>{body}</table>")

        def show_glossary(self) -> None:
            groups: dict[str, list[str]] = {}
            for cat in all_categories():
                groups.setdefault(explain(cat).group, []).append(cat)
            out = []
            for g in ("danger", "privacy", "hidden", "provenance", "info"):
                out.append(f"<h2>{escape(GROUP_LABELS[g])}</h2>")
                for cat in groups.get(g, []):
                    ex = explain(cat)
                    out.append(f"<h3 style='margin-bottom:0'>{escape(ex.title)}</h3><p style='margin-top:2px'>"
                               f"{escape(ex.why)}<br>{escape(ex.fix)}</p>")
            self._text_dialog("What the findings mean", "".join(out))

        def show_about(self) -> None:
            QMessageBox.about(self, APP, f"<b>{APP} {__version__}</b><p>Finds hidden tracking, watermarks and "
                              "malware, and makes clean copies. Watermarks and Content Credentials are detected and "
                              "reported, not removed.</p><p>MIT licence.</p>")

        def closeEvent(self, e):  # noqa: N802
            # A file that is being written can't be interrupted safely, so wait for it and close afterwards.
            if self.thread is not None:
                self._close_when_done = True
                if self.worker:
                    self.worker.stop()
                self.announce("Finishing the current file, then closing.")
                e.ignore()
                return
            super().closeEvent(e)


def make_app(argv: list[str] | None = None):
    if QObject is None:
        raise ImportError("The desktop app needs PySide6. Install it with: pip install 'file-sanitizer[gui]'")
    app = QApplication.instance() or QApplication(argv or sys.argv[:1])
    app.setApplicationName(APP)
    app.setApplicationDisplayName(APP)
    if "Fusion" in QStyleFactory.keys():
        app.setStyle("Fusion")
    return app


def run(paths: list[str] | None = None) -> int:
    try:
        app = make_app()
    except ImportError as e:
        print(f"file-sanitizer: {e}", file=sys.stderr)
        return 2
    win = MainWindow()
    if paths:
        win.add_paths([str(Path(p).expanduser()) for p in paths])
    win.show()
    QTimer.singleShot(0, win.drop.setFocus)
    return app.exec()


def main() -> int:
    """Entry point for the ``file-sanitizer-gui`` launcher (no console window on Windows)."""
    return run(sys.argv[1:])
