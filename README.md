# file-sanitizer

Checks photos and documents for **hidden tracking, hidden instructions aimed at AI tools, and malware**, and writes clean copies. It also **detects and reports watermarks and provenance labels** so you know what a file carries.

Use it the way that suits you: a **desktop app** with drag and drop, a **guided mode** that asks a few questions, or plain **commands** for scripts. Every finding comes with a plain-language "why it matters", each file gets a verdict and a safety score, and your originals are never changed.

![The desktop app in its dark theme](docs/app-dark.png)

## Quick start

```bash
git clone https://github.com/KaijuCake/file-sanitizer.git
cd file-sanitizer
pip install ".[gui]"          # or just: pip install .   (no desktop app)

file-sanitizer gui            # desktop app: drag files in, press Make clean copies
file-sanitizer                # guided mode in the terminal: drag a file in and answer 3 questions
file-sanitizer clean photos/  # one command: clean copies land in ./sanitized
```

## Ways to use it

### Desktop app

`file-sanitizer gui` (or the `file-sanitizer-gui` launcher, which opens without a terminal window on Windows).

- Drop files or whole folders anywhere on the window, or press Enter on the drop zone to pick them.
- **Make clean copies** (Ctrl+Enter) or **Check files** (F5). Work runs in the background with a progress bar you can stop with Esc.
- Results are sorted worst first. Each row has a verdict (✔ Cleaned, ⚠ Suspicious, ✖ Do not open) and a safety score; pick a row to read what was found, why it matters and what cleaning did.
- Save an accessible HTML report (Ctrl+S) or open the clean folder (Ctrl+Shift+E).
- Your theme, text size, output folder and options are remembered.

| Light | High contrast |
|---|---|
| ![Light theme](docs/app-light.png) | ![High-contrast theme](docs/app-high-contrast.png) |

### Guided mode

Run `file-sanitizer` with no arguments. Drag a file or folder into the terminal (or type its path), pick 1 to clean or 2 to just check, press Enter to accept the suggested output folder, and you're done. It can open the clean folder for you at the end. Type `q` at any question to quit.

### Commands

```
$ file-sanitizer scan inbox/
╭─ 1/2  inbox/newsletter.html  web page ─────────────────────────────────────────╮
│  ✖ Do not open   Likely dangerous. Don't open it unless you trust the source.  │
│ Safety ██░░░░░░░░ 20/100 (poor)                                                │
│ HIGH    Elements that can run code, load other pages or redirect               │
│         These can run code, load other sites or send you somewhere else.       │
│ MEDIUM  1 tracking pixels (tiny or hidden remote images)                       │
│         Tiny remote images tell the sender when and where the file was opened. │
╰────────────────────────────────────────────────────────────────────────────────╯
 ✖ Done. Checked 2 files. 1 look good, 1 need attention, 1 may be dangerous.
Next: file-sanitizer clean <files> makes safe copies. Your originals are never changed.
```

| Command | What it does |
|---|---|
| `file-sanitizer scan FILES...` | Report what's in the files; changes nothing |
| `file-sanitizer clean FILES... -o OUT` | Write clean copies to OUT (default `./sanitized`); `--open` opens it afterwards |
| `file-sanitizer watch FOLDER -o OUT` | Keep running and clean every new file that lands in FOLDER (for example Downloads); waits until downloads finish |
| `file-sanitizer explain [NAME]` | Plain-language guide to every kind of finding, or just one (`explain gps`) |
| `file-sanitizer doctor` | Shows which optional features are installed and how to add the rest |
| `--html-report FILE` | (`scan`/`clean`) also save a report you can open in any browser |

## Accessibility

- **Screen readers and braille displays:** `--plain` (or `--screen-reader`, or `FILE_SANITIZER_PLAIN=1`) prints linear sentences with no boxes, tables, icons or colour, for example `File 1 of 2: photo.jpg, JPEG image. Verdict: Cleaned. Safety score: 100 out of 100, excellent.`
- **Never colour alone:** every severity, status and verdict is also written out in words.
- **Themes:** `--theme high-contrast` (bold, bright colours, no dim text), `--theme mono` or `--no-color`; `NO_COLOR` is respected. `--ascii` avoids Unicode symbols for older terminals. Set a default with `FILE_SANITIZER_THEME`.
- **Desktop app:** fully keyboard operable (F1 lists every shortcut, Alt plus an underlined letter presses a button), visible focus rings, light, dark and high-contrast themes (Ctrl+Shift+H), text size from 80% to 250% (Ctrl+= and Ctrl+-), accessible names on every control, and status changes announced to screen readers on Qt 6.8 and newer. It's built on Qt, which talks to Narrator/NVDA/JAWS on Windows, VoiceOver on macOS and Orca on Linux; screen reader support in any desktop toolkit varies, so the `--plain` terminal mode is the most dependable option.
- **HTML report:** real headings, landmarks and table headers, a skip link, follows light/dark, high-contrast and reduced-motion settings, sized in rem so zoom works. It contains no scripts and loads nothing from the internet.
- **Clear errors:** messages say what went wrong and what to do next, for example `can't find photo.jpg. Check the spelling or drag the file into the terminal.`

## What it does

| Area | Detects | Clean copy |
|---|---|---|
| **Image metadata** (JPEG, PNG, GIF, WebP, TIFF, HEIC) | EXIF incl. GPS, camera serial numbers, owner names; XMP, IPTC, comments, PNG text chunks, XMP document IDs | Pixels are decoded and written into a brand-new file (content disarm and reconstruction). Orientation is applied first, colour profile kept. |
| **Hidden payloads in images** | Data appended after the end of the image, JPEG/PNG + ZIP or PDF polyglots, PHP/JS webshell code in metadata, broken structure, decompression bombs | Removed by the rebuild. Bombs are refused. |
| **Watermarks and provenance (report only)** | C2PA Content Credentials, IPTC "AI-generated" labels, AI generator settings (Stable Diffusion, ComfyUI...), Stable Diffusion's open-source invisible watermark (optional), statistical AI-text watermarks for a key you supply | Kept. See [Provenance](#provenance-and-watermarks). |
| **Invisible text** (TXT, Markdown, HTML, SVG, PDF text, DOCX) | Zero-width characters (and decodes bit patterns hidden in them), Unicode tag characters used to smuggle instructions (decoded and shown), variation-selector byte smuggling, bidirectional overrides ("Trojan Source"), look-alike letters from other alphabets, unusual spaces used to fingerprint copies | Removed or normalised. Emoji sequences, flags and CJK variants are left alone. |
| **Prompt injection** | Hidden HTML/Markdown elements, comments, hidden Word text and tag-character text that contain instructions for AI models; visible instruction-like text is reported | Hidden copies removed; visible text is only reported (it's your content). |
| **HTML / SVG** | Scripts, event handlers, `javascript:` links, iframes/objects, meta refresh, forms, tracking pixels, remote images/stylesheets/fonts, XML entity tricks (XXE) | Removed. Normal links are kept; remote images become `[image: alt text]`. |
| **Markdown** | Raw HTML scripts, `javascript:` links, hidden spans, HTML comments, remote images | Removed; remote images become plain links so they don't load. |
| **PDF** | JavaScript, OpenAction/automatic actions, launch actions, embedded files, XFA, form submits, hex-escaped names (`/J#61vaScript`), data after `%%EOF`, metadata | Rebuilt page by page without the document catalog, risky annotations and actions. |
| **Word / Excel / PowerPoint (OOXML)** | VBA macros, ActiveX, embedded OLE objects, DDE fields, remote template injection, remote images, hidden (vanished) text, author/company properties, custom properties, revision IDs, zip bombs, unsafe paths | Rebuilt without them; `.docm` becomes `.docx`. Hyperlinks are kept. |
| **Malware** | File type vs extension (e.g. a program named `cat.jpg`), double extensions (`invoice.pdf.exe`), embedded Windows programs, legacy Office macros, EICAR test file, optional ClamAV and YARA | Programs and infected files are never written to the output. |

After cleaning, every output file is scanned again. A finding is marked `(removed)` only if the rescan confirms it's gone, and a file whose serious problems survive cleaning is not written (unless you pass `--force`).

## What it doesn't do

- **It doesn't remove visible watermarks or copyright marks from photos.** Those belong to whoever made the picture.
- **It doesn't strip, scramble or paraphrase away AI-text watermarks.** It can tell you a text carries one (if you have the key); it never rewrites text to evade provenance detection.
- **It doesn't remove Content Credentials (C2PA) or AI-generated labels unless you ask** with `--strip-provenance`.
- It doesn't replace antivirus software. The built-in checks catch structural tricks; for signature-based detection, install ClamAV and pass `--clamav`.
- It doesn't unpack ZIP archives, clean legacy `.doc/.xls/.ppt` files, or rasterise PDFs. Fonts and images inside PDFs are copied as they are.
- Prompt-injection detection is pattern based. It will miss cleverly worded instructions and can flag harmless text.

## Install

Requires Python 3.10+.

```bash
git clone https://github.com/KaijuCake/file-sanitizer.git
cd file-sanitizer
pip install .                 # core: Pillow, lxml, pypdf, rich
pip install ".[gui]"          # + desktop app (PySide6)
pip install ".[heif]"         # + HEIC/HEIF photos
pip install ".[watermark]"    # + Stable Diffusion invisible-watermark detection
pip install ".[yara]"         # + YARA rules
```

For antivirus scanning, install [ClamAV](https://www.clamav.net/) separately (`apt install clamav` / `brew install clamav`) and run `freshclam` once.

## All options

Common options:

| Option | Meaning |
|---|---|
| `--json` | Machine-readable report |
| `-v` | Show informational findings and details |
| `--plain` / `--screen-reader` | Linear text for screen readers, no boxes or colour |
| `--theme default\|high-contrast\|mono` | Colour theme |
| `--no-color`, `--ascii`, `--no-explain` | No colour; ASCII only; hide the "why it matters" lines |
| `--html-report FILE` | Save an accessible HTML report |
| `--clamav` | Also scan with ClamAV (`clamdscan` or `clamscan`) |
| `--yara RULES.yar` | Also scan with YARA rules |
| `--report FILE` | (`clean`) save the JSON report |
| `--strip-provenance` | (`clean`) also remove C2PA manifests and AI-generated labels |
| `--keep-remote` | (`clean`) keep remote images/stylesheets in HTML and Markdown |
| `--no-homoglyph-fix` | (`clean`) don't replace look-alike letters |
| `--jpeg-quality N` | (`clean`) JPEG re-encode quality, default 95 |
| `--strip-icc` | (`clean`) drop colour profiles too |
| `--force` | (`clean`) write output even if a serious finding survives |

Exit codes: `scan` returns 1 if anything HIGH was found; `clean` returns 1 if any file was skipped or failed; 2 means no files were given.

Run it as a module without installing: `python -m filesanitizer scan somefile.jpg`.

### Severity levels

- **HIGH** – likely hostile: macros, scripts, appended payloads, malware signatures, disguised programs.
- **MEDIUM** – suspicious: hidden text, remote templates, tracking pixels, bidi tricks, broken structure.
- **LOW** – privacy leaks: metadata, GPS, invisible fingerprinting characters, revision IDs.
- **INFO** – worth knowing: provenance labels, watermarks found, colour profiles, hyperlinks.

## Provenance and watermarks

Watermarks and provenance labels tell people where a file came from. This tool reports them and, by default, keeps them:

- **C2PA Content Credentials**: an image that carries a manifest is copied unchanged by `clean`, because any rebuild would break the cryptographic binding. If that image also contains a serious threat, it is skipped and you're told to rerun with `--strip-provenance`.
- **AI-generated labels** (IPTC `DigitalSourceType`): kept in the rebuilt image unless `--strip-provenance` is given. All other XMP is removed.
- **Invisible image watermarks**: with `pip install ".[watermark]"`, images are checked for the open-source DWT-DCT watermark that Stable Diffusion v1/v2 and SDXL embed. Detection only. Rebuilding an image can incidentally weaken fragile invisible marks; the tool doesn't try to.
- **AI-text watermarks**: `--watermark-key KEY` runs the green-list hypothesis test from Kirchenbauer et al., ["A Watermark for Large Language Models"](https://arxiv.org/abs/2301.10226). It only works if you know the scheme, key and tokenizer the generator used (`--watermark-tokenizer hf:<model>` loads a Hugging Face tokenizer). The built-in hash is a reference implementation; vendors' production schemes differ. Text is never altered.

## Development

```bash
pip install -e ".[dev]"
pytest
python scripts/make_samples.py samples      # write the test files to ./samples to try by hand
file-sanitizer scan samples
```

All test files are generated by `tests/fixtures.py`; the repo contains no real malware. The EICAR string is assembled at run time so the source isn't flagged by antivirus tools.

## License

MIT, see [LICENSE](LICENSE).
