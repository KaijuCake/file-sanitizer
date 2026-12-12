"""Plain-language explanations, per-file verdicts and a simple privacy score.

Everything here is written for people who are not security experts. Each finding
category gets a short title, a sentence on why it matters, and a sentence on what
``clean`` does about it. The text is also what screen readers announce, so it is
kept short, literal and free of jargon where possible.
"""

from __future__ import annotations

from dataclasses import dataclass

from .report import FileReport, Severity


@dataclass(frozen=True)
class Explanation:
    title: str
    why: str
    fix: str
    group: str  # "danger" | "privacy" | "hidden" | "provenance" | "info"


def _e(title: str, why: str, fix: str, group: str) -> Explanation:
    return Explanation(title, why, fix, group)


EXPLANATIONS: dict[str, Explanation] = {
    # --- dangerous content -------------------------------------------------
    "malware": _e("Known malware signature",
                  "An antivirus signature matched. Treat the file as dangerous.",
                  "The file is not cleaned. Delete it unless you trust where it came from.", "danger"),
    "executable": _e("This is a program",
                     "It runs code on your computer when opened. Documents and photos never need to be programs.",
                     "Programs are never 'cleaned'. Only open it if you meant to download software.", "danger"),
    "disguised-executable": _e("Program pretending to be a document",
                               "A program was given a photo or document extension so you would open it.",
                               "Skipped. This is a classic malware trick, so delete it.", "danger"),
    "embedded-executable": _e("Hidden program inside the file",
                              "A Windows program is tucked inside the file, where it can be extracted and run.",
                              "Cleaning rebuilds the file from its visible content only, leaving the program behind.",
                              "danger"),
    "polyglot": _e("File is two formats at once",
                   "It opens as one type in one app and another type elsewhere, a way to slip past filters.",
                   "Cleaning re-creates a single, ordinary file from the visible content.", "danger"),
    "appended-payload": _e("Extra data hidden after the end",
                           "Bytes after the real end of the file are invisible in viewers and can carry other files.",
                           "Cleaning writes only the real content and drops the extra data.", "danger"),
    "embedded-script": _e("Script code inside an image",
                          "Images should not contain code. This can attack web pages that display the image.",
                          "Cleaning re-draws the image from its pixels, so no code survives.", "danger"),
    "macros": _e("Macros (document code)",
                 "Macros run when the document is opened and are a top way malware spreads.",
                 "Cleaning removes the macro code and saves a macro-free copy (.docm becomes .docx).", "danger"),
    "embedded-objects": _e("ActiveX controls or embedded objects",
                           "Embedded objects can run code or load other programs.",
                           "Cleaning removes them.", "danger"),
    "dde": _e("DDE field that can launch programs",
              "An old Office feature that can start programs on your computer.",
              "Cleaning removes the field.", "danger"),
    "remote-template": _e("Loads a template from the internet",
                          "Opening the document fetches content from a server, which can deliver an exploit "
                          "and tells the sender you opened it.",
                          "Cleaning removes the link.", "danger"),
    "script-link": _e("Links that run code",
                      "javascript: and data: links run script when clicked.",
                      "Cleaning removes them.", "danger"),
    "event-handlers": _e("Code that runs on page events",
                         "onload/onclick attributes run script as soon as the page loads or is clicked.",
                         "Cleaning removes them.", "danger"),
    "active-content": _e("Scripts, frames or redirects",
                         "These can run code, load other sites or send you somewhere else.",
                         "Cleaning removes them.", "danger"),
    "xml-entities": _e("XML entity declarations",
                       "Entities can read local files or freeze apps (XXE and 'billion laughs' attacks).",
                       "Cleaning removes them.", "danger"),
    "zip-bomb": _e("Zip bomb",
                   "A small file that expands to a huge size to crash or fill your computer.",
                   "Skipped. Delete it.", "danger"),
    "decompression-bomb": _e("Image bomb",
                             "The image claims an enormous size to exhaust memory when opened.",
                             "Skipped. Delete it.", "danger"),
    "path-traversal": _e("Unsafe archive paths",
                         "An archive entry tries to write outside its folder when unpacked.",
                         "Skipped. Don't unpack it.", "danger"),
    "pdf-obfuscation": _e("Disguised PDF commands",
                          "Commands are spelled with escape codes to hide them from scanners.",
                          "Cleaning rebuilds the PDF page by page without them.", "danger"),
    "type-mismatch": _e("Extension doesn't match the real type",
                        "The file name says one thing but the content is another. Sometimes harmless, "
                        "sometimes a trick.",
                        "Cleaning saves the copy with the correct extension.", "danger"),
    "double-extension": _e("Two extensions in the name",
                           "Names like invoice.pdf.exe hide the real extension when extensions are hidden.",
                           "Cleaning saves the copy with the correct extension.", "danger"),
    # --- privacy / tracking ------------------------------------------------
    "gps": _e("GPS location",
              "Shows exactly where the photo was taken, often your home.",
              "Cleaning removes it.", "privacy"),
    "metadata": _e("Metadata",
                   "Names, devices, software, dates and comments travel with the file and can identify you.",
                   "Cleaning removes it.", "privacy"),
    "tracking-id": _e("Tracking IDs",
                      "Unique IDs let someone link copies of the file back to one source or person.",
                      "Cleaning removes them.", "privacy"),
    "tracking-pixel": _e("Tracking pixels",
                         "Tiny remote images tell the sender when and where the file was opened.",
                         "Cleaning removes them.", "privacy"),
    "remote-resource": _e("Loads content from the internet",
                          "Opening the file contacts other servers, which reveals that you opened it.",
                          "Cleaning removes these links (use --keep-remote to keep them).", "privacy"),
    "trailing-data": _e("Extra images or video after the picture",
                        "Phones store depth maps, extra frames or a short video after the photo.",
                        "Cleaning keeps only the main picture.", "privacy"),
    "whitespace-fingerprint": _e("Unusual spaces",
                                 "Odd space characters can be used to fingerprint who received which copy.",
                                 "Cleaning turns them into normal spaces.", "privacy"),
    "form": _e("Web forms",
               "Forms can send what you type to another site.",
               "Cleaning removes where they submit to.", "privacy"),
    # --- hidden content ----------------------------------------------------
    "hidden-unicode-text": _e("Hidden message in invisible characters",
                              "Text written in invisible Unicode can carry secret messages or instructions for AI "
                              "tools ('ASCII smuggling').",
                              "Cleaning removes it and shows you what it said.", "hidden"),
    "invisible-chars": _e("Invisible characters",
                          "Zero-width characters can hide a fingerprint that identifies who copied the text.",
                          "Cleaning removes them (emoji are kept intact).", "hidden"),
    "bidi-controls": _e("Text direction tricks",
                        "Direction controls can make text read differently from how it is stored "
                        "('Trojan Source').",
                        "Cleaning removes them.", "hidden"),
    "homoglyphs": _e("Look-alike letters",
                     "Letters from other alphabets that look Latin can fool filters or fingerprint a copy.",
                     "Cleaning swaps them for normal letters (use --no-homoglyph-fix to keep them).", "hidden"),
    "hidden-text": _e("Hidden text",
                      "Text you can't see in the document, sometimes instructions aimed at AI tools.",
                      "Cleaning removes it.", "hidden"),
    "hidden-comment": _e("Hidden comments",
                         "Comments don't show on screen but can hold notes, names or AI instructions.",
                         "Cleaning removes them.", "hidden"),
    "prompt-injection": _e("Possible instructions aimed at AI",
                           "Text like 'ignore previous instructions' can hijack an AI tool that reads the file.",
                           "Visible text is reported, not changed, so you can decide. Hidden copies are removed.",
                           "hidden"),
    "invisible-text": _e("Invisible text layer",
                         "Normal for scanned PDFs with searchable text, but it can also hide words.",
                         "Reported for your information.", "hidden"),
    # --- provenance / watermarks (detect and report only) ------------------
    "c2pa": _e("Content Credentials (C2PA)",
               "A signed record of who made the file and how it was edited. It helps people check authenticity.",
               "Kept by default. The file is copied unchanged so the signature stays valid.", "provenance"),
    "c2pa-kept": _e("Content Credentials kept",
                    "The file was copied as is to keep its provenance record valid.",
                    "Use --strip-provenance only if you have a reason to remove it.", "provenance"),
    "ai-label": _e("Labelled as AI-generated",
                   "The file says it was made by AI. This label helps others know what they are looking at.",
                   "Kept by default.", "provenance"),
    "ai-label-kept": _e("AI label kept",
                        "The AI-generated label was carried over into the clean copy.",
                        "Use --strip-provenance only if you have a reason to remove it.", "provenance"),
    "xmp-label-only": _e("AI label packet",
                         "A tiny metadata packet that only holds the AI-generated label.",
                         "Kept by default.", "provenance"),
    "ai-metadata": _e("AI generator settings",
                      "Prompts or settings from an AI image generator, which may include text you typed.",
                      "Cleaning removes the settings. The AI label itself is kept.", "provenance"),
    "invisible-watermark": _e("Invisible AI watermark",
                              "The image carries a hidden watermark that AI image generators add.",
                              "Reported only. This tool does not remove AI watermarks.", "provenance"),
    "llm-watermark": _e("AI-text watermark check",
                        "A statistical test for the 'green list' watermark some AI text generators use.",
                        "Reported only. The text is not changed.", "provenance"),
    # --- informational -----------------------------------------------------
    "icc-profile": _e("Colour profile", "Describes the image's colours. Harmless.",
                      "Kept (use --strip-icc to drop it).", "info"),
    "frames": _e("Multiple frames or pages", "The image has more than one frame.", "All frames are kept.", "info"),
    "hyperlinks": _e("Hyperlinks", "Ordinary clickable links.", "Kept.", "info"),
    "rebuilt": _e("Rebuilt from scratch", "The file was re-created from its visible content.",
                  "This is how risky parts get left behind.", "info"),
    "unsupported": _e("Not fully supported", "Some parts of this file type can't be checked or cleaned.",
                      "See the message for what to do.", "info"),
    "malformed": _e("Damaged or unusual structure",
                    "The file doesn't follow its format's rules. Often harmless, sometimes a sign of tampering.",
                    "Cleaning rebuilds what can be read.", "info"),
    "encrypted": _e("Password protected", "The contents can't be checked without the password.",
                    "Skipped.", "info"),
    "too-large": _e("File too large", "Skipped to keep things fast.", "Raise the limit with --max-size.", "info"),
    "clamav": _e("ClamAV antivirus", "Optional extra antivirus scan.", "Install ClamAV to enable it.", "info"),
    "yara": _e("YARA rules", "Optional custom malware rules.", "Install yara-python to enable it.", "info"),
}

_PDF_DANGER = {"javascript", "js", "launch", "openaction", "aa", "embeddedfile", "embeddedfiles", "richmedia",
               "xfa", "submitform", "importdata", "gotoe", "jbig2decode"}

GROUP_LABELS = {
    "danger": "Dangerous content",
    "privacy": "Privacy and tracking",
    "hidden": "Hidden content",
    "provenance": "Provenance and watermarks",
    "info": "Good to know",
}


def explain(category: str) -> Explanation:
    """Return the explanation for a finding category (never raises)."""
    if category in EXPLANATIONS:
        return EXPLANATIONS[category]
    if category.startswith("pdf-"):
        key = category[4:]
        if key in _PDF_DANGER:
            return _e(f"PDF {key} feature",
                      "PDF features that run code, open other files or fire automatically when the file opens.",
                      "Cleaning rebuilds the PDF page by page and drops these actions.", "danger")
        return _e(f"PDF {key} feature", "A PDF feature worth knowing about.",
                  "Cleaning rebuilds the PDF page by page.", "info")
    return _e(category.replace("-", " ").capitalize(), "", "", "info")


def all_categories() -> list[str]:
    return sorted(EXPLANATIONS)


# ---------------------------------------------------------------------------
# Verdicts and scores
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Verdict:
    label: str  # short, also read aloud
    tone: str  # "good" | "warn" | "bad" | "neutral"
    advice: str


def _open(rep: FileReport):
    """Findings that are still present (not removed by cleaning)."""
    return [f for f in rep.findings if not f.removed]


def verdict(rep: FileReport) -> Verdict:
    if rep.action == "error":
        return Verdict("Could not check", "neutral", rep.error or "Something went wrong reading this file.")
    remaining = _open(rep)
    worst = max((f.severity for f in remaining), default=Severity.INFO)
    if rep.action == "skipped":
        if worst >= Severity.HIGH:
            return Verdict("Do not open", "bad", "Serious problems could not be removed safely.")
        return Verdict("Skipped", "neutral", rep.error or "Left alone. See the findings for why.")
    if rep.action in ("cleaned", "kept"):
        removed = sum(1 for f in rep.findings if f.removed)
        if worst >= Severity.HIGH:
            return Verdict("Still risky", "bad", "Something serious survived cleaning.")
        items = f"Removed {removed} item{'s' if removed != 1 else ''}. " if removed else ""
        if rep.action == "kept":
            if worst >= Severity.LOW:
                return Verdict("Copied unchanged", "warn", "Kept as is to preserve its Content Credentials, so its "
                                                           "metadata is still there. Use --strip-provenance to remove "
                                                           "it.")
            return Verdict("Copied unchanged", "good", "Kept as is to preserve its Content Credentials.")
        if worst >= Severity.LOW:  # something was left in place on purpose (e.g. visible AI instructions)
            return Verdict("Cleaned, needs a look", "warn", f"{items}Some findings were left in place. "
                                                            "Read them before sharing.")
        if removed:
            return Verdict("Cleaned", "good", f"{items}The clean copy is ready to share.")
        return Verdict("Already clean", "good", "Nothing needed removing.")
    if worst >= Severity.HIGH:
        return Verdict("Do not open", "bad", "Likely dangerous. Don't open it unless you trust the source.")
    if worst >= Severity.MEDIUM:
        return Verdict("Suspicious", "warn", "Run 'clean' before sharing or opening it in AI tools.")
    if worst >= Severity.LOW:
        return Verdict("Leaks information", "warn", "Run 'clean' to remove tracking and personal data.")
    return Verdict("Looks clean", "good", "Nothing worrying found.")


_WEIGHTS = {Severity.HIGH: 40, Severity.MEDIUM: 15, Severity.LOW: 6, Severity.INFO: 0}


def safety_score(rep: FileReport) -> int:
    """0 (bad) to 100 (clean), based on what is still in the file."""
    if rep.action == "error":
        return 0
    penalty = 0
    seen: set[str] = set()
    for f in _open(rep):
        if f.category in seen:  # count each kind of problem once
            continue
        seen.add(f.category)
        penalty += _WEIGHTS[f.severity]
    score = max(0, 100 - penalty)
    if any(f.severity >= Severity.HIGH for f in _open(rep)):
        score = min(score, 20)  # anything serious left means the score can't look "fair"
    return score


def score_word(score: int) -> str:
    if score >= 90:
        return "excellent"
    if score >= 70:
        return "good"
    if score >= 40:
        return "fair"
    return "poor"


def summarize(reports: list[FileReport]) -> dict:
    """Counts for the end-of-run summary."""
    tones = {"good": 0, "warn": 0, "bad": 0, "neutral": 0}
    removed = 0
    for r in reports:
        tones[verdict(r).tone] += 1
        removed += sum(1 for f in r.findings if f.removed)
    return {"files": len(reports), "removed": removed, **tones}
