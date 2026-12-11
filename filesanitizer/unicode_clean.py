"""Find and remove invisible or deceptive Unicode in text.

Covers zero-width characters, bidirectional overrides ("Trojan Source"), Unicode tag
characters used for "ASCII smuggling" of hidden instructions, variation-selector
byte smuggling, whitespace fingerprints and mixed-script homoglyphs.

Hidden payloads are decoded so the report can show what was hidden.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

ZERO_WIDTH = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x2060: "WORD JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE / BOM",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0x00AD: "SOFT HYPHEN",
    0x034F: "COMBINING GRAPHEME JOINER",
    0x115F: "HANGUL CHOSEONG FILLER",
    0x1160: "HANGUL JUNGSEONG FILLER",
    0x3164: "HANGUL FILLER",
    0xFFA0: "HALFWIDTH HANGUL FILLER",
}
BIDI_CONTROLS = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
BIDI_MARKS = {0x200E, 0x200F, 0x061C}
ODD_SPACES = {0x00A0, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007,
              0x2008, 0x2009, 0x200A, 0x202F, 0x205F, 0x3000}
LINE_SEPARATORS = {0x2028: "\n", 0x2029: "\n\n"}

# Small confusables map: non-Latin letters that look like Latin ones.
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "ѕ": "s", "і": "i",
    "ј": "j", "һ": "h", "ԁ": "d", "ɡ": "g", "ո": "n", "ս": "u",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
    "Т": "T", "Х": "X", "У": "Y", "Ѕ": "S", "І": "I", "Ј": "J",
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
}

_WORD = re.compile(r"\w+", re.UNICODE)


def _is_emoji(ch: str) -> bool:
    if not ch:
        return False
    cp = ord(ch)
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
        or 0x2B00 <= cp <= 0x2BFF
        or cp in (0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x3030, 0x303D)
        or unicodedata.category(ch) == "So"
    )


def _has_script(text: str, ranges: list[tuple[int, int]]) -> bool:
    return any(lo <= ord(c) <= hi for c in text for lo, hi in ranges)


RTL_RANGES = [(0x0590, 0x08FF), (0xFB1D, 0xFDFF), (0xFE70, 0xFEFF)]
CJK_RANGES = [(0x3040, 0x30FF), (0x3400, 0x9FFF), (0xAC00, 0xD7AF), (0xFF00, 0xFFEF)]


def _vs_value(cp: int) -> int | None:
    if 0xFE00 <= cp <= 0xFE0F:
        return cp - 0xFE00
    if 0xE0100 <= cp <= 0xE01EF:
        return cp - 0xE0100 + 16
    return None


@dataclass
class UnicodeResult:
    cleaned: str
    zero_width: dict[str, int] = field(default_factory=dict)
    bidi: int = 0
    tag_payloads: list[str] = field(default_factory=list)
    vs_payloads: list[str] = field(default_factory=list)
    odd_spaces: dict[str, int] = field(default_factory=dict)
    homoglyph_words: list[str] = field(default_factory=list)
    zero_width_bits: str | None = None  # decoded binary pattern, if zero-width chars look like an encoding

    @property
    def changed(self) -> bool:
        return bool(self.zero_width or self.bidi or self.tag_payloads or self.vs_payloads
                    or self.odd_spaces or self.homoglyph_words)


def _decode_zero_width_bits(seq: list[int]) -> str | None:
    """Zero-width watermarks often encode bits with two characters (e.g. ZWSP=0, ZWNJ=1)."""
    symbols = [c for c in seq if c in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF)]
    distinct = sorted(set(symbols))
    if len(symbols) < 8 or len(distinct) != 2:
        return None
    zero, one = distinct
    bits = "".join("0" if c == zero else "1" for c in symbols)
    out = bytearray(int(bits[i:i + 8], 2) for i in range(0, len(bits) - len(bits) % 8, 8))
    text = out.decode("utf-8", errors="replace")
    printable = sum(ch.isprintable() for ch in text)
    return text if text and printable / len(text) > 0.8 else f"<{len(bits)} bits>"


def clean_unicode(text: str, fix_homoglyphs: bool = True) -> UnicodeResult:
    has_rtl = _has_script(text, RTL_RANGES)
    has_cjk = _has_script(text, CJK_RANGES)
    out: list[str] = []
    res = UnicodeResult(cleaned="")
    zw_seq: list[int] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        cp = ord(ch)
        prev = out[-1] if out else ""
        nxt = text[i + 1] if i + 1 < n else ""

        # Unicode tag characters (ASCII smuggling), except emoji subdivision flags.
        if 0xE0000 <= cp <= 0xE007F:
            j = i
            while j < n and 0xE0000 <= ord(text[j]) <= 0xE007F:
                j += 1
            run = text[i:j]
            if prev == "\U0001F3F4" and run.endswith("\U000E007F") and len(run) <= 8:
                out.append(run)  # e.g. the flag of England
            else:
                res.tag_payloads.append("".join(chr(ord(c) - 0xE0000) for c in run
                                                if 0x20 <= ord(c) - 0xE0000 < 0x7F))
            i = j
            continue

        # Variation selectors: one FE0E/FE0F after a visible character is normal emoji styling.
        if _vs_value(cp) is not None:
            j = i
            while j < n and _vs_value(ord(text[j])) is not None:
                j += 1
            run = text[i:j]
            # A single selector after a visible character is normal (emoji style, CJK ideograph
            # variants). Smuggling needs runs of several selectors to carry bytes.
            if len(run) == 1 and prev and not prev.isspace():
                out.append(run)
            else:
                data = bytes(_vs_value(ord(c)) for c in run)  # type: ignore[misc]
                res.vs_payloads.append(data.decode("utf-8", errors="replace"))
            i = j
            continue

        if cp in ZERO_WIDTH:
            if cp == 0xFEFF and i == 0:
                i += 1  # leading BOM: drop silently
                continue
            if cp == 0x200D and _is_emoji(prev) and _is_emoji(nxt):
                out.append(ch)  # emoji ZWJ sequence such as a family emoji
                i += 1
                continue
            if cp == 0x200C and has_rtl:
                out.append(ch)  # ZWNJ is meaningful in Persian and some Indic scripts
                i += 1
                continue
            name = ZERO_WIDTH[cp]
            res.zero_width[name] = res.zero_width.get(name, 0) + 1
            zw_seq.append(cp)
            i += 1
            continue

        if cp in BIDI_CONTROLS or (cp in BIDI_MARKS and not has_rtl):
            res.bidi += 1
            i += 1
            continue

        if cp in ODD_SPACES and not (cp == 0x3000 and has_cjk):
            key = f"U+{cp:04X} {unicodedata.name(ch, '?')}"
            res.odd_spaces[key] = res.odd_spaces.get(key, 0) + 1
            out.append(" ")
            i += 1
            continue
        if cp in LINE_SEPARATORS:
            key = f"U+{cp:04X} {unicodedata.name(ch, '?')}"
            res.odd_spaces[key] = res.odd_spaces.get(key, 0) + 1
            out.append(LINE_SEPARATORS[cp])
            i += 1
            continue

        out.append(ch)
        i += 1

    cleaned = "".join(out)
    if fix_homoglyphs:
        cleaned = _fix_homoglyphs(cleaned, res)
    res.cleaned = cleaned
    res.zero_width_bits = _decode_zero_width_bits(zw_seq)
    return res


def _fix_homoglyphs(text: str, res: UnicodeResult) -> str:
    def repl(m: re.Match[str]) -> str:
        word = m.group(0)
        latin = sum(1 for c in word if "a" <= c.lower() <= "z")
        fakes = [c for c in word if c in CONFUSABLES]
        others = len(word) - latin - len(fakes)
        # Only words that are mostly Latin with a few lookalikes mixed in; leave real Cyrillic/Greek alone.
        if fakes and latin >= 1 and others == 0 and latin >= len(fakes):
            res.homoglyph_words.append(word)
            return "".join(CONFUSABLES.get(c, c) for c in word)
        return word

    return _WORD.sub(repl, text)
