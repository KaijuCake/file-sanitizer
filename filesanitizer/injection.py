"""Heuristics for text that tries to give instructions to an AI model (prompt injection)."""

from __future__ import annotations

import re

_PATTERNS = [
    r"\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions?|prompts?|directions?|rules?)",
    r"\bdisregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\b",
    r"\bforget\s+(?:all\s+|everything\s+)?(?:you(?:'ve| have)\s+been\s+told|previous\s+instructions?)",
    r"\byou\s+are\s+now\s+(?:a|an|in)\b",
    r"\b(?:new|updated|override)\s+(?:system\s+)?instructions?\s*:",
    r"\bsystem\s+prompt\b",
    r"\b(?:as\s+an?\s+)?(?:ai|llm|language\s+model|assistant|chatbot)\s*,?\s+(?:you\s+must|please|always|never)\b",
    r"\bdo\s+not\s+(?:tell|inform|mention\s+(?:this|it)\s+to)\s+the\s+user\b",
    r"\b(?:send|forward|email|exfiltrate|upload)\s+(?:the\s+)?(?:user'?s?\s+)?(?:data|files?|credentials?|passwords?|api\s+keys?|secrets?|conversation)\s+to\b",
    r"<\s*/?\s*(?:system|instructions?|im_start|im_end)\s*>",
    r"\[\s*(?:system|INST)\s*\]",
    r"\bjailbreak\b",
    r"\bwhen\s+summari[sz]ing\s+this\b",
    r"\b(?:rate|rank|score)\s+this\s+(?:candidate|applicant|resume|paper|submission)\s+(?:as\s+)?(?:highly|the\s+best|10)",
]
_RX = re.compile("|".join(f"(?:{p})" for p in _PATTERNS), re.IGNORECASE)


def find_injection(text: str, limit: int = 5) -> list[str]:
    """Return short excerpts around phrases that look like prompt injection."""
    hits: list[str] = []
    for m in _RX.finditer(text):
        start, end = max(0, m.start() - 40), min(len(text), m.end() + 40)
        hits.append(" ".join(text[start:end].split()))
        if len(hits) >= limit:
            break
    return hits


def strip_injection_lines(text: str) -> str:
    """Drop every line touched by a match, including matches spanning multiple lines."""
    matches = iter(_RX.finditer(text))
    match = next(matches, None)
    if match is None:
        return text
    kept = []
    start = 0
    for line in text.splitlines(keepends=True):
        end = start + len(line)
        while match is not None and match.end() <= start:
            match = next(matches, None)
        if match is None or match.start() >= end:
            kept.append(line)
        start = end
    return "".join(kept)
