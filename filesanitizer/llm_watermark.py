"""Detect statistical "green list" watermarks in AI-generated text.

This is a *detector only*. It implements the hypothesis test from Kirchenbauer et al.,
"A Watermark for Large Language Models" (2023): the generator seeds a pseudo-random
"green list" (a fraction ``gamma`` of the vocabulary) from the previous token and a secret
key, then nudges sampling toward green tokens. Unwatermarked text contains green tokens at
rate ``gamma``; watermarked text contains far more, which shows up as a large z-score.

Detection only works when you know the scheme, the key and the tokenizer the generator
used. With the wrong key every text looks unwatermarked. There is deliberately no code
here that removes or weakens such a watermark.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from typing import Callable

Tokenizer = Callable[[str], list[str]]

_WORDS = re.compile(r"\w+|[^\w\s]", re.UNICODE)


def word_tokenizer(text: str) -> list[str]:
    return [t.lower() for t in _WORDS.findall(text)]


def hf_tokenizer(name: str) -> Tokenizer:  # pragma: no cover - needs optional dependency
    try:
        from transformers import AutoTokenizer  # type: ignore
    except ImportError as e:
        raise RuntimeError("install 'transformers' to use a Hugging Face tokenizer") from e
    tok = AutoTokenizer.from_pretrained(name)
    return lambda text: [str(i) for i in tok.encode(text, add_special_tokens=False)]


def get_tokenizer(spec: str) -> Tokenizer:
    if spec in ("", "words"):
        return word_tokenizer
    if spec.startswith("hf:"):
        return hf_tokenizer(spec[3:])
    raise ValueError(f"unknown tokenizer {spec!r} (use 'words' or 'hf:<model-name>')")


def is_green(prev: str, token: str, key: str, gamma: float) -> bool:
    """Keyed hash of (previous token, token) mapped to [0, 1); green if below gamma."""
    h = hashlib.sha256(f"{key}\x1f{prev}\x1f{token}".encode()).digest()
    return int.from_bytes(h[:8], "big") / 2**64 < gamma


@dataclass
class WatermarkResult:
    tokens_scored: int
    green: int
    gamma: float
    z_score: float
    p_value: float
    threshold: float

    @property
    def detected(self) -> bool:
        return self.tokens_scored >= 25 and self.z_score >= self.threshold

    def to_dict(self) -> dict[str, float | int | bool]:
        return {
            "tokens_scored": self.tokens_scored, "green_tokens": self.green, "gamma": self.gamma,
            "z_score": round(self.z_score, 3), "p_value": self.p_value, "threshold": self.threshold,
            "detected": self.detected,
        }


def detect(text: str, key: str, gamma: float = 0.25, threshold: float = 4.0,
           tokenizer: Tokenizer = word_tokenizer, ignore_repeats: bool = True) -> WatermarkResult:
    """Score ``text`` against the green-list scheme for ``key``.

    ``ignore_repeats`` counts each (previous, token) pair once, which stops repeated phrases
    from inflating the score, as recommended in the follow-up paper on watermark reliability.
    """
    if not 0 < gamma < 1:
        raise ValueError("gamma must be between 0 and 1")
    toks = tokenizer(text)
    seen: set[tuple[str, str]] = set()
    scored = green = 0
    for prev, tok in zip(toks, toks[1:]):
        if ignore_repeats:
            if (prev, tok) in seen:
                continue
            seen.add((prev, tok))
        scored += 1
        green += is_green(prev, tok, key, gamma)
    if scored == 0:
        return WatermarkResult(0, 0, gamma, 0.0, 1.0, threshold)
    z = (green - gamma * scored) / math.sqrt(scored * gamma * (1 - gamma))
    p = 0.5 * math.erfc(z / math.sqrt(2))  # one-sided
    return WatermarkResult(scored, green, gamma, z, p, threshold)
