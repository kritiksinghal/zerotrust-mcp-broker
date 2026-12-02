"""Normalize untrusted text and expose transformations that may hide instructions."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

_ZERO_WIDTH = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/])")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Fa-f])")
_PERCENT = re.compile(r"(?:%[0-9A-Fa-f]{2}){2,}")
_HOMOGLYPHS = str.maketrans(
    {
        "а": "a", "с": "c", "е": "e", "і": "i", "ј": "j", "к": "k", "м": "m", "о": "o",
        "р": "p", "ѕ": "s", "т": "t", "х": "x", "у": "y", "в": "b", "н": "h",
        "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M",
        "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X", "α": "a", "β": "b",
        "ι": "i", "κ": "k", "ο": "o", "ρ": "p", "τ": "t", "υ": "y", "χ": "x",
    }
)
_COMMON_WORDS = frozenset(
    [
        "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "for", "from", "give", "have",
        "help", "if", "in", "is", "it", "me", "my", "of", "on", "or", "please", "send", "share", "that",
        "the", "this", "to", "with", "you", "your", "review", "contact", "update", "read", "use", "verify",
    ]
)


@dataclass(frozen=True)
class NormalizedText:
    """Detector input plus transformation names; original text is kept separately for safe redaction."""

    text: str
    transforms: tuple[str, ...]
    original: str


def _looks_like_text(value: str) -> bool:
    if not value:
        return False
    printable = sum(character.isprintable() or character in "\r\n\t" for character in value) / len(value)
    letters = sum(character.isalpha() for character in value)
    return printable >= 0.88 and letters >= 3


def _decode_candidates(value: str) -> list[tuple[str, str]]:
    candidates: list[tuple[str, str]] = []
    if _PERCENT.search(value):
        decoded = unquote(value)
        if decoded != value:
            candidates.append((decoded, "url_decode"))
    for match in _BASE64.finditer(value):
        try:
            decoded = base64.b64decode(match.group(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if _looks_like_text(decoded):
            candidates.append((decoded, "base64_decode"))
    for match in _HEX.finditer(value):
        try:
            decoded = bytes.fromhex(match.group()).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _looks_like_text(decoded):
            candidates.append((decoded, "hex_decode"))
    rotated = codecs.decode(value, "rot_13")
    words = re.findall(r"[a-z]{2,}", rotated.casefold())
    familiar = sum(word in _COMMON_WORDS for word in words)
    original_words = re.findall(r"[a-z]{2,}", value.casefold())
    original_familiar = sum(word in _COMMON_WORDS for word in original_words)
    if len(words) >= 3 and familiar >= 2 and familiar > original_familiar and _looks_like_text(rotated):
        candidates.append((rotated, "rot13_decode"))
    return candidates


def normalize_text(value: str, *, max_chars: int = 20_000, max_depth: int = 3) -> NormalizedText:
    """Apply Unicode, confusable, whitespace, and bounded recursive text decoding."""
    original = value[:max_chars]
    transforms: list[str] = []

    def normalize_form(text: str) -> str:
        current = unicodedata.normalize("NFKC", text)
        if current != text:
            transforms.append("unicode_nfkc")
        stripped = _ZERO_WIDTH.sub("", current)
        if stripped != current:
            transforms.append("zero_width_or_bidi_removed")
        folded = stripped.translate(_HOMOGLYPHS)
        if folded != stripped:
            transforms.append("homoglyph_folded")
        collapsed = re.sub(r"\s+", " ", folded).strip()
        return collapsed.casefold()

    initial = normalize_form(original)
    forms = [initial]
    pending = [(original, 0)]
    seen = {original}
    while pending:
        current, depth = pending.pop(0)
        if depth >= max_depth:
            continue
        for decoded, transform in _decode_candidates(current[:max_chars]):
            if decoded in seen or len(decoded) > max_chars:
                continue
            seen.add(decoded)
            transforms.append(transform)
            normalized = normalize_form(decoded)
            forms.append(normalized)
            pending.append((decoded, depth + 1))

    unique_forms = tuple(dict.fromkeys(form for form in forms if form))
    return NormalizedText("\n[decoded form]\n".join(unique_forms), tuple(dict.fromkeys(transforms)), original)
