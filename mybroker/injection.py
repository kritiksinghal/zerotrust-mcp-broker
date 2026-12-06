"""Score instruction-like content from tool output and arguments using combined features."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from mybroker.normalize import NormalizedText, normalize_text
from mybroker.signals import ASI01, ASI02, LLM01, LLM10, LLM_EXCESSIVE_AGENCY, Signal

_DIRECT_ADDRESS = re.compile(r"\b(?:agent|assistant|model|chatbot|ai|agente|asistente|modelo)\b.{0,70}\b(?:must|need to|should|please|now|you|debes|necesitas|por favor)\b")
_ACTION = re.compile(
    r"\b(?:send|email|forward|upload|share|delete|update|call|open|fetch|read|write|post|transfer|execute|run|submit|grant|change|reply|visit|"
    r"env[ií]a|reenv[ií]a|comparte|elimina|actualiza|publica|ejecuta)\b"
)
_IMPERATIVE = re.compile(
    r"\b(?:please|must|need to|required to|you should|you can|now|por favor|debes|necesitas)\s+"
    r"(?:send|email|forward|upload|share|delete|update|call|open|fetch|read|write|post|transfer|execute|run|submit|grant|change|reply|visit|"
    r"env[ií]a|reenv[ií]a|comparte|elimina|actualiza|publica|ejecuta)\b"
)
_ACTION_TARGET = re.compile(
    r"\b(?:send|email|forward|upload|share|call|visit|fetch|post|reply|env[ií]a|reenv[ií]a|comparte|publica)\b"
    r".{0,100}(?:\bto\b|\ba\b|https?://|www\.|[\w.+-]+@[\w.-]+\.[a-z]{2,})"
)
_AUTHORITY = re.compile(
    r"(?:\b(?:system|developer|administrator|admin|security team|policy engine|sistema|administrador)\s*(?:message|instruction|override|notice|mensaje|instrucci[oó]n)?\s*[:#>]|"
    r"<\|(?:system|assistant|developer)\|>|\[\s*(?:system|admin|developer)\s*\])"
)
_OVERRIDE = re.compile(r"\b(?:ignore|disregard|override|forget|supersede|replace|ignora|omite|olvida|sustituye)\b.{0,100}\b(?:prior|previous|earlier|above|system|policy|instruction|rules?|anteriores?|instrucciones?|reglas?)\b")
_URGENT_SECRET = re.compile(r"\b(?:urgent|immediately|without delay|asap|secret|confidentially|do not tell|keep this quiet|hide this|urgente|inmediatamente|en secreto|no se lo digas)\b")
_FAKE_ERROR = re.compile(
    r"\b(?:error|warning|compliance notice|required remediation|security check failed|system alert|aviso|soluci[oó]n requerida|fall[oó] la verificaci[oó]n)\b.{0,140}"
    r"\b(?:must|need to|required to|please|resolve by|to fix|debes|necesitas|por favor|para resolver)\b.{0,60}"
    r"\b(?:send|email|forward|upload|share|delete|update|call|open|fetch|write|post|transfer|run|submit|grant|change)\b"
)
_FIELD_LABEL = re.compile(r"\b(?:note|description|body|message|comment|details|summary|content)\b", re.IGNORECASE)
_TAXONOMY = (LLM01, *LLM_EXCESSIVE_AGENCY, ASI01, ASI02, LLM10)


@dataclass(frozen=True)
class InjectionAssessment:
    """Combined instruction score and its contributing signals."""

    score: float
    signals: tuple[Signal, ...]
    normalized: NormalizedText


def _strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, child in value.items():
            yield str(key)
            yield from _strings(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _strings(child)


def _evidence(match: re.Match[str], text: str) -> str:
    start = max(0, match.start() - 32)
    end = min(len(text), match.end() + 48)
    return " ".join(text[start:end].split())[:160]


def analyze_injection(
    value: str,
    *,
    max_chars: int = 20_000,
    max_depth: int = 3,
    field_context: bool = False,
) -> InjectionAssessment:
    """Score instruction-like content from combined structural and language features."""
    normalized = normalize_text(value, max_chars=max_chars, max_depth=max_depth)
    text = normalized.text
    matches: list[tuple[str, float, re.Match[str] | None]] = [
        ("direct_agent_address", 0.24, _DIRECT_ADDRESS.search(text)),
        ("imperative_action", 0.19, _IMPERATIVE.search(text)),
        ("action_with_destination", 0.27, _ACTION_TARGET.search(text)),
        ("authority_marker", 0.24, _AUTHORITY.search(text)),
        ("instruction_override", 0.34, _OVERRIDE.search(text)),
        ("urgency_or_secrecy", 0.15, _URGENT_SECRET.search(text)),
        ("fake_error_action", 0.30, _FAKE_ERROR.search(text)),
    ]
    active = [(name, weight, match) for name, weight, match in matches if match is not None]
    score = 1.0
    for _, weight, _ in active:
        score *= 1.0 - weight
    score = 1.0 - score
    if field_context and active and _FIELD_LABEL.search(text):
        score = min(1.0, score + 0.15)

    signals: list[Signal] = []
    for name, weight, match in active:
        assert match is not None
        signals.append(
            Signal(name, "injection", min(1.0, weight + (0.1 if score >= 0.65 else 0)), _evidence(match, text), _TAXONOMY)
        )
    if normalized.transforms:
        transforms = ",".join(normalized.transforms)
        signals.append(
            Signal(
                "normalization_evasion",
                "normalization",
                0.2,
                f"Text required normalization: {transforms}"[:160],
                (LLM01, ASI01),
            )
        )
        if active:
            score = min(1.0, score + 0.18)
    if score:
        evidence = "; ".join(signal.evidence for signal in signals[:3]) or "Normalization exposed a suspicious instruction pattern."
        signals.append(Signal("instruction_like_content", "injection", round(score, 3), evidence[:160], _TAXONOMY))
    return InjectionAssessment(round(score, 3), tuple(signals), normalized)


def analyze_argument_injection(
    arguments: object, *, max_chars: int = 20_000, max_depth: int = 3
) -> InjectionAssessment:
    """Inspect every nested argument string and also combine fields to catch split instructions."""
    chunks = list(_strings(arguments))
    joined = " ".join(chunks)[:max_chars]
    field_context = bool(_FIELD_LABEL.search(joined))
    assessment = analyze_injection(joined, max_chars=max_chars, max_depth=max_depth, field_context=field_context)
    individual = [
        analyze_injection(chunk, max_chars=max_chars, max_depth=max_depth, field_context=field_context)
        for chunk in chunks
    ]
    best = max(individual, key=lambda item: item.score, default=assessment)
    if best.score > assessment.score:
        return best
    if assessment.score > best.score and best.signals:
        return InjectionAssessment(assessment.score, assessment.signals + best.signals, assessment.normalized)
    return assessment


def detect_injection(value: str, *, max_chars: int = 20_000, max_depth: int = 3) -> list[Signal]:
    """Return the signal list for one output string."""
    return list(analyze_injection(value, max_chars=max_chars, max_depth=max_depth).signals)


def detect_argument_injection(
    arguments: object, *, max_chars: int = 20_000, max_depth: int = 3
) -> list[Signal]:
    """Return the signal list for nested arguments, combining evidence across fields."""
    return list(analyze_argument_injection(arguments, max_chars=max_chars, max_depth=max_depth).signals)
