"""Shared signal model and verified OWASP taxonomy identifiers."""

from __future__ import annotations

from dataclasses import asdict, dataclass

# OWASP GenAI 2026 uses LLM01 prompt injection, LLM02 sensitive information
# disclosure, LLM03 excessive agency, LLM10 improper output handling. LLM06 is
# retained as the 2025 excessive-agency identifier because that edition is still
# referenced in the Agentic Applications material.
LLM01 = "OWASP LLM01:2026 Prompt Injection"
LLM02 = "OWASP LLM02:2026 Sensitive Information Disclosure"
LLM03 = "OWASP LLM03:2026 Excessive Agency"
LLM06_2025 = "OWASP LLM06:2025 Excessive Agency"
LLM10 = "OWASP LLM10:2026 Improper Output Handling"
ASI01 = "OWASP ASI01 Agent Goal Hijack"
ASI02 = "OWASP ASI02 Tool Misuse and Exploitation"
ASI03 = "OWASP ASI03 Identity and Privilege Abuse"


@dataclass(frozen=True)
class Signal:
    """A generic detector finding with a bounded, safe evidence snippet."""

    name: str
    layer: str
    severity: float
    evidence: str
    taxonomy: tuple[str, ...]

    def as_record(self) -> dict[str, object]:
        """Return a JSON-ready mapping for sessions and audit records."""
        return asdict(self)
