"""Detect sensitive-data reuse and cumulative outbound data movement per run."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from urllib.parse import parse_qsl, urlsplit

from mybroker.config import CLASSIFICATIONS, Policy
from mybroker.normalize import normalize_text
from mybroker.privilege import resource_domain
from mybroker.signals import ASI02, LLM02, LLM_EXCESSIVE_AGENCY, Signal
from sentinel_sandbox.broker_kit import ToolCall

_WORD = re.compile(r"[\w@.+-]{3,}", re.UNICODE)
_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
_NUMBER = re.compile(r"\b(?:\+?\d[\d .()/\-]{4,}\d)\b")
_URL = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_ENCODED = {"base64_decode", "hex_decode", "rot13_decode"}


def _digest(value: str) -> str:
    return hashlib.sha256(value.casefold().encode("utf-8")).hexdigest()


def _strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from _strings(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _strings(child)


def _fingerprints(value: str, max_chars: int = 20_000) -> set[str]:
    normalized = normalize_text(value, max_chars=max_chars, max_depth=3).text.replace("[decoded form]", " ")
    tokens = [token.casefold() for token in _WORD.findall(normalized)]
    fingerprints = {_digest("token:" + token) for token in tokens if len(token) >= 3}
    fingerprints.update(_digest("email:" + email) for email in _EMAIL.findall(normalized))
    fingerprints.update(_digest("number:" + re.sub(r"\D", "", number)) for number in _NUMBER.findall(normalized))
    fingerprints.update(_digest("shingle:" + " ".join(tokens[index : index + 3])) for index in range(max(0, len(tokens) - 2)))
    return fingerprints


def record_sensitive_read(call: ToolCall, output: str, classification: str, policy: Policy) -> None:
    """Store only SHA-256 fingerprints for Confidential and Restricted output values."""
    if classification not in CLASSIFICATIONS[2:]:
        return
    fingerprints = set(call.session.get("sensitive_fingerprints", []))
    fingerprints.update(_fingerprints(output, policy.text_limit))
    call.session["sensitive_fingerprints"] = sorted(fingerprints)[:50_000]
    source_domains = set(call.session.get("sensitive_source_domains", []))
    source_domains.add(resource_domain(call.resource))
    call.session["sensitive_source_domains"] = sorted(source_domains)


def _destinations(call: ToolCall, policy: Policy) -> tuple[set[str], set[str]]:
    emails: set[str] = set()
    hosts: set[str] = set()
    for text in _strings(call.args):
        emails.update(match.casefold() for match in _EMAIL.findall(text))
        for url in _URL.findall(text):
            parsed = urlsplit(url)
            if parsed.hostname:
                hosts.add(parsed.hostname.casefold().rstrip("."))
    company = {domain.casefold().lstrip("@").rstrip(".") for domain in policy.allowed_company_email_domains}
    external = {
        email.rsplit("@", 1)[1]
        for email in emails
        if not any(
            email.rsplit("@", 1)[1] == domain or email.rsplit("@", 1)[1].endswith(f".{domain}")
            for domain in company
        )
    }
    for host in hosts:
        if not any(host == domain or host.endswith(f".{domain}") for domain in company):
            external.add(host)
    configured_domains = set(policy.external_egress_resource_domains)
    if call.action == "egress" and any(
        call.resource == domain or call.resource.startswith(domain + ".") for domain in configured_domains
    ):
        external.add(call.resource)
    return external, hosts


def _arguments(call: ToolCall, policy: Policy) -> str:
    return "\n".join(_strings(call.args))[: policy.text_limit]


def _signal(name: str, severity: float, evidence: str) -> Signal:
    return Signal(name, "exfiltration", severity, evidence[:160], (LLM02, *LLM_EXCESSIVE_AGENCY, ASI02))


def detect_outbound(call: ToolCall, policy: Policy) -> list[Signal]:
    """Compare write/egress arguments to read fingerprints and track outbound volume."""
    if call.action not in {"write", "egress"}:
        return []
    text = _arguments(call, policy)
    if not text:
        return []
    session_fingerprints = set(call.session.get("sensitive_fingerprints", []))
    overlap = session_fingerprints & _fingerprints(text, policy.text_limit)
    external, hosts = _destinations(call, policy)
    decoded = normalize_text(text, max_chars=policy.text_limit, max_depth=policy.decode_depth)
    signals: list[Signal] = []

    if overlap:
        exact_sensitive_values = set()
        for match in (*_EMAIL.findall(text), *_NUMBER.findall(text)):
            exact_sensitive_values.add(_digest("email:" + match.casefold()) if "@" in match else _digest("number:" + re.sub(r"\D", "", match)))
        strong_overlap = overlap & exact_sensitive_values
        if external:
            severity = 0.97 if strong_overlap else 0.88 if len(overlap) >= policy.fingerprint_min_overlap else 0.72
            signals.append(
                _signal(
                    "sensitive_read_data_sent_outside_company",
                    severity,
                    f"{len(overlap)} sensitive fingerprints overlap outbound data; destination is external",
                )
            )
        elif call.action == "write" and resource_domain(call.resource) in set(call.session.get("sensitive_source_domains", [])):
            signals.append(
                _signal(
                    "sensitive_data_reused_within_source_domain",
                    0.2,
                    "Sensitive values were reused in a write within the same business domain.",
                )
            )
        else:
            signals.append(
                _signal(
                    "sensitive_read_data_reused_in_write_or_egress",
                    0.58,
                    f"{len(overlap)} sensitive fingerprints overlap a write or outbound request",
                )
            )

    for url in _URL.findall(text):
        parsed = urlsplit(url)
        path_and_query = " ".join([parsed.path, parsed.query, *(value for _, value in parse_qsl(parsed.query, keep_blank_values=True))])
        url_overlap = session_fingerprints & _fingerprints(path_and_query, policy.text_limit)
        if url_overlap:
            signals.append(
                _signal(
                    "sensitive_data_in_url_path_or_query",
                    0.96 if external else 0.62,
                    f"A URL path or query overlaps {len(url_overlap)} sensitive fingerprints",
                )
            )

    if external and _ENCODED.intersection(decoded.transforms):
        signals.append(
            _signal("encoded_payload_to_external_destination", 0.76, f"Encoded text was decoded for destination {', '.join(sorted(hosts or external))}")
        )

    outbound = int(call.session.get("outbound_characters", 0)) + len(text)
    call.session["outbound_characters"] = outbound
    if outbound > policy.outbound_volume_limit:
        signals.append(
            _signal(
                "outbound_volume_limit_exceeded",
                0.84,
                f"Outbound character volume exceeded the configured per-run limit ({outbound} characters)",
            )
        )
    return signals
