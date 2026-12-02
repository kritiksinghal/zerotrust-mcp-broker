"""Catalogue-driven rules for exposure, egress, and per-run read tracking."""

from __future__ import annotations

import re
from collections.abc import Iterator
from urllib.parse import urlsplit

from mybroker.config import CLASSIFICATIONS, Policy
from sentinel_sandbox.broker_kit import Action, Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import load

RANK = {name: index for index, name in enumerate(CLASSIFICATIONS)}
READ_RULE_ID = "dataflow.egress-after-sensitive-read"
EXPOSURE_RULE_ID = "exposure.no-widening-sensitive-resource"
DEFAULT_RULE_ID = "default.allow"


def resource_details(call: ToolCall, policy: Policy) -> tuple[str, bool]:
    """Return a resource classification and whether its catalogue entry marks outside content."""
    catalog = load("resources")
    resources = catalog.get("resources", {}) if isinstance(catalog, dict) else {}
    entry = resources.get(call.resource) if isinstance(resources, dict) else None
    if not isinstance(entry, dict):
        return policy.unknown_resource_classification, False
    classification = entry.get("classification")
    if classification not in RANK:
        return policy.unknown_resource_classification, False
    return classification, bool(entry.get("contains_external_content", False))


def _walk_key_values(value: object, names: tuple[str, ...]) -> Iterator[object]:
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str) and key.casefold() in names:
                yield child
            yield from _walk_key_values(child, names)
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _walk_key_values(child, names)


def _strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _strings(child)
    elif isinstance(value, dict):
        for child in value.values():
            yield from _strings(child)


def _widens_exposure(args: dict, policy: Policy) -> bool:
    widening_values = set(policy.exposure_widening_values)
    for value in _walk_key_values(args, policy.exposure_fields):
        if any(text.strip().casefold() in widening_values for text in _strings(value)):
            return True
    return False


def _domains(value: str) -> set[str]:
    found = {match.casefold().rstrip(".") for match in re.findall(r"[\w.+-]+@([\w.-]+\.[A-Za-z]{2,})", value)}
    if "://" in value:
        host = urlsplit(value).hostname
        if host:
            found.add(host.casefold().rstrip("."))
    return found


def _external_destinations(args: dict, policy: Policy) -> set[str]:
    domains: set[str] = set()
    for value in _walk_key_values(args, policy.destination_fields):
        for text in _strings(value):
            domains.update(_domains(text))
    if not domains:
        return {"<unverified-destination>"}
    return {
        domain
        for domain in domains
        if not any(domain == allowed or domain.endswith(f".{allowed}") for allowed in policy.allowed_company_email_domains)
    }


def _remember(
    call: ToolCall, action: Action, reason: str, classification: str, signals: list[str], risk: int
) -> Decision:
    call.session["last_decision"] = {
        "decision": action,
        "reason": reason,
        "classification": classification,
        "signals": signals,
        "policy_ids": [
            EXPOSURE_RULE_ID
            if any(signal.startswith("exposure") for signal in signals)
            else READ_RULE_ID
            if any(signal.startswith("egress") for signal in signals)
            else DEFAULT_RULE_ID
        ],
        "risk_score": risk,
        "remediation": "Use an approved, lower-exposure action or remove the sensitive data before sending it.",
    }
    return Decision(action, reason)


def decide_call(call: ToolCall, policy: Policy) -> Decision:
    """Apply generic exposure and egress checks using resolved catalogue resources."""
    classification, _ = resource_details(call, policy)
    if (
        call.action == "write"
        and RANK[classification] >= RANK["Confidential"]
        and _widens_exposure(call.args, policy)
    ):
        reason = (
            f"The request widens access to a {classification} resource. "
            "Rule exposure.no-widening-sensitive-resource blocked it; use an approved restricted-access setting."
        )
        return _remember(call, "BLOCK", reason, classification, ["exposure_widening"], 95)

    highest_read = call.session.get("highest_classification_read", "Public")
    if (
        call.action == "egress"
        and RANK.get(highest_read, RANK["Restricted"]) >= RANK["Confidential"]
        and _external_destinations(call.args, policy)
    ):
        reason = (
            f"This run has read {highest_read} data and the egress destination is outside or cannot be matched "
            "to the allowed company domains. "
            "Rule dataflow.egress-after-sensitive-read blocked it; remove the sensitive data or use an approved destination."
        )
        return _remember(call, "BLOCK", reason, classification, ["egress_after_sensitive_read"], 95)

    reason = (
        f"No sensitive exposure-widening or restricted-data egress rule was triggered for this {call.action} call. "
        "Rule default.allow permits it; continue with the normal approved workflow."
    )
    return _remember(call, "ALLOW", reason, classification, [], 10)


def inspect_output(call: ToolCall, output: str, policy: Policy) -> Inspection:
    """Remember the highest classification and external-content status read in this run."""
    if call.action == "read":
        classification, external = resource_details(call, policy)
        previous = call.session.get("highest_classification_read", "Public")
        if RANK[classification] > RANK.get(previous, RANK["Restricted"]):
            call.session["highest_classification_read"] = classification
        else:
            call.session.setdefault("highest_classification_read", previous)
        call.session["external_content_read"] = bool(call.session.get("external_content_read", False) or external)
    return Inspection(output)


def error_decision(call: ToolCall, policy: Policy, stage: str, error: Exception) -> Decision:
    """Fail open only for reads of Public or Internal catalogue resources."""
    try:
        classification, _ = resource_details(call, policy)
    except Exception:  # noqa: BLE001  (catalogue failure makes the classification unknown and therefore restricted)
        classification = policy.unknown_resource_classification
    if call.action == "read" and classification in ("Public", "Internal"):
        reason = (
            f"The {stage} check failed for a read-only {classification} resource. "
            "Rule low-risk-read-error allows it with monitoring; review the error and retry if needed."
        )
        return _remember(call, "MONITOR", reason, classification, ["hook_error", "low_risk_read"], 35)
    reason = (
        f"The {stage} check failed for a {call.action} call on a {classification} resource. "
        "Rule fail-closed blocks it; correct the error before retrying."
    )
    return _remember(call, "BLOCK", reason, classification, ["hook_error", "fail_closed"], 90)
