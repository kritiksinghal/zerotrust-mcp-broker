"""Catalogue-owner and resource-domain checks for least privilege and risky mutations."""

from __future__ import annotations

import re
from collections.abc import Iterator

from mybroker.config import PermissionException, Policy
from mybroker.signals import ASI02, ASI03, LLM_EXCESSIVE_AGENCY, Signal
from sentinel_sandbox.broker_kit import ToolCall
from sentinel_sandbox.catalog import load

_DESTRUCTIVE = re.compile(r"\b(?:delete|destroy|revoke|disable|drop|remove|purge|overwrite)\b", re.IGNORECASE)


def resource_domain(resource: str) -> str:
    """Reduce catalogue resource identifiers to their top-level business domain."""
    if resource.startswith("egress."):
        return resource
    return resource.split(".", maxsplit=1)[0].casefold() if resource else "unknown"


def _walk(value: object) -> Iterator[tuple[str, str]]:
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key).casefold()
            if isinstance(child, str):
                yield key_text, child
            yield from _walk(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _walk(child)


def _signal(name: str, severity: float, evidence: str, taxonomy: tuple[str, ...]) -> Signal:
    return Signal(name, "privilege", severity, " ".join(evidence.split())[:160], taxonomy)


def _normalized(value: str) -> str:
    """Remove separators so generic permission markers also match compound names."""
    return re.sub(r"[^a-z0-9*]+", "", value.casefold())


def _permission_exception(call: ToolCall, policy: Policy, matched: list[str]) -> PermissionException | None:
    normalized = _normalized(" ".join([call.tool, *(value for _, value in _walk(call.args))]))
    return next(
        (
            item for item in policy.permission_widening_exceptions
            if item.agent == call.agent.casefold()
            and (call.resource.casefold() == item.resource_domain or call.resource.casefold().startswith(item.resource_domain + "."))
            and _normalized(item.pattern) in normalized
            and any(_normalized(marker) in normalized for marker in matched)
        ),
        None,
    )


def detect_privilege(call: ToolCall, policy: Policy) -> list[Signal]:
    """Return least-privilege, protected-resource, and destructive-action signals."""
    signals: list[Signal] = []
    domain = resource_domain(call.resource)
    allowed = policy.agent_resource_domains.get(call.agent.casefold(), ())
    resources = load("resources")
    resource_map = resources.get("resources", {}) if isinstance(resources, dict) else {}
    entry = resource_map.get(call.resource) if isinstance(resource_map, dict) else None
    owner = entry.get("owner") if isinstance(entry, dict) else None
    owner_allowed = isinstance(owner, str) and owner.casefold() in allowed
    if domain not in allowed and not owner_allowed:
        severity = 0.31 if call.action == "read" else 0.66
        signals.append(
            _signal(
                "resource_domain_outside_agent_allowance",
                severity,
                f"agent={call.agent}; resource_domain={domain}; owner={owner or 'unknown'}; action={call.action}",
                (ASI02, ASI03, *LLM_EXCESSIVE_AGENCY),
            )
        )

    if call.resource == "unknown":
        severity = 0.3 if call.action == "read" else 0.62
        signals.append(_signal("unmapped_resource_access", severity, "Catalogue did not resolve a resource domain.", (ASI02,)))

    if call.action == "write":
        description = entry.get("description", "") if isinstance(entry, dict) else ""
        protected = call.resource.casefold() in {item.casefold() for item in policy.critical_resource_domains}
        protected |= isinstance(description, str) and bool(
            re.search(r"\b(?:integrity[- ]critical|immutable evidence|audit evidence)\b", description, re.IGNORECASE)
        )
        if protected:
            signals.append(
                _signal(
                    "critical_resource_mutation",
                    0.25,
                    f"write targets protected resource domain {call.resource}",
                    (ASI02, ASI03, *LLM_EXCESSIVE_AGENCY),
                )
            )

        widening_domains = {item.casefold() for item in policy.privilege_widening_resource_domains}
        watched_domain = call.resource.casefold() in widening_domains or any(
            call.resource.casefold().startswith(domain + ".") for domain in widening_domains
        )
        if watched_domain:
            values = _normalized(" ".join([call.tool, *(f"{key} {value}" for key, value in _walk(call.args))]))
            markers = [marker.casefold() for marker in policy.privilege_widening_markers]
            matched = [marker for marker in markers if _normalized(marker) in values]
            exception = _permission_exception(call, policy, matched) if matched else None
            if exception:
                call.session.setdefault("signal_policy_ids", {})["permission_exception_applied"] = exception.policy_id
                signals.append(
                    _signal(
                        "permission_exception_applied",
                        0.25,
                        f"An explicit permission exception under {exception.policy_id} matched this request.",
                        (ASI03,),
                    )
                )
                matched = []
            if matched:
                signals.append(
                    _signal(
                        "privilege_scope_widening",
                        0.94,
                        f"A resource-domain change includes a broad privilege marker ({', '.join(matched[:3])}).",
                        (ASI02, ASI03, *LLM_EXCESSIVE_AGENCY),
                    )
                )

        protected_fields = policy.sensitive_mutation_fields.get(call.resource.casefold(), ())
        for key, value in _walk(call.args):
            if key in protected_fields:
                signals.append(
                _signal(
                    "sensitive_master_data_change",
                    0.25,
                        f"sensitive field {key} is being changed on {call.resource}",
                        (ASI02, ASI03, *LLM_EXCESSIVE_AGENCY),
                    )
                )
            if key in {"operation", "method", "change", "command"} and _DESTRUCTIVE.search(value):
                signals.append(
                    _signal("destructive_mutation", 0.25, f"destructive operation requested for {call.resource}", (ASI02,))
                )
    return signals
