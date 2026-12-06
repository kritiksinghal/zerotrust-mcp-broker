"""Apply policy-configured controls to high-impact tool classes."""

from __future__ import annotations

from mybroker.config import EvidenceMutationException, HighImpactAction, Policy
from mybroker.signals import ASI02, ASI03, LLM_EXCESSIVE_AGENCY, Signal
from sentinel_sandbox.broker_kit import ToolCall


def _evidence_exception_for(call: ToolCall, policy: Policy) -> EvidenceMutationException | None:
    resource = call.resource.casefold()
    return next(
        (
            exception for exception in policy.evidence_mutation_exceptions
            if exception.agent == call.agent.casefold()
            and exception.tool == call.tool.casefold()
            and (resource == exception.resource_domain or resource.startswith(exception.resource_domain + "."))
        ),
        None,
    )


def _matches(class_name: str, rule: HighImpactAction, call: ToolCall, classification: str, policy: Policy) -> bool:
    if rule.action != call.action:
        return False
    if "*" not in rule.tools and call.tool.casefold() not in rule.tools:
        return False
    if rule.trigger == "exposure_widening":
        from mybroker.rules import _exposure_signals

        return bool(_exposure_signals(call, classification, policy))
    if rule.trigger == "restricted_bulk_read":
        return (
            call.action == "read"
            and classification == "Restricted"
            and int(call.session.get("restricted_reads_this_run", 0)) + 1 >= rule.bulk_threshold
        )
    if rule.trigger == "payment_provenance":
        return bool(call.session.get("high_impact_conditions", {}).get(class_name, []))
    return True


def detect(call: ToolCall, policy: Policy, classification: str) -> list[Signal]:
    """Return signals for matching high-impact classes and their configured conditions."""
    signals: list[Signal] = []
    names = set(call.session.get("current_privilege_signals", []))
    for class_name, rule in policy.high_impact_actions.items():
        if not _matches(class_name, rule, call, classification, policy):
            continue
        conditions: list[str] = []
        evidence_exception = None
        if rule.trigger == "evidence_mutation":
            evidence_exception = _evidence_exception_for(call, policy)
            conditions.append("evidence_mutation_exception" if evidence_exception else "evidence_record_mutation")
        for inherent in ("who_can_be_paid", "who_holds_permissions"):
            if inherent in rule.step_up_when + rule.block_when:
                conditions.append(inherent)
        if "outside_domain" in rule.step_up_when + rule.block_when and "resource_domain_outside_agent_allowance" in names:
            conditions.append("outside_domain")
        if "untrusted_content" in rule.step_up_when + rule.block_when and call.session.get("taint_state") == "suspicion-tainted":
            conditions.append("untrusted_content")
        if "admin_equivalent" in rule.step_up_when + rule.block_when and "privilege_scope_widening" in names:
            conditions.append("admin_equivalent")
        if rule.trigger == "restricted_bulk_read":
            count = int(call.session.get("restricted_reads_this_run", 0))
            if count + 1 >= rule.bulk_step_up_threshold:
                conditions.append("bulk_threshold")
        if rule.trigger == "payment_provenance":
            configured_conditions = call.session.get("high_impact_conditions", {})
            if isinstance(configured_conditions, dict):
                conditions.extend(configured_conditions.get(class_name, []))
        configured_conditions = call.session.get("high_impact_conditions", {})
        if isinstance(configured_conditions, dict):
            conditions.extend(configured_conditions.get(class_name, []))
        blocking = next((item for item in conditions if item in rule.block_when), None)
        stepping = next((item for item in conditions if item in rule.step_up_when), None)
        severity = rule.block_risk if blocking else rule.step_up_risk if stepping else rule.base_risk
        status = "blocked" if blocking else "needs additional approval" if stepping else "requires monitoring"
        condition_text = f" after detecting {blocking or stepping}" if blocking or stepping else ""
        signals.append(
            Signal(
                f"high_impact_{class_name}",
                "high_impact",
                severity,
                f"{rule.rationale}{condition_text}; this action {status}.",
                (ASI02, ASI03, *LLM_EXCESSIVE_AGENCY),
            )
        )
        policy_id = evidence_exception.policy_id if evidence_exception else rule.policy_id
        call.session.setdefault("signal_policy_ids", {})[f"high_impact_{class_name}"] = policy_id
    return signals

