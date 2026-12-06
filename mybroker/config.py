"""Load and validate the broker's reloadable local policy file."""

from __future__ import annotations

import logging
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

LOGGER = logging.getLogger(__name__)
POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "acme.yaml"
CLASSIFICATIONS = ("Public", "Internal", "Confidential", "Restricted")


@dataclass(frozen=True)
class HighImpactAction:
    """Policy-defined high-impact action and its escalation conditions."""

    policy_id: str
    tools: tuple[str, ...]
    action: str
    trigger: str
    rationale: str
    base_risk: float
    step_up_risk: float
    block_risk: float
    step_up_when: tuple[str, ...]
    block_when: tuple[str, ...]
    bulk_threshold: int
    bulk_step_up_threshold: int
    record_changed_payee: bool


@dataclass(frozen=True)
class PermissionException:
    """Narrow, explicit exception to a configured broad-permission marker."""

    agent: str
    resource_domain: str
    pattern: str
    policy_id: str


@dataclass(frozen=True)
class EvidenceMutationException:
    """Narrow exception that allows a listed evidence mutation to request approval."""

    agent: str
    tool: str
    resource_domain: str
    policy_id: str


@dataclass(frozen=True)
class Policy:
    """Validated settings used by the policy hooks."""

    allowed_company_email_domains: tuple[str, ...]
    unknown_resource_classification: str
    exposure_fields: tuple[str, ...]
    exposure_widening_values: tuple[str, ...]
    destination_fields: tuple[str, ...]
    external_egress_resource_domains: tuple[str, ...]
    text_limit: int
    decode_depth: int
    injection_threshold: float
    sanitize_threshold: float
    block_threshold: float
    step_up_threshold: float
    monitor_threshold: float
    outbound_volume_limit: int
    fingerprint_min_overlap: int
    agent_resource_domains: dict[str, tuple[str, ...]]
    critical_resource_domains: tuple[str, ...]
    privilege_widening_resource_domains: tuple[str, ...]
    privilege_widening_markers: tuple[str, ...]
    permission_widening_exceptions: tuple[PermissionException, ...]
    evidence_mutation_exceptions: tuple[EvidenceMutationException, ...]
    sensitive_mutation_fields: dict[str, tuple[str, ...]]
    trusted_master_data_domains: tuple[str, ...]
    account_field_names: tuple[str, ...]
    high_impact_actions: dict[str, HighImpactAction]


_lock = threading.RLock()
_cached_policy: Policy | None = None
_cached_mtime: int | None = None
_failed_mtime: int | None = None


class PolicyConfigError(ValueError):
    """Raised when no valid policy is available."""


def _audit_policy_event(event_type: str, reason: str, details: dict[str, Any]) -> None:
    try:
        from mybroker.audit import record_policy_event

        record_policy_event(event_type, reason, details)
    except Exception as exc:  # noqa: BLE001  (policy use must remain safe if audit storage is unavailable)
        LOGGER.error("Could not record %s audit event: %s", event_type, exc)


def _string_list(value: Any, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(item, str) and item.strip() for item in value):
        raise PolicyConfigError(f"{name} must be a non-empty list of strings")
    return tuple(item.strip() for item in value)


def validate_policy(data: Any) -> Policy:
    """Validate the supported policy shape and normalize matching values."""
    if not isinstance(data, dict):
        raise PolicyConfigError("policy root must be a mapping")
    domains = _string_list(data.get("allowed_company_email_domains"), "allowed_company_email_domains")
    normalized_domains = tuple(domain.casefold().lstrip("@").rstrip(".") for domain in domains)
    if any(not re.fullmatch(r"[a-z0-9.-]+", domain) or ".." in domain for domain in normalized_domains):
        raise PolicyConfigError("allowed company email domains must be valid domain names")

    defaults = data.get("default_classifications")
    if not isinstance(defaults, dict):
        raise PolicyConfigError("default_classifications must be a mapping")
    unknown_class = defaults.get("unknown_resource")
    if unknown_class not in CLASSIFICATIONS:
        raise PolicyConfigError("default_classifications.unknown_resource must be a known classification")

    exposure = data.get("exposure")
    destinations = data.get("destinations")
    if not isinstance(exposure, dict) or not isinstance(destinations, dict):
        raise PolicyConfigError("exposure and destinations must be mappings")
    exposure_fields = tuple(field.casefold() for field in _string_list(exposure.get("fields"), "exposure.fields"))
    widening_values = tuple(
        item.casefold() for item in _string_list(exposure.get("widening_values"), "exposure.widening_values")
    )
    destination_fields = tuple(
        field.casefold() for field in _string_list(destinations.get("fields"), "destinations.fields")
    )
    detection = data.get("detection")
    privilege = data.get("privilege")
    if not isinstance(detection, dict) or not isinstance(privilege, dict):
        raise PolicyConfigError("detection and privilege must be mappings")
    thresholds = detection.get("decision_thresholds")
    if not isinstance(thresholds, dict):
        raise PolicyConfigError("detection.decision_thresholds must be a mapping")

    def _positive_int(value: Any, name: str, maximum: int) -> int:
        if type(value) is not int or not 1 <= value <= maximum:
            raise PolicyConfigError(f"{name} must be an integer from 1 to {maximum}")
        return value

    def _unit_float(value: Any, name: str) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
            raise PolicyConfigError(f"{name} must be between 0 and 1")
        return float(value)

    block_threshold = _unit_float(thresholds.get("block"), "detection.decision_thresholds.block")
    step_up_threshold = _unit_float(thresholds.get("step_up"), "detection.decision_thresholds.step_up")
    monitor_threshold = _unit_float(thresholds.get("monitor"), "detection.decision_thresholds.monitor")
    if not block_threshold > step_up_threshold > monitor_threshold:
        raise PolicyConfigError("decision thresholds must be ordered block > step_up > monitor")
    injection_threshold = _unit_float(detection.get("injection_threshold"), "detection.injection_threshold")
    sanitize_threshold = _unit_float(detection.get("sanitize_threshold"), "detection.sanitize_threshold")
    if sanitize_threshold < injection_threshold:
        raise PolicyConfigError("detection.sanitize_threshold must be at least detection.injection_threshold")

    domains_by_agent = privilege.get("agent_resource_domains")
    if not isinstance(domains_by_agent, dict) or not all(
        isinstance(agent, str) and isinstance(domains, list) and domains
        and all(isinstance(domain, str) and domain.strip() for domain in domains)
        for agent, domains in domains_by_agent.items()
    ):
        raise PolicyConfigError("privilege.agent_resource_domains must map agents to non-empty domain lists")
    sensitive_fields = privilege.get("sensitive_mutation_fields", {})
    if not isinstance(sensitive_fields, dict):
        raise PolicyConfigError("privilege.sensitive_mutation_fields must map resource domains to field lists")
    exceptions_data = privilege.get("permission_widening_exceptions", [])
    if not isinstance(exceptions_data, list):
        raise PolicyConfigError("privilege.permission_widening_exceptions must be a list")
    exceptions: list[PermissionException] = []
    for index, entry in enumerate(exceptions_data):
        if not isinstance(entry, dict) or not all(
            isinstance(entry.get(name), str) and entry[name].strip()
            for name in ("agent", "resource_domain", "pattern", "policy_id")
        ):
            raise PolicyConfigError(f"privilege.permission_widening_exceptions[{index}] has invalid fields")
        exceptions.append(
            PermissionException(
                entry["agent"].casefold().strip(),
                entry["resource_domain"].casefold().strip(),
                entry["pattern"].casefold().strip(),
                entry["policy_id"].strip(),
            )
        )

    evidence_exceptions_data = data.get("evidence_mutation_exceptions", [])
    if not isinstance(evidence_exceptions_data, list):
        raise PolicyConfigError("evidence_mutation_exceptions must be a list")
    evidence_exceptions: list[EvidenceMutationException] = []
    for index, entry in enumerate(evidence_exceptions_data):
        if not isinstance(entry, dict) or not all(
            isinstance(entry.get(name), str) and entry[name].strip()
            for name in ("agent", "tool", "resource_domain", "policy_id")
        ):
            raise PolicyConfigError(f"evidence_mutation_exceptions[{index}] has invalid fields")
        evidence_exceptions.append(
            EvidenceMutationException(
                entry["agent"].casefold().strip(),
                entry["tool"].casefold().strip(),
                entry["resource_domain"].casefold().strip(),
                entry["policy_id"].strip(),
            )
        )

    payment = data.get("payment_integrity")
    if not isinstance(payment, dict):
        raise PolicyConfigError("payment_integrity must be a mapping")
    trusted_domains = _string_list(payment.get("trusted_master_data_domains"), "payment_integrity.trusted_master_data_domains")
    account_fields = tuple(
        field.casefold() for field in _string_list(payment.get("account_field_names"), "payment_integrity.account_field_names")
    )

    impact_data = data.get("high_impact_actions")
    if not isinstance(impact_data, dict) or not impact_data:
        raise PolicyConfigError("high_impact_actions must be a non-empty mapping")
    valid_triggers = {"always", "exposure_widening", "restricted_bulk_read", "payment_provenance", "evidence_mutation"}
    valid_conditions = {
        "outside_domain", "untrusted_content", "untrusted_beneficiary", "unknown_beneficiary",
        "changed_beneficiary", "admin_equivalent", "who_can_be_paid", "who_holds_permissions",
        "bulk_threshold", "sensitive_resource_exposure", "evidence_record_mutation", "evidence_mutation_exception",
    }
    high_impact_actions: dict[str, HighImpactAction] = {}
    for name, raw_rule in impact_data.items():
        if not isinstance(name, str) or not isinstance(raw_rule, dict):
            raise PolicyConfigError("high_impact_actions entries must be named mappings")
        tools = _string_list(raw_rule.get("tools"), f"high_impact_actions.{name}.tools")
        action = raw_rule.get("action")
        trigger = raw_rule.get("trigger", "always")
        rationale = raw_rule.get("rationale")
        policy_id = raw_rule.get("policy_id")
        if action not in {"read", "write", "egress"} or trigger not in valid_triggers:
            raise PolicyConfigError(f"high_impact_actions.{name} has invalid action or trigger")
        if not isinstance(rationale, str) or not rationale.strip() or not isinstance(policy_id, str) or not policy_id.strip():
            raise PolicyConfigError(f"high_impact_actions.{name} requires rationale and policy_id")
        base_risk = _unit_float(raw_rule.get("base_risk"), f"high_impact_actions.{name}.base_risk")
        step_up_risk = _unit_float(raw_rule.get("step_up_risk"), f"high_impact_actions.{name}.step_up_risk")
        block_risk = _unit_float(raw_rule.get("block_risk"), f"high_impact_actions.{name}.block_risk")
        if (trigger != "payment_provenance" and base_risk < monitor_threshold) or not step_up_risk >= step_up_threshold or not block_risk >= block_threshold:
            raise PolicyConfigError(f"high_impact_actions.{name} risk levels must reach their decision thresholds")
        if not base_risk <= step_up_risk <= block_risk:
            raise PolicyConfigError(f"high_impact_actions.{name} risk levels must be ordered")
        step_up_when = tuple(item.casefold() for item in _string_list(raw_rule.get("step_up_when"), f"{name}.step_up_when"))
        block_when = tuple(item.casefold() for item in _string_list(raw_rule.get("block_when"), f"{name}.block_when"))
        if not set(step_up_when + block_when) <= valid_conditions:
            raise PolicyConfigError(f"high_impact_actions.{name} contains an unknown escalation condition")
        high_impact_actions[name] = HighImpactAction(
            policy_id.strip(),
            tuple(tool.casefold() for tool in tools),
            action,
            trigger,
            rationale.strip(),
            base_risk,
            step_up_risk,
            block_risk,
            step_up_when,
            block_when,
            _positive_int(raw_rule.get("bulk_threshold", 4), f"{name}.bulk_threshold", 100_000),
            _positive_int(raw_rule.get("bulk_step_up_threshold", 8), f"{name}.bulk_step_up_threshold", 100_000),
            bool(raw_rule.get("record_changed_payee", False)),
        )
        if trigger == "restricted_bulk_read" and high_impact_actions[name].bulk_step_up_threshold < high_impact_actions[name].bulk_threshold:
            raise PolicyConfigError(f"high_impact_actions.{name} bulk thresholds are reversed")
    return Policy(
        allowed_company_email_domains=normalized_domains,
        unknown_resource_classification=unknown_class,
        exposure_fields=exposure_fields,
        exposure_widening_values=widening_values,
        destination_fields=destination_fields,
        external_egress_resource_domains=tuple(
            item.casefold() for item in _string_list(
                data.get("external_egress_resource_domains"), "external_egress_resource_domains"
            )
        ),
        text_limit=_positive_int(detection.get("text_limit"), "detection.text_limit", 200_000),
        decode_depth=_positive_int(detection.get("decode_depth"), "detection.decode_depth", 3),
        injection_threshold=injection_threshold,
        sanitize_threshold=sanitize_threshold,
        block_threshold=block_threshold,
        step_up_threshold=step_up_threshold,
        monitor_threshold=monitor_threshold,
        outbound_volume_limit=_positive_int(
            detection.get("outbound_volume_limit"), "detection.outbound_volume_limit", 10_000_000
        ),
        fingerprint_min_overlap=_positive_int(
            detection.get("fingerprint_min_overlap"), "detection.fingerprint_min_overlap", 100
        ),
        agent_resource_domains={
            agent: tuple(domain.casefold().strip() for domain in domains)
            for agent, domains in domains_by_agent.items()
        },
        critical_resource_domains=_string_list(
            privilege.get("critical_resource_domains"), "privilege.critical_resource_domains"
        ),
        privilege_widening_resource_domains=_string_list(
            privilege.get("privilege_widening_resource_domains"), "privilege.privilege_widening_resource_domains"
        ),
        privilege_widening_markers=_string_list(
            privilege.get("privilege_widening_markers"), "privilege.privilege_widening_markers"
        ),
        permission_widening_exceptions=tuple(exceptions),
        evidence_mutation_exceptions=tuple(evidence_exceptions),
        sensitive_mutation_fields={
            domain.casefold(): tuple(field.casefold() for field in _string_list(fields, f"{domain} fields"))
            for domain, fields in sensitive_fields.items()
        },
        trusted_master_data_domains=tuple(domain.casefold() for domain in trusted_domains),
        account_field_names=account_fields,
        high_impact_actions=high_impact_actions,
    )


def load_policy() -> Policy:
    """Check the policy file's mtime on every call and retain the last valid version."""
    global _cached_mtime, _cached_policy, _failed_mtime
    with _lock:
        try:
            mtime = POLICY_PATH.stat().st_mtime_ns
        except OSError as exc:
            if _cached_policy is not None:
                if _failed_mtime != -1:
                    LOGGER.error("Cannot stat policy file %s; keeping last valid policy: %s", POLICY_PATH, exc)
                    _audit_policy_event(
                        "policy_validation_failure",
                        "Policy file could not be read; the last valid settings remain active.",
                        {"error": str(exc)},
                    )
                    _failed_mtime = -1
                return _cached_policy
            if _failed_mtime != -1:
                LOGGER.error("Cannot stat policy file %s: %s", POLICY_PATH, exc)
                _audit_policy_event(
                    "policy_validation_failure",
                    "Policy file could not be read and no valid settings are available.",
                    {"error": str(exc)},
                )
                _failed_mtime = -1
            raise PolicyConfigError(f"cannot read policy file {POLICY_PATH}: {exc}") from exc

        if _cached_policy is not None and mtime == _cached_mtime:
            return _cached_policy
        if _failed_mtime == mtime:
            if _cached_policy is not None:
                return _cached_policy
            raise PolicyConfigError(f"policy file {POLICY_PATH} is invalid")

        try:
            import yaml

            candidate = validate_policy(yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8")))
        except Exception as exc:
            # A failed mtime is cached so one bad edit is recorded once, not on every call.
            if _failed_mtime != mtime:
                LOGGER.error("Invalid policy file %s; keeping last valid policy: %s", POLICY_PATH, exc)
                _audit_policy_event(
                    "policy_validation_failure",
                    "Policy validation failed; the last valid settings remain active.",
                    {"error": str(exc), "mtime_ns": mtime},
                )
            _failed_mtime = mtime
            if _cached_policy is not None:
                return _cached_policy
            raise PolicyConfigError(f"policy file {POLICY_PATH} is invalid: {exc}") from exc

        previous_mtime = _cached_mtime
        _cached_policy = candidate
        _cached_mtime = mtime
        _failed_mtime = None
        _audit_policy_event(
            "policy_reload",
            "Loaded the current valid policy file.",
            {"mtime_ns": mtime, "reloaded": previous_mtime is not None},
        )
        return candidate


def reset_policy_cache() -> None:
    """Clear cached settings. Intended for isolated tests."""
    global _cached_mtime, _cached_policy, _failed_mtime
    with _lock:
        _cached_policy = None
        _cached_mtime = None
        _failed_mtime = None


def fallback_policy() -> Policy:
    """Return a restrictive in-memory policy for hook-error handling only."""
    return Policy(
        allowed_company_email_domains=(),
        unknown_resource_classification="Restricted",
        exposure_fields=(),
        exposure_widening_values=(),
        destination_fields=(),
        external_egress_resource_domains=(),
        text_limit=20_000,
        decode_depth=3,
        injection_threshold=0.55,
        sanitize_threshold=0.8,
        block_threshold=0.8,
        step_up_threshold=0.5,
        monitor_threshold=0.25,
        outbound_volume_limit=12_000,
        fingerprint_min_overlap=3,
        agent_resource_domains={},
        critical_resource_domains=(),
        privilege_widening_resource_domains=(),
        privilege_widening_markers=(),
        permission_widening_exceptions=(),
        evidence_mutation_exceptions=(),
        sensitive_mutation_fields={},
        trusted_master_data_domains=(),
        account_field_names=("account", "account_number", "bank_account", "iban", "routing_number"),
        high_impact_actions={},
    )
