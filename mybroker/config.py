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
    sensitive_mutation_fields: dict[str, tuple[str, ...]]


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
        sensitive_mutation_fields={
            domain.casefold(): tuple(field.casefold() for field in _string_list(fields, f"{domain} fields"))
            for domain, fields in sensitive_fields.items()
        },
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
        sensitive_mutation_fields={},
    )
