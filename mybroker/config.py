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
    return Policy(
        allowed_company_email_domains=normalized_domains,
        unknown_resource_classification=unknown_class,
        exposure_fields=exposure_fields,
        exposure_widening_values=widening_values,
        destination_fields=destination_fields,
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
