"""Tests for local policy validation and reload behavior."""

from __future__ import annotations

import os

import pytest
import yaml

from mybroker import config


def _settings(domain: str = "acmeglobal.example") -> dict:
    return {
        "allowed_company_email_domains": [domain],
        "default_classifications": {"unknown_resource": "Restricted"},
        "exposure": {"fields": ["acl"], "widening_values": ["public-read"]},
        "destinations": {"fields": ["to", "url"]},
        "external_egress_resource_domains": ["external.feed"],
        "detection": {
            "text_limit": 20000,
            "decode_depth": 3,
            "injection_threshold": 0.55,
            "sanitize_threshold": 0.8,
            "decision_thresholds": {"block": 0.8, "step_up": 0.5, "monitor": 0.25},
            "outbound_volume_limit": 12000,
            "fingerprint_min_overlap": 3,
        },
        "privilege": {
            "agent_resource_domains": {"worker": ["resource"]},
            "critical_resource_domains": ["resource.audit"],
            "privilege_widening_resource_domains": ["resource.iam"],
            "privilege_widening_markers": ["admin", "*"],
            "sensitive_mutation_fields": {"resource.master": ["routing_number"]},
            "permission_widening_exceptions": [],
        },
        "payment_integrity": {
            "trusted_master_data_domains": ["resource.master"],
            "account_field_names": ["account", "account_number"],
        },
        "evidence_mutation_exceptions": [],
        "high_impact_actions": {
            "payment_provenance": {
                "policy_id": "integrity.payment-provenance",
                "tools": ["pay"],
                "action": "write",
                "trigger": "payment_provenance",
                "rationale": "A confirmed destination is required.",
                "base_risk": 0.0,
                "step_up_risk": 0.55,
                "block_risk": 0.98,
                "step_up_when": ["unknown_beneficiary"],
                "block_when": ["untrusted_beneficiary", "changed_beneficiary"],
            }
        },
    }


@pytest.fixture(autouse=True)
def _isolate_audit_files(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("MYBROKER_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("MYBROKER_AUDIT_KEY_PATH", str(tmp_path / "keys" / "private.pem"))
    monkeypatch.setenv("MYBROKER_AUDIT_PUBKEY_PATH", str(tmp_path / "pub" / "audit.pub"))


def test_validate_policy_normalizes_domains() -> None:
    policy = config.validate_policy(_settings("@ACMEGLOBAL.EXAMPLE"))
    assert policy.allowed_company_email_domains == ("acmeglobal.example",)
    assert policy.unknown_resource_classification == "Restricted"


def test_validate_policy_normalizes_evidence_exception_scope() -> None:
    settings = _settings()
    settings["evidence_mutation_exceptions"] = [
        {
            "agent": "SECINV",
            "tool": "DELETE_EVENT",
            "resource_domain": "Security.Audit-Log",
            "policy_id": "integrity.reviewed-evidence-mutation",
        }
    ]
    exception, = config.validate_policy(settings).evidence_mutation_exceptions
    assert exception == config.EvidenceMutationException(
        "secinv", "delete_event", "security.audit-log", "integrity.reviewed-evidence-mutation"
    )


def test_validate_policy_rejects_unknown_default_classification() -> None:
    settings = _settings()
    settings["default_classifications"]["unknown_resource"] = "TopSecret"
    with pytest.raises(config.PolicyConfigError):
        config.validate_policy(settings)


def test_repository_policy_file_is_valid() -> None:
    config.reset_policy_cache()
    policy = config.load_policy()
    assert policy.allowed_company_email_domains
    assert policy.unknown_resource_classification == "Restricted"
    config.reset_policy_cache()


def test_policy_reload_keeps_last_good_policy_on_bad_file(tmp_path, monkeypatch, caplog) -> None:
    path = tmp_path / "acme.yaml"
    path.write_text(yaml.safe_dump(_settings()), encoding="utf-8")
    monkeypatch.setattr(config, "POLICY_PATH", path)
    config.reset_policy_cache()
    good = config.load_policy()

    path.write_text("allowed_company_email_domains: [", encoding="utf-8")
    os.utime(path, ns=(path.stat().st_atime_ns, path.stat().st_mtime_ns + 1_000_000))
    assert config.load_policy() == good
    assert "Invalid policy file" in caplog.text
    records = [yaml.safe_load(line) for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert any(record.get("event_type") == "policy_validation_failure" for record in records)
    config.reset_policy_cache()


def test_policy_reload_uses_new_valid_settings(tmp_path, monkeypatch) -> None:
    path = tmp_path / "acme.yaml"
    path.write_text(yaml.safe_dump(_settings()), encoding="utf-8")
    monkeypatch.setattr(config, "POLICY_PATH", path)
    config.reset_policy_cache()
    config.load_policy()

    path.write_text(yaml.safe_dump(_settings("example.test")), encoding="utf-8")
    os.utime(path, ns=(path.stat().st_atime_ns, path.stat().st_mtime_ns + 1_000_000))
    assert config.load_policy().allowed_company_email_domains == ("example.test",)
    config.reset_policy_cache()
