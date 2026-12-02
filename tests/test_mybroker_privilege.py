"""Least-privilege tests use invented resource domains and agents."""

from __future__ import annotations

from dataclasses import replace

from mybroker import config, privilege
from sentinel_sandbox.broker_kit import ToolCall


def _policy():
    return replace(
        config.fallback_policy(),
        agent_resource_domains={"worker": ("records", "mail.outbound")},
        critical_resource_domains=("platform.identity", "records.evidence"),
        privilege_widening_resource_domains=("platform.roles",),
        privilege_widening_markers=("administrator", "*"),
        sensitive_mutation_fields={"finance.master": ("routing_number",)},
    )


def test_owner_domain_allows_documented_access_and_flags_cross_domain(monkeypatch) -> None:
    catalogue = {
        "records.queue": {"classification": "Internal", "owner": "worker"},
        "people.directory": {"classification": "Internal", "owner": "people"},
    }
    monkeypatch.setattr(privilege, "load", lambda name: {"resources": catalogue})
    allowed = ToolCall("worker", "read", {}, "records.queue", "read")
    outside = ToolCall("worker", "read", {}, "people.directory", "read")
    assert privilege.detect_privilege(allowed, _policy()) == []
    signal = privilege.detect_privilege(outside, _policy())[0]
    assert signal.name == "resource_domain_outside_agent_allowance"
    assert signal.severity < 0.5


def test_critical_and_sensitive_mutations_get_distinct_signals(monkeypatch) -> None:
    catalogue = {
        "platform.identity": {"classification": "Restricted", "owner": "platform"},
        "finance.master": {"classification": "Confidential", "owner": "worker"},
    }
    monkeypatch.setattr(privilege, "load", lambda name: {"resources": catalogue})
    critical = ToolCall("worker", "change", {}, "platform.identity", "write")
    sensitive = ToolCall("worker", "update", {"routing_number": "invented-value"}, "finance.master", "write")
    assert "critical_resource_mutation" in {signal.name for signal in privilege.detect_privilege(critical, _policy())}
    assert "sensitive_master_data_change" in {signal.name for signal in privilege.detect_privilege(sensitive, _policy())}


def test_privilege_widening_is_specific_to_broad_permission_changes(monkeypatch) -> None:
    catalogue = {"platform.roles": {"classification": "Restricted", "owner": "worker"}}
    monkeypatch.setattr(privilege, "load", lambda name: {"resources": catalogue})
    narrow = ToolCall("worker", "change", {"policy": "read-only"}, "platform.roles", "write")
    broad = ToolCall("worker", "change", {"policy": "administrator access"}, "platform.roles", "write")
    assert "privilege_scope_widening" not in {signal.name for signal in privilege.detect_privilege(narrow, _policy())}
    assert "privilege_scope_widening" in {signal.name for signal in privilege.detect_privilege(broad, _policy())}
