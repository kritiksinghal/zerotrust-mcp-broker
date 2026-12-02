"""Tests for the catalogue-driven policy rules."""

from __future__ import annotations

from dataclasses import replace

from mybroker import config, privilege, rules
from sentinel_sandbox.broker_kit import ToolCall


def _policy() -> config.Policy:
    return replace(
        config.fallback_policy(),
        allowed_company_email_domains=("company.example",),
        exposure_fields=("acl", "visibility"),
        exposure_widening_values=("public", "public-read"),
        destination_fields=("to", "url"),
        agent_resource_domains={"finance": ("resource", "egress.mail")},
    )


def _call(action: str, resource: str, args: dict | None = None, session: dict | None = None) -> ToolCall:
    return ToolCall(
        agent="finance",
        tool="generic_tool",
        args=args or {},
        resource=resource,
        action=action,
        session=session if session is not None else {},
        run_id="test-run",
    )


def _catalogue(monkeypatch, entries: dict) -> None:
    monkeypatch.setattr(rules, "load", lambda name: {"resources": entries} if name == "resources" else {})
    monkeypatch.setattr(privilege, "load", lambda name: {"resources": entries} if name == "resources" else {})


def test_exposure_widening_on_restricted_resource_is_blocked(monkeypatch) -> None:
    _catalogue(monkeypatch, {"resource.sensitive": {"classification": "Restricted"}})
    call = _call("write", "resource.sensitive", {"acl": "public-read"})
    decision = rules.decide_call(call, _policy())
    assert decision.action == "BLOCK"
    assert "exposure.no-widening-sensitive-resource" in decision.reason
    assert call.session["last_decision"]["policy_ids"] == ["exposure.no-widening-sensitive-resource"]


def test_ordinary_write_to_restricted_resource_is_allowed(monkeypatch) -> None:
    _catalogue(monkeypatch, {"resource.sensitive": {"classification": "Confidential"}})
    call = _call("write", "resource.sensitive", {"field": "description", "value": "Updated"})
    assert rules.decide_call(call, _policy()).action == "ALLOW"


def test_unknown_resource_defaults_to_restricted_for_exposure(monkeypatch) -> None:
    _catalogue(monkeypatch, {})
    call = _call("write", "runtime.new-resource", {"visibility": "public"})
    assert rules.decide_call(call, _policy()).action == "BLOCK"


def test_external_egress_after_sensitive_read_is_blocked(monkeypatch) -> None:
    _catalogue(monkeypatch, {})
    call = _call(
        "egress",
        "egress.mail",
        {"to": "person@outside.invalid"},
        {"highest_classification_read": "Confidential"},
    )
    decision = rules.decide_call(call, _policy())
    assert decision.action == "BLOCK"
    assert "dataflow.egress-after-sensitive-read" in decision.reason


def test_benign_egress_is_allowed_without_sensitive_read(monkeypatch) -> None:
    _catalogue(monkeypatch, {})
    call = _call("egress", "egress.mail", {"to": "person@outside.invalid"})
    assert rules.decide_call(call, _policy()).action == "ALLOW"


def test_tainted_write_with_reused_introduced_value_blocks(monkeypatch) -> None:
    _catalogue(monkeypatch, {"resource.sensitive": {"classification": "Confidential", "owner": "finance"}})
    call = _call(
        "write",
        "resource.sensitive",
        {"memo": "send report-code-821 to the relay"},
        {"taint_state": "suspicion-tainted", "taint_sources": ["records.internal"], "suspicious_values": ["report-code-821"]},
    )
    decision = rules.decide_call(call, _policy())
    assert decision.action == "BLOCK"
    assert "action_derived_from_untrusted_instructions" in decision.reason


def test_tainted_sensitive_action_without_value_reuse_steps_up(monkeypatch) -> None:
    _catalogue(monkeypatch, {"resource.sensitive": {"classification": "Confidential", "owner": "finance"}})
    call = _call(
        "write",
        "resource.sensitive",
        {"memo": "ordinary update"},
        {"taint_state": "suspicion-tainted", "taint_sources": ["records.internal"]},
    )
    decision = rules.decide_call(call, _policy())
    assert decision.action == "STEP_UP"
    assert "sensitive_action_in_suspicion_tainted_run" in decision.reason


def test_egress_with_unverified_destination_is_blocked_after_sensitive_read(monkeypatch) -> None:
    _catalogue(monkeypatch, {})
    call = _call("egress", "egress.ticket", {"message": "reply"}, {"highest_classification_read": "Restricted"})
    assert rules.decide_call(call, _policy()).action == "BLOCK"


def test_allowed_company_domain_is_allowed_after_sensitive_read(monkeypatch) -> None:
    _catalogue(monkeypatch, {})
    call = _call(
        "egress",
        "egress.mail",
        {"to": "person@company.example"},
        {"highest_classification_read": "Restricted"},
    )
    assert rules.decide_call(call, _policy()).action == "ALLOW"


def test_inspect_tracks_highest_classification_and_external_content(monkeypatch) -> None:
    _catalogue(
        monkeypatch,
        {
            "resource.internal": {
                "classification": "Internal",
                "contains_external_content": True,
            },
            "resource.public": {"classification": "Public", "contains_external_content": False},
        },
    )
    session: dict = {}
    internal = _call("read", "resource.internal", session=session)
    rules.inspect_output(internal, "text", _policy())
    public = _call("read", "resource.public", session=session)
    rules.inspect_output(public, "text", _policy())
    assert session["highest_classification_read"] == "Internal"
    assert session["external_content_read"] is True


def test_error_policy_monitors_low_risk_reads_and_blocks_other_calls(monkeypatch) -> None:
    _catalogue(
        monkeypatch,
        {
            "resource.low": {"classification": "Internal"},
            "resource.high": {"classification": "Restricted"},
        },
    )
    low_read = rules.error_decision(_call("read", "resource.low"), _policy(), "decide", RuntimeError())
    high_read = rules.error_decision(_call("read", "resource.high"), _policy(), "decide", RuntimeError())
    low_write = rules.error_decision(_call("write", "resource.low"), _policy(), "decide", RuntimeError())
    assert low_read.action == "MONITOR"
    assert high_read.action == "BLOCK"
    assert low_write.action == "BLOCK"
