"""Tests for hook wiring and audit event fields."""

from __future__ import annotations

import json

from mybroker import audit, config, policy
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall


def test_decide_and_inspect_hooks_return_kit_dataclasses(monkeypatch) -> None:
    settings = config.Policy(("acmeglobal.example",), "Restricted", ("acl",), ("public",), ("to",))
    monkeypatch.setattr(policy.config, "load_policy", lambda: settings)
    monkeypatch.setattr(policy.rules, "decide_call", lambda call, _settings: Decision("ALLOW", "safe"))
    monkeypatch.setattr(policy.rules, "inspect_output", lambda call, output, _settings: Inspection(output))
    call = ToolCall("finance", "generic_tool", {}, "resource.public", "read")
    assert policy.decide(call) == Decision("ALLOW", "safe")
    assert policy.inspect(call, "text") == Inspection("text")


def test_hooks_return_kit_objects_and_record_required_fields(tmp_path, monkeypatch) -> None:
    path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("MYBROKER_AUDIT_PATH", str(path))
    call = ToolCall(
        agent="unverified",
        tool="generic_tool",
        args={"credential": "never-log-this"},
        resource="unknown",
        action="unknown",
        run_id="opaque-run",
    )
    policy.record(
        call,
        {
            "decision": "BLOCK",
            "reason": "unverified agent identity",
            "executed": False,
            "is_error": True,
            "output": "also omit this",
        },
    )

    record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    assert {"seq", "ts", "run_id", "agent", "tool", "decision", "reason"} <= record.keys()
    assert {"args", "resource", "action", "classification", "signals", "policy_ids", "risk_score", "executed"} <= (
        record.keys()
    )
    assert record["seq"] == 0
    assert record["args"]["credential"] == "[redacted]"
    assert "never-log-this" not in path.read_text(encoding="utf-8")
    assert "also omit this" not in path.read_text(encoding="utf-8")


def test_record_keeps_denied_step_up_decision_truthful(tmp_path, monkeypatch) -> None:
    path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("MYBROKER_AUDIT_PATH", str(path))
    call = ToolCall("hr", "generic_tool", {}, "resource.private", "write", run_id="opaque-run")
    call.session["last_decision"] = {
        "classification": "Restricted",
        "signals": ["hook_error"],
        "policy_ids": ["example.rule"],
        "risk_score": 90,
        "remediation": "Retry after review.",
    }
    audit.record_event(
        call,
        {"decision": "STEP_UP", "reason": "Approval was denied.", "executed": False, "is_error": True, "approved": False},
    )
    record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    assert record["decision"] == "STEP_UP"
    assert record["approved"] is False
    assert record["executed"] is False
