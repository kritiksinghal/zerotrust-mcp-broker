"""Thin adapters from the broker kit hooks to configuration, rules, and audit logging."""

from __future__ import annotations

from mybroker import audit, config, rules
from mybroker.payment_integrity import record_outcome
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall


def decide(call: ToolCall) -> Decision:
    """Return the policy decision made before the requested tool executes."""
    return rules.decide_call(call, config.load_policy())


def inspect(call: ToolCall, output: str) -> Inspection:
    """Track read classifications after execution and pass the result text through."""
    return rules.inspect_output(call, output, config.load_policy())


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Choose a per-tool error decision, favoring availability only for low-risk reads."""
    try:
        policy = config.load_policy()
    except config.PolicyConfigError:
        policy = config.fallback_policy()
    return rules.error_decision(call, policy, stage, exc)


def record(call: ToolCall, event: dict) -> None:
    """Write the broker outcome to the append-only JSON Lines audit file."""
    try:
        policy = config.load_policy()
    except config.PolicyConfigError:
        policy = config.fallback_policy()
    record_outcome(call, event, policy)
    audit.record_event(call, event)
