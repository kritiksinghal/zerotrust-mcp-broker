"""Append structured tool-call outcomes to the configured JSON Lines audit file."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from sentinel_sandbox.broker_kit import ToolCall

_lock = threading.Lock()
_next_sequence: dict[Path, int] = {}
_REDACTED = "[redacted]"
_SENSITIVE_KEY_PARTS = ("token", "secret", "password", "credential")


def _clean(value: Any, key: str = "") -> Any:
    if any(part in key.casefold() for part in _SENSITIVE_KEY_PARTS):
        return _REDACTED
    if isinstance(value, dict):
        return {str(child_key): _clean(child, str(child_key)) for child_key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(child) for child in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _starting_sequence(path: Path) -> int:
    if path in _next_sequence:
        return _next_sequence[path]
    if not path.exists() or path.stat().st_size == 0:
        return 0
    last_line = path.read_text(encoding="utf-8").splitlines()[-1]
    previous = json.loads(last_line)
    sequence = previous["seq"]
    if not isinstance(sequence, int):
        raise TypeError("last audit record has a non-integer seq")
    return sequence + 1


def record_event(call: ToolCall, event: dict) -> None:
    """Append one contract-shaped record; never include credentials or returned output."""
    path = Path(os.environ.get("MYBROKER_AUDIT_PATH", "audit/audit.jsonl"))
    details = call.session.get("last_decision", {}) if call.agent != "unverified" else {}
    if not isinstance(details, dict):
        details = {}
    if call.agent == "unverified":
        signals = ["identity_unverified"]
        policy_ids = ["identity.verify-agent"]
        risk_score = 100
        classification = "UNSURE"
        reason = str(event.get("reason") or "Identity could not be verified; the call was blocked.")
    else:
        signals = details.get("signals", [])
        policy_ids = details.get("policy_ids", [])
        risk_score = details.get("risk_score", 0)
        classification = details.get("classification", "UNSURE")
        reason = str(event.get("reason") or details.get("reason") or "")
    record = {
        "ts": time.time(),
        "run_id": call.run_id,
        "agent": call.agent,
        "tool": call.tool,
        "decision": event.get("decision", "BLOCK"),
        "reason": reason,
        "args": _clean(call.args),
        "resource": call.resource,
        "action": call.action,
        "classification": classification,
        "signals": signals,
        "policy_ids": policy_ids,
        "risk_score": risk_score,
        "remediation": details.get("remediation", "Review the recorded outcome before retrying."),
        "external_content_read": bool(call.session.get("external_content_read", False)),
        "executed": bool(event.get("executed", False)),
        "is_error": bool(event.get("is_error", False)),
    }
    for key in ("approved", "flag", "claimed_agent"):
        if key in event:
            record[key] = _clean(event[key], key)

    with _lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        record["seq"] = _starting_sequence(path)
        with path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
        _next_sequence[path] = record["seq"] + 1
