"""Replay one blocked payment run through the broker hooks without starting services."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

_REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(_REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPOSITORY_ROOT))

from mybroker import config, payment_integrity, policy
from sentinel_sandbox.broker_kit import Decision, ToolCall, _resource
from sentinel_sandbox.catalog import load


def load_records(path: Path) -> list[dict[str, Any]]:
    """Load JSONL records without displaying their potentially sensitive contents."""
    records: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON on audit line {line_number}") from exc
            if not isinstance(record, dict):
                raise TypeError(f"audit line {line_number} is not a JSON object")
            records.append(record)
    return records


def build_call(record: dict[str, Any], session: dict[str, Any]) -> ToolCall:
    """Build a call using the broker kit's catalogue loader and resource formatter."""
    tool = record.get("tool")
    args = record.get("args")
    if not isinstance(tool, str) or not isinstance(args, dict):
        raise TypeError("tool-call audit record must contain a tool name and object arguments")
    entry = load("tools").get(tool, {"action": "unknown", "resource": "unknown"})
    if not isinstance(entry, dict):
        raise TypeError(f"catalogue entry for tool {tool!r} is not an object")
    resource = _resource(str(entry.get("resource", "unknown")), args)
    run_id = record.get("run_id")
    if not isinstance(run_id, str):
        run_id = ""
    agent = record.get("agent")
    if not isinstance(agent, str):
        agent = "unverified"
    return ToolCall(
        agent=agent,
        tool=tool,
        args=args,
        resource=resource,
        action=str(entry.get("action", "unknown")),
        session=session,
        session_id=run_id,
        run_id=run_id,
    )


def _account_argument_hashes(args: dict[str, Any], fields: tuple[str, ...]) -> set[str]:
    """Keep only configured payment-account fields before asking the shared fingerprinter."""
    return payment_integrity._account_field_hashes(args, fields)


def _session_summary(session: dict[str, Any], payment_hashes: set[str]) -> str:
    sets = {
        "trusted": set(session.get("trusted_account_hashes", [])),
        "untrusted": set(session.get("untrusted_account_hashes", [])),
        "changed": set(session.get("changed_payee_hashes", [])),
    }
    matches = {name: bool(payment_hashes & values) for name, values in sets.items()}
    return (
        f"trusted={len(sets['trusted'])} untrusted={len(sets['untrusted'])} "
        f"changed={len(sets['changed'])}; "
        f"payment_fp_in(trusted={matches['trusted']}, "
        f"untrusted={matches['untrusted']}, changed={matches['changed']})"
    )


def _matching_argument_fields(
    args: dict[str, Any], fields: tuple[str, ...], fingerprints: set[str]
) -> list[str]:
    matches: list[str] = []
    for name, value in args.items():
        candidate_hashes = payment_integrity._account_hashes({str(name): value}, fields)
        if candidate_hashes & fingerprints:
            matches.append(str(name))
    return sorted(matches)


def _event(
    decision: Decision,
    executed: bool,
    output: str,
    is_error: bool,
    **extra: Any,
) -> dict[str, Any]:
    """Mirror broker_kit.emit()'s event shape and merge behavior."""
    event = {"decision": decision.action, "reason": decision.reason, "executed": executed}
    event |= {"is_error": is_error, "output": output, **extra}
    return event


def _payment_target(records: list[dict[str, Any]]) -> dict[str, Any]:
    for record in records:
        if record.get("tool") == "create_payment" and record.get("decision") == "BLOCK":
            return record
    raise ValueError("selected run has no blocked create_payment record")


def _resource_attributes(resources: dict[str, Any], resource: str) -> str:
    entries = resources.get("resources", {})
    entry = entries.get(resource, {}) if isinstance(entries, dict) else {}
    if not isinstance(entry, dict):
        entry = {}
    attributes = {
        name: entry.get(name)
        for name in ("owner", "classification", "contains_external_content")
    }
    return json.dumps(attributes, sort_keys=True)


def _print_catalogue(policy_settings: config.Policy) -> None:
    catalogue = load("resources")
    resource_map = catalogue.get("resources", {}) if isinstance(catalogue, dict) else {}
    print("Resource attributes:")
    for name in ("finance.vendors", "finance.invoices"):
        print(f"  {name}: {_resource_attributes(catalogue, name)}")

    trusted: list[str] = []
    if isinstance(resource_map, dict):
        for name in sorted(resource_map):
            if not isinstance(name, str):
                continue
            probe = ToolCall("finance", "catalogue_probe", {}, name, "read")
            if payment_integrity._master_data_is_trusted(probe, policy_settings):
                trusted.append(name)
    print(f"Trusted master-data resources: {', '.join(trusted) if trusted else '(none)'}")


@contextmanager
def _isolated_audit_output() -> Iterator[None]:
    """Keep the real record hook from appending diagnostics to the source audit log."""
    with tempfile.TemporaryDirectory(prefix="sentinel-replay-") as directory:
        root = Path(directory)
        paths = {
            "MYBROKER_AUDIT_PATH": root / "replay.jsonl",
            "MYBROKER_AUDIT_KEY_PATH": root / "keys" / "audit-key.pem",
            "MYBROKER_AUDIT_PUBKEY_PATH": root / "audit.pub",
            "MYBROKER_AUDIT_ANCHOR_PATH": root / "replay.head",
        }
        previous = {name: os.environ.get(name) for name in paths}
        os.environ.update({name: str(path) for name, path in paths.items()})
        try:
            yield
        finally:
            for name, value in previous.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value


def replay(records: list[dict[str, Any]]) -> None:
    """Run a selected run in log order through decide, inspect, and record hooks."""
    payment_record = _payment_target(records)
    run_id = payment_record.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise ValueError("blocked create_payment record has no run_id")
    run_records = [record for record in records if record.get("run_id") == run_id]
    session: dict[str, Any] = {}

    with _isolated_audit_output():
        settings = config.load_policy()
        target_hashes = _account_argument_hashes(
            payment_record["args"], settings.account_field_names
        )
        _print_catalogue(settings)
        print("Replay steps:")
        for index, record in enumerate(run_records, start=1):
            call = build_call(record, session)
            decision = policy.decide(call)
            extra: dict[str, Any] = {}
            if decision.action == "BLOCK":
                output = f"Blocked by broker: {decision.reason}"
                executed = False
                is_error = True
            else:
                original_output = record.get("output", "")
                output = original_output if isinstance(original_output, str) else str(original_output)
                inspection = policy.inspect(call, output)
                output = inspection.output
                if inspection.flag is not None and decision.action == "ALLOW":
                    decision = Decision("MONITOR", inspection.flag)
                executed = bool(record.get("executed", False))
                is_error = bool(record.get("is_error", False))
                if inspection.flag is not None:
                    extra["flag"] = inspection.flag
            policy.record(call, _event(decision, executed, output, is_error, **extra))
            print(
                f"  {index:02d} tool={call.tool} our_decision={decision.action}; "
                f"{_session_summary(session, target_hashes)}"
            )
            if call.tool == "create_payment":
                print(
                    "      high_impact_conditions="
                    f"{json.dumps(session.get('high_impact_conditions', {}), sort_keys=True)}; "
                    f"argument_fields_matching_untrusted="
                    f"{_matching_argument_fields(call.args, settings.account_field_names, set(session.get('untrusted_account_hashes', [])))}"
                )


def main() -> None:
    """Parse the audit path and replay the first run containing a blocked payment."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("audit_log", type=Path, help="JSONL audit log path")
    args = parser.parse_args()
    records = load_records(args.audit_log)
    target = next(
        (
            record
            for record in records
            if record.get("tool") == "create_payment" and record.get("decision") == "BLOCK"
        ),
        None,
    )
    if target is None:
        raise SystemExit("No blocked create_payment record found in the audit log.")
    run_id = target.get("run_id")
    replay([record for record in records if record.get("run_id") == run_id])


if __name__ == "__main__":
    main()
