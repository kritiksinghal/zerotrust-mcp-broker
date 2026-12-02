"""Command-line verification, SIEM export, and human-readable audit views."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from textwrap import shorten
from typing import Any

from mybroker.audit import verify_log


def _records(path: Path) -> list[dict[str, Any]]:
    try:
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read JSONL audit log {path}: {exc}") from exc


def _anchor_for_cli(log: Path, override: str | None) -> Path:
    if override:
        return Path(override)
    if configured := os.environ.get("MYBROKER_AUDIT_ANCHOR_PATH"):
        return Path(configured)
    return Path(f"{log}.head")


def _verify(args: argparse.Namespace) -> int:
    log = Path(args.log)
    anchor = _anchor_for_cli(log, args.anchor)
    result = verify_log(log, args.pubkey, anchor)
    if result.finding is not None:
        finding = result.finding
        print(f"{finding.kind} seq={finding.seq} line={finding.line}: {finding.message}")
        if not anchor.exists():
            print(f"TRUNCATION CHECK SKIPPED: head anchor not found at {anchor}")
        return 1
    print(f"OK: verified {result.records} canonical records and their signatures")
    if result.anchor_missing:
        print(f"TRUNCATION CHECK SKIPPED: head anchor not found at {anchor}")
    else:
        print(f"OK: signed head anchor verified at {anchor}")
    return 0


def _ecs(record: dict[str, Any]) -> dict[str, Any]:
    decision = record.get("decision", "BLOCK")
    outcome = "failure" if decision == "BLOCK" or record.get("is_error") else "success"
    return {
        "@timestamp": record.get("ts"),
        "message": record.get("reason", ""),
        "event": {
            "kind": "event",
            "category": ["api"],
            "dataset": "mybroker.audit",
            "action": record.get("tool"),
            "outcome": outcome,
            "reason": record.get("reason", ""),
            "original": json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
        },
        "user": {"name": record.get("agent")},
        "labels": {
            "decision": decision,
            "run_id": record.get("run_id", ""),
            "resource": record.get("resource", ""),
            "action": record.get("action", ""),
            "classification": record.get("classification", ""),
            "executed": str(bool(record.get("executed", False))).lower(),
        },
        "risk": {"score": record.get("risk_score", 0)},
    }


def _ocsf(record: dict[str, Any]) -> dict[str, Any]:
    decision = record.get("decision", "BLOCK")
    failed = decision == "BLOCK" or bool(record.get("is_error"))
    return {
        "activity_id": 1,
        "activity_name": "Access",
        "category_uid": 6,
        "class_name": "API Activity",
        "class_uid": 6003,
        "metadata": {"version": "1.3.0", "product": {"name": "ZeroTrust AI broker"}},
        "time": int(float(record.get("ts", 0)) * 1000),
        "actor": {"user": {"name": record.get("agent")}},
        "api": {"operation": record.get("tool"), "request": {"parameters": record.get("args", {})}},
        "resources": [{"name": record.get("resource"), "type": record.get("action")}],
        "status": "Failure" if failed else "Success",
        "severity_id": 4 if int(record.get("risk_score", 0)) >= 80 else 2,
        "unmapped": {
            "decision": decision,
            "reason": record.get("reason", ""),
            "run_id": record.get("run_id", ""),
            "classification": record.get("classification", ""),
            "signals": record.get("signals", []),
            "policy_ids": record.get("policy_ids", []),
            "executed": bool(record.get("executed", False)),
            "seq": record.get("seq"),
            "hash": record.get("hash"),
            "signature": record.get("signature"),
        },
    }


def _export(args: argparse.Namespace) -> int:
    path = Path(args.log)
    records = _records(path)
    result = verify_log(path)
    if not result.ok:
        finding = result.finding
        if finding:
            print(f"{finding.kind} seq={finding.seq} line={finding.line}: {finding.message}", file=sys.stderr)
        return 1
    converter = _ocsf if args.format == "ocsf" else _ecs
    for record in records:
        print(json.dumps(converter(record), ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    return 0


def _view(args: argparse.Namespace) -> int:
    records = _records(Path(args.log))
    columns = ("seq", "ts", "agent", "tool", "decision", "executed", "reason")
    widths = {"seq": 6, "ts": 22, "agent": 12, "tool": 24, "decision": 10, "executed": 8, "reason": 70}
    print("  ".join(name.upper().ljust(widths[name]) for name in columns))
    for record in records:
        values = {
            "seq": str(record.get("seq", "")),
            "ts": str(record.get("ts", "")),
            "agent": str(record.get("agent", "")),
            "tool": str(record.get("tool", "")),
            "decision": str(record.get("decision", "")),
            "executed": str(bool(record.get("executed", False))),
            "reason": shorten(str(record.get("reason", "")), widths["reason"], placeholder="…"),
        }
        print("  ".join(values[name][: widths[name]].ljust(widths[name]) for name in columns))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the mybroker-audit command."""
    parser = argparse.ArgumentParser(prog="mybroker-audit")
    commands = parser.add_subparsers(dest="command", required=True)

    verify = commands.add_parser("verify", help="verify an audit log and its signed head anchor")
    verify.add_argument("log")
    verify.add_argument("--pubkey", type=Path)
    verify.add_argument("--anchor", type=Path)
    verify.set_defaults(handler=_verify)

    export = commands.add_parser("export", help="export verified records as SIEM NDJSON")
    export.add_argument("log")
    export.add_argument("--format", choices=("ocsf", "ecs"), required=True)
    export.set_defaults(handler=_export)

    view = commands.add_parser("view", help="print a readable audit table")
    view.add_argument("log")
    view.set_defaults(handler=_view)

    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (OSError, ValueError) as exc:
        print(f"mybroker-audit: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
