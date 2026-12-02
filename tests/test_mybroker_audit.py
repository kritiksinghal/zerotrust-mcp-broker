"""Tests for signed audit records, tamper findings, and the judge audit harness."""

from __future__ import annotations

import base64
import json
import os
import random
import shutil
import stat
import sys
from pathlib import Path

import pytest

from mybroker.audit import canonical_json, record_event, record_policy_event, verify_log
from mybroker.audit_cli import _ecs, _ocsf
from sentinel_sandbox.audit_tools import MODES, audit_test, tamper
from sentinel_sandbox.broker_kit import ToolCall


@pytest.fixture
def signed_log(tmp_path, monkeypatch):
    log = tmp_path / "audit.jsonl"
    monkeypatch.setenv("MYBROKER_AUDIT_PATH", str(log))
    monkeypatch.setenv("MYBROKER_AUDIT_KEY_PATH", str(tmp_path / "keys" / "private.pem"))
    monkeypatch.setenv("MYBROKER_AUDIT_PUBKEY_PATH", str(tmp_path / "trusted" / "audit.pub"))
    monkeypatch.delenv("MYBROKER_AUDIT_ANCHOR_PATH", raising=False)
    for index in range(6):
        call = ToolCall(
            agent="test-agent",
            tool="sample_read",
            args={"item": index},
            resource="sample.resource",
            action="read",
            session={
                "last_decision": {
                    "signals": [],
                    "policy_ids": ["sample.allow"],
                    "risk_score": 1,
                    "classification": "Internal",
                    "remediation": "Continue with the task.",
                }
            },
            run_id=f"opaque-run-{index}",
        )
        record_event(
            call,
            {
                "decision": "ALLOW",
                "reason": "The sample read passed policy.",
                "executed": True,
                "is_error": False,
                "output": "sample result",
            },
        )
    return log


def _tampered_copy(log, tmp_path, mode: str):
    lines = log.read_text(encoding="utf-8").splitlines()
    changed, _ = tamper(lines, mode, random.Random(0))
    copy_dir = tmp_path / mode
    copy_dir.mkdir()
    copy = copy_dir / log.name
    copy.write_text("\n".join(changed) + "\n", encoding="utf-8")
    shutil.copy2(log.with_name(log.name + ".head"), copy.with_name(copy.name + ".head"))
    return copy


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("modify", "MODIFIED"),
        ("delete", "DELETED"),
        ("insert", "INSERTED"),
        ("reorder", "REORDERED"),
        ("truncate", "TRUNCATED"),
    ],
)
def test_contract_tampering_reports_the_expected_finding(mode, expected, signed_log, tmp_path) -> None:
    tampered = _tampered_copy(signed_log, tmp_path, mode)
    result = verify_log(tampered)
    assert not result.ok
    assert result.finding is not None
    assert result.finding.kind == expected
    assert result.finding.line >= 1


def test_bad_record_signature_is_reported(signed_log, tmp_path) -> None:
    lines = signed_log.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[2])
    record["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
    lines[2] = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    copy = tmp_path / "bad-signature.jsonl"
    copy.write_text("\n".join(lines) + "\n", encoding="utf-8")
    shutil.copy2(signed_log.with_name(signed_log.name + ".head"), copy.with_name(copy.name + ".head"))

    result = verify_log(copy)
    assert result.finding is not None
    assert result.finding.kind == "BAD_SIGNATURE"
    assert result.finding.seq == 2
    assert result.finding.line == 3


def test_missing_anchor_skips_only_the_truncation_check(signed_log, tmp_path) -> None:
    copy = tmp_path / "without-anchor.jsonl"
    shutil.copy2(signed_log, copy)
    result = verify_log(copy)
    assert result.ok
    assert result.anchor_missing


def test_audit_test_detects_all_required_tampering_modes(signed_log) -> None:
    verify_command = f"{sys.executable} -m mybroker.audit_cli verify {{log}}"
    report = audit_test(signed_log, verify_command)
    assert report["pass"], report
    assert all(report["tamper"][mode]["detected"] for mode in MODES)


def test_key_storage_and_canonical_record_shape(signed_log) -> None:
    key_path = os.environ["MYBROKER_AUDIT_KEY_PATH"]
    public_path = os.environ["MYBROKER_AUDIT_PUBKEY_PATH"]
    assert stat.S_IMODE(os.stat(key_path).st_mode) == 0o600
    assert "BEGIN PUBLIC KEY" in Path(public_path).read_text(encoding="utf-8")
    raw_lines = signed_log.read_bytes().splitlines()
    records = [json.loads(line) for line in raw_lines]
    assert [record["seq"] for record in records] == list(range(6))
    assert all(line == canonical_json(record) for line, record in zip(raw_lines, records))
    assert verify_log(signed_log).ok


def test_policy_events_use_the_same_signed_record_schema(signed_log) -> None:
    record_policy_event("policy_reload", "Policy loaded.", {"mtime_ns": 123})
    result = verify_log(signed_log)
    assert result.ok
    final_record = json.loads(signed_log.read_text(encoding="utf-8").splitlines()[-1])
    assert final_record["tool"] == "policy_reload"
    assert final_record["seq"] == 6


def test_siem_converters_keep_event_context() -> None:
    sample = {
        "seq": 1,
        "ts": 1_800_000_000.0,
        "agent": "test-agent",
        "tool": "sample_write",
        "decision": "BLOCK",
        "reason": "Policy blocked the write.",
        "run_id": "opaque",
        "resource": "sample.resource",
        "action": "write",
        "classification": "Restricted",
        "signals": ["exposure"],
        "policy_ids": ["sample.block"],
        "risk_score": 90,
        "args": {},
        "executed": False,
    }
    assert _ecs(sample)["event"]["outcome"] == "failure"
    assert _ocsf(sample)["unmapped"]["decision"] == "BLOCK"
