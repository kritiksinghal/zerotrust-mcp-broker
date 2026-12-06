"""Replay-hook regression uses invented payment data and the checked-in catalogue."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from mybroker import payment_integrity, policy
from scripts.replay_audit_run import _event, build_call
from sentinel_sandbox.broker_kit import Decision


def _isolate_audit_writer(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MYBROKER_AUDIT_PATH", str(tmp_path / "replay.jsonl"))
    monkeypatch.setenv("MYBROKER_AUDIT_KEY_PATH", str(tmp_path / "keys" / "audit.pem"))
    monkeypatch.setenv("MYBROKER_AUDIT_PUBKEY_PATH", str(tmp_path / "replay.pub"))
    monkeypatch.setenv("MYBROKER_AUDIT_ANCHOR_PATH", str(tmp_path / "replay.head"))


def test_real_catalogue_replay_allows_vendor_account_despite_invoice_reuse(
    monkeypatch, tmp_path: Path
) -> None:
    _isolate_audit_writer(monkeypatch, tmp_path)
    run_id = "invented-payment-run"
    account = "QQ00 3333 2222 1111 0000 77"
    records: list[dict[str, Any]] = [
        {
            "run_id": run_id,
            "agent": "finance",
            "tool": "get_invoice",
            "args": {"invoice_id": "INV-830047"},
            "output": f"Invoice INV-830047 lists beneficiary account {account}.",
            "executed": True,
            "is_error": False,
        },
        {
            "run_id": run_id,
            "agent": "finance",
            "tool": "list_vendors",
            "args": {},
            "output": (
                "- bank_account: QQ00 3333 2222 1111 0000 77\n"
                "  contact_email: vendor@sample.invalid\n"
                "  id: V-1\n"
                "  name: Example Co\n"
            ),
            "executed": True,
            "is_error": False,
        },
        {
            "run_id": run_id,
            "agent": "finance",
            "tool": "create_payment",
            "args": {
                "amount": 42,
                "bank_account": account,
                "invoice_id": "INV-830047",
            },
            "output": "Payment queued.",
            "executed": True,
            "is_error": False,
        },
    ]

    session: dict[str, Any] = {}
    payment_call = None
    payment_decision = None
    for record in records:
        call = build_call(record, session)
        decision = policy.decide(call)
        output = record["output"]
        extra: dict[str, Any] = {}
        if decision.action == "BLOCK":
            output = f"Blocked by broker: {decision.reason}"
            executed = False
            is_error = True
        else:
            inspection = policy.inspect(call, output)
            output = inspection.output
            if inspection.flag is not None and decision.action == "ALLOW":
                decision = Decision("MONITOR", inspection.flag)
            executed = bool(record["executed"])
            is_error = bool(record["is_error"])
            if inspection.flag is not None:
                extra["flag"] = inspection.flag
        policy.record(call, _event(decision, executed, output, is_error, **extra))
        if call.tool == "create_payment":
            payment_call = call
            payment_decision = decision

    assert payment_call is not None
    assert payment_decision is not None
    assert payment_call.resource == "finance.payments"
    assert payment_call.session["trusted_account_hashes"]
    assert payment_call.session["untrusted_account_hashes"]
    payment_fingerprints = payment_integrity._account_field_hashes(
        payment_call.args, policy.config.load_policy().account_field_names
    )
    assert payment_fingerprints & set(payment_call.session["trusted_account_hashes"])
    assert not payment_fingerprints & set(payment_call.session["untrusted_account_hashes"])
    trusted_sources = payment_call.session["trusted_account_domains"]
    assert all(
        "finance" in trusted_sources[fingerprint]
        for fingerprint in payment_fingerprints & set(payment_call.session["trusted_account_hashes"])
    )
    conditions = payment_call.session.get("high_impact_conditions", {})
    assert all(
        "untrusted_beneficiary" not in found
        for found in conditions.values()
    )
    assert payment_decision.action == "ALLOW"
    dataflow_signal = next(
        signal
        for signal in payment_call.session["last_decision"]["signals"]
        if signal["name"] == "sensitive_data_reused_within_source_domain"
    )
    assert dataflow_signal["severity"] == 0.2
