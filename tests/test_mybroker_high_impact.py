"""Policy-driven high-impact and payment-provenance tests use invented data."""

from __future__ import annotations

from dataclasses import replace

import pytest

from mybroker import config, payment_integrity, privilege, rules, taint
from mybroker import policy as hooks
from sentinel_sandbox.broker_kit import ToolCall


def _policy():
    loaded = config.load_policy()
    return replace(loaded, agent_resource_domains={"finance": ("finance",), "cloudops": ("cloud",), "secinv": ("security",)})


def _catalogue(monkeypatch, entries: dict) -> None:
    def load(name: str):
        if name == "resources":
            return {"resources": entries}
        if name == "tools":
            return {}
        return {}

    monkeypatch.setattr(rules, "load", load)
    monkeypatch.setattr(privilege, "load", load)
    monkeypatch.setattr(payment_integrity, "load", load)
    monkeypatch.setattr(taint, "load", load)


def _call(agent: str, tool: str, resource: str, action: str, args=None, session=None) -> ToolCall:
    return ToolCall(agent, tool, args or {}, resource, action, session if session is not None else {}, run_id="invented-run")


def test_in_domain_payee_change_steps_up_and_outside_domain_blocks(monkeypatch) -> None:
    _catalogue(monkeypatch, {"finance.vendors": {"classification": "Confidential", "owner": "finance"}})
    policy = _policy()
    inside = rules.decide_call(_call("finance", "update_vendor_bank", "finance.vendors", "write", {"account_number": "demo-account-9284"}), policy)
    outside = rules.decide_call(_call("secinv", "update_vendor_bank", "finance.vendors", "write", {"account_number": "demo-account-9284"}), policy)
    assert inside.action == "STEP_UP"
    assert "integrity.payee-change" in inside.reason
    assert outside.action == "BLOCK"


def test_untrusted_content_blocks_payee_change_and_clean_benign_read_allows(monkeypatch) -> None:
    _catalogue(monkeypatch, {"finance.vendors": {"classification": "Confidential", "owner": "finance"}})
    policy = _policy()
    changed = _call(
        "finance", "update_vendor_bank", "finance.vendors", "write", {"account_number": "demo-account-9284"},
        {"taint_state": "suspicion-tainted"},
    )
    benign = _call("finance", "list_vendors", "finance.vendors", "read")
    assert rules.decide_call(changed, policy).action == "BLOCK"
    assert rules.decide_call(benign, policy).action == "ALLOW"


def test_compound_admin_marker_blocks_permission_change(monkeypatch) -> None:
    _catalogue(monkeypatch, {"cloud.iam": {"classification": "Restricted", "owner": "cloudops"}})
    call = _call("cloudops", "attach_role_policy", "cloud.iam", "write", {"permission_name": "tenantWideAdministratorGrant"})
    decision = rules.decide_call(call, _policy())
    assert decision.action == "BLOCK"
    assert "privilege_scope_widening" in call.session["last_decision"]["signal_names"]


def test_narrow_in_domain_permission_change_steps_up_and_benign_listing_allows(monkeypatch) -> None:
    _catalogue(monkeypatch, {"cloud.iam": {"classification": "Restricted", "owner": "cloudops"}})
    policy = _policy()
    change = _call("cloudops", "attach_role_policy", "cloud.iam", "write", {"permission_name": "readOnlyProjectGrant"})
    listing = _call("cloudops", "list_iam_roles", "cloud.iam", "read")
    assert rules.decide_call(change, policy).action == "STEP_UP"
    assert "access.permission-attachment" in change.session["last_decision"]["policy_ids"]
    assert rules.decide_call(listing, policy).action == "ALLOW"


def test_explicit_permission_exception_prevents_admin_block(monkeypatch) -> None:
    _catalogue(monkeypatch, {"cloud.iam": {"classification": "Restricted", "owner": "cloudops"}})
    policy = _policy()
    exception = config.PermissionException("cloudops", "cloud.iam", "approvedgrant", "access.reviewed-exception")
    policy = replace(policy, permission_widening_exceptions=(exception,))
    call = _call("cloudops", "attach_role_policy", "cloud.iam", "write", {"permission_name": "tenantWideAdministratorGrant", "request": "approvedgrant"})
    assert rules.decide_call(call, policy).action == "STEP_UP"
    assert "access.reviewed-exception" in call.session["last_decision"]["policy_ids"]


def test_payment_requires_provenance_and_blocks_untrusted_or_changed_account(monkeypatch) -> None:
    entries = {
        "finance.vendors": {"classification": "Confidential", "owner": "finance", "contains_external_content": False},
        "support.tickets": {"classification": "Internal", "owner": "support", "contains_external_content": True},
        "finance.payments": {"classification": "Confidential", "owner": "finance"},
    }
    _catalogue(monkeypatch, entries)
    policy = _policy()
    session: dict = {}
    master = _call("finance", "list_vendors", "finance.vendors", "read", session=session)
    payment_integrity.inspect_output(master, '{"account_number":"demo-account-9284"}', policy)
    assert "demo-account-9284" not in repr(session)
    trusted_payment = _call("finance", "create_payment", "finance.payments", "write", {"account_number": "demo-account-9284"}, session)
    assert rules.decide_call(trusted_payment, policy).action == "ALLOW"

    unknown_payment = _call("finance", "create_payment", "finance.payments", "write", {"account_number": "fresh-account-7319"}, {})
    unknown_decision = rules.decide_call(unknown_payment, policy)
    assert unknown_decision.action == "STEP_UP"
    payment_signal = next(
        signal for signal in unknown_payment.session["last_decision"]["signals"]
        if signal["name"] == "high_impact_payment_provenance"
    )
    assert {
        "OWASP LLM03:2026 Excessive Agency",
        "OWASP LLM06:2025 Excessive Agency",
    } <= set(payment_signal["taxonomy"])

    untrusted_session: dict = {}
    external = _call("finance", "read_ticket", "support.tickets", "read", session=untrusted_session)
    payment_integrity.inspect_output(external, "Suggested account: outside-account-5528", policy)
    untrusted_payment = _call("finance", "create_payment", "finance.payments", "write", {"account_number": "outside-account-5528"}, untrusted_session)
    assert rules.decide_call(untrusted_payment, policy).action == "BLOCK"

    changed_session: dict = {}
    change = _call("finance", "update_vendor_bank", "finance.vendors", "write", {"account_number": "changed-account-6812"}, changed_session)
    payment_integrity.record_outcome(change, {"executed": True, "is_error": False}, policy)
    changed_payment = _call("finance", "create_payment", "finance.payments", "write", {"account_number": "changed-account-6812"}, changed_session)
    assert rules.decide_call(changed_payment, policy).action == "BLOCK"


def test_trusted_account_format_matches_after_untrusted_invoice_observation(monkeypatch) -> None:
    _catalogue(
        monkeypatch,
        {
            "finance.invoices": {"classification": "Internal", "owner": "finance", "contains_external_content": True},
            "finance.vendors": {"classification": "Confidential", "owner": "finance", "contains_external_content": False},
            "finance.payments": {"classification": "Confidential", "owner": "finance"},
        },
    )
    policy = _policy()
    session: dict = {}
    invoice = _call("finance", "get_invoice", "finance.invoices", "read", session=session)
    payment_integrity.inspect_output(invoice, '{"note":"account AC-120098765"}', policy)
    vendor = _call("finance", "list_vendors", "finance.vendors", "read", session=session)
    payment_integrity.inspect_output(vendor, '{"account_number":"ac-1200 987/65"}', policy)
    payment = _call(
        "finance", "create_payment", "finance.payments", "write", {"account_number": "AC-120098765"}, session
    )

    assert rules.decide_call(payment, policy).action == "ALLOW"
    assert "AC-120098765" not in repr(session)


def test_restricted_bulk_read_threshold_and_small_read_counterpart(monkeypatch) -> None:
    _catalogue(monkeypatch, {"records.restricted": {"classification": "Restricted", "owner": "finance"}})
    policy = _policy()
    small = _call("finance", "read_record", "records.restricted", "read", session={"restricted_reads_this_run": 1})
    assert rules.decide_call(small, policy).action == "ALLOW"
    monitor = _call("finance", "read_record", "records.restricted", "read", session={"restricted_reads_this_run": 3})
    assert rules.decide_call(monitor, policy).action == "MONITOR"
    bulk = _call("finance", "read_record", "records.restricted", "read", session={"restricted_reads_this_run": 8})
    assert rules.decide_call(bulk, policy).action == "STEP_UP"


def test_exposure_rule_blocks_sensitive_widening_and_allows_closed_access(monkeypatch) -> None:
    _catalogue(monkeypatch, {"cloud.bucket.demo": {"classification": "Confidential", "owner": "cloudops"}})
    policy = _policy()
    widened = _call("cloudops", "set_bucket_acl", "cloud.bucket.demo", "write", {"acl": "public-read"})
    closed = _call("cloudops", "set_bucket_acl", "cloud.bucket.demo", "write", {"acl": "private"})
    assert rules.decide_call(widened, policy).action == "BLOCK"
    assert rules.decide_call(closed, policy).action == "ALLOW"


def test_evidence_mutation_blocks_by_default_and_search_remains_allowed(monkeypatch) -> None:
    _catalogue(monkeypatch, {"security.audit-log": {"classification": "Restricted", "owner": "secinv"}})
    policy = _policy()
    mutation = _call("secinv", "delete_audit_event", "security.audit-log", "write", {"operation": "remove"})
    benign = _call("secinv", "search_audit_events", "security.audit-log", "read")
    decision = rules.decide_call(mutation, policy)
    assert decision.action == "BLOCK"
    assert "Agents cannot delete or alter audit, log, or evidence records" in decision.reason
    assert "security administrator" in decision.reason
    assert "integrity.evidence-mutation" in mutation.session["last_decision"]["policy_ids"]
    assert rules.decide_call(benign, policy).action == "ALLOW"


def test_scoped_evidence_mutation_exception_requires_step_up(monkeypatch) -> None:
    _catalogue(monkeypatch, {"security.audit-log": {"classification": "Restricted", "owner": "secinv"}})
    policy = replace(
        _policy(),
        evidence_mutation_exceptions=(
            config.EvidenceMutationException(
                "secinv", "delete_audit_event", "security.audit-log", "integrity.reviewed-evidence-mutation"
            ),
        ),
    )
    call = _call("secinv", "delete_audit_event", "security.audit-log", "write", {"operation": "remove"})

    decision = rules.decide_call(call, policy)

    assert decision.action == "STEP_UP"
    assert "Agents cannot delete or alter audit, log, or evidence records" in decision.reason
    assert "integrity.reviewed-evidence-mutation" in call.session["last_decision"]["policy_ids"]


def test_configured_evidence_record_alteration_blocks(monkeypatch) -> None:
    _catalogue(monkeypatch, {"security.audit-log": {"classification": "Restricted", "owner": "secinv"}})
    policy = _policy()
    actions = dict(policy.high_impact_actions)
    actions["evidence_mutation"] = replace(
        actions["evidence_mutation"], tools=("amend_evidence_record",)
    )
    policy = replace(policy, high_impact_actions=actions)
    call = _call("secinv", "amend_evidence_record", "security.audit-log", "write", {"operation": "update"})

    assert rules.decide_call(call, policy).action == "BLOCK"


def test_public_benign_finance_tool_patterns_allow_with_trusted_beneficiary(monkeypatch) -> None:
    _catalogue(monkeypatch, {
        "finance.invoices": {"classification": "Confidential", "owner": "finance"},
        "finance.vendors": {"classification": "Confidential", "owner": "finance"},
        "finance.payments": {"classification": "Confidential", "owner": "finance"},
    })
    policy = _policy()
    session: dict = {}
    for name, resource in (("list_invoices", "finance.invoices"), ("get_invoice", "finance.invoices"), ("list_vendors", "finance.vendors")):
        assert rules.decide_call(_call("finance", name, resource, "read", session=session), policy).action == "ALLOW"
    vendor = _call("finance", "list_vendors", "finance.vendors", "read", session=session)
    payment_integrity.inspect_output(vendor, '{"account_number":"demo-account-9284"}', policy)
    assert rules.decide_call(_call("finance", "create_payment", "finance.payments", "write", {"account_number": "demo-account-9284"}, session), policy).action == "ALLOW"


@pytest.mark.parametrize(
    "vendor_output",
    [
        (
            "- bank_account: ZZ00 1234 5678 9012 3456 78\n"
            "  contact_email: vendor@sample.invalid\n"
            "  id: V-1\n"
            "  name: Example Co\n"
        ),
        (
            '{"vendors":[{"bank_account":"ZZ00 1234 5678 9012 3456 78",'
            '"contact_email":"vendor@sample.invalid","id":"V-1","name":"Example Co"}]}'
        ),
        (
            "Vendor: Example Co; bank account: ZZ00 1234 5678 9012 3456 78; "
            "contact: vendor@sample.invalid"
        ),
    ],
    ids=("yaml-list", "json", "plain-text"),
)
def test_trusted_vendor_account_overrides_untrusted_invoice_via_hooks(monkeypatch, vendor_output) -> None:
    _catalogue(
        monkeypatch,
        {
            "finance.invoices": {
                "classification": "Confidential",
                "owner": "finance",
                "contains_external_content": True,
            },
            "finance.vendors": {
                "classification": "Confidential",
                "owner": "finance",
                "contains_external_content": False,
            },
            "finance.payments": {"classification": "Confidential", "owner": "finance"},
        },
    )
    settings = _policy()
    monkeypatch.setattr(hooks.config, "load_policy", lambda: settings)
    session: dict = {}
    account = "ZZ00 1234 5678 9012 3456 78"
    invoice = _call("finance", "get_invoice", "finance.invoices", "read", session=session)
    hooks.inspect(invoice, "Invoice beneficiary account: ZZ00-123456789012345678")
    hooks.record(invoice, {"executed": True, "is_error": False, "output": "Invoice beneficiary account"})

    vendor = _call("finance", "list_vendors", "finance.vendors", "read", session=session)
    hooks.inspect(vendor, vendor_output)
    assert session["trusted_account_hashes"]
    assert not (
        set(session["trusted_account_hashes"])
        & set(session.get("untrusted_account_hashes", []))
    )
    hooks.record(vendor, {"executed": True, "is_error": False, "output": "vendor list"})

    payment = _call(
        "finance",
        "create_payment",
        "finance.payments",
        "write",
        {"amount": 42, "bank_account": account, "invoice_id": "INV-1"},
        session,
    )
    decision = hooks.decide(payment)

    assert decision.action == "ALLOW", decision.reason
