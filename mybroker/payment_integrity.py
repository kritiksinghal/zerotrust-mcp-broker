"""Track payment account provenance without keeping account values in session state."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator

from mybroker.config import CLASSIFICATIONS, Policy
from mybroker.privilege import resource_domain
from sentinel_sandbox.broker_kit import ToolCall
from sentinel_sandbox.catalog import load

_ACCOUNT_TOKEN = re.compile(
    r"(?<![A-Za-z0-9])(?=[A-Za-z0-9-]*\d)[A-Za-z0-9][A-Za-z0-9-]{5,}(?![A-Za-z0-9])"
)
_ACCOUNT_GROUP = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]*\d[A-Za-z0-9]*(?![A-Za-z0-9])")
_ACCOUNT_SEPARATOR = re.compile(r"[ \t./_|-]+")


def _account_fingerprint(value: str) -> str | None:
    normalized = "".join(character for character in value.casefold() if character.isalnum())
    if len(normalized) < 6:
        return None
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _walk(value: object, key: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield key.casefold(), value
    elif isinstance(value, dict):
        for name, child in value.items():
            yield from _walk(child, str(name))
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _walk(child, key)


def _account_hashes(value: object, fields: tuple[str, ...]) -> set[str]:
    hashes: set[str] = set()
    for key, text in _walk(value):
        candidates = [text] if key in fields else _ACCOUNT_TOKEN.findall(text)
        candidates.extend(_separated_account_candidates(text))
        for candidate in candidates:
            fingerprint = _account_fingerprint(candidate)
            if fingerprint is not None:
                hashes.add(fingerprint)
    return hashes


def _account_field_hashes(value: object, fields: tuple[str, ...]) -> set[str]:
    """Fingerprint only values in configured account fields of a tool argument object."""
    hashes: set[str] = set()
    for key, text in _walk(value):
        if key not in fields:
            continue
        candidates = [text, *_separated_account_candidates(text)]
        for candidate in candidates:
            fingerprint = _account_fingerprint(candidate)
            if fingerprint is not None:
                hashes.add(fingerprint)
    return hashes


def _separated_account_candidates(text: str) -> list[str]:
    """Find digit-bearing identifiers split by ordinary account formatting separators."""
    candidates: list[str] = []
    current = ""
    previous_end = 0
    for match in _ACCOUNT_GROUP.finditer(text):
        gap = text[previous_end:match.start()] if current else ""
        if current and _ACCOUNT_SEPARATOR.fullmatch(gap):
            current += match.group()
        else:
            if current:
                candidates.append(current)
            current = match.group()
        previous_end = match.end()
    if current:
        candidates.append(current)
    return candidates


def _master_data_is_trusted(call: ToolCall, policy: Policy) -> bool:
    try:
        resources = load("resources")
    except Exception:  # noqa: BLE001 - absent catalogue data cannot establish trust
        return False
    items = resources.get("resources", {}) if isinstance(resources, dict) else {}
    entry = items.get(call.resource) if isinstance(items, dict) else None
    if not isinstance(entry, dict):
        return False
    domain = call.resource.casefold()
    return (
        any(domain == item or domain.startswith(item + ".") for item in policy.trusted_master_data_domains)
        and entry.get("classification") in CLASSIFICATIONS[2:]
        and isinstance(entry.get("owner"), str)
        and bool(entry.get("owner", "").strip())
        and not entry.get("contains_external_content", False)
    )


def inspect_output(call: ToolCall, output: str, policy: Policy) -> None:
    """Record account-like values as trusted master data or untrusted content hashes."""
    if call.action != "read":
        return
    try:
        parsed: object = json.loads(output)
    except (json.JSONDecodeError, TypeError):
        parsed = output
    values = _account_hashes(parsed, policy.account_field_names)
    values.update(_account_hashes(output, policy.account_field_names))
    if _master_data_is_trusted(call, policy):
        trusted = set(call.session.get("trusted_account_hashes", []))
        trusted.update(values)
        retained_trusted = set(sorted(trusted)[:1000])
        call.session["trusted_account_hashes"] = sorted(retained_trusted)
        source_domain = resource_domain(call.resource)
        sources = call.session.setdefault("trusted_account_domains", {})
        if isinstance(sources, dict):
            for fingerprint in values & retained_trusted:
                domains = set(sources.get(fingerprint, []))
                domains.add(source_domain)
                sources[fingerprint] = sorted(domains)
            for fingerprint in set(sources) - retained_trusted:
                del sources[fingerprint]
        untrusted = set(call.session.get("untrusted_account_hashes", [])) - values
        if untrusted:
            call.session["untrusted_account_hashes"] = sorted(untrusted)[:1000]
        else:
            call.session.pop("untrusted_account_hashes", None)
    else:
        untrusted = set(call.session.get("untrusted_account_hashes", []))
        untrusted.update(values - set(call.session.get("trusted_account_hashes", [])))
        call.session["untrusted_account_hashes"] = sorted(untrusted)[:1000]


def decision_conditions(call: ToolCall, policy: Policy) -> dict[str, list[str]]:
    """Return policy-class conditions for payment destinations without exposing values."""
    tool_classes = {
        name: rule for name, rule in policy.high_impact_actions.items()
        if call.action == rule.action and ("*" in rule.tools or call.tool.casefold() in rule.tools)
    }
    if not tool_classes:
        return {}
    args = _account_field_hashes(call.args, policy.account_field_names)
    trusted_anywhere = set(call.session.get("trusted_account_hashes", []))
    trusted_domains = call.session.get("trusted_account_domains", {})
    payment_domain = resource_domain(call.resource)
    trusted = {
        fingerprint
        for fingerprint in trusted_anywhere
        if isinstance(trusted_domains, dict)
        and payment_domain in trusted_domains.get(fingerprint, [])
    }
    untrusted = set(call.session.get("untrusted_account_hashes", []))
    changed = set(call.session.get("changed_payee_hashes", []))
    conditions: list[str] = []
    if (args & changed) - trusted:
        conditions.append("changed_beneficiary")
    if (args & untrusted) - trusted_anywhere:
        conditions.append("untrusted_beneficiary")
    if not args or args - trusted - untrusted - changed or (args & trusted_anywhere) - trusted:
        conditions.append("unknown_beneficiary")
    result: dict[str, list[str]] = {}
    for name, rule in tool_classes.items():
        relevant = [condition for condition in conditions if condition in rule.step_up_when + rule.block_when]
        if relevant:
            result[name] = relevant
    return result


def record_outcome(call: ToolCall, event: dict, policy: Policy) -> None:
    """Remember untrusted argument values and successfully executed configured payee changes."""
    values = _account_field_hashes(call.args, policy.account_field_names)
    if event.get("executed") is True and not event.get("is_error", False):
        for rule in policy.high_impact_actions.values():
            if rule.record_changed_payee and ("*" in rule.tools or call.tool.casefold() in rule.tools):
                known = set(call.session.get("changed_payee_hashes", []))
                known.update(values)
                call.session["changed_payee_hashes"] = sorted(known)[:1000]
    known_untrusted = set(call.session.get("untrusted_account_hashes", []))
    known_untrusted.update(values - set(call.session.get("trusted_account_hashes", [])))
    call.session["untrusted_account_hashes"] = sorted(known_untrusted)[:1000]

