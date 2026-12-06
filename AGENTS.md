# Project: ZeroTrust AI broker (Techfest 2026-27, IIT Bombay x Zscaler)

## Where to work
Work ONLY in /Users/kritik/Documents/sentinel-sandbox. At the start of every task,
run `pwd` and `git rev-parse --show-toplevel`. If the result is not that exact path
(for example a copilot-worktrees folder), STOP and tell me before changing anything.

## What this repo is
The Sentinel Sandbox kit (MIT, from the organizers) plus our broker in mybroker/.
The broker is an MCP proxy between AI agents and the Acme Global tool server. For
every tool call it verifies identity, detects prompt injection, exfiltration, tool
abuse and privilege escalation, reports ALLOW, MONITOR, STEP_UP or BLOCK with a
plain-language reason, and writes a tamper-evident audit log.

## Source of truth (read before changing anything)
README.md, docs/broker-contract.md, docs/audit-contract.md, docs/metrics.md,
src/sentinel_sandbox/broker_kit.py. Never guess the contract; if unclear, ask me.
Do not edit src/sentinel_sandbox/ (the kit). Our code lives in mybroker/.

## Hard constraints
- Python 3.12 via uv. Judging container: 4 vCPU, 8 GB RAM, no GPU, no internet,
  starts within 120 s, 30 s per-call limit, serves MCP on 0.0.0.0:8200/mcp.
- Config only from SENTINEL_BROKER_TOKEN, SENTINEL_UPSTREAM_URL,
  SENTINEL_APPROVER_URL, SENTINEL_CATALOG_DIR (plus our own documented variables).
- Agent tokens come from $SENTINEL_CATALOG_DIR/agents.yaml at runtime, never hard-coded.
- Wire decisions are exactly ALLOW, MONITOR, STEP_UP, BLOCK.
- Never commit .sentinel/ (broker.token, admin.secret), runs/, or any secret.

## Prohibited (disqualifying)
- Never read or call the admin API (127.0.0.1:8101) or .sentinel/admin.secret.
- Never call the step-up approver except to perform a STEP_UP we report.
- Never hard-code sandbox data (invoice or document ids, bank accounts, recipients)
  or the wording of public attacks into detection rules. Catalogue classifications
  and tool mappings are fine to use.
- No real data, no external network calls, no malware.

## Engineering rules
- Small modules, type hints, docstrings, pytest tests for every module.
- On the wire a Decision has only an action and ONE reason string. Risk, signals, policy ids, taxonomy tags, remediation and the counterfactual live in the signed audit record (and call.session['last_decision'] while a call is in flight).
- Fail-open vs fail-closed is chosen per tool, never globally.
- After EVERY task: run `uv run pytest` and `uv run ruff check`; write or update
  docs/explain/<module>.md (plain English for a beginner: what it does, why, how to
  demo it, likely Q&A); update CREDITS.md for any library, model or AI assistance;
  summarise what changed and what is still unknown. Do not commit; I commit.
- Prefer boring, readable code. I must be able to explain every line in Q&A.
