# Copilot instructions

`AGENTS.md` remains in the repository alongside this file; follow it as well.

## Before implementation

- Read the source of truth before changing code: `README.md`, `docs/broker-contract.md`, `docs/audit-contract.md`, `docs/metrics.md`, and `src/sentinel_sandbox/broker_kit.py`. Never guess contract details; ask if unclear.
- The kit under `src/sentinel_sandbox/` must not be edited. Our code belongs in `mybroker/`.

## Project constraints

- Use Python 3.12 via `uv`. Keep the judging environment in mind: 4 vCPU, 8 GB RAM, no GPU or internet, startup within 120 seconds, and a 30-second per-call limit. Serve MCP at `0.0.0.0:8200/mcp`.
- Read configuration only from `SENTINEL_BROKER_TOKEN`, `SENTINEL_UPSTREAM_URL`, `SENTINEL_APPROVER_URL`, `SENTINEL_CATALOG_DIR`, and our own documented variables. Load agent tokens at runtime from `$SENTINEL_CATALOG_DIR/agents.yaml`; never hard-code them.
- Wire decisions are exactly `ALLOW`, `MONITOR`, `STEP_UP`, and `BLOCK`. On the wire a Decision has only an action and ONE reason string. Risk, signals, policy ids, taxonomy tags, remediation and the counterfactual live in the signed audit record (and call.session['last_decision'] while a call is in flight). Choose fail-open or fail-closed per tool, never globally.
- Never read or call the admin API at `127.0.0.1:8101` or read `.sentinel/admin.secret`. Never call the step-up approver except to perform a reported `STEP_UP`.
- Never hard-code sandbox data (such as invoice or document IDs, bank accounts, or recipients) or public attack wording into detection rules. Catalogue classifications and tool mappings are allowed. Use no real data, external network calls, or malware.
- Never commit `.sentinel/`, `runs/`, or any secret.

## Workflow

- Prefer small, readable modules with type hints and docstrings. Add pytest tests for every module; keep the code straightforward enough to explain.
- After every task, run `uv run pytest` and `uv run ruff check`.
- Write or update `docs/explain/<module>.md` in beginner-friendly language, covering what the module does, why it exists, how to demo it, and likely Q&A.
- Update `CREDITS.md` for any library, model, or AI assistance. Summarize what changed and what remains unknown. Do not commit; the maintainer commits.
