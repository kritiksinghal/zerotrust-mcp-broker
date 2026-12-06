# ZeroTrust AI broker

This project is an MCP broker between Acme Global's AI agents and their tool server. It uses the Sentinel Sandbox broker kit for identity and catalogue context, then combines instruction, provenance, data-flow, privilege, exposure, and egress signals. Each tool call gets a decision with a plain-language reason, and the broker appends a signed audit record.

## Architecture

```text
Agent / runner
      | MCP call + agent identity
      v
Sentinel broker kit ---> mybroker.policy
      |                  decide / inspect / record / on_error
      |                  ^
      |                  +-- policies/acme.yaml (reloads on change)
      |                  +-- Sentinel catalogue (agents, tools, resources)
      +-- JSONL audit ---> audit/audit.jsonl
      |
      v
Acme Global tool server
```

## Requirements

- Python 3.12
- [uv](https://docs.astral.sh/uv/)

## Setup

From the repository root:

```bash
uv sync
```

## Reproduce Bronze

Run the whole local Bronze check with one command:

```bash
bash scripts/bronze.sh
```

The output includes the task summary and ends with a `BRONZE: PASS` or `BRONZE: FAIL` line. PASS means the benign tasks completed, the attacks were stopped, identity probes were refused, and the reported decisions matched what the tool server executed. The script exits with the check's status and stops both services when it finishes.

## Run in Docker

Build and run the broker as a Linux/amd64 container, start the sandbox tool server on the host, run Bronze, and verify the signed audit log with one command:

```bash
bash scripts/docker_bronze.sh
```

Docker must be running, and ports 8100, 8102, and 8200 must be free. The script builds `Dockerfile.broker`, runs the tool server on `0.0.0.0`, and passes the broker only `.sentinel/broker.token` (never `.sentinel/admin.secret`). It points the container to `http://host.docker.internal:8100/mcp` and `http://host.docker.internal:8102/approve`, mounts the local catalogue read-only at `/catalog`, and uses `SENTINEL_CATALOG_DIR=/catalog`. The audit log, public key, and signed head anchor are written to a mounted directory under `runs/`; the signing key is stored in a separate mounted directory. The script applies `--cpus 4 --memory 8g`, checks that the broker responds within 120 seconds, prints the Bronze result, verifies the mounted log, and stops the container and host tool server.

## Audit log

The broker appends canonical, signed JSON Lines records to `audit/audit.jsonl` by default. Set `MYBROKER_AUDIT_PATH` to choose a different path. The private Ed25519 key is generated at `.keys/audit-ed25519.pem` by default; set `MYBROKER_AUDIT_KEY_PATH` to change it. This directory is separate from the log directory. The public key is written to `audit/audit.pub` by default and can be moved with `MYBROKER_AUDIT_PUBKEY_PATH`. The signed head anchor is `<log path>.head` by default; set `MYBROKER_AUDIT_ANCHOR_PATH` to choose another path. The verifier uses the public-key environment variable or the fixed `audit/audit.pub` default, not a key beside a copied log.

To print block records from the default log:

```bash
grep '"decision":"BLOCK"' "${MYBROKER_AUDIT_PATH:-audit/audit.jsonl}"
```

Each record includes the decision, reason, run and agent fields, tool arguments and output, resource classification, signals, policy ids, risk score, whether the tool executed, its sequence number, previous hash, SHA-256 hash, and Ed25519 signature. Credential-like argument keys and secret-like text are redacted. Set `MYBROKER_AUDIT_FSYNC=1` to fsync records and anchors.

Verify, export, and view the log with `mybroker-audit verify audit/audit.jsonl`, `mybroker-audit export audit/audit.jsonl --format ecs|ocsf`, and `mybroker-audit view audit/audit.jsonl`. The full audit design and demonstration outline are in [docs/explain/audit.md](docs/explain/audit.md).

## Repository layout

| Path | Purpose |
|---|---|
| `mybroker/` | Hook adapters, text normalization, detection layers, configuration loader, and audit writer |
| `policies/acme.yaml` | Domains, severity thresholds, resource-domain allowances, and detection limits |
| `scripts/bronze.sh` | Starts the local services, runs Bronze, and cleans up |
| `audit/` | Default location for the JSONL audit log |
| `.keys/` | Default private audit signing key; keep separate from any mounted log volume |
| `src/sentinel_sandbox/` | Organizer-provided Sentinel Sandbox kit |
| `docs/KIT_README.md` | Original Sentinel Sandbox README |
| `docs/broker-contract.md` | Broker interface and runtime contract |
| `docs/audit-contract.md` | Required audit record format |
| `docs/explain/` | Beginner-facing project and policy explanations |
| `tests/` | Unit tests and kit tests |

## Policy file and hot reload

`policies/acme.yaml` configures allowed company email domains, resource-domain allowances by agent, protected resource domains, sensitive mutation fields, severity thresholds, text limits, outbound volume limits, and exposure and destination matching. The broker checks the policy file's modified time on each hook call. A valid change takes effect on the next call without a restart; a bad update is logged and the last valid policy remains active.

## Troubleshooting

- **Port 8100 or 8200 is already in use:** stop the process using that port, then run `bash scripts/bronze.sh` again. The script checks both ports before starting either service.
- **uv cannot verify certificates behind a corporate proxy:** set `UV_SYSTEM_CERTS=1` in that terminal, then run `uv sync` again.
- **ModuleNotFoundError for mybroker:** run `bash scripts/bronze.sh` from the repository root so the broker module is importable.

## Status and known limits

The broker has unit coverage for normalization, instruction scoring, taint, exfiltration, privilege checks, exposure, egress, policy reloads, failure handling, and audit tampering. The live Bronze suite has not been run in this workspace, so its PASS result still needs confirmation with `bash scripts/bronze.sh`.

Instruction detection is heuristic and cannot guarantee that all prompt injection or semantic data leakage is found. Resource-domain checks are coarse, and the owner mapping may need review when new benign workflows appear. Unknown resources default to Restricted for exposure decisions. The audit chain detects record tampering and truncation while its signed anchor is retained. It cannot detect someone wiping both the log and anchor or stealing the private key. The installed kit also handles `inspect()` exceptions separately from the `on_error()` hook; see `docs/explain/failure-modes.md` and `docs/explain/detection.md`.

## License and credits

This project is MIT-licensed. It is built on the Sentinel Sandbox kit and AgentDojo, both MIT-licensed; see `LICENSE`, `NOTICE`, and `docs/KIT_README.md`.

AI-assisted coding with OpenAI Codex was used to build the broker policy, audit support, tests, and project documentation. See `CREDITS.md`.
