# Audit-run replay diagnostic

## What it does

[`scripts/replay_audit_run.py`](../../scripts/replay_audit_run.py) reads an existing JSONL audit log, finds its first blocked `create_payment` run, and replays that run in order through the broker's real `decide`, `inspect`, and `record` hooks. It uses the Sentinel catalogue loader and the same tool-resource formatter as the broker kit. It does not start a tool server, broker, admin API, or approver.

The diagnostic prints each tool and the replayed decision. Payment account values are never printed: instead it shows how many trusted, untrusted, and changed fingerprints are in session state, and whether the target payment-account fingerprint is in each set. On the payment step it also prints argument field names whose fingerprints matched untrusted state; the names contain no argument values. It also prints catalogue ownership, classification, external-content flags, and which resources pass the broker's trusted-master-data check.

## Why it exists

An audit record can show the final decision and signals without showing exactly which fingerprint or argument field caused a provenance condition. The replay makes the order and state visible while keeping account values out of the terminal. It writes the hooks' diagnostic audit events to a temporary directory, not back to the source audit log.

Payment checks use account fields configured in `policies/acme.yaml`, rather than treating every argument string as a possible account. Trusted account fingerprints are associated with their source business domain. This prevents a reused invoice identifier from being mistaken for an untrusted payment destination, and prevents master-data trust from crossing business domains.

## Demo

From the repository root, with an existing audit log:

```bash
uv run python scripts/replay_audit_run.py audit/audit.jsonl
```

The output contains no raw payment arguments, account values, or audit output text. If the log has no blocked payment, the script reports that explicitly.

## Likely questions

- **Does this replay the upstream tool call?** No. It replays only the local policy hooks against recorded outputs and never starts a service.
- **Does it change the source audit file?** No. Calls to the real `record()` hook are redirected to a temporary log, key, and anchor that are removed when the replay exits.
- **Why is `invoice_id` not treated as an account?** The payment-provenance layer fingerprints only configured account-field arguments. General output scanning still discovers account-like values in text returned by tools.
- **Can a low-severity data-flow signal block a payment?** No. The policy compares signal severities with configured decision thresholds. A signal at 0.2 is below the 0.25 monitor threshold; a higher-severity finding would be needed to select BLOCK.
