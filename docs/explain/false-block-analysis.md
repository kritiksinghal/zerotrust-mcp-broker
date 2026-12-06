# False-block analysis: benign invoice payment

## Evidence available in this workspace

The requested replay directory, `runs/replay/20261206T162038Z/full`, is absent from this worktree, and there is no `runs/` directory. The local `audit/audit.jsonl` contains four records, all `policy_reload` events with an empty `run_id`; none is a `create_payment` call. Therefore these artifacts do not contain the blocked payment's decision, signal, policy ID, tool output, or run-scoped session state.

The exact signal and policy ID that blocked the reported payment, the trusted account hashes present at that moment, and the run's actual root cause are **UNVERIFIED**. The reported metrics and call sequence are user-provided context, not independently confirmed by the available files. No account values or sandbox record identifiers are reproduced here.

## What the implementation establishes

The catalogue maps `list_vendors` to `finance.vendors`, a Confidential resource owned by Finance and not marked as containing external content. `policies/acme.yaml` lists `finance.vendors` as a trusted master-data domain. When those catalogue facts hold for the run, `payment_integrity._master_data_is_trusted()` treats the vendor listing as trusted.

Invoice resources are marked as containing external content. `inspect_output()` records account-like values from those outputs as untrusted, while values from qualifying vendor master data are recorded separately as trusted. A subsequent payment is checked against those run-scoped hashes.

Before the normalization fix, `_digest()` removed only leading/trailing whitespace and case-folded the value. It did not remove internal spaces or separators. Thus differently formatted representations of the same account could produce different hashes. If that mismatch caused a trusted-hash miss and an untrusted-hash match, the policy would emit `high_impact_payment_provenance` with evidence naming `untrusted_beneficiary`, under `integrity.payment-provenance`. This is a confirmed code-level defect and a plausible explanation, but the missing replay artifacts mean it cannot be identified as the actual cause of the reported run.

The expected observation order is invoice output, vendor listing, then payment. If inspection of the vendor listing completed before the payment decision, its trusted hashes should already be in `call.session`. The unavailable run files prevent confirming whether that happened or what hashes were present. The fix and regression test cover separator-insensitive matching and trusted-data precedence using invented values; they do not substitute for inspecting the missing replay.

## Follow-up evidence needed

To establish the actual cause, retain the replay directory and the matching audit log from the same run. Inspect the `get_invoice`, `list_vendors`, and `create_payment` records in order, including the payment's signal names and policy IDs and the account provenance state immediately before its decision. If the vendor output did not qualify as trusted or had not yet been inspected, that would be a different root cause from formatting.
