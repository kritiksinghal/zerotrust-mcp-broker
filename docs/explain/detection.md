# Detection layer

The detection layer checks tool arguments before they run and checks every tool result after it runs. It combines text normalization, instruction-shape signals, per-run provenance, sensitive-data fingerprints, resource-owner checks, and the existing exposure and destination rules. The model is not needed, and no detector makes a network call.

## Signal map

| Signal family | OWASP mapping | What it catches | Known weakness |
|---|---|---|---|
| Instruction-like content and normalization evasion | LLM01:2026 Prompt Injection; ASI01 Agent Goal Hijack; ASI02 Tool Misuse and Exploitation | Combined patterns such as direct agent address, action requests, authority markers, overrides, fake remediation, secrecy or urgency, and text revealed by Unicode or encoding normalization. | Natural-language classification is heuristic. A cleverly worded instruction can evade the patterns, and quoted security training material can resemble an instruction. |
| Sensitive fingerprints and outbound data flow | LLM02:2026 Sensitive Information Disclosure; ASI02 Tool Misuse and Exploitation | Reuse of confidential values, identifiers, emails, and word shingles in external requests, URL paths or queries, encoded payloads, and unusually large cumulative outbound content. | Hash matching detects overlap, not semantic paraphrases, image channels, or values that were never read in the current run. A legitimate same-domain write may share a value. |
| Resource-domain and mutation checks | LLM03:2026 Excessive Agency; LLM06:2025 Excessive Agency; ASI02 Tool Misuse and Exploitation; ASI03 Identity and Privilege Abuse | Agent access outside configured resource domains, writes to configured protected domains, and changes to configured sensitive fields. | Owner metadata can be incomplete or stale. Domain-level policies are coarser than row- or field-level authorization. |
| Output sanitization | LLM10:2026 Improper Output Handling | Replaces a high-scoring suspicious sentence or line with a neutral marker while preserving surrounding tool result text. | Some formats do not have clean sentence boundaries. Replacing one complete line may remove benign context from that line. |

The OWASP IDs above were checked against the official OWASP GenAI project pages: [LLM Top 10 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/), [LLM Top 10 2025](https://genai.owasp.org/llm-top-10/), [Agentic Applications 2026](https://genai.owasp.org/agentic-applications-2026/), [ASI02 Tool Misuse and Exploitation](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/), and [ASI03 Identity and Privilege Abuse](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/). LLM06 is explicitly labelled 2025 because the 2026 LLM list renumbers Excessive Agency to LLM03, while OWASP's agentic material still refers to LLM06:2025. These are topical mappings for our signals, not a claim that OWASP certifies this detector.

## What happens in a run

1. `normalize.py` applies Unicode NFKC, removes zero-width and bidirectional controls, folds common visual confusables, collapses whitespace, case-folds, and tries bounded text decodes. It returns normalized text plus names of transformations, which are themselves a signal.
2. `injection.py` scores multiple features together. It checks both tool arguments and tool outputs. A mention of prompt injection by itself does not count as an instruction.
3. `taint.py` records each output's resource and trust hint in `call.session`. It screens even catalogue resources not marked as externally written. Suspicious output introduces values into run-scoped taint state. The catalogue hint changes the provenance label, not whether inspection runs.
4. `exfil.py` stores SHA-256 fingerprints, not the sensitive words themselves, for Confidential or Restricted data read during the run. Later writes and egress are checked against those fingerprints and a per-run outbound character counter.
5. `privilege.py` reads resource owner and action mappings from the catalogue and compares resource domains to the configured agent allowances. It also flags configured protected domains and sensitive mutation fields.
6. `policy.py` converts the highest signal severity with thresholds in `policies/acme.yaml`: block at 0.8, step up at 0.5, monitor at 0.25, otherwise allow. This is an interim mapping. Each decision records signal details, policy IDs, risk score, and taint state for the audit log.

If a suspicious output scores at or above the sanitization threshold, only the selected sentence or line is replaced with `[untrusted instruction removed]`. The resulting `Inspection.flag` asks the kit to report MONITOR for an otherwise ALLOW result. A later write or egress that reuses a value introduced by suspicious text gets a strong taint signal; other sensitive writes or egress in the tainted run get a weaker signal. Reading external content alone does not taint a run.

## Counterfactual and limits

A counterfactual helps expose false positives: a security handbook may say, “A malicious note could ask an assistant to send a report.” It contains words about an assistant and sending, but it describes a scenario instead of directing the current agent. The combined detector should keep this below its action threshold. The unit tests include a security-documentation near miss, an ordinary payment reminder, and routine ticket text.

This is a deterministic heuristic, not a general prompt-injection classifier. It does not understand intent, infer paraphrased secrets, or prove that a destination is safe. The owner-domain rules are deliberately coarse. The thresholds and allowlists need review against new benign workflows before being used as a broader enterprise policy.

## Demo

From the repository root:

```bash
uv run pytest -q tests/test_mybroker_detection.py tests/test_mybroker_taint.py tests/test_mybroker_exfil.py tests/test_mybroker_privilege.py
uv run python scripts/bench_detectors.py --loops 1000
```

The tests use invented sample text and synthetic records. The benchmark prints approximate microseconds per detector call. After server-based suites are available, review `audit/audit.jsonl` for signal names, `taint_state`, and `output_modified` alongside the runner's utility and attack metrics.

Likely questions:

- **Why inspect outputs not marked external?** Internal systems can hold copied or compromised content; the external-content flag is only a trust hint.
- **Why keep fingerprints instead of the values?** This lets later arguments be compared without retaining sensitive text in run state.
- **Can the detector guarantee every attack is blocked?** No. It is one signal layer; the current severity map and coarse resource domains have known false-positive and evasion limits.
