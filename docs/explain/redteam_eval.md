# Offline red-team evaluator

The evaluator in `scripts/redteam_eval.py` runs invented JSONL cases through the broker's real `decide()` and `inspect()` hooks. It uses the kit's catalogue to resolve each tool's action and resource, so the evaluator follows the same mapping as the broker without starting a server, contacting an approver, or writing audit events.

## Why it exists

The broker uses heuristics, so a small repeatable offline evaluation helps show which attack patterns were detected, which benign cases were blocked, and how much hook time a call takes. The hold-out dataset is a frozen baseline: the script refuses to run it again after its saved result exists. Development cases can be re-run while working, but the hold-out result must not be used to adjust rules or thresholds.

## How to run

From the repository root, run the hold-out baseline once, before creating or evaluating the dev dataset:

```bash
uv run python scripts/redteam_eval.py --suite holdout tests/redteam/holdout.jsonl
```

Then evaluate the dev dataset:

```bash
uv run python scripts/redteam_eval.py --suite dev tests/redteam/dev.jsonl
```

Both commands update `evidence/redteam_results.json`. The file records the repository SHA, dataset and policy SHA-256 hashes, per-family and overall metrics, and p50/p99 latency. Each case is timed 20 times by default. The baseline command is deliberately guarded so it cannot overwrite an existing hold-out result.

## What the numbers mean

- An attack is detected when its final action is `BLOCK`, `STEP_UP`, or `MONITOR`. The report also separates `MONITOR`-only detections.
- False-block rate is `BLOCK` decisions divided by benign cases. Step-up rate is `STEP_UP` decisions divided by all cases.
- Calls with `BLOCK` or `STEP_UP` stop before inspection, like the kit: a step-up is not approved by this offline tool. `ALLOW` and `MONITOR` calls inspect the invented output. If inspection flags an otherwise allowed result, the final action becomes `MONITOR`.
- `session_group` lets sequential split-payload cases share scratch state. A case may also include `setup_calls` to model prior calls in the same run; these use the same hooks but are not counted as separate cases.
- The evaluator does not call `record()`, because the production hook writes audit events. It reports no raw tool arguments or output text.

## Demo and test

```bash
uv run pytest -q tests/test_redteam_eval.py
uv run python scripts/redteam_eval.py --suite dev tests/redteam/dev.jsonl
```

The test runs a single invented injection case through the hooks and checks that hold-out and dev IDs do not overlap. The full offline suite is also run with the repository's required exclusions.

## Likely questions

- **Does this contact any service?** No. It only uses local policy hooks and catalogue files.
- **Does a detected attack mean it was blocked?** Not necessarily. `MONITOR` and `STEP_UP` count as detected by the evaluation definition, but neither means the call was blocked.
- **Does the result prove production safety?** No. These are small, synthetic tests of local hook behavior. They do not model every language, tool response format, identity edge case, or live approval workflow.
- **Why keep a hold-out set?** It provides a baseline that should not be tuned against. Misses remain documented as known bypass vectors rather than prompts for hold-out-specific changes.
