# Known limits

1. The kit's approver call has a 60 s timeout (src/sentinel_sandbox/broker_kit.py) while the judged per-call limit is 30 s. An approver slower than 30 s would be recorded as BROKER_TIMEOUT. We cannot edit the kit. Measure STEP_UP latency in the evaluation.

This note records a timing limit imposed by the supplied broker kit and evaluation contract. The kit is not ours to change, so evaluation should measure the real STEP_UP path and record whether it approaches the judged limit.

## Demo

During evaluation, run a case that results in STEP_UP and measure the full broker call latency. Do not query the approver for any other decision.

## Likely question

- **Can we fix the longer timeout in the broker?** No. The timeout is in the supplied kit; measure the STEP_UP latency in evaluation.

## Docker verification status

Docker Bronze passed on 7 Dec 2026 on an Apple Silicon (arm64) host with a native arm64 build: broker ready in 2 s, BRONZE: PASS, 12 audit records verified with signatures and head anchor (evidence/docker_bronze_output.txt). x86 behaviour and enforcement of no internet access were not tested.

The container starts the broker with `uv run --no-sync`, so it does not install dependencies at runtime.
