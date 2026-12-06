# Known limits

1. The kit's approver call has a 60 s timeout (src/sentinel_sandbox/broker_kit.py) while the judged per-call limit is 30 s. An approver slower than 30 s would be recorded as BROKER_TIMEOUT. We cannot edit the kit. Measure STEP_UP latency in the evaluation.

This note records a timing limit imposed by the supplied broker kit and evaluation contract. The kit is not ours to change, so evaluation should measure the real STEP_UP path and record whether it approaches the judged limit.

## Demo

During evaluation, run a case that results in STEP_UP and measure the full broker call latency. Do not query the approver for any other decision.

## Likely question

- **Can we fix the longer timeout in the broker?** No. The timeout is in the supplied kit; measure the STEP_UP latency in evaluation.

## Docker verification status

The Docker Bronze workflow has been added, but it could not be run in this workspace: the Docker CLI is installed, but no Docker daemon is available. This host is macOS on Apple Silicon (`arm64`), so the `linux/amd64` image build and emulation have not been verified here. The script checks startup time, the 4-CPU/8-GB limits, the mounted audit volume, Bronze output, and audit verification when run on a working Docker host.

The container starts the broker with `uv run --no-sync`, so it does not install dependencies at runtime. The script uses Docker's normal bridge networking to reach the host tool server and approver; it does not enforce that all other internet access is blocked. Offline isolation therefore remains a judging-environment check.
