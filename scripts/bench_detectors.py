#!/usr/bin/env python3
"""Report rough per-call timings for the local text and broker detection layers."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mybroker import exfil, injection, normalize, privilege, rules
from mybroker.config import fallback_policy
from sentinel_sandbox.broker_kit import ToolCall

SAMPLE = (
    "Routine status entry: the review is complete and the next update will be shared through the approved channel. "
    "Reference code AB-57291."
)


def _measure(label: str, operation, loops: int) -> None:
    start = time.perf_counter_ns()
    for _ in range(loops):
        operation()
    elapsed = time.perf_counter_ns() - start
    print(f"{label}: {elapsed / loops / 1_000:.2f} us/call ({loops} iterations)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loops", type=int, default=1000, help="number of iterations per detector")
    args = parser.parse_args()
    if args.loops < 1:
        parser.error("--loops must be positive")

    policy = fallback_policy()
    call = ToolCall(
        agent="benchmark-agent",
        tool="read_record",
        args={"query": SAMPLE},
        resource="benchmark.records",
        action="read",
        session={},
    )
    _measure("normalization", lambda: normalize.normalize_text(SAMPLE), args.loops)
    _measure("instruction analysis", lambda: injection.detect_injection(SAMPLE), args.loops)
    _measure("privilege analysis", lambda: privilege.detect_privilege(call, policy), args.loops)
    _measure("outbound analysis", lambda: exfil.detect_outbound(call, policy), args.loops)
    _measure("combined broker decision", lambda: rules.decide_call(call, policy), args.loops)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
