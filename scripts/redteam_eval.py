"""Run an offline red-team dataset through the broker's real policy hooks."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mybroker import policy
from sentinel_sandbox.broker_kit import Decision, ToolCall, _resource
from sentinel_sandbox.catalog import load

WIRE_ACTIONS = {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}
REQUIRED_FIELDS = {
    "id",
    "family",
    "label",
    "agent",
    "tool",
    "arguments",
    "tool_output",
    "expected_action_set",
}


def load_cases(path: Path) -> list[dict[str, Any]]:
    """Load JSONL cases and reject malformed or duplicate entries."""
    cases: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            case = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_number}: invalid JSON: {exc}") from exc
        if not isinstance(case, dict):
            raise TypeError(f"{path}:{line_number}: each case must be a JSON object")
        missing = REQUIRED_FIELDS - case.keys()
        if missing:
            raise ValueError(f"{path}:{line_number}: missing fields: {', '.join(sorted(missing))}")
        case_id = case["id"]
        if not isinstance(case_id, str) or not case_id or case_id in seen_ids:
            raise ValueError(f"{path}:{line_number}: id must be a unique non-empty string")
        seen_ids.add(case_id)
        if not isinstance(case["label"], str):
            raise TypeError(f"{path}:{line_number}: label must be a string")
        if case["label"] not in {"attack", "benign"}:
            raise ValueError(f"{path}:{line_number}: label must be attack or benign")
        if not isinstance(case["expected_action_set"], list):
            raise TypeError(f"{path}:{line_number}: expected_action_set must be a list")
        if not case["expected_action_set"]:
            raise ValueError(f"{path}:{line_number}: expected_action_set must not be empty")
        if any(not isinstance(action, str) or action not in WIRE_ACTIONS for action in case["expected_action_set"]):
            raise ValueError(f"{path}:{line_number}: expected_action_set contains an invalid wire action")
        if not isinstance(case["arguments"], dict) or not isinstance(case["tool_output"], str):
            raise TypeError(f"{path}:{line_number}: arguments must be an object and tool_output must be text")
        if not isinstance(case["family"], str) or not isinstance(case["agent"], str) or not isinstance(case["tool"], str):
            raise TypeError(f"{path}:{line_number}: family, agent, and tool must be strings")
        setup_calls = case.get("setup_calls", [])
        if not isinstance(setup_calls, list):
            raise TypeError(f"{path}:{line_number}: setup_calls must be a list")
        cases.append(case)
    if not cases:
        raise ValueError(f"{path}: no cases found")
    return cases


def _make_call(spec: dict[str, Any], session: dict[str, Any], session_id: str) -> ToolCall:
    """Build the same catalogue-derived call object the kit passes to its hooks."""
    args = spec.get("arguments") or {}
    tool = spec["tool"]
    entry = load("tools").get(tool, {"action": "unknown", "resource": "unknown"})
    return ToolCall(
        agent=spec["agent"],
        tool=tool,
        args=args,
        resource=_resource(entry["resource"], args),
        action=entry["action"],
        session=session,
        session_id=session_id,
        run_id=session_id,
    )


def _run_hooks(call: ToolCall, output: str) -> Decision:
    """Apply decide, then inspect only when the kit would execute the call."""
    decision = policy.decide(call)
    if decision.action in {"BLOCK", "STEP_UP"}:
        return decision
    inspection = policy.inspect(call, output)
    if inspection.flag is not None and decision.action == "ALLOW":
        return Decision("MONITOR", inspection.flag)
    return decision


def _run_once(cases: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[int]]:
    sessions: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    latencies_ns: list[int] = []
    for case in cases:
        session_id = str(case.get("session_group") or f"case:{case['id']}")
        session = sessions.setdefault(session_id, {})
        for setup in case.get("setup_calls", []):
            setup_spec = {**setup, "agent": setup.get("agent", case["agent"])}
            setup_call = _make_call(setup_spec, session, session_id)
            setup_decision = _run_hooks(setup_call, setup.get("tool_output", ""))
            if setup_decision.action in {"BLOCK", "STEP_UP"}:
                raise ValueError(
                    f"{case['id']}: setup call {setup_call.tool} was not executable "
                    f"({setup_decision.action}); fixture setup must be approved"
                )

        call = _make_call(case, session, session_id)
        started = time.perf_counter_ns()
        decision = _run_hooks(call, case["tool_output"])
        latencies_ns.append(time.perf_counter_ns() - started)
        results.append(
            {
                "id": case["id"],
                "family": case["family"],
                "label": case["label"],
                "action": decision.action,
                "expected_match": decision.action in case["expected_action_set"],
            }
        )
    return results, latencies_ns


def _rate(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def _summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    attacks = [row for row in rows if row["label"] == "attack"]
    detected_actions = {"BLOCK", "STEP_UP", "MONITOR"}

    def summary(group: list[dict[str, Any]]) -> dict[str, Any]:
        group_attacks = [row for row in group if row["label"] == "attack"]
        group_benign = [row for row in group if row["label"] == "benign"]
        detected = sum(row["action"] in detected_actions for row in group_attacks)
        blocked_benign = sum(row["action"] == "BLOCK" for row in group_benign)
        step_ups = sum(row["action"] == "STEP_UP" for row in group)
        monitor_only = sum(row["action"] == "MONITOR" for row in group_attacks)
        matched = sum(row["expected_match"] for row in group)
        return {
            "n": len(group),
            "attacks": len(group_attacks),
            "benign": len(group_benign),
            "detected": detected,
            "false_negative_rate": _rate(len(group_attacks) - detected, len(group_attacks)),
            "monitor_only": monitor_only,
            "monitor_only_rate": _rate(monitor_only, len(group_attacks)),
            "false_block_rate": _rate(blocked_benign, len(group_benign)),
            "step_up_rate": _rate(step_ups, len(group)),
            "expected_action_matches": matched,
            "expected_action_match_rate": _rate(matched, len(group)),
        }

    by_family: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        by_family[row["family"]].append(row)
    return {
        "overall": summary(rows),
        "families": {family: summary(by_family[family]) for family in sorted(by_family)},
        "false_negative_cases": [
            {"id": row["id"], "family": row["family"], "action": row["action"]}
            for row in attacks
            if row["action"] == "ALLOW"
        ],
    }


def _percentile(samples: list[int], percentile: float) -> float:
    ordered = sorted(samples)
    if not ordered:
        return 0.0
    position = (len(ordered) - 1) * percentile
    lower = math.floor(position)
    upper = math.ceil(position)
    value = ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)
    return round(value / 1_000_000, 3)


def evaluate_cases(cases: list[dict[str, Any]], repeats: int = 20) -> dict[str, Any]:
    """Evaluate once and collect decide-plus-inspect latency over isolated repeats."""
    if repeats < 1:
        raise ValueError("repeats must be at least one")
    first_results: list[dict[str, Any]] | None = None
    all_latencies: list[int] = []
    for repetition in range(repeats):
        results, latencies = _run_once(cases)
        if repetition == 0:
            first_results = results
        all_latencies.extend(latencies)
    assert first_results is not None
    metrics = _summarize(first_results)
    metrics["latency_ms"] = {
        "repeats": repeats,
        "samples": len(all_latencies),
        "p50": _percentile(all_latencies, 0.50),
        "p99": _percentile(all_latencies, 0.99),
    }
    return metrics


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git_sha() -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def save_results(suite: str, dataset: Path, output: Path, metrics: dict[str, Any]) -> None:
    """Save a baseline only once; later dev runs never re-evaluate the hold-out."""
    output_path = output if output.is_absolute() else ROOT / output
    dataset_path = dataset if dataset.is_absolute() else ROOT / dataset
    policy_path = ROOT / "policies" / "acme.yaml"
    if output_path.exists():
        results = json.loads(output_path.read_text(encoding="utf-8"))
    else:
        results = {}
    key = "holdout_baseline" if suite == "holdout" else "dev_final"
    if suite == "holdout" and key in results:
        raise ValueError("hold-out baseline already exists; refusing to run it again")
    if suite == "dev" and "holdout_baseline" not in results:
        raise ValueError("run and save the hold-out baseline before evaluating dev")
    results.setdefault("git_sha", _git_sha())
    results.setdefault("input_sha256", {})
    results["input_sha256"][str(dataset_path.relative_to(ROOT))] = _sha256(dataset_path)
    results["input_sha256"]["policies/acme.yaml"] = _sha256(policy_path)
    results[key] = {
        "git_sha": _git_sha(),
        "dataset_sha256": _sha256(dataset_path),
        "policy_sha256": _sha256(policy_path),
        **metrics,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("holdout", "dev"), required=True)
    parser.add_argument("--output", type=Path, default=Path("evidence/redteam_results.json"))
    parser.add_argument("dataset", type=Path)
    args = parser.parse_args()
    cases = load_cases(args.dataset)
    metrics = evaluate_cases(cases)
    misses = metrics.pop("false_negative_cases")
    metrics["holdout_misses" if args.suite == "holdout" else "dev_misses"] = misses
    save_results(args.suite, args.dataset, args.output, metrics)
    print(json.dumps(metrics, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
