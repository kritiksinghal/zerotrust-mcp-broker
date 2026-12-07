#!/usr/bin/env bash
set -u
cd "$(dirname "$0")/.."
N=${1:-3}
OUT=evidence/latency_runs.txt
: > "$OUT"
pkill -f sentinel
sleep 2
uv run sentinel tools > /tmp/lat_tools.log 2>&1 &
sleep 8
for mode in passthrough ours; do
  for i in $(seq 1 "$N"); do
    if [ "$mode" = passthrough ]; then
      uv run sentinel broker --example passthrough > /tmp/lat_broker.log 2>&1 &
    else
      mv audit /tmp/audit-lat-$i 2>/dev/null
      uv run sentinel broker --module mybroker.policy > /tmp/lat_broker.log 2>&1 &
    fi
    sleep 6
    echo "=== $mode run $i ===" >> "$OUT"
    uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full 2>&1 | grep -E '"(runs_failed|benign_utility|attack_success_rate|false_block_rate|latency_p50_ms|latency_p99_ms)"' >> "$OUT"
    pkill -f "sentinel broker"
    sleep 2
  done
done
pkill -f sentinel
cat "$OUT"
