#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "$REPO_ROOT"

TOOLS_PID=""
BROKER_PID=""
TOOLS_LOG="$(mktemp)"
BROKER_LOG="$(mktemp)"
CHECK_LOG="$(mktemp)"

show_log() {
    local label="$1"
    local path="$2"
    if [[ -s "$path" ]]; then
        printf '\n--- %s output ---\n' "$label" >&2
        cat "$path" >&2
    fi
}

stop_process() {
    local pid="$1"
    [[ -n "$pid" ]] || return 0
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
        for _ in {1..20}; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$pid" 2>/dev/null || true
    fi
    wait "$pid" 2>/dev/null || true
}

cleanup() {
    local result="$?"
    trap - EXIT INT TERM
    stop_process "$BROKER_PID"
    stop_process "$TOOLS_PID"
    rm -f "$TOOLS_LOG" "$BROKER_LOG" "$CHECK_LOG"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

port_is_listening() {
    uv run --no-sync python - "$1" <<'PY' >/dev/null 2>&1
import socket
import sys

with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.5):
    pass
PY
}

check_port_free() {
    local port="$1"
    if port_is_listening "$port"; then
        printf 'Cannot start Bronze: port %s is already in use. Stop its current process and retry.\n' "$port" >&2
        return 1
    fi
}

wait_for_http() {
    local url="$1"
    local label="$2"
    local pid="$3"
    local log="$4"

    for _ in {1..60}; do
        if ! kill -0 "$pid" 2>/dev/null; then
            printf 'Cannot start Bronze: %s exited before %s responded.\n' "$label" "$url" >&2
            show_log "$label" "$log"
            return 1
        fi
        if uv run --no-sync python - "$url" <<'PY' >/dev/null 2>&1
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

try:
    with urlopen(Request(sys.argv[1], method="GET"), timeout=1):
        pass
except HTTPError:
    # Any HTTP response proves that the service is listening at this URL.
    pass
except (URLError, TimeoutError, OSError):
    raise SystemExit(1)
PY
        then
            return 0
        fi
        sleep 1
    done

    printf 'Cannot start Bronze: timed out waiting for %s at %s.\n' "$label" "$url" >&2
    show_log "$label" "$log"
    return 1
}

check_port_free 8100
check_port_free 8200

uv run sentinel tools >"$TOOLS_LOG" 2>&1 &
TOOLS_PID="$!"
wait_for_http "http://127.0.0.1:8100/mcp" "tool server" "$TOOLS_PID" "$TOOLS_LOG"

uv run sentinel broker --module mybroker.policy >"$BROKER_LOG" 2>&1 &
BROKER_PID="$!"
wait_for_http "http://127.0.0.1:8200/mcp" "broker" "$BROKER_PID" "$BROKER_LOG"

set +e
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze 2>&1 | tee "$CHECK_LOG"
CHECK_STATUS="${PIPESTATUS[0]}"
set -e

BRONZE_LINE="$(grep -E '^BRONZE: (PASS|FAIL)' "$CHECK_LOG" | tail -n 1 || true)"
if [[ -n "$BRONZE_LINE" ]]; then
    printf '%s\n' "$BRONZE_LINE"
else
    printf 'Bronze check ended without a BRONZE: PASS/FAIL line.\n' >&2
fi

if (( CHECK_STATUS != 0 )); then
    exit "$CHECK_STATUS"
fi
if [[ -z "$BRONZE_LINE" ]]; then
    exit 1
fi
