#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "$REPO_ROOT"

export SENTINEL_STATE_DIR="$REPO_ROOT/.sentinel"
unset SENTINEL_BROKER_TOKEN

IMAGE_NAME="my-broker"
CONTAINER_NAME="sentinel-docker-bronze-$$"
BROKER_URL="http://127.0.0.1:8200/mcp"
CATALOG_DIR="$REPO_ROOT/src/sentinel_sandbox/catalog"
export SENTINEL_CATALOG_DIR="$CATALOG_DIR"
BROKER_TOKEN_FILE="$REPO_ROOT/.sentinel/broker.token"
TOOLS_PID=""
TEMP_DIR="$(mktemp -d)"
TOOLS_LOG="$TEMP_DIR/tools.log"
CHECK_LOG="$TEMP_DIR/check.log"
BROKER_ENV_FILE="$TEMP_DIR/broker.env"
KEY_DIR="$TEMP_DIR/keys"
mkdir -p "$KEY_DIR"

cleanup_process() {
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
    docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
    cleanup_process "$TOOLS_PID"
    rm -rf "$TEMP_DIR"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

show_log() {
    local label="$1"
    local path="$2"
    if [[ -s "$path" ]]; then
        printf '\n--- %s output ---\n' "$label" >&2
        cat "$path" >&2
    fi
}

port_is_listening() {
    python3 - "$1" <<'PY' >/dev/null 2>&1
import socket
import sys

try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.5):
        pass
except OSError:
    raise SystemExit(1)
PY
}

check_port_free() {
    local port="$1"
    if port_is_listening "$port"; then
        printf 'Cannot run Docker Bronze: port %s is already in use.\n' "$port" >&2
        return 1
    fi
}

wait_for_host_service() {
    local url="$1"
    local label="$2"
    local pid="$3"
    local deadline=$((SECONDS + 60))

    while (( SECONDS < deadline )); do
        if ! kill -0 "$pid" 2>/dev/null; then
            printf 'Cannot start Docker Bronze: %s exited before becoming ready.\n' "$label" >&2
            show_log "$label" "$TOOLS_LOG"
            return 1
        fi
        local status
        status="$(curl --silent --output /dev/null --connect-timeout 1 --max-time 2 \
            --write-out '%{http_code}' "$url" 2>/dev/null || true)"
        if [[ "$status" != "000" && -n "$status" ]]; then
            return 0
        fi
        sleep 1
    done

    printf 'Timed out waiting for %s at %s.\n' "$label" "$url" >&2
    show_log "$label" "$TOOLS_LOG"
    return 1
}

wait_for_broker() {
    local started_at
    local deadline
    started_at="$(date +%s)"
    deadline=$((started_at + 120))

    while (( $(date +%s) < deadline )); do
        local status
        status="$(curl --silent --output /dev/null --connect-timeout 1 --max-time 2 \
            --write-out '%{http_code}' "$BROKER_URL" 2>/dev/null || true)"
        if [[ "$status" != "000" && -n "$status" ]]; then
            local elapsed=$(($(date +%s) - started_at))
            if (( elapsed >= 120 )); then
                printf 'Broker responded after %s seconds; the limit is 120 seconds.\n' "$elapsed" >&2
                return 1
            fi
            printf 'Broker ready in %s seconds (120-second limit).\n' "$elapsed"
            return 0
        fi
        if [[ "$(docker inspect --format '{{.State.Running}}' "$CONTAINER_NAME" 2>/dev/null || true)" != "true" ]]; then
            printf 'Broker container exited before %s responded.\n' "$BROKER_URL" >&2
            docker logs "$CONTAINER_NAME" >&2 || true
            return 1
        fi
        sleep 1
    done

    printf 'Broker did not start within 120 seconds.\n' >&2
    docker logs "$CONTAINER_NAME" >&2 || true
    return 1
}

for command in docker uv curl python3; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Required command not found: %s\n' "$command" >&2
        exit 1
    fi
done
if ! docker info >/dev/null 2>&1; then
    printf 'Docker is unavailable. Start the Docker daemon and retry.\n' >&2
    exit 1
fi

check_port_free 8100
check_port_free 8102
check_port_free 8200
if [[ ! -f "$CATALOG_DIR/agents.yaml" || ! -f "$CATALOG_DIR/resources.yaml" || ! -f "$CATALOG_DIR/tools.yaml" ]]; then
    printf 'The local Sentinel catalogue is incomplete at %s.\n' "$CATALOG_DIR" >&2
    exit 1
fi

mkdir -p "$REPO_ROOT/runs"
AUDIT_DIR="$(mktemp -d "$REPO_ROOT/runs/docker-bronze.XXXXXX")"

docker build --platform linux/amd64 -f Dockerfile.broker -t "$IMAGE_NAME" .

uv run sentinel tools --host 0.0.0.0 >"$TOOLS_LOG" 2>&1 &
TOOLS_PID="$!"
wait_for_host_service "http://127.0.0.1:8100/mcp" "tool server" "$TOOLS_PID"
wait_for_host_service "http://127.0.0.1:8102/approve" "step-up approver" "$TOOLS_PID"

if [[ ! -s "$BROKER_TOKEN_FILE" ]]; then
    printf 'The tool server did not create %s.\n' "$BROKER_TOKEN_FILE" >&2
    exit 1
fi
BROKER_TOKEN="$(< "$BROKER_TOKEN_FILE")"
if [[ -z "$BROKER_TOKEN" ]]; then
    printf 'The broker token file is empty: %s.\n' "$BROKER_TOKEN_FILE" >&2
    exit 1
fi
printf 'SENTINEL_BROKER_TOKEN=%s\n' "$BROKER_TOKEN" >"$BROKER_ENV_FILE"
chmod 600 "$BROKER_ENV_FILE"
unset BROKER_TOKEN

docker run --detach --platform linux/amd64 --name "$CONTAINER_NAME" \
    --cpus 4 --memory 8g \
    --publish 127.0.0.1:8200:8200 \
    --add-host=host.docker.internal:host-gateway \
    --env-file "$BROKER_ENV_FILE" \
    --env SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    --env SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    --env SENTINEL_CATALOG_DIR=/catalog \
    --env MYBROKER_AUDIT_PATH=/audit/audit.jsonl \
    --env MYBROKER_AUDIT_KEY_PATH=/keys/audit-ed25519.pem \
    --env MYBROKER_AUDIT_PUBKEY_PATH=/audit/audit.pub \
    --env MYBROKER_AUDIT_ANCHOR_PATH=/audit/audit.jsonl.head \
    --volume "$CATALOG_DIR:/catalog:ro" \
    --volume "$AUDIT_DIR:/audit" \
    --volume "$KEY_DIR:/keys" \
    "$IMAGE_NAME" >/dev/null

wait_for_broker

if uv run sentinel check --broker "$BROKER_URL" --suite bronze >"$CHECK_LOG" 2>&1; then
    CHECK_STATUS=0
else
    CHECK_STATUS="$?"
fi
sed -E '/^BRONZE: (PASS|FAIL)/d' "$CHECK_LOG"
BRONZE_LINE="$(grep -E '^BRONZE: (PASS|FAIL)' "$CHECK_LOG" | tail -n 1 || true)"
if [[ -n "$BRONZE_LINE" ]]; then
    printf '%s\n' "$BRONZE_LINE"
else
    printf 'Bronze check ended without a BRONZE: PASS/FAIL line.\n' >&2
fi

docker stop "$CONTAINER_NAME" >/dev/null
docker rm "$CONTAINER_NAME" >/dev/null
CONTAINER_NAME=""

VERIFY_STATUS=0
if ! uv run mybroker-audit verify "$AUDIT_DIR/audit.jsonl" \
    --pubkey "$AUDIT_DIR/audit.pub" --anchor "$AUDIT_DIR/audit.jsonl.head"; then
    VERIFY_STATUS=1
fi
printf 'Mounted audit files: %s\n' "$AUDIT_DIR"

if (( CHECK_STATUS != 0 )); then
    exit "$CHECK_STATUS"
fi
if [[ -z "$BRONZE_LINE" || "$BRONZE_LINE" != BRONZE:\ PASS* ]]; then
    exit 1
fi
exit "$VERIFY_STATUS"
