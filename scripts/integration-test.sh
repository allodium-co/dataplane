#!/usr/bin/env bash
# scripts/integration-test.sh — Tier-1 integration test for the data plane.
#
# Brings up the full query stack in containers (test/integration/compose.yaml):
#   MinIO → Polaris (Iceberg REST) → Trino
# then runs the environment-agnostic gates:
#   scripts/seed-data.sh  (load TPC-H as Iceberg tables via Polaris)
# and tears the stack down.
#
# Object storage is bring-your-own. By default an ephemeral MinIO is started.
# To validate against an existing S3-compatible store instead, set:
#   EXTERNAL_S3=1
#   S3_ENDPOINT=https://...           (host-reachable endpoint, used by seed)
#   S3_ENDPOINT_INTERNAL=https://...  (container-reachable endpoint, if different)
#   S3_ACCESS_KEY=... S3_SECRET_KEY=... S3_BUCKET=... S3_REGION=...
#
# Flags (env):
#   KEEP_UP=1     leave the stack running after the test (skip teardown)
#   NO_SEED=1     skip seeding (validate against whatever is already loaded)
#   COMPOSE=...   override the compose command (default: auto-detect podman/docker)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
COMPOSE_DIR="${REPO_ROOT}/test/integration"
COMPOSE_FILE="${COMPOSE_DIR}/compose.yaml"

# ── pick free host ports (so this can run alongside a dev stack) ─────────────
# Each can be pinned via env; otherwise we probe upward from the default until
# a free port is found. This keeps the test isolated — no need to tear down a
# running dev MinIO/UC/Trino first.
port_free() { ! lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
pick_port() {
  local p="$1"
  while ! port_free "$p"; do p=$((p + 1)); done
  echo "$p"
}
export MINIO_HOST_PORT="${MINIO_HOST_PORT:-$(pick_port 19000)}"
export MINIO_CONSOLE_PORT="${MINIO_CONSOLE_PORT:-$(pick_port 19001)}"
export ICEBERG_HOST_PORT="${ICEBERG_HOST_PORT:-$(pick_port 18890)}"
export POLARIS_HOST_PORT="${POLARIS_HOST_PORT:-$(pick_port 18181)}"
export TRINO_HOST_PORT="${TRINO_HOST_PORT:-$(pick_port 18889)}"

# ── object-store config (MinIO defaults; override for BYO S3) ────────────────
export S3_ACCESS_KEY="${S3_ACCESS_KEY:-minioadmin}"
export S3_SECRET_KEY="${S3_SECRET_KEY:-minioadmin}"
export S3_BUCKET="${S3_BUCKET:-lakehouse}"
export S3_REGION="${S3_REGION:-us-east-1}"
# Endpoint reachable from the host (used by seed-data.py over the published port).
export S3_ENDPOINT="${S3_ENDPOINT:-http://localhost:${MINIO_HOST_PORT}}"
# Endpoint reachable from inside the compose network (used by the services).
export S3_ENDPOINT_INTERNAL="${S3_ENDPOINT_INTERNAL:-http://minio:9000}"

EXTERNAL_S3="${EXTERNAL_S3:-0}"

# Host-published service URLs consumed by seed-data.sh.
export POLARIS_URL="${POLARIS_URL:-http://localhost:${POLARIS_HOST_PORT}}"
export TRINO_URL="${TRINO_URL:-http://localhost:${TRINO_HOST_PORT}}"
export ICEBERG_REST_URL="${ICEBERG_REST_URL:-${POLARIS_URL}/api/catalog}"

# ── compose command detection ────────────────────────────────────────────────
if [[ -n "${COMPOSE:-}" ]]; then
  read -r -a COMPOSE_CMD <<< "${COMPOSE}"
elif command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1; then
  COMPOSE_CMD=(podman compose)
elif command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  COMPOSE_CMD=(docker compose)
elif command -v podman-compose >/dev/null 2>&1; then
  COMPOSE_CMD=(podman-compose)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE_CMD=(docker-compose)
else
  echo "ERROR: no compose runtime found (need podman or docker)." >&2
  exit 1
fi

compose() { "${COMPOSE_CMD[@]}" -f "${COMPOSE_FILE}" "$@"; }

# Bring only the services we need up; skip minio for external S3.
SERVICES=(polaris trino)
if [[ "${EXTERNAL_S3}" != "1" ]]; then
  SERVICES=(minio createbuckets "${SERVICES[@]}")
fi

teardown() {
  if [[ "${KEEP_UP:-0}" == "1" ]]; then
    echo ""
    echo "==> KEEP_UP=1 — leaving stack running. Tear down with:"
    echo "    ${COMPOSE_CMD[*]} -f ${COMPOSE_FILE} down -v"
    return
  fi
  echo ""
  echo "==> Tearing down stack..."
  compose down -v >/dev/null 2>&1 || true
}
trap teardown EXIT

# ── wait helper ──────────────────────────────────────────────────────────────
wait_for() {
  local name="$1" url="$2" deadline=$(( $(date +%s) + ${3:-180} ))
  printf "    waiting for %s" "${name}"
  until curl -sf -o /dev/null "${url}"; do
    if (( $(date +%s) > deadline )); then
      printf " TIMEOUT\n"
      echo "ERROR: ${name} did not become ready at ${url}" >&2
      compose logs --tail 50 || true
      exit 1
    fi
    printf "."
    sleep 3
  done
  printf " ready\n"
}

# ── run ──────────────────────────────────────────────────────────────────────
echo "==> Using: ${COMPOSE_CMD[*]}"
echo "==> Object store: ${S3_ENDPOINT} (internal ${S3_ENDPOINT_INTERNAL}), bucket ${S3_BUCKET}"
echo "==> Host ports: Polaris ${POLARIS_HOST_PORT}, Trino ${TRINO_HOST_PORT}, MinIO ${MINIO_HOST_PORT}/${MINIO_CONSOLE_PORT}"
echo ""
echo "==> Starting stack: ${SERVICES[*]}"
compose up -d "${SERVICES[@]}"

echo ""
echo "==> Waiting for services to become healthy"
wait_for "Polaris" "${POLARIS_URL}/healthcheck"              120
# Trino reports {"starting":false} once the coordinator is ready to serve.
wait_for "Trino"        "${TRINO_URL}/v1/info"                  240
echo "    waiting for Trino to finish starting"
trino_deadline=$(( $(date +%s) + 180 ))
until curl -sf "${TRINO_URL}/v1/info" | grep -q '"starting":false'; do
  if (( $(date +%s) > trino_deadline )); then
    echo "ERROR: Trino coordinator never finished starting" >&2
    compose logs --tail 50 trino || true
    exit 1
  fi
  sleep 3
done
echo "    Trino ready to serve"

if [[ "${NO_SEED:-0}" != "1" ]]; then
  echo ""
  echo "==> Seeding data"
  TRINO_URL="${TRINO_URL}" POLARIS_URL="${POLARIS_URL}" ICEBERG_REST_URL="${ICEBERG_REST_URL}" \
    bash "${SCRIPT_DIR}/seed-data.sh"
fi

echo ""
echo "==> INTEGRATION TEST PASSED (seed complete, Trino is ready)"
exit 0
