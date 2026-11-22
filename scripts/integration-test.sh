#!/usr/bin/env bash
# scripts/integration-test.sh — Tier-1 integration test for the data plane.
#
# Brings up the full query stack in containers (test/integration/compose.yaml):
#   object store → Polaris (Iceberg REST) → Trino
# then runs the environment-agnostic gates:
#   bootstrap_catalog     (create the 'lakehouse' catalog and its grants)
#   scripts/seed-data.sh  (load TPC-H as Iceberg tables via Polaris)
#   a Trino query of lakehouse.tpch.nation (Trino → Polaris → object store)
# and tears the stack down.
#
# Polaris runs the image of the polaris chart's appVersion, so this tests the
# version the chart ships. Its root credential is random per run.
#
# By default the object store is an ephemeral RustFS with random credentials.
# To test against an existing S3-compatible store with an existing bucket:
#   set -a; . ~/.config/allodium/s3/<tenant>.env; set +a
#   EXTERNAL_S3=1 scripts/integration-test.sh
# S3_ENDPOINT must be reachable from the host and the containers; set
# S3_ENDPOINT_INTERNAL when the containers need a different URL.
#
# Flags (env):
#   KEEP_UP=1     leave the stack running after the test (skip teardown)
#   NO_SEED=1     skip seeding and the Trino read: check only that the stack
#                 comes up and the catalog bootstraps (Polaris is in-memory,
#                 so there is never anything already loaded to read)
#   COMPOSE=...   override the compose command (default: auto-detect podman/docker)
#   POLARIS_IMAGE, TRINO_IMAGE, RUSTFS_IMAGE
#                 override an image (POLARIS_IMAGE default: from the chart)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
COMPOSE_DIR="${REPO_ROOT}/test/integration"
COMPOSE_FILE="${COMPOSE_DIR}/compose.yaml"

# ── pick free host ports (so this can run alongside a dev stack) ─────────────
# Each can be pinned via env; otherwise we probe upward from the default until
# a free port is found. This keeps the test isolated — no need to tear down a
# running dev stack first.
port_free() { ! lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
# pick_port START [TAKEN...]: the first free port from START that is not one
# of TAKEN, the ports already picked for the other services (the defaults are
# adjacent, so probing alone could hand two services the same port).
pick_port() {
  local p="$1"
  shift
  while ! port_free "$p" || [[ " $* " == *" ${p} "* ]]; do p=$((p + 1)); done
  echo "$p"
}
export RUSTFS_HOST_PORT="${RUSTFS_HOST_PORT:-$(pick_port 19000)}"
export POLARIS_HOST_PORT="${POLARIS_HOST_PORT:-$(pick_port 18181 "${RUSTFS_HOST_PORT}")}"
export POLARIS_MGMT_HOST_PORT="${POLARIS_MGMT_HOST_PORT:-$(pick_port 18182 \
  "${RUSTFS_HOST_PORT}" "${POLARIS_HOST_PORT}")}"
export TRINO_HOST_PORT="${TRINO_HOST_PORT:-$(pick_port 18889 \
  "${RUSTFS_HOST_PORT}" "${POLARIS_HOST_PORT}" "${POLARIS_MGMT_HOST_PORT}")}"

# ── Polaris image and root credential ────────────────────────────────────────
# The image follows the chart's appVersion; there is no second pin to drift.
POLARIS_CHART="${REPO_ROOT}/charts/polaris/Chart.yaml"
if [[ -z "${POLARIS_IMAGE:-}" ]]; then
  polaris_version="$(sed -n -E 's/^appVersion:[[:space:]]*"?([^"[:space:]]+)"?[[:space:]]*$/\1/p' \
    "${POLARIS_CHART}")"
  if [[ ! "${polaris_version}" =~ ^[0-9A-Za-z][0-9A-Za-z._-]*$ ]]; then
    echo "ERROR: could not read appVersion from ${POLARIS_CHART} (got '${polaris_version}')." >&2
    echo "  Fix the chart, or set POLARIS_IMAGE explicitly." >&2
    exit 1
  fi
  POLARIS_IMAGE="docker.io/apache/polaris:${polaris_version}"
fi
export POLARIS_IMAGE
# Polaris is in-memory and lives for one run, so its root secret does too.
# compose.yaml bootstraps root with it; Trino and seed-data.py authenticate
# with POLARIS_CREDENTIAL.
POLARIS_ROOT_SECRET="$(openssl rand -hex 20)"
export POLARIS_ROOT_SECRET
export POLARIS_CREDENTIAL="root:${POLARIS_ROOT_SECRET}"

# ── object-store config ──────────────────────────────────────────────────────
EXTERNAL_S3="${EXTERNAL_S3:-0}"
if [[ "${EXTERNAL_S3}" == "1" ]]; then
  for var in S3_ENDPOINT S3_REGION S3_BUCKET S3_ACCESS_KEY_ID S3_SECRET_ACCESS_KEY; do
    if [[ -z "${!var:-}" ]]; then
      echo "ERROR: EXTERNAL_S3=1 needs ${var}. Load the object store settings first:" >&2
      echo "  set -a; . ~/.config/allodium/s3/<tenant>.env; set +a" >&2
      exit 1
    fi
  done
  export S3_ENDPOINT_INTERNAL="${S3_ENDPOINT_INTERNAL:-${S3_ENDPOINT}}"
else
  # Ephemeral RustFS: ignore any S3_* already in the environment.
  S3_ACCESS_KEY_ID="it-$(openssl rand -hex 8)"
  S3_SECRET_ACCESS_KEY="$(openssl rand -hex 20)"
  export S3_ACCESS_KEY_ID S3_SECRET_ACCESS_KEY
  export S3_BUCKET="lakehouse"
  export S3_REGION="us-east-1"
  # Reachable from the host (seed-data.py, over the published port).
  export S3_ENDPOINT="http://localhost:${RUSTFS_HOST_PORT}"
  # Reachable from inside the compose network (the services).
  export S3_ENDPOINT_INTERNAL="http://rustfs:9000"
fi

# Host-published service URLs consumed by seed-data.sh.
export POLARIS_URL="${POLARIS_URL:-http://localhost:${POLARIS_HOST_PORT}}"
POLARIS_MGMT_URL="http://localhost:${POLARIS_MGMT_HOST_PORT}"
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

# Bring only the services we need up; skip RustFS for an external store.
SERVICES=(polaris trino)
UP_FLAGS=(-d)
if [[ "${EXTERNAL_S3}" == "1" ]]; then
  UP_FLAGS+=(--no-deps)
else
  SERVICES=(rustfs createbucket "${SERVICES[@]}")
fi

teardown() {
  if [[ "${KEEP_UP:-0}" == "1" ]]; then
    echo ""
    echo "==> KEEP_UP=1 — leaving stack running. Tear down with:"
    # compose.yaml requires these on every subcommand; down never uses them,
    # so placeholders keep the real secret out of the terminal.
    echo "    POLARIS_IMAGE=${POLARIS_IMAGE} POLARIS_ROOT_SECRET=unused POLARIS_CREDENTIAL=unused \\"
    echo "      ${COMPOSE_CMD[*]} -f ${COMPOSE_FILE} down -v"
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

# ── Polaris catalog bootstrap ────────────────────────────────────────────────
# The chart's bootstrap job does this in a cluster; here it runs from the host
# against the published port. The token and root secret travel on curl's
# stdin, never on its command line or in the output.
POLARIS_TOKEN=""

# polaris_api METHOD PATH BODY [OK_STATUS...]: calls the management API with
# the root token. Any 2xx or listed status sets API_STATUS and API_BODY; any
# other answer prints the request, status and body, and exits.
polaris_api() {
  local method="$1" path="$2" body="$3" out status
  shift 3
  local args=(-sS --connect-timeout 5 --max-time 30 -w '\n%{http_code}' -X "${method}"
    -H @- -H 'Content-Type: application/json')
  [[ -n "${body}" ]] && args+=(--data-binary "${body}")
  if ! out="$(printf 'Authorization: Bearer %s\n' "${POLARIS_TOKEN}" \
      | curl "${args[@]}" "${POLARIS_URL}${path}")"; then
    echo "ERROR: ${method} ${path}: request failed" >&2
    exit 1
  fi
  status="${out##*$'\n'}"
  API_BODY="${out%$'\n'*}"
  API_STATUS="${status}"
  if [[ "${status}" == 2?? || " $* " == *" ${status} "* ]]; then
    return 0
  fi
  echo "ERROR: ${method} ${path}: HTTP ${status}" >&2
  echo "${API_BODY}" >&2
  exit 1
}

# JSON bodies are built by json.dumps from the environment, so no value is
# spliced into JSON by hand.
catalog_json() {
  python3 -c '
import json, os
bucket = os.environ["S3_BUCKET"]
print(json.dumps({"catalog": {
    "name": "lakehouse",
    "type": "INTERNAL",
    "properties": {"default-base-location": f"s3://{bucket}"},
    "storageConfigInfo": {
        "storageType": "S3",
        "allowedLocations": [f"s3://{bucket}/*"],
        "endpoint": os.environ["S3_ENDPOINT"],
        "endpointInternal": os.environ["S3_ENDPOINT_INTERNAL"],
        "pathStyleAccess": True,
        "region": os.environ["S3_REGION"],
        # The seed and Trino use static keys and a generic store (RustFS
        # included) has no STS, so Polaris vends no credentials: the same
        # as the chart in catalog-only mode.
        "stsUnavailable": True,
    },
}}))'
}

bootstrap_catalog() {
  local out status
  echo ""
  echo "==> Bootstrapping Polaris catalog 'lakehouse'"
  if ! out="$(printf '%s' "${POLARIS_ROOT_SECRET}" | curl -sS --connect-timeout 5 --max-time 30 \
      -w '\n%{http_code}' -X POST "${POLARIS_URL}/api/catalog/v1/oauth/tokens" \
      --data-urlencode "grant_type=client_credentials" \
      --data-urlencode "client_id=root" \
      --data-urlencode "client_secret@-" \
      --data-urlencode "scope=PRINCIPAL_ROLE:ALL")"; then
    echo "ERROR: POST /api/catalog/v1/oauth/tokens: request failed" >&2
    exit 1
  fi
  status="${out##*$'\n'}"
  if [[ "${status}" != 200 ]]; then
    echo "ERROR: POST /api/catalog/v1/oauth/tokens: HTTP ${status}" >&2
    echo "${out%$'\n'*}" >&2
    exit 1
  fi
  POLARIS_TOKEN="$(printf '%s' "${out%$'\n'*}" \
    | python3 -c 'import json, sys; print(json.load(sys.stdin)["access_token"])')"
  echo "    root token issued"

  polaris_api POST /api/management/v1/catalogs "$(catalog_json)" 409
  if [[ "${API_STATUS}" == 409 ]]; then
    echo "    catalog already exists"
  else
    echo "    catalog created"
  fi

  # Polaris gives the creator's service_admin role catalog_admin on a new
  # catalog, but catalog_admin starts with manage-access and manage-metadata
  # only; writing tables needs CATALOG_MANAGE_CONTENT. A repeated grant is a
  # no-op.
  polaris_api PUT /api/management/v1/catalogs/lakehouse/catalog-roles/catalog_admin/grants \
    '{"grant":{"type":"catalog","privilege":"CATALOG_MANAGE_CONTENT"}}'
  echo "    CATALOG_MANAGE_CONTENT granted to catalog_admin"
}

# ── end-to-end check ─────────────────────────────────────────────────────────
# Queries a seeded table through Trino, which proves the whole chain: Trino
# authenticates to Polaris, Polaris resolves the table, and Trino reads its
# data files from the object store. seed-data.sh skips (exit 0) without
# pyiceberg, so this check is what keeps a skipped seed from passing.
verify_query() {
  local out err
  echo ""
  echo "==> Querying lakehouse.tpch.nation through Trino"
  err="$(mktemp)"
  out="$(compose exec -T trino trino --output-format TSV \
    --execute "SELECT count(*) FROM lakehouse.tpch.nation" 2>"${err}")" || true
  out="$(printf '%s' "${out}" | tr -d '\r')"
  if [[ "${out}" != "25" ]]; then
    echo "ERROR: expected 25 rows in lakehouse.tpch.nation, got:" >&2
    printf '%s\n' "${out}" >&2
    cat "${err}" >&2
    rm -f "${err}"
    echo "--- trino logs ---" >&2
    compose logs --tail 50 trino >&2 || true
    echo "--- polaris logs ---" >&2
    compose logs --tail 50 polaris >&2 || true
    exit 1
  fi
  rm -f "${err}"
  echo "    25 rows"
}

# ── run ──────────────────────────────────────────────────────────────────────
echo "==> Using: ${COMPOSE_CMD[*]}"
echo "==> Polaris image: ${POLARIS_IMAGE}"
echo "==> Object store: ${S3_ENDPOINT} (internal ${S3_ENDPOINT_INTERNAL}), bucket ${S3_BUCKET}"
echo "==> Host ports: Polaris ${POLARIS_HOST_PORT} (mgmt ${POLARIS_MGMT_HOST_PORT}), Trino ${TRINO_HOST_PORT}, RustFS ${RUSTFS_HOST_PORT}"
echo ""
echo "==> Starting stack: ${SERVICES[*]}"
compose up "${UP_FLAGS[@]}" "${SERVICES[@]}"

echo ""
echo "==> Waiting for services to become healthy"
wait_for "Polaris" "${POLARIS_MGMT_URL}/q/health"           120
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

bootstrap_catalog

if [[ "${NO_SEED:-0}" != "1" ]]; then
  echo ""
  echo "==> Seeding data"
  TRINO_URL="${TRINO_URL}" POLARIS_URL="${POLARIS_URL}" ICEBERG_REST_URL="${ICEBERG_REST_URL}" \
    bash "${SCRIPT_DIR}/seed-data.sh"
  verify_query
  result="Trino read lakehouse.tpch.nation through Polaris from ${S3_ENDPOINT_INTERNAL}"
else
  result="NO_SEED=1, no data read"
fi

echo ""
echo "==> INTEGRATION TEST PASSED (Polaris ${POLARIS_IMAGE##*:} catalog bootstrapped; ${result})"
exit 0
