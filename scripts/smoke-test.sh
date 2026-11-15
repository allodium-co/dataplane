#!/usr/bin/env bash
# smoke-test.sh — enrollment flow end-to-end test.
#
# Verifies: enroll-tenant → up-tenant → agent connects → agent_connections row
#           → down-tenant cleans up → allodium-controlplane survives.
#
# Requires: make cluster && make up must already be running.
# Usage:    make smoke-test
#           SMOKE_TIMEOUT=90 make smoke-test   (extend poll window)

set -euo pipefail

TIMEOUT=${SMOKE_TIMEOUT:-60}
TENANT_NAME="smoke-$$"
STORAGE_NS="tenant-${TENANT_NAME}-storage"
COMPUTE_NS="tenant-${TENANT_NAME}-compute"
DB_DSN="postgres://pgadmin:pgadmin@localhost:5433/lakehouse_db?sslmode=disable"

pass() { echo "  PASS: $*"; }
fail() { echo "" && echo "  FAIL: $*" >&2 && exit 1; }
step() { echo "" && echo "==> $*"; }

# Port-forward PID for postgres polling — cleaned up in trap.
POLL_PF_PID=""

cleanup() {
  [ -n "$POLL_PF_PID" ] && kill "$POLL_PF_PID" 2>/dev/null || true
  if kubectl get namespace "$COMPUTE_NS" "$STORAGE_NS" --ignore-not-found -o name 2>/dev/null | grep -q .; then
    echo "  cleanup: removing tenant ${TENANT_NAME}..."
    make -s down-tenant TENANT="$TENANT_NAME" 2>/dev/null || true
  fi
}
trap cleanup EXIT

# ── Step 1: verify control plane ────────────────────────────────────────────
step "Verifying control plane..."
kubectl get namespace allodium-controlplane >/dev/null 2>&1 \
  || fail "allodium-controlplane namespace not found. Run 'make cluster && make up' first."
kubectl rollout status deployment/allodium-workspace -n allodium-controlplane --timeout=30s >/dev/null \
  || fail "allodium-workspace not ready."
pass "Control plane is up."

# ── Step 2: enroll tenant ────────────────────────────────────────────────────
step "Enrolling tenant: $TENANT_NAME"
eval "$(make -s enroll-tenant TENANT="$TENANT_NAME")"

[ -n "${TENANT_ID:-}"        ] || fail "TENANT_ID not exported by enroll-tenant."
[ -n "${ENROLLMENT_TOKEN:-}" ] || fail "ENROLLMENT_TOKEN not exported by enroll-tenant."
pass "Tenant enrolled.  TENANT_ID=$TENANT_ID"

# ── Step 3: deploy data plane ────────────────────────────────────────────────
step "Deploying data plane (make up-tenant TENANT=$TENANT_NAME)..."
make up-tenant TENANT="$TENANT_NAME"   # TENANT_ID + ENROLLMENT_TOKEN inherited from env
pass "Data plane deployed."

# ── Step 4: poll agent_connections table ─────────────────────────────────────
step "Waiting up to ${TIMEOUT}s for agent to connect..."

# Use port 5433 to avoid conflicting with any previous port-forward on 5432.
kubectl port-forward svc/postgres 5433:5432 -n allodium-controlplane >/dev/null 2>&1 &
POLL_PF_PID=$!
sleep 2  # give kubectl time to establish the tunnel

CONNECTED=false
for _ in $(seq 1 "$TIMEOUT"); do
  ROW=$(psql "$DB_DSN" --quiet --no-psqlrc -t -c \
        "SELECT tenant_id FROM agent_connections WHERE tenant_id = '${TENANT_ID}' LIMIT 1;" \
        2>/dev/null | tr -d '[:space:]') || true
  if [ "$ROW" = "$TENANT_ID" ]; then
    CONNECTED=true
    break
  fi
  printf "."
  sleep 1
done
echo ""

kill "$POLL_PF_PID" 2>/dev/null || true
POLL_PF_PID=""

$CONNECTED || fail "Agent did not connect within ${TIMEOUT}s. Check 'kubectl logs -l app.kubernetes.io/name=agent -n ${COMPUTE_NS}' and 'kubectl logs -l app.kubernetes.io/name=allodium-workspace -n allodium-controlplane'."
pass "Agent connected (agent_connections row confirmed for TENANT_ID=$TENANT_ID)."

# ── Step 5: tear down tenant ─────────────────────────────────────────────────
step "Tearing down tenant $TENANT_NAME..."
make -s down-tenant TENANT="$TENANT_NAME"

# Wait for the namespaces to disappear (namespace deletion finishes asynchronously).
for ns in "$COMPUTE_NS" "$STORAGE_NS"; do
  for _ in $(seq 1 30); do
    kubectl get namespace "$ns" >/dev/null 2>&1 || break
    sleep 1
  done
  kubectl get namespace "$ns" >/dev/null 2>&1 \
    && fail "Namespace $ns still present after down-tenant." || true
done
pass "Namespaces $COMPUTE_NS and $STORAGE_NS are gone."

# ── Step 6: assert allodium-controlplane survived ──────────────────────────────────────────
step "Asserting allodium-controlplane survived teardown..."
kubectl get namespace allodium-controlplane >/dev/null 2>&1 \
  || fail "allodium-controlplane namespace disappeared after down-tenant!"
kubectl rollout status deployment/allodium-workspace -n allodium-controlplane --timeout=30s >/dev/null \
  || fail "allodium-workspace not running after tenant teardown."
pass "Control plane is intact."

echo ""
echo "==> Smoke test PASSED."
