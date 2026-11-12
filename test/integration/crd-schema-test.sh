#!/usr/bin/env bash
# test/integration/crd-schema-test.sh
#
# Validates TenantSpec and ClusterSpec CRD schemas against a live k8s cluster.
# Requires: kubectl, a reachable cluster context.
#
# Usage:
#   KUBE_CONTEXT=kind-allodium ./test/integration/crd-schema-test.sh
#
# Exit codes: 0 = all pass, 1 = one or more failures.

set -euo pipefail

CONTEXT="${KUBE_CONTEXT:-kind-allodium}"
NAMESPACE="default"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CRD_DIR="$REPO_ROOT/charts/allodium-agent/crds"

PASS=0
FAIL=0

# ── helpers ────────────────────────────────────────────────────────────────────

kc() { kubectl --context "$CONTEXT" "$@"; }

pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); }

# assert_apply_created: expects `kubectl apply -f -` to succeed (stdin = manifest).
assert_apply_created() {
  local label="$1"; shift
  if kc apply "$@" >/dev/null 2>&1; then
    pass "$label"
  else
    fail "$label"
  fi
}

# assert_apply_rejected: expects `kubectl apply -f -` to fail (stdin = manifest).
assert_apply_rejected() {
  local label="$1"; shift
  local output
  if output=$(kc apply "$@" 2>&1); then
    fail "$label (expected rejection, got: $output)"
  else
    pass "$label"
  fi
}

# assert_patch_rejected: expects `kubectl patch ...` to fail.
assert_patch_rejected() {
  local label="$1"; shift
  local output
  if output=$(kc patch "$@" 2>&1); then
    fail "$label (expected rejection, got: $output)"
  else
    pass "$label"
  fi
}

cleanup() {
  kc delete tspec crd-test-tenant --ignore-not-found=true >/dev/null 2>&1 || true
  kc delete clusterspec crd-test-warehouses        -n "$NAMESPACE" --ignore-not-found=true >/dev/null 2>&1 || true
  kc delete clusterspec crd-test-freeform-profile  -n "$NAMESPACE" --ignore-not-found=true >/dev/null 2>&1 || true
  kc delete clusterspec crd-test-spark-clusters    -n "$NAMESPACE" --ignore-not-found=true >/dev/null 2>&1 || true
}

# ── setup ──────────────────────────────────────────────────────────────────────

echo "==> Installing CRDs from $CRD_DIR"
kc apply -f "$CRD_DIR/tenantspec.yaml"
kc apply -f "$CRD_DIR/clusterspec.yaml"

echo "==> Waiting for CRDs to be established"
kc wait --for=condition=Established \
  crd/tenantspecs.lakehouse.allodium.dev \
  crd/clusterspecs.lakehouse.allodium.dev \
  --timeout=30s

trap cleanup EXIT

echo ""
echo "==> TenantSpec tests"

assert_apply_created "valid TenantSpec with full fields" -f - <<'EOF'
apiVersion: lakehouse.allodium.dev/v1alpha1
kind: TenantSpec
metadata:
  name: crd-test-tenant
spec:
  tenantId: "tenant-crd-test"
  subdomain: "crd-test"
  controlPlaneUrl: "grpc://allodium-workspace.allodium-controlplane.svc.cluster.local:9090"
  identity:
    issuer: "https://keycloak.example.com/realms/crd-test"
    audience: "lakehouse-api"
    jwks:
      keys:
        - kty: "RSA"
          use: "sig"
          kid: "key-1"
          n: "testmodulus"
          e: "AQAB"
  policies:
    maxCpuCores: 16
    maxMemoryGb: 64
    idleTimeoutSeconds: 1800
EOF

assert_apply_rejected "TenantSpec missing required tenantId" -f - <<'EOF'
apiVersion: lakehouse.allodium.dev/v1alpha1
kind: TenantSpec
metadata:
  name: crd-test-missing-tenant-id
spec:
  subdomain: "orphan"
EOF

assert_apply_rejected "TenantSpec missing required subdomain" -f - <<'EOF'
apiVersion: lakehouse.allodium.dev/v1alpha1
kind: TenantSpec
metadata:
  name: crd-test-missing-subdomain
spec:
  tenantId: "orphan"
EOF

echo ""
echo "==> ClusterSpec spec.warehouses[] tests"

# Property names are the CONTRACT's JSON tags (snake_case), which is what the agent
# marshals to the CR. A structural schema prunes anything else, so these must match.
assert_apply_created "valid ClusterSpec with a warehouse" -f - <<'EOF'
apiVersion: lakehouse.allodium.dev/v1alpha1
kind: ClusterSpec
metadata:
  name: crd-test-warehouses
  namespace: default
spec:
  warehouses:
    - id: "00000000-0000-0000-0000-000000000001"
      name: "prod-warehouse"
      profile: sm
      heap_size_gb: 7
      max_query_memory_per_node: "768MB"
      heap_headroom: "512MB"
      worker_mode: static
      worker_profile: md
      worker_heap_size_gb: 4
      worker_min_replicas: 1
      worker_max_replicas: 3
      idle_timeout_mins: 30
EOF

# ak0m regression guard: the CP-resolved coordinator heap MUST survive the write.
# Before the fix the CRD used camelCase heapSizeGb, so the contract's heap_size_gb
# was pruned and the agent read back 0 (falling to a fixed floor). Read it back.
heap=$(kc get clusterspec crd-test-warehouses -n "$NAMESPACE" -o jsonpath='{.spec.warehouses[0].heap_size_gb}' 2>/dev/null || true)
if [ "$heap" = "7" ]; then
  pass "warehouse heap_size_gb survives the structural schema (ak0m)"
else
  fail "warehouse heap_size_gb pruned/lost: expected 7, got '$heap'"
fi

# Profile is a free-form label now (no enum) — an arbitrary operator-defined size
# must be accepted, not rejected.
assert_apply_created "warehouse accepts a free-form size label" -f - <<'EOF'
apiVersion: lakehouse.allodium.dev/v1alpha1
kind: ClusterSpec
metadata:
  name: crd-test-freeform-profile
  namespace: default
spec:
  warehouses:
    - id: "00000000-0000-0000-0000-000000000003"
      name: "xxl-warehouse"
      profile: xxl
      heap_size_gb: 32
EOF

assert_apply_rejected "spec.warehouses[] rejects entry missing required id" -f - <<'EOF'
apiVersion: lakehouse.allodium.dev/v1alpha1
kind: ClusterSpec
metadata:
  name: crd-test-bad-warehouse
  namespace: default
spec:
  warehouses:
    - name: "no-id-warehouse"
      profile: sm
EOF

assert_apply_rejected "spec.warehouses[] rejects invalid worker_mode enum" -f - <<'EOF'
apiVersion: lakehouse.allodium.dev/v1alpha1
kind: ClusterSpec
metadata:
  name: crd-test-bad-worker-mode
  namespace: default
spec:
  warehouses:
    - id: "00000000-0000-0000-0000-000000000002"
      name: "bad-mode"
      heap_size_gb: 2
      worker_mode: auto
EOF

echo ""
echo "==> ClusterSpec spec.sparkClusters[] tests"

assert_apply_created "valid ClusterSpec with a spark cluster" -f - <<'EOF'
apiVersion: lakehouse.allodium.dev/v1alpha1
kind: ClusterSpec
metadata:
  name: crd-test-spark-clusters
  namespace: default
spec:
  sparkClusters:
    - id: "00000000-0000-0000-0000-000000000010"
      name: "ml-cluster"
      executorInstances: 4
      executorMemory: "8g"
      executorCores: 2
      driverVCPUs: 2
      driverMemoryGB: 4
      packages:
        - "org.apache.iceberg:iceberg-spark-runtime-3.5_2.12:1.5.0"
        - "io.delta:delta-spark_2.12:3.1.0"
EOF

# Casing regression guard: driver fields use the contract's JSON tags
# (driverVCPUs / driverMemoryGB). The old CRD used driverVcpus/driverMemoryGb, which
# pruned them.
vcpus=$(kc get clusterspec crd-test-spark-clusters -n "$NAMESPACE" -o jsonpath='{.spec.sparkClusters[0].driverVCPUs}' 2>/dev/null || true)
if [ "$vcpus" = "2" ]; then
  pass "sparkCluster driverVCPUs survives the structural schema (casing)"
else
  fail "sparkCluster driverVCPUs pruned/lost: expected 2, got '$vcpus'"
fi

assert_apply_rejected "spec.sparkClusters[] rejects entry missing required id" -f - <<'EOF'
apiVersion: lakehouse.allodium.dev/v1alpha1
kind: ClusterSpec
metadata:
  name: crd-test-bad-spark
  namespace: default
spec:
  sparkClusters:
    - name: "no-id-cluster"
      executorInstances: 2
EOF

echo ""
echo "==> ClusterSpec status subresource tests"

# Spec patch must not bleed into status (subresource isolation).
kc patch clusterspec crd-test-warehouses -n "$NAMESPACE" \
    --type=merge -p '{"status":{"lastReconcileTime":"2000-01-01T00:00:00Z"}}' >/dev/null 2>&1 || true
bled=$(kc get clusterspec crd-test-warehouses -n "$NAMESPACE" -o jsonpath='{.status.lastReconcileTime}' 2>/dev/null || true)
if [ -z "$bled" ]; then
  pass "spec patch does not bleed into status"
else
  fail "spec patch wrote to status (subresource isolation broken): $bled"
fi

# Status arrays are writable via the /status subresource.
if kc patch clusterspec crd-test-warehouses -n "$NAMESPACE" \
    --subresource=status --type=merge \
    -p '{"status":{"warehouses":[{"id":"00000000-0000-0000-0000-000000000001","name":"prod-warehouse","phase":"running"}],"lastReconcileTime":"2026-06-29T10:00:00Z","agentVersion":"test"}}' >/dev/null 2>&1; then
  phase=$(kc get clusterspec crd-test-warehouses -n "$NAMESPACE" -o jsonpath='{.status.warehouses[0].phase}')
  ver=$(kc get clusterspec crd-test-warehouses -n "$NAMESPACE" -o jsonpath='{.status.agentVersion}')
  if [ "$phase" = "running" ] && [ "$ver" = "test" ]; then
    pass "status subresource patch writes warehouse phase and agentVersion"
  else
    fail "status subresource patch: expected running/test, got $phase/$ver"
  fi
else
  fail "status subresource patch failed"
fi

if kc patch clusterspec crd-test-spark-clusters -n "$NAMESPACE" \
    --subresource=status --type=merge \
    -p '{"status":{"sparkClusters":[{"id":"00000000-0000-0000-0000-000000000010","phase":"running","message":"ready"}]}}' >/dev/null 2>&1; then
  pass "status.sparkClusters[] patch accepted"
else
  fail "status.sparkClusters[] patch rejected"
fi

assert_patch_rejected "status rejects invalid phase enum" \
  clusterspec crd-test-warehouses -n "$NAMESPACE" \
  --subresource=status --type=merge \
  -p '{"status":{"warehouses":[{"id":"00000000-0000-0000-0000-000000000001","phase":"Unknown"}]}}'

echo ""
echo "==> kubectl get column smoke tests"

kc get tspec crd-test-tenant 2>&1 | grep -q "TENANT" \
  && pass "TenantSpec printer columns rendered" \
  || fail "TenantSpec printer columns missing"

kc get clusterspec crd-test-warehouses -n "$NAMESPACE" 2>&1 | grep -q "AGENT" \
  && pass "ClusterSpec printer columns rendered" \
  || fail "ClusterSpec printer columns missing"

# ── summary ────────────────────────────────────────────────────────────────────

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && exit 0 || exit 1
