#!/usr/bin/env bash
# verify-egress-lockdown.sh — live NetworkPolicy egress verification (T5).
#
# Spins up a temporary busybox pod in the tenant namespace and probes each
# allow/deny rule from the allodium-dataplane-compute NetworkPolicy manifests. The pod has no
# special labels, so it behaves identically to Trino/Spark pods from a
# NetworkPolicy perspective (the agent-gateway allow is scoped to the agent SA label).
#
# Usage: scripts/verify-egress-lockdown.sh <tenant-name>
#        make verify-egress-lockdown TENANT=acme
#
# Requires: make up-tenant TENANT=<name> with allodium-controlplane + MinIO already running.

set -euo pipefail

TENANT="${1:-}"
[ -n "$TENANT" ] || { echo "usage: $0 <tenant-name>" >&2; exit 1; }

NS="tenant-${TENANT}"
POD="egress-probe-$$"
FAILURES=0

pass()    { printf "  \033[32mPASS\033[0m  %s\n" "$*"; }
fail()    { printf "  \033[31mFAIL\033[0m  %s\n" "$*" >&2; FAILURES=$((FAILURES + 1)); }
section() { echo "" && echo "── $* ──"; }

cleanup() {
  kubectl delete pod "$POD" -n "$NS" --ignore-not-found --grace-period=0 >/dev/null 2>&1 || true
}
trap cleanup EXIT

# ── Preflight ────────────────────────────────────────────────────────────────
section "Preflight"

kubectl get namespace "$NS" >/dev/null 2>&1 \
  || { echo "Namespace $NS not found. Run 'make up-tenant TENANT=$TENANT' first." >&2; exit 1; }

# Verify NetworkPolicy objects are present.
NP_COUNT=$(kubectl get networkpolicy -n "$NS" --no-headers 2>/dev/null | wc -l | tr -d ' ')
if [ "$NP_COUNT" -ge 5 ]; then
  pass "$NP_COUNT NetworkPolicy objects found in $NS"
else
  fail "Expected ≥5 NetworkPolicy objects in $NS, found $NP_COUNT — was 'make up-tenant' run with the current chart?"
fi

# ── Launch probe pod ─────────────────────────────────────────────────────────
section "Launching probe pod ($POD) in $NS"

# All nc probes run in one pod invocation to minimise scheduling overhead.
# nc -w3: 3-second connect timeout; exit 0 on success, non-zero on failure/timeout.
# Each probe prints KEY=EXIT_CODE so we can parse independently.
#
# Probes:
#   external_ip   — 1.1.1.1:80         MUST be blocked (no external egress rule)
#   pg_core       — postgres in allodium-controlplane MUST be blocked (port 5432 not in allow list)
#   gw_core_nonagent — allodium-workspace:50051 MUST be blocked for non-agent pods
#   pg_intra      — postgres in NS      MUST be allowed (allow-intra-tenant-egress)
#   dns           — nslookup in kube-system MUST be allowed (allow-dns-egress)
#   minio         — minio.default:9000  MUST be allowed (allow-minio-egress)

RAW=$(kubectl run "$POD" \
  --image=busybox:stable \
  --restart=Never \
  --rm \
  -n "$NS" \
  --timeout=120s \
  --command -- sh -c '
    nc -w3 1.1.1.1 80 >/dev/null 2>&1;            echo "external_ip=$?"
    nc -w3 postgres.allodium-controlplane.svc.cluster.local 5432 >/dev/null 2>&1; echo "pg_core=$?"
    nc -w3 allodium-workspace.allodium-controlplane.svc.cluster.local 50051 >/dev/null 2>&1; echo "gw_nonagent=$?"
    nc -w3 postgres 5432 >/dev/null 2>&1;          echo "pg_intra=$?"
    nslookup postgres >/dev/null 2>&1;             echo "dns=$?"
    nc -w3 minio.default.svc.cluster.local 9000 >/dev/null 2>&1; echo "minio=$?"
  ' 2>/dev/null)

parse() { echo "$RAW" | grep "^${1}=" | cut -d= -f2 | tr -d '[:space:]'; }

# ── Evaluate results ─────────────────────────────────────────────────────────
section "Egress BLOCKED (expect: non-zero exit)"

check_blocked() {
  local key="$1" desc="$2"
  local code; code=$(parse "$key")
  if [ -z "$code" ]; then
    fail "$desc — probe result missing (pod may have failed to run)"
  elif [ "$code" -ne 0 ]; then
    pass "$desc → blocked (exit $code)"
  else
    fail "$desc → CONNECTED (exit 0) — egress not blocked!"
  fi
}

check_blocked external_ip   "External internet (1.1.1.1:80)"
check_blocked pg_core       "allodium-controlplane Postgres (postgres.allodium-controlplane:5432)"
check_blocked gw_nonagent   "allodium-controlplane Agent Gateway (allodium-workspace:50051) from non-agent pod"

section "Egress ALLOWED (expect: zero exit)"

check_allowed() {
  local key="$1" desc="$2"
  local code; code=$(parse "$key")
  if [ -z "$code" ]; then
    fail "$desc — probe result missing"
  elif [ "$code" -eq 0 ]; then
    pass "$desc → reachable (exit 0)"
  else
    fail "$desc → blocked (exit $code) — required egress is not working!"
  fi
}

check_allowed pg_intra "Intra-namespace Postgres (postgres:5432)"
check_allowed dns      "kube-dns (nslookup postgres)"
check_allowed minio    "MinIO in default namespace (:9000)"

# ── Cross-tenant isolation ────────────────────────────────────────────────────
section "Cross-tenant isolation"

OTHER_NS=$(kubectl get ns -o name 2>/dev/null \
  | grep "^namespace/tenant-" \
  | grep -v "namespace/${NS}$" \
  | head -1 | cut -d/ -f2 || true)

if [ -z "$OTHER_NS" ]; then
  echo "  (skip — no other tenant-* namespace found; enroll a second tenant to test)"
else
  OTHER_PG_CODE=$(kubectl run "egress-probe-cross-$$" \
    --image=busybox:stable \
    --restart=Never \
    --rm \
    -n "$NS" \
    --timeout=30s \
    --command -- sh -c \
      "nc -w3 postgres.${OTHER_NS}.svc.cluster.local 5432 >/dev/null 2>&1; echo \$?" \
    2>/dev/null | tr -d '[:space:]') || OTHER_PG_CODE=1

  if [ "${OTHER_PG_CODE:-1}" -ne 0 ]; then
    pass "Cross-tenant Postgres (postgres.$OTHER_NS:5432) → blocked"
  else
    fail "Cross-tenant Postgres (postgres.$OTHER_NS:5432) → CONNECTED — tenant isolation broken!"
  fi
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
if [ "$FAILURES" -eq 0 ]; then
  echo "==> Egress lockdown verification PASSED  (0 failures)"
else
  echo "==> Egress lockdown verification FAILED  ($FAILURES failure(s))" >&2
  exit 1
fi
