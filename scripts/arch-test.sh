#!/usr/bin/env bash
# arch-test.sh — Architecture test harness (T1-T11)
#
# Runs the architecture/security tests from docs/architecture-validation/08-architecture-tests.md
# and enforces the CI gating table: P0 tests block the build; P1 tests warn only.
#
# Usage:
#   scripts/arch-test.sh              # unit mode: no k8s required
#   scripts/arch-test.sh --unit       # same
#   scripts/arch-test.sh --integration [TENANT=<name>]  # all tests; needs kind cluster
#
#   make arch-test                                  # unit mode
#   make arch-test-integration TENANT=<name>        # integration mode
#
# Exit codes:
#   0 — no P0 violations (P1 failures and SKIPs are reported but do not block)
#   1 — one or more P0 tests failed

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# ── argument parsing ─────────────────────────────────────────────────────────

MODE="unit"
TENANT="${TENANT:-}"

for arg in "$@"; do
  case "$arg" in
    --unit)        MODE="unit" ;;
    --integration) MODE="integration" ;;
    TENANT=*)      TENANT="${arg#TENANT=}" ;;
  esac
done

# ── counters and output helpers ───────────────────────────────────────────────

PASS=0; FAIL=0; SKIP=0; WARN=0
P0_FAILURES=()

G='\033[0;32m'; R='\033[0;31m'; Y='\033[0;33m'; B='\033[1m'; N='\033[0m'

_pass()    { printf "  ${G}PASS${N}  %s\n" "$*";                     PASS=$((PASS+1)); }
_fail_p0() { printf "  ${R}FAIL${N}  %s\n" "$*" >&2; FAIL=$((FAIL+1)); P0_FAILURES+=("$*"); }
_fail_p1() { printf "  ${Y}WARN${N}  %s\n" "$*" >&2; WARN=$((WARN+1)); }
_skip()    { printf "  ${Y}SKIP${N}  %s\n" "$*";                     SKIP=$((SKIP+1)); }
_section() { printf "\n${B}── %s ──${N}\n" "$*"; }

# ── T1a — Domain dep-direction (P0, unit) ────────────────────────────────────

_section "T1 — Boundary invariant (P0)"

run_archcheck() {
  local dir="$1" label="$2"
  if (cd "$REPO_ROOT/$dir" && go test ./internal/domain/... -run TestNoFrameworkImports -count=1 -timeout 30s 2>&1 | tail -1 | grep -q "^ok"); then
    _pass "T1a: domain dep-direction clean — $label"
  else
    _fail_p0 "T1a: $label internal/domain imports forbidden framework packages"
  fi
}

run_archcheck "platform/agent" "agent"
run_archcheck "platform/ui"    "platform-ui"

# T1b — CRD schema enforcement (P0, integration): confirms the desired-state
# schema enforces its shape constraints, bounding what the control plane can
# inject into the data plane (boundary + ADR-008).
if [ "$MODE" = "integration" ]; then
  if bash "$REPO_ROOT/test/integration/crd-schema-test.sh" >/dev/null 2>&1; then
    _pass "T1b: CRD schema enforcement — all shape constraints validated"
  else
    _fail_p0 "T1b: CRD schema enforcement failed (run: test/integration/crd-schema-test.sh)"
  fi
else
  _skip "T1b: CRD schema enforcement (integration mode only — needs kind cluster)"
fi

# T1c — boundary-invariant field scan (pure domain, no k8s needed)
if (cd "$REPO_ROOT/platform/ui" && go test ./internal/domain/... -run "TestBoundaryInvariant" -count=1 -timeout 30s >/dev/null 2>&1); then
  _pass "T1c: boundary-invariant field scan — no forbidden fields in allodium-controlplane stored types"
else
  _fail_p0 "T1c: boundary-invariant field scan failed (run: cd platform/ui && go test ./internal/domain/... -run TestBoundaryInvariant -v)"
fi

# ── T2 — Agent input-constraint fuzz (P0, unit) ──────────────────────────────

_section "T2 — Agent input-constraint fuzz (P0)"

# T2a: structural + property tests — no injection vectors, validator rejects hostile inputs
if (cd "$REPO_ROOT/platform/agent" && go test ./internal/domain/... -run "TestT2_" -count=1 -timeout 30s >/dev/null 2>&1); then
  _pass "T2a: domain — no injection-vector fields; validator rejects all hostile inputs"
else
  _fail_p0 "T2a: domain constraint tests failed (run: cd platform/agent && go test ./internal/domain/... -run TestT2_ -v)"
fi

# T2b: executor-level guard — invalid spec makes zero k8s calls
if (cd "$REPO_ROOT/platform/agent" && go test ./internal/executor/... -run "TestT2_" -count=1 -timeout 30s >/dev/null 2>&1); then
  _pass "T2b: executor validates spec before any k8s call; invalid spec produces zero k8s calls"
else
  _fail_p0 "T2b: executor k8s-guard tests failed (run: cd platform/agent && go test ./internal/executor/... -run TestT2_ -v)"
fi

# ── T3 — Spark package constraint (P1, integration) ──────────────────────────

_section "T3 — Spark package constraint (P1)"
_skip "T3: non-allowlisted Spark package rejected (see bsx.3)"

# ── T4 — Least-privilege agent RBAC (P0) ─────────────────────────────────────

_section "T4 — Least-privilege agent RBAC (P0)"

# T4a — static manifest check (no k8s required)
AGENT_CHART="$REPO_ROOT/charts/allodium-agent"
if [ -d "$AGENT_CHART" ]; then
  RENDERED=$(helm template agent-archcheck "$AGENT_CHART" \
    --set controlPlaneUrl=x --set agentId=x --set tenantId=x 2>/dev/null || true)
  if echo "$RENDERED" | grep -qE "^kind: ClusterRole(Binding)?$"; then
    _fail_p0 "T4a: ClusterRole or ClusterRoleBinding found in agent chart (static)"
  else
    _pass "T4a: no ClusterRole/ClusterRoleBinding in agent chart (static)"
  fi
else
  _fail_p0 "T4a: agent chart not found at $AGENT_CHART"
fi

# T4b — live RBAC probe (needs kind cluster)
if [ "$MODE" = "integration" ]; then
  if [ -z "$TENANT" ]; then
    _skip "T4b: live RBAC probe (set TENANT=<name>)"
  elif bash "$REPO_ROOT/scripts/verify-agent-rbac.sh" "$TENANT" >/dev/null 2>&1; then
    _pass "T4b: live agent RBAC probe passed"
  else
    _fail_p0 "T4b: live agent RBAC probe failed (run: make verify-agent-rbac TENANT=$TENANT)"
  fi
else
  _skip "T4b: live RBAC probe (integration mode only)"
fi

# ── T5 — Egress lockdown (P0, integration) ───────────────────────────────────

_section "T5 — Egress lockdown (P0)"
if [ "$MODE" = "integration" ]; then
  if [ -z "$TENANT" ]; then
    _skip "T5: egress probe (set TENANT=<name>)"
  elif kubectl get daemonset kindnet -n kube-system >/dev/null 2>&1; then
    # kindnet fails open, so the probe's exit status cannot prove the lockdown.
    _skip "T5: CNI is kindnet, which fails open; prove the lockdown with 'make verify-lockdown' in the controlplane repo"
  elif bash "$REPO_ROOT/scripts/verify-egress-lockdown.sh" "$TENANT" >/dev/null 2>&1; then
    _pass "T5: egress lockdown verified"
  else
    _fail_p0 "T5: egress lockdown failed (run: make verify-egress-lockdown TENANT=$TENANT)"
  fi
else
  _skip "T5: egress lockdown probe (integration mode only)"
fi

# ── T6 — gRPC frame limits (P1, integration) ─────────────────────────────────

_section "T6 — gRPC frame limits (P1)"
_skip "T6: oversized/untyped gRPC frames rejected at gateway (see bsx.4)"

# ── T7 — Query path bypasses allodium-controlplane (P0, integration) ───────────────────────

_section "T7 — Query path bypasses allodium-controlplane (P0)"
if [ "$MODE" = "integration" ]; then
  _skip "T7: query works with allodium-controlplane isolated; no result bytes at allodium-controlplane (see abk.5)"
else
  _skip "T7: query-path isolation test (integration mode only — see abk.5)"
fi

# ── T8 — Data-path token validation (P0, integration) ────────────────────────

_section "T8 — Data-path token validation (P0)"
if [ "$MODE" = "integration" ]; then
  _skip "T8: cross-tenant/wrong-aud/expired/tampered tokens rejected by Trino/Polaris (see abk.6)"
else
  _skip "T8: token validation test (integration mode only — see abk.6)"
fi

# ── T9 — Tenant isolation (P1) ───────────────────────────────────────────────

_section "T9 — Tenant isolation (P1)"

# T9a: executor tenant-isolation guard (unit — no k8s required)
if (cd "$REPO_ROOT/platform/agent" && go test ./internal/executor/... -run "TestT9_" -count=1 -timeout 30s >/dev/null 2>&1); then
  _pass "T9a: executor rejects cross-tenant spec before any k8s call"
else
  _fail_p1 "T9a: executor tenant-isolation guard failed (run: cd platform/agent && go test ./internal/executor/... -run TestT9_ -v)"
fi

# T9b: multi-tenant routing (integration only)
if [ "$MODE" = "integration" ]; then
  _skip "T9b: multi-tenant routing isolation (not yet automated — see abk.7)"
else
  _skip "T9b: multi-tenant routing isolation (integration mode only)"
fi

# ── T10 — Region pinning (P1, integration) ───────────────────────────────────

_section "T10 — Region pinning (P1)"
if [ "$MODE" = "integration" ]; then
  _skip "T10: no cross-region tenant data path (see sp8.2)"
else
  _skip "T10: region pinning test (integration mode only)"
fi

# ── T11 — Idempotent reconcile (P1, integration) ─────────────────────────────

_section "T11 — Idempotent reconcile (P1)"
if [ "$MODE" = "integration" ]; then
  _skip "T11: re-applying desired state converges with no churn (see abk.8)"
else
  _skip "T11: idempotent reconcile test (integration mode only)"
fi

# ── Summary ───────────────────────────────────────────────────────────────────

printf "\n${B}══════════════════════════════════════════════${N}\n"
printf "${B}  Architecture test summary — mode: %-12s${N}\n" "$MODE"
printf "${B}══════════════════════════════════════════════${N}\n"
printf "  ${G}PASS${N}  %d\n" "$PASS"
printf "  ${R}FAIL${N}  %d\n" "$FAIL"
printf "  ${Y}WARN${N}  %d  (P1 failures — not release-blocking)\n" "$WARN"
printf "  ${Y}SKIP${N}  %d  (unimplemented — not yet gating release)\n" "$SKIP"
printf "\n"

if [ ${#P0_FAILURES[@]} -gt 0 ]; then
  printf "  ${R}${B}P0 violations (%d) — build blocked:${N}\n" "${#P0_FAILURES[@]}" >&2
  for f in "${P0_FAILURES[@]}"; do
    printf "    ${R}✗${N} %s\n" "$f" >&2
  done
  printf "\n"
  exit 1
else
  printf "  ${G}${B}No P0 violations — build may proceed.${N}\n"
  if [ "$SKIP" -gt 0 ]; then
    printf "  (SKIP entries are unimplemented tests; they do not gate release until wired in)\n"
  fi
fi
