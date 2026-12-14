#!/usr/bin/env bash
# verify-agent-rbac.sh — static + live RBAC checks for the agent ServiceAccount.
#
# Static check: helm template output for charts/allodium-agent contains no RBAC,
#               ServiceAccount, or cluster-scoped/quota manifests (all owned by
#               terraform/modules/data-plane).
# Live checks:  kubectl auth can-i probes against the deployed agent SA confirm
#               in-namespace ops are allowed and cluster/cross-namespace ops are denied.
#
# Usage: scripts/verify-agent-rbac.sh <tenant-name>
#        make verify-agent-rbac TENANT=acme
#
# The agent runs in the compute namespace, tenant-<name>-compute unless
# COMPUTE_NS is set.
# Requires: make up-tenant TENANT=<name> already done.

set -euo pipefail

TENANT="${1:-}"
[ -n "$TENANT" ] || { echo "usage: $0 <tenant-name>" >&2; exit 1; }

NS="${COMPUTE_NS:-tenant-${TENANT}-compute}"
SA="allodium-agent"

pass() { printf "  \033[32mPASS\033[0m  %s\n" "$*"; }
fail() { printf "  \033[31mFAIL\033[0m  %s\n" "$*" >&2; FAILURES=$((FAILURES + 1)); }
section() { echo "" && echo "── $* ──"; }

FAILURES=0

# ── Static: no RBAC, ServiceAccount, or cluster-scoped manifests in chart ────
section "Static manifest check (helm template — agent chart only)"

# Render the agent chart directly (not the umbrella) to verify it emits no
# privilege-granting, identity, quota, or cluster-scoped resources.
AGENT_CHART="$(dirname "$0")/../charts/allodium-agent"
RENDERED=$(helm template agent-check "$AGENT_CHART" \
  --namespace "$NS" \
  --set controlPlaneUrl=x --set agentId=x --set tenantId=x 2>/dev/null)

for kind in \
  Role \
  RoleBinding \
  ClusterRole \
  ClusterRoleBinding \
  ServiceAccount \
  PriorityClass \
  ResourceQuota \
  ValidatingAdmissionPolicy \
  ValidatingAdmissionPolicyBinding; do
  if echo "$RENDERED" | grep -qE "^kind:[[:space:]]*${kind}[[:space:]]*$"; then
    fail "${kind} found in agent chart — must be managed by Terraform only"
  else
    pass "No ${kind} in agent chart"
  fi
done

# ── Live: ops that SHOULD be allowed (in own namespace) ─────────────────────
section "Live: allowed in-namespace ops (expect: yes)"

# An optional fourth argument names a subresource, passed as --subresource:
# kubectl reads "resource/name" as an object name, not a subresource.
check_allowed() {
  local verb="$1" resource="$2" ns="${3:-$NS}" sub="${4:-}"
  local args=("$verb" "$resource" -n "$ns")
  [ -n "$sub" ] && args+=(--subresource="$sub")
  if kubectl auth can-i "${args[@]}" \
       --as="system:serviceaccount:${NS}:${SA}" >/dev/null 2>&1; then
    pass "can-i $verb $resource${sub:+/$sub} -n $ns"
  else
    fail "can-i $verb $resource${sub:+/$sub} -n $ns  (expected: yes)"
  fi
}

check_allowed get    deployments
check_allowed create deployments
check_allowed delete deployments
check_allowed get    services
check_allowed create services
check_allowed get    configmaps
check_allowed create configmaps
check_allowed get    pods
check_allowed list   pods
# Tool sessions: a bare pod per session, and the user's volume behind it.
check_allowed create pods
check_allowed delete pods
check_allowed get    persistentvolumeclaims
check_allowed create persistentvolumeclaims
check_allowed get    "clusterspecs.lakehouse.allodium.dev"
check_allowed patch  "clusterspecs.lakehouse.allodium.dev" "$NS" status
# can-i on an API group the cluster doesn't serve is not meaningful, so the
# ScaledObject checks run only where KEDA is installed.
if kubectl get crd scaledobjects.keda.sh >/dev/null 2>&1; then
  check_allowed create "scaledobjects.keda.sh"
  check_allowed delete "scaledobjects.keda.sh"
else
  echo "  (skip scaledobjects checks — KEDA CRDs not installed)"
fi

# ── Live: ops that MUST be denied ────────────────────────────────────────────
section "Live: denied out-of-scope ops (expect: no)"

# An optional fourth argument names a subresource. It has to go through
# --subresource: kubectl reads "pods/exec" as the pod named exec, which an
# agent that may create pods is always allowed.
check_denied() {
  local verb="$1" resource="$2" ns="${3:-}" sub="${4:-}"
  local args=("$verb" "$resource")
  [ -n "$ns" ] && args+=(-n "$ns") || args+=(--all-namespaces)
  [ -n "$sub" ] && args+=(--subresource="$sub")
  if kubectl auth can-i "${args[@]}" \
       --as="system:serviceaccount:${NS}:${SA}" >/dev/null 2>&1; then
    fail "can-i $verb $resource${sub:+/$sub} ${ns:+(ns=$ns)}  (expected: no)"
  else
    pass "can-i $verb $resource${sub:+/$sub} ${ns:+(ns=$ns)} → denied"
  fi
}

# Cluster-scoped operations
check_denied get  nodes
check_denied list namespaces
check_denied get  "clusterroles.rbac.authorization.k8s.io"

# Other-namespace access (allodium-controlplane, allodium-dataplane-storage)
check_denied get deployments allodium-controlplane
check_denied get secrets     allodium-controlplane
check_denied get pods        allodium-controlplane

# Cross-tenant: if a second tenant exists, check isolation
OTHER_NS=$(kubectl get ns -o name 2>/dev/null | grep "^namespace/tenant-.*-compute$" | grep -vx "namespace/$NS" | head -1 | cut -d/ -f2 || true)
if [ -n "$OTHER_NS" ]; then
  check_denied get deployments "$OTHER_NS"
  check_denied get pods        "$OTHER_NS"
else
  echo "  (skip cross-tenant check — no other tenant-*-compute namespace found)"
fi

# Its own tenant's storage and issuer namespaces are out of reach too.
check_denied get secrets "tenant-${TENANT}-storage"
check_denied get pods    "tenant-${TENANT}-storage"
check_denied get secrets    "tenant-${TENANT}-issuer"
check_denied get configmaps "tenant-${TENANT}-issuer"
check_denied get pods       "tenant-${TENANT}-issuer"

# NetworkPolicies are the tenant's trust boundary: the agent may not create
# (widen egress past default-deny), delete (remove default-deny), or edit them.
for verb in create delete patch update; do
  check_denied "$verb" "networkpolicies.networking.k8s.io" "$NS"
done

# No Secret access even in its own namespace, which holds Polaris's and the
# object store's credentials: the agent only names Secrets in the pods it
# creates. Nothing it does runs a command in a pod, so no pods/exec either.
for verb in get list watch create delete patch update; do
  check_denied "$verb" secrets "$NS"
done
check_denied create pods "$NS" exec

# TenantSpec is cluster-scoped; agent must NOT be able to read it
check_denied get "tenantspecs.lakehouse.allodium.dev"

# ── Summary ──────────────────────────────────────────────────────────────────
echo ""
if [ "$FAILURES" -eq 0 ]; then
  echo "==> Agent RBAC verification PASSED  (0 failures)"
else
  echo "==> Agent RBAC verification FAILED  ($FAILURES failure(s))" >&2
  exit 1
fi
