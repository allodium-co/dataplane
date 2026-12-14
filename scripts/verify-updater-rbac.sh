#!/usr/bin/env bash
# verify-updater-rbac.sh — live RBAC checks for updater ServiceAccounts.
#
# Live checks: kubectl auth can-i probes against the deployed release-verifier
# and release-applier ServiceAccounts confirm:
#   - release CR, event, and image-digest-allowlist ImageAllowList ops in its own namespace;
#   - strictly read-only ReleaseApproval CR ops for both release-verifier and
#     release-applier in the updater namespace;
#   - strictly read-only non-Secret inventory ops in the issuer, storage, and compute
#     namespaces;
#   - denial of all mutations, Secrets, pod exec/log, pinned-root ConfigMap access,
#     cluster-scoped operations, and cross-tenant namespaces.
#
# Usage: scripts/verify-updater-rbac.sh <tenant-name>
#        make verify-updater-rbac TENANT=acme
#
# Optional env:
#   UPDATER_NS    updater namespace (default: tenant-<tenant>-updater)
#   ISSUER_NS     issuer namespace  (default: tenant-<tenant>-issuer)
#   STORAGE_NS    storage namespace (default: tenant-<tenant>-storage)
#   COMPUTE_NS    compute namespace (default: tenant-<tenant>-compute)
#   KUBE_CONTEXT  kubectl context   (default: current context)
#
# Requires: make up-tenant TENANT=<name> already done.

set -euo pipefail

TENANT="${1:-}"
[ -n "$TENANT" ] || { echo "usage: $0 <tenant-name>" >&2; exit 1; }

UPDATER_NS="${UPDATER_NS:-tenant-${TENANT}-updater}"
ISSUER_NS="${ISSUER_NS:-tenant-${TENANT}-issuer}"
STORAGE_NS="${STORAGE_NS:-tenant-${TENANT}-storage}"
COMPUTE_NS="${COMPUTE_NS:-tenant-${TENANT}-compute}"
SA="release-verifier"
IMPERSONATE="system:serviceaccount:${UPDATER_NS}:${SA}"
APPLIER_IMPERSONATE="system:serviceaccount:${UPDATER_NS}:release-applier"

kctl() {
  if [ -n "${KUBE_CONTEXT:-}" ]; then
    kubectl --context "$KUBE_CONTEXT" "$@"
  else
    kubectl "$@"
  fi
}

pass() { printf "  \033[32mPASS\033[0m  %s\n" "$*"; }
fail() { printf "  \033[31mFAIL\033[0m  %s\n" "$*" >&2; FAILURES=$((FAILURES + 1)); }
section() { echo "" && echo "── $* ──"; }

FAILURES=0

check_allowed_as() {
  local subject="$1" verb="$2" resource="$3" ns="$4" sub="${5:-}"
  local args=("$verb" "$resource" -n "$ns")
  [ -n "$sub" ] && args+=(--subresource="$sub")
  if kctl auth can-i "${args[@]}" --as="$subject" >/dev/null 2>&1; then
    pass "can-i $verb $resource${sub:+/$sub} -n $ns ($subject)"
  else
    fail "can-i $verb $resource${sub:+/$sub} -n $ns ($subject)  (expected: yes)"
  fi
}

check_denied_as() {
  local subject="$1" verb="$2" resource="$3" ns="${4:-}" sub="${5:-}"
  local args=("$verb" "$resource")
  [ -n "$ns" ] && args+=(-n "$ns") || args+=(--all-namespaces)
  [ -n "$sub" ] && args+=(--subresource="$sub")
  if kctl auth can-i "${args[@]}" --as="$subject" >/dev/null 2>&1; then
    fail "can-i $verb $resource${sub:+/$sub} ${ns:+(ns=$ns)} ($subject)  (expected: no)"
  else
    pass "can-i $verb $resource${sub:+/$sub} ${ns:+(ns=$ns)} ($subject) → denied"
  fi
}

check_allowed() {
  check_allowed_as "$IMPERSONATE" "$@"
}

check_denied() {
  check_denied_as "$IMPERSONATE" "$@"
}

# ── Live: allowed ops in updater namespace ───────────────────────────────────
section "Live: allowed ops in $UPDATER_NS (expect: yes)"

for verb in get list watch create update patch delete; do
  check_allowed "$verb" "releases.lakehouse.allodium.dev" "$UPDATER_NS"
  check_allowed "$verb" "releases.lakehouse.allodium.dev" "$UPDATER_NS" status
done

for verb in create patch; do
  check_allowed "$verb" events "$UPDATER_NS"
done

for verb in get update patch; do
  check_allowed "$verb" "imageallowlists.lakehouse.allodium.dev/image-digest-allowlist" "$UPDATER_NS"
done

for verb in get list watch; do
  check_allowed "$verb" "releaseapprovals.lakehouse.allodium.dev" "$UPDATER_NS"
done

check_allowed get "configmaps/install-config" "$UPDATER_NS"

# ── Live: install-config immutability for both verifier and applier ──────────
section "Live: install-config read-only/immutability in $UPDATER_NS"

for verb in create update patch delete list watch; do
  check_denied "$verb" "configmaps/install-config" "$UPDATER_NS"
done

for verb in get list watch create update patch delete; do
  check_denied_as "$APPLIER_IMPERSONATE" "$verb" "configmaps/install-config" "$UPDATER_NS"
done

# ── Live: ReleaseApproval immutability and applier read-only access ──────────
section "Live: ReleaseApproval read-only access in $UPDATER_NS"

for verb in create update patch delete; do
  check_denied "$verb" "releaseapprovals.lakehouse.allodium.dev" "$UPDATER_NS"
done

for verb in get list watch; do
  check_allowed_as "$APPLIER_IMPERSONATE" "$verb" "releaseapprovals.lakehouse.allodium.dev" "$UPDATER_NS"
done

for verb in create update patch delete; do
  check_denied_as "$APPLIER_IMPERSONATE" "$verb" "releaseapprovals.lakehouse.allodium.dev" "$UPDATER_NS"
done

# ── Live: allowed read-only ops in platform namespaces ───────────────────────
section "Live: allowed read-only ops in platform namespaces (expect: yes)"

for ns in "$ISSUER_NS" "$STORAGE_NS" "$COMPUTE_NS"; do
  for resource in deployments statefulsets pods services configmaps jobs cronjobs; do
    check_allowed get  "$resource" "$ns"
    check_allowed list "$resource" "$ns"
  done
done

# ── Live: denied mutations across all tenant namespaces ──────────────────────
section "Live: denied mutations across tenant namespaces (expect: no)"

for ns in "$ISSUER_NS" "$STORAGE_NS" "$COMPUTE_NS" "$UPDATER_NS"; do
  for resource in deployments pods statefulsets jobs configmaps "networkpolicies.networking.k8s.io"; do
    for verb in create update patch delete; do
      check_denied "$verb" "$resource" "$ns"
    done
  done
done

# ── Live: denied Secrets access everywhere ───────────────────────────────────
section "Live: denied Secrets access (expect: no)"

for ns in "$ISSUER_NS" "$STORAGE_NS" "$COMPUTE_NS" "$UPDATER_NS" allodium-controlplane kube-system; do
  for verb in get list watch create delete; do
    check_denied "$verb" secrets "$ns"
  done
done
for verb in get list watch create delete; do
  check_denied "$verb" secrets ""
done

# ── Live: denied pod exec/log and pinned-root ConfigMap ──────────────────────
section "Live: denied pod exec/log and pinned-root ConfigMap (expect: no)"

for ns in "$ISSUER_NS" "$STORAGE_NS" "$COMPUTE_NS" "$UPDATER_NS"; do
  check_denied create pods "$ns" exec
  check_denied get    pods "$ns" log
done

for verb in get update patch delete; do
  check_denied "$verb" "configmaps/updater-pinned-root" "$UPDATER_NS"
  check_denied "$verb" "configmaps/image-digest-allowlist" "$UPDATER_NS"
  check_denied "$verb" "imageallowlists.lakehouse.allodium.dev/other-allowlist" "$UPDATER_NS"
done

for verb in create delete list watch; do
  check_denied "$verb" "imageallowlists.lakehouse.allodium.dev" "$UPDATER_NS"
done

# ── Live: denied cluster-scoped ops ──────────────────────────────────────────
section "Live: denied cluster-scoped ops (expect: no)"

for resource in \
  nodes \
  namespaces \
  "clusterroles.rbac.authorization.k8s.io" \
  "validatingadmissionpolicies.admissionregistration.k8s.io" \
  "validatingadmissionpolicybindings.admissionregistration.k8s.io" \
  "customresourcedefinitions.apiextensions.k8s.io"; do
  for verb in get list create delete; do
    check_denied "$verb" "$resource" ""
  done
done

# ── Live: cross-tenant isolation ─────────────────────────────────────────────
section "Live: denied cross-tenant access (expect: no)"

OTHER_NS=$(kctl get ns -o name 2>/dev/null \
  | grep -E '^namespace/tenant-.*-(compute|storage|issuer|updater)$' \
  | grep -vx "namespace/$COMPUTE_NS" \
  | grep -vx "namespace/$STORAGE_NS" \
  | grep -vx "namespace/$ISSUER_NS" \
  | grep -vx "namespace/$UPDATER_NS" \
  | head -1 | cut -d/ -f2 || true)

if [ -n "$OTHER_NS" ]; then
  check_denied get deployments "$OTHER_NS"
  check_denied get pods        "$OTHER_NS"
  check_denied get configmaps  "$OTHER_NS"
  check_denied get secrets     "$OTHER_NS"
else
  echo "  (skip cross-tenant check — no other tenant namespace found)"
fi

# ── Summary ──────────────────────────────────────────────────────────────────
echo ""
if [ "$FAILURES" -eq 0 ]; then
  echo "==> Updater RBAC verification PASSED  (0 failures)"
else
  echo "==> Updater RBAC verification FAILED  ($FAILURES failure(s))" >&2
  exit 1
fi
