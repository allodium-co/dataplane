#!/usr/bin/env bash
# verify-egress-lockdown.sh — live NetworkPolicy egress verification (T5).
#
# Runs temporary busybox pods in the tenant's compute namespace and probes the
# allow/deny rules of the compute and storage umbrellas' NetworkPolicies. Each
# probe pod carries the labels of the workload it stands in for:
#   unlabelled   — any pod: DNS only; no internet, no control-plane internals,
#                  no Kubernetes API server
#   polaris      — Polaris schema bootstrap: reaches Postgres in the storage namespace
#   object-store — Trino warehouse pod: reaches the object store
#   agent        — the agent: reaches neither Postgres nor the object store; reaches
#                  the API server when allow-agent-apiserver-egress is rendered
#   driver       — a Spark Connect driver: reaches the API server when
#                  allow-spark-driver-apiserver-egress is rendered; no internet,
#                  no control-plane Postgres
#   executor     — a Spark executor: no API server, no internet
# The polaris, agent and driver probes use labels their controllers don't
# select, so no Deployment or Job adopts them. The driver probe carries no
# managed-by label, so the usage reporter doesn't bill it.
#
# Usage: scripts/verify-egress-lockdown.sh <tenant-name>
#        STORAGE_NS=<ns> COMPUTE_NS=<ns> scripts/verify-egress-lockdown.sh
#        make verify-egress-lockdown TENANT=acme
#
# Namespaces default to tenant-<name>-storage and tenant-<name>-compute.
# The object store's host and port come from S3_ENDPOINT:
#   set -a; . ~/.config/allodium/s3/<tenant>.env; set +a

set -euo pipefail

TENANT="${1:-}"
if [ -z "$TENANT" ] && { [ -z "${STORAGE_NS:-}" ] || [ -z "${COMPUTE_NS:-}" ]; }; then
  echo "usage: $0 <tenant-name>  (or set STORAGE_NS and COMPUTE_NS)" >&2
  exit 1
fi
STORAGE_NS="${STORAGE_NS:-tenant-${TENANT}-storage}"
COMPUTE_NS="${COMPUTE_NS:-tenant-${TENANT}-compute}"

if [ -z "${S3_ENDPOINT:-}" ]; then
  echo "S3_ENDPOINT is not set. Load the object store settings first:" >&2
  echo "  set -a; . ~/.config/allodium/s3/<tenant>.env; set +a" >&2
  exit 1
fi

# scheme://host[:port][/path] → S3_HOST, S3_PORT (default from the scheme).
s3_scheme="${S3_ENDPOINT%%://*}"
[ "$s3_scheme" != "$S3_ENDPOINT" ] || { echo "S3_ENDPOINT must be scheme://host[:port], got '$S3_ENDPOINT'" >&2; exit 1; }
s3_hostport="${S3_ENDPOINT#*://}"
s3_hostport="${s3_hostport%%/*}"
case "$s3_hostport" in
  \[*\]:*) S3_HOST="${s3_hostport%\]:*}"; S3_HOST="${S3_HOST#\[}"; S3_PORT="${s3_hostport##*\]:}" ;;
  \[*\])   S3_HOST="${s3_hostport#\[}"; S3_HOST="${S3_HOST%\]}"; S3_PORT="" ;;
  *:*)     S3_HOST="${s3_hostport%:*}"; S3_PORT="${s3_hostport##*:}" ;;
  *)       S3_HOST="$s3_hostport"; S3_PORT="" ;;
esac
if [ -z "$S3_PORT" ]; then
  case "$s3_scheme" in
    https) S3_PORT=443 ;;
    http)  S3_PORT=80 ;;
    *) echo "S3_ENDPOINT has no port and an unknown scheme '$s3_scheme'" >&2; exit 1 ;;
  esac
fi

PG_HOST="postgres.${STORAGE_NS}.svc.cluster.local"
PROBE_PREFIX="egress-probe-$$"
FAILURES=0
RAW=""

pass()    { printf "  \033[32mPASS\033[0m  %s\n" "$*"; }
fail()    { printf "  \033[31mFAIL\033[0m  %s\n" "$*" >&2; FAILURES=$((FAILURES + 1)); }
warn()    { printf "  \033[33mWARN\033[0m  %s\n" "$*"; }
section() { echo "" && echo "── $* ──"; }

cleanup() {
  kubectl delete pod -n "$COMPUTE_NS" -l "egress-probe=$$" --ignore-not-found --grace-period=0 >/dev/null 2>&1 || true
}
trap cleanup EXIT

# probe <name> <labels> <sh script> — run the script in a busybox pod carrying
# <labels> (comma-separated, may be empty) and append its KEY=EXIT lines to RAW.
# nc -w3: 3-second connect timeout; exit 0 on success, non-zero on failure.
# The pod sleeps before probing because a CNI may start policing a new pod a
# few seconds after it starts (kindnet lets its first connections through), and
# these checks are about the policy every running pod is held to.
probe() {
  local name="$1" labels="egress-probe=$$${2:+,$2}" script="$3" pod out
  pod="${PROBE_PREFIX}-${name}"
  kubectl run "$pod" \
    --image=busybox:stable \
    --restart=Never \
    --labels="$labels" \
    -n "$COMPUTE_NS" \
    --command -- sh -c "sleep 10; $script" >/dev/null 2>&1 || true
  kubectl wait pod "$pod" -n "$COMPUTE_NS" --for=jsonpath='{.status.phase}'=Succeeded --timeout=2m >/dev/null 2>&1 || true
  out=$(kubectl logs "$pod" -n "$COMPUTE_NS" 2>/dev/null) || true
  kubectl delete pod "$pod" -n "$COMPUTE_NS" --ignore-not-found --grace-period=0 >/dev/null 2>&1 || true
  RAW+="$out"$'\n'
}

parse() { { echo "$RAW" | grep "^${1}=" || true; } | cut -d= -f2 | tr -d '[:space:]'; }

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

# check_blocked_unless_kindnet <key> <desc> — check_blocked, except that a
# connection on a kindnet cluster is a warning. kindnet evaluates policy only on
# forwarded traffic, so it never polices a pod's traffic to its own node's
# address — where kind runs the API server and the kubelet.
check_blocked_unless_kindnet() {
  local key="$1" desc="$2"
  local code; code=$(parse "$key")
  if [ "$KINDNET" = 1 ] && [ "$code" = 0 ]; then
    warn "$desc → CONNECTED (exit 0) — known kindnet limitation: its policy engine does not evaluate traffic to the pod's own node, where kind runs the API server; this check is only meaningful on a CNI that polices it"
  else
    check_blocked "$key" "$desc"
  fi
}

check_allowed() {
  local key="$1" desc="$2"
  local code; code=$(parse "$key")
  if [ -z "$code" ]; then
    fail "$desc — probe result missing (pod may have failed to run)"
  elif [ "$code" -eq 0 ]; then
    pass "$desc → reachable (exit 0)"
  else
    fail "$desc → blocked (exit $code) — required egress is not working!"
  fi
}

# ── Preflight ────────────────────────────────────────────────────────────────
section "Preflight"

for ns in "$STORAGE_NS" "$COMPUTE_NS"; do
  kubectl get namespace "$ns" >/dev/null 2>&1 \
    || { echo "Namespace $ns not found. Deploy the tenant first." >&2; exit 1; }
done

NP_COUNT=$(kubectl get networkpolicy -n "$COMPUTE_NS" --no-headers 2>/dev/null | wc -l | tr -d ' ')
if [ "$NP_COUNT" -ge 5 ]; then
  pass "$NP_COUNT NetworkPolicy objects found in $COMPUTE_NS"
else
  fail "Expected ≥5 NetworkPolicy objects in $COMPUTE_NS, found $NP_COUNT — was the tenant deployed with the current chart?"
fi

OS_NP_COUNT=$(kubectl get networkpolicy -n "$COMPUTE_NS" --no-headers -o name 2>/dev/null | grep -c "allow-object-store-egress-" || true)
if [ "$OS_NP_COUNT" -ge 1 ]; then
  pass "$OS_NP_COUNT allow-object-store-egress-* policies found in $COMPUTE_NS"
else
  fail "No allow-object-store-egress-* policies in $COMPUTE_NS — networkPolicy.objectStore.cidrs is empty?"
fi

# The Postgres policies select Polaris pods by release instance; read it off
# the running server.
POLARIS_INSTANCE=$(kubectl get pods -n "$COMPUTE_NS" \
  -l app.kubernetes.io/name=polaris,app.kubernetes.io/component=server \
  -o jsonpath='{.items[0].metadata.labels.app\.kubernetes\.io/instance}' 2>/dev/null || true)
if [ -n "$POLARIS_INSTANCE" ]; then
  pass "Polaris server found in $COMPUTE_NS (instance $POLARIS_INSTANCE)"
else
  fail "No Polaris server pod in $COMPUTE_NS — Postgres reachability cannot be probed"
fi

# kindnet (kind's default CNI) does not police pod-to-own-node traffic; the
# apiserver check reports that as a warning rather than a failure.
KINDNET=0
if kubectl get daemonset kindnet -n kube-system >/dev/null 2>&1; then
  KINDNET=1
  warn "CNI is kindnet — pod-to-own-node traffic (API server, kubelet) is not policed"
fi

# Apiserver egress for the agent and Spark drivers renders only when
# networkPolicy.apiServer.cidrs is set.
AGENT_APISERVER_NP=0
if kubectl get networkpolicy allow-agent-apiserver-egress -n "$COMPUTE_NS" >/dev/null 2>&1; then
  AGENT_APISERVER_NP=1
fi
DRIVER_APISERVER_NP=0
if kubectl get networkpolicy allow-spark-driver-apiserver-egress -n "$COMPUTE_NS" >/dev/null 2>&1; then
  DRIVER_APISERVER_NP=1
fi

OTHER_STORAGE_NS=$(kubectl get ns -o name 2>/dev/null \
  | grep '^namespace/tenant-.*-storage$' \
  | grep -v "^namespace/${STORAGE_NS}$" \
  | head -1 | cut -d/ -f2 || true)

# ── Probes ───────────────────────────────────────────────────────────────────
section "Running probe pods in $COMPUTE_NS (object store ${S3_HOST}:${S3_PORT})"

probe any "" '
  nc -w3 1.1.1.1 80 >/dev/null 2>&1; echo "external_ip=$?"
  nc -w3 postgres.allodium-controlplane.svc.cluster.local 5432 >/dev/null 2>&1; echo "pg_core=$?"
  nc -w3 allodium-workspace.allodium-controlplane.svc.cluster.local 50051 >/dev/null 2>&1; echo "gw_nonagent=$?"
  nslookup kubernetes.default.svc.cluster.local >/dev/null 2>&1; echo "dns=$?"
  nc -w3 kubernetes.default.svc.cluster.local 443 >/dev/null 2>&1; echo "apiserver_any=$?"
'

if [ -n "$POLARIS_INSTANCE" ]; then
  other_pg=""
  [ -z "$OTHER_STORAGE_NS" ] \
    || other_pg="nc -w3 postgres.${OTHER_STORAGE_NS}.svc.cluster.local 5432 >/dev/null 2>&1; echo \"pg_other_tenant=\$?\""
  probe polaris \
    "app.kubernetes.io/name=polaris,app.kubernetes.io/instance=${POLARIS_INSTANCE},app.kubernetes.io/component=schema-bootstrap" "
    nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_polaris=\$?\"
    ${other_pg}
  "
fi

probe object-store "app=trino-warehouse" "
  nc -w3 ${S3_HOST} ${S3_PORT} >/dev/null 2>&1; echo \"s3_selected=\$?\"
"

probe agent "app.kubernetes.io/name=allodium-agent,app.kubernetes.io/instance=egress-probe" "
  nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_agent=\$?\"
  nc -w3 ${S3_HOST} ${S3_PORT} >/dev/null 2>&1; echo \"s3_agent=\$?\"
  nc -w3 kubernetes.default.svc.cluster.local 443 >/dev/null 2>&1; echo \"apiserver_agent=\$?\"
"

# Selected as the driver policies select drivers (app=spark-cluster with a
# cluster-id). No real driver Deployment selects cluster-id=egress-probe.
probe driver "app=spark-cluster,cluster-id=egress-probe" '
  nc -w3 kubernetes.default.svc.cluster.local 443 >/dev/null 2>&1; echo "apiserver_driver=$?"
  nc -w3 1.1.1.1 80 >/dev/null 2>&1; echo "external_ip_driver=$?"
  nc -w3 postgres.allodium-controlplane.svc.cluster.local 5432 >/dev/null 2>&1; echo "pg_core_driver=$?"
'

probe executor "spark-role=executor" '
  nc -w3 kubernetes.default.svc.cluster.local 443 >/dev/null 2>&1; echo "apiserver_executor=$?"
  nc -w3 1.1.1.1 80 >/dev/null 2>&1; echo "external_ip_executor=$?"
'

# ── Evaluate results ─────────────────────────────────────────────────────────
section "Egress BLOCKED (expect: non-zero exit)"

check_blocked external_ip "External internet (1.1.1.1:80)"
check_blocked pg_core     "allodium-controlplane Postgres (postgres.allodium-controlplane:5432)"
check_blocked gw_nonagent "allodium-controlplane Agent Gateway (allodium-workspace:50051) from non-agent pod"
check_blocked pg_agent    "Postgres (${PG_HOST}:5432) from agent pod"
check_blocked s3_agent    "Object store (${S3_HOST}:${S3_PORT}) from agent pod"
check_blocked_unless_kindnet apiserver_any "Kubernetes API server (kubernetes.default:443) from non-agent pod"
check_blocked external_ip_driver "External internet (1.1.1.1:80) from Spark driver pod"
check_blocked pg_core_driver     "allodium-controlplane Postgres (postgres.allodium-controlplane:5432) from Spark driver pod"
check_blocked external_ip_executor "External internet (1.1.1.1:80) from Spark executor pod"
check_blocked_unless_kindnet apiserver_executor "Kubernetes API server (kubernetes.default:443) from Spark executor pod"

section "Egress ALLOWED (expect: zero exit)"

check_allowed dns         "kube-dns (nslookup kubernetes.default)"
[ -z "$POLARIS_INSTANCE" ] \
  || check_allowed pg_polaris "Postgres (${PG_HOST}:5432) from Polaris pod"
check_allowed s3_selected "Object store (${S3_HOST}:${S3_PORT}) from Trino warehouse pod"
if [ "$AGENT_APISERVER_NP" = 1 ]; then
  agent_api_desc="Kubernetes API server (kubernetes.default:443) from agent pod"
  # On kindnet every pod reaches the API server, so a pass there says nothing
  # about the agent's policy; only a block would.
  [ "$KINDNET" = 0 ] || agent_api_desc+=" (kindnet: every pod reaches it, so a pass does not prove the policy)"
  check_allowed apiserver_agent "$agent_api_desc"
else
  echo "  (skip — no allow-agent-apiserver-egress policy in $COMPUTE_NS; networkPolicy.apiServer.cidrs is empty)"
fi
if [ "$DRIVER_APISERVER_NP" = 1 ]; then
  driver_api_desc="Kubernetes API server (kubernetes.default:443) from Spark driver pod"
  [ "$KINDNET" = 0 ] || driver_api_desc+=" (kindnet: every pod reaches it, so a pass does not prove the policy)"
  check_allowed apiserver_driver "$driver_api_desc"
else
  echo "  (skip — no allow-spark-driver-apiserver-egress policy in $COMPUTE_NS; the chart predates it, or networkPolicy.apiServer.cidrs is empty)"
fi

# ── Cross-tenant isolation ────────────────────────────────────────────────────
section "Cross-tenant isolation"

if [ -z "$OTHER_STORAGE_NS" ]; then
  echo "  (skip — no other tenant-*-storage namespace found; deploy a second tenant to test)"
elif [ -n "$POLARIS_INSTANCE" ]; then
  check_blocked pg_other_tenant "Cross-tenant Postgres (postgres.${OTHER_STORAGE_NS}:5432) from Polaris pod"
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
if [ "$FAILURES" -eq 0 ]; then
  echo "==> Egress lockdown verification PASSED  (0 failures)"
else
  echo "==> Egress lockdown verification FAILED  ($FAILURES failure(s))" >&2
  exit 1
fi
