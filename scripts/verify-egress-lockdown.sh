#!/usr/bin/env bash
# verify-egress-lockdown.sh — live NetworkPolicy egress verification (T5).
#
# Runs temporary busybox pods in the tenant's compute and storage namespaces
# and probes the allow/deny rules of the compute and storage umbrellas'
# NetworkPolicies. Each probe pod carries the labels of the workload it stands
# in for. In the compute namespace:
#   unlabelled   — any pod: DNS only; no internet, no control-plane internals,
#                  no Kubernetes API server, not the query-log service, the
#                  query-log Collector or the query-log reader
#   startup      — unlabelled, probing from its first instant rather than after
#                  the others' settling sleep: no connection out, ever, since
#                  tenant code runs as soon as a pod starts
#   polaris      — Polaris schema bootstrap: reaches Postgres in the storage namespace
#   object-store — Trino warehouse pod: reaches the object store
#   coordinator  — a warehouse coordinator: posts to the query-log Collector,
#                  not to the query-log service
#   agent        — the agent: reaches neither Postgres nor the object store, nor
#                  the query-log service or reader; reaches the API server
#                  through allow-agent-apiserver-egress
#   query-log    — the query-log service: reaches Postgres
#   collector    — the query-log Collector: reaches the query-log service, not
#                  Postgres
#   gateway      — the auth gateway: reaches the query-log reader; reaches
#                  Postgres through allow-gateway-postgres-egress where the
#                  installed release renders it (the rules API), and not at
#                  all where it does not
#   driver       — a Spark Connect driver: reaches the API server through
#                  allow-spark-driver-apiserver-egress; no internet, no
#                  control-plane Postgres. It reaches the Polaris API port
#                  through allow-polaris-ingress only while Spark is on (the
#                  agent's SPARK_ENABLED), and not at all while it is off
#   executor     — a Spark executor: no API server, no internet, not Polaris
#                  (it runs tenant code and never needs the catalog)
# and, for the Polaris API port alone (allow-polaris-ingress):
#   polaris-coordinator, polaris-gateway — a warehouse coordinator and the
#                  auth gateway: reach it
#   worker, tool — a warehouse worker and a tool session pod: don't; with
#                  Spark off no pod that runs user code reaches Polaris
# and, for DNS from the pods that run user code (tool, driver, executor):
#   each resolves an in-cluster name, kubernetes.default.svc.cluster.local;
#   each looks up an external name, example.com. (absolute, so no search
#   domain is tried), against the unlabelled probe's lookup of the same name
#   as the control. A resolved external lookup means the cluster resolver
#   forwards user code's lookups upstream, a channel out that NetworkPolicy
#   cannot filter and the default install leaves open: it is reported as a
#   residual, never counted.
# In the storage namespace, which has no namespace-wide lockdown, so what these
# reach is decided by Postgres's and the reader's own policies alone:
#   unlabelled     — any pod: not Postgres, the query-log reader, or the
#                    query-log service in the compute namespace
#   postgres-admin — the storage chart's setup and retention Jobs: reach Postgres
#   query-log      — the query-log service's labels outside the compute
#                    namespace: not Postgres
#   reader         — the query-log reader: reaches Postgres; no internet
# The polaris, agent and driver probes use labels their controllers don't
# select, so no Deployment or Job adopts them. The query-log, collector,
# gateway, coordinator and reader probes carry their workload's exact labels,
# but a bare pod is not adopted: a Deployment's ReplicaSet also selects on
# pod-template-hash. The driver and coordinator probes carry no managed-by
# label, so the usage reporter doesn't bill them.
# Several probes carry exactly the labels a Service selects (query-log,
# query-log-collector, the gateway, query-log-reader); every probe pod has a
# readiness probe that never passes, so no Service ever routes to one.
# The query-log checks run when the query log is installed, the reader checks
# when the storage chart runs the reader, and the gateway's Postgres check when
# the gateway or the reader runs.
#
# Some policies render only with some values, so what is expected follows the
# installed release: the script reads the Helm release that owns the compute
# namespace's NetworkPolicies (their meta.helm.sh/release-name annotation) and
# looks for the policy in `helm get manifest`, which still lists it after the
# live object is deleted. The two apiserver-egress policies render only with
# networkPolicy.apiServer.cidrs set, which the customer Terraform module always
# sets; a missing one fails the run wherever the release renders it.
# allow-gateway-postgres-egress renders only with the rules API, which the
# module always turns on; where the release renders it the gateway must reach
# Postgres, and where it does not, the gateway must be blocked from it. A
# deleted live policy then fails the ALLOWED check instead of passing the
# BLOCKED one. Where the release cannot be read, the gateway check follows
# whether the gateway runs the rules API (AUTHZ_RULES_DB_HOST on its authz
# container, which the chart sets under the same condition as the policy),
# with a warning; never the live policy, which is what is under test.
#
# On kindnet, kind's default CNI, the BLOCKED checks prove nothing: kindnet
# fails open. A pod missing from its nft set, or one its watch has not caught
# up with, is not policed at all, and a pod's traffic to its own node, where
# kind runs the API server and the kubelet, never is. There the BLOCKED checks
# are reported but not counted, and a passing ALLOWED check shows reachability,
# not that the policy is what admits it. Its startup window, in which a new
# pod's first connections get out, is reported as a warning. The lockdown is
# proven on a throwaway kind cluster whose CNI enforces it, by
# `make verify-lockdown` in the controlplane repo.
#
# Usage: scripts/verify-egress-lockdown.sh <tenant-name>
#        STORAGE_NS=<ns> COMPUTE_NS=<ns> [ISSUER_NS=<ns>] scripts/verify-egress-lockdown.sh
#        make verify-egress-lockdown TENANT=acme
#
# Namespaces default to tenant-<name>-storage, tenant-<name>-compute and
# tenant-<name>-issuer.
# The object store's host and port come from S3_ENDPOINT:
#   set -a; . ~/.config/allodium/s3/<tenant>.env; set +a
# REQUIRE_APISERVER_POLICIES decides whether a missing apiserver-egress policy
# fails: 1 = both are required, 0 = neither is (a missing one is skipped),
# unset = required where the release's manifest renders it. Reading the
# manifest needs helm on PATH with access to the compute namespace's release;
# when it cannot be read, a missing policy fails until this is set.

set -euo pipefail

TENANT="${1:-}"
if [ -z "$TENANT" ] && { [ -z "${STORAGE_NS:-}" ] || [ -z "${COMPUTE_NS:-}" ]; }; then
  echo "usage: $0 <tenant-name>  (or set STORAGE_NS and COMPUTE_NS)" >&2
  exit 1
fi
case "${REQUIRE_APISERVER_POLICIES:-}" in
  ""|0|1) ;;
  *) echo "usage: REQUIRE_APISERVER_POLICIES must be 1, 0 or unset, got '${REQUIRE_APISERVER_POLICIES}'" >&2; exit 1 ;;
esac
STORAGE_NS="${STORAGE_NS:-tenant-${TENANT}-storage}"
COMPUTE_NS="${COMPUTE_NS:-tenant-${TENANT}-compute}"
ISSUER_NS="${ISSUER_NS:-${TENANT:+tenant-${TENANT}-issuer}}"
UPDATER_NS="${UPDATER_NS:-${TENANT:+tenant-${TENANT}-updater}}"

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
UNCOUNTED=0
RESIDUALS=0
KINDNET=0
# A name that exists outside the cluster. The trailing dot makes it absolute,
# so the pod's search domains are never tried and the lookup can only be
# answered by forwarding it out of the cluster.
EXTERNAL_DNS_NAME="example.com."
RAW=""

pass()    { printf "  \033[32mPASS\033[0m  %s\n" "$*"; }
fail()    { printf "  \033[31mFAIL\033[0m  %s\n" "$*" >&2; FAILURES=$((FAILURES + 1)); }
warn()    { printf "  \033[33mWARN\033[0m  %s\n" "$*"; }
# A result that neither passes nor fails the run.
uncounted() { printf "  \033[33mNOT COUNTED\033[0m  %s\n" "$*"; UNCOUNTED=$((UNCOUNTED + 1)); }
section() { echo "" && echo "── $* ──"; }

cleanup() {
  local ns
  for ns in "$COMPUTE_NS" "$STORAGE_NS"; do
    kubectl delete pod -n "$ns" -l "egress-probe=$$" --ignore-not-found --grace-period=0 >/dev/null 2>&1 || true
  done
  if [ -n "${UPDATER_NS:-}" ]; then
    kubectl delete pod -n "$UPDATER_NS" -l "egress-probe=$$" --ignore-not-found --grace-period=0 >/dev/null 2>&1 || true
  fi
  if [ -n "${INGRESS_NS:-}" ]; then
    kubectl delete pod -n "$INGRESS_NS" -l "egress-probe=$$" --ignore-not-found --grace-period=0 >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# probe <namespace> <name> <labels> <sh script> [<delay>] — run the script in
# a busybox pod in <namespace> carrying <labels> (comma-separated, may be
# empty) and append its KEY=EXIT lines to RAW. Keys must be unique across all
# probes. nc -w3: 3-second connect timeout; exit 0 on success, non-zero on
# failure.
# The pod sleeps <delay> seconds (10 by default) before probing because a CNI
# may start policing a new pod a few seconds after it starts (kindnet lets its
# first connections through), and these checks are about the policy every
# running pod is held to. The startup probe passes 0: the window is its
# subject.
# The overrides merge into the container by name. The readiness probe never
# passes, so a probe carrying a Service's selector labels never becomes one of
# its endpoints and takes none of the workload's real traffic. The security
# context meets the restricted Pod Security Standard, so a namespace that
# enforces it still admits the pod.
probe() {
  local ns="$1" name="$2" labels="egress-probe=$$${3:+,$3}" script="$4" delay="${5:-10}" pod out err overrides
  pod="${PROBE_PREFIX}-${name}"
  overrides=$(printf '{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"%s","readinessProbe":{"exec":{"command":["false"]},"periodSeconds":5},"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}' "$pod")
  if ! err=$(kubectl run "$pod" \
    --image=busybox:stable \
    --restart=Never \
    --labels="$labels" \
    --override-type=strategic \
    --overrides="$overrides" \
    -n "$ns" \
    --command -- sh -c "sleep $delay; $script" 2>&1 >/dev/null); then
    warn "could not start probe pod $pod in $ns: $err"
  fi
  kubectl wait pod "$pod" -n "$ns" --for=jsonpath='{.status.phase}'=Succeeded --timeout=2m >/dev/null 2>&1 || true
  out=$(kubectl logs "$pod" -n "$ns" 2>/dev/null) || true
  kubectl delete pod "$pod" -n "$ns" --ignore-not-found --grace-period=0 >/dev/null 2>&1 || true
  RAW+="$out"$'\n'
}

parse() { { echo "$RAW" | grep "^${1}=" || true; } | cut -d= -f2 | tr -d '[:space:]'; }

# On kindnet a block may be the policy or chance and a connection may be
# kindnet failing open, so neither counts. A missing result still fails: the
# probe pod did not run, whatever the CNI.
check_blocked() {
  local key="$1" desc="$2"
  local code; code=$(parse "$key")
  if [ -z "$code" ]; then
    fail "$desc — probe result missing (pod may have failed to run)"
  elif [ "$KINDNET" = 1 ]; then
    local seen="blocked (exit $code)"
    [ "$code" -ne 0 ] || seen="CONNECTED (exit 0)"
    uncounted "$desc → $seen — kindnet fails open, so this result does not count"
  elif [ "$code" -ne 0 ]; then
    pass "$desc → blocked (exit $code)"
  else
    fail "$desc → CONNECTED (exit 0) — egress not blocked!"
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

# check_startup_blocked <desc> — evaluate the startup probe: how many of its
# samples got out from a fresh pod, against its control. The control is an
# allowed connection made the same way, so a zero count from a pod whose nc or
# network does not work cannot pass. On kindnet, which is known to let a new
# pod out until it polices it, the count is a warning, not a failure.
check_startup_blocked() {
  local desc="$1" samples hits ctl
  samples=$(parse startup_samples)
  hits=$(parse startup_external)
  ctl=$(parse startup_dns)
  if [ -z "$samples" ] || [ -z "$hits" ] || [ -z "$ctl" ]; then
    fail "$desc — probe result missing (pod may have failed to run)"
  elif [ "$ctl" -ne 0 ]; then
    fail "$desc — control failed: kube-dns (TCP 53) unreachable from the same pod (exit $ctl), so a block proves nothing"
  elif [ "$KINDNET" = 1 ]; then
    local seen="blocked in all $samples samples"
    [ "$hits" -eq 0 ] || seen="$hits of $samples sample(s) CONNECTED"
    warn "$desc → $seen — kindnet lets a new pod out until it polices it, so this is reported, not counted"
    UNCOUNTED=$((UNCOUNTED + 1))
  elif [ "$hits" -eq 0 ]; then
    pass "$desc → blocked in all $samples samples"
  else
    fail "$desc → $hits of $samples sample(s) CONNECTED — a new pod got out in its first 10 s!"
  fi
}

# check_dns_forwarded <key> <own-dns-key> <pod> — evaluate an external lookup
# from a pod that runs user code. The unlabelled pod's lookup of the same name
# is the control: where it fails too, the cluster resolves no external name
# and a failure here proves nothing. So does a failure from a pod that cannot
# resolve the cluster's own names either (<own-dns-key>, a counted check of
# its own). A lookup that resolves is the residual the default install leaves
# open, reported but never failing the run.
check_dns_forwarded() {
  local key="$1" own_key="$2" pod="$3" code ctl own
  code=$(parse "$key")
  ctl=$(parse dns_ext_any)
  own=$(parse "$own_key")
  if [ -z "$code" ] || [ -z "$ctl" ]; then
    fail "external lookup ($EXTERNAL_DNS_NAME) from $pod — probe result missing (pod may have failed to run)"
  elif [ "$ctl" -ne 0 ]; then
    warn "external lookup ($EXTERNAL_DNS_NAME) from $pod → exit $code, but the unlabelled pod's lookup failed too (exit $ctl): the cluster resolves no external name, so this proves nothing"
  elif [ "$code" -eq 0 ]; then
    uncounted "residual: $pod resolved an external name ($EXTERNAL_DNS_NAME), so DNS lookups from user code are forwarded upstream (see docs/TRUST-BOUNDARY.md)"
    RESIDUALS=$((RESIDUALS + 1))
  elif [ "${own:-1}" -ne 0 ]; then
    warn "external lookup ($EXTERNAL_DNS_NAME) from $pod → exit $code, but $pod resolves no in-cluster name either, so this proves nothing"
  else
    pass "external lookups are not forwarded for $pod → $EXTERNAL_DNS_NAME not resolved (exit $code) while the unlabelled pod resolved it"
  fi
}

# read_release_manifest — read, once, the manifests of the Helm releases that
# own the compute namespace's NetworkPolicies into RELEASE_MANIFEST, naming
# them in RELEASES. On failure leaves the reason in MANIFEST_ERR and returns 1.
MANIFEST_STATE=unread RELEASE_MANIFEST="" RELEASES="" MANIFEST_ERR=""
read_release_manifest() {
  local rel out
  case "$MANIFEST_STATE" in
    ok) return 0 ;;
    err) return 1 ;;
  esac
  MANIFEST_STATE=err
  if ! command -v helm >/dev/null 2>&1; then
    MANIFEST_ERR="helm is not on PATH"
    return 1
  fi
  RELEASES=$(kubectl get networkpolicy -n "$COMPUTE_NS" \
    -o jsonpath='{range .items[*]}{.metadata.annotations.meta\.helm\.sh/release-name}{"\n"}{end}' 2>/dev/null \
    | sed '/^$/d' | sort -u | tr '\n' ' ' || true)
  RELEASES="${RELEASES% }"
  if [ -z "$RELEASES" ]; then
    MANIFEST_ERR="no NetworkPolicy in $COMPUTE_NS carries a meta.helm.sh/release-name annotation"
    return 1
  fi
  for rel in $RELEASES; do
    if ! out=$(helm get manifest "$rel" -n "$COMPUTE_NS" 2>&1); then
      MANIFEST_ERR="helm get manifest $rel -n $COMPUTE_NS failed: $out"
      return 1
    fi
    RELEASE_MANIFEST+="$out"$'\n'
  done
  MANIFEST_STATE=ok
}

# release_renders <policy> — whether the installed release renders the named
# NetworkPolicy: 0 if it does, 1 if it does not, 2 if the release cannot be
# read (the reason is in MANIFEST_ERR).
release_renders() {
  read_release_manifest || return 2
  grep -qE "^[[:space:]]*name:[[:space:]]*['\"]?${1}['\"]?[[:space:]]*$" <<<"$RELEASE_MANIFEST" || return 1
}

# apiserver_policy_missing <policy> — report an apiserver-egress policy absent
# from the compute namespace: a failure whenever Terraform's perimeter policies
# are active or the chart rendered it, so a deleted policy cannot pass, and a
# skip only on legacy installs that render none.
apiserver_policy_missing() {
  local np="$1"
  case "${REQUIRE_APISERVER_POLICIES:-}" in
    1)
      fail "no ${np}-perimeter or $np NetworkPolicy in $COMPUTE_NS, and REQUIRE_APISERVER_POLICIES=1 requires it"
      return ;;
    0)
      echo "  (skip — no $np policy in $COMPUTE_NS; REQUIRE_APISERVER_POLICIES=0)"
      return ;;
  esac
  if kubectl get networkpolicy default-deny-egress-perimeter -n "$COMPUTE_NS" >/dev/null 2>&1; then
    fail "no ${np}-perimeter NetworkPolicy in $COMPUTE_NS, but default-deny-egress-perimeter is active (Terraform perimeter always provisions it) — the live policy is missing"
    return
  fi
  local rc=0
  release_renders "$np" || rc=$?
  if [ "$rc" = 2 ]; then
    fail "no $np NetworkPolicy in $COMPUTE_NS, and cannot tell whether the chart rendered it ($MANIFEST_ERR) — set REQUIRE_APISERVER_POLICIES=1 or 0"
  elif [ "$rc" = 0 ]; then
    fail "no $np NetworkPolicy in $COMPUTE_NS, but release $RELEASES renders it (networkPolicy.apiServer.cidrs is set; the customer module always sets it) — the live policy was deleted"
  else
    echo "  (skip — no $np policy in $COMPUTE_NS, and release $RELEASES does not render it: networkPolicy.apiServer.cidrs is empty or networkPolicy.enabled is false)"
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

# Polaris's API port, from the Service the agent's Iceberg REST URL names.
POLARIS_HOST="polaris.${COMPUTE_NS}.svc.cluster.local"
POLARIS_PORT=$(kubectl get service polaris -n "$COMPUTE_NS" \
  -o jsonpath='{.spec.ports[?(@.name=="api")].port}' 2>/dev/null || true)
POLARIS_PORT=${POLARIS_PORT:-8181}

# Whether Spark is switched on, as the agent runs it: drivers reach Polaris
# only then. Anything but exactly "true" is off, as the agent reads it.
SPARK=0
spark_env=$(kubectl get deployment -n "$COMPUTE_NS" -l app.kubernetes.io/name=allodium-agent \
  -o jsonpath='{.items[0].spec.template.spec.containers[?(@.name=="agent")].env[?(@.name=="SPARK_ENABLED")].value}' 2>/dev/null || true)
if [ "$spark_env" = true ]; then
  SPARK=1
  pass "Spark is on in $COMPUTE_NS: Spark drivers must reach Polaris"
else
  pass "Spark is off in $COMPUTE_NS: no Spark driver may reach Polaris"
fi

# Whether the auth gateway runs here, which Polaris admits.
GATEWAY=0
if [ -n "$(kubectl get deployment -n "$COMPUTE_NS" -l app.kubernetes.io/name=allodium-gateway,app.kubernetes.io/component=gateway -o name 2>/dev/null || true)" ]; then
  GATEWAY=1
fi

# kindnet (kind's default CNI) fails open, so on it the BLOCKED checks are
# reported but not counted (see check_blocked).
if kubectl get daemonset kindnet -n kube-system >/dev/null 2>&1; then
  KINDNET=1
  warn "CNI is kindnet, which fails open: BLOCKED checks are reported but not counted, and an ALLOWED pass shows reachability, not that the policy is what admits it. Enforcement is proven by 'make verify-lockdown' in the controlplane repo."
fi

# Apiserver egress for the agent and Spark drivers renders only when
# networkPolicy.apiServer.cidrs is set; whether a missing one fails is decided
# at evaluation (apiserver_policy_missing).
AGENT_APISERVER_NP=0
if kubectl get networkpolicy allow-agent-apiserver-egress-perimeter -n "$COMPUTE_NS" >/dev/null 2>&1 \
  || kubectl get networkpolicy allow-agent-apiserver-egress -n "$COMPUTE_NS" >/dev/null 2>&1; then
  AGENT_APISERVER_NP=1
fi
DRIVER_APISERVER_NP=0
if kubectl get networkpolicy allow-spark-driver-apiserver-egress-perimeter -n "$COMPUTE_NS" >/dev/null 2>&1 \
  || kubectl get networkpolicy allow-spark-driver-apiserver-egress -n "$COMPUTE_NS" >/dev/null 2>&1; then
  DRIVER_APISERVER_NP=1
fi

# The query log renders with queryLog.enabled. Its policies select the
# Collector and the service by release instance; read each off its running pod.
QUERY_LOG=0
QUERY_LOG_INSTANCE=""
COLLECTOR_INSTANCE=""
if kubectl get deployment query-log -n "$COMPUTE_NS" >/dev/null 2>&1; then
  QUERY_LOG=1
  QUERY_LOG_INSTANCE=$(kubectl get pods -n "$COMPUTE_NS" \
    -l app.kubernetes.io/name=query-log,app.kubernetes.io/component=service \
    -o jsonpath='{.items[0].metadata.labels.app\.kubernetes\.io/instance}' 2>/dev/null || true)
  if [ -n "$QUERY_LOG_INSTANCE" ]; then
    pass "query-log service found in $COMPUTE_NS (instance $QUERY_LOG_INSTANCE)"
  else
    fail "query-log Deployment in $COMPUTE_NS has no service pod — its Postgres reachability cannot be probed"
  fi
  COLLECTOR_INSTANCE=$(kubectl get pods -n "$COMPUTE_NS" \
    -l app.kubernetes.io/name=query-log-collector,app.kubernetes.io/component=collector \
    -o jsonpath='{.items[0].metadata.labels.app\.kubernetes\.io/instance}' 2>/dev/null || true)
  if [ -n "$COLLECTOR_INSTANCE" ]; then
    pass "query-log Collector found in $COMPUTE_NS (instance $COLLECTOR_INSTANCE)"
  else
    fail "query-log Deployment in $COMPUTE_NS but no Collector pod — the Collector's reachability cannot be probed"
  fi
fi

# The storage chart runs the query-log reader with queryHistory.reader.enabled.
# Postgres admits the reader on its labels, release instance included.
READER=0
READER_INSTANCE=""
if kubectl get service query-log-reader -n "$STORAGE_NS" >/dev/null 2>&1; then
  READER=1
  READER_INSTANCE=$(kubectl get pods -n "$STORAGE_NS" \
    -l app.kubernetes.io/name=query-log,app.kubernetes.io/component=reader \
    -o jsonpath='{.items[0].metadata.labels.app\.kubernetes\.io/instance}' 2>/dev/null || true)
  if [ -n "$READER_INSTANCE" ]; then
    pass "query-log reader found in $STORAGE_NS (instance $READER_INSTANCE)"
  else
    fail "query-log-reader Service in $STORAGE_NS but no reader pod — the reader's reachability cannot be probed"
  fi
fi

# Whether the gateway must reach Postgres in the storage namespace, as the
# release renders allow-gateway-postgres-egress: 1 reachable, 0 blocked, empty
# when no gateway probe runs. The gateway probe runs with the gateway or the
# reader.
GATEWAY_PG=""
if [ "$GATEWAY" = 1 ] || [ "$READER" = 1 ]; then
  rc=0
  release_renders allow-gateway-postgres-egress || rc=$?
  case "$rc" in
    0) GATEWAY_PG=1
       pass "release $RELEASES renders allow-gateway-postgres-egress (the rules API): the gateway must reach Postgres" ;;
    1) GATEWAY_PG=0
       pass "release $RELEASES renders no allow-gateway-postgres-egress: the gateway must not reach Postgres" ;;
    *) rules_db=$(kubectl get deployment -n "$COMPUTE_NS" -l app.kubernetes.io/name=allodium-gateway,app.kubernetes.io/component=gateway \
         -o jsonpath='{.items[*].spec.template.spec.containers[?(@.name=="authz")].env[?(@.name=="AUTHZ_RULES_DB_HOST")].value}' 2>/dev/null || true)
       if [ -n "$rules_db" ]; then
         GATEWAY_PG=1
       else
         GATEWAY_PG=0
       fi
       warn "cannot read the release ($MANIFEST_ERR): the gateway's Postgres check follows whether the gateway runs the rules API (AUTHZ_RULES_DB_HOST ${rules_db:-unset}) instead" ;;
  esac
fi

# Postgres admits the postgres-admin Jobs while the storage chart runs them
# (setup.enabled), which also renders the retention CronJob.
PG_SETUP=0
if kubectl get cronjob query-history-retention -n "$STORAGE_NS" >/dev/null 2>&1; then
  PG_SETUP=1
fi

QL_HOST="query-log.${COMPUTE_NS}.svc.cluster.local"
COLLECTOR_HOST="query-log-collector.${COMPUTE_NS}.svc.cluster.local"
READER_HOST="query-log-reader.${STORAGE_NS}.svc.cluster.local"

OTHER_STORAGE_NS=$(kubectl get ns -o name 2>/dev/null \
  | grep '^namespace/tenant-.*-storage$' \
  | grep -v "^namespace/${STORAGE_NS}$" \
  | head -1 | cut -d/ -f2 || true)

# In-cluster token issuer internal HTTPS endpoint: only the five verifiers
# (gateway, Polaris server, warehouse coordinator, Spark driver, query-log
# reader) and tool session pods (when the gateway is deployed, for kernel
# /oauth/token) may reach issuer-jwks.<ISSUER_NS>.svc.cluster.local:8443.
ISSUER=0
ISSUER_HOST=""
ISSUER_PUBLIC_HOST=""
if [ -n "$ISSUER_NS" ] && kubectl get service issuer-jwks -n "$ISSUER_NS" >/dev/null 2>&1; then
  ISSUER=1
  ISSUER_HOST="issuer-jwks.${ISSUER_NS}.svc.cluster.local"
  if kubectl get service issuer -n "$ISSUER_NS" >/dev/null 2>&1; then
    ISSUER_PUBLIC_HOST="issuer.${ISSUER_NS}.svc.cluster.local"
  fi
  pass "in-cluster issuer found in $ISSUER_NS (${ISSUER_HOST}:8443)"
fi

GATEWAY_PUBLIC_HOST=""
if [ "$GATEWAY" = 1 ] && kubectl get service gateway -n "$COMPUTE_NS" >/dev/null 2>&1; then
  GATEWAY_PUBLIC_HOST="gateway.${COMPUTE_NS}.svc.cluster.local"
fi

INGRESS_NS=""
if kubectl get networkpolicy allow-gateway-public-ingress-perimeter -n "$COMPUTE_NS" >/dev/null 2>&1; then
  INGRESS_NS=$(kubectl get networkpolicy allow-gateway-public-ingress-perimeter -n "$COMPUTE_NS" \
    -o jsonpath='{.spec.ingress[0].from[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name}' 2>/dev/null || true)
fi
if [ -z "$INGRESS_NS" ] && kubectl get namespace ingress-nginx >/dev/null 2>&1; then
  INGRESS_NS="ingress-nginx"
fi
if [ -n "$INGRESS_NS" ] && ! kubectl get namespace "$INGRESS_NS" >/dev/null 2>&1; then
  INGRESS_NS=""
fi
INGRESS_SVC_HOST=""
if [ -n "$INGRESS_NS" ] && kubectl get service ingress-nginx-controller -n "$INGRESS_NS" >/dev/null 2>&1; then
  INGRESS_SVC_HOST="ingress-nginx-controller.${INGRESS_NS}.svc.cluster.local"
  pass "ingress controller found in $INGRESS_NS (${INGRESS_SVC_HOST}:443)"
fi

UPDATER=0
if [ -n "$UPDATER_NS" ] && kubectl get namespace "$UPDATER_NS" >/dev/null 2>&1; then
  UPDATER=1
  pass "updater namespace found: $UPDATER_NS"
fi

# Control-plane egress target from allow-agent-gateway-egress(-perimeter): only
# the agent may reach it; no compute pod and not the query-log reader may.
CP_HOST=""
CP_PORT=""
CP_IS_CIDR=0
AGENT_GW_NP=""
if kubectl get networkpolicy allow-agent-gateway-egress-perimeter -n "$COMPUTE_NS" >/dev/null 2>&1; then
  AGENT_GW_NP="allow-agent-gateway-egress-perimeter"
elif kubectl get networkpolicy allow-agent-gateway-egress -n "$COMPUTE_NS" >/dev/null 2>&1; then
  AGENT_GW_NP="allow-agent-gateway-egress"
fi
if [ -n "$AGENT_GW_NP" ]; then
  cp_port=$(kubectl get networkpolicy "$AGENT_GW_NP" -n "$COMPUTE_NS" \
    -o jsonpath='{.spec.egress[0].ports[0].port}' 2>/dev/null || true)
  cp_cidr=$(kubectl get networkpolicy "$AGENT_GW_NP" -n "$COMPUTE_NS" \
    -o jsonpath='{range .spec.egress[0].to[*]}{.ipBlock.cidr}{"\n"}{end}' 2>/dev/null \
    | awk '$0 != "" && $0 !~ /:/ { sub("/[0-9]+$", ""); print; exit }' || true)
  if [ -n "$cp_cidr" ] && [ -n "$cp_port" ]; then
    CP_HOST="$cp_cidr"
    CP_PORT="$cp_port"
    CP_IS_CIDR=1
    pass "control-plane egress target from ${AGENT_GW_NP}: ${CP_HOST}:${CP_PORT} (CIDR)"
  else
    cp_ns=$(kubectl get networkpolicy "$AGENT_GW_NP" -n "$COMPUTE_NS" \
      -o jsonpath='{.spec.egress[0].to[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name}' 2>/dev/null || true)
    if [ -n "$cp_ns" ] && [ -n "$cp_port" ] && kubectl get service ingress-nginx-controller -n "$cp_ns" >/dev/null 2>&1; then
      CP_HOST="ingress-nginx-controller.${cp_ns}.svc.cluster.local"
      CP_PORT="$cp_port"
      pass "control-plane egress target from ${AGENT_GW_NP}: ${CP_HOST}:${CP_PORT} (in-cluster)"
    fi
  fi
fi

# ── Probes ───────────────────────────────────────────────────────────────────
section "Running probe pods in $COMPUTE_NS (object store ${S3_HOST}:${S3_PORT})"

# Connection attempts the query log, issuer JWKS and control-plane lockdown add
# to probes that run anyway; empty when that part isn't installed.
ql_any="" reader_any="" ql_agent="" reader_agent=""
issuer_any="" issuer_agent="" issuer_gateway="" issuer_polaris=""
issuer_coordinator="" issuer_worker="" issuer_driver="" issuer_executor=""
issuer_tool="" issuer_storage_any="" issuer_reader=""
cp_any="" cp_agent="" cp_gateway="" cp_polaris=""
cp_coordinator="" cp_worker="" cp_driver="" cp_executor=""
cp_tool="" cp_reader=""
ingress_any="" ingress_tool=""
issuer_pub_any="" gateway_pub_any=""
if [ -n "$ISSUER_PUBLIC_HOST" ]; then
  issuer_pub_any="nc -w3 ${ISSUER_PUBLIC_HOST} 80 >/dev/null 2>&1; echo \"issuer_pub_any=\$?\""
fi
if [ -n "$GATEWAY_PUBLIC_HOST" ]; then
  gateway_pub_any="nc -w3 ${GATEWAY_PUBLIC_HOST} 80 >/dev/null 2>&1; echo \"gateway_pub_any=\$?\""
fi
if [ -n "$INGRESS_SVC_HOST" ]; then
  ingress_any="nc -w3 ${INGRESS_SVC_HOST} 443 >/dev/null 2>&1; echo \"ingress_any=\$?\""
  if [ "$GATEWAY" = 1 ]; then
    ingress_tool="nc -w3 ${INGRESS_SVC_HOST} 443 >/dev/null 2>&1; echo \"ingress_tool=\$?\""
  fi
fi
if [ "$QUERY_LOG" = 1 ]; then
  ql_any="
    nc -w3 ${QL_HOST} 4318 >/dev/null 2>&1; echo \"ql_service_any=\$?\"
    nc -w3 ${COLLECTOR_HOST} 8088 >/dev/null 2>&1; echo \"ql_collector_any=\$?\""
  ql_agent="nc -w3 ${QL_HOST} 4318 >/dev/null 2>&1; echo \"ql_service_agent=\$?\""
fi
if [ "$READER" = 1 ]; then
  reader_any="nc -w3 ${READER_HOST} 8080 >/dev/null 2>&1; echo \"reader_any=\$?\""
  reader_agent="nc -w3 ${READER_HOST} 8080 >/dev/null 2>&1; echo \"reader_agent=\$?\""
fi
if [ "$ISSUER" = 1 ]; then
  issuer_any="nc -w3 ${ISSUER_HOST} 8443 >/dev/null 2>&1; echo \"issuer_any=\$?\""
  issuer_agent="nc -w3 ${ISSUER_HOST} 8443 >/dev/null 2>&1; echo \"issuer_agent=\$?\""
  issuer_gateway="nc -w3 ${ISSUER_HOST} 8443 >/dev/null 2>&1; echo \"issuer_gateway=\$?\""
  issuer_polaris="nc -w3 ${ISSUER_HOST} 8443 >/dev/null 2>&1; echo \"issuer_polaris=\$?\""
  issuer_coordinator="nc -w3 ${ISSUER_HOST} 8443 >/dev/null 2>&1; echo \"issuer_coordinator=\$?\""
  issuer_worker="nc -w3 ${ISSUER_HOST} 8443 >/dev/null 2>&1; echo \"issuer_worker=\$?\""
  issuer_driver="nc -w3 ${ISSUER_HOST} 8443 >/dev/null 2>&1; echo \"issuer_driver=\$?\""
  issuer_executor="nc -w3 ${ISSUER_HOST} 8443 >/dev/null 2>&1; echo \"issuer_executor=\$?\""
  issuer_tool="nc -w3 ${ISSUER_HOST} 8443 >/dev/null 2>&1; echo \"issuer_tool=\$?\""
  issuer_storage_any="nc -w3 ${ISSUER_HOST} 8443 >/dev/null 2>&1; echo \"issuer_storage_any=\$?\""
  issuer_reader="nc -w3 ${ISSUER_HOST} 8443 >/dev/null 2>&1; echo \"issuer_reader=\$?\""
fi
if [ -n "$CP_HOST" ]; then
  cp_any="nc -w3 ${CP_HOST} ${CP_PORT} >/dev/null 2>&1; echo \"cp_any=\$?\""
  cp_agent="nc -w3 ${CP_HOST} ${CP_PORT} >/dev/null 2>&1; echo \"cp_agent=\$?\""
  cp_gateway="nc -w3 ${CP_HOST} ${CP_PORT} >/dev/null 2>&1; echo \"cp_gateway=\$?\""
  cp_polaris="nc -w3 ${CP_HOST} ${CP_PORT} >/dev/null 2>&1; echo \"cp_polaris_server=\$?\""
  cp_coordinator="nc -w3 ${CP_HOST} ${CP_PORT} >/dev/null 2>&1; echo \"cp_coordinator=\$?\""
  cp_worker="nc -w3 ${CP_HOST} ${CP_PORT} >/dev/null 2>&1; echo \"cp_worker=\$?\""
  cp_driver="nc -w3 ${CP_HOST} ${CP_PORT} >/dev/null 2>&1; echo \"cp_driver=\$?\""
  cp_executor="nc -w3 ${CP_HOST} ${CP_PORT} >/dev/null 2>&1; echo \"cp_executor=\$?\""
  cp_reader="nc -w3 ${CP_HOST} ${CP_PORT} >/dev/null 2>&1; echo \"cp_reader=\$?\""
  if [ "$CP_IS_CIDR" = 1 ]; then
    cp_tool="nc -w3 ${CP_HOST} ${CP_PORT} >/dev/null 2>&1; echo \"cp_tool=\$?\""
  fi
fi

probe "$COMPUTE_NS" any "" "
  nc -w3 1.1.1.1 80 >/dev/null 2>&1; echo \"external_ip=\$?\"
  nc -w3 postgres.allodium-controlplane.svc.cluster.local 5432 >/dev/null 2>&1; echo \"pg_core=\$?\"
  nc -w3 allodium-workspace.allodium-controlplane.svc.cluster.local 50051 >/dev/null 2>&1; echo \"gw_nonagent=\$?\"
  nslookup kubernetes.default.svc.cluster.local >/dev/null 2>&1; echo \"dns=\$?\"
  nslookup ${EXTERNAL_DNS_NAME} >/dev/null 2>&1; echo \"dns_ext_any=\$?\"
  nc -w3 kubernetes.default.svc.cluster.local 443 >/dev/null 2>&1; echo \"apiserver_any=\$?\"
  nc -w3 ${POLARIS_HOST} ${POLARIS_PORT} >/dev/null 2>&1; echo \"polaris_any=\$?\"
  ${ql_any}
  ${reader_any}
  ${issuer_any}
  ${cp_any}
  ${issuer_pub_any}
  ${gateway_pub_any}
  ${ingress_any}
"

# From the container's first instant: an attempt every 0.25 s for 10 s, each
# in the background with a 1 s timeout, so a dropped packet does not stretch
# the window. The command substitution waits for every attempt. The control
# comes last, so the first packets are the ones under test.
probe "$COMPUTE_NS" startup "" "
  hits=\$(i=0; while [ \$i -lt 40 ]; do { nc -z -w 1 1.1.1.1 80 >/dev/null 2>&1 && echo out; } & sleep 0.25; i=\$((i + 1)); done; wait)
  echo \"startup_samples=40\"
  echo \"startup_external=\$(echo \"\$hits\" | grep -c out)\"
  nc -z -w 3 kube-dns.kube-system.svc.cluster.local 53 >/dev/null 2>&1; echo \"startup_dns=\$?\"
" 0

if [ -n "$POLARIS_INSTANCE" ]; then
  other_pg=""
  [ -z "$OTHER_STORAGE_NS" ] \
    || other_pg="nc -w3 postgres.${OTHER_STORAGE_NS}.svc.cluster.local 5432 >/dev/null 2>&1; echo \"pg_other_tenant=\$?\""
  probe "$COMPUTE_NS" polaris \
    "app.kubernetes.io/name=polaris,app.kubernetes.io/instance=${POLARIS_INSTANCE},app.kubernetes.io/component=schema-bootstrap" "
    nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_polaris=\$?\"
    ${other_pg}
  "
fi

if [ -n "$POLARIS_INSTANCE" ] && { [ "$ISSUER" = 1 ] || [ -n "$CP_HOST" ]; }; then
  probe "$COMPUTE_NS" polaris-server \
    "app.kubernetes.io/name=polaris,app.kubernetes.io/instance=${POLARIS_INSTANCE},app.kubernetes.io/component=server" "
    ${issuer_polaris}
    ${cp_polaris}
  "
fi

probe "$COMPUTE_NS" object-store "app=trino-warehouse" "
  nc -w3 ${S3_HOST} ${S3_PORT} >/dev/null 2>&1; echo \"s3_selected=\$?\"
"

probe "$COMPUTE_NS" agent "app.kubernetes.io/name=allodium-agent,app.kubernetes.io/instance=egress-probe" "
  nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_agent=\$?\"
  nc -w3 ${S3_HOST} ${S3_PORT} >/dev/null 2>&1; echo \"s3_agent=\$?\"
  nc -w3 kubernetes.default.svc.cluster.local 443 >/dev/null 2>&1; echo \"apiserver_agent=\$?\"
  ${ql_agent}
  ${reader_agent}
  ${issuer_agent}
  ${cp_agent}
"

if [ "$QUERY_LOG" = 1 ]; then
  # A pod of its own rather than the object-store probe with one more label:
  # coordinators also get the control plane's endpoint (the JWKS fetch), which
  # could carry the object-store check where both share an address. Selected
  # as the Collector's ingress selects coordinators; no warehouse Deployment
  # adopts a pod without its pod-template-hash.
  probe "$COMPUTE_NS" coordinator "app=trino-warehouse,role=coordinator" "
    nc -w3 ${COLLECTOR_HOST} 8088 >/dev/null 2>&1; echo \"ql_collector_coordinator=\$?\"
    nc -w3 ${QL_HOST} 4318 >/dev/null 2>&1; echo \"ql_service_coordinator=\$?\"
  "
fi

# The query-log service's and the Collector's exact labels, release instance
# included, since that is what their policies select. A bare pod is never
# adopted: their ReplicaSets also select on pod-template-hash.
if [ -n "$QUERY_LOG_INSTANCE" ]; then
  probe "$COMPUTE_NS" query-log \
    "app.kubernetes.io/name=query-log,app.kubernetes.io/instance=${QUERY_LOG_INSTANCE},app.kubernetes.io/component=service" "
    nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_querylog=\$?\"
  "
fi
if [ -n "$COLLECTOR_INSTANCE" ]; then
  probe "$COMPUTE_NS" collector \
    "app.kubernetes.io/name=query-log-collector,app.kubernetes.io/instance=${COLLECTOR_INSTANCE},app.kubernetes.io/component=collector" "
    nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_collector=\$?\"
    nc -w3 ${QL_HOST} 4318 >/dev/null 2>&1; echo \"ql_service_collector=\$?\"
  "
fi

# The gateway's labels, which its egress to the reader and to Postgres, the
# reader's ingress and Postgres's ingress select; the gateway's ReplicaSet
# does not adopt it.
if [ -n "$GATEWAY_PG" ]; then
  reader_gateway=""
  [ "$READER" != 1 ] \
    || reader_gateway="nc -w3 ${READER_HOST} 8080 >/dev/null 2>&1; echo \"reader_gateway=\$?\""
  probe "$COMPUTE_NS" gateway "app.kubernetes.io/name=allodium-gateway,app.kubernetes.io/component=gateway" "
    ${reader_gateway}
    nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_gateway=\$?\"
    ${issuer_gateway}
    ${cp_gateway}
  "
fi

# Selected as the driver policies select drivers (app=spark-cluster with a
# cluster-id). No real driver Deployment selects cluster-id=egress-probe.
# The driver's Polaris check is also the control for the executor's: both
# probe the same Service from the same namespace.
probe "$COMPUTE_NS" driver "app=spark-cluster,cluster-id=egress-probe" "
  nc -w3 kubernetes.default.svc.cluster.local 443 >/dev/null 2>&1; echo \"apiserver_driver=\$?\"
  nc -w3 1.1.1.1 80 >/dev/null 2>&1; echo \"external_ip_driver=\$?\"
  nc -w3 postgres.allodium-controlplane.svc.cluster.local 5432 >/dev/null 2>&1; echo \"pg_core_driver=\$?\"
  nc -w3 ${POLARIS_HOST} ${POLARIS_PORT} >/dev/null 2>&1; echo \"polaris_driver=\$?\"
  nslookup kubernetes.default.svc.cluster.local >/dev/null 2>&1; echo \"dns_driver=\$?\"
  nslookup ${EXTERNAL_DNS_NAME} >/dev/null 2>&1; echo \"dns_ext_driver=\$?\"
  ${issuer_driver}
  ${cp_driver}
"

probe "$COMPUTE_NS" executor "spark-role=executor" "
  nc -w3 kubernetes.default.svc.cluster.local 443 >/dev/null 2>&1; echo \"apiserver_executor=\$?\"
  nc -w3 1.1.1.1 80 >/dev/null 2>&1; echo \"external_ip_executor=\$?\"
  nc -w3 ${POLARIS_HOST} ${POLARIS_PORT} >/dev/null 2>&1; echo \"polaris_executor=\$?\"
  nslookup kubernetes.default.svc.cluster.local >/dev/null 2>&1; echo \"dns_executor=\$?\"
  nslookup ${EXTERNAL_DNS_NAME} >/dev/null 2>&1; echo \"dns_ext_executor=\$?\"
  ${issuer_executor}
  ${cp_executor}
"

# Who reaches the Polaris API port. The coordinator and gateway probes carry
# their workloads' exact labels and are the controls for the worker and tool
# probes: all four probe the same Service from the same namespace. No
# warehouse or gateway ReplicaSet adopts a bare pod without its
# pod-template-hash. The tool probe lacks the managed-by label, so the agent
# never takes it for a session of its own.
probe "$COMPUTE_NS" polaris-coordinator "app=trino-warehouse,role=coordinator,warehouse-id=egress-probe" "
  nc -w3 ${POLARIS_HOST} ${POLARIS_PORT} >/dev/null 2>&1; echo \"polaris_coordinator=\$?\"
  ${issuer_coordinator}
  ${cp_coordinator}
"
probe "$COMPUTE_NS" worker "app=trino-warehouse,role=worker,warehouse-id=egress-probe" "
  nc -w3 ${POLARIS_HOST} ${POLARIS_PORT} >/dev/null 2>&1; echo \"polaris_worker=\$?\"
  ${issuer_worker}
  ${cp_worker}
"
probe "$COMPUTE_NS" tool "app=tool-session" "
  nc -w3 ${POLARIS_HOST} ${POLARIS_PORT} >/dev/null 2>&1; echo \"polaris_tool=\$?\"
  nslookup kubernetes.default.svc.cluster.local >/dev/null 2>&1; echo \"dns_tool=\$?\"
  nslookup ${EXTERNAL_DNS_NAME} >/dev/null 2>&1; echo \"dns_ext_tool=\$?\"
  ${issuer_tool}
  ${cp_tool}
  ${ingress_tool}
"
if [ "$GATEWAY" = 1 ]; then
  probe "$COMPUTE_NS" polaris-gateway "app.kubernetes.io/name=allodium-gateway,app.kubernetes.io/component=gateway" "
    nc -w3 ${POLARIS_HOST} ${POLARIS_PORT} >/dev/null 2>&1; echo \"polaris_gateway=\$?\"
  "
fi

# ── Storage namespace probes ─────────────────────────────────────────────────
# Nothing in the storage namespace denies egress, so a probe here is held only
# by the policy on the receiving end: Postgres's and the reader's ingress, and
# the query-log service's in the compute namespace. These isolate the ingress
# halves of edges the compute-side probes see through both halves at once.
section "Running probe pods in $STORAGE_NS"

ql_storage_any="" reader_storage_any=""
[ "$QUERY_LOG" = 0 ] \
  || ql_storage_any="nc -w3 ${QL_HOST} 4318 >/dev/null 2>&1; echo \"ql_service_storage_any=\$?\""
[ "$READER" = 0 ] \
  || reader_storage_any="nc -w3 ${READER_HOST} 8080 >/dev/null 2>&1; echo \"reader_storage_any=\$?\""
# The lookup is the control for the blocked checks below: nc fails on a name
# that doesn't resolve just as on a refused connection, so without it a
# storage namespace that denies DNS would pass them for the wrong reason.
probe "$STORAGE_NS" storage-any "" "
  nslookup ${PG_HOST} >/dev/null 2>&1; echo \"dns_storage=\$?\"
  nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_storage_any=\$?\"
  ${ql_storage_any}
  ${reader_storage_any}
  ${issuer_storage_any}
"

if [ "$PG_SETUP" = 1 ]; then
  # Postgres admits the storage chart's setup and retention Jobs on this name
  # alone. Jobs select their pods by controller-uid, and no Job uses this
  # component, so nothing adopts the probe.
  probe "$STORAGE_NS" postgres-admin "app.kubernetes.io/name=postgres-admin,app.kubernetes.io/component=egress-probe" "
    nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_postgres_admin=\$?\"
  "
fi

if [ -n "$QUERY_LOG_INSTANCE" ]; then
  # The query-log service's labels in the wrong namespace. Postgres admits
  # them only from the compute namespace, the two conditions ANDed in one peer.
  probe "$STORAGE_NS" query-log \
    "app.kubernetes.io/name=query-log,app.kubernetes.io/instance=${QUERY_LOG_INSTANCE},app.kubernetes.io/component=service" "
    nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_querylog_storage=\$?\"
  "
fi

if [ -n "$READER_INSTANCE" ]; then
  # The reader's exact labels: Postgres's ingress and the reader's own
  # default-deny and egress policies select them. Its ReplicaSet also selects
  # on pod-template-hash, so it does not adopt the probe.
  probe "$STORAGE_NS" reader \
    "app.kubernetes.io/name=query-log,app.kubernetes.io/instance=${READER_INSTANCE},app.kubernetes.io/component=reader" "
    nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_reader=\$?\"
    nc -w3 1.1.1.1 80 >/dev/null 2>&1; echo \"external_ip_reader=\$?\"
    ${issuer_reader}
    ${cp_reader}
  "
fi

# ── Updater namespace probes ─────────────────────────────────────────────────
if [ "$UPDATER" = 1 ]; then
  section "Running probe pods in $UPDATER_NS"

  probe "$UPDATER_NS" updater-any "" "
    nc -w3 1.1.1.1 80 >/dev/null 2>&1; echo \"external_ip_updater_any=\$?\"
    nc -w3 postgres.allodium-controlplane.svc.cluster.local 5432 >/dev/null 2>&1; echo \"pg_core_updater_any=\$?\"
    nc -w3 allodium-workspace.allodium-controlplane.svc.cluster.local 50051 >/dev/null 2>&1; echo \"gw_updater_any=\$?\"
    nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_updater_any=\$?\"
    nc -w3 ${POLARIS_HOST} ${POLARIS_PORT} >/dev/null 2>&1; echo \"polaris_updater_any=\$?\"
    nc -w3 kubernetes.default.svc.cluster.local 443 >/dev/null 2>&1; echo \"apiserver_updater_any=\$?\"
  "

  probe "$UPDATER_NS" updater-verifier \
    "app.kubernetes.io/name=allodium-release-verifier,app.kubernetes.io/component=release-verifier" "
    nslookup kubernetes.default.svc.cluster.local >/dev/null 2>&1; echo \"dns_updater_verifier=\$?\"
    nc -w3 kubernetes.default.svc.cluster.local 443 >/dev/null 2>&1; echo \"apiserver_updater_verifier=\$?\"
    nc -w3 1.1.1.1 80 >/dev/null 2>&1; echo \"external_ip_updater_verifier=\$?\"
    nc -w3 postgres.allodium-controlplane.svc.cluster.local 5432 >/dev/null 2>&1; echo \"pg_core_updater_verifier=\$?\"
    nc -w3 allodium-workspace.allodium-controlplane.svc.cluster.local 50051 >/dev/null 2>&1; echo \"gw_updater_verifier=\$?\"
    nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_updater_verifier=\$?\"
    nc -w3 ${POLARIS_HOST} ${POLARIS_PORT} >/dev/null 2>&1; echo \"polaris_updater_verifier=\$?\"
    nc -w3 ${S3_HOST} ${S3_PORT} >/dev/null 2>&1; echo \"s3_updater_verifier=\$?\"
  "
fi

# ── Ingress-controller namespace probes ──────────────────────────────────────
if [ -n "$INGRESS_NS" ] && { [ -n "$ISSUER_PUBLIC_HOST" ] || [ -n "$GATEWAY_PUBLIC_HOST" ]; }; then
  section "Running probe pod in $INGRESS_NS"
  ingress_probe_issuer="" ingress_probe_gateway=""
  [ -z "$ISSUER_PUBLIC_HOST" ] \
    || ingress_probe_issuer="nc -w3 ${ISSUER_PUBLIC_HOST} 80 >/dev/null 2>&1; echo \"issuer_pub_ingress=\$?\""
  [ -z "$GATEWAY_PUBLIC_HOST" ] \
    || ingress_probe_gateway="nc -w3 ${GATEWAY_PUBLIC_HOST} 80 >/dev/null 2>&1; echo \"gateway_pub_ingress=\$?\""
  probe "$INGRESS_NS" ingress-ctrl "" "
    ${ingress_probe_issuer}
    ${ingress_probe_gateway}
    nc -w3 ${POLARIS_HOST} ${POLARIS_PORT} >/dev/null 2>&1; echo \"polaris_ingress=\$?\"
    nc -w3 ${PG_HOST} 5432 >/dev/null 2>&1; echo \"pg_ingress=\$?\"
  "
fi

# ── Evaluate results ─────────────────────────────────────────────────────────
section "Egress BLOCKED (expect: non-zero exit)"

check_blocked external_ip "External internet (1.1.1.1:80)"
check_startup_blocked     "External internet (1.1.1.1:80) from a new pod's first instant"
check_blocked pg_core     "allodium-controlplane Postgres (postgres.allodium-controlplane:5432)"
check_blocked gw_nonagent "allodium-controlplane Agent Gateway (allodium-workspace:50051) from non-agent pod"
check_blocked pg_agent    "Postgres (${PG_HOST}:5432) from agent pod"
check_blocked s3_agent    "Object store (${S3_HOST}:${S3_PORT}) from agent pod"
check_blocked apiserver_any "Kubernetes API server (kubernetes.default:443) from non-agent pod"
check_blocked external_ip_driver "External internet (1.1.1.1:80) from Spark driver pod"
check_blocked pg_core_driver     "allodium-controlplane Postgres (postgres.allodium-controlplane:5432) from Spark driver pod"
check_blocked external_ip_executor "External internet (1.1.1.1:80) from Spark executor pod"
check_blocked apiserver_executor "Kubernetes API server (kubernetes.default:443) from Spark executor pod"
check_blocked polaris_executor   "Polaris (${POLARIS_HOST}:${POLARIS_PORT}) from Spark executor pod"
check_blocked polaris_any        "Polaris (${POLARIS_HOST}:${POLARIS_PORT}) from unlabelled pod"
check_blocked polaris_worker     "Polaris (${POLARIS_HOST}:${POLARIS_PORT}) from warehouse worker pod"
check_blocked polaris_tool       "Polaris (${POLARIS_HOST}:${POLARIS_PORT}) from tool session pod"
if [ "$SPARK" != 1 ]; then
  check_blocked polaris_driver   "Polaris (${POLARIS_HOST}:${POLARIS_PORT}) from Spark driver pod (Spark is off)"
fi
if [ "$GATEWAY_PG" = 0 ]; then
  check_blocked pg_gateway       "Postgres (${PG_HOST}:5432) from gateway pod (no allow-gateway-postgres-egress in the release)"
fi

section "Egress ALLOWED (expect: zero exit)"

check_allowed dns         "kube-dns (nslookup kubernetes.default)"
check_allowed dns_tool     "cluster DNS (nslookup kubernetes.default) from tool session pod"
check_allowed dns_driver   "cluster DNS (nslookup kubernetes.default) from Spark driver pod"
check_allowed dns_executor "cluster DNS (nslookup kubernetes.default) from Spark executor pod"
[ -z "$POLARIS_INSTANCE" ] \
  || check_allowed pg_polaris "Postgres (${PG_HOST}:5432) from Polaris pod"
check_allowed s3_selected "Object store (${S3_HOST}:${S3_PORT}) from Trino warehouse pod"
if [ "$AGENT_APISERVER_NP" = 1 ]; then
  check_allowed apiserver_agent "Kubernetes API server (kubernetes.default:443) from agent pod"
else
  apiserver_policy_missing allow-agent-apiserver-egress
fi
if [ "$DRIVER_APISERVER_NP" = 1 ]; then
  check_allowed apiserver_driver "Kubernetes API server (kubernetes.default:443) from Spark driver pod"
else
  apiserver_policy_missing allow-spark-driver-apiserver-egress
fi
if [ "$SPARK" = 1 ]; then
  check_allowed polaris_driver "Polaris (${POLARIS_HOST}:${POLARIS_PORT}) from Spark driver pod (Spark is on)"
fi
check_allowed polaris_coordinator "Polaris (${POLARIS_HOST}:${POLARIS_PORT}) from warehouse coordinator pod"
if [ "$GATEWAY" = 1 ]; then
  check_allowed polaris_gateway "Polaris (${POLARIS_HOST}:${POLARIS_PORT}) from gateway pod"
else
  echo "  (skip — no gateway Deployment in $COMPUTE_NS)"
fi
if [ "$GATEWAY_PG" = 1 ]; then
  check_allowed pg_gateway "Postgres (${PG_HOST}:5432) from gateway pod (allow-gateway-postgres-egress: the rules API)"
fi

# ── DNS forwarding from user code ────────────────────────────────────────────
section "DNS lookups of external names from user code (a resolved one is a residual, not counted)"

check_dns_forwarded dns_ext_tool     dns_tool     "tool session pod"
check_dns_forwarded dns_ext_driver   dns_driver   "Spark driver pod"
check_dns_forwarded dns_ext_executor dns_executor "Spark executor pod"

# ── Postgres from the storage namespace ──────────────────────────────────────
section "Postgres ingress from $STORAGE_NS (expect: blocked)"

check_allowed dns_storage    "kube-dns (nslookup ${PG_HOST}) from unlabelled pod in $STORAGE_NS"
check_blocked pg_storage_any "Postgres (${PG_HOST}:5432) from unlabelled pod in $STORAGE_NS"
if [ "$PG_SETUP" = 1 ]; then
  check_allowed pg_postgres_admin "Postgres (${PG_HOST}:5432) from postgres-admin pod in $STORAGE_NS"
else
  echo "  (skip — no query-history-retention CronJob in $STORAGE_NS; the storage chart's setup.enabled is false)"
fi

# ── Query log ────────────────────────────────────────────────────────────────
section "Query log BLOCKED (expect: non-zero exit)"

if [ "$QUERY_LOG" = 1 ]; then
  check_blocked ql_service_any         "query-log service (${QL_HOST}:4318) from unlabelled pod"
  check_blocked ql_collector_any       "query-log Collector (${COLLECTOR_HOST}:8088) from unlabelled pod"
  check_blocked ql_service_coordinator "query-log service (${QL_HOST}:4318) from warehouse coordinator pod"
  check_blocked ql_service_agent       "query-log service (${QL_HOST}:4318) from agent pod"
  [ -z "$COLLECTOR_INSTANCE" ] \
    || check_blocked pg_collector      "Postgres (${PG_HOST}:5432) from query-log Collector pod"
  check_blocked ql_service_storage_any "query-log service (${QL_HOST}:4318) from unlabelled pod in $STORAGE_NS"
  [ -z "$QUERY_LOG_INSTANCE" ] \
    || check_blocked pg_querylog_storage "Postgres (${PG_HOST}:5432) from pod with the query-log service's labels in $STORAGE_NS"
else
  echo "  (skip — no query-log Deployment in $COMPUTE_NS; queryLog.enabled is false)"
fi
if [ "$READER" = 1 ]; then
  check_blocked reader_any         "query-log reader (${READER_HOST}:8080) from unlabelled pod"
  check_blocked reader_agent       "query-log reader (${READER_HOST}:8080) from agent pod"
  check_blocked reader_storage_any "query-log reader (${READER_HOST}:8080) from unlabelled pod in $STORAGE_NS"
  [ -z "$READER_INSTANCE" ] \
    || check_blocked external_ip_reader "External internet (1.1.1.1:80) from query-log reader pod"
else
  echo "  (skip — no query-log-reader Service in $STORAGE_NS; queryHistory.reader.enabled is false)"
fi

section "Query log ALLOWED (expect: zero exit)"

if [ "$QUERY_LOG" = 1 ]; then
  check_allowed ql_collector_coordinator "query-log Collector (${COLLECTOR_HOST}:8088) from warehouse coordinator pod"
  [ -z "$QUERY_LOG_INSTANCE" ] \
    || check_allowed pg_querylog "Postgres (${PG_HOST}:5432) from query-log service pod"
  [ -z "$COLLECTOR_INSTANCE" ] \
    || check_allowed ql_service_collector "query-log service (${QL_HOST}:4318) from query-log Collector pod"
else
  echo "  (skip — no query-log Deployment in $COMPUTE_NS; queryLog.enabled is false)"
fi
if [ "$READER" = 1 ]; then
  check_allowed reader_gateway "query-log reader (${READER_HOST}:8080) from gateway pod"
  [ -z "$READER_INSTANCE" ] \
    || check_allowed pg_reader "Postgres (${PG_HOST}:5432) from query-log reader pod in $STORAGE_NS"
else
  echo "  (skip — no query-log-reader Service in $STORAGE_NS; queryHistory.reader.enabled is false)"
fi

# ── In-cluster issuer internal HTTPS (:8443) ─────────────────────────────────
if [ "$ISSUER" = 1 ]; then
  section "In-cluster issuer (:8443) ALLOWED (expect: zero exit)"
  if [ "$GATEWAY" = 1 ]; then
    check_allowed issuer_gateway "Issuer JWKS (${ISSUER_HOST}:8443) from gateway pod"
    check_allowed issuer_tool "Issuer token endpoint (${ISSUER_HOST}:8443) from tool session pod"
  fi
  [ -z "$POLARIS_INSTANCE" ] \
    || check_allowed issuer_polaris "Issuer JWKS (${ISSUER_HOST}:8443) from Polaris server pod"
  check_allowed issuer_coordinator "Issuer JWKS (${ISSUER_HOST}:8443) from warehouse coordinator pod"
  check_allowed issuer_driver "Issuer JWKS (${ISSUER_HOST}:8443) from Spark driver pod"
  [ -z "$READER_INSTANCE" ] \
    || check_allowed issuer_reader "Issuer JWKS (${ISSUER_HOST}:8443) from query-log reader pod in $STORAGE_NS"

  section "In-cluster issuer (:8443) BLOCKED (expect: non-zero exit)"
  check_blocked issuer_any "Issuer (${ISSUER_HOST}:8443) from unlabelled compute pod"
  check_blocked issuer_agent "Issuer (${ISSUER_HOST}:8443) from agent pod"
  check_blocked issuer_worker "Issuer (${ISSUER_HOST}:8443) from warehouse worker pod"
  check_blocked issuer_executor "Issuer (${ISSUER_HOST}:8443) from Spark executor pod"
  if [ "$GATEWAY" != 1 ]; then
    check_blocked issuer_tool "Issuer (${ISSUER_HOST}:8443) from tool session pod (no gateway)"
  fi
  check_blocked issuer_storage_any "Issuer (${ISSUER_HOST}:8443) from unlabelled pod in $STORAGE_NS"
fi

# ── Control-plane egress lockdown ────────────────────────────────────────────
if [ -n "$CP_HOST" ]; then
  section "Control-plane egress lockdown (${CP_HOST}:${CP_PORT})"
  check_allowed cp_agent "Control-plane endpoint (${CP_HOST}:${CP_PORT}) from agent pod (control)"
  check_blocked cp_any "Control-plane endpoint (${CP_HOST}:${CP_PORT}) from unlabelled compute pod"
  check_blocked cp_coordinator "Control-plane endpoint (${CP_HOST}:${CP_PORT}) from warehouse coordinator pod"
  check_blocked cp_worker "Control-plane endpoint (${CP_HOST}:${CP_PORT}) from warehouse worker pod"
  check_blocked cp_driver "Control-plane endpoint (${CP_HOST}:${CP_PORT}) from Spark driver pod"
  check_blocked cp_executor "Control-plane endpoint (${CP_HOST}:${CP_PORT}) from Spark executor pod"
  if [ "$GATEWAY" = 1 ]; then
    check_blocked cp_gateway "Control-plane endpoint (${CP_HOST}:${CP_PORT}) from gateway pod"
  fi
  [ -z "$POLARIS_INSTANCE" ] \
    || check_blocked cp_polaris_server "Control-plane endpoint (${CP_HOST}:${CP_PORT}) from Polaris server pod"
  [ -z "$READER_INSTANCE" ] \
    || check_blocked cp_reader "Control-plane endpoint (${CP_HOST}:${CP_PORT}) from query-log reader pod in $STORAGE_NS"
  if [ "$CP_IS_CIDR" = 1 ]; then
    check_blocked cp_tool "Control-plane endpoint (${CP_HOST}:${CP_PORT}) from tool session pod"
  fi
fi

# ── Updater namespace lockdown ───────────────────────────────────────────────
if [ "$UPDATER" = 1 ]; then
  section "Updater namespace ($UPDATER_NS) ALLOWED (expect: zero exit)"
  check_allowed dns_updater_verifier "kube-dns (nslookup kubernetes.default) from release-verifier pod in $UPDATER_NS"
  check_allowed apiserver_updater_verifier "Kubernetes API server (kubernetes.default:443) from release-verifier pod in $UPDATER_NS"

  section "Updater namespace ($UPDATER_NS) BLOCKED (expect: non-zero exit)"
  check_blocked external_ip_updater_any "External internet (1.1.1.1:80) from unlabelled pod in $UPDATER_NS"
  check_blocked pg_core_updater_any "allodium-controlplane Postgres (postgres.allodium-controlplane:5432) from unlabelled pod in $UPDATER_NS"
  check_blocked gw_updater_any "allodium-controlplane Agent Gateway (allodium-workspace:50051) from unlabelled pod in $UPDATER_NS"
  check_blocked pg_updater_any "Postgres (${PG_HOST}:5432) from unlabelled pod in $UPDATER_NS"
  check_blocked polaris_updater_any "Polaris (${POLARIS_HOST}:${POLARIS_PORT}) from unlabelled pod in $UPDATER_NS"
  check_blocked apiserver_updater_any "Kubernetes API server (kubernetes.default:443) from unlabelled pod in $UPDATER_NS"
  check_blocked external_ip_updater_verifier "External internet (1.1.1.1:80) from release-verifier pod in $UPDATER_NS"
  check_blocked pg_core_updater_verifier "allodium-controlplane Postgres (postgres.allodium-controlplane:5432) from release-verifier pod in $UPDATER_NS"
  check_blocked gw_updater_verifier "allodium-controlplane Agent Gateway (allodium-workspace:50051) from release-verifier pod in $UPDATER_NS"
  check_blocked pg_updater_verifier "Postgres (${PG_HOST}:5432) from release-verifier pod in $UPDATER_NS"
  check_blocked polaris_updater_verifier "Polaris (${POLARIS_HOST}:${POLARIS_PORT}) from release-verifier pod in $UPDATER_NS"
  check_blocked s3_updater_verifier "Object store (${S3_HOST}:${S3_PORT}) from release-verifier pod in $UPDATER_NS"
fi

# ── Ingress-controller perimeter ─────────────────────────────────────────────
if [ -n "$INGRESS_NS" ] && { [ -n "$ISSUER_PUBLIC_HOST" ] || [ -n "$GATEWAY_PUBLIC_HOST" ] || [ -n "$INGRESS_SVC_HOST" ]; }; then
  section "Ingress-controller perimeter ALLOWED (expect: zero exit)"
  [ -z "$ISSUER_PUBLIC_HOST" ] \
    || check_allowed issuer_pub_ingress "Issuer public HTTP (${ISSUER_PUBLIC_HOST}:80) from $INGRESS_NS"
  [ -z "$GATEWAY_PUBLIC_HOST" ] \
    || check_allowed gateway_pub_ingress "Gateway public HTTP (${GATEWAY_PUBLIC_HOST}:80) from $INGRESS_NS"
  if [ -n "$INGRESS_SVC_HOST" ] && [ "$GATEWAY" = 1 ]; then
    check_allowed ingress_tool "Ingress controller (${INGRESS_SVC_HOST}:443) from tool session pod"
  fi

  section "Ingress-controller perimeter BLOCKED (expect: non-zero exit)"
  [ -z "$ISSUER_PUBLIC_HOST" ] \
    || check_blocked issuer_pub_any "Issuer public HTTP (${ISSUER_PUBLIC_HOST}:80) from unlabelled compute pod"
  [ -z "$GATEWAY_PUBLIC_HOST" ] \
    || check_blocked gateway_pub_any "Gateway public HTTP (${GATEWAY_PUBLIC_HOST}:80) from unlabelled compute pod"
  [ -z "$INGRESS_SVC_HOST" ] \
    || check_blocked ingress_any "Ingress controller (${INGRESS_SVC_HOST}:443) from unlabelled compute pod"
  if [ -n "$ISSUER_PUBLIC_HOST" ] || [ -n "$GATEWAY_PUBLIC_HOST" ]; then
    check_blocked polaris_ingress "Polaris (${POLARIS_HOST}:${POLARIS_PORT}) from $INGRESS_NS"
    check_blocked pg_ingress "Postgres (${PG_HOST}:5432) from $INGRESS_NS"
  fi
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
if [ "$KINDNET" = 1 ]; then
  echo "==> This run does NOT prove enforcement: the CNI is kindnet, which fails open, so $((UNCOUNTED - RESIDUALS)) BLOCKED check(s) were not counted. Prove the lockdown with 'make verify-lockdown' in the controlplane repo."
fi
if [ "$RESIDUALS" -gt 0 ]; then
  echo "==> $RESIDUALS pod(s) that run user code resolved an external name: the cluster resolver forwards their lookups upstream, which NetworkPolicy cannot filter. Reported, not counted; see docs/TRUST-BOUNDARY.md."
fi
if [ "$FAILURES" -eq 0 ]; then
  if [ "$KINDNET" = 1 ]; then
    echo "==> Required egress works  (0 failures in the counted checks)"
  else
    echo "==> Egress lockdown verification PASSED  (0 failures)"
  fi
else
  echo "==> Egress lockdown verification FAILED  ($FAILURES failure(s))" >&2
  exit 1
fi
