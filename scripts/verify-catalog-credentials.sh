#!/usr/bin/env bash
# verify-catalog-credentials.sh — dev/prod-parity guard for the Polaris catalog
# credential mechanism (af9z.22 + af9z.24).
#
# Deploys the data-plane compute umbrella into a throwaway namespace with
# RANDOM, auto-generated catalog credentials — i.e. the PRODUCTION path, NOT the
# pinned dev value — and asserts the whole credential + authorization chain works
# end to end. This catches two classes of regression that a pinned-credential dev
# deploy would hide:
#   1. a consumer silently binding to the well-known dev literal (parity),
#   2. the Trino service principal failing to authenticate, or holding any
#      grant. Each query reads the catalog as its user, so the Trino principal
#      must authenticate (Trino initialises its catalog with it) and be refused
#      everything else.
#
# Usage: scripts/verify-catalog-credentials.sh
#        make verify-catalog-credentials
#
# Requires: a running cluster (make cluster) with a CNI + StorageClass. Uses
# in-memory Polaris so no Postgres is needed. Cleans up on exit.

set -euo pipefail

NS="catalog-cred-verify"
REL="ccv"
CHART="$(dirname "$0")/../deployments/common/allodium-dataplane-compute"
SECRET="polaris-catalog-credentials"

# Lockdown mode. Off by default: NetworkPolicy is disabled and the
# check only proves the credential + authorization chain (fast, CNI-agnostic).
# With LOCKDOWN=1 the umbrella is deployed with networkPolicy.enabled=true — the
# real tenant-deploy egress path — so the bootstrap Job's apiserver PATCH (which
# writes the Trino/Spark credentials) must traverse the default-deny + scoped
# apiserver-egress NetworkPolicies. That turns a regression in the bootstrap/agent
# egress policies into a hard failure here instead of only surfacing on a real
# tenant deploy. Requires a CNI that enforces NetworkPolicy, including on traffic
# from a pod to its own node, for the egress to actually be enforced. kind's
# default CNI (kindnet) fails open: a pod it has not caught up with is not
# policed, and a pod's traffic to its own node, where kind runs the API server,
# never is. So on the shared kind stack a missing apiserver-egress policy does
# not fail here; the lockdown is proven by `make verify-lockdown` in the
# controlplane repo. The apiserver CIDRs are the kubernetes Endpoints'
# addresses.
LOCKDOWN="${LOCKDOWN:-0}"
API_SERVER_CIDRS=()
if [ "$LOCKDOWN" = "1" ]; then
  NP_ENABLED=true
  MODE="NetworkPolicy ENFORCED (lockdown)"
  for ip in $(kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[*].addresses[*].ip}'); do
    case "$ip" in
      *:*) API_SERVER_CIDRS+=("$ip/128") ;;
      *)   API_SERVER_CIDRS+=("$ip/32") ;;
    esac
  done
  [ "${#API_SERVER_CIDRS[@]}" -gt 0 ] || { echo "no Kubernetes API server endpoints found" >&2; exit 1; }
else
  NP_ENABLED=false
  MODE="NetworkPolicy disabled (parity/auth only)"
fi

apply_perimeter_policies() {
  local ip_blocks="" cidr
  for cidr in "${API_SERVER_CIDRS[@]}"; do
    ip_blocks="${ip_blocks}        - ipBlock:
            cidr: ${cidr}
"
  done
  kubectl apply -f - >/dev/null <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress-perimeter
  namespace: ${NS}
spec:
  podSelector: {}
  policyTypes:
    - Egress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress-perimeter
  namespace: ${NS}
spec:
  podSelector: {}
  policyTypes:
    - Ingress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns-egress-perimeter
  namespace: ${NS}
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-polaris-bootstrap-apiserver-egress-perimeter
  namespace: ${NS}
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: polaris
      app.kubernetes.io/component: bootstrap
  policyTypes:
    - Egress
  egress:
    - to:
${ip_blocks}      ports:
        - protocol: TCP
          port: 6443
        - protocol: TCP
          port: 443
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-init-secrets-apiserver-egress-perimeter
  namespace: ${NS}
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: allodium-init-secrets
  policyTypes:
    - Egress
  egress:
    - to:
${ip_blocks}      ports:
        - protocol: TCP
          port: 6443
        - protocol: TCP
          port: 443
EOF
}

pass() { printf "  \033[32mPASS\033[0m  %s\n" "$*"; }
fail() { printf "  \033[31mFAIL\033[0m  %s\n" "$*" >&2; FAILURES=$((FAILURES + 1)); }
section() { echo "" && echo "── $* ──"; }
FAILURES=0

PF_PID=""
cleanup() {
  [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null
  helm uninstall "$REL" -n "$NS" >/dev/null 2>&1 || true
  kubectl delete ns "$NS" --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

section "Deploy compute umbrella with RANDOM catalog credentials (no dev pin) — $MODE"
kubectl create ns "$NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
# Platform charts do not create RBAC or ServiceAccounts (Terraform owns them on
# a real tenant install). Pre-provision the least-privilege Polaris init and
# bootstrap identities that terraform/modules/data-plane/rbac.tf creates.
kubectl apply -n "$NS" -f - >/dev/null <<EOF
apiVersion: v1
kind: ServiceAccount
metadata:
  name: allodium-polaris-creds-init
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: allodium-polaris-creds-init
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["create"]
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["$SECRET"]
    verbs: ["get", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: allodium-polaris-creds-init
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: allodium-polaris-creds-init
subjects:
  - kind: ServiceAccount
    name: allodium-polaris-creds-init
    namespace: "$NS"
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: allodium-polaris-bootstrap
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: allodium-polaris-bootstrap
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["$SECRET"]
    verbs: ["get", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: allodium-polaris-bootstrap
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: allodium-polaris-bootstrap
subjects:
  - kind: ServiceAccount
    name: allodium-polaris-bootstrap
    namespace: "$NS"
EOF
# Polaris reads the object store's keys from this Secret. In-memory persistence
# never touches the object store, so placeholder keys are enough.
kubectl create secret generic object-store-credentials -n "$NS" \
  --from-literal=access-key=verify --from-literal=secret-key=verify \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
if [ "$LOCKDOWN" = "1" ]; then
  apply_perimeter_policies
fi
helm dependency build "$CHART" >/dev/null 2>&1 || true
# catalogCredentials are forced empty (random) so we exercise the production path.
# Spark is enabled on both sides of the umbrella guard so the Spark principal
# provisioning and least-privilege checks below run against a real principal.
helm upgrade --install "$REL" "$CHART" -n "$NS" \
  --set allodium-agent.enabled=false \
  --set allodium-agent.compute.spark.enabled=true \
  --set polaris.spark.principal.enabled=true \
  --set polaris.persistence.type=in-memory \
  --set polaris.waitForPostgres.enabled=false \
  --set polaris.catalogCredentials.rootSecret= \
  --set networkPolicy.enabled=$NP_ENABLED \
  --timeout 5m --wait=false >/dev/null
kubectl wait --for=condition=ready pod -l app.kubernetes.io/name=polaris -n "$NS" --timeout=180s >/dev/null 2>&1 || true

if [ "$LOCKDOWN" = "1" ]; then
  section "Lockdown: egress NetworkPolicies enforce the tenant-deploy path"
  if kubectl get networkpolicy default-deny-egress-perimeter -n "$NS" >/dev/null 2>&1; then
    pass "default-deny-egress-perimeter NetworkPolicy active (egress is actually locked down)"
  else
    fail "default-deny-egress-perimeter NetworkPolicy MISSING — egress not locked down, this run proves nothing"
  fi
  # If this policy is missing, the bootstrap credential PATCH below is blocked
  # and the Trino/Spark credential checks fail — this assertion names the root cause.
  if kubectl get networkpolicy allow-polaris-bootstrap-apiserver-egress-perimeter -n "$NS" >/dev/null 2>&1; then
    pass "allow-polaris-bootstrap-apiserver-egress-perimeter NetworkPolicy present"
  else
    fail "allow-polaris-bootstrap-apiserver-egress-perimeter NetworkPolicy MISSING — bootstrap credential write will be blocked"
  fi
fi

section "Parity: the generated credentials are NOT the dev literal"
ROOT=$(kubectl get secret "$SECRET" -n "$NS" -o jsonpath='{.data.root-credential}' | base64 -d)
if echo "$ROOT" | grep -q "s3cr3t"; then
  fail "root-credential contains the dev literal 's3cr3t' — random path not exercised"
else
  pass "root-credential is randomly generated (not the dev literal)"
fi

# Wait for the bootstrap job to write the Trino credential (Polaris-generated).
TRINO=""
for _ in $(seq 1 60); do
  TRINO=$(kubectl get secret "$SECRET" -n "$NS" -o jsonpath='{.data.trino-credential}' 2>/dev/null | base64 -d 2>/dev/null || true)
  [ -n "$TRINO" ] && break
  sleep 3
done
[ -n "$TRINO" ] && pass "bootstrap job wrote the Trino credential to the Secret" \
              || fail "Trino credential never appeared in the Secret"

SPARK=""
for _ in $(seq 1 60); do
  SPARK=$(kubectl get secret "$SECRET" -n "$NS" -o jsonpath='{.data.spark-credential}' 2>/dev/null | base64 -d 2>/dev/null || true)
  [ -n "$SPARK" ] && break
  sleep 3
done
[ -n "$SPARK" ] && pass "bootstrap job wrote the Spark credential to the Secret" \
              || fail "Spark credential never appeared in the Secret"
if [ -n "$SPARK" ] && [ "${SPARK%%:*}" = "${ROOT%%:*}" ]; then
  fail "Spark authenticates as the ROOT principal — af9z.23 regression"
else
  pass "Spark uses a dedicated principal, not root (af9z.23)"
fi

section "Auth + authorization chain (through a port-forward)"
RID="${ROOT%%:*}"; RS="${ROOT#*:}"
TID="${TRINO%%:*}"; TS="${TRINO#*:}"
SID="${SPARK%%:*}"; SS="${SPARK#*:}"
# Probe from this machine through a port-forward: Polaris admits only its
# engines and the auth gateway (NetworkPolicy), and a port-forward reaches the
# pod through the kubelet rather than the pod network.
PF_PORT="${PF_PORT:-18181}"
kubectl port-forward -n "$NS" svc/polaris "$PF_PORT:8181" >/dev/null 2>&1 &
PF_PID=$!
for _ in $(seq 1 20); do
  curl -s -o /dev/null "http://127.0.0.1:$PF_PORT/" && break
  sleep 0.5
done
probe() {
  A="http://127.0.0.1:$PF_PORT"; M="$A/api/management/v1"
  RC=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$A/api/catalog/v1/oauth/tokens" --data-urlencode grant_type=client_credentials --data-urlencode "client_id=$RID" --data-urlencode "client_secret=$RS" --data-urlencode scope=PRINCIPAL_ROLE:ALL)
  echo "root_auth=$RC"
  TT=$(curl -s -X POST "$A/api/catalog/v1/oauth/tokens" --data-urlencode grant_type=client_credentials --data-urlencode "client_id=$TID" --data-urlencode "client_secret=$TS" --data-urlencode scope=PRINCIPAL_ROLE:ALL | grep -o '"access_token":"[^"]*"' | cut -d'"' -f4)
  [ -n "$TT" ] && echo 'trino_auth=200' || echo 'trino_auth=fail'
  LC=$(curl -s -o /dev/null -w '%{http_code}' -m 10 -H "Authorization: Bearer $TT" "$A/api/catalog/v1/lakehouse/namespaces")
  echo "trino_list_namespaces=$LC"
  RT=$(curl -s -X POST "$A/api/catalog/v1/oauth/tokens" --data-urlencode grant_type=client_credentials --data-urlencode "client_id=$RID" --data-urlencode "client_secret=$RS" --data-urlencode scope=PRINCIPAL_ROLE:ALL | grep -o '"access_token":"[^"]*"' | cut -d'"' -f4)
  # The principal's name, which the umbrella's polaris.trino.principal.clientId
  # sets; Polaris generates the client ID in the credential separately.
  # Counted only from a 200: an error body has no roles in it either, and
  # must not read as "no roles".
  TR_BODY=$(curl -s -m 10 -w '\n%{http_code}' -H "Authorization: Bearer $RT" "$M/principals/${TRINO_PRINCIPAL:-trino}/principal-roles")
  if [ "$(printf '%s\n' "$TR_BODY" | tail -n 1)" = "200" ]; then
    echo "trino_roles=$(printf '%s\n' "$TR_BODY" | sed '$d' | grep -o '"name":"[^"]*"' | wc -l | tr -d ' ')"
  else
    echo "trino_roles=unreadable-http-$(printf '%s\n' "$TR_BODY" | tail -n 1)"
  fi
  ST=$(curl -s -X POST "$A/api/catalog/v1/oauth/tokens" --data-urlencode grant_type=client_credentials --data-urlencode "client_id=$SID" --data-urlencode "client_secret=$SS" --data-urlencode scope=PRINCIPAL_ROLE:ALL | grep -o '"access_token":"[^"]*"' | cut -d'"' -f4)
  [ -n "$ST" ] && echo 'spark_auth=200' || echo 'spark_auth=fail'
  echo "spark_write=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $ST" -H 'Content-Type: application/json' -X POST "$A/api/catalog/v1/lakehouse/namespaces" -d '{"namespace":["ccv_write_probe"]}')"
  echo "spark_admin_denied=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $ST" -H 'Content-Type: application/json' -X POST "$M/principals" -d '{"principal":{"name":"ccv-evil"}}')"
}
RESULT=$(probe 2>/dev/null | grep -E '^(root_auth|trino_auth|trino_list_namespaces|trino_roles|spark_auth|spark_write|spark_admin_denied)=')

echo "$RESULT" | grep -q '^root_auth=200$'            && pass "root principal authenticates (200)"            || fail "root principal auth failed ($(echo "$RESULT" | grep root_auth))"
echo "$RESULT" | grep -q '^trino_auth=200$'           && pass "Trino principal authenticates (200)"           || fail "Trino principal auth failed — af9z.24 regression"
echo "$RESULT" | grep -q '^trino_list_namespaces=403$' && pass "Trino principal refused LIST_NAMESPACES (403 — no grants)" || fail "Trino principal NOT refused LIST_NAMESPACES ($(echo "$RESULT" | grep trino_list_namespaces)) — it holds a grant every user would inherit"
echo "$RESULT" | grep -q '^trino_roles=0$'            && pass "Trino principal holds no principal role"      || fail "Trino principal holds principal roles ($(echo "$RESULT" | grep trino_roles))"
echo "$RESULT" | grep -q '^spark_auth=200$'           && pass "Spark principal authenticates (200)"           || fail "Spark principal auth failed — af9z.23 regression"
echo "$RESULT" | grep -qE '^spark_write=(200|409)$'   && pass "Spark authorized to write (create namespace)"  || fail "Spark write not authorized ($(echo "$RESULT" | grep spark_write)) — af9z.23 grant regression"
echo "$RESULT" | grep -q '^spark_admin_denied=403$'   && pass "Spark denied principal admin (403 — least privilege)" || fail "Spark NOT denied admin ($(echo "$RESULT" | grep spark_admin_denied)) — least-privilege regression"

section "Result"
if [ "$FAILURES" -eq 0 ]; then
  echo "  All catalog-credential parity checks passed."
else
  echo "  $FAILURES check(s) failed." >&2
  exit 1
fi
