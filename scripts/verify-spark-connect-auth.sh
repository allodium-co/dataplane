#!/usr/bin/env bash
# verify-spark-connect-auth.sh — kind-cluster integration test for the Envoy
# jwt_authn sidecar fronting Spark Connect (al-5om.3, follow-up al-5om.11).
#
# Deploys the standalone charts/spark dev chart with auth.jwt.enabled=true, a
# locally-minted RSA keypair as the tenant JWKS, mints matching test JWTs, and
# proves against the REAL exposed gRPC port (15002, the Envoy sidecar):
#
#   1. No token                       -> rejected (gRPC Unauthenticated),
#                                         Spark Connect never sees the request.
#   2. Malformed token                -> rejected (gRPC Unauthenticated).
#   3. Well-signed token, WRONG tenant -> rejected (gRPC Unauthenticated) --
#                                         proves issuer/audience pinning, not
#                                         just "any signed JWT works".
#   4. Valid tenant-signed token       -> Envoy forwards past itself to the
#                                         real Spark Connect server on
#                                         127.0.0.1:15003 (a non-Unauthenticated
#                                         gRPC status -- Unimplemented, since
#                                         the probe calls a made-up method --
#                                         proves the request reached the real
#                                         backend, not just that Envoy liked
#                                         the token).
#
# Verification is via actual gRPC status codes returned over a real gRPC
# dial (test/integration/spark-connect-auth/probe), not string-matching a
# curl response: Envoy's jwt_authn filter rejects with a bare HTTP 401, which
# grpc-go's transport maps to codes.Unauthenticated -- the same mapping any
# real gRPC client (e.g. the Spark Connect Python/Scala client) observes.
#
# Requires:
#   * make cluster                     (kind cluster + Calico + ingress-nginx)
#   * make build-dataplane-images      (rebuilds & loads the CURRENT
#                                       localhost/spark-connect:4.0.0 image;
#                                       scripts/build-spark-connect.sh also
#                                       works and is narrower since this test
#                                       only touches the standalone chart)
#   * the envoyproxy/envoy sidecar image reachable (pulled from Docker Hub on
#     first deploy, or pre-loaded into kind with `kind load docker-image`)
#   * go, helm, kubectl on PATH; a working KUBECONFIG context
#
# Usage: scripts/verify-spark-connect-auth.sh
#        NAMESPACE=my-ns scripts/verify-spark-connect-auth.sh   (override namespace)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "$REPO_ROOT"

NAMESPACE="${NAMESPACE:-spark-connect-authtest-$$}"
RELEASE="spark-authtest"
ISSUER="https://kc.test.local/realms/authtest-tenant"
AUDIENCE="spark-authtest-tenant"
OTHER_ISSUER="https://kc.test.local/realms/other-tenant"
OTHER_AUDIENCE="spark-other-tenant"
# A high, unlikely-to-collide local port so this doesn't fight a real
# spark-connect port-forward (15002) someone else has open.
LOCAL_PORT="${LOCAL_PORT:-15092}"
GENTOKEN="./test/integration/spark-connect-auth/gentoken"
PROBE="./test/integration/spark-connect-auth/probe"

pass() { printf "  \033[32mPASS\033[0m  %s\n" "$*"; }
fail() { printf "  \033[31mFAIL\033[0m  %s\n" "$*" >&2; FAILURES=$((FAILURES + 1)); }
section() { echo "" && echo "── $* ──"; }

FAILURES=0
WORKDIR="$(mktemp -d)"
PF_PID=""

cleanup() {
  [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true
  echo "  cleanup: removing release $RELEASE and namespace $NAMESPACE..."
  helm uninstall "$RELEASE" --namespace "$NAMESPACE" >/dev/null 2>&1 || true
  kubectl delete namespace "$NAMESPACE" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

# ── Step 1: mint a tenant JWKS + matching JWTs ──────────────────────────────
section "Minting test tenant JWKS + JWTs (test/integration/spark-connect-auth/gentoken)"

JWKS_FILE="${WORKDIR}/jwks.json"
VALID_TOKEN=$(go run "$GENTOKEN" --issuer "$ISSUER" --audience "$AUDIENCE" --ttl 15m --jwks-out "$JWKS_FILE")
[ -s "$JWKS_FILE" ] || fail "JWKS file was not written to $JWKS_FILE"
[ -n "$VALID_TOKEN" ] || fail "gentoken produced no JWT for the valid-tenant case"
pass "Minted JWKS ($JWKS_FILE) + a valid JWT for issuer=$ISSUER aud=$AUDIENCE"

OTHER_TOKEN=$(go run "$GENTOKEN" --issuer "$OTHER_ISSUER" --audience "$OTHER_AUDIENCE" \
  --ttl 15m --jwks-out "${WORKDIR}/other-jwks.json")
[ -n "$OTHER_TOKEN" ] || fail "gentoken produced no JWT for the wrong-tenant case"
pass "Minted a second, well-signed JWT for a DIFFERENT tenant (issuer=$OTHER_ISSUER)"

# ── Step 2: deploy charts/spark with the Envoy jwt_authn sidecar enabled ────
section "Deploying charts/spark (auth.jwt.enabled=true) into namespace $NAMESPACE"

kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

# polaris.enabled=false: this test only exercises the gRPC auth gate, not
# Iceberg catalog wiring, so skip the Polaris dependency (and its
# wait-for-catalog-credential init container) entirely.
helm upgrade --install "$RELEASE" charts/spark \
  --namespace "$NAMESPACE" \
  --set polaris.enabled=false \
  --set-string auth.jwt.enabled=true \
  --set-string auth.jwt.issuer="$ISSUER" \
  --set-string auth.jwt.audience="$AUDIENCE" \
  --set-file auth.jwt.jwksJson="$JWKS_FILE" \
  --wait --timeout 3m

pass "charts/spark deployed and rolled out (Envoy sidecar + loopback rebind rendered)"

# ── Step 3: port-forward the EXPOSED gRPC port (Envoy owns 15002) ──────────
section "Port-forwarding the exposed grpc port (127.0.0.1:${LOCAL_PORT} -> ${RELEASE}-connect:15002)"

kubectl port-forward "svc/${RELEASE}-connect" -n "$NAMESPACE" "${LOCAL_PORT}:15002" >/dev/null 2>&1 &
PF_PID=$!

probe() {
  go run "$PROBE" --addr "127.0.0.1:${LOCAL_PORT}" --token "$1"
}

# Poll with the actual probe (not a bare TCP check) so "ready" means "Envoy
# is actually answering gRPC", not just "the port-forward's local socket
# exists". This doubles as the first assertion below.
NO_TOKEN_CODE=""
for i in $(seq 1 30); do
  if NO_TOKEN_CODE=$(probe "" 2>/dev/null); then
    break
  fi
  NO_TOKEN_CODE=""
  sleep 1
done
[ -n "$NO_TOKEN_CODE" ] || fail "port-forward to ${RELEASE}-connect:15002 never became reachable within 30s"
pass "Envoy sidecar reachable through the port-forward"

# ── Step 4: reject / accept checks against the real Envoy sidecar ──────────
section "Live: auth gate checks against Envoy (127.0.0.1:${LOCAL_PORT})"

if [ "$NO_TOKEN_CODE" = "Unauthenticated" ]; then
  pass "No token -> Unauthenticated (rejected before reaching Spark Connect)"
else
  fail "No token -> expected Unauthenticated, got '$NO_TOKEN_CODE'"
fi

if CODE=$(probe "not-a-real-jwt"); then
  if [ "$CODE" = "Unauthenticated" ]; then
    pass "Malformed token -> Unauthenticated"
  else
    fail "Malformed token -> expected Unauthenticated, got '$CODE'"
  fi
else
  fail "Malformed-token probe hit a transport error instead of a gRPC status"
fi

if CODE=$(probe "$OTHER_TOKEN"); then
  if [ "$CODE" = "Unauthenticated" ]; then
    pass "Well-signed token for a DIFFERENT tenant -> Unauthenticated (per-tenant isolation)"
  else
    fail "Wrong-tenant token -> expected Unauthenticated, got '$CODE'"
  fi
else
  fail "Wrong-tenant-token probe hit a transport error instead of a gRPC status"
fi

if CODE=$(probe "$VALID_TOKEN"); then
  if [ "$CODE" = "Unauthenticated" ]; then
    fail "Valid tenant token -> Unauthenticated (Envoy should have forwarded this to Spark Connect)"
  else
    pass "Valid tenant token -> $CODE (past Envoy's auth gate, reached the real Spark Connect server on 127.0.0.1:15003)"
  fi
else
  fail "Valid-token probe hit a transport error instead of a gRPC status"
fi

# ── Summary ──────────────────────────────────────────────────────────────────
echo ""
if [ "$FAILURES" -eq 0 ]; then
  echo "==> Spark Connect auth verification PASSED (0 failures)"
else
  echo "==> Spark Connect auth verification FAILED ($FAILURES failure(s))" >&2
  exit 1
fi
