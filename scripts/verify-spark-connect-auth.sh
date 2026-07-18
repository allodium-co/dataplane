#!/usr/bin/env bash
# verify-spark-connect-auth.sh — kind-cluster integration test for the Envoy
# jwt_authn sidecar fronting Spark Connect (al-5om.3, follow-up al-5om.11).
#
# Deploys the standalone charts/spark dev chart with auth.jwt.enabled=true, a
# locally-minted RSA keypair as the tenant JWKS, mints matching test JWTs, and
# proves against the REAL exposed gRPC port (15002, the Envoy sidecar):
#
#   1. No token                        -> rejected (gRPC Unauthenticated),
#                                          Spark Connect never sees the request.
#   2. Malformed (non-JWT) token       -> rejected (gRPC Unauthenticated).
#   3. Structurally valid JWT, tenant's
#      own key, TAMPERED signature     -> rejected (gRPC Unauthenticated) --
#                                          proves the signature bytes are
#                                          actually verified, not just present.
#   4. Structurally valid JWT, tenant's
#      own key, EXPIRED exp claim      -> rejected (gRPC Unauthenticated) --
#                                          proves exp is enforced even with an
#                                          otherwise-correct signature.
#   5. alg:none / algorithm-confusion
#      JWT (no signature at all)       -> rejected (gRPC Unauthenticated) --
#                                          proves the filter doesn't honor an
#                                          attacker-chosen "alg" header.
#   6. Well-signed token, WRONG tenant -> rejected (gRPC Unauthenticated) --
#                                         proves issuer/audience pinning, not
#                                         just "any signed JWT works".
#   7. Valid tenant-signed token       -> Envoy forwards past itself to the
#                                         real Spark Connect server on
#                                         127.0.0.1:15003 (a non-Unauthenticated
#                                         gRPC status -- Unimplemented, since
#                                         the probe calls a made-up method --
#                                         proves the request reached the real
#                                         backend, not just that Envoy liked
#                                         the token).
#
# Checks 3-5 are forgery-coverage additions (al-5om.21): Envoy's jwt_authn
# filter is already vetted upstream, so these aren't chasing a suspected
# vuln in Envoy itself -- they broaden this test's own assertions beyond the
# single "obviously not a JWT" malformed-token case in check 2, so a
# regression in how *this chart* wires jwt_authn (e.g. an accidentally
# permissive algorithm allowlist) would still be caught here.
#
# Check 7's "non-Unauthenticated == reached the real Spark Connect backend"
# interpretation depends on charts/spark's Envoy bootstrap
# (spark-connect-configmap.yaml) having exactly ONE route pointing at exactly
# ONE cluster -- true today, and re-verified by this script itself (see the
# "guarding the single-route/single-cluster assumption" step below) so a
# future topology change can't silently invalidate that interpretation.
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
#   * go, helm, kubectl, yq on PATH; a working KUBECONFIG context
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
TENANT_KEY="${WORKDIR}/tenant-key.pem"
VALID_TOKEN=$(go run "$GENTOKEN" --issuer "$ISSUER" --audience "$AUDIENCE" --ttl 15m \
  --jwks-out "$JWKS_FILE" --priv-key-out "$TENANT_KEY")
[ -s "$JWKS_FILE" ] || fail "JWKS file was not written to $JWKS_FILE"
[ -n "$VALID_TOKEN" ] || fail "gentoken produced no JWT for the valid-tenant case"
pass "Minted JWKS ($JWKS_FILE) + a valid JWT for issuer=$ISSUER aud=$AUDIENCE"

OTHER_TOKEN=$(go run "$GENTOKEN" --issuer "$OTHER_ISSUER" --audience "$OTHER_AUDIENCE" \
  --ttl 15m --jwks-out "${WORKDIR}/other-jwks.json")
[ -n "$OTHER_TOKEN" ] || fail "gentoken produced no JWT for the wrong-tenant case"
pass "Minted a second, well-signed JWT for a DIFFERENT tenant (issuer=$OTHER_ISSUER)"

# Forgery coverage (al-5om.21): all three reuse the tenant's OWN key
# (--priv-key-in "$TENANT_KEY", the same key backing $JWKS_FILE) and the
# tenant's own issuer/audience, so each forged token's only defect is the
# specific one under test -- not an incidental key/tenant mismatch that
# would also be caught by check 6 below.
FORGED_SIG_TOKEN=$(go run "$GENTOKEN" --issuer "$ISSUER" --audience "$AUDIENCE" --ttl 15m \
  --priv-key-in "$TENANT_KEY" --tamper-signature --jwks-out "${WORKDIR}/forged-sig-jwks.json")
[ -n "$FORGED_SIG_TOKEN" ] || fail "gentoken produced no JWT for the tampered-signature case"
pass "Minted a structurally valid JWT, tenant's own key, TAMPERED signature"

EXPIRED_TOKEN=$(go run "$GENTOKEN" --issuer "$ISSUER" --audience "$AUDIENCE" --ttl -5m \
  --priv-key-in "$TENANT_KEY" --jwks-out "${WORKDIR}/expired-jwks.json")
[ -n "$EXPIRED_TOKEN" ] || fail "gentoken produced no JWT for the expired-token case"
pass "Minted a well-signed JWT, tenant's own key, EXPIRED exp claim (ttl=-5m)"

ALG_NONE_TOKEN=$(go run "$GENTOKEN" --issuer "$ISSUER" --audience "$AUDIENCE" --ttl 15m \
  --priv-key-in "$TENANT_KEY" --alg-none --jwks-out "${WORKDIR}/alg-none-jwks.json")
[ -n "$ALG_NONE_TOKEN" ] || fail "gentoken produced no JWT for the alg:none case"
pass "Minted an alg:none / algorithm-confusion JWT (no signature at all)"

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

# ── Step 3: guard the "Unimplemented == reached the real backend" assumption ─
section "Guarding the single-route/single-cluster assumption behind the accept-case check"

# Step 5's accept-case below treats "valid token -> non-Unauthenticated
# (Unimplemented)" as proof the request reached the real Spark Connect
# backend, past Envoy. That inference only holds because charts/spark's
# Envoy bootstrap (templates/spark-connect-configmap.yaml's envoy.yaml) has
# exactly ONE route, pointing at exactly ONE cluster (spark_connect) --
# there's nowhere else for a forwarded request to land. If that topology
# ever grows more routes/clusters (e.g. a second backend fronted by the same
# listener), a non-Unauthenticated status would no longer, by itself, prove
# the request reached the intended backend -- the accept-case would need to
# target the specific route under test instead.
#
# Render the SAME chart + values used for the live deploy above (client-side,
# no cluster round-trip) and assert the route/cluster counts still hold,
# so a future topology change fails loudly here instead of silently
# invalidating step 5's interpretation.
RENDERED_CONFIGMAP=$(helm template "$RELEASE" charts/spark \
  --namespace "$NAMESPACE" \
  --set polaris.enabled=false \
  --set-string auth.jwt.enabled=true \
  --set-string auth.jwt.issuer="$ISSUER" \
  --set-string auth.jwt.audience="$AUDIENCE" \
  --set-file auth.jwt.jwksJson="$JWKS_FILE" \
  --show-only templates/spark-connect-configmap.yaml)

ENVOY_YAML="${WORKDIR}/rendered-envoy.yaml"
echo "$RENDERED_CONFIGMAP" | yq -r '.data["envoy.yaml"]' >"$ENVOY_YAML"
ROUTE_COUNT=$(yq -r '.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts[0].routes | length' "$ENVOY_YAML")
CLUSTER_COUNT=$(yq -r '.static_resources.clusters | length' "$ENVOY_YAML")

if [ "$ROUTE_COUNT" = "1" ] && [ "$CLUSTER_COUNT" = "1" ]; then
  pass "Envoy bootstrap still has exactly 1 route -> 1 cluster (accept-case interpretation in step 5 still holds)"
else
  fail "Envoy bootstrap now has $ROUTE_COUNT route(s) / $CLUSTER_COUNT cluster(s) -- step 5's accept-case (non-Unauthenticated == reached the real backend) assumed exactly 1 of each. Update step 5 to target the specific route under test before trusting that interpretation, then update this guard's expected counts."
fi

# ── Step 4: port-forward the EXPOSED gRPC port (Envoy owns 15002) ──────────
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

# ── Step 5: reject / accept checks against the real Envoy sidecar ──────────
section "Live: auth gate checks against Envoy (127.0.0.1:${LOCAL_PORT})"

if [ "$NO_TOKEN_CODE" = "Unauthenticated" ]; then
  pass "No token -> Unauthenticated (rejected before reaching Spark Connect)"
else
  fail "No token -> expected Unauthenticated, got '$NO_TOKEN_CODE'"
fi

if CODE=$(probe "not-a-real-jwt"); then
  if [ "$CODE" = "Unauthenticated" ]; then
    pass "Malformed (non-JWT) token -> Unauthenticated"
  else
    fail "Malformed token -> expected Unauthenticated, got '$CODE'"
  fi
else
  fail "Malformed-token probe hit a transport error instead of a gRPC status"
fi

# Forgery coverage (al-5om.21): broaden past the single "obviously not a
# JWT" malformed-token case above with three structurally valid forgeries,
# each carrying the tenant's own issuer/audience so only the one flaw under
# test is exercised.
if CODE=$(probe "$FORGED_SIG_TOKEN"); then
  if [ "$CODE" = "Unauthenticated" ]; then
    pass "Structurally valid JWT, TAMPERED signature -> Unauthenticated"
  else
    fail "Tampered-signature token -> expected Unauthenticated, got '$CODE'"
  fi
else
  fail "Tampered-signature probe hit a transport error instead of a gRPC status"
fi

if CODE=$(probe "$EXPIRED_TOKEN"); then
  if [ "$CODE" = "Unauthenticated" ]; then
    pass "Well-signed JWT, EXPIRED exp claim -> Unauthenticated"
  else
    fail "Expired token -> expected Unauthenticated, got '$CODE'"
  fi
else
  fail "Expired-token probe hit a transport error instead of a gRPC status"
fi

if CODE=$(probe "$ALG_NONE_TOKEN"); then
  if [ "$CODE" = "Unauthenticated" ]; then
    pass "alg:none / algorithm-confusion JWT -> Unauthenticated"
  else
    fail "alg:none token -> expected Unauthenticated, got '$CODE'"
  fi
else
  fail "alg:none-token probe hit a transport error instead of a gRPC status"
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
