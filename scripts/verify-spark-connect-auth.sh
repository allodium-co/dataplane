#!/usr/bin/env bash
# verify-spark-connect-auth.sh — live check of the auth-proxy (Envoy jwt_authn
# and RBAC) in front of a Spark Connect cluster the agent starts.
#
# Runs TestSparkConnectAuth (test/kind), which starts a Spark cluster through
# the agent's own executor in a throwaway namespace, once with the tenant's
# keys inline and once fetched from an HTTPS JWKS endpoint behind a private
# CA, and checks over a port-forward to the driver's gRPC port that a valid
# tenant token reaches Spark Connect and that a missing, malformed, tampered,
# expired, alg:none, wrong-issuer, wrong-audience or foreign-key token is
# refused by the auth-proxy (Unauthenticated; PermissionDenied for the
# audience, which Envoy answers with 403). The auth-proxy also requires
# spark:user or workspace:admin in the token's allodium_roles claim: a valid
# token with either role gets through, and one with no claim, an empty or
# non-array one, or only other roles (compute:user, compute:manager, the
# legacy workspace_admin) is refused with PermissionDenied. It also checks
# that code on the driver, which the cluster's users share, cannot read their
# tokens: nothing listens on Envoy's admin port (9901) inside the driver pod,
# the Spark container sees no Envoy hot-restart socket, and a valid
# request reaches the upstream without its authorization header, shown by a
# copy of the driver's auth-proxy with a recorder in Spark Connect's place.
# The driver's auth-proxy access log must name the caller by the token's
# preferred_username and sub, and log neither the token nor other claims.
# One driver at a time, no executors; the test deletes its
# namespace, and this script deletes it again if the test is killed first.
#
# Usage: scripts/verify-spark-connect-auth.sh <tenant-name>
#        make verify-spark-connect-auth TENANT=acme
#
# The Spark and auth-proxy images, and the Spark pull policy, are the ones the
# tenant's agent runs, read from deploy/agent in tenant-<name>-compute (or
# COMPUTE_NS); SPARK_IMAGE, SPARK_IMAGE_PULL_POLICY and SPARK_AUTH_PROXY_IMAGE
# in the environment win. The kube context must be a kind cluster (kind-*);
# KUBE_CONTEXT names one other than the current context.
# Requires: make up-tenant TENANT=<name> already done; go, kubectl, jq.

set -euo pipefail

TENANT="${1:-}"
[ -n "$TENANT" ] || { echo "usage: $0 <tenant-name>" >&2; exit 1; }

NS="${COMPUTE_NS:-tenant-${TENANT}-compute}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# The check creates and deletes a namespace and pods, so it refuses any
# context that is not a kind cluster before its first call to the cluster.
CONTEXT="${KUBE_CONTEXT:-$(kubectl config current-context 2>/dev/null || true)}"
case "$CONTEXT" in
  kind-*) ;;
  *) echo "kube context '$CONTEXT' is not a kind cluster (kind-*); refusing to run. Set KUBE_CONTEXT to the kind context." >&2; exit 1 ;;
esac
export KUBE_CONTEXT="$CONTEXT"
KUBECTL=(kubectl --context "$CONTEXT")

# The agent's Deployment is read once, and only when the environment leaves
# one of the images unset.
AGENT_JSON=""
if [ -z "${SPARK_IMAGE:-}" ] || [ -z "${SPARK_IMAGE_PULL_POLICY:-}" ] || [ -z "${SPARK_AUTH_PROXY_IMAGE:-}" ]; then
  AGENT_JSON="$("${KUBECTL[@]}" -n "$NS" get deploy/agent -o json)" \
    || { echo "cannot read deploy/agent in $NS: is tenant $TENANT installed?" >&2; exit 1; }
fi

# agent_env prints the value of one env var of the agent container, or
# nothing when it is unset there.
agent_env() {
  jq -r --arg name "$1" \
    '.spec.template.spec.containers[] | select(.name == "agent") | .env // [] | .[] | select(.name == $name) | .value // empty' \
    <<<"$AGENT_JSON"
}

[ -n "${SPARK_IMAGE:-}" ] || SPARK_IMAGE="$(agent_env SPARK_IMAGE)"
[ -n "$SPARK_IMAGE" ] || { echo "SPARK_IMAGE is not set on the agent in $NS, nor in the environment" >&2; exit 1; }
# Unset on the agent means IfNotPresent, as the agent defaults it.
[ -n "${SPARK_IMAGE_PULL_POLICY:-}" ] || SPARK_IMAGE_PULL_POLICY="$(agent_env SPARK_IMAGE_PULL_POLICY)"
# Unset on the agent means the agent's built-in auth-proxy image.
[ -n "${SPARK_AUTH_PROXY_IMAGE:-}" ] || SPARK_AUTH_PROXY_IMAGE="$(agent_env SPARK_AUTH_PROXY_IMAGE)"
export SPARK_IMAGE SPARK_IMAGE_PULL_POLICY SPARK_AUTH_PROXY_IMAGE

SPARK_AUTH_NAMESPACE="$(printf 'spark-auth-check-%s-%04x' "$$" "$RANDOM")"
export SPARK_AUTH_NAMESPACE

# The test deletes its namespace in its own cleanup; this is the backstop for
# a go test killed before that runs.
cleanup() {
  "${KUBECTL[@]}" delete namespace "$SPARK_AUTH_NAMESPACE" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "==> Spark Connect auth check: tenant $TENANT, namespace $SPARK_AUTH_NAMESPACE"
echo "    SPARK_IMAGE=$SPARK_IMAGE"
echo "    SPARK_IMAGE_PULL_POLICY=${SPARK_IMAGE_PULL_POLICY:-<IfNotPresent>}"
echo "    SPARK_AUTH_PROXY_IMAGE=${SPARK_AUTH_PROXY_IMAGE:-<agent default>}"

cd "$REPO_ROOT"
status=0
ALLODIUM_KIND_SPARK_AUTH=1 go test ./test/kind -run TestSparkConnectAuth -count=1 -v -timeout 25m || status=$?

echo ""
if [ "$status" -eq 0 ]; then
  echo "==> Spark Connect auth verification PASSED"
else
  echo "==> Spark Connect auth verification FAILED (go test exit $status)" >&2
fi
exit "$status"
