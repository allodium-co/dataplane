#!/usr/bin/env bash
# verify-spark-connect-config.sh — live check that Spark Connect's Config RPC
# does not hand a client the credentials the driver holds.
#
# Runs TestSparkConnectConfigRedaction (test/kind), which starts a Spark
# cluster through the agent's own executor in a throwaway namespace, with the
# tenant's keys inline, and over a port-forward to the driver's gRPC port
# calls Config with a valid tenant token: GetAll must leave out every
# credential property, GetOption must return them without a value, and Get
# must not return one. Spark releases before 4.1.4 answer all three with the
# real value, so the check fails on them. The secret values it looks for are
# read from the Secrets the driver's env resolves from, and never printed.
# One driver, no executors; the test deletes its namespace, and this script
# deletes it again if the test is killed first.
#
# Usage: scripts/verify-spark-connect-config.sh <tenant-name>
#        make verify-spark-connect-config TENANT=acme
#
# The Spark and auth-proxy images, and the Spark pull policy, are the ones the
# tenant's agent runs, read from deploy/agent in tenant-<name>-compute (or
# COMPUTE_NS); SPARK_IMAGE, SPARK_IMAGE_PULL_POLICY and SPARK_AUTH_PROXY_IMAGE
# in the environment win, so SPARK_IMAGE checks an image the agent does not
# run yet. The kube context must be a kind cluster (kind-*); KUBE_CONTEXT
# names one other than the current context.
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

# The test harness takes its namespace from SPARK_AUTH_NAMESPACE, which it
# shares with the auth check; the name says which check made it.
SPARK_AUTH_NAMESPACE="$(printf 'spark-config-check-%s-%04x' "$$" "$RANDOM")"
export SPARK_AUTH_NAMESPACE

# The test deletes its namespace in its own cleanup; this is the backstop for
# a go test killed before that runs.
cleanup() {
  "${KUBECTL[@]}" delete namespace "$SPARK_AUTH_NAMESPACE" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "==> Spark Connect config check: tenant $TENANT, namespace $SPARK_AUTH_NAMESPACE"
echo "    SPARK_IMAGE=$SPARK_IMAGE"
echo "    SPARK_IMAGE_PULL_POLICY=${SPARK_IMAGE_PULL_POLICY:-<IfNotPresent>}"
echo "    SPARK_AUTH_PROXY_IMAGE=${SPARK_AUTH_PROXY_IMAGE:-<agent default>}"

cd "$REPO_ROOT"
status=0
ALLODIUM_KIND_SPARK_CONFIG=1 go test ./test/kind -run TestSparkConnectConfigRedaction -count=1 -v -timeout 15m || status=$?

echo ""
if [ "$status" -eq 0 ]; then
  echo "==> Spark Connect config verification PASSED"
else
  echo "==> Spark Connect config verification FAILED (go test exit $status)" >&2
fi
exit "$status"
