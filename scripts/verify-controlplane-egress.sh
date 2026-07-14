#!/usr/bin/env bash
# verify-controlplane-egress.sh — render guard for the agent->control-plane egress
# NetworkPolicy (af9z.33). Asserts the allow-agent-gateway-egress rule renders the
# correct shape for each topology, so a future edit can't silently regress it back
# to co-location-only (which blocks the agent when the CP is in a separate cluster).
#
# Pure `helm template` — no cluster required. Run: make verify-controlplane-egress
set -euo pipefail

CHART="deployments/common/allodium-dataplane-compute"
RULE="allow-agent-gateway-egress"
CIDR="203.0.113.10/32"

cd "$(git rev-parse --show-toplevel 2>/dev/null || echo .)"
helm dependency update "$CHART" >/dev/null 2>&1 || true

# Extract just the allow-agent-gateway-egress NetworkPolicy doc from a render:
# buffer each `---`-delimited document and print the one naming the rule.
render_rule() { # args: extra `helm template` flags
  helm template t "$CHART" "$@" 2>/dev/null \
    | awk -v r="$RULE" '
        function flush() { if (buf ~ ("name: " r)) print buf; buf="" }
        /^---[[:space:]]*$/ { flush(); next }
        { buf = buf $0 "\n" }
        END { flush() }'
}

fail() { echo "FAIL (af9z.33): $1" >&2; exit 1; }

echo "==> shape A — co-located (controlPlane.cidrs empty) must use the in-cluster namespace selector"
A="$(render_rule)"
echo "$A" | grep -q 'namespaceSelector'                                   || fail "co-located render missing namespaceSelector"
echo "$A" | grep -q 'kubernetes.io/metadata.name: allodium-controlplane'  || fail "co-located render not targeting allodium-controlplane namespace"
echo "$A" | grep -q 'ipBlock'                                             && fail "co-located render unexpectedly used ipBlock"
echo "$A" | grep -q 'port: 50051'                                         || fail "co-located render missing gateway port 50051"

echo "==> shape B — cross-cluster (controlPlane.cidrs set) must use an external ipBlock and NOT depend on an in-cluster CP namespace"
B="$(render_rule --set "networkPolicy.controlPlane.cidrs[0]=$CIDR")"
echo "$B" | grep -q "cidr: $CIDR"          || fail "cross-cluster render missing ipBlock cidr $CIDR"
echo "$B" | grep -q 'allodium-controlplane' && fail "cross-cluster render still references the in-cluster allodium-controlplane namespace"
echo "$B" | grep -q 'namespaceSelector'     && fail "cross-cluster render still uses a namespaceSelector"

echo "==> custom port passes through"
P="$(render_rule --set "networkPolicy.controlPlane.cidrs[0]=$CIDR" --set 'networkPolicy.controlPlane.port=443')"
echo "$P" | grep -q 'port: 443'            || fail "controlPlane.port override did not render"

echo "OK (af9z.33): agent control-plane egress renders correctly for both co-located and cross-cluster topologies."
