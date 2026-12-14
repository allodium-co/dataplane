#!/usr/bin/env bash
# verify-controlplane-egress.sh — static guard for the agent->control-plane
# egress NetworkPolicy. Asserts that Terraform owns
# allow-agent-gateway-egress-perimeter in perimeter.tf with both the
# cross-cluster ip_block branch (var.control_plane_cidrs) and the co-located
# namespace_selector fallback (ingress-nginx) on TCP 443, and that the compute
# Helm chart renders neither allow-agent-gateway-egress nor any ipBlock rule.
#
# Pure static + `helm template` — no cluster required.
set -euo pipefail

CHART="deployments/common/allodium-dataplane-compute"
PERIMETER_TF="terraform/modules/data-plane/perimeter.tf"
RESOURCE_NAME="compute_agent_gateway_egress"

cd "$(git rev-parse --show-toplevel 2>/dev/null || echo .)"
helm dependency update "$CHART" >/dev/null 2>&1 || true

fail() { echo "FAIL: $1" >&2; exit 1; }

[ -f "$PERIMETER_TF" ] || fail "$PERIMETER_TF not found"

BLOCK="$(awk -v res="$RESOURCE_NAME" '
  $0 ~ "^resource \"kubernetes_network_policy\" \"" res "\"[[:space:]]*\\{" { in_block = 1 }
  in_block {
    print
    opens = gsub(/\{/, "{")
    closes = gsub(/\}/, "}")
    depth += opens - closes
    if (depth == 0) exit
  }
' "$PERIMETER_TF")"

echo "==> Terraform perimeter.tf defines compute_agent_gateway_egress for both topologies"
[ -n "$BLOCK" ]                                                                             || fail "resource kubernetes_network_policy.${RESOURCE_NAME} missing from $PERIMETER_TF"
echo "$BLOCK" | grep -q '"allow-agent-gateway-egress-perimeter"'                            || fail "${RESOURCE_NAME} missing policy name allow-agent-gateway-egress-perimeter"
echo "$BLOCK" | grep -q '"app.kubernetes.io/name"[[:space:]]*=[[:space:]]*"allodium-agent"' || fail "${RESOURCE_NAME} must select app.kubernetes.io/name = allodium-agent"
echo "$BLOCK" | grep -q 'var\.control_plane_cidrs'                                          || fail "${RESOURCE_NAME} missing var.control_plane_cidrs"
echo "$BLOCK" | grep -q 'ip_block'                                                          || fail "${RESOURCE_NAME} missing cross-cluster ip_block branch"
echo "$BLOCK" | grep -q 'namespace_selector'                                                || fail "${RESOURCE_NAME} missing co-located namespace_selector fallback"
echo "$BLOCK" | grep -q '"ingress-nginx"'                                                   || fail "${RESOURCE_NAME} co-located fallback must target ingress-nginx"
echo "$BLOCK" | grep -qE 'port[[:space:]]*=[[:space:]]*443'                                 || fail "${RESOURCE_NAME} missing port 443"

echo "==> Compute Helm chart renders no allow-agent-gateway-egress or ipBlock"
RENDERED="$(helm template t "$CHART" \
  --set 'networkPolicy.controlPlane.cidrs[0]=203.0.113.10/32' \
  --set 'networkPolicy.apiServer.cidrs[0]=10.0.0.12/32' \
  --set 'networkPolicy.objectStore.cidrs[0]=10.0.20.15/32')"
[ -n "$RENDERED" ] || fail "helm template produced empty output"
if echo "$RENDERED" | grep -q 'allow-agent-gateway-egress'; then
  fail "compute chart still renders allow-agent-gateway-egress"
fi
if echo "$RENDERED" | grep -q 'ipBlock'; then
  fail "compute chart still renders an ipBlock NetworkPolicy rule"
fi

echo "OK: agent control-plane egress is owned by Terraform (perimeter.tf) for both topologies and absent from the compute chart."
