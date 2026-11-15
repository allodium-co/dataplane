#!/usr/bin/env bash
# e2e-published-tf.sh — drive the harness terraform root for the e2e-published
# path (af9z.12). Deploys/destroys ONE tenant's data plane from PUBLISHED OCI
# charts into the local kind cluster, via terraform/harness/e2e-local.
#
# Wired from the root Makefile's e2e-published target as the E2E_DEPLOY_CMD / E2E_DESTROY_CMD harness hooks.
# The e2e harness (platform/ui/test/e2e) appends
# WORKSPACE_ID / ENROLLMENT_TOKEN / TENANT / TFVARS_FILE to the environment.
#
# Usage: e2e-published-tf.sh apply|destroy
#
# Required env:
#   E2E_TF_ROOT          absolute path to terraform/harness/e2e-local
#   E2E_CHART_REGISTRY   OCI host/path of the published charts
#   E2E_CHART_VERSION    pinned chart semver
#   TFVARS_FILE          the control-plane-issued allodium-<ws>.auto.tfvars
#   E2E_S3_ENDPOINT      object store URL, scheme://host[:port]
#   E2E_S3_ACCESS_KEY / E2E_S3_SECRET_KEY   object store credentials
#   E2E_S3_BUCKET        existing bucket for this tenant
#   E2E_OBJECT_STORE_CIDRS space- or comma-separated CIDRs the endpoint host resolves to
# Optional env:
#   E2E_KUBE_CONTEXT     kubeconfig context (default kind-allodium)
#   E2E_API_SERVER_CIDRS space- or comma-separated API server endpoint CIDRs (derived from the cluster otherwise)
set -euo pipefail

action="${1:?usage: e2e-published-tf.sh apply|destroy}"
: "${E2E_TF_ROOT:?E2E_TF_ROOT not set}"
: "${E2E_CHART_REGISTRY:?E2E_CHART_REGISTRY not set}"
: "${E2E_CHART_VERSION:?E2E_CHART_VERSION not set}"
: "${TFVARS_FILE:?TFVARS_FILE not set (issued by the control plane in phase 2)}"
: "${E2E_S3_ENDPOINT:?E2E_S3_ENDPOINT not set}"
: "${E2E_S3_ACCESS_KEY:?E2E_S3_ACCESS_KEY not set}"
: "${E2E_S3_SECRET_KEY:?E2E_S3_SECRET_KEY not set}"
: "${E2E_S3_BUCKET:?E2E_S3_BUCKET not set}"
: "${E2E_OBJECT_STORE_CIDRS:?E2E_OBJECT_STORE_CIDRS not set}"

# Space- or comma-separated CIDRs as an HCL list.
hcl_list() {
  local out="" cidr
  for cidr in ${1//,/ }; do
    out+="${out:+,}\"$cidr\""
  done
  printf '[%s]' "$out"
}

# Through the environment rather than -var, so they stay out of the process list.
export TF_VAR_s3_access_key="$E2E_S3_ACCESS_KEY"
export TF_VAR_s3_secret_key="$E2E_S3_SECRET_KEY"

args=(
  -input=false
  -auto-approve
  -var-file="$TFVARS_FILE"
  -var "chart_registry=$E2E_CHART_REGISTRY"
  -var "chart_version=$E2E_CHART_VERSION"
  -var "kube_context=${E2E_KUBE_CONTEXT:-kind-allodium}"
  -var "s3_endpoint=$E2E_S3_ENDPOINT"
  -var "s3_bucket=$E2E_S3_BUCKET"
  -var "object_store_cidrs=$(hcl_list "$E2E_OBJECT_STORE_CIDRS")"
)

api_server_cidrs="${E2E_API_SERVER_CIDRS:-}"
if [ -z "$api_server_cidrs" ]; then
  # NetworkPolicy matches the API server's endpoint IPs, not the kubernetes Service ClusterIP.
  endpoint_ips="$(kubectl --context "${E2E_KUBE_CONTEXT:-kind-allodium}" get endpoints kubernetes -n default -o jsonpath='{.subsets[*].addresses[*].ip}')"
  for ip in $endpoint_ips; do
    case "$ip" in
      *:*) api_server_cidrs+=" $ip/128" ;;
      *)   api_server_cidrs+=" $ip/32" ;;
    esac
  done
fi
if [ -z "${api_server_cidrs//[ ,]/}" ]; then
  echo "e2e-published-tf.sh: no Kubernetes API server endpoints found for context '${E2E_KUBE_CONTEXT:-kind-allodium}'; set E2E_API_SERVER_CIDRS (e.g. 172.18.0.2/32)" >&2
  exit 1
fi
args+=(-var "api_server_cidrs=$(hcl_list "$api_server_cidrs")")

terraform -chdir="$E2E_TF_ROOT" init -input=false >/dev/null

case "$action" in
  apply)   terraform -chdir="$E2E_TF_ROOT" apply   "${args[@]}" ;;
  destroy) terraform -chdir="$E2E_TF_ROOT" destroy "${args[@]}" ;;
  *) echo "e2e-published-tf.sh: unknown action '$action' (want apply|destroy)" >&2; exit 2 ;;
esac
