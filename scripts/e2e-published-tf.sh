#!/usr/bin/env bash
# e2e-published-tf.sh — drive the harness terraform root for the e2e-published
# path (af9z.12). Deploys/destroys ONE tenant's data plane from PUBLISHED OCI
# charts into the local kind cluster, via terraform/harness/e2e-local.
#
# Wired from the root Makefile's e2e-published target (al-eee.2 flattened
# make/e2e.mk into it) as the E2E_DEPLOY_CMD / E2E_DESTROY_CMD harness hooks.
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
# Optional env:
#   E2E_S3_ENDPOINT / E2E_S3_ACCESS_KEY / E2E_S3_SECRET_KEY   (module defaults otherwise)
#   E2E_KUBE_CONTEXT     kubeconfig context (default kind-allodium)
set -euo pipefail

action="${1:?usage: e2e-published-tf.sh apply|destroy}"
: "${E2E_TF_ROOT:?E2E_TF_ROOT not set}"
: "${E2E_CHART_REGISTRY:?E2E_CHART_REGISTRY not set}"
: "${E2E_CHART_VERSION:?E2E_CHART_VERSION not set}"
: "${TFVARS_FILE:?TFVARS_FILE not set (issued by the control plane in phase 2)}"

args=(
  -input=false
  -auto-approve
  -var-file="$TFVARS_FILE"
  -var "chart_registry=$E2E_CHART_REGISTRY"
  -var "chart_version=$E2E_CHART_VERSION"
  -var "kube_context=${E2E_KUBE_CONTEXT:-kind-allodium}"
)
[ -n "${E2E_S3_ENDPOINT:-}" ]   && args+=(-var "s3_endpoint=$E2E_S3_ENDPOINT")
[ -n "${E2E_S3_ACCESS_KEY:-}" ] && args+=(-var "s3_access_key=$E2E_S3_ACCESS_KEY")
[ -n "${E2E_S3_SECRET_KEY:-}" ] && args+=(-var "s3_secret_key=$E2E_S3_SECRET_KEY")

terraform -chdir="$E2E_TF_ROOT" init -input=false >/dev/null

case "$action" in
  apply)   terraform -chdir="$E2E_TF_ROOT" apply   "${args[@]}" ;;
  destroy) terraform -chdir="$E2E_TF_ROOT" destroy "${args[@]}" ;;
  *) echo "e2e-published-tf.sh: unknown action '$action' (want apply|destroy)" >&2; exit 2 ;;
esac
