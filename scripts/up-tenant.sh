#!/usr/bin/env bash
# up-tenant.sh — install or upgrade one local tenant from this checkout, and
# have its release verifier check the checkout as a signed dev release.
# Called by make up-tenant, which documents what a caller may set.
#
# In order, each step only when the one before it succeeded:
#   1. name every image by digest, as the local registry has it, and check that
#      the kind nodes can pull from that registry
#   2. package this checkout's charts and push them to the local registry
#   3. sign those same archives as the dev release (RELEASE_FEED=dev)
#   4. apply the tenant's Terraform (scripts/tenant-tf.sh)
#   5. wait until the tenant's verifier reports that release verified and
#      available (RELEASE_FEED=dev)
# An image that is missing, or a node that cannot pull, fails step 1, before
# anything is changed. The kubelet pulls the images when their pods start.
#
# Terraform installs the charts, not the verifier; both use the same archives,
# so what Helm installs is what the signed release renders. Nothing here skips
# step 5 once step 3 ran.
#
# Required env:
#   TENANT TFVARS_FILE S3_ENV_FILE KUBE_CONTEXT CONTROLPLANE_DIR CHART_REGISTRY
#   CATALOG_ADMIN_GROUP   see make up-tenant and scripts/tenant-tf.sh
#   AGENT_IMAGE SPARK_IMAGE MARIMO_IMAGE QUERY_LOG_IMAGE ISSUER_IMAGE
#   RELEASE_VERIFIER_IMAGE   refs scripts/local-images.sh resolves, or empty
#   SOURCE_TAG            the IMAGE_TAG the images were built under
#   RELEASE_FEED          dev: the steps above. staging: the verifier reads the
#                         public staging feed, the Terraform root's default.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_REGISTRY="charts.localhost:5001/allodium/images"

die() { echo "up-tenant: $*" >&2; exit 1; }

: "${TENANT:?TENANT not set}"
: "${S3_ENV_FILE:?S3_ENV_FILE not set}"
: "${KUBE_CONTEXT:?KUBE_CONTEXT not set}"
: "${RELEASE_FEED:?RELEASE_FEED not set: dev or staging}"
case "$S3_ENV_FILE" in /*) ;; *) S3_ENV_FILE="$PWD/$S3_ENV_FILE" ;; esac

# Empty for a context that is not a kind cluster's, whose nodes pull for
# themselves.
KIND_CLUSTER=""
case "$KUBE_CONTEXT" in kind-*) KIND_CLUSTER="${KUBE_CONTEXT#kind-}" ;; esac

check_release_feed() {
  case "$RELEASE_FEED" in
    staging) ;;
    dev) [ -n "$KIND_CLUSTER" ] \
      || die "RELEASE_FEED=dev needs a kind cluster, whose pods can reach the feed; KUBE_CONTEXT is $KUBE_CONTEXT" ;;
    *) die "RELEASE_FEED must be dev or staging, got '$RELEASE_FEED'" ;;
  esac
}

resolve() {
  [ -n "$1" ] || return 0
  bash "$REPO_ROOT/scripts/local-images.sh" resolve "$1"
}

resolve_images() {
  export AGENT_IMAGE SPARK_IMAGE MARIMO_IMAGE QUERY_LOG_IMAGE ISSUER_IMAGE RELEASE_VERIFIER_IMAGE
  AGENT_IMAGE="$(resolve "$AGENT_IMAGE")"
  SPARK_IMAGE="$(resolve "$SPARK_IMAGE")"
  MARIMO_IMAGE="$(resolve "$MARIMO_IMAGE")"
  QUERY_LOG_IMAGE="$(resolve "$QUERY_LOG_IMAGE")"
  ISSUER_IMAGE="$(resolve "$ISSUER_IMAGE")"
  RELEASE_VERIFIER_IMAGE="$(resolve "$RELEASE_VERIFIER_IMAGE")"
}

# One image answers for all of them: they share a registry, and resolve_images
# found each one there. The smallest come first.
check_nodes_can_pull() {
  local ref
  [ -n "$KIND_CLUSTER" ] || return 0
  for ref in "$ISSUER_IMAGE" "$RELEASE_VERIFIER_IMAGE" "$AGENT_IMAGE" "$QUERY_LOG_IMAGE" "$MARIMO_IMAGE" "$SPARK_IMAGE"; do
    [[ $ref == "$IMAGE_REGISTRY"/* ]] || continue
    bash "$REPO_ROOT/scripts/local-images.sh" pull "$KIND_CLUSTER" "$ref"
    return
  done
}

# Through the environment rather than -var: TF_ROOT may be an older checkout's
# root that lacks some of these, where Terraform ignores an undeclared TF_VAR_
# but refuses an undeclared -var. The soaks are zero because they exist to let a
# release age on other installs first, and a dev release has no others.
trust_dev_release() {
  local wanted="$KUBE_CONTEXT/$TENANT"
  # shellcheck source=/dev/null
  . "$REPO_ROOT/.local-charts/dev-release.env"
  if [ "$KUBE_CONTEXT/$TENANT" != "$wanted" ]; then
    echo "the published dev release is for $KUBE_CONTEXT/$TENANT, not for $wanted: run make up-tenant again" >&2
    exit 1
  fi
  TF_VAR_updater_pinned_root="$(cat "$PINNED_ROOT")"
  export TF_VAR_updater_pinned_root
  export TF_VAR_updater_feed_url="$FEED_URL"
  export TF_VAR_updater_feed_cidrs="[\"$FEED_CIDRS\"]"
  export TF_VAR_updater_channel=dev
  export TF_VAR_updater_ring=early
  export TF_VAR_updater_security_soak=0s
  export TF_VAR_updater_feature_soak=0s
  export TF_VAR_updater_approval_soak=0s
  export TF_VAR_update_policy=auto
  export TF_VAR_updater_image_registry="$IMAGE_REGISTRY"
}

# The object store's keys reach only this step.
apply_terraform() (
  set -a
  # shellcheck disable=SC1090 # the caller's file
  . "$S3_ENV_FILE"
  set +a
  CHART_VERSION="$(cat "$REPO_ROOT/.local-charts/version")" UPDATER_IMAGE="$RELEASE_VERIFIER_IMAGE" \
    bash "$REPO_ROOT/scripts/tenant-tf.sh" apply
)

# It would name a release the tenant's verifier does not look at.
forget_dev_release() {
  kubectl --context "$KUBE_CONTEXT" -n "tenant-$TENANT-updater" \
    delete configmap dev-release --ignore-not-found >&2
}

check_release_feed
bash "$REPO_ROOT/scripts/local-chart-registry.sh"
resolve_images
check_nodes_can_pull

if [ "$RELEASE_FEED" = dev ]; then
  bash "$REPO_ROOT/scripts/dev-release.sh" publish
  trust_dev_release
  apply_terraform
  bash "$REPO_ROOT/scripts/dev-release.sh" await
else
  make -C "$REPO_ROOT" --no-print-directory push-local-charts MARIMO_IMAGE="$MARIMO_IMAGE"
  apply_terraform
  forget_dev_release
fi
