#!/usr/bin/env bash
# up-tenant.sh — install or upgrade one local tenant from this checkout, as a
# signed dev release that the tenant's updater installs.
# Called by make up-tenant, which documents what a caller may set.
#
# In order, each step only when the one before it succeeded:
#   1. name every image by digest, as the local registry has it, and check that
#      the kind nodes can pull from that registry
#   2. hand a tenant that Helm installed over to the updater, see below
#   3. package this checkout's charts, sign them as a dev release and serve it on
#      the tenant's feed (scripts/dev-release.sh publish)
#   4. apply the tenant's Terraform (scripts/tenant-tf.sh). On a first install it
#      ends when the updater has installed the release.
#   5. wait until that release is installed and the updater is at rest
#   6. record in the cluster what the release was built from (ConfigMap
#      dev-release), which other tools read as a description of what runs
# An image that is missing, or a node that cannot pull, fails step 1, before
# anything is changed. The kubelet pulls the images when their pods start.
#
# Step 2, the takeover. The updater takes over a Helm install only when the
# release it is given renders exactly what runs, so first it is given the release
# that Helm installed, with the settings it was installed with, and nothing
# restarts. Only then do this checkout's release and the caller's settings
# follow. Everything that can be checked is checked before the Terraform state
# gives up the Helm releases, because there is no way back after that. A
# takeover that stopped half-way is continued by the next run.
#
# Required env:
#   TENANT TFVARS_FILE S3_ENV_FILE KUBE_CONTEXT CONTROLPLANE_DIR
#   CATALOG_ADMIN_GROUP   see make up-tenant and scripts/tenant-tf.sh
#   AGENT_IMAGE SPARK_IMAGE MARIMO_IMAGE QUERY_LOG_IMAGE ISSUER_IMAGE
#   RELEASE_VERIFIER_IMAGE   refs scripts/local-images.sh resolves; only
#                         MARIMO_IMAGE may be empty
#   SOURCE_TAG            the IMAGE_TAG the images were built under
#   RELEASE_FEED          dev, the only feed a local tenant can install from
# Optional env:
#   SPARK_ENABLED TF_ROOT   see scripts/tenant-tf.sh
#   DEV_RELEASE_TIMEOUT   see scripts/dev-release.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_REGISTRY="charts.localhost:5001/allodium/images"
PLATFORM_CRD="platformstates.lakehouse.allodium.dev"

log() { echo "==> $*"; }
die() { echo "up-tenant: $*" >&2; exit 1; }

: "${TENANT:?TENANT not set}"
: "${S3_ENV_FILE:?S3_ENV_FILE not set}"
: "${KUBE_CONTEXT:?KUBE_CONTEXT not set}"
: "${RELEASE_FEED:?RELEASE_FEED not set: dev}"
case "$S3_ENV_FILE" in /*) ;; *) S3_ENV_FILE="$PWD/$S3_ENV_FILE" ;; esac
TF_ROOT="${TF_ROOT:-$REPO_ROOT/terraform/harness/e2e-local}"

check_release_feed() {
  [ "$RELEASE_FEED" = dev ] \
    || die "RELEASE_FEED must be dev, got '$RELEASE_FEED': a local tenant trusts only its stack's own dev root, and another feed needs a root, a channel and an update policy that this script does not set"
  case "$KUBE_CONTEXT" in
    kind-?*) ;;
    *) die "KUBE_CONTEXT must be a kind cluster's, whose pods can reach the dev feed, got '$KUBE_CONTEXT'" ;;
  esac
}

# --- Images -------------------------------------------------------------------

resolve() {
  [ -n "$1" ] || return 0
  bash "$REPO_ROOT/scripts/local-images.sh" resolve "$1"
}

resolve_images() {
  [ -n "$RELEASE_VERIFIER_IMAGE" ] || die "RELEASE_VERIFIER_IMAGE is empty: the updater, which installs everything else, runs it"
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
  for ref in "$ISSUER_IMAGE" "$RELEASE_VERIFIER_IMAGE" "$AGENT_IMAGE" "$QUERY_LOG_IMAGE" "$MARIMO_IMAGE" "$SPARK_IMAGE"; do
    [[ $ref == "$IMAGE_REGISTRY"/* ]] || continue
    bash "$REPO_ROOT/scripts/local-images.sh" pull "${KUBE_CONTEXT#kind-}" "$ref"
    return
  done
}

# --- What is there now --------------------------------------------------------

kubectl_in() {
  local role="$1"
  shift
  kubectl --context "$KUBE_CONTEXT" -n "tenant-$TENANT-$role" "$@"
}

# Only this answer is ever printed: the state holds secrets.
read_terraform_state() {
  local file="$TF_ROOT/terraform.tfstate.d/$TENANT/terraform.tfstate"
  STATE_HOLDS_HELM=false
  [ -s "$file" ] || return 0
  STATE_HOLDS_HELM="$(jq -r 'any(.resources[]; .type == "helm_release")' "$file" 2>/dev/null)" \
    || die "cannot read $file as Terraform state, and it decides who installs this tenant"
}

# Only Helm itself sets the annotation. The chart's managed-by label says Helm
# whoever installs it.
#
# Every one of these is empty for a tenant that lacks it. Read outside of any
# condition, where a kubectl that fails stops the script instead of looking like
# an absent object.
read_tenant() {
  local crd
  read_terraform_state
  crd="$(kubectl --context "$KUBE_CONTEXT" get crd "$PLATFORM_CRD" --ignore-not-found -o name)"
  PLATFORM_STATE=""
  if [ -n "$crd" ]; then
    PLATFORM_STATE="$(kubectl_in updater get "$PLATFORM_CRD/platform" --ignore-not-found -o json)"
  fi
  RECORD="$(kubectl_in updater get configmap dev-release --ignore-not-found -o json)"
  LIVE_ROOT="$(kubectl_in updater get configmap updater-pinned-root --ignore-not-found -o json)"
  AGENT_HELM_CHART="$(kubectl_in compute get deployment agent --ignore-not-found -o json \
    | jq -r 'select(.metadata.annotations["meta.helm.sh/release-name"] != null) | .metadata.labels["helm.sh/chart"] // "unknown"')"
}

# The state alone does not say it: an apply removes the Helm releases from it
# before the updater has taken over what they installed. Until a release is
# applied, the install is still Helm's when the agent says so, or, once the agent
# itself was taken over, when there is a record of an installed release: a first
# install by the updater gets its record only after it has been applied.
installed_by_helm() {
  [ "$STATE_HOLDS_HELM" != true ] || return 0
  if jq -e '.status.applied != null' <<<"${PLATFORM_STATE:-null}" >/dev/null; then return 1; fi
  [ -n "$AGENT_HELM_CHART" ] || [ -n "$RECORD" ]
}

# --- Takeover -----------------------------------------------------------------

# $1: what is wrong, $2: how to fix it when that is not to install again.
refuse_takeover() {
  local fix="${2:-}"
  if [ -z "$fix" ] && [ "$STATE_HOLDS_HELM" = true ]; then
    fix="Run make up-tenant in a checkout of the commit that installed it, which installs with Helm and publishes and records the release anew. Then run this again."
  elif [ -z "$fix" ]; then
    fix="Terraform has already given up the Helm releases, so Helm cannot install it again: restore what is missing, or remove the tenant with make down-tenant and install it anew with newly issued tfvars."
  fi
  die "cannot hand tenant $TENANT over from Helm to the updater: $1. Nothing in the tenant was changed. $fix"
}

installed_fact() { jq -er "$1" <<<"$INSTALLED_CONFIG"; }

# Judged as the updater judges them: the newest run of each Job that Helm made.
# What a CronJob starts carries no Helm annotation and is no setup.
failed_setup_jobs() {
  local role jobs
  for role in issuer storage compute; do
    jobs="$(kubectl_in "$role" get jobs -o json)" || return 1
    jq -r '
      [.items[] | select(.metadata.annotations["meta.helm.sh/release-name"] != null)]
      | group_by(.metadata.name | sub("-r[0-9]+$"; ""))[]
      | max_by(.metadata.creationTimestamp)
      | select(any(.status.conditions[]?; .type == "Failed" and .status == "True"))
      | "\(.metadata.namespace)/\(.metadata.name)"' <<<"$jobs" || return 1
  done
}

# In a subshell, because the file holds the object store's keys.
caller_has_spark_key() (
  # shellcheck disable=SC1090 # the caller's file
  . "$S3_ENV_FILE"
  [ -n "${S3_SPARK_ACCESS_KEY_ID:-}" ]
)

check_takeover() {
  local failed config
  [ -n "$RECORD" ] \
    || refuse_takeover "there is no ConfigMap dev-release in tenant-$TENANT-updater, so nothing says which release runs"
  INSTALLED_VERSION="$(jq -r '.data.version // ""' <<<"$RECORD")"
  [ -n "$INSTALLED_VERSION" ] \
    || refuse_takeover "the ConfigMap dev-release in tenant-$TENANT-updater names no version, so nothing says which release runs"
  if [ -n "$AGENT_HELM_CHART" ] && [ "$AGENT_HELM_CHART" != "allodium-agent-$INSTALLED_VERSION" ]; then
    refuse_takeover "the ConfigMap dev-release says $INSTALLED_VERSION is installed, but the agent is from chart $AGENT_HELM_CHART"
  fi
  failed="$(failed_setup_jobs)" || die "cannot read the Jobs of tenant $TENANT in $KUBE_CONTEXT"
  [ -z "$failed" ] \
    || refuse_takeover "these setup Jobs failed, and the updater takes over only a complete install: ${failed//$'\n'/, }"

  config="$(kubectl_in updater get configmap install-config --ignore-not-found -o json)"
  INSTALLED_CONFIG="$(jq -er '.data["install.json"] | fromjson | select(.spark.enabled | type == "boolean")' <<<"${config:-null}" 2>/dev/null)" \
    || refuse_takeover "the ConfigMap install-config in tenant-$TENANT-updater is missing or unreadable, so nothing says with which settings it was installed"
  if [ "$(installed_fact "$SPARK_KEY_INSTALLED")" = true ] && ! caller_has_spark_key; then
    refuse_takeover "it was installed with an object-store key for Spark, and S3_SPARK_ACCESS_KEY_ID is not set" \
      "Set S3_SPARK_ACCESS_KEY_ID and S3_SPARK_SECRET_ACCESS_KEY to that key and run this again."
  fi

  VERSION="$INSTALLED_VERSION" bash "$REPO_ROOT/scripts/dev-release.sh" serve \
    || refuse_takeover "its feed on this machine cannot serve $INSTALLED_VERSION, see above"
}

# A key Spark has, or one it had and the gateway must see refused.
# shellcheck disable=SC2016 # a jq program
SPARK_KEY_INSTALLED='.spark.enabled or ((.spark.retiredKeySecret // "") != "") | tostring'

# Whatever differs from what Helm installed makes the updater refuse, so the
# settings a caller may change from run to run come from the tenant.
use_installed_settings() {
  SPARK_ENABLED="$(installed_fact '.spark.enabled | tostring')"
  CATALOG_ADMIN_GROUP="$(installed_fact '.catalog.adminGroup')"
  if [ "$(installed_fact "$SPARK_KEY_INSTALLED")" != true ]; then
    unset S3_SPARK_ACCESS_KEY_ID S3_SPARK_SECRET_ACCESS_KEY TF_VAR_spark_s3_access_key TF_VAR_spark_s3_secret_key
  fi
}

take_over() {
  check_takeover
  log "Handing tenant $TENANT over from Helm to the updater, at release $INSTALLED_VERSION as it runs"
  TAKING_OVER=1
  apply_terraform manual
  bash "$REPO_ROOT/scripts/dev-release.sh" await
  TAKING_OVER=""
}

report_stopped_takeover() {
  if [ "$1" -ne 0 ] && [ -n "$TAKING_OVER" ]; then
    echo "up-tenant: the takeover of tenant $TENANT has stopped half-way. What Helm installed still runs. Fix what is named above and run the same make up-tenant again: it continues from here." >&2
  fi
}

# --- The release --------------------------------------------------------------

# The stack's dev root may have been made anew, and then the updater has to let
# go of what it recorded under the one before. An apply that stopped after it
# had pinned the new root leaves only the applied release to show that.
pins_another_root() {
  local root="$1" fingerprint="$2"
  jq -e --arg root "$root" 'select(. != null) | .data["root.json"] != $root' <<<"${LIVE_ROOT:-null}" >/dev/null \
    || jq -e --arg fingerprint "$fingerprint" '
      .status.applied.rootFingerprint | . != null and . != $fingerprint' <<<"${PLATFORM_STATE:-null}" >/dev/null
}

# $1: the update policy. In a subshell, because the object store's keys and the
# settings of a takeover must reach no other step.
#
# The module compares the fingerprint with the root as it receives it, which is
# without the file's last newline, so it is taken from that same string.
apply_terraform() (
  wanted="$KUBE_CONTEXT/$TENANT"
  set -a
  # shellcheck disable=SC1090 # the caller's file
  . "$S3_ENV_FILE"
  set +a
  # shellcheck source=/dev/null
  . "$REPO_ROOT/.local-charts/dev-release.env"
  [ "$KUBE_CONTEXT/$TENANT" = "$wanted" ] \
    || die "the published dev release is for $KUBE_CONTEXT/$TENANT, not for $wanted: run make up-tenant again"
  if [ -n "$TAKING_OVER" ]; then use_installed_settings; fi

  root="$(cat "$PINNED_ROOT")"
  fingerprint="sha256:$(printf '%s' "$root" | shasum -a 256 | cut -d' ' -f1)"
  reset=""
  if pins_another_root "$root" "$fingerprint"; then
    log "Tenant $TENANT pins another dev root; moving it to this stack's"
    reset="$fingerprint"
  fi
  export SPARK_ENABLED CATALOG_ADMIN_GROUP
  UPDATE_POLICY="$1" RELEASE_VERSION="$VERSION" UPDATER_IMAGE="$RELEASE_VERIFIER_IMAGE" \
    UPDATER_PINNED_ROOT="$root" UPDATER_RESET_FLOOR_FOR_ROOT="$reset" \
    UPDATER_FEED_URL="$FEED_URL" UPDATER_FEED_CIDRS="$FEED_CIDRS" \
    bash "$REPO_ROOT/scripts/tenant-tf.sh" apply
)

install_release() {
  bash "$REPO_ROOT/scripts/dev-release.sh" publish
  bash "$REPO_ROOT/scripts/dev-release.sh" approve
  apply_terraform auto
  bash "$REPO_ROOT/scripts/dev-release.sh" await
  bash "$REPO_ROOT/scripts/dev-release.sh" record
}

TAKING_OVER=""
trap 'report_stopped_takeover $?' EXIT

check_release_feed
command -v jq >/dev/null 2>&1 || die "jq not found. Install it, then re-run."
bash "$REPO_ROOT/scripts/local-chart-registry.sh"
resolve_images
check_nodes_can_pull

read_tenant
if installed_by_helm; then
  take_over
  read_tenant
fi
install_release
