#!/usr/bin/env bash
# check-install-refusals.sh — prove the data-plane Terraform module refuses, at
# plan time and with a message that says what to do, an install the updater
# could never complete:
#   - a required updater input missing, empty or malformed;
#   - a rollback-protection reset for another root than the pinned one;
#   - a cluster without the CRDs, or with older ones;
#   - storage, Spark and tool inputs that contradict each other;
#   - switching admission to enforce over running platform pods it would refuse
#     at their next restart, and admission inputs that are malformed. A plan
#     that keeps enforcement in force isn't checked.
# Each refusal has a control: the same plan with valid inputs passes. No
# message may show a secret input.
#
# Also that an apply after a failed first install waits again: its plan replaces
# the finished Job that waits. The plan after an installed release leaves it.
#
# Usage:
#   scripts/check-install-refusals.sh
#
# MODULE_DIR overrides the module under test (default: terraform/modules/data-plane).
# TF_PLUGIN_CACHE_DIR is honoured. Runs in a temp dir so nothing lands in the repo.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODULE_DIR="$(cd "${MODULE_DIR:-$REPO/terraform/modules/data-plane}" && pwd)"

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT

if [ -n "${TF_PLUGIN_CACHE_DIR:-}" ]; then
  mkdir -p "$TF_PLUGIN_CACHE_DIR"
fi

module="$root/module"
mkdir "$module"
tar -cf - --exclude=.terraform --exclude='.terraform.lock.hcl' --exclude='terraform.tfstate*' \
  -C "$MODULE_DIR" . | tar -xf - -C "$module"

# Of the bytes updater_pinned_root has below.
PINNED_ROOT_SHA="$(printf '%s' '{"signed":{"_type":"root"}}' | shasum -a 256 | cut -d' ' -f1)"
SECRET="SENTINEL_OBJECT_STORE_KEY_4411"
ALL_CRDS="local.required_crd_revisions"
# No pods and no image allow-list on the cluster, as on a fresh install.
NO_LIST="{}"

cat >"$root/valid.tfvars.txt" <<EOF
s3_endpoint = "https://s3.example.com"
s3_access_key = "$SECRET"
s3_secret_key = "${SECRET}_secret"
s3_bucket = "bucket"
object_store_cidrs = ["10.0.0.0/8"]
postgres_password = "pw"
control_plane_endpoint = "cp.example.com:443"
control_plane_cidrs = ["10.0.0.0/8"]
api_server_cidrs = ["10.0.0.0/8"]
workspace_id = "ws-0000000000"
enrollment_token = "tok"
jwt_audience = "aud"
dataplane_domain = "dp.example.com"
tools_domain = "tools.example.net"
workspace_origin = "https://app.example.com"
tls = { secret_name = "tls" }
updater_image = "registry.example.com/updater@sha256:6666666666666666666666666666666666666666666666666666666666666666"
release_version = "1.2.3"
updater_pinned_root = jsonencode({ signed = { _type = "root" } })
updater_feed_url = "https://releases.example.com"
updater_feed_cidrs = ["10.0.0.0/8"]
EOF

# write_root <CRD revisions on the cluster, as an expression in the module> [input line...]
# An input line replaces the valid one for its name; "!name" leaves the input out.
write_root() {
  local crds="$1" line name inputs
  shift
  inputs="$(cat "$root/valid.tfvars.txt")"
  for line in "$@"; do
    name="${line%% =*}"
    name="${name#!}"
    inputs="$(grep -v "^$name =" <<<"$inputs")"
    [ "$line" = "!$name" ] || inputs+=$'\n'"$line"
  done
  # The plan has no cluster to read the CRDs, pods, image allow-list or live
  # image-digests binding from.
  cat >"$module/cluster_override.tf" <<EOF
locals {
  installed_crd_revisions          = $crds
  updater_admission_pod_objects    = ${ADMISSION_PODS:-[]}
  updater_admission_allowlist_spec = ${ADMISSION_LIST:-$NO_LIST}
  updater_admission_live_actions   = ${ADMISSION_LIVE:-[]}
}
EOF
  cat >"$root/main.tf" <<EOF
terraform {
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.27"
    }
  }
}

provider "kubernetes" {
  host = "https://127.0.0.1:1"
}

module "data_plane" {
  source = "./module"

$inputs
}
EOF
}

write_root "$ALL_CRDS"
if ! init_out="$(terraform -chdir="$root" init -backend=false -input=false -no-color 2>&1)"; then
  printf '%s\n' "$init_out" >&2
  echo "check-install-refusals: FAIL  terraform init" >&2
  exit 1
fi

failed=0

# plan_case <name> <expected error substring, or empty for a plan that passes> <CRD revisions> [input line...]
plan_case() {
  local name="$1" want="$2" out flat rc=0 problems=()
  shift 2
  write_root "$@"
  out="$(terraform -chdir="$root" plan -refresh=false -input=false -no-color \
    -target=module.data_plane.terraform_data.install_checks \
    -target=module.data_plane.terraform_data.updater_admission_checks 2>&1)" || rc=$?
  # Terraform wraps its messages, and 1.7 draws a border beside them.
  flat="$(printf '%s' "$out" | sed 's/│//g' | tr '\n' ' ' | tr -s ' ')"
  if [ -n "$want" ]; then
    [ "$rc" -ne 0 ] || problems+=("the plan passed")
    [[ "$flat" == *"$want"* ]] || problems+=("missing: $want")
  else
    [ "$rc" -eq 0 ] || problems+=("terraform plan exited $rc")
  fi
  [[ "$out" != *"$SECRET"* ]] || problems+=("the output shows a secret input")
  if [ ${#problems[@]} -eq 0 ]; then
    printf 'check-install-refusals: PASS  %s\n' "$name"
    return
  fi
  printf 'check-install-refusals: FAIL  %s (%s)\n' "$name" "$(IFS=', '; echo "${problems[*]}")" >&2
  printf '%s\n' "$out" | sed 's/^/  | /' >&2
  failed=1
}

plan_case "accepts valid inputs" "" "$ALL_CRDS"

for input in release_version updater_pinned_root updater_feed_url updater_feed_cidrs; do
  plan_case "refuses a missing $input" "The argument \"$input\" is required" "$ALL_CRDS" "!$input"
done
plan_case "refuses an empty release_version" "release_version must name the release to install" \
  "$ALL_CRDS" 'release_version = ""'
plan_case "refuses a release_version with a leading v" "release_version must name the release to install" \
  "$ALL_CRDS" 'release_version = "v1.2.3"'
plan_case "refuses an empty updater_pinned_root" "updater_pinned_root must be TUF root metadata" \
  "$ALL_CRDS" 'updater_pinned_root = ""'
plan_case "refuses a path as updater_pinned_root" "Pass the content, not the file's path." \
  "$ALL_CRDS" 'updater_pinned_root = "./root.json"'
plan_case "refuses an empty updater_feed_url" "updater_feed_url must be the http:// or https:// base URL" \
  "$ALL_CRDS" 'updater_feed_url = ""'
plan_case "refuses empty updater_feed_cidrs" "updater_feed_cidrs must list at least one CIDR" \
  "$ALL_CRDS" 'updater_feed_cidrs = []'
plan_case "refuses a poll interval the applier would find stale" "updater_poll_interval must be at most 15m" \
  "$ALL_CRDS" 'updater_poll_interval = "1h"'
plan_case "accepts the longest poll interval" "" \
  "$ALL_CRDS" 'updater_poll_interval = "15m"'

plan_case "accepts a reset for the pinned root" "" \
  "$ALL_CRDS" "updater_reset_floor_for_root = \"sha256:$PINNED_ROOT_SHA\""
plan_case "refuses a reset for another root" "but the fingerprint of updater_pinned_root is sha256:$PINNED_ROOT_SHA" \
  "$ALL_CRDS" "updater_reset_floor_for_root = \"sha256:$(printf 'a%.0s' {1..64})\""
plan_case "refuses a fingerprint the applier can't read" "must be empty or a fingerprint of the form sha256:" \
  "$ALL_CRDS" "updater_reset_floor_for_root = \"$PINNED_ROOT_SHA\""

plan_case "refuses a cluster without the CRDs" "The cluster lacks CRDs this module needs: clusterspecs.lakehouse.allodium.dev," "{}"
plan_case "refuses a cluster that lacks one CRD" \
  "The cluster lacks CRDs this module needs: platformstates.lakehouse.allodium.dev. Apply this module's modules/crds submodule" \
  '{ for n, r in local.required_crd_revisions : n => r if n != "platformstates.lakehouse.allodium.dev" }'
plan_case "refuses an older CRD" "platformstates.lakehouse.allodium.dev has schema revision 0, this module requires" \
  'merge(local.required_crd_revisions, { "platformstates.lakehouse.allodium.dev" = 0 })'
plan_case "accepts newer CRDs" "" '{ for n, r in local.required_crd_revisions : n => r + 1 }'

plan_case "refuses an STS endpoint in catalog_only mode" "are used only when storage_credential_mode is" \
  "$ALL_CRDS" 'storage_credential_mode = "catalog_only"' 's3_sts_endpoint = "https://sts.example.com"'
plan_case "refuses vended credentials on AWS without a role" "but s3_role_arn is empty" \
  "$ALL_CRDS" 's3_endpoint = "https://s3.eu-west-1.amazonaws.com"'
plan_case "refuses Spark without a key" "spark_enabled is true, but" \
  "$ALL_CRDS" 'spark_enabled = true'
plan_case "refuses half a Spark key" "must be set together or both left empty" \
  "$ALL_CRDS" "spark_s3_access_key = \"${SECRET}_spark\""
plan_case "refuses Polaris's key as Spark's" "is the same key as s3_access_key" \
  "$ALL_CRDS" "spark_s3_access_key = \"$SECRET\"" "spark_s3_secret_key = \"${SECRET}_secret\""
plan_case "refuses a tool gateway outside the ingress namespace" "tool_gateway_address names a Service in namespace \"edge\"" \
  "$ALL_CRDS" 'tool_gateway_address = "ingress.edge.svc.cluster.local:443"'

# Running platform pods and the image allow-list, as the plan would read them.
# The live image-digests binding is absent unless ADMISSION_LIVE names its
# validationActions.
# admission_case <name> <expected error substring, or empty> <pods> <allow-list spec> [input line...]
admission_case() {
  local name="$1" want="$2" pods="$3" list="$4"
  shift 4
  ADMISSION_PODS="$pods" ADMISSION_LIST="$list" plan_case "$name" "$want" "$ALL_CRDS" "$@"
}

DIGEST_A="sha256:$(printf 'a%.0s' {1..64})"
DIGEST_B="sha256:$(printf 'b%.0s' {1..64})"
COMPUTE="allodium-dataplane-compute"
# pod <name> <ServiceAccount> <component label> <digest> [phase]
pod() {
  printf '{ metadata = { namespace = "%s", name = "%s", labels = { "app.kubernetes.io/component" = "%s" } }, spec = { serviceAccountName = "%s", containers = [{ name = "main", image = "example.com/image@%s" }] }, status = { phase = "%s" } }' \
    "$COMPUTE" "$1" "$3" "$2" "$4" "${5:-Running}"
}
GATEWAY_A="[$(pod gateway-0 allodium-gateway gateway "$DIGEST_A")]"
LISTED_A="{ verified = { \"${COMPUTE}__gateway\" = [\"$DIGEST_A\"] } }"
REFUSED="running pods in the platform namespaces use image digests the image allow-list does not hold for them"

admission_case "accepts enforcing admission on a fresh install" "" "[]" "{}"
admission_case "refuses enforcing admission over a pod running an unlisted image" \
  "$REFUSED, so admission would refuse them at their next restart: $COMPUTE/gateway-0. Wait until the release verifier lists the installed release" \
  "$GATEWAY_A" "{}"
admission_case "accepts enforcing admission over a pod running a listed image" "" "$GATEWAY_A" "$LISTED_A"
admission_case "accepts warning admission over a pod running an unlisted image" "" \
  "$GATEWAY_A" "{}" 'updater_admission_enforcement = "Warn"'
admission_case "ignores a finished pod running an unlisted image" "" \
  "[$(pod done-0 default web "$DIGEST_A" Succeeded)]" "{}"
admission_case "reads a list without extra digests as the provider returns it" "" \
  "$GATEWAY_A" "{ verified = { \"${COMPUTE}__gateway\" = [\"$DIGEST_A\"] }, extra = tolist(null) }"
admission_case "refuses an image listed for another component" "$REFUSED" \
  "[$(pod web-0 default web "$DIGEST_A")]" "$LISTED_A"
admission_case "refuses an extra digest under a privileged ServiceAccount" "$REFUSED" \
  "[$(pod gateway-0 allodium-gateway gateway "$DIGEST_B")]" "{ verified = { \"${COMPUTE}__gateway\" = [\"$DIGEST_A\"] }, extra = [\"$DIGEST_B\"] }"
admission_case "accepts a Spark digest under the Spark driver ServiceAccount" "" \
  "[$(pod sc-0 allodium-spark-driver sc-0 "$DIGEST_B")]" "{}" "updater_spark_allowed_digests = [\"$DIGEST_B\"]"
admission_case "refuses a Spark digest under the gateway's ServiceAccount" "$REFUSED" \
  "[$(pod gateway-0 allodium-gateway gateway "$DIGEST_B")]" "{}" "updater_spark_allowed_digests = [\"$DIGEST_B\"]"
ADMISSION_LIVE='["Deny"]' admission_case "keeps enforcing admission over a pod running an unlisted image" "" \
  "$GATEWAY_A" "{}"
ADMISSION_LIVE='["Audit", "Warn"]' admission_case "refuses switching warning admission to enforce over a pod running an unlisted image" \
  "$REFUSED" "$GATEWAY_A" "{}"
admission_case "names at most five pods" "and 1 more." \
  "[$(for i in 1 2 3 4 5 6; do pod "web-$i" default web "$DIGEST_A"; printf ','; done)]" "{}"
plan_case "refuses an unknown admission enforcement" 'updater_admission_enforcement must be "Deny" or "Warn"' \
  "$ALL_CRDS" 'updater_admission_enforcement = "Audit"'
plan_case "refuses a malformed Spark digest" "Each updater_spark_allowed_digests entry must have the form" \
  "$ALL_CRDS" "updater_spark_allowed_digests = [\"${DIGEST_B#sha256:}\"]"

# The Job that waits for a release. The plans below need no cluster, so they
# leave out what it waits for and state the value that makes it run again.
WAIT_JOB="module.data_plane.kubernetes_job_v1.await_install"

# plan_wait <value>: the plan's JSON.
plan_wait() {
  cat >"$module/wait_override.tf" <<EOF
locals {
  await_install_waited_at = "$1"
}
EOF
  terraform -chdir="$root" plan -refresh=false -input=false -no-color -out=wait.plan \
    -target="$WAIT_JOB" >"$root/wait.txt" 2>&1 || { cat "$root/wait.txt" >&2; return 1; }
  terraform -chdir="$root" show -json wait.plan
}

# wait_case <name> <value> <expected actions on the Job>
wait_case() {
  local got
  got="$(plan_wait "$2" | jq -c --arg job "$WAIT_JOB" '.resource_changes[] | select(.address == $job) | .change.actions')" || got="no plan"
  if [ "$got" = "$3" ]; then
    printf 'check-install-refusals: PASS  %s\n' "$1"
  else
    printf 'check-install-refusals: FAIL  %s (the plan for the Job is %s, want %s)\n' "$1" "$got" "$3" >&2
    failed=1
  fi
}

write_root "$ALL_CRDS"
# The provider gives a Job's resource limits only once it exists.
perl -0pi -e 's/    kubernetes_deployment\.updater(_applier)?,\n//g; s/\n          resources \{\n.*?\n          \}\n/\n/s' "$module/install_wait.tf"
# As the state of an apply that ran the Job: what its plan creates, with values
# for what only the cluster knows.
plan_wait first | jq '{
  version: 4, terraform_version: .terraform_version, serial: 1, lineage: "check", outputs: {},
  resources: [.resource_changes[] | select(.mode == "managed") | {
    module: .module_address, mode, type, name, provider: "provider[\"\(.provider_name)\"]",
    instances: [{
      schema_version: 0,
      attributes: (.change.after + {id: "\(.type)/\(.name)"}
        + (if .type == "terraform_data" then (.change.after.input | {value: ., type: "string"} | {input: ., output: .}) else {} end))
    }]}]}' >"$root/terraform.tfstate"
wait_case "keeps the Job that waited once a release is installed" first '["no-op"]'
wait_case "runs the Job that waits again until a release is installed" second '["delete","create"]'

exit "$failed"
