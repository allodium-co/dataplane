#!/usr/bin/env bash
# check-updater-channel-validation.sh — prove the data-plane Terraform module's
# updater_channel does what the release verifier needs:
#   - accepts the default (stable) and explicit stable, beta, and dev;
#   - refuses rc, canary, empty, and other unknown channels at `terraform validate`;
#   - tells the verifier the installed chart version runs, and on channel dev an
#     older version that still changes with every install.
#
# Usage:
#   scripts/check-updater-channel-validation.sh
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

# The verifier's Deployment can't be planned without a cluster, so the
# expression of its variable is repeated in a resource that needs none.
running_version="$(awk '
  /^ *name *= *"VERIFIER_RUNNING_VERSION"$/ { found = 1; next }
  found && /^ *value *= / { sub(/^ *value *= */, ""); print }
  { found = 0 }
' "$module/updater.tf")"
if [ -z "$running_version" ] || [[ "$running_version" == *$'\n'* ]]; then
  echo "check-updater-channel-validation: FAIL  want one VERIFIER_RUNNING_VERSION in updater.tf" >&2
  exit 1
fi
cat >"$module/check_running_version.tf" <<EOF
resource "terraform_data" "check_running_version" {
  input = $running_version
}
EOF

# write_main_tf [channel [chart_version]]
write_main_tf() {
  local channel_line="" chart_version="${2:-0.0.0}"
  if [ "$#" -gt 0 ]; then
    channel_line="  updater_channel        = \"$1\""
  fi
  cat >"$root/main.tf" <<EOF
terraform {
  required_providers {
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.12"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.27"
    }
  }
}

provider "kubernetes" {
  host = "https://127.0.0.1:1"
}

provider "helm" {
  kubernetes {
    host = "https://127.0.0.1:1"
  }
}

module "data_plane" {
  source = "./module"

  chart_version          = "$chart_version"
  s3_endpoint            = "https://s3.example.com"
  s3_access_key          = "ak"
  s3_secret_key          = "sk"
  s3_bucket              = "bucket"
  object_store_cidrs     = ["10.0.0.0/8"]
  postgres_password      = "pw"
  control_plane_endpoint = "cp.example.com:443"
  control_plane_cidrs    = ["10.0.0.0/8"]
  api_server_cidrs       = ["10.0.0.0/8"]
  workspace_id           = "ws-0000000000"
  enrollment_token       = "tok"
  jwt_audience           = "aud"
  dataplane_domain       = "dp.example.com"
  tools_domain           = "tools.example.net"
  workspace_origin       = "https://app.example.com"
  tls                    = { secret_name = "tls" }
$channel_line
}
EOF
}

write_main_tf
if ! init_out="$(terraform -chdir="$root" init -backend=false -input=false -no-color 2>&1)"; then
  printf '%s\n' "$init_out" >&2
  echo "check-updater-channel-validation: FAIL  terraform init" >&2
  exit 1
fi

failed=0

# validate_case <name> <want_error_or_empty> [channel_value]
validate_case() {
  local name="$1" want="$2" out flat rc=0 problems=()
  shift 2
  if [ "$#" -gt 0 ]; then
    write_main_tf "$1"
  else
    write_main_tf
  fi
  out="$(terraform -chdir="$root" validate -no-color 2>&1)" || rc=$?
  flat="$(printf '%s' "$out" | tr '\n' ' ' | tr -s ' ')"
  if [ -n "$want" ]; then
    [ "$rc" -ne 0 ] || problems+=("terraform validate exited 0")
    [[ "$flat" == *"Invalid value for variable"* ]] || problems+=("no variable validation failure")
    [[ "$flat" == *"$want"* ]] || problems+=("missing: $want")
  else
    [ "$rc" -eq 0 ] || problems+=("terraform validate exited $rc")
    [[ "$flat" != *"Invalid value for variable"* ]] || problems+=("valid updater_channel failed variable validation")
  fi
  if [ ${#problems[@]} -eq 0 ]; then
    printf 'check-updater-channel-validation: PASS  %s\n' "$name"
    return
  fi
  printf 'check-updater-channel-validation: FAIL  %s (%s)\n' "$name" "$(IFS=', '; echo "${problems[*]}")" >&2
  printf '%s\n' "$out" | sed 's/^/  | /' >&2
  failed=1
}

expected_err="updater_channel must be one of stable, beta, or dev."

validate_case "default channel (omitted)" ""
validate_case "accepts stable" "" "stable"
validate_case "accepts beta" "" "beta"
validate_case "accepts dev" "" "dev"

validate_case "refuses rc" "$expected_err" "rc"
validate_case "refuses canary" "$expected_err" "canary"
validate_case "refuses empty" "$expected_err" ""
validate_case "refuses unknown channel" "$expected_err" "staging"

# running_version_case <channel> <chart_version> <want>
running_version_case() {
  local channel="$1" chart_version="$2" want="$3" out got
  write_main_tf "$channel" "$chart_version"
  if ! out="$(terraform -chdir="$root" plan -refresh=false -input=false -no-color \
    -target=module.data_plane.terraform_data.check_running_version -out="$root/plan.bin" 2>&1)"; then
    printf '%s\n' "$out" | sed 's/^/  | /' >&2
    got="no plan"
  else
    got="$(terraform -chdir="$root" show -json "$root/plan.bin" |
      jq -r '[.planned_values | .. | objects | select(.name? == "check_running_version") | .values.input] | join(" ")')"
  fi
  if [ "$got" = "$want" ]; then
    printf 'check-updater-channel-validation: PASS  %s install of %s runs as %s\n' "$channel" "$chart_version" "$got"
    return
  fi
  printf 'check-updater-channel-validation: FAIL  %s install of %s runs as %s, want %s\n' "$channel" "$chart_version" "$got" "$want" >&2
  failed=1
}

running_version_case stable 1.4.2 1.4.2
running_version_case beta 1.5.0-beta.3 1.5.0-beta.3
running_version_case dev 0.0.0-dev.1700000000 0.0.0-base.1700000000
running_version_case dev 0.0.0-dev.1700000001 0.0.0-base.1700000001

exit "$failed"
