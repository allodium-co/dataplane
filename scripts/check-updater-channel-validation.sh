#!/usr/bin/env bash
# check-updater-channel-validation.sh — prove the data-plane Terraform module's
# updater_channel does what the release verifier needs:
#   - accepts the default (stable) and explicit stable, beta, and dev;
#   - refuses rc, canary, empty, and other unknown channels at `terraform validate`.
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

# write_main_tf [channel]
write_main_tf() {
  local channel_line=""
  if [ "$#" -gt 0 ]; then
    channel_line="  updater_channel        = \"$1\""
  fi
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
  source = "$MODULE_DIR"

  release_version        = "1.2.3"
  updater_pinned_root    = jsonencode({ signed = { _type = "root" } })
  updater_feed_url       = "https://releases.example.com"
  updater_feed_cidrs     = ["10.0.0.0/8"]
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

exit "$failed"
