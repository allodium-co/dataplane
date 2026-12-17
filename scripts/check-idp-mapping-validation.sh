#!/usr/bin/env bash
# check-idp-mapping-validation.sh — prove the data-plane Terraform module
# enforces every idp_mapping validation rule at plan time:
#   - invalid or reserved Allodium group names are refused;
#   - unknown data-plane roles in role_bindings or service_accounts are refused;
#   - empty IdP group keys, subject keys, or catalog_admin_subjects entries are refused;
#   - invalid svc-* service-account client IDs are refused;
#   - service_accounts granting workspace:admin or catalog:admin are refused;
#   - valid empty and populated mappings pass validation (plan fails only for
#     want of a cluster).
#
# Usage:
#   scripts/check-idp-mapping-validation.sh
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

cat >"$root/main.tf" <<EOF
terraform {
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.27"
    }
  }
}

variable "idp_mapping" {
  type = object({
    groups = optional(map(string), {})
    role_bindings = optional(object({
      by_group   = optional(map(list(string)), {})
      by_subject = optional(map(list(string)), {})
    }), {})
    catalog_admin_subjects = optional(list(string), [])
    service_accounts = optional(map(object({
      groups         = optional(list(string), [])
      allodium_roles = optional(list(string), [])
      enabled        = optional(bool, true)
      expires_at     = optional(string, "")
    })), {})
  })
  default = {}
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
  updater_image          = "registry.example.com/updater@sha256:6666666666666666666666666666666666666666666666666666666666666666"
  idp_mapping            = var.idp_mapping
}
EOF

if ! init_out="$(terraform -chdir="$root" init -backend=false -input=false -no-color 2>&1)"; then
  printf '%s\n' "$init_out" >&2
  echo "check-idp-mapping-validation: FAIL  terraform init" >&2
  exit 1
fi

failed=0

# plan_case <name> <hcl_json_value> <expected error substring, or empty for valid control>
plan_case() {
  local name="$1" val="$2" want="$3" out flat problems=()
  out="$(TF_VAR_idp_mapping="$val" terraform -chdir="$root" plan -input=false -no-color 2>&1)" || true
  flat="$(printf '%s' "$out" | tr '\n' ' ' | tr -s ' ')"
  if [ -n "$want" ]; then
    [[ "$flat" == *"Invalid value for variable"* ]] || problems+=("no variable validation failure")
    [[ "$flat" == *"$want"* ]] || problems+=("missing: $want")
  else
    [[ "$flat" != *"Invalid value for variable"* ]] || problems+=("valid idp_mapping failed variable validation")
    [[ "$flat" != *"Resource precondition failed"* ]] || problems+=("a precondition failed")
  fi
  if [ ${#problems[@]} -eq 0 ]; then
    printf 'check-idp-mapping-validation: PASS  %s\n' "$name"
    return
  fi
  printf 'check-idp-mapping-validation: FAIL  %s (%s)\n' "$name" "$(IFS=', '; echo "${problems[*]}")" >&2
  printf '%s\n' "$out" | sed 's/^/  | /' >&2
  failed=1
}

plan_case "empty default mapping" '{}' ""

plan_case "valid populated mapping" '{
  "groups": {"entra-gid-analysts": "analysts"},
  "role_bindings": {
    "by_group": {"entra-gid-analysts": ["workspace:viewer", "compute:user"]},
    "by_subject": {"google-sub-1": ["workspace:viewer", "catalog:admin"]}
  },
  "catalog_admin_subjects": ["entra-oid-admin"],
  "service_accounts": {
    "svc-dbt": {
      "groups": ["analysts"],
      "allodium_roles": ["compute:user", "spark:user"],
      "enabled": true,
      "expires_at": "2030-01-01T00:00:00Z"
    }
  }
}' ""

plan_case "empty groups key" \
  '{"groups":{"":"analysts"}}' \
  "Each key in idp_mapping.groups must be a non-empty"

plan_case "invalid group pattern" \
  '{"groups":{"idp-a":"-bad"}}' \
  "Each Allodium group name in idp_mapping.groups must be 1-64 characters"

plan_case "reserved group service_admin" \
  '{"groups":{"idp-a":"service_admin"}}' \
  "reserved Polaris or data-plane principal role names"

plan_case "reserved group ALL" \
  '{"groups":{"idp-a":"ALL"}}' \
  "reserved Polaris or data-plane principal role names"

plan_case "reserved group trino-catalog-reader" \
  '{"groups":{"idp-a":"trino-catalog-reader"}}' \
  "reserved Polaris or data-plane principal role names"

plan_case "reserved group spark-catalog-writer" \
  '{"groups":{"idp-a":"spark-catalog-writer"}}' \
  "reserved Polaris or data-plane principal role names"

plan_case "unknown role in by_group" \
  '{"role_bindings":{"by_group":{"idp-a":["super:admin"]}}}' \
  "idp_mapping.role_bindings.by_group keys must be non-empty and every role must be a known data-plane role"

plan_case "unknown role in by_subject" \
  '{"role_bindings":{"by_subject":{"sub-a":["bogus:role"]}}}' \
  "idp_mapping.role_bindings.by_subject keys must be non-empty and every role must be a known data-plane role"

plan_case "empty catalog_admin_subjects entry" \
  '{"catalog_admin_subjects":["   "]}' \
  "Each entry in idp_mapping.catalog_admin_subjects must be a non-empty"

plan_case "invalid service_accounts client ID" \
  '{"service_accounts":{"dbt":{"groups":["analysts"]}}}' \
  "Each key in idp_mapping.service_accounts must be a valid service account client ID"

plan_case "reserved group in service_accounts" \
  '{"service_accounts":{"svc-dbt":{"groups":["service_admin"]}}}' \
  "Each group in idp_mapping.service_accounts must be 1-64 characters"

plan_case "unknown role in service_accounts" \
  '{"service_accounts":{"svc-dbt":{"allodium_roles":["bogus:role"]}}}' \
  "Each role in idp_mapping.service_accounts must be a known data-plane role"

plan_case "service_accounts refuses workspace:admin" \
  '{"service_accounts":{"svc-dbt":{"allodium_roles":["compute:user","workspace:admin"]}}}' \
  "idp_mapping.service_accounts must not grant workspace:admin or catalog:admin"

plan_case "service_accounts refuses catalog:admin" \
  '{"service_accounts":{"svc-dbt":{"allodium_roles":["catalog:admin"]}}}' \
  "idp_mapping.service_accounts must not grant workspace:admin or catalog:admin"

plan_case "service_accounts refuses invalid expires_at" \
  '{"service_accounts":{"svc-dbt":{"groups":["analysts"],"expires_at":"2030-01-01"}}}' \
  "idp_mapping.service_accounts expires_at must be empty or an RFC3339 UTC timestamp"

exit "$failed"
