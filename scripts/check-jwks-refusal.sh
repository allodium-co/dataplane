#!/usr/bin/env bash
# check-jwks-refusal.sh — prove the data-plane module refuses a jwks_json
# holding secret key material at plan time, without printing it.
#
# jwks_json is public signing keys only. A key set with a symmetric (oct) key
# or a private member must fail the plan, before the value is written to the
# state, the compute Helm release or the agent's Deployment, and the error
# must name the key and member but never the value: a plan's output lands in
# terminals and CI logs. A variable validation would print the whole value,
# so the module refuses it in a precondition, and this script holds it to
# that. Each case plans a throwaway root that calls the module with one
# jwks_json, whose secret values are a canary string, and checks:
#   - a secret input fails a precondition with the expected problem, and the
#     canary appears nowhere in the output, also when the caller passes it
#     as a sensitive value (Terraform would otherwise hide the message);
#   - a public key set, and an empty jwks_json, are not refused.
# The providers point at an address nothing listens on, so every plan fails
# for want of a cluster; the precondition fails before that matters, and is
# all the cases look at.
#
# Usage:
#   scripts/check-jwks-refusal.sh
#
# MODULE_DIR overrides the module under test (default: this repo's
# terraform/modules/data-plane), e.g. a copy with an older main.tf, to show
# the check fails without the precondition. TF_PLUGIN_CACHE_DIR is honoured.
# The root is written to a temp dir, so nothing lands in the repo. Exit 0
# only if every case passes.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODULE_DIR="$(cd "${MODULE_DIR:-$REPO/terraform/modules/data-plane}" && pwd)"
CANARY="SECRETCANARY"

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT

if [ -n "${TF_PLUGIN_CACHE_DIR:-}" ]; then
  mkdir -p "$TF_PLUGIN_CACHE_DIR"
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

variable "jwks_json" {
  type = string
}

variable "jwks_json_sensitive" {
  type    = bool
  default = false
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
  source = "$MODULE_DIR"

  chart_version          = "0.0.0"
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
  jwt_issuer             = "https://kc.example.com/realms/t"
  jwt_audience           = "aud"
  jwks_uri               = "https://kc.example.com/realms/t/protocol/openid-connect/certs"
  jwks_json              = var.jwks_json_sensitive ? sensitive(var.jwks_json) : var.jwks_json
  dataplane_domain       = "dp.example.com"
  tools_domain           = "dp.example.net"
  workspace_origin       = "https://app.example.com"
  tls                    = { secret_name = "tls" }
  catalog_admin_group    = "admins"
}
EOF

if ! init_out="$(terraform -chdir="$root" init -backend=false -input=false -no-color 2>&1)"; then
  printf '%s\n' "$init_out" >&2
  echo "check-jwks-refusal: FAIL  terraform init" >&2
  exit 1
fi

failed=0

# plan_case <name> <jwks_json> <expected problem, or empty for a control>
#           [sensitive: pass jwks_json to the module marked sensitive]
plan_case() {
  local name="$1" json="$2" want="$3" sensitive=false out problems=()
  [ "${4:-}" != sensitive ] || sensitive=true
  out="$(TF_VAR_jwks_json="$json" TF_VAR_jwks_json_sensitive="$sensitive" terraform -chdir="$root" plan -input=false -no-color 2>&1)" || true
  if [ -n "$want" ]; then
    [[ "$out" == *"Resource precondition failed"* ]] || problems+=("no precondition failure")
    [[ "$out" == *"$want"* ]] || problems+=("missing: $want")
    [[ "$out" != *"$CANARY"* ]] || problems+=("the secret value appears in the output")
  else
    [[ "$out" != *"jwks_json: "* ]] || problems+=("a public key set was refused")
    [[ "$out" != *"Resource precondition failed"* ]] || problems+=("a precondition failed")
    # An input the checks cannot evaluate fails in the module's locals
    # instead of in the precondition.
    [[ "$out" != *"in locals:"* ]] || problems+=("the module's locals failed to evaluate")
  fi
  if [ ${#problems[@]} -eq 0 ]; then
    printf 'check-jwks-refusal: PASS  %s\n' "$name"
    return
  fi
  failed=1
  printf 'check-jwks-refusal: FAIL  %s: %s\n' "$name" "$(IFS=';'; echo "${problems[*]}")" >&2
  printf '%s\n' "$out" | sed "s/$CANARY/<redacted>/g" >&2
}

plan_case "RSA key with its private exponent" \
  '{"keys":[{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZpt","e":"AQAB","d":"'"$CANARY"'"}]}' \
  'key 0 carries private member "d"'
plan_case "symmetric (oct) key" \
  '{"keys":[{"kty":"oct","k":"'"$CANARY"'"}]}' \
  'key 0 is a symmetric (oct) key'
plan_case "private member with a null value" \
  '{"keys":[{"kty":"RSA","n":"'"$CANARY"'","e":"AQAB","dp":null}]}' \
  'key 0 carries private member "dp"'
plan_case "mixed keys array: a private key and a string" \
  '{"keys":[{"kty":"EC","crv":"P-256","x":"f83O","y":"x_FE","d":"'"$CANARY"'"},"'"$CANARY"'"]}' \
  'key 0 carries private member "d"; key 1 is not a JSON object'
plan_case "RSA key with its private exponent, from a sensitive value" \
  '{"keys":[{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZpt","e":"AQAB","d":"'"$CANARY"'"}]}' \
  'key 0 carries private member "d"' sensitive
plan_case "public RSA key set (control)" \
  '{"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256","n":"0vx7agoebGcQSuuPiLJXZpt","e":"AQAB"}]}' \
  ''
plan_case "empty jwks_json (control)" '' ''

exit "$failed"
