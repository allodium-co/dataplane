#!/usr/bin/env bash
# check-install-config.sh — prove the data-plane Terraform module plans a
# ConfigMap/install-config with:
#   - schema_version = "1" and handoff_ready = "1";
#   - valid install.json containing non-secret install facts and idpMappingHash;
#   - zero secret values (raw or base64-encoded) anywhere in the ConfigMap;
#   - zero image references anywhere in the ConfigMap;
#   - crd_revision = the sum of the schema revisions of the cluster's CRDs,
#     here stand-in revisions, since the plan has no cluster to read;
#   - no module_version, since the module in git is not a release.
#     scripts/module-release.sh checks the key on a released module.
#
# Usage:
#   scripts/check-install-config.sh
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

SENTINEL_S3_AK="SENTINEL_S3_ACCESS_KEY_9911"
SENTINEL_S3_SK="SENTINEL_S3_SECRET_KEY_9922"
SENTINEL_SPARK_AK="SENTINEL_SPARK_ACCESS_KEY_9933"
SENTINEL_SPARK_SK="SENTINEL_SPARK_SECRET_KEY_9944"
SENTINEL_PG_PW="SENTINEL_POSTGRES_PASSWORD_9955"
SENTINEL_TOKEN="SENTINEL_ENROLLMENT_TOKEN_9966"
SENTINEL_REG_USER="SENTINEL_REG_USER_9977"
SENTINEL_REG_PASS="SENTINEL_REG_PASS_9988"

SENTINEL_ISSUER_IMG="registry.example.com/sentinel-issuer@sha256:1111111111111111111111111111111111111111111111111111111111111111"
SENTINEL_QL_IMG="registry.example.com/sentinel-query-log@sha256:2222222222222222222222222222222222222222222222222222222222222222"
SENTINEL_AGENT_REPO="registry.example.com/sentinel-agent"
SENTINEL_SPARK_REPO="registry.example.com/sentinel-spark"
SENTINEL_MARIMO_IMG="registry.example.com/sentinel-marimo@sha256:3333333333333333333333333333333333333333333333333333333333333333"
SENTINEL_UPDATER_IMG="registry.example.com/sentinel-updater@sha256:6666666666666666666666666666666666666666666666666666666666666666"

module="$root/module"
mkdir "$module"
tar -cf - --exclude=.terraform --exclude='.terraform.lock.hcl' --exclude='terraform.tfstate*' \
  -C "$MODULE_DIR" . | tar -xf - -C "$module"
cat >"$module/cluster_override.tf" <<'EOF'
locals {
  installed_crd_revisions = {
    "clusterspecs.lakehouse.allodium.dev" = 5
    "releases.lakehouse.allodium.dev"     = 6
  }
}
EOF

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

  chart_version          = "0.0.0"
  s3_endpoint            = "https://s3.example.com"
  s3_access_key          = "$SENTINEL_S3_AK"
  s3_secret_key          = "$SENTINEL_S3_SK"
  s3_bucket              = "acme-bucket"
  object_store_cidrs     = ["10.0.0.0/8"]
  spark_enabled          = true
  spark_s3_access_key    = "$SENTINEL_SPARK_AK"
  spark_s3_secret_key    = "$SENTINEL_SPARK_SK"
  postgres_password      = "$SENTINEL_PG_PW"
  control_plane_endpoint = "cp.example.com:443"
  control_plane_cidrs    = ["10.0.0.0/8"]
  api_server_cidrs       = ["10.0.0.0/8"]
  workspace_id           = "ws-0000000000"
  enrollment_token       = "$SENTINEL_TOKEN"
  jwt_audience           = "allodium-dp"
  dataplane_domain       = "dp.example.com"
  tools_domain           = "tools.example.net"
  workspace_origin       = "https://app.example.com"
  tls                    = { secret_name = "wildcard-tls" }
  issuer_image           = "$SENTINEL_ISSUER_IMG"
  query_log_image        = "$SENTINEL_QL_IMG"
  agent_image            = { repository = "$SENTINEL_AGENT_REPO", digest = "sha256:4444444444444444444444444444444444444444444444444444444444444444" }
  spark_image            = { repository = "$SENTINEL_SPARK_REPO", digest = "sha256:5555555555555555555555555555555555555555555555555555555555555555" }
  tool_images            = { marimo = "$SENTINEL_MARIMO_IMG" }
  updater_image          = "$SENTINEL_UPDATER_IMG"
  image_registry_credentials = {
    "registry.example.com" = {
      username = "$SENTINEL_REG_USER"
      password = "$SENTINEL_REG_PASS"
    }
  }
  idp = {
    issuer    = "https://idp.example.com/oauth2"
    client_id = "allodium-dp-client"
    client_secret_ref = {
      name = "idp-client-secret"
      key  = "client-secret"
    }
    preset         = "generic"
    subject_claim  = "sub"
    username_claim = "preferred_username"
    groups_claim   = "groups"
    scopes         = "openid profile email"
    egress_cidrs   = ["10.1.0.0/16"]
    egress_proxy = {
      url   = "http://proxy.example.com:3128"
      cidrs = ["10.2.0.0/16"]
      ports = [3128]
    }
  }
  idp_mapping = {
    groups = { "idp-analysts" = "analysts" }
    service_accounts = {
      "svc-dbt" = {
        groups         = ["analysts"]
        allodium_roles = ["compute:user"]
        enabled        = true
        expires_at     = "2030-01-01T00:00:00Z"
      }
    }
  }
}
EOF

if ! init_out="$(terraform -chdir="$root" init -backend=false -input=false -no-color 2>&1)"; then
  printf '%s\n' "$init_out" >&2
  echo "check-install-config: FAIL  terraform init" >&2
  exit 1
fi

if ! plan_out="$(terraform -chdir="$root" plan -refresh=false \
  -target=module.data_plane.kubernetes_config_map.install_config \
  -input=false -no-color -out="$root/plan.bin" 2>&1)"; then
  printf '%s\n' "$plan_out" >&2
  echo "check-install-config: FAIL  terraform plan" >&2
  exit 1
fi

terraform -chdir="$root" show -json "$root/plan.bin" >"$root/plan.json"

cm_json="$(jq -er '
  .planned_values.root_module.child_modules[]
  | select(.address == "module.data_plane")
  | .resources[]
  | select(.address == "module.data_plane.kubernetes_config_map.install_config")
  | .values
' "$root/plan.json")"

failed=0
check() {
  local desc="$1"
  shift
  if "$@" >/dev/null; then
    printf 'check-install-config: PASS  %s\n' "$desc"
  else
    printf 'check-install-config: FAIL  %s\n' "$desc" >&2
    failed=1
  fi
}

check "ConfigMap name is install-config" \
  jq -e '.metadata[0].name == "install-config"' <<<"$cm_json"

check "schema_version is 1" \
  jq -e '.data.schema_version == "1"' <<<"$cm_json"

check "handoff_ready marker is 1" \
  jq -e '.data.handoff_ready == "1"' <<<"$cm_json"

check "crd_revision is the sum of the cluster's schema revisions" \
  jq -e '.data.crd_revision == "11"' <<<"$cm_json"

check "no module_version from a module that is not a release" \
  jq -e '.data | has("module_version") | not' <<<"$cm_json"

install_json="$(jq -er '.data["install.json"]' <<<"$cm_json")"

check "install.json parses and has schemaVersion 1" \
  jq -e '.schemaVersion == 1 and .enabled == true and .domain == "dp.example.com"' <<<"$install_json"

check "install.json carries 64-hex issuer.idpMappingHash" \
  jq -e '.issuer.idpMappingHash | test("^[0-9a-f]{64}$")' <<<"$install_json"

check "install.json carries objectStore.credentialsChecksum as 64-hex hash" \
  jq -e '.objectStore.credentialsChecksum | test("^[0-9a-f]{64}$")' <<<"$install_json"

check "install.json carries service account metadata without secrets" \
  jq -e '.issuer.serviceAccounts["svc-dbt"].enabled == true and .issuer.serviceAccounts["svc-dbt"].expiresAt == "2030-01-01T00:00:00Z"' <<<"$install_json"

check "install.json carries issuer.idp with secret referenced by name/key only" \
  jq -e '.issuer.idp.issuer == "https://idp.example.com/oauth2" and .issuer.idp.clientId == "allodium-dp-client" and .issuer.idp.clientSecretRef.name == "idp-client-secret" and .issuer.idp.clientSecretRef.key == "client-secret" and .issuer.idp.egressProxyUrl == "http://proxy.example.com:3128" and ((.issuer.idp | has("clientSecret")) | not)' <<<"$install_json"

check "install.json references imagePull secrets by name only" \
  jq -e '.secrets.imagePull.compute == ["image-pull"] and .secrets.imagePull.storage == ["image-pull"] and .secrets.imagePull.issuer == ["image-pull"]' <<<"$install_json"

for secret in \
  "$SENTINEL_S3_AK" \
  "$SENTINEL_S3_SK" \
  "$SENTINEL_SPARK_AK" \
  "$SENTINEL_SPARK_SK" \
  "$SENTINEL_PG_PW" \
  "$SENTINEL_TOKEN" \
  "$SENTINEL_REG_USER" \
  "$SENTINEL_REG_PASS"; do
  b64="$(printf '%s' "$secret" | base64 | tr -d '\n')"
  if grep -Fq "$secret" <<<"$cm_json" || grep -Fq "$b64" <<<"$cm_json"; then
    printf 'check-install-config: FAIL  secret leaked into install-config (%s)\n' "$secret" >&2
    failed=1
  fi
done
[ "$failed" -eq 0 ] && printf 'check-install-config: PASS  no secret value (raw or base64) in install-config\n'

img_leaked=0
for img in \
  "$SENTINEL_ISSUER_IMG" \
  "$SENTINEL_QL_IMG" \
  "$SENTINEL_AGENT_REPO" \
  "$SENTINEL_SPARK_REPO" \
  "$SENTINEL_MARIMO_IMG" \
  "$SENTINEL_UPDATER_IMG"; do
  if grep -Fq "$img" <<<"$cm_json"; then
    printf 'check-install-config: FAIL  image reference leaked into install-config (%s)\n' "$img" >&2
    img_leaked=1
    failed=1
  fi
done
[ "$img_leaked" -eq 0 ] && printf 'check-install-config: PASS  no image reference in install-config\n'

exit "$failed"
