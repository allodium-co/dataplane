#!/usr/bin/env bash
# check-install-render.sh — prove that the updater can install the signed
# release with what the data-plane Terraform module hands it. The updater has
# only ConfigMap/install-config to render the charts from, so a fact the charts
# need and the module leaves out, or one the updater can't read, is an install
# that never completes. For each scenario, the install-config the module plans
# must:
#   - parse as the updater parses it;
#   - render every packaged chart as the updater renders it;
#   - give each object the namespace of its component;
#   - give each container, and each image the agent is told to start, an image
#     the release manifest lists, by digest and from the install's registry.
#
# Usage:
#   scripts/check-install-render.sh <charts-dir> <release-dir>
#
#   <charts-dir>   the archives of `scripts/publish-charts.sh --package-only`
#   <release-dir>  the output of `scripts/release-manifest.sh` on them
#
# "defaults" has only the inputs a customer must set, "full" every input that
# changes a render and can be combined with the others. Each other scenario is
# "defaults" plus an input that "full" can't hold. A last run on a release whose
# agent is told no OPA image proves the check can fail.
#
# MODULE_DIR overrides the module under test (default: terraform/modules/data-plane).
# TF_PLUGIN_CACHE_DIR is honoured. Runs in a temp dir so nothing lands in the repo.

set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 <charts-dir> <release-dir>" >&2
  exit 2
fi

fail() {
  printf 'check-install-render: FAIL  %s\n' "$*" >&2
  exit 1
}

[ -d "$1" ] || fail "no charts directory $1"
[ -f "$2/release-manifest.json" ] || fail "no release-manifest.json in $2"
CHARTS_DIR="$(cd "$1" && pwd)"
MANIFEST="$(cd "$2" && pwd)/release-manifest.json"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODULE_DIR="$(cd "${MODULE_DIR:-$REPO/terraform/modules/data-plane}" && pwd)"
# The registry the "full" install pulls the first-party images from.
MIRROR="registry.example.com/mirror"

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT

if [ -n "${TF_PLUGIN_CACHE_DIR:-}" ]; then
  mkdir -p "$TF_PLUGIN_CACHE_DIR"
fi

# Built once instead of `go run` per scenario: go run turns every failure into
# exit 1, and the self-check must tell a refusal from a usage error.
(cd "$REPO" && go build -o "$root/release-manifest" ./cmd/release-manifest) ||
  fail "go build ./cmd/release-manifest"

module="$root/module"
mkdir "$module"
tar -cf - --exclude=.terraform --exclude='.terraform.lock.hcl' --exclude='terraform.tfstate*' \
  -C "$MODULE_DIR" . | tar -xf - -C "$module"

# The plan has no cluster to read the CRDs from.
cat >"$module/cluster_override.tf" <<'EOF'
locals {
  installed_crd_revisions = local.required_crd_revisions
}
EOF

cat >"$root/providers.tf" <<'EOF'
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
EOF

# The module in git names no updater image and refuses to plan without one. No
# chart renders from it or from the feed, so any valid values will do.
updater_inputs() {
  cat <<'EOF'
  release_version     = "1.2.3"
  updater_pinned_root = jsonencode({ signed = { _type = "root" } })
  updater_feed_url    = "https://releases.example.com"
  updater_feed_cidrs  = ["10.0.0.0/8"]
  updater_image       = "registry.example.com/updater@sha256:6666666666666666666666666666666666666666666666666666666666666666"
EOF
}

# write_defaults [input line...] — the inputs without a default, and the lines.
write_defaults() {
  cat <<EOF
module "data_plane" {
  source = "./module"

$(updater_inputs)

  s3_endpoint            = "https://s3.example.com"
  s3_access_key          = "fixture-access-key"
  s3_secret_key          = "fixture-secret-key"
  s3_bucket              = "acme-bucket"
  object_store_cidrs     = ["10.0.0.0/8"]
  postgres_password      = "fixture-postgres-password"
  control_plane_endpoint = "cp.example.com:443"
  control_plane_cidrs    = ["10.0.0.0/8"]
  api_server_cidrs       = ["10.0.0.0/8"]
  workspace_id           = "ws-0000000000"
  enrollment_token       = "fixture-enrollment-token"
  jwt_audience           = "allodium-dp"
  dataplane_domain       = "dp.example.com"
  tools_domain           = "tools.example.net"
  workspace_origin       = "https://app.example.com"
  tls                    = { secret_name = "wildcard-tls" }

$(printf '  %s\n' "$@")
}
EOF
}

# The certificates are never parsed: the module only looks for the PEM header.
write_full() {
  cat <<EOF
locals {
  ca = "-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n"
}

module "data_plane" {
  source = "./module"

$(updater_inputs)

  storage_namespace = "acme-storage"
  compute_namespace = "acme-compute"
  issuer_namespace  = "acme-issuer"
  updater_namespace = "acme-updater"

  s3_endpoint             = "http://s3.example.com:9000"
  s3_region               = "eu-west-1"
  s3_access_key           = "fixture-access-key"
  s3_secret_key           = "fixture-secret-key"
  s3_bucket               = "acme-bucket"
  storage_credential_mode = "vended"
  s3_sts_endpoint         = "https://sts.example.com:9443"
  s3_role_arn             = "arn:aws:iam::123456789012:role/acme-polaris"
  object_store_cidrs      = ["10.0.0.0/8"]

  postgres_password     = "fixture-postgres-password"
  postgres_storage_size = "80Gi"
  storage_class         = "fast-ssd"

  control_plane_endpoint  = "cp.example.com:8443"
  control_plane_cidrs     = ["10.0.0.0/8"]
  control_plane_ca_bundle = local.ca
  api_server_cidrs        = ["10.0.0.0/8"]
  workspace_id            = "ws-0000000000"
  agent_id                = "agent-second"
  enrollment_token        = "fixture-enrollment-token"

  jwt_audience        = "allodium-dp"
  require_auth        = true
  catalog_admin_group = "lakehouse-admins"
  drop_with_purge     = false

  allow_rules_without_network_policy_enforcement = true

  spark_enabled        = true
  spark_s3_access_key  = "fixture-spark-access-key"
  spark_s3_secret_key  = "fixture-spark-secret-key"
  spark_executor_quota = { pods = 7, cpu = "14", memory = "56Gi" }

  dataplane_domain             = "dp.example.com"
  tools_domain                 = "tools.example.net"
  workspace_origin             = "https://app.example.com"
  tls                          = { cert_manager = { issuer_kind = "Issuer", issuer_name = "acme-ca" } }
  ingress_controller_namespace = "edge"
  ingress_class_name           = "edge"
  ingress_trusted_proxy_hops   = 2
  tool_gateway_address         = "edge-controller.edge.svc.cluster.local:443"
  tool_gateway_ca_bundle       = local.ca

  issuer_signing_key_rotation = {
    schedule     = "*/15 * * * *"
    max_key_age  = "720h"
    publish_wait = "30m"
    retire_wait  = "90m"
  }

  idp = {
    issuer            = "https://idp.example.com/oauth2"
    client_id         = "allodium-dp-client"
    client_secret_ref = { name = "idp-client-secret", key = "secret" }
    ca_bundle         = local.ca
    preset            = "google"
    hosted_domain     = "example.com"
    subject_claim     = "oid"
    username_claim    = "preferred_username"
    groups_claim      = "groups"
    scopes            = "openid email"
    egress_cidrs      = ["10.1.0.0/16"]
    egress_ports      = [8443]
    egress_proxy      = { url = "http://proxy.example.com:3128", cidrs = ["10.2.0.0/16"], ports = [3128] }
  }
  idp_mapping = {
    groups = { "idp-analysts" = "analysts" }
    role_bindings = {
      by_group   = { "analysts" = ["compute:user"] }
      by_subject = { "subject-1" = ["workspace:viewer"] }
    }
    catalog_admin_subjects = ["subject-2"]
    service_accounts = {
      "svc-dbt" = {
        groups         = ["analysts"]
        allodium_roles = ["compute:user"]
        expires_at     = "2099-01-01T00:00:00Z"
      }
      "svc-off" = { enabled = false }
    }
  }

  query_log_exporters = {
    "otlp_http/siem" = {
      endpoint      = "https://siem.example.com:4318"
      headers       = { authorization = "Bearer \$\${env:SIEM_TOKEN}" }
      sending_queue = { enabled = true, storage = "file_storage/queue", queue_size = 20000000 }
    }
  }
  query_log_exporter_env         = [{ name = "SIEM_TOKEN", secret_name = "siem", secret_key = "token" }]
  query_log_egress               = [{ cidrs = ["198.51.100.20/32"], ports = [4318] }]
  query_log_metrics_namespaces   = ["monitoring"]
  query_log_queue_size_gib       = 5
  query_log_storage_class        = "slow-hdd"
  query_history_retention_months = 24

  image_registry_credentials = {
    "registry.example.com" = { username = "fixture-user", password = "fixture-password" }
  }
  updater_image_registry = "$MIRROR"
}
EOF
}

write_scenario() {
  case "$1" in
    defaults) write_defaults ;;
    full) write_full ;;
    catalog-only) write_defaults 'storage_credential_mode = "catalog_only"' ;;
    tools-certificate) write_defaults 'tools_tls_secret_name = "tools-tls"' ;;
    own-signing-key) write_defaults 'issuer_signing_key_secret_name = "acme-signing-key"' ;;
    # The key of a Spark that was turned off stays set until it is revoked.
    retired-spark-key) write_defaults \
      'spark_enabled = false' \
      'spark_s3_access_key = "fixture-spark-access-key"' \
      'spark_s3_secret_key = "fixture-spark-secret-key"' ;;
    *) fail "no scenario $1" ;;
  esac
}

# The module call is replaced between scenarios at one address and source, so
# one init serves them all.
plan_scenario() {
  local scenario="$1" out
  write_scenario "$scenario" >"$root/main.tf"
  if [ ! -d "$root/.terraform" ]; then
    out="$(terraform -chdir="$root" init -backend=false -input=false -no-color 2>&1)" || {
      printf '%s\n' "$out" >&2
      fail "terraform init"
    }
  fi
  # install_checks refuses inputs that contradict each other, so a scenario
  # that plans it is an install a customer can have.
  out="$(terraform -chdir="$root" plan -refresh=false \
    -target=module.data_plane.kubernetes_config_map.install_config \
    -target=module.data_plane.terraform_data.install_checks \
    -input=false -no-color -out="$root/$scenario.bin" 2>&1)" || {
    sed -n '/Error:/,$p' <<<"$out" >&2
    fail "$scenario: terraform plan"
  }
  terraform -chdir="$root" show -json "$root/$scenario.bin" >"$root/$scenario.json" ||
    fail "$scenario: terraform show"
}

# render <plan> <manifest> <charts-dir> [flag...]
render() {
  local plan="$1" manifest="$2" charts="$3"
  shift 3
  "$root/release-manifest" render-install \
    --manifest "$manifest" --charts-dir "$charts" --plan "$plan" "$@" 2>&1
}

failed=0
for scenario in defaults full catalog-only tools-certificate own-signing-key retired-spark-key; do
  plan_scenario "$scenario"
  flags=()
  [ "$scenario" != full ] || flags=(--image-registry "$MIRROR")
  if result="$(render "$root/$scenario.json" "$MANIFEST" "$CHARTS_DIR" ${flags[@]+"${flags[@]}"})"; then
    printf 'check-install-render: PASS  %s: %s\n' "$scenario" "${result#release-manifest render-install: }"
  else
    printf '%s\n' "$result" >&2
    printf 'check-install-render: FAIL  %s: the updater could not install the release\n' "$scenario" >&2
    failed=1
  fi
done

# The release must name the image that enforces the access policy beside every
# warehouse: with an empty TRINO_OPA_IMAGE the agent starts the one built into
# it. In this release neither the manifest nor the chart names one.
emptied="$root/emptied"
mkdir "$emptied" "$root/unpacked"
cp "$CHARTS_DIR"/*.tgz "$emptied/"
archive="$emptied/$(jq -er '.components[] | select(.name == "compute") | .chart | "\(.name)-\(.version).tgz"' "$MANIFEST")"
tar -xzf "$archive" -C "$root/unpacked"
values="$root/unpacked/allodium-dataplane-compute/charts/allodium-agent/values.yaml"
sed 's/^  trinoOpaImage: .*/  trinoOpaImage: ""/' "$values" >"$root/values.yaml"
! cmp -s "$values" "$root/values.yaml" || fail "the agent chart's values name no trinoOpaImage to empty"
mv "$root/values.yaml" "$values"
# Else macOS tar adds its own metadata files, which no chart may hold.
COPYFILE_DISABLE=1 tar -czf "$archive" -C "$root/unpacked" allodium-dataplane-compute
digest="sha256:$(shasum -a 256 "$archive" | cut -d' ' -f1)"
jq --arg digest "$digest" '(.components[] | select(.name == "compute"))
  |= (.chart.digest = $digest | .images |= map(select(.name != "trino-opa")))' \
  "$MANIFEST" >"$emptied/release-manifest.json"
status=0
result="$(render "$root/defaults.json" "$emptied/release-manifest.json" "$emptied")" || status=$?
if [ "$status" -eq 1 ] && grep -q 'env TRINO_OPA_IMAGE: ""' <<<"$result"; then
  printf 'check-install-render: PASS  refuses a release with an empty TRINO_OPA_IMAGE\n'
else
  printf '%s\n' "$result" >&2
  printf 'check-install-render: FAIL  an empty TRINO_OPA_IMAGE was not refused (exit %d)\n' "$status" >&2
  failed=1
fi

exit "$failed"
