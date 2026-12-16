#!/usr/bin/env bash
# check-install-render.sh — prove that Helm, given the values the data-plane
# Terraform module hands helm_release, renders exactly the objects the release
# verifier renders from the signed manifest and ConfigMap/install-config. The
# updater takes over a Helm-installed platform only when the two are equal, so
# any difference here is an install it can never adopt.
#
# Usage:
#   scripts/check-install-render.sh <charts-dir> <release-dir>
#
#   <charts-dir>   the archives of `scripts/publish-charts.sh --package-only`
#   <release-dir>  the output of `scripts/release-manifest.sh` on them
#
# Two installs are compared: "defaults", with only the inputs a customer must
# set, and "full", with every input that changes a render, images included. A
# last run on a plan with an emptied image proves the comparison can fail.
#
# A helm_release can't be planned without a registry and a cluster. The check
# plans a copy of the module in which each helm_release block's own name,
# chart, version, namespace and values expressions are repeated in a
# terraform_data resource, which needs neither.
#
# Both sides render as a first install: Job names carry the Helm revision from
# the second one on, which no plan knows.
#
# MODULE_DIR overrides the module under test (default: terraform/modules/data-plane).
# FIRST_PARTY_REGISTRY is the registry the manifest was made with (default:
# ghcr.io/allodium-co/dataplane). TF_PLUGIN_CACHE_DIR is honoured. Runs in a
# temp dir so nothing lands in the repo.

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
# The module in git names no updater image and refuses to plan without one. No
# chart renders from it, so any digest will do.
UPDATER_IMAGE="registry.example.com/updater@sha256:6666666666666666666666666666666666666666666666666666666666666666"
FIRST_PARTY_REGISTRY="${FIRST_PARTY_REGISTRY:-ghcr.io/allodium-co/dataplane}"
RELEASE_COUNT=3

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT

if [ -n "${TF_PLUGIN_CACHE_DIR:-}" ]; then
  mkdir -p "$TF_PLUGIN_CACHE_DIR"
fi

# Built once instead of `go run` per comparison: go run turns every failure
# into exit 1, and the self-check must tell a difference from a usage error.
(cd "$REPO" && go build -o "$root/release-manifest" ./cmd/release-manifest) ||
  fail "go build ./cmd/release-manifest"

module="$root/module"
mkdir "$module"
tar -cf - --exclude=.terraform --exclude='.terraform.lock.hcl' --exclude='terraform.tfstate*' \
  -C "$MODULE_DIR" . | tar -xf - -C "$module"

# install-config states the schema revisions of the cluster's CRDs, and the
# plan has no cluster to read them from. No chart renders from them.
cat >"$module/cluster_override.tf" <<'EOF'
locals {
  installed_crd_revisions = {}
}
EOF

# The awk program below reads the layout terraform fmt writes.
terraform fmt "$module" >/dev/null || fail "terraform fmt of the module copy"

# An argument on neither list fails: it may change what Helm renders, and the
# comparison would not see it.
if ! awk -v want_blocks="$RELEASE_COUNT" '
  function problem(msg) {
    printf "%s: helm_release.%s: %s\n", FILENAME, label, msg > "/dev/stderr"
    bad = 1
  }
  BEGIN {
    n = split("name chart version namespace values", copied, " ")
    for (i = 1; i <= n; i++) is_copied[copied[i]] = 1
    m = split("repository timeout wait wait_for_jobs atomic cleanup_on_fail max_history depends_on lifecycle", neutral, " ")
    for (i = 1; i <= m; i++) is_neutral[neutral[i]] = 1
  }
  !inside && /^resource "helm_release" / {
    label = $3
    gsub(/"/, "", label)
    blocks++
    if ($0 !~ /[{]$/) { problem("block is on one line"); next }
    inside = 1
    copying = 0
    body = ""
    split("", seen)
    next
  }
  !inside { next }
  /^[}]/ {
    inside = 0
    for (i = 1; i <= n; i++) if (!(copied[i] in seen)) problem("has no " copied[i])
    printf "resource \"terraform_data\" \"helm_release_%s\" {\n  input = {\n%s  }\n}\n\n", label, body
    next
  }
  /^ *\/[*]/ { problem("holds a block comment, which this check cannot read") }
  /^  [A-Za-z_]/ {
    key = $1
    copying = (key in is_copied)
    if (copying) seen[key] = 1
    else if (!(key in is_neutral)) problem("sets " key ", which this check does not know to leave the render alone")
  }
  /^  (#|\/\/)/ { copying = 0 }
  /^ +ignore_changes / { problem("ignores changes, so Helm may keep values other than the planned ones") }
  copying && /<</ { problem("has a heredoc, which this check cannot read") }
  copying { body = body $0 "\n" }
  END {
    if (blocks != want_blocks) {
      printf "found %d helm_release blocks, want %d\n", blocks, want_blocks > "/dev/stderr"
      bad = 1
    }
    exit bad
  }
' "$module"/*.tf >"$root/releases.tf"; then
  fail "cannot read the module's helm_release blocks"
fi
mv "$root/releases.tf" "$module/check_install_render.tf"

targets=(-target=module.data_plane.kubernetes_config_map.install_config)
while IFS= read -r name; do
  targets+=("-target=module.data_plane.terraform_data.$name")
done < <(sed -n 's/^resource "terraform_data" "\(helm_release_[^"]*\)".*/\1/p' "$module/check_install_render.tf")

chart_version="$(jq -er .version "$MANIFEST")" || fail "no version in $MANIFEST"

image_digest() {
  jq -er --arg name "$1" '[.components[].images[]? | select(.name == $name) | .digest] | unique | if length == 1 then .[0] else error("want one digest") end' "$MANIFEST" ||
    fail "the manifest does not name one digest for image $1"
}
agent_digest="$(image_digest allodium-agent)"
spark_digest="$(image_digest spark-connect)"
marimo_digest="$(image_digest marimo)"
query_log_digest="$(image_digest query-log)"
issuer_digest="$(image_digest issuer)"

cat >"$root/providers.tf" <<EOF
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
EOF

# Only the inputs without a default, and the updater image.
write_defaults() {
  cat <<EOF
module "data_plane" {
  source = "./module"

  chart_version          = "$chart_version"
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
  updater_image          = "$UPDATER_IMAGE"
}
EOF
}

# Every input a chart renders that can be combined with the others, each set to
# something other than its default, except vended credentials: the role and the
# STS endpoint exist only with them.
# The certificates are never parsed: the module only looks for the PEM header.
write_full() {
  cat <<EOF
locals {
  ca = "-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n"
}

module "data_plane" {
  source = "./module"

  chart_version      = "$chart_version"
  storage_namespace  = "acme-storage"
  compute_namespace  = "acme-compute"
  issuer_namespace   = "acme-issuer"
  updater_namespace  = "acme-updater"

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
  agent_image     = { repository = "$FIRST_PARTY_REGISTRY/allodium-agent", digest = "$agent_digest" }
  spark_image     = { repository = "$FIRST_PARTY_REGISTRY/spark-connect", digest = "$spark_digest" }
  tool_images     = { marimo = "$FIRST_PARTY_REGISTRY/marimo@$marimo_digest" }
  query_log_image = "$FIRST_PARTY_REGISTRY/query-log@$query_log_digest"
  issuer_image    = "$FIRST_PARTY_REGISTRY/issuer@$issuer_digest"
  updater_image   = "$UPDATER_IMAGE"
}
EOF
}

# The module call is replaced between scenarios at one address and source, so
# one init serves both.
plan_scenario() {
  local scenario="$1" out
  case "$scenario" in
    defaults) write_defaults ;;
    full) write_full ;;
    *) fail "no scenario $scenario" ;;
  esac >"$root/main.tf"
  if [ ! -d "$root/.terraform" ]; then
    out="$(terraform -chdir="$root" init -backend=false -input=false -no-color 2>&1)" || {
      printf '%s\n' "$out" >&2
      fail "terraform init"
    }
  fi
  out="$(terraform -chdir="$root" plan -refresh=false "${targets[@]}" \
    -input=false -no-color -out="$root/$scenario.bin" 2>&1)" || {
    sed -n '/Error:/,$p' <<<"$out" >&2
    fail "$scenario: terraform plan"
  }
  terraform -chdir="$root" show -json "$root/$scenario.bin" >"$root/$scenario.json" ||
    fail "$scenario: terraform show"
}

compare() {
  "$root/release-manifest" compare-install \
    --manifest "$MANIFEST" \
    --charts-dir "$CHARTS_DIR" \
    --plan "$1" \
    --first-party-registry "$FIRST_PARTY_REGISTRY" 2>&1
}

failed=0
for scenario in defaults full; do
  plan_scenario "$scenario"
  if result="$(compare "$root/$scenario.json")"; then
    printf 'check-install-render: PASS  %s: %s\n' "$scenario" "${result#release-manifest compare-install: }"
  else
    printf '%s\n' "$result" >&2
    printf 'check-install-render: FAIL  %s: Helm and the signed release render different objects\n' "$scenario" >&2
    failed=1
  fi
done

# Helm lets a later values document override an earlier one.
jq '(.planned_values | .. | objects | select(.type? == "terraform_data") | .values.input.values)
  += ["{\"allodium-agent\": {\"compute\": {\"trinoOpaImage\": \"\"}}}"]' \
  "$root/defaults.json" >"$root/emptied.json"
status=0
result="$(compare "$root/emptied.json")" || status=$?
if [ "$status" -eq 1 ] && grep -q 'TRINO_OPA_IMAGE' <<<"$result"; then
  printf 'check-install-render: PASS  refuses an install with an empty TRINO_OPA_IMAGE\n'
else
  printf '%s\n' "$result" >&2
  printf 'check-install-render: FAIL  the comparison (exit %d) did not report an emptied TRINO_OPA_IMAGE\n' "$status" >&2
  failed=1
fi

exit "$failed"
