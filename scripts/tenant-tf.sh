#!/usr/bin/env bash
# tenant-tf.sh — install or remove one tenant's data plane in the local kind
# cluster with the data-plane Terraform module (terraform/harness/e2e-local).
# Each tenant has its own Terraform workspace, named after it, and the
# namespaces tenant-<TENANT>-storage, -compute, -issuer and -updater.
#
# Usage: scripts/tenant-tf.sh apply|destroy
#   Called by scripts/up-tenant.sh and make down-tenant.
#   apply ends when a release is installed, or fails with the updater's reason.
#
# Required env:
#   TENANT          tenant name: a-z, 0-9 and '-', at most 48 characters
#   S3_ENDPOINT S3_BUCKET S3_ACCESS_KEY_ID S3_SECRET_ACCESS_KEY   the object store
# Required env for apply, all about the signed dev release to install. destroy
# ignores them, so that it works when no release and no feed are left:
#   RELEASE_VERSION      version to install first, and the only one under
#                        UPDATE_POLICY=manual
#   UPDATE_POLICY        auto: install what the feed offers. manual: only
#                        RELEASE_VERSION
#   UPDATER_IMAGE        release-verifier image, as repository@sha256:<digest>;
#                        the verifier and the applier both run it
#   UPDATER_PINNED_ROOT  the feed's TUF root, its content and not its path
#   UPDATER_FEED_URL     where the updater reads the feed
#   UPDATER_FEED_CIDRS   space- or comma-separated
# Optional env:
#   UPDATER_RESET_FLOOR_FOR_ROOT   fingerprint of UPDATER_PINNED_ROOT, to move
#                        the tenant to an unrelated root (default: none)
#   TFVARS_FILE          the allodium-<ws>.auto.tfvars the accounts UI issues,
#                        required for apply, which saves a copy in
#                        .local-tenants/. destroy uses that copy by default.
#   S3_REGION            object store region (default: the module's)
#   SPARK_ENABLED        "true" to run Spark Connect clusters instead of row and
#                        column rules (default: the module's, Spark off)
#   S3_SPARK_ACCESS_KEY_ID S3_SPARK_SECRET_ACCESS_KEY   Spark's own object-store
#                        key, separate from S3_ACCESS_KEY_ID. Required with
#                        SPARK_ENABLED=true; with Spark off, a key still set is
#                        the retired Spark key the gateway must see refused
#                        before it accepts rules.
#   CATALOG_ADMIN_GROUP  IdP group that administers the catalog (default
#                        lakehouse-admins). The customer's own input: the
#                        issued tfvars never carries it.
#   KUBE_CONTEXT         kubeconfig context (default kind-allodium)
#   OBJECT_STORE_CIDRS   space- or comma-separated (default: S3_ENDPOINT's host, resolved here)
#   API_SERVER_CIDRS     space- or comma-separated (default: the kubernetes Endpoints)
#   CONTROLPLANE_DIR     controlplane checkout (default: ../controlplane)
#   TF_ROOT              Terraform root (default: terraform/harness/e2e-local)
#
# apply needs the controlplane's agent-gateway certificate
# ($CONTROLPLANE_DIR/.tls/agent-gateway/tls.crt) and mkcert's root CA, which
# make up the control-plane CA bundle; mkcert's root CA is also the CA the
# notebook kernels trust for the gateway's TLS certificate, which apply issues
# with scripts/local-dataplane-cert.sh once Terraform is done. Before
# Terraform runs, it applies this checkout's CRDs (charts/allodium-agent/crds,
# read with yq) to the cluster, unless the cluster's are newer. destroy never
# touches the CRDs.
set -euo pipefail

usage="usage: scripts/tenant-tf.sh apply|destroy"
action="${1:-}"
case "$action" in
  apply|destroy) ;;
  *) echo "$usage" >&2; exit 2 ;;
esac

die() { echo "tenant-tf.sh: $*" >&2; exit 1; }

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TF_ROOT="${TF_ROOT:-$REPO_ROOT/terraform/harness/e2e-local}"
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-allodium}"
CONTROLPLANE_DIR="${CONTROLPLANE_DIR:-$REPO_ROOT/../controlplane}"
CATALOG_ADMIN_GROUP="${CATALOG_ADMIN_GROUP:-lakehouse-admins}"
TLS_SECRET_NAME="dataplane-tls"
IMAGE_REGISTRY="charts.localhost:5001/allodium/images"

: "${TENANT:?TENANT not set}"
[[ "$TENANT" =~ ^[a-z0-9]([-a-z0-9]{0,46}[a-z0-9])?$ ]] \
  || die "TENANT '$TENANT' must be 1-48 characters of a-z, 0-9 and '-', starting and ending with a letter or digit"
: "${S3_ENDPOINT:?S3_ENDPOINT not set}"
: "${S3_BUCKET:?S3_BUCKET not set}"
: "${S3_ACCESS_KEY_ID:?S3_ACCESS_KEY_ID not set}"
: "${S3_SECRET_ACCESS_KEY:?S3_SECRET_ACCESS_KEY not set}"

storage_ns="tenant-$TENANT-storage"
compute_ns="tenant-$TENANT-compute"
issuer_ns="tenant-$TENANT-issuer"
updater_ns="tenant-$TENANT-updater"
saved_tfvars="$REPO_ROOT/.local-tenants/$TENANT.auto.tfvars"

if [ "$action" = apply ]; then
  : "${TFVARS_FILE:?TFVARS_FILE not set (the allodium-<ws>.auto.tfvars the accounts UI issues)}"
  [ -f "$TFVARS_FILE" ] || die "$TFVARS_FILE not found"
  : "${RELEASE_VERSION:?RELEASE_VERSION not set}"
  : "${UPDATE_POLICY:?UPDATE_POLICY not set: auto or manual}"
  : "${UPDATER_IMAGE:?UPDATER_IMAGE not set}"
  : "${UPDATER_PINNED_ROOT:?UPDATER_PINNED_ROOT not set}"
  : "${UPDATER_FEED_URL:?UPDATER_FEED_URL not set}"
  : "${UPDATER_FEED_CIDRS:?UPDATER_FEED_CIDRS not set}"
else
  # A destroy reads none of these, but Terraform still validates every variable.
  RELEASE_VERSION="0.0.0"
  UPDATE_POLICY="manual"
  UPDATER_IMAGE="unused.invalid/updater@sha256:$(printf '%064d' 1)"
  UPDATER_PINNED_ROOT='{"signed":{"_type":"root"}}'
  UPDATER_FEED_URL="http://unused.invalid"
  UPDATER_FEED_CIDRS="192.0.2.1/32"
  UPDATER_RESET_FLOOR_FOR_ROOT=""
fi
tfvars="${TFVARS_FILE:-$saved_tfvars}"
[ -f "$tfvars" ] || die "no tfvars for tenant $TENANT: set TFVARS_FILE"

# Space- or comma-separated CIDRs as an HCL list.
hcl_list() {
  local out="" cidr
  for cidr in ${1//,/ }; do
    out+="${out:+,}\"$cidr\""
  done
  printf '[%s]' "$out"
}

# One address per word as /32 (IPv4) or /128 (IPv6).
host_cidrs() {
  local ip out=""
  for ip in $1; do
    case "$ip" in
      *:*) out+=" $ip/128" ;;
      *)   out+=" $ip/32" ;;
    esac
  done
  printf '%s' "$out"
}

# The host of a scheme://host[:port] URL, without brackets for IPv6.
url_host() {
  local rest="${1#*://}"
  rest="${rest%%/*}"
  case "$rest" in
    \[*) rest="${rest#\[}"; printf '%s' "${rest%%]*}" ;;
    *)   printf '%s' "${rest%%:*}" ;;
  esac
}

# A string value from the tfvars file, for keys written as: key = "value".
tfvar() {
  sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*\"\(.*\)\"[[:space:]]*\$/\1/p" "$tfvars" | tail -n 1
}

api_server_cidrs="${API_SERVER_CIDRS:-}"
if [ -z "${api_server_cidrs//[ ,]/}" ]; then
  # NetworkPolicy matches the API server's endpoint IPs, not the kubernetes Service ClusterIP.
  api_server_cidrs="$(host_cidrs "$(kubectl --context "$KUBE_CONTEXT" get endpoints kubernetes -n default -o jsonpath='{.subsets[*].addresses[*].ip}')")"
fi
[ -n "${api_server_cidrs//[ ,]/}" ] \
  || die "no Kubernetes API server endpoints found for context '$KUBE_CONTEXT'; set API_SERVER_CIDRS (e.g. 172.18.0.2/32)"

object_store_cidrs="${OBJECT_STORE_CIDRS:-}"
if [ -z "${object_store_cidrs//[ ,]/}" ]; then
  s3_host="$(url_host "$S3_ENDPOINT")"
  if [[ "$s3_host" =~ ^[0-9]+(\.[0-9]+){3}$ || "$s3_host" == *:* ]]; then
    s3_addrs="$s3_host"
  else
    s3_addrs="$(python3 -I -c '
import socket, sys
infos = socket.getaddrinfo(sys.argv[1], None, type=socket.SOCK_STREAM)
print(" ".join(sorted({i[4][0].split("%")[0] for i in infos})))
' "$s3_host" 2>/dev/null)" || s3_addrs=""
  fi
  object_store_cidrs="$(host_cidrs "$s3_addrs")"
fi
[ -n "${object_store_cidrs//[ ,]/}" ] \
  || die "the host in S3_ENDPOINT did not resolve to any address; set OBJECT_STORE_CIDRS (e.g. 192.168.1.50/32)"

# Through the environment rather than -var, so they stay out of the process list.
export TF_VAR_s3_endpoint="$S3_ENDPOINT"
export TF_VAR_s3_bucket="$S3_BUCKET"
export TF_VAR_s3_access_key="$S3_ACCESS_KEY_ID"
export TF_VAR_s3_secret_key="$S3_SECRET_ACCESS_KEY"
if [ -n "${S3_REGION:-}" ]; then
  export TF_VAR_s3_region="$S3_REGION"
fi
if [ -n "${SPARK_ENABLED:-}" ]; then
  export TF_VAR_spark_enabled="$SPARK_ENABLED"
fi
if [ -n "${S3_SPARK_ACCESS_KEY_ID:-}" ]; then
  export TF_VAR_spark_s3_access_key="$S3_SPARK_ACCESS_KEY_ID"
  export TF_VAR_spark_s3_secret_key="${S3_SPARK_SECRET_ACCESS_KEY:-}"
fi

if [ "$action" = apply ]; then
  domain="$(tfvar dataplane_domain)"
  [ -n "$domain" ] || die "dataplane_domain not found in $tfvars"
  # Absent until the control plane issues a tools domain; the harness then
  # serves tool sessions under dataplane_domain, which the certificate
  # already covers.
  tools_domain="$(tfvar tools_domain)"

  # Public certificates only: never tls.key, never mkcert's rootCA-key.pem.
  gateway_cert="$CONTROLPLANE_DIR/.tls/agent-gateway/tls.crt"
  [ -f "$gateway_cert" ] \
    || die "$gateway_cert not found: run 'make up' in the controlplane repo first, or set CONTROLPLANE_DIR"
  command -v mkcert >/dev/null 2>&1 \
    || die "mkcert not found (macOS: brew install mkcert; others: https://github.com/FiloSottile/mkcert#installation)"
  mkcert_root="$(mkcert -CAROOT)/rootCA.pem"
  [ -f "$mkcert_root" ] \
    || die "$mkcert_root not found: run 'make up' in the controlplane repo first, which issues its Keycloak certificate with mkcert"
  TF_VAR_control_plane_ca_bundle="$(cat "$gateway_cert" "$mkcert_root")"
  export TF_VAR_control_plane_ca_bundle
  # The local *.<domain> certificate is issued by mkcert's root, which no
  # system trust store in a tool pod holds, so the kernels trust it explicitly.
  TF_VAR_tool_gateway_ca_bundle="$(cat "$mkcert_root")"
  export TF_VAR_tool_gateway_ca_bundle
fi

# Too long to read in a process list.
export TF_VAR_updater_pinned_root="$UPDATER_PINNED_ROOT"

args=(
  -input=false
  -auto-approve
  -var-file="$tfvars"
  -var "kube_context=$KUBE_CONTEXT"
  -var "storage_namespace=$storage_ns"
  -var "compute_namespace=$compute_ns"
  -var "issuer_namespace=$issuer_ns"
  -var "updater_namespace=$updater_ns"
  -var "control_plane_cidrs=[]"
  -var "api_server_cidrs=$(hcl_list "$api_server_cidrs")"
  -var "object_store_cidrs=$(hcl_list "$object_store_cidrs")"
  -var "tls={secret_name=\"$TLS_SECRET_NAME\"}"
  -var "catalog_admin_group=$CATALOG_ADMIN_GROUP"
  -var "release_version=$RELEASE_VERSION"
  -var "update_policy=$UPDATE_POLICY"
  -var "updater_image=$UPDATER_IMAGE"
  -var "updater_image_registry=$IMAGE_REGISTRY"
  -var "updater_feed_url=$UPDATER_FEED_URL"
  -var "updater_feed_cidrs=$(hcl_list "$UPDATER_FEED_CIDRS")"
  -var "updater_reset_floor_for_root=${UPDATER_RESET_FLOOR_FOR_ROOT:-}"
  -var "updater_channel=dev"
  -var "updater_ring=early"
  # The soaks let a release age on other installs first, and a dev release has
  # no others. The watch period only has to be long enough to see a crash loop.
  -var "updater_soak=0s"
  -var "updater_minor_soak=0s"
  -var "updater_watch_period=30s"
)

tf() { terraform -chdir="$TF_ROOT" "$@"; }

# The CRDs are cluster-scoped and shared by every tenant in the cluster, so the
# harness owns them, not a tenant's Terraform state, which a down-tenant would
# destroy along with every other tenant's ClusterSpecs. The updater installs
# none, and the module refuses a cluster that lacks them or has an older schema,
# so they are applied here before every apply. They come from
# REPO_ROOT, the checkout whose charts are deployed, never from TF_ROOT, which
# may be another checkout's harness. A CRD whose revision in the cluster is
# higher than this checkout's is left alone: other checkouts deploy into the
# same cluster, and applying an older schema would prune fields from their
# tenants' ClusterSpecs.
CRD_REVISION_ANNOTATION="lakehouse.allodium.dev/schema-revision"
apply_crds() {
  local f name want have
  command -v yq >/dev/null 2>&1 \
    || die "yq not found (https://github.com/mikefarah/yq); it reads the CRDs' schema revisions"
  for f in "$REPO_ROOT"/charts/allodium-agent/crds/*.yaml; do
    [ -f "$f" ] || die "no CRDs found in $REPO_ROOT/charts/allodium-agent/crds"
    name="$(yq '.metadata.name' "$f")"
    want="$(yq ".metadata.annotations.\"$CRD_REVISION_ANNOTATION\" // \"\"" "$f")"
    [[ "$want" =~ ^[1-9][0-9]*$ ]] \
      || die "$f: metadata.annotations.\"$CRD_REVISION_ANNOTATION\" must be a positive integer, got '$want'"
    # jsonpath needs the dots in the annotation key escaped. Missing or not a
    # number means a CRD from before revisions, or none yet: revision 0.
    have="$(kubectl --context "$KUBE_CONTEXT" get crd "$name" --ignore-not-found \
      -o jsonpath="{.metadata.annotations.${CRD_REVISION_ANNOTATION//./\\.}}")"
    [[ "$have" =~ ^[0-9]+$ ]] || have=0
    if [ "$have" -gt "$want" ]; then
      echo "==> CRD $name is at schema revision $have in $KUBE_CONTEXT, newer than this checkout's $want; leaving it"
      continue
    fi
    kubectl --context "$KUBE_CONTEXT" apply --server-side --force-conflicts \
      --field-manager=allodium-dataplane-crds -f "$f"
  done
}

unset TF_WORKSPACE
tf init -input=false >/dev/null

case "$action" in
  apply)
    tf workspace select -or-create "$TENANT"
    mkdir -p "$(dirname "$saved_tfvars")"
    if ! [ "$TFVARS_FILE" -ef "$saved_tfvars" ]; then
      (umask 077 && cp "$TFVARS_FILE" "$saved_tfvars")
    fi
    apply_crds
    # TF_WORKSPACE pins this run to the tenant's state even if another run
    # selects a different workspace meanwhile.
    TF_WORKSPACE="$TENANT" tf apply "${args[@]}"
    # Only the gateway, in the compute namespace, serves the tool hosts; the
    # issuer serves login.<dataplane_domain> alone.
    KUBE_CONTEXT="$KUBE_CONTEXT" NAMESPACE="$compute_ns" DOMAIN="$domain" TOOLS_DOMAIN="$tools_domain" \
      SECRET_NAME="$TLS_SECRET_NAME" bash "$REPO_ROOT/scripts/local-dataplane-cert.sh"
    KUBE_CONTEXT="$KUBE_CONTEXT" NAMESPACE="$issuer_ns" DOMAIN="$domain" \
      SECRET_NAME="$TLS_SECRET_NAME" bash "$REPO_ROOT/scripts/local-dataplane-cert.sh"
    echo "==> Tenant $TENANT is up. Namespaces: $storage_ns, $compute_ns, $issuer_ns, $updater_ns"
    ;;
  destroy)
    # Never the CRDs: deleting them deletes every tenant's ClusterSpecs.
    tf workspace select "$TENANT" || die "no Terraform workspace for tenant $TENANT"
    TF_WORKSPACE="$TENANT" tf destroy "${args[@]}"
    tf workspace select default
    tf workspace delete "$TENANT"
    rm -f "$saved_tfvars"
    echo "==> Tenant $TENANT is down."
    ;;
esac
