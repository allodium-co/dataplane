#!/usr/bin/env bash
# local-dataplane-cert.sh — issue a locally trusted certificate for the local
# kind data plane's domain and load it into the cluster as the TLS Secret the
# compute chart's gateway block points at
# (deployments/data-plane/local/allodium-dataplane-compute-values.yaml).
#
# The certificate covers *.lakehouse.localhost and lakehouse.localhost. It is
# signed by mkcert's local CA, which `mkcert -install` adds to this machine's
# trust stores, so browsers accept it without a warning. TLS is mandatory for
# the data-plane domain everywhere, including local kind.
#
# Safe to re-run: the Secret is created or updated in place. The key and
# certificate are written to a temp dir that is removed on exit, so nothing is
# left on disk outside the cluster and mkcert's own CA directory.
#
# Run it after the data plane is installed: the Secret must live in the
# compute chart's namespace, and that namespace is owned by whatever installed
# the chart (the Terraform module creates it and fails if it already exists),
# so this script never creates it.
#
# Usage: scripts/local-dataplane-cert.sh
#        NAMESPACE=tenant-acme scripts/local-dataplane-cert.sh   (make up-tenant TENANT=acme)
# Optional env:
#   KUBE_CONTEXT   kubeconfig context to target (default kind-allodium)
#   NAMESPACE      compute namespace (default allodium-dataplane-compute, the
#                  Terraform module's; make up-tenant installs into tenant-<name>)
set -euo pipefail

KUBE_CONTEXT="${KUBE_CONTEXT:-kind-allodium}"
DOMAIN="lakehouse.localhost"
NAMESPACE="${NAMESPACE:-allodium-dataplane-compute}"
SECRET_NAME="lakehouse-localhost-tls"

for tool in mkcert kubectl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    case "$tool" in
      mkcert)  echo "error: mkcert not found. Install it (macOS: brew install mkcert; others: https://github.com/FiloSottile/mkcert#installation), then re-run." >&2 ;;
      kubectl) echo "error: kubectl not found. Install it (https://kubernetes.io/docs/tasks/tools/), then re-run." >&2 ;;
    esac
    exit 1
  fi
done

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

# Idempotent: creates the local CA on first run and makes sure this machine
# trusts it, so the browser accepts the issued certificate.
mkcert -install

mkcert -cert-file "$workdir/tls.crt" -key-file "$workdir/tls.key" \
  "*.$DOMAIN" "$DOMAIN"

kctl=(kubectl --context "$KUBE_CONTEXT")

if ! "${kctl[@]}" get namespace "$NAMESPACE" >/dev/null 2>&1; then
  echo "error: namespace $NAMESPACE not found in context $KUBE_CONTEXT. Install the data plane first, or set NAMESPACE to its compute namespace." >&2
  exit 1
fi

# Rendered client-side and applied, so a second run updates the existing
# Secret instead of failing on "already exists".
"${kctl[@]}" create secret tls "$SECRET_NAME" \
  --namespace "$NAMESPACE" \
  --cert "$workdir/tls.crt" \
  --key "$workdir/tls.key" \
  --dry-run=client -o yaml \
  | "${kctl[@]}" apply -f -

echo "Secret $NAMESPACE/$SECRET_NAME holds a certificate for *.$DOMAIN and $DOMAIN (context $KUBE_CONTEXT)."
