#!/usr/bin/env bash
# local-dataplane-cert.sh — issue a locally trusted (mkcert) certificate for
# *.DOMAIN and DOMAIN, and for *.TOOLS_DOMAIN and TOOLS_DOMAIN when the tools
# domain is a different one, and store it in the compute namespace as the TLS
# Secret the data plane's gateway Ingress references. One certificate covers
# both, so the install's tls.secret_name serves both wildcards. Safe to
# re-run: the Secret is updated in place, and the key never touches disk
# outside a temp dir.
#
# Run it after the data plane is installed: it never creates the namespace.
# scripts/tenant-tf.sh apply runs it for you.
#
# Usage: DOMAIN=<dataplane_domain> [TOOLS_DOMAIN=<tools_domain>] \
#          SECRET_NAME=<tls.secret_name> NAMESPACE=tenant-<name>-compute \
#          scripts/local-dataplane-cert.sh
# Required env:
#   DOMAIN         the dataplane_domain from the workspace's tfvars
#   SECRET_NAME    the Secret the install's tls.secret_name names
# Optional env:
#   TOOLS_DOMAIN   the tools_domain the install serves tool sessions under.
#                  Unset, empty or equal to DOMAIN: the certificate covers
#                  DOMAIN only, which is then where tool sessions are served.
#   NAMESPACE      compute namespace (default allodium-dataplane-compute)
#   KUBE_CONTEXT   kubeconfig context (default kind-allodium)
set -euo pipefail

KUBE_CONTEXT="${KUBE_CONTEXT:-kind-allodium}"
DOMAIN="${DOMAIN:?DOMAIN not set (the dataplane_domain from the workspace tfvars)}"
NAMESPACE="${NAMESPACE:-allodium-dataplane-compute}"
SECRET_NAME="${SECRET_NAME:?SECRET_NAME not set (the Secret tls.secret_name names)}"
TOOLS_DOMAIN="${TOOLS_DOMAIN:-}"

names=("*.$DOMAIN" "$DOMAIN")
if [ -n "$TOOLS_DOMAIN" ] && [ "$TOOLS_DOMAIN" != "$DOMAIN" ]; then
  names+=("*.$TOOLS_DOMAIN" "$TOOLS_DOMAIN")
fi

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

mkcert -cert-file "$workdir/tls.crt" -key-file "$workdir/tls.key" "${names[@]}"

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

echo "Secret $NAMESPACE/$SECRET_NAME holds a certificate for ${names[*]} (context $KUBE_CONTEXT)."
