#!/usr/bin/env bash
# local-chart-registry.sh — run a local OCI registry for the data-plane charts
# and images at https://charts.localhost:5001, serving a mkcert certificate this
# machine trusts, so helm and the Terraform helm provider pull from it with no
# extra flags. Kind nodes pull images from it by its container name, on the
# kind network.
#
# Safe to re-run: leaves a running registry alone, starts it if it is stopped,
# replaces it if its certificate lacks a name it is reached by, and connects it
# to the kind network if that exists and the registry is not on it.
# Pushed charts and images live in a named volume and survive all of these.
# There is one registry per machine, so its certificate and key live per user,
# in ${XDG_STATE_HOME:-~/.local/state}/allodium/chart-registry.
#
# Usage: scripts/local-chart-registry.sh   (or: make chart-registry)
# Push charts to it with: make push-local-charts
# Push and pull images with: scripts/local-images.sh
# Remove old images with: scripts/prune-dataplane-images.sh
set -euo pipefail

NAME="allodium-chart-registry"
VOLUME="allodium-chart-registry-data"
IMAGE="docker.io/library/registry:2"
PORT=5001
KIND_NETWORK="kind"

# Not plain "localhost": Helm's registry client, and so the Terraform helm
# provider, pulls from a registry named localhost over plain HTTP.
HOST="charts.localhost"
TLS_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/allodium/chart-registry"

for tool in podman mkcert curl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "error: $tool not found. Install it, then re-run." >&2
    exit 1
  fi
done

# The host reaches the registry as $HOST, a kind node as $NAME.
certificate_names_registry() {
  local text
  [ -f "$TLS_DIR/tls.key" ] || return 1
  text="$(openssl x509 -in "$TLS_DIR/tls.crt" -noout -text 2>/dev/null)" || return 1
  [[ $text == *"DNS:$HOST"* && $text == *"DNS:$NAME"* ]]
}

# The membership survives restarts of the container, but not its re-creation.
# Without a kind cluster there may be no such network; the controlplane repo's
# scripts/cluster.sh connects the registry when it makes one.
connect_to_kind() {
  local exists=0 networks
  podman network exists "$KIND_NETWORK" || exists=$?
  case "$exists" in
    0) ;;
    1) return 0 ;;
    *) echo "error: podman could not look up the $KIND_NETWORK network" >&2; return 1 ;;
  esac
  networks="$(podman container inspect \
    -f '{{range $name, $_ := .NetworkSettings.Networks}}{{println $name}}{{end}}' "$NAME")"
  if grep -qxF "$KIND_NETWORK" <<<"$networks"; then return 0; fi
  echo "Connecting $NAME to the $KIND_NETWORK network"
  podman network connect "$KIND_NETWORK" "$NAME"
}

mkcert -install

if ! certificate_names_registry; then
  mkdir -p "$TLS_DIR"
  mkcert -cert-file "$TLS_DIR/tls.crt" -key-file "$TLS_DIR/tls.key" \
    "$HOST" "$NAME" localhost 127.0.0.1 ::1
  # A container created with an older certificate would keep serving it.
  podman rm -f "$NAME" >/dev/null 2>&1 || true
fi

case "$(podman container inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null || true)" in
  true) ;;
  false)
    podman start "$NAME" >/dev/null
    ;;
  *)
    # Deletes are off by default, and the image prune needs them.
    podman run -d --name "$NAME" \
      -p "127.0.0.1:$PORT:5000" \
      -v "$VOLUME:/var/lib/registry" \
      -v "$TLS_DIR:/certs:ro" \
      -e REGISTRY_HTTP_TLS_CERTIFICATE=/certs/tls.crt \
      -e REGISTRY_HTTP_TLS_KEY=/certs/tls.key \
      -e REGISTRY_STORAGE_DELETE_ENABLED=true \
      "$IMAGE" >/dev/null
    ;;
esac

connect_to_kind

ca="$(mkcert -CAROOT)/rootCA.pem"
for _ in $(seq 1 30); do
  if curl -fsS --cacert "$ca" "https://$HOST:$PORT/v2/" >/dev/null 2>&1; then
    echo "Registry $NAME running at https://$HOST:$PORT"
    exit 0
  fi
  sleep 0.5
done

echo "error: registry $NAME did not answer on https://$HOST:$PORT/v2/. Check: podman logs $NAME" >&2
exit 1
