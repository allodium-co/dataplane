#!/usr/bin/env bash
# local-images.sh — put local data-plane images in the local OCI registry, name
# them by digest, and get them onto a kind cluster's nodes.
#
# Usage:
#   scripts/local-images.sh push <prefix>/<name>:<tag>...
#       push each from the host podman store; print <prefix>/<name>@sha256:<digest>
#       for each, one per line, in order
#   scripts/local-images.sh resolve <ref>
#       print the digest ref of a digest ref, of a <prefix>/<name>:<tag> in the
#       registry, or of a localhost/<name>:<tag> on the host, which it pushes
#   scripts/local-images.sh pull <kind cluster> <digest ref>...
#       make every node of the cluster hold each ref under <prefix>
#
# <prefix> is charts.localhost:5001/allodium/images, served by
# scripts/local-chart-registry.sh. Only results go to stdout.
#
# The agent and the charts take images by digest, and only a registry gives a
# local build a digest that every store agrees on.
#
# Why pull: the kubelet cannot reach this registry. Its containerd has no
# registry configuration, and the cluster's configuration is not this repo's to
# change. So this pulls on the node with a hosts directory of its own, under
# the exact digest ref a pod names. With imagePullPolicy IfNotPresent the pod
# then starts without any pull.
#
# Why push skips TLS verification: podman pushes from inside its VM, which does
# not trust mkcert's CA. That connection is the VM's own loopback, and nothing
# rests on it: push reads the digest back from this host over verified TLS and
# fails unless the registry serves exactly what podman pushed.
set -euo pipefail

PREFIX="charts.localhost:5001/allodium/images"
REGISTRY="${PREFIX%%/*}"
REGISTRY_CONTAINER="allodium-chart-registry"
KIND_NETWORK="kind"
NODE_HOSTS_DIR="/etc/allodium/registry-hosts"
NODE_CA="/etc/allodium/registry-ca.pem"

FIRST_PARTY='(allodium-agent|spark-connect|marimo|query-log|issuer|release-verifier)'
TAG='[A-Za-z0-9_][A-Za-z0-9._-]{0,127}'
DIGEST='sha256:[0-9a-f]{64}'

log() { echo "local-images: $*" >&2; }
die() { log "$*"; exit 1; }

usage() {
  echo "usage: $0 push <$PREFIX/name:tag>... | resolve <ref> | pull <kind cluster> <digest ref>..." >&2
  exit 2
}

need() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool not found. Install it, then re-run."
  done
}

is_pinned() { [[ $1 =~ ^[^[:space:]@]+@$DIGEST$ ]]; }
is_first_party_tag() { [[ $1 == "$PREFIX"/* && ${1#"$PREFIX"/} =~ ^$FIRST_PARTY:$TAG$ ]]; }

ca_file() {
  local root
  root="$(mkcert -CAROOT)" || die "mkcert -CAROOT failed"
  echo "$root/rootCA.pem"
}

# The digest the registry serves for $1, a <prefix>/<name>:<tag>, read over
# verified TLS. Prints nothing when the registry has no such tag.
registry_digest() {
  local repo="${1%:*}" tag="${1##*:}" ca headers status digest
  ca="$(ca_file)"
  headers="$(curl -sSI --max-time 20 --cacert "$ca" \
    -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
    -H 'Accept: application/vnd.oci.image.index.v1+json' \
    -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
    -H 'Accept: application/vnd.docker.distribution.manifest.list.v2+json' \
    "https://$REGISTRY/v2/${repo#*/}/manifests/$tag")" \
    || die "cannot read $1 from the local image registry: start it with make chart-registry"
  status="$(awk 'NR == 1 { print $2 }' <<<"$headers")"
  case "$status" in
    200) ;;
    404) return 0 ;;
    *) die "the local image registry answered ${status:-nothing} for $1" ;;
  esac
  digest="$(awk 'tolower($1) == "docker-content-digest:" { sub(/\r$/, ""); print $2 }' <<<"$headers")"
  [[ $digest =~ ^$DIGEST$ ]] || die "the local image registry gave no digest for $1"
  echo "$digest"
}

push_one() {
  local ref="$1" pushed served
  log "pushing $ref"
  podman push --tls-verify=false --digestfile "$WORK/digest" "$ref" </dev/null >&2 \
    || die "cannot push $ref: is it built, and is the registry running? (make chart-registry)"
  pushed="$(cat "$WORK/digest")"
  served="$(registry_digest "$ref")"
  [[ -n $served && $served == "$pushed" ]] \
    || die "podman pushed $ref as ${pushed:-no digest}, but the registry serves ${served:-nothing}: another push may have moved the tag, so run it again"
  echo "${ref%:*}@$served"
}

cmd_push() {
  local ref
  [ $# -ge 1 ] || usage
  need podman mkcert curl
  for ref in "$@"; do
    is_first_party_tag "$ref" || die "$ref is not $PREFIX/<name>:<tag> with a name in $FIRST_PARTY"
  done
  for ref in "$@"; do
    push_one "$ref"
  done
}

# The registry name of $1, a localhost/<name>:<tag> that only podman's own
# store holds; fails for any other ref.
registry_name_of_local() {
  local name tag="${1##*:}"
  case "${1%:*}" in
    localhost/allodium-agent) name=allodium-agent ;;
    localhost/spark-connect) name=spark-connect ;;
    localhost/allodium-marimo) name=marimo ;;
    localhost/allodium-query-log) name=query-log ;;
    localhost/allodium-issuer) name=issuer ;;
    localhost/allodium-release-verifier) name=release-verifier ;;
    *) return 1 ;;
  esac
  [[ $tag =~ ^$TAG$ ]] || return 1
  echo "$PREFIX/$name:$tag"
}

push_local() {
  local from="$1" to="$2"
  need podman mkcert curl
  podman image exists "$from" </dev/null \
    || die "$from is not in the host podman store: run make build-dataplane-images in the checkout whose tag it is, or pass the IMAGE_TAG that was built"
  podman tag "$from" "$to" </dev/null >&2
  push_one "$to"
}

resolve_tag() {
  local digest
  need mkcert curl
  digest="$(registry_digest "$1")"
  [ -n "$digest" ] \
    || die "$1 is not in the local image registry: run make build-dataplane-images in the checkout whose tag it is, or pass the IMAGE_TAG that was built"
  echo "${1%:*}@$digest"
}

cmd_resolve() {
  local name
  [ $# -eq 1 ] || usage
  if is_pinned "$1"; then
    echo "$1"
  elif is_first_party_tag "$1"; then
    resolve_tag "$1"
  elif name="$(registry_name_of_local "$1")"; then
    push_local "$1" "$name"
  else
    die "$1 must be pinned by digest: <repository>@sha256:<64 hex digits>"
  fi
}

# Kind nodes find the registry by its container name on their own network;
# 127.0.0.1:5001 is published on the podman machine, not on the nodes.
connect_registry() {
  local state networks
  state="$(podman container inspect -f '{{.State.Running}}' "$REGISTRY_CONTAINER" </dev/null 2>/dev/null)" || state=absent
  [ "$state" = true ] || die "$REGISTRY_CONTAINER is not running: start it with make chart-registry"
  networks="$(podman container inspect \
    -f '{{range $name, $_ := .NetworkSettings.Networks}}{{println $name}}{{end}}' "$REGISTRY_CONTAINER" </dev/null)"
  grep -qxF "$KIND_NETWORK" <<<"$networks" && return 0
  log "connecting $REGISTRY_CONTAINER to the $KIND_NETWORK network"
  podman network connect "$KIND_NETWORK" "$REGISTRY_CONTAINER" </dev/null >&2
}

# stdin becomes file $2 on node $1, in one step, so a pull running at the same
# time never reads half a file.
write_to_node() {
  # shellcheck disable=SC2016 # expands in the node's shell
  podman exec -i "$1" sh -c 'mkdir -p "$(dirname "$1")" && cat >"$1.$$" && mv "$1.$$" "$1"' sh "$2"
}

# Only the CA's certificate goes to the node; its key never leaves this host.
configure_node() {
  local node="$1" ca
  ca="$(ca_file)"
  write_to_node "$node" "$NODE_CA" <"$ca"
  write_to_node "$node" "$NODE_HOSTS_DIR/$REGISTRY/hosts.toml" <<TOML
server = "https://$REGISTRY_CONTAINER:5000"

[host."https://$REGISTRY_CONTAINER:5000"]
  capabilities = ["pull", "resolve"]
  ca = "$NODE_CA"
TOML
}

# Asks the kubelet's view of the store, the one that decides whether a pod
# needs a pull.
node_has() { podman exec "$1" crictl inspecti "$2" </dev/null >/dev/null 2>&1; }

# The kubelet's view follows containerd's store by events, a moment behind.
wait_for_node_to_have() {
  local _
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if node_has "$1" "$2"; then return 0; fi
    sleep 0.5
  done
  return 1
}

pull_to_node() {
  local node="$1" ref="$2"
  log "pulling $ref on $node"
  podman exec "$node" ctr -n k8s.io images pull --hosts-dir "$NODE_HOSTS_DIR" "$ref" </dev/null >/dev/null \
    || die "cannot pull $ref on kind node $node"
  wait_for_node_to_have "$node" "$ref" \
    || die "$ref does not resolve on kind node $node after its pull, so its pods would try to pull it themselves"
}

provision_node() {
  local node="$1" ref configured=0
  shift
  for ref in "$@"; do
    [[ $ref == "$PREFIX"/* ]] || continue
    if node_has "$node" "$ref"; then continue; fi
    if [ "$configured" -eq 0 ]; then
      configure_node "$node"
      configured=1
    fi
    pull_to_node "$node" "$ref"
  done
}

cmd_pull() {
  local cluster ref nodes node
  [ $# -ge 2 ] || usage
  cluster="$1"
  shift
  need podman kind mkcert
  for ref in "$@"; do
    [[ $ref != "$PREFIX"/* ]] || is_pinned "$ref" || die "$ref must be pinned by digest: resolve it first"
  done
  nodes="$(KIND_EXPERIMENTAL_PROVIDER=podman kind get nodes --name "$cluster" </dev/null 2>/dev/null)" || nodes=""
  [ -n "$nodes" ] || die "kind cluster $cluster has no nodes: is it running? (make cluster in the controlplane repo)"
  connect_registry
  for node in $nodes; do
    provision_node "$node" "$@"
  done
}

[ $# -ge 1 ] || usage
command="$1"
shift

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

case "$command" in
  push) cmd_push "$@" ;;
  resolve) cmd_resolve "$@" ;;
  pull) cmd_pull "$@" ;;
  *) usage ;;
esac
