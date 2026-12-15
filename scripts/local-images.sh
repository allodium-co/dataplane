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
#       registry, or of a localhost/<name>:<tag> on the host, which it pushes;
#       fail if the registry lacks a ref under <prefix>
#   scripts/local-images.sh pull <kind cluster> <digest ref>...
#       have every node of the cluster pull each ref under <prefix>
#
# <prefix> is charts.localhost:5001/allodium/images, served by
# scripts/local-chart-registry.sh. Only results go to stdout.
#
# The agent and the charts take images by digest, and only a registry gives a
# local build a digest that every store agrees on.
#
# Why pull: the kubelet pulls from this registry by itself, so nothing needs
# this. Pulling ahead keeps a deploy from waiting for large images. It goes
# through the same containerd service as the kubelet's own pulls, which asks
# the registry even for an image the node holds, so it also shows whether the
# node can pull at all. The controlplane repo configures the nodes for that,
# with scripts/cluster.sh local-registry.
#
# Why push skips TLS verification: podman pushes from inside its VM, which does
# not trust mkcert's CA. That connection is the VM's own loopback, and nothing
# rests on it: push reads the digest back from this host over verified TLS and
# fails unless the registry serves exactly what podman pushed.
set -euo pipefail

PREFIX="charts.localhost:5001/allodium/images"
REGISTRY="${PREFIX%%/*}"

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

# The digest the registry serves for $1, a <prefix>/<name>:<tag> or a digest
# ref under <prefix>, read over verified TLS. Prints nothing when the registry
# has no such image.
registry_digest() {
  local repo="${1%:*}" tag="${1##*:}" ca headers status digest
  if is_pinned "$1"; then
    repo="${1%@*}"
    tag="${1#*@}"
  fi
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

resolve_pinned() {
  local digest
  if [[ $1 == "$PREFIX"/* ]]; then
    need mkcert curl
    digest="$(registry_digest "$1")"
    [ -n "$digest" ] \
      || die "$1 is not in the local image registry: run make build-dataplane-images in the checkout it was built from, and deploy that build's tag"
  fi
  echo "$1"
}

cmd_resolve() {
  local name
  [ $# -eq 1 ] || usage
  if is_pinned "$1"; then
    resolve_pinned "$1"
  elif is_first_party_tag "$1"; then
    resolve_tag "$1"
  elif name="$(registry_name_of_local "$1")"; then
    push_local "$1" "$name"
  else
    die "$1 must be pinned by digest: <repository>@sha256:<64 hex digits>"
  fi
}

pull_to_node() {
  local cluster="$1" node="$2" ref="$3"
  log "pulling $ref on $node"
  podman exec "$node" crictl pull "$ref" </dev/null >/dev/null \
    || die "kind node $node cannot pull $ref (the error is above). If the node was never set up to pull from $REGISTRY, run CLUSTER_NAME=$cluster scripts/cluster.sh local-registry in the controlplane repo, then re-run"
}

cmd_pull() {
  local cluster ref nodes node
  [ $# -ge 2 ] || usage
  cluster="$1"
  shift
  need podman kind
  for ref in "$@"; do
    [[ $ref != "$PREFIX"/* ]] || is_pinned "$ref" || die "$ref must be pinned by digest: resolve it first"
  done
  nodes="$(KIND_EXPERIMENTAL_PROVIDER=podman kind get nodes --name "$cluster" </dev/null 2>/dev/null)" || nodes=""
  [ -n "$nodes" ] || die "kind cluster $cluster has no nodes: is it running? (make cluster in the controlplane repo)"
  for node in $nodes; do
    for ref in "$@"; do
      [[ $ref != "$PREFIX"/* ]] || pull_to_node "$cluster" "$node" "$ref"
    done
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
