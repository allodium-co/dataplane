#!/usr/bin/env bash
# kind-image-digest.sh — print a kind-loaded image as repository@sha256:<digest>.
#
# Usage: scripts/kind-image-digest.sh <kind node container> <repository:tag>
#
# The agent's tool catalog takes images only by digest, so a local build has
# to be named by the digest the kind node stored it under. `kind load` names
# an image only by its tag; make build-dataplane-images also names it by that
# digest on the node. Without that second name the kubelet finds no local
# image for the digest ref and tries to pull it from localhost, so this checks
# that the digest ref resolves before printing it.
set -euo pipefail

die() { echo "kind-image-digest: $*" >&2; exit 1; }

[ $# -eq 2 ] || die "usage: $0 <kind node> <repository:tag>"
node="$1"
ref="$2"

[[ "${ref##*/}" == *:* ]] || die "$ref must be repository:tag"

listing="$(podman exec "$node" ctr -n k8s.io images ls "name==$ref" </dev/null)" \
  || die "cannot list the images in kind node $node: is the cluster running? (make cluster in the controlplane repo)"
digest="$(awk 'NR > 1 { print $3 }' <<<"$listing")"
[ -n "$digest" ] \
  || die "$ref is not in the image store of kind node $node: run make build-dataplane-images in the checkout whose tag it is"

pinned="${ref%:*}@$digest"
podman exec "$node" crictl inspecti "$pinned" </dev/null >/dev/null 2>&1 \
  || die "$pinned does not resolve on kind node $node, so its pods would try to pull it: run make build-dataplane-images, which names the build by its digest there"

echo "$pinned"
