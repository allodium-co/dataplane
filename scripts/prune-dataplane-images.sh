#!/usr/bin/env bash
# prune-dataplane-images.sh — remove stale commit-tagged agent, Spark Connect,
# marimo and query-log images from the kind node and the host podman store.
#
# Every `make build-dataplane-images` tags localhost/allodium-agent,
# localhost/spark-connect, localhost/allodium-marimo and
# localhost/allodium-query-log as :<short sha>[-dirty] and loads them into the
# kind node, which also names the marimo image
# localhost/allodium-marimo@sha256:<digest>, the ref tool pods run. So
# tags and digest names pile up in both stores. This removes those four
# repositories' names from both, and never one that is:
#   - referenced by any workload in the cluster, in any namespace, either as
#     a container image, as the value of a container env var SPARK_IMAGE, or
#     as a tool image in the value of a container env var TOOL_CATALOG;
#   - latest;
#   - the HEAD of any worktree of this repo, or of main or origin/main, with
#     or without -dirty;
#   - the same image as one of the above, or as any name outside those three
#     repositories, under another name.
#
# The SPARK_IMAGE and TOOL_CATALOG rules exist because the agent does not run
# the Spark Connect or the tool images: it names them in its env and spawns
# pods from them only when a user creates a Spark cluster or starts a tool
# session. Until then no `image:` field anywhere references them, and pruning
# by image fields alone would delete the image the agent's next one needs.
#
# The keep rule is worktree-based, not age-based, because agents build off the
# stack lock and deploy later: until then their image is referenced by nothing,
# and its worktree still existing is what says it is wanted. Age cannot say
# that: a fully cached rebuild keeps the old image's Created time, so an age
# rule would delete a fresh build.
#
# Without the cluster's referenced set every tag looks unused, so it refuses to
# run when kubectl cannot reach kind-<cluster>. The node refusing to remove an
# image in use is not an error. On the host, `podman rmi` drops the tag, and
# the image with its last tag; the controlplane repo's `make podman-reclaim`
# then frees the layers that leaves dangling. The node removes an image with
# every name it has, which is why an image is kept whole or removed whole,
# and why a name that is already gone when its turn comes counts as removed.
#
# Usage:
#   scripts/prune-dataplane-images.sh            prune both stores
#   scripts/prune-dataplane-images.sh --dry-run  list what it would remove
# CLUSTER_NAME names the kind cluster (default: allodium).
set -euo pipefail

DRY_RUN=0
case "${1:-}" in
  "") ;;
  --dry-run) DRY_RUN=1 ;;
  *) echo "usage: $0 [--dry-run]" >&2; exit 2 ;;
esac

CLUSTER_NAME=${CLUSTER_NAME:-allodium}
NODE="$CLUSTER_NAME-control-plane"
REPO=$(cd "$(dirname "$0")/.." && pwd)
IMAGE_REPOS='^localhost/(allodium-agent|spark-connect|allodium-marimo|allodium-query-log|allodium-issuer|allodium-release-verifier)$'
WORKLOAD_KINDS=pods,deployments,statefulsets,daemonsets,replicasets,jobs,cronjobs

if ! command -v podman >/dev/null 2>&1; then
  echo "prune-dataplane-images: podman not on PATH, nothing to do"
  exit 0
fi

# One value per line, ending in a newline: jsonpath prints none at the end,
# and without it the last value of one query and the first of the next would
# run together into a ref that matches nothing.
workloads_jsonpath() {
  local out
  out=$(kubectl --context "kind-$CLUSTER_NAME" --request-timeout=20s get "$WORKLOAD_KINDS" \
    --all-namespaces -o jsonpath="$1") || return 1
  tr -s '[:space:]' '\n' <<<"$out"
}

# Separate queries, each failing the whole set on its own: this runs as an
# `if` condition, where set -e does not stop at a failed command, and a set
# missing any one would let a referenced image be pruned.
referenced_images() {
  # `..image` is kubectl's documented all-images query: it reaches containers
  # and initContainers at any depth (a CronJob's sit under jobTemplate), and
  # the status fields it also matches only ever protect more.
  workloads_jsonpath '{..image}' || return 1
  # The Spark Connect image the agent spawns clusters from; see the header.
  workloads_jsonpath '{..env[?(@.name=="SPARK_IMAGE")].value}' || return 1
  # The tool images the agent spawns sessions from, each catalog entry's
  # "image" in the TOOL_CATALOG JSON; see the header. Only images pinned by
  # digest are offered, and any other "image" key matched only keeps more.
  local catalog
  catalog=$(workloads_jsonpath '{..env[?(@.name=="TOOL_CATALOG")].value}') || return 1
  grep -oE '"image":"[^"]+"' <<<"$catalog" | cut -d'"' -f4 || true
}

# Full SHAs, so a tag still matches after the repo grows and `git rev-parse
# --short` starts printing one more character than it did at build time.
protected_shas() {
  local ref
  git -C "$REPO" worktree list --porcelain | awk '$1 == "HEAD" { print $2 }'
  for ref in main origin/main; do
    git -C "$REPO" rev-parse --verify --quiet "$ref^{commit}" || true
  done
}

# Tags are abbreviations, so a tag is a worktree's when it prefixes its SHA.
is_protected_tag() {
  local sha=${1%-dirty}
  [[ $1 == latest ]] && return 0
  [[ $sha =~ ^[0-9a-f]{4,40}$ ]] || return 1
  grep -q "^$sha" <<<"$PROTECTED"
}

# The repository of repo:tag or repo@sha256:<digest>.
repo_of() {
  local ref=${1%%@*}
  if [[ ${ref##*/} == *:* ]]; then ref=${ref%:*}; fi
  echo "$ref"
}

is_managed() { [[ $(repo_of "$1") =~ $IMAGE_REPOS ]]; }

# A digest name's "tag" is 64 hex digits, longer than any SHA, so only the
# referenced set or a kept sibling name keeps it.
is_kept() {
  grep -qxF "$1" <<<"$REFERENCED" || is_protected_tag "${1##*:}"
}

# "name image-id" rows on stdin, every name in the store; prints the managed
# names no rule keeps. A name whose image also has a kept name, or a name
# outside the managed repositories, is skipped too: unchanged code rebuilds to
# the same image under a new tag, and crictl rmi deletes an image with all of
# its names, not just the one given.
stale() {
  local rows ref id kept_ids
  rows=$(cat)
  kept_ids=$(while read -r ref id; do
    [[ -n $ref ]] || continue
    if ! is_managed "$ref" || is_kept "$ref"; then echo "$id"; fi
  done <<<"$rows")
  while read -r ref id; do
    if [[ -z $ref ]] || ! is_managed "$ref"; then continue; fi
    is_kept "$ref" || grep -qxF "$id" <<<"$kept_ids" || echo "$ref"
  done <<<"$rows"
}

# Every name on the node with its image ID, the config digest crictl rmi
# groups names by: each row's tag, and its digest name, which is how a tool
# pod refers to the image and all an image whose tag moved to a newer build
# has left. Either field may be <none>.
node_images() {
  podman exec "$NODE" crictl images --digests --no-trunc </dev/null |
    awk 'NR > 1 {
      if ($2 != "<none>") print $1 ":" $2, $4
      if ($3 != "<none>") print $1 "@" $3, $4
    }' | sort -u
}

# The host only ever has tags: podman build and save name no digest.
host_images() {
  podman images --format '{{.Repository}} {{.Tag}} {{.ID}}' </dev/null |
    awk '$2 != "<none>" { print $1 ":" $2, $3 }'
}

# Removed, or already gone with a sibling name the node removed before it.
# A node that cannot be listed counts as refused, not as gone.
remove_from_node() {
  local left
  podman exec "$NODE" crictl rmi "$1" </dev/null >/dev/null 2>&1 && return 0
  left=$(podman exec "$NODE" ctr -n k8s.io images ls -q "name==$1" </dev/null 2>/dev/null) &&
    [[ -z $left ]]
}
remove_from_host() { podman rmi "$1" </dev/null >/dev/null 2>&1; }

# $1 names the store, $2 removes one ref; stale refs on stdin.
prune() {
  local ref removed=0 refused=0
  while read -r ref; do
    [[ -n $ref ]] || continue
    if [[ $DRY_RUN -eq 1 ]]; then
      echo "prune-dataplane-images: would remove $ref ($1)"
    elif "$2" "$ref"; then
      removed=$((removed + 1))
    else
      refused=$((refused + 1))
    fi
  done
  [[ $DRY_RUN -eq 1 ]] || echo "prune-dataplane-images: $1: removed $removed, refused $refused (in use)"
}

if ! REFERENCED=$(referenced_images); then
  echo "prune-dataplane-images: cannot list workloads in kind-$CLUSTER_NAME; refusing to prune," >&2
  echo "  since without the images the cluster references every tag looks unused." >&2
  exit 1
fi
PROTECTED=$(protected_shas)

NODE_IMAGES=$(node_images)
NODE_STALE=$(stale <<<"$NODE_IMAGES")
# The host has no digest names, so a build the cluster references only by its
# digest would look unused there: the host also keeps every name the node
# keeps.
REFERENCED+=$'\n'$(while read -r ref _; do
  if [[ -n $ref ]] && ! grep -qxF "$ref" <<<"$NODE_STALE"; then echo "$ref"; fi
done <<<"$NODE_IMAGES")

prune "kind node" remove_from_node <<<"$NODE_STALE"
host_images | stale | prune "host" remove_from_host
