#!/usr/bin/env bash
# prune-dataplane-images.sh — remove stale commit-tagged agent and Spark
# Connect images from the kind node and the host podman store.
#
# Every `make build-dataplane-images` tags localhost/allodium-agent and
# localhost/spark-connect as :<short sha>[-dirty] and loads both into the kind
# node, so tags pile up in both stores. This removes those two repositories'
# tags from both, and never one that is:
#   - referenced by any workload in the cluster, in any namespace, either as
#     a container image or as the value of a container env var SPARK_IMAGE;
#   - latest;
#   - the HEAD of any worktree of this repo, or of main or origin/main, with
#     or without -dirty;
#   - the same image as one of the above under another tag.
#
# The SPARK_IMAGE rule exists because the agent does not run the Spark Connect
# image: it names it in its SPARK_IMAGE env var and spawns pods from it only
# when a user creates a Spark cluster. Until then no `image:` field anywhere
# references it, and pruning by image fields alone would delete the image the
# agent's next Spark cluster needs.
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
# then frees the layers that leaves dangling.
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
IMAGE_REPOS='^localhost/(allodium-agent|spark-connect)$'
WORKLOAD_KINDS=pods,deployments,statefulsets,daemonsets,replicasets,jobs,cronjobs

if ! command -v podman >/dev/null 2>&1; then
  echo "prune-dataplane-images: podman not on PATH, nothing to do"
  exit 0
fi

workloads_jsonpath() {
  kubectl --context "kind-$CLUSTER_NAME" --request-timeout=20s get "$WORKLOAD_KINDS" \
    --all-namespaces -o jsonpath="$1" | tr -s '[:space:]' '\n'
}

# Two separate queries, each failing the whole set on its own: this runs as an
# `if` condition, where set -e does not stop at a failed command, and a set
# missing either half would let a referenced image be pruned.
referenced_images() {
  # `..image` is kubectl's documented all-images query: it reaches containers
  # and initContainers at any depth (a CronJob's sit under jobTemplate), and
  # the status fields it also matches only ever protect more.
  workloads_jsonpath '{..image}' || return 1
  # The Spark Connect image the agent spawns clusters from; see the header.
  workloads_jsonpath '{..env[?(@.name=="SPARK_IMAGE")].value}' || return 1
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

is_kept() {
  grep -qxF "$1" <<<"$REFERENCED" || is_protected_tag "${1##*:}"
}

# "repo:tag image-id" rows on stdin; prints the refs no rule keeps. A ref that
# shares its image ID with a kept one is skipped too: unchanged code rebuilds
# to the same image under a new tag, and crictl rmi deletes an image with all
# of its tags, not just the one named.
stale() {
  local rows ref id kept_ids
  rows=$(cat)
  kept_ids=$(while read -r ref id; do
    if [[ -n $ref ]] && is_kept "$ref"; then echo "$id"; fi
  done <<<"$rows")
  while read -r ref id; do
    [[ -n $ref ]] || continue
    is_kept "$ref" || grep -qxF "$id" <<<"$kept_ids" || echo "$ref"
  done <<<"$rows"
}

node_images() {
  podman exec "$NODE" crictl images </dev/null |
    awk -v re="$IMAGE_REPOS" 'NR > 1 && $1 ~ re && $2 != "<none>" { print $1 ":" $2, $3 }'
}

host_images() {
  podman images --format '{{.Repository}} {{.Tag}} {{.ID}}' </dev/null |
    awk -v re="$IMAGE_REPOS" '$1 ~ re && $2 != "<none>" { print $1 ":" $2, $3 }'
}

remove_from_node() { podman exec "$NODE" crictl rmi "$1" </dev/null >/dev/null 2>&1; }
remove_from_host() { podman rmi "$1" </dev/null >/dev/null 2>&1; }

# $1 names the store, $2 removes one ref; stale refs on stdin.
prune() {
  local ref removed=0 refused=0
  while read -r ref; do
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

node_images | stale | prune "kind node" remove_from_node
host_images | stale | prune "host" remove_from_host
