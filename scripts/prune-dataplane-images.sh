#!/usr/bin/env bash
# prune-dataplane-images.sh — remove stale local data-plane images from the kind
# node, the host podman store and the local OCI registry.
#
# Every `make build-dataplane-images` tags the images as :<short sha>[-dirty]
# and pushes them to the registry, and every deploy pulls them onto the node by
# digest (scripts/local-images.sh). So names pile up in all three stores. This
# covers these repositories, and no others:
#   - charts.localhost:5001/allodium/images/ allodium-agent, spark-connect,
#     marimo, query-log, issuer and release-verifier, in all three stores;
#   - localhost/ allodium-agent, spark-connect, allodium-marimo,
#     allodium-query-log, allodium-issuer and allodium-release-verifier, the
#     names of builds that went straight to the node, there and on the host.
# It never removes a name that is:
#   - referenced by any workload in the cluster, in any namespace, either as
#     a container image, as the value of a container env var SPARK_IMAGE, or
#     as a tool image in the value of a container env var TOOL_CATALOG;
#   - latest;
#   - the HEAD of any worktree of this repo, or of main or origin/main, with
#     or without -dirty;
#   - the same image as one of the above, or as any name outside those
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
# run when kubectl cannot reach kind-<cluster>.
#
# Node: a digest name carries no tag, so only the cluster or a kept name of the
# same image keeps it. The next deploy pulls a pruned one again. The node
# removes an image with every name it has, which is why an image is kept whole
# or removed whole, and why a name that is already gone when its turn comes
# counts as removed. The node refusing to remove an image in use is not an
# error.
#
# Host: `podman rmi` drops the tag, and the image with its last tag; the
# controlplane repo's `make podman-reclaim` then frees the layers that leaves
# dangling.
#
# Registry: it holds whole manifests, also those whose tag a rebuild of the
# same commit moved away, so this works by digest. The deletes only unlink
# manifests; a garbage collect then frees their layers. A collect deletes the
# layers of a push that has not finished, and the registry restarts after it,
# so RUN THIS ONLY WHEN NO BUILD OR PUSH IS RUNNING. The charts in the same
# registry are never deleted. The store is skipped when the registry is not
# running or does not allow deletes.
#
# Usage:
#   scripts/prune-dataplane-images.sh            prune all three stores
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
REGISTRY_CONTAINER="allodium-chart-registry"
REGISTRY="charts.localhost:5001"
REGISTRY_IMAGES="allodium/images"
LOCAL_REPOS='localhost/(allodium-agent|spark-connect|allodium-marimo|allodium-query-log|allodium-issuer|allodium-release-verifier)'
PUSHED_REPOS="${REGISTRY//./\\.}/$REGISTRY_IMAGES/(allodium-agent|spark-connect|marimo|query-log|issuer|release-verifier)"
IMAGE_REPOS="^($LOCAL_REPOS|$PUSHED_REPOS)\$"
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

# The names in rows $1 that are not in $2, what stale printed for them.
kept() {
  local ref _
  while read -r ref _; do
    if [[ -n $ref ]] && ! grep -qxF "$ref" <<<"$2"; then echo "$ref"; fi
  done <<<"$1"
}

# Every name on the node with its image ID, the config digest crictl rmi
# groups names by: each row's tag, and its digest name, which is how a pod
# refers to an image from the registry. Either field may be <none>.
node_images() {
  podman exec "$NODE" crictl images --digests --no-trunc </dev/null |
    awk 'NR > 1 {
      if ($2 != "<none>") print $1 ":" $2, $4
      if ($3 != "<none>") print $1 "@" $3, $4
    }' | sort -u
}

# Tags only: what the host calls an image by digest is not what a pod does.
host_images() {
  podman images --format '{{.Repository}} {{.Tag}} {{.ID}}' </dev/null |
    awk '$2 != "<none>" { print $1 ":" $2, $3 }'
}

# Why the registry's images cannot be pruned; nothing when they can.
registry_obstacle() {
  local state env
  state=$(podman container inspect -f '{{.State.Running}}' "$REGISTRY_CONTAINER" </dev/null 2>/dev/null) || state=absent
  if [[ $state != true ]]; then
    echo "$REGISTRY_CONTAINER is not running"
    return 0
  fi
  env=$(podman container inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$REGISTRY_CONTAINER" </dev/null)
  grep -qxF REGISTRY_STORAGE_DELETE_ENABLED=true <<<"$env" ||
    echo "$REGISTRY_CONTAINER does not allow deletes; recreate it with scripts/local-chart-registry.sh"
}

# Every image manifest in the registry as "repo@digest digest", and every tag
# as "repo:tag digest". Read from its storage because its API lists only tags,
# and a manifest whose tag moved to a newer build would never be found. An
# image here is one manifest: podman build makes no multi-platform index, whose
# parts would look untagged.
registry_images() {
  # shellcheck disable=SC2016 # expands in the container's shell
  podman exec "$REGISTRY_CONTAINER" sh -c '
    cd /var/lib/registry/docker/registry/v2/repositories
    [ -d "$1" ] || exit 0
    find "$1" -path "*/_manifests/*" ! -path "*/index/*" -name link -exec grep -H . {} +
  ' sh "$REGISTRY_IMAGES" </dev/null |
    awk -v registry="$REGISTRY" '{
      digest = substr($0, length($0) - 70)
      split(substr($0, 1, length($0) - 72), path, "/_manifests/")
      name = path[2]
      if (sub(/^tags\//, "", name)) { sub(/\/current\/link$/, "", name); name = ":" name }
      else name = "@" digest
      print registry "/" path[1] name, digest
    }'
}

# What the cluster references by digest, as rows for stale(): the manifest with
# that digest is kept, and so is every tag on it.
referenced_digests() {
  awk -F@ '$2 ~ /^sha256:/ { print $0, $2 }' <<<"$REFERENCED"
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

# $1 is repo@digest. The registry drops the manifest's tags with it.
remove_from_registry() {
  local repo=${1%@*} status
  status=$(curl -sS --max-time 20 --cacert "$REGISTRY_CA" -X DELETE -o /dev/null -w '%{http_code}' \
    "https://$REGISTRY/v2/${repo#*/}/manifests/${1##*@}" </dev/null) || return 1
  [[ $status == 202 || $status == 404 ]]
}

# Free the layers of the deleted manifests. The restart is part of it: the
# registry caches which layers it has, so it would tell the next push that a
# collected layer is already there. It restarts after a failed collect too,
# which may have deleted some.
collect_registry_garbage() {
  local out failed=0
  out=$(podman exec "$REGISTRY_CONTAINER" registry garbage-collect /etc/docker/registry/config.yml </dev/null 2>&1) || failed=1
  podman restart "$REGISTRY_CONTAINER" </dev/null >/dev/null
  curl -sS -o /dev/null --cacert "$REGISTRY_CA" --retry 15 --retry-delay 1 --retry-all-errors \
    "https://$REGISTRY/v2/" </dev/null 2>/dev/null ||
    { echo "prune-dataplane-images: $REGISTRY_CONTAINER did not answer after its restart" >&2; return 1; }
  if [[ $failed -eq 1 ]]; then
    echo "$out" >&2
    echo "prune-dataplane-images: the registry's garbage collect failed" >&2
    return 1
  fi
  echo "prune-dataplane-images: registry: collected garbage"
}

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
  [[ $DRY_RUN -eq 1 ]] || echo "prune-dataplane-images: $1: removed $removed, refused $refused"
}

if ! REFERENCED=$(referenced_images); then
  echo "prune-dataplane-images: cannot list workloads in kind-$CLUSTER_NAME; refusing to prune," >&2
  echo "  since without the images the cluster references every tag looks unused." >&2
  exit 1
fi
PROTECTED=$(protected_shas)

NODE_IMAGES=$(node_images)
NODE_STALE=$(stale <<<"$NODE_IMAGES")
# The other stores know an image by names the cluster may not use, so each also
# keeps what the one before it keeps. The host comes last because it cannot
# tell which tag a digest the cluster references belongs to; the registry can.
REFERENCED+=$'\n'$(kept "$NODE_IMAGES" "$NODE_STALE")

REGISTRY_STALE=""
REGISTRY_OBSTACLE=$(registry_obstacle)
if [[ -z $REGISTRY_OBSTACLE ]]; then
  REGISTRY_CA="$(mkcert -CAROOT)/rootCA.pem"
  REGISTRY_ROWS=$(registry_images)
  REGISTRY_STALE=$({ echo "$REGISTRY_ROWS"; referenced_digests; } | stale)
  REFERENCED+=$'\n'$(kept "$REGISTRY_ROWS" "$REGISTRY_STALE")
fi

prune "kind node" remove_from_node <<<"$NODE_STALE"
host_images | stale | prune "host" remove_from_host

if [[ -n $REGISTRY_OBSTACLE ]]; then
  echo "prune-dataplane-images: registry: skipped: $REGISTRY_OBSTACLE"
  exit 0
fi
MANIFESTS_STALE=$(grep '@' <<<"$REGISTRY_STALE" || true)
prune "registry" remove_from_registry <<<"$MANIFESTS_STALE"
if [[ -n $MANIFESTS_STALE && $DRY_RUN -eq 0 ]]; then
  collect_registry_garbage
fi
