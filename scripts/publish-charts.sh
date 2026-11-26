#!/usr/bin/env bash
# scripts/publish-charts.sh — version, package, and push the public data-plane
# Helm charts to an OCI registry. One release tag drives every chart's version.
#
# Usage:
#   VERSION=0.3.0 REGISTRY=ghcr.io/allodium-co/dataplane/charts \
#     MARIMO_IMAGE=ghcr.io/allodium-co/dataplane/marimo@sha256:<digest> scripts/publish-charts.sh
#   scripts/publish-charts.sh --list   # print the published chart names, one per line
#
# Env vars:
#   VERSION       semver, no leading 'v' (required)
#   REGISTRY      OCI registry + path, no oci:// prefix (required)
#   MARIMO_IMAGE  the marimo tool image as repository@sha256:<64 hex>, written
#                 into allodium-agent's tools.catalog.marimo.image (required).
#                 The release passes the digest it just pushed for this tag.
#                 Set but empty keeps the chart's empty default, which offers no
#                 marimo: for local charts built without the image.
#                 make push-local-charts passes a kind-loaded build here.
#   PLAIN_HTTP    set to "1" to push over plain HTTP (local registry testing only)
#
# Only data-plane charts are published — control-plane charts
# (allodium-controlplane + its subcharts) are never pushed to the registry.
#
# Works on a temporary copy of charts/ and deployments/common/, so the working
# tree is left untouched.
set -euo pipefail

if ! yq --version 2>/dev/null | grep -q 'mikefarah/yq.* v4\.'; then
  echo "error: needs mikefarah yq v4 (https://github.com/mikefarah/yq), found: $(yq --version 2>&1 || echo none)" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# The charts this script publishes, relative to the repo root. Standalone
# charts are keyed by their dependency name in the umbrella Chart.yaml files
# (so we know which dependency version to bump).
#
# Each chart and image name is its own GHCR package, and a package pushed from
# a private repo starts PRIVATE. It needs a one-time, UI-only flip to public
# (there is no REST endpoint for it) before any customer can pull it. Adding a
# chart here, or a new image to a publish-*-image.yml, creates a new package
# that no earlier flip covers. The release's anonymous-pull job reads this list
# through --list, so a chart added here and left private fails the release.
STANDALONE_CHARTS=(
  charts/polaris
  charts/allodium-agent
  charts/allodium-dataplane-postgres
)

UMBRELLAS=(
  deployments/common/allodium-dataplane-compute
  deployments/common/allodium-dataplane-storage
)

case "${1:-}" in
  "") ;;
  --list)
    for c in "${STANDALONE_CHARTS[@]}" "${UMBRELLAS[@]}"; do
      yq '.name' "$REPO_ROOT/$c/Chart.yaml"
    done
    exit 0
    ;;
  *)
    echo "error: unknown argument: $1 (the only flag is --list)" >&2
    exit 2
    ;;
esac

VERSION="${VERSION:?VERSION env var required, e.g. VERSION=0.3.0}"
REGISTRY="${REGISTRY:?REGISTRY env var required, e.g. REGISTRY=ghcr.io/allodium-co/dataplane/charts}"
# Checked before any work, so a release with a missing or tag-pinned image
# fails before anything is pushed. Only a digest names exactly the image built
# from this tag, and the chart refuses to render anything else.
MARIMO_IMAGE="${MARIMO_IMAGE?MARIMO_IMAGE env var required: repository@sha256:<digest>, or set but empty for local charts}"
if [ -n "$MARIMO_IMAGE" ] && ! [[ "$MARIMO_IMAGE" =~ ^[^@[:space:]]+@sha256:[a-f0-9]{64}$ ]]; then
  echo "error: MARIMO_IMAGE must be pinned by digest (repository@sha256:<64 hex>), got: $MARIMO_IMAGE" >&2
  exit 1
fi
PUSH_FLAGS=()
[ "${PLAIN_HTTP:-}" = "1" ] && PUSH_FLAGS+=(--plain-http)
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
OUT_DIR="$WORK_DIR/out"
COPY_ROOT="$WORK_DIR/src"
mkdir -p "$OUT_DIR" "$COPY_ROOT/deployments"

# Same relative layout as the repo: the umbrellas depend on
# file://../../../charts/<chart>. The umbrellas' vendored charts/ dirs are
# dropped so `helm dependency update` rebuilds them from the copy.
cp -R "$REPO_ROOT/charts" "$COPY_ROOT/"
cp -R "$REPO_ROOT/deployments/common" "$COPY_ROOT/deployments/"
rm -rf "${COPY_ROOT:?}"/deployments/common/*/charts

echo "==> Bumping standalone chart versions to $VERSION"
for c in "${STANDALONE_CHARTS[@]}"; do
  yq -i ".version = \"$VERSION\"" "$COPY_ROOT/$c/Chart.yaml"
done

# Pin the agent chart's appVersion to the release semver. The chart templates
# the image tag as `.Values.image.tag | default .Chart.AppVersion`, so this
# makes the published chart reference the matching pinned agent image
# (published by .github/workflows/publish-agent-image.yml on the same tag).
# The agent's compute.sparkImage default derives its tag from the same
# AppVersion, so spawned Spark Connect clusters use the image
# .github/workflows/publish-spark-connect-image.yml publishes on this tag.
echo "==> Pinning allodium-agent appVersion to $VERSION"
yq -i ".appVersion = \"$VERSION\"" "$COPY_ROOT/charts/allodium-agent/Chart.yaml"

# The agent starts marimo sessions from the image in its tool catalog. The
# catalog takes only digests, so there is no tag for appVersion to default;
# the release writes the digest of the image it built from this tag instead.
if [ -n "$MARIMO_IMAGE" ]; then
  echo "==> Pinning allodium-agent tools.catalog.marimo.image to $MARIMO_IMAGE"
  MARIMO_IMAGE="$MARIMO_IMAGE" yq -i '.tools.catalog.marimo.image = strenv(MARIMO_IMAGE)' \
    "$COPY_ROOT/charts/allodium-agent/values.yaml"
else
  echo "==> MARIMO_IMAGE empty: allodium-agent keeps its empty marimo image (no marimo offered)"
fi

# The compute umbrella runs the browser gateway's verifier (/app/authz) from
# the same agent image, with the tag defaulting to the umbrella's own
# appVersion. Pin it the same way, so the published umbrella runs the verifier
# built from this tag rather than whatever "latest" points at.
echo "==> Pinning allodium-dataplane-compute appVersion to $VERSION"
yq -i ".appVersion = \"$VERSION\"" "$COPY_ROOT/deployments/common/allodium-dataplane-compute/Chart.yaml"

echo "==> Bumping umbrella chart versions + their dependency pins to $VERSION"
for u in "${UMBRELLAS[@]}"; do
  yq -i ".version = \"$VERSION\"" "$COPY_ROOT/$u/Chart.yaml"
  yq -i '(.dependencies[]).version = "'"$VERSION"'"' "$COPY_ROOT/$u/Chart.yaml"
done

echo "==> Linting + packaging standalone charts"
for c in "${STANDALONE_CHARTS[@]}"; do
  helm lint "$COPY_ROOT/$c"
  helm package "$COPY_ROOT/$c" -d "$OUT_DIR"
done

echo "==> helm dependency update + lint + package umbrellas"
for u in "${UMBRELLAS[@]}"; do
  helm dependency update "$COPY_ROOT/$u"
  helm lint "$COPY_ROOT/$u"
  helm package "$COPY_ROOT/$u" -d "$OUT_DIR"
done

echo "==> Pushing to oci://$REGISTRY"
for pkg in "$OUT_DIR"/*.tgz; do
  # The +-guard keeps an empty array from tripping `set -u` in macOS bash 3.2.
  helm push "$pkg" "oci://$REGISTRY" ${PUSH_FLAGS[@]+"${PUSH_FLAGS[@]}"}
done

echo "==> Published:"
ls "$OUT_DIR"
