#!/usr/bin/env bash
# scripts/publish-charts.sh — version, package, and push the public data-plane
# Helm charts to an OCI registry. One release tag drives every chart's version.
#
# Usage:
#   VERSION=0.3.0 REGISTRY=ghcr.io/allodium-co/dataplane/charts scripts/publish-charts.sh
#
# Env vars:
#   VERSION       semver, no leading 'v' (required)
#   REGISTRY      OCI registry + path, no oci:// prefix (required)
#   PLAIN_HTTP    set to "1" to push over plain HTTP (local registry testing only)
#
# Only data-plane charts are published — control-plane charts
# (allodium-controlplane + its subcharts) are never pushed to the registry.
set -euo pipefail

VERSION="${VERSION:?VERSION env var required, e.g. VERSION=0.3.0}"
REGISTRY="${REGISTRY:?REGISTRY env var required, e.g. REGISTRY=ghcr.io/allodium-co/dataplane/charts}"
PUSH_FLAGS=()
[ "${PLAIN_HTTP:-}" = "1" ] && PUSH_FLAGS+=(--plain-http)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$(mktemp -d)"
trap 'rm -rf "$OUT_DIR"' EXIT

# Standalone charts published independently, keyed by their dependency name in
# the umbrella Chart.yaml files (so we know which dependency version to bump).
#
# ALL-157: each chart/image name here is its own GHCR package, and a package
# pushed from a private repo starts PRIVATE — it needs a one-time, UI-only
# flip to public (no REST endpoint for this) before any customer can pull it.
# Adding a chart here (or a new image to publish-*-image.yml) creates a new
# package and a new manual step; it is not covered by any existing flip.
STANDALONE_CHARTS=(
  "$REPO_ROOT/charts/polaris"
  "$REPO_ROOT/charts/allodium-agent"
  "$REPO_ROOT/charts/allodium-dataplane-postgres"
)

UMBRELLAS=(
  "$REPO_ROOT/deployments/common/allodium-dataplane-compute"
  "$REPO_ROOT/deployments/common/allodium-dataplane-storage"
)

echo "==> Bumping standalone chart versions to $VERSION"
for c in "${STANDALONE_CHARTS[@]}"; do
  yq -i ".version = \"$VERSION\"" "$c/Chart.yaml"
done

# Pin the agent chart's appVersion to the release semver. The chart templates
# the image tag as `.Values.image.tag | default .Chart.AppVersion`, so this
# makes the published chart reference the matching pinned agent image
# (published by .github/workflows/publish-agent-image.yml on the same tag).
# The agent's compute.sparkImage default derives its tag from the same
# AppVersion, so spawned Spark Connect clusters use the image
# .github/workflows/publish-spark-connect-image.yml publishes on this tag.
echo "==> Pinning allodium-agent appVersion to $VERSION"
yq -i ".appVersion = \"$VERSION\"" "$REPO_ROOT/charts/allodium-agent/Chart.yaml"

# The compute umbrella runs the browser gateway's verifier (/app/authz) from
# the same agent image, with the tag defaulting to the umbrella's own
# appVersion. Pin it the same way, so the published umbrella runs the verifier
# built from this tag rather than whatever "latest" points at.
echo "==> Pinning allodium-dataplane-compute appVersion to $VERSION"
yq -i ".appVersion = \"$VERSION\"" "$REPO_ROOT/deployments/common/allodium-dataplane-compute/Chart.yaml"

echo "==> Bumping umbrella chart versions + their dependency pins to $VERSION"
for u in "${UMBRELLAS[@]}"; do
  yq -i ".version = \"$VERSION\"" "$u/Chart.yaml"
  yq -i '(.dependencies[]).version = "'"$VERSION"'"' "$u/Chart.yaml"
done

echo "==> Linting + packaging standalone charts"
for c in "${STANDALONE_CHARTS[@]}"; do
  helm lint "$c"
  helm package "$c" -d "$OUT_DIR"
done

echo "==> helm dependency update + lint + package umbrellas"
for u in "${UMBRELLAS[@]}"; do
  helm dependency update "$u"
  helm lint "$u"
  helm package "$u" -d "$OUT_DIR"
done

echo "==> Pushing to oci://$REGISTRY"
for pkg in "$OUT_DIR"/*.tgz; do
  helm push "$pkg" "oci://$REGISTRY" "${PUSH_FLAGS[@]}"
done

echo "==> Published:"
ls "$OUT_DIR"
