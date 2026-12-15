#!/usr/bin/env bash
# scripts/publish-charts.sh — version, package, and push the public data-plane
# Helm charts to an OCI registry. One release tag drives every chart's version.
#
# Usage:
#   VERSION=0.3.0 REGISTRY=ghcr.io/allodium-co/dataplane/charts \
#     AGENT_IMAGE=ghcr.io/allodium-co/dataplane/allodium-agent@sha256:<digest> \
#     SPARK_IMAGE=ghcr.io/allodium-co/dataplane/spark-connect@sha256:<digest> \
#     MARIMO_IMAGE=ghcr.io/allodium-co/dataplane/marimo@sha256:<digest> \
#     QUERY_LOG_IMAGE=ghcr.io/allodium-co/dataplane/query-log@sha256:<digest> scripts/publish-charts.sh
#   scripts/publish-charts.sh --package-only <dir>   # package into <dir> without pushing (no REGISTRY needed)
#   scripts/publish-charts.sh --list                 # print the published chart names, one per line
#   REGISTRY=... scripts/publish-charts.sh --push <dir>  # push archives an earlier --package-only wrote
#
# The release packages first, writes and checks the release manifest from
# those archives (scripts/release-manifest.sh), and only then pushes them with
# --push, so GHCR and the manifest carry byte-identical charts and a refused
# manifest pushes no chart. publish-charts.yml runs the same checks with
# stand-in digests before any image job, so a refused release pushes no image
# either.
#
# Env vars:
#   VERSION       semver, no leading 'v' (required)
#   REGISTRY      OCI registry + path, no oci:// prefix (required unless --package-only)
#   AGENT_IMAGE   the agent image as repository@sha256:<64 hex>, written into
#                 allodium-agent's image.repository and image.digest (required).
#                 The gateway's verifier and NetworkPolicy canary inherit it.
#                 Set but empty keeps the chart's appVersion fallback: for local
#                 charts, whose installs pass the image through agent_image.
#   SPARK_IMAGE   the Spark Connect image as repository@sha256:<64 hex>, written
#                 into allodium-agent's compute.sparkImageRepository and
#                 compute.sparkImageDigest (required). Set but empty keeps the
#                 chart's appVersion fallback: for local charts, whose installs
#                 pass the image through spark_image.
#   MARIMO_IMAGE  the marimo tool image as repository@sha256:<64 hex>, written
#                 into allodium-agent's tools.catalog.marimo.image (required).
#                 The release passes the digest it just pushed for this tag.
#                 Set but empty keeps the chart's empty default, which offers no
#                 marimo: for local charts built without the image.
#                 make push-local-charts passes a kind-loaded build here.
#   QUERY_LOG_IMAGE
#                 the query-log image as repository@sha256:<64 hex>, written
#                 into allodium-dataplane-postgres's setup.image (its setup Job
#                 and retention CronJob) and allodium-dataplane-compute's
#                 queryLog.service.image (the query-log service) (required).
#                 The release passes the digest it just pushed for this tag.
#                 Set but empty keeps both charts' empty default, which falls
#                 back to ghcr.io/allodium-co/dataplane/query-log:<VERSION>:
#                 for local charts, whose installs pass the image through the
#                 module's query_log_image.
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
  deployments/common/allodium-dataplane-issuer
)

PACKAGE_ONLY_DIR=""
case "${1:-}" in
  "") ;;
  --push)
    if [ $# -ne 2 ] || [ ! -d "$2" ]; then
      echo "error: --push requires the directory --package-only wrote" >&2
      exit 2
    fi
    REGISTRY="${REGISTRY:?REGISTRY env var required, e.g. REGISTRY=ghcr.io/allodium-co/dataplane/charts}"
    push_flags=()
    [ "${PLAIN_HTTP:-}" = "1" ] && push_flags+=(--plain-http)
    shopt -s nullglob
    pkgs=("$2"/*.tgz)
    if [ ${#pkgs[@]} -eq 0 ]; then
      echo "error: no chart archives in $2" >&2
      exit 1
    fi
    for pkg in "${pkgs[@]}"; do
      helm push "$pkg" "oci://$REGISTRY" ${push_flags[@]+"${push_flags[@]}"}
    done
    exit 0
    ;;
  --list)
    for c in "${STANDALONE_CHARTS[@]}" "${UMBRELLAS[@]}"; do
      yq '.name' "$REPO_ROOT/$c/Chart.yaml"
    done
    exit 0
    ;;
  --package-only)
    if [ $# -ne 2 ] || [ -z "$2" ]; then
      echo "error: --package-only requires an output directory" >&2
      exit 2
    fi
    PACKAGE_ONLY_DIR="$2"
    ;;
  *)
    echo "error: unknown argument: $1 (supported flags: --list, --package-only <dir>, --push <dir>)" >&2
    exit 2
    ;;
esac

VERSION="${VERSION:?VERSION env var required, e.g. VERSION=0.3.0}"
if [ -z "$PACKAGE_ONLY_DIR" ]; then
  REGISTRY="${REGISTRY:?REGISTRY env var required, e.g. REGISTRY=ghcr.io/allodium-co/dataplane/charts}"
fi

require_digest_pin() {
  local name="$1" val="$2"
  if [ -n "$val" ] && ! [[ "$val" =~ ^[^@[:space:]]+@sha256:[a-f0-9]{64}$ ]]; then
    echo "error: $name must be pinned by digest (repository@sha256:<64 hex>), got: $val" >&2
    exit 1
  fi
}

# Checked before any work, so a release with a missing or tag-pinned image
# fails before anything is pushed. Only a digest names exactly the image built
# from this tag, and a moved tag cannot change what customers run.
AGENT_IMAGE="${AGENT_IMAGE?AGENT_IMAGE env var required: repository@sha256:<digest>, or set but empty for local charts}"
require_digest_pin AGENT_IMAGE "$AGENT_IMAGE"
SPARK_IMAGE="${SPARK_IMAGE?SPARK_IMAGE env var required: repository@sha256:<digest>, or set but empty for local charts}"
require_digest_pin SPARK_IMAGE "$SPARK_IMAGE"
MARIMO_IMAGE="${MARIMO_IMAGE?MARIMO_IMAGE env var required: repository@sha256:<digest>, or set but empty for local charts}"
require_digest_pin MARIMO_IMAGE "$MARIMO_IMAGE"
QUERY_LOG_IMAGE="${QUERY_LOG_IMAGE?QUERY_LOG_IMAGE env var required: repository@sha256:<digest>, or set but empty for local charts}"
require_digest_pin QUERY_LOG_IMAGE "$QUERY_LOG_IMAGE"
ISSUER_IMAGE="${ISSUER_IMAGE?ISSUER_IMAGE env var required: repository@sha256:<digest>, or set but empty for local charts}"
require_digest_pin ISSUER_IMAGE "$ISSUER_IMAGE"
PUSH_FLAGS=()
[ "${PLAIN_HTTP:-}" = "1" ] && PUSH_FLAGS+=(--plain-http)
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
if [ -n "$PACKAGE_ONLY_DIR" ]; then
  OUT_DIR="$PACKAGE_ONLY_DIR"
else
  OUT_DIR="$WORK_DIR/out"
fi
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

# Pin the agent chart's appVersion to the release semver (used for
# AGENT_VERSION and labels). When AGENT_IMAGE / SPARK_IMAGE are given, stamp
# their digests so published charts run the exact builds pushed on this tag
# rather than mutable tags. The compute umbrella's gateway verifier and
# NetworkPolicy canary inherit allodium-agent.image.digest automatically.
echo "==> Pinning allodium-agent appVersion to $VERSION"
yq -i ".appVersion = \"$VERSION\"" "$COPY_ROOT/charts/allodium-agent/Chart.yaml"

if [ -n "$AGENT_IMAGE" ]; then
  AGENT_REPO="${AGENT_IMAGE%@*}"
  AGENT_DIGEST="${AGENT_IMAGE#*@}"
  echo "==> Pinning allodium-agent image to $AGENT_IMAGE"
  AGENT_REPO="$AGENT_REPO" AGENT_DIGEST="$AGENT_DIGEST" yq -i '
    .image.repository = strenv(AGENT_REPO) |
    .image.tag = "" |
    .image.digest = strenv(AGENT_DIGEST)
  ' "$COPY_ROOT/charts/allodium-agent/values.yaml"
else
  echo "==> AGENT_IMAGE empty: allodium-agent keeps its appVersion fallback ($VERSION)"
fi

if [ -n "$SPARK_IMAGE" ]; then
  SPARK_REPO="${SPARK_IMAGE%@*}"
  SPARK_DIGEST="${SPARK_IMAGE#*@}"
  echo "==> Pinning allodium-agent compute.sparkImage to $SPARK_IMAGE"
  SPARK_REPO="$SPARK_REPO" SPARK_DIGEST="$SPARK_DIGEST" yq -i '
    .compute.sparkImageRepository = strenv(SPARK_REPO) |
    .compute.sparkImageTag = "" |
    .compute.sparkImageDigest = strenv(SPARK_DIGEST)
  ' "$COPY_ROOT/charts/allodium-agent/values.yaml"
else
  echo "==> SPARK_IMAGE empty: allodium-agent keeps its appVersion fallback for Spark ($VERSION)"
fi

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

# The query-log image runs in two charts: allodium-dataplane-postgres's setup
# Job and retention CronJob, and the compute umbrella's query-log service. An
# empty image in either falls back to the query-log image tagged with that
# chart's appVersion, so the Postgres chart's appVersion is pinned like the
# compute umbrella's below: the fallback then names the tag the release pushed,
# not "latest". The release itself writes the digest it pushed into both
# values copies, which names that build exactly. The storage umbrella vendors
# allodium-dataplane-postgres from this copy (a file:// dependency that `helm
# dependency update` rebuilds below), so it ships the pinned value too.
echo "==> Pinning allodium-dataplane-postgres appVersion to $VERSION"
yq -i ".appVersion = \"$VERSION\"" "$COPY_ROOT/charts/allodium-dataplane-postgres/Chart.yaml"
if [ -n "$QUERY_LOG_IMAGE" ]; then
  echo "==> Pinning allodium-dataplane-postgres setup.image and allodium-dataplane-compute queryLog.service.image to $QUERY_LOG_IMAGE"
  QUERY_LOG_IMAGE="$QUERY_LOG_IMAGE" yq -i '.setup.image = strenv(QUERY_LOG_IMAGE)' \
    "$COPY_ROOT/charts/allodium-dataplane-postgres/values.yaml"
  QUERY_LOG_IMAGE="$QUERY_LOG_IMAGE" yq -i '.queryLog.service.image = strenv(QUERY_LOG_IMAGE)' \
    "$COPY_ROOT/deployments/common/allodium-dataplane-compute/values.yaml"
else
  echo "==> QUERY_LOG_IMAGE empty: allodium-dataplane-postgres and allodium-dataplane-compute keep their empty query-log image, which falls back to ghcr.io/allodium-co/dataplane/query-log:$VERSION"
fi

# The compute umbrella runs the browser gateway's verifier (/app/authz) from
# the same agent image, with the tag defaulting to the umbrella's own
# appVersion. Pin it the same way, so the published umbrella runs the verifier
# built from this tag rather than whatever "latest" points at.
echo "==> Pinning allodium-dataplane-compute appVersion to $VERSION"
yq -i ".appVersion = \"$VERSION\"" "$COPY_ROOT/deployments/common/allodium-dataplane-compute/Chart.yaml"

echo "==> Pinning allodium-dataplane-issuer appVersion to $VERSION"
yq -i ".appVersion = \"$VERSION\"" "$COPY_ROOT/deployments/common/allodium-dataplane-issuer/Chart.yaml"
if [ -n "$ISSUER_IMAGE" ]; then
  echo "==> Pinning allodium-dataplane-issuer image to $ISSUER_IMAGE"
  ISSUER_IMAGE="$ISSUER_IMAGE" yq -i '.image = strenv(ISSUER_IMAGE)' \
    "$COPY_ROOT/deployments/common/allodium-dataplane-issuer/values.yaml"
else
  echo "==> ISSUER_IMAGE empty: allodium-dataplane-issuer keeps its empty image, which falls back to ghcr.io/allodium-co/dataplane/issuer:$VERSION"
fi

echo "==> Bumping umbrella chart versions + their dependency pins to $VERSION"
SAFE_VERSION="$(printf '%s' "$VERSION" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9-]+/-/g; s/^-+//; s/-+$//')"
for u in "${UMBRELLAS[@]}"; do
  yq -i ".version = \"$VERSION\"" "$COPY_ROOT/$u/Chart.yaml"
  yq -i '(.dependencies[]? | .version) = "'"$VERSION"'"' "$COPY_ROOT/$u/Chart.yaml"
  if [ -f "$COPY_ROOT/$u/release-steps.json" ]; then
    SAFE_VERSION="$SAFE_VERSION" yq -i -p=json -o=json \
      '(.steps[]? | select(.job != null and .job != "") | .job) |= sub("-[0-9]+-[0-9]+-[0-9]+.*$", "-" + strenv(SAFE_VERSION)) | (.migrations[]? | select(.job != null and .job != "") | .job) |= sub("-[0-9]+-[0-9]+-[0-9]+.*$", "-" + strenv(SAFE_VERSION))' \
      "$COPY_ROOT/$u/release-steps.json"
    overlong="$(yq -p=json -r '((.steps[]? | select(.job != null and .job != "") | .job), (.migrations[]? | select(.job != null and .job != "") | .job)) | select(length > 63)' "$COPY_ROOT/$u/release-steps.json")"
    if [ -n "$overlong" ]; then
      echo "ERROR: $u/release-steps.json has Job name(s) over 63 chars for VERSION=$VERSION:" >&2
      printf '  %s\n' "$overlong" >&2
      exit 1
    fi
  fi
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

if [ -n "$PACKAGE_ONLY_DIR" ]; then
  echo "==> Packaged (not pushed):"
  ls "$OUT_DIR"
  exit 0
fi

echo "==> Pushing to oci://$REGISTRY"
for pkg in "$OUT_DIR"/*.tgz; do
  # The +-guard keeps an empty array from tripping `set -u` in macOS bash 3.2.
  helm push "$pkg" "oci://$REGISTRY" ${PUSH_FLAGS[@]+"${PUSH_FLAGS[@]}"}
done

echo "==> Published:"
ls "$OUT_DIR"
