#!/usr/bin/env bash
# scripts/release-manifest.sh — write the unsigned release manifest for the
# platform charts packaged by `scripts/publish-charts.sh --package-only`, check
# it, and lay the charts out the way the release feed serves them.
#
# Usage:
#   VERSION=0.3.0 scripts/release-manifest.sh <charts-dir> <out-dir>
#
# Writes:
#   <out-dir>/release-manifest.json            the manifest (unsigned)
#   <out-dir>/charts/<chart>-<version>.tgz     the issuer, storage and compute
#                                              umbrellas, byte-identical to the
#                                              archives the manifest digests
#
# Signing stays with the human signers: they copy both into the releases repo
# and sign there. Nothing here signs or pushes.
#
# Env vars (all but VERSION have defaults):
#   VERSION               semver, no leading 'v' (required)
#   SOURCE_TAG            the tag being released (default v$VERSION)
#   SOURCE_COMMIT         the commit it points at (default HEAD)
#   SOURCE_REPO           owner/name (default $GITHUB_REPOSITORY, else allodium-co/dataplane)
#   CHANNEL               default stable, or beta for a prerelease version
#   KIND                  feature or security. Default: the Release-Kind trailer
#                         of the annotated SOURCE_TAG, else feature. Tag a
#                         security release with:
#                           git tag -a v1.2.3 -m "<summary>" -m "Release-Kind: security"
#   SEQUENCE              default the tagger date of SOURCE_TAG in Unix seconds,
#                         else the commit date of SOURCE_COMMIT, so a later
#                         release always has a higher sequence
#   PREVIOUS_TAG          the release before this one, which the Polaris schema
#                         rules compare against. Default: "none" for a
#                         0.0.0-dev.* VERSION, because a dev build is not in
#                         the release line; otherwise the newest v*.*.*
#                         tag reachable from SOURCE_COMMIT's parent, skipping
#                         dev tags always, and prerelease tags when VERSION is
#                         not a prerelease.
#                         "none" means there is no previous release; it is
#                         never guessed: a shallow clone, or a repo with
#                         release tags of which none is reachable, fails.
#   PREVIOUS_POLARIS_SCHEMA
#                         the previous release's Polaris schema version. Default:
#                         polaris_schema_version in its compute
#                         release-steps.json, else the newest version its
#                         charts/polaris/files/schema-migration.sql accepts. A
#                         previous release that has neither fails the run:
#                         guessing 0 would skip the Polaris schema rules.
#   FIRST_PARTY_REGISTRY  default ghcr.io/allodium-co/dataplane
#
# The images are discovered by rendering each umbrella with its defaults and
# every deployments/common/<umbrella>/ci/*-values.yaml fixture.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: VERSION=<semver> $0 <charts-dir> <out-dir>" >&2
  exit 2
fi
CHARTS_DIR="$1"
OUT_DIR="$2"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

VERSION="${VERSION:?VERSION env var required, e.g. VERSION=0.3.0}"
SOURCE_TAG="${SOURCE_TAG:-v$VERSION}"
SOURCE_COMMIT="${SOURCE_COMMIT:-$(git rev-parse HEAD)}"
SOURCE_REPO="${SOURCE_REPO:-${GITHUB_REPOSITORY:-allodium-co/dataplane}}"
FIRST_PARTY_REGISTRY="${FIRST_PARTY_REGISTRY:-ghcr.io/allodium-co/dataplane}"

if [ -z "${CHANNEL:-}" ]; then
  case "$VERSION" in
    *-*) CHANNEL=beta ;;
    *) CHANNEL=stable ;;
  esac
fi

tag_ref="refs/tags/$SOURCE_TAG"
if [ -z "${KIND:-}" ]; then
  KIND="$(git for-each-ref --format='%(contents:trailers:key=Release-Kind,valueonly)' "$tag_ref" 2>/dev/null | tr -d '[:space:]')"
  KIND="${KIND:-feature}"
fi

if [ -z "${SEQUENCE:-}" ]; then
  SEQUENCE=""
  if git rev-parse -q --verify "$tag_ref" >/dev/null; then
    SEQUENCE="$(git for-each-ref --format='%(taggerdate:unix)' "$tag_ref")"
  fi
  SEQUENCE="${SEQUENCE:-$(git log -1 --format=%ct "$SOURCE_COMMIT")}"
fi

if [ -z "${PREVIOUS_TAG:-}" ] && [[ "$VERSION" == 0.0.0-dev.* ]]; then
  PREVIOUS_TAG=none
fi

if [ -z "${PREVIOUS_TAG:-}" ]; then
  if [ "$(git rev-parse --is-shallow-repository)" = "true" ]; then
    echo "error: shallow clone: cannot find the previous release. Fetch full history, or set PREVIOUS_TAG (\"none\" if there is none)." >&2
    exit 1
  fi
  describe=(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude 'v0.0.0-dev.*')
  case "$VERSION" in
    *-*) ;;
    *) describe+=(--exclude 'v*-*') ;;
  esac
  if ! PREVIOUS_TAG="$("${describe[@]}" "${SOURCE_COMMIT}^" 2>/dev/null)"; then
    if [ -n "$(git tag -l 'v[0-9]*.[0-9]*.[0-9]*')" ]; then
      echo "error: no previous release tag is reachable from ${SOURCE_COMMIT}^ although release tags exist. Set PREVIOUS_TAG (\"none\" if this really is the first release)." >&2
      exit 1
    fi
    PREVIOUS_TAG=none
  fi
fi

STEPS_JSON="deployments/common/allodium-dataplane-compute/release-steps.json"
SCHEMA_SQL="charts/polaris/files/schema-migration.sql"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
changed="$work/changed-paths"
previous_polaris=0
if [ "$PREVIOUS_TAG" = "none" ]; then
  : >"$changed"
else
  # Without --no-renames, a shipped file moved to a directory that is not
  # shipped is listed only under its new path, which hides the change.
  git diff --name-only --no-renames "$PREVIOUS_TAG" "$SOURCE_COMMIT" >"$changed"
  previous_polaris="${PREVIOUS_POLARIS_SCHEMA:-}"
  if [ -z "$previous_polaris" ] && prev_steps="$(git show "$PREVIOUS_TAG:$STEPS_JSON" 2>/dev/null)"; then
    previous_polaris="$(jq -r '.polaris_schema_version // empty' <<<"$prev_steps")"
  fi
  if [ -z "$previous_polaris" ] && prev_sql="$(git show "$PREVIOUS_TAG:$SCHEMA_SQL" 2>/dev/null)"; then
    previous_polaris="$(sed -nE 's/^[[:space:]]*IF[[:space:]]+v[[:space:]]*>[[:space:]]*([0-9]+)[[:space:]]+THEN.*$/\1/p' <<<"$prev_sql")"
  fi
  if ! [[ "$previous_polaris" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: no valid Polaris schema version for the previous release $PREVIOUS_TAG (got \"$previous_polaris\" from PREVIOUS_POLARIS_SCHEMA, its $STEPS_JSON, or the IF v > N guard in its $SCHEMA_SQL). Set PREVIOUS_POLARIS_SCHEMA to a positive integer." >&2
    exit 1
  fi
fi

values=()
for f in deployments/common/*/ci/*-values.yaml; do
  umbrella="$(basename "$(dirname "$(dirname "$f")")")"
  values+=(--values "${umbrella#allodium-dataplane-}=$f")
done

echo "==> release manifest $VERSION: tag=$SOURCE_TAG commit=$SOURCE_COMMIT channel=$CHANNEL kind=$KIND sequence=$SEQUENCE previous=$PREVIOUS_TAG (polaris schema $previous_polaris)"

mkdir -p "$OUT_DIR/charts"
manifest="$OUT_DIR/release-manifest.json"
go run ./cmd/release-manifest generate \
  --charts-dir "$CHARTS_DIR" \
  --version "$VERSION" \
  --sequence "$SEQUENCE" \
  --channel "$CHANNEL" \
  --kind "$KIND" \
  --source-repo "$SOURCE_REPO" \
  --source-tag "$SOURCE_TAG" \
  --source-commit "$SOURCE_COMMIT" \
  --first-party-registry "$FIRST_PARTY_REGISTRY" \
  "${values[@]}" \
  --out "$manifest"

go run ./cmd/release-manifest check \
  --manifest "$manifest" \
  --charts-dir "$CHARTS_DIR" \
  --version "$VERSION" \
  --previous-polaris-schema "$previous_polaris" \
  --changed-paths "$changed" \
  --first-party-registry "$FIRST_PARTY_REGISTRY" \
  "${values[@]}"

for chart in $(jq -r '.components[].chart | "\(.name)-\(.version).tgz"' "$manifest"); do
  cp "$CHARTS_DIR/$chart" "$OUT_DIR/charts/$chart"
done
echo "==> wrote $manifest and $(jq '.components | length' "$manifest") chart archive(s) under $OUT_DIR/charts"
