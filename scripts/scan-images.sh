#!/usr/bin/env bash
# scan-images.sh — build the four published data-plane images (agent,
# spark-connect, marimo, query-log) and scan each with Trivy, failing on any
# fixable HIGH or CRITICAL OS or language-package vulnerability.
#
# Uses local `trivy` when installed, or falls back to the pinned Trivy image
# via docker/podman with a named cache volume so the vulnerability DB is reused
# across runs.
#
# .trivyignore.yaml is passed ONLY to spark-connect (which carries time-boxed
# upstream/bundled JAR exceptions expiring 2027-02-09). All other images run
# with ignorefile loading explicitly disabled (`--ignorefile ""`).
#
# Usage:
#   scripts/scan-images.sh
#   SCAN_IMAGES="agent" DOCKERFILE=/tmp/Dockerfile.seeded scripts/scan-images.sh
#   SCAN_IMAGES="spark-connect" TRIVY_IGNOREFILE=/tmp/expired.yaml scripts/scan-images.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TRIVY_VERSION="${TRIVY_VERSION:-0.77.0}"
TRIVY_IMAGE="${TRIVY_IMAGE:-ghcr.io/aquasecurity/trivy:${TRIVY_VERSION}}"
TRIVY_CACHE_VOLUME="${TRIVY_CACHE_VOLUME:-trivy-cache}"
TRIVY_IGNOREFILE="${TRIVY_IGNOREFILE:-$REPO_ROOT/.trivyignore.yaml}"
read -r -a IMAGES <<< "${SCAN_IMAGES:-agent spark-connect marimo query-log issuer release-verifier}"

if [ -n "${CONTAINER_CLI:-}" ]; then
  CLI="$CONTAINER_CLI"
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  CLI=docker
elif command -v podman >/dev/null 2>&1; then
  CLI=podman
else
  echo "ERROR: neither docker nor podman is available to build and scan images." >&2
  exit 1
fi

if ! "$CLI" info >/dev/null 2>&1; then
  echo "ERROR: $CLI daemon is not reachable (start docker or run: podman machine start)." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

scan_tar() {
  local tar_path="$1"
  local ignorefile="$2"
  if command -v trivy >/dev/null 2>&1; then
    trivy image \
      --input "$tar_path" \
      --ignorefile "$ignorefile" \
      --scanners vuln \
      --severity HIGH,CRITICAL \
      --ignore-unfixed \
      --exit-code 1 \
      --skip-version-check
  else
    local base container_ignore="" rc=0
    base="$(basename "$tar_path")"
    if [ -n "$ignorefile" ]; then
      cp "$ignorefile" "$TMP_DIR/.trivyignore.yaml"
      container_ignore="/scan/.trivyignore.yaml"
    fi
    "$CLI" run --rm \
      -v "$TMP_DIR:/scan:ro" \
      -v "$TRIVY_CACHE_VOLUME:/root/.cache/trivy" \
      "$TRIVY_IMAGE" image \
      --input "/scan/$base" \
      --ignorefile "$container_ignore" \
      --scanners vuln \
      --severity HIGH,CRITICAL \
      --ignore-unfixed \
      --exit-code 1 \
      --skip-version-check || rc=$?
    rm -f "$TMP_DIR/.trivyignore.yaml"
    return "$rc"
  fi
}

cd "$REPO_ROOT"

failed=0
for img in "${IMAGES[@]}"; do
  case "$img" in
    agent)
      df="${DOCKERFILE:-Dockerfile}"
      ctx="."
      ignorefile=""
      ;;
    spark-connect)
      df="${DOCKERFILE:-images/spark-connect/Dockerfile}"
      ctx="images/spark-connect"
      ignorefile="$TRIVY_IGNOREFILE"
      ;;
    marimo)
      df="${DOCKERFILE:-images/marimo/Dockerfile}"
      ctx="images/marimo"
      ignorefile=""
      ;;
    query-log)
      df="${DOCKERFILE:-images/query-log/Dockerfile}"
      ctx="."
      ignorefile=""
      ;;
    issuer)
      df="${DOCKERFILE:-images/issuer/Dockerfile}"
      ctx="."
      ignorefile=""
      ;;
    release-verifier)
      df="${DOCKERFILE:-images/release-verifier/Dockerfile}"
      ctx="."
      ignorefile=""
      ;;
    *)
      echo "ERROR: unknown image '$img' (want: agent, spark-connect, marimo, query-log, issuer, release-verifier)" >&2
      exit 2
      ;;
  esac

  tag="localhost/allodium-scan-${img}:scan"
  tar_path="$TMP_DIR/${img}.tar"
  echo "==> Building and scanning ${img} (${df})"
  "$CLI" build -q -f "$df" -t "$tag" "$ctx"
  "$CLI" save -o "$tar_path" "$tag"
  if ! scan_tar "$tar_path" "$ignorefile"; then
    failed=1
  fi
  rm -f "$tar_path"
done

exit "$failed"
