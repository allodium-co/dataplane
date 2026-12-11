#!/usr/bin/env bash
# sign-image.sh — sign a digest-pinned OCI image with cosign and attach an
# SPDX JSON SBOM (via syft) and a SLSA Provenance v1.0 attestation.
#
# By default, runs keyless signing through Sigstore's OIDC flow (GitHub Actions
# with `id-token: write`). For local round-trip verification against a local
# registry, set COSIGN_KEY to a local private key path (which passes --key).
#
# Required env:
#   IMAGE_REF   full digest-pinned image reference (repository@sha256:<64 hex>)
#   DOCKERFILE  Dockerfile path relative to repo root (recorded in provenance)
#   CONTEXT     build context path relative to repo root (recorded in provenance)
#
# Optional env:
#   SYFT_CMD                      syft binary path (default: syft)
#   COSIGN_CMD                    cosign binary path (default: cosign)
#   COSIGN_KEY                    local cosign private key path (disables keyless OIDC + tlog)
#   COSIGN_ALLOW_HTTP_REGISTRY    set to "1" to pass --allow-http-registry
#   COSIGN_ALLOW_INSECURE_REGISTRY set to "1" to pass --allow-insecure-registry
#   SOURCE_REPO                   repository slug (default: GITHUB_REPOSITORY or local)
#   SOURCE_REF                    git ref (default: GITHUB_REF or current HEAD ref)
#   SOURCE_COMMIT                 git commit SHA (default: GITHUB_SHA or git rev-parse HEAD)
#   WORKFLOW_REF                  workflow ref (default: GITHUB_WORKFLOW_REF)
#   INVOCATION_ID                 build invocation URL (default: GitHub Actions run URL)
#   BUILDER_ID                    SLSA builder ID (default: GitHub-hosted runner URI)
set -euo pipefail

IMAGE_REF="${IMAGE_REF:?IMAGE_REF required: repository@sha256:<64 hex>}"
DOCKERFILE="${DOCKERFILE:?DOCKERFILE required, e.g. Dockerfile}"
CONTEXT="${CONTEXT:?CONTEXT required, e.g. .}"

if ! [[ "$IMAGE_REF" =~ ^[^@[:space:]]+@sha256:[a-f0-9]{64}$ ]]; then
  echo "error: IMAGE_REF must be pinned by digest (repository@sha256:<64 hex>), got: $IMAGE_REF" >&2
  exit 1
fi

SYFT_CMD="${SYFT_CMD:-syft}"
COSIGN_CMD="${COSIGN_CMD:-cosign}"

for cmd in "$SYFT_CMD" "$COSIGN_CMD" jq; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: $cmd not found" >&2
    exit 1
  fi
done

cosign_flags=(--yes)
if [ -n "${COSIGN_KEY:-}" ]; then
  cosign_flags+=(--key "$COSIGN_KEY")
fi
if [ "${COSIGN_ALLOW_HTTP_REGISTRY:-}" = "1" ]; then
  cosign_flags+=(--allow-http-registry)
fi
if [ "${COSIGN_ALLOW_INSECURE_REGISTRY:-}" = "1" ]; then
  cosign_flags+=(--allow-insecure-registry)
fi

server_url="${GITHUB_SERVER_URL:-https://github.com}"
source_repo="${SOURCE_REPO:-${GITHUB_REPOSITORY:-allodium-co/dataplane}}"
source_ref="${SOURCE_REF:-${GITHUB_REF:-$(git symbolic-ref HEAD 2>/dev/null || echo refs/heads/unknown)}}"
source_commit="${SOURCE_COMMIT:-${GITHUB_SHA:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}}"
workflow_ref="${WORKFLOW_REF:-${GITHUB_WORKFLOW_REF:-${source_repo}/.github/workflows/publish-charts.yml@${source_ref}}}"
workflow_path="${workflow_ref#"${source_repo}"/}"
workflow_path="${workflow_path%@*}"
builder_id="${BUILDER_ID:-https://github.com/actions/runner/github-hosted}"
if [ -n "${INVOCATION_ID:-}" ]; then
  invocation_id="$INVOCATION_ID"
elif [ -n "${GITHUB_RUN_ID:-}" ]; then
  invocation_id="${server_url}/${source_repo}/actions/runs/${GITHUB_RUN_ID}/attempts/${GITHUB_RUN_ATTEMPT:-1}"
else
  invocation_id="local://$(hostname -s)/$(date -u +%Y%m%dT%H%M%SZ)"
fi
finished_on="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

sbom_file="$work/sbom.spdx.json"
prov_file="$work/provenance.json"

echo "==> Signing $IMAGE_REF"
"$COSIGN_CMD" sign "${cosign_flags[@]}" "$IMAGE_REF"

echo "==> Generating SPDX SBOM for $IMAGE_REF"
"$SYFT_CMD" "registry:${IMAGE_REF}" -o "spdx-json=${sbom_file}"

echo "==> Attesting SPDX SBOM for $IMAGE_REF"
"$COSIGN_CMD" attest "${cosign_flags[@]}" \
  --predicate "$sbom_file" \
  --type spdxjson \
  "$IMAGE_REF"

echo "==> Generating SLSA v1.0 provenance for $IMAGE_REF"
jq -n \
  --arg buildType "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1" \
  --arg repoUrl "${server_url}/${source_repo}" \
  --arg ref "$source_ref" \
  --arg workflowPath "$workflow_path" \
  --arg context "$CONTEXT" \
  --arg dockerfile "$DOCKERFILE" \
  --arg commit "$source_commit" \
  --arg eventName "${GITHUB_EVENT_NAME:-local}" \
  --arg repoId "${GITHUB_REPOSITORY_ID:-}" \
  --arg ownerId "${GITHUB_REPOSITORY_OWNER_ID:-}" \
  --arg builderId "$builder_id" \
  --arg invocationId "$invocation_id" \
  --arg finishedOn "$finished_on" \
  '{
    buildDefinition: {
      buildType: $buildType,
      externalParameters: {
        workflow: {
          ref: $ref,
          repository: $repoUrl,
          path: $workflowPath
        },
        inputs: {
          context: $context,
          dockerfile: $dockerfile
        }
      },
      internalParameters: {
        github: {
          event_name: $eventName,
          repository_id: $repoId,
          repository_owner_id: $ownerId
        }
      },
      resolvedDependencies: [
        {
          uri: ("git+" + $repoUrl + "@" + $ref),
          digest: {
            gitCommit: $commit
          }
        }
      ]
    },
    runDetails: {
      builder: {
        id: $builderId
      },
      metadata: {
        invocationId: $invocationId,
        finishedOn: $finishedOn
      }
    }
  }' >"$prov_file"

echo "==> Attesting SLSA v1.0 provenance for $IMAGE_REF"
"$COSIGN_CMD" attest "${cosign_flags[@]}" \
  --predicate "$prov_file" \
  --type slsaprovenance1 \
  "$IMAGE_REF"

echo "==> Signed and attested $IMAGE_REF"
