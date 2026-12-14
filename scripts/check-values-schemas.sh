#!/usr/bin/env bash
# check-values-schemas.sh — ensure every chart's values.schema.json is valid
# JSON and byte-identical to the canonical copy in charts/allodium-agent.
#
# Usage:
#   scripts/check-values-schemas.sh

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CANONICAL="$REPO/charts/allodium-agent/values.schema.json"

SCHEMAS=(
  "$CANONICAL"
  "$REPO/charts/polaris/values.schema.json"
  "$REPO/charts/allodium-dataplane-postgres/values.schema.json"
  "$REPO/deployments/common/allodium-dataplane-issuer/values.schema.json"
  "$REPO/deployments/common/allodium-dataplane-storage/values.schema.json"
  "$REPO/deployments/common/allodium-dataplane-compute/values.schema.json"
)

if ! jq empty "$CANONICAL" >/dev/null 2>&1; then
  echo "check-values-schemas: FAIL  canonical schema is not valid JSON: $CANONICAL" >&2
  exit 1
fi

failed=0
for schema in "${SCHEMAS[@]}"; do
  rel="${schema#"$REPO"/}"
  if [ ! -f "$schema" ]; then
    echo "check-values-schemas: FAIL  missing $rel" >&2
    failed=1
  elif ! cmp -s "$CANONICAL" "$schema"; then
    echo "check-values-schemas: FAIL  $rel differs from charts/allodium-agent/values.schema.json" >&2
    failed=1
  fi
done

if [ "$failed" -ne 0 ]; then
  exit 1
fi
echo "check-values-schemas: PASS  all ${#SCHEMAS[@]} values.schema.json files are valid and byte-identical"
