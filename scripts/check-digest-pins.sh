#!/usr/bin/env bash
# check-digest-pins.sh — refuse rendered manifests that reference any image
# without a sha256 digest pin.
#
# Every image a published data-plane chart renders — whether directly on a
# pod's containers/initContainers/ephemeralContainers or passed on to the
# agent through environment variables (TRINO_IMAGE, TRINO_OPA_IMAGE,
# SPARK_IMAGE, SPARK_AUTH_PROXY_IMAGE, any other *_IMAGE env, and the
# TOOL_CATALOG JSON) — must be pinned by digest (repository@sha256:<64 hex>)
# so a moved tag can never change what runs in a customer cluster.
#
# Empty env values are allowed only for TRINO_OPA_IMAGE and
# SPARK_AUTH_PROXY_IMAGE (where empty uses the agent binary's built-in
# digest-pinned default, checked by Go unit tests) and for unconfigured tool
# catalog entries (where empty means the tool is not offered). Every other
# image field must be non-empty and end in @sha256:<64 lowercase hex>.
# A file with no Kubernetes objects fails too, so an empty render cannot pass.
#
# Usage:
#   scripts/check-digest-pins.sh <rendered.yaml>
#
# Needs mikefarah yq v4 and jq. Exit 0 if every image is digest-pinned, 1 on
# any finding, 2 on a usage error. Findings go to stderr, as GitHub Actions
# error annotations when GITHUB_ACTIONS=true.

# The yq and jq programs below bind $variables of their own, so they sit in
# single quotes on purpose.
# shellcheck disable=SC2016

set -euo pipefail

if ! yq --version 2>/dev/null | grep -q 'mikefarah/yq.* v4\.'; then
  echo "error: needs mikefarah yq v4 (https://github.com/mikefarah/yq), found: $(yq --version 2>&1 || echo none)" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "error: needs jq (https://jqlang.org)" >&2
  exit 1
fi

if [ $# -ne 1 ]; then
  echo "usage: $0 <rendered.yaml>" >&2
  exit 2
fi
FILE="$1"
if [ ! -f "$FILE" ] || [ ! -r "$FILE" ]; then
  echo "error: $FILE: not a readable file" >&2
  echo "usage: $0 <rendered.yaml>" >&2
  exit 2
fi

findings=0
report() {
  if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    printf '::error::%s: %s\n' "$FILE" "$*" >&2
  else
    printf 'error: %s: %s\n' "$FILE" "$*" >&2
  fi
  findings=$((findings + 1))
}
report_lines() {
  local line
  while IFS= read -r line; do
    if [ -n "$line" ]; then report "$line"; fi
  done <<<"$1"
}

if ! objects="$(yq -N 'select(.kind != null) | .kind + "/" + (.metadata.name // "?")' "$FILE")"; then
  report "cannot parse as YAML"
  exit 1
fi
if [ -z "$objects" ]; then
  report "no Kubernetes objects (an empty render proves nothing)"
  exit 1
fi
count="$(printf '%s\n' "$objects" | wc -l | tr -d ' ')"

OBJ='select(.kind != null) | (.kind + "/" + (.metadata.name // "?")) as $obj'
DIGEST_RE='^[^@[:space:]]+@sha256:[a-f0-9]{64}$'

query() {
  local out
  if ! out="$(yq -N "$@" "$FILE")"; then
    echo "error: $FILE: yq query failed: $*" >&2
    exit 1
  fi
  printf '%s\n' "$out"
}

# 1. Every container image (containers, initContainers, ephemeralContainers) in
#    every pod template or Pod object.
containers="$(query -o=json -I=0 "$OBJ"' | .. | select(tag == "!!map")
  | select(has("containers") or has("initContainers") or has("ephemeralContainers"))
  | (.initContainers // [], .containers // [], .ephemeralContainers // [])
  | select(tag == "!!seq") | .[] | select(tag == "!!map")
  | {"where": $obj + ": container " + (.name // "?"), "image": ((.image // "") | to_string)}')"
if [ -n "$containers" ]; then
  out="$(jq -r --arg re "$DIGEST_RE" '
    select(.image | test($re) | not)
    | "\(.where): image \"\(.image)\" is not pinned by digest (want repository@sha256:<64 hex>)"
  ' <<<"$containers")"
  report_lines "$out"
fi

# 2. Every container env var whose name ends in _IMAGE. TRINO_OPA_IMAGE and
#    SPARK_AUTH_PROXY_IMAGE may be empty (the agent falls back to its built-in
#    digest-pinned constants); every other *_IMAGE env must be non-empty, and
#    any non-empty value must carry @sha256:<64 lowercase hex>.
ENV="$OBJ"' | .. | select(tag == "!!map") | select(has("env")) | select(.env | tag == "!!seq") | (.name // "?") as $c | .env[] | select(tag == "!!map")'
image_envs="$(query -o=json -I=0 "$ENV"' | select((.name | tag) == "!!str") | select(.name | test("_IMAGE$"))
  | {"where": $obj + ": container " + $c, "name": .name, "value": ((.value // "") | to_string)}')"
if [ -n "$image_envs" ]; then
  out="$(jq -r --arg re "$DIGEST_RE" '
    select(
      (.value == "" and (.name != "TRINO_OPA_IMAGE" and .name != "SPARK_AUTH_PROXY_IMAGE"))
      or (.value != "" and (.value | test($re) | not))
    )
    | "\(.where): env \(.name)=\"\(.value)\" is not pinned by digest (want repository@sha256:<64 hex>)"
  ' <<<"$image_envs")"
  report_lines "$out"
fi

# 3. Every non-empty tool image inside a TOOL_CATALOG JSON env var.
catalogs="$(query -o=json -I=0 "$ENV"' | select(.name == "TOOL_CATALOG") | select(.value != null)
  | {"where": $obj + ": container " + $c, "value": .value}')"
while IFS= read -r entry; do
  [ -n "$entry" ] || continue
  if ! out="$(jq -r --arg re "$DIGEST_RE" '.where as $w | .value | fromjson
      | (.catalog // {}) | to_entries[]
      | (.value.image // "") as $img
      | select($img != "" and ($img | test($re) | not))
      | "\($w): env TOOL_CATALOG .catalog.\(.key).image=\"\($img)\" is not pinned by digest (want repository@sha256:<64 hex>)"' <<<"$entry" 2>/dev/null)"; then
    report "$(jq -r '.where' <<<"$entry"): env TOOL_CATALOG is not valid JSON"
    continue
  fi
  report_lines "$out"
done <<<"$catalogs"

if [ "$findings" -ne 0 ]; then
  echo "check-digest-pins: FAIL  $FILE: $findings unpinned image(s)" >&2
  exit 1
fi
echo "check-digest-pins: OK ($FILE, $count objects)"
