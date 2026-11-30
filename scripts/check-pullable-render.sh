#!/usr/bin/env bash
# check-pullable-render.sh — refuse rendered manifests that no customer
# cluster can pull.
#
# A published chart that defaults to a localhost/* image (what the local kind
# overlay builds) or to a Never pull policy breaks every customer install: no
# customer registry serves localhost/*, and under Never the kubelet never
# pulls at all. Grepping the manifest's own imagePullPolicy fields is not
# enough. The agent hands some pull policies on to the pods it creates
# through env vars: SPARK_IMAGE_PULL_POLICY for the Spark Connect driver and
# executors, and the imagePullPolicy fields inside the TOOL_CATALOG JSON for
# tool sessions. A Never there renders as an env value, not as a field.
#
# Checks, each reported for every finding, not just the first:
#   - a localhost/ reference anywhere in the file (a text search, so env
#     values such as SPARK_IMAGE count too);
#   - any imagePullPolicy map key set to Never, anywhere in any object;
#   - any env entry whose name ends in PULL_POLICY with the value Never;
#   - any imagePullPolicy set to Never inside a TOOL_CATALOG env value's JSON.
# A file with no Kubernetes objects fails too, so an empty render cannot pass.
#
# Usage:
#   scripts/check-pullable-render.sh <rendered.yaml>
#
# Needs mikefarah yq v4 and jq. Exit 0 if every check passes, 1 on any
# finding, 2 on a usage error. Findings go to stderr, as GitHub Actions error
# annotations when GITHUB_ACTIONS=true.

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
# One finding per non-empty line of $1.
report_lines() {
  local line
  while IFS= read -r line; do
    if [ -n "$line" ]; then report "$line"; fi
  done <<<"$1"
}

# Every object, as Kind/name, so a finding says where it is. A parse error
# fails the run rather than checking nothing.
if ! objects="$(yq -N 'select(.kind != null) | .kind + "/" + (.metadata.name // "?")' "$FILE")"; then
  report "cannot parse as YAML"
  exit 1
fi
if [ -z "$objects" ]; then
  report "no Kubernetes objects (an empty render proves nothing)"
  exit 1
fi
count="$(printf '%s\n' "$objects" | wc -l | tr -d ' ')"

# The prefix every yq query below starts from: each object, its Kind/name
# bound as $obj.
OBJ='select(.kind != null) | (.kind + "/" + (.metadata.name // "?")) as $obj'

# A query that errors fails the run: a check that did not run must not pass.
query() {
  local out
  if ! out="$(yq -N "$@" "$FILE")"; then
    echo "error: $FILE: yq query failed: $*" >&2
    exit 1
  fi
  printf '%s\n' "$out"
}

# 1. localhost/* anywhere, as text.
out="$(grep -n 'localhost/' "$FILE" | cut -c1-200 \
  | sed -E 's/^([0-9]+):[[:space:]]*/line \1: references a localhost\/* image: /' || true)"
report_lines "$out"

# 2. imagePullPolicy: Never as a map key anywhere, however it is quoted.
out="$(query "$OBJ"' | .. | select(tag == "!!map") | select(.imagePullPolicy == "Never")
  | $obj + ": " + (path | map("." + to_string) | join("")) + ".imagePullPolicy is Never"')"
report_lines "$out"

# The env entries of every container-like map (containers, initContainers,
# ephemeralContainers, in any pod template), with the container's name bound
# as $c.
ENV="$OBJ"' | .. | select(tag == "!!map") | select(has("env")) | select(.env | tag == "!!seq") | (.name // "?") as $c | .env[] | select(tag == "!!map")'

# 3. A pull policy the agent passes on through an env var.
out="$(query "$ENV"' | select((.name | tag) == "!!str") | select(.name | test("PULL_POLICY$")) | select(.value == "Never")
  | $obj + ": container " + $c + ": env " + .name + " is Never"')"
report_lines "$out"

# 4. Pull policies inside the tool catalog JSON. One JSON line per
#    TOOL_CATALOG value, carrying where it came from; a value that is not
#    JSON is a finding, since this check cannot see into it.
catalogs="$(query -o=json -I=0 "$ENV"' | select(.name == "TOOL_CATALOG") | select(.value != null)
  | {"where": $obj + ": container " + $c, "value": .value}')"
while IFS= read -r entry; do
  [ -n "$entry" ] || continue
  if ! out="$(jq -r '.where as $w | .value | fromjson
      | path(.. | select(type == "object" and .imagePullPolicy == "Never"))
      | "\($w): env TOOL_CATALOG " + (map("." + tostring) | join("")) + ".imagePullPolicy is Never"' <<<"$entry" 2>/dev/null)"; then
    report "$(jq -r '.where' <<<"$entry"): env TOOL_CATALOG is not valid JSON"
    continue
  fi
  report_lines "$out"
done <<<"$catalogs"

if [ "$findings" -ne 0 ]; then
  echo "check-pullable-render: FAIL  $FILE: $findings finding(s) a customer cluster could not pull" >&2
  exit 1
fi
echo "check-pullable-render: OK ($FILE, $count objects)"
