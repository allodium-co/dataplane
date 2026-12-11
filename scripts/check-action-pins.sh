#!/usr/bin/env bash
# check-action-pins.sh — refuse GitHub Actions workflow or action files that
# reference any remote Action by mutable tag or branch instead of a full
# 40-character commit SHA.
#
# Usage:
#   scripts/check-action-pins.sh [file ...]
#
# Without arguments, checks every .github/workflows/*.y*ml and
# .github/actions/**/action.y*ml in the repository. Needs mikefarah yq v4.
# Exit 0 if every remote uses: reference is pinned by full commit SHA (or
# @sha256:<64 hex> for docker:// refs), 1 on any finding, 2 on a usage error.

# The yq query below binds $variables of its own, so it sits in single quotes.
# shellcheck disable=SC2016

set -euo pipefail

if ! yq --version 2>/dev/null | grep -q 'mikefarah/yq.* v4\.'; then
  echo "error: needs mikefarah yq v4 (https://github.com/mikefarah/yq), found: $(yq --version 2>&1 || echo none)" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

FILES=()
if [ $# -gt 0 ]; then
  FILES=("$@")
else
  while IFS= read -r f; do
    [ -n "$f" ] && FILES+=("$f")
  done < <(find "$REPO_ROOT/.github" -type f \( -path "$REPO_ROOT/.github/workflows/*.yml" -o -path "$REPO_ROOT/.github/workflows/*.yaml" -o -name 'action.yml' -o -name 'action.yaml' \) 2>/dev/null | sort)
fi

if [ ${#FILES[@]} -eq 0 ]; then
  echo "error: no GitHub workflow or action files found" >&2
  exit 2
fi

findings=0
checked=0
report() {
  local file="$1" msg="$2"
  if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    printf '::error file=%s::%s\n' "$file" "$msg" >&2
  else
    printf 'error: %s: %s\n' "$file" "$msg" >&2
  fi
  findings=$((findings + 1))
}

for f in "${FILES[@]}"; do
  if [ ! -f "$f" ] || [ ! -r "$f" ]; then
    echo "error: $f: not a readable file" >&2
    exit 2
  fi
  rel="${f#"$REPO_ROOT"/}"
  if ! uses_lines="$(yq -N '.. | select(tag == "!!map") | select(has("uses")) | (.uses | to_string)' "$f")"; then
    report "$rel" "cannot parse as YAML"
    continue
  fi
  while IFS= read -r ref; do
    [ -n "$ref" ] || continue
    checked=$((checked + 1))
    case "$ref" in
      ./*)
        # Local action or reusable workflow in the same repository.
        continue
        ;;
      docker://*)
        if ! [[ "$ref" =~ ^docker://[^@[:space:]]+@sha256:[a-f0-9]{64}$ ]]; then
          report "$rel" "docker action \"$ref\" must be pinned by digest (@sha256:<64 hex>)"
        fi
        ;;
      *@*)
        sha="${ref##*@}"
        if ! [[ "$sha" =~ ^[0-9a-f]{40}$ ]]; then
          report "$rel" "action \"$ref\" must be pinned to a full 40-char commit SHA (not tag/branch \"$sha\")"
        fi
        ;;
      *)
        report "$rel" "action \"$ref\" has no commit SHA pin"
        ;;
    esac
  done <<<"$uses_lines"
done

if [ "$checked" -eq 0 ]; then
  echo "error: no uses: references found (empty check proves nothing)" >&2
  exit 1
fi
if [ "$findings" -ne 0 ]; then
  echo "check-action-pins: FAIL  $findings unpinned action reference(s)" >&2
  exit 1
fi
echo "check-action-pins: OK (${#FILES[@]} files, $checked action references)"
