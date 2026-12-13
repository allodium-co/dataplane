#!/usr/bin/env bash
# docker-matrix.sh — emit the JSON matrix of data-plane images that CI should
# build and scan.
#
# Usage:
#   scripts/docker-matrix.sh --all        # all six images (e.g. pushes to main)
#   scripts/docker-matrix.sh <base-ref>   # images affected since <base-ref>...HEAD
#   scripts/docker-matrix.sh --files      # images affected by paths read from stdin
#
# Each matrix element has name, context, file, and trivyignores (non-empty only
# for spark-connect, matching scripts/scan-images.sh). Root-context Go images
# derive their source paths from the COPY lines in their Dockerfiles so the
# filter stays in sync when a service adds a package.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ $# -ne 1 ]; then
  echo "usage: $0 (--all | --files | <base-ref>)" >&2
  exit 2
fi

ALL_IMAGES_JSON='[
  {"name":"agent","context":".","file":"./Dockerfile","trivyignores":""},
  {"name":"spark-connect","context":"images/spark-connect","file":"images/spark-connect/Dockerfile","trivyignores":".trivyignore.yaml"},
  {"name":"marimo","context":"images/marimo","file":"images/marimo/Dockerfile","trivyignores":""},
  {"name":"query-log","context":".","file":"images/query-log/Dockerfile","trivyignores":""},
  {"name":"issuer","context":".","file":"images/issuer/Dockerfile","trivyignores":""},
  {"name":"release-verifier","context":".","file":"images/release-verifier/Dockerfile","trivyignores":""}
]'

emit_all() {
  jq -c '.' <<<"$ALL_IMAGES_JSON"
}

if [ "$1" = "--all" ]; then
  emit_all
  exit 0
fi

dockerfile_copy_sources() {
  local df="$1" line rest tok count i from_stage emitted=0
  local -a tokens=() srcs=()
  if [ ! -r "$df" ]; then
    echo "error: cannot read Dockerfile: $df" >&2
    return 1
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      COPY[[:space:]]*) ;;
      *) continue ;;
    esac
    case "$line" in
      *\\)
        echo "error: multi-line COPY in $df is not supported by docker-matrix.sh" >&2
        return 1
        ;;
    esac
    rest="${line#COPY}"
    set -f
    # shellcheck disable=SC2206
    tokens=($rest)
    set +f
    srcs=()
    from_stage=0
    for tok in "${tokens[@]}"; do
      case "$tok" in
        --from=*) from_stage=1; break ;;
        --*) continue ;;
        \[*)
          echo "error: JSON-array COPY in $df is not supported by docker-matrix.sh" >&2
          return 1
          ;;
        *) srcs+=("$tok") ;;
      esac
    done
    [ "$from_stage" -eq 1 ] && continue
    count="${#srcs[@]}"
    [ "$count" -ge 2 ] || continue
    i=0
    while [ "$i" -lt $((count - 1)) ]; do
      tok="${srcs[$i]}"
      tok="${tok#./}"
      tok="${tok%/}"
      if [ -z "$tok" ] || [ "$tok" = "." ]; then
        echo "error: whole-context COPY in $df is not supported by docker-matrix.sh" >&2
        return 1
      fi
      printf '%s\n' "$tok"
      emitted=$((emitted + 1))
      i=$((i + 1))
    done
  done <"$df"
  if [ "$emitted" -eq 0 ]; then
    echo "error: found no context COPY lines in $df" >&2
    return 1
  fi
}

load_copy_sources() {
  local df="$1" out line
  out="$(dockerfile_copy_sources "$df")"
  LOADED_SRCS=()
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] && LOADED_SRCS+=("$line")
  done <<<"$out"
}

is_go_test_path() {
  case "$1" in
    *_test.go | */testdata/* | testdata/* | internal/k8stest/* | internal/pgtest/*)
      return 0
      ;;
  esac
  return 1
}

matches_any_prefix() {
  local file="$1" prefix
  shift
  for prefix in "$@"; do
    if [ "$file" = "$prefix" ] || [ "${file#"$prefix"/}" != "$file" ]; then
      return 0
    fi
  done
  return 1
}

LOADED_SRCS=()
load_copy_sources "Dockerfile"
AGENT_SRCS=("${LOADED_SRCS[@]}")

load_copy_sources "images/query-log/Dockerfile"
QUERY_LOG_SRCS=("${LOADED_SRCS[@]}")

load_copy_sources "images/issuer/Dockerfile"
ISSUER_SRCS=("${LOADED_SRCS[@]}")

load_copy_sources "images/release-verifier/Dockerfile"
RELEASE_VERIFIER_SRCS=("${LOADED_SRCS[@]}")

CHANGED_FILES=()
if [ "$1" = "--files" ]; then
  while IFS= read -r f || [ -n "$f" ]; do
    [ -n "$f" ] && CHANGED_FILES+=("$f")
  done
else
  BASE_REF="$1"
  diff_out="$(git diff --name-only --no-renames "${BASE_REF}...HEAD")"
  while IFS= read -r f || [ -n "$f" ]; do
    [ -n "$f" ] && CHANGED_FILES+=("$f")
  done <<<"$diff_out"
fi

if [ "${#CHANGED_FILES[@]}" -eq 0 ]; then
  echo '[]'
  exit 0
fi

need_agent=0
need_spark=0
need_marimo=0
need_query_log=0
need_issuer=0
need_release_verifier=0

for f in "${CHANGED_FILES[@]}"; do
  case "$f" in
    .github/workflows/ci.yml | scripts/docker-matrix.sh)
      emit_all
      exit 0
      ;;
  esac

  case "$f" in
    Dockerfile | .dockerignore)
      need_agent=1
      ;;
    *)
      if ! is_go_test_path "$f" && matches_any_prefix "$f" "${AGENT_SRCS[@]}"; then
        need_agent=1
      fi
      ;;
  esac

  case "$f" in
    images/spark-connect/* | .trivyignore.yaml)
      need_spark=1
      ;;
  esac

  case "$f" in
    images/marimo/tests/* | images/marimo/requirements-test.txt) ;;
    images/marimo/*)
      need_marimo=1
      ;;
  esac

  case "$f" in
    images/query-log/* | .dockerignore)
      need_query_log=1
      ;;
    *)
      if ! is_go_test_path "$f" && matches_any_prefix "$f" "${QUERY_LOG_SRCS[@]}"; then
        need_query_log=1
      fi
      ;;
  esac

  case "$f" in
    images/issuer/* | .dockerignore)
      need_issuer=1
      ;;
    *)
      if ! is_go_test_path "$f" && matches_any_prefix "$f" "${ISSUER_SRCS[@]}"; then
        need_issuer=1
      fi
      ;;
  esac

  case "$f" in
    images/release-verifier/* | .dockerignore)
      need_release_verifier=1
      ;;
    *)
      if ! is_go_test_path "$f" && matches_any_prefix "$f" "${RELEASE_VERIFIER_SRCS[@]}"; then
        need_release_verifier=1
      fi
      ;;
  esac
done

selected=()
[ "$need_agent" -eq 1 ] && selected+=("agent")
[ "$need_spark" -eq 1 ] && selected+=("spark-connect")
[ "$need_marimo" -eq 1 ] && selected+=("marimo")
[ "$need_query_log" -eq 1 ] && selected+=("query-log")
[ "$need_issuer" -eq 1 ] && selected+=("issuer")
[ "$need_release_verifier" -eq 1 ] && selected+=("release-verifier")

if [ "${#selected[@]}" -eq 0 ]; then
  echo '[]'
  exit 0
fi

selected_json="$(printf '%s\n' "${selected[@]}" | jq -R . | jq -sc .)"
jq -c --argjson keep "$selected_json" '[.[] | select(.name as $n | $keep | index($n))]' <<<"$ALL_IMAGES_JSON"
