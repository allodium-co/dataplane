#!/usr/bin/env bash
# check-updater-image-pin.sh — refuse a data-plane release while
# terraform/modules/data-plane/variables.tf still defaults updater_image to the
# all-zeros placeholder digest (or any unpinned / localhost/ image).
#
# Usage:
#   scripts/check-updater-image-pin.sh [path/to/variables.tf]
#   scripts/check-updater-image-pin.sh --self-test
#
# Optional environment:
#   BUILT_IMAGE  Full digest-pinned image reference freshly built in the release
#                workflow. When set and the placeholder digest is detected, the
#                error message names this reference to stamp into variables.tf.
#
# Exit 0 on success, 1 on any finding, 2 on usage or unreadable-file errors.
# Findings go to stderr, as GitHub Actions error annotations when
# GITHUB_ACTIONS=true.

set -euo pipefail

export LC_ALL=C

SELF="${BASH_SOURCE[0]}"
REPO_ROOT="$(cd "$(dirname "$SELF")/.." && pwd)"
DEFAULT_FILE="$REPO_ROOT/terraform/modules/data-plane/variables.tf"
PLACEHOLDER_DIGEST="sha256:0000000000000000000000000000000000000000000000000000000000000000"
DIGEST_RE='^[^@[:space:]]+@sha256:[0-9a-f]{64}$'

usage() {
  echo "usage: $0 [--self-test | path/to/variables.tf]" >&2
  exit 2
}

report() {
  local file="$1" msg="$2"
  if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    printf '::error file=%s::%s\n' "$file" "$msg" >&2
  else
    printf 'error: %s: %s\n' "$file" "$msg" >&2
  fi
}

check_file() {
  local file="$1"
  if [ ! -f "$file" ] || [ ! -r "$file" ]; then
    echo "error: $file: not a readable file" >&2
    exit 2
  fi

  local rel="${file#"$REPO_ROOT"/}"
  local parsed
  parsed="$(awk '
    function strip_comment_and_count(line,    i, n, ch, in_str, esc, d, out) {
      in_str = 0
      esc = 0
      d = 0
      out = ""
      n = length(line)
      for (i = 1; i <= n; i++) {
        ch = substr(line, i, 1)
        if (in_str) {
          out = out ch
          if (esc) {
            esc = 0
          } else if (ch == "\\") {
            esc = 1
          } else if (ch == "\"") {
            in_str = 0
          }
        } else {
          if (ch == "#") {
            break
          }
          if (ch == "/" && i < n && substr(line, i + 1, 1) == "/") {
            break
          }
          if (ch == "\"") {
            in_str = 1
          } else if (ch == "{") {
            d++
          } else if (ch == "}") {
            d--
          }
          out = out ch
        }
      }
      brace_delta = d
      return out
    }

    function extract_default(code,    rhs, i, n, ch, esc, val, rest) {
      rhs = code
      sub(/^[ \t]*default[ \t]*=[ \t]*/, "", rhs)
      sub(/[ \t]*$/, "", rhs)
      if (substr(rhs, 1, 1) != "\"") {
        return ""
      }
      n = length(rhs)
      val = ""
      esc = 0
      for (i = 2; i <= n; i++) {
        ch = substr(rhs, i, 1)
        if (esc) {
          val = val ch
          esc = 0
        } else if (ch == "\\") {
          esc = 1
        } else if (ch == "\"") {
          rest = substr(rhs, i + 1)
          if (rest ~ /^[ \t]*$/) {
            return val
          }
          return ""
        } else {
          val = val ch
        }
      }
      return ""
    }

    BEGIN {
      in_var = 0
      depth = 0
      var_count = 0
      default_count = 0
      default_val = ""
    }

    {
      line = $0
      sub(/\r$/, "", line)
      if (line ~ /^[ \t]*(#|\/\/)/) {
        next
      }
      code = strip_comment_and_count(line)
      if (!in_var) {
        if (code ~ /^[ \t]*variable[ \t]+"updater_image"[ \t]*\{/) {
          var_count++
          depth = brace_delta
          if (depth > 0) {
            in_var = 1
          }
        }
        next
      }
      if (depth == 1 && code ~ /^[ \t]*default[ \t]*=/) {
        default_count++
        default_val = extract_default(code)
      }
      depth += brace_delta
      if (depth <= 0) {
        in_var = 0
        depth = 0
      }
    }

    END {
      printf "%d\n%d\nval:%s\n", var_count, default_count, default_val
    }
  ' "$file")"

  local var_count default_count default_line default_val
  {
    IFS= read -r var_count
    IFS= read -r default_count
    IFS= read -r default_line
  } <<<"$parsed"
  default_val="${default_line#val:}"

  if [ "$var_count" -eq 0 ]; then
    report "$rel" 'missing variable "updater_image" block'
    return 1
  fi
  if [ "$var_count" -gt 1 ]; then
    report "$rel" "found $var_count variable \"updater_image\" blocks (expected 1)"
    return 1
  fi
  if [ "$default_count" -eq 0 ]; then
    report "$rel" 'variable "updater_image" has no default attribute'
    return 1
  fi
  if [ "$default_count" -gt 1 ]; then
    report "$rel" "variable \"updater_image\" has $default_count default attributes (expected 1)"
    return 1
  fi
  if [ -z "$default_val" ]; then
    report "$rel" 'variable "updater_image" default must be a non-empty double-quoted string'
    return 1
  fi
  if [[ "$default_val" == localhost/* ]]; then
    report "$rel" "variable \"updater_image\" default \"$default_val\" must not reference localhost/"
    return 1
  fi
  if ! [[ "$default_val" =~ $DIGEST_RE ]]; then
    report "$rel" "variable \"updater_image\" default \"$default_val\" must be pinned by lowercase sha256 digest (repository@sha256:<64 hex>)"
    return 1
  fi

  local digest="${default_val##*@}"
  if [ "$digest" = "$PLACEHOLDER_DIGEST" ]; then
    if [ -n "${BUILT_IMAGE:-}" ]; then
      report "$rel" "variable \"updater_image\" default \"$default_val\" still uses the all-zeros placeholder digest; update default to \"${BUILT_IMAGE}\" and re-tag the release"
    else
      report "$rel" "variable \"updater_image\" default \"$default_val\" still uses the all-zeros placeholder digest; stamp a real release-verifier digest before releasing"
    fi
    return 1
  fi

  echo "check-updater-image-pin: OK ($rel -> $default_val)"
}

expect_pass() {
  local name="$1" file="$2" out rc=0
  out="$(GITHUB_ACTIONS=false BUILT_IMAGE="" "$SELF" "$file" 2>&1)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    printf 'self-test FAIL (%s): expected exit 0, got %d:\n%s\n' "$name" "$rc" "$out" >&2
    return 1
  fi
}

expect_fail() {
  local name="$1" file="$2" built_image="${3:-}" must_contain="${4:-}" err rc=0
  err="$(GITHUB_ACTIONS=false BUILT_IMAGE="$built_image" "$SELF" "$file" 2>&1 >/dev/null)" || rc=$?
  if [ "$rc" -ne 1 ]; then
    printf 'self-test FAIL (%s): expected exit 1, got %d:\n%s\n' "$name" "$rc" "$err" >&2
    return 1
  fi
  if [ -n "$must_contain" ] && [[ "$err" != *"$must_contain"* ]]; then
    printf 'self-test FAIL (%s): stderr missing %s:\n%s\n' "$name" "$must_contain" "$err" >&2
    return 1
  fi
}

run_self_test() {
  SELF_TEST_TMP="$(mktemp -d)"
  trap 'rm -rf "${SELF_TEST_TMP:-}"' EXIT

  cat >"$SELF_TEST_TMP/valid.tf" <<'EOF'
variable "updater_namespace" {
  type    = string
  default = "allodium-dataplane-updater"
}

variable "updater_image" {
  description = "Digest-pinned image reference with {braces} and \"quotes\"."
  type        = string
  # default   = "ghcr.io/allodium-co/dataplane/release-verifier@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  // default  = "ghcr.io/allodium-co/dataplane/release-verifier:0.1.0"
  default     = "ghcr.io/allodium-co/dataplane/release-verifier@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" # inline comment
  nullable    = false

  validation {
    condition     = can(regex("^[^@\\s]+@sha256:[0-9a-f]{64}$", var.updater_image))
    error_message = "updater_image must be pinned by a lowercase sha256 digest."
  }
}

variable "updater_min_sequence" {
  type    = number
  default = 1
}
EOF

  cat >"$SELF_TEST_TMP/placeholder.tf" <<'EOF'
variable "updater_image" {
  type    = string
  default = "ghcr.io/allodium-co/dataplane/release-verifier@sha256:0000000000000000000000000000000000000000000000000000000000000000"
}
EOF

  cat >"$SELF_TEST_TMP/tag-only.tf" <<'EOF'
variable "updater_image" {
  type    = string
  default = "ghcr.io/allodium-co/dataplane/release-verifier:0.3.0"
}
EOF

  cat >"$SELF_TEST_TMP/localhost.tf" <<'EOF'
variable "updater_image" {
  type    = string
  default = "localhost/allodium-release-verifier@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
EOF

  cat >"$SELF_TEST_TMP/uppercase.tf" <<'EOF'
variable "updater_image" {
  type    = string
  default = "ghcr.io/allodium-co/dataplane/release-verifier@sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
}
EOF

  cat >"$SELF_TEST_TMP/missing-default.tf" <<'EOF'
variable "other_image" {
  type    = string
  default = "ghcr.io/allodium-co/dataplane/release-verifier@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}

variable "updater_image" {
  type     = string
  nullable = false
}
EOF

  cat >"$SELF_TEST_TMP/missing-var.tf" <<'EOF'
variable "other_image" {
  type    = string
  default = "ghcr.io/allodium-co/dataplane/release-verifier@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
EOF

  cat >"$SELF_TEST_TMP/duplicate-default.tf" <<'EOF'
variable "updater_image" {
  type    = string
  default = "ghcr.io/allodium-co/dataplane/release-verifier@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  default = "ghcr.io/allodium-co/dataplane/release-verifier@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
}
EOF

  local built="ghcr.io/allodium-co/dataplane/release-verifier@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

  expect_pass "valid digest" "$SELF_TEST_TMP/valid.tf"
  expect_fail "placeholder digest" "$SELF_TEST_TMP/placeholder.tf"
  expect_fail "placeholder with BUILT_IMAGE" "$SELF_TEST_TMP/placeholder.tf" "$built" "$built"
  expect_fail "tag-only image" "$SELF_TEST_TMP/tag-only.tf"
  expect_fail "localhost image" "$SELF_TEST_TMP/localhost.tf"
  expect_fail "uppercase hex digest" "$SELF_TEST_TMP/uppercase.tf"
  expect_fail "missing default" "$SELF_TEST_TMP/missing-default.tf"
  expect_fail "missing variable block" "$SELF_TEST_TMP/missing-var.tf"
  expect_fail "duplicate default" "$SELF_TEST_TMP/duplicate-default.tf"

  echo "check-updater-image-pin: self-test OK (9 cases)"
}

if [ $# -eq 0 ]; then
  check_file "$DEFAULT_FILE"
elif [ $# -eq 1 ]; then
  case "$1" in
    --self-test)
      run_self_test
      ;;
    -h | --help)
      usage
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage
      ;;
    *)
      check_file "$1"
      ;;
  esac
else
  usage
fi
