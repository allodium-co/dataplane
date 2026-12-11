#!/usr/bin/env bash
# scan-secrets.sh — run gitleaks over git history and uncommitted tracked or
# untracked non-ignored files, using .gitleaks.toml.
#
# Gitignored local files (.env, .local-tenants/, local Terraform state) are
# intentionally not scanned so developer credentials in the working directory
# do not trip the gate.
#
# Usage:
#   scripts/scan-secrets.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONFIG="$REPO_ROOT/.gitleaks.toml"

if ! command -v gitleaks >/dev/null 2>&1; then
  echo "ERROR: gitleaks is not on PATH (install with: brew install gitleaks)" >&2
  exit 1
fi

cd "$REPO_ROOT"

gitleaks git --config "$CONFIG" --no-banner --redact
gitleaks git --config "$CONFIG" --no-banner --redact --pre-commit
gitleaks git --config "$CONFIG" --no-banner --redact --staged

untracked=()
while IFS= read -r -d '' f; do
  untracked+=("$f")
done < <(git ls-files --others --exclude-standard -z)

if [ "${#untracked[@]}" -gt 0 ]; then
  failed=0
  for f in "${untracked[@]}"; do
    [ -f "$f" ] || continue
    gitleaks dir --config "$CONFIG" --no-banner --redact "$f" || failed=1
  done
  exit "$failed"
fi
