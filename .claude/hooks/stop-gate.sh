#!/usr/bin/env bash
# stop-gate — the Stop hook: an agent can't end its turn on a broken tree.
#
# The full gate (.claude/scripts/gate.sh) takes ~30s, too slow for every stop,
# so this runs only the sections whose files are uncommitted: Go without its
# tests (~4s), Helm, Terraform, the marimo image's Python tests, the Trino
# OPA policy, and the shell and workflow linters. A turn that
# touched nothing costs one git status. Exit 2 hands the output back to the
# agent instead of letting it stop; a second stop in the same turn goes
# through, so stopping on purpose to ask a question is never a loop.
set -uo pipefail

input="$(cat)"
[[ "$(jq -r '.stop_hook_active // false' <<<"$input")" == "true" ]] && exit 0

cd "${CLAUDE_PROJECT_DIR:-$(git rev-parse --show-toplevel)}" || exit 0
changed="$(git status --porcelain | cut -c4-)"
[[ -n "$changed" ]] || exit 0

touched() { grep -qE "$1" <<<"$changed"; }

out=""
red=0
run() {
  local log
  log="$("$@" 2>&1)" || { red=1; out+="$log"$'\n'; }
}

if touched '\.go$|(^|/)go\.(mod|sum)$'; then
  run go build -o /dev/null ./...
  run go vet ./...
  run golangci-lint run --new-from-rev="${LINT_BASE:-main}" ./...
fi
touched '^(charts|deployments)/' && run .claude/scripts/gate.sh helm
# The chart's CRDs are checked against the module's copy in the tf section.
touched '^terraform/|^charts/allodium-agent/crds/' && run .claude/scripts/gate.sh tf
touched '^images/marimo/' && run .claude/scripts/gate.sh py
touched '\.rego$' && run .claude/scripts/gate.sh rego
touched '\.sh$|^\.github/' && run .claude/scripts/gate.sh lint

(( red )) || exit 0

{
  echo "The fast gate is red on your uncommitted changes:"
  echo
  tail -n 40 <<<"$out"
  echo
  echo "Fix it before you stop. If you are stopping on purpose with work in"
  echo "progress — to ask a question, or because you are blocked — say so, and"
  echo "your next stop goes through."
} >&2
exit 2
