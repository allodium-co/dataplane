#!/usr/bin/env bash
# gate.sh — the agent quality gate for this repo, until the Makefile grows a
# real `make test` (its Go targets still point at the pre-split platform/agent
# and platform/ui paths, and `make arch-test` fails on those paths, not on the
# code). When that lands, this script should collapse into a call to it.
#
# Usage:
#   .claude/scripts/gate.sh            # everything: go, helm, tf
#   .claude/scripts/gate.sh go helm    # just the named sections
#
# Exit 0 only if every section that ran is green. Leaves the working tree
# untouched: Terraform validates a copy of terraform/ in a temp dir, so no
# .terraform/ or .terraform.lock.hcl lands in the repo, and Helm's dependency
# build writes only into the gitignored deployments/common/*/charts/.

set -uo pipefail

REPO_ROOT="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
cd "$REPO_ROOT"

SECTIONS=("$@")
[ ${#SECTIONS[@]} -eq 0 ] && SECTIONS=(go helm tf)

FAILED=()
step() { printf '\n==> %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*" >&2; FAILED+=("$*"); }

# Lint is diffed against main: the tree carries ~20 pre-existing findings
# (gosec, errcheck, gofmt, revive, noctx, unparam) that predate this gate.
# New code must be clean; the backlog is its own cleanup, not every agent's.
LINT_BASE="${LINT_BASE:-main}"

run_go() {
  step "go build"
  go build -o /dev/null ./... || fail "go build"
  step "go vet"
  go vet ./... || fail "go vet"
  step "golangci-lint (new issues vs $LINT_BASE)"
  golangci-lint run --new-from-rev="$LINT_BASE" ./... || fail "golangci-lint"
  step "go test"
  go test -count=1 -timeout 120s ./... || fail "go test"
}

run_helm() {
  local c
  for c in charts/*/; do
    [ -f "$c/Chart.yaml" ] || continue
    step "helm lint $c"
    helm lint "$c" >/dev/null || { helm lint "$c"; fail "helm lint $c"; }
    if [ -d "$c/tests" ]; then
      step "helm unittest $c"
      helm unittest "$c" || fail "helm unittest $c"
    fi
  done

  # The umbrellas are what customers install (published to OCI, consumed by
  # terraform/modules/data-plane). Render each with the public base values —
  # and the local-kind overlay — so a subchart change that breaks the
  # composed install fails here, not at `terraform apply`.
  local u name
  for u in deployments/common/*/; do
    name="$(basename "$u")"
    step "helm template $name"
    helm dependency build "$u" >/dev/null || { fail "helm dependency build $name"; continue; }
    helm template gate "$u" -f "deployments/data-plane/base/$name-values.yaml" >/dev/null \
      || fail "helm template $name (base)"
    helm template gate "$u" -f "deployments/data-plane/base/$name-values.yaml" \
      -f "deployments/data-plane/local/$name-values.yaml" >/dev/null \
      || fail "helm template $name (base+local)"
  done
}

# Root modules that cannot validate yet, with the issue that unblocks them.
# customer-root-module sources the module from the public Terraform Registry
# address (allodium-co/allodium-dataplane/kubernetes), which isn't listed yet,
# so `terraform init` cannot resolve/download it. Remove the entry once
# ALL-159 lists the module on the Registry.
TF_SKIP=(
  "examples/customer-root-module"  # ALL-159
)

run_tf() {
  step "terraform fmt -check"
  terraform fmt -check -recursive terraform || fail "terraform fmt (run: terraform fmt -recursive terraform)"

  local tmp dir rel skip s
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN
  cp -R terraform "$tmp/"
  export TF_PLUGIN_CACHE_DIR="${TF_PLUGIN_CACHE_DIR:-$HOME/.terraform.d/plugin-cache}"
  mkdir -p "$TF_PLUGIN_CACHE_DIR"

  while IFS= read -r dir; do
    rel="${dir#"$tmp"/terraform/}"
    skip=""
    for s in "${TF_SKIP[@]}"; do [ "$rel" = "$s" ] && skip=1; done
    if [ -n "$skip" ]; then
      step "terraform validate $rel — SKIPPED (see TF_SKIP)"
      continue
    fi
    step "terraform validate $rel"
    ( cd "$dir" \
      && terraform init -backend=false -input=false -no-color >/dev/null \
      && terraform validate -no-color ) || fail "terraform validate $rel"
  done < <(find "$tmp/terraform" -name '*.tf' -not -path '*/.terraform/*' -exec dirname {} \; | sort -u)
}

for s in "${SECTIONS[@]}"; do
  case "$s" in
    go)   run_go ;;
    helm) run_helm ;;
    tf)   run_tf ;;
    *)    echo "unknown section: $s (want go, helm, tf)" >&2; exit 2 ;;
  esac
done

echo
if [ ${#FAILED[@]} -gt 0 ]; then
  echo "GATE RED — ${#FAILED[@]} failure(s):"
  printf '  - %s\n' "${FAILED[@]}"
  exit 1
fi
echo "GATE GREEN (${SECTIONS[*]})"
