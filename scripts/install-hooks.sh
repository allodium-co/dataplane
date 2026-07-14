#!/usr/bin/env bash
# install-hooks.sh — install git hooks for this repo.
#
# Installs a pre-commit hook that runs 'make arch-test' (unit mode, no k8s)
# followed by 'make unit-test' (full go test ./... for all modules).
# P0 architecture test failures and any unit test failures block the commit.
#
# Usage: scripts/install-hooks.sh  OR  make install-hooks

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOOKS_DIR="$REPO_ROOT/.git/hooks"

if [ ! -d "$HOOKS_DIR" ]; then
  echo "error: .git/hooks not found — run from inside a git repo" >&2
  exit 1
fi

HOOK="$HOOKS_DIR/pre-commit"

cat > "$HOOK" <<'HOOK_SCRIPT'
#!/usr/bin/env bash
# pre-commit — run P0 architecture tests + full Go unit tests before every commit.
# To bypass in an emergency: git commit --no-verify
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
make -C "$REPO_ROOT" arch-test
make -C "$REPO_ROOT" unit-test
HOOK_SCRIPT

chmod +x "$HOOK"
echo "  installed: .git/hooks/pre-commit → make arch-test && make unit-test"
