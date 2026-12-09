#!/usr/bin/env bash
# install-hooks.sh — install this checkout's git hooks: pre-commit runs
# `make precommit` (build + lint, including nocomments), pre-push runs
# `make prepush` (the whole fast gate, .claude/scripts/gate.sh).
# Works from a worktree too: hooks go into the git directory git names.
#
# Usage: scripts/install-hooks.sh  OR  make install-hooks

set -euo pipefail

HOOKS_DIR="$(git -C "$(dirname "$0")" rev-parse --path-format=absolute --git-path hooks)"
mkdir -p "$HOOKS_DIR"

install_hook() {
  local name="$1" target="$2"
  cat > "$HOOKS_DIR/$name" <<HOOK_SCRIPT
#!/usr/bin/env bash
set -euo pipefail
make -C "\$(git rev-parse --show-toplevel)" $target
HOOK_SCRIPT
  chmod +x "$HOOKS_DIR/$name"
  echo "  installed: $HOOKS_DIR/$name -> make $target"
}

install_hook pre-commit precommit
install_hook pre-push prepush
