#!/usr/bin/env bash
# install-hooks.sh — install the repo's git hooks: pre-commit runs
# `make precommit` (build + lint, including nocomments), pre-push runs
# `make prepush` (the whole fast gate, .claude/scripts/gate.sh). Hooks live
# in the common git directory, so they apply to the main checkout and every
# worktree of it. An existing pre-commit or pre-push hook is replaced. The
# hooks clear the GIT_* variables git sets for them, or every git command the
# gate and its tests run, in any directory, would act on this repo.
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
root="\$(git rev-parse --show-toplevel)"
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
make -C "\$root" $target
HOOK_SCRIPT
  chmod +x "$HOOKS_DIR/$name"
  echo "  installed: $HOOKS_DIR/$name -> make $target"
}

install_hook pre-commit precommit
install_hook pre-push prepush
