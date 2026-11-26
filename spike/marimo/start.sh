#!/bin/sh
# SPIKE: a Git working copy holding the notebook, then marimo with its own login off.
set -eu
REPO=${REPO:-/home/user/work}
NB=${NB:-spike.py}
if [ ! -d "$REPO/.git" ]; then
  mkdir -p "$REPO" && cd "$REPO"
  git init -q -b main
  git config user.name "${GIT_USER_NAME:-spike user}"
  git config user.email "${GIT_USER_EMAIL:-spike@example.invalid}"
fi
cd "$REPO"
exec marimo edit "$NB" --headless --no-token --skip-update-check \
  --host 0.0.0.0 --port 2718 --base-url "${BASE_URL:-/tools/marimo-spike}" "$@"
