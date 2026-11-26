#!/bin/sh
# SPIKE: a Git working copy holding the notebook, then marimo with its own login off.
set -eu
REPO=${REPO:-/home/user/work}
NB=${NB:-spike.py}
# An emptyDir mount is root-owned (fsGroup only sets the group), so git
# refuses it as "dubious ownership" until it is marked safe.
git config --global --add safe.directory "$REPO"
git config --global user.name "${GIT_USER_NAME:-spike user}"
git config --global user.email "${GIT_USER_EMAIL:-spike@example.invalid}"
if [ ! -d "$REPO/.git" ]; then
  mkdir -p "$REPO" && git -C "$REPO" init -q -b main
fi
cd "$REPO"
# marimo writes cell outputs (query results) to __marimo__/session/<nb>.json
# beside the notebook; with a pycache prefix and an absolute notebook path it
# mirrors that tree under the prefix instead, outside the working copy.
export PYTHONPYCACHEPREFIX=${PYTHONPYCACHEPREFIX:-/tmp/marimo-cache}
exec marimo edit "$REPO/$NB" --headless --no-token --skip-update-check \
  --host 0.0.0.0 --port 2718 --base-url "${BASE_URL:-/tools/marimo-spike}" "$@"
