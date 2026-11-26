#!/bin/sh
# Entrypoint of the marimo tool image: make the user's volume a Git working
# copy, then run the marimo editor on it. Every argument is passed on to
# marimo, which is how the agent sets --allow-origins to the session's host.
#
# Env:
#   WORK_DIR             the user's volume (default /home/user/work)
#   PORT                 the HTTP port (default 2718)
#   PYTHONPYCACHEPREFIX  where Python and marimo write caches (default
#                        /tmp/marimo-cache)
set -eu

WORK_DIR="${WORK_DIR:-/home/user/work}"

# A volume mount is root-owned (fsGroup only sets its group), so git refuses
# it as "dubious ownership" until it is marked safe. --global writes to
# $HOME/.gitconfig, which the agent points at a writable emptyDir.
git config --global --add safe.directory "$WORK_DIR"

# The first session on a new volume starts an empty repository; later
# sessions find the user's own.
if [ ! -d "$WORK_DIR/.git" ]; then
  git -C "$WORK_DIR" init -q -b main
fi

# Keeps marimo's per-notebook state out of commits. Only seeded when absent:
# a .gitignore the user wrote is theirs.
if [ ! -e "$WORK_DIR/.gitignore" ]; then
  printf '%s\n' '__marimo__/' >"$WORK_DIR/.gitignore"
fi

# marimo writes cell outputs, including query results, to
# __marimo__/session/ beside each notebook. With a pycache prefix it mirrors
# that tree under the prefix instead, outside the working copy, so results
# never land on the volume or in a commit. That needs notebooks opened by
# absolute path, hence the absolute WORK_DIR below.
export PYTHONPYCACHEPREFIX="${PYTHONPYCACHEPREFIX:-/tmp/marimo-cache}"

# No --base-url: the gateway serves each session at the root of its own host.
# No token: the gateway authenticates every request before it reaches here.
exec marimo edit "$WORK_DIR" --headless --no-token --skip-update-check \
  --host 0.0.0.0 --port "${PORT:-2718}" "$@"
