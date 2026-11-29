#!/bin/sh
# Entrypoint of the marimo tool image: make the user's volume a Git working
# copy, then run the marimo editor on it. Every argument is passed on to
# marimo, which is how the agent sets --allow-origins to the session's host.
#
# Env:
#   WORK_DIR                the user's volume (default /home/user/work)
#   PORT                    the HTTP port (default 2718)
#   PYTHONPYCACHEPREFIX     where Python and marimo write caches (default
#                           /tmp/marimo-cache)
#   ALLODIUM_MARIMO_CONFIG  the marimo user config to start from (default
#                           /opt/allodium/marimo/marimo.toml)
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

# The image's marimo config sets the workspace theme. It goes in marimo's
# user config, since marimo drops custom CSS a notebook names for itself, and
# that file must be writable: marimo saves the settings a user changes in its
# UI there.
# HOME is an emptyDir, so the image cannot bake the file in; it is copied in
# on start instead, and only when absent, because the emptyDir outlives a
# container restart and may hold the user's saved settings. The path is
# marimo's XDG one, which it treats as the user's own config.
MARIMO_CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}/marimo/marimo.toml"
if [ ! -e "$MARIMO_CONFIG" ]; then
  mkdir -p "$(dirname "$MARIMO_CONFIG")"
  cp "${ALLODIUM_MARIMO_CONFIG:-/opt/allodium/marimo/marimo.toml}" "$MARIMO_CONFIG"
fi

# No --base-url: the gateway serves each session at the root of its own host.
# No token: the gateway authenticates every request before it reaches here.
exec marimo edit "$WORK_DIR" --headless --no-token --skip-update-check \
  --host 0.0.0.0 --port "${PORT:-2718}" "$@"
