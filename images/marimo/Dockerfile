# marimo tool image — the notebook editor the agent starts for one user's tool
# session: marimo, the Trino client its SQL cells query warehouses through,
# polars for their results, git for the user's working copy, and the kernel
# identity package under python/.
#
# The agent runs it as uid 1000 with a read-only root filesystem: HOME and
# /tmp are emptyDirs and the user's volume mounts at WORK_DIR. start.sh is the
# entrypoint, so the args the agent passes (--allow-origins) reach marimo.
#
# The same image also runs as the pod's identity sidecar, with the command
# `python -m allodium_kernel.identity` under a different uid (1001) and a
# memory-backed state directory only that container mounts. It holds the
# pod's DPoP key and the owner's tokens and signs each request the kernel
# makes, so the key and the refresh token never enter the tool container;
# notebook code reaches it through `import allodium`. Both containers import
# the package from /opt/allodium/python.
#
# The editor wears the Allodium workspace's palette and fonts: theme/ holds
# the marimo user config start.sh seeds and the CSS it names, generated from
# the workspace's design tokens by theme/regenerate.py.
#
# Build & load into kind, with the other data-plane images, at the checkout's
# commit tag:
#   make build-dataplane-images

FROM python:3.12-slim

RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# --no-compile: start.sh sets PYTHONPYCACHEPREFIX, so Python reads and writes
# bytecode only under that prefix and would never use .pyc files compiled
# into site-packages here.
COPY requirements.txt /opt/allodium/requirements.txt
RUN pip install --no-cache-dir --no-compile -r /opt/allodium/requirements.txt

COPY --chmod=0755 start.sh /opt/allodium/start.sh

# The kernel identity package: `allodium` for notebook code and
# `allodium_kernel` for the sidecar. On PYTHONPATH rather than pip-installed,
# so it needs no packaging metadata and is the same tree the tests import.
COPY python/ /opt/allodium/python/
ENV PYTHONPATH=/opt/allodium/python

# The marimo theme: the config start.sh copies to marimo's user config path,
# and the CSS that config names by this absolute path. Read-only here; marimo
# saves settings to the copy under HOME.
COPY --chmod=0644 theme/marimo.toml theme/allodium.css /opt/allodium/marimo/

# The uid the agent's pod securityContext runs as; USER by number, so a
# runAsNonRoot check can verify it without resolving a name.
RUN useradd --uid 1000 --create-home --home-dir /home/user user
USER 1000
WORKDIR /home/user

EXPOSE 2718
ENTRYPOINT ["/opt/allodium/start.sh"]
