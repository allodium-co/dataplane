# marimo tool image — the notebook editor the agent starts for one user's tool
# session: marimo, the Trino client its SQL cells query warehouses through,
# polars for their results, and git for the user's working copy.
#
# The agent runs it as uid 1000 with a read-only root filesystem: HOME and
# /tmp are emptyDirs and the user's volume mounts at WORK_DIR. start.sh is the
# entrypoint, so the args the agent passes (--allow-origins) reach marimo.
#
# Build & load into kind, with the other data-plane images, at the checkout's
# commit tag:
#   make build-dataplane-images

FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# --no-compile: start.sh sets PYTHONPYCACHEPREFIX, so Python reads and writes
# bytecode only under that prefix and would never use .pyc files compiled
# into site-packages here.
COPY requirements.txt /opt/allodium/requirements.txt
RUN pip install --no-cache-dir --no-compile -r /opt/allodium/requirements.txt

COPY --chmod=0755 start.sh /opt/allodium/start.sh

# The uid the agent's pod securityContext runs as; USER by number, so a
# runAsNonRoot check can verify it without resolving a name.
RUN useradd --uid 1000 --create-home --home-dir /home/user user
USER 1000
WORKDIR /home/user

EXPOSE 2718
ENTRYPOINT ["/opt/allodium/start.sh"]
