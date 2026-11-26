# SPIKE: marimo with Trino SQL support and git, for one user's pod.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# marimo[sql] pulls duckdb/polars/sqlglot for SQL cells; trino[sqlalchemy] is
# the engine; cryptography+pyjwt sign the kernel's DPoP proofs.
RUN pip install --no-cache-dir "marimo[sql]" "trino[sqlalchemy]" sqlalchemy pandas pyjwt cryptography requests
COPY allodium_dpop.py /opt/allodium/allodium_dpop.py
COPY start.sh /opt/allodium/start.sh
ENV PYTHONPATH=/opt/allodium
RUN useradd -m -u 1000 user
USER 1000
WORKDIR /home/user
EXPOSE 2718
CMD ["/opt/allodium/start.sh"]
