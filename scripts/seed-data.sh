#!/usr/bin/env bash
# scripts/seed-data.sh — populate lakehouse.tpch with TPC-H data as Iceberg tables.
#
# Writes native Iceberg tables to MinIO using pyiceberg, then registers each
# table in Apache Polaris via the Iceberg REST API.  Polaris's Iceberg REST
# endpoint then exposes them to Trino via the 'lakehouse' catalog.
#
# Safe to re-run — existing tables are replaced.
set -euo pipefail

# TRINO_URL must reach a Trino warehouse you created in the workspace: the data
# plane runs no Trino of its own. The seed reads TPC-H rows from that
# warehouse's tpch catalog.
TRINO_URL="${TRINO_URL:-http://localhost:8889}"
POLARIS_URL="${POLARIS_URL:-http://localhost:8181}"
ICEBERG_REST_URL="${ICEBERG_REST_URL:-${POLARIS_URL}/api/catalog}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo ""
echo "==> lakehouse catalog — Iceberg tables (pyiceberg → MinIO → Polaris registration)"

if python3 -c "import pyiceberg, pyarrow" 2>/dev/null; then
  TRINO_URL="$TRINO_URL" POLARIS_URL="$POLARIS_URL" ICEBERG_REST_URL="$ICEBERG_REST_URL" python3 "${SCRIPT_DIR}/seed-data.py" 2>&1 | sed 's/^/  /'
else
  echo "  SKIP: pyiceberg / pyarrow not installed."
  echo "  Install with: pip3 install pyiceberg[s3] pyarrow"
fi

echo ""
echo "Done! lakehouse.tpch.* Iceberg tables registered in Polaris."

