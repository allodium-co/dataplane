#!/usr/bin/env bash
# scripts/seed-data.sh — populate lakehouse.tpch with TPC-H data as Iceberg tables.
#
# Writes native Iceberg tables to the object store using pyiceberg, then
# registers each table in Apache Polaris via the Iceberg REST API. Polaris's
# Iceberg REST endpoint then exposes them to Trino via the 'lakehouse' catalog.
#
# The object store comes from the environment: S3_ENDPOINT, S3_REGION,
# S3_BUCKET, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY (S3_FORCE_PATH_STYLE
# optional, default true). Load a tenant's settings first:
#   set -a; . ~/.config/allodium/s3/<tenant>.env; set +a
#   scripts/seed-data.sh
#
# Safe to re-run — existing tables are replaced.
set -euo pipefail

for var in S3_ENDPOINT S3_REGION S3_BUCKET S3_ACCESS_KEY_ID S3_SECRET_ACCESS_KEY; do
  if [ -z "${!var:-}" ]; then
    echo "seed-data.sh: $var is not set. Load the object store settings first:" >&2
    echo "  set -a; . ~/.config/allodium/s3/<tenant>.env; set +a" >&2
    exit 1
  fi
done

# TRINO_URL must reach a Trino warehouse you created in the workspace: the data
# plane runs no Trino of its own. The seed reads TPC-H rows from that
# warehouse's tpch catalog.
TRINO_URL="${TRINO_URL:-http://localhost:8889}"
POLARIS_URL="${POLARIS_URL:-http://localhost:8181}"
ICEBERG_REST_URL="${ICEBERG_REST_URL:-${POLARIS_URL}/api/catalog}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo ""
echo "==> lakehouse catalog — Iceberg tables (pyiceberg → ${S3_ENDPOINT} → Polaris registration)"

if python3 -c "import pyiceberg, pyarrow" 2>/dev/null; then
  TRINO_URL="$TRINO_URL" POLARIS_URL="$POLARIS_URL" ICEBERG_REST_URL="$ICEBERG_REST_URL" python3 "${SCRIPT_DIR}/seed-data.py" 2>&1 | sed 's/^/  /'
else
  echo "  SKIP: pyiceberg / pyarrow not installed."
  echo "  Install with: pip3 install pyiceberg[s3] pyarrow"
fi

echo ""
echo "Done! lakehouse.tpch.* Iceberg tables registered in Polaris."

