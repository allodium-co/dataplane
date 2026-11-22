#!/usr/bin/env python3
"""
Seed lakehouse.tpch with TPC-H sample data as native Iceberg tables.

Writes Iceberg tables to the object store using pyiceberg's RestCatalog
pointed at Apache Polaris. Polaris stores the table metadata and exposes it to
Trino via the 'lakehouse' Iceberg REST catalog.

The object store comes from the environment: S3_ENDPOINT, S3_REGION,
S3_BUCKET, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY (S3_FORCE_PATH_STYLE
optional, default true). S3_ENDPOINT must be reachable from where this runs.

Usage:
    set -a; . ~/.config/allodium/s3/<tenant>.env; set +a
    python3 scripts/seed-data.py
"""
import http.client
import json
import os
import sys
import urllib.request
import pyarrow as pa
from pyiceberg.catalog.rest import RestCatalog
from pyiceberg.io import load_file_io
from pyiceberg.schema import Schema
from pyiceberg.types import (
    NestedField, LongType, StringType, DoubleType, DateType, IntegerType,
)

POLARIS_URL = os.environ.get("POLARIS_URL", "http://localhost:8181")
ICEBERG_REST_URL = os.environ.get("ICEBERG_REST_URL", f"{POLARIS_URL}/api/catalog")
# TRINO_URL must reach a Trino warehouse you created in the workspace: the data
# plane runs no Trino of its own. TPC-H rows are read from its tpch catalog.
TRINO_URL = os.environ.get("TRINO_URL", "http://localhost:8889")


def require_env(name):
    value = os.environ.get(name, "")
    if not value:
        sys.exit(
            f"seed-data.py: {name} is not set. Load the object store settings first:\n"
            "  set -a; . ~/.config/allodium/s3/<tenant>.env; set +a"
        )
    return value


S3_ENDPOINT = require_env("S3_ENDPOINT")
S3_REGION = require_env("S3_REGION")
S3_BUCKET = require_env("S3_BUCKET")
S3_ACCESS_KEY_ID = require_env("S3_ACCESS_KEY_ID")
S3_SECRET_ACCESS_KEY = require_env("S3_SECRET_ACCESS_KEY")
S3_PATH_STYLE = os.environ.get("S3_FORCE_PATH_STYLE", "true").lower()
# The catalog's root principal as "<clientId>:<secret>". No default: every
# Polaris this seeds has a generated secret. On a tenant it is in the
# catalog credentials Secret (see the seed-data target in the Makefile).
POLARIS_CREDENTIAL = os.environ.get("POLARIS_CREDENTIAL", "")
if ":" not in POLARIS_CREDENTIAL:
    sys.exit(
        "seed-data.py: POLARIS_CREDENTIAL must be <clientId>:<secret>. For a tenant:\n"
        "  export POLARIS_CREDENTIAL=\"$(kubectl get secret polaris-catalog-credentials \\\n"
        "    -n tenant-<name>-compute -o jsonpath='{.data.root-credential}' | base64 -d)\""
    )
POLARIS_SCOPE = os.environ.get("POLARIS_SCOPE", "PRINCIPAL_ROLE:ALL")
CATALOG_NAME = os.environ.get("CATALOG_NAME", "lakehouse")

# ---------------------------------------------------------------------------
# TPC-H data generation (small scale using direct Python, no Trino needed)
# ---------------------------------------------------------------------------

def gen_nation():
    rows = [
        (0, "ALGERIA", 0, "haggle. carefully final deposits detect slyly agai"),
        (1, "ARGENTINA", 1, "al foxes promise slyly according to the regular accounts. bold requests alon"),
        (2, "BRAZIL", 1, "y alongside of the pending deposits. carefully special packages are about the ironic forges. slyly special "),
        (3, "CANADA", 1, "eas hang ironic, silent packages. slyly regular packages are furiously over the tithes. fluffily bold"),
        (4, "EGYPT", 4, "y above the carefully unusual theodolites. final dugouts are quickly across the furiously regular d"),
        (5, "ETHIOPIA", 0, "ven packages wake quickly. regu"),
        (6, "FRANCE", 3, "refully final requests. regular, ironi"),
        (7, "GERMANY", 3, "l platelets. regular accounts x-ray: unusual, regular acco"),
        (8, "INDIA", 2, "ss excuses cajole slyly across the packages. deposits print aroun"),
        (9, "INDONESIA", 2, " slyly express asymptotes. regular deposits haggle slyly. carefully ironic hockey players sleep blithely. carefull"),
        (10, "IRAN", 4, "efully alongside of the slyly final dependencies. "),
        (11, "IRAQ", 4, "nic deposits boost atop the quickly final requests? quickly regula"),
        (12, "JAPAN", 2, "ously. final, express gifts cajole a"),
        (13, "JORDAN", 4, "ic deposits are blithely about the carefully regular pa"),
        (14, "KENYA", 0, " pending excuses haggle furiously deposits. pending, express pinto beans wake fluffily past t"),
        (15, "MOROCCO", 0, "rns. blithely bold courts among the closely regular packages use furiously bold platelets?"),
        (16, "MOZAMBIQUE", 0, "s. ironic, unusual asymptotes wake blithely r"),
        (17, "PERU", 1, "platelets. blithely pending dependencies use fluffily across the even pinto beans. carefully silent accoun"),
        (18, "CHINA", 2, "c dependencies. furiously express notornis sleep slyly regular accounts. ideas sleep. depos"),
        (19, "ROMANIA", 3, "ular asymptotes are about the furious multipliers. express dependencies nag above the ironically ironic account"),
        (20, "SAUDI ARABIA", 4, "ts. silent requests haggle. closely express packages sleep across the blithely"),
        (21, "VIETNAM", 2, "hely enticingly express accounts. even, final "),
        (22, "RUSSIA", 3, " requests against the platelets use never according to the quickly regular pint"),
        (23, "UNITED KINGDOM", 3, "eans boost carefully special requests. accounts are. carefull"),
        (24, "UNITED STATES", 1, "y final packages. slow foxes cajole quickly. quickly silent platelets breach ironic accounts. unusual pinto be"),
    ]
    return pa.table({
        "nationkey": pa.array([r[0] for r in rows], type=pa.int64()),
        "name": pa.array([r[1] for r in rows], type=pa.string()),
        "regionkey": pa.array([r[2] for r in rows], type=pa.int64()),
        "comment": pa.array([r[3] for r in rows], type=pa.string()),
    })


def gen_region():
    rows = [
        (0, "AFRICA", "lar deposits. blithely final packages cajole. regular waters are final requests. regular accounts are according to "),
        (1, "AMERICA", "hs use ironic, even requests. s"),
        (2, "ASIA", "ges. thinly even pinto beans ca"),
        (3, "EUROPE", "ly final courts cajole furiously final excuse"),
        (4, "MIDDLE EAST", "uickly special accounts cajole carefully blithely close requests. carefully final asymptotes haggle furiousl"),
    ]
    return pa.table({
        "regionkey": pa.array([r[0] for r in rows], type=pa.int64()),
        "name": pa.array([r[1] for r in rows], type=pa.string()),
        "comment": pa.array([r[2] for r in rows], type=pa.string()),
    })


def trino_query(sql, trino_url="http://localhost:8889"):
    """Execute a SQL query via Trino HTTP API and return rows."""
    import time
    req = urllib.request.Request(
        f"{trino_url}/v1/statement",
        data=sql.encode(),
        headers={"X-Trino-User": "admin", "Content-Type": "text/plain"},
        method="POST",
    )
    # Retry the initial submission — Trino may still be warming up after a restart.
    for attempt in range(5):
        try:
            resp = json.loads(urllib.request.urlopen(req, timeout=30).read())
            break
        except (ConnectionResetError, http.client.RemoteDisconnected,
                urllib.error.URLError) as e:
            if attempt == 4:
                raise
            wait = 10 * (attempt + 1)
            print(f"    Trino not ready ({e.__class__.__name__}), retrying in {wait}s...", flush=True)
            time.sleep(wait)
            req = urllib.request.Request(  # rebuild — request object is consumed
                f"{trino_url}/v1/statement",
                data=sql.encode(),
                headers={"X-Trino-User": "admin", "Content-Type": "text/plain"},
                method="POST",
            )
    columns = [c["name"] for c in resp.get("columns", [])]
    rows = list(resp.get("data", []))
    next_uri = resp.get("nextUri")
    while next_uri:
        time.sleep(0.3)
        req2 = urllib.request.Request(next_uri, headers={"X-Trino-User": "admin"})
        resp = json.loads(urllib.request.urlopen(req2).read())
        rows.extend(resp.get("data", []))
        columns = columns or [c["name"] for c in resp.get("columns", [])]
        state = resp.get("stats", {}).get("state")
        if state == "FAILED":
            raise RuntimeError(f"Trino query failed: {resp.get('error', {}).get('message')}")
        next_uri = resp.get("nextUri")
    return columns, rows


def trino_to_arrow(table_name, columns_def, limit=10000):
    """Fetch a table from Trino's built-in tpch.sf1 and return as PyArrow table."""
    col_list = ", ".join(columns_def.keys())
    sql = f"SELECT {col_list} FROM tpch.sf1.{table_name} LIMIT {limit}"
    print(f"    Fetching {limit} rows from tpch.sf1.{table_name}...", flush=True)
    cols, rows = trino_query(sql, TRINO_URL)
    arrays = {}
    for i, (name, dtype) in enumerate(columns_def.items()):
        raw = [r[i] for r in rows]
        if pa.types.is_date(dtype):
            import datetime
            raw = [datetime.date.fromisoformat(v) if isinstance(v, str) else v for v in raw]
        arrays[name] = pa.array(raw, type=dtype)
    return pa.table(arrays)


# ---------------------------------------------------------------------------
# Polaris / Iceberg REST catalog
# ---------------------------------------------------------------------------

def make_iceberg_catalog():
    catalog = RestCatalog(
        CATALOG_NAME,
        **{
            "uri": ICEBERG_REST_URL,
            "credential": POLARIS_CREDENTIAL,
            "scope": POLARIS_SCOPE,
            "warehouse": CATALOG_NAME,
            "s3.endpoint": S3_ENDPOINT,
            "s3.access-key-id": S3_ACCESS_KEY_ID,
            "s3.secret-access-key": S3_SECRET_ACCESS_KEY,
            "s3.path-style-access": S3_PATH_STYLE,
            "s3.region": S3_REGION,
            # pyiceberg asks for vended credentials by default, and Polaris
            # refuses to create a table when the catalog has no STS
            # (stsUnavailable). This script writes with the static keys
            # above, so it asks for no delegation at all.
            "header.X-Iceberg-Access-Delegation": "",
        }
    )
    # Polaris's /v1/config response may return its in-cluster endpoint in the
    # overrides section, which pyiceberg applies on top of the client-supplied
    # properties. Force the endpoint this script can reach.
    catalog.properties["s3.endpoint"] = S3_ENDPOINT
    catalog.properties["s3.path-style-access"] = S3_PATH_STYLE
    return catalog


# ---------------------------------------------------------------------------
# Iceberg schemas (one per table)
# ---------------------------------------------------------------------------

ICEBERG_SCHEMAS = {
    "nation": Schema(
        NestedField(1, "nationkey", LongType(), required=False),
        NestedField(2, "name", StringType(), required=False),
        NestedField(3, "regionkey", LongType(), required=False),
        NestedField(4, "comment", StringType(), required=False),
    ),
    "region": Schema(
        NestedField(1, "regionkey", LongType(), required=False),
        NestedField(2, "name", StringType(), required=False),
        NestedField(3, "comment", StringType(), required=False),
    ),
    "customer": Schema(
        NestedField(1, "custkey", LongType(), required=False),
        NestedField(2, "name", StringType(), required=False),
        NestedField(3, "address", StringType(), required=False),
        NestedField(4, "nationkey", LongType(), required=False),
        NestedField(5, "phone", StringType(), required=False),
        NestedField(6, "acctbal", DoubleType(), required=False),
        NestedField(7, "mktsegment", StringType(), required=False),
        NestedField(8, "comment", StringType(), required=False),
    ),
    "orders": Schema(
        NestedField(1, "orderkey", LongType(), required=False),
        NestedField(2, "custkey", LongType(), required=False),
        NestedField(3, "orderstatus", StringType(), required=False),
        NestedField(4, "totalprice", DoubleType(), required=False),
        NestedField(5, "orderdate", DateType(), required=False),
        NestedField(6, "orderpriority", StringType(), required=False),
        NestedField(7, "clerk", StringType(), required=False),
        NestedField(8, "shippriority", IntegerType(), required=False),
        NestedField(9, "comment", StringType(), required=False),
    ),
    "lineitem": Schema(
        NestedField(1, "orderkey", LongType(), required=False),
        NestedField(2, "partkey", LongType(), required=False),
        NestedField(3, "suppkey", LongType(), required=False),
        NestedField(4, "linenumber", IntegerType(), required=False),
        NestedField(5, "quantity", DoubleType(), required=False),
        NestedField(6, "extendedprice", DoubleType(), required=False),
        NestedField(7, "discount", DoubleType(), required=False),
        NestedField(8, "tax", DoubleType(), required=False),
        NestedField(9, "returnflag", StringType(), required=False),
        NestedField(10, "linestatus", StringType(), required=False),
        NestedField(11, "shipdate", DateType(), required=False),
        NestedField(12, "commitdate", DateType(), required=False),
        NestedField(13, "receiptdate", DateType(), required=False),
        NestedField(14, "shipinstruct", StringType(), required=False),
        NestedField(15, "shipmode", StringType(), required=False),
        NestedField(16, "comment", StringType(), required=False),
    ),
    "part": Schema(
        NestedField(1, "partkey", LongType(), required=False),
        NestedField(2, "name", StringType(), required=False),
        NestedField(3, "mfgr", StringType(), required=False),
        NestedField(4, "brand", StringType(), required=False),
        NestedField(5, "type", StringType(), required=False),
        NestedField(6, "size", IntegerType(), required=False),
        NestedField(7, "container", StringType(), required=False),
        NestedField(8, "retailprice", DoubleType(), required=False),
        NestedField(9, "comment", StringType(), required=False),
    ),
}

# Arrow column definitions for tables fetched from Trino tpch.sf1.
# tpch.sf1 row counts: customer ~150k, orders ~1.5M, lineitem ~6M, part ~200k
# Override default 10k limit per table where a larger dataset is useful.
TABLE_ROW_LIMITS = {
    "lineitem": 500_000,  # >1M rows to exercise large table handling
}

TRINO_ARROW_COLUMNS = {
    "customer": {
        "custkey": pa.int64(), "name": pa.string(), "address": pa.string(),
        "nationkey": pa.int64(), "phone": pa.string(), "acctbal": pa.float64(),
        "mktsegment": pa.string(), "comment": pa.string(),
    },
    "orders": {
        "orderkey": pa.int64(), "custkey": pa.int64(), "orderstatus": pa.string(),
        "totalprice": pa.float64(), "orderdate": pa.date32(),
        "orderpriority": pa.string(), "clerk": pa.string(),
        "shippriority": pa.int32(), "comment": pa.string(),
    },
    "lineitem": {
        "orderkey": pa.int64(), "partkey": pa.int64(), "suppkey": pa.int64(),
        "linenumber": pa.int32(), "quantity": pa.float64(), "extendedprice": pa.float64(),
        "discount": pa.float64(), "tax": pa.float64(), "returnflag": pa.string(),
        "linestatus": pa.string(), "shipdate": pa.date32(), "commitdate": pa.date32(),
        "receiptdate": pa.date32(), "shipinstruct": pa.string(), "shipmode": pa.string(),
        "comment": pa.string(),
    },
    "part": {
        "partkey": pa.int64(), "name": pa.string(), "mfgr": pa.string(),
        "brand": pa.string(), "type": pa.string(), "size": pa.int32(),
        "container": pa.string(), "retailprice": pa.float64(), "comment": pa.string(),
    },
}


# ---------------------------------------------------------------------------
# Seed a single table: write Iceberg to the object store via Polaris REST catalog
# ---------------------------------------------------------------------------

def seed_table(catalog, name, arrow_data):
    print(f"\n[{name}]")
    schema = ICEBERG_SCHEMAS[name]

    # Drop existing table so we always write fresh.
    try:
        catalog.drop_table(f"tpch.{name}")
        print(f"  Dropped existing Iceberg table entry.")
    except Exception:
        pass  # table didn't exist yet

    print(f"  Writing {len(arrow_data)} rows as Iceberg to {S3_ENDPOINT} via Polaris...", flush=True)
    table = catalog.create_table(f"tpch.{name}", schema=schema)
    # Polaris embeds its in-cluster endpoint AND vended STS credentials
    # (including a session token the store may reject) in the table-metadata
    # properties that seed the FileIO. Build a clean FileIO from the static
    # credentials so neither leaks in from the catalog response.
    table.io = load_file_io({
        "s3.endpoint": S3_ENDPOINT,
        "s3.path-style-access": S3_PATH_STYLE,
        "s3.access-key-id": S3_ACCESS_KEY_ID,
        "s3.secret-access-key": S3_SECRET_ACCESS_KEY,
        "s3.region": S3_REGION,
    })
    table.append(arrow_data)
    print(f"  Done. location={table.location()}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print(f"==> Connecting to Polaris at {ICEBERG_REST_URL} (catalog={CATALOG_NAME})")
    catalog = make_iceberg_catalog()

    print("==> Ensuring tpch namespace exists")
    try:
        catalog.create_namespace("tpch")
        print("  Created tpch namespace.")
    except Exception:
        print("  tpch namespace already exists.")

    print(f"\n==> Writing Iceberg tables to {S3_ENDPOINT} (bucket {S3_BUCKET}) via Polaris")

    seed_table(catalog, "nation", gen_nation())
    seed_table(catalog, "region", gen_region())

    for name, arrow_cols in TRINO_ARROW_COLUMNS.items():
        seed_table(catalog, name, trino_to_arrow(name, arrow_cols, limit=TABLE_ROW_LIMITS.get(name, 10_000)))

    print(f"\n==> Done! {CATALOG_NAME}.tpch seeded as native Iceberg tables.")
    print("    Tables are queryable via Trino's 'lakehouse' catalog.")


if __name__ == "__main__":
    main()
