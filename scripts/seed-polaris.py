#!/usr/bin/env python3
"""
Seed Polaris with the platform role structure.

Creates catalog roles (data_reader, data_writer, catalog_admin) and platform
principal roles (account_admin, metastore_admin) then grants catalog roles to
principal roles. Idempotent: existing resources are left unchanged.

Usage:
    POLARIS_CREDENTIAL=<clientId>:<secret> python3 scripts/seed-polaris.py
    POLARIS_URL=http://localhost:8181 POLARIS_CREDENTIAL=... python3 scripts/seed-polaris.py

POLARIS_CREDENTIAL is the catalog's root principal and has no default: every
Polaris this seeds has a generated secret. On a tenant it is in the catalog
credentials Secret (see the seed-polaris target in the Makefile).
"""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

POLARIS_URL = os.environ.get("POLARIS_URL", "http://localhost:8181")
CREDENTIAL   = os.environ.get("POLARIS_CREDENTIAL", "")
CATALOG      = os.environ.get("POLARIS_CATALOG", "lakehouse")
SCOPE        = "PRINCIPAL_ROLE:ALL"

if ":" not in CREDENTIAL:
    sys.exit(
        "seed-polaris.py: POLARIS_CREDENTIAL must be <clientId>:<secret>. For a tenant:\n"
        "  export POLARIS_CREDENTIAL=\"$(kubectl get secret polaris-catalog-credentials \\\n"
        "    -n tenant-<name>-compute -o jsonpath='{.data.root-credential}' | base64 -d)\""
    )

client_id, client_secret = CREDENTIAL.split(":", 1)


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def _token() -> str:
    data = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": SCOPE,
    }).encode()
    req = urllib.request.Request(
        f"{POLARIS_URL}/api/catalog/v1/oauth/tokens",
        data=data,
        method="POST",
    )
    with urllib.request.urlopen(req) as r:
        return json.load(r)["access_token"]


TOKEN = _token()


def _req(method: str, path: str, body: dict | None = None) -> dict | None:
    url = f"{POLARIS_URL}{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {TOKEN}")
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req) as r:
            raw = r.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        if e.code == 409:
            return None  # already exists — idempotent
        raise


def post(path: str, body: dict) -> dict | None:
    return _req("POST", path, body)


def put(path: str, body: dict) -> dict | None:
    return _req("PUT", path, body)


def ok(label: str, result) -> None:
    status = "already exists" if result is None else "created"
    print(f"  {label}: {status}")


# ---------------------------------------------------------------------------
# Principal roles — platform admin tiers
# ---------------------------------------------------------------------------

print(f"\nPrincipal roles:")
ok("account_admin",  post("/api/management/v1/principal-roles", {"principalRole": {"name": "account_admin"}}))
ok("metastore_admin", post("/api/management/v1/principal-roles", {"principalRole": {"name": "metastore_admin"}}))
ok("workspace_admin", post("/api/management/v1/principal-roles", {"principalRole": {"name": "workspace_admin"}}))

# ---------------------------------------------------------------------------
# Catalog roles on the lakehouse catalog
# ---------------------------------------------------------------------------

base = f"/api/management/v1/catalogs/{CATALOG}/catalog-roles"

print(f"\nCatalog roles on '{CATALOG}':")
ok("catalog_admin", post(base, {"catalogRole": {"name": "catalog_admin"}}))
ok("data_writer",   post(base, {"catalogRole": {"name": "data_writer"}}))
ok("data_reader",   post(base, {"catalogRole": {"name": "data_reader"}}))

# ---------------------------------------------------------------------------
# Privileges per catalog role
# ---------------------------------------------------------------------------

def grant(catalog_role: str, privilege: str, grant_type: str = "catalog") -> None:
    path = f"/api/management/v1/catalogs/{CATALOG}/catalog-roles/{catalog_role}/grants"
    body: dict = {"grant": {"type": grant_type, "privilege": privilege}}
    _req("PUT", path, body)


print(f"\nPrivileges:")

# catalog_admin — full catalog control
for priv in ("CATALOG_MANAGE_ACCESS", "CATALOG_MANAGE_CONTENT"):
    grant("catalog_admin", priv, "catalog")
    print(f"  catalog_admin ← {priv}")

# data_writer — DDL + DML (no access management)
for priv in ("NAMESPACE_CREATE", "NAMESPACE_LIST", "NAMESPACE_READ_PROPERTIES",
             "TABLE_CREATE", "TABLE_DROP", "TABLE_LIST",
             "TABLE_READ_DATA", "TABLE_WRITE_DATA", "TABLE_READ_PROPERTIES",
             "VIEW_CREATE", "VIEW_DROP", "VIEW_LIST", "VIEW_READ_PROPERTIES"):
    grant("data_writer", priv, "catalog")
    print(f"  data_writer   ← {priv}")

# data_reader — read-only
for priv in ("NAMESPACE_LIST", "NAMESPACE_READ_PROPERTIES",
             "TABLE_LIST", "TABLE_READ_DATA", "TABLE_READ_PROPERTIES",
             "VIEW_LIST", "VIEW_READ_PROPERTIES"):
    grant("data_reader", priv, "catalog")
    print(f"  data_reader   ← {priv}")

# ---------------------------------------------------------------------------
# Assign catalog roles to principal roles
# ---------------------------------------------------------------------------

def assign(principal_role: str, catalog_role: str) -> None:
    path = f"/api/management/v1/principal-roles/{principal_role}/catalog-roles/{CATALOG}"
    body = {"catalogRole": {"name": catalog_role}}
    _req("PUT", path, body)


print(f"\nGrants (principal role → catalog role):")
assign("account_admin",  "catalog_admin")
print("  account_admin  → catalog_admin")
assign("metastore_admin", "catalog_admin")
print("  metastore_admin → catalog_admin")

print(f"\nDone. Polaris role structure for catalog '{CATALOG}' is ready.")
print("""
Principal roles (assign to Polaris principals / Keycloak users):
  account_admin   — full platform + catalog control
  metastore_admin — catalog structure + grants
  workspace_admin — compute only (no catalog role)

Catalog roles (grant directly to principals or principal roles):
  catalog_admin   — CATALOG_MANAGE_ACCESS + CATALOG_MANAGE_CONTENT
  data_writer     — DDL (create/drop schemas+tables) + DML (read+write)
  data_reader     — read-only (list + select)
""")
