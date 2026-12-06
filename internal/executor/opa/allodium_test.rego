package allodium.trino_test

import data.allodium.trino

# --- Access decisions: Trino's `default` system access control. ---

op(operation) := {
	"context": {"identity": {"user": "alice", "groups": []}},
	"action": {"operation": operation},
}

ordinary_operations := [
	"ExecuteQuery",
	"AccessCatalog",
	"SelectFromColumns",
	"CreateTable",
	"InsertIntoTable",
	"DeleteFromTable",
	"DropTable",
	"CreateSchema",
	"ShowSchemas",
	"ShowTables",
	"ShowColumns",
	"SetSystemSessionProperty",
	"SetCatalogSessionProperty",
	"KillQueryOwnedBy",
	"ViewQueryOwnedBy",
	"ReadSystemInformation",
	"ExecuteFunction",
	"CreateViewWithSelectFromColumns",
]

test_ordinary_operations_allowed if {
	every operation in ordinary_operations {
		trino.allow with input as op(operation)
		count(trino.deny) == 0 with input as op(operation)
	}
}

test_impersonation_denied if {
	not trino.allow with input as op("ImpersonateUser")
	trino.deny == {"impersonation is not allowed"} with input as op("ImpersonateUser")
}

test_impersonating_another_user_denied if {
	impersonate := object.union(op("ImpersonateUser"), {"action": {"resource": {"user": {"user": "bob"}}}})
	trino.allow == false with input as impersonate
}

test_impersonating_oneself_denied if {
	impersonate := object.union(op("ImpersonateUser"), {"action": {"resource": {"user": {"user": "alice"}}}})
	trino.allow == false with input as impersonate
}

test_write_system_information_denied if {
	trino.allow == false with input as op("WriteSystemInformation")
	trino.deny == {"writing system information is not allowed"} with input as op("WriteSystemInformation")
}

# allow is always a boolean, even for an input Trino would never send.
test_allow_defined_for_empty_input if {
	trino.allow == true with input as {}
}

# The decision does not depend on the token in any way.
test_allow_ignores_token if {
	every t in [valid_token, sign(key_c, good_claims), "not-a-jwt"] {
		trino.allow with input as token_input(t) with data.identity as static_identity
	}
	not trino.allow with input as object.union(token_input(valid_token), {"action": {"operation": "ImpersonateUser"}})
		with data.identity as static_identity
}

# --- Batched filtering. ---

filter(operation, resources) := {
	"context": {"identity": {"user": "alice", "groups": []}},
	"action": {"operation": operation, "filterResources": resources},
}

test_batch_filter_catalogs_returns_all if {
	trino.batch == {0, 1, 2} with input as filter("FilterCatalogs", [
		{"catalog": {"name": "lake"}},
		{"catalog": {"name": "system"}},
		{"catalog": {"name": "other"}},
	])
}

test_batch_filter_schemas_returns_all if {
	trino.batch == {0, 1} with input as filter("FilterSchemas", [
		{"schema": {"catalogName": "lake", "schemaName": "sales"}},
		{"schema": {"catalogName": "lake", "schemaName": "hr"}},
	])
}

test_batch_filter_tables_returns_all if {
	trino.batch == {0, 1, 2} with input as filter("FilterTables", [
		{"table": {"catalogName": "lake", "schemaName": "sales", "tableName": "orders"}},
		{"table": {"catalogName": "lake", "schemaName": "sales", "tableName": "customers"}},
		{"table": {"catalogName": "lake", "schemaName": "hr", "tableName": "people"}},
	])
}

test_batch_filter_functions_returns_all if {
	trino.batch == {0, 1} with input as filter("FilterFunctions", [
		{"function": {"catalogName": "system", "schemaName": "builtin", "functionName": "abs"}},
		{"function": {"catalogName": "lake", "schemaName": "sales", "functionName": "margin"}},
	])
}

test_batch_empty_list if {
	trino.batch == set() with input as filter("FilterTables", [])
}

columns_table := {"table": {
	"catalogName": "lake",
	"schemaName": "sales",
	"tableName": "orders",
	"columns": ["id", "customer", "amount", "placed_at"],
}}

# One item, four columns: the indices are positions in `columns`, so
# `SELECT *` keeps every column, not just the first.
test_batch_filter_columns_returns_every_column if {
	trino.batch == {0, 1, 2, 3} with input as filter("FilterColumns", [columns_table])
}

# Each column is checked as the table with `columns` holding just that
# column: the shape of Trino's single SelectFromColumns check, so one
# column-level `deny` rule covers both.
test_column_resource_shape if {
	trino.column_resource(columns_table, "amount") == {"table": {
		"catalogName": "lake",
		"schemaName": "sales",
		"tableName": "orders",
		"columns": ["amount"],
	}}
}

# A deny rule filters the items it refuses, and nothing else: the batch
# rules check each item, and each column, on its own. A `with` on `deny`
# would fix its value before the batch runs, so it cannot read each item;
# `allow` reads `deny` only through count, so a count that refuses one
# resource stands in for such a rule.
test_batch_filters_what_deny_refuses if {
	trino.batch == {0, 2} with input as filter("FilterTables", [
		{"table": {"tableName": "orders"}},
		{"table": {"tableName": "secret"}},
		{"table": {"tableName": "customers"}},
	])
		with count as refuse_secret_table

	trino.batch == {0, 1, 3} with input as filter("FilterColumns", [columns_table])
		with count as refuse_amount_column
}

refuse_secret_table(_) := 1 if input.action.resource.table.tableName == "secret"

else := 0

refuse_amount_column(_) := 1 if input.action.resource.table.columns == ["amount"]

else := 0

test_batch_denied_operation_returns_none if {
	trino.batch == set() with input as filter("ImpersonateUser", [{"user": {"user": "bob"}}])
}

# --- Row filters and column masks: none yet, but defined. ---

test_row_filters_empty_and_defined if {
	trino.rowFilters == set() with input as op("GetRowFilters")
}

test_batch_column_masks_empty_and_defined if {
	trino.batchColumnMasks == set() with input as filter("GetColumnMask", [columns_table])
}

# What the placeholder holds is what Trino receives, unchanged.
test_row_filters_and_masks_return_their_rules if {
	row_filter := {"expression": "region = 'eu'"}
	trino.rowFilters == {row_filter} with trino.no_rules as {row_filter}
	mask := {"index": 1, "viewExpression": {"expression": "NULL"}}
	trino.batchColumnMasks == {mask} with trino.no_rules as {mask}
}

# --- Token verification and the groups claim. ---

issuer := "https://kc.example/realms/acme"

key_a := {
	"kty": "EC", "crv": "P-256", "kid": "key-a",
	"x": "p_G71b5Lt9BxgIPv2UjOgBhqoPVtZfU8eTm_iJlhdmk",
	"y": "WA4qF7bFimDExrA3DfHQC7k9df0Yu_GNDWanQ8S_HOw",
	"d": "Q3ilxXO0NeNjnxaEYSdKK4PVvELbyjB-2vBEo-FLQGQ",
}

key_a_pem := "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEp/G71b5Lt9BxgIPv2UjOgBhqoPVt\nZfU8eTm/iJlhdmlYDioXtsWKYMTGsDcN8dALuT11/Ri78Y0NZqdDxL8c7A==\n-----END PUBLIC KEY-----\n"

key_b := {
	"kty": "EC", "crv": "P-256", "kid": "key-b",
	"x": "xKo4tYAjORrJuFSg_q_UK_2vuVRB8lv37HzFddjqpq4",
	"y": "1wf7y-l8XobmnVvF4fAIsjN-VX_MeJ01YPhomJ_IiWw",
	"d": "QDa3IIbye3ahBR3wCEig9Lk70zxxaGRWkruXNPw_A_8",
}

# Signs with key c but claims key a's id: the forger's key.
key_c := {
	"kty": "EC", "crv": "P-256", "kid": "key-a",
	"x": "7x-yxFOMYSap6xdfocK80rthHbEQbTQVfdND5R_1u-E",
	"y": "SIx7IywaOgs7OO2turj_g91QRRrhab1TsiZ7UG7HxEs",
	"d": "uGVizMOy6hTXtZ9svBLqEnW2jjpN09RXa3TDxHNM5gM",
}

public(key) := object.remove(key, ["d"])

static_identity := {"issuer": issuer, "audience": "trino", "keys": {"key-a": key_a_pem}}

jwks_uri := "https://kc.example/realms/acme/protocol/openid-connect/certs"

uri_identity := {"issuer": issuer, "audience": "trino", "jwksUri": jwks_uri}

ca_file := "/etc/trino/control-plane-ca/ca-bundle.pem"

uri_identity_with_ca := object.union(uri_identity, {"caFile": ca_file})

now_s := floor(time.now_ns() / 1000000000)

good_claims := {
	"iss": issuer,
	"aud": "trino",
	"exp": now_s + 300,
	"groups": ["analysts", "admins"],
}

sign(key, claims) := io.jwt.encode_sign({"alg": "ES256", "typ": "JWT", "kid": key.kid}, claims, key)

valid_token := sign(key_a, good_claims)

token_input(t) := {
	"context": {"identity": {"user": "alice", "groups": [], "extraCredentials": {"token": t}}},
	"action": {"operation": "ExecuteQuery"},
}

static_groups(t) := g if {
	g := trino.groups with input as token_input(t) with data.identity as static_identity
}

test_groups_static_array_claim if {
	static_groups(valid_token) == {"analysts", "admins"}
}

test_groups_static_audience_list if {
	static_groups(sign(key_a, object.union(good_claims, {"aud": ["account", "trino"]}))) == {"analysts", "admins"}
}

test_groups_string_claim if {
	static_groups(sign(key_a, object.union(good_claims, {"groups": "analysts"}))) == {"analysts"}
}

test_groups_missing_claim if {
	static_groups(sign(key_a, object.remove(good_claims, ["groups"]))) == set()
}

test_groups_other_shapes if {
	every shape in [[], ["analysts", 7], 7, {"analysts": true}, null] {
		static_groups(sign(key_a, object.union(good_claims, {"groups": shape}))) == set()
	}
}

test_groups_wrong_signing_key if {
	static_groups(sign(key_c, good_claims)) == set()
}

test_groups_unknown_kid if {
	static_groups(sign(key_b, good_claims)) == set()
}

test_groups_wrong_issuer if {
	static_groups(sign(key_a, object.union(good_claims, {"iss": "https://kc.example/realms/other"}))) == set()
}

test_groups_wrong_audience if {
	static_groups(sign(key_a, object.union(good_claims, {"aud": "spark"}))) == set()
}

test_groups_expired if {
	static_groups(sign(key_a, object.union(good_claims, {"exp": now_s - 60}))) == set()
}

test_groups_not_yet_valid if {
	static_groups(sign(key_a, object.union(good_claims, {"nbf": now_s + 120}))) == set()
}

test_groups_malformed_token if {
	every t in ["not-a-jwt", "", 42] {
		static_groups(t) == set()
	}
}

test_groups_no_token if {
	trino.groups == set() with input as op("ExecuteQuery") with data.identity as static_identity
}

test_groups_auth_off if {
	trino.groups == set() with input as token_input(valid_token)
}

two_key_jwks := {"keys": [public(key_b), public(key_a)]}

jwks_response := {"status_code": 200, "raw_body": json.marshal(two_key_jwks)}

base_request_ok(req) if {
	req.method == "GET"
	req.url == jwks_uri
	req.raise_error == false
	req.force_cache == true
	req.force_cache_duration_seconds == 300
	is_string(req.timeout)
}

# Answers only a request without a CA file; anything else is undefined, which
# leaves the groups empty and fails the test.
mock_send_no_ca(req) := jwks_response if {
	base_request_ok(req)
	not "tls_ca_cert_file" in object.keys(req)
}

mock_send_with_ca(req) := jwks_response if {
	base_request_ok(req)
	req.tls_ca_cert_file == ca_file
}

mock_send_unavailable(_) := {"status_code": 503, "raw_body": json.marshal(two_key_jwks)}

# http.send can only be mocked by a reference, so each mock gets a helper.
uri_groups_no_ca(t, identity) := g if {
	g := trino.groups with input as token_input(t)
		with data.identity as identity
		with http.send as mock_send_no_ca
}

uri_groups_with_ca(t, identity) := g if {
	g := trino.groups with input as token_input(t)
		with data.identity as identity
		with http.send as mock_send_with_ca
}

test_groups_uri_mode_picks_key_by_kid if {
	uri_groups_no_ca(sign(key_a, good_claims), uri_identity) == {"analysts", "admins"}
	uri_groups_no_ca(sign(key_b, good_claims), uri_identity) == {"analysts", "admins"}
}

test_groups_uri_mode_wrong_signing_key if {
	uri_groups_no_ca(sign(key_c, good_claims), uri_identity) == set()
}

test_groups_uri_mode_unknown_kid if {
	t := sign(object.union(key_a, {"kid": "key-z"}), good_claims)
	uri_groups_no_ca(t, uri_identity) == set()
}

test_groups_uri_mode_duplicate_kid if {
	dup := {"status_code": 200, "raw_body": json.marshal({"keys": [public(key_c), public(key_a)]})}
	trino.groups == set() with input as token_input(valid_token)
		with data.identity as uri_identity
		with http.send as dup
}

test_groups_uri_mode_with_ca_file if {
	uri_groups_with_ca(valid_token, uri_identity_with_ca) == {"analysts", "admins"}
	uri_groups_no_ca(valid_token, uri_identity_with_ca) == set()
	uri_groups_with_ca(valid_token, uri_identity) == set()
}

test_groups_uri_mode_empty_ca_file_ignored if {
	identity := object.union(uri_identity, {"caFile": ""})
	uri_groups_no_ca(valid_token, identity) == {"analysts", "admins"}
}

test_groups_uri_mode_non_200 if {
	trino.groups == set() with input as token_input(valid_token)
		with data.identity as uri_identity
		with http.send as mock_send_unavailable
}
