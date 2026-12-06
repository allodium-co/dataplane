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

# --- Row filters and column masks: defined without rules. ---

test_row_filters_empty_and_defined if {
	trino.rowFilters == set() with input as op("GetRowFilters")
	trino.rowFilters == set() with input as {}
}

test_batch_column_masks_empty_and_defined if {
	trino.batchColumnMasks == set() with input as filter("GetColumnMask", [columns_table])
	trino.batchColumnMasks == set() with input as {}
}

# --- The access rules: fixtures. ---

salt_key := "5f1c0e3a9b7d2c4e6f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6"

rules_doc := {
	"revision": "0000000000000000000000000000000000000000000000000000000000000000",
	"salt_key": salt_key,
	"tables": {
		"sales": {
			"orders": {"filters": [{"expression": "region = 'eu'", "all_readers": true}]},
			"customers": {"filters": [
				{"expression": "region = 'eu'", "groups": ["eu-analysts"]},
				{"expression": "region = 'us'", "groups": ["board", "analysts"]},
				{"expression": "tier = 'free'", "all_readers": true},
			]},
			"vip": {"filters": [{"expression": "true", "groups": ["board"]}]},
			"broken": {"broken": true},
		},
		"hr": {"people": {"masks": {
			"email": {"standard": "mask-alphanum", "unmasked_for": ["hr"]},
			"ssn": {"expression": "'***'", "unmasked_for": []},
			"salary": {"standard": "replace-with-null", "unmasked_for": ["admins"]},
			"hired": {"standard": "show-first-4", "unmasked_for": []},
		}}},
	},
}

lake_table(schema, table) := {"catalogName": "lakehouse", "schemaName": schema, "tableName": table}

identity_with(t) := {"user": "alice", "groups": [], "extraCredentials": {"token": t}}

row_filter_request(table) := {
	"context": {"identity": {"user": "alice", "groups": []}, "queryId": "q1"},
	"action": {"operation": "GetRowFilters", "resource": {"table": table}},
}

row_filter_request_with(table, t) := object.union(row_filter_request(table), {"context": {"identity": identity_with(t)}})

table_check(operation, table) := {
	"context": {"identity": {"user": "alice", "groups": []}},
	"action": {"operation": operation, "resource": {"table": table}},
}

table_check_with(operation, table, t) := object.union(table_check(operation, table), {"context": {"identity": identity_with(t)}})

# A token whose groups claim is exactly gs.
token_for(gs) := sign(key_a, object.union(good_claims, {"groups": gs}))

# --- Row filters. ---

test_all_readers_filter_applies_to_everyone if {
	want := {{"expression": "(region = 'eu')"}}
	trino.rowFilters == want with input as row_filter_request(lake_table("sales", "orders"))
		with data.rules as rules_doc
	trino.rowFilters == want with input as row_filter_request_with(lake_table("sales", "orders"), valid_token)
		with data.rules as rules_doc
		with data.identity as static_identity
	trino.rowFilters == want with input as row_filter_request_with(lake_table("sales", "orders"), token_for([]))
		with data.rules as rules_doc
		with data.identity as static_identity
}

# Without an identity provider no token verifies and `groups` is empty: an
# all-readers table is filtered the same, which is all a table without group
# entries ever depends on.
test_all_readers_filter_without_identity if {
	trino.rowFilters == {{"expression": "(region = 'eu')"}} with input as row_filter_request_with(lake_table("sales", "orders"), valid_token)
		with data.rules as rules_doc
}

# Evaluating `groups` in JWKS mode calls http.send, which can wait up to five
# seconds. With http.send replaced by fetch_fails, any call to it is a
# conflict error that fails the test, so these tests prove the fetch is never
# reached. Each definition alone is defined for one of the two strings
# test_fetch_fails_mock passes, so both stay covered; any other argument (a
# request) matches both, with different values.
fetch_fails(x) := 1 if x != "a"

fetch_fails(x) := 2 if x != "b"

test_fetch_fails_mock if {
	fetch_fails("a") == 2
	fetch_fails("b") == 1
}

test_all_readers_filter_never_fetches_keys if {
	trino.rowFilters == {{"expression": "(region = 'eu')"}} with input as row_filter_request_with(lake_table("sales", "orders"), valid_token)
		with data.rules as rules_doc
		with data.identity as uri_identity
		with http.send as fetch_fails
}

test_mask_without_exemptions_never_fetches_keys if {
	trino.batchColumnMasks == {masked(0, "'***'")} with input as mask_request_with([people_column("ssn", "varchar")], valid_token)
		with data.rules as rules_doc
		with data.identity as uri_identity
		with http.send as fetch_fails
}

# One expression, the applicable filters ORed in their stored order: Trino
# would AND separate ones.
test_group_filters_are_ored_into_one if {
	trino.rowFilters == {{"expression": "(region = 'us') OR (tier = 'free')"}} with input as row_filter_request_with(lake_table("sales", "customers"), valid_token)
		with data.rules as rules_doc
		with data.identity as static_identity
	trino.rowFilters == {{"expression": "(region = 'eu') OR (region = 'us') OR (tier = 'free')"}} with input as row_filter_request_with(lake_table("sales", "customers"), token_for(["eu-analysts", "board"]))
		with data.rules as rules_doc
		with data.identity as static_identity
}

test_group_filters_skipped_without_membership if {
	trino.rowFilters == {{"expression": "(tier = 'free')"}} with input as row_filter_request_with(lake_table("sales", "customers"), token_for(["sales"]))
		with data.rules as rules_doc
		with data.identity as static_identity
	trino.rowFilters == {{"expression": "(tier = 'free')"}} with input as row_filter_request(lake_table("sales", "customers"))
		with data.rules as rules_doc
		with data.identity as static_identity
}

# A table with filters of which none applies shows no rows.
test_no_applicable_filter_shows_no_rows if {
	trino.rowFilters == {{"expression": "false"}} with input as row_filter_request_with(lake_table("sales", "vip"), valid_token)
		with data.rules as rules_doc
		with data.identity as static_identity
	trino.rowFilters == {{"expression": "false"}} with input as row_filter_request(lake_table("sales", "vip"))
		with data.rules as rules_doc
}

test_group_filter_applies_to_member if {
	trino.rowFilters == {{"expression": "(true)"}} with input as row_filter_request_with(lake_table("sales", "vip"), token_for(["board"]))
		with data.rules as rules_doc
		with data.identity as static_identity
}

test_row_filter_names_match_case_insensitively if {
	trino.rowFilters == {{"expression": "(region = 'eu')"}} with input as row_filter_request(lake_table("Sales", "ORDERS"))
		with data.rules as rules_doc
}

test_unruled_table_has_no_filters if {
	trino.rowFilters == set() with input as row_filter_request(lake_table("sales", "returns"))
		with data.rules as rules_doc
	trino.rowFilters == set() with input as row_filter_request(lake_table("hr", "people"))
		with data.rules as rules_doc
	trino.rowFilters == set() with input as row_filter_request(lake_table("finance", "orders"))
		with data.rules as rules_doc
}

test_empty_filter_list_has_no_filters if {
	trino.rowFilters == set() with input as row_filter_request(lake_table("sales", "orders"))
		with data.rules as {"tables": {"sales": {"orders": {"filters": []}}}}
}

test_other_catalogs_untouched if {
	other := object.union(lake_table("sales", "orders"), {"catalogName": "system"})
	trino.rowFilters == set() with input as row_filter_request(other)
		with data.rules as rules_doc
	trino.allow with input as table_check("SelectFromColumns", object.union(lake_table("sales", "broken"), {"catalogName": "system"}))
		with data.rules as rules_doc
	trino.batchColumnMasks == set() with input as mask_request([object.union(people_column("email", "varchar"), {"catalogName": "iceberg"})])
		with data.rules as rules_doc
}

# --- Rules missing or broken. ---

test_missing_rules_refuse_everything if {
	every rules in [{}, {"revision": "r", "salt_key": salt_key}, {"tables": []}, {"tables": "x"}] {
		not trino.allow with input as op("ExecuteQuery") with data.ruleBundle as true with data.rules as rules
		trino.deny == {"the access rules are not loaded"} with input as op("ExecuteQuery")
			with data.ruleBundle as true
			with data.rules as rules
		trino.rowFilters == {{"expression": "false"}} with input as row_filter_request(lake_table("sales", "returns"))
			with data.ruleBundle as true
			with data.rules as rules
	}
	not trino.allow with input as op("ExecuteQuery") with data.ruleBundle as true
	trino.rowFilters == {{"expression": "false"}} with input as row_filter_request(lake_table("x", "y")) with data.ruleBundle as true
	trino.batch == set() with input as filter("FilterCatalogs", [{"catalog": {"name": "lakehouse"}}]) with data.ruleBundle as true
	trino.batchColumnMasks == set() with input as mask_request([people_column("email", "varchar")]) with data.ruleBundle as true
}

# An empty table map is loaded rules that protect nothing.
test_empty_rules_refuse_nothing if {
	trino.allow with input as op("ExecuteQuery") with data.ruleBundle as true with data.rules as {"tables": {}}
	trino.rowFilters == set() with input as row_filter_request(lake_table("sales", "orders"))
		with data.ruleBundle as true
		with data.rules as {"tables": {}}
}

test_loaded_rules_apply_with_bundle if {
	trino.allow with input as op("ExecuteQuery") with data.ruleBundle as true with data.rules as rules_doc
	trino.rowFilters == {{"expression": "(region = 'eu')"}} with input as row_filter_request(lake_table("sales", "orders"))
		with data.ruleBundle as true
		with data.rules as rules_doc
}

# Without the bundle configured, missing rules mean no rules.
test_no_bundle_no_rules_behaves_as_default if {
	trino.allow with input as op("ExecuteQuery")
	trino.allow with input as table_check("SelectFromColumns", lake_table("sales", "orders"))
	trino.rowFilters == set() with input as row_filter_request(lake_table("sales", "orders"))
	trino.allow with input as op("ExecuteQuery") with data.ruleBundle as false
	trino.rowFilters == set() with input as row_filter_request(lake_table("sales", "orders")) with data.ruleBundle as false
}

test_broken_table_refused if {
	every operation in ["SelectFromColumns", "ShowColumns", "InsertIntoTable", "CreateViewWithSelectFromColumns"] {
		not trino.allow with input as table_check(operation, lake_table("sales", "broken")) with data.rules as rules_doc
	}
	trino.deny == {"the table's access rules are broken"} with input as table_check("SelectFromColumns", lake_table("SALES", "Broken"))
		with data.rules as rules_doc
	trino.allow with input as table_check("SelectFromColumns", lake_table("sales", "orders")) with data.rules as rules_doc
	trino.rowFilters == {{"expression": "false"}} with input as row_filter_request(lake_table("sales", "broken"))
		with data.rules as rules_doc
}

test_broken_table_filtered_from_batches if {
	trino.batch == {0, 2} with input as filter("FilterTables", [
		{"table": lake_table("sales", "orders")},
		{"table": lake_table("sales", "broken")},
		{"table": lake_table("hr", "people")},
	])
		with data.rules as rules_doc

	broken_columns := {"table": object.union(lake_table("sales", "broken"), {"columns": ["id", "region"]})}
	trino.batch == set() with input as filter("FilterColumns", [broken_columns])
		with data.rules as rules_doc
	orders_columns := {"table": object.union(lake_table("sales", "orders"), {"columns": ["id", "region"]})}
	trino.batch == {0, 1} with input as filter("FilterColumns", [orders_columns])
		with data.rules as rules_doc
}

# --- Metadata tables and table_changes. ---

test_protected_metadata_tables_refused if {
	every name in ["orders$files", "ORDERS$Partitions", "orders$entries", "broken$snapshots", "customers$all_files"] {
		trino.deny == {"a protected table's metadata tables are not readable"} with input as table_check("SelectFromColumns", lake_table("sales", name))
			with data.rules as rules_doc
	}
	not trino.allow with input as table_check("SelectFromColumns", lake_table("SALES", "Orders$files")) with data.rules as rules_doc
}

test_metadata_tables_of_open_tables_allowed if {
	trino.allow with input as table_check("SelectFromColumns", lake_table("sales", "open$files")) with data.rules as rules_doc
	trino.allow with input as table_check("SelectFromColumns", lake_table("sales", "orders")) with data.rules as rules_doc
	trino.allow with input as table_check("SelectFromColumns", {"catalogName": "tpch", "schemaName": "sales", "tableName": "orders$files"})
		with data.rules as rules_doc
	trino.allow with input as table_check("SelectFromColumns", lake_table("sales", "orders$files"))
}

# The base is the name before the last "$": a protected table whose own name
# holds one keeps its metadata tables refused, and its own name is not read
# as a metadata table of another.
test_metadata_table_base_is_before_last_dollar if {
	doc := object.union(rules_doc, {"tables": {"sales": {"we$ird": {"filters": [{"expression": "true", "all_readers": true}]}}}})
	not trino.allow with input as table_check("SelectFromColumns", lake_table("sales", "we$ird$files")) with data.rules as doc
	trino.allow with input as table_check("SelectFromColumns", lake_table("sales", "we$ird")) with data.rules as doc
	trino.allow with input as table_check("SelectFromColumns", lake_table("sales", "we$other")) with data.rules as doc
}

test_metadata_tables_filtered_from_batches if {
	trino.batch == {1} with input as filter("FilterTables", [
		{"table": lake_table("sales", "orders$files")},
		{"table": lake_table("sales", "open$files")},
	])
		with data.rules as rules_doc
	columns := {"table": object.union(lake_table("sales", "orders$partitions"), {"columns": ["partition", "record_count"]})}
	trino.batch == set() with input as filter("FilterColumns", [columns]) with data.rules as rules_doc
}

table_function(catalog, name) := {
	"context": {"identity": {"user": "alice", "groups": []}},
	"action": {"operation": "ExecuteTableFunction", "resource": {"function": {"catalogName": catalog, "schemaName": "system", "functionName": name}}},
}

test_table_changes_refused_while_rules_exist if {
	trino.deny == {"table_changes is not available while access rules exist"} with input as table_function("lakehouse", "table_changes")
		with data.rules as rules_doc
	not trino.allow with input as table_function("lakehouse", "TABLE_CHANGES") with data.rules as rules_doc
}

test_table_changes_allowed_without_rules if {
	trino.allow with input as table_function("lakehouse", "table_changes")
		with data.rules as {"revision": rules_doc.revision, "salt_key": salt_key, "tables": {}}
	trino.allow with input as table_function("lakehouse", "table_changes")
	trino.allow with input as table_function("lakehouse", "other") with data.rules as rules_doc
	trino.allow with input as table_function("tpch", "table_changes") with data.rules as rules_doc
}

# --- Definer views. ---

test_definer_view_body_without_token_refused if {
	every operation in ["CreateViewWithSelectFromColumns", "CreateViewWithExecuteFunction"] {
		not trino.allow with input as table_check(operation, lake_table("sales", "orders"))
			with data.identity as static_identity
		trino.deny == {"a definer view runs only for its owner"} with input as table_check(operation, lake_table("sales", "orders"))
			with data.identity as static_identity
		not trino.allow with input as table_check_with(operation, lake_table("sales", "orders"), "")
			with data.identity as static_identity
		not trino.allow with input as table_check_with(operation, lake_table("sales", "orders"), 42)
			with data.identity as static_identity
	}
}

# CREATE VIEW sends the same operations, with the creator's token. Whether
# the token verifies is not this rule's concern.
test_create_view_with_token_allowed if {
	trino.allow with input as table_check_with("CreateViewWithSelectFromColumns", lake_table("sales", "orders"), valid_token)
		with data.identity as static_identity
	trino.allow with input as table_check_with("CreateViewWithSelectFromColumns", lake_table("sales", "orders"), "not-a-jwt")
		with data.identity as static_identity
}

# The owner reading their own definer view: plain checks, no token.
test_owner_definer_view_allowed if {
	every operation in ["SelectFromColumns", "ExecuteFunction", "ShowColumns"] {
		trino.allow with input as table_check(operation, lake_table("sales", "orders"))
			with data.identity as static_identity
	}
}

test_definer_rule_off_without_identity if {
	trino.allow with input as table_check("CreateViewWithSelectFromColumns", lake_table("sales", "orders"))
}

# --- Column masks. ---

people_column(name, type) := {
	"catalogName": "lakehouse",
	"schemaName": "hr",
	"tableName": "people",
	"columnName": name,
	"columnType": type,
}

mask_request(columns) := {
	"context": {"identity": {"user": "alice", "groups": []}, "queryId": "20261206_181050_00002_h49jg"},
	"action": {"operation": "GetColumnMask", "filterResources": [{"column": c} | some c in columns]},
}

mask_request_with(columns, t) := object.union(mask_request(columns), {"context": {"identity": identity_with(t)}})

people_columns := [
	people_column("id", "bigint"),
	people_column("email", "varchar"),
	people_column("ssn", "varchar(11)"),
	people_column("salary", "bigint"),
]

masked(i, e) := {"index": i, "viewExpression": {"expression": e}}

email_alphanum := `regexp_replace(regexp_replace("email", '[^0-9(),.@-]', 'x'), '[0-9]', 'n')`

test_masks_returned_by_column_index if {
	trino.batchColumnMasks == {
		masked(1, email_alphanum),
		masked(2, "'***'"),
		masked(3, `IF(false, "salary")`),
	} with input as mask_request(people_columns)
		with data.rules as rules_doc
}

test_mask_exempt_groups if {
	# valid_token's groups include admins, which salary's mask exempts.
	trino.batchColumnMasks == {masked(1, email_alphanum), masked(2, "'***'")} with input as mask_request_with(people_columns, valid_token)
		with data.rules as rules_doc
		with data.identity as static_identity
	trino.batchColumnMasks == {masked(2, "'***'"), masked(3, `IF(false, "salary")`)} with input as mask_request_with(people_columns, token_for(["hr"]))
		with data.rules as rules_doc
		with data.identity as static_identity
}

# Without an identity provider nobody is exempt.
test_mask_exemption_needs_identity if {
	trino.batchColumnMasks == {
		masked(1, email_alphanum),
		masked(2, "'***'"),
		masked(3, `IF(false, "salary")`),
	} with input as mask_request_with(people_columns, valid_token)
		with data.rules as rules_doc
}

test_mask_names_match_case_insensitively if {
	trino.batchColumnMasks == {masked(0, `regexp_replace(regexp_replace("EMAIL", '[^0-9(),.@-]', 'x'), '[0-9]', 'n')`)} with input as mask_request([object.union(people_column("EMAIL", "varchar"), {"schemaName": "HR", "tableName": "People"})])
		with data.rules as rules_doc
}

test_unmasked_columns_and_tables if {
	trino.batchColumnMasks == set() with input as mask_request([people_column("id", "bigint")])
		with data.rules as rules_doc
	trino.batchColumnMasks == set() with input as mask_request([object.union(people_column("email", "varchar"), {"tableName": "orders"})])
		with data.rules as rules_doc
}

# A standard mask on a column whose type has since changed is unrenderable.
test_mask_after_type_change_fails_closed if {
	trino.batchColumnMasks == {masked(0, `"allodium: this column's mask does not apply to its type"`)} with input as mask_request([people_column("hired", "bigint")])
		with data.rules as rules_doc
}

# --- Rendering. ---

# mask_expression for a column named c of type t.
render(mask, t) := r if {
	r := trino.mask_expression(mask, {"columnName": "c", "columnType": t}) with input as mask_request([])
		with data.rules as rules_doc
}

standard(m, t) := render({"standard": m, "unmasked_for": []}, t)

c_alphanum := `regexp_replace(regexp_replace("c", '[^0-9(),.@-]', 'x'), '[0-9]', 'n')`

renderings := [
	["mask-alphanum", "varchar", c_alphanum],
	["mask-alphanum", "varchar(20)", c_alphanum],
	[
		"show-first-4", "varchar",
		`IF(length("c") <= 4, "c", substr("c", 1, 4) || regexp_replace(regexp_replace(substr("c", 5), '[^0-9(),.@-]', 'x'), '[0-9]', 'n'))`,
	],
	[
		"show-last-4", "varchar(16)",
		`IF(length("c") <= 4, "c", regexp_replace(regexp_replace(substr("c", 1, length("c") - 4), '[^0-9(),.@-]', 'x'), '[0-9]', 'n') || substr("c", length("c") - 3))`,
	],
	["replace-with-null", "bigint", `IF(false, "c")`],
	["replace-with-null", "varbinary", `IF(false, "c")`],
	["replace-with-null", "row(a integer, b varchar)", `IF(false, "c")`],
	["replace-with-null", `row("x)) or (true" integer)`, `IF(false, "c")`],
	["replace-with-null", "timestamp(6) with time zone", `IF(false, "c")`],
	["replace-with-null", "", `IF(false, "c")`],
	["truncate-to-year", "date", `date_trunc('year', "c")`],
	["truncate-to-month", "date", `date_trunc('month', "c")`],
	["truncate-to-year", "timestamp(6)", `date_trunc('year', "c")`],
	["truncate-to-month", "timestamp(9)", `date_trunc('month', "c")`],
	["truncate-to-year", "timestamp(6) with time zone", `date_trunc('year', "c" AT TIME ZONE 'UTC')`],
	["truncate-to-month", "timestamp(9) with time zone", `date_trunc('month', "c" AT TIME ZONE 'UTC')`],
	["sha-256-global", "varchar", `lower(to_hex(sha256(to_utf8("c"))))`],
	["sha-256-global", "varchar(8)", `lower(to_hex(sha256(to_utf8("c"))))`],
	["sha-256-global", "integer", `from_big_endian_32(reverse(substr(sha256(reverse(to_big_endian_32("c"))), 1, 4)))`],
	["sha-256-global", "bigint", `from_big_endian_64(reverse(substr(sha256(reverse(to_big_endian_64("c"))), 1, 8)))`],
	["sha-256-global", "varbinary", `sha256("c")`],
	["mask-to-fixed-value", "boolean", "false"],
	["mask-to-fixed-value", "integer", "0"],
	["mask-to-fixed-value", "bigint", "BIGINT '0'"],
	["mask-to-fixed-value", "real", "REAL '0.0'"],
	["mask-to-fixed-value", "double", "DOUBLE '0.0'"],
	["mask-to-fixed-value", "decimal(10,2)", "CAST(0 AS decimal(10,2))"],
	["mask-to-fixed-value", "varchar", "CAST('XXXXXXXX' AS varchar)"],
	["mask-to-fixed-value", "varchar(4)", "CAST('XXXXXXXX' AS varchar(4))"],
	["mask-to-fixed-value", "date", "DATE '1970-01-01'"],
	["mask-to-fixed-value", "time(6)", "CAST(TIME '00:00:00' AS time(6))"],
	["mask-to-fixed-value", "timestamp(6)", "CAST(TIMESTAMP '1970-01-01 00:00:00' AS timestamp(6))"],
	["mask-to-fixed-value", "timestamp(9)", "CAST(TIMESTAMP '1970-01-01 00:00:00' AS timestamp(9))"],
	[
		"mask-to-fixed-value", "timestamp(6) with time zone",
		"CAST(TIMESTAMP '1970-01-01 00:00:00 UTC' AS timestamp(6) with time zone)",
	],
	["mask-to-fixed-value", "uuid", "UUID '00000000-0000-0000-0000-000000000000'"],
	["mask-to-fixed-value", "array(varchar)", "CAST(ARRAY[] AS array(varchar))"],
	["mask-to-fixed-value", "map(varchar, integer)", "CAST(MAP() AS map(varchar, integer))"],
]

test_standard_mask_renderings if {
	every r in renderings {
		standard(r[0], r[1]) == r[2]
	}
}

unrenderable := `"allodium: this column's mask does not apply to its type"`

unrenderables := [
	["mask-alphanum", "integer"],
	["mask-alphanum", "char(4)"],
	["show-first-4", "bigint"],
	["show-last-4", "date"],
	["truncate-to-year", "varchar"],
	["truncate-to-month", "time(6)"],
	["sha-256-global", "double"],
	["sha-256-global", "decimal(10,2)"],
	["sha-256-query-local", "real"],
	["mask-to-fixed-value", "row(a integer, b varchar)"],
	["mask-to-fixed-value", "varbinary"],
	["mask-to-fixed-value", "varchar(n)"],
	["mask-to-fixed-value", "array()"],
	["mask-to-fixed-value", "array(row(a integer))"],
	["mask-to-fixed-value", "map(varchar, row(a integer))"],
	["mask-to-fixed-value", `array(row("a b" integer))`],
	["mask-to-fixed-value", `map(varchar, "x")`],
	["mask-to-fixed-value", "array(varchar) || x"],
	["mask-to-fixed-value", "Array(varchar)"],
	["no-such-mask", "varchar"],
]

# The cast's type text passes only Trino's own type grammar, with no row in it.
test_safe_type if {
	every t in ["varchar", "varchar(20)", "decimal(10,2)", "timestamp(6) with time zone", "array(map(varchar, integer))"] {
		trino.safe_type(t)
	}
	every t in ["row(a integer)", "array(row(a integer))", `varchar"`, "varchar; x", "array(varchar) || x", "VARCHAR", ""] {
		not trino.safe_type(t)
	}
}

test_unrenderable_masks_fail_closed if {
	every r in unrenderables {
		standard(r[0], r[1]) == unrenderable
	}
	render({"unmasked_for": []}, "varchar") == unrenderable
	render({"standard": 7, "unmasked_for": []}, "varchar") == unrenderable
	trino.mask_expression({"standard": "mask-alphanum", "unmasked_for": []}, {"columnName": "c"}) == unrenderable
}

test_expression_mask_verbatim if {
	render({"expression": "concat('***', substr(c, 8))", "unmasked_for": []}, "varchar") == "concat('***', substr(c, 8))"
	render({"expression": "NULL", "unmasked_for": []}, "row(a integer)") == "NULL"
}

test_column_name_quoted if {
	trino.mask_expression({"standard": "sha-256-global", "unmasked_for": []}, {"columnName": `we"ird`, "columnType": "varbinary"}) == `sha256("we""ird")`
	trino.quoted(`a""b`) == `"a""""b"`
	trino.quoted("plain") == `"plain"`
}

# --- The query-local hash. ---

local_sha(query_id, t) := r if {
	r := trino.mask_expression(
		{"standard": "sha-256-query-local", "unmasked_for": []},
		{"columnName": "c", "columnType": t},
	) with input as {"context": {"queryId": query_id}}
		with data.rules as rules_doc
}

salt_of(rendered) := regex.find_all_string_submatch_n(`from_hex\('([0-9a-f]{64})'\)`, rendered, 1)[0][1]

test_query_local_renderings if {
	s := crypto.hmac.sha256("q1", salt_key)
	local_sha("q1", "varchar") == sprintf("lower(to_hex(sha256(from_hex('%s') || to_utf8(\"c\"))))", [s])
	local_sha("q1", "integer") == sprintf("from_big_endian_32(reverse(substr(sha256(from_hex('%s') || reverse(to_big_endian_32(\"c\"))), 1, 4)))", [s])
	local_sha("q1", "bigint") == sprintf("from_big_endian_64(reverse(substr(sha256(from_hex('%s') || reverse(to_big_endian_64(\"c\"))), 1, 8)))", [s])
	local_sha("q1", "varbinary") == sprintf("sha256(from_hex('%s') || \"c\")", [s])
}

test_query_local_salt_per_query if {
	a := salt_of(local_sha("20261206_181050_00002_h49jg", "varchar"))
	b := salt_of(local_sha("20261206_181050_00002_h49jg", "bigint"))
	c := salt_of(local_sha("20261206_181050_00003_h49jg", "varchar"))
	count(a) == 64
	a == b
	a != c
}

# The salt depends on the key, so it cannot be computed from the query id.
test_query_local_salt_keyed if {
	other := trino.mask_expression(
		{"standard": "sha-256-query-local", "unmasked_for": []},
		{"columnName": "c", "columnType": "varchar"},
	) with input as {"context": {"queryId": "q1"}}
		with data.rules as object.union(rules_doc, {"salt_key": "00"})
	salt_of(other) != salt_of(local_sha("q1", "varchar"))
}

test_query_local_unrenderable_without_query_id_or_key if {
	local_sha("", "varchar") == unrenderable
	local_sha(7, "varchar") == unrenderable
	trino.mask_expression({"standard": "sha-256-query-local", "unmasked_for": []}, {"columnName": "c", "columnType": "varchar"}) == unrenderable with input as {}
		with data.rules as rules_doc
	every key in [null, ""] {
		trino.mask_expression({"standard": "sha-256-query-local", "unmasked_for": []}, {"columnName": "c", "columnType": "varchar"}) == unrenderable with input as {"context": {"queryId": "q1"}}
			with data.rules as object.union(rules_doc, {"salt_key": key})
	}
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
