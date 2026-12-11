# The access policy every Trino warehouse coordinator consults, through
# Trino's built-in OPA access-control plugin and an OPA sidecar on loopback.
# Trino POSTs {"input": ...} to /v1/data/allodium/trino/<rule> for each check:
# `allow` for a single check, `batch` to filter a list (catalogs, schemas,
# tables, columns, functions, queries), `rowFilters` and `batchColumnMasks`
# while planning a query.
#
# It starts from Trino's `default` system access control (everything is
# allowed except impersonating a user and writing system information) and
# applies the customer's row filters and column masks to the lakehouse
# catalog's tables. Those rules are data.rules, which the sidecar pulls as a
# bundle from the gateway's verifier; the agent never reads or carries them.
# The rules are always required: without them no query runs at all, and a
# copy past its valid_until refuses every table that has rules, so a sidecar
# cut off from the verifier stops enforcing old rules within a minute instead
# of indefinitely. This is not where object access is decided: Polaris decides
# which catalog objects a user may read and change, whatever this policy
# allows.
#
# `deny` is the extension point: a reason added there refuses the single
# check and, through `batch`, filters the item out of a list.
#
# Trino fails closed: when OPA errors, returns no result, or is unreachable,
# the check fails and so does the query. So every rule Trino reads must stay
# defined for any input, and nothing here may echo the input or the token
# into a result or a log (there is no `print`). The access rules fail closed
# the same way: rules that are missing or cannot be applied refuse the query,
# never leave a row or a column unprotected.
package allodium.trino

default allow := false

allow if count(deny) == 0

# The two checks Trino's `default` access control refuses, whoever the target
# user is. A rule added here denies the single check and, through `batch`,
# filters the item out of a list; `allow` and `batch` need no change.
deny contains "impersonation is not allowed" if {
	input.action.operation == "ImpersonateUser"
}

deny contains "writing system information is not allowed" if {
	input.action.operation == "WriteSystemInformation"
}

# A query's text is data: its literals can be values a rule hides from
# another reader, written by a user the rule leaves unrestricted. Trino's
# `default` access control lets anyone see every user's queries, through
# system.runtime.queries and the query API, and kill them; here a user sees
# and kills only their own. Trino sends the owner as resource.user; a check
# without one is refused, since it can't be shown to be the user's own.
deny contains "another user's queries are not visible" if {
	input.action.operation in {"ViewQueryOwnedBy", "FilterViewQueryOwnedBy", "KillQueryOwnedBy"}
	not owns_query
}

owns_query if input.action.resource.user.user == input.context.identity.user

# Only the catalogs the agent configures are open: the lakehouse, the tpch
# sample data, and Trino's own system catalog. The Trino image ships more
# (memory, jmx, tpcds) that stay loaded beside them. memory in particular is
# a store inside the warehouse, outside every Polaris grant, where whatever one
# user writes every other user can read. A check without a catalog name is
# refused, since it can't be shown to be one of these.
deny contains "the catalog is not available" if {
	input.action.operation in {"AccessCatalog", "FilterCatalogs"}
	not open_catalog
}

open_catalog if input.action.resource.catalog.name in {rules_catalog, "tpch", "system"}

# A catalog's properties choose its connector and what it reads, the local
# disk or a store with the warehouse's credentials, beyond every rule here
# and every Polaris grant. Warehouses manage catalogs statically, so Trino
# refuses CREATE CATALOG anyway; this keeps it refused should that change.
deny contains "catalogs are not managed through SQL" if {
	input.action.operation in {"CreateCatalog", "DropCatalog"}
}

# A sidecar that has not received the rules (or received them without
# tables) cannot tell a protected table from an open one, so it refuses
# everything until it has them.
deny contains "the access rules are not loaded" if {
	rules_missing
}

# Rules past their valid_until may no longer be the customer's rules: one
# removed, narrowed or added since would go unenforced. Every table they name
# is refused until a fresh copy arrives; tables without rules keep working,
# since no rule the verifier could send would protect them less.
deny contains "the access rules are out of date" if {
	rules_stale
	has_rules(input.action.resource.table)
}

# A table whose stored rules the verifier could not turn into a filter or a
# mask is refused outright: reading it unfiltered would expose what its rules
# hide.
deny contains "the table's access rules are broken" if {
	rules := table_rules(input.action.resource.table)
	rules.broken == true
}

# Trino shows each Iceberg table's metadata as tables of their own, named
# <table>$<kind> ($files, $partitions, $entries, $manifests and the rest).
# Their rows carry the table's partition values and each data file's column
# bounds, which no row filter or mask reaches, so every metadata table of a
# table with rules is refused. The base is the name before the last "$",
# since a table's own name may contain one.
deny contains "a protected table's metadata tables are not readable" if {
	table := input.action.resource.table
	table.catalogName == rules_catalog
	parts := split(lower(table.tableName), "$")
	count(parts) > 1
	base := concat("$", array.slice(parts, 0, count(parts) - 1))
	data.rules.tables[lower(table.schemaName)][base]
}

# The rules follow a table's name, not the table. Renaming a table with rules
# would leave its data under a name no rule names, and renaming a table onto a
# name with rules would put its data under rules written for another table's;
# either is a change to the rules, which is the rules' writer's to make.
deny contains "a table with access rules cannot be renamed" if {
	input.action.operation == "RenameTable"
	has_rules(input.action.resource.table)
}

deny contains "a table cannot be renamed to a name that has access rules" if {
	input.action.operation == "RenameTable"
	has_rules(input.action.targetResource.table)
}

# Masks follow a column's name, so renaming a masked column would unmask it.
# Trino's check for a column rename names only the table, so every column of
# a table with any mask is held to it.
deny contains "a column of a table with masks cannot be renamed" if {
	input.action.operation == "RenameColumn"
	rules := table_rules(input.action.resource.table)
	count(rules.masks) > 0
}

# Renaming a schema renames every table in it, the same as renaming each.
deny contains "a schema holding tables with access rules cannot be renamed" if {
	input.action.operation == "RenameSchema"
	schema := input.action.resource.schema
	schema.catalogName == rules_catalog
	count(data.rules.tables[lower(schema.schemaName)]) > 0
}

# allow_unsafe_pushdown turns off the guard that keeps a reader's own
# expressions from running below a row filter's join, where one that fails on
# a value (a cast, a division) can reveal a hidden row through its error. It is
# refused whether or not rules exist: a session can outlive the moment rules
# are added. The name is matched case-insensitively, so no spelling of it gets
# past.
deny contains "allow_unsafe_pushdown would disable the guard that keeps a reader's failing expressions above a row filter's join" if {
	input.action.operation == "SetSystemSessionProperty"
	lower(input.action.resource.systemSessionProperty.name) == "allow_unsafe_pushdown"
}

# Iceberg's table_changes table function returns a table's changed rows,
# with no row filter or mask applied. Trino checks a table function as
# ExecuteFunction on the function's name, never the table it reads (a newer
# plugin might send ExecuteTableFunction, which is matched too), so the
# policy can't tell a protected table from an open one and refuses it while
# the catalog has any rules.
deny contains "table_changes is not available while access rules exist" if {
	input.action.operation in {"ExecuteFunction", "ExecuteTableFunction"}
	function := input.action.resource.function
	function.catalogName == rules_catalog
	lower(function.functionName) == "table_changes"
	count(data.rules.tables) > 0
}

# A definer view's body runs under an identity named after the view's owner
# that carries no token. For a reader who is not the owner, Trino checks that
# body with CreateViewWith* operations; a real CREATE VIEW sends the same
# operations with the creator's token. Without a token there are no groups to
# decide the body's filters and masks by, so the run is refused. Other
# token-less checks pass: the owner reading their own definer view sends
# plain ones, and refusing those would lock the owner out. The view's
# run-as-owner property is not consulted: any view writer can set it.
deny contains "a definer view runs only for its owner" if {
	data.identity
	startswith(input.action.operation, "CreateViewWith")
	not has_token
}

# Presence, not verification, is the test here: what marks a definer view's
# run is that Trino built its identity without the session's credentials, and
# a reader's own session always carries the token the gateway set. Verifying
# it would put the JWKS fetch on this check, which every view read makes.
has_token if {
	token := input.context.identity.extraCredentials.token
	is_string(token)
	token != ""
}

# The batched endpoint returns the indices of the items that pass. Each item
# is checked as if it were the single resource of the request, so a `deny`
# rule never needs to know whether it is answering a batch.
batch contains i if {
	input.action.operation != "FilterColumns"
	some i, item in input.action.filterResources
	allow with input.action.resource as item
}

# FilterColumns is the exception: Trino sends one table whose `columns` is a
# list, and reads the returned indices as positions in that list. Each column
# is checked as that table with `columns` holding that one column, the shape
# Trino's single SelectFromColumns check sends, so a rule that refuses a
# column refuses it in a listing and in a query alike.
batch contains i if {
	input.action.operation == "FilterColumns"
	some item in input.action.filterResources
	some i, name in item.table.columns
	allow with input.action.resource as column_resource(item, name)
}

column_resource(item, name) := object.union(item, {"table": object.union(item.table, {"columns": [name]})})

# --- The access rules. ---

# Without rules the policy cannot tell a protected table from an open one, so
# missing rules are an outage, never "no rules". This and rules_stale each
# negate a positive helper: `not is_object(data.rules.tables)` is false when
# data.rules is undefined, which would read missing rules as present.
rules_missing if not rules_loaded

rules_loaded if is_object(data.rules.tables)

# The verifier stamps each copy of the rules with a valid_until a minute after
# it was issued and reissues them well within that, so only a sidecar that has
# stopped hearing from it holds a copy past its time. A copy without a usable
# valid_until is stale.
rules_stale if not rules_current

rules_current if {
	is_number(data.rules.valid_until)
	time.now_ns() <= data.rules.valid_until
}

# The rules protect the Iceberg catalog the agent configures as Trino's
# `lakehouse` catalog; other catalogs (system, information_schema) carry
# none. Trino lowercases schema, table and column names, and so do the rules'
# keys; lower() keeps a match from depending on that.
rules_catalog := "lakehouse"

table_rules(table) := data.rules.tables[lower(table.schemaName)][lower(table.tableName)] if {
	table.catalogName == rules_catalog
}

# A table has rules when the rules name it, whether as filters, masks or
# broken.
has_rules(table) if table_rules(table)

# Row filters and column masks are partial sets, which stay defined (empty)
# whatever the input: Trino refuses a column-mask response without a result,
# which would fail every query.
#
# Trino asks for a table's row filters once per query and ANDs the filters it
# receives, so the filters that apply to the user are ORed into one
# expression: a row is visible when any of them admits it. A table with
# filters of which none applies shows no rows. Trino applies row filters
# before column masks, so a filter sees the unmasked values. A filter never
# sets "identity": that would run it without the user's token, which Polaris
# refuses.
#
# A filter that applies to the user and is literally `true` admits every row,
# so the user gets no filter at all rather than `(true) OR ...`: Trino refuses
# UPDATE and MERGE on a table with any row filter, and a rule meant to leave a
# group unrestricted must leave its writes unrestricted too.
rowFilters contains {"expression": "false"} if {
	rules_missing
}

rowFilters contains {"expression": "false"} if {
	filtered_table.broken == true
}

rowFilters contains {"expression": "false"} if {
	rules_stale
	has_rules(input.action.resource.table)
}

rowFilters contains {"expression": row_filter} if {
	not rules_stale
	is_array(filtered_table.filters)
	count(filtered_table.filters) > 0
	not unrestricted
}

filtered_table := table_rules(input.action.resource.table)

row_filter := concat(" OR ", [sprintf("(%s)", [e]) | some e in applicable_filters]) if {
	count(applicable_filters) > 0
} else := "false"

applicable_filters := [f.expression | some f in filtered_table.filters; filter_applies(f)]

unrestricted if {
	some e in applicable_filters
	is_string(e)
	lower(trim_space(e)) == "true"
}

# `groups` is reached only through a group entry, so a table whose filters
# are all for every reader never verifies the token nor fetches the JWKS.
filter_applies(f) if f.all_readers == true

filter_applies(f) if {
	is_array(f.groups)
	some g in f.groups
	g in groups
}

# Trino sends the columns of a query's tables in one batch and reads each
# returned index as the position of the column whose mask it carries. A
# column without a mask, or whose mask exempts one of the user's groups, is
# left out and read as stored.
batchColumnMasks contains {"index": i, "viewExpression": {"expression": mask_expression(mask, item.column)}} if {
	some i, item in input.action.filterResources
	rules := table_rules(item.column)
	mask := rules.masks[lower(item.column.columnName)]
	not exempt(mask)
}

# `groups` is reached only for a mask with exemptions, for the same reason as
# filter_applies.
exempt(mask) if {
	count(mask.unmasked_for) > 0
	some g in mask.unmasked_for
	g in groups
}

# A custom expression is the customer's own Trino SQL and goes to Trino as is.
# A standard mask is rendered for the column's type as Trino reports it now,
# which can differ from the type the rule was validated against after a
# schema change; a mask with no rendering for that type becomes a reference
# to a column that cannot exist, so Trino rejects the mask while analysing the
# query and returns nothing.
mask_expression(mask, column) := mask.expression if {
	is_string(mask.expression)
} else := sql if {
	sql := standard_mask(mask.standard, quoted(column.columnName), column.columnType)
} else := unrenderable_mask

unrenderable_mask := `"allodium: this column's mask does not apply to its type"`

quoted(name) := concat("", [`"`, replace(name, `"`, `""`), `"`])

# standard_mask(mask, column, type) is the Iceberg standard mask as Trino SQL
# over the quoted column, for the column's Trino type; undefined for a type
# the mask has no rendering for. Each mask's types are disjoint, so at most
# one definition applies.

# Every digit becomes n and every other character x, except the separators
# ( ) , . @ - which are kept, so a value keeps its shape (an email still
# shows its @, a phone number its punctuation).
standard_mask("mask-alphanum", c, t) := alphanum(c) if is_varchar(t)

standard_mask("show-first-4", c, t) := sprintf(
	"IF(length(%s) <= 4, %s, substr(%s, 1, 4) || %s)",
	[c, c, c, alphanum(sprintf("substr(%s, 5)", [c]))],
) if is_varchar(t)

standard_mask("show-last-4", c, t) := sprintf(
	"IF(length(%s) <= 4, %s, %s || substr(%s, length(%s) - 3))",
	[c, c, alphanum(sprintf("substr(%s, 1, length(%s) - 4)", [c, c])), c, c],
) if is_varchar(t)

# A NULL of the column's own type, whatever that type is, without writing the
# type out (see cast_to).
standard_mask("replace-with-null", c, _) := sprintf("IF(false, %s)", [c])

standard_mask(m, c, t) := sprintf("date_trunc('%s', %s)", [truncate_units[m], c]) if local_datetime(t)

# A zoned timestamp is truncated in UTC, so the year or month boundary does
# not depend on the zone each value was written with.
standard_mask(m, c, t) := sprintf("date_trunc('%s', %s AT TIME ZONE 'UTC')", [truncate_units[m], c]) if is_timestamp_tz(t)

standard_mask("sha-256-global", c, t) := sha_output(sprintf("sha256(%s)", [sha_input(c, t)]), t)

# The query-local hash prefixes a salt that is the same for every check of one
# query and unpredictable without the verifier's key, so values join within a
# query but cannot be matched across queries or against a precomputed table.
standard_mask("sha-256-query-local", c, t) := sha_output(
	sprintf("sha256(from_hex('%s') || %s)", [query_salt, sha_input(c, t)]),
	t,
)

standard_mask("mask-to-fixed-value", _, t) := fixed_value(t)

truncate_units := {"truncate-to-year": "year", "truncate-to-month": "month"}

alphanum(c) := sprintf("regexp_replace(regexp_replace(%s, '[^0-9(),.@-]', 'x'), '[0-9]', 'n')", [c])

# The bytes each type hashes and how the digest becomes a value of the same
# type: a hex string, or the digest's leading bytes as an integer of the
# column's width.
sha_input(c, t) := sprintf("to_utf8(%s)", [c]) if is_varchar(t)

sha_input(c, "integer") := sprintf("reverse(to_big_endian_32(%s))", [c])

sha_input(c, "bigint") := sprintf("reverse(to_big_endian_64(%s))", [c])

sha_input(c, "varbinary") := c

sha_output(digest, t) := sprintf("lower(to_hex(%s))", [digest]) if is_varchar(t)

sha_output(digest, "integer") := sprintf("from_big_endian_32(reverse(substr(%s, 1, 4)))", [digest])

sha_output(digest, "bigint") := sprintf("from_big_endian_64(reverse(substr(%s, 1, 8)))", [digest])

sha_output(digest, "varbinary") := digest

# 32 bytes as 64 hex characters. Undefined without a query id (ExecuteQuery
# carries none) or a key, which leaves the mask unrenderable.
query_salt := crypto.hmac.sha256(input.context.queryId, data.rules.salt_key) if {
	is_string(input.context.queryId)
	input.context.queryId != ""
	is_string(data.rules.salt_key)
	data.rules.salt_key != ""
}

# The fixed value of each type, cast to the column's exact type where the
# literal alone would not be. A row has none: its value needs each field's
# type. Nor does varbinary: Trino reports Iceberg's binary and fixed(n) alike,
# and fixed(n) needs exactly n bytes.
fixed_value("boolean") := "false"

fixed_value("integer") := "0"

fixed_value("bigint") := "BIGINT '0'"

fixed_value("real") := "REAL '0.0'"

fixed_value("double") := "DOUBLE '0.0'"

fixed_value("date") := "DATE '1970-01-01'"

fixed_value("uuid") := "UUID '00000000-0000-0000-0000-000000000000'"

fixed_value(t) := cast_to("0", t) if is_decimal(t)

fixed_value(t) := cast_to("'XXXXXXXX'", t) if is_varchar(t)

fixed_value(t) := cast_to("TIME '00:00:00'", t) if is_time(t)

fixed_value(t) := cast_to("TIMESTAMP '1970-01-01 00:00:00'", t) if is_timestamp(t)

fixed_value(t) := cast_to("TIMESTAMP '1970-01-01 00:00:00 UTC'", t) if is_timestamp_tz(t)

fixed_value(t) := cast_to("ARRAY[]", t) if regex.match(`^array\(.+\)$`, t)

fixed_value(t) := cast_to("MAP()", t) if regex.match(`^map\(.+\)$`, t)

# The type text goes into the SQL only when it is Trino's own words: type
# names, precisions and punctuation. A row type's display name carries its
# field names unquoted, so whoever can change a table's schema chooses that
# text; a row anywhere in the type, or any character outside the grammar,
# leaves the mask unrenderable instead.
cast_to(literal, t) := sprintf("CAST(%s AS %s)", [literal, t]) if safe_type(t)

safe_type(t) if {
	regex.match(`^[a-z0-9(), ]+$`, t)
	not contains(t, "row(")
}

# Trino's display names of the types the masks distinguish.
is_varchar(t) if regex.match(`^varchar(\([0-9]+\))?$`, t)

is_decimal(t) if regex.match(`^decimal\([0-9]+, ?[0-9]+\)$`, t)

is_time(t) if regex.match(`^time\([0-9]+\)$`, t)

is_timestamp(t) if regex.match(`^timestamp\([0-9]+\)$`, t)

is_timestamp_tz(t) if regex.match(`^timestamp\([0-9]+\) with time zone$`, t)

local_datetime("date")

local_datetime(t) if is_timestamp(t)

# The groups claim of the user's verified access token, which the gateway
# passes as the extra credential `token`. Empty whenever there is no token,
# it fails verification, or the claim is neither a list of strings nor a
# string, so a rule can test membership without guarding.
default groups := set()

groups := {g | some g in claims.groups} if {
	is_array(claims.groups)
	every g in claims.groups {
		is_string(g)
	}
}

groups := {claims.groups} if is_string(claims.groups)

# A token's claims, only once its signature, issuer, audience, expiry and
# not-before all check out, and it names the user Trino runs the query as:
# groups come from that user's own token, never from a token of someone else
# passed along with the session. data.identity is the tenant's identity
# provider, loaded from a data file; without it (authentication off) nothing
# verifies. A token that is malformed or fails a check leaves `claims`
# undefined, never an error that would make the decision undefined.
#
# The algorithm is pinned to the gateway's set rather than left to the token's
# own header, which whoever made the token chose: a token signed any other way
# is refused even when its key would verify it, so the warehouse accepts no
# token the gateway would not.
claims := payload if {
	token := input.context.identity.extraCredentials.token
	is_string(token)
	[header, _, _] := io.jwt.decode(token)
	header.alg in signing_algorithms
	constraints := {
		"cert": verification_key(header),
		"iss": data.identity.issuer,
		"aud": data.identity.audience,
		"alg": header.alg,
	}
	[valid, _, payload] := io.jwt.decode_verify(token, constraints)
	valid
	payload.preferred_username == input.context.identity.user
}

# The asymmetric algorithms the gateway accepts by default.
signing_algorithms := {"RS256", "PS256", "ES256"}

# Static keys: a PEM public key per key id.
verification_key(header) := data.identity.keys[header.kid]

# A JWKS URI: the one key whose id the token names. A missing or repeated
# key id verifies nothing rather than trying every key.
verification_key(header) := json.marshal(matching[0]) if {
	not data.identity.keys
	matching := [key | some key in jwks.keys; key.kid == header.kid]
	count(matching) == 1
}

# force_cache keeps a decision from refetching the JWKS: OPA serves it from
# its cache for five minutes, so a token signed by a newly rotated key can
# fail verification for up to that long.
jwks := json.unmarshal(response.raw_body) if {
	response := http.send(object.union(
		{
			"method": "GET",
			"url": data.identity.jwksUri,
			"timeout": "5s",
			"raise_error": false,
			"force_cache": true,
			"force_cache_duration_seconds": 300,
		},
		jwks_ca,
	))
	response.status_code == 200
}

# The private CA that signs the in-cluster issuer's JWKS endpoint certificate.
# Setting tls_use_system_certs to false prevents falling back to system roots.
default jwks_ca := {}

jwks_ca := {
	"tls_ca_cert_file": data.identity.caFile,
	"tls_use_system_certs": false,
} if {
	is_string(data.identity.caFile)
	data.identity.caFile != ""
}
