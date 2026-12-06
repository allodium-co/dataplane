# The access policy every Trino warehouse coordinator consults, through
# Trino's built-in OPA access-control plugin and an OPA sidecar on loopback.
# Trino POSTs {"input": ...} to /v1/data/allodium/trino/<rule> for each check:
# `allow` for a single check, `batch` to filter a list (catalogs, schemas,
# tables, columns, functions, queries), `rowFilters` and `batchColumnMasks`
# while planning a query.
#
# It reproduces Trino's `default` system access control: everything is
# allowed except impersonating a user and writing system information (node
# shutdown). It is not where object access is decided: Polaris decides which
# catalog objects a user may read and change, whatever this policy allows.
#
# `deny` is the extension point: a reason added there refuses the single
# check and, through `batch`, filters the item out of a list.
#
# Trino fails closed: when OPA errors, returns no result, or is unreachable,
# the check fails and so does the query. So every rule Trino reads must stay
# defined for any input, and nothing here may echo the input or the token
# into a result or a log (there is no `print`).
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

# No row filters and no column masks yet. Both must still evaluate to an
# empty list rather than be undefined: Trino refuses a column-mask response
# without a result, which would fail every query. The rules below keep both
# defined through an empty placeholder; rules added beside them add filters
# or masks.
rowFilters contains filter if {
	some filter in no_rules
}

batchColumnMasks contains mask if {
	some mask in no_rules
}

no_rules := set()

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
# not-before all check out. data.identity is the tenant's identity provider,
# loaded from a data file; without it (authentication off) nothing verifies.
# A token that is malformed or fails a check leaves `claims` undefined, never
# an error that would make the decision undefined.
claims := payload if {
	token := input.context.identity.extraCredentials.token
	is_string(token)
	[header, _, _] := io.jwt.decode(token)
	constraints := {
		"cert": verification_key(header),
		"iss": data.identity.issuer,
		"aud": data.identity.audience,
	}
	[valid, _, payload] := io.jwt.decode_verify(token, constraints)
	valid
}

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

# The CA bundle that signs the JWKS endpoint's certificate, when one is
# configured; otherwise OPA trusts the system roots.
default jwks_ca := {}

jwks_ca := {"tls_ca_cert_file": data.identity.caFile} if {
	is_string(data.identity.caFile)
	data.identity.caFile != ""
}
