package system.authz_test

import data.system.authz

request(method, path) := {"method": method, "path": path, "params": {}, "headers": {}}

decision_path(rule) := ["v1", "data", "allodium", "trino", rule]

decision_rules := ["allow", "batch", "rowFilters", "batchColumnMasks"]

# --- Allowed: Trino's decision queries and the kubelet's probes. ---

test_decision_queries_allowed if {
	every rule in decision_rules {
		authz.allow with input as request("POST", decision_path(rule))
	}
}

test_health_probe_allowed if {
	authz.allow with input as request("GET", ["health"])
}

# The readiness probe's /health?bundles: OPA parses a bare parameter as one
# empty value.
test_health_bundles_probe_allowed if {
	authz.allow with input as object.union(request("GET", ["health"]), {"params": {"bundles": [""]}})
}

# --- Refused: anything else. ---

test_decision_paths_refused_by_other_methods if {
	every rule in decision_rules {
		every method in ["GET", "PUT", "PATCH", "DELETE"] {
			not authz.allow with input as request(method, decision_path(rule))
		}
	}
}

test_decision_query_with_parameters_refused if {
	every params in [{"explain": ["full"]}, {"instrument": ["true"]}, {"metrics": ["true"]}, {"provenance": ["true"]}] {
		not authz.allow with input as object.union(request("POST", decision_path("allow")), {"params": params})
	}
}

test_other_rules_refused if {
	not authz.allow with input as request("POST", decision_path("groups"))
	not authz.allow with input as request("POST", decision_path("deny"))
	not authz.allow with input as request("POST", ["v1", "data", "allodium", "trino"])
	not authz.allow with input as request("POST", ["v1", "data", "allodium", "trino", "allow", "x"])
}

test_other_documents_refused if {
	not authz.allow with input as request("POST", ["v1", "data"])
	not authz.allow with input as request("GET", ["v1", "data"])
	not authz.allow with input as request("POST", ["v1", "data", "identity"])
	not authz.allow with input as request("GET", ["v1", "data", "identity"])
	not authz.allow with input as request("POST", ["v1", "data", "system", "authz", "allow"])
	not authz.allow with input as request("GET", ["v1", "data", "system", "authz"])
}

test_writes_refused if {
	not authz.allow with input as request("PUT", ["v1", "policies", "x"])
	not authz.allow with input as request("DELETE", ["v1", "policies", "x"])
	not authz.allow with input as request("PUT", ["v1", "data", "allodium", "trino"])
	not authz.allow with input as request("PATCH", ["v1", "data", "identity"])
	not authz.allow with input as request("PUT", ["v1", "data", "identity"])
	not authz.allow with input as request("DELETE", ["v1", "data", "identity"])
}

test_reads_and_ad_hoc_queries_refused if {
	not authz.allow with input as request("GET", ["v1", "policies"])
	not authz.allow with input as request("GET", ["v1", "policies", "x"])
	not authz.allow with input as request("POST", ["v1", "query"])
	not authz.allow with input as request("GET", ["v1", "query"])
	not authz.allow with input as request("POST", ["v1", "compile"])
	not authz.allow with input as request("POST", [])
	not authz.allow with input as request("GET", ["v1", "config"])
	not authz.allow with input as request("GET", ["v1", "status"])
	not authz.allow with input as request("GET", ["metrics"])
}

test_health_refused_otherwise if {
	not authz.allow with input as request("POST", ["health"])
	not authz.allow with input as request("POST", ["health"])
		with input.params as {"bundles": [""]}
	every params in [
		{"bundles": ["true"]},
		{"bundles": ["", ""]},
		{"bundles": []},
		{"bundles": [""], "x": [""]},
		{"plugins": [""]},
		{"bundles": [""], "plugins": [""]},
		{"exclude-plugin": ["bundles"]},
	] {
		not authz.allow with input as object.union(request("GET", ["health"]), {"params": params})
	}
	not authz.allow with input as request("GET", ["health", "ready"])
	not authz.allow with input as object.union(request("GET", ["health", "ready"]), {"params": {"bundles": [""]}})
}

test_empty_input_refused if {
	not authz.allow with input as {}
}
