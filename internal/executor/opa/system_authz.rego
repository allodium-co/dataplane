# The authorization policy of the coordinator's OPA sidecar itself, which it
# runs with --authorization=basic: OPA evaluates data.system.authz.allow for
# every HTTP request it serves, on the API and the diagnostic listener alike,
# and answers 401 unless it is true. The input carries the request's method,
# its path as segments, its query parameters and headers, and for a decision
# query its body too, which holds the user's token: the rules below read only
# the method, path and parameters, and nothing here logs.
#
# The API listens on the pod's loopback, which keeps other pods out but not
# the other containers of the coordinator pod. Unchecked, the API lets any of
# them replace the policy (PUT /v1/policies), rewrite its data (PUT or PATCH
# /v1/data), or read every document, the identity data and this policy
# included. So only Trino's decision queries are allowed: a POST to one of the
# four rules Trino's OPA plugin asks for. Nothing can write a policy or a
# document over the API, and no other document can be read, not even another
# rule of the access policy.
#
# A query parameter is refused too: Trino sends none, and explain or
# instrument would return the evaluation's trace, with the documents it read.
package system.authz

# The rules of package allodium.trino that Trino's OPA plugin queries.
decision_rules := {"allow", "batch", "rowFilters", "batchColumnMasks"}

default allow := false

allow if {
	input.method == "POST"
	input.params == {}
	some rule in decision_rules
	input.path == ["v1", "data", "allodium", "trino", rule]
}

# The kubelet's readiness and liveness probes, on the diagnostic listener.
# /health says only whether OPA is serving; /health?bundles says whether it
# has also activated its bundles, which readiness asks when the access rules
# arrive as one, so the coordinator takes no query before it has them. Both
# answer with a status and nothing read from a document.
health_params := [{}, {"bundles": [""]}]

allow if {
	input.method == "GET"
	input.params in health_params
	input.path == ["health"]
}
