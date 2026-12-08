package domain

import "strings"

// warehouseHostPrefix is the leftmost label's prefix of every warehouse's
// public hostname, wh-<id>.<domain>, as the gateway's Envoy routes it. It
// mirrors the route builder's constant rather than importing it, which
// would pull the agent's domain into the gateway's.
const warehouseHostPrefix = "wh-"

// IsWarehouseHost reports whether host, as a Host header carries it, names a
// warehouse: its leftmost label, in lower case and without a port or a
// trailing dot, starts with wh-.
//
// The DPoP path is not told the warehouse domain, so it matches the prefix
// alone, and that generosity is safe for the check it guards. A host that
// matches needlessly is one Envoy has no warehouse route for, so refusing it
// refuses nothing that could have reached a warehouse; and the hosts that
// must stay open to every user, the catalog's, the query log's and the tool
// and identity hosts (t-<id>, k-<id>), never start with wh-.
func IsWarehouseHost(host string) bool {
	label, _, _ := strings.Cut(bareHost(host), ".")
	return strings.HasPrefix(label, warehouseHostPrefix)
}

// CheckComputeRole refuses a request to a warehouse host whose token does not
// let its holder run queries (AccessToken.UsesCompute). Every other host is
// left alone: browsing the catalog and reading one's own query history need
// no compute role. It runs only on a verified token, so a caller without
// valid credentials is challenged for them rather than told about roles.
func CheckComputeRole(req Request, token AccessToken) error {
	if !IsWarehouseHost(req.Host) || token.UsesCompute() {
		return nil
	}
	return NewError(ReasonComputeRoleRequired, "warehouse access needs a compute role in allodium_roles")
}
