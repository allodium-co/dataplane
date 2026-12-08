package domain

import (
	"maps"
	"slices"
	"strings"

	"github.com/allodium-co/contract/clusterspec"
)

// GatewayMachineStatus is what the auth gateway observed about the machine
// clients it serves, merged across its pods: the public keys it signs its
// identity-provider client assertions with, and when it last accepted each
// service account's secret. It holds no secret and no private key; the
// contract's JWK has no member for one.
type GatewayMachineStatus struct {
	// Keys is the gateway's public key set, nil when no pod reported a valid
	// one.
	Keys *clusterspec.JWKS
	// ServiceAccounts is the latest use any pod saw of each account, one
	// entry per client ID, sorted by it. An account no pod has seen used
	// since it started is missing.
	ServiceAccounts []clusterspec.ServiceAccountStatus
}

// ServiceAccountUse is the latest use seen of each service account, by
// client ID.
type ServiceAccountUse map[string]clusterspec.ServiceAccountStatus

// Observe keeps u unless a later use of the same account is already held,
// so a reading never moves an account's last use backwards.
func (m ServiceAccountUse) Observe(u clusterspec.ServiceAccountStatus) {
	if cur, ok := m[u.ClientID]; !ok || u.LastUsedAt.After(cur.LastUsedAt) {
		m[u.ClientID] = u
	}
}

// Sorted is every held use, sorted by client ID, so a status built from it
// does not change with map order.
func (m ServiceAccountUse) Sorted() []clusterspec.ServiceAccountStatus {
	return slices.SortedFunc(maps.Values(m), func(a, b clusterspec.ServiceAccountStatus) int {
		return strings.Compare(a.ClientID, b.ClientID)
	})
}
