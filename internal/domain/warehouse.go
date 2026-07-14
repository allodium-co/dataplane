package domain

import "github.com/allodium-co/contract/clusterspec"

// WarehouseSpec is the constrained compute schema the control plane may send to
// start a Trino warehouse. Defined in the shared contract (single source of
// truth); Validate() is the agent's defense against a malformed control plane
// (architecture test T2).
type WarehouseSpec = clusterspec.WarehouseSpec
