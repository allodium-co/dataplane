package domain

import "github.com/allodium-co/contract/clusterspec"

// The desired-state and status schema is defined once in the shared contract
// (platform-contract/clusterspec) so it cannot drift from the control plane.
// These aliases keep the agent's domain vocabulary while pointing at the single
// source of truth; the CRD JSON the agent reads/writes is exactly these types.
type (
	// ClusterSpec is the compute desired state declared in the ClusterSpec CRD:
	// the named Trino warehouses and Spark clusters the tenant has deployed. Only
	// compute shape is permitted here — no table, schema, or query-result fields
	// (boundary invariant, T1). There is no always-on default compute.
	ClusterSpec = clusterspec.ClusterSpec

	ClusterStatus      = clusterspec.ClusterStatus
	WarehouseStatus    = clusterspec.WarehouseStatus
	SparkClusterStatus = clusterspec.SparkClusterStatus

	// Phase is the typed lifecycle phase for compute workloads.
	Phase = clusterspec.Phase
)
