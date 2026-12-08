// Package app contains the agent's use cases. It depends only on domain types
// and the port interfaces declared here — no framework imports.
//
// Port implementations:
//   - WorkloadManager → internal/executor
//   - SpecStore       → internal/reconciler (k8s CRD adapter)
//   - RouteTable      → internal/executor
//
// Wired together by cmd/agent/main.go (the composition root).
package app

import (
	"context"

	"github.com/allodium-co/dataplane/internal/domain"
)

type WorkloadManager interface {
	// WarehouseIDs is every warehouse that has a Deployment, ready or not.
	WarehouseIDs(ctx context.Context) []string
	// WarehousePhase is the observed phase of a warehouse. PhaseError with no
	// error means the warehouse cannot serve as it is, because its
	// coordinator keeps crashing or never became ready, and the message says
	// why; a failed lookup is an error.
	WarehousePhase(ctx context.Context, warehouseID string) (domain.Phase, string, error)
	EnsureWarehouseRunning(ctx context.Context, spec domain.WarehouseSpec) error
	EnsureWarehouseStopped(ctx context.Context, warehouseID string) error
	// WarehouseConfigStale reports whether a running warehouse was created from
	// a different rendering than the agent would produce for spec now. False,
	// with no error, when the warehouse does not exist. An error wrapping
	// domain.ErrInvalidSpec means the spec itself was refused; any other
	// means the check could not run.
	WarehouseConfigStale(ctx context.Context, spec domain.WarehouseSpec) (bool, error)

	// SparkClusterIDs is every Spark cluster that has a Deployment, ready or
	// not.
	SparkClusterIDs(ctx context.Context) []string
	// SparkClusterPhase is the observed phase of a Spark cluster. PhaseError
	// with no error means the cluster cannot serve as it is, because its
	// driver keeps crashing or never became ready, and the message says why;
	// a failed lookup is an error. It takes the spec because a ready driver
	// is read against the executors the spec asks for: when the executor
	// quota has no room for the missing ones, the message says so, with the
	// phase starting while the cluster has none and running otherwise.
	SparkClusterPhase(ctx context.Context, spec domain.SparkClusterSpec) (domain.Phase, string, error)
	EnsureSparkClusterRunning(ctx context.Context, spec domain.SparkClusterSpec) error
	EnsureSparkClusterStopped(ctx context.Context, clusterID string) error
	// SparkClusterConfigStale reports whether a running Spark cluster was
	// created from a different rendering than the agent would produce for spec
	// now. False, with no error, when the cluster does not exist. An error
	// wrapping domain.ErrInvalidSpec means the spec itself was refused, and
	// domain.ErrSparkUnavailable that Spark is switched off; any other means
	// the check could not run.
	SparkClusterConfigStale(ctx context.Context, spec domain.SparkClusterSpec) (bool, error)

	// ToolSessionIDs is every tool session that has a pod, ready or not.
	ToolSessionIDs(ctx context.Context) []string
	// ToolSessionPhase is the observed phase of a session. PhaseError with
	// no error means the session cannot serve as it is, because its pod has
	// ended or its Service is missing, and the message says which; a failed
	// lookup is an error.
	ToolSessionPhase(ctx context.Context, sessionID string) (domain.Phase, string, error)
	// EnsureToolSessionRunning creates the session's pod and Service, and the
	// owner's volume for the tool if they have none.
	EnsureToolSessionRunning(ctx context.Context, spec domain.ToolSessionSpec) error
	// EnsureToolSessionStopped removes the session's pod and Service and
	// keeps the owner's volume.
	EnsureToolSessionStopped(ctx context.Context, sessionID string) error
	// ToolSessionActivity is what the data plane observed of each running
	// tool session's use, by session ID. A session missing from the map has
	// no reading this pass and is not stopped for idleness. An error means
	// the gateway's activity could not be read, and no session is stopped
	// for idleness this pass.
	ToolSessionActivity(ctx context.Context) (map[string]domain.ToolSessionActivity, error)

	// GatewayMachineStatus is what the gateway's ready pods observed about
	// machine clients: their public signing keys and each service account's
	// last use. A pod that does not answer is left out; an error means none
	// answered.
	GatewayMachineStatus(ctx context.Context) (domain.GatewayMachineStatus, error)
}

type SpecStore interface {
	Get(ctx context.Context) (*domain.ClusterSpec, error)
	// ObservedStatus is the status the last PatchStatus wrote, which is how
	// what one agent decided outlives it into the next.
	ObservedStatus(ctx context.Context) (*domain.ClusterStatus, error)
	PatchStatus(ctx context.Context, status domain.ClusterStatus) error
	// Watch calls onChange whenever the ClusterSpec changes; caller should re-read via Get.
	Watch(ctx context.Context, onChange func()) error
}

// RouteTable keeps the browser gateway's routes in step with the warehouses
// that exist in the cluster. It derives from cluster state, not from the
// ClusterSpec, so it can heal even when the spec cannot be read.
type RouteTable interface {
	SyncWarehouseRoutes(ctx context.Context) error
	// WarehouseRouted reports whether every gateway replica serving traffic
	// routes the warehouse.
	WarehouseRouted(ctx context.Context, warehouseID string) (bool, error)
}
