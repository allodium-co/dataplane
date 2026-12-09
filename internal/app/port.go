package app

import (
	"context"

	"github.com/allodium-co/dataplane/internal/domain"
)

type WorkloadManager interface {
	WarehouseIDs(ctx context.Context) []string
	WarehousePhase(ctx context.Context, warehouseID string) (domain.Phase, string, error)
	EnsureWarehouseRunning(ctx context.Context, spec domain.WarehouseSpec) error
	EnsureWarehouseStopped(ctx context.Context, warehouseID string) error
	WarehouseConfigStale(ctx context.Context, spec domain.WarehouseSpec) (bool, error)

	SparkClusterIDs(ctx context.Context) []string
	SparkClusterPhase(ctx context.Context, spec domain.SparkClusterSpec) (domain.Phase, string, error)
	EnsureSparkClusterRunning(ctx context.Context, spec domain.SparkClusterSpec) error
	EnsureSparkClusterStopped(ctx context.Context, clusterID string) error
	SparkClusterConfigStale(ctx context.Context, spec domain.SparkClusterSpec) (bool, error)

	ToolSessionIDs(ctx context.Context) []string
	ToolSessionPhase(ctx context.Context, sessionID string) (domain.Phase, string, error)
	EnsureToolSessionRunning(ctx context.Context, spec domain.ToolSessionSpec) error
	EnsureToolSessionStopped(ctx context.Context, sessionID string) error
	ToolSessionActivity(ctx context.Context) (map[string]domain.ToolSessionActivity, error)

	GatewayMachineStatus(ctx context.Context) (domain.GatewayMachineStatus, error)
}

type SpecStore interface {
	Get(ctx context.Context) (*domain.ClusterSpec, error)
	ObservedStatus(ctx context.Context) (*domain.ClusterStatus, error)
	PatchStatus(ctx context.Context, status domain.ClusterStatus) error
	Watch(ctx context.Context, onChange func()) error
}

type RouteTable interface {
	SyncWarehouseRoutes(ctx context.Context) error
	WarehouseRouted(ctx context.Context, warehouseID string) (bool, error)
}
