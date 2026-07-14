package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/contract/clusterspec"
)

// --- mock ports ---

type mockSpecStore struct {
	spec     domain.ClusterSpec
	getErr   error
	patchErr error
	watchErr error

	patchedStatus domain.ClusterStatus
	watchCalled   bool
}

func (m *mockSpecStore) Get(_ context.Context) (*domain.ClusterSpec, error) {
	return &m.spec, m.getErr
}

func (m *mockSpecStore) PatchStatus(_ context.Context, status domain.ClusterStatus) error {
	m.patchedStatus = status
	return m.patchErr
}

func (m *mockSpecStore) Watch(_ context.Context, onChange func()) error {
	m.watchCalled = true
	return m.watchErr
}

type mockWorkload struct {
	warehousePhases        map[string]clusterspec.Phase
	warehousePhaseErr      error
	runningWarehouseIDs    []string
	ensureWarehouseRunErr  error
	ensureWarehouseStopErr error
	startedWarehouseIDs    []string
	stoppedWarehouseIDs    []string

	scPhases        map[string]clusterspec.Phase
	scPhaseErr      error
	runningScIDs    []string
	ensureScRunErr  error
	ensureScStopErr error
	startedScIDs    []string
	stoppedScIDs    []string
}

func (m *mockWorkload) RunningWarehouseIDs(_ context.Context) []string {
	return m.runningWarehouseIDs
}
func (m *mockWorkload) WarehousePhase(_ context.Context, id string) (clusterspec.Phase, error) {
	if m.warehousePhaseErr != nil {
		return clusterspec.PhaseError, m.warehousePhaseErr
	}
	if m.warehousePhases != nil {
		return m.warehousePhases[id], nil
	}
	return clusterspec.PhaseStopped, nil
}
func (m *mockWorkload) EnsureWarehouseRunning(_ context.Context, w domain.WarehouseSpec) error {
	m.startedWarehouseIDs = append(m.startedWarehouseIDs, w.ID)
	return m.ensureWarehouseRunErr
}
func (m *mockWorkload) EnsureWarehouseStopped(_ context.Context, id string) error {
	m.stoppedWarehouseIDs = append(m.stoppedWarehouseIDs, id)
	return m.ensureWarehouseStopErr
}
func (m *mockWorkload) RunningSparkClusterIDs(_ context.Context) []string {
	return m.runningScIDs
}
func (m *mockWorkload) SparkClusterPhase(_ context.Context, id string) (clusterspec.Phase, error) {
	if m.scPhaseErr != nil {
		return clusterspec.PhaseError, m.scPhaseErr
	}
	if m.scPhases != nil {
		return m.scPhases[id], nil
	}
	return clusterspec.PhaseStopped, nil
}
func (m *mockWorkload) EnsureSparkClusterRunning(_ context.Context, c domain.SparkClusterSpec) error {
	m.startedScIDs = append(m.startedScIDs, c.ID)
	return m.ensureScRunErr
}
func (m *mockWorkload) EnsureSparkClusterStopped(_ context.Context, id string) error {
	m.stoppedScIDs = append(m.stoppedScIDs, id)
	return m.ensureScStopErr
}

func newReconciler(store *mockSpecStore, workload *mockWorkload) *Reconciler {
	return NewReconciler(ReconcilerConfig{AgentVersion: "test"}, store, workload)
}

// --- error handling ---

func TestReconcile_GetSpecError(t *testing.T) {
	store := &mockSpecStore{getErr: errors.New("CRD not found")}
	wl := &mockWorkload{}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	// No workload calls and no status patch when spec read fails.
	if len(wl.startedWarehouseIDs) != 0 || len(wl.startedScIDs) != 0 {
		t.Error("no workload action expected when spec read fails")
	}
	if store.patchedStatus.AgentVersion != "" || store.patchedStatus.LastReconcileTime != "" {
		t.Error("no status patch expected when spec read fails")
	}
}

func TestReconcile_PatchStatusError(t *testing.T) {
	store := &mockSpecStore{
		spec:     domain.ClusterSpec{},
		patchErr: errors.New("k8s write failed"),
	}
	wl := &mockWorkload{}
	r := newReconciler(store, wl)
	// Should not panic — patch failure is logged and swallowed.
	r.reconcile(context.Background())
}

// --- watch-driven reconcile cycle ---

func TestWatchAndReconcile_TriggersReconcileOnChange(t *testing.T) {
	store := &mockSpecStore{
		spec: domain.ClusterSpec{
			Warehouses: []domain.WarehouseSpec{{ID: "abc123", Profile: "s"}},
		},
	}
	// Watch mock: call onChange once, then return to end the loop.
	store2 := &watchOnceStore{mockSpecStore: store}
	wl := &mockWorkload{warehousePhases: map[string]clusterspec.Phase{"abc123": clusterspec.PhaseStopped}}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	r := NewReconciler(ReconcilerConfig{AgentVersion: "test"}, store2, wl)
	// watchAndReconcile returns after Watch closes, so this doesn't block forever.
	_ = r.watchAndReconcile(ctx)

	if len(wl.startedWarehouseIDs) != 1 {
		t.Error("expected EnsureWarehouseRunning triggered by watch change")
	}
}

// watchOnceStore calls onChange once then returns nil (closes the watch stream).
type watchOnceStore struct {
	*mockSpecStore
}

func (w *watchOnceStore) Watch(_ context.Context, onChange func()) error {
	onChange()
	return nil
}

// --- warehouse reconcile tests ---

func TestReconcileWarehouse_StartsWhenStopped(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		Warehouses: []domain.WarehouseSpec{{ID: "abc123", Name: "prod", Profile: "s"}},
	}}
	wl := &mockWorkload{warehousePhases: map[string]clusterspec.Phase{"abc123": clusterspec.PhaseStopped}}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if len(wl.startedWarehouseIDs) != 1 || wl.startedWarehouseIDs[0] != "abc123" {
		t.Errorf("expected warehouse abc123 to be started, got %v", wl.startedWarehouseIDs)
	}
	if len(store.patchedStatus.Warehouses) != 1 {
		t.Fatalf("expected 1 warehouse status, got %d", len(store.patchedStatus.Warehouses))
	}
	if store.patchedStatus.Warehouses[0].Phase != clusterspec.PhaseRunning {
		t.Errorf("warehouse phase: want Running, got %q", store.patchedStatus.Warehouses[0].Phase)
	}
}

func TestReconcileWarehouse_NoOpWhenAlreadyRunning(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		Warehouses: []domain.WarehouseSpec{{ID: "abc123", Name: "prod", Profile: "s"}},
	}}
	wl := &mockWorkload{warehousePhases: map[string]clusterspec.Phase{"abc123": clusterspec.PhaseRunning}}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if len(wl.startedWarehouseIDs) != 0 {
		t.Errorf("expected no start calls, got %v", wl.startedWarehouseIDs)
	}
	if store.patchedStatus.Warehouses[0].Phase != clusterspec.PhaseRunning {
		t.Errorf("warehouse phase: want Running, got %q", store.patchedStatus.Warehouses[0].Phase)
	}
}

func TestReconcileWarehouse_PendingWhenStarting(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		Warehouses: []domain.WarehouseSpec{{ID: "abc123", Profile: "s"}},
	}}
	wl := &mockWorkload{warehousePhases: map[string]clusterspec.Phase{"abc123": clusterspec.PhaseStarting}}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if len(wl.startedWarehouseIDs) != 0 {
		t.Errorf("expected no start calls for starting warehouse, got %v", wl.startedWarehouseIDs)
	}
	if store.patchedStatus.Warehouses[0].Phase != clusterspec.PhaseStarting {
		t.Errorf("warehouse phase: want starting, got %q", store.patchedStatus.Warehouses[0].Phase)
	}
}

func TestReconcileWarehouse_StopsRemovedWarehouse(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		Warehouses: []domain.WarehouseSpec{{ID: "new-wh", Profile: "s"}},
	}}
	wl := &mockWorkload{
		warehousePhases:     map[string]clusterspec.Phase{"new-wh": clusterspec.PhaseStopped},
		runningWarehouseIDs: []string{"old-wh"},
	}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if len(wl.stoppedWarehouseIDs) != 1 || wl.stoppedWarehouseIDs[0] != "old-wh" {
		t.Errorf("expected old-wh to be stopped, got %v", wl.stoppedWarehouseIDs)
	}
	if len(wl.startedWarehouseIDs) != 1 || wl.startedWarehouseIDs[0] != "new-wh" {
		t.Errorf("expected new-wh to be started, got %v", wl.startedWarehouseIDs)
	}
}

func TestReconcileWarehouse_ErrorPhaseOnPhaseCheckFailure(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		Warehouses: []domain.WarehouseSpec{{ID: "abc123", Profile: "s"}},
	}}
	wl := &mockWorkload{warehousePhaseErr: errors.New("k8s unavailable")}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if store.patchedStatus.Warehouses[0].Phase != clusterspec.PhaseError {
		t.Errorf("warehouse phase: want Error, got %q", store.patchedStatus.Warehouses[0].Phase)
	}
}

func TestReconcileWarehouse_ErrorPhaseOnStartFailure(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		Warehouses: []domain.WarehouseSpec{{ID: "abc123", Profile: "s"}},
	}}
	wl := &mockWorkload{
		warehousePhases:       map[string]clusterspec.Phase{"abc123": clusterspec.PhaseStopped},
		ensureWarehouseRunErr: errors.New("quota exceeded"),
	}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if store.patchedStatus.Warehouses[0].Phase != clusterspec.PhaseError {
		t.Errorf("warehouse phase: want Error, got %q", store.patchedStatus.Warehouses[0].Phase)
	}
	if store.patchedStatus.Warehouses[0].Message == "" {
		t.Error("expected error message to be set")
	}
}

func TestReconcileWarehouse_EmptySpecNoOp(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{}}
	wl := &mockWorkload{}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if len(wl.startedWarehouseIDs) != 0 || len(wl.stoppedWarehouseIDs) != 0 {
		t.Error("expected no warehouse actions when spec has no warehouses")
	}
	if len(store.patchedStatus.Warehouses) != 0 {
		t.Errorf("expected no warehouse statuses, got %v", store.patchedStatus.Warehouses)
	}
}

// --- spark cluster reconcile tests ---

func TestReconcileSparkCluster_StartsWhenStopped(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		SparkClusters: []domain.SparkClusterSpec{{ID: "sc-001", Name: "analytics"}},
	}}
	wl := &mockWorkload{scPhases: map[string]clusterspec.Phase{"sc-001": clusterspec.PhaseStopped}}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if len(wl.startedScIDs) != 1 || wl.startedScIDs[0] != "sc-001" {
		t.Errorf("expected sc-001 to be started, got %v", wl.startedScIDs)
	}
	if len(store.patchedStatus.SparkClusters) != 1 {
		t.Fatalf("expected 1 spark cluster status, got %d", len(store.patchedStatus.SparkClusters))
	}
	if store.patchedStatus.SparkClusters[0].Phase != clusterspec.PhaseRunning {
		t.Errorf("spark cluster phase: want Running, got %q", store.patchedStatus.SparkClusters[0].Phase)
	}
}

func TestReconcileSparkCluster_NoOpWhenAlreadyRunning(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		SparkClusters: []domain.SparkClusterSpec{{ID: "sc-001"}},
	}}
	wl := &mockWorkload{scPhases: map[string]clusterspec.Phase{"sc-001": clusterspec.PhaseRunning}}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if len(wl.startedScIDs) != 0 {
		t.Errorf("expected no start calls, got %v", wl.startedScIDs)
	}
	if store.patchedStatus.SparkClusters[0].Phase != clusterspec.PhaseRunning {
		t.Errorf("spark cluster phase: want Running, got %q", store.patchedStatus.SparkClusters[0].Phase)
	}
}

func TestReconcileSparkCluster_PendingWhenStarting(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		SparkClusters: []domain.SparkClusterSpec{{ID: "sc-001"}},
	}}
	wl := &mockWorkload{scPhases: map[string]clusterspec.Phase{"sc-001": clusterspec.PhaseStarting}}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if len(wl.startedScIDs) != 0 {
		t.Errorf("expected no start calls for starting cluster, got %v", wl.startedScIDs)
	}
	if store.patchedStatus.SparkClusters[0].Phase != clusterspec.PhaseStarting {
		t.Errorf("spark cluster phase: want starting, got %q", store.patchedStatus.SparkClusters[0].Phase)
	}
}

func TestReconcileSparkCluster_StopsRemovedCluster(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		SparkClusters: []domain.SparkClusterSpec{{ID: "new-sc"}},
	}}
	wl := &mockWorkload{
		scPhases:     map[string]clusterspec.Phase{"new-sc": clusterspec.PhaseStopped},
		runningScIDs: []string{"old-sc"},
	}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if len(wl.stoppedScIDs) != 1 || wl.stoppedScIDs[0] != "old-sc" {
		t.Errorf("expected old-sc to be stopped, got %v", wl.stoppedScIDs)
	}
	if len(wl.startedScIDs) != 1 || wl.startedScIDs[0] != "new-sc" {
		t.Errorf("expected new-sc to be started, got %v", wl.startedScIDs)
	}
}

func TestReconcileSparkCluster_ErrorPhaseOnPhaseCheckFailure(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		SparkClusters: []domain.SparkClusterSpec{{ID: "sc-001"}},
	}}
	wl := &mockWorkload{scPhaseErr: errors.New("k8s unavailable")}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if store.patchedStatus.SparkClusters[0].Phase != clusterspec.PhaseError {
		t.Errorf("spark cluster phase: want Error, got %q", store.patchedStatus.SparkClusters[0].Phase)
	}
}

func TestReconcileSparkCluster_ErrorPhaseOnStartFailure(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		SparkClusters: []domain.SparkClusterSpec{{ID: "sc-001"}},
	}}
	wl := &mockWorkload{
		scPhases:       map[string]clusterspec.Phase{"sc-001": clusterspec.PhaseStopped},
		ensureScRunErr: errors.New("image pull failed"),
	}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if store.patchedStatus.SparkClusters[0].Phase != clusterspec.PhaseError {
		t.Errorf("spark cluster phase: want Error, got %q", store.patchedStatus.SparkClusters[0].Phase)
	}
	if store.patchedStatus.SparkClusters[0].Message == "" {
		t.Error("expected error message to be set")
	}
}

func TestReconcileSparkCluster_EmptySpecNoOp(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{}}
	wl := &mockWorkload{}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	if len(wl.startedScIDs) != 0 || len(wl.stoppedScIDs) != 0 {
		t.Error("expected no spark cluster actions when spec has no clusters")
	}
	if len(store.patchedStatus.SparkClusters) != 0 {
		t.Errorf("expected no spark cluster statuses, got %v", store.patchedStatus.SparkClusters)
	}
}

// --- status always carries agent version and timestamp ---

func TestReconcile_StatusCarriesAgentVersion(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{}}
	wl := &mockWorkload{}
	r := NewReconciler(ReconcilerConfig{AgentVersion: "v1.2.3"}, store, wl)
	r.reconcile(context.Background())

	if store.patchedStatus.AgentVersion != "v1.2.3" {
		t.Errorf("agent version: want v1.2.3, got %q", store.patchedStatus.AgentVersion)
	}
	if store.patchedStatus.LastReconcileTime == "" {
		t.Error("expected LastReconcileTime to be set")
	}
	_, err := time.Parse(time.RFC3339, store.patchedStatus.LastReconcileTime)
	if err != nil {
		t.Errorf("LastReconcileTime not RFC3339: %v", err)
	}
}
