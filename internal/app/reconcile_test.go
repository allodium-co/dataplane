package app

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

type mockSpecStore struct {
	spec     domain.ClusterSpec
	getErr   error
	patchErr error
	watchErr error

	patchedStatus domain.ClusterStatus
	patchCalls    int
	watchCalled   bool
	getCalls      int

	observed      domain.ClusterStatus
	observedErr   error
	observedCalls int

	mu       sync.Mutex
	watchers []func()
}

func (m *mockSpecStore) Get(_ context.Context) (*domain.ClusterSpec, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.getCalls++
	spec := m.spec
	return &spec, m.getErr
}

func (m *mockSpecStore) ObservedStatus(_ context.Context) (*domain.ClusterStatus, error) {
	m.observedCalls++
	if m.observedErr != nil {
		return nil, m.observedErr
	}
	return &m.observed, nil
}

func (m *mockSpecStore) PatchStatus(_ context.Context, status domain.ClusterStatus) error {
	m.patchCalls++
	m.patchedStatus = status
	if m.patchErr != nil {
		return m.patchErr
	}
	if status.GatewayKeys == nil {
		status.GatewayKeys = m.observed.GatewayKeys
	}
	m.observed = status
	return nil
}

func (m *mockSpecStore) Watch(ctx context.Context, onChange func()) error {
	m.mu.Lock()
	m.watchCalled = true
	if m.watchErr != nil {
		m.mu.Unlock()
		return m.watchErr
	}
	m.watchers = append(m.watchers, onChange)
	m.mu.Unlock()
	onChange()
	<-ctx.Done()
	return ctx.Err()
}

func (m *mockSpecStore) setSpec(_ context.Context, spec *domain.ClusterSpec) error {
	m.mu.Lock()
	m.spec = *spec
	watchers := slices.Clone(m.watchers)
	m.mu.Unlock()
	for _, onChange := range watchers {
		onChange()
	}
	return nil
}

func NewMockSpecStoreForConformance(initial *domain.ClusterSpec) (SpecStore, func(context.Context, *domain.ClusterSpec) error) {
	m := &mockSpecStore{spec: *initial}
	return m, m.setSpec
}

type mockWorkload struct {
	warehousePhases        map[string]clusterspec.Phase
	warehouseMessages      map[string]string
	warehousePhaseErr      error
	warehouseIDs           []string
	ensureWarehouseRunErr  error
	ensureWarehouseStopErr error
	startedWarehouseIDs    []string
	stoppedWarehouseIDs    []string
	staleWarehouseIDs      map[string]bool
	warehouseStaleErr      error
	staleCheckedIDs        []string

	scPhases        map[string]clusterspec.Phase
	scMessages      map[string]string
	scPhaseErr      error
	scIDs           []string
	ensureScRunErr  error
	ensureScStopErr error
	startedScIDs    []string
	stoppedScIDs    []string
	staleScIDs      map[string]bool
	scStaleErr      error
	scStaleChecked  []string

	toolIDs           []string
	toolPhases        map[string]clusterspec.Phase
	toolMessages      map[string]string
	toolPhaseErr      error
	ensureToolRunErr  error
	ensureToolStopErr error
	startedToolIDs    []string
	stoppedToolIDs    []string
	toolActivity      map[string]domain.ToolSessionActivity
	toolActivityErr   error
	toolActivityCalls int

	machine      domain.GatewayMachineStatus
	machineErr   error
	machineCalls int
}

func (m *mockWorkload) WarehouseIDs(_ context.Context) []string {
	return m.warehouseIDs
}
func (m *mockWorkload) WarehousePhase(_ context.Context, id string) (clusterspec.Phase, string, error) {
	if m.warehousePhaseErr != nil {
		return clusterspec.PhaseError, "", m.warehousePhaseErr
	}
	if m.warehousePhases != nil {
		return m.warehousePhases[id], m.warehouseMessages[id], nil
	}
	return clusterspec.PhaseStopped, "", nil
}
func (m *mockWorkload) EnsureWarehouseRunning(_ context.Context, w domain.WarehouseSpec) error {
	m.startedWarehouseIDs = append(m.startedWarehouseIDs, w.ID)
	return m.ensureWarehouseRunErr
}
func (m *mockWorkload) EnsureWarehouseStopped(_ context.Context, id string) error {
	m.stoppedWarehouseIDs = append(m.stoppedWarehouseIDs, id)
	return m.ensureWarehouseStopErr
}
func (m *mockWorkload) WarehouseConfigStale(_ context.Context, w domain.WarehouseSpec) (bool, error) {
	m.staleCheckedIDs = append(m.staleCheckedIDs, w.ID)
	if m.warehouseStaleErr != nil {
		return false, m.warehouseStaleErr
	}
	return m.staleWarehouseIDs[w.ID], nil
}
func (m *mockWorkload) SparkClusterIDs(_ context.Context) []string {
	return m.scIDs
}
func (m *mockWorkload) SparkClusterPhase(_ context.Context, c domain.SparkClusterSpec) (clusterspec.Phase, string, error) {
	if m.scPhaseErr != nil {
		return clusterspec.PhaseError, "", m.scPhaseErr
	}
	if m.scPhases != nil {
		return m.scPhases[c.ID], m.scMessages[c.ID], nil
	}
	return clusterspec.PhaseStopped, "", nil
}
func (m *mockWorkload) EnsureSparkClusterRunning(_ context.Context, c domain.SparkClusterSpec) error {
	m.startedScIDs = append(m.startedScIDs, c.ID)
	return m.ensureScRunErr
}
func (m *mockWorkload) EnsureSparkClusterStopped(_ context.Context, id string) error {
	m.stoppedScIDs = append(m.stoppedScIDs, id)
	return m.ensureScStopErr
}
func (m *mockWorkload) SparkClusterConfigStale(_ context.Context, c domain.SparkClusterSpec) (bool, error) {
	m.scStaleChecked = append(m.scStaleChecked, c.ID)
	if m.scStaleErr != nil {
		return false, m.scStaleErr
	}
	return m.staleScIDs[c.ID], nil
}

func (m *mockWorkload) ToolSessionIDs(_ context.Context) []string {
	return m.toolIDs
}
func (m *mockWorkload) ToolSessionPhase(_ context.Context, id string) (clusterspec.Phase, string, error) {
	if m.toolPhaseErr != nil {
		return clusterspec.PhaseError, "", m.toolPhaseErr
	}
	if p, ok := m.toolPhases[id]; ok {
		return p, m.toolMessages[id], nil
	}
	return clusterspec.PhaseStopped, "", nil
}
func (m *mockWorkload) EnsureToolSessionRunning(_ context.Context, s domain.ToolSessionSpec) error {
	m.startedToolIDs = append(m.startedToolIDs, s.ID)
	return m.ensureToolRunErr
}
func (m *mockWorkload) EnsureToolSessionStopped(_ context.Context, id string) error {
	m.stoppedToolIDs = append(m.stoppedToolIDs, id)
	return m.ensureToolStopErr
}
func (m *mockWorkload) ToolSessionActivity(_ context.Context) (map[string]domain.ToolSessionActivity, error) {
	m.toolActivityCalls++
	return m.toolActivity, m.toolActivityErr
}
func (m *mockWorkload) GatewayMachineStatus(_ context.Context) (domain.GatewayMachineStatus, error) {
	m.machineCalls++
	return m.machine, m.machineErr
}

func newReconciler(store *mockSpecStore, workload *mockWorkload) *Reconciler {
	return NewReconciler(ReconcilerConfig{AgentVersion: "test"}, store, workload, nil)
}

func TestReconcile_GetSpecError(t *testing.T) {
	store := &mockSpecStore{getErr: errors.New("CRD not found")}
	wl := &mockWorkload{}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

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

	r := NewReconciler(ReconcilerConfig{AgentVersion: "test"}, store2, wl, nil)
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

type specChangedOnWatchStore struct {
	*mockSpecStore
	changed    domain.ClusterSpec
	afterPatch func()
}

func (s *specChangedOnWatchStore) Watch(ctx context.Context, onChange func()) error {
	_ = s.setSpec(ctx, &s.changed)
	onChange()
	<-ctx.Done()
	return ctx.Err()
}

func (s *specChangedOnWatchStore) PatchStatus(ctx context.Context, status domain.ClusterStatus) error {
	err := s.mockSpecStore.PatchStatus(ctx, status)
	s.afterPatch()
	return err
}

func TestWatchAndReconcile_ReadsTheSpecAfreshOnEachChangeNotification(t *testing.T) {
	store := &specChangedOnWatchStore{
		mockSpecStore: &mockSpecStore{spec: domain.ClusterSpec{Warehouses: []domain.WarehouseSpec{{ID: "wh-before", Profile: "s"}}}},
		changed:       domain.ClusterSpec{Warehouses: []domain.WarehouseSpec{{ID: "wh-after", Profile: "s"}}},
		afterPatch:    func() {},
	}
	wl := &mockWorkload{}
	r := NewReconciler(ReconcilerConfig{AgentVersion: "test"}, store, wl, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r.reconcile(ctx)

	store.afterPatch = cancel
	if err := r.watchAndReconcile(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("watchAndReconcile err = %v, want it to end on the cancel after the notified pass", err)
	}

	if want := []string{"wh-before", "wh-after"}; !slices.Equal(wl.startedWarehouseIDs, want) {
		t.Errorf("started %v, want %v: the pass a change notification caused must act on the changed spec", wl.startedWarehouseIDs, want)
	}
	if got := store.patchedStatus.Warehouses; len(got) != 1 || got[0].ID != "wh-after" {
		t.Errorf("status after the notified pass reports %+v, want only wh-after", got)
	}
}

func TestWatchAndReconcile_ReturnsCtxErrWhenAlreadyCancelled(t *testing.T) {
	store := &mockSpecStore{}
	wl := &mockWorkload{}
	r := newReconciler(store, wl)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := r.watchAndReconcile(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("watchAndReconcile err = %v, want context.Canceled", err)
	}
}

func TestWatchTick_CtxDoneReturnsCtxErr(t *testing.T) {
	r := newReconciler(&mockSpecStore{}, &mockWorkload{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done, err := r.watchTick(ctx, nil, nil, nil)
	if !done || !errors.Is(err, context.Canceled) {
		t.Errorf("watchTick = (%v, %v), want (true, context.Canceled)", done, err)
	}
}

func TestWatchTick_WatchErrReturnsDone(t *testing.T) {
	r := newReconciler(&mockSpecStore{}, &mockWorkload{})
	watchErr := make(chan error, 1)
	wantErr := errors.New("watch closed")
	watchErr <- wantErr

	done, err := r.watchTick(context.Background(), watchErr, nil, nil)
	if !done || err != wantErr {
		t.Errorf("watchTick = (%v, %v), want (true, %v)", done, err, wantErr)
	}
}

// With the context cancelled and the watch already ended, both select cases
// are ready and Go picks one at random; every pick must report the cancel.
func TestWatchTick_WatchEndedAfterCancelReturnsCtxErr(t *testing.T) {
	r := newReconciler(&mockSpecStore{}, &mockWorkload{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	for _, watchResult := range []error{nil, errors.New("read: connection reset")} {
		for i := 0; i < 100; i++ {
			watchErr := make(chan error, 1)
			watchErr <- watchResult

			done, err := r.watchTick(ctx, watchErr, nil, nil)
			if !done || !errors.Is(err, context.Canceled) {
				t.Fatalf("watch ended with %v: watchTick = (%v, %v), want (true, context.Canceled)", watchResult, done, err)
			}
		}
	}
}

func TestWatchTick_ResyncTriggersReconcileAndContinues(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{Warehouses: []domain.WarehouseSpec{{ID: "abc123"}}}}
	wl := &mockWorkload{warehousePhases: map[string]clusterspec.Phase{"abc123": clusterspec.PhaseStopped}}
	r := newReconciler(store, wl)
	resyncC := make(chan time.Time, 1)
	resyncC <- time.Now()

	done, err := r.watchTick(context.Background(), nil, nil, resyncC)
	if done || err != nil {
		t.Errorf("watchTick = (%v, %v), want (false, nil)", done, err)
	}
	if len(wl.startedWarehouseIDs) != 1 {
		t.Error("expected resync tick to trigger a reconcile")
	}
}

func TestWatchTick_ReconcileChTriggersReconcileAndContinues(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{Warehouses: []domain.WarehouseSpec{{ID: "abc123"}}}}
	wl := &mockWorkload{warehousePhases: map[string]clusterspec.Phase{"abc123": clusterspec.PhaseStopped}}
	r := newReconciler(store, wl)
	reconcileCh := make(chan struct{}, 1)
	reconcileCh <- struct{}{}

	done, err := r.watchTick(context.Background(), nil, reconcileCh, nil)
	if done || err != nil {
		t.Errorf("watchTick = (%v, %v), want (false, nil)", done, err)
	}
	if len(wl.startedWarehouseIDs) != 1 {
		t.Error("expected a queued change to trigger a reconcile")
	}
}

func TestWatchTick_TriggerReconcilesAndContinues(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{Warehouses: []domain.WarehouseSpec{{ID: "abc123"}}}}
	wl := &mockWorkload{warehousePhases: map[string]clusterspec.Phase{"abc123": clusterspec.PhaseStopped}}
	r := newReconciler(store, wl)
	r.Trigger()

	done, err := r.watchTick(context.Background(), nil, nil, nil)
	if done || err != nil {
		t.Errorf("watchTick = (%v, %v), want (false, nil)", done, err)
	}
	if len(wl.startedWarehouseIDs) != 1 {
		t.Error("expected Trigger to cause a reconcile")
	}
}

func TestTrigger_CoalescesBurstsAndNeverBlocks(t *testing.T) {
	r := newReconciler(&mockSpecStore{}, &mockWorkload{})
	for range 5 {
		r.Trigger()
	}
	if got := len(r.trigger); got != 1 {
		t.Errorf("queued triggers = %d, want 1", got)
	}
}

type getSignalStore struct {
	*mockSpecStore
	gets chan struct{}
}

func (s *getSignalStore) Get(_ context.Context) (*domain.ClusterSpec, error) {
	s.gets <- struct{}{}
	return &domain.ClusterSpec{}, nil
}

func (s *getSignalStore) Watch(ctx context.Context, _ func()) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestRun_TriggerCausesAReconcile(t *testing.T) {
	store := &getSignalStore{mockSpecStore: &mockSpecStore{}, gets: make(chan struct{}, 4)}
	r := NewReconciler(ReconcilerConfig{AgentVersion: "test"}, store, &mockWorkload{}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)

	awaitGet := func(what string) {
		t.Helper()
		select {
		case <-store.gets:
		case <-time.After(2 * time.Second):
			t.Fatalf("no reconcile %s", what)
		}
	}
	awaitGet("on startup")
	r.Trigger()
	awaitGet("after Trigger")
}

// cancelOnWatchStore cancels ctx as a side effect of Watch returning, modelling
// "the watch stream ended because the agent is shutting down" rather than a
// transient disconnect.
type cancelOnWatchStore struct {
	*mockSpecStore
	cancel context.CancelFunc
}

func (c *cancelOnWatchStore) Watch(_ context.Context, _ func()) error {
	c.cancel()
	return c.watchErr
}

func TestRun_ReturnsImmediatelyWhenCtxCancelledAfterInitialReconcile(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{}}
	wl := &mockWorkload{}
	r := newReconciler(store, wl)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Run did not return when ctx was already cancelled after the initial reconcile")
	}
	if store.watchCalled {
		t.Error("expected Watch not to be called once ctx is cancelled before the loop starts")
	}
}

func TestRun_ReturnsAfterWatchEndsWithCtxCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	store := &cancelOnWatchStore{mockSpecStore: &mockSpecStore{spec: domain.ClusterSpec{}}, cancel: cancel}
	wl := &mockWorkload{}
	r := NewReconciler(ReconcilerConfig{AgentVersion: "test"}, store, wl, nil)

	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after the watch ended with ctx cancelled")
	}
}

func TestRun_RetriesAfterWatchErrorThenCtxCancelledDuringWait(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{}, watchErr: errors.New("watch stream closed")}
	wl := &mockWorkload{}
	r := newReconciler(store, wl)

	// Short-lived ctx: watchAndReconcile returns the watch error quickly without
	// ctx being cancelled, so Run logs and enters the retry wait; ctx then expires
	// well before watchRetryDelay (5s), exercising the select's ctx.Done() arm
	// without sleeping for the real delay.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Run did not return after ctx was cancelled during the retry wait")
	}
}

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
	if store.patchedStatus.Warehouses[0].Phase != clusterspec.PhaseStarting {
		t.Errorf("warehouse phase right after start: want Starting, got %q", store.patchedStatus.Warehouses[0].Phase)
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
		warehousePhases: map[string]clusterspec.Phase{"new-wh": clusterspec.PhaseStopped},
		warehouseIDs:    []string{"old-wh"},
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
	if store.patchedStatus.SparkClusters[0].Phase != clusterspec.PhaseStarting {
		t.Errorf("spark cluster phase right after start: want Starting, got %q", store.patchedStatus.SparkClusters[0].Phase)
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
		scPhases: map[string]clusterspec.Phase{"new-sc": clusterspec.PhaseStopped},
		scIDs:    []string{"old-sc"},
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

// Every listed warehouse and Spark cluster the spec no longer has is stopped,
// whatever its phase, and one the spec still has is left to converge. A failed
// stop is only logged: the next pass lists the workload again and retries.
func TestReconcile_StopsListedWorkloadsNotInSpec(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		Warehouses:    []domain.WarehouseSpec{{ID: "kept-wh", Profile: "s"}},
		SparkClusters: []domain.SparkClusterSpec{{ID: "kept-sc"}},
	}}
	wl := &mockWorkload{
		warehouseIDs:           []string{"kept-wh", "removed-wh"},
		warehousePhases:        map[string]clusterspec.Phase{"kept-wh": clusterspec.PhaseStarting},
		ensureWarehouseStopErr: errors.New("a failed stop is only logged"),
		scIDs:                  []string{"removed-sc", "kept-sc"},
		scPhases:               map[string]clusterspec.Phase{"kept-sc": clusterspec.PhaseStarting},
		ensureScStopErr:        errors.New("a failed stop is only logged"),
	}
	newReconciler(store, wl).reconcile(context.Background())

	if !reflect.DeepEqual(wl.stoppedWarehouseIDs, []string{"removed-wh"}) {
		t.Errorf("stopped warehouses = %v, want only removed-wh", wl.stoppedWarehouseIDs)
	}
	if !reflect.DeepEqual(wl.stoppedScIDs, []string{"removed-sc"}) {
		t.Errorf("stopped spark clusters = %v, want only removed-sc", wl.stoppedScIDs)
	}
	wantWh := []domain.WarehouseStatus{{ID: "kept-wh", Phase: clusterspec.PhaseStarting}}
	if !reflect.DeepEqual(store.patchedStatus.Warehouses, wantWh) {
		t.Errorf("warehouse statuses = %+v, want %+v", store.patchedStatus.Warehouses, wantWh)
	}
	wantSc := []domain.SparkClusterStatus{{ID: "kept-sc", Phase: clusterspec.PhaseStarting}}
	if !reflect.DeepEqual(store.patchedStatus.SparkClusters, wantSc) {
		t.Errorf("spark cluster statuses = %+v, want %+v", store.patchedStatus.SparkClusters, wantSc)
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

func TestReconcile_StatusCarriesAgentVersion(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{}}
	wl := &mockWorkload{}
	r := NewReconciler(ReconcilerConfig{AgentVersion: "v1.2.3"}, store, wl, nil)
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

type mockRouteTable struct {
	err   error
	calls int
	// store and workload, when set, let each sync record what the reconcile
	// had already done when it ran, so a test can pin the ordering.
	store    *mockSpecStore
	workload *mockWorkload
	atSync   []syncPoint

	routed    map[string]bool
	routedErr error
}

func (m *mockRouteTable) WarehouseRouted(_ context.Context, warehouseID string) (bool, error) {
	return m.routed[warehouseID], m.routedErr
}

type syncPoint struct {
	specReads         int
	warehousesStarted int
	toolsStarted      int
}

func (m *mockRouteTable) SyncWarehouseRoutes(_ context.Context) error {
	m.calls++
	var p syncPoint
	if m.store != nil {
		p.specReads = m.store.getCalls
	}
	if m.workload != nil {
		p.warehousesStarted = len(m.workload.startedWarehouseIDs)
		p.toolsStarted = len(m.workload.startedToolIDs)
	}
	m.atSync = append(m.atSync, p)
	return m.err
}

func TestReconcile_SyncsRoutesBeforeSpecReadAndAfterWarehouses(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		Warehouses: []domain.WarehouseSpec{{ID: "abc123", Profile: "s"}},
	}}
	wl := &mockWorkload{warehousePhases: map[string]clusterspec.Phase{"abc123": clusterspec.PhaseStopped}}
	routes := &mockRouteTable{store: store, workload: wl}
	r := NewReconciler(ReconcilerConfig{AgentVersion: "test"}, store, wl, routes)

	r.reconcile(context.Background())

	// First sync: before the spec read, nothing started yet. Second sync: after
	// the spec read and after the warehouse it started, so its route lands in
	// the same pass.
	want := []syncPoint{{specReads: 0, warehousesStarted: 0}, {specReads: 1, warehousesStarted: 1}}
	if !reflect.DeepEqual(routes.atSync, want) {
		t.Errorf("sync points = %+v, want %+v", routes.atSync, want)
	}
}

func TestReconcile_SyncsRoutesEvenWhenSpecReadFails(t *testing.T) {
	store := &mockSpecStore{getErr: errors.New("CRD not found")}
	routes := &mockRouteTable{}
	r := NewReconciler(ReconcilerConfig{AgentVersion: "test"}, store, &mockWorkload{}, routes)

	r.reconcile(context.Background())

	if routes.calls != 1 {
		t.Errorf("SyncWarehouseRoutes calls = %d, want exactly 1 when the spec read fails", routes.calls)
	}
}

func TestReconcile_RouteSyncErrorDoesNotStopConvergence(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		Warehouses: []domain.WarehouseSpec{{ID: "abc123", Profile: "s"}},
	}}
	wl := &mockWorkload{warehousePhases: map[string]clusterspec.Phase{"abc123": clusterspec.PhaseStopped}}
	routes := &mockRouteTable{err: errors.New("publish gateway routes failed")}
	r := NewReconciler(ReconcilerConfig{AgentVersion: "test"}, store, wl, routes)

	r.reconcile(context.Background())

	if len(wl.startedWarehouseIDs) != 1 {
		t.Errorf("expected the warehouse to start despite the route sync error, got %v", wl.startedWarehouseIDs)
	}
	if store.patchedStatus.AgentVersion != "test" {
		t.Error("expected status to be patched despite the route sync error")
	}
	if routes.calls != 2 {
		t.Errorf("SyncWarehouseRoutes calls = %d, want both syncs attempted (2)", routes.calls)
	}
}

func TestReconcile_NilRouteTableIsSafe(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{}}
	r := NewReconciler(ReconcilerConfig{AgentVersion: "test"}, store, &mockWorkload{}, nil)

	r.reconcile(context.Background())

	if store.patchedStatus.AgentVersion != "test" {
		t.Error("expected a normal reconcile with no route table")
	}
}

func TestReconcileWarehouse_RunningWaitsForTheGateway(t *testing.T) {
	w := domain.WarehouseSpec{ID: "abc123", Name: "wh", Profile: "s"}
	cases := []struct {
		name        string
		phase       clusterspec.Phase
		routes      RouteTable
		wantPhase   clusterspec.Phase
		wantMessage string
	}{
		{name: "routed by every replica is running", phase: clusterspec.PhaseRunning,
			routes: &mockRouteTable{routed: map[string]bool{"abc123": true}}, wantPhase: clusterspec.PhaseRunning},
		{name: "not yet routed is starting", phase: clusterspec.PhaseRunning,
			routes: &mockRouteTable{}, wantPhase: clusterspec.PhaseStarting, wantMessage: "waiting for the gateway to route the warehouse"},
		{name: "a failed check is starting with the error", phase: clusterspec.PhaseRunning,
			routes: &mockRouteTable{routedErr: errors.New("list gateway pods: HTTP 403")}, wantPhase: clusterspec.PhaseStarting, wantMessage: "list gateway pods: HTTP 403"},
		{name: "no route table is running", phase: clusterspec.PhaseRunning,
			routes: nil, wantPhase: clusterspec.PhaseRunning},
		{name: "a starting warehouse is not checked", phase: clusterspec.PhaseStarting,
			routes: &mockRouteTable{routed: map[string]bool{"abc123": true}}, wantPhase: clusterspec.PhaseStarting},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wl := &mockWorkload{warehousePhases: map[string]clusterspec.Phase{"abc123": tc.phase}}
			r := NewReconciler(ReconcilerConfig{AgentVersion: "test"}, &mockSpecStore{}, wl, tc.routes)

			got := r.reconcileWarehouse(context.Background(), w)
			want := domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: tc.wantPhase, Message: tc.wantMessage}
			if got != want {
				t.Errorf("status = %+v, want %+v", got, want)
			}
		})
	}
}

// errRefusedWarehouseSpec and errRefusedSparkClusterSpec are a stale check's
// error for a spec the agent refuses for its own values, which is how the
// executor marks a refusal apart from a check that could not run.
var (
	errRefusedWarehouseSpec    = fmt.Errorf("%w: max_query_memory_per_node %q is not a Trino data size", domain.ErrInvalidSpec, "768MB\nfoo=bar")
	errRefusedSparkClusterSpec = fmt.Errorf("%w: packages entry %q is not a Maven coordinate", domain.ErrInvalidSpec, "a:b:1;id")
	// errSparkSwitchedOff is the executor's refusal of every Spark cluster
	// with Spark switched off, wrapped with detail the control plane must
	// never see.
	errSparkSwitchedOff = fmt.Errorf("internal detail: %w", domain.ErrSparkUnavailable)
)

// stopFailedMessage is the status message of a workload whose spec was
// refused and whose stop then failed with "DELETE deployment returned 403".
func stopFailedMessage(refusal error) string {
	return refusal.Error() + "; stopping it failed: DELETE deployment returned 403"
}

// TestReconcileWarehouse_RestartsStaleConfig pins how a warehouse created from
// an older rendering converges: it is stopped in one pass and left for the
// next pass's normal start, while a fresh one, a stopped one, or one whose
// check fails is handled exactly as before. One whose check refuses its spec
// is stopped and reported in error with the refusal.
func TestReconcileWarehouse_RestartsStaleConfig(t *testing.T) {
	w := domain.WarehouseSpec{ID: "abc123", Name: "wh", Profile: "s"}
	cases := []struct {
		name        string
		phase       clusterspec.Phase
		stale       bool
		staleErr    error
		stopErr     error
		want        domain.WarehouseStatus
		wantChecked int
		wantStopped int
		wantStarted int
	}{
		{name: "running and current is left running", phase: clusterspec.PhaseRunning,
			want: domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseRunning}, wantChecked: 1},
		{name: "running and stale is stopped and reported starting", phase: clusterspec.PhaseRunning, stale: true,
			want:        domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseStarting, Message: restartingStaleMessage},
			wantChecked: 1, wantStopped: 1},
		{name: "starting and stale is stopped too", phase: clusterspec.PhaseStarting, stale: true,
			want:        domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseStarting, Message: restartingStaleMessage},
			wantChecked: 1, wantStopped: 1},
		{name: "starting and current is left starting", phase: clusterspec.PhaseStarting,
			want: domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseStarting}, wantChecked: 1},
		{name: "a failed check leaves a running warehouse alone", phase: clusterspec.PhaseRunning, staleErr: errors.New("GET deployment: HTTP 500"),
			want: domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseRunning}, wantChecked: 1},
		{name: "running with a refused spec is stopped and reported in error", phase: clusterspec.PhaseRunning, staleErr: errRefusedWarehouseSpec,
			want:        domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseError, Message: errRefusedWarehouseSpec.Error()},
			wantChecked: 1, wantStopped: 1},
		{name: "starting with a refused spec is stopped too", phase: clusterspec.PhaseStarting, staleErr: errRefusedWarehouseSpec,
			want:        domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseError, Message: errRefusedWarehouseSpec.Error()},
			wantChecked: 1, wantStopped: 1},
		{name: "a refused spec whose stop fails is an error naming both", phase: clusterspec.PhaseRunning,
			staleErr: errRefusedWarehouseSpec, stopErr: errors.New("DELETE deployment returned 403"),
			want:        domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseError, Message: stopFailedMessage(errRefusedWarehouseSpec)},
			wantChecked: 1, wantStopped: 1},
		{name: "a failed stop is an error", phase: clusterspec.PhaseRunning, stale: true, stopErr: errors.New("DELETE deployment returned 403"),
			want:        domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseError, Message: "DELETE deployment returned 403"},
			wantChecked: 1, wantStopped: 1},
		{name: "stopped is started without a check", phase: clusterspec.PhaseStopped, stale: true,
			want: domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseStarting}, wantStarted: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wl := &mockWorkload{
				warehousePhases:        map[string]clusterspec.Phase{w.ID: tc.phase},
				staleWarehouseIDs:      map[string]bool{w.ID: tc.stale},
				warehouseStaleErr:      tc.staleErr,
				ensureWarehouseStopErr: tc.stopErr,
			}
			r := newReconciler(&mockSpecStore{}, wl)

			got := r.reconcileWarehouse(context.Background(), w)
			if got != tc.want {
				t.Errorf("status = %+v, want %+v", got, tc.want)
			}
			if len(wl.staleCheckedIDs) != tc.wantChecked {
				t.Errorf("stale checks = %v, want %d", wl.staleCheckedIDs, tc.wantChecked)
			}
			if len(wl.stoppedWarehouseIDs) != tc.wantStopped {
				t.Errorf("stopped = %v, want %d", wl.stoppedWarehouseIDs, tc.wantStopped)
			}
			if len(wl.startedWarehouseIDs) != tc.wantStarted {
				t.Errorf("started = %v, want %d", wl.startedWarehouseIDs, tc.wantStarted)
			}
		})
	}
}

// TestReconcileSparkCluster_RestartsStaleConfig pins how a Spark cluster
// created from an older rendering converges: it is stopped in one pass and
// left for the next pass's normal start, while a current one, a stopped one,
// or one whose check fails is handled exactly as before. One whose check
// refuses its spec is stopped and reported in error with the refusal. With
// Spark switched off one is stopped too, and every refusal reports
// domain.SparkUnavailableMessage and nothing else.
func TestReconcileSparkCluster_RestartsStaleConfig(t *testing.T) {
	c := domain.SparkClusterSpec{ID: "sc-001", Name: "etl"}
	cases := []struct {
		name        string
		phase       clusterspec.Phase
		stale       bool
		staleErr    error
		startErr    error
		stopErr     error
		want        domain.SparkClusterStatus
		wantChecked int
		wantStopped int
		wantStarted int
	}{
		{name: "running and current is left running", phase: clusterspec.PhaseRunning,
			want: domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseRunning}, wantChecked: 1},
		{name: "starting and current is left starting", phase: clusterspec.PhaseStarting,
			want: domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseStarting}, wantChecked: 1},
		{name: "running and stale is stopped and reported starting", phase: clusterspec.PhaseRunning, stale: true,
			want:        domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseStarting, Message: restartingStaleMessage},
			wantChecked: 1, wantStopped: 1},
		{name: "starting and stale is stopped too", phase: clusterspec.PhaseStarting, stale: true,
			want:        domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseStarting, Message: restartingStaleMessage},
			wantChecked: 1, wantStopped: 1},
		{name: "a failed check leaves a running cluster alone", phase: clusterspec.PhaseRunning, staleErr: errors.New("GET deployment: HTTP 500"),
			want: domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseRunning}, wantChecked: 1},
		{name: "running with a refused spec is stopped and reported in error", phase: clusterspec.PhaseRunning, staleErr: errRefusedSparkClusterSpec,
			want:        domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: errRefusedSparkClusterSpec.Error()},
			wantChecked: 1, wantStopped: 1},
		{name: "starting with a refused spec is stopped too", phase: clusterspec.PhaseStarting, staleErr: errRefusedSparkClusterSpec,
			want:        domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: errRefusedSparkClusterSpec.Error()},
			wantChecked: 1, wantStopped: 1},
		{name: "a refused spec whose stop fails is an error naming both", phase: clusterspec.PhaseRunning,
			staleErr: errRefusedSparkClusterSpec, stopErr: errors.New("DELETE deployment returned 403"),
			want:        domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: stopFailedMessage(errRefusedSparkClusterSpec)},
			wantChecked: 1, wantStopped: 1},
		{name: "running with Spark switched off is stopped and reported unavailable", phase: clusterspec.PhaseRunning, staleErr: errSparkSwitchedOff,
			want:        domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: domain.SparkUnavailableMessage},
			wantChecked: 1, wantStopped: 1},
		{name: "starting with Spark switched off is stopped too", phase: clusterspec.PhaseStarting, staleErr: errSparkSwitchedOff,
			want:        domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: domain.SparkUnavailableMessage},
			wantChecked: 1, wantStopped: 1},
		{name: "Spark switched off reports only the unavailable message when the stop fails", phase: clusterspec.PhaseRunning,
			staleErr: errSparkSwitchedOff, stopErr: errors.New("DELETE deployment returned 403"),
			want:        domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: domain.SparkUnavailableMessage},
			wantChecked: 1, wantStopped: 1},
		{name: "a failed stop is an error", phase: clusterspec.PhaseRunning, stale: true, stopErr: errors.New("DELETE deployment returned 403"),
			want:        domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: "DELETE deployment returned 403"},
			wantChecked: 1, wantStopped: 1},
		{name: "stopped is started without a check", phase: clusterspec.PhaseStopped, stale: true,
			want: domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseStarting}, wantStarted: 1},
		{name: "stopped with Spark switched off is refused with only the unavailable message", phase: clusterspec.PhaseStopped, startErr: errSparkSwitchedOff,
			want: domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: domain.SparkUnavailableMessage}, wantStarted: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wl := &mockWorkload{
				ensureScRunErr:  tc.startErr,
				scPhases:        map[string]clusterspec.Phase{c.ID: tc.phase},
				staleScIDs:      map[string]bool{c.ID: tc.stale},
				scStaleErr:      tc.staleErr,
				ensureScStopErr: tc.stopErr,
			}
			r := newReconciler(&mockSpecStore{}, wl)

			got := r.reconcileSparkCluster(context.Background(), c)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("status = %+v, want %+v", got, tc.want)
			}
			if len(wl.scStaleChecked) != tc.wantChecked {
				t.Errorf("stale checks = %v, want %d", wl.scStaleChecked, tc.wantChecked)
			}
			if len(wl.stoppedScIDs) != tc.wantStopped {
				t.Errorf("stopped = %v, want %d", wl.stoppedScIDs, tc.wantStopped)
			}
			if len(wl.startedScIDs) != tc.wantStarted {
				t.Errorf("started = %v, want %d", wl.startedScIDs, tc.wantStarted)
			}
		})
	}
}

// TestReconcileSparkCluster_PassesMessageThrough pins that a running or
// starting Spark cluster is reported with the executor's message, as one in
// error is: a cluster the executor quota starves of executors says so, and
// the control plane shows the message beside the phase.
func TestReconcileSparkCluster_PassesMessageThrough(t *testing.T) {
	c := domain.SparkClusterSpec{ID: "sc-001", Name: "etl"}
	const starved = "the Spark driver has 1 of 2 executors: the tenant's Spark executor quota has no room for another"
	for _, phase := range []clusterspec.Phase{clusterspec.PhaseRunning, clusterspec.PhaseStarting} {
		t.Run(string(phase), func(t *testing.T) {
			wl := &mockWorkload{
				scPhases:   map[string]clusterspec.Phase{c.ID: phase},
				scMessages: map[string]string{c.ID: starved},
			}
			got := newReconciler(&mockSpecStore{}, wl).reconcileSparkCluster(context.Background(), c)
			want := domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: phase, Message: starved}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("status = %+v, want %+v", got, want)
			}
			if len(wl.stoppedScIDs)+len(wl.startedScIDs) != 0 {
				t.Errorf("stopped %v, started %v, want neither", wl.stoppedScIDs, wl.startedScIDs)
			}
		})
	}
}

// TestReconcileSparkCluster_ErrorPhase pins how a Spark cluster that cannot
// serve is reported: in error with the executor's message, and left in place
// so the kubelet's retries can still bring it back; unless its config is
// stale, in which case it is restarted like any other, so a config fix
// reaches it, or its spec is refused, in which case it is stopped and the
// refusal replaces the crash as its message.
func TestReconcileSparkCluster_ErrorPhase(t *testing.T) {
	c := domain.SparkClusterSpec{ID: "sc-001", Name: "etl"}
	const crashing = "the Spark driver keeps crashing: restarted 4 times, last exit Error (exit code 3)"
	cases := []struct {
		name        string
		stale       bool
		staleErr    error
		stopErr     error
		want        domain.SparkClusterStatus
		wantStopped int
	}{
		{name: "error is reported with its message and left in place",
			want: domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: crashing}},
		{name: "a failed stale check still reports the error",
			staleErr: errors.New("GET deployment: HTTP 500"),
			want:     domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: crashing}},
		{name: "error with a stale config is restarted", stale: true,
			want:        domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseStarting, Message: restartingStaleMessage},
			wantStopped: 1},
		{name: "error with a refused spec is stopped and reports the refusal", staleErr: errRefusedSparkClusterSpec,
			want:        domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: errRefusedSparkClusterSpec.Error()},
			wantStopped: 1},
		{name: "error with a refused spec whose stop fails names both",
			staleErr: errRefusedSparkClusterSpec, stopErr: errors.New("DELETE deployment returned 403"),
			want:        domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: stopFailedMessage(errRefusedSparkClusterSpec)},
			wantStopped: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wl := &mockWorkload{
				scPhases:        map[string]clusterspec.Phase{c.ID: clusterspec.PhaseError},
				scMessages:      map[string]string{c.ID: crashing},
				staleScIDs:      map[string]bool{c.ID: tc.stale},
				scStaleErr:      tc.staleErr,
				ensureScStopErr: tc.stopErr,
			}
			r := newReconciler(&mockSpecStore{}, wl)

			got := r.reconcileSparkCluster(context.Background(), c)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("status = %+v, want %+v", got, tc.want)
			}
			if len(wl.scStaleChecked) != 1 {
				t.Errorf("stale checks = %v, want 1", wl.scStaleChecked)
			}
			if len(wl.stoppedScIDs) != tc.wantStopped {
				t.Errorf("stopped = %v, want %d", wl.stoppedScIDs, tc.wantStopped)
			}
			if len(wl.startedScIDs) != 0 {
				t.Errorf("started = %v, want none", wl.startedScIDs)
			}
		})
	}
}

// TestReconcileWarehouse_ErrorPhase pins how a warehouse that cannot serve
// is reported: in error with the executor's message, and left in place so the
// kubelet's retries can still bring it back; unless its config is stale, in
// which case it is restarted like any other, so a config fix reaches it, or
// its spec is refused, in which case it is stopped and the refusal replaces
// the crash as its message.
func TestReconcileWarehouse_ErrorPhase(t *testing.T) {
	w := domain.WarehouseSpec{ID: "abc123", Name: "wh", Profile: "s"}
	const crashing = "the Trino coordinator keeps crashing: restarted 4 times, last exit OOMKilled (exit code 137)"
	cases := []struct {
		name        string
		stale       bool
		staleErr    error
		stopErr     error
		want        domain.WarehouseStatus
		wantStopped int
	}{
		{name: "error is reported with its message and left in place",
			want: domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseError, Message: crashing}},
		{name: "a failed stale check still reports the error",
			staleErr: errors.New("GET deployment: HTTP 500"),
			want:     domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseError, Message: crashing}},
		{name: "error with a stale config is restarted", stale: true,
			want:        domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseStarting, Message: restartingStaleMessage},
			wantStopped: 1},
		{name: "error with a refused spec is stopped and reports the refusal", staleErr: errRefusedWarehouseSpec,
			want:        domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseError, Message: errRefusedWarehouseSpec.Error()},
			wantStopped: 1},
		{name: "error with a refused spec whose stop fails names both",
			staleErr: errRefusedWarehouseSpec, stopErr: errors.New("DELETE deployment returned 403"),
			want:        domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseError, Message: stopFailedMessage(errRefusedWarehouseSpec)},
			wantStopped: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wl := &mockWorkload{
				warehousePhases:        map[string]clusterspec.Phase{w.ID: clusterspec.PhaseError},
				warehouseMessages:      map[string]string{w.ID: crashing},
				staleWarehouseIDs:      map[string]bool{w.ID: tc.stale},
				warehouseStaleErr:      tc.staleErr,
				ensureWarehouseStopErr: tc.stopErr,
			}
			r := newReconciler(&mockSpecStore{}, wl)

			got := r.reconcileWarehouse(context.Background(), w)
			if got != tc.want {
				t.Errorf("status = %+v, want %+v", got, tc.want)
			}
			if len(wl.staleCheckedIDs) != 1 {
				t.Errorf("stale checks = %v, want 1", wl.staleCheckedIDs)
			}
			if len(wl.stoppedWarehouseIDs) != tc.wantStopped {
				t.Errorf("stopped = %v, want %d", wl.stoppedWarehouseIDs, tc.wantStopped)
			}
			if len(wl.startedWarehouseIDs) != 0 {
				t.Errorf("started = %v, want none", wl.startedWarehouseIDs)
			}
		})
	}
}

const (
	testToolSessionA = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	testToolSessionB = "bbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func toolSession(id string, desired clusterspec.Phase) domain.ToolSessionSpec {
	return domain.ToolSessionSpec{ID: id, OwnerSub: "user-1", Tool: "marimo", Size: "small", DesiredPhase: desired}
}

func TestReconcileToolSession(t *testing.T) {
	errBoom := errors.New("GET tool session pod: HTTP 500")
	cases := []struct {
		name        string
		desired     clusterspec.Phase
		phase       clusterspec.Phase
		message     string
		phaseErr    error
		runErr      error
		stopErr     error
		want        domain.ToolSessionStatus
		wantStarted int
		wantStopped int
	}{
		{name: "stopped and wanted running is started", desired: clusterspec.PhaseRunning, phase: clusterspec.PhaseStopped,
			want: domain.ToolSessionStatus{Phase: clusterspec.PhaseStarting}, wantStarted: 1},
		{name: "a failed start is an error with its message", desired: clusterspec.PhaseRunning, phase: clusterspec.PhaseStopped,
			runErr: errors.New(`tool "rstudio" is not in this data plane's catalog`),
			want:   domain.ToolSessionStatus{Phase: clusterspec.PhaseError, Message: `tool "rstudio" is not in this data plane's catalog`}, wantStarted: 1},
		{name: "running is left running", desired: clusterspec.PhaseRunning, phase: clusterspec.PhaseRunning,
			want: domain.ToolSessionStatus{Phase: clusterspec.PhaseRunning}},
		{name: "starting is left starting", desired: clusterspec.PhaseRunning, phase: clusterspec.PhaseStarting,
			want: domain.ToolSessionStatus{Phase: clusterspec.PhaseStarting}},
		// An ended pod was evicted or lost with its node, never crashed: it is
		// stopped and reported starting, and the next pass starts it again.
		{name: "a pod left without its Service by a cut-short start is stopped and reported restarting", desired: clusterspec.PhaseRunning,
			phase: clusterspec.PhaseError, message: "the session's Service is missing",
			want: domain.ToolSessionStatus{Phase: clusterspec.PhaseStarting, Message: "restarting: the session's Service is missing"}, wantStopped: 1},
		{name: "an ended pod is stopped and reported restarting", desired: clusterspec.PhaseRunning, phase: clusterspec.PhaseError,
			message: "the pod ended (Failed/Evicted)",
			want:    domain.ToolSessionStatus{Phase: clusterspec.PhaseStarting, Message: "restarting: the pod ended (Failed/Evicted)"}, wantStopped: 1},
		{name: "a failed stop of an ended pod is an error", desired: clusterspec.PhaseRunning, phase: clusterspec.PhaseError,
			message: "the pod ended (Failed/Evicted)", stopErr: errors.New("service: DELETE returned 403"),
			want: domain.ToolSessionStatus{Phase: clusterspec.PhaseError, Message: "service: DELETE returned 403"}, wantStopped: 1},
		{name: "a failed phase check is an error and starts nothing", desired: clusterspec.PhaseRunning, phaseErr: errBoom,
			want: domain.ToolSessionStatus{Phase: clusterspec.PhaseError, Message: errBoom.Error()}},
		{name: "wanted stopped is stopped", desired: clusterspec.PhaseStopped, phase: clusterspec.PhaseRunning,
			want: domain.ToolSessionStatus{Phase: clusterspec.PhaseStopped}, wantStopped: 1},
		{name: "wanted stopped with no pod is still stopped, so a lone Service goes too", desired: clusterspec.PhaseStopped, phase: clusterspec.PhaseStopped,
			want: domain.ToolSessionStatus{Phase: clusterspec.PhaseStopped}, wantStopped: 1},
		{name: "a failed stop is an error", desired: clusterspec.PhaseStopped, stopErr: errors.New("service: DELETE returned 403"),
			want: domain.ToolSessionStatus{Phase: clusterspec.PhaseError, Message: "service: DELETE returned 403"}, wantStopped: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wl := &mockWorkload{
				toolPhases:        map[string]clusterspec.Phase{testToolSessionA: tc.phase},
				toolMessages:      map[string]string{testToolSessionA: tc.message},
				toolPhaseErr:      tc.phaseErr,
				ensureToolRunErr:  tc.runErr,
				ensureToolStopErr: tc.stopErr,
			}
			store := &mockSpecStore{spec: domain.ClusterSpec{ToolSessions: []domain.ToolSessionSpec{toolSession(testToolSessionA, tc.desired)}}}
			newReconciler(store, wl).reconcile(context.Background())

			want := tc.want
			want.ID = testToolSessionA
			if got := store.patchedStatus.ToolSessions; len(got) != 1 || got[0] != want {
				t.Errorf("tool session statuses = %+v, want [%+v]", got, want)
			}
			if len(wl.startedToolIDs) != tc.wantStarted {
				t.Errorf("started = %v, want %d", wl.startedToolIDs, tc.wantStarted)
			}
			if len(wl.stoppedToolIDs) != tc.wantStopped {
				t.Errorf("stopped = %v, want %d", wl.stoppedToolIDs, tc.wantStopped)
			}
		})
	}
}

func TestReconcileToolSessions_StopsRemovedSessions(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		ToolSessions: []domain.ToolSessionSpec{toolSession(testToolSessionB, clusterspec.PhaseRunning)},
	}}
	wl := &mockWorkload{
		toolIDs:           []string{testToolSessionA, testToolSessionB},
		toolPhases:        map[string]clusterspec.Phase{testToolSessionB: clusterspec.PhaseRunning},
		ensureToolStopErr: errors.New("a failed stop is only logged"),
	}
	newReconciler(store, wl).reconcile(context.Background())

	if !reflect.DeepEqual(wl.stoppedToolIDs, []string{testToolSessionA}) {
		t.Errorf("stopped = %v, want only the removed session %s", wl.stoppedToolIDs, testToolSessionA)
	}
	want := []domain.ToolSessionStatus{{ID: testToolSessionB, Phase: clusterspec.PhaseRunning}}
	if !reflect.DeepEqual(store.patchedStatus.ToolSessions, want) {
		t.Errorf("statuses = %+v, want %+v", store.patchedStatus.ToolSessions, want)
	}
}

// The last session's removal stops it and reports no sessions at all.
func TestReconcileToolSessions_LastSessionRemoved(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{}}
	wl := &mockWorkload{toolIDs: []string{testToolSessionA}}
	newReconciler(store, wl).reconcile(context.Background())

	if !reflect.DeepEqual(wl.stoppedToolIDs, []string{testToolSessionA}) {
		t.Errorf("stopped = %v, want %s", wl.stoppedToolIDs, testToolSessionA)
	}
	if len(store.patchedStatus.ToolSessions) != 0 {
		t.Errorf("statuses = %+v, want none", store.patchedStatus.ToolSessions)
	}
}

func TestReconcileToolSessions_NoneDesiredOrRunning(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{}}
	wl := &mockWorkload{}
	routes := &mockRouteTable{}
	NewReconciler(ReconcilerConfig{AgentVersion: "test"}, store, wl, routes).reconcile(context.Background())

	if len(wl.startedToolIDs)+len(wl.stoppedToolIDs) != 0 {
		t.Errorf("tool session actions with none desired: started %v stopped %v", wl.startedToolIDs, wl.stoppedToolIDs)
	}
	if store.patchedStatus.ToolSessions != nil {
		t.Errorf("statuses = %+v, want nil", store.patchedStatus.ToolSessions)
	}
	if routes.calls != 2 {
		t.Errorf("SyncWarehouseRoutes calls = %d, want 2 with no tool sessions", routes.calls)
	}
}

// A session started in a pass is routed in that pass: the routes are synced
// once more after the tool sessions converge.
func TestReconcile_SyncsRoutesAfterToolSessions(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		ToolSessions: []domain.ToolSessionSpec{toolSession(testToolSessionA, clusterspec.PhaseRunning)},
	}}
	wl := &mockWorkload{}
	routes := &mockRouteTable{store: store, workload: wl}
	NewReconciler(ReconcilerConfig{AgentVersion: "test"}, store, wl, routes).reconcile(context.Background())

	want := []syncPoint{
		{specReads: 0},
		{specReads: 1},
		{specReads: 1, toolsStarted: 1},
	}
	if !reflect.DeepEqual(routes.atSync, want) {
		t.Errorf("sync points = %+v, want %+v", routes.atSync, want)
	}
}

// An ended pod is restarted over two passes: stopped in the first, started
// through the normal stopped path in the second, never both in one pass.
func TestReconcileToolSession_EndedPodRestartsOverTwoPasses(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{
		ToolSessions: []domain.ToolSessionSpec{toolSession(testToolSessionA, clusterspec.PhaseRunning)},
	}}
	wl := &mockWorkload{
		toolIDs:      []string{testToolSessionA},
		toolPhases:   map[string]clusterspec.Phase{testToolSessionA: clusterspec.PhaseError},
		toolMessages: map[string]string{testToolSessionA: "the pod ended (Failed/NodeLost)"},
	}
	r := newReconciler(store, wl)

	r.reconcile(context.Background())
	if len(wl.stoppedToolIDs) != 1 || len(wl.startedToolIDs) != 0 {
		t.Fatalf("first pass: stopped %v started %v, want one stop and no start", wl.stoppedToolIDs, wl.startedToolIDs)
	}

	wl.toolPhases[testToolSessionA] = clusterspec.PhaseStopped
	r.reconcile(context.Background())
	if len(wl.startedToolIDs) != 1 {
		t.Errorf("second pass: started %v, want the session started", wl.startedToolIDs)
	}
	want := []domain.ToolSessionStatus{{ID: testToolSessionA, Phase: clusterspec.PhaseStarting}}
	if !reflect.DeepEqual(store.patchedStatus.ToolSessions, want) {
		t.Errorf("second pass statuses = %+v, want %+v", store.patchedStatus.ToolSessions, want)
	}
}

var idleStart = time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

// idleFixture is one running session A, started at idleStart, with the
// given idle timeout setting, on a reconciler whose clock the test moves.
type idleFixture struct {
	store *mockSpecStore
	wl    *mockWorkload
	clock *fakeClock
	r     *Reconciler
}

func newIdleFixture(mins int32) *idleFixture {
	s := toolSession(testToolSessionA, clusterspec.PhaseRunning)
	s.IdleTimeoutMins = mins
	f := &idleFixture{
		store: &mockSpecStore{spec: domain.ClusterSpec{ToolSessions: []domain.ToolSessionSpec{s}}},
		wl: &mockWorkload{
			toolIDs:      []string{testToolSessionA},
			toolPhases:   map[string]clusterspec.Phase{testToolSessionA: clusterspec.PhaseRunning},
			toolActivity: map[string]domain.ToolSessionActivity{testToolSessionA: {StartedAt: idleStart}},
		},
		clock: &fakeClock{t: idleStart},
	}
	f.r = NewReconciler(ReconcilerConfig{AgentVersion: "test", Now: f.clock.now}, f.store, f.wl, nil)
	return f
}

// passAt runs one reconcile pass at idleStart+elapsed, with activity as the
// session's reading, and returns the session's status.
func (f *idleFixture) passAt(t *testing.T, elapsed time.Duration, activity domain.ToolSessionActivity) domain.ToolSessionStatus {
	t.Helper()
	f.clock.t = idleStart.Add(elapsed)
	if f.wl.toolActivity != nil {
		f.wl.toolActivity[testToolSessionA] = activity
	}
	f.r.reconcile(context.Background())
	got := f.store.patchedStatus.ToolSessions
	if len(got) != 1 {
		t.Fatalf("tool session statuses = %+v, want one", got)
	}
	return got[0]
}

func idleStatus(mins int) domain.ToolSessionStatus {
	return domain.ToolSessionStatus{
		ID: testToolSessionA, Phase: clusterspec.PhaseStopped,
		Message: fmt.Sprintf("stopped after %d minutes idle", mins), Reason: clusterspec.ToolSessionReasonIdle,
	}
}

var runningStatus = domain.ToolSessionStatus{ID: testToolSessionA, Phase: clusterspec.PhaseRunning}

func TestReconcileToolSession_Idle(t *testing.T) {
	started := domain.ToolSessionActivity{StartedAt: idleStart}
	cases := []struct {
		name        string
		mins        int32
		elapsed     time.Duration
		activity    domain.ToolSessionActivity
		activityErr error
		noReading   bool
		want        domain.ToolSessionStatus
	}{
		{name: "unused past the default timeout is stopped", elapsed: 61 * time.Minute, activity: started, want: idleStatus(60)},
		{name: "unset timeout is the default 60, not stopped at 59", elapsed: 59 * time.Minute, activity: started, want: runningStatus},
		{name: "stopped exactly at its timeout", mins: 30, elapsed: 30 * time.Minute, activity: started, want: idleStatus(30)},
		{name: "a 30-minute timeout is not hit at 20", mins: 30, elapsed: 20 * time.Minute, activity: started, want: runningStatus},
		{name: "a 30-minute timeout is hit at 31", mins: 30, elapsed: 31 * time.Minute, activity: started, want: idleStatus(30)},
		{name: "a timeout under the minimum is 15, not hit at 14", mins: 5, elapsed: 14 * time.Minute, activity: started, want: runningStatus},
		{name: "a timeout under the minimum is 15, hit at 15", mins: 5, elapsed: 15 * time.Minute, activity: started, want: idleStatus(15)},
		{name: "a busy kernel is never idle", elapsed: 10 * time.Hour,
			activity: domain.ToolSessionActivity{StartedAt: idleStart, Busy: true}, want: runningStatus},
		{name: "recent activity keeps it running", elapsed: 100 * time.Minute,
			activity: domain.ToolSessionActivity{StartedAt: idleStart, LastActive: idleStart.Add(50 * time.Minute)}, want: runningStatus},
		{name: "activity older than the timeout does not", elapsed: 111 * time.Minute,
			activity: domain.ToolSessionActivity{StartedAt: idleStart, LastActive: idleStart.Add(50 * time.Minute)}, want: idleStatus(60)},
		{name: "activity from the future counts as now, so it lapses a timeout later", elapsed: 61 * time.Minute,
			activity: domain.ToolSessionActivity{StartedAt: idleStart, LastActive: idleStart.Add(1000 * time.Hour)}, want: runningStatus},
		{name: "a session restarted recently counts from its start", elapsed: 100 * time.Minute,
			activity: domain.ToolSessionActivity{StartedAt: idleStart.Add(90 * time.Minute)}, want: runningStatus},
		{name: "an activity error stops nothing", elapsed: 10 * time.Hour, activityErr: errors.New("gateway pod gw-1: HTTP 503"), want: runningStatus},
		{name: "no reading for the session stops nothing", elapsed: 10 * time.Hour, noReading: true, want: runningStatus},
		{name: "a reading without a start stops nothing", elapsed: 10 * time.Hour, activity: domain.ToolSessionActivity{}, want: runningStatus},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newIdleFixture(tc.mins)
			f.wl.toolActivityErr = tc.activityErr
			if tc.noReading {
				f.wl.toolActivity = map[string]domain.ToolSessionActivity{}
			}
			got := f.passAt(t, tc.elapsed, tc.activity)
			if got != tc.want {
				t.Errorf("status = %+v, want %+v", got, tc.want)
			}
			wantStopped := 0
			if tc.want.Reason == clusterspec.ToolSessionReasonIdle {
				wantStopped = 1
			}
			if len(f.wl.stoppedToolIDs) != wantStopped {
				t.Errorf("EnsureToolSessionStopped calls = %v, want %d", f.wl.stoppedToolIDs, wantStopped)
			}
			if f.wl.toolActivityCalls != 1 {
				t.Errorf("activity read %d times in a pass, want once", f.wl.toolActivityCalls)
			}
		})
	}
}

// A session stopped as idle is never started again while the spec still
// wants it running, is stopped again on every pass in case its pod came
// back, and keeps reporting why it stopped. Its activity is not read again.
func TestReconcileToolSession_IdleStoppedIsNeverRestarted(t *testing.T) {
	f := newIdleFixture(0)
	if got := f.passAt(t, 61*time.Minute, domain.ToolSessionActivity{StartedAt: idleStart}); got != idleStatus(60) {
		t.Fatalf("first pass status = %+v, want stopped as idle", got)
	}
	f.wl.toolIDs = nil
	f.wl.toolPhases[testToolSessionA] = clusterspec.PhaseStopped
	for i := range 3 {
		if got := f.passAt(t, time.Duration(62+i)*time.Minute, domain.ToolSessionActivity{StartedAt: idleStart, Busy: true}); got != idleStatus(60) {
			t.Fatalf("pass %d status = %+v, want stopped as idle", i+2, got)
		}
	}
	if len(f.wl.startedToolIDs) != 0 {
		t.Errorf("started %v, want the spent session never started", f.wl.startedToolIDs)
	}
	if len(f.wl.stoppedToolIDs) != 4 {
		t.Errorf("EnsureToolSessionStopped calls = %v, want one per pass", f.wl.stoppedToolIDs)
	}
	if f.wl.toolActivityCalls != 1 {
		t.Errorf("activity read %d times, want only in the pass that stopped it", f.wl.toolActivityCalls)
	}
}

// A failed idle stop is an error this pass that still carries the idle
// reason, so a restarted agent reseeds the spent ID from it, and is retried
// on the next pass without the session being judged again.
func TestReconcileToolSession_FailedIdleStopIsRetried(t *testing.T) {
	f := newIdleFixture(0)
	f.wl.ensureToolStopErr = errors.New("pod: DELETE returned 500")
	got := f.passAt(t, 61*time.Minute, domain.ToolSessionActivity{StartedAt: idleStart})
	want := domain.ToolSessionStatus{ID: testToolSessionA, Phase: clusterspec.PhaseError, Message: "pod: DELETE returned 500", Reason: clusterspec.ToolSessionReasonIdle}
	if got != want {
		t.Fatalf("status = %+v, want %+v", got, want)
	}
	f.wl.ensureToolStopErr = nil
	if got := f.passAt(t, 62*time.Minute, domain.ToolSessionActivity{StartedAt: idleStart, Busy: true}); got != idleStatus(60) {
		t.Errorf("next pass status = %+v, want stopped as idle", got)
	}
}

// The spent IDs outlive the agent: a new agent reads them from the status
// the previous one wrote, before it starts anything, and reads that status
// only once.
func TestReconcileToolSession_IdleStoppedSeededFromObservedStatus(t *testing.T) {
	store := &mockSpecStore{
		spec: domain.ClusterSpec{ToolSessions: []domain.ToolSessionSpec{
			toolSession(testToolSessionA, clusterspec.PhaseRunning),
			toolSession(testToolSessionB, clusterspec.PhaseRunning),
		}},
		observed: domain.ClusterStatus{ToolSessions: []domain.ToolSessionStatus{
			idleStatus(60),
			{ID: testToolSessionB, Phase: clusterspec.PhaseStopped},
		}},
	}
	wl := &mockWorkload{}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())
	r.reconcile(context.Background())

	if !reflect.DeepEqual(wl.startedToolIDs, []string{testToolSessionB, testToolSessionB}) {
		t.Errorf("started = %v, want only %s", wl.startedToolIDs, testToolSessionB)
	}
	if got := store.patchedStatus.ToolSessions[0]; got != idleStatus(60) {
		t.Errorf("status of the spent session = %+v, want stopped as idle", got)
	}
	if store.observedCalls != 1 {
		t.Errorf("observed status read %d times, want once", store.observedCalls)
	}
}

// Until the previous status is read, no pass runs: its status write would
// replace the record the next attempt needs.
func TestReconcile_UnreadObservedStatusSkipsThePass(t *testing.T) {
	store := &mockSpecStore{
		spec:        domain.ClusterSpec{ToolSessions: []domain.ToolSessionSpec{toolSession(testToolSessionA, clusterspec.PhaseRunning)}},
		observed:    domain.ClusterStatus{ToolSessions: []domain.ToolSessionStatus{idleStatus(60)}},
		observedErr: errors.New("GET ClusterSpec status: HTTP 500"),
	}
	wl := &mockWorkload{}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())
	if store.patchCalls != 0 || len(wl.startedToolIDs) != 0 {
		t.Fatalf("with the status unread: %d status writes, started %v; want neither", store.patchCalls, wl.startedToolIDs)
	}

	store.observedErr = nil
	r.reconcile(context.Background())
	if len(wl.startedToolIDs) != 0 {
		t.Errorf("started %v once the status was read, want the spent session left stopped", wl.startedToolIDs)
	}
	if store.patchCalls != 1 || store.patchedStatus.ToolSessions[0] != idleStatus(60) {
		t.Errorf("status writes %d, statuses %+v; want one, stopped as idle", store.patchCalls, store.patchedStatus.ToolSessions)
	}
}

// A session the control plane has dropped is forgotten, with what was seen
// of its activity.
func TestReconcileToolSessions_PrunesDroppedSessions(t *testing.T) {
	f := newIdleFixture(0)
	f.passAt(t, 61*time.Minute, domain.ToolSessionActivity{StartedAt: idleStart})
	f.store.spec.ToolSessions = append(f.store.spec.ToolSessions, toolSession(testToolSessionB, clusterspec.PhaseRunning))
	f.wl.toolIDs = []string{testToolSessionB}
	f.wl.toolPhases[testToolSessionB] = clusterspec.PhaseRunning
	f.wl.toolActivity[testToolSessionB] = domain.ToolSessionActivity{StartedAt: idleStart, LastActive: idleStart.Add(60 * time.Minute)}
	f.r.reconcile(context.Background())
	if len(f.r.idle.stopped) != 1 || len(f.r.idle.lastActive) != 1 {
		t.Fatalf("before the drop: spent %v, activity %v; want A spent and B's activity", f.r.idle.stopped, f.r.idle.lastActive)
	}

	f.store.spec.ToolSessions = nil
	f.wl.toolIDs = nil
	f.r.reconcile(context.Background())
	if len(f.r.idle.stopped) != 0 || len(f.r.idle.lastActive) != 0 {
		t.Errorf("after the drop: spent %v, activity %v; want both empty", f.r.idle.stopped, f.r.idle.lastActive)
	}
}

// Activity seen once keeps counting when a later reading loses it, as the
// gateway's does when it restarts; a busy kernel counts as activity at the
// time it was seen busy.
func TestReconcileToolSession_ActivitySeenKeepsCounting(t *testing.T) {
	t.Run("a gateway time that goes back to zero", func(t *testing.T) {
		f := newIdleFixture(0)
		if got := f.passAt(t, 50*time.Minute, domain.ToolSessionActivity{StartedAt: idleStart, LastActive: idleStart.Add(50 * time.Minute)}); got != runningStatus {
			t.Fatalf("at +50m: %+v, want running", got)
		}
		if got := f.passAt(t, 100*time.Minute, domain.ToolSessionActivity{StartedAt: idleStart}); got != runningStatus {
			t.Fatalf("at +100m, 50m after the last activity: %+v, want running", got)
		}
		if got := f.passAt(t, 111*time.Minute, domain.ToolSessionActivity{StartedAt: idleStart}); got != idleStatus(60) {
			t.Errorf("at +111m: %+v, want stopped as idle", got)
		}
	})
	t.Run("a time from the future, seen once", func(t *testing.T) {
		f := newIdleFixture(0)
		future := domain.ToolSessionActivity{StartedAt: idleStart, LastActive: idleStart.Add(1000 * time.Hour)}
		f.passAt(t, 30*time.Minute, future)
		if got := f.passAt(t, 89*time.Minute, domain.ToolSessionActivity{StartedAt: idleStart}); got != runningStatus {
			t.Fatalf("59m after a future time was seen: %+v, want running", got)
		}
		if got := f.passAt(t, 90*time.Minute, domain.ToolSessionActivity{StartedAt: idleStart}); got != idleStatus(60) {
			t.Errorf("60m after a future time was seen: %+v, want stopped as idle, the time counted as when it was seen", got)
		}
	})
	t.Run("a busy kernel seen once", func(t *testing.T) {
		f := newIdleFixture(0)
		f.passAt(t, 100*time.Minute, domain.ToolSessionActivity{StartedAt: idleStart, Busy: true})
		if got := f.passAt(t, 130*time.Minute, domain.ToolSessionActivity{StartedAt: idleStart}); got != runningStatus {
			t.Fatalf("30m after the kernel was seen busy: %+v, want running", got)
		}
		if got := f.passAt(t, 160*time.Minute, domain.ToolSessionActivity{StartedAt: idleStart}); got != idleStatus(60) {
			t.Errorf("60m after the kernel was seen busy: %+v, want stopped as idle", got)
		}
	})
}

// Activity is read only when a session could be stopped for idleness.
func TestReconcileToolSessions_ReadsActivityOnlyWhenNeeded(t *testing.T) {
	cases := []struct {
		name     string
		desired  clusterspec.Phase
		existing []string
	}{
		{name: "no session pod exists", desired: clusterspec.PhaseRunning},
		{name: "the only session is wanted stopped", desired: clusterspec.PhaseStopped, existing: []string{testToolSessionA}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &mockSpecStore{spec: domain.ClusterSpec{ToolSessions: []domain.ToolSessionSpec{toolSession(testToolSessionA, tc.desired)}}}
			wl := &mockWorkload{toolIDs: tc.existing}
			newReconciler(store, wl).reconcile(context.Background())
			if wl.toolActivityCalls != 0 {
				t.Errorf("activity read %d times, want none", wl.toolActivityCalls)
			}
		})
	}
}

// An upgrade restarts the agent and the gateway's verifiers together, and
// both forget the activity they saw. A session started long ago and used
// just before must not then be judged on its start alone: a new agent
// watches for one timeout before stopping anything.
func TestReconcileToolSession_NewAgentWatchesOneTimeoutFirst(t *testing.T) {
	f := newIdleFixture(0)
	agentStart := idleStart.Add(3 * time.Hour)
	f.clock.t = agentStart
	f.r = NewReconciler(ReconcilerConfig{AgentVersion: "test", Now: f.clock.now}, f.store, f.wl, nil)
	started := domain.ToolSessionActivity{StartedAt: idleStart}
	if got := f.passAt(t, 3*time.Hour+59*time.Minute, started); got != runningStatus {
		t.Fatalf("59 minutes after the agent started, with no activity read: %+v, want running", got)
	}
	if got := f.passAt(t, 4*time.Hour, started); got != idleStatus(60) {
		t.Fatalf("a timeout after the agent started: %+v, want stopped as idle", got)
	}
}

var (
	machineT0   = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	machineKeys = &clusterspec.JWKS{Keys: []clusterspec.JWK{{Kty: "EC", Crv: "P-256", X: "x", Y: "y", Kid: "k1"}}}
)

func machineAccounts(ids ...string) []clusterspec.ServiceAccountSpec {
	out := make([]clusterspec.ServiceAccountSpec, 0, len(ids))
	for _, id := range ids {
		out = append(out, clusterspec.ServiceAccountSpec{ClientID: id, DisplayName: id, Enabled: true})
	}
	return out
}

func machineUse(id string, after time.Duration, ip string) clusterspec.ServiceAccountStatus {
	return clusterspec.ServiceAccountStatus{ClientID: id, LastUsedAt: machineT0.Add(after), LastUsedIP: ip}
}

func assertReportedUse(t *testing.T, got, want []clusterspec.ServiceAccountStatus) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("status.serviceAccounts = %+v, want %+v", got, want)
	}
}

// Each pass reports the gateway's keys as read.
func TestReconcile_ReportsGatewayKeys(t *testing.T) {
	store := &mockSpecStore{}
	wl := &mockWorkload{machine: domain.GatewayMachineStatus{Keys: machineKeys}}
	newReconciler(store, wl).reconcile(context.Background())
	if wl.machineCalls != 1 {
		t.Errorf("gateway machine status read %d times, want once per pass", wl.machineCalls)
	}
	if store.patchedStatus.GatewayKeys != machineKeys {
		t.Errorf("status.gatewayKeys = %+v, want %+v", store.patchedStatus.GatewayKeys, machineKeys)
	}
}

// Last use is reported only for accounts in desired state, sorted by client
// ID, and an account's last use never goes backwards when a restarted
// gateway pod reports an older one, or none.
func TestReconcile_ServiceAccountUseFilteredAndMonotonic(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{ServiceAccounts: machineAccounts("svc-b", "svc-a")}}
	wl := &mockWorkload{machine: domain.GatewayMachineStatus{ServiceAccounts: []clusterspec.ServiceAccountStatus{
		machineUse("svc-b", time.Hour, "10.0.0.2"),
		machineUse("svc-gone", time.Hour, "10.0.0.9"),
		machineUse("svc-a", time.Minute, "10.0.0.1"),
	}}}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())
	assertReportedUse(t, store.patchedStatus.ServiceAccounts, []clusterspec.ServiceAccountStatus{
		machineUse("svc-a", time.Minute, "10.0.0.1"),
		machineUse("svc-b", time.Hour, "10.0.0.2"),
	})

	// svc-a used again; svc-b's pod restarted and remembers an older use.
	wl.machine.ServiceAccounts = []clusterspec.ServiceAccountStatus{
		machineUse("svc-a", 2*time.Hour, "10.0.0.3"),
		machineUse("svc-b", 0, "10.0.0.4"),
	}
	r.reconcile(context.Background())
	assertReportedUse(t, store.patchedStatus.ServiceAccounts, []clusterspec.ServiceAccountStatus{
		machineUse("svc-a", 2*time.Hour, "10.0.0.3"),
		machineUse("svc-b", time.Hour, "10.0.0.2"),
	})

	// Every pod restarted and remembers nothing.
	wl.machine.ServiceAccounts = nil
	r.reconcile(context.Background())
	assertReportedUse(t, store.patchedStatus.ServiceAccounts, []clusterspec.ServiceAccountStatus{
		machineUse("svc-a", 2*time.Hour, "10.0.0.3"),
		machineUse("svc-b", time.Hour, "10.0.0.2"),
	})
}

// A pass that cannot read the gateway, or reads no keys, reports the keys
// and last uses of the last reading rather than none, and still writes its
// status.
func TestReconcile_GatewayMachineReadErrorKeepsLastReading(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{ServiceAccounts: machineAccounts("svc-a")}}
	wl := &mockWorkload{machine: domain.GatewayMachineStatus{
		Keys:            machineKeys,
		ServiceAccounts: []clusterspec.ServiceAccountStatus{machineUse("svc-a", time.Hour, "10.0.0.1")},
	}}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	wl.machine, wl.machineErr = domain.GatewayMachineStatus{}, errors.New("no ready gateway pod answered")
	r.reconcile(context.Background())
	if store.patchCalls != 2 {
		t.Fatalf("status patched %d times, want every pass despite the read error", store.patchCalls)
	}
	if store.patchedStatus.GatewayKeys != machineKeys {
		t.Errorf("after a read error, status.gatewayKeys = %+v, want the last keys read", store.patchedStatus.GatewayKeys)
	}
	assertReportedUse(t, store.patchedStatus.ServiceAccounts, []clusterspec.ServiceAccountStatus{machineUse("svc-a", time.Hour, "10.0.0.1")})

	wl.machineErr = nil
	r.reconcile(context.Background())
	if store.patchedStatus.GatewayKeys != machineKeys {
		t.Errorf("after a reading with no keys, status.gatewayKeys = %+v, want the last keys read", store.patchedStatus.GatewayKeys)
	}
}

// An account removed from desired state is no longer reported, and its last
// use is forgotten: a gateway that no longer reports it does not bring it
// back when the account is created again.
func TestReconcile_RemovedServiceAccountDropped(t *testing.T) {
	store := &mockSpecStore{spec: domain.ClusterSpec{ServiceAccounts: machineAccounts("svc-a", "svc-b")}}
	wl := &mockWorkload{machine: domain.GatewayMachineStatus{ServiceAccounts: []clusterspec.ServiceAccountStatus{
		machineUse("svc-a", time.Hour, "10.0.0.1"),
		machineUse("svc-b", time.Hour, "10.0.0.2"),
	}}}
	r := newReconciler(store, wl)
	r.reconcile(context.Background())

	store.spec.ServiceAccounts = machineAccounts("svc-b")
	wl.machine.ServiceAccounts = nil
	r.reconcile(context.Background())
	assertReportedUse(t, store.patchedStatus.ServiceAccounts, []clusterspec.ServiceAccountStatus{machineUse("svc-b", time.Hour, "10.0.0.2")})

	store.spec.ServiceAccounts = machineAccounts("svc-a", "svc-b")
	r.reconcile(context.Background())
	assertReportedUse(t, store.patchedStatus.ServiceAccounts, []clusterspec.ServiceAccountStatus{machineUse("svc-b", time.Hour, "10.0.0.2")})

	store.spec.ServiceAccounts = nil
	r.reconcile(context.Background())
	if len(store.patchedStatus.ServiceAccounts) != 0 {
		t.Errorf("with no accounts desired, status.serviceAccounts = %+v, want none", store.patchedStatus.ServiceAccounts)
	}
}
