package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"time"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

const (
	resyncInterval  = 30 * time.Second
	watchRetryDelay = 5 * time.Second

	waitingForGatewayMessage = "waiting for the gateway to route the warehouse"
	restartingStaleMessage   = "restarting to apply the agent's current configuration"
	restartingEndedPrefix    = "restarting: "
)

type ReconcilerConfig struct {
	AgentVersion string
	// Now is the clock tool session idleness is judged by. Nil means
	// time.Now.
	Now func() time.Time
}

type Reconciler struct {
	cfg      ReconcilerConfig
	store    SpecStore
	workload WorkloadManager
	routes   RouteTable
	trigger  chan struct{}
	now      func() time.Time
	// startedAt is when this reconciler was built. The activity it and the
	// gateway's verifiers remember is in memory, and an upgrade restarts
	// both together, so a session is never judged idle on less than one
	// timeout of this agent's own watching.
	startedAt time.Time
	idle      toolIdleState
	machine   gatewayMachineState
}

// NewReconciler builds a Reconciler. routes may be nil, which skips the
// gateway route sync.
func NewReconciler(cfg ReconcilerConfig, store SpecStore, workload WorkloadManager, routes RouteTable) *Reconciler {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Reconciler{
		cfg: cfg, store: store, workload: workload, routes: routes,
		trigger: make(chan struct{}, 1), now: now, startedAt: now(), idle: newToolIdleState(),
		machine: gatewayMachineState{lastUse: domain.ServiceAccountUse{}},
	}
}

func (r *Reconciler) Trigger() {
	select {
	case r.trigger <- struct{}{}:
	default:
	}
}

func (r *Reconciler) Run(ctx context.Context) {
	slog.Info("reconciler: starting")

	// Reconcile immediately on startup — covers the crash-restart scenario.
	r.reconcile(ctx)

	for {
		if ctx.Err() != nil {
			return
		}
		err := r.watchAndReconcile(ctx)
		if ctx.Err() != nil {
			return
		}
		slog.Warn("reconciler: watch ended, retrying", "err", err, "delay", watchRetryDelay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(watchRetryDelay):
		}
	}
}

func (r *Reconciler) watchAndReconcile(ctx context.Context) error {
	watchErr := make(chan error, 1)
	reconcileCh := make(chan struct{}, 8)

	go func() {
		watchErr <- r.store.Watch(ctx, func() {
			select {
			case reconcileCh <- struct{}{}:
			default: // already queued
			}
		})
	}()

	resync := time.NewTicker(resyncInterval)
	defer resync.Stop()

	for {
		done, err := r.watchTick(ctx, watchErr, reconcileCh, resync.C)
		if done {
			return err
		}
	}
}

// watchTick handles one iteration of the watch loop: either the watch stream
// ends (ctx done or Watch returns), in which case it's done, or a resync tick
// or a queued change or Trigger call triggers a reconcile and the loop
// continues. Split out of watchAndReconcile so the five-way select — the one branch (resync.C) that a
// unit test can't wait 30s for — can be driven directly with a fake channel.
func (r *Reconciler) watchTick(ctx context.Context, watchErr <-chan error, reconcileCh <-chan struct{}, resyncC <-chan time.Time) (done bool, err error) {
	select {
	case <-ctx.Done():
		return true, ctx.Err()
	case err := <-watchErr:
		// Once the context is done, whatever ended the watch (the HTTP
		// client's view of the cancel, or nil from a store that returns
		// cleanly) is a cancellation. select picks at random when both
		// cases are ready, so the context's error wins.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return true, ctxErr
		}
		return true, err
	case <-resyncC:
		r.reconcile(ctx)
		return false, nil
	case <-reconcileCh:
		r.reconcile(ctx)
		return false, nil
	case <-r.trigger:
		r.reconcile(ctx)
		return false, nil
	}
}

func (r *Reconciler) reconcile(ctx context.Context) {
	slog.Info("reconciler: reconcile start")

	// Routes come first and do not depend on the spec: a ClusterSpec read
	// failure must not stop the gateway's routes from healing.
	r.syncRoutes(ctx)

	spec, err := r.store.Get(ctx)
	if err != nil {
		slog.Warn("reconciler: get ClusterSpec failed", "err", err)
		return
	}
	if !r.seedIdleToolSessions(ctx) {
		return
	}

	status := domain.ClusterStatus{
		LastReconcileTime: time.Now().UTC().Format(time.RFC3339),
		AgentVersion:      r.cfg.AgentVersion,
	}

	status.Warehouses = r.reconcileWarehouses(ctx, spec.Warehouses)
	// Again once warehouses have converged, so a warehouse started or stopped
	// in this pass gets its route updated in this pass rather than the next.
	// An unchanged set costs two reads and no write.
	r.syncRoutes(ctx)
	status.SparkClusters = r.reconcileSparkClusters(ctx, spec.SparkClusters)
	var toolsPresent bool
	status.ToolSessions, toolsPresent = r.reconcileToolSessions(ctx, spec.ToolSessions)
	// And again once tool sessions have converged, so a session started or
	// stopped in this pass gets its host in this pass. A data plane with no
	// sessions, desired or running, skips it.
	if toolsPresent {
		r.syncRoutes(ctx)
	}
	status.GatewayKeys, status.ServiceAccounts = r.gatewayMachineStatus(ctx, spec.ServiceAccounts)

	if err := r.store.PatchStatus(ctx, status); err != nil {
		slog.Warn("reconciler: patch status failed", "err", err)
	}

	slog.Info("reconciler: reconcile done",
		"warehouses", len(status.Warehouses),
		"spark_clusters", len(status.SparkClusters),
		"tool_sessions", len(status.ToolSessions))
}

// gatewayMachineState is what the reconciler remembers between passes of the
// gateway's machine status. Reconcile passes run one at a time on the Run
// goroutine, so it needs no lock.
type gatewayMachineState struct {
	// keys is the last valid key set the gateway reported. A pass that reads
	// none reports these again rather than none, so the keys the control
	// plane registers with the identity provider do not flap with a gateway
	// restart.
	keys *clusterspec.JWKS
	// lastUse is the latest use seen of each desired service account. A
	// gateway pod keeps its last uses in memory, so a restarted pod reports
	// older ones or none; held here, an account's last use never goes
	// backwards for as long as this agent runs.
	lastUse domain.ServiceAccountUse
}

// gatewayMachineStatus reads the gateway's machine status and returns the
// keys and last uses to report: the last keys read, and the latest use seen
// of each service account in desired, sorted by client ID. A failed read is
// logged and reports what was read before, since neither is worth failing a
// pass over.
func (r *Reconciler) gatewayMachineStatus(ctx context.Context, desired []clusterspec.ServiceAccountSpec) (*clusterspec.JWKS, []clusterspec.ServiceAccountStatus) {
	read, err := r.workload.GatewayMachineStatus(ctx)
	if err != nil {
		slog.Warn("reconciler: reading the gateway's machine status failed, reporting the last reading", "err", err)
	} else {
		r.machine.observe(read)
	}
	r.machine.forgetRemoved(desired)
	return r.machine.keys, r.machine.lastUse.Sorted()
}

func (s *gatewayMachineState) observe(read domain.GatewayMachineStatus) {
	if read.Keys != nil {
		s.keys = read.Keys
	}
	for _, u := range read.ServiceAccounts {
		s.lastUse.Observe(u)
	}
}

// forgetRemoved drops the last use of every account no longer in desired, so
// the status stops reporting an account the control plane has deleted, and
// what is held stays bounded by the accounts that exist.
func (s *gatewayMachineState) forgetRemoved(desired []clusterspec.ServiceAccountSpec) {
	want := make(map[string]struct{}, len(desired))
	for _, a := range desired {
		want[a.ClientID] = struct{}{}
	}
	maps.DeleteFunc(s.lastUse, func(id string, _ clusterspec.ServiceAccountStatus) bool {
		_, ok := want[id]
		return !ok
	})
}

// syncRoutes refreshes the gateway's routes. A failure only means stale routes
// until the next reconcile, so it is logged rather than allowed to stop
// workload convergence.
func (r *Reconciler) syncRoutes(ctx context.Context) {
	if r.routes == nil {
		return
	}
	if err := r.routes.SyncWarehouseRoutes(ctx); err != nil {
		slog.Warn("reconciler: sync gateway routes failed", "err", err)
	}
}

// reconcileSparkClusters stops every Spark cluster that has a Deployment but
// is no longer in the spec, ready or not, then converges each desired one.
func (r *Reconciler) reconcileSparkClusters(ctx context.Context, desired []domain.SparkClusterSpec) []domain.SparkClusterStatus {
	existing := r.workload.SparkClusterIDs(ctx)
	if len(desired) == 0 && len(existing) == 0 {
		return nil
	}
	r.stopRemovedSparkClusters(ctx, desired, existing)

	statuses := make([]domain.SparkClusterStatus, 0, len(desired))
	for _, c := range desired {
		statuses = append(statuses, r.reconcileSparkCluster(ctx, c))
	}
	return statuses
}

func (r *Reconciler) stopRemovedSparkClusters(ctx context.Context, desired []domain.SparkClusterSpec, existing []string) {
	desiredIDs := make(map[string]struct{}, len(desired))
	for _, c := range desired {
		desiredIDs[c.ID] = struct{}{}
	}
	for _, id := range existing {
		if _, ok := desiredIDs[id]; !ok {
			slog.Info("reconciler: stopping removed spark cluster", "id", id)
			if err := r.workload.EnsureSparkClusterStopped(ctx, id); err != nil {
				slog.Warn("reconciler: stop removed spark cluster failed", "id", id, "err", err)
			}
		}
	}
}

func (r *Reconciler) reconcileSparkCluster(ctx context.Context, c domain.SparkClusterSpec) domain.SparkClusterStatus {
	phase, message, err := r.workload.SparkClusterPhase(ctx, c)
	if err != nil {
		return domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: err.Error()}
	}
	if phase == clusterspec.PhaseStopped {
		return r.startSparkCluster(ctx, c)
	}
	// Checked for a cluster in error too: a crash-looping cluster whose
	// config the agent has since changed is recreated with the new config,
	// which is how a config fix reaches it.
	if status, restarting := r.restartSparkClusterIfStale(ctx, c); restarting {
		return status
	}
	return existingSparkClusterStatus(c, phase, message)
}

func (r *Reconciler) startSparkCluster(ctx context.Context, c domain.SparkClusterSpec) domain.SparkClusterStatus {
	slog.Info("reconciler: starting spark cluster", "id", c.ID, "name", c.Name)
	if err := r.workload.EnsureSparkClusterRunning(ctx, c); err != nil {
		return domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: refusedSparkClusterMessage(c, err, nil)}
	}
	return domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseStarting}
}

// existingSparkClusterStatus is the status of a Spark cluster that exists
// with a current config, with the executor's message in every phase: a
// running or starting cluster the executor quota starves of executors says
// so. One in error is reported and left in place rather than stopped: the
// kubelet keeps retrying it, so a cause outside the pod that clears brings it
// back to running on its own, and the user can stop it.
func existingSparkClusterStatus(c domain.SparkClusterSpec, phase domain.Phase, message string) domain.SparkClusterStatus {
	if phase != clusterspec.PhaseRunning && phase != clusterspec.PhaseError {
		phase = clusterspec.PhaseStarting
	}
	return domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: phase, Message: message}
}

// restartSparkClusterIfStale stops a Spark cluster that exists but was created
// from a different rendering than the agent produces now, and reports true
// when it decided the cluster's status. Spark reads spark-defaults.conf and
// the auth-proxy reads its Envoy bootstrap only at startup, so a running
// cluster never picks up a changed config on its own. It is only stopped
// here: the next pass reads it as stopped and the normal start path recreates
// it with the current config, where starting it in this pass would race the
// create against the delete still in progress.
//
// A check that cannot run leaves the cluster alone, because that must never
// take a healthy cluster down. A check that ran and refused the spec stops
// it and reports the refusal: the refused value is in what the cluster runs,
// and a container restart would run it again. The next pass's start path
// refuses the same spec, so the error stays reported while the spec does.
// Spark switched off is acted on the same way: every cluster holds a storage
// key that no row or column rule stands in front of, so none may keep
// running.
func (r *Reconciler) restartSparkClusterIfStale(ctx context.Context, c domain.SparkClusterSpec) (domain.SparkClusterStatus, bool) {
	stale, err := r.workload.SparkClusterConfigStale(ctx, c)
	if errors.Is(err, domain.ErrInvalidSpec) || errors.Is(err, domain.ErrSparkUnavailable) {
		return r.stopRefusedSparkCluster(ctx, c, err), true
	}
	if err != nil {
		slog.Warn("reconciler: spark cluster config check failed, leaving it as it is", "id", c.ID, "name", c.Name, "err", err)
		return domain.SparkClusterStatus{}, false
	}
	if !stale {
		return domain.SparkClusterStatus{}, false
	}
	slog.Info("reconciler: restarting spark cluster to apply its current config", "id", c.ID, "name", c.Name)
	if err := r.workload.EnsureSparkClusterStopped(ctx, c.ID); err != nil {
		return domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: err.Error()}, true
	}
	return domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseStarting, Message: restartingStaleMessage}, true
}

// stopRefusedSparkCluster stops a Spark cluster whose spec the agent refuses,
// and reports it in error with the refusal, which names the refused field.
func (r *Reconciler) stopRefusedSparkCluster(ctx context.Context, c domain.SparkClusterSpec, refusal error) domain.SparkClusterStatus {
	slog.Warn("reconciler: spark cluster spec refused, stopping it", "id", c.ID, "name", c.Name, "err", refusal)
	stopErr := r.workload.EnsureSparkClusterStopped(ctx, c.ID)
	return domain.SparkClusterStatus{ID: c.ID, Name: c.Name, Phase: clusterspec.PhaseError, Message: refusedSparkClusterMessage(c, refusal, stopErr)}
}

// refusedSparkClusterMessage is refusedSpecMessage, except for Spark switched
// off, which reports domain.SparkUnavailableMessage alone whatever the stop
// did: that message is identical for every Spark refusal, so the control
// plane cannot tell one data plane's reason from another's. A failed stop is
// logged, and the next pass stops the cluster again.
func refusedSparkClusterMessage(c domain.SparkClusterSpec, refusal, stopErr error) string {
	if !errors.Is(refusal, domain.ErrSparkUnavailable) {
		return refusedSpecMessage(refusal, stopErr)
	}
	if stopErr != nil {
		slog.Warn("reconciler: stopping a spark cluster while Spark is unavailable failed", "id", c.ID, "name", c.Name, "err", stopErr)
	}
	return domain.SparkUnavailableMessage
}

// refusedSpecMessage is the status message of a workload stopped for a
// refused spec: the refusal, and the stop's error too when the workload may
// still be running.
func refusedSpecMessage(refusal, stopErr error) string {
	if stopErr == nil {
		return refusal.Error()
	}
	return fmt.Sprintf("%v; stopping it failed: %v", refusal, stopErr)
}

// reconcileToolSessions stops every session that has a pod but is no longer
// in the spec, then converges each desired session, stopping any that has
// been idle for its timeout. It reports false when there was nothing to do:
// no session desired and none running.
func (r *Reconciler) reconcileToolSessions(ctx context.Context, desired []domain.ToolSessionSpec) ([]domain.ToolSessionStatus, bool) {
	r.pruneIdleToolSessions(desired)
	existing := r.workload.ToolSessionIDs(ctx)
	if len(desired) == 0 && len(existing) == 0 {
		return nil, false
	}
	r.stopRemovedToolSessions(ctx, desired, existing)

	activity := r.readToolActivity(ctx, desired, existing)
	statuses := make([]domain.ToolSessionStatus, 0, len(desired))
	for _, s := range desired {
		statuses = append(statuses, r.reconcileToolSession(ctx, s, activity))
	}
	return statuses, true
}

func (r *Reconciler) stopRemovedToolSessions(ctx context.Context, desired []domain.ToolSessionSpec, existing []string) {
	desiredIDs := make(map[string]struct{}, len(desired))
	for _, s := range desired {
		desiredIDs[s.ID] = struct{}{}
	}
	for _, id := range existing {
		if _, ok := desiredIDs[id]; !ok {
			slog.Info("reconciler: stopping removed tool session", "id", id)
			if err := r.workload.EnsureToolSessionStopped(ctx, id); err != nil {
				slog.Warn("reconciler: stop removed tool session failed", "id", id, "err", err)
			}
		}
	}
}

// reconcileToolSession keeps a session stopped as idle stopped whatever the
// spec wants, stops a session the spec wants stopped, and converges any
// other towards running; a desired phase the contract does not allow is
// refused when the session is started.
func (r *Reconciler) reconcileToolSession(ctx context.Context, s domain.ToolSessionSpec, activity toolActivity) domain.ToolSessionStatus {
	if r.idleToolSessionSpent(s.ID) {
		return r.keepIdleToolSessionStopped(ctx, s)
	}
	if s.DesiredPhase == clusterspec.PhaseStopped {
		return r.stopToolSession(ctx, s.ID)
	}
	return r.runToolSession(ctx, s, activity)
}

// stopToolSession stops the session on every pass rather than only when it
// has a pod, so a Service whose pod is already gone is removed too.
func (r *Reconciler) stopToolSession(ctx context.Context, id string) domain.ToolSessionStatus {
	if err := r.workload.EnsureToolSessionStopped(ctx, id); err != nil {
		return domain.ToolSessionStatus{ID: id, Phase: clusterspec.PhaseError, Message: err.Error()}
	}
	return domain.ToolSessionStatus{ID: id, Phase: clusterspec.PhaseStopped}
}

func (r *Reconciler) runToolSession(ctx context.Context, s domain.ToolSessionSpec, activity toolActivity) domain.ToolSessionStatus {
	phase, message, err := r.workload.ToolSessionPhase(ctx, s.ID)
	if err != nil {
		return domain.ToolSessionStatus{ID: s.ID, Phase: clusterspec.PhaseError, Message: err.Error()}
	}
	switch phase {
	case clusterspec.PhaseStopped:
		slog.Info("reconciler: starting tool session", "id", s.ID, "tool", s.Tool, "size", s.Size)
		if err := r.workload.EnsureToolSessionRunning(ctx, s); err != nil {
			return domain.ToolSessionStatus{ID: s.ID, Phase: clusterspec.PhaseError, Message: err.Error()}
		}
		return domain.ToolSessionStatus{ID: s.ID, Phase: clusterspec.PhaseStarting}
	case clusterspec.PhaseRunning:
		return r.runningToolSession(ctx, s, activity)
	case clusterspec.PhaseError:
		return r.restartEndedToolSession(ctx, s.ID, message)
	}
	return domain.ToolSessionStatus{ID: s.ID, Phase: clusterspec.PhaseStarting}
}

// runningToolSession stops a running session that has been idle for its
// timeout, and reports any other running.
func (r *Reconciler) runningToolSession(ctx context.Context, s domain.ToolSessionSpec, activity toolActivity) domain.ToolSessionStatus {
	if r.toolSessionIdle(s, activity) {
		return r.stopIdleToolSession(ctx, s)
	}
	return domain.ToolSessionStatus{ID: s.ID, Phase: clusterspec.PhaseRunning}
}

// restartEndedToolSession stops a session that cannot serve as it is: its pod
// has ended, or its pod has no Service. With restartPolicy Always a pod only
// ends when the node removes it, such as on eviction or node loss, and a pod
// lacks its Service only when a start was cut short between the two creates.
// Either way the session is wanted and is brought back rather than left in
// error. It is only stopped here: the next pass reads it as
// stopped and the normal start path recreates it, where starting it in this
// pass would race the create against the delete still in progress. The
// user's volume is kept.
func (r *Reconciler) restartEndedToolSession(ctx context.Context, id, message string) domain.ToolSessionStatus {
	slog.Info("reconciler: restarting tool session", "id", id, "reason", message)
	if err := r.workload.EnsureToolSessionStopped(ctx, id); err != nil {
		return domain.ToolSessionStatus{ID: id, Phase: clusterspec.PhaseError, Message: err.Error()}
	}
	return domain.ToolSessionStatus{ID: id, Phase: clusterspec.PhaseStarting, Message: restartingEndedPrefix + message}
}

// reconcileWarehouses stops every warehouse that has a Deployment but is no
// longer in the spec, ready or not, then converges each desired one.
func (r *Reconciler) reconcileWarehouses(ctx context.Context, desired []domain.WarehouseSpec) []domain.WarehouseStatus {
	existing := r.workload.WarehouseIDs(ctx)
	if len(desired) == 0 && len(existing) == 0 {
		return nil
	}
	r.stopRemovedWarehouses(ctx, desired, existing)

	statuses := make([]domain.WarehouseStatus, 0, len(desired))
	for _, w := range desired {
		statuses = append(statuses, r.reconcileWarehouse(ctx, w))
	}
	return statuses
}

func (r *Reconciler) stopRemovedWarehouses(ctx context.Context, desired []domain.WarehouseSpec, existing []string) {
	desiredIDs := make(map[string]struct{}, len(desired))
	for _, w := range desired {
		desiredIDs[w.ID] = struct{}{}
	}
	for _, id := range existing {
		if _, ok := desiredIDs[id]; !ok {
			slog.Info("reconciler: stopping removed warehouse", "id", id)
			if err := r.workload.EnsureWarehouseStopped(ctx, id); err != nil {
				slog.Warn("reconciler: stop removed warehouse failed", "id", id, "err", err)
			}
		}
	}
}

func (r *Reconciler) reconcileWarehouse(ctx context.Context, w domain.WarehouseSpec) domain.WarehouseStatus {
	phase, message, err := r.workload.WarehousePhase(ctx, w.ID)
	if err != nil {
		return domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseError, Message: err.Error()}
	}
	if phase == clusterspec.PhaseStopped {
		return r.startWarehouse(ctx, w)
	}
	// Checked for a warehouse in error too: a crash-looping warehouse whose
	// config the agent has since changed is recreated with the new config,
	// which is how a config fix reaches it.
	if status, restarting := r.restartIfStale(ctx, w); restarting {
		return status
	}
	return r.existingWarehouseStatus(ctx, w, phase, message)
}

func (r *Reconciler) startWarehouse(ctx context.Context, w domain.WarehouseSpec) domain.WarehouseStatus {
	slog.Info("reconciler: starting warehouse", "id", w.ID, "name", w.Name)
	if err := r.workload.EnsureWarehouseRunning(ctx, w); err != nil {
		return domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseError, Message: err.Error()}
	}
	return domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseStarting}
}

// existingWarehouseStatus is the status of a warehouse that exists with a
// current config. One in error is reported and left in place rather than
// stopped: the kubelet keeps retrying it, so a cause outside the pod that
// clears brings it back to running on its own, and the user can stop it.
func (r *Reconciler) existingWarehouseStatus(ctx context.Context, w domain.WarehouseSpec, phase domain.Phase, message string) domain.WarehouseStatus {
	switch phase {
	case clusterspec.PhaseRunning:
		return r.runningWarehouseStatus(ctx, w)
	case clusterspec.PhaseError:
		return domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseError, Message: message}
	}
	return domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseStarting}
}

// restartIfStale stops a warehouse that exists but was created from a
// different rendering than the agent produces now, and reports true when it
// decided the warehouse's status. Trino reads its config files only at
// startup, so a running warehouse never picks up a changed config on its own.
// It is only stopped here: the next pass reads it as stopped and the normal
// start path recreates it with the current config, where starting it in this
// pass would race the create against the delete still in progress.
//
// A check that cannot run leaves the warehouse alone, because that must never
// take a healthy warehouse down. A check that ran and refused the spec stops
// it and reports the refusal: the refused value is in what the warehouse
// runs, and a container restart would run it again. The next pass's start
// path refuses the same spec, so the error stays reported while the spec
// does.
func (r *Reconciler) restartIfStale(ctx context.Context, w domain.WarehouseSpec) (domain.WarehouseStatus, bool) {
	stale, err := r.workload.WarehouseConfigStale(ctx, w)
	if errors.Is(err, domain.ErrInvalidSpec) {
		return r.stopRefusedWarehouse(ctx, w, err), true
	}
	if err != nil {
		slog.Warn("reconciler: warehouse config check failed, leaving it as it is", "id", w.ID, "name", w.Name, "err", err)
		return domain.WarehouseStatus{}, false
	}
	if !stale {
		return domain.WarehouseStatus{}, false
	}
	slog.Info("reconciler: restarting warehouse to apply its current config", "id", w.ID, "name", w.Name)
	if err := r.workload.EnsureWarehouseStopped(ctx, w.ID); err != nil {
		return domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseError, Message: err.Error()}, true
	}
	return domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseStarting, Message: restartingStaleMessage}, true
}

// stopRefusedWarehouse is stopRefusedSparkCluster for a warehouse.
func (r *Reconciler) stopRefusedWarehouse(ctx context.Context, w domain.WarehouseSpec, refusal error) domain.WarehouseStatus {
	slog.Warn("reconciler: warehouse spec refused, stopping it", "id", w.ID, "name", w.Name, "err", refusal)
	stopErr := r.workload.EnsureWarehouseStopped(ctx, w.ID)
	return domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseError, Message: refusedSpecMessage(refusal, stopErr)}
}

// runningWarehouseStatus reports a ready warehouse as running only once the
// gateway routes it, so a browser never gets a 404 for a running warehouse.
func (r *Reconciler) runningWarehouseStatus(ctx context.Context, w domain.WarehouseSpec) domain.WarehouseStatus {
	if r.routes == nil {
		return domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseRunning}
	}
	routed, err := r.routes.WarehouseRouted(ctx, w.ID)
	if err != nil {
		return domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseStarting, Message: err.Error()}
	}
	if !routed {
		return domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseStarting, Message: waitingForGatewayMessage}
	}
	return domain.WarehouseStatus{ID: w.ID, Name: w.Name, Phase: clusterspec.PhaseRunning}
}
