package bootstrap

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/connector"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/gatewayxds"
	"github.com/allodium-co/dataplane/internal/reconciler"
	"github.com/allodium-co/dataplane/internal/usagebuffer"
	"github.com/allodium-co/dataplane/internal/usagereporter"
)

// Main is cmd/agent's entire job: set up logging, build the signal-aware
// root context, load config, and run until Run returns or the process is
// signalled. It returns the process exit code so cmd/agent/main.go can stay
// a one-line shell — see the package doc for why that split matters for
// coverage and the CRAP gate.
//
// LoadConfig's error is logged here, at the one place that decides how a
// config error is surfaced; Run's error is not re-logged here — Run already
// logs at its own failure point (today only "failed to init executor"), and
// the single-handling rule says an error is logged OR returned, never both.
func Main() int {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, nil)))

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cfg, err := LoadConfig(os.Getenv, os.ReadFile)
	if err != nil {
		slog.Error("config: invalid", "err", err)
		return 1
	}

	if err := Run(ctx, cfg); err != nil {
		return 1
	}
	slog.Info("agent stopped")
	return 0
}

// Run wires the agent's dependencies from cfg and blocks on the control-plane
// stream until ctx is cancelled. The only fatal step is building the executor
// (newExecutor, which includes the gateway's xDS listener): every other
// wiring failure (usage buffer, health server) is logged and degrades rather
// than stopping the agent, matching cmd/agent's behaviour before this package
// existed. The desired-state and usage wiring are split into their own
// functions below (each handling its own disabled-when-unconfigured case) so
// Run itself carries only the one decision point go test can never exercise
// without a real cluster (executor.New) — keeping Run's CRAP score low can't
// come from coverage here, so it has to come from a minimal CC.
func Run(ctx context.Context, cfg Config) error {
	exec, xds, err := newExecutor(ctx, cfg)
	if err != nil {
		slog.Error("failed to init executor", "err", err)
		return err
	}

	usageDrainer, closer := wireUsage(ctx, cfg, exec)
	defer closer.Close()

	specStore := wireSpecStore(cfg, exec)
	applier, reporter := wireDesiredState(ctx, cfg, specStore, exec, xds)

	conn := connector.New(cfg.ControlPlaneURL, cfg.AgentID, cfg.WorkspaceID, cfg.ControlPlaneToken,
		cfg.AgentVersion, cfg.ControlPlaneTLS, cfg.CABundlePEM, usageDrainer, applier, reporter)

	go serveHealth(cfg.HealthPort, newHealthMux(conn))

	slog.Info("agent starting", "agent_id", cfg.AgentID, "workspace_id", cfg.WorkspaceID,
		"control_plane", cfg.ControlPlaneURL, "health_port", cfg.HealthPort)
	conn.Run(ctx)
	return nil
}

// newExecutor builds the executor and, when the gateway is on, starts the
// xDS server it publishes the gateway's routes to, serving until ctx is done.
func newExecutor(ctx context.Context, cfg Config) (*executor.Executor, *gatewayxds.Server, error) {
	if cfg.Executor.GatewayDomain == "" {
		exec, err := executor.New(cfg.Executor, nil)
		return exec, nil, err
	}
	var lc net.ListenConfig
	lis, err := lc.Listen(ctx, "tcp", ":"+cfg.XDSPort)
	if err != nil {
		return nil, nil, fmt.Errorf("listen for the gateway's xDS on :%s: %w", cfg.XDSPort, err)
	}
	xds := gatewayxds.New(slog.Default())
	go serveGatewayXDS(ctx, xds, lis)
	exec, err := executor.New(cfg.Executor, xds)
	return exec, xds, err
}

func serveGatewayXDS(ctx context.Context, xds *gatewayxds.Server, lis net.Listener) {
	if err := xds.Serve(ctx, lis); err != nil {
		slog.Error("gateway xds server error", "err", err)
	}
}

// wireUsage opens the on-disk usage buffer at cfg.UsageBufferPath (billing
// epic cff.1) and, on success, starts the usage reporter's sampler goroutine
// against it. The reporter samples on the agent's own clock into the durable
// buffer; the connector drains the buffer to the stream while connected, so
// a lost connection delays delivery but never loses a sample (cff.1.2).
//
// A failure to open the buffer only disables usage reporting — it does not
// fail agent startup, matching today's behaviour. Returns the drainer the
// connector streams from (nil when disabled) and a Closer Run can
// unconditionally defer — a no-op when disabled, so Run itself never needs
// a nil check.
func wireUsage(ctx context.Context, cfg Config, exec *executor.Executor) (connector.UsageDrainer, io.Closer) {
	buf, err := usagebuffer.Open(cfg.UsageBufferPath)
	if err != nil {
		slog.Error("usage buffer: open failed — usage reporting disabled", "err", err, "path", cfg.UsageBufferPath)
		return nil, nopCloser{}
	}

	reporter := usagereporter.New(usagereporter.Config{
		Namespace:   cfg.K8sNamespace,
		AgentID:     cfg.AgentID,
		WorkspaceID: cfg.WorkspaceID,
		Region:      cfg.BillingRegion,
	}, exec.K8s())
	go reporter.RunSampler(ctx, buf.Append)

	return buf, buf
}

// nopCloser lets wireUsage give Run a Closer to unconditionally defer even
// when the usage buffer failed to open.
type nopCloser struct{}

func (nopCloser) Close() error { return nil }

// wireSpecStore returns the ClusterSpec adapter (reconciler.SpecStore) when
// CLUSTER_SPEC_NAME is configured, or nil when the agent runs without the
// reconciler loop. SpecStore is the applier for desired state pushed down
// the stream, so it must exist before the connector.
func wireSpecStore(cfg Config, exec *executor.Executor) *reconciler.SpecStore {
	if cfg.ClusterSpecName == "" {
		return nil
	}
	return reconciler.NewSpecStore(reconciler.Config{
		Namespace: cfg.K8sNamespace,
		SpecName:  cfg.ClusterSpecName,
	}, exec.K8s())
}

// wireDesiredState derives the connector's DesiredApplier/StatusReporter
// from specStore — both nil when specStore is nil, disabling that path for
// an agent with no CLUSTER_SPEC_NAME — and, only when specStore is
// configured, starts the reconciler loop against it. Reconciler (app use
// case) drives workload convergence via WorkloadManager (executor adapter),
// reading the CR that ApplySpec keeps in sync with desired state. The
// executor is also its RouteTable, so the gateway's routes are only kept in
// step while the reconciler loop runs.
func wireDesiredState(ctx context.Context, cfg Config, specStore *reconciler.SpecStore, exec *executor.Executor, xds *gatewayxds.Server) (connector.DesiredApplier, connector.StatusReporter) {
	if specStore == nil {
		return nil, nil
	}
	rec := app.NewReconciler(app.ReconcilerConfig{
		AgentVersion: cfg.AgentVersion,
	}, specStore, exec, exec)
	reconcileOnRoutingChange(xds, rec.Trigger)
	go rec.Run(ctx)
	return specStore, specStore
}

func reconcileOnRoutingChange(xds *gatewayxds.Server, trigger func()) {
	if xds != nil {
		xds.OnRoutingChange(trigger)
	}
}

// healthChecker is the connectivity probe healthzHandler needs. Satisfied by
// *connector.Connector; decoupled here so the handler can be tested against
// a fake instead of a real Connector.
type healthChecker interface {
	IsConnected() bool
}

// newHealthMux builds the /healthz mux serveHealth listens with.
func newHealthMux(checker healthChecker) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", healthzHandler(checker))
	return mux
}

// healthzHandler reports 200 while checker is connected to the control
// plane, 503 otherwise — the liveness/readiness probe Kubernetes polls.
func healthzHandler(checker healthChecker) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if checker.IsConnected() {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

// healthReadHeaderTimeout bounds how long serveHealth waits for a client's
// request headers — cmd/agent's old http.ListenAndServe shorthand had no
// such bound (gosec G114, slowloris-vulnerable); moving this server into its
// own function is a reasonable place to close that rather than carry it
// forward unexamined.
const healthReadHeaderTimeout = 5 * time.Second

// serveHealth runs the health mux until it fails to bind or is closed. A
// bind failure only logs — it does not fail agent startup, matching today's
// behaviour: a broken health endpoint shouldn't stop the agent from doing
// its real job. The error classification is split into logHealthServerError
// so it's covered by a test instead of living inside the unrunnable
// ListenAndServe call.
func serveHealth(port string, mux *http.ServeMux) {
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           mux,
		ReadHeaderTimeout: healthReadHeaderTimeout,
	}
	logHealthServerError(srv.ListenAndServe())
}

// logHealthServerError logs err as a health-server failure unless it's nil
// or http.ErrServerClosed — the error ListenAndServe always returns after a
// graceful Shutdown/Close, which is not a failure.
func logHealthServerError(err error) {
	if err == nil || err == http.ErrServerClosed {
		return
	}
	slog.Error("health server error", "err", err)
}
