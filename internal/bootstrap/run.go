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
	"sync/atomic"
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
	warnRuleBundleUnset(slog.Default(), cfg.Executor.TrinoRuleBundle)

	if err := Run(ctx, cfg); err != nil {
		return 1
	}
	slog.Info("agent stopped")
	return 0
}

// Run wires the agent's dependencies from cfg and blocks on the control-plane
// stream until ctx is cancelled. Only building the executor and the gateway's
// xDS listener is fatal; every other wiring failure is logged and degrades.
func Run(ctx context.Context, cfg Config) error {
	exec, xds, xdsCheck, err := newExecutor(ctx, cfg)
	if err != nil {
		slog.Error("failed to init executor", "err", err)
		return err
	}

	usageDrainer, closer, usageCheck := wireUsage(ctx, cfg, exec)
	defer closer.Close()

	specStore := wireSpecStore(cfg, exec)
	applier, reporter, recCheck := wireDesiredState(ctx, cfg, specStore, exec, xds)

	conn := connector.New(cfg.ControlPlaneURL, cfg.AgentID, cfg.WorkspaceID, cfg.ControlPlaneToken,
		cfg.AgentVersion, cfg.ControlPlaneTLS, cfg.CABundlePEM, usageDrainer, applier, reporter)

	checks := compactLivenessChecks(xdsCheck, usageCheck, recCheck)
	go serveHealth(cfg.HealthPort, NewHealthMux(conn, checks...))

	slog.Info("agent starting", "agent_id", cfg.AgentID, "workspace_id", cfg.WorkspaceID,
		"control_plane", cfg.ControlPlaneURL, "health_port", cfg.HealthPort)
	conn.Run(ctx)
	return nil
}

func newExecutor(ctx context.Context, cfg Config) (*executor.Executor, *gatewayxds.Server, *LivenessCheck, error) {
	if cfg.Executor.GatewayDomain == "" {
		exec, err := executor.New(cfg.Executor, nil)
		return exec, nil, nil, err
	}
	var lc net.ListenConfig
	lis, err := lc.Listen(ctx, "tcp", ":"+cfg.XDSPort)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("listen for the gateway's xDS on :%s: %w", cfg.XDSPort, err)
	}
	xds := gatewayxds.New(slog.Default())
	alive := &atomic.Bool{}
	alive.Store(true)
	go serveGatewayXDS(ctx, xds, lis, alive)
	exec, err := executor.New(cfg.Executor, xds)
	return exec, xds, &LivenessCheck{Name: "gateway-xds", Alive: alive.Load}, err
}

func serveGatewayXDS(ctx context.Context, xds *gatewayxds.Server, lis net.Listener, alive *atomic.Bool) {
	if err := xds.Serve(ctx, lis); err != nil {
		if ctx.Err() == nil && alive != nil {
			alive.Store(false)
		}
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
func wireUsage(ctx context.Context, cfg Config, exec *executor.Executor) (connector.UsageDrainer, io.Closer, *LivenessCheck) {
	buf, err := usagebuffer.Open(cfg.UsageBufferPath)
	if err != nil {
		slog.Error("usage buffer: open failed — usage reporting disabled", "err", err, "path", cfg.UsageBufferPath)
		return nil, nopCloser{}, nil
	}

	reporter := usagereporter.New(usagereporter.Config{
		Namespace:   cfg.K8sNamespace,
		AgentID:     cfg.AgentID,
		WorkspaceID: cfg.WorkspaceID,
		Region:      cfg.BillingRegion,
	}, exec.K8s())
	go reporter.RunSampler(ctx, buf.Append)

	return buf, buf, &LivenessCheck{Name: "usage-sampler", Alive: reporter.Alive}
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
func wireDesiredState(ctx context.Context, cfg Config, specStore *reconciler.SpecStore, exec *executor.Executor, xds *gatewayxds.Server) (connector.DesiredApplier, connector.StatusReporter, *LivenessCheck) {
	if specStore == nil {
		return nil, nil, nil
	}
	rec := app.NewReconciler(app.ReconcilerConfig{
		AgentVersion: cfg.AgentVersion,
	}, specStore, exec, exec)
	reconcileOnRoutingChange(xds, rec.Trigger)
	go rec.Run(ctx)
	return specStore, specStore, &LivenessCheck{Name: "reconciler", Alive: rec.Alive}
}

func reconcileOnRoutingChange(xds *gatewayxds.Server, trigger func()) {
	if xds != nil {
		xds.OnRoutingChange(trigger)
	}
}

type HealthSource interface {
	IsConnected() bool
	WriteMetrics(w io.Writer)
}

type LivenessCheck struct {
	Name  string
	Alive func() bool
}

func compactLivenessChecks(checks ...*LivenessCheck) []LivenessCheck {
	out := make([]LivenessCheck, 0, len(checks))
	for _, c := range checks {
		if c != nil {
			out = append(out, *c)
		}
	}
	return out
}

func NewHealthMux(source HealthSource, checks ...LivenessCheck) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthzHandler(checks))
	mux.HandleFunc("GET /readyz", readyzHandler(source))
	mux.HandleFunc("GET /metrics", metricsHandler(source))
	return mux
}

func healthzHandler(checks []LivenessCheck) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for _, c := range checks {
			if !c.Alive() {
				http.Error(w, c.Name+" stalled", http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	}
}

func readyzHandler(source HealthSource) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if source.IsConnected() {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Error(w, "control plane disconnected", http.StatusServiceUnavailable)
	}
}

func metricsHandler(source HealthSource) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		source.WriteMetrics(w)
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
