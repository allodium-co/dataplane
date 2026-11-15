package run

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"google.golang.org/grpc"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/extauthz"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/authz/polaris"
	"github.com/allodium-co/dataplane/internal/authz/replay"
)

// The adapter cannot assert this itself without importing the use case, so
// the composition root, which imports both, does.
var _ app.IdentityStore = (*polaris.Client)(nil)

const (
	// replayPrefix namespaces the gateway's keys in Valkey.
	replayPrefix = "authz:dpop:"
	// readHeaderTimeout bounds how long the health server waits for request
	// headers, so a slow client cannot hold connections open.
	readHeaderTimeout = 5 * time.Second
	// shutdownTimeout bounds the drain of in-flight checks and probes after
	// SIGTERM; past it the gRPC server is stopped hard.
	shutdownTimeout = 10 * time.Second
)

// Main is cmd/authz's whole job after signal setup: load the config, run
// until ctx is done, and return the process exit code. Errors are logged
// here, at the one place that decides how they surface.
func Main(ctx context.Context, getenv func(string) string) int {
	cfg, err := LoadConfig(getenv)
	if err != nil {
		slog.Error("authz: invalid config", "err", err)
		return 1
	}
	if err := Run(ctx, cfg); err != nil {
		slog.Error("authz: stopped on error", "err", err)
		return 1
	}
	slog.Info("authz: stopped")
	return 0
}

// Run wires the gateway from cfg and serves until ctx is done, then drains
// and returns nil. It returns an error when wiring fails, a port cannot be
// bound, or a server stops on its own. Neither the issuer nor Valkey has to
// be reachable to start: until both are, /readyz reports 503 and checks
// deny with 503. Polaris, when the identity sync is enabled, need not be
// reachable either, and /readyz ignores it: its outage denies catalog
// requests only, and must not take warehouse routes out of service.
func Run(ctx context.Context, cfg Config) error {
	keys, err := newKeySource(cfg, os.ReadFile)
	if err != nil {
		return err
	}
	store := replay.New(cfg.ValkeyAddr, cfg.ValkeyPassword, replayPrefix)
	defer func() { _ = store.Close() }()
	checker, err := app.NewChecker(cfg.Policy, keys, store, nil)
	if err != nil {
		return err
	}
	if err := enableIdentitySync(checker, cfg.IdentitySync); err != nil {
		return err
	}
	ls, err := listen(ctx, cfg)
	if err != nil {
		return err
	}
	keys.Start(ctx)
	return serve(ctx, ls, checker, keys, store)
}

// newKeySource builds the static or live key source cfg names.
func newKeySource(cfg Config, readFile func(string) ([]byte, error)) (*jwks.Source, error) {
	if cfg.JWKSJSON != "" {
		s, err := jwks.NewStatic(cfg.JWKSJSON)
		return s, wrap("AUTHZ_JWKS_JSON", err)
	}
	caPEM, err := readCA(cfg.JWKSCAFile, readFile)
	if err != nil {
		return nil, err
	}
	client, err := jwks.NewHTTPClient(caPEM)
	if err != nil {
		return nil, wrap("AUTHZ_JWKS_CA_FILE", err)
	}
	s, err := jwks.NewLive(cfg.JWKSURI, client, nil)
	return s, wrap("AUTHZ_JWKS_URI", err)
}

// readCA reads the optional CA bundle once, at start-up; a rotated bundle
// takes effect on the next restart.
func readCA(path string, readFile func(string) ([]byte, error)) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	b, err := readFile(path)
	return b, wrap("AUTHZ_JWKS_CA_FILE", err)
}

// identitySyncTarget is satisfied by *app.Checker.
type identitySyncTarget interface {
	EnableIdentitySync(catalogHost string, sync *app.IdentitySync) error
}

// enableIdentitySync wires the Polaris identity store into target when cfg
// is enabled, and does nothing otherwise. No call reaches Polaris here: the
// credential file is read on the first catalog request.
func enableIdentitySync(target identitySyncTarget, cfg IdentitySyncConfig) error {
	if !cfg.Enabled() {
		return nil
	}
	store, err := polaris.New(cfg.PolarisURL, cfg.CredentialFile, nil)
	if err != nil {
		return wrap("AUTHZ_POLARIS_URL", err)
	}
	sync, err := app.NewIdentitySync(store, cfg.TTL, nil)
	if err != nil {
		return wrap("AUTHZ_IDENTITY_SYNC_TTL", err)
	}
	if err := target.EnableIdentitySync(cfg.CatalogHost, sync); err != nil {
		return wrap("AUTHZ_CATALOG_HOST", err)
	}
	slog.Info("authz: catalog identity sync enabled", "catalog_host", cfg.CatalogHost)
	return nil
}

type listeners struct {
	grpc, health net.Listener
}

// listen binds both ports before anything is served, so a port conflict is
// a start-up error rather than a half-running gateway.
func listen(ctx context.Context, cfg Config) (listeners, error) {
	var lc net.ListenConfig
	g, err := lc.Listen(ctx, "tcp", cfg.GRPCAddr)
	if err != nil {
		return listeners{}, wrap("AUTHZ_GRPC_ADDR", err)
	}
	h, err := lc.Listen(ctx, "tcp", cfg.HealthAddr)
	if err != nil {
		_ = g.Close()
		return listeners{}, wrap("AUTHZ_HEALTH_ADDR", err)
	}
	return listeners{grpc: g, health: h}, nil
}

// readiness is satisfied by *jwks.Source.
type readiness interface {
	Ready() bool
}

// pinger is satisfied by *replay.Store.
type pinger interface {
	Ping(ctx context.Context) error
}

// serve runs the ext_authz gRPC server and the health server on ls until
// ctx is done or either server fails, then shuts both down. It returns the
// server failure, or nil after a requested shutdown.
func serve(ctx context.Context, ls listeners, checker extauthz.Checker, keys readiness, store pinger) error {
	g := grpc.NewServer()
	hs := extauthz.Register(g, extauthz.New(checker, slog.Default()))
	h := &http.Server{Handler: newHealthMux(keys, store), ReadHeaderTimeout: readHeaderTimeout}

	errc := make(chan error, 2)
	go func() { errc <- g.Serve(ls.grpc) }()
	go func() { errc <- h.Serve(ls.health) }()
	slog.Info("authz: serving", "grpc_addr", ls.grpc.Addr().String(), "health_addr", ls.health.Addr().String())

	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	hs.Shutdown()
	shutdown(g, h)
	return err
}

// shutdown drains in-flight checks and probes, stopping the gRPC server
// hard if the drain outlasts shutdownTimeout.
func shutdown(g *grpc.Server, h *http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		g.GracefulStop()
		close(stopped)
	}()
	_ = h.Shutdown(ctx)
	select {
	case <-stopped:
	case <-ctx.Done():
		g.Stop()
	}
}

func newHealthMux(keys readiness, store pinger) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthzHandler)
	mux.HandleFunc("GET /readyz", readyzHandler(keys, store))
	return mux
}

// healthzHandler is the liveness probe: 200 while the process serves HTTP.
// It deliberately ignores the issuer and Valkey, whose outages a restart
// would not fix.
func healthzHandler(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

// readyzHandler is the readiness probe: 200 only while the gateway holds a
// usable key set and Valkey answers, the two things every allow needs.
func readyzHandler(keys readiness, store pinger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !keys.Ready() {
			http.Error(w, "key source not ready", http.StatusServiceUnavailable)
			return
		}
		if err := store.Ping(r.Context()); err != nil {
			http.Error(w, "replay store unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}
