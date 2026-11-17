package run

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"google.golang.org/grpc"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/catalogapi"
	"github.com/allodium-co/dataplane/internal/authz/extauthz"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/authz/polaris"
	"github.com/allodium-co/dataplane/internal/authz/replay"
)

// The adapter cannot assert these itself without importing the use case, so
// the composition root, which imports both, does.
var (
	_ app.IdentityStore         = (*polaris.Client)(nil)
	_ app.CatalogDirectory      = catalogDirectory{}
	_ catalogapi.GroupDirectory = groupDirectory{}
	_ catalogapi.TokenGroups    = (*catalogapi.Verifier)(nil)
)

// catalogDirectory is the Polaris client as an app.CatalogDirectory: the
// same client, and so the same cached service token, as the identity sync.
type catalogDirectory struct {
	*polaris.Client
}

func (d catalogDirectory) ListCatalogs(ctx context.Context) ([]app.Catalog, error) {
	catalogs, err := d.Client.ListCatalogs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]app.Catalog, len(catalogs))
	for i, c := range catalogs {
		out[i] = app.Catalog(c)
	}
	return out, nil
}

// groupDirectory is the Polaris client as a catalogapi.GroupDirectory, on
// the identity sync's client too.
type groupDirectory struct {
	*polaris.Client
}

func (d groupDirectory) CreateManagedRole(ctx context.Context, name string) (bool, error) {
	created, err := d.Client.CreateManagedRole(ctx, name)
	if errors.Is(err, polaris.ErrRoleNotManaged) {
		return false, catalogapi.ErrRoleNotManaged
	}
	return created, err
}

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
// requests and fails the catalog list and groups only, and must not take
// warehouse routes out of service.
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
	tokens, err := catalogapi.NewVerifier(keys, cfg.Policy, nil)
	if err != nil {
		return err
	}
	catalogs, err := enableIdentitySync(checker, cfg.IdentitySync, tokens)
	if err != nil {
		return err
	}
	ls, err := listen(ctx, cfg)
	if err != nil {
		return err
	}
	keys.Start(ctx)
	return serve(ctx, ls, checker, keys, store, catalogs)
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
// is enabled, and returns the handler for the catalog list and the groups
// endpoint, which use the same client; tokens reads the groups endpoint's
// caller's groups. When cfg is not enabled it does nothing and returns no
// handler. No call reaches Polaris here: the credential file is read on the
// first request that needs a sync.
func enableIdentitySync(target identitySyncTarget, cfg IdentitySyncConfig, tokens catalogapi.TokenGroups) (http.Handler, error) {
	if !cfg.Enabled() {
		return nil, nil
	}
	client, err := polaris.New(cfg.PolarisURL, cfg.CredentialFile, nil)
	if err != nil {
		return nil, wrap("AUTHZ_POLARIS_URL", err)
	}
	sync, err := app.NewIdentitySync(client, cfg.TTL, nil)
	if err != nil {
		return nil, wrap("AUTHZ_IDENTITY_SYNC_TTL", err)
	}
	if err := target.EnableIdentitySync(cfg.CatalogHost, sync); err != nil {
		return nil, wrap("AUTHZ_CATALOG_HOST", err)
	}
	lister, err := app.NewCatalogLister(catalogDirectory{client}, 0)
	if err != nil {
		return nil, err
	}
	slog.Info("authz: catalog identity sync enabled", "catalog_host", cfg.CatalogHost)
	groups := catalogapi.NewGroupsHandler(groupDirectory{client}, tokens, cfg.CatalogAdminGroup, slog.Default())
	return gatewayAPI(catalogapi.NewHandler(lister, slog.Default()), groups), nil
}

// gatewayAPI serves the catalog list and the groups endpoint, each on its
// own path, and 404 on any other.
func gatewayAPI(catalogs, groups http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(catalogapi.Path, catalogs)
	mux.Handle(catalogapi.GroupsPath, groups)
	return mux
}

// listeners holds the bound ports. catalogs is nil when the catalog list is
// not served.
type listeners struct {
	grpc, health, catalogs net.Listener
}

// listen binds every port before anything is served, so a port conflict is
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
	c, err := listenCatalogs(ctx, lc, cfg.IdentitySync)
	if err != nil {
		_ = g.Close()
		_ = h.Close()
		return listeners{}, err
	}
	return listeners{grpc: g, health: h, catalogs: c}, nil
}

// listenCatalogs binds the catalog list's port when the sync is enabled,
// and returns nil otherwise.
func listenCatalogs(ctx context.Context, lc net.ListenConfig, cfg IdentitySyncConfig) (net.Listener, error) {
	if !cfg.Enabled() {
		return nil, nil
	}
	c, err := lc.Listen(ctx, "tcp", cfg.CatalogsAddr)
	return c, wrap("AUTHZ_CATALOGS_ADDR", err)
}

// readiness is satisfied by *jwks.Source.
type readiness interface {
	Ready() bool
}

// pinger is satisfied by *replay.Store.
type pinger interface {
	Ping(ctx context.Context) error
}

// serve runs the ext_authz gRPC server, the health server and, when ls has
// its listener, the catalog list server until ctx is done or any server
// fails, then shuts them all down. It returns the server failure, or nil
// after a requested shutdown.
func serve(ctx context.Context, ls listeners, checker extauthz.Checker, keys readiness, store pinger, catalogs http.Handler) error {
	g := grpc.NewServer()
	hs := extauthz.Register(g, extauthz.New(checker, slog.Default()))
	servers := httpServers(ls, newHealthMux(keys, store), catalogs)

	errc := make(chan error, 1+len(servers))
	go func() { errc <- g.Serve(ls.grpc) }()
	for _, s := range servers {
		go func() { errc <- s.srv.Serve(s.ln) }()
	}
	slog.Info("authz: serving", "grpc_addr", ls.grpc.Addr().String(), "health_addr", ls.health.Addr().String())

	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	hs.Shutdown()
	shutdown(g, servers)
	return err
}

// httpServer is an HTTP server and the listener it serves on.
type httpServer struct {
	srv *http.Server
	ln  net.Listener
}

// httpServers pairs the health handler, and the catalog list handler when
// ls has its listener, with their listeners.
func httpServers(ls listeners, health, catalogs http.Handler) []httpServer {
	out := []httpServer{{srv: newHTTPServer(health), ln: ls.health}}
	if ls.catalogs != nil {
		out = append(out, httpServer{srv: newHTTPServer(catalogs), ln: ls.catalogs})
		slog.Info("authz: serving the catalog list", "addr", ls.catalogs.Addr().String())
	}
	return out
}

func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: readHeaderTimeout}
}

// shutdown drains in-flight checks, probes and catalog lists, stopping the
// gRPC server hard if the drain outlasts shutdownTimeout.
func shutdown(g *grpc.Server, servers []httpServer) {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		g.GracefulStop()
		close(stopped)
	}()
	for _, s := range servers {
		_ = s.srv.Shutdown(ctx)
	}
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
