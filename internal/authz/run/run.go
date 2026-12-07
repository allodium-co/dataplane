package run

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"google.golang.org/grpc"

	"github.com/allodium-co/dataplane/internal/authz/activityapi"
	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/app/ruleapp"
	"github.com/allodium-co/dataplane/internal/authz/catalogapi"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/extauthz"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/authz/kernelidp"
	"github.com/allodium-co/dataplane/internal/authz/polaris"
	"github.com/allodium-co/dataplane/internal/authz/replay"
	"github.com/allodium-co/dataplane/internal/authz/rulebundle"
	"github.com/allodium-co/dataplane/internal/authz/rulestore"
	"github.com/allodium-co/dataplane/internal/authz/rulestore/ruleadapter"
	"github.com/allodium-co/dataplane/internal/authz/toolstore"
	"github.com/allodium-co/dataplane/internal/authz/trinodryrun"
	"github.com/allodium-co/dataplane/internal/authz/valkeytls"
)

// The adapter cannot assert these itself without importing the use case, so
// the composition root, which imports both, does.
var (
	_ app.IdentityStore           = identityStore{}
	_ app.CatalogDirectory        = catalogDirectory{}
	_ catalogapi.GroupDirectory   = groupDirectory{}
	_ catalogapi.TokenGroups      = (*catalogapi.Verifier)(nil)
	_ catalogapi.TokenSubject     = (*catalogapi.Verifier)(nil)
	_ catalogapi.SignInCodeIssuer = (*app.Checker)(nil)
	_ app.ToolSessionStore        = (*toolstore.Store)(nil)
	_ activityapi.Source          = (*app.Checker)(nil)
	_ catalogapi.TokenIdentity    = (*catalogapi.Verifier)(nil)
	_ catalogapi.RuleService      = (*ruleapp.RuleService)(nil)
	_ ruleapp.GroupDirectory      = groupDirectory{}
	_ ruleapp.Store               = (*ruleadapter.Rules)(nil)
	_ ruleapp.DryRunner           = (*trinodryrun.Runner)(nil)
	_ ruleapp.DryRunner           = noDryRun{}
	_ rulebundle.Source           = (*rulestore.Store)(nil)
)

// identityStore is the Polaris client as an app.IdentityStore.
type identityStore struct {
	*polaris.Client
}

func (s identityStore) CreateManagedRole(ctx context.Context, name string) (bool, error) {
	created, err := s.Client.CreateManagedRole(ctx, name)
	if errors.Is(err, polaris.ErrRoleNotManaged) {
		return false, app.ErrRoleNotManaged
	}
	return created, err
}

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
	// replayPrefix and toolPrefix namespace the gateway's keys in Valkey:
	// spent DPoP proofs, and tool sign-in codes and sessions.
	replayPrefix = "authz:dpop:"
	toolPrefix   = "authz:tool:"
	// readHeaderTimeout bounds how long the health server waits for request
	// headers, so a slow client cannot hold connections open.
	readHeaderTimeout = 5 * time.Second
	// shutdownTimeout bounds the drain of in-flight checks and probes after
	// SIGTERM; past it the gRPC server is stopped hard.
	shutdownTimeout = 10 * time.Second
	// armInterval is how often the gateway arms the replay store, so that
	// after a Valkey restart its warming window starts within seconds,
	// rather than at the first request, which on a quiet data plane could
	// be much later and would then refuse requests for a whole window.
	armInterval = 5 * time.Second

	// kernelUpstreamTimeout bounds one token request to the IdP, connect to
	// last byte. The identity container retries a failed refresh well
	// before its access token expires, so a slow IdP costs a retry, not a
	// sign-out.
	kernelUpstreamTimeout = 10 * time.Second
	// kernelReadTimeout bounds reading a token request, at most a few KiB,
	// so a client trickling its body cannot hold a connection open.
	kernelReadTimeout = 10 * time.Second
	// kernelWriteTimeout outlasts kernelUpstreamTimeout, so a slow IdP
	// still gets its 502 written instead of a dropped connection.
	kernelWriteTimeout = kernelUpstreamTimeout + 5*time.Second
	// kernelIdleTimeout closes keep-alive connections a tool pod leaves open
	// between refreshes, minutes apart.
	kernelIdleTimeout = 60 * time.Second
	// kernelMaxHeaderBytes caps a token request's headers: a DPoP proof
	// carrying its public key is under 1 KiB.
	kernelMaxHeaderBytes = 16 << 10

	// The activity server's client is the agent, polling with a bodiless
	// GET; the answer is built from memory. Its bounds only keep a stuck
	// or misbehaving connection from being held open.
	activityReadTimeout    = 5 * time.Second
	activityWriteTimeout   = 10 * time.Second
	activityIdleTimeout    = 60 * time.Second
	activityMaxHeaderBytes = 8 << 10

	// The rule bundle's clients are the warehouses' policy sidecars, long
	// polling with a bodiless GET that is held for up to rulebundle.MaxWait
	// and answered from memory, after at most one bounded TokenReview.
	// ruleBundleTimeout outlasts the longest hold and a review, and cancels
	// a request past them; the write timeout outlasts it in turn, so even
	// that request's 503 is written rather than its connection dropped. The
	// read timeout bounds only reading the request: a held request's
	// context outlives it.
	ruleBundleTimeout        = rulebundle.MaxWait + 15*time.Second
	ruleBundleReadTimeout    = 5 * time.Second
	ruleBundleWriteTimeout   = ruleBundleTimeout + 5*time.Second
	ruleBundleIdleTimeout    = 60 * time.Second
	ruleBundleMaxHeaderBytes = 8 << 10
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
// bound, the Valkey CA file is unusable, or a server stops on its own.
// Neither the issuer nor Valkey has to be reachable to start: until both
// are, /readyz reports 503 and checks deny with 503. A Valkey whose
// certificate the CA file does not verify counts as unreachable. While the replay store warms after losing its data, checks
// deny with 503 too, but /readyz stays 200: see Store.Ping. Polaris, when the identity sync is enabled, need not be
// reachable either, and /readyz ignores it: its outage denies catalog
// requests and fails the catalog list, groups and tool sign-in codes only,
// and must not take warehouse routes out of service. The same holds for the
// IdP's token endpoint and the kernel IdP route, for Postgres when the
// rules API is enabled, and for the Kubernetes API when the rule bundle is:
// neither is waited for to start or to be ready, since the verifier is the
// ext_authz of every browser request. A Postgres outage fails rules
// requests with 503 and leaves the rule bundle serving the last rules it
// read, and a Kubernetes API outage fails only bundle requests from
// warehouses not recently checked, with 503. An unusable rule bundle salt
// key file stops it from starting.
func Run(ctx context.Context, cfg Config) error {
	keys, err := newKeySource(cfg, os.ReadFile)
	if err != nil {
		return err
	}
	stores, err := newValkeyStores(cfg)
	if err != nil {
		return err
	}
	defer stores.close()
	checker, err := newChecker(cfg.Policy, keys, stores.replay, stores.tools)
	if err != nil {
		return err
	}
	ruleStore, closeRules, err := openRuleStore(cfg.Rules)
	if err != nil {
		return err
	}
	defer closeRules()
	ep, err := newEndpoints(cfg, checker, keys, ruleStore)
	if err != nil {
		return err
	}
	ls, err := listen(ctx, cfg)
	if err != nil {
		return err
	}
	keys.Start(ctx)
	defer startArming(ctx, stores.replay, domain.ReplayTTL(cfg.Policy), armInterval, slog.Default())()
	defer ep.bundle.start(ctx)()
	return serve(ctx, ls, checker, keys, stores.replay, ep.catalogs, ep.kernelIdP, activityapi.NewHandler(checker), ep.bundle.handler)
}

// endpoints are the HTTP handlers that are each served only when
// configured: nil, or a zero ruleBundle, when off.
type endpoints struct {
	catalogs, kernelIdP http.Handler
	bundle              ruleBundle
}

// newEndpoints builds the catalog list, the kernel IdP route and the rule
// bundle, each as cfg configures it, sharing checker, keys and the rule
// store.
func newEndpoints(cfg Config, checker *app.Checker, keys app.KeySource, ruleStore *rulestore.Store) (endpoints, error) {
	catalogs, err := newCatalogs(checker, keys, cfg, ruleStore)
	if err != nil {
		return endpoints{}, err
	}
	kernelIdP, err := newKernelIdP(cfg, os.ReadFile)
	if err != nil {
		return endpoints{}, err
	}
	bundle, err := newRuleBundle(cfg.RuleBundle, ruleStore)
	if err != nil {
		return endpoints{}, err
	}
	return endpoints{catalogs: catalogs, kernelIdP: kernelIdP, bundle: bundle}, nil
}

// valkeyStores are the replay store and the tool session store, on the
// same Valkey.
type valkeyStores struct {
	replay *replay.Store
	tools  *toolstore.Store
}

func (s valkeyStores) close() {
	_ = s.replay.Close()
	_ = s.tools.Close()
}

// newValkeyStores builds both stores on a TLS dialer that trusts only the
// CA in cfg.ValkeyCAFile. The file is read here once, so a gateway without
// a usable CA refuses to start instead of serving 503s; the dialer reads it
// again for every new connection, so a rotated CA reaches a running gateway.
func newValkeyStores(cfg Config) (valkeyStores, error) {
	if _, err := valkeytls.LoadRoots(cfg.ValkeyCAFile); err != nil {
		return valkeyStores{}, wrap("AUTHZ_VALKEY_CA_FILE", err)
	}
	dial := valkeytls.NewDialer(cfg.ValkeyCAFile)
	return valkeyStores{
		replay: replay.New(cfg.ValkeyAddr, cfg.ValkeyPassword, replayPrefix, dial),
		tools:  toolstore.New(cfg.ValkeyAddr, cfg.ValkeyPassword, toolPrefix, dial),
	}, nil
}

// newCatalogs builds the verifier for the gateway's own endpoints and, on
// it, the handler enableIdentitySync returns: the catalog list, the groups
// endpoint, the tool sign-in code endpoint and, when store is not nil, the
// rules API, or nil without the sync.
func newCatalogs(checker *app.Checker, keys app.KeySource, cfg Config, store *rulestore.Store) (http.Handler, error) {
	tokens, err := catalogapi.NewVerifier(keys, cfg.Policy, nil)
	if err != nil {
		return nil, err
	}
	signIn := catalogapi.NewSignInHandler(checker, tokens, slog.Default())
	return enableIdentitySync(checker, cfg.IdentitySync, tokens, signIn, rulesSetup{cfg: cfg.Rules, store: rulesAPIStore(store)})
}

// openRuleStore opens the rule store when cfg enables the rules API, and
// returns no store and a close that does nothing otherwise. The rules API
// and the rule bundle share it, and so its few connections. Opening never
// dials Postgres: the pool connects on the first request that reads it.
func openRuleStore(cfg RulesConfig) (*rulestore.Store, func(), error) {
	if !cfg.Enabled() {
		return nil, func() {}, nil
	}
	s, err := rulestore.Open(cfg.DB)
	if err != nil {
		return nil, nil, fmt.Errorf("rules API store (AUTHZ_RULES_DB_*): %w", err)
	}
	return s, s.Close, nil
}

// rulesAPIStore is the rules API's view of s, nil when there is no store,
// so the API stays off rather than wrapping a nil store.
func rulesAPIStore(s *rulestore.Store) ruleapp.Store {
	if s == nil {
		return nil
	}
	return ruleadapter.New(s)
}

// ruleBundle is the rule bundle's handler and the cache behind it; both
// are nil when the bundle is off, and the cache when there is no rule
// store.
type ruleBundle struct {
	handler http.Handler
	cache   *rulebundle.Cache
}

// newRuleBundle builds the rule bundle when cfg enables it, reading the
// salt key file, which must hold a secret. Without a rule store it refuses
// every request: an empty bundle would tell the warehouses that no table
// has rules. Nothing here reaches Postgres or the Kubernetes API.
func newRuleBundle(cfg RuleBundleConfig, store *rulestore.Store) (ruleBundle, error) {
	if !cfg.Enabled() {
		return ruleBundle{}, nil
	}
	secret, err := rulebundle.ReadSaltSecret(cfg.SaltKeyFile)
	if err != nil {
		return ruleBundle{}, wrap("AUTHZ_RULE_BUNDLE_SALT_KEY_FILE", err)
	}
	var cache *rulebundle.Cache
	if store != nil {
		cache = rulebundle.NewCache(rulebundle.CacheConfig{Source: store, Catalog: cfg.Catalog, SaltKey: rulebundle.SaltKey(secret, cfg.Catalog)})
		slog.Info("authz: rule bundle enabled", "catalog", cfg.Catalog)
	} else {
		slog.Error("authz: the rule bundle is enabled without the rule store (AUTHZ_RULES_DB_HOST): " +
			"every bundle request is refused with 503, and the warehouses' policy refuses queries without a bundle")
	}
	auth := rulebundle.NewAuthenticator(rulebundle.NewReviewer(rulebundle.ReviewerConfig{
		APIServer:      cfg.APIServer,
		CAFile:         cfg.APICAFile,
		TokenFile:      cfg.APITokenFile,
		Audience:       cfg.Audience,
		ServiceAccount: cfg.ServiceAccount,
	}), rulebundle.AuthenticatorConfig{})
	h := rulebundle.NewHandler(rulebundle.HandlerConfig{Cache: cache, Auth: auth})
	return ruleBundle{handler: http.TimeoutHandler(h, ruleBundleTimeout, "rule bundle unavailable"), cache: cache}, nil
}

// start runs the cache's refresher until ctx is done or stop is called;
// stop returns once it has. Without a cache there is nothing to run.
func (b ruleBundle) start(ctx context.Context) (stop func()) {
	if b.cache == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.cache.Run(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
}

// rulesSetup is the rules API's configuration and its store; store is nil
// when the API is off.
type rulesSetup struct {
	cfg   RulesConfig
	store ruleapp.Store
}

// newRulesHandler builds the rules API on the identity sync's Polaris
// client, which asks Polaris with the caller's own token whether the caller
// may manage access on a catalog and loads a table's schema, and on the
// groups endpoint's group directory. It returns nil when rules has no
// store. Nothing here reaches Postgres, Polaris or a warehouse.
func newRulesHandler(rules rulesSetup, client *polaris.Client, tokens catalogapi.TokenIdentity) (http.Handler, error) {
	if rules.store == nil {
		return nil, nil
	}
	dryRun, err := newDryRunner(rules.cfg)
	if err != nil {
		return nil, err
	}
	svc, err := ruleapp.NewRuleService(ruleapp.Config{
		Identity: catalogapi.RuleIdentity(tokens),
		Access:   client,
		Schemas:  client,
		Groups:   groupDirectory{client},
		DryRun:   dryRun,
		Store:    rules.store,
	})
	if err != nil {
		return nil, fmt.Errorf("rules API: %w", err)
	}
	slog.Info("authz: rules API enabled", "dry_run", rules.cfg.DryRunEnabled())
	return catalogapi.NewRulesHandler(svc, slog.Default()), nil
}

// newDryRunner builds the warehouses' dry runner when cfg names them, and
// noDryRun otherwise.
func newDryRunner(cfg RulesConfig) (ruleapp.DryRunner, error) {
	if !cfg.DryRunEnabled() {
		return noDryRun{}, nil
	}
	r, err := trinodryrun.New(trinodryrun.Config{Namespace: cfg.WarehouseNamespace, Catalog: cfg.WarehouseCatalog})
	if err != nil {
		return nil, wrap("AUTHZ_WAREHOUSE_NAMESPACE", err)
	}
	return r, nil
}

// noDryRun is the dry runner of a data plane whose warehouses the verifier
// was not told about. The use case requires a dry runner, and a
// Trino-evaluated rule must never be stored untyped, so every dry run is
// refused as the warehouse being unavailable.
type noDryRun struct{}

func (noDryRun) DryRun(context.Context, ruleapp.DryRunRequest) (string, error) {
	return "", ruleapp.ErrWarehouseUnavailable
}

// armer is satisfied by *replay.Store.
type armer interface {
	Arm(ctx context.Context, ttl time.Duration) (time.Duration, error)
}

// startArming arms store with the replay TTL ttl now and every interval,
// in the background, until the returned stop is called; stop waits for the
// last call to return, so the store can be closed after it.
func startArming(ctx context.Context, store armer, ttl, every time.Duration, log *slog.Logger) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		keepArmed(ctx, store, ttl, every, log)
	}()
	return func() {
		cancel()
		<-done
	}
}

// keepArmed arms store until ctx is done. A failure changes nothing: every
// claim arms the store as well, and fails closed while Valkey is down.
func keepArmed(ctx context.Context, store armer, ttl, every time.Duration, log *slog.Logger) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	var w armWatch
	for {
		left, err := store.Arm(ctx, ttl)
		if ctx.Err() != nil {
			return
		}
		w.observe(log, left, err)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// armWatch logs what arming finds when it changes, not on every tick: the
// first failure of a run of them, and the start of a warming window, which
// says Valkey lost its data and DPoP requests are refused until it ends.
type armWatch struct {
	failing, warming bool
}

func (w *armWatch) observe(log *slog.Logger, left time.Duration, err error) {
	if err != nil {
		if !w.failing {
			log.Warn("authz: cannot arm the replay store; requests arm it as they come", "err", err)
		}
		w.failing = true
		return
	}
	w.failing = false
	warming := left > 0
	if warming && !w.warming {
		log.Warn("authz: replay store is warming after losing its data; DPoP requests are refused until it is warm", "retry_after", left)
	}
	w.warming = warming
}

// newKernelIdP builds the kernel IdP route when cfg enables it, and returns
// nil otherwise. Its client trusts the JWKS CA bundle when one is set: the
// token endpoint is on the same IdP as the jwks_uri.
func newKernelIdP(cfg Config, readFile func(string) ([]byte, error)) (http.Handler, error) {
	if !cfg.KernelIdP.Enabled() {
		return nil, nil
	}
	caPEM, err := readCA(cfg.JWKSCAFile, readFile)
	if err != nil {
		return nil, err
	}
	client, err := jwks.NewHTTPClient(caPEM)
	if err != nil {
		return nil, wrap("AUTHZ_JWKS_CA_FILE", err)
	}
	client.Timeout = kernelUpstreamTimeout
	p, err := kernelidp.New(cfg.KernelIdP.ClientID, cfg.KernelIdP.TokenEndpoint, client, slog.Default())
	if err != nil {
		return nil, fmt.Errorf("kernel IdP route: %w", err)
	}
	slog.Info("authz: kernel IdP route enabled", "client_id", cfg.KernelIdP.ClientID)
	return p, nil
}

// newChecker builds the checker on the replay store and lets it decide tool
// hosts with tools. Tool sessions are always enabled: a tool host depends on
// neither the identity sync nor the catalog. tools shares Valkey with the
// replay store, so readiness, which pings the replay store, covers it.
func newChecker(policy domain.Config, keys app.KeySource, replay app.ReplayStore, tools app.ToolSessionStore) (*app.Checker, error) {
	checker, err := app.NewChecker(policy, keys, replay, nil)
	if err != nil {
		return nil, err
	}
	if err := checker.EnableToolSessions(tools, nil); err != nil {
		return nil, err
	}
	return checker, nil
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

// catalogTokens reads the claims the gateway's own endpoints need: the
// groups endpoint's caller's groups and a rule change's author. It is
// satisfied by *catalogapi.Verifier.
type catalogTokens interface {
	catalogapi.TokenGroups
	catalogapi.TokenIdentity
}

// identitySyncTarget is satisfied by *app.Checker.
type identitySyncTarget interface {
	EnableIdentitySync(catalogHost string, sync *app.IdentitySync) error
}

// enableIdentitySync wires the Polaris identity store into target when cfg
// is enabled, and returns the handler for the catalog list, the groups
// endpoint and, when rules has a store, the rules API, which use the same
// client, with signIn, the tool sign-in code endpoint, beside them; tokens
// reads the groups endpoint's caller's groups and a rule change's author.
// signIn needs no Polaris, but it is served on the same listener, which
// exists only with the sync, as does the catalog virtual host its route is
// on. When cfg is not enabled it does nothing and returns no handler. No
// call reaches Polaris or Postgres here: the credential file is read on the
// first request that needs a sync, and the rule store connects on the first
// rules request.
func enableIdentitySync(target identitySyncTarget, cfg IdentitySyncConfig, tokens catalogTokens, signIn http.Handler, rules rulesSetup) (http.Handler, error) {
	if !cfg.Enabled() {
		return nil, nil
	}
	client, err := polaris.New(cfg.PolarisURL, cfg.CredentialFile, nil)
	if err != nil {
		return nil, wrap("AUTHZ_POLARIS_URL", err)
	}
	sync, err := app.NewIdentitySync(identityStore{client}, cfg.TTL, nil)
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
	rulesAPI, err := newRulesHandler(rules, client, tokens)
	if err != nil {
		return nil, err
	}
	slog.Info("authz: catalog identity sync enabled", "catalog_host", cfg.CatalogHost)
	groups := catalogapi.NewGroupsHandler(groupDirectory{client}, tokens, cfg.CatalogAdminGroup, slog.Default())
	return gatewayAPI(catalogapi.NewHandler(lister, slog.Default()), groups, signIn, rulesAPI), nil
}

// gatewayAPI serves the catalog list, the groups endpoint, the tool sign-in
// code endpoint and, unless rules is nil, the rules endpoints, each on its
// own path, and 404 on any other.
func gatewayAPI(catalogs, groups, signIn, rules http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(catalogapi.Path, catalogs)
	mux.Handle(catalogapi.GroupsPath, groups)
	mux.Handle(catalogapi.SignInPath, signIn)
	if rules != nil {
		for _, p := range []string{catalogapi.RulesPath, catalogapi.RulesExportPath, catalogapi.RulesImportPath, catalogapi.RulesHistoryPath} {
			mux.Handle(p, rules)
		}
	}
	return mux
}

// listeners holds the bound ports. catalogs is nil when the catalog list is
// not served, kernelIdP when the kernel IdP route is not, ruleBundle when
// the rule bundle is not; the tool session activity is always served.
type listeners struct {
	grpc, health, activity, catalogs, kernelIdP, ruleBundle net.Listener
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
		closeAll(g)
		return listeners{}, wrap("AUTHZ_HEALTH_ADDR", err)
	}
	a, err := lc.Listen(ctx, "tcp", cfg.ActivityAddr)
	if err != nil {
		closeAll(g, h)
		return listeners{}, wrap("AUTHZ_ACTIVITY_ADDR", err)
	}
	c, err := listenCatalogs(ctx, lc, cfg.IdentitySync)
	if err != nil {
		closeAll(g, h, a)
		return listeners{}, err
	}
	k, err := listenKernelIdP(ctx, lc, cfg.KernelIdP)
	if err != nil {
		closeAll(g, h, a, c)
		return listeners{}, err
	}
	b, err := listenRuleBundle(ctx, lc, cfg.RuleBundle)
	if err != nil {
		closeAll(g, h, a, c, k)
		return listeners{}, err
	}
	return listeners{grpc: g, health: h, activity: a, catalogs: c, kernelIdP: k, ruleBundle: b}, nil
}

// listenRuleBundle binds the rule bundle's port when it is enabled, and
// returns nil otherwise.
func listenRuleBundle(ctx context.Context, lc net.ListenConfig, cfg RuleBundleConfig) (net.Listener, error) {
	if !cfg.Enabled() {
		return nil, nil
	}
	b, err := lc.Listen(ctx, "tcp", cfg.Addr)
	return b, wrap("AUTHZ_RULE_BUNDLE_ADDR", err)
}

// closeAll closes every listener in ls that was bound.
func closeAll(ls ...net.Listener) {
	for _, l := range ls {
		if l != nil {
			_ = l.Close()
		}
	}
}

// listenKernelIdP binds the kernel IdP route's port when the route is
// enabled, and returns nil otherwise.
func listenKernelIdP(ctx context.Context, lc net.ListenConfig, cfg KernelIdPConfig) (net.Listener, error) {
	if !cfg.Enabled() {
		return nil, nil
	}
	k, err := lc.Listen(ctx, "tcp", cfg.Addr)
	return k, wrap("AUTHZ_KERNEL_IDP_ADDR", err)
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

// serve runs the ext_authz gRPC server, the health server, the tool
// session activity server and, each when ls has its listener, the catalog
// list server, the kernel IdP route and the rule bundle until ctx is done
// or any server fails, then shuts them all down. It returns the server
// failure, or nil after a requested shutdown.
func serve(ctx context.Context, ls listeners, checker extauthz.Checker, keys readiness, store pinger, catalogs, kernelIdP, activity, ruleBundle http.Handler) error {
	g := grpc.NewServer()
	hs := extauthz.Register(g, extauthz.New(checker, slog.Default()))
	servers := httpServers(ls, newHealthMux(keys, store), activity, catalogs, kernelIdP, ruleBundle)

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

// httpServers pairs the health and tool session activity handlers, and the
// catalog list handler, the kernel IdP route and the rule bundle each when
// ls has its listener, with their listeners.
func httpServers(ls listeners, health, activity, catalogs, kernelIdP, ruleBundle http.Handler) []httpServer {
	out := []httpServer{
		{srv: newHTTPServer(health), ln: ls.health},
		{srv: newActivityServer(activity), ln: ls.activity},
	}
	slog.Info("authz: serving the tool session activity", "addr", ls.activity.Addr().String())
	if ls.catalogs != nil {
		out = append(out, httpServer{srv: newHTTPServer(catalogs), ln: ls.catalogs})
		slog.Info("authz: serving the catalog list", "addr", ls.catalogs.Addr().String())
	}
	if ls.kernelIdP != nil {
		out = append(out, httpServer{srv: newKernelIdPServer(kernelIdP), ln: ls.kernelIdP})
		slog.Info("authz: serving the kernel IdP route", "addr", ls.kernelIdP.Addr().String())
	}
	if ls.ruleBundle != nil {
		out = append(out, httpServer{srv: newRuleBundleServer(ruleBundle), ln: ls.ruleBundle})
		slog.Info("authz: serving the rule bundle", "addr", ls.ruleBundle.Addr().String())
	}
	return out
}

func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: readHeaderTimeout}
}

// newKernelIdPServer bounds every phase of a connection, since its clients
// are tool pods, which run users' code, rather than Envoy in this pod.
func newKernelIdPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       kernelReadTimeout,
		WriteTimeout:      kernelWriteTimeout,
		IdleTimeout:       kernelIdleTimeout,
		MaxHeaderBytes:    kernelMaxHeaderBytes,
	}
}

// newActivityServer bounds every phase of a connection: it listens on the
// pod network, where a NetworkPolicy, not this pod, decides who connects.
func newActivityServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       activityReadTimeout,
		WriteTimeout:      activityWriteTimeout,
		IdleTimeout:       activityIdleTimeout,
		MaxHeaderBytes:    activityMaxHeaderBytes,
	}
}

// newRuleBundleServer bounds every phase of a connection: it listens on the
// pod network, where a NetworkPolicy, not this pod, decides who connects.
func newRuleBundleServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       ruleBundleReadTimeout,
		WriteTimeout:      ruleBundleWriteTimeout,
		IdleTimeout:       ruleBundleIdleTimeout,
		MaxHeaderBytes:    ruleBundleMaxHeaderBytes,
	}
}

// shutdown drains in-flight checks, probes, activity reads, catalog lists,
// token requests and bundle polls, stopping the gRPC server hard if the drain outlasts
// shutdownTimeout.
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
// usable key set and Valkey answers, the two things every allow needs. A
// warming replay store does not make it 503; see Store.Ping.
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
