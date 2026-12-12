package run

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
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
	"github.com/allodium-co/dataplane/internal/authz/netcanary"
	"github.com/allodium-co/dataplane/internal/authz/polaris"
	"github.com/allodium-co/dataplane/internal/authz/replay"
	"github.com/allodium-co/dataplane/internal/authz/rulebundle"
	"github.com/allodium-co/dataplane/internal/authz/rulestore"
	"github.com/allodium-co/dataplane/internal/authz/rulestore/ruleadapter"
	"github.com/allodium-co/dataplane/internal/authz/sparkgate"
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
	_ catalogapi.TokenAdminClaims = (*catalogapi.Verifier)(nil)
	_ catalogapi.TokenSubject     = (*catalogapi.Verifier)(nil)
	_ catalogapi.SignInCodeIssuer = (*app.Checker)(nil)
	_ app.ToolSessionStore        = (*toolstore.Store)(nil)
	_ activityapi.Source          = (*app.Checker)(nil)
	_ activityapi.Admission       = sparkAdmission{}
	_ ruleCounter                 = (*rulestore.Store)(nil)
	_ sparkgate.PrincipalChecker  = (*polaris.Client)(nil)
	_ catalogapi.TokenIdentity    = (*catalogapi.Verifier)(nil)
	_ catalogapi.RuleService      = (*ruleapp.RuleService)(nil)
	_ ruleapp.GroupDirectory      = groupDirectory{}
	_ ruleapp.Store               = (*ruleadapter.Rules)(nil)
	_ ruleapp.DryRunner           = (*trinodryrun.Runner)(nil)
	_ ruleapp.DryRunner           = noDryRun{}
	_ ruleapp.Enforcement         = (*netpolGate)(nil)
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
	// sparkAdmissionTimeout bounds the rule store read behind one Spark
	// admission, well inside the activity server's write timeout, so a
	// Postgres that does not answer refuses the start with a 503 instead
	// of holding the agent's start.
	sparkAdmissionTimeout = 2 * time.Second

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
// requests and, with Spark on, the agent's Spark admissions with 503, and
// leaves the rule bundle serving the last rules it
// read, and a Kubernetes API outage fails only bundle requests from
// warehouses not recently checked, with 503. An unusable rule bundle salt
// key file stops it from starting. Nor is the NetworkPolicy canary waited
// for, and /readyz ignores it: until it confirms that the cluster enforces
// NetworkPolicy, creating and importing rules is refused with 409 and every
// other rules request is served as usual, unless the override for test
// stacks accepts rules regardless. With machine access, an unusable signing
// key file stops it from starting, but neither the IdP's token endpoint nor
// the Kubernetes API the service accounts are watched through is waited
// for: until the watch has read them, and whenever it has not confirmed
// them recently, Basic requests are denied with 503, and an IdP outage
// denies with 503 the Basic requests that need a fresh token.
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
	if err := enableRenameGuard(checker, ruleStore); err != nil {
		return err
	}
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
	defer ep.netpol.start(ctx)()
	defer ep.machine.start(ctx)()
	activity := activityapi.NewHandler(checker, newSparkAdmission(cfg.Spark.Enabled, ruleStore), ep.machine)
	return serve(ctx, ls, checker, keys, stores.replay, ep.catalogs, ep.kernelIdP, activity, ep.bundle.handler)
}

// ruleCounter reports whether any catalog has a rule. *rulestore.Store
// satisfies it.
type ruleCounter interface {
	HasAnyRule(ctx context.Context) (bool, error)
}

// sparkAdmission answers the agent whether a Spark cluster may start: only
// with Spark switched on and no rule in any catalog, since a cluster holds
// a storage key that reads past every rule. rules is nil when the rules API
// is off, and then no rule can exist.
type sparkAdmission struct {
	enabled bool
	rules   ruleCounter
	timeout time.Duration
	log     *slog.Logger
}

// newSparkAdmission is the admission for the switch enabled over store, nil
// when the rules API is off.
func newSparkAdmission(enabled bool, store *rulestore.Store) sparkAdmission {
	a := sparkAdmission{enabled: enabled, timeout: sparkAdmissionTimeout, log: slog.Default()}
	if store != nil {
		a.rules = store
	}
	return a
}

// SparkAdmission reads the rule store only with Spark on: off, the answer
// is no whatever it holds. A store that cannot be read within the timeout
// is an error, logged here, since the agent learns only that there is no
// answer.
func (a sparkAdmission) SparkAdmission(ctx context.Context) (bool, error) {
	if !a.enabled || a.rules == nil {
		return a.enabled, nil
	}
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	has, err := a.rules.HasAnyRule(ctx)
	if err != nil {
		a.log.WarnContext(ctx, "authz: cannot tell whether any rule exists, so no Spark cluster is admitted", "err", err)
		return false, err
	}
	return !has, nil
}

// endpoints are the HTTP handlers that are each served only when
// configured, nil, or a zero ruleBundle or netpolGuard, when off; and the
// machine path, whose status is served either way, zero when off.
type endpoints struct {
	catalogs, kernelIdP http.Handler
	bundle              ruleBundle
	netpol              netpolGuard
	machine             machineAccess
}

// newEndpoints builds the catalog list, the kernel IdP route, the rule
// bundle and the machine path, each as cfg configures it, sharing checker,
// keys and the rule store, and the NetworkPolicy guard the rules API asks
// before it creates a rule.
func newEndpoints(cfg Config, checker *app.Checker, keys app.KeySource, ruleStore *rulestore.Store) (endpoints, error) {
	netpol, err := newNetpolGuard(cfg)
	if err != nil {
		return endpoints{}, err
	}
	catalogs, err := newCatalogs(checker, keys, cfg, ruleStore, netpol.port())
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
	machinePath, err := enableMachineAccess(cfg, checker, os.ReadFile)
	if err != nil {
		return endpoints{}, err
	}
	return endpoints{catalogs: catalogs, kernelIdP: kernelIdP, bundle: bundle, netpol: netpol, machine: machinePath}, nil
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
// rules API, asking enforcement before it creates a rule, or nil without
// the sync.
func newCatalogs(checker *app.Checker, keys app.KeySource, cfg Config, store *rulestore.Store, enforcement ruleapp.Enforcement) (http.Handler, error) {
	tokens, err := catalogapi.NewVerifier(keys, cfg.Policy, nil)
	if err != nil {
		return nil, err
	}
	signIn := catalogapi.NewSignInHandler(checker, tokens, slog.Default())
	return enableIdentitySync(checker, cfg.IdentitySync, tokens, signIn, rulesSetup{cfg: cfg.Rules, store: rulesAPIStore(store), enforcement: enforcement, spark: cfg.Spark})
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

// rulesSetup is the rules API's configuration, its store, what it asks
// before it creates a rule, and the Spark switch its write gate checks;
// store is nil when the API is off.
type rulesSetup struct {
	cfg         RulesConfig
	store       ruleapp.Store
	enforcement ruleapp.Enforcement
	spark       SparkConfig
}

// newRulesHandler builds the rules API on the identity sync's Polaris
// client, which asks Polaris with the caller's own token whether the caller
// may manage access on a catalog and loads a table's schema, and with its
// own credential whether Spark's principal still exists, and on the groups
// endpoint's group directory. It returns nil when rules has no store.
// Nothing here reaches Postgres, Polaris, a warehouse or the object store.
func newRulesHandler(rules rulesSetup, client *polaris.Client, tokens catalogapi.TokenIdentity) (http.Handler, error) {
	if rules.store == nil {
		return nil, nil
	}
	dryRun, err := newDryRunner(rules.cfg)
	if err != nil {
		return nil, err
	}
	gate, err := newSparkGate(rules.spark, client)
	if err != nil {
		return nil, err
	}
	svc, err := ruleapp.NewRuleService(ruleapp.Config{
		Identity:    catalogapi.RuleIdentity(tokens),
		Access:      client,
		Schemas:     client,
		Groups:      groupDirectory{client},
		DryRun:      dryRun,
		Store:       rules.store,
		Enforcement: rules.enforcement,
		Gate:        gate,
	})
	if err != nil {
		return nil, fmt.Errorf("rules API: %w", err)
	}
	slog.Info("authz: rules API enabled", "dry_run", rules.cfg.DryRunEnabled(),
		"spark_enabled", rules.spark.Enabled, "retired_spark_key", rules.spark.RetiredKey != nil)
	return catalogapi.NewRulesHandler(svc, slog.Default()), nil
}

// newSparkGate builds the rules API's write gate from cfg, asking Polaris
// through principals whether Spark's principal is gone. With Spark on it
// refuses every rule write and asks nothing.
func newSparkGate(cfg SparkConfig, principals sparkgate.PrincipalChecker) (*sparkgate.Gate, error) {
	gate, err := sparkgate.New(sparkgate.Config{
		SparkEnabled: cfg.Enabled,
		Principal:    cfg.Principal,
		Principals:   principals,
		RetiredKey:   cfg.RetiredKey,
		Logger:       slog.Default(),
	})
	if err != nil {
		return nil, fmt.Errorf("rules API: %w", err)
	}
	return gate, nil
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

// unenforcedWarnInterval spaces the warnings of a verifier that accepts
// rules while NetworkPolicy enforcement is not confirmed: once a minute,
// not once a request.
const unenforcedWarnInterval = time.Minute

// netpolGuard is what the rules API asks before it creates a rule, and the
// canary monitor behind it. Both are nil when the rules API is off; the
// monitor is nil without a canary.
type netpolGuard struct {
	gate    *netpolGate
	monitor *netcanary.Monitor
}

// newNetpolGuard builds the guard of cfg's rules API: a monitor of the
// canary when its URL is set, dialling Polaris at the identity sync's URL
// as its control, and a gate over it that refuses until the monitor
// confirms enforcement, unless the override accepts rules regardless.
// Nothing here dials the canary or Polaris.
func newNetpolGuard(cfg Config) (netpolGuard, error) {
	if !cfg.Rules.Enabled() {
		return netpolGuard{}, nil
	}
	monitor, err := newNetpolMonitor(cfg.Rules.NetpolCanaryURL, cfg.IdentitySync.PolarisURL)
	if err != nil {
		return netpolGuard{}, err
	}
	gate := &netpolGate{allowUnenforced: cfg.Rules.AllowUnenforcedNetworkPolicy, log: slog.Default(), now: time.Now}
	if monitor != nil {
		gate.monitor = monitor
	}
	if gate.allowUnenforced {
		slog.Warn("authz: access rules are accepted without NetworkPolicy enforcement " +
			"(AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY): for test stacks only, never a customer's cluster")
	}
	return netpolGuard{gate: gate, monitor: monitor}, nil
}

// newNetpolMonitor builds the canary's monitor when canaryURL is set, and
// returns nil otherwise.
func newNetpolMonitor(canaryURL, polarisURL string) (*netcanary.Monitor, error) {
	if canaryURL == "" {
		return nil, nil
	}
	control, err := controlAddr(polarisURL)
	if err != nil {
		return nil, wrap("AUTHZ_POLARIS_URL", err)
	}
	m, err := netcanary.NewMonitor(netcanary.MonitorConfig{CanaryURL: canaryURL, Control: control})
	if err != nil {
		return nil, wrap("AUTHZ_NETPOL_CANARY_URL", err)
	}
	slog.Info("authz: NetworkPolicy canary enabled; rules are created only while it confirms enforcement",
		"canary", canaryURL, "control", control)
	return m, nil
}

// controlAddr is the host:port of Polaris's base URL, the scheme's default
// port when it names none: what the verifier dials to show that Polaris is
// up while the canary cannot reach it.
func controlAddr(polarisURL string) (string, error) {
	u, err := url.Parse(polarisURL)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("has no host for the NetworkPolicy canary's control to dial")
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

// port is the rules API's Enforcement port: nil when the API is off.
func (g netpolGuard) port() ruleapp.Enforcement {
	if g.gate == nil {
		return nil
	}
	return g.gate
}

// start runs the monitor until ctx is done or stop is called; stop returns
// once it has. Without a monitor there is nothing to run.
func (g netpolGuard) start(ctx context.Context) (stop func()) {
	if g.monitor == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.monitor.Run(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
}

// enforcementSource is satisfied by *netcanary.Monitor.
type enforcementSource interface {
	Enforced() error
}

// errNoCanary refuses rules on a rules API configured with neither a
// canary nor the override, which LoadConfig does not allow.
var errNoCanary = fmt.Errorf("%w: no NetworkPolicy canary is configured", netcanary.ErrNotEnforced)

// netpolGate answers the rules API from the canary's monitor. With
// allowUnenforced it accepts every rule, warning at most once per
// unenforcedWarnInterval while the monitor does not confirm enforcement.
type netpolGate struct {
	monitor         enforcementSource // nil without a canary
	allowUnenforced bool
	log             *slog.Logger
	now             func() time.Time

	mu       sync.Mutex
	warnedAt time.Time
}

func (g *netpolGate) NetworkPolicyEnforced(ctx context.Context) error {
	if g.monitor == nil {
		if g.allowUnenforced {
			return nil
		}
		return errNoCanary
	}
	err := g.monitor.Enforced()
	if err == nil || !g.allowUnenforced {
		return err
	}
	g.warnUnenforced(ctx, err)
	return nil
}

// warnUnenforced warns that a rule is accepted without enforcement, unless
// it did within unenforcedWarnInterval.
func (g *netpolGate) warnUnenforced(ctx context.Context, err error) {
	now := g.now()
	g.mu.Lock()
	due := g.warnedAt.IsZero() || now.Sub(g.warnedAt) >= unenforcedWarnInterval
	if due {
		g.warnedAt = now
	}
	g.mu.Unlock()
	if due {
		g.log.WarnContext(ctx, "authz: accepting access rules although NetworkPolicy enforcement is not confirmed "+
			"(AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY)", "err", err)
	}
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

// renameGuardTarget is satisfied by *app.Checker.
type renameGuardTarget interface {
	EnableRenameGuard(tables app.RuleTables) error
}

// enableRenameGuard has target refuse renaming a table that has access
// rules, as store holds them. Without a store it does nothing: then no
// table can have rules, and Trino's policy, which reads the rules through
// the rule bundle, has none to enforce either.
func enableRenameGuard(target renameGuardTarget, store *rulestore.Store) error {
	if store == nil {
		return nil
	}
	return target.EnableRenameGuard(ruleTables{store})
}

// catalogRules lists a catalog's access rules; *rulestore.Store does.
type catalogRules interface {
	ListCatalog(ctx context.Context, catalog string) ([]rulestore.Record, error)
}

// ruleTables is the rule store as an app.RuleTables: the distinct tables a
// catalog's rules are stored under. The store's errors name the operation
// and a scrubbed Postgres message, never a row.
type ruleTables struct {
	rules catalogRules
}

func (t ruleTables) RuleTables(ctx context.Context, catalog string) ([]domain.TableName, error) {
	records, err := t.rules.ListCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	tables := []domain.TableName{}
	for _, r := range records {
		key := fmt.Sprintf("%q/%q", r.Namespace, r.Table)
		if !seen[key] {
			seen[key] = true
			tables = append(tables, domain.TableName{Namespace: r.Namespace, Name: r.Table})
		}
	}
	return tables, nil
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
	client, err := newJWKSHTTPClient(caPEM)
	if err != nil {
		return nil, wrap("AUTHZ_JWKS_CA_FILE", err)
	}
	s, err := jwks.NewLive(cfg.JWKSURI, client, nil)
	return s, wrap("AUTHZ_JWKS_URI", err)
}

func newJWKSHTTPClient(caPEM []byte) (*http.Client, error) {
	if len(caPEM) > 0 {
		return jwks.NewPrivateCAHTTPClient(caPEM)
	}
	return jwks.NewHTTPClient(nil)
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
// groups endpoint's caller's groups and catalog admin role, and a rule
// change's author. It is satisfied by *catalogapi.Verifier.
type catalogTokens interface {
	catalogapi.TokenAdminClaims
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
		for _, p := range []string{catalogapi.RulesPath, catalogapi.RulesExportPath, catalogapi.RulesImportPath, catalogapi.RulesHistoryPath, catalogapi.RulesStatusPath} {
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

type jwksMetricsWriter interface {
	WriteMetrics(w io.Writer, prefix string)
}

func newHealthMux(keys readiness, store pinger) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthzHandler)
	mux.HandleFunc("GET /readyz", readyzHandler(keys, store))
	mux.HandleFunc("GET /metrics", metricsHandler(keys))
	return mux
}

func metricsHandler(keys readiness) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if m, ok := keys.(jwksMetricsWriter); ok {
			m.WriteMetrics(w, "allodium_authz_jwks")
		}
	}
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
