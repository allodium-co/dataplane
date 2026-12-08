// Package run is the auth gateway's composition root: it reads the
// environment, wires the key source, the replay store and the checker
// behind the ext_authz gRPC server, serves health probes and, with the
// catalog identity sync, the catalog list and the IdP groups and, when
// configured, the rules API for a catalog's row filters and column masks,
// the tool session activity, the Spark admission and the machine-access
// status the agent reads and, when configured, the tool pods' route to the
// IdP's token endpoint, the rule bundle the warehouses' policy sidecars
// enforce and machine clients' Basic credentials on warehouse hosts. It is
// the testable body of cmd/authz, which go test never executes.
package run

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/catalogapi"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/authz/kernelidp"
	"github.com/allodium-co/dataplane/internal/authz/machine"
	"github.com/allodium-co/dataplane/internal/authz/polaris"
	"github.com/allodium-co/dataplane/internal/authz/rulebundle"
	"github.com/allodium-co/dataplane/internal/authz/rulestore"
	"github.com/allodium-co/dataplane/internal/authz/sparkgate"
	"github.com/allodium-co/dataplane/internal/authz/trinodryrun"
)

const (
	// defaultGRPCAddr is loopback-only: the verifier runs as a sidecar, and
	// only the Envoy container in the same pod may ask it for decisions.
	defaultGRPCAddr = "127.0.0.1:9191"
	// defaultHealthAddr listens on every interface so the kubelet can probe it.
	defaultHealthAddr = ":9192"
	// defaultCatalogsAddr is loopback-only, and must stay so: the catalog
	// list and the groups endpoint trust that Envoy in this pod already
	// verified the request.
	defaultCatalogsAddr = "127.0.0.1:9193"
	// defaultKernelIdPAddr listens on the pod network: its clients are tool
	// pods, and the NetworkPolicy admits nothing else to it.
	defaultKernelIdPAddr = ":9194"
	// defaultActivityAddr listens on the pod network: its client is the
	// agent, and the NetworkPolicy admits nothing else to it.
	defaultActivityAddr = ":9195"
	// defaultRulesDBPort is Postgres's own port.
	defaultRulesDBPort = 5432
	// defaultSparkPrincipal is the Polaris chart's default name for Spark's
	// catalog principal.
	defaultSparkPrincipal = "spark"
)

// Config is everything the gateway reads from its environment.
type Config struct {
	// Policy is the verification policy, defaults applied and validated.
	Policy domain.Config

	// Exactly one of JWKSURI (live) and JWKSJSON (static) is set.
	JWKSURI  string
	JWKSJSON string
	// JWKSCAFile is an optional PEM bundle added to the system roots for
	// the JWKSURI fetch and, the IdP being the same, for the kernel IdP
	// route's and the machine path's token requests.
	JWKSCAFile string

	ValkeyAddr     string
	ValkeyPassword string
	// ValkeyCAFile is the PEM bundle of the CA that signs Valkey's
	// certificate. It is required: the gateway speaks only TLS to Valkey,
	// trusting this file alone, and reads it again for every new connection
	// so a rotated CA needs no restart.
	ValkeyCAFile string

	GRPCAddr   string
	HealthAddr string
	// ActivityAddr serves the tool session activity to the agent. It is
	// always served, since tool sessions always are.
	ActivityAddr string

	// IdentitySync is the catalog identity sync; its zero value disables it.
	IdentitySync IdentitySyncConfig

	// KernelIdP is the tool pods' route to the IdP's token endpoint; its
	// zero value disables it.
	KernelIdP KernelIdPConfig

	// Rules is the rules API; its zero value disables it. It runs only with
	// the identity sync, whose Polaris client and listener it shares.
	Rules RulesConfig

	// RuleBundle serves one catalog's rules to the warehouses' policy
	// sidecars; its zero value disables it. It reads the rules API's
	// store: without one every bundle request is refused.
	RuleBundle RuleBundleConfig

	// Spark is the data plane's switch between Spark and row and column
	// rules, and what the rules API checks before it lets a rule be
	// written. It is always read: the agent's Spark admission needs it
	// whether or not the rules API runs.
	Spark SparkConfig

	// Machine takes machine clients' Basic credentials on warehouse hosts;
	// its zero value disables it, and every Basic request is refused.
	Machine MachineConfig
}

// machineVars must be set together to take machine clients' Basic
// credentials.
var machineVars = []string{
	"AUTHZ_MACHINE_WAREHOUSE_DOMAIN", "AUTHZ_MACHINE_KEY_FILE", "AUTHZ_MACHINE_TOKEN_ENDPOINT",
	"AUTHZ_CLUSTER_SPEC_NAMESPACE", "AUTHZ_CLUSTER_SPEC_NAME",
}

// MachineConfig enables the machine path: clients such as dbt, JDBC drivers
// and BI tools send a service account's client ID and secret as Basic
// credentials to a warehouse host, the gateway checks them against the
// service accounts in desired state, and forwards the request with a token
// it mints for that account. Set all of machineVars, or none.
type MachineConfig struct {
	// WarehouseDomain is the domain the warehouse hosts wh-<id>.<domain> are
	// under, a lower-case DNS name without a port. Basic credentials are
	// taken on those hosts and no other.
	WarehouseDomain string
	// KeyFile is the PEM file of the EC P-256 key the gateway signs its
	// client assertions to the IdP with. It is read once, at start-up.
	KeyFile string
	// TokenEndpoint is the IdP realm's token endpoint, where the tokens are
	// minted: the same IdP whose keys verify browser tokens.
	TokenEndpoint string
	// ClusterSpecNamespace and ClusterSpecName locate the ClusterSpec the
	// agent writes desired state into, whose service accounts are watched.
	ClusterSpecNamespace string
	ClusterSpecName      string

	// APIServer is the Kubernetes API's base URL, from kubernetesVars. The
	// watch dials it after start-up and is never waited for.
	APIServer string
	// APICAFile and APITokenFile are the verifier's own ServiceAccount
	// mount, at the kubelet's standard paths.
	APICAFile    string
	APITokenFile string
}

// Enabled reports whether machine clients' Basic credentials are taken.
func (c MachineConfig) Enabled() bool {
	return c.WarehouseDomain != "" && c.KeyFile != "" && c.TokenEndpoint != "" &&
		c.ClusterSpecNamespace != "" && c.ClusterSpecName != ""
}

// retiredSparkKeyVars must be set together to check that the object store
// refuses Spark's retired storage key.
var retiredSparkKeyVars = []string{
	"AUTHZ_RETIRED_SPARK_KEY_DIR", "AUTHZ_OBJECT_STORE_ENDPOINT", "AUTHZ_OBJECT_STORE_REGION", "AUTHZ_OBJECT_STORE_BUCKET",
}

// SparkConfig is the Spark-or-rules switch. A data plane runs Spark or has
// row and column rules, never both: every Spark cluster holds a storage key
// that opens the whole bucket and a catalog principal that can change any
// table, and a rule restricts nobody who holds either.
type SparkConfig struct {
	// Enabled is AUTHZ_SPARK_ENABLED. Unset counts as on, so a gateway that
	// was not told refuses rules rather than let them stand beside Spark.
	Enabled bool
	// Principal is Spark's catalog principal, which must be gone from
	// Polaris before a rule is written.
	Principal string
	// RetiredKey is where Spark's retired storage key is tried, nil when
	// none is configured. It is accepted only with Spark off: the chart
	// renders it only then, and with Spark on the gate is closed before it
	// would try the key.
	RetiredKey *sparkgate.RetiredKey
}

// ruleBundleVars must be set together to serve the rule bundle.
var ruleBundleVars = []string{
	"AUTHZ_RULE_BUNDLE_ADDR", "AUTHZ_RULE_BUNDLE_CATALOG", "AUTHZ_RULE_BUNDLE_SALT_KEY_FILE",
	"AUTHZ_RULE_BUNDLE_AUDIENCE", "AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT",
}

// kubernetesVars are what the kubelet sets in every pod to reach the API
// server; the rule bundle reviews warehouses' tokens there, and the machine
// path watches the ClusterSpec's service accounts.
var kubernetesVars = []string{"KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT"}

// RuleBundleConfig enables the rule bundle the warehouses' OPA sidecars
// poll. Set all of ruleBundleVars, or none.
type RuleBundleConfig struct {
	// Addr listens on the pod network: its clients are the warehouse
	// coordinators' sidecars, and the NetworkPolicy admits nothing else.
	Addr string
	// Catalog is the one Polaris catalog the warehouses query, whose rules
	// the bundle holds. The request never names one.
	Catalog string
	// SaltKeyFile holds the secret the catalog's sha-256-query-local key
	// is derived from. It is read once, at start-up, and must not be
	// empty.
	SaltKeyFile string
	// Audience is the audience a warehouse's projected ServiceAccount token
	// must be issued for, so a token minted for anything else is refused.
	Audience string
	// ServiceAccount is the warehouses' ServiceAccount as a username,
	// system:serviceaccount:<namespace>:<name>. Only its tokens are
	// accepted.
	ServiceAccount string

	// APIServer is the Kubernetes API's base URL, from kubernetesVars. The
	// API server is not dialled until a bundle request needs a review.
	APIServer string
	// APICAFile and APITokenFile are the verifier's own ServiceAccount
	// mount, at the kubelet's standard paths.
	APICAFile    string
	APITokenFile string
}

// Enabled reports whether the rule bundle is served.
func (c RuleBundleConfig) Enabled() bool {
	return c.Addr != "" && c.Catalog != "" && c.SaltKeyFile != "" && c.Audience != "" && c.ServiceAccount != ""
}

// rulesDBVars must be set together to enable the rules API.
var rulesDBVars = []string{"AUTHZ_RULES_DB_HOST", "AUTHZ_RULES_DB_PASSWORD_FILE"}

// warehouseVars must be set together to dry-run rules on a warehouse.
var warehouseVars = []string{"AUTHZ_WAREHOUSE_NAMESPACE", "AUTHZ_WAREHOUSE_CATALOG"}

// RulesConfig enables the rules API: a catalog admin's row filters and
// column masks, kept in the data plane's Postgres. Set DB's Host and
// PasswordFile, or neither.
type RulesConfig struct {
	// DB is the rule store's connection. Its password file is read on every
	// new connection, so it may be missing at start-up: only rules requests
	// fail until it is usable. The verifier never dials Postgres to start
	// or to be ready.
	DB rulestore.Config
	// WarehouseNamespace is the warehouses' Kubernetes namespace and
	// WarehouseCatalog the one Polaris catalog they serve: both, to dry-run
	// a Trino-evaluated rule on a warehouse, or neither, and every such rule
	// that names a warehouse is refused as warehouse_unavailable.
	WarehouseNamespace string
	WarehouseCatalog   string

	// NetpolCanaryURL is the NetworkPolicy canary's probe URL. Rules are
	// created only while the canary, asked every interval, confirms that
	// the cluster enforces the policy keeping pods that run users' code
	// away from Polaris: without it a rule can be read around. Required
	// unless AllowUnenforcedNetworkPolicy is set.
	NetpolCanaryURL string
	// AllowUnenforcedNetworkPolicy accepts new rules without that
	// confirmation. It exists for test stacks whose network plugin does
	// not enforce NetworkPolicy, and is never on by default.
	AllowUnenforcedNetworkPolicy bool
}

// Enabled reports whether the rules API is configured.
func (c RulesConfig) Enabled() bool {
	return c.DB.Host != "" && c.DB.PasswordFile != ""
}

// DryRunEnabled reports whether rules can be dry-run on a warehouse.
func (c RulesConfig) DryRunEnabled() bool {
	return c.WarehouseNamespace != "" && c.WarehouseCatalog != ""
}

// kernelIdPVars must be set together to enable the kernel IdP route.
var kernelIdPVars = []string{"AUTHZ_KERNEL_CLIENT_ID", "AUTHZ_KERNEL_TOKEN_ENDPOINT"}

// KernelIdPConfig enables the route through which a tool pod's identity
// container redeems its authorization code and refreshes its access token
// at the IdP. Set both ClientID and TokenEndpoint, or neither.
type KernelIdPConfig struct {
	// ClientID is the workspace's public kernel client, the only client the
	// route relays for.
	ClientID string
	// TokenEndpoint is the IdP's https token endpoint.
	TokenEndpoint string
	// Addr is the address the route listens on.
	Addr string
}

// Enabled reports whether the route is configured.
func (c KernelIdPConfig) Enabled() bool {
	return c.ClientID != "" && c.TokenEndpoint != ""
}

// identitySyncVars must be set together to enable the catalog identity sync.
var identitySyncVars = []string{"AUTHZ_CATALOG_HOST", "AUTHZ_POLARIS_URL", "AUTHZ_POLARIS_CREDENTIAL_FILE"}

// IdentitySyncConfig enables syncing the principal of each request that
// reaches Polaris with its token (catalog requests and warehouse statements)
// into Polaris. Set all of CatalogHost, PolarisURL and CredentialFile, or none.
type IdentitySyncConfig struct {
	// CatalogHost is the catalog's bare host, lower case and without a
	// port; requests to it are synced.
	CatalogHost string
	// PolarisURL is Polaris's base URL, inside the cluster.
	PolarisURL string
	// CredentialFile holds the sync principal's clientId:clientSecret. It
	// is read on every token fetch, so it may be missing or empty at
	// start-up; requests that need a sync are denied until it is usable.
	CredentialFile string
	// TTL is how long the sync trusts that a principal exists and its list of
	// IdP-managed roles; 0 means the app default. Assignments are read from
	// Polaris on every synced request, never cached.
	TTL time.Duration
	// CatalogsAddr is the loopback address the catalog list and the groups
	// endpoint are served on. They share the sync's Polaris URL and
	// credential, so they run only with the sync.
	CatalogsAddr string
	// CatalogAdminGroup is the legacy admin group: the IdP group whose
	// members may list and create IdP groups' principal roles, accepted
	// beside the platform's catalog admin role, which may always. Empty: only
	// holders of that role may.
	CatalogAdminGroup string
}

// Enabled reports whether the sync is configured.
func (c IdentitySyncConfig) Enabled() bool {
	return c.CatalogHost != "" && c.PolarisURL != "" && c.CredentialFile != ""
}

// LoadConfig reads the gateway's configuration through getenv. Problems are
// reported together, each naming the variable to fix; the origin's format is
// checked once everything else is valid.
func LoadConfig(getenv func(string) string) (Config, error) {
	l := loader{getenv: getenv}
	policy := domain.Config{
		Issuer:         l.required("AUTHZ_ISSUER"),
		Audience:       l.required("AUTHZ_AUDIENCE"),
		AllowedOrigin:  l.required("AUTHZ_ALLOWED_ORIGIN"),
		ProofMaxAge:    l.duration("AUTHZ_PROOF_MAX_AGE"),
		ProofMaxFuture: l.duration("AUTHZ_PROOF_MAX_FUTURE"),
		Leeway:         l.duration("AUTHZ_LEEWAY"),
		// The chart sets it, so the name is part of the chart's contract.
		ProofsPerSubject: l.positiveInt("AUTHZ_PROOFS_PER_SUBJECT"),
	}.WithDefaults()
	cfg := Config{
		Policy:         policy,
		JWKSURI:        l.get("AUTHZ_JWKS_URI"),
		JWKSJSON:       l.get("AUTHZ_JWKS_JSON"),
		JWKSCAFile:     l.get("AUTHZ_JWKS_CA_FILE"),
		ValkeyAddr:     l.hostPort("AUTHZ_VALKEY_ADDR", ""),
		ValkeyPassword: l.secret("AUTHZ_VALKEY_PASSWORD"),
		ValkeyCAFile:   l.required("AUTHZ_VALKEY_CA_FILE"),
		GRPCAddr:       l.hostPort("AUTHZ_GRPC_ADDR", defaultGRPCAddr),
		HealthAddr:     l.hostPort("AUTHZ_HEALTH_ADDR", defaultHealthAddr),
		ActivityAddr:   l.hostPort("AUTHZ_ACTIVITY_ADDR", defaultActivityAddr),
		IdentitySync:   l.identitySync(),
		KernelIdP:      l.kernelIdP(),
		Rules:          l.rules(),
		RuleBundle:     l.ruleBundle(),
		Spark:          l.spark(),
		Machine:        l.machine(),
	}
	l.check(validateKeySource(cfg))
	l.check(validateRulesNeedSync(cfg))
	if len(l.errs) == 0 {
		// Only the origin's shape is left for Validate to catch: presence,
		// durations, the proof quota and algorithms were checked above or
		// are defaults.
		l.check(wrap("AUTHZ_ALLOWED_ORIGIN", policy.Validate()))
	}
	if err := errors.Join(l.errs...); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// validateKeySource requires exactly one key source, an https jwks_uri, and
// a CA bundle only where it is used: the jwks_uri fetch, the kernel IdP
// route or the machine path's token requests.
func validateKeySource(cfg Config) error {
	switch {
	case cfg.JWKSURI != "" && cfg.JWKSJSON != "":
		return errors.New("set only one of AUTHZ_JWKS_URI and AUTHZ_JWKS_JSON")
	case cfg.JWKSURI == "" && cfg.JWKSJSON == "":
		return errors.New("one of AUTHZ_JWKS_URI and AUTHZ_JWKS_JSON is required")
	case caFileUnused(cfg):
		return errors.New("AUTHZ_JWKS_CA_FILE is only used with AUTHZ_JWKS_URI, AUTHZ_KERNEL_TOKEN_ENDPOINT or AUTHZ_MACHINE_TOKEN_ENDPOINT")
	case cfg.JWKSURI != "":
		return wrap("AUTHZ_JWKS_URI", jwks.ValidateURI(cfg.JWKSURI))
	default:
		return nil
	}
}

// validateRulesNeedSync refuses the rules API without the identity sync: it
// asks Polaris through the sync's client and is served on the sync's
// listener, the one the catalog host's verifier routes reach.
func validateRulesNeedSync(cfg Config) error {
	if cfg.Rules.Enabled() && !cfg.IdentitySync.Enabled() {
		return errors.New("the rules API (AUTHZ_RULES_DB_HOST) needs the catalog identity sync (AUTHZ_CATALOG_HOST)")
	}
	return nil
}

// caFileUnused reports whether a CA bundle is set that nothing fetches
// through.
func caFileUnused(cfg Config) bool {
	return cfg.JWKSCAFile != "" && cfg.JWKSURI == "" && !cfg.KernelIdP.Enabled() && !cfg.Machine.Enabled()
}

// identitySync reads the catalog identity sync settings: all of
// identitySyncVars, or none of them and nothing that only the sync uses.
func (l *loader) identitySync() IdentitySyncConfig {
	c := IdentitySyncConfig{
		CatalogHost:    l.get("AUTHZ_CATALOG_HOST"),
		PolarisURL:     l.get("AUTHZ_POLARIS_URL"),
		CredentialFile: l.get("AUTHZ_POLARIS_CREDENTIAL_FILE"),
		TTL:            l.duration("AUTHZ_IDENTITY_SYNC_TTL"),
	}
	missing := l.missing(identitySyncVars)
	switch {
	case len(missing) == len(identitySyncVars):
		l.onlyWithSync("AUTHZ_IDENTITY_SYNC_TTL", "AUTHZ_CATALOGS_ADDR", "AUTHZ_CATALOG_ADMIN_GROUP")
	case len(missing) > 0:
		l.check(fmt.Errorf("the catalog identity sync needs %s together; missing %s",
			strings.Join(identitySyncVars, ", "), strings.Join(missing, ", ")))
	default:
		l.check(wrap("AUTHZ_CATALOG_HOST", validateCatalogHost(c.CatalogHost)))
		l.check(wrap("AUTHZ_POLARIS_URL", polaris.ValidateURL(c.PolarisURL)))
		c.CatalogsAddr = l.loopbackAddr("AUTHZ_CATALOGS_ADDR", defaultCatalogsAddr)
		c.CatalogAdminGroup = l.groupName("AUTHZ_CATALOG_ADMIN_GROUP")
	}
	return c
}

// kernelIdP reads the kernel IdP route's settings: both of kernelIdPVars,
// or neither and no listen address.
func (l *loader) kernelIdP() KernelIdPConfig {
	missing := l.missing(kernelIdPVars)
	switch {
	case len(missing) == len(kernelIdPVars):
		if l.get("AUTHZ_KERNEL_IDP_ADDR") != "" {
			l.check(errors.New("AUTHZ_KERNEL_IDP_ADDR is only used with the kernel IdP route (AUTHZ_KERNEL_CLIENT_ID)"))
		}
		return KernelIdPConfig{}
	case len(missing) > 0:
		l.check(fmt.Errorf("the kernel IdP route needs %s together; missing %s",
			strings.Join(kernelIdPVars, ", "), strings.Join(missing, ", ")))
		return KernelIdPConfig{}
	}
	c := KernelIdPConfig{
		ClientID:      l.get("AUTHZ_KERNEL_CLIENT_ID"),
		TokenEndpoint: l.get("AUTHZ_KERNEL_TOKEN_ENDPOINT"),
		Addr:          l.hostPort("AUTHZ_KERNEL_IDP_ADDR", defaultKernelIdPAddr),
	}
	l.check(wrap("AUTHZ_KERNEL_CLIENT_ID", kernelidp.ValidateClientID(c.ClientID)))
	l.check(wrap("AUTHZ_KERNEL_TOKEN_ENDPOINT", kernelidp.ValidateTokenEndpoint(c.TokenEndpoint)))
	return c
}

// rules reads the rules API's settings: both of rulesDBVars, or neither and
// nothing that only the rules API uses. No error names the password file's
// path, only its variable.
func (l *loader) rules() RulesConfig {
	missing := l.missing(rulesDBVars)
	switch {
	case len(missing) == len(rulesDBVars):
		l.onlyWithRules("AUTHZ_RULES_DB_PORT", "AUTHZ_RULES_DB_NAME", "AUTHZ_RULES_DB_USER",
			"AUTHZ_WAREHOUSE_NAMESPACE", "AUTHZ_WAREHOUSE_CATALOG",
			"AUTHZ_NETPOL_CANARY_URL", "AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY")
		return RulesConfig{}
	case len(missing) > 0:
		l.check(fmt.Errorf("the rules API needs %s together; missing %s",
			strings.Join(rulesDBVars, ", "), strings.Join(missing, ", ")))
		return RulesConfig{}
	}
	c := RulesConfig{DB: rulestore.Config{
		Host:         l.dbHost("AUTHZ_RULES_DB_HOST"),
		Port:         l.port("AUTHZ_RULES_DB_PORT", defaultRulesDBPort),
		Database:     cmp.Or(l.get("AUTHZ_RULES_DB_NAME"), rulestore.Database),
		User:         cmp.Or(l.get("AUTHZ_RULES_DB_USER"), rulestore.VerifierRole),
		PasswordFile: l.get("AUTHZ_RULES_DB_PASSWORD_FILE"),
	}}
	c.WarehouseNamespace, c.WarehouseCatalog = l.warehouses()
	c.NetpolCanaryURL, c.AllowUnenforcedNetworkPolicy = l.netpolCanary()
	return c
}

// netpolCanary reads how the rules API learns that the cluster enforces
// NetworkPolicy: the canary's URL, required unless the override is true.
func (l *loader) netpolCanary() (canaryURL string, allowUnenforced bool) {
	canaryURL = l.canaryURL("AUTHZ_NETPOL_CANARY_URL")
	allowUnenforced = l.boolean("AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY")
	if l.get("AUTHZ_NETPOL_CANARY_URL") == "" && !allowUnenforced {
		l.check(errors.New("the rules API (AUTHZ_RULES_DB_HOST) needs AUTHZ_NETPOL_CANARY_URL, the canary that confirms " +
			"the cluster enforces NetworkPolicy, unless AUTHZ_RULES_ALLOW_UNENFORCED_NETWORK_POLICY is true (test stacks only)"))
	}
	return canaryURL, allowUnenforced
}

// canaryURL reads an optional absolute http or https URL without user
// info. No error quotes the value, so nothing it carries is logged.
func (l *loader) canaryURL(name string) string {
	v := l.get(name)
	if v == "" {
		return ""
	}
	l.check(wrap(name, validateCanaryURL(v)))
	return v
}

func validateCanaryURL(v string) error {
	u, err := url.Parse(v)
	switch {
	case err != nil, u.Scheme != "http" && u.Scheme != "https", u.Hostname() == "":
		return errors.New("must be an absolute http:// or https:// URL with a host")
	case u.User != nil:
		return errors.New("must not carry user info")
	}
	return nil
}

// boolean reads an optional "true" or "false"; unset is false. Anything
// else is an error rather than a guess.
func (l *loader) boolean(name string) bool {
	switch v := l.get(name); v {
	case "true":
		return true
	case "", "false":
		return false
	default:
		l.check(fmt.Errorf("%s: %q must be true or false", name, v))
		return false
	}
}

// warehouses reads where rules are dry-run: both of warehouseVars, or
// neither. The namespace is checked by the dry runner's own rule, so a bad
// one is reported at load time rather than once wiring starts.
func (l *loader) warehouses() (namespace, catalog string) {
	namespace, catalog = l.get("AUTHZ_WAREHOUSE_NAMESPACE"), l.get("AUTHZ_WAREHOUSE_CATALOG")
	switch missing := l.missing(warehouseVars); len(missing) {
	case len(warehouseVars):
		return "", ""
	case 0:
		_, err := trinodryrun.New(trinodryrun.Config{Namespace: namespace, Catalog: catalog})
		l.check(wrap("AUTHZ_WAREHOUSE_NAMESPACE", err))
		return namespace, catalog
	default:
		l.check(fmt.Errorf("the rules API's dry runs need %s together; missing %s",
			strings.Join(warehouseVars, ", "), strings.Join(missing, ", ")))
		return "", ""
	}
}

// ruleBundle reads the rule bundle's settings: all of ruleBundleVars, or
// none. No error names the salt key file's path, only its variable.
func (l *loader) ruleBundle() RuleBundleConfig {
	missing := l.missing(ruleBundleVars)
	switch {
	case len(missing) == len(ruleBundleVars):
		return RuleBundleConfig{}
	case len(missing) > 0:
		l.check(fmt.Errorf("the rule bundle needs %s together; missing %s",
			strings.Join(ruleBundleVars, ", "), strings.Join(missing, ", ")))
		return RuleBundleConfig{}
	}
	c := RuleBundleConfig{
		Addr:           l.hostPort("AUTHZ_RULE_BUNDLE_ADDR", ""),
		Catalog:        l.get("AUTHZ_RULE_BUNDLE_CATALOG"),
		SaltKeyFile:    l.get("AUTHZ_RULE_BUNDLE_SALT_KEY_FILE"),
		Audience:       l.get("AUTHZ_RULE_BUNDLE_AUDIENCE"),
		ServiceAccount: l.get("AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT"),
		APIServer:      l.apiServer("the rule bundle reviews warehouses' tokens"),
		APICAFile:      rulebundle.DefaultAPICAFile,
		APITokenFile:   rulebundle.DefaultAPITokenFile,
	}
	l.noControl("AUTHZ_RULE_BUNDLE_CATALOG", c.Catalog, "a catalog name")
	l.noControl("AUTHZ_RULE_BUNDLE_AUDIENCE", c.Audience, "an audience")
	l.check(wrap("AUTHZ_RULE_BUNDLE_SERVICE_ACCOUNT", validateServiceAccount(c.ServiceAccount)))
	return c
}

// machine reads the machine path's settings: all of machineVars, or none.
// No error quotes the token endpoint, which could carry user info, or names
// the key file's path.
func (l *loader) machine() MachineConfig {
	missing := l.missing(machineVars)
	switch {
	case len(missing) == len(machineVars):
		return MachineConfig{}
	case len(missing) > 0:
		l.check(fmt.Errorf("machine access needs %s together; missing %s",
			strings.Join(machineVars, ", "), strings.Join(missing, ", ")))
		return MachineConfig{}
	}
	c := MachineConfig{
		WarehouseDomain:      l.get("AUTHZ_MACHINE_WAREHOUSE_DOMAIN"),
		KeyFile:              l.get("AUTHZ_MACHINE_KEY_FILE"),
		TokenEndpoint:        l.get("AUTHZ_MACHINE_TOKEN_ENDPOINT"),
		ClusterSpecNamespace: l.get("AUTHZ_CLUSTER_SPEC_NAMESPACE"),
		ClusterSpecName:      l.get("AUTHZ_CLUSTER_SPEC_NAME"),
		APIServer:            l.apiServer("machine access watches the ClusterSpec's service accounts"),
		APICAFile:            rulebundle.DefaultAPICAFile,
		APITokenFile:         rulebundle.DefaultAPITokenFile,
	}
	l.check(wrap("AUTHZ_MACHINE_WAREHOUSE_DOMAIN", validateWarehouseDomain(c.WarehouseDomain)))
	l.check(wrap("AUTHZ_MACHINE_TOKEN_ENDPOINT", validateMachineTokenEndpoint(c.TokenEndpoint)))
	if !namespaceName.MatchString(c.ClusterSpecNamespace) {
		l.check(fmt.Errorf("AUTHZ_CLUSTER_SPEC_NAMESPACE: %q is not a Kubernetes namespace name: a DNS label of at most 63 lower-case letters, digits and '-'", c.ClusterSpecNamespace))
	}
	if !objectName.MatchString(c.ClusterSpecName) || len(c.ClusterSpecName) > maxSubdomainLen {
		l.check(fmt.Errorf("AUTHZ_CLUSTER_SPEC_NAME: %q is not a Kubernetes object name: a DNS subdomain of at most 253 lower-case letters, digits, '-' and '.'", c.ClusterSpecName))
	}
	return c
}

// validateWarehouseDomain applies the checker's own domain rule, so a bad
// domain is reported with every other problem at load time instead of on
// its own once wiring starts. A zero Checker and backends that are never
// asked suffice: EnableMachineAccess checks the domain before anything else
// and dials nothing.
func validateWarehouseDomain(domain string) error {
	var probe app.Checker
	return probe.EnableMachineAccess(app.MachineAccess{
		WarehouseDomain: domain,
		Credentials:     machine.NewAccounts(nil, nil),
		Tokens:          new(machine.KeycloakTokens),
	})
}

// validateMachineTokenEndpoint accepts what the token source does: an
// absolute http(s) URL without user info, which would be sent as a
// credential, and without query or fragment, which have no place in the
// client assertion's audience. The error never quotes the value.
func validateMachineTokenEndpoint(v string) error {
	u, err := url.Parse(v)
	switch {
	case err != nil, u.Scheme != "http" && u.Scheme != "https", u.Host == "":
		return errors.New("must be an absolute http:// or https:// URL with a host")
	case u.User != nil:
		return errors.New("must not carry user info")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return errors.New("must not carry a query or a fragment")
	}
	return nil
}

// spark reads the Spark-or-rules switch, Spark's principal and the retired
// key group.
func (l *loader) spark() SparkConfig {
	c := SparkConfig{Enabled: l.sparkEnabled(), Principal: l.sparkPrincipal()}
	c.RetiredKey = l.retiredSparkKey(c.Enabled)
	return c
}

// sparkEnabled reads AUTHZ_SPARK_ENABLED: "true" or "false", unset being
// "true". Any other value is an error rather than a guess, since reading a
// typo as off could let rules be written beside Spark.
func (l *loader) sparkEnabled() bool {
	switch v := l.get("AUTHZ_SPARK_ENABLED"); v {
	case "", "true":
		return true
	case "false":
		return false
	default:
		l.check(fmt.Errorf(`AUTHZ_SPARK_ENABLED: %q must be "true" or "false"`, v))
		return true
	}
}

// principalName is a Polaris principal name as the Polaris chart's
// bootstrap creates and removes them.
var principalName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// sparkPrincipal reads AUTHZ_SPARK_PRINCIPAL, defaultSparkPrincipal when
// unset.
func (l *loader) sparkPrincipal() string {
	v := cmp.Or(l.get("AUTHZ_SPARK_PRINCIPAL"), defaultSparkPrincipal)
	if !principalName.MatchString(v) {
		l.check(fmt.Errorf("AUTHZ_SPARK_PRINCIPAL: %q must be 1-64 characters of letters, digits, '.', '_' and '-', starting with a letter or digit", v))
	}
	return v
}

// retiredSparkKey reads retiredSparkKeyVars: all of them or none, and none
// while Spark is on. No error echoes the endpoint, which could carry user
// info, or names the key directory's path.
func (l *loader) retiredSparkKey(sparkEnabled bool) *sparkgate.RetiredKey {
	missing := l.missing(retiredSparkKeyVars)
	switch {
	case len(missing) == len(retiredSparkKeyVars):
		return nil
	case len(missing) > 0:
		l.check(fmt.Errorf("the retired Spark key check needs %s together; missing %s",
			strings.Join(retiredSparkKeyVars, ", "), strings.Join(missing, ", ")))
		return nil
	case sparkEnabled:
		l.check(errors.New(`the retired Spark key (AUTHZ_RETIRED_SPARK_KEY_DIR) is only used with Spark off (AUTHZ_SPARK_ENABLED="false")`))
		return nil
	}
	k := &sparkgate.RetiredKey{
		Dir:      l.get("AUTHZ_RETIRED_SPARK_KEY_DIR"),
		Endpoint: l.get("AUTHZ_OBJECT_STORE_ENDPOINT"),
		Region:   l.get("AUTHZ_OBJECT_STORE_REGION"),
		Bucket:   l.get("AUTHZ_OBJECT_STORE_BUCKET"),
	}
	l.checkRetiredSparkKey(k)
	return k
}

var (
	// objectStoreEndpoint is an http(s) URL of a host, a DNS name or an IPv4
	// or bracketed IPv6 address, and an optional port. The retired key is
	// tried path-style, so nothing may follow the host but a lone '/'.
	objectStoreEndpoint = regexp.MustCompile(`^https?://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?/?$`)
	// objectStoreRegion is a region as SigV4 signs it into a credential
	// scope, where a '/' or a space would change the scope.
	objectStoreRegion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	// bucketName is an S3 bucket name, which the probe puts in its path
	// unescaped.
	bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
)

// checkRetiredSparkKey reports each malformed field of k by its variable.
func (l *loader) checkRetiredSparkKey(k *sparkgate.RetiredKey) {
	if !filepath.IsAbs(k.Dir) || strings.IndexFunc(k.Dir, unicode.IsControl) >= 0 {
		l.check(errors.New("AUTHZ_RETIRED_SPARK_KEY_DIR must be an absolute path without control characters"))
	}
	if !objectStoreEndpoint.MatchString(k.Endpoint) {
		l.check(errors.New("AUTHZ_OBJECT_STORE_ENDPOINT must be http(s)://host[:port] with no path, query or user info"))
	}
	if !objectStoreRegion.MatchString(k.Region) {
		l.check(fmt.Errorf("AUTHZ_OBJECT_STORE_REGION: %q must be 1-64 characters of letters, digits, '_' and '-', starting with a letter or digit", k.Region))
	}
	if !bucketName.MatchString(k.Bucket) {
		l.check(fmt.Errorf("AUTHZ_OBJECT_STORE_BUCKET: %q is not an S3 bucket name: 3-63 lower-case letters, digits, '.' and '-'", k.Bucket))
	}
}

// noControl reports value, of the variable name, when it holds a control
// character.
func (l *loader) noControl(name, value, what string) {
	if strings.IndexFunc(value, unicode.IsControl) >= 0 {
		l.check(fmt.Errorf("%s must be %s without control characters", name, what))
	}
}

// apiServer is the Kubernetes API's base URL from kubernetesVars, which the
// kubelet sets in every pod. use says what needs it, for the error.
func (l *loader) apiServer(use string) string {
	if missing := l.missing(kubernetesVars); len(missing) > 0 {
		l.check(fmt.Errorf("%s with the Kubernetes API, and needs %s, which every pod has; missing %s",
			use, strings.Join(kubernetesVars, ", "), strings.Join(missing, ", ")))
		return ""
	}
	port := l.port("KUBERNETES_SERVICE_PORT", 0)
	return "https://" + net.JoinHostPort(l.get("KUBERNETES_SERVICE_HOST"), strconv.Itoa(port))
}

// dnsLabel and dnsSubdomain are Kubernetes' names for a namespace and for
// most objects, a ServiceAccount or a custom resource among them. A
// subdomain is at most maxSubdomainLen long, which the pattern leaves to
// the caller.
const (
	dnsLabel        = `[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?`
	dnsSubdomain    = `[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*`
	maxSubdomainLen = 253
)

var (
	// serviceAccountUser is a ServiceAccount's username: a DNS label
	// namespace and a DNS subdomain name.
	serviceAccountUser = regexp.MustCompile(`^system:serviceaccount:(` + dnsLabel + `):(` + dnsSubdomain + `)$`)
	namespaceName      = regexp.MustCompile(`^` + dnsLabel + `$`)
	objectName         = regexp.MustCompile(`^` + dnsSubdomain + `$`)
)

// validateServiceAccount requires a ServiceAccount's full username, so a
// bare name, which would match no token, fails at start-up instead of
// refusing every warehouse.
func validateServiceAccount(user string) error {
	m := serviceAccountUser.FindStringSubmatch(user)
	if m == nil || len(m[3]) > maxSubdomainLen {
		return fmt.Errorf("%q is not system:serviceaccount:<namespace>:<name>", user)
	}
	return nil
}

// onlyWithRules reports each of names that is set although the rules API is
// off.
func (l *loader) onlyWithRules(names ...string) {
	for _, n := range names {
		if l.get(n) != "" {
			l.check(fmt.Errorf("%s is only used with the rules API (AUTHZ_RULES_DB_HOST)", n))
		}
	}
}

// dbHost reads a host name or IP address to dial, without a port.
func (l *loader) dbHost(name string) string {
	v := l.get(name)
	if net.ParseIP(v) == nil && strings.ContainsAny(v, ":/@?#[] \t") {
		l.check(fmt.Errorf("%s must be a host name or IP address, without a port", name))
	}
	return v
}

// port reads an optional TCP port; unset is def.
func (l *loader) port(name string, def int) int {
	v := l.get(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		l.check(fmt.Errorf("%s: %q is not a TCP port", name, v))
		return def
	}
	return n
}

// groupName reads an optional IdP group name.
func (l *loader) groupName(name string) string {
	v := l.get(name)
	if v != "" && !catalogapi.ValidGroupName(v) {
		l.check(fmt.Errorf("%s: %q must be 1-64 characters of letters, digits, '.', '_' and '-', starting with a letter or digit, and not a Polaris or chart principal role", name, v))
	}
	return v
}

// onlyWithSync reports each of names that is set although the sync is off.
func (l *loader) onlyWithSync(names ...string) {
	for _, n := range names {
		if l.get(n) != "" {
			l.check(fmt.Errorf("%s is only used with the catalog identity sync (AUTHZ_CATALOG_HOST)", n))
		}
	}
}

// loopbackAddr reads a host:port listen address whose host must be a
// loopback IP. A host name is refused even if it is localhost, since what it
// resolves to is not this check's to know.
func (l *loader) loopbackAddr(name, def string) string {
	v := l.hostPort(name, def)
	host, _, err := net.SplitHostPort(v)
	if err != nil {
		return v // hostPort reported it
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		l.check(fmt.Errorf("%s: %q must be on a loopback IP such as 127.0.0.1, so only this pod can reach it", name, v))
	}
	return v
}

// missing returns the names among names that are unset.
func (l *loader) missing(names []string) []string {
	var out []string
	for _, n := range names {
		if l.get(n) == "" {
			out = append(out, n)
		}
	}
	return out
}

// validateCatalogHost applies the checker's own host rule, so a bad host is
// reported with every other problem at load time instead of on its own
// once wiring starts. A zero Checker suffices: EnableIdentitySync validates
// its arguments before it uses the checker.
func validateCatalogHost(host string) error {
	var probe app.Checker
	return probe.EnableIdentitySync(host, new(app.IdentitySync))
}

// loader reads variables and collects every problem rather than stopping at
// the first, so one restart fixes a misconfigured pod.
type loader struct {
	getenv func(string) string
	errs   []error
}

func (l *loader) check(err error) {
	if err != nil {
		l.errs = append(l.errs, err)
	}
}

func (l *loader) get(name string) string {
	return strings.TrimSpace(l.getenv(name))
}

func (l *loader) required(name string) string {
	v := l.get(name)
	if v == "" {
		l.check(fmt.Errorf("%s is required", name))
	}
	return v
}

// secret reads a credential exactly as given: whitespace may be part of it.
func (l *loader) secret(name string) string {
	v := l.getenv(name)
	if v == "" {
		l.check(fmt.Errorf("%s is required", name))
	}
	return v
}

// duration reads an optional Go duration; unset leaves the policy default.
func (l *loader) duration(name string) time.Duration {
	v := l.get(name)
	if v == "" {
		return 0
	}
	d, err := time.ParseDuration(v)
	switch {
	case err != nil:
		l.check(fmt.Errorf("%s: %q is not a Go duration such as 60s", name, v))
	case d <= 0:
		l.check(fmt.Errorf("%s must be positive, got %s", name, v))
	}
	return d
}

// positiveInt reads an optional positive integer; unset leaves the policy
// default.
func (l *loader) positiveInt(name string) int {
	v := l.get(name)
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		l.check(fmt.Errorf("%s: %q is not a positive integer", name, v))
		return 0
	}
	return n
}

// hostPort reads a host:port listen or dial address. An empty def makes it
// required. The host may be empty (all interfaces); the port may not.
func (l *loader) hostPort(name, def string) string {
	v := l.get(name)
	if v == "" && def == "" {
		l.check(fmt.Errorf("%s is required (host:port)", name))
		return ""
	}
	if v == "" {
		return def
	}
	if _, port, err := net.SplitHostPort(v); err != nil || port == "" {
		l.check(fmt.Errorf("%s: %q is not host:port", name, v))
	}
	return v
}

func wrap(name string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", name, err)
}
