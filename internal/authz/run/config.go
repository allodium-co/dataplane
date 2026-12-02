// Package run is the auth gateway's composition root: it reads the
// environment, wires the key source, the replay store and the checker
// behind the ext_authz gRPC server, serves health probes and, with the
// catalog identity sync, the catalog list and the IdP groups, the tool
// session activity the agent reads and, when configured, the tool pods'
// route to the IdP's token endpoint. It is the
// testable body of cmd/authz, which go test never executes.
package run

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/catalogapi"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/authz/kernelidp"
	"github.com/allodium-co/dataplane/internal/authz/polaris"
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
	// route's token requests.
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
	// CatalogAdminGroup is the IdP group whose members may list and create
	// IdP groups' principal roles. Empty: nobody may.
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
	}
	l.check(validateKeySource(cfg))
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
// a CA bundle only where it is used: the jwks_uri fetch or the kernel IdP
// route.
func validateKeySource(cfg Config) error {
	switch {
	case cfg.JWKSURI != "" && cfg.JWKSJSON != "":
		return errors.New("set only one of AUTHZ_JWKS_URI and AUTHZ_JWKS_JSON")
	case cfg.JWKSURI == "" && cfg.JWKSJSON == "":
		return errors.New("one of AUTHZ_JWKS_URI and AUTHZ_JWKS_JSON is required")
	case caFileUnused(cfg):
		return errors.New("AUTHZ_JWKS_CA_FILE is only used with AUTHZ_JWKS_URI or AUTHZ_KERNEL_TOKEN_ENDPOINT")
	case cfg.JWKSURI != "":
		return wrap("AUTHZ_JWKS_URI", jwks.ValidateURI(cfg.JWKSURI))
	default:
		return nil
	}
}

// caFileUnused reports whether a CA bundle is set that nothing fetches
// through.
func caFileUnused(cfg Config) bool {
	return cfg.JWKSCAFile != "" && cfg.JWKSURI == "" && !cfg.KernelIdP.Enabled()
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
