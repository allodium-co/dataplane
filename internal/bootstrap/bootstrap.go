// Package bootstrap loads cmd/agent's configuration and wires its
// dependencies. It exists so that logic is actually exercised by go test:
// go test never calls func main(), so anything left in package main is
// permanently pinned at 0% coverage, and the repo's CRAP gate
// (CRAP = CC² × (1-coverage)³ + CC) collapses at 0% coverage to CC² + CC,
// which a function above CC=2 can never pass no matter how it's decomposed
// inside package main. Moving the wiring here, where the test binary
// actually imports and exercises it, lets CRAP collapse back to plain CC
// once the code is covered.
package bootstrap

import (
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/dataplane/internal/executor"
)

// defaultUsageBufferPath and defaultHealthPort are today's defaults for
// USAGE_BUFFER_PATH and HEALTH_PORT when those env vars are unset.
const (
	defaultUsageBufferPath = "/var/lib/agent/usage.db"
	defaultHealthPort      = "8090"
)

// Config holds every value cmd/agent reads from the environment, resolved by
// LoadConfig. Executor is the subset executor.New needs directly; Namespace,
// TenantID and WorkspaceID inside it are populated from K8sNamespace and
// WorkspaceID below rather than read a second time.
type Config struct {
	ControlPlaneURL string
	AgentID         string
	WorkspaceID     string
	K8sNamespace    string

	// ControlPlaneTLS opts the control-plane dial into real TLS (system root
	// CAs, verified cert) instead of the default plaintext transport.
	// Default is plaintext to keep in-cluster / kind dev working against a
	// non-TLS agentserver; flip this on once the control-plane endpoint is
	// externally exposed with a publicly-trusted cert (mirrors the opt-in
	// server side).
	ControlPlaneTLS bool
	// CABundlePEM optionally holds a mounted PEM CA bundle trusted for the
	// control-plane server cert in addition to the system root CAs
	// — e.g. a locally-trusted/self-signed cert for a kind dev
	// cluster's agentserver ingress. nil keeps the default:
	// system root CA validation alone. Only meaningful when ControlPlaneTLS is
	// set; the Helm-side wiring of the mount/values lives in the agent chart.
	// Sourced from CONTROL_PLANE_TLS_CA_FILE.
	CABundlePEM []byte

	ControlPlaneToken string
	AgentVersion      string

	// UsageBufferPath is where the durable on-disk usage buffer (billing
	// epic cff.1) lives; defaults to defaultUsageBufferPath.
	UsageBufferPath string
	// BillingRegion is the geo+vendor code (e.g. eu-se-1) that keys the
	// control-plane price book.
	BillingRegion string
	// ClusterSpecName, when set, is the ClusterSpec CR this agent
	// reconciles; empty disables the reconciler loop and the desired/status
	// stream paths.
	ClusterSpecName string
	// HealthPort is the port the /healthz liveness/readiness probe listens
	// on; defaults to defaultHealthPort.
	HealthPort string
	// XDSPort is the port the gateway's Envoys reach the agent's ADS server
	// on. Required once Executor.GatewayDomain is set.
	XDSPort string

	Executor executor.Config
}

// LoadConfig reads the agent's entire environment-variable surface — the same
// keys cmd/agent/main.go always read, once each — through getenv and readFile
// so tests can inject deterministic env data instead of touching the real
// process environment or filesystem (callers pass os.Getenv and os.ReadFile
// in production). Required vars and parseable-or-fail vars are checked in
// the same order main.go used to check them, so a config error's position in
// that order is unchanged.
func LoadConfig(getenv func(string) string, readFile func(string) ([]byte, error)) (Config, error) {
	var cfg Config

	if err := loadCore(&cfg, getenv); err != nil {
		return Config{}, err
	}
	if err := loadTLS(&cfg, getenv, readFile); err != nil {
		return Config{}, err
	}
	loadMisc(&cfg, getenv)

	executorCfg, err := loadExecutorConfig(getenv)
	if err != nil {
		return Config{}, err
	}
	// Where coordinators' OPA sidecars pull the access rules from. Only the
	// URL and the coordinators' ServiceAccount name travel; the kubelet
	// issues the sidecar's token, and the agent never reads it or the rules.
	if executorCfg.TrinoRuleBundle, err = loadTrinoRuleBundle(getenv); err != nil {
		return Config{}, err
	}
	executorCfg.Namespace = cfg.K8sNamespace
	executorCfg.TenantID = cfg.WorkspaceID
	executorCfg.WorkspaceID = cfg.WorkspaceID
	cfg.Executor = executorCfg

	if err := loadGateway(&cfg, getenv); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// loadGateway reads the gateway's xDS settings, required only when the
// gateway is on.
func loadGateway(cfg *Config, getenv func(string) string) error {
	var err error
	if cfg.Executor.ToolsDomain, err = loadToolsDomain(getenv); err != nil {
		return err
	}
	if cfg.Executor.GatewayDomain == "" {
		return nil
	}
	if cfg.XDSPort, err = requireEnv(getenv, "XDS_PORT"); err != nil {
		return err
	}
	if cfg.Executor.GatewayPodSelector, err = requireEnv(getenv, "GATEWAY_POD_SELECTOR"); err != nil {
		return err
	}
	if cfg.Executor.GatewayActivityPort, err = requirePort(getenv, "GATEWAY_ACTIVITY_PORT"); err != nil {
		return err
	}
	return nil
}

func loadToolsDomain(getenv func(string) string) (string, error) {
	toolsDomain := getenv("TOOLS_DOMAIN")
	if toolsDomain != "" && !domain.ValidGatewayDomain(toolsDomain) {
		return "", fmt.Errorf("invalid env var TOOLS_DOMAIN=%q: want a lowercase DNS name of two or more labels, as GATEWAY_DOMAIN", toolsDomain)
	}
	return toolsDomain, nil
}

// requirePort reads a required env var holding a TCP port, 1-65535. A value
// out of range or not a number fails startup naming the variable, rather
// than leaving the agent to dial a port that cannot exist.
func requirePort(getenv func(string) string, key string) (int, error) {
	v, err := requireEnv(getenv, key)
	if err != nil {
		return 0, err
	}
	p, err := strconv.Atoi(v)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid env var %s=%q: want a port, 1-65535", key, v)
	}
	return p, nil
}

// loadCore reads the four env vars with no default and no fallback: an agent
// cannot run without any of them, in the order main.go always checked them.
func loadCore(cfg *Config, getenv func(string) string) error {
	var err error
	if cfg.ControlPlaneURL, err = requireEnv(getenv, "CONTROL_PLANE_URL"); err != nil {
		return err
	}
	if cfg.AgentID, err = requireEnv(getenv, "AGENT_ID"); err != nil {
		return err
	}
	if cfg.WorkspaceID, err = requireEnv(getenv, "WORKSPACE_ID"); err != nil {
		return err
	}
	if cfg.K8sNamespace, err = requireEnv(getenv, "K8S_NAMESPACE"); err != nil {
		return err
	}
	return nil
}

// loadTLS reads the control-plane TLS toggle and its optional CA bundle —
// see Config.ControlPlaneTLS and Config.CABundlePEM for what each means.
func loadTLS(cfg *Config, getenv func(string) string, readFile func(string) ([]byte, error)) error {
	var err error
	if cfg.ControlPlaneTLS, err = envBool(getenv, "CONTROL_PLANE_TLS"); err != nil {
		return err
	}
	if cfg.CABundlePEM, err = readOptionalFile(getenv, readFile, "CONTROL_PLANE_TLS_CA_FILE"); err != nil {
		return err
	}
	return nil
}

// loadMisc reads every remaining non-executor env var: all either optional
// (empty string is a valid value) or defaulted, so none can fail.
func loadMisc(cfg *Config, getenv func(string) string) {
	cfg.ControlPlaneToken = getenv("CONTROL_PLANE_TOKEN")
	cfg.AgentVersion = getenv("AGENT_VERSION")

	cfg.UsageBufferPath = getenv("USAGE_BUFFER_PATH")
	if cfg.UsageBufferPath == "" {
		cfg.UsageBufferPath = defaultUsageBufferPath
	}

	cfg.BillingRegion = getenv("BILLING_REGION")
	cfg.ClusterSpecName = getenv("CLUSTER_SPEC_NAME")

	cfg.HealthPort = getenv("HEALTH_PORT")
	if cfg.HealthPort == "" {
		cfg.HealthPort = defaultHealthPort
	}
}

// loadExecutorConfig reads every env var executor.New's Config needs, except
// Namespace, TenantID and WorkspaceID — LoadConfig fills those in from
// K8sNamespace and WorkspaceID, which it reads once and reuses in several
// other places (the usage reporter and reconciler configs), rather than
// re-reading the same two env vars here.
func loadExecutorConfig(getenv func(string) string) (executor.Config, error) {
	requireAuth, err := loadRequireAuth(getenv)
	if err != nil {
		return executor.Config{}, err
	}

	pull, err := loadPullConfig(getenv)
	if err != nil {
		return executor.Config{}, err
	}
	warehouseVendedCredentials, err := envTrueFalse(getenv, "WAREHOUSE_VENDED_CREDENTIALS", true)
	if err != nil {
		return executor.Config{}, err
	}
	toolCatalog, err := domain.ParseToolCatalog(getenv("TOOL_CATALOG"))
	if err != nil {
		return executor.Config{}, fmt.Errorf("invalid TOOL_CATALOG: %w", err)
	}
	queryLog, err := loadQueryLogURLs(getenv)
	if err != nil {
		return executor.Config{}, err
	}
	sparkExecutorQuota, err := loadSparkExecutorQuota(getenv)
	if err != nil {
		return executor.Config{}, err
	}

	return executor.Config{
		// The install's choice between Spark and row and column rules.
		// Exactly "true" turns Spark on; unset or any other value leaves it
		// off, so a typo can never put a bucket-wide key beside the rules.
		SparkEnabled:         getenv("SPARK_ENABLED") == "true",
		SparkImage:           getenv("SPARK_IMAGE"),
		SparkImagePullPolicy: pull.sparkPolicy,
		// The pull Secrets every pod the agent creates names, for images
		// served from a registry that needs credentials. Only the names
		// travel; the kubelet reads the Secrets, the agent never does.
		ImagePullSecrets:    pull.secrets,
		SparkServiceAccount: getenv("SPARK_SERVICE_ACCOUNT"),
		TrinoImage:          getenv("TRINO_IMAGE"),
		// The coordinators' access-control sidecar; unset runs the
		// agent's pinned OPA image.
		TrinoOPAImage: getenv("TRINO_OPA_IMAGE"),
		// Where warehouse coordinators post their completed queries. Unset
		// leaves the query log off and warehouses rendered without it.
		QueryLogCollectorURL: queryLog.collector,
		IcebergRestURL:       getenv("ICEBERG_REST_URL"),
		// The agent gets only the name and keys of the catalog credentials
		// Secret and puts secretKeyRefs to them into the compute pods; it
		// never holds a credential value.
		CatalogCredentialsSecret: executor.CatalogCredentialsSecret{
			Name:     getenv("CATALOG_CREDENTIALS_SECRET"),
			TrinoKey: getenv("CATALOG_CREDENTIALS_TRINO_KEY"),
			SparkKey: getenv("CATALOG_CREDENTIALS_SPARK_KEY"),
		},
		IcebergScope: getenv("ICEBERG_SCOPE"),
		CatalogName:  getenv("CATALOG_NAME"),
		S3Endpoint:   getenv("S3_ENDPOINT"),
		S3Region:     getenv("S3_REGION"),
		S3CredentialsSecret: executor.S3CredentialsSecret{
			Name:         getenv("S3_CREDENTIALS_SECRET"),
			AccessKeyKey: getenv("S3_CREDENTIALS_ACCESS_KEY_KEY"),
			SecretKeyKey: getenv("S3_CREDENTIALS_SECRET_KEY_KEY"),
		},
		// Spark's own object-store key, a different one from the key above,
		// so retiring it never touches the catalog's. Only the name and keys
		// travel; the drivers get secretKeyRefs to it.
		SparkS3CredentialsSecret: executor.S3CredentialsSecret{
			Name:         getenv("SPARK_S3_CREDENTIALS_SECRET"),
			AccessKeyKey: getenv("SPARK_S3_CREDENTIALS_ACCESS_KEY_KEY"),
			SecretKeyKey: getenv("SPARK_S3_CREDENTIALS_SECRET_KEY_KEY"),
		},
		// Whether Trino warehouses read table files with credentials Polaris
		// vends per table (no key in the warehouse pods) or with the static
		// key above. Spark clusters use their own key either way.
		WarehouseVendedCredentials: warehouseVendedCredentials,
		// Query-path JWT auth for Trino warehouses. These carry the tenant's
		// TenantSpec.identity.* values into the agent's namespaced config
		// (the JWKS is public keys only). RequireWarehouseAuth=true makes
		// warehouse creation fail closed when no identity is configured —
		// set it in production.
		TrinoJWTIssuer:   getenv("TRINO_JWT_ISSUER"),
		TrinoJWTAudience: getenv("TRINO_JWT_AUDIENCE"),
		TrinoJWTJWKS:     getenv("TRINO_JWT_JWKS"),
		// TRINO_JWT_JWKS_URI is a live HTTPS endpoint Trino fetches signing
		// keys from, enabling automatic key rotation without a pod restart.
		// When set it takes precedence over TRINO_JWT_JWKS for Trino's
		// key-file config. Spark Connect's Envoy sidecar
		// cannot use a live URI and continues to require TRINO_JWT_JWKS if
		// Spark auth is also needed.
		TrinoJWTJWKSURI: getenv("TRINO_JWT_JWKS_URI"),
		// The Secret holding the CA bundle Trino trusts for that live JWKS
		// fetch — the same one the agent trusts for the control plane. Only
		// its name and key travel; the kubelet mounts it into the coordinator.
		TrinoJWTJWKSCASecretName: getenv("TRINO_JWT_JWKS_CA_SECRET_NAME"),
		TrinoJWTJWKSCASecretKey:  getenv("TRINO_JWT_JWKS_CA_SECRET_KEY"),
		// The chart-generated Secret holding the shared secret Trino nodes
		// authenticate each other with. Like the catalog credentials, only
		// its name and key travel; the agent names it in the Trino pods'
		// secretKeyRef and never reads it.
		TrinoInternalSecret: executor.TrinoInternalSecret{
			Name: getenv("TRINO_INTERNAL_SECRET_NAME"),
			Key:  getenv("TRINO_INTERNAL_SECRET_KEY"),
		},
		RequireWarehouseAuth: requireAuth.warehouse,
		// gRPC-path auth for agent-spawned Spark Connect clusters. The
		// identity is the same TenantSpec.identity.* data as Trino
		// (TRINO_JWT_* above) — enforced by an Envoy jwt_authn sidecar
		// since Spark Connect has no native JWKS validation.
		// RequireSparkClusterAuth=true fails Spark cluster creation closed
		// when no identity is configured — set it in production.
		SparkAuthProxyImage:     getenv("SPARK_AUTH_PROXY_IMAGE"),
		RequireSparkClusterAuth: requireAuth.sparkCluster,
		// The executors' own ServiceAccount, separate from the driver's
		// SPARK_SERVICE_ACCOUNT and without RBAC. Spark cluster creation
		// fails while it is unset.
		SparkExecutorServiceAccount: getenv("SPARK_EXECUTOR_SERVICE_ACCOUNT"),
		// The PriorityClass the executor quota is scoped to, which
		// admission requires on every executor pod. Spark cluster creation
		// fails while it is unset.
		SparkExecutorPriorityClass: getenv("SPARK_EXECUTOR_PRIORITY_CLASS"),
		// The hard limits of that quota, rendered from the same chart
		// values as the quota itself. The agent sizes a cluster's
		// executors against them, never reading the ResourceQuota. Unset
		// skips every quota check.
		SparkExecutorQuota: sparkExecutorQuota,
		// The data-plane domain the browser gateway serves warehouses
		// under. Empty leaves the gateway off: no xDS server.
		GatewayDomain: getenv("GATEWAY_DOMAIN"),
		// The workspace UI's origin, the one origin the gateway's CORS
		// policy admits. Validated when the routes are rendered.
		GatewayWorkspaceOrigin: getenv("GATEWAY_WORKSPACE_ORIGIN"),
		// The query-log reader the gateway serves as query-log.<domain>.
		// Unset leaves the query log out of the gateway.
		GatewayQueryLogURL: queryLog.gatewayReader,
		// The tools users may start sessions of, as the agent chart renders
		// them. Unset offers none. Each entry is checked when a session asks
		// for it, so a bad entry fails that tool's sessions, not startup.
		ToolCatalog: toolCatalog,
	}, nil
}

// requireAuth is whether warehouse and Spark cluster creation fail closed
// without a tenant identity.
type requireAuth struct {
	warehouse, sparkCluster bool
}

// loadRequireAuth reads WAREHOUSE_REQUIRE_AUTH and SPARK_REQUIRE_AUTH, both
// optional booleans.
func loadRequireAuth(getenv func(string) string) (requireAuth, error) {
	var req requireAuth
	var err error
	if req.warehouse, err = envBool(getenv, "WAREHOUSE_REQUIRE_AUTH"); err != nil {
		return requireAuth{}, err
	}
	if req.sparkCluster, err = envBool(getenv, "SPARK_REQUIRE_AUTH"); err != nil {
		return requireAuth{}, err
	}
	return req, nil
}

// The env vars carrying the Spark executor quota's hard limits, which the
// chart renders together from one set of values.
const (
	sparkExecutorQuotaPodsEnv   = "SPARK_EXECUTOR_QUOTA_PODS"
	sparkExecutorQuotaCPUEnv    = "SPARK_EXECUTOR_QUOTA_CPU"
	sparkExecutorQuotaMemoryEnv = "SPARK_EXECUTOR_QUOTA_MEMORY"
)

// loadSparkExecutorQuota reads the executor quota's hard limits. All three
// unset is no quota configured. Only some of them set, or one that does not
// parse, fails startup naming the variable: an agent sizing executors against
// half a quota would report refusals the quota never made, or miss the ones
// it does.
func loadSparkExecutorQuota(getenv func(string) string) (executor.SparkExecutorQuota, error) {
	if getenv(sparkExecutorQuotaPodsEnv)+getenv(sparkExecutorQuotaCPUEnv)+getenv(sparkExecutorQuotaMemoryEnv) == "" {
		return executor.SparkExecutorQuota{}, nil
	}
	var q executor.SparkExecutorQuota
	var err error
	if q.Pods, err = envQuotaPods(getenv, sparkExecutorQuotaPodsEnv); err != nil {
		return executor.SparkExecutorQuota{}, err
	}
	if q.CPU, err = envQuotaQuantity(getenv, sparkExecutorQuotaCPUEnv, "40"); err != nil {
		return executor.SparkExecutorQuota{}, err
	}
	if q.Memory, err = envQuotaQuantity(getenv, sparkExecutorQuotaMemoryEnv, "160Gi"); err != nil {
		return executor.SparkExecutorQuota{}, err
	}
	return q, nil
}

// requireQuotaEnv reads one of the executor quota's env vars, which must be
// set once any of them is.
func requireQuotaEnv(getenv func(string) string, key string) (string, error) {
	v := getenv(key)
	if v == "" {
		return "", fmt.Errorf("required env var not set: %s (the Spark executor quota needs %s, %s and %s together)",
			key, sparkExecutorQuotaPodsEnv, sparkExecutorQuotaCPUEnv, sparkExecutorQuotaMemoryEnv)
	}
	return v, nil
}

// envQuotaPods reads the executor quota's pod limit, a whole number of at
// least zero.
func envQuotaPods(getenv func(string) string, key string) (int, error) {
	v, err := requireQuotaEnv(getenv, key)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid env var %s=%q: want a whole number of pods, such as 20", key, v)
	}
	return n, nil
}

// envQuotaQuantity reads one of the executor quota's resource limits, a
// non-negative Kubernetes quantity, as a ResourceQuota's hard limit is.
func envQuotaQuantity(getenv func(string) string, key, example string) (resource.Quantity, error) {
	v, err := requireQuotaEnv(getenv, key)
	if err != nil {
		return resource.Quantity{}, err
	}
	q, err := resource.ParseQuantity(v)
	if err != nil || q.Sign() < 0 {
		return resource.Quantity{}, fmt.Errorf("invalid env var %s=%q: want a Kubernetes quantity, such as %s", key, v, example)
	}
	return q, nil
}

// requireEnv returns getenv(key), or an error naming key when unset.
func requireEnv(getenv func(string) string, key string) (string, error) {
	v := getenv(key)
	if v == "" {
		return "", fmt.Errorf("required env var not set: %s", key)
	}
	return v, nil
}

// envBool reads an optional boolean env var. Unset or empty is false;
// anything strconv.ParseBool accepts (1/t/true/0/f/false, case-insensitive)
// is honoured, and an unparseable value is an error rather than a silent
// default — a mistyped CONTROL_PLANE_TLS should not silently fall back to
// plaintext.
func envBool(getenv func(string) string, key string) (bool, error) {
	v := getenv(key)
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("invalid boolean env var %s=%q: %w", key, v, err)
	}
	return b, nil
}

// envTrueFalse reads an optional boolean env var that accepts exactly "true"
// or "false"; unset or empty is def. It is stricter than envBool, so the
// values the chart renders are the only ones that start the agent, and a
// hand-set "no" or "off" fails startup instead of being read either way.
func envTrueFalse(getenv func(string) string, key string, def bool) (bool, error) {
	switch v := getenv(key); v {
	case "":
		return def, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("invalid env var %s=%q: want \"true\" or \"false\"", key, v)
	}
}

// envPullPolicy reads an optional Kubernetes imagePullPolicy env var. Unset or
// empty is returned as empty (the executor then defaults it); a value
// Kubernetes would reject is an error at startup rather than a Deployment the
// API server refuses on every cluster create.
func envPullPolicy(getenv func(string) string, key string) (string, error) {
	v := getenv(key)
	if v != "" && !slices.Contains(executor.ValidImagePullPolicies, v) {
		return "", fmt.Errorf("invalid image pull policy env var %s=%q: want one of %v", key, v, executor.ValidImagePullPolicies)
	}
	return v, nil
}

// pullConfig is how the pods the agent creates pull their images.
type pullConfig struct {
	sparkPolicy string
	secrets     []string
}

// loadPullConfig reads SPARK_IMAGE_PULL_POLICY and IMAGE_PULL_SECRETS, both
// optional and both an error at startup when malformed.
func loadPullConfig(getenv func(string) string) (pullConfig, error) {
	var pull pullConfig
	var err error
	if pull.sparkPolicy, err = envPullPolicy(getenv, "SPARK_IMAGE_PULL_POLICY"); err != nil {
		return pullConfig{}, err
	}
	if pull.secrets, err = envSecretNames(getenv, "IMAGE_PULL_SECRETS"); err != nil {
		return pullConfig{}, err
	}
	return pull, nil
}

// envSecretNames reads an optional comma-separated list of Secret names.
// Blanks around a name are trimmed and empty entries dropped, so unset, empty
// and "," all mean no Secrets, returned as nil. A name the API server would
// refuse is an error at startup rather than a pod spec rejected on every
// warehouse, Spark cluster and tool session the agent creates.
func envSecretNames(getenv func(string) string, key string) ([]string, error) {
	var names []string
	for _, n := range strings.Split(getenv(key), ",") {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if errs := validation.IsDNS1123Subdomain(n); len(errs) > 0 {
			return nil, fmt.Errorf("invalid env var %s: %q is not a Secret name: %s", key, n, strings.Join(errs, "; "))
		}
		names = append(names, n)
	}
	return names, nil
}

// The env vars naming the rule bundle the coordinators' OPA sidecars pull,
// which the chart renders together from one set of values.
const (
	trinoRuleBundleURLEnv            = "TRINO_RULE_BUNDLE_URL"
	trinoRuleBundleServiceAccountEnv = "TRINO_RULE_BUNDLE_SERVICE_ACCOUNT"
)

// loadTrinoRuleBundle reads the rule bundle's URL and the ServiceAccount
// coordinators run as, whose projected token their sidecars present there.
// Both unset is not configured. Only one of them set fails startup naming
// the missing one, since a sidecar without its URL or token could never load
// the rules and every warehouse would refuse all queries. So does a URL that
// is not an absolute http or https URL, or a name that is not a
// ServiceAccount name, each of which would otherwise surface only as
// coordinators that never get Ready or are never created.
func loadTrinoRuleBundle(getenv func(string) string) (executor.TrinoRuleBundle, error) {
	b := executor.TrinoRuleBundle{
		URL:            getenv(trinoRuleBundleURLEnv),
		ServiceAccount: getenv(trinoRuleBundleServiceAccountEnv),
	}
	if b == (executor.TrinoRuleBundle{}) {
		return b, nil
	}
	if err := requireRuleBundleEnv(b); err != nil {
		return executor.TrinoRuleBundle{}, err
	}
	if err := validateRuleBundle(getenv, b); err != nil {
		return executor.TrinoRuleBundle{}, err
	}
	return b, nil
}

// requireRuleBundleEnv fails naming each of the rule bundle's env vars that
// is unset while another one is set.
func requireRuleBundleEnv(b executor.TrinoRuleBundle) error {
	var missing []string
	for key, v := range map[string]string{
		trinoRuleBundleURLEnv:            b.URL,
		trinoRuleBundleServiceAccountEnv: b.ServiceAccount,
	} {
		if v == "" {
			missing = append(missing, key)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	slices.Sort(missing)
	return fmt.Errorf("required env var not set: %s (the rule bundle needs %s and %s together)",
		strings.Join(missing, ", "), trinoRuleBundleURLEnv, trinoRuleBundleServiceAccountEnv)
}

// validateRuleBundle checks a fully set rule bundle's two values. A
// ServiceAccount name is a DNS-1123 subdomain, as the API server validates
// it.
func validateRuleBundle(getenv func(string) string, b executor.TrinoRuleBundle) error {
	if _, err := envHTTPURL(getenv, trinoRuleBundleURLEnv); err != nil {
		return err
	}
	if errs := validation.IsDNS1123Subdomain(b.ServiceAccount); len(errs) > 0 {
		return fmt.Errorf("invalid env var %s: %q is not a ServiceAccount name: %s",
			trinoRuleBundleServiceAccountEnv, b.ServiceAccount, strings.Join(errs, "; "))
	}
	return nil
}

// warnRuleBundleUnset logs, once at start, that with no rule bundle
// configured every warehouse refuses every query: the policy requires the
// access rules, and coordinators rendered without a bundle source have none
// to load. It is not a start-up error, so an agent without rules still
// reconciles everything else.
func warnRuleBundleUnset(log *slog.Logger, b executor.TrinoRuleBundle) {
	if b != (executor.TrinoRuleBundle{}) {
		return
	}
	log.Warn("rule bundle not configured: every warehouse coordinator will refuse every query, because the access policy requires rules and coordinators have nowhere to load them from",
		"set", trinoRuleBundleURLEnv+" and "+trinoRuleBundleServiceAccountEnv)
}

// queryLogURLs are the two in-cluster query-log URLs the agent hands on: the
// Collector warehouses post their completed queries to, and the reader the
// gateway routes the workspace's reads to.
type queryLogURLs struct {
	collector     string
	gatewayReader string
}

// loadQueryLogURLs reads QUERY_LOG_COLLECTOR_URL and GATEWAY_QUERY_LOG_URL,
// both optional and both an error at startup when malformed.
func loadQueryLogURLs(getenv func(string) string) (queryLogURLs, error) {
	var urls queryLogURLs
	var err error
	if urls.collector, err = envHTTPURL(getenv, "QUERY_LOG_COLLECTOR_URL"); err != nil {
		return queryLogURLs{}, err
	}
	if urls.gatewayReader, err = envHTTPURL(getenv, "GATEWAY_QUERY_LOG_URL"); err != nil {
		return queryLogURLs{}, err
	}
	return urls, nil
}

// envHTTPURL reads an optional env var holding an absolute http or https URL
// with a host. Unset or empty is returned as empty. Anything else is an error
// at startup: the agent only hands such a URL on, to the pods it creates or
// the gateway's routes, and never dials it, so a bad value would otherwise
// show up only far from its cause: for QUERY_LOG_COLLECTOR_URL as query-log
// events silently dropped, for GATEWAY_QUERY_LOG_URL as a query history the
// workspace cannot reach.
func envHTTPURL(getenv func(string) string, key string) (string, error) {
	v := getenv(key)
	if v == "" {
		return "", nil
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", fmt.Errorf("invalid env var %s=%q: want an absolute http or https URL with a host", key, v)
	}
	return v, nil
}

// readOptionalFile reads the file at the path named by an optional env var
// and returns its contents, or nil if the env var is unset. A
// configured-but-unreadable path is an error rather than a silent fallback
// to system root CA validation — a mistyped or missing
// CONTROL_PLANE_TLS_CA_FILE should not silently connect without the
// intended custom trust.
func readOptionalFile(getenv func(string) string, readFile func(string) ([]byte, error), key string) ([]byte, error) {
	path := getenv(key)
	if path == "" {
		return nil, nil
	}
	// #nosec G703 G304 -- path is an operator-configured env var (e.g.
	// CONTROL_PLANE_TLS_CA_FILE) naming a Helm-mounted file, not
	// attacker/request-controlled input. readFile is os.ReadFile in
	// production (injected by cmd/agent/main.go); a fake in tests.
	data, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read file for env var %s (path %s): %w", key, path, err)
	}
	return data, nil
}
