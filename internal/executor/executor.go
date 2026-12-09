package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/dataplane/internal/k8sclient"
)

const (
	sparkConnectPort = 15002
)

// ValidImagePullPolicies are the values Kubernetes accepts for a container's
// imagePullPolicy.
var ValidImagePullPolicies = []string{"Always", "IfNotPresent", "Never"}

type Config struct {
	Namespace string
	TenantID  string
	// WorkspaceID is the workspace this data plane serves. A tool's identity
	// container signs its kernel in as the workspace's kernel client, which
	// the control plane names after it.
	// Corresponds to the WORKSPACE_ID environment variable.
	WorkspaceID string
	SparkImage  string
	// SparkEnabled is the install's switch between Spark and row and column
	// rules: a data plane runs one or the other, never both, because every
	// Spark cluster holds a storage key that opens the whole bucket. Off,
	// every Spark cluster is refused and one already running is stopped. On,
	// a cluster is only started once the gateway, which knows whether any
	// rule exists, admits it. The zero value is off.
	// Corresponds to the SPARK_ENABLED environment variable, where exactly
	// "true" turns it on.
	SparkEnabled bool
	// SparkImagePullPolicy is the imagePullPolicy of the Spark driver and,
	// through spark-defaults, of its executors. Empty means IfNotPresent.
	SparkImagePullPolicy string
	// ImagePullSecrets names the docker-registry Secrets in Namespace that
	// every pod the agent creates pulls its images with: Trino coordinators
	// and workers, Spark drivers and, through spark-defaults, their
	// executors, and tool sessions. It is for images served from a registry
	// that needs credentials. The agent only names the Secrets in pod specs;
	// the kubelet reads them, the agent never does. Empty renders every pod
	// exactly as without the setting, with no imagePullSecrets key, so
	// running warehouses and Spark clusters are not restarted.
	// Corresponds to the IMAGE_PULL_SECRETS environment variable.
	ImagePullSecrets    []string
	SparkServiceAccount string
	// SparkExecutorServiceAccount is the ServiceAccount Spark executor pods
	// run as. It must differ from SparkServiceAccount and hold no RBAC: user
	// code (UDFs) runs on the executors, while the driver's account may
	// create and delete pods. Spark cluster creation refuses to start without
	// it rather than let executors inherit the driver's account.
	SparkExecutorServiceAccount string
	// SparkExecutorPriorityClass is the PriorityClass every executor pod
	// carries, through the executor pod template. The tenant-wide executor
	// ResourceQuota is scoped to it, and admission refuses any pod a driver
	// creates without exactly this class, so it is what keeps user code
	// from scheduling executors past the quota. Spark cluster creation
	// refuses to start without it, since its executors would all be refused.
	// Corresponds to the SPARK_EXECUTOR_PRIORITY_CLASS environment variable.
	SparkExecutorPriorityClass string
	// SparkExecutorQuota is the hard limits of that executor ResourceQuota,
	// as the chart renders it. The quota refuses an executor without leaving
	// a Pod or an Event, so the agent compares a cluster's executor size
	// with these limits: a spec whose single executor exceeds them is
	// refused, and a ready cluster the quota has no room for is reported
	// with the numbers. The agent never reads the ResourceQuota object. The
	// zero value means not configured, and no quota check is made.
	// Corresponds to the SPARK_EXECUTOR_QUOTA_PODS, SPARK_EXECUTOR_QUOTA_CPU
	// and SPARK_EXECUTOR_QUOTA_MEMORY environment variables.
	SparkExecutorQuota SparkExecutorQuota
	TrinoImage         string
	// TrinoOPAImage is the OPA image run as a sidecar in every warehouse
	// coordinator pod, where Trino's OPA access-control plugin asks it for
	// each access decision. Empty falls back to defaultTrinoOPAImage.
	// Corresponds to the TRINO_OPA_IMAGE environment variable.
	TrinoOPAImage string
	// TrinoRuleBundle is where every warehouse coordinator's OPA sidecar
	// pulls the customer's access rules, the row filters and column masks,
	// from: the gateway verifier's bundle endpoint, long-polled with a
	// projected token of the coordinator's ServiceAccount, which the
	// verifier checks with a TokenReview. The agent only names the
	// ServiceAccount and the token's audience in the coordinator pod spec;
	// the kubelet issues the token into the opa container alone, no Secret
	// reaches the sidecar, and the agent never reads the token, the rules or
	// the bundle. The zero value means not configured: coordinators render
	// without a bundle source, so the policy, which requires rules, refuses
	// every query, and the agent logs that at start. Configured, a
	// coordinator is not Ready until its sidecar has loaded the rules. The
	// agent refuses to start with only one of the two set, with a URL that
	// is not an absolute http or https URL, or with a name that is not a
	// ServiceAccount name.
	// Corresponds to the TRINO_RULE_BUNDLE_URL and
	// TRINO_RULE_BUNDLE_SERVICE_ACCOUNT environment variables.
	TrinoRuleBundle TrinoRuleBundle
	// QueryLogCollectorURL is the in-cluster URL of the data plane's
	// OpenTelemetry Collector that keeps the query log. When set, every
	// warehouse coordinator loads Trino's HTTP event listener and posts each
	// completed query to it, tagged with the warehouse's ID; the agent only
	// writes that config and never receives, reads or forwards an event.
	// Empty means warehouses send no query events, and their rendering is
	// what it is without a Collector, so running warehouses are not
	// restarted. The agent refuses to start on a value that is not an
	// absolute http or https URL.
	// Corresponds to the QUERY_LOG_COLLECTOR_URL environment variable.
	QueryLogCollectorURL string
	IcebergRestURL       string
	// Catalog credentials are per-engine service principals, never root.
	// Agent-spawned Trino initialises its catalog with the Trino principal,
	// which holds no grants: each query reads the catalog as its user. Spark
	// authenticates with the Spark principal, which holds Spark's grants. A
	// single shared credential cannot be correct for both.
	// CatalogCredentialsSecret names the Secret in Namespace holding both. The
	// agent never reads it: Trino pods and the Spark driver get their key
	// through secretKeyRef env, so no credential is written into a ConfigMap
	// and none ever passes through the agent.
	CatalogCredentialsSecret CatalogCredentialsSecret
	IcebergScope             string
	CatalogName              string
	S3Endpoint               string
	S3Region                 string
	// S3CredentialsSecret names the Secret in Namespace holding the object
	// store's static credentials for catalog-only Trino warehouses. The agent
	// never reads it: Trino pods get the keys through secretKeyRef env when
	// WarehouseVendedCredentials is off. Spark never gets this key.
	S3CredentialsSecret S3CredentialsSecret
	// SparkS3CredentialsSecret names the Secret in Namespace holding Spark's
	// own object-store key, which only Spark drivers get, by secretKeyRef
	// env. It is a key of its own so that retiring it, when Spark is
	// switched off for rules, never touches the key the catalog and
	// catalog-only warehouses read with. The agent never reads it. Spark
	// cluster creation refuses to start without it.
	// Corresponds to the SPARK_S3_CREDENTIALS_SECRET,
	// SPARK_S3_CREDENTIALS_ACCESS_KEY_KEY and
	// SPARK_S3_CREDENTIALS_SECRET_KEY_KEY environment variables.
	SparkS3CredentialsSecret S3CredentialsSecret
	// WarehouseVendedCredentials selects how Trino warehouses read table
	// files. On, warehouse pods hold no object-store key: Trino asks Polaris
	// for storage credentials scoped to each table, so the querying user's
	// grants also decide which files can be read, and S3CredentialsSecret is
	// not needed to start a warehouse. Off (catalog-only), warehouses read
	// files with the static key from S3CredentialsSecret, for object stores
	// Polaris cannot vend credentials for; file reads are then not scoped to
	// the user. Spark clusters use their own key, SparkS3CredentialsSecret,
	// either way.
	// Corresponds to the WAREHOUSE_VENDED_CREDENTIALS environment variable.
	WarehouseVendedCredentials bool

	// Query-path JWT authentication for Trino warehouses. These mirror the
	// TenantSpec CRD's identity.* fields (charts/allodium-agent/crds/tenantspec.yaml:
	// identity.issuer / identity.audience / identity.jwks). They are delivered to
	// the agent through its own namespaced config — the same way every other Trino
	// runtime value flows — rather than by reading the cluster-scoped TenantSpec
	// CRD at runtime, which would require a ClusterRole and break the agent's
	// namespace-scoped-only invariant (charts/allodium-agent/values.yaml:121).
	// The JWKS carries PUBLIC keys only, so it is not secret and is safe in a
	// ConfigMap/env. Onboarding/terraform populates these from the same identity
	// data the TenantSpec models. Empty issuer+jwks means "no auth configured".
	TrinoJWTIssuer   string
	TrinoJWTAudience string
	// TrinoJWTJWKS is the embedded JWKS. Accepts either a full RFC 7517 document
	// (`{"keys":[…]}`) or a bare key array (`[…]`). Mutually exclusive with
	// TrinoJWTJWKSURI (both may be set when Trino uses the live URI while Spark
	// Connect's Envoy sidecar still needs the embedded static keys).
	TrinoJWTJWKS string
	// TrinoJWTJWKSURI is a live HTTPS endpoint Trino fetches signing keys from,
	// enabling automatic key rotation without a pod restart. When set it takes
	// precedence over TrinoJWTJWKS for Trino's key-file config; Spark Connect's
	// Envoy sidecar requires embedded static keys (TrinoJWTJWKS) and ignores this.
	// Corresponds to the TRINO_JWT_JWKS_URI environment variable.
	TrinoJWTJWKSURI string
	// TrinoJWTJWKSCASecretName names a Secret in Namespace holding the PEM CA
	// bundle the Trino coordinator trusts for its live JWKS fetch, so a JWKS
	// endpoint whose certificate chains to a private CA verifies. It is the same
	// Secret the agent trusts for its control-plane connection. The agent only
	// references it by name in the coordinator pod spec — the kubelet mounts it;
	// the agent never reads its contents. Empty keeps the JVM's default trust.
	// Ignored in static-JWKS mode, where Trino fetches nothing.
	// Corresponds to the TRINO_JWT_JWKS_CA_SECRET_NAME environment variable.
	TrinoJWTJWKSCASecretName string
	// TrinoJWTJWKSCASecretKey is the data key inside TrinoJWTJWKSCASecretName
	// holding the PEM bundle. Empty defaults to defaultJWKSCASecretKey.
	// Corresponds to the TRINO_JWT_JWKS_CA_SECRET_KEY environment variable.
	TrinoJWTJWKSCASecretKey string
	// TrinoInternalSecret names the Secret in Namespace holding the shared
	// secret Trino nodes authenticate each other's internal traffic with,
	// which every node needs once authentication is on. The chart generates
	// it, one per tenant, and the agent never reads or writes it: coordinator
	// and worker pods get the value through secretKeyRef env, so the agent
	// needs no access to Secrets at all. Required to start a warehouse with
	// auth on; unused with auth off.
	// Corresponds to the TRINO_INTERNAL_SECRET_NAME and
	// TRINO_INTERNAL_SECRET_KEY environment variables.
	TrinoInternalSecret TrinoInternalSecret
	// RequireWarehouseAuth fails warehouse creation closed when true and no tenant
	// identity is configured, so a production data plane can never start a Trino
	// warehouse that accepts unauthenticated queries. Default false keeps dev
	// (no Keycloak/TenantSpec) working.
	RequireWarehouseAuth bool

	// SparkAuthProxyImage is the Envoy image run as a sidecar in front of the
	// Spark Connect gRPC port to validate the tenant JWT (Spark Connect has no
	// native JWKS validation). Empty falls back to defaultSparkAuthProxyImage.
	SparkAuthProxyImage string
	// RequireSparkClusterAuth fails Spark Connect cluster creation closed when true
	// and no tenant identity is configured, so a production data plane can never
	// start an unauthenticated Spark Connect endpoint. Default false keeps dev
	// working, mirroring RequireWarehouseAuth for Trino. The identity source is the
	// same TenantSpec.identity.* data (TrinoJWTIssuer/Audience/JWKS) — one identity
	// model across both engines.
	RequireSparkClusterAuth bool

	// GatewayDomain is the data-plane domain the browser gateway serves under:
	// warehouses as wh-<warehouse-id>.<GatewayDomain>, the catalog at
	// IcebergRestURL as catalog.<GatewayDomain>, and the query-log reader at
	// GatewayQueryLogURL as query-log.<GatewayDomain>. When set, the agent
	// serves the gateway's routes over xDS in step with the warehouse
	// Services in Namespace. Empty means no gateway: the agent serves and
	// touches nothing for it.
	// Corresponds to the GATEWAY_DOMAIN environment variable.
	GatewayDomain string
	// GatewayWorkspaceOrigin is the exact origin of the workspace UI, the only
	// origin the gateway accepts cross-origin requests from. Required once
	// GatewayDomain is set: without a valid origin the routes are not
	// rendered, the sync fails, and the next reconcile retries.
	// Corresponds to the GATEWAY_WORKSPACE_ORIGIN environment variable.
	GatewayWorkspaceOrigin string
	// GatewayPodSelector is the label selector of the gateway's Envoy pods in
	// Namespace. Required once GatewayDomain is set.
	// Corresponds to the GATEWAY_POD_SELECTOR environment variable.
	GatewayPodSelector string
	// GatewayActivityPort is the port the gateway's verifier publishes tool
	// session activity on, reached at the gateway's pods (GatewayPodSelector)
	// in Namespace. Required once GatewayDomain is set.
	// Corresponds to the GATEWAY_ACTIVITY_PORT environment variable.
	GatewayActivityPort int
	// GatewayQueryLogURL is the in-cluster URL of the query-log reader, such
	// as http://query-log-reader:8080, which the gateway serves as
	// query-log.<GatewayDomain>. Its host and port become the query-log
	// route's cluster endpoint, and a host without a dot is a Service in
	// Namespace; the path is ignored. The agent only writes that route and
	// never calls the reader or sees a query record. Empty means no
	// query-log route, and a URL with no usable host or port drops only that
	// route, with a warning. The agent refuses to start on a value that is
	// not an absolute http or https URL.
	// Corresponds to the GATEWAY_QUERY_LOG_URL environment variable.
	GatewayQueryLogURL string

	// ToolCatalog is the tools users may start sessions of, each with its
	// image pinned by digest, as the agent chart renders them. Empty offers
	// no tools: every session gets an error status. Tool sessions also need
	// GatewayDomain, since a session is only reachable through the gateway.
	// Corresponds to the TOOL_CATALOG environment variable.
	ToolCatalog domain.ToolCatalog
}

// S3CredentialsSecret is a Secret name and the data keys of the access key
// and secret key in it. Empty keys default to access-key and secret-key.
type S3CredentialsSecret struct {
	Name         string
	AccessKeyKey string
	SecretKeyKey string
}

// The env vars the static object-store credentials reach Spark drivers and
// catalog-only Trino pods as, each from its own Secret. Both are what the AWS
// SDK's default chain reads.
const (
	awsAccessKeyIDEnv     = "AWS_ACCESS_KEY_ID"
	awsSecretAccessKeyEnv = "AWS_SECRET_ACCESS_KEY" //nolint:gosec // G101: an env var name, not a credential value
)

// CatalogCredentialsSecret is a Secret name and the data keys of the Trino and
// Spark catalog credentials in it. Empty keys default to trino-credential and
// spark-credential.
type CatalogCredentialsSecret struct {
	Name     string
	TrinoKey string
	SparkKey string
}

// The env vars the catalog credentials reach Trino pods and the Spark driver
// as. lakehouse.properties and the driver's --conf expand them, so the values
// are never written into a ConfigMap: anyone who can read ConfigMaps in
// Namespace must not get a catalog principal.
const (
	trinoCatalogCredentialEnv = "TRINO_CATALOG_CREDENTIAL" //nolint:gosec // G101: an env var name, not a credential value
	sparkCatalogCredentialEnv = "SPARK_CATALOG_CREDENTIAL" //nolint:gosec // G101: an env var name, not a credential value
)

// TrinoInternalSecret is a Secret name and the data key of Trino's internal
// shared secret in it. An empty key defaults to defaultTrinoInternalSecretKey.
type TrinoInternalSecret struct {
	Name string
	Key  string
}

// TrinoRuleBundle is the URL of the rule bundle endpoint and the name of the
// ServiceAccount, in Namespace, that coordinators run as, whose projected
// token the OPA sidecar presents there. Set together or not at all; an empty
// URL means not configured.
type TrinoRuleBundle struct {
	URL            string
	ServiceAccount string
}

// configured reports whether coordinators pull a rule bundle.
func (b TrinoRuleBundle) configured() bool { return b.URL != "" }

// k8sAPI is the k8s surface used by the executor. The concrete implementation
// is *k8sclient.Client; tests inject a recording fake via newWithClient.
type k8sAPI interface {
	Get(ctx context.Context, path string) ([]byte, int, error)
	Post(ctx context.Context, path string, body []byte) (int, error)
	Delete(ctx context.Context, path string) error
	Patch(ctx context.Context, path string, body []byte) error
}

type Executor struct {
	cfg     Config
	k8s     k8sAPI
	k8sRaw  *k8sclient.Client // kept so K8s() can return the concrete type for reconciler wiring
	gateway GatewayRoutes
	// now is the agent's clock, compared with the kubelet's container
	// timestamps. The agent runs in the same cluster, so both read the same
	// synced cluster clocks. Nil means time.Now; read it through clock.
	now func() time.Time
	// activity is the client tool session activity is read with, from the
	// gateway's verifier and from each session's identity container. The
	// latter runs in a pod the tenant's code runs in, so the client is
	// newActivityClient's hardened one.
	activity *http.Client
	// admitSpark decides whether a Spark cluster may start now. Nil asks the
	// gateway (gatewaySparkAdmission); only tests of what a start creates
	// set it.
	admitSpark func(context.Context) error
}

// clock is the current time on the agent's clock.
func (e *Executor) clock() time.Time {
	if e.now == nil {
		return time.Now()
	}
	return e.now()
}

// New builds an Executor. gateway may be nil when cfg.GatewayDomain is empty.
func New(cfg Config, gateway GatewayRoutes) (*Executor, error) {
	k8s, err := k8sclient.New()
	if err != nil {
		return nil, fmt.Errorf("k8s client: %w", err)
	}
	return NewWithClient(cfg, k8s, gateway), nil
}

// NewWithClient builds an Executor on a k8s client the caller made, which New
// makes from the pod's in-cluster config. It lets a test run the agent's real
// wiring against an API server outside a cluster. gateway may be nil when
// cfg.GatewayDomain is empty.
func NewWithClient(cfg Config, k8s *k8sclient.Client, gateway GatewayRoutes) *Executor {
	return &Executor{cfg: cfg, k8s: k8s, k8sRaw: k8s, gateway: gateway, now: time.Now, activity: newActivityClient()}
}

// newWithClient creates an Executor with an injected k8s client — for tests.
func newWithClient(cfg Config, k8s k8sAPI) *Executor {
	return &Executor{cfg: cfg, k8s: k8s, now: time.Now, activity: newActivityClient()}
}

func (e *Executor) K8s() *k8sclient.Client { return e.k8sRaw }

func (e *Executor) Cfg() Config { return e.cfg }

// WarehouseIDs is the warehouse ID of every warehouse that has a Deployment,
// ready or not, so a warehouse removed from the spec is stopped whatever
// state it is in, including one whose pods never became ready.
func (e *Executor) WarehouseIDs(ctx context.Context) []string {
	return e.deploymentIDs(ctx, "warehouses", appLabel, managedBy, "warehouse-id")
}

// deploymentIDs is the distinct value of idLabel on every Deployment in the
// agent's namespace labelled app=app and managed-by=owner, in list order. One
// workload can own several Deployments with the same ID, as a warehouse's
// coordinator and workers do. A failed list is logged and returns nil, so the
// pass stops nothing it cannot see; the next pass lists again.
func (e *Executor) deploymentIDs(ctx context.Context, what, app, owner, idLabel string) []string {
	labels, err := e.listDeploymentLabels(ctx, "app="+app+",managed-by="+owner)
	if err != nil {
		slog.Warn(what+": cannot list deployments", "err", err)
		return nil
	}
	var ids []string
	for _, l := range labels {
		if id := l[idLabel]; id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// listDeploymentLabels is the labels of every Deployment in the agent's
// namespace that matches selector.
func (e *Executor) listDeploymentLabels(ctx context.Context, selector string) ([]map[string]string, error) {
	path := "/apis/apps/v1/namespaces/" + e.cfg.Namespace + "/deployments?labelSelector=" + selector
	body, status, err := e.k8s.Get(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("list deployments: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list deployments: HTTP %d", status)
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode deployments: %w", err)
	}
	labels := make([]map[string]string, 0, len(list.Items))
	for _, item := range list.Items {
		labels = append(labels, item.Metadata.Labels)
	}
	return labels, nil
}

// checkS3CredentialsSecret refuses to start a catalog-only warehouse, which
// reads the object store with the static key, when that key's Secret is not
// configured.
func (e *Executor) checkS3CredentialsSecret() error {
	if e.cfg.S3CredentialsSecret.Name == "" {
		return errors.New("object-store credentials Secret not configured (S3_CREDENTIALS_SECRET)")
	}
	return nil
}

// checkSparkS3CredentialsSecret refuses to start a Spark cluster when Spark's
// own object-store key Secret is not configured. It never falls back to
// S3CredentialsSecret.
func (e *Executor) checkSparkS3CredentialsSecret() error {
	if e.cfg.SparkS3CredentialsSecret.Name == "" {
		return errors.New("spark object-store credentials Secret not configured (SPARK_S3_CREDENTIALS_SECRET)")
	}
	return nil
}

// s3CredentialEnv is the catalog-only Trino container env that reads the
// object-store credentials from S3CredentialsSecret.
func (e *Executor) s3CredentialEnv() []map[string]any {
	return s3SecretEnv(e.cfg.S3CredentialsSecret)
}

// sparkS3CredentialEnv is the Spark driver env that reads Spark's own
// object-store credentials from SparkS3CredentialsSecret.
func (e *Executor) sparkS3CredentialEnv() []map[string]any {
	return s3SecretEnv(e.cfg.SparkS3CredentialsSecret)
}

// s3SecretEnv is the container env that reads an object-store key from ref.
func s3SecretEnv(ref S3CredentialsSecret) []map[string]any {
	return []map[string]any{
		secretKeyEnv(awsAccessKeyIDEnv, ref.Name, orDef(ref.AccessKeyKey, "access-key")),
		secretKeyEnv(awsSecretAccessKeyEnv, ref.Name, orDef(ref.SecretKeyKey, "secret-key")),
	}
}

// checkCatalogCredentialsSecret refuses to start compute whose pods would
// reference no catalog credentials Secret: their catalog config expands a
// credential from the env, and Trino will not start on an undefined one.
func (e *Executor) checkCatalogCredentialsSecret() error {
	if e.cfg.CatalogCredentialsSecret.Name == "" {
		return errors.New("catalog credentials Secret not configured (CATALOG_CREDENTIALS_SECRET)")
	}
	return nil
}

// checkTrinoInternalSecret refuses to start an authenticated warehouse whose
// pods would reference no internal shared secret: with authentication on,
// Trino will not start without one, and the agent cannot make one, since it
// has no access to Secrets. A warehouse with auth off needs none.
func (e *Executor) checkTrinoInternalSecret(auth warehouseAuth) error {
	if !auth.enabled || e.cfg.TrinoInternalSecret.Name != "" {
		return nil
	}
	return errors.New("trino internal shared secret not configured (TRINO_INTERNAL_SECRET_NAME): an authenticated warehouse cannot start without it")
}

// trinoCatalogCredentialEnvVar is the Trino pod env that reads the Trino
// principal's credential from CatalogCredentialsSecret.
func (e *Executor) trinoCatalogCredentialEnvVar() map[string]any {
	ref := e.cfg.CatalogCredentialsSecret
	return secretKeyEnv(trinoCatalogCredentialEnv, ref.Name, orDef(ref.TrinoKey, "trino-credential"))
}

// sparkCatalogCredentialEnvVar is the Spark driver env that reads the Spark
// principal's credential from CatalogCredentialsSecret.
func (e *Executor) sparkCatalogCredentialEnvVar() map[string]any {
	ref := e.cfg.CatalogCredentialsSecret
	return secretKeyEnv(sparkCatalogCredentialEnv, ref.Name, orDef(ref.SparkKey, "spark-credential"))
}

func secretKeyEnv(envVar, secret, key string) map[string]any {
	return map[string]any{
		"name":      envVar,
		"valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": secret, "key": key}},
	}
}

func (e *Executor) applyResource(ctx context.Context, collectionPath, name string, body any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	status, err := e.k8s.Post(ctx, collectionPath, data)
	if err != nil {
		return err
	}
	if status == http.StatusConflict {
		_ = e.k8s.Delete(ctx, collectionPath+"/"+name)
		status, err = e.k8s.Post(ctx, collectionPath, data)
		if err != nil {
			return err
		}
	}
	if status >= 400 {
		return fmt.Errorf("POST %s returned %d", collectionPath, status)
	}
	return nil
}

// sparkImagePullPolicy is the configured pull policy, IfNotPresent when unset.
func (c Config) sparkImagePullPolicy() string {
	if c.SparkImagePullPolicy == "" {
		return "IfNotPresent"
	}
	return c.SparkImagePullPolicy
}
