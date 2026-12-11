package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

const (
	trinoPort = 8080
	appLabel  = "trino-warehouse"
	managedBy = "platform-agent"

	// configHashAnnotation records the hash of every resource a workload was
	// created from, on the one Deployment whose existence and readiness stand
	// for the workload: a warehouse's coordinator (warehouseConfigHash) and a
	// Spark cluster's driver (sparkClusterConfigHash). It lets
	// WarehouseConfigStale and SparkClusterConfigStale tell a workload running
	// an older rendering apart from a current one with one GET of the object
	// the phase check already reads.
	configHashAnnotation = "allodium.io/config-hash"
)

// whCoordPath is the coordinator Deployment, the object whose existence and
// readiness stand for the whole warehouse.
func (e *Executor) whCoordPath(warehouseID string) string {
	return fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/%s", e.cfg.Namespace, whShortName(warehouseID))
}

var whCoordinator = workloadRole{subject: "the Trino coordinator", mainContainer: "trino"}

// WarehousePhase is the phase of a warehouse's coordinator: stopped when its
// Deployment does not exist, running once a replica is ready, error when its
// container keeps crashing or its rollout passed the Deployment's progress
// deadline, and starting otherwise. A ready coordinator is running whatever
// it went through before, so the pods are read only for one that is not.
func (e *Executor) WarehousePhase(ctx context.Context, warehouseID string) (domain.Phase, string, error) {
	dep, found, err := e.getWhCoordDeployment(ctx, warehouseID)
	if err != nil {
		return clusterspec.PhaseError, "", err
	}
	if !found {
		return clusterspec.PhaseStopped, "", nil
	}
	if dep.Status.ReadyReplicas > 0 {
		return clusterspec.PhaseRunning, "", nil
	}
	// A failed pod list only costs the diagnosis: the warehouse reads as
	// starting, or as a deadline error without its reason. The control plane
	// stops polling a warehouse in error, so a transient list failure must
	// never be what puts it there.
	pods, err := e.listWorkloadPods(ctx, whCoordPodSelector(warehouseID))
	if err != nil {
		slog.Warn("warehouse: cannot read coordinator pods", "warehouse_id", warehouseID, "err", err)
	}
	phase, message := unreadyWorkloadPhase(whCoordinator, dep, pods, e.clock())
	return phase, message, nil
}

func (e *Executor) getWhCoordDeployment(ctx context.Context, warehouseID string) (workloadDeployment, bool, error) {
	var dep workloadDeployment
	body, status, err := e.k8s.Get(ctx, e.whCoordPath(warehouseID))
	if err != nil {
		return dep, false, err
	}
	if status == http.StatusNotFound {
		return dep, false, nil
	}
	if status != http.StatusOK {
		return dep, false, fmt.Errorf("GET warehouse deployment %s: HTTP %d", whShortName(warehouseID), status)
	}
	if err := json.Unmarshal(body, &dep); err != nil {
		return dep, false, err
	}
	return dep, true, nil
}

// whCoordPodSelector selects the warehouse's coordinator pods: exactly the
// pods its coordinator Deployment and Service select. It names the role
// because worker pods carry the other two labels too.
func whCoordPodSelector(warehouseID string) string {
	return "app=" + appLabel + ",warehouse-id=" + url.QueryEscape(warehouseID) + ",role=coordinator"
}

func (e *Executor) EnsureWarehouseRunning(ctx context.Context, w domain.WarehouseSpec) error {
	auth, err := e.preflightWarehouse(w)
	if err != nil {
		return err
	}
	return e.createWarehouseResources(ctx, w, auth)
}

// preflightWarehouse runs every check that needs no k8s call and resolves the
// warehouse's query-path auth. Auth is resolved before any k8s call so a
// fail-closed policy (RequireWarehouseAuth with no identity) never leaves a
// half-created, unauthenticated warehouse behind, the same discipline as the
// Validate and tenant-isolation guards. WarehouseConfigStale shares it, so
// agent config that could not start a warehouse never reads as stale, and a
// spec it refuses comes back as domain.ErrInvalidSpec for the reconciler to
// stop.
func (e *Executor) preflightWarehouse(w domain.WarehouseSpec) (warehouseAuth, error) {
	if err := validWarehouseSpec(w); err != nil {
		return warehouseAuth{}, err
	}
	if e.cfg.TenantID != "" && w.TenantID != "" && w.TenantID != e.cfg.TenantID {
		return warehouseAuth{}, fmt.Errorf("tenant isolation: spec tenant_id %q does not match agent tenant_id %q", w.TenantID, e.cfg.TenantID)
	}
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		return warehouseAuth{}, err
	}
	if err := e.checkWarehouseAgentConfig(w.ID, auth); err != nil {
		return warehouseAuth{}, err
	}
	return auth, nil
}

// checkWarehouseAgentConfig refuses agent config this warehouse could not
// start under: a Secret its pods would reference but the config does not
// name, or, with the query log on, an ID its events could not be tagged with.
func (e *Executor) checkWarehouseAgentConfig(warehouseID string, auth warehouseAuth) error {
	if err := e.checkWarehouseSecrets(auth); err != nil {
		return err
	}
	return e.checkQueryLogWarehouseID(warehouseID)
}

// checkWarehouseSecrets refuses agent config whose warehouse pods would
// reference a Secret it does not name: the catalog credentials always, the
// internal shared secret with auth on, and the static object-store key when
// the warehouse reads files with it.
func (e *Executor) checkWarehouseSecrets(auth warehouseAuth) error {
	if err := e.checkCatalogCredentialsSecret(); err != nil {
		return err
	}
	if err := e.checkTrinoInternalSecret(auth); err != nil {
		return err
	}
	return e.checkWarehouseStorage()
}

// checkWarehouseStorage requires the static-key Secret only where a warehouse
// reads files with it: with vended credentials its pods never reference it.
func (e *Executor) checkWarehouseStorage() error {
	if e.cfg.WarehouseVendedCredentials {
		return nil
	}
	return e.checkS3CredentialsSecret()
}

// whStorageEnv is the env that gives a Trino pod the static object-store key:
// none with vended credentials, where Polaris hands Trino a per-table
// credential instead and the pod must hold no key of its own.
func (e *Executor) whStorageEnv() []map[string]any {
	if e.cfg.WarehouseVendedCredentials {
		return nil
	}
	return e.s3CredentialEnv()
}

// whPodEnv is the Secret-sourced env every Trino pod of the warehouse needs.
// Coordinator and workers alike load lakehouse.properties, which expands the
// catalog credential from the env, and Trino refuses to start on an undefined
// ${ENV:...}; with auth on, both also expand the internal shared secret in
// config.properties. Every warehouse of the tenant shares that one Secret,
// which the chart generates: the agent names it here and never creates,
// reads or deletes it.
func (e *Executor) whPodEnv(auth warehouseAuth) []map[string]any {
	env := append(e.whStorageEnv(), e.trinoCatalogCredentialEnvVar())
	if auth.enabled {
		env = append(env, e.internalSecretEnv()...)
	}
	return env
}

func (e *Executor) EnsureWarehouseStopped(ctx context.Context, warehouseID string) error {
	return e.deleteWarehouseResources(ctx, strings.TrimSpace(warehouseID))
}

// WarehouseConfigStale reports whether a warehouse's coordinator was created
// from a rendering other than the one this agent produces now. Trino reads its
// config files only at startup, so such a warehouse keeps running the old
// config until it is recreated. One GET and no writes, so it is safe on every
// reconcile. A warehouse with no coordinator is not stale: nothing is running.
// A coordinator without the annotation was created before the hash existed,
// and its config is unknown, so it is stale.
func (e *Executor) WarehouseConfigStale(ctx context.Context, w domain.WarehouseSpec) (bool, error) {
	auth, err := e.preflightWarehouse(w)
	if err != nil {
		return false, err
	}
	want, err := e.warehouseConfigHash(w, auth)
	if err != nil {
		return false, fmt.Errorf("config hash: %w", err)
	}
	got, found, err := e.readConfigHash(ctx, e.whCoordPath(w.ID), "warehouse deployment "+whShortName(w.ID))
	if err != nil || !found {
		return false, err
	}
	return got != want, nil
}

// readConfigHash reads the config-hash annotation off the Deployment at path:
// "" when the annotation is absent, found=false when the Deployment is. what
// names the Deployment in an error.
func (e *Executor) readConfigHash(ctx context.Context, path, what string) (hash string, found bool, err error) {
	body, status, err := e.k8s.Get(ctx, path)
	if err != nil {
		return "", false, err
	}
	if status == http.StatusNotFound {
		return "", false, nil
	}
	if status != http.StatusOK {
		return "", false, fmt.Errorf("GET %s: HTTP %d", what, status)
	}
	var dep struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(body, &dep); err != nil {
		return "", false, err
	}
	return dep.Metadata.Annotations[configHashAnnotation], true, nil
}

// whResources is every object a warehouse is created from, rendered and not
// yet sent. worker and scaled are nil when the worker mode renders neither:
// a single-coordinator warehouse has no worker Deployment, and only keda mode
// has a ScaledObject.
type whResources struct {
	cm, svc, coord, worker, scaled map[string]any
}

func (e *Executor) renderWarehouse(w domain.WarehouseSpec, auth warehouseAuth) whResources {
	pre := whShortName(w.ID)
	cmName := pre + "-config"
	r := whResources{
		cm:    e.buildWhConfigMap(w, pre, cmName, auth),
		svc:   e.buildWhService(w.ID, pre),
		coord: e.buildWhCoordDeployment(w, pre, cmName, auth),
	}
	if w.WorkerMode == "static" || w.WorkerMode == "keda" {
		r.worker = e.buildWhWorkerDeployment(w, pre, cmName, auth)
	}
	if w.WorkerMode == "keda" {
		r.scaled = e.buildWhScaledObject(w, pre)
	}
	return r
}

// warehouseConfigHash is the configHash of every resource the warehouse is
// created from, in a fixed order: ConfigMap, Service, coordinator Deployment,
// worker Deployment, ScaledObject, with null for one the worker mode does not
// render. createWarehouseResources stamps it and WarehouseConfigStale compares
// against it, and both go through here so they cannot disagree.
//
// It renders its own copy, so the annotation it is stamped as is never part of
// its input. No secret value is in that input either: every credential reaches
// the pods by Secret reference, so the rendering names Secrets and keys, never
// their contents. A rotated credential therefore does not by itself restart a
// warehouse, while pointing the pods at a different Secret or key does.
func (e *Executor) warehouseConfigHash(w domain.WarehouseSpec, auth warehouseAuth) (string, error) {
	r := e.renderWarehouse(w, auth)
	return configHash(r.cm, r.svc, r.coord, r.worker, r.scaled)
}

// configHash is the hex sha256 of the JSON array of objs, in the order given,
// with null for a nil object. The objects are map[string]any, which
// json.Marshal encodes with sorted keys, so the same rendering always gives
// the same hash. Warehouses and Spark clusters both hash through here. The
// encoding is what every running workload's annotation was computed with, so
// changing it, the order of a caller's objects, or a nil into an omitted entry
// would read every workload as stale and restart it.
func configHash(objs ...map[string]any) (string, error) {
	b, err := json.Marshal(objs)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// withConfigHash returns a copy of a Deployment carrying hash as its
// config-hash annotation, leaving dep itself untouched. Both engines stamp
// through it.
func withConfigHash(dep map[string]any, hash string) map[string]any {
	md := map[string]any{}
	src, _ := dep["metadata"].(map[string]any)
	maps.Copy(md, src)
	md["annotations"] = map[string]string{configHashAnnotation: hash}
	stamped := maps.Clone(dep)
	stamped["metadata"] = md
	return stamped
}

func (e *Executor) createWarehouseResources(ctx context.Context, w domain.WarehouseSpec, auth warehouseAuth) error {
	hash, err := e.warehouseConfigHash(w, auth)
	if err != nil {
		return fmt.Errorf("config hash: %w", err)
	}
	r := e.renderWarehouse(w, auth)
	r.coord = withConfigHash(r.coord, hash)
	return e.applyWarehouseResources(ctx, w.ID, r)
}

// applyWarehouseResources creates the rendered resources in dependency order,
// skipping the ones the worker mode did not render, and names the failing step
// in its error.
func (e *Executor) applyWarehouseResources(ctx context.Context, warehouseID string, r whResources) error {
	pre := whShortName(warehouseID)
	ns := e.cfg.Namespace
	deployments := "/apis/apps/v1/namespaces/" + ns + "/deployments"
	for _, step := range []struct {
		what, collection, name string
		obj                    map[string]any
	}{
		{"configmap", "/api/v1/namespaces/" + ns + "/configmaps", pre + "-config", r.cm},
		{"service", "/api/v1/namespaces/" + ns + "/services", pre, r.svc},
		{"coordinator", deployments, pre, r.coord},
		{"worker", deployments, pre + "-worker", r.worker},
		{"scaledobject", "/apis/keda.sh/v1alpha1/namespaces/" + ns + "/scaledobjects", pre + "-worker-scaler", r.scaled},
	} {
		if step.obj == nil {
			continue
		}
		if err := e.applyResource(ctx, step.collection, step.name, step.obj); err != nil {
			return fmt.Errorf("%s: %w", step.what, err)
		}
	}
	return nil
}

func (e *Executor) deleteWarehouseResources(ctx context.Context, warehouseID string) error {
	pre := whShortName(warehouseID)
	ns := e.cfg.Namespace
	var errs []string
	// The scaler goes first so KEDA stops scaling the workers before they are
	// removed. Warehouses without workers (or clusters without KEDA) have no
	// scaler or worker Deployment; the client treats that 404 as success.
	for _, path := range []string{
		"/apis/keda.sh/v1alpha1/namespaces/" + ns + "/scaledobjects/" + pre + "-worker-scaler",
		"/apis/apps/v1/namespaces/" + ns + "/deployments/" + pre + "-worker",
		"/apis/apps/v1/namespaces/" + ns + "/deployments/" + pre,
		"/api/v1/namespaces/" + ns + "/services/" + pre,
		"/api/v1/namespaces/" + ns + "/configmaps/" + pre + "-config",
	} {
		if err := e.k8s.Delete(ctx, path); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func whShortName(warehouseID string) string {
	if len(warehouseID) >= 8 {
		return "trino-" + warehouseID[:8]
	}
	return "trino-" + warehouseID
}

func whLabels(warehouseID string) map[string]string {
	return map[string]string{"app": appLabel, "warehouse-id": warehouseID, "managed-by": managedBy}
}

// whCoordAuthConfig appends the coordinator's query-path JWT authentication
// config (TenantSpec.identity.*) to coordConfig when auth is enabled, and
// returns the extra ConfigMap data entries it requires (the static JWKS
// document, when present). The coordinator is the only node that terminates
// client requests, so only it carries the JWT authenticator config;
// http-server.process-forwarded=true (set by the caller) makes Trino trust the
// ingress' X-Forwarded-Proto=https, so the authenticator accepts Bearer tokens
// over the TLS-terminated query path. The internal shared secret line is
// required on ALL nodes once any authentication type is on — delivered via env
// substitution so the actual value never lands in this (world-readable)
// ConfigMap. When auth is disabled, coordConfig and the returned map
// are untouched: the no-auth legacy rendering is unchanged by construction.
func whCoordAuthConfig(coordConfig string, auth warehouseAuth) (string, map[string]string) {
	if !auth.enabled {
		return coordConfig, nil
	}
	coordConfig += auth.trino.Lines()
	coordConfig += "internal-communication.shared-secret=${ENV:" + internalSecretEnvVar + "}\n"
	extra := map[string]string{}
	// Public keys only (one PKIX PEM per signing key, `<kid>.pem`) — safe in a
	// ConfigMap. Each is mounted into the coordinator under auth.trino.KeyDir,
	// where key-file's ${KID} resolves it (ALL-170). None in URI mode because
	// Trino fetches keys live.
	for _, f := range auth.trino.KeyFiles {
		extra[f.Name] = f.PEM
	}
	return coordConfig, extra
}

// whQueryLogListenerFile is the ConfigMap key, and the file name under
// /etc/trino, of the coordinator's query-log event listener config.
const whQueryLogListenerFile = "query-log-listener.properties"

// whQueryLogWarehouseIDHeader carries the warehouse's ID on every event the
// coordinator posts, so the Collector can attribute a query to its warehouse
// without relying on anything in the event body Trino writes, whose node ID is
// only a truncated prefix of the warehouse ID.
const whQueryLogWarehouseIDHeader = "X-Allodium-Warehouse-Id"

// whCoordQueryLogConfig appends the lines that make the coordinator load the
// query-log event listener to coordConfig when QueryLogCollectorURL is set, and
// returns the listener's config file as an extra ConfigMap entry. With no
// Collector, coordConfig is returned untouched and the map is nil, so a
// warehouse renders exactly as it does without the query log and a running
// one is not restarted.
//
// The listener is Trino's built-in HTTP event listener (factory name "http"):
// Trino itself posts each completed query, successful or failed, as JSON to the
// Collector. The agent only writes this config; it never receives, reads or
// forwards an event. Only the coordinator plans and finishes queries, so only
// it emits query-completed events, and it is the only Trino pod the Collector
// admits. Created events are off: an audit record per finished query is the
// whole need. Trino 484 has no split events to turn off, and its listener
// refuses to start on the defunct log-split property, which takes the
// coordinator down with it, so every line here must be one it accepts.
//
// event.max-output-stage-size stops Trino attaching the output stage's plan
// JSON to every event. That payload carries no audit field and runs to
// hundreds of kilobytes on a CREATE TABLE AS, which only bloats each POST.
//
// The retry settings back off 1s, 2s, 4s ... capped at 1m over 10 retries,
// about five minutes in all, which rides out a Collector restart; after that
// Trino drops the event.
func (e *Executor) whCoordQueryLogConfig(coordConfig, warehouseID string) (string, map[string]string) {
	if e.cfg.QueryLogCollectorURL == "" {
		return coordConfig, nil
	}
	coordConfig += "event-listener.config-files=/etc/trino/" + whQueryLogListenerFile + "\n" +
		"event.max-output-stage-size=1kB\n"
	listener := "event-listener.name=http\n" +
		"http-event-listener.log-completed=true\n" +
		"http-event-listener.log-created=false\n" +
		"http-event-listener.connect-ingest-uri=" + e.cfg.QueryLogCollectorURL + "\n" +
		"http-event-listener.connect-http-headers=" + whQueryLogWarehouseIDHeader + ":" + warehouseID + "\n" +
		"http-event-listener.connect-retry-count=10\n" +
		"http-event-listener.connect-retry-delay=1s\n" +
		"http-event-listener.connect-backoff-base=2\n" +
		"http-event-listener.connect-max-delay=1m\n"
	return coordConfig, map[string]string{whQueryLogListenerFile: listener}
}

// whCoordQueryLogMounts is the coordinator's mount of the query-log listener
// config: none without a Collector, matching whCoordQueryLogConfig.
func (e *Executor) whCoordQueryLogMounts() []map[string]any {
	if e.cfg.QueryLogCollectorURL == "" {
		return nil
	}
	return []map[string]any{
		{"name": "config", "mountPath": "/etc/trino/" + whQueryLogListenerFile, "subPath": whQueryLogListenerFile},
	}
}

// labelValuePattern is what Kubernetes accepts as a label value, up to
// maxLabelValueLen characters.
var labelValuePattern = regexp.MustCompile(`^(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?$`)

const maxLabelValueLen = 63

// checkQueryLogWarehouseID refuses, with the query log on, a warehouse ID that
// could not go into the listener's header list unaltered. Trino reads
// connect-http-headers as comma-separated Name:value pairs, so an ID with a
// comma or colon would be split into a wrong header or rejected. Every
// warehouse ID is already a label value on its pods, which admits neither, so
// this refuses only IDs the API server would reject anyway, before anything is
// created.
func (e *Executor) checkQueryLogWarehouseID(warehouseID string) error {
	if e.cfg.QueryLogCollectorURL == "" {
		return nil
	}
	if len(warehouseID) > maxLabelValueLen || !labelValuePattern.MatchString(warehouseID) {
		return fmt.Errorf("warehouse id %q is not a valid Kubernetes label value, so it cannot tag the warehouse's query-log events", warehouseID)
	}
	return nil
}

// polarisTokenEndpoint is the OAuth2 token endpoint of the Polaris catalog at
// catalogURI: the path the Iceberg REST client would otherwise derive itself.
func polarisTokenEndpoint(catalogURI string) string {
	return strings.TrimSuffix(catalogURI, "/") + "/v1/oauth/tokens"
}

// whLakehouseProperties is the Iceberg catalog Trino queries the lakehouse
// through.
//
// The catalog runs as the querying user: with session=USER, Trino presents
// the extra credential "token", which the gateway sets to the user's verified
// access token, as the bearer for the query's Polaris calls, so the user's own
// grants decide what they read. oauth2.credential is the Trino principal,
// which holds no grants: Trino uses it only to initialise the catalog. A
// catalog session without the user's token, such as a definer view's body
// run under its owner's name, asks the token endpoint to exchange an unsigned
// token naming that user. Polaris refuses, and the Iceberg client fails the
// call rather than retrying with oauth2.credential, so nothing falls back to
// a shared identity. The credential's value is never written here: Trino
// substitutes it from the pod env, which whPodEnv sources from the catalog
// credentials Secret.
//
// oauth2.server-uri names Polaris's own token endpoint, the catalog URI's
// v1/oauth/tokens. Pointed at an identity provider that honoured that
// exchange, a definer view would run with the grants of whichever owner it
// records, for every reader. It is set here rather than left to the Iceberg
// client's default because Polaris hands a catalog's properties to the client
// as defaults, so anyone who may edit the catalog could otherwise move it;
// a property set here takes precedence over those defaults.
//
// Token refresh is off, so a query holds the user's token for every catalog
// call it makes, and a call after that token expires fails rather than
// running as anyone else. Refresh is on by default: shortly before the token
// expires, the Iceberg client tries to exchange the user's token at Polaris's
// token endpoint and, when that is refused, retries with oauth2.credential.
// Polaris answers that retry with a token for the Trino principal, so the
// rest of the query would run as the Trino principal. Token exchange stays at
// its default because only a refresh uses it: turned off, a refresh would go
// straight to the Trino principal's client credentials instead.
//
// With vended credentials the warehouse holds no storage key. Polaris vends a
// credential scoped to each table it loads for the user, read-only with
// TABLE_READ_DATA and read-write with write privileges, so the same grants
// also decide which files the user can read. Catalog-only keeps the static key
// from the pod env (substituted by Trino, never written here) for object
// stores Polaris cannot vend credentials for; there file reads are not scoped
// to the user. The endpoint, path style and region apply in both modes:
// Polaris vends keys, not where the store is.
//
// With vended credentials the warehouse also keeps no file cache, see
// whVendedNoFileCache. Catalog-only keeps Trino's defaults, metadata cache
// on: there every user's reads already use the bucket-wide key, so a cache
// shared across users serves nothing a user could not read anyway, and it
// spares the coordinator re-reading metadata on every query.
func (e *Executor) whLakehouseProperties() string {
	catalog := fmt.Sprintf("connector.name=iceberg\niceberg.catalog.type=rest\n"+
		"iceberg.rest-catalog.uri=%s\niceberg.rest-catalog.warehouse=%s\n"+
		"iceberg.rest-catalog.security=OAUTH2\niceberg.rest-catalog.oauth2.credential=${ENV:%s}\niceberg.rest-catalog.oauth2.scope=%s\n"+
		"iceberg.rest-catalog.session=USER\niceberg.rest-catalog.oauth2.token-refresh-enabled=false\n"+
		"iceberg.rest-catalog.oauth2.server-uri=%s\n",
		e.cfg.IcebergRestURL, e.cfg.CatalogName, trinoCatalogCredentialEnv, e.cfg.IcebergScope,
		polarisTokenEndpoint(e.cfg.IcebergRestURL))
	store := fmt.Sprintf("fs.native-s3.enabled=true\ns3.endpoint=%s\ns3.path-style-access=true\n", e.cfg.S3Endpoint)
	region := "s3.region=" + orDef(e.cfg.S3Region, "us-east-1") + "\n"
	if e.cfg.WarehouseVendedCredentials {
		return catalog + "iceberg.rest-catalog.vended-credentials-enabled=true\n" + store + region + whVendedNoFileCache + whNoFileAdoptingProcedures
	}
	staticKey := "s3.aws-access-key=${ENV:" + awsAccessKeyIDEnv + "}\ns3.aws-secret-key=${ENV:" + awsSecretAccessKeyEnv + "}\n"
	return catalog + store + staticKey + region + whNoFileAdoptingProcedures
}

// whNoFileAdoptingProcedures keeps off the two Iceberg procedures that make a
// table's metadata list files the table did not write: register_table, which
// creates a table over an existing metadata file, and add_files (with
// add_files_from_table), which appends existing data files to a table. Either
// pointed at a table with access rules would give its files a second name
// that no rule names, readable in full by whoever made it, and Polaris checks
// the locations a commit sets, not the files its snapshots list. Trino ships
// both off; they are rendered explicitly so the guarantee shows in the config
// and cannot change with a Trino default. unregister_table needs no switch:
// it is a drop that keeps the files, decided by Polaris like any drop.
const whNoFileAdoptingProcedures = "iceberg.register-table-procedure.enabled=false\n" +
	"iceberg.add-files-procedure.enabled=false\n"

// whVendedNoFileCache turns off every cache in which Trino keeps the files it
// reads through the catalog, keyed by the file's path alone. The cache sits
// beneath the file system that presents the vended credentials, so a cached
// file is served to any later query whose table lists that path, without the
// credentials Polaris scoped to that user's tables: a user who commits a
// snapshot listing another table's files would read them from the cache
// whenever another user's query had just read them.
//
// iceberg.metadata-cache.enabled is on by default and caches, on the
// coordinator, every file it reads: metadata, manifest lists, manifests, and
// the data files too on a warehouse without workers, where the coordinator
// runs the scans. fs.cache.enabled caches files on every node and
// iceberg.parquet-footer-cache.type caches Parquet footers; both are off by
// default and rendered explicitly so the guarantee shows in the config and
// cannot change without these lines changing. Coordinator and workers share
// this catalog file, so it holds on every node.
const whVendedNoFileCache = "iceberg.metadata-cache.enabled=false\n" +
	"fs.cache.enabled=false\n" +
	"iceberg.parquet-footer-cache.type=NONE\n"

func (e *Executor) buildWhConfigMap(w domain.WarehouseSpec, pre, cmName string, auth warehouseAuth) map[string]any {
	// Heap is guaranteed >= 1 by WarehouseSpec.Validate (the control plane resolves
	// t-shirt sizes to concrete numbers and rejects a zero heap), so there is no
	// silent floor here.
	heapSizeGb := w.HeapSizeGb
	maxQuery := orDef(w.MaxQueryMemoryPerNode, "768MB")
	headroom := orDef(w.HeapHeadroom, "512MB")
	hasWorkers := w.WorkerMode == "static" || w.WorkerMode == "keda"

	var coordConfig string
	if hasWorkers {
		coordConfig = fmt.Sprintf("coordinator=true\nnode-scheduler.include-coordinator=false\n"+
			"http-server.http.port=%d\ndiscovery.uri=http://%s:%d\n"+
			"http-server.process-forwarded=true\nquery.max-memory-per-node=%s\nmemory.heap-headroom-per-node=%s\n",
			trinoPort, pre, trinoPort, maxQuery, headroom)
	} else {
		coordConfig = fmt.Sprintf("coordinator=true\nnode-scheduler.include-coordinator=true\n"+
			"http-server.http.port=%d\ndiscovery.uri=http://localhost:%d\n"+
			"http-server.process-forwarded=true\nquery.max-memory-per-node=%s\nmemory.heap-headroom-per-node=%s\n",
			trinoPort, trinoPort, maxQuery, headroom)
	}
	// Query-path JWT authentication (TenantSpec.identity.*), isolated in its own
	// helper so the no-auth legacy path through this function is visibly
	// unchanged by construction.
	coordConfig, coordAuthData := whCoordAuthConfig(coordConfig, auth)
	// The query log, likewise isolated so the path without a Collector is
	// visibly unchanged.
	coordConfig, queryLogData := e.whCoordQueryLogConfig(coordConfig, w.ID)

	jvmConfig := func(heap int) string {
		return fmt.Sprintf("-server\n-Xmx%dG\n-XX:InitialRAMPercentage=80\n-XX:MaxRAMPercentage=80\n"+
			"-XX:+UseG1GC\n-XX:G1HeapRegionSize=32M\n-XX:+ExplicitGCInvokesConcurrent\n"+
			"-XX:+HeapDumpOnOutOfMemoryError\n-XX:+ExitOnOutOfMemoryError\n-Djdk.attach.allowAttachSelf=true\n", heap)
	}

	data := map[string]string{
		"node.properties":      fmt.Sprintf("node.environment=production\nnode.id=%s\n", pre),
		"config.properties":    coordConfig,
		"jvm.config":           jvmConfig(heapSizeGb),
		"log.properties":       "io.trino=INFO\n",
		"tpch.properties":      "connector.name=tpch\n",
		"lakehouse.properties": e.whLakehouseProperties(),
		// Coordinator only, see buildWhCoordDeployment.
		"access-control.properties": whAccessControlProperties,
	}
	for k, v := range coordAuthData {
		data[k] = v
	}
	// Coordinator only, see buildWhCoordDeployment.
	maps.Copy(data, queryLogData)
	// The coordinator's OPA sidecar, which decides access for
	// access-control.properties; workers analyse no queries.
	maps.Copy(data, e.whCoordOPAData(auth))
	if hasWorkers {
		wh := w.WorkerHeapSizeGb
		if wh <= 0 {
			wh = heapSizeGb
		}
		workerConfig := fmt.Sprintf("coordinator=false\nhttp-server.http.port=%d\ndiscovery.uri=http://%s:%d\n"+
			"http-server.process-forwarded=true\nquery.max-memory-per-node=%s\nmemory.heap-headroom-per-node=%s\n",
			trinoPort, pre, trinoPort, maxQuery, headroom)
		if auth.enabled {
			// Workers do not terminate client requests, but the internal shared
			// secret must match the coordinator on every node once auth is enabled.
			// Same env-var indirection as the coordinator.
			workerConfig += "internal-communication.shared-secret=${ENV:" + internalSecretEnvVar + "}\n"
		}
		data["worker-config.properties"] = workerConfig
		data["worker-node.properties"] = "node.environment=production\n"
		data["worker-jvm.config"] = jvmConfig(wh)
	}

	return map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": cmName, "namespace": e.cfg.Namespace, "labels": whLabels(w.ID)},
		"data":     data,
	}
}

// buildWhService is the warehouse's client and discovery endpoint. It selects
// the coordinator only: workers carry the same app and warehouse-id labels, and
// discovery.uri points here, so a selector without role would spread worker
// announcements and client queries across workers, which serve neither and
// answer 404. No worker would ever register. The Service is part of
// warehouseConfigHash, so a running warehouse whose Service differs from this
// rendering is recreated rather than left on the old one.
func (e *Executor) buildWhService(warehouseID, pre string) map[string]any {
	return map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"name": pre, "namespace": e.cfg.Namespace, "labels": whLabels(warehouseID)},
		"spec": map[string]any{
			"type":     "ClusterIP",
			"ports":    []map[string]any{{"name": "http", "port": trinoPort, "targetPort": "http", "protocol": "TCP"}},
			"selector": map[string]string{"app": appLabel, "warehouse-id": warehouseID, "role": "coordinator"},
		},
	}
}

func (e *Executor) buildWhCoordDeployment(w domain.WarehouseSpec, pre, cmName string, auth warehouseAuth) map[string]any {
	heapSizeGb := w.HeapSizeGb
	if heapSizeGb <= 0 {
		heapSizeGb = 2
	}
	mounts := []map[string]any{
		{"name": "config", "mountPath": "/etc/trino/node.properties", "subPath": "node.properties"},
		{"name": "config", "mountPath": "/etc/trino/config.properties", "subPath": "config.properties"},
		{"name": "config", "mountPath": "/etc/trino/jvm.config", "subPath": "jvm.config"},
		{"name": "config", "mountPath": "/etc/trino/log.properties", "subPath": "log.properties"},
		{"name": "config", "mountPath": "/etc/trino/catalog/tpch.properties", "subPath": "tpch.properties"},
		{"name": "config", "mountPath": "/etc/trino/catalog/lakehouse.properties", "subPath": "lakehouse.properties"},
		{"name": "config", "mountPath": "/etc/trino/access-control.properties", "subPath": "access-control.properties"},
	}
	// Workers never get the query-log listener: only the coordinator emits
	// query-completed events.
	mounts = append(mounts, e.whCoordQueryLogMounts()...)
	env := e.whPodEnv(auth)
	if auth.enabled {
		// Static JWKS mode: mount every `<kid>.pem` into KeyDir, where key-file's
		// ${KID} placeholder resolves it (ALL-170). KeyFiles is sorted, so the
		// mount list is stable. Empty in URI mode because Trino fetches keys live
		// from the endpoint — no file mount needed.
		for _, f := range auth.trino.KeyFiles {
			mounts = append(mounts, map[string]any{
				"name": "config", "mountPath": auth.trino.KeyDir + "/" + f.Name, "subPath": f.Name,
			})
		}
	}
	var extras whPodExtras
	// The OPA sidecar reads the same trust file as trino, at the same path,
	// when its policy fetches the live JWKS.
	opaMounts := e.whOPAMounts()
	if trust, ok := e.coordJWKSCATrust(auth); ok {
		mounts = append(mounts, trust.mount)
		opaMounts = append(opaMounts, trust.mount)
		extras = whPodExtras{volumes: trust.volumes, initContainers: []map[string]any{trust.initContainer}}
	}
	// The rule bundle token's projected volume, which only the sidecar
	// mounts (in whOPAMounts): trino and the init containers never see the
	// token. The kubelet issues it for the pod's ServiceAccount.
	extras.volumes = append(extras.volumes, e.whRuleBundleVolumes()...)
	extras.serviceAccount = e.whCoordServiceAccount()
	// Workers never get the sidecar: access control is checked where queries
	// are analysed, and workers analyse none.
	extras.sidecars = []map[string]any{e.whOPAContainer(opaMounts)}
	// role=coordinator lets a NetworkPolicy single out the pod that terminates
	// client requests, and it is in the selector because workers carry the same
	// app and warehouse-id labels: without it the coordinator Deployment would
	// claim every worker pod as its own. A Deployment's selector is immutable,
	// so a warehouse whose coordinator has another one cannot be updated in
	// place. The selector is part of warehouseConfigHash, so such a warehouse
	// reads as stale and the reconciler recreates it under the same names, the
	// one way it can take a new selector.
	labels := whLabels(w.ID)
	labels["role"] = "coordinator"
	selector := map[string]string{"app": appLabel, "warehouse-id": w.ID, "role": "coordinator"}
	return e.buildWhPodDeployment(pre, cmName, heapSizeGb, trinoVCPUs(w.VCPUs, heapSizeGb), 1, labels, selector, mounts, extras, env)
}

// coordJWKSCATrust returns what gives the coordinator its JWKS-fetch trust file,
// the Trino image's system roots plus the control-plane CA bundle, and false
// when the domain wired no trust store (auth off, static JWKS, or no CA Secret
// configured). Only the configured key is projected, and only into the init
// container that builds the file, so nothing else from that Secret reaches the
// pod's filesystem and Trino itself never sees the Secret. The file is built
// at pod start, so a rotated CA reaches a coordinator on its next restart.
// Coordinator only: workers do not authenticate users, so they never fetch JWKS.
func (e *Executor) coordJWKSCATrust(auth warehouseAuth) (jwksCATrust, bool) {
	if auth.trino.JWKSTrustStorePath == "" || auth.jwksCA.name == "" {
		return jwksCATrust{}, false
	}
	return auth.jwksCA.mergedTrust(e.cfg.TrinoImage, jwksCADir), true
}

func (e *Executor) buildWhWorkerDeployment(w domain.WarehouseSpec, pre, cmName string, auth warehouseAuth) map[string]any {
	heapSizeGb := w.WorkerHeapSizeGb
	if heapSizeGb <= 0 {
		heapSizeGb = w.HeapSizeGb
	}
	if heapSizeGb <= 0 {
		heapSizeGb = 2
	}
	replicas := w.WorkerMaxReplicas
	if replicas <= 0 {
		replicas = 1
	}
	if w.WorkerMode == "keda" {
		replicas = 0
	}
	workerName := pre + "-worker"
	labels := map[string]string{"app": appLabel, "warehouse-id": w.ID, "managed-by": managedBy, "role": "worker"}
	selector := map[string]string{"app": appLabel, "warehouse-id": w.ID, "role": "worker"}
	mounts := []map[string]any{
		{"name": "config", "mountPath": "/etc/trino/node.properties", "subPath": "worker-node.properties"},
		{"name": "config", "mountPath": "/etc/trino/config.properties", "subPath": "worker-config.properties"},
		{"name": "config", "mountPath": "/etc/trino/jvm.config", "subPath": "worker-jvm.config"},
		{"name": "config", "mountPath": "/etc/trino/log.properties", "subPath": "log.properties"},
		{"name": "config", "mountPath": "/etc/trino/catalog/tpch.properties", "subPath": "tpch.properties"},
		{"name": "config", "mountPath": "/etc/trino/catalog/lakehouse.properties", "subPath": "lakehouse.properties"},
	}
	return e.buildWhPodDeployment(workerName, cmName, heapSizeGb, trinoVCPUs(w.WorkerVCPUs, heapSizeGb), replicas, labels, selector, mounts, whPodExtras{}, e.whPodEnv(auth))
}

// whPodExtras is what a Trino pod carries beyond the trino container and the
// shared config ConfigMap volume. The zero value adds nothing.
type whPodExtras struct {
	// volumes are appended after the config volume, for mounts that need
	// another source.
	volumes []map[string]any
	// initContainers run before trino; the pod spec has no initContainers key
	// when there are none.
	initContainers []map[string]any
	// sidecars run beside trino, after it in the pod's containers, so trino
	// stays the first container.
	sidecars []map[string]any
	// serviceAccount, when set, is the pod's ServiceAccount; empty leaves the
	// pod spec without serviceAccountName.
	serviceAccount string
}

// withServiceAccount sets a pod spec's serviceAccountName to sa, and turns
// off the automatic mount of its Kubernetes API token: a Trino pod never
// calls the API server, and a token it needs for anything else comes from
// its own projected volume. An empty sa leaves the spec unchanged.
func withServiceAccount(spec map[string]any, sa string) map[string]any {
	if sa == "" {
		return spec
	}
	spec["serviceAccountName"] = sa
	spec["automountServiceAccountToken"] = false
	return spec
}

func trinoVCPUs(vcpus, heapSizeGb int) int {
	if vcpus > 0 {
		return vcpus
	}
	if derived := heapSizeGb / 2; derived > 1 {
		return derived
	}
	return 1
}

func (e *Executor) buildWhPodDeployment(depName, cmName string, heapSizeGb, vcpus, replicas int, labels, selector map[string]string, mounts []map[string]any, extras whPodExtras, env []map[string]any) map[string]any {
	memReqMi := heapSizeGb*1024 + 512
	memLimMi := heapSizeGb*1024 + 1024
	cpu := strconv.Itoa(vcpus)
	container := map[string]any{
		"name": "trino", "image": e.cfg.TrinoImage, "imagePullPolicy": "IfNotPresent",
		"ports": []map[string]any{{"name": "http", "containerPort": trinoPort, "protocol": "TCP"}},
		"readinessProbe": map[string]any{
			"httpGet":             map[string]any{"path": "/v1/info", "port": "http"},
			"initialDelaySeconds": 20, "periodSeconds": 10,
		},
		"livenessProbe": map[string]any{
			"httpGet":             map[string]any{"path": "/v1/info", "port": "http"},
			"initialDelaySeconds": 30, "periodSeconds": 20,
		},
		"resources": map[string]any{
			"requests": map[string]any{"memory": fmt.Sprintf("%dMi", memReqMi), "cpu": cpu},
			"limits":   map[string]any{"memory": fmt.Sprintf("%dMi", memLimMi), "cpu": cpu},
		},
		"volumeMounts": mounts,
		"env":          env,
	}
	return map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": depName, "namespace": e.cfg.Namespace, "labels": labels},
		"spec": map[string]any{
			"replicas": replicas,
			"selector": map[string]any{"matchLabels": selector},
			"template": map[string]any{
				"metadata": map[string]any{"labels": labels},
				"spec": domain.WithImagePullSecrets(withInitContainers(withServiceAccount(map[string]any{
					"containers": append([]map[string]any{container}, extras.sidecars...),
					"volumes":    append([]map[string]any{{"name": "config", "configMap": map[string]any{"name": cmName}}}, extras.volumes...),
				}, extras.serviceAccount), extras.initContainers), e.cfg.ImagePullSecrets),
			},
		},
	}
}

func (e *Executor) buildWhScaledObject(w domain.WarehouseSpec, pre string) map[string]any {
	maxReplicas := w.WorkerMaxReplicas
	if maxReplicas <= 0 {
		maxReplicas = 3
	}
	return map[string]any{
		"apiVersion": "keda.sh/v1alpha1", "kind": "ScaledObject",
		"metadata": map[string]any{"name": pre + "-worker-scaler", "namespace": e.cfg.Namespace, "labels": whLabels(w.ID)},
		"spec": map[string]any{
			"scaleTargetRef":  map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "name": pre + "-worker"},
			"minReplicaCount": w.WorkerMinReplicas,
			"maxReplicaCount": maxReplicas,
			"pollingInterval": 15,
			"cooldownPeriod":  300,
			"triggers": []map[string]any{{
				"type": "prometheus",
				"metadata": map[string]string{
					"serverAddress": fmt.Sprintf("http://prometheus.%s.svc.cluster.local:9090", e.cfg.Namespace),
					"metricName":    "trino_active_queries_total",
					"query":         fmt.Sprintf(`trino_active_queries_total{warehouse_id="%s"}`, w.ID),
					"threshold":     "1",
				},
			}},
		},
	}
}

func orDef(s, def string) string {
	if s != "" {
		return s
	}
	return def
}
