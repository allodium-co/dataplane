package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

const (
	trinoPort = 8080
	appLabel  = "trino-warehouse"
	managedBy = "platform-agent"
)

func (e *Executor) WarehousePhase(ctx context.Context, warehouseID string) (clusterspec.Phase, error) {
	name := whShortName(warehouseID)
	path := fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/%s", e.cfg.Namespace, name)
	body, status, err := e.k8s.Get(ctx, path)
	if err != nil {
		return clusterspec.PhaseError, err
	}
	if status == http.StatusNotFound {
		return clusterspec.PhaseStopped, nil
	}
	if status != http.StatusOK {
		return clusterspec.PhaseError, fmt.Errorf("GET warehouse deployment %s: HTTP %d", name, status)
	}
	var dep struct {
		Status struct {
			ReadyReplicas int `json:"readyReplicas"`
		} `json:"status"`
	}
	if err := json.Unmarshal(body, &dep); err != nil {
		return clusterspec.PhaseError, err
	}
	if dep.Status.ReadyReplicas > 0 {
		return clusterspec.PhaseRunning, nil
	}
	return clusterspec.PhaseStarting, nil
}

func (e *Executor) EnsureWarehouseRunning(ctx context.Context, w domain.WarehouseSpec) error {
	if err := w.Validate(); err != nil {
		return fmt.Errorf("invalid warehouse spec: %w", err)
	}
	if e.cfg.TenantID != "" && w.TenantID != "" && w.TenantID != e.cfg.TenantID {
		return fmt.Errorf("tenant isolation: spec tenant_id %q does not match agent tenant_id %q", w.TenantID, e.cfg.TenantID)
	}
	// Resolve query-path auth before any k8s call so a fail-closed policy
	// (RequireWarehouseAuth with no identity) never leaves a half-created,
	// unauthenticated warehouse behind — same discipline as the Validate and
	// tenant-isolation guards above (T2/T9).
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		return err
	}
	if err := e.checkS3CredentialsSecret(); err != nil {
		return err
	}
	return e.createWarehouseResources(ctx, w, auth)
}

func (e *Executor) EnsureWarehouseStopped(ctx context.Context, warehouseID string) error {
	return e.deleteWarehouseResources(ctx, strings.TrimSpace(warehouseID))
}

func (e *Executor) createWarehouseResources(ctx context.Context, w domain.WarehouseSpec, auth warehouseAuth) error {
	pre := whShortName(w.ID)
	ns := e.cfg.Namespace
	cmName := pre + "-config"

	// Provision the internal shared secret before the pods that consume it. This
	// generates real entropy once and reuses it on every later reconcile, so the
	// coordinator and workers agree on internal-communication.shared-secret without
	// it being derivable from public IDs.
	if auth.enabled {
		if err := e.ensureInternalSecret(ctx, w.ID, pre); err != nil {
			return fmt.Errorf("internal secret: %w", err)
		}
	}
	if err := e.applyResource(ctx, "/api/v1/namespaces/"+ns+"/configmaps", cmName, e.buildWhConfigMap(w, pre, cmName, auth)); err != nil {
		return fmt.Errorf("configmap: %w", err)
	}
	if err := e.applyResource(ctx, "/api/v1/namespaces/"+ns+"/services", pre, e.buildWhService(w.ID, pre)); err != nil {
		return fmt.Errorf("service: %w", err)
	}
	if err := e.applyResource(ctx, "/apis/apps/v1/namespaces/"+ns+"/deployments", pre, e.buildWhCoordDeployment(w, pre, cmName, auth)); err != nil {
		return fmt.Errorf("coordinator: %w", err)
	}
	return e.applyWarehouseWorkers(ctx, w, pre, cmName, auth)
}

// applyWarehouseWorkers creates the worker deployment (static/keda modes) and,
// for keda, the KEDA ScaledObject that drives it. A no-op for WorkerMode ""
// (single-coordinator warehouses never had worker/scaler resources). Split out
// of createWarehouseResources to bring both functions' cyclomatic complexity
// under the CRAP threshold (ALL-165) — a pure extraction, no behaviour change.
func (e *Executor) applyWarehouseWorkers(ctx context.Context, w domain.WarehouseSpec, pre, cmName string, auth warehouseAuth) error {
	ns := e.cfg.Namespace
	if w.WorkerMode == "static" || w.WorkerMode == "keda" {
		workerName := pre + "-worker"
		if err := e.applyResource(ctx, "/apis/apps/v1/namespaces/"+ns+"/deployments", workerName, e.buildWhWorkerDeployment(w, pre, cmName, auth)); err != nil {
			return fmt.Errorf("worker: %w", err)
		}
	}
	if w.WorkerMode == "keda" {
		soName := pre + "-worker-scaler"
		if err := e.applyResource(ctx, "/apis/keda.sh/v1alpha1/namespaces/"+ns+"/scaledobjects", soName, e.buildWhScaledObject(w, pre)); err != nil {
			return fmt.Errorf("scaledobject: %w", err)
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
		"/api/v1/namespaces/" + ns + "/secrets/" + whSecretName(pre),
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

// whAccessControlProperties turns on Trino's file-based system access control
// with whAccessRules as its policy. Only the coordinator mounts it: access
// control is checked where queries are analysed, and workers analyse none.
const whAccessControlProperties = "access-control.name=file\nsecurity.config-file=" + whAccessRulesPath + "\n"

const whAccessRulesPath = "/etc/trino/rules.json"

// whAccessRules allows everything in Trino except running as another user.
//
// What a user may read or write is decided by Polaris alone, through the
// catalog, and Trino must not become a second policy store. Every section is
// therefore allowed explicitly: file-based access control denies some of them
// (CALL procedures, for one) when a rules file leaves them out, which Trino's
// default allow-all does not.
//
// Impersonation is the one denial. Under allow-all, a user who authenticated
// with their own token can name anyone else, with the X-Trino-User header or
// SET SESSION AUTHORIZATION, and run the query as them. The gateway strips the
// header but cannot see SQL, so Trino has to refuse both itself. Naming
// yourself is not impersonation, so Trino never checks it and it keeps
// working. new_user is a regular expression, which is why no rule tries to
// allow "the same user": a pattern built from a user name would also match
// other names.
const whAccessRules = `{
  "catalogs": [{"allow": "all"}],
  "schemas": [{"owner": true}],
  "tables": [{"privileges": ["SELECT", "INSERT", "DELETE", "UPDATE", "OWNERSHIP", "GRANT_SELECT"]}],
  "functions": [{"privileges": ["EXECUTE", "GRANT_EXECUTE", "OWNERSHIP"]}],
  "procedures": [{"privileges": ["EXECUTE"]}],
  "system_session_properties": [{"allow": true}],
  "catalog_session_properties": [{"allow": true}],
  "system_information": [{"allow": ["read", "write"]}],
  "authorization": [{"original_user": ".*", "new_user": ".*", "allow": true}],
  "impersonation": [{"original_user": ".*", "new_user": ".*", "allow": false}]
}
`

func (e *Executor) buildWhConfigMap(w domain.WarehouseSpec, pre, cmName string, auth warehouseAuth) map[string]any {
	// Heap is guaranteed >= 1 by WarehouseSpec.Validate (the control plane resolves
	// t-shirt sizes to concrete numbers and rejects a zero heap), so there is no
	// silent floor here.
	heapSizeGb := w.HeapSizeGb
	maxQuery := orDef(w.MaxQueryMemoryPerNode, "768MB")
	headroom := orDef(w.HeapHeadroom, "512MB")
	region := orDef(e.cfg.S3Region, "us-east-1")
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

	jvmConfig := func(heap int) string {
		return fmt.Sprintf("-server\n-Xmx%dG\n-XX:InitialRAMPercentage=80\n-XX:MaxRAMPercentage=80\n"+
			"-XX:+UseG1GC\n-XX:G1HeapRegionSize=32M\n-XX:+ExplicitGCInvokesConcurrent\n"+
			"-XX:+HeapDumpOnOutOfMemoryError\n-XX:+ExitOnOutOfMemoryError\n-Djdk.attach.allowAttachSelf=true\n", heap)
	}

	lakehouse := fmt.Sprintf("connector.name=iceberg\niceberg.catalog.type=rest\n"+
		"iceberg.rest-catalog.uri=%s\niceberg.rest-catalog.warehouse=%s\n"+
		"iceberg.rest-catalog.security=OAUTH2\niceberg.rest-catalog.oauth2.credential=%s\niceberg.rest-catalog.oauth2.scope=%s\n"+
		"fs.native-s3.enabled=true\ns3.endpoint=%s\ns3.path-style-access=true\n"+
		"s3.aws-access-key=${ENV:%s}\ns3.aws-secret-key=${ENV:%s}\ns3.region=%s\n",
		e.cfg.IcebergRestURL, e.cfg.CatalogName, e.cfg.TrinoIcebergCredential, e.cfg.IcebergScope,
		e.cfg.S3Endpoint, awsAccessKeyIDEnv, awsSecretAccessKeyEnv, region)

	data := map[string]string{
		"node.properties":      fmt.Sprintf("node.environment=production\nnode.id=%s\n", pre),
		"config.properties":    coordConfig,
		"jvm.config":           jvmConfig(heapSizeGb),
		"log.properties":       "io.trino=INFO\n",
		"tpch.properties":      "connector.name=tpch\n",
		"lakehouse.properties": lakehouse,
		// Coordinator only, see buildWhCoordDeployment.
		"access-control.properties": whAccessControlProperties,
		"rules.json":                whAccessRules,
	}
	for k, v := range coordAuthData {
		data[k] = v
	}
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
// answer 404. No worker would ever register. A warehouse that is already
// running is not re-applied, so it keeps its old Service until its next start,
// which recreates every resource.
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
		{"name": "config", "mountPath": whAccessRulesPath, "subPath": "rules.json"},
	}
	env := e.s3CredentialEnv()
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
		// Inject the internal shared secret referenced by config.properties.
		// Required on every auth-enabled node (both URI and static JWKS modes).
		env = append(env, internalSecretEnv(pre)...)
	}
	mount, volume, ok := jwksCAMount(auth)
	var volumes []map[string]any
	if ok {
		mounts = append(mounts, mount)
		volumes = append(volumes, volume)
	}
	// role=coordinator lets a NetworkPolicy single out the pod that terminates
	// client requests. It is a pod label only: the selector stays as it was,
	// because Deployment selectors are immutable and already-running warehouses
	// must keep reconciling in place.
	labels := whLabels(w.ID)
	labels["role"] = "coordinator"
	selector := map[string]string{"app": appLabel, "warehouse-id": w.ID}
	return e.buildWhPodDeployment(pre, cmName, heapSizeGb, 1, labels, selector, mounts, volumes, env)
}

// jwksCAMount returns the coordinator's volume mount and Secret volume for the
// JWKS-fetch CA bundle, and false when the domain wired no trust store (auth
// off, static JWKS, or no CA Secret configured). Only the configured key is
// projected, so trust-store-path names exactly the bundle and nothing else
// from that Secret reaches the pod's filesystem. It is a directory mount with
// items rather than a subPath mount because subPath mounts never pick up
// Secret updates, and a rotated CA must reach running coordinators.
// Coordinator only: workers do not authenticate users, so they never fetch JWKS.
func jwksCAMount(auth warehouseAuth) (map[string]any, map[string]any, bool) {
	if auth.trino.JWKSTrustStorePath == "" || auth.jwksCA.name == "" {
		return nil, nil, false
	}
	mount := map[string]any{"name": jwksCAVolumeName, "mountPath": jwksCADir, "readOnly": true}
	volume := map[string]any{
		"name": jwksCAVolumeName,
		"secret": map[string]any{
			"secretName": auth.jwksCA.name,
			"items":      []map[string]any{{"key": auth.jwksCA.key, "path": auth.jwksCA.key}},
		},
	}
	return mount, volume, true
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
	env := e.s3CredentialEnv()
	if auth.enabled {
		env = append(env, internalSecretEnv(pre)...)
	}
	return e.buildWhPodDeployment(workerName, cmName, heapSizeGb, replicas, labels, selector, mounts, nil, env)
}

// buildWhPodDeployment renders a Trino Deployment. volumes are appended after
// the shared config ConfigMap volume, for mounts that need another source.
func (e *Executor) buildWhPodDeployment(depName, cmName string, heapSizeGb, replicas int, labels, selector map[string]string, mounts, volumes []map[string]any, env []map[string]any) map[string]any {
	memReqMi := heapSizeGb*1024 + 512
	memLimMi := heapSizeGb*1024 + 1024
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
			"requests": map[string]any{"memory": fmt.Sprintf("%dMi", memReqMi), "cpu": "500m"},
			"limits":   map[string]any{"memory": fmt.Sprintf("%dMi", memLimMi)},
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
				"spec": map[string]any{
					"containers": []map[string]any{container},
					"volumes":    append([]map[string]any{{"name": "config", "configMap": map[string]any{"name": cmName}}}, volumes...),
				},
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
