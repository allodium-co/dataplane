package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

const (
	scAppLabel  = "spark-cluster"
	scManagedBy = "platform-agent"

	// sparkConfDir is where the driver container mounts the cluster's
	// ConfigMap, read-only.
	sparkConfDir = "/etc/spark/conf"
	// sparkExecutorPodTemplateKey is the ConfigMap key holding the executor
	// pod template. The driver runs in client mode, so Spark reads
	// spark.kubernetes.executor.podTemplateFile from the driver's own
	// filesystem each time it builds an executor pod. The path points at the
	// read-only ConfigMap mount rather than the writable SPARK_CONF_DIR copy
	// in /tmp, so nothing running in the driver container can rewrite it.
	sparkExecutorPodTemplateKey = "executor-pod-template.json"
)

// sparkExecutorPodTemplate renders the base Spark builds every executor pod
// on. The executor ServiceAccount has no RBAC, so its token is not mounted.
// Without a token the API server's ServiceAccount admission adds no projected
// volume either, which keeps the pod inside the admission policy that allows
// the driver's ServiceAccount to create emptyDir-only pods. The
// priorityClassName is the class the tenant-wide executor ResourceQuota is
// scoped to; admission refuses a driver-created pod without exactly that
// class, so an executor can never escape the quota. The container name is
// Spark's default executor container name; Spark fills in image, command,
// env, resources and the local-dir emptyDir. runAsUser stays unset so the
// image's non-root user applies. Labels, volumes, env sources and host
// settings must not be added here: the admission policy rejects them.
func (e *Executor) sparkExecutorPodTemplate() string {
	tmpl := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"spec": map[string]any{
			"automountServiceAccountToken": false,
			"priorityClassName":            e.cfg.SparkExecutorPriorityClass,
			"containers": []map[string]any{{
				"name": "spark-kubernetes-executor",
				"securityContext": map[string]any{
					"allowPrivilegeEscalation": false,
					"capabilities":             map[string]any{"drop": []string{"ALL"}},
				},
			}},
		},
	}
	// A map of strings, bools and slices of them always marshals, and the
	// encoder escapes the class name, so config cannot break out of the JSON.
	b, _ := json.MarshalIndent(tmpl, "", "  ")
	return string(b) + "\n"
}

// scDriver names a Spark cluster's driver pods in a status message. The
// driver's container is named after the cluster, so the role is per cluster.
func scDriver(clusterID string) workloadRole {
	return workloadRole{subject: "the Spark driver", mainContainer: scShortName(clusterID)}
}

// SparkClusterPhase is the phase of a Spark cluster's driver: stopped when its
// Deployment does not exist, running once a replica is ready, error when one
// of its containers keeps crashing or its rollout passed the Deployment's
// progress deadline, and starting otherwise. A ready driver is running
// whatever it went through before, so the driver pods are read only for one
// that is not. A ready driver whose missing executors the executor quota has
// no room for says so, and is starting while it has none
// (readySparkClusterPhase).
func (e *Executor) SparkClusterPhase(ctx context.Context, c domain.SparkClusterSpec) (domain.Phase, string, error) {
	clusterID := c.ID
	dep, found, err := e.getScDeployment(ctx, clusterID)
	if err != nil {
		return clusterspec.PhaseError, "", err
	}
	if !found {
		return clusterspec.PhaseStopped, "", nil
	}
	if dep.Status.ReadyReplicas > 0 {
		phase, message := e.readySparkClusterPhase(ctx, c)
		return phase, message, nil
	}
	// A failed pod list only costs the diagnosis: the cluster reads as
	// starting, or as a deadline error without its reason. The control plane
	// stops polling a cluster in error, so a transient list failure must
	// never be what puts it there.
	pods, err := e.listWorkloadPods(ctx, scDriverPodSelector(clusterID))
	if err != nil {
		slog.Warn("spark cluster: cannot read driver pods", "cluster_id", clusterID, "err", err)
	}
	phase, message := unreadyWorkloadPhase(scDriver(clusterID), dep, pods, e.clock())
	return phase, message, nil
}

// getScDeployment reads the Spark cluster's driver Deployment, with
// found=false when it does not exist.
func (e *Executor) getScDeployment(ctx context.Context, clusterID string) (workloadDeployment, bool, error) {
	var dep workloadDeployment
	name := scShortName(clusterID)
	body, status, err := e.k8s.Get(ctx, fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/%s", e.cfg.Namespace, name))
	if err != nil {
		return dep, false, err
	}
	if status == http.StatusNotFound {
		return dep, false, nil
	}
	if status != http.StatusOK {
		return dep, false, fmt.Errorf("GET spark cluster deployment %s: HTTP %d", name, status)
	}
	if err := json.Unmarshal(body, &dep); err != nil {
		return dep, false, err
	}
	return dep, true, nil
}

// scDriverPodSelector selects the Spark cluster's driver pods. Executor pods
// do not match it: their pod template carries no labels and Spark adds only
// its own spark-* labels to them.
func scDriverPodSelector(clusterID string) string {
	return "app=" + scAppLabel + ",cluster-id=" + url.QueryEscape(clusterID)
}

// EnsureSparkClusterRunning creates the cluster's resources. A spec whose
// single executor the executor quota could never admit is refused here, on
// the start path only, never by SparkClusterConfigStale: a quota lowered
// under a running cluster evicts none of its executors, so stopping it would
// end work that is still running, and once it loses an executor its phase
// reports the quota instead. The gateway's admission is likewise asked here
// only, so a running cluster is never stopped on its answer, and it is
// asked first, before the spec is looked at: a refusal the spec's own
// values would cause instead reports its own message, so asking after them
// would let whoever sends specs tell a refused admission, and with it that
// a rule exists, from Spark switched off.
func (e *Executor) EnsureSparkClusterRunning(ctx context.Context, c domain.SparkClusterSpec) error {
	if !e.cfg.SparkEnabled {
		return domain.ErrSparkUnavailable
	}
	if err := e.sparkAdmission(ctx); err != nil {
		return err
	}
	auth, err := e.preflightSparkCluster(c)
	if err != nil {
		return err
	}
	if err := e.checkSparkExecutorFitsQuota(c); err != nil {
		return err
	}
	return e.createSparkClusterResources(ctx, c, auth)
}

// preflightSparkCluster runs every check that needs no k8s call and resolves
// the cluster's gRPC-path auth. Auth is resolved before any k8s call so a
// fail-closed policy (RequireSparkClusterAuth with no identity) never leaves a
// half-created, unauthenticated Spark Connect endpoint behind, the same
// discipline as the Validate and tenant-isolation guards. SparkClusterConfigStale
// shares it, so agent config that could not start a cluster never reads as
// stale, and a spec it refuses comes back as domain.ErrInvalidSpec for the
// reconciler to stop. Spark switched off refuses first, as
// domain.ErrSparkUnavailable, which the reconciler stops a running cluster
// on too.
func (e *Executor) preflightSparkCluster(c domain.SparkClusterSpec) (sparkClusterAuth, error) {
	if !e.cfg.SparkEnabled {
		return sparkClusterAuth{}, domain.ErrSparkUnavailable
	}
	if err := validSparkClusterSpec(c); err != nil {
		return sparkClusterAuth{}, err
	}
	if e.cfg.TenantID != "" && c.TenantID != "" && c.TenantID != e.cfg.TenantID {
		return sparkClusterAuth{}, fmt.Errorf("tenant isolation: spec tenant_id %q does not match agent tenant_id %q", c.TenantID, e.cfg.TenantID)
	}
	auth, err := e.resolveSparkClusterAuth()
	if err != nil {
		return sparkClusterAuth{}, err
	}
	if err := e.checkSparkConfig(); err != nil {
		return sparkClusterAuth{}, err
	}
	return auth, nil
}

// SparkClusterConfigStale reports whether a Spark cluster's driver was created
// from a rendering other than the one this agent produces now. Spark reads
// spark-defaults.conf only at startup, and the auth-proxy sidecar's Envoy
// bootstrap, static JWKS keys included, is fixed when its pod starts, so such
// a cluster keeps running the old config until it is recreated. One GET and no
// writes, so it is safe on every reconcile. A cluster with no driver
// Deployment is not stale: nothing is running. A Deployment without the
// annotation was created before the hash existed, and its config is unknown,
// so it is stale.
func (e *Executor) SparkClusterConfigStale(ctx context.Context, c domain.SparkClusterSpec) (bool, error) {
	auth, err := e.preflightSparkCluster(c)
	if err != nil {
		return false, err
	}
	want, err := e.sparkClusterConfigHash(c, auth)
	if err != nil {
		return false, fmt.Errorf("config hash: %w", err)
	}
	name := scShortName(c.ID)
	path := fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/%s", e.cfg.Namespace, name)
	got, found, err := e.readConfigHash(ctx, path, "spark cluster deployment "+name)
	if err != nil || !found {
		return false, err
	}
	return got != want, nil
}

// checkSparkConfig refuses agent config a Spark cluster cannot safely start
// with: executors sharing the driver's ServiceAccount, no executor
// PriorityClass, no Spark object-store key Secret, or no catalog credentials
// Secret.
func (e *Executor) checkSparkConfig() error {
	if err := e.checkSparkExecutorServiceAccount(); err != nil {
		return err
	}
	if err := e.checkSparkExecutorPriorityClass(); err != nil {
		return err
	}
	if err := e.checkSparkS3CredentialsSecret(); err != nil {
		return err
	}
	return e.checkCatalogCredentialsSecret()
}

// checkSparkExecutorServiceAccount refuses a configuration that would run
// executors under the driver's ServiceAccount. Spark falls back to the
// driver's account when no executor account is set, and that account can
// create pods, so user code on executors would hold the same rights.
func (e *Executor) checkSparkExecutorServiceAccount() error {
	sa := e.cfg.SparkExecutorServiceAccount
	if sa == "" {
		return errors.New("spark executor service account not configured (SPARK_EXECUTOR_SERVICE_ACCOUNT): executors would inherit the driver's service account")
	}
	if sa == e.cfg.SparkServiceAccount {
		return fmt.Errorf("spark executor service account %q must differ from the driver's (SPARK_SERVICE_ACCOUNT)", sa)
	}
	return nil
}

// checkSparkExecutorPriorityClass refuses a configuration with no executor
// PriorityClass. Admission refuses every driver-created pod that does not
// carry the class the executor quota is scoped to, so a cluster started
// without it would run a driver that never gets an executor.
func (e *Executor) checkSparkExecutorPriorityClass() error {
	if e.cfg.SparkExecutorPriorityClass == "" {
		return errors.New("spark executor priority class not configured (SPARK_EXECUTOR_PRIORITY_CLASS): admission refuses every executor pod without it, so the cluster would never get executors")
	}
	return nil
}

func (e *Executor) EnsureSparkClusterStopped(ctx context.Context, clusterID string) error {
	return e.deleteSparkClusterResources(ctx, strings.TrimSpace(clusterID))
}

// SparkClusterIDs is the cluster ID of every Spark cluster that has a
// Deployment, ready or not, so a cluster removed from the spec is stopped
// whatever state it is in, including one whose driver never became ready.
func (e *Executor) SparkClusterIDs(ctx context.Context) []string {
	return e.deploymentIDs(ctx, "spark clusters", scAppLabel, scManagedBy, "cluster-id")
}

// scResources is every object a Spark cluster is created from, rendered and
// not yet sent.
type scResources struct {
	cm, svc, dep map[string]any
}

func (e *Executor) renderSparkCluster(c domain.SparkClusterSpec, auth sparkClusterAuth) scResources {
	pre := scShortName(c.ID)
	cmName := pre + "-conf"
	return scResources{
		cm:  e.buildScConfigMap(c, cmName, auth),
		svc: e.buildScService(c.ID, pre),
		dep: e.buildScDeployment(c, pre, cmName, auth),
	}
}

// sparkClusterConfigHash is the configHash of every resource the cluster is
// created from, in a fixed order: ConfigMap, Service, Deployment.
// createSparkClusterResources stamps it and SparkClusterConfigStale compares
// against it, and both go through here so they cannot disagree.
//
// It renders its own copy, so the annotation it is stamped as is never part of
// its input. No secret value is in that input either: the object-store keys
// and the catalog credential reach the driver by Secret reference and are
// expanded by its shell at startup, so the rendering names Secrets and keys,
// never their contents. The static JWKS the Envoy bootstrap embeds holds
// public keys only. A rotated credential therefore does not by itself restart
// a cluster, while rotated signing keys do.
func (e *Executor) sparkClusterConfigHash(c domain.SparkClusterSpec, auth sparkClusterAuth) (string, error) {
	r := e.renderSparkCluster(c, auth)
	return configHash(r.cm, r.svc, r.dep)
}

func (e *Executor) createSparkClusterResources(ctx context.Context, c domain.SparkClusterSpec, auth sparkClusterAuth) error {
	hash, err := e.sparkClusterConfigHash(c, auth)
	if err != nil {
		return fmt.Errorf("config hash: %w", err)
	}
	r := e.renderSparkCluster(c, auth)
	r.dep = withConfigHash(r.dep, hash)

	pre := scShortName(c.ID)
	ns := e.cfg.Namespace
	if err := e.applyResource(ctx, "/api/v1/namespaces/"+ns+"/configmaps", pre+"-conf", r.cm); err != nil {
		return fmt.Errorf("configmap: %w", err)
	}
	if err := e.applyResource(ctx, "/api/v1/namespaces/"+ns+"/services", pre, r.svc); err != nil {
		return fmt.Errorf("service: %w", err)
	}
	if err := e.applyResource(ctx, "/apis/apps/v1/namespaces/"+ns+"/deployments", pre, r.dep); err != nil {
		return fmt.Errorf("deployment: %w", err)
	}
	return nil
}

func (e *Executor) deleteSparkClusterResources(ctx context.Context, clusterID string) error {
	pre := scShortName(clusterID)
	ns := e.cfg.Namespace
	var errs []string
	for _, path := range []string{
		"/apis/apps/v1/namespaces/" + ns + "/deployments/" + pre,
		"/api/v1/namespaces/" + ns + "/services/" + pre,
		"/api/v1/namespaces/" + ns + "/configmaps/" + pre + "-conf",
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

func scShortName(clusterID string) string {
	if len(clusterID) >= 8 {
		return "spark-" + clusterID[:8]
	}
	return "spark-" + clusterID
}

func scLabels(clusterID string) map[string]string {
	return map[string]string{"app": scAppLabel, "cluster-id": clusterID, "managed-by": scManagedBy}
}

func (e *Executor) buildScConfigMap(c domain.SparkClusterSpec, cmName string, auth sparkClusterAuth) map[string]any {
	cat := e.cfg.CatalogName
	region := orDef(e.cfg.S3Region, "us-east-1")
	k8sMaster := "k8s://https://kubernetes.default.svc"

	instances := sparkExecutorInstances(c)
	memory := sparkExecutorMemory(c)
	cores := sparkExecutorCores(c)

	sparkDefaults := fmt.Sprintf(
		"spark.master=%s\n"+
			"spark.submit.deployMode=client\n"+
			"spark.kubernetes.container.image=%s\n"+
			"spark.kubernetes.container.image.pullPolicy=%s\n"+
			"spark.kubernetes.authenticate.driver.serviceAccountName=%s\n"+
			"spark.kubernetes.namespace=%s\n"+
			"spark.executor.instances=%d\n"+
			"spark.executor.memory=%s\n"+
			"spark.executor.cores=%d\n"+
			// Executor CPU requests equal limits, as Spark already makes
			// them for memory (memory plus overhead). The executor
			// ResourceQuota counts limits, so every executor needs one, and
			// the usage reporter bills requests, so a limit above the
			// request would let an executor burn CPU nobody is billed for.
			// Admission refuses an executor whose requests and limits differ.
			"spark.kubernetes.executor.request.cores=%d\n"+
			"spark.kubernetes.executor.limit.cores=%d\n"+
			"spark.sql.extensions=org.apache.iceberg.spark.extensions.IcebergSparkSessionExtensions\n"+
			"spark.sql.catalog.%s=org.apache.iceberg.spark.SparkCatalog\n"+
			"spark.sql.catalog.%s.type=rest\n"+
			"spark.sql.catalog.%s.uri=%s\n"+
			"spark.sql.catalog.%s.warehouse=%s\n"+
			// No credential: sparkCredentialConf appends it to the
			// driver's own copy of this file from its Secret-sourced env,
			// so it is never written here.
			"spark.sql.catalog.%s.scope=%s\n"+
			"spark.sql.catalog.%s.io-impl=org.apache.iceberg.aws.s3.S3FileIO\n"+
			"spark.sql.catalog.%s.s3.endpoint=%s\n"+
			"spark.sql.catalog.%s.s3.path-style-access=true\n"+
			"spark.sql.catalog.%s.s3.region=%s\n"+
			"spark.hadoop.fs.s3a.endpoint=%s\n"+
			"spark.hadoop.fs.s3a.endpoint.region=%s\n"+
			"spark.hadoop.fs.s3a.aws.credentials.provider=org.apache.hadoop.fs.s3a.SimpleAWSCredentialsProvider\n"+
			"spark.hadoop.fs.s3a.path.style.access=true\n"+
			"spark.hadoop.fs.s3a.impl=org.apache.hadoop.fs.s3a.S3AFileSystem\n"+
			// No spark.jars or extraClassPath: everything in /opt/spark/jars is
			// already on the driver's and executors' classpath, so the image
			// build is the only place a jar version is named.
			"spark.jars.ivy=/tmp/.ivy\n"+
			"spark.driver.extraJavaOptions=-Divy.cache.dir=/tmp/.ivy -Divy.home=/tmp/.ivy -Daws.region=%s\n",
		k8sMaster,
		e.cfg.SparkImage, e.cfg.sparkImagePullPolicy(), e.cfg.SparkServiceAccount, e.cfg.Namespace,
		instances, memory, cores, cores, cores,
		cat, cat, cat, e.cfg.IcebergRestURL, cat, cat,
		cat, e.cfg.IcebergScope,
		cat, cat, e.cfg.S3Endpoint, cat, cat, region,
		e.cfg.S3Endpoint, region,
		region,
	)

	data := map[string]string{
		"spark-defaults.conf":       sparkDefaults + sparkRedactionConf + e.sparkExecutorIsolationConf() + e.sparkPullSecretsConf(),
		sparkExecutorPodTemplateKey: e.sparkExecutorPodTemplate(),
	}
	if auth.enabled {
		// Rebind the Spark Connect gRPC server to a loopback-facing internal port so
		// the only externally-reachable path is the Envoy sidecar, which validates
		// the tenant JWT first. The Envoy bootstrap is materialised as a ConfigMap
		// key and mounted into the sidecar (auth.spark.ConfigPath).
		data["spark-defaults.conf"] += fmt.Sprintf("spark.connect.grpc.binding.port=%d\n", auth.spark.UpstreamPort)
		data[sparkEnvoyConfigKey] = auth.spark.EnvoyConfig
	}

	return map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":      cmName,
			"namespace": e.cfg.Namespace,
			"labels":    scLabels(c.ID),
		},
		"data": data,
	}
}

// sparkExecutorIsolationConf is the spark-defaults block that confines what
// the driver asks the API server for, so its Role can be limited to pods:
//   - executors run as their own ServiceAccount, built on the pod template;
//   - Spark creates no executor ConfigMap, and so mounts none;
//   - on shutdown Spark skips the label-selected Service and PVC deletes it
//     would otherwise issue. In client mode it never creates either, so the
//     deletes have nothing to remove and would only fail on RBAC.
func (e *Executor) sparkExecutorIsolationConf() string {
	return "spark.kubernetes.authenticate.executor.serviceAccountName=" + e.cfg.SparkExecutorServiceAccount + "\n" +
		"spark.kubernetes.executor.podTemplateFile=" + sparkConfDir + "/" + sparkExecutorPodTemplateKey + "\n" +
		"spark.kubernetes.executor.disableConfigMap=true\n" +
		"spark.kubernetes.driver.service.deleteOnTermination=false\n" +
		"spark.kubernetes.driver.ownPersistentVolumeClaim=false\n"
}

// sparkPullSecretsConf has the driver name ImagePullSecrets on every executor
// pod it creates, since the agent never renders those pods itself. Without
// pull secrets it is empty, so spark-defaults, and with it the config hash of
// a running cluster, stay as they were.
func (e *Executor) sparkPullSecretsConf() string {
	if len(e.cfg.ImagePullSecrets) == 0 {
		return ""
	}
	return "spark.kubernetes.container.image.pullSecrets=" + strings.Join(e.cfg.ImagePullSecrets, ",") + "\n"
}

// sparkRedactionConf widens the pattern Spark masks conf values by in its UI,
// event logs and verbose output. Spark's default misses the catalog's
// credential and s3.access-key-id properties, which would then show in the
// clear to anyone who can open the Spark UI.
const sparkRedactionConf = "spark.redaction.regex=(?i)secret|password|token|access[.-]?key|credential\n"

// sparkCredentialKeys pairs each credential property Spark needs with the env
// var the driver holds its value in: the Spark catalog credential, and the
// object-store keys for Iceberg's S3FileIO and Hadoop's S3A alike.
func (e *Executor) sparkCredentialKeys() [][2]string {
	cat := e.cfg.CatalogName
	return [][2]string{
		{"spark.sql.catalog." + cat + ".credential", sparkCatalogCredentialEnv},
		{"spark.sql.catalog." + cat + ".s3.access-key-id", awsAccessKeyIDEnv},
		{"spark.sql.catalog." + cat + ".s3.secret-access-key", awsSecretAccessKeyEnv},
		{"spark.hadoop.fs.s3a.access.key", awsAccessKeyIDEnv},
		{"spark.hadoop.fs.s3a.secret.key", awsSecretAccessKeyEnv},
	}
}

// sparkCredentialConf is the shell that appends the credential properties to
// the driver's writable copy of spark-defaults.conf, each value expanded at
// startup from its secretKeyRef env (sparkDriverSecretEnv). They must not be
// --conf arguments: Spark's launcher prints the command line it runs into the
// driver's log and masks only -Dkey=value arguments there, so a --conf value
// would be logged in the clear. printf takes the value as one argument,
// whatever shell-special characters it holds, and every backslash in it is
// doubled because Spark reads the file as Java properties, where a backslash
// escapes the next character. Spark sends its conf to executors over its own
// RPC, so executors need neither the Secrets nor the values in their pod
// spec, which the admission policy forbids, and no value is ever written to
// the ConfigMap.
func (e *Executor) sparkCredentialConf() string {
	conf := ""
	for _, kv := range e.sparkCredentialKeys() {
		conf += `printf '%s=%s\n' ` + shellQuote(kv[0]) + ` "${` + kv[1] + `//\\/\\\\}" >> ` + sparkWritableDefaults + " && "
	}
	return conf
}

// shellQuote quotes s as one single-quoted shell word.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// sparkDriverSecretEnv is the driver's Secret-sourced env that
// sparkCredentialConf expands: Spark's own object-store keys and the Spark
// catalog credential, each by secretKeyRef to its Secret. The driver is the
// only Spark pod that gets it.
func (e *Executor) sparkDriverSecretEnv() []map[string]any {
	return append(e.sparkS3CredentialEnv(), e.sparkCatalogCredentialEnvVar())
}

func (e *Executor) buildScService(clusterID, pre string) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata": map[string]any{
			"name":      pre,
			"namespace": e.cfg.Namespace,
			"labels":    scLabels(clusterID),
		},
		"spec": map[string]any{
			"type":     "ClusterIP",
			"ports":    []map[string]any{{"name": "grpc", "port": sparkConnectPort, "targetPort": "grpc", "protocol": "TCP"}},
			"selector": map[string]string{"app": scAppLabel, "cluster-id": clusterID},
		},
	}
}

// The driver's writable copy of the ConfigMap mount, which its start command
// completes and points SPARK_CONF_DIR at.
const (
	sparkWritableConfDir  = "/tmp/spark-conf"
	sparkWritableDefaults = sparkWritableConfDir + "/spark-defaults.conf"
)

// sparkDriverStartCmd is the driver container's shell command: copy the
// ConfigMap to a writable directory, append what is only known in the pod,
// and start the Spark Connect server on it. The copy is made under umask 077
// so that the file the credentials are appended to is readable by its owner
// only; the subshell keeps that umask from reaching Spark itself.
//
// spark.kubernetes.driver.pod.name makes Spark put an owner reference to this
// pod on every executor it creates, so Kubernetes deletes the executors with
// the driver pod, even while the agent is down. POD_NAME comes from the
// downward API, not $(hostname): a pod's hostname can be overridden and isn't
// guaranteed to be its name.
func (e *Executor) sparkDriverStartCmd(packages []string) string {
	cmd := "(umask 077 && cp -r " + sparkConfDir + " " + sparkWritableConfDir + ") && " +
		"echo \"spark.driver.host=$(hostname -i | awk '{print $1}')\" >> " + sparkWritableDefaults + " && " +
		"echo \"spark.kubernetes.driver.pod.name=${POD_NAME}\" >> " + sparkWritableDefaults + " && " +
		"echo 'spark.driver.bindAddress=0.0.0.0' >> " + sparkWritableDefaults + " && " +
		e.sparkCredentialConf() +
		"export SPARK_CONF_DIR=" + sparkWritableConfDir + " && " +
		"/opt/spark/sbin/start-connect-server.sh --wait"
	if len(packages) > 0 {
		// Unquoted is safe: preflight admits only Maven coordinates
		// (checkSparkPackages), which hold no character the shell interprets.
		cmd += " --packages " + strings.Join(packages, ",")
	}
	return cmd
}

func (e *Executor) buildScDeployment(c domain.SparkClusterSpec, pre, cmName string, auth sparkClusterAuth) map[string]any {
	labels := scLabels(c.ID)
	selector := map[string]string{"app": scAppLabel, "cluster-id": c.ID}

	driverVCPUs := c.DriverVCPUs
	if driverVCPUs <= 0 {
		driverVCPUs = 1
	}
	driverMemGB := c.DriverMemoryGB
	if driverMemGB <= 0 {
		driverMemGB = 2
	}

	startCmd := e.sparkDriverStartCmd(c.Packages)

	// When auth is enabled the Spark Connect server binds to the loopback-facing
	// internal port and the Envoy sidecar owns the exposed "grpc" port (which the
	// Service targets by name), so every session must present a valid tenant JWT
	// before reaching Spark. When disabled, Spark keeps the "grpc" port directly
	// (unchanged, backward-compatible dev rendering).
	sparkPort := sparkConnectPort
	sparkPortName := "grpc"
	if auth.enabled {
		sparkPort = auth.spark.UpstreamPort
		sparkPortName = "grpc-internal"
	}

	sparkContainer := map[string]any{
		"name":            pre,
		"image":           e.cfg.SparkImage,
		"imagePullPolicy": e.cfg.sparkImagePullPolicy(),
		"command":         []string{"/bin/bash", "-c"},
		"args":            []string{startCmd},
		"env": append([]map[string]any{
			{"name": "SPARK_HOME", "value": "/opt/spark"},
			{"name": "PYSPARK_PYTHON", "value": "/usr/bin/python3"},
			{"name": "PYSPARK_DRIVER_PYTHON", "value": "/usr/bin/python3"},
			{
				"name": "MY_POD_IP",
				"valueFrom": map[string]any{
					"fieldRef": map[string]any{"fieldPath": "status.podIP"},
				},
			},
			{
				"name": "POD_NAME",
				"valueFrom": map[string]any{
					"fieldRef": map[string]any{"fieldPath": "metadata.name"},
				},
			},
		}, e.sparkDriverSecretEnv()...),
		"ports": []map[string]any{
			{"name": sparkPortName, "containerPort": sparkPort, "protocol": "TCP"},
		},
		// The probes always target sparkConnectPort (the sidecar-exposed port),
		// never the auth-conditional sparkPort. When auth is enabled sparkPort is
		// the internal upstream port (sparkConnectInternalPort, 15003), which
		// the compute umbrella's spark-connect-internal-port NetworkPolicy
		// deliberately blocks from all pod-to-pod ingress to
		// close the loopback bypass around the Envoy jwt_authn sidecar
		// — including kubelet-sourced probe traffic, which crosses the same pod
		// network boundary under policy-enforcing CNIs. Probing sparkConnectPort
		// instead sidesteps that collision entirely and is arguably the better
		// readiness signal anyway: containers share a pod network namespace, so
		// this succeeds only once the auth-proxy sidecar is actually listening,
		// meaning the pod isn't marked ready until the auth-enforced path is up
		// (see buildScAuthProxyContainer's own probes on auth.spark.ListenPort,
		// which equals sparkConnectPort). When auth is disabled sparkPort already
		// equals sparkConnectPort, so this is a no-op change for that case.
		"readinessProbe": map[string]any{
			"tcpSocket":           map[string]any{"port": sparkConnectPort},
			"initialDelaySeconds": 20,
			"periodSeconds":       10,
		},
		"livenessProbe": map[string]any{
			"tcpSocket":           map[string]any{"port": sparkConnectPort},
			"initialDelaySeconds": 30,
			"periodSeconds":       20,
		},
		"resources": map[string]any{
			"requests": map[string]any{
				"memory": fmt.Sprintf("%dGi", driverMemGB),
				"cpu":    fmt.Sprintf("%dm", driverVCPUs*250),
			},
			"limits": map[string]any{
				"memory": fmt.Sprintf("%dGi", driverMemGB),
				"cpu":    fmt.Sprintf("%d", driverVCPUs),
			},
		},
		"volumeMounts": []map[string]any{
			{"name": "spark-conf", "mountPath": sparkConfDir},
		},
	}

	containers := []map[string]any{sparkContainer}
	volumes := []map[string]any{{
		"name":      "spark-conf",
		"configMap": map[string]any{"name": cmName},
	}}
	var initContainers []map[string]any
	if auth.enabled {
		containers = append(containers, e.buildScAuthProxyContainer(auth))
		volumes = append(volumes, map[string]any{
			"name": "envoy-conf",
			"configMap": map[string]any{
				"name":  cmName,
				"items": []map[string]any{{"key": sparkEnvoyConfigKey, "path": sparkEnvoyConfigKey}},
			},
		})
		if trust, ok := e.sparkJWKSCATrust(auth); ok {
			volumes = append(volumes, trust.volumes...)
			initContainers = append(initContainers, trust.initContainer)
		}
	}

	return map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      pre,
			"namespace": e.cfg.Namespace,
			"labels":    labels,
		},
		"spec": map[string]any{
			"replicas": 1,
			"selector": map[string]any{"matchLabels": selector},
			"template": map[string]any{
				"metadata": map[string]any{"labels": labels},
				"spec": domain.WithImagePullSecrets(withInitContainers(map[string]any{
					"serviceAccountName": e.cfg.SparkServiceAccount,
					"containers":         containers,
					"volumes":            volumes,
				}, initContainers), e.cfg.ImagePullSecrets),
			},
		},
	}
}

// buildScAuthProxyContainer renders the Envoy sidecar that terminates the exposed
// Spark Connect gRPC port and validates the tenant JWT (jwt_authn) before
// forwarding to the loopback Spark Connect server. It owns the "grpc" port name
// the Service targets, so with auth enabled no traffic reaches Spark without a
// valid token.
func (e *Executor) buildScAuthProxyContainer(auth sparkClusterAuth) map[string]any {
	mounts := []map[string]any{
		{"name": "envoy-conf", "mountPath": auth.spark.ConfigPath, "subPath": sparkEnvoyConfigKey},
	}
	if trust, ok := e.sparkJWKSCATrust(auth); ok {
		mounts = append(mounts, trust.mount)
	}
	return map[string]any{
		"name":            "auth-proxy",
		"image":           e.sparkAuthProxyImage(),
		"imagePullPolicy": "IfNotPresent",
		// Explicit command bypasses the image's entrypoint wrapper so the config
		// path is unambiguous across Envoy image variants.
		"command": []string{"envoy"},
		// Hot restart binds abstract unix sockets, which belong to the pod's
		// network namespace and have no permission check, so code on the
		// driver could send Envoy a Terminate, or ask for its listen socket,
		// and take over the port every caller's token arrives on. A pod
		// restarts by replacing the container, never by hot restart.
		"args": []string{"-c", auth.spark.ConfigPath, "--disable-hot-restart"},
		"ports": []map[string]any{
			{"name": "grpc", "containerPort": auth.spark.ListenPort, "protocol": "TCP"},
		},
		"readinessProbe": map[string]any{
			"tcpSocket":           map[string]any{"port": auth.spark.ListenPort},
			"initialDelaySeconds": 15,
			"periodSeconds":       10,
		},
		"livenessProbe": map[string]any{
			"tcpSocket":           map[string]any{"port": auth.spark.ListenPort},
			"initialDelaySeconds": 30,
			"periodSeconds":       20,
		},
		"resources": map[string]any{
			"requests": map[string]any{"memory": "64Mi", "cpu": "50m"},
			"limits":   map[string]any{"memory": "128Mi"},
		},
		"volumeMounts": mounts,
	}
}

// sparkJWKSCATrust returns what gives the auth-proxy the trust file its live
// JWKS fetch uses, the Envoy image's system roots plus the control-plane CA
// bundle, and false when the domain wired none (static JWKS, or no CA Secret
// configured, in which case the fetch trusts the Envoy image's system bundle
// directly). The init container runs the auth-proxy's image, so the roots are
// the ones Envoy would trust anyway. Only the auth-proxy mounts the file: the
// Spark container never fetches keys.
func (e *Executor) sparkJWKSCATrust(auth sparkClusterAuth) (jwksCATrust, bool) {
	if auth.spark.JWKSCAPath == "" || auth.jwksCA.name == "" {
		return jwksCATrust{}, false
	}
	return auth.jwksCA.mergedTrust(e.sparkAuthProxyImage(), sparkJWKSCADir), true
}
