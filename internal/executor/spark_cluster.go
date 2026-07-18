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
	scAppLabel  = "spark-cluster"
	scManagedBy = "platform-agent"
)

func (e *Executor) SparkClusterPhase(ctx context.Context, clusterID string) (clusterspec.Phase, error) {
	name := scShortName(clusterID)
	path := fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/%s", e.cfg.Namespace, name)
	body, status, err := e.k8s.Get(ctx, path)
	if err != nil {
		return clusterspec.PhaseError, err
	}
	if status == http.StatusNotFound {
		return clusterspec.PhaseStopped, nil
	}
	if status != http.StatusOK {
		return clusterspec.PhaseError, fmt.Errorf("GET spark cluster deployment %s: HTTP %d", name, status)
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

func (e *Executor) EnsureSparkClusterRunning(ctx context.Context, c domain.SparkClusterSpec) error {
	if err := c.Validate(); err != nil {
		return fmt.Errorf("invalid spark cluster spec: %w", err)
	}
	if e.cfg.TenantID != "" && c.TenantID != "" && c.TenantID != e.cfg.TenantID {
		return fmt.Errorf("tenant isolation: spec tenant_id %q does not match agent tenant_id %q", c.TenantID, e.cfg.TenantID)
	}
	// Resolve gRPC-path auth before any k8s call so a fail-closed policy
	// (RequireSparkClusterAuth with no identity) never leaves a half-created,
	// unauthenticated Spark Connect endpoint behind — same discipline as the
	// Validate and tenant-isolation guards above (T2/T9).
	auth, err := e.resolveSparkClusterAuth()
	if err != nil {
		return err
	}
	return e.createSparkClusterResources(ctx, c, auth)
}

func (e *Executor) EnsureSparkClusterStopped(ctx context.Context, clusterID string) error {
	return e.deleteSparkClusterResources(ctx, strings.TrimSpace(clusterID))
}

func (e *Executor) RunningSparkClusterIDs(ctx context.Context) []string {
	path := fmt.Sprintf(
		"/apis/apps/v1/namespaces/%s/deployments?labelSelector=app=%s,managed-by=%s",
		e.cfg.Namespace, scAppLabel, scManagedBy,
	)
	body, status, err := e.k8s.Get(ctx, path)
	if err != nil || status != http.StatusOK {
		return nil
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Status struct {
				ReadyReplicas int `json:"readyReplicas"`
			} `json:"status"`
		} `json:"items"`
	}
	if json.Unmarshal(body, &list) != nil {
		return nil
	}
	var ids []string
	for _, item := range list.Items {
		cID := item.Metadata.Labels["cluster-id"]
		if cID == "" || item.Status.ReadyReplicas == 0 {
			continue
		}
		ids = append(ids, cID)
	}
	return ids
}

func (e *Executor) createSparkClusterResources(ctx context.Context, c domain.SparkClusterSpec, auth sparkClusterAuth) error {
	pre := scShortName(c.ID)
	ns := e.cfg.Namespace
	cmName := pre + "-conf"

	if err := e.applyResource(ctx, "/api/v1/namespaces/"+ns+"/configmaps", cmName, e.buildScConfigMap(c, cmName, auth)); err != nil {
		return fmt.Errorf("configmap: %w", err)
	}
	if err := e.applyResource(ctx, "/api/v1/namespaces/"+ns+"/services", pre, e.buildScService(c.ID, pre)); err != nil {
		return fmt.Errorf("service: %w", err)
	}
	if err := e.applyResource(ctx, "/apis/networking.k8s.io/v1/namespaces/"+ns+"/networkpolicies", pre, e.buildScNetworkPolicy(c.ID, pre)); err != nil {
		return fmt.Errorf("networkpolicy: %w", err)
	}
	if err := e.applyResource(ctx, "/apis/apps/v1/namespaces/"+ns+"/deployments", pre, e.buildScDeployment(c, pre, cmName, auth)); err != nil {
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
		"/apis/networking.k8s.io/v1/namespaces/" + ns + "/networkpolicies/" + pre,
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

	instances := c.ExecutorInstances
	if instances <= 0 {
		instances = 1
	}
	memory := orDef(c.ExecutorMemory, "1g")
	cores := c.ExecutorCores
	if cores <= 0 {
		cores = 1
	}

	sparkDefaults := fmt.Sprintf(
		"spark.master=%s\n"+
			"spark.submit.deployMode=client\n"+
			"spark.kubernetes.container.image=%s\n"+
			"spark.kubernetes.authenticate.driver.serviceAccountName=%s\n"+
			"spark.kubernetes.namespace=%s\n"+
			"spark.executor.instances=%d\n"+
			"spark.executor.memory=%s\n"+
			"spark.executor.cores=%d\n"+
			"spark.sql.extensions=org.apache.iceberg.spark.extensions.IcebergSparkSessionExtensions\n"+
			"spark.sql.catalog.%s=org.apache.iceberg.spark.SparkCatalog\n"+
			"spark.sql.catalog.%s.type=rest\n"+
			"spark.sql.catalog.%s.uri=%s\n"+
			"spark.sql.catalog.%s.warehouse=%s\n"+
			"spark.sql.catalog.%s.credential=%s\n"+
			"spark.sql.catalog.%s.scope=%s\n"+
			"spark.sql.catalog.%s.io-impl=org.apache.iceberg.aws.s3.S3FileIO\n"+
			"spark.sql.catalog.%s.s3.endpoint=%s\n"+
			"spark.sql.catalog.%s.s3.path-style-access=true\n"+
			"spark.sql.catalog.%s.s3.region=%s\n"+
			"spark.sql.catalog.%s.s3.access-key-id=%s\n"+
			"spark.sql.catalog.%s.s3.secret-access-key=%s\n"+
			"spark.hadoop.fs.s3a.endpoint=%s\n"+
			"spark.hadoop.fs.s3a.endpoint.region=%s\n"+
			"spark.hadoop.fs.s3a.access.key=%s\n"+
			"spark.hadoop.fs.s3a.secret.key=%s\n"+
			"spark.hadoop.fs.s3a.aws.credentials.provider=org.apache.hadoop.fs.s3a.SimpleAWSCredentialsProvider\n"+
			"spark.hadoop.fs.s3a.path.style.access=true\n"+
			"spark.hadoop.fs.s3a.impl=org.apache.hadoop.fs.s3a.S3AFileSystem\n"+
			"spark.jars=/opt/spark/jars/hadoop-aws-3.4.1.jar,/opt/spark/jars/aws-java-sdk-bundle-1.12.565.jar,/opt/spark/jars/iceberg-spark-runtime-4.0_2.13-1.10.2.jar,/opt/spark/jars/aws-sdk-bundle-v2-2.29.52.jar\n"+
			"spark.driver.extraClassPath=/opt/spark/jars/hadoop-aws-3.4.1.jar:/opt/spark/jars/aws-java-sdk-bundle-1.12.565.jar:/opt/spark/jars/aws-sdk-bundle-v2-2.29.52.jar\n"+
			"spark.jars.ivy=/tmp/.ivy\n"+
			"spark.driver.extraJavaOptions=-Divy.cache.dir=/tmp/.ivy -Divy.home=/tmp/.ivy -Daws.region=%s -Daws.accessKeyId=%s -Daws.secretAccessKey=%s\n",
		k8sMaster,
		e.cfg.SparkImage, e.cfg.SparkServiceAccount, e.cfg.Namespace,
		instances, memory, cores,
		cat, cat, cat, e.cfg.IcebergRestURL, cat, e.cfg.Warehouse,
		cat, e.cfg.SparkIcebergCredential, cat, e.cfg.IcebergScope,
		cat, cat, e.cfg.S3Endpoint, cat, cat, region, cat, e.cfg.S3AccessKey, cat, e.cfg.S3SecretKey,
		e.cfg.S3Endpoint, region, e.cfg.S3AccessKey, e.cfg.S3SecretKey,
		region, e.cfg.S3AccessKey, e.cfg.S3SecretKey,
	)

	data := map[string]string{"spark-defaults.conf": sparkDefaults}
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

// buildScNetworkPolicy closes the same-namespace loopback bypass left open by the
// Envoy auth sidecar (al-5om.3): without it, any pod in the namespace could reach
// the Spark Connect driver directly on podIP:sparkConnectInternalPort (15003) and
// skip the sidecar's jwt_authn check entirely, since NetworkPolicy is the only
// thing that governs traffic crossing the pod network boundary — the sidecar
// itself always reaches Spark over 127.0.0.1 inside the shared pod network
// namespace, which no NetworkPolicy can affect.
//
// The policy selects the Spark Connect driver pod and only closes the internal
// port. It deliberately does NOT collapse to a single allow-listed port (e.g.
// "grpc" only): the same pod also carries normal Spark driver<->executor RPC
// (block manager, driver RPC) on ports the JVM assigns dynamically at runtime and
// that can't be enumerated ahead of time here, so a naive allow-list would break
// cluster execution for any pod that also needs to talk to the driver on those
// ports. Instead this carves the single internal port out of an otherwise
// fully-open ingress allow-list, using the port-range "endPort" field (GA since
// Kubernetes 1.25) to express "every TCP port except sparkConnectInternalPort",
// plus all UDP/SCTP left open. Net effect: ingress behaviour is unchanged for
// every port except 15003, which becomes reachable only via the sidecar
// (Service-fronted, exposed port) or localhost within the pod — never directly
// from another pod in the namespace.
func (e *Executor) buildScNetworkPolicy(clusterID, pre string) map[string]any {
	return map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata": map[string]any{
			"name":      pre,
			"namespace": e.cfg.Namespace,
			"labels":    scLabels(clusterID),
		},
		"spec": map[string]any{
			"podSelector": map[string]any{
				"matchLabels": map[string]string{"app": scAppLabel, "cluster-id": clusterID},
			},
			"policyTypes": []string{"Ingress"},
			"ingress": []map[string]any{
				{
					// No "from" — every source stays allowed, matching pre-existing
					// (no-policy) behaviour for all ports except the one this policy
					// exists to close.
					"ports": []map[string]any{
						{"protocol": "TCP", "port": 1, "endPort": sparkConnectInternalPort - 1},
						{"protocol": "TCP", "port": sparkConnectInternalPort + 1, "endPort": 65535},
						{"protocol": "UDP"},
						{"protocol": "SCTP"},
					},
				},
			},
		},
	}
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

	startCmd := "cp -r /etc/spark/conf /tmp/spark-conf && " +
		"echo \"spark.driver.host=$(hostname -i | awk '{print $1}')\" >> /tmp/spark-conf/spark-defaults.conf && " +
		"echo 'spark.driver.bindAddress=0.0.0.0' >> /tmp/spark-conf/spark-defaults.conf && " +
		"export SPARK_CONF_DIR=/tmp/spark-conf && " +
		"/opt/spark/sbin/start-connect-server.sh --wait"
	if len(c.Packages) > 0 {
		startCmd += " --packages " + strings.Join(c.Packages, ",")
	}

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
		"imagePullPolicy": "Never",
		"command":         []string{"/bin/bash", "-c"},
		"args":            []string{startCmd},
		"env": []map[string]any{
			{"name": "SPARK_HOME", "value": "/opt/spark"},
			{"name": "PYSPARK_PYTHON", "value": "/usr/bin/python3"},
			{"name": "PYSPARK_DRIVER_PYTHON", "value": "/usr/bin/python3"},
			{
				"name": "MY_POD_IP",
				"valueFrom": map[string]any{
					"fieldRef": map[string]any{"fieldPath": "status.podIP"},
				},
			},
		},
		"ports": []map[string]any{
			{"name": sparkPortName, "containerPort": sparkPort, "protocol": "TCP"},
		},
		// The probes always target sparkConnectPort (the sidecar-exposed port),
		// never the auth-conditional sparkPort. When auth is enabled sparkPort is
		// the internal upstream port (sparkConnectInternalPort, 15003), which
		// buildScNetworkPolicy deliberately blocks from all pod-to-pod ingress to
		// close the loopback bypass around the Envoy jwt_authn sidecar (al-5om.13)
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
			{"name": "spark-conf", "mountPath": "/etc/spark/conf"},
		},
	}

	containers := []map[string]any{sparkContainer}
	volumes := []map[string]any{{
		"name":      "spark-conf",
		"configMap": map[string]any{"name": cmName},
	}}
	if auth.enabled {
		containers = append(containers, e.buildScAuthProxyContainer(auth))
		volumes = append(volumes, map[string]any{
			"name": "envoy-conf",
			"configMap": map[string]any{
				"name":  cmName,
				"items": []map[string]any{{"key": sparkEnvoyConfigKey, "path": sparkEnvoyConfigKey}},
			},
		})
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
				"spec": map[string]any{
					"serviceAccountName": e.cfg.SparkServiceAccount,
					"containers":         containers,
					"volumes":            volumes,
				},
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
	return map[string]any{
		"name":            "auth-proxy",
		"image":           e.sparkAuthProxyImage(),
		"imagePullPolicy": "IfNotPresent",
		// Explicit command bypasses the image's entrypoint wrapper so the config
		// path is unambiguous across Envoy image variants.
		"command": []string{"envoy"},
		"args":    []string{"-c", auth.spark.ConfigPath},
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
		"volumeMounts": []map[string]any{
			{"name": "envoy-conf", "mountPath": auth.spark.ConfigPath, "subPath": sparkEnvoyConfigKey},
		},
	}
}
