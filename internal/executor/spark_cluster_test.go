package executor

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

// TestSparkCluster_NoNetworkPolicyCalls pins that standing up and tearing down
// a Spark cluster never touches NetworkPolicies. The driver's internal-port
// lockdown is a static policy in the compute umbrella, and the agent's Role has
// no networkpolicies access, so any such call would fail with 403.
func TestSparkCluster_NoNetworkPolicyCalls(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(Config{Namespace: "ns", SparkImage: "spark:test", SparkServiceAccount: "spark-sa", SparkExecutorServiceAccount: "spark-executor", S3CredentialsSecret: testS3Creds, CatalogCredentialsSecret: testCatalogCreds}, fake)

	if err := e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1"}); err != nil {
		t.Fatalf("EnsureSparkClusterRunning: %v", err)
	}
	if err := e.EnsureSparkClusterStopped(context.Background(), "sc-1"); err != nil {
		t.Fatalf("EnsureSparkClusterStopped: %v", err)
	}
	for _, p := range append(append([]string{}, fake.posts...), fake.deletes...) {
		if strings.Contains(p, "/networkpolicies") {
			t.Errorf("unexpected NetworkPolicy call: %s", p)
		}
	}
}

func TestBuildScDeployment_NoPackages(t *testing.T) {
	e := newTestExecutor(Config{
		Namespace:           "allodium-dataplane-compute",
		SparkImage:          "spark:test",
		SparkServiceAccount: "spark-sa",
	})
	c := domain.SparkClusterSpec{ID: "abc12345"}
	dep := e.buildScDeployment(c, scShortName(c.ID), scShortName(c.ID)+"-conf", sparkClusterAuth{})

	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers := podSpec["containers"].([]map[string]any)
	args := containers[0]["args"].([]string)
	if len(args) != 1 {
		t.Fatalf("expected 1 arg, got %d", len(args))
	}
	if strings.Contains(args[0], "--packages") {
		t.Error("expected no --packages flag when packages is empty")
	}
	if !strings.Contains(args[0], "start-connect-server.sh --wait") {
		t.Errorf("expected start-connect-server.sh --wait in command, got: %s", args[0])
	}
}

func TestBuildScDeployment_WithPackages(t *testing.T) {
	e := newTestExecutor(Config{
		Namespace:           "allodium-dataplane-compute",
		SparkImage:          "spark:test",
		SparkServiceAccount: "spark-sa",
	})
	c := domain.SparkClusterSpec{
		ID:       "abc12345",
		Packages: []string{"org.apache.iceberg:iceberg-spark-runtime-3.5_2.12:1.5.0", "io.delta:delta-core_2.12:3.0.0"},
	}
	dep := e.buildScDeployment(c, scShortName(c.ID), scShortName(c.ID)+"-conf", sparkClusterAuth{})

	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers := podSpec["containers"].([]map[string]any)
	args := containers[0]["args"].([]string)
	if !strings.Contains(args[0], "--packages org.apache.iceberg:iceberg-spark-runtime-3.5_2.12:1.5.0,io.delta:delta-core_2.12:3.0.0") {
		t.Errorf("expected --packages with comma-joined coords, got: %s", args[0])
	}
}

func TestScShortName(t *testing.T) {
	cases := []struct{ id, want string }{
		{"abcdefgh", "spark-abcdefgh"},
		{"abcdefghijkl", "spark-abcdefgh"},
		{"abc", "spark-abc"},
	}
	for _, c := range cases {
		if got := scShortName(c.id); got != c.want {
			t.Errorf("scShortName(%q) = %q, want %q", c.id, got, c.want)
		}
	}
}

func TestBuildScDeployment_DefaultResources(t *testing.T) {
	e := newTestExecutor(Config{Namespace: "allodium-dataplane-compute", SparkImage: "spark:test", SparkServiceAccount: "spark-sa"})
	c := domain.SparkClusterSpec{ID: "abc12345"} // zero driver config → defaults
	dep := e.buildScDeployment(c, scShortName(c.ID), scShortName(c.ID)+"-conf", sparkClusterAuth{})

	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers := podSpec["containers"].([]map[string]any)
	resources := containers[0]["resources"].(map[string]any)
	limits := resources["limits"].(map[string]any)
	requests := resources["requests"].(map[string]any)

	if limits["memory"] != "2Gi" {
		t.Errorf("default driver memory limit: want 2Gi, got %v", limits["memory"])
	}
	if requests["cpu"] != "250m" {
		t.Errorf("default driver cpu request: want 250m (1 vCPU * 250), got %v", requests["cpu"])
	}
}

func isolationTestExecutor() *Executor {
	return newTestExecutor(Config{
		Namespace:                   "ns",
		SparkImage:                  "spark:test",
		SparkServiceAccount:         "spark-sa",
		SparkExecutorServiceAccount: "spark-executor",
		S3CredentialsSecret:         testS3Creds,
		CatalogCredentialsSecret:    testCatalogCreds,
		CatalogName:                 "lakehouse",
	})
}

func scConfigMapData(t *testing.T, e *Executor) map[string]string {
	t.Helper()
	c := domain.SparkClusterSpec{ID: "abc12345"}
	cm := e.buildScConfigMap(c, scShortName(c.ID)+"-conf", sparkClusterAuth{})
	return cm["data"].(map[string]string)
}

// TestBuildScConfigMap_RESTWarehouseIsCatalogName pins that Spark names the
// Polaris catalog as its REST warehouse, as Trino does. Polaris resolves the
// warehouse parameter to a catalog and refuses an S3 location.
func TestBuildScConfigMap_RESTWarehouseIsCatalogName(t *testing.T) {
	defaults := scConfigMapData(t, isolationTestExecutor())["spark-defaults.conf"]
	if !strings.Contains(defaults, "spark.sql.catalog.lakehouse.warehouse=lakehouse\n") {
		t.Errorf("spark-defaults.conf lacks spark.sql.catalog.lakehouse.warehouse=lakehouse:\n%s", defaults)
	}
}

// TestBuildScConfigMap_ExecutorIsolation pins the spark-defaults that keep the
// driver's API use to pods: a separate executor account, executors built on
// the shipped template, and no executor ConfigMap, Service or PVC handling.
func TestBuildScConfigMap_ExecutorIsolation(t *testing.T) {
	defaults := scConfigMapData(t, isolationTestExecutor())["spark-defaults.conf"]
	for _, line := range []string{
		"spark.kubernetes.authenticate.driver.serviceAccountName=spark-sa",
		"spark.kubernetes.authenticate.executor.serviceAccountName=spark-executor",
		"spark.kubernetes.executor.podTemplateFile=/etc/spark/conf/" + sparkExecutorPodTemplateKey,
		"spark.kubernetes.executor.disableConfigMap=true",
		"spark.kubernetes.driver.service.deleteOnTermination=false",
		"spark.kubernetes.driver.ownPersistentVolumeClaim=false",
	} {
		t.Run(line, func(t *testing.T) {
			if !strings.Contains("\n"+defaults, "\n"+line+"\n") {
				t.Errorf("spark-defaults.conf lacks line %q:\n%s", line, defaults)
			}
		})
	}
}

// TestBuildScDeployment_MountsExecutorPodTemplate ties podTemplateFile to the
// driver's mount: the whole ConfigMap, template key included, must appear at
// the directory the property names, or Spark fails every executor build.
func TestBuildScDeployment_MountsExecutorPodTemplate(t *testing.T) {
	e := isolationTestExecutor()
	c := domain.SparkClusterSpec{ID: "abc12345"}
	cmName := scShortName(c.ID) + "-conf"
	podSpec := scPodSpec(t, e.buildScDeployment(c, scShortName(c.ID), cmName, sparkClusterAuth{}))

	mounts := podSpec["containers"].([]map[string]any)[0]["volumeMounts"].([]map[string]any)
	if mounts[0]["name"] != "spark-conf" || mounts[0]["mountPath"] != "/etc/spark/conf" {
		t.Fatalf("spark container must mount spark-conf at /etc/spark/conf, got %v", mounts[0])
	}
	if _, sub := mounts[0]["subPath"]; sub {
		t.Errorf("spark-conf mount must not narrow to a subPath: %v", mounts[0])
	}
	vol := podSpec["volumes"].([]map[string]any)[0]
	want := map[string]any{"name": cmName}
	if !reflect.DeepEqual(vol["configMap"], want) {
		t.Errorf("spark-conf volume must project every key of %s, got %v", cmName, vol["configMap"])
	}
}

// TestBuildScDeployment_DriverPodName pins what gives executors an owner
// reference to the driver pod: the pod's own name from the downward API,
// written into the spark-defaults.conf Spark reads. The admission policy
// denies any executor without that owner reference.
func TestBuildScDeployment_DriverPodName(t *testing.T) {
	e := isolationTestExecutor()
	c := domain.SparkClusterSpec{ID: "abc12345"}
	podSpec := scPodSpec(t, e.buildScDeployment(c, scShortName(c.ID), scShortName(c.ID)+"-conf", sparkClusterAuth{}))
	spark := podSpec["containers"].([]map[string]any)[0]

	want := map[string]any{"fieldRef": map[string]any{"fieldPath": "metadata.name"}}
	var found bool
	for _, env := range spark["env"].([]map[string]any) {
		if env["name"] != "POD_NAME" {
			continue
		}
		found = true
		if !reflect.DeepEqual(env["valueFrom"], want) {
			t.Errorf("POD_NAME valueFrom = %v, want %v", env["valueFrom"], want)
		}
	}
	if !found {
		t.Fatal("spark container lacks the POD_NAME env")
	}

	args := spark["args"].([]string)
	conf := `echo "spark.kubernetes.driver.pod.name=${POD_NAME}" >> /tmp/spark-conf/spark-defaults.conf`
	if !strings.Contains(args[0], conf) {
		t.Errorf("start command must write the driver pod name into the copied spark-defaults.conf, got: %s", args[0])
	}
	if strings.Index(args[0], conf) > strings.Index(args[0], "start-connect-server.sh") {
		t.Errorf("driver pod name must be written before the server starts: %s", args[0])
	}
}

// TestBuildScConfigMap_ExecutorPodTemplate parses the shipped template as a
// Pod and allows only the fields the executor admission policy tolerates:
// automount off and an unprivileged container. Labels, volumes, env sources,
// a ServiceAccount or host settings in the template would break the policy
// or bypass spark.kubernetes.authenticate.executor.serviceAccountName.
func TestBuildScConfigMap_ExecutorPodTemplate(t *testing.T) {
	raw, ok := scConfigMapData(t, isolationTestExecutor())[sparkExecutorPodTemplateKey]
	if !ok {
		t.Fatalf("ConfigMap lacks %s", sparkExecutorPodTemplateKey)
	}

	var pod map[string]any
	if err := json.Unmarshal([]byte(raw), &pod); err != nil {
		t.Fatalf("template is not valid JSON: %v", err)
	}
	if pod["apiVersion"] != "v1" || pod["kind"] != "Pod" {
		t.Errorf("template must be a v1 Pod, got %v/%v", pod["apiVersion"], pod["kind"])
	}
	assertOnlyKeys(t, "template", pod, "apiVersion", "kind", "spec")

	spec := pod["spec"].(map[string]any)
	assertOnlyKeys(t, "spec", spec, "automountServiceAccountToken", "containers")
	if v, ok := spec["automountServiceAccountToken"].(bool); !ok || v {
		t.Errorf("spec.automountServiceAccountToken must be false, got %v", spec["automountServiceAccountToken"])
	}

	containers := spec["containers"].([]any)
	if len(containers) != 1 {
		t.Fatalf("template must carry exactly one container (Spark's), got %d", len(containers))
	}
	container := containers[0].(map[string]any)
	assertOnlyKeys(t, "container", container, "name", "securityContext")
	if container["name"] != "spark-kubernetes-executor" {
		t.Errorf("container name = %v, want Spark's default spark-kubernetes-executor", container["name"])
	}

	sc := container["securityContext"].(map[string]any)
	assertOnlyKeys(t, "securityContext", sc, "allowPrivilegeEscalation", "capabilities")
	if v, ok := sc["allowPrivilegeEscalation"].(bool); !ok || v {
		t.Errorf("allowPrivilegeEscalation must be false, got %v", sc["allowPrivilegeEscalation"])
	}
	want := map[string]any{"drop": []any{"ALL"}}
	if !reflect.DeepEqual(sc["capabilities"], want) {
		t.Errorf("capabilities = %v, want %v", sc["capabilities"], want)
	}
}

func assertOnlyKeys(t *testing.T, what string, m map[string]any, allowed ...string) {
	t.Helper()
	for k := range m {
		if !slices.Contains(allowed, k) {
			t.Errorf("%s carries %q; only %v are allowed", what, k, allowed)
		}
	}
}

// TestEnsureSparkClusterRunning_ExecutorServiceAccountRequired pins that a
// missing or shared executor account stops creation before any k8s call,
// rather than letting Spark fall back to the driver's account.
func TestEnsureSparkClusterRunning_ExecutorServiceAccountRequired(t *testing.T) {
	cases := []struct {
		name, driverSA, executorSA, wantErr string
	}{
		{"unset", "spark-sa", "", "SPARK_EXECUTOR_SERVICE_ACCOUNT"},
		{"same as driver", "spark-sa", "spark-sa", "must differ"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &recordingK8s{}
			e := newWithClient(Config{
				Namespace:                   "ns",
				SparkImage:                  "spark:test",
				SparkServiceAccount:         tc.driverSA,
				SparkExecutorServiceAccount: tc.executorSA,
			}, fake)

			err := e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1"})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
			if len(fake.posts) != 0 || len(fake.deletes) != 0 || len(fake.patches) != 0 {
				t.Errorf("rejected config must make no k8s calls: posts=%v deletes=%v patches=%v", fake.posts, fake.deletes, fake.patches)
			}
		})
	}
}

// TestSparkCluster_S3CredentialsOnlyBySecretRef pins that the object-store
// keys reach Spark only through the driver's secretKeyRef env, expanded into
// --conf values by its shell. Neither the ConfigMap nor the executor pod
// template may carry them or reference a Secret: the admission policy rejects
// executors that do.
func TestSparkCluster_S3CredentialsOnlyBySecretRef(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", agentEnvAccessKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", agentEnvSecretKey)
	for name, cfg := range map[string]Config{"auth off": isolationTestExecutor().cfg, "auth on": sparkAuthCfg()} {
		t.Run(name, func(t *testing.T) {
			cfg.CatalogName = "lakehouse"
			f := &fakeK8s{postDefault: http.StatusCreated}
			if err := newWithClient(cfg, f).EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-12345678"}); err != nil {
				t.Fatal(err)
			}
			var sawCM, sawDep bool
			for i, body := range f.postBodies {
				assertNoS3KeyLiteral(t, f.posts[i], body)
				switch {
				case strings.HasSuffix(f.posts[i], "/configmaps"):
					sawCM = true
					assertSparkConfigMapHasNoCredentials(t, body)
				case strings.HasSuffix(f.posts[i], "/deployments"):
					sawDep = true
					assertS3SecretRefEnv(t, body, "spark-sc-12345")
					assertSparkCredentialConf(t, body)
				}
			}
			if !sawCM || !sawDep {
				t.Errorf("posted configmap=%v deployment=%v, want both", sawCM, sawDep)
			}
		})
	}
}

// TestSparkCluster_CatalogCredentialOnlyBySecretRef pins that the Spark
// catalog credential reaches a cluster only by reference to the catalog
// credentials Secret: no object the agent posts carries it or writes that
// Secret, the driver alone reads the configured Spark key by secretKeyRef and
// passes it to Spark in the ${...} form its shell expands, and neither the
// auth proxy nor the executor pod template references it.
func TestSparkCluster_CatalogCredentialOnlyBySecretRef(t *testing.T) {
	setAgentCatalogCredentialEnv(t)
	for name, cfg := range map[string]Config{"auth off": isolationTestExecutor().cfg, "auth on": sparkAuthCfg()} {
		t.Run(name, func(t *testing.T) {
			cfg.CatalogName = "lakehouse"
			f := &fakeK8s{postDefault: http.StatusCreated}
			if err := newWithClient(cfg, f).EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-12345678"}); err != nil {
				t.Fatal(err)
			}
			var sawDriver bool
			for i, body := range f.postBodies {
				assertNoCatalogCredential(t, f.posts[i], body)
				if !strings.HasSuffix(f.posts[i], "/deployments") {
					continue
				}
				for _, c := range deploymentContainers(t, body) {
					if c.Name != "spark-sc-12345" {
						assertOnlyCatalogCredentialRef(t, c, "", "")
						continue
					}
					sawDriver = true
					assertOnlyCatalogCredentialRef(t, c, "SPARK_CATALOG_CREDENTIAL", testCatalogCreds.SparkKey)
					if want := `--conf "spark.sql.catalog.lakehouse.credential=${SPARK_CATALOG_CREDENTIAL}"`; !strings.Contains(strings.Join(c.Args, " "), want) {
						t.Errorf("driver command lacks %s; got %v", want, c.Args)
					}
				}
			}
			if !sawDriver {
				t.Error("no driver container posted")
			}
		})
	}
}

// TestSparkCluster_DriverPullsMissingImage pins that a driver can start from
// a registry: with Never, any image not preloaded on the node fails with
// ErrImageNeverPull.
func TestSparkCluster_DriverPullsMissingImage(t *testing.T) {
	f := &fakeK8s{postDefault: http.StatusCreated}
	if err := newWithClient(isolationTestExecutor().cfg, f).EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-12345678"}); err != nil {
		t.Fatal(err)
	}
	for i, body := range f.postBodies {
		if !strings.HasSuffix(f.posts[i], "/deployments") {
			continue
		}
		var dep struct {
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Name            string `json:"name"`
							ImagePullPolicy string `json:"imagePullPolicy"`
						} `json:"containers"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(body, &dep); err != nil {
			t.Fatal(err)
		}
		for _, c := range dep.Spec.Template.Spec.Containers {
			if c.ImagePullPolicy != "IfNotPresent" {
				t.Errorf("container %s imagePullPolicy = %q, want IfNotPresent", c.Name, c.ImagePullPolicy)
			}
		}
		return
	}
	t.Fatal("no deployment posted")
}

// TestSparkImagePullPolicy pins that one setting drives both the driver's
// container and, through spark-defaults, every executor pod.
func TestSparkImagePullPolicy(t *testing.T) {
	for _, tt := range []struct{ name, configured, want string }{
		{"default is IfNotPresent", "", "IfNotPresent"},
		{"configured value is used", "Always", "Always"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := isolationTestExecutor().cfg
			cfg.SparkImagePullPolicy = tt.configured
			e := newTestExecutor(cfg)
			c := domain.SparkClusterSpec{ID: "abc12345"}

			dep := e.buildScDeployment(c, scShortName(c.ID), scShortName(c.ID)+"-conf", sparkClusterAuth{})
			podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
			driver := podSpec["containers"].([]map[string]any)[0]
			if driver["imagePullPolicy"] != tt.want {
				t.Errorf("driver imagePullPolicy = %v, want %s", driver["imagePullPolicy"], tt.want)
			}

			defaults := scConfigMapData(t, e)["spark-defaults.conf"]
			if want := "spark.kubernetes.container.image.pullPolicy=" + tt.want + "\n"; !strings.Contains(defaults, want) {
				t.Errorf("spark-defaults missing %q:\n%s", want, defaults)
			}
		})
	}
}

func assertSparkConfigMapHasNoCredentials(t *testing.T, body []byte) {
	t.Helper()
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(body, &cm); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"access-key", "secret-access-key", "access.key", "secret.key", "accessKeyId", "secretAccessKey", "AWS_", "spark.executorEnv.", ".credential=", "CATALOG_CREDENTIAL"} {
		if strings.Contains(cm.Data["spark-defaults.conf"], s) {
			t.Errorf("spark-defaults.conf contains %q", s)
		}
	}
	for _, s := range []string{"valueFrom", "secretKeyRef", "configMapKeyRef", "envFrom", `"env"`} {
		if strings.Contains(cm.Data[sparkExecutorPodTemplateKey], s) {
			t.Errorf("executor pod template contains %q", s)
		}
	}
}

func assertSparkCredentialConf(t *testing.T, body []byte) {
	t.Helper()
	var dep struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Args []string `json:"args"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(body, &dep); err != nil {
		t.Fatal(err)
	}
	cmd := strings.Join(dep.Spec.Template.Spec.Containers[0].Args, " ")
	for _, want := range []string{
		`--conf "spark.sql.catalog.lakehouse.s3.access-key-id=${AWS_ACCESS_KEY_ID}"`,
		`--conf "spark.sql.catalog.lakehouse.s3.secret-access-key=${AWS_SECRET_ACCESS_KEY}"`,
		`--conf "spark.hadoop.fs.s3a.access.key=${AWS_ACCESS_KEY_ID}"`,
		`--conf "spark.hadoop.fs.s3a.secret.key=${AWS_SECRET_ACCESS_KEY}"`,
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("driver command lacks %s; got %s", want, cmd)
		}
	}
}
