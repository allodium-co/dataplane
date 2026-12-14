package executor

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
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
	e := admitted(newWithClient(Config{Namespace: "ns", SparkEnabled: true, SparkImage: "spark:test", SparkServiceAccount: "spark-sa", SparkExecutorServiceAccount: "spark-executor", SparkExecutorPriorityClass: "allodium-spark-executor", SparkS3CredentialsSecret: testSparkS3Creds, CatalogCredentialsSecret: testCatalogCreds}, fake))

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
		SparkExecutorPriorityClass:  isolationTestPriorityClass,
		S3CredentialsSecret:         testS3Creds,
		SparkEnabled:                true,
		SparkS3CredentialsSecret:    testSparkS3Creds,
		CatalogCredentialsSecret:    testCatalogCreds,
		CatalogName:                 "lakehouse",
	})
}

const isolationTestPriorityClass = "allodium-spark-executor.tenant-a"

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

// TestBuildScConfigMap_ExecutorCoresRequestEqualsLimit pins that every
// executor asks for and is capped at the same CPU, the cores it runs tasks
// on: the executor quota counts limits, the usage reporter bills requests,
// and admission refuses an executor whose two differ.
func TestBuildScConfigMap_ExecutorCoresRequestEqualsLimit(t *testing.T) {
	cases := []struct {
		name  string
		cores int
		want  string
	}{
		{"default", 0, "1"},
		{"set", 4, "4"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := domain.SparkClusterSpec{ID: "abc12345", ExecutorCores: tc.cores}
			cm := isolationTestExecutor().buildScConfigMap(c, scShortName(c.ID)+"-conf", sparkClusterAuth{})
			defaults := cm["data"].(map[string]string)["spark-defaults.conf"]
			for _, key := range []string{"spark.executor.cores", "spark.kubernetes.executor.request.cores", "spark.kubernetes.executor.limit.cores"} {
				if line := key + "=" + tc.want; !strings.Contains("\n"+defaults, "\n"+line+"\n") {
					t.Errorf("spark-defaults.conf lacks line %q:\n%s", line, defaults)
				}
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
// automount off, the executor PriorityClass and an unprivileged container.
// Labels, volumes, env sources, a ServiceAccount or host settings in the
// template would break the policy or bypass
// spark.kubernetes.authenticate.executor.serviceAccountName.
func TestBuildScConfigMap_ExecutorPodTemplate(t *testing.T) {
	spec := executorPodTemplateSpec(t, isolationTestExecutor())
	if spec["priorityClassName"] != isolationTestPriorityClass {
		t.Errorf("spec.priorityClassName = %v, want %q", spec["priorityClassName"], isolationTestPriorityClass)
	}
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

// TestBuildScConfigMap_ExecutorPodTemplateEscapesPriorityClass pins that the
// configured class lands in the template as one string value, whatever it
// holds, so agent config cannot add fields the admission policy rejects.
func TestBuildScConfigMap_ExecutorPodTemplateEscapesPriorityClass(t *testing.T) {
	const class = `x", "hostNetwork": true, "y": "`
	e := isolationTestExecutor()
	e.cfg.SparkExecutorPriorityClass = class
	if got := executorPodTemplateSpec(t, e)["priorityClassName"]; got != class {
		t.Errorf("spec.priorityClassName = %v, want %q", got, class)
	}
}

// executorPodTemplateSpec parses the executor pod template e renders as a v1
// Pod carrying only the keys the admission policy allows, and returns its
// spec.
func executorPodTemplateSpec(t *testing.T, e *Executor) map[string]any {
	t.Helper()
	raw, ok := scConfigMapData(t, e)[sparkExecutorPodTemplateKey]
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
	assertOnlyKeys(t, "spec", spec, "automountServiceAccountToken", "priorityClassName", "containers")
	return spec
}

// TestEnsureSparkClusterRunning_ExecutorPriorityClassRequired pins that a
// missing executor PriorityClass stops creation before any k8s call: the
// admission policy would refuse every executor, leaving a driver that never
// gets one.
func TestEnsureSparkClusterRunning_ExecutorPriorityClassRequired(t *testing.T) {
	fake := &recordingK8s{}
	cfg := isolationTestExecutor().cfg
	cfg.SparkExecutorPriorityClass = ""
	e := newWithClient(cfg, fake)

	err := admitted(e).EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1"})
	if err == nil || !strings.Contains(err.Error(), "SPARK_EXECUTOR_PRIORITY_CLASS") {
		t.Fatalf("want error naming SPARK_EXECUTOR_PRIORITY_CLASS, got %v", err)
	}
	if len(fake.posts) != 0 || len(fake.deletes) != 0 || len(fake.patches) != 0 {
		t.Errorf("rejected config must make no k8s calls: posts=%v deletes=%v patches=%v", fake.posts, fake.deletes, fake.patches)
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
				SparkEnabled:                true,
				SparkImage:                  "spark:test",
				SparkServiceAccount:         tc.driverSA,
				SparkExecutorServiceAccount: tc.executorSA,
				SparkExecutorPriorityClass:  "allodium-spark-executor",
			}, fake)

			err := admitted(e).EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1"})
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
// keys reach Spark only through the driver's secretKeyRef env, expanded by its
// shell into its own copy of spark-defaults.conf. Neither the ConfigMap nor the executor pod
// template may carry them or reference a Secret: the admission policy rejects
// executors that do.
func TestSparkCluster_S3CredentialsOnlyBySecretRef(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", agentEnvAccessKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", agentEnvSecretKey)
	for name, cfg := range map[string]Config{"auth off": isolationTestExecutor().cfg, "auth on": sparkAuthCfg()} {
		t.Run(name, func(t *testing.T) {
			cfg.CatalogName = "lakehouse"
			f := &fakeK8s{postDefault: http.StatusCreated}
			if err := admitted(newWithClient(cfg, f)).EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-12345678"}); err != nil {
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
					assertS3SecretRefEnv(t, body, "spark-sc-12345", testSparkS3Creds)
					if strings.Contains(string(body), `"name":"`+testS3Creds.Name+`"`) {
						t.Errorf("the Spark Deployment references the catalog-only key Secret %s: %s", testS3Creds.Name, body)
					}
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
// writes it into its spark-defaults.conf in the ${...} form its shell expands,
// and neither the auth proxy nor the executor pod template references it.
func TestSparkCluster_CatalogCredentialOnlyBySecretRef(t *testing.T) {
	for name, cfg := range map[string]Config{"auth off": isolationTestExecutor().cfg, "auth on": sparkAuthCfg()} {
		t.Run(name, func(t *testing.T) {
			cfg.CatalogName = "lakehouse"
			f := &fakeK8s{postDefault: http.StatusCreated}
			if err := admitted(newWithClient(cfg, f)).EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-12345678"}); err != nil {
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
					if want := sparkCredentialLine("spark.sql.catalog.lakehouse.credential", "SPARK_CATALOG_CREDENTIAL"); !strings.Contains(strings.Join(c.Args, " "), want) {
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
	if err := admitted(newWithClient(isolationTestExecutor().cfg, f)).EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-12345678"}); err != nil {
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
	assertCredentialsInDefaultsFile(t, strings.Join(dep.Spec.Template.Spec.Containers[0].Args, " "))
}

// sparkCredentialKeysFor is every credential property of a cluster on catalog
// "lakehouse", with the driver env var its value comes from.
var sparkCredentialKeysFor = [][2]string{
	{"spark.sql.catalog.lakehouse.credential", "SPARK_CATALOG_CREDENTIAL"},
	{"spark.sql.catalog.lakehouse.s3.access-key-id", "AWS_ACCESS_KEY_ID"},
	{"spark.sql.catalog.lakehouse.s3.secret-access-key", "AWS_SECRET_ACCESS_KEY"},
	{"spark.hadoop.fs.s3a.access.key", "AWS_ACCESS_KEY_ID"},
	{"spark.hadoop.fs.s3a.secret.key", "AWS_SECRET_ACCESS_KEY"},
}

// sparkCredentialLine is the start-command step that appends key, expanded
// from envVar, to the driver's writable spark-defaults.conf.
func sparkCredentialLine(key, envVar string) string {
	return `printf '%s=%s\n' '` + key + `' "${` + envVar + `//\\/\\\\}" >> /tmp/spark-conf/spark-defaults.conf`
}

// assertCredentialsInDefaultsFile checks that the driver command writes every
// credential into the writable spark-defaults.conf before it starts the
// server, and that none is an argument of start-connect-server.sh, whose
// command line Spark's launcher logs.
func assertCredentialsInDefaultsFile(t *testing.T, cmd string) {
	t.Helper()
	start := strings.Index(cmd, "/opt/spark/sbin/start-connect-server.sh")
	if start < 0 {
		t.Fatalf("driver command never starts the server: %s", cmd)
	}
	setup, server := cmd[:start], cmd[start:]
	for _, kv := range sparkCredentialKeysFor {
		if want := sparkCredentialLine(kv[0], kv[1]); !strings.Contains(setup, want) {
			t.Errorf("driver command does not write %s before starting the server; want %s in %s", kv[0], want, setup)
		}
		for _, leak := range []string{kv[0], kv[1]} {
			if strings.Contains(server, leak) {
				t.Errorf("start-connect-server.sh arguments name %s: %s", leak, server)
			}
		}
	}
	for _, leak := range []string{"--conf", "${", "$"} {
		if strings.Contains(server, leak) {
			t.Errorf("start-connect-server.sh arguments contain %q: %s", leak, server)
		}
	}
}

// TestBuildScDeployment_CredentialsNotOnCommandLine pins that the credentials
// reach Spark through the driver's copy of spark-defaults.conf, written under
// umask 077 so only its owner can read it, and never as arguments to
// start-connect-server.sh, with packages or without.
func TestBuildScDeployment_CredentialsNotOnCommandLine(t *testing.T) {
	for name, packages := range map[string][]string{"no packages": nil, "packages": {"org.example:pkg:1.0"}} {
		t.Run(name, func(t *testing.T) {
			cfg := isolationTestExecutor().cfg
			cfg.CatalogName = "lakehouse"
			e := newTestExecutor(cfg)
			c := domain.SparkClusterSpec{ID: "abc12345", Packages: packages}
			spark := scContainers(t, e.buildScDeployment(c, scShortName(c.ID), scShortName(c.ID)+"-conf", sparkClusterAuth{}))[0]
			cmd := strings.Join(spark["args"].([]string), " ")

			assertCredentialsInDefaultsFile(t, cmd)
			if !strings.HasPrefix(cmd, "(umask 077 && cp -r /etc/spark/conf /tmp/spark-conf) && ") {
				t.Errorf("driver command must copy the conf under umask 077 first: %s", cmd)
			}
		})
	}
}

// TestSparkDriverStartCmd_WritesPrivateDefaults runs the driver's start
// command in bash, with the server start stubbed out, and checks what Spark
// would then read: every credential in spark-defaults.conf, with its value
// intact however shell-special, backslashes doubled for Java properties, in a
// file only its owner can read.
func TestSparkDriverStartCmd_WritesPrivateDefaults(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "conf"), filepath.Join(dir, "spark-conf")
	if err := os.Mkdir(src, 0o750); err != nil {
		t.Fatal(err)
	}
	srcDefaults := filepath.Join(src, "spark-defaults.conf")
	if err := os.WriteFile(srcDefaults, []byte("spark.master=local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// World-readable, as a ConfigMap mount's files are, so the copy is
	// private only if the start command's umask makes it so.
	if err := os.Chmod(srcDefaults, 0o644); err != nil { //nolint:gosec // G302: a test fixture that must be readable by all
		t.Fatal(err)
	}

	cfg := isolationTestExecutor().cfg
	cfg.CatalogName = "lakehouse"
	cmd := newTestExecutor(cfg).sparkDriverStartCmd(nil)
	cmd = strings.ReplaceAll(cmd, "/opt/spark/sbin/start-connect-server.sh", "true")
	cmd = strings.ReplaceAll(cmd, sparkConfDir, src)
	cmd = strings.ReplaceAll(cmd, "/tmp/spark-conf", dst)

	const (
		catalogCred = `client:se'cr"et $HOME ` + "`id`"
		accessKey   = "AKIA-plain"
		secretKey   = `back\slash\`
	)
	run := exec.CommandContext(t.Context(), bash, "-c", cmd)
	run.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=/nonexistent",
		"POD_NAME=driver-pod",
		"SPARK_CATALOG_CREDENTIAL=" + catalogCred,
		"AWS_ACCESS_KEY_ID=" + accessKey,
		"AWS_SECRET_ACCESS_KEY=" + secretKey,
	}
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("start command failed: %v\n%s", err, out)
	}

	path := filepath.Join(dst, "spark-defaults.conf")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("spark-defaults.conf mode = %o, want 600", mode)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"spark.master=local\n",
		"spark.kubernetes.driver.pod.name=driver-pod\n",
		"spark.sql.catalog.lakehouse.credential=" + catalogCred + "\n",
		"spark.sql.catalog.lakehouse.s3.access-key-id=" + accessKey + "\n",
		`spark.sql.catalog.lakehouse.s3.secret-access-key=back\\slash\\` + "\n",
		"spark.hadoop.fs.s3a.access.key=" + accessKey + "\n",
		`spark.hadoop.fs.s3a.secret.key=back\\slash\\` + "\n",
	} {
		if !strings.Contains(string(got), want) {
			t.Errorf("spark-defaults.conf lacks %q:\n%s", want, got)
		}
	}
}

// TestSparkRedactionRegex pins that the pattern the agent sets as
// spark.redaction.regex masks every credential property Spark holds, which
// Spark's default pattern does not, and leaves ordinary settings readable.
// Go's regexp accepts this pattern with the same meaning as Java's.
func TestSparkRedactionRegex(t *testing.T) {
	defaults := scConfigMapData(t, isolationTestExecutor())["spark-defaults.conf"]
	if !strings.Contains(defaults, sparkRedactionConf) {
		t.Fatalf("spark-defaults.conf lacks %q:\n%s", sparkRedactionConf, defaults)
	}
	re := regexp.MustCompile(strings.TrimSuffix(strings.TrimPrefix(sparkRedactionConf, "spark.redaction.regex="), "\n"))
	for _, kv := range sparkCredentialKeysFor {
		if !re.MatchString(kv[0]) {
			t.Errorf("redaction regex does not mask %s", kv[0])
		}
	}
	for _, key := range []string{
		"spark.sql.catalog.lakehouse.uri",
		"spark.sql.catalog.lakehouse.warehouse",
		"spark.sql.catalog.lakehouse.s3.endpoint",
		"spark.executor.memory",
		"spark.kubernetes.driver.pod.name",
	} {
		if re.MatchString(key) {
			t.Errorf("redaction regex masks %s, which holds no secret", key)
		}
	}
}

func TestBuildScDeployment_AutomountsDriverTokenWhileExecutorsDisableIt(t *testing.T) {
	e := isolationTestExecutor()
	c := domain.SparkClusterSpec{ID: "abc12345"}
	driverPodSpec := scPodSpec(t, e.buildScDeployment(c, scShortName(c.ID), scShortName(c.ID)+"-conf", sparkClusterAuth{}))
	if v, ok := driverPodSpec["automountServiceAccountToken"].(bool); !ok || !v {
		t.Errorf("driver spec.automountServiceAccountToken must be true, got %v", driverPodSpec["automountServiceAccountToken"])
	}
	executorPodSpec := executorPodTemplateSpec(t, e)
	if v, ok := executorPodSpec["automountServiceAccountToken"].(bool); !ok || v {
		t.Errorf("executor spec.automountServiceAccountToken must be false, got %v", executorPodSpec["automountServiceAccountToken"])
	}
}
