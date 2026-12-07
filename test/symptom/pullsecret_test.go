package symptom

import (
	"slices"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/k8stest"
)

const (
	pullWarehouseID = "wh-pullsecret-1"
	pullSparkID     = "sc-pullsecret-1"
	pullToolSession = "p5cq3ucoi4mxvwcbbq7rsgfz3e"
	pullToolImage   = "mirror.example.com/marimo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	// executorPullConf is the spark-defaults key the Spark driver takes the
	// pull secrets of the executor pods it creates from.
	executorPullConf = "spark.kubernetes.container.image.pullSecrets"
)

// Symptom: a customer pulls every image from a mirror that needs credentials
// and configures a pull secret for it. A user creates a warehouse, a Spark
// cluster and a tool session, and none of them ever starts: the agent created
// their pods without the secret, so the kubelet cannot pull their images and
// they sit in ImagePullBackOff. Through the agent's real reconcile loop
// against a real API server, an agent configured with a pull secret must name
// it on the Trino coordinator's pod template, the Spark driver's pod template
// and the tool session's pod, and have the driver name it on its executors
// through spark-defaults. The control: an agent configured with no pull
// secret names none anywhere, so an upgrade does not restart a running
// workload.
//
// envtest runs no kubelet, so nothing is ever pulled; what the kubelet would
// pull with is what the API server stores.
func TestSpawnedPodsPullWithTheConfiguredSecret(t *testing.T) {
	t.Run("with a pull secret", func(t *testing.T) {
		got := startPullWorkloads(t, []string{"mirror-pull"})
		want := []string{"mirror-pull"}
		for what, names := range got.podSecrets {
			if !slices.Equal(names, want) {
				t.Errorf("%s pulls with %q, want %q", what, names, want)
			}
		}
		if v, ok := got.sparkDefaults[executorPullConf]; !ok || v != "mirror-pull" {
			t.Errorf("spark-defaults %s = %q (set: %v), want %q, so executors pull with it", executorPullConf, v, ok, "mirror-pull")
		}
	})
	t.Run("control: without a pull secret", func(t *testing.T) {
		got := startPullWorkloads(t, nil)
		for what, names := range got.podSecrets {
			if len(names) != 0 {
				t.Errorf("%s pulls with %q, want no pull secret", what, names)
			}
		}
		if v, ok := got.sparkDefaults[executorPullConf]; ok {
			t.Errorf("spark-defaults sets %s = %q, want it unset", executorPullConf, v)
		}
	})
}

// pullWorkloads is what an agent created for a warehouse, a Spark cluster and
// a tool session: the pull secrets each pod names, and the Spark cluster's
// spark-defaults.
type pullWorkloads struct {
	podSecrets    map[string][]string
	sparkDefaults map[string]string
}

// startPullWorkloads has the control plane ask for a warehouse, a Spark
// cluster and a tool session, runs an agent configured with pullSecrets until
// it has created all three, then reads them back.
func startPullWorkloads(t *testing.T, pullSecrets []string) pullWorkloads {
	t.Helper()
	store, ns := newSpecStore(t)
	k8s := k8stest.Client(t)
	ctx := timeout(t, 60*time.Second)
	spec := &clusterspec.ClusterSpec{
		Warehouses: []clusterspec.WarehouseSpec{{
			ID: pullWarehouseID, Name: "analytics", Profile: "small", HeapSizeGb: 1, WorkerMode: "none",
		}},
		SparkClusters: []clusterspec.SparkClusterSpec{{
			ID: pullSparkID, Name: "etl", ExecutorInstances: 1, ExecutorMemory: "1g",
		}},
		ToolSessions: []clusterspec.ToolSessionSpec{{
			ID: pullToolSession, OwnerSub: "user-7", Tool: "marimo", Size: "small",
			DesiredPhase: clusterspec.PhaseRunning,
		}},
	}
	if err := store.ApplySpec(ctx, spec); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
	cfg := pullExecutorConfig(ns, pullSecrets)
	admitSpark(t, &cfg)
	exec := executor.NewWithClient(cfg, k8s, nil)
	runReconciler(t, app.NewReconciler(app.ReconcilerConfig{AgentVersion: "test"}, store, exec, nil))

	deployments := "/apis/apps/v1/namespaces/" + ns + "/deployments/"
	sparkName := "spark-" + pullSparkID[:8]
	var coord, driver podTemplateOwner
	var tool podOwner
	decodeInto(t, waitForObject(ctx, t, k8s, deployments+"trino-"+pullWarehouseID[:8]), &coord)
	decodeInto(t, waitForObject(ctx, t, k8s, deployments+sparkName), &driver)
	decodeInto(t, waitForObject(ctx, t, k8s, "/api/v1/namespaces/"+ns+"/pods/"+domain.ToolSessionName(pullToolSession)), &tool)
	var cm struct {
		Data map[string]string `json:"data"`
	}
	decodeInto(t, waitForObject(ctx, t, k8s, "/api/v1/namespaces/"+ns+"/configmaps/"+sparkName+"-conf"), &cm)
	defaults, ok := cm.Data["spark-defaults.conf"]
	if !ok {
		t.Fatalf("Spark ConfigMap has no spark-defaults.conf: %v", cm.Data)
	}
	return pullWorkloads{
		podSecrets: map[string][]string{
			"Trino coordinator": coord.Spec.Template.Spec.secretNames(),
			"Spark driver":      driver.Spec.Template.Spec.secretNames(),
			"tool session":      tool.Spec.secretNames(),
		},
		sparkDefaults: properties(defaults),
	}
}

// pullExecutorConfig is what the agent needs to start a warehouse, a Spark
// cluster and a tool session. The Secrets, pull secrets included, are only
// named in the pod specs and never read, so none is created.
func pullExecutorConfig(ns string, pullSecrets []string) executor.Config {
	return executor.Config{
		Namespace:                   ns,
		ImagePullSecrets:            pullSecrets,
		TrinoImage:                  "mirror.example.com/trino:test",
		SparkImage:                  "mirror.example.com/spark:test",
		CatalogName:                 "lakehouse",
		SparkServiceAccount:         "spark-driver",
		SparkExecutorServiceAccount: "spark-executor",
		SparkExecutorPriorityClass:  "allodium-spark-executor",
		S3CredentialsSecret:         executor.S3CredentialsSecret{Name: "object-store-credentials"},
		CatalogCredentialsSecret:    executor.CatalogCredentialsSecret{Name: "polaris-catalog-credentials"},
		WarehouseVendedCredentials:  true,
		GatewayDomain:               "dp.example.com",
		ToolCatalog: domain.ToolCatalog{Catalog: map[string]domain.ToolEntry{"marimo": {
			Image: pullToolImage, Port: 2718, HealthPath: "/health", OriginFlag: "--allow-origins",
			WorkDir: "/home/tool/work", RunAsUser: 1000, Storage: "1Gi",
			Sizes: map[string]domain.ToolSize{"small": {}},
		}}},
	}
}

// pullSpec is the part of a pod spec that says what its images are pulled
// with.
type pullSpec struct {
	ImagePullSecrets []struct {
		Name string `json:"name"`
	} `json:"imagePullSecrets"`
}

func (s pullSpec) secretNames() []string {
	var names []string
	for _, r := range s.ImagePullSecrets {
		names = append(names, r.Name)
	}
	return names
}

type podTemplateOwner struct {
	Spec struct {
		Template struct {
			Spec pullSpec `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

type podOwner struct {
	Spec pullSpec `json:"spec"`
}
