package symptom

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/reconciler"
)

// injectedCatalogManagement is the property a memory size smuggles into a
// warehouse's config.properties: with it, any user can CREATE CATALOG with
// whatever connector properties they like.
const injectedCatalogManagement = "catalog.management"

// Symptom: the control plane, malformed, compromised or relaying a user's
// form, asks for a warehouse whose max_query_memory_per_node is
// "768MB\ncatalog.management=dynamic", and the agent starts a coordinator
// whose config.properties carries catalog.management=dynamic as a line of its
// own, which turns on SQL CREATE CATALOG with arbitrary properties. Through
// the agent's real reconcile loop against a real API server, the agent must
// report that warehouse in the ClusterSpec's observed status as an error
// naming max_query_memory_per_node, and create no ConfigMap for it. The same
// holds for a Spark cluster whose executorMemory carries a line for
// spark-defaults.conf. The control: the same warehouse with plain sizes
// starts, its coordinator's config.properties carrying them and no
// catalog.management key.
func TestSpecValueCannotAddAPropertiesLine(t *testing.T) {
	t.Run("warehouse with a line in max_query_memory_per_node", func(t *testing.T) {
		const id = "wh-inject-1"
		store, ns, k8s, ctx := runAgentWith(t, &clusterspec.ClusterSpec{Warehouses: []clusterspec.WarehouseSpec{{
			ID: id, Name: "analytics", Profile: "small", HeapSizeGb: 1,
			MaxQueryMemoryPerNode: "768MB\n" + injectedCatalogManagement + "=dynamic",
		}}})

		status := waitForWarehouseStatus(ctx, t, store, id)
		cm := "/api/v1/namespaces/" + ns + "/configmaps/trino-" + id[:8] + "-config"
		if body, ok := getObject(ctx, t, k8s, cm); ok {
			var obj struct {
				Data map[string]string `json:"data"`
			}
			decodeInto(t, body, &obj)
			config := obj.Data["config.properties"]
			t.Fatalf("agent started the warehouse: its config.properties sets %s=%q:\n%s",
				injectedCatalogManagement, properties(config)[injectedCatalogManagement], config)
		}
		requireRefused(t, status.Phase, status.Message, "max_query_memory_per_node")
	})

	t.Run("spark cluster with a line in executorMemory", func(t *testing.T) {
		const id = "sc-inject-1"
		store, ns, k8s, ctx := runAgentWith(t, &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{{
			ID: id, Name: "etl", ExecutorMemory: "1g\nspark.driver.extraJavaOptions=-Dx=y",
		}}})

		status := waitForSparkClusterStatus(ctx, t, store, id)
		cm := "/api/v1/namespaces/" + ns + "/configmaps/spark-" + id[:8] + "-conf"
		if body, ok := getObject(ctx, t, k8s, cm); ok {
			var obj struct {
				Data map[string]string `json:"data"`
			}
			decodeInto(t, body, &obj)
			t.Fatalf("agent started the spark cluster: its spark-defaults.conf reads:\n%s", obj.Data["spark-defaults.conf"])
		}
		requireRefused(t, status.Phase, status.Message, "executorMemory")
	})

	t.Run("control: warehouse with plain sizes", func(t *testing.T) {
		const id = "wh-sizes-1"
		_, ns, k8s, ctx := runAgentWith(t, &clusterspec.ClusterSpec{Warehouses: []clusterspec.WarehouseSpec{{
			ID: id, Name: "analytics", Profile: "small", HeapSizeGb: 1,
			MaxQueryMemoryPerNode: "1500MB", HeapHeadroom: "1GB",
		}}})

		var obj struct {
			Data map[string]string `json:"data"`
		}
		decodeInto(t, waitForObject(ctx, t, k8s, "/api/v1/namespaces/"+ns+"/configmaps/trino-"+id[:8]+"-config"), &obj)
		config := obj.Data["config.properties"]
		props := properties(config)
		for key, want := range map[string]string{
			"query.max-memory-per-node":     "1500MB",
			"memory.heap-headroom-per-node": "1GB",
		} {
			if props[key] != want {
				t.Errorf("coordinator config.properties %s = %q, want %q:\n%s", key, props[key], want, config)
			}
		}
		if got, set := props[injectedCatalogManagement]; set {
			t.Errorf("coordinator config.properties sets %s=%q:\n%s", injectedCatalogManagement, got, config)
		}
	})
}

// Symptom: the control plane, relaying a user's form that it only splits on
// commas and newlines, asks for a Spark cluster whose package is
// "org.example:lib:1.0;cat /tmp/spark-conf/*", and the agent starts a driver
// whose bash start command runs the user's command after start-connect-server.sh,
// in the container whose spark-defaults.conf holds the catalog credential.
// Through the agent's real reconcile loop against a real API server, the agent
// must report that cluster in the ClusterSpec's observed status as an error
// naming packages, and create no driver Deployment for it. The control: a
// cluster whose package is a Maven coordinate starts, its driver's start
// command passing it to --packages.
func TestSparkPackageCannotRunInTheDriverShell(t *testing.T) {
	t.Run("spark cluster with a shell command in a package", func(t *testing.T) {
		const id = "sc-pkginject-1"
		store, ns, k8s, ctx := runAgentWith(t, &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{{
			ID: id, Name: "etl", Packages: []string{"org.example:lib:1.0;cat /tmp/spark-conf/*"},
		}}})

		status := waitForSparkClusterStatus(ctx, t, store, id)
		if body, ok := getObject(ctx, t, k8s, sparkDriverDeployment(ns, id)); ok {
			t.Fatalf("agent started the spark cluster: its driver runs:\n%s", driverArgs(t, body, id))
		}
		requireRefused(t, status.Phase, status.Message, "packages")
	})

	t.Run("control: spark cluster with a Maven coordinate", func(t *testing.T) {
		const id, pkg = "sc-pkgmaven-1", "org.apache.iceberg:iceberg-spark-runtime-3.5_2.12:1.5.0"
		_, ns, k8s, ctx := runAgentWith(t, &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{{
			ID: id, Name: "etl", Packages: []string{pkg},
		}}})

		args := driverArgs(t, waitForObject(ctx, t, k8s, sparkDriverDeployment(ns, id)), id)
		if !strings.Contains(args, "--packages "+pkg) {
			t.Errorf("driver start command does not pass --packages %s:\n%s", pkg, args)
		}
	})
}

// sparkDriverDeployment is the API path of the driver Deployment the agent
// creates for Spark cluster id.
func sparkDriverDeployment(ns, id string) string {
	return "/apis/apps/v1/namespaces/" + ns + "/deployments/spark-" + id[:8]
}

// driverArgs is the args of the driver container, spark-<id[:8]>, in the
// Deployment body, joined by newlines: the bash command it starts with.
func driverArgs(t *testing.T, body []byte, id string) string {
	t.Helper()
	var d struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name string   `json:"name"`
						Args []string `json:"args"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	decodeInto(t, body, &d)
	for _, c := range d.Spec.Template.Spec.Containers {
		if c.Name == "spark-"+id[:8] {
			return strings.Join(c.Args, "\n")
		}
	}
	t.Fatalf("deployment has no driver container spark-%s", id[:8])
	return ""
}

// runAgentWith has the control plane ask for spec and runs an agent whose
// config passes every warehouse and Spark cluster check but the spec's own.
// The Secrets it names are only referenced from pod specs, never read, so
// none is created.
func runAgentWith(t *testing.T, spec *clusterspec.ClusterSpec) (*reconciler.SpecStore, string, *k8sclient.Client, context.Context) {
	t.Helper()
	store, ns := newSpecStore(t)
	ctx := timeout(t, 60*time.Second)
	if err := store.ApplySpec(ctx, spec); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
	cfg := executor.Config{
		Namespace:                   ns,
		TrinoImage:                  "trino:test",
		SparkImage:                  "spark:test",
		SparkServiceAccount:         "spark-driver",
		SparkExecutorServiceAccount: "spark-executor",
		CatalogName:                 "lakehouse",
		S3CredentialsSecret:         executor.S3CredentialsSecret{Name: "object-store-credentials"},
		CatalogCredentialsSecret:    executor.CatalogCredentialsSecret{Name: "polaris-catalog-credentials"},
		WarehouseVendedCredentials:  true,
	}
	exec := executor.NewWithClient(cfg, k8stest.Client(t), nil)
	runReconciler(t, app.NewReconciler(app.ReconcilerConfig{AgentVersion: "test"}, store, exec, nil))
	return store, ns, k8stest.Client(t), ctx
}

// requireRefused fails unless the observed status is an error naming field,
// so the control plane can tell its user which value was refused.
func requireRefused(t *testing.T, phase clusterspec.Phase, message, field string) {
	t.Helper()
	if phase != clusterspec.PhaseError {
		t.Fatalf("observed phase %q (%q), want %q", phase, message, clusterspec.PhaseError)
	}
	if !strings.Contains(message, field) {
		t.Errorf("observed message %q does not name %s", message, field)
	}
}

// waitForWarehouseStatus polls the ClusterSpec's observed status until the
// agent reports the warehouse id in it.
func waitForWarehouseStatus(ctx context.Context, t *testing.T, store *reconciler.SpecStore, id string) clusterspec.WarehouseStatus {
	t.Helper()
	return waitForStatus(ctx, t, store, "warehouse "+id, func(s *clusterspec.ClusterStatus) (clusterspec.WarehouseStatus, bool) {
		for _, w := range s.Warehouses {
			if w.ID == id {
				return w, true
			}
		}
		return clusterspec.WarehouseStatus{}, false
	})
}

// waitForSparkClusterStatus is waitForWarehouseStatus for a Spark cluster.
func waitForSparkClusterStatus(ctx context.Context, t *testing.T, store *reconciler.SpecStore, id string) clusterspec.SparkClusterStatus {
	t.Helper()
	return waitForStatus(ctx, t, store, "spark cluster "+id, func(s *clusterspec.ClusterStatus) (clusterspec.SparkClusterStatus, bool) {
		for _, c := range s.SparkClusters {
			if c.ID == id {
				return c, true
			}
		}
		return clusterspec.SparkClusterStatus{}, false
	})
}

// waitForStatus polls the observed status until find reports what in it. It
// fails the test if ctx ends first.
func waitForStatus[S any](ctx context.Context, t *testing.T, store *reconciler.SpecStore, what string, find func(*clusterspec.ClusterStatus) (S, bool)) S {
	t.Helper()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if status, err := store.ObservedStatus(ctx); err == nil {
			if s, ok := find(status); ok {
				return s
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("observed status never reported %s: %v", what, ctx.Err())
		case <-tick.C:
		}
	}
}

// getObject reads the object at path once, and reports whether it exists.
func getObject(ctx context.Context, t *testing.T, k8s *k8sclient.Client, path string) ([]byte, bool) {
	t.Helper()
	body, status, err := k8s.Get(ctx, path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	switch status {
	case http.StatusOK:
		return body, true
	case http.StatusNotFound:
		return nil, false
	default:
		t.Fatalf("GET %s: %s", path, http.StatusText(status))
		return nil, false
	}
}
