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

// Symptom: a user's Spark cluster or warehouse is running from a spec the
// agent accepted, and the control plane then changes that spec, keeping the
// workload's ID, to a value the agent refuses: a package carrying a shell
// command for the driver's start command, a memory size carrying a line for
// config.properties. The agent's config check refuses the spec, but a
// workload that already runs is left as it is, so the control plane goes on
// reading it as running and never sees the refusal. Through the agent's real
// reconcile loop against a real API server, the agent must report the
// workload in the ClusterSpec's observed status as an error naming the
// refused field, stop it, so its Deployment is gone, and keep it stopped and
// in error on the passes after. The control: an agent whose own config cannot
// start a Spark cluster, auth required with no tenant identity, leaves a
// running cluster alone, its driver Deployment the same object and its
// status not an error, because a check that cannot run must never take a
// workload down.
//
// envtest runs no controller manager, so each Deployment is marked ready by
// hand, as its controller would, for the workload to read as running.
func TestRunningWorkloadWithARefusedSpecIsStopped(t *testing.T) {
	t.Run("spark cluster whose package gains a shell command", func(t *testing.T) {
		const id = "sc-refuse-1"
		valid := clusterspec.SparkClusterSpec{ID: id, Name: "etl", Packages: []string{"org.example:lib:1.0"}}
		refused := valid
		refused.Packages = []string{"org.example:lib:1.0;cat /tmp/spark-conf/*"}
		requireRefusalStops(t, refusalCase{
			valid:      &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{valid}},
			refused:    &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{refused}},
			deployment: func(ns string) string { return sparkDriverDeployment(ns, id) },
			observed:   observedSparkCluster(id),
			field:      "packages",
		})
	})

	t.Run("warehouse whose max_query_memory_per_node gains a line", func(t *testing.T) {
		const id = "wh-refuse-1"
		valid := clusterspec.WarehouseSpec{
			ID: id, Name: "analytics", Profile: "small", HeapSizeGb: 1, WorkerMode: "none", MaxQueryMemoryPerNode: "768MB",
		}
		refused := valid
		refused.MaxQueryMemoryPerNode = "768MB\n" + injectedCatalogManagement + "=dynamic"
		requireRefusalStops(t, refusalCase{
			valid:      &clusterspec.ClusterSpec{Warehouses: []clusterspec.WarehouseSpec{valid}},
			refused:    &clusterspec.ClusterSpec{Warehouses: []clusterspec.WarehouseSpec{refused}},
			deployment: func(ns string) string { return "/apis/apps/v1/namespaces/" + ns + "/deployments/trino-" + id[:8] },
			observed:   observedWarehouse(id),
			field:      "max_query_memory_per_node",
		})
	})

	t.Run("control: an agent whose own config check fails leaves a running spark cluster alone", func(t *testing.T) {
		const id = "sc-refuse-ctl"
		store, ns := newSpecStore(t)
		k8s := k8stest.Client(t)
		ctx := timeout(t, 60*time.Second)
		if err := store.ApplySpec(ctx, &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{{
			ID: id, Name: "etl", Packages: []string{"org.example:lib:1.0"},
		}}}); err != nil {
			t.Fatalf("ApplySpec: %v", err)
		}
		path := sparkDriverDeployment(ns, id)
		observed := observedSparkCluster(id)

		a := newSpecValuesAgent(t, store, specValuesConfig(ns))
		stopA := runReconciler(t, a.reconciler)
		uid := markRunning(ctx, t, store, k8s, a, path, observed)
		stopA()

		cfg := specValuesConfig(ns)
		cfg.RequireSparkClusterAuth = true
		b := newSpecValuesAgent(t, store, cfg)
		runReconciler(t, b.reconciler)
		for range 3 {
			b.pass(ctx, t)
		}
		dep, err := getDeployment(ctx, k8s, path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		if dep == nil {
			t.Fatalf("%s is gone after passes whose config check could not run", path)
		}
		if dep.Metadata.UID != uid {
			t.Fatalf("%s was recreated by passes whose config check could not run: uid %s, then %s", path, uid, dep.Metadata.UID)
		}
		if phase, message, _ := readObserved(ctx, store, observed); phase == clusterspec.PhaseError {
			t.Fatalf("observed phase %q (%q) after passes whose config check could not run", phase, message)
		}
	})
}

// refusalCase is a workload the agent runs from valid, the refused spec the
// control plane then sends for it, the Deployment that runs it, how to read
// its observed status, and the field the refusal must name.
type refusalCase struct {
	valid, refused *clusterspec.ClusterSpec
	deployment     func(ns string) string
	observed       observedFunc
	field          string
}

func requireRefusalStops(t *testing.T, tc refusalCase) {
	t.Helper()
	store, ns := newSpecStore(t)
	k8s := k8stest.Client(t)
	ctx := timeout(t, 60*time.Second)
	if err := store.ApplySpec(ctx, tc.valid); err != nil {
		t.Fatalf("ApplySpec(valid): %v", err)
	}
	path := tc.deployment(ns)
	a := newSpecValuesAgent(t, store, specValuesConfig(ns))
	runReconciler(t, a.reconciler)
	markRunning(ctx, t, store, k8s, a, path, tc.observed)

	if err := store.ApplySpec(ctx, tc.refused); err != nil {
		t.Fatalf("ApplySpec(refused): %v", err)
	}
	// The resync is 30s, so each poll asks for a pass rather than waiting for one.
	refusedCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	phase, message, reported := waitForPhase(refusedCtx, store, a.reconciler.Trigger, tc.observed, clusterspec.PhaseError)
	if !reported {
		_, exists := getObject(ctx, t, k8s, path)
		t.Fatalf("observed status never reported the refused spec: last phase %q (%q); Deployment %s still exists: %v", phase, message, path, exists)
	}
	requireRefused(t, phase, message, tc.field)
	if _, exists := getObject(ctx, t, k8s, path); exists {
		t.Fatalf("%s still exists after the agent reported its spec refused: it runs the refused value", path)
	}

	// The passes after see the workload stopped, and must neither start it
	// again nor stop reporting the refusal.
	for range 2 {
		a.pass(ctx, t)
	}
	phase, message, _ = readObserved(ctx, store, tc.observed)
	requireRefused(t, phase, message, tc.field)
	if _, exists := getObject(ctx, t, k8s, path); exists {
		t.Fatalf("%s was started again from the refused spec", path)
	}
}

// newSpecValuesAgent is an agent with cfg on the test API server, reading
// the ClusterSpec through store and counting its passes.
func newSpecValuesAgent(t *testing.T, store *reconciler.SpecStore, cfg executor.Config) *agent {
	t.Helper()
	admitSpark(t, &cfg)
	counting := &countingStore{SpecStore: store}
	exec := executor.NewWithClient(cfg, k8stest.Client(t), nil)
	return &agent{
		reconciler: app.NewReconciler(app.ReconcilerConfig{AgentVersion: "test"}, counting, exec, nil),
		store:      counting,
	}
}

// markRunning waits for agent a to create the Deployment at path, marks it
// ready, and waits until a reports the workload running. It returns the
// Deployment's UID.
func markRunning(ctx context.Context, t *testing.T, store *reconciler.SpecStore, k8s *k8sclient.Client, a *agent, path string, observed observedFunc) string {
	t.Helper()
	waitForObject(ctx, t, k8s, path)
	patchStatus(ctx, t, k8s, path, map[string]any{"replicas": 1, "readyReplicas": 1})
	if phase, message, ok := waitForPhase(ctx, store, a.reconciler.Trigger, observed, clusterspec.PhaseRunning); !ok {
		t.Fatalf("workload never read as running once ready: last phase %q (%q)", phase, message)
	}
	dep, err := getDeployment(ctx, k8s, path)
	if err != nil || dep == nil {
		t.Fatalf("GET %s: %v (found: %v)", path, err, dep != nil)
	}
	return dep.Metadata.UID
}

// observedFunc finds one workload's phase and message in an observed status,
// reporting whether the workload is in it.
type observedFunc func(*clusterspec.ClusterStatus) (clusterspec.Phase, string, bool)

func observedSparkCluster(id string) observedFunc {
	return func(s *clusterspec.ClusterStatus) (clusterspec.Phase, string, bool) {
		for _, c := range s.SparkClusters {
			if c.ID == id {
				return c.Phase, c.Message, true
			}
		}
		return "", "", false
	}
}

func observedWarehouse(id string) observedFunc {
	return func(s *clusterspec.ClusterStatus) (clusterspec.Phase, string, bool) {
		for _, w := range s.Warehouses {
			if w.ID == id {
				return w.Phase, w.Message, true
			}
		}
		return "", "", false
	}
}

// readObserved reads the workload's phase and message from the observed
// status once.
func readObserved(ctx context.Context, store *reconciler.SpecStore, observed observedFunc) (clusterspec.Phase, string, bool) {
	status, err := store.ObservedStatus(ctx)
	if err != nil {
		return "", "reading observed status: " + err.Error(), false
	}
	return observed(status)
}

// waitForPhase polls the observed status, calling trigger on every poll,
// until the workload reads as want. It reports false with the last phase and
// message it read if ctx ends first.
func waitForPhase(ctx context.Context, store *reconciler.SpecStore, trigger func(), observed observedFunc, want clusterspec.Phase) (clusterspec.Phase, string, bool) {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	var phase clusterspec.Phase
	message := "not reported yet"
	for {
		trigger()
		if p, m, ok := readObserved(ctx, store, observed); ok {
			phase, message = p, m
			if phase == want {
				return phase, message, true
			}
		}
		select {
		case <-ctx.Done():
			return phase, message, false
		case <-tick.C:
		}
	}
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
	cfg := specValuesConfig(ns)
	admitSpark(t, &cfg)
	exec := executor.NewWithClient(cfg, k8stest.Client(t), nil)
	runReconciler(t, app.NewReconciler(app.ReconcilerConfig{AgentVersion: "test"}, store, exec, nil))
	return store, ns, k8stest.Client(t), ctx
}

// specValuesConfig is an agent config for namespace ns that passes every
// warehouse and Spark cluster check but the spec's own.
func specValuesConfig(ns string) executor.Config {
	return executor.Config{
		Namespace:                   ns,
		TrinoImage:                  "trino:test",
		SparkImage:                  "spark:test",
		SparkServiceAccount:         "spark-driver",
		SparkExecutorServiceAccount: "spark-executor",
		SparkExecutorPriorityClass:  "allodium-spark-executor",
		CatalogName:                 "lakehouse",
		S3CredentialsSecret:         executor.S3CredentialsSecret{Name: "object-store-credentials"},
		CatalogCredentialsSecret:    executor.CatalogCredentialsSecret{Name: "polaris-catalog-credentials"},
		WarehouseVendedCredentials:  true,
	}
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
