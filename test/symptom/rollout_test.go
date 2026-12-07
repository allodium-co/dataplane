package symptom

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/reconciler"
)

// rolloutCase is one kind of workload an agent upgrade must reach: the spec
// that asks for it, the Deployment and container that run it, and the config
// field an upgrade changes, here its image.
type rolloutCase struct {
	spec               *clusterspec.ClusterSpec
	deployment         string
	container          string
	setImage           func(cfg *executor.Config, image string)
	oldImage, newImage string
	// configure, if not nil, sets any other agent config the case needs.
	configure func(cfg *executor.Config)
}

// Symptom: an agent upgrade changes what the agent renders for a workload,
// and the Spark cluster or warehouse the user already has never gets the new
// config: the agent created its resources once, when it was stopped, and
// never looks at them again. With a workload created by one agent, a second
// agent rendering a different image must bring the running workload onto
// that image by itself, through its real reconcile loop against a real API
// server. The control: once the workload runs the new config, further passes
// must leave it alone, because a workload whose config has not changed must
// never be restarted on every reconcile.
//
// envtest runs no controller manager, so no Deployment ever becomes ready
// and every workload reads as starting; the agent's check runs for any phase
// but stopped, so that is enough to see it.
func TestAgentUpgradeReachesRunningWorkloads(t *testing.T) {
	t.Run("spark cluster", func(t *testing.T) {
		rollout(t, rolloutCase{
			spec: &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{{
				ID: "sc-rollout-1", Name: "etl", ExecutorInstances: 1, ExecutorMemory: "1g",
			}}},
			deployment: "spark-sc-rollo",
			container:  "spark-sc-rollo",
			setImage:   func(cfg *executor.Config, image string) { cfg.SparkImage = image },
			oldImage:   "spark:old",
			newImage:   "spark:new",
		})
	})
	t.Run("warehouse", func(t *testing.T) {
		rollout(t, rolloutCase{
			spec: &clusterspec.ClusterSpec{Warehouses: []clusterspec.WarehouseSpec{{
				ID: "wh-rollout-1", Name: "analytics", Profile: "small", HeapSizeGb: 1, WorkerMode: "none",
			}}},
			deployment: "trino-wh-rollo",
			container:  "trino",
			setImage:   func(cfg *executor.Config, image string) { cfg.TrinoImage = image },
			oldImage:   "trino:old",
			newImage:   "trino:new",
		})
	})
}

func rollout(t *testing.T, tc rolloutCase) {
	store, ns := newSpecStore(t)
	k8s := k8stest.Client(t)
	ctx := timeout(t, 60*time.Second)
	if err := store.ApplySpec(ctx, tc.spec); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
	path := "/apis/apps/v1/namespaces/" + ns + "/deployments/" + tc.deployment

	stopA := runReconciler(t, newAgent(t, ns, store, tc, tc.oldImage).reconciler)
	waitForImage(ctx, t, k8s, path, tc.container, tc.oldImage, nil)
	stopA()

	b := newAgent(t, ns, store, tc, tc.newImage)
	runReconciler(t, b.reconciler)
	// The rollout takes two passes, a stop and then a start, and the resync is
	// 30s, so each poll asks for a pass rather than waiting for one.
	rolled, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	uid := waitForImage(rolled, t, k8s, path, tc.container, tc.newImage, b.reconciler.Trigger)

	for range 3 {
		b.pass(ctx, t)
	}
	dep, err := getDeployment(ctx, k8s, path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	if dep == nil {
		t.Fatalf("%s is gone after further passes with an unchanged config", tc.deployment)
	}
	if dep.Metadata.UID != uid {
		t.Fatalf("%s was recreated by a pass with an unchanged config: uid %s, then %s", tc.deployment, uid, dep.Metadata.UID)
	}
}

// agent is a reconciler wired as the agent binary wires it, on the test API
// server, with a store that counts its passes.
type agent struct {
	reconciler *app.Reconciler
	store      *countingStore
}

func newAgent(t *testing.T, ns string, store *reconciler.SpecStore, tc rolloutCase, image string) *agent {
	t.Helper()
	cfg := executor.Config{
		Namespace:   ns,
		CatalogName: "lakehouse",
		// What a Spark cluster refuses to start without. The Secrets are only
		// named in the pod specs, never read, so none is created.
		SparkServiceAccount:         "spark-driver",
		SparkExecutorServiceAccount: "spark-executor",
		SparkExecutorPriorityClass:  "allodium-spark-executor",
		S3CredentialsSecret:         executor.S3CredentialsSecret{Name: "object-store-credentials"},
		CatalogCredentialsSecret:    executor.CatalogCredentialsSecret{Name: "polaris-catalog-credentials"},
	}
	admitSpark(t, &cfg)
	tc.setImage(&cfg, image)
	if tc.configure != nil {
		tc.configure(&cfg)
	}
	counting := &countingStore{SpecStore: store}
	exec := executor.NewWithClient(cfg, k8stest.Client(t), nil)
	return &agent{
		reconciler: app.NewReconciler(app.ReconcilerConfig{AgentVersion: image}, counting, exec, nil),
		store:      counting,
	}
}

// pass asks for a reconcile and waits until one has started and the next
// has, so the first has finished.
func (a *agent) pass(ctx context.Context, t *testing.T) {
	t.Helper()
	for range 2 {
		before := a.store.gets.Load()
		tick := time.NewTicker(50 * time.Millisecond)
		for a.store.gets.Load() == before {
			a.reconciler.Trigger()
			select {
			case <-ctx.Done():
				tick.Stop()
				t.Fatalf("no reconcile pass after a trigger: %v", ctx.Err())
			case <-tick.C:
			}
		}
		tick.Stop()
	}
}

// countingStore is the production ClusterSpec store, counting the reads that
// start each reconcile pass.
type countingStore struct {
	*reconciler.SpecStore
	gets atomic.Int64
}

func (s *countingStore) Get(ctx context.Context) (*domain.ClusterSpec, error) {
	s.gets.Add(1)
	return s.SpecStore.Get(ctx)
}

// runReconciler runs r until the returned stop is called or the test ends,
// and waits for Run to return, so no agent outlives its turn or the API
// server.
func runReconciler(t *testing.T, r *app.Reconciler) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx)
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("Reconciler.Run did not return within 10s of its context being cancelled")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

type deployment struct {
	Metadata struct {
		UID string `json:"uid"`
	} `json:"metadata"`
	Spec struct {
		Template struct {
			Spec struct {
				Containers []struct {
					Name  string `json:"name"`
					Image string `json:"image"`
				} `json:"containers"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

func (d *deployment) image(container string) string {
	for _, c := range d.Spec.Template.Spec.Containers {
		if c.Name == container {
			return c.Image
		}
	}
	return ""
}

// getDeployment reads the Deployment at path, nil when it does not exist.
func getDeployment(ctx context.Context, k8s *k8sclient.Client, path string) (*deployment, error) {
	body, status, err := k8s.Get(ctx, path)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", status)
	}
	var d deployment
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// waitForImage polls the Deployment at path until container runs image, and
// returns the Deployment's UID then. trigger, if not nil, is called on every
// poll. It fails the test if ctx ends first.
func waitForImage(ctx context.Context, t *testing.T, k8s *k8sclient.Client, path, container, image string, trigger func()) string {
	t.Helper()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	last := "nothing read yet"
	for {
		if trigger != nil {
			trigger()
		}
		d, err := getDeployment(ctx, k8s, path)
		switch {
		case err != nil && ctx.Err() == nil:
			last = err.Error()
		case err != nil:
			// Cut short by the deadline: keep the last real observation.
		case d == nil:
			last = "no Deployment"
		case d.image(container) == image:
			return d.Metadata.UID
		default:
			last = "container " + container + " runs " + d.image(container)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s never ran %s: %v; last seen: %s", path, image, ctx.Err(), last)
		case <-tick.C:
		}
	}
}
