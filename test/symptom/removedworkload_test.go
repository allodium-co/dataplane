package symptom

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/reconciler"
)

// The workloads of the removal scenario. The agent names each one's objects
// after the first eight characters of its ID.
const (
	goneClusterID   = "sc-gone1-01"
	goneClusterName = "spark-sc-gone1"
	keptClusterID   = "sc-keep1-01"
	keptClusterName = "spark-sc-keep1"
	goneWarehouseID = "wh-gone1-01"
	goneWhName      = "trino-wh-gone1"
	keptWarehouseID = "wh-keep1-01"
	keptWhName      = "trino-wh-keep1"
)

// Symptom: a user deletes a Spark cluster or a warehouse whose pods never
// became ready (crash-looping, unschedulable, a bad image). The control plane
// removes it from the ClusterSpec, but the agent never tears it down: its
// Deployment, Service and ConfigMap stay, and its pods keep running on the
// customer's bill, while a healthy one is cleaned up fine. Through the
// agent's real reconcile loop and executor against a real API server, a
// never-ready Spark cluster and warehouse dropped from the spec must have
// their Deployment, Service and ConfigMap deleted and drop out of the status
// the control plane sees. The control: a Spark cluster and a warehouse that
// stay in the spec, just as far from ready, are left in place, not
// recreated, and still reported as starting.
//
// envtest runs no controller manager, so no Deployment ever becomes ready:
// every workload here is the never-ready case without the test writing any
// status.
func TestRemovedNeverReadyWorkloadIsTornDown(t *testing.T) {
	store, ns := newSpecStore(t)
	s := &removal{ctx: timeout(t, 60*time.Second), ns: ns, k8s: k8stest.Client(t), store: store}
	s.apply(t, true)
	a := newAgent(t, ns, store, rolloutCase{
		// One agent runs both kinds, so it renders both images; the image
		// newAgent is handed is only its version.
		setImage: func(cfg *executor.Config, _ string) {
			cfg.SparkImage = "spark:test"
			cfg.TrinoImage = "trino:test"
		},
	}, "agent:test")
	runReconciler(t, a.reconciler)
	a.pass(s.ctx, t)

	for _, path := range append(s.goneObjects(), s.keptDeployments()...) {
		waitForObject(s.ctx, t, s.k8s, path)
	}
	keptUIDs := map[string]string{}
	for _, path := range s.keptDeployments() {
		keptUIDs[path] = s.uid(t, path)
	}
	s.requireReported(t, goneClusterID, goneWarehouseID, keptClusterID, keptWarehouseID)

	// The user deletes one cluster and one warehouse.
	s.apply(t, false)
	for range 2 {
		a.pass(s.ctx, t)
	}

	for _, path := range s.goneObjects() {
		if s.exists(t, path) {
			t.Errorf("%s is still there after its workload was removed from the spec", path)
		}
	}
	for path, uid := range keptUIDs {
		if !s.exists(t, path) {
			t.Errorf("%s is gone, want the workload still in the spec left in place", path)
		} else if got := s.uid(t, path); got != uid {
			t.Errorf("%s was recreated: uid %s, then %s", path, uid, got)
		}
	}
	s.requireReported(t, keptClusterID, keptWarehouseID)
}

// removal is a namespace with a ClusterSpec the test writes as the control
// plane would.
type removal struct {
	ctx   context.Context
	ns    string
	k8s   *k8sclient.Client
	store *reconciler.SpecStore
}

// apply writes the spec with the two kept workloads, and the two the user
// later deletes when withGone is set.
func (s *removal) apply(t *testing.T, withGone bool) {
	t.Helper()
	cluster := func(id string) clusterspec.SparkClusterSpec {
		return clusterspec.SparkClusterSpec{ID: id, Name: id, ExecutorInstances: 1, ExecutorMemory: "1g"}
	}
	warehouse := func(id string) clusterspec.WarehouseSpec {
		return clusterspec.WarehouseSpec{ID: id, Name: id, Profile: "small", HeapSizeGb: 1, WorkerMode: "none"}
	}
	spec := &clusterspec.ClusterSpec{
		SparkClusters: []clusterspec.SparkClusterSpec{cluster(keptClusterID)},
		Warehouses:    []clusterspec.WarehouseSpec{warehouse(keptWarehouseID)},
	}
	if withGone {
		spec.SparkClusters = append(spec.SparkClusters, cluster(goneClusterID))
		spec.Warehouses = append(spec.Warehouses, warehouse(goneWarehouseID))
	}
	if err := s.store.ApplySpec(s.ctx, spec); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
}

// goneObjects is every object the removed cluster and warehouse run from.
func (s *removal) goneObjects() []string {
	return []string{
		s.path("apis/apps/v1", "deployments", goneClusterName),
		s.path("api/v1", "services", goneClusterName),
		s.path("api/v1", "configmaps", goneClusterName+"-conf"),
		s.path("apis/apps/v1", "deployments", goneWhName),
		s.path("api/v1", "services", goneWhName),
		s.path("api/v1", "configmaps", goneWhName+"-config"),
	}
}

func (s *removal) keptDeployments() []string {
	return []string{
		s.path("apis/apps/v1", "deployments", keptClusterName),
		s.path("apis/apps/v1", "deployments", keptWhName),
	}
}

func (s *removal) path(group, resource, name string) string {
	return "/" + group + "/namespaces/" + s.ns + "/" + resource + "/" + name
}

// exists reads the object at path once, and reports whether it exists.
func (s *removal) exists(t *testing.T, path string) bool {
	t.Helper()
	_, st, err := s.k8s.Get(s.ctx, path)
	if err != nil || (st != http.StatusOK && st != http.StatusNotFound) {
		t.Fatalf("GET %s: HTTP %d, %v", path, st, err)
	}
	return st == http.StatusOK
}

func (s *removal) uid(t *testing.T, path string) string {
	t.Helper()
	var obj struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(waitForObject(s.ctx, t, s.k8s, path), &obj); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return obj.Metadata.UID
}

// requireReported requires that what the agent last wrote for the control
// plane, the status its connector streams up, has exactly the Spark clusters
// and warehouses ids, each starting.
func (s *removal) requireReported(t *testing.T, ids ...string) {
	t.Helper()
	observed, err := s.store.ObservedStatus(s.ctx)
	if err != nil {
		t.Fatalf("ObservedStatus: %v", err)
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	got := map[string]clusterspec.Phase{}
	for _, c := range observed.SparkClusters {
		got[c.ID] = c.Phase
	}
	for _, w := range observed.Warehouses {
		got[w.ID] = w.Phase
	}
	for id, phase := range got {
		if !want[id] {
			t.Errorf("the agent still reports %s (%s), want it gone from the status", id, phase)
		}
	}
	for id := range want {
		if got[id] != clusterspec.PhaseStarting {
			t.Errorf("the agent reports %s as %q, want starting", id, got[id])
		}
	}
}
