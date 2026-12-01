package symptom

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
)

const (
	// starvedClusterID asks for two executors of two cores each, and the
	// other executors in the quota leave no CPU for either.
	starvedClusterID = "sc-starved-01"
	sparkStarvedName = "spark-sc-starv"
	// fitsClusterID is the control: its one executor exists.
	fitsClusterID = "sc-fitsok-01"
	sparkFitsName = "spark-sc-fitso"
	// tooBigClusterID asks for executors bigger than the whole quota.
	tooBigClusterID = "sc-toobig-01"
	sparkTooBigName = "spark-sc-toobi"
	// executorClass is the PriorityClass the agent under test puts on
	// executors and the quota is scoped to.
	executorClass = "allodium-spark-executor"
	// executorLimitMemory is the memory limit Spark gives a 1g executor:
	// 1024Mi plus its 384Mi minimum overhead.
	executorLimitMemory = "1408Mi"
)

// Symptom: the tenant's Spark executor quota refuses a cluster's executors,
// and the user sees "Spark Connect ready" while every query waits forever.
// The quota refuses an executor at admission, so there is no Pod and no
// Event, the driver still becomes ready, and the agent reported the cluster
// as running with no reason. Through the agent's real reconcile loop and
// executor against a real API server, with the agent configured with a small
// quota (4 CPU), a ready cluster with no executors whose next one the quota
// has no room for, because other drivers' executors use all its CPU, must be
// reported as starting with a message naming the executor quota; and a
// cluster whose single executor needs more CPU than the whole quota must be
// reported as error naming the quota, without a driver ever being created.
// The control: a ready cluster whose one executor exists is running with no
// message, against the same quota.
//
// envtest has no kubelet, scheduler, controller manager or quota controller,
// so the test creates the driver and executor pods with the owner references
// and labels Spark puts on them, writes their phase and the Deployments'
// readiness as the kubelet and the Deployment controller would, and creates
// no ResourceQuota: the agent only knows the quota's limits from its config.
func TestSparkClusterStarvedByExecutorQuotaIsReported(t *testing.T) {
	store, ns := newSpecStore(t)
	ctx := timeout(t, 60*time.Second)
	k8s := k8stest.Client(t)
	spec := &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{
		{ID: starvedClusterID, Name: "etl", ExecutorInstances: 2, ExecutorCores: 2, ExecutorMemory: "1g"},
		{ID: fitsClusterID, Name: "adhoc", ExecutorInstances: 1, ExecutorCores: 1, ExecutorMemory: "1g"},
		{ID: tooBigClusterID, Name: "huge", ExecutorInstances: 1, ExecutorCores: 64, ExecutorMemory: "1g"},
	}}
	if err := store.ApplySpec(ctx, spec); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
	a := newAgent(t, ns, store, rolloutCase{
		setImage: func(cfg *executor.Config, image string) { cfg.SparkImage = image },
		configure: func(cfg *executor.Config) {
			cfg.SparkExecutorQuota = executor.SparkExecutorQuota{
				Pods: 20, CPU: resource.MustParse("4"), Memory: resource.MustParse("16Gi"),
			}
		},
	}, "spark:test")
	runReconciler(t, a.reconciler)

	q := quotaCluster{ctx: ctx, ns: ns, k8s: k8s}
	for _, name := range []string{sparkStarvedName, sparkFitsName} {
		waitForObject(ctx, t, k8s, q.deployment(name))
	}
	ensurePriorityClass(ctx, t, k8s, executorClass)

	q.createPod(t, sparkStarvedName+"-0", driverLabels(starvedClusterID), nil, "Running")
	fitsDriver := q.createPod(t, sparkFitsName+"-0", driverLabels(fitsClusterID), nil, "Running")
	// A driver of a cluster outside this spec, standing in for the tenant's
	// other Spark work, and its three executors, which with the control's
	// one use the quota's 4 CPU.
	otherDriver := q.createPod(t, "spark-other-0", map[string]string{"app": "other-spark"}, nil, "Running")
	q.createExecutor(t, "fits-exec-1", fitsDriver, "Running")
	q.createExecutor(t, "other-exec-1", otherDriver, "Running")
	q.createExecutor(t, "other-exec-2", otherDriver, "Running")
	q.createExecutor(t, "other-exec-3", otherDriver, "Pending")
	for _, name := range []string{sparkStarvedName, sparkFitsName} {
		patchStatus(ctx, t, k8s, q.deployment(name), map[string]any{
			"replicas": 1, "updatedReplicas": 1, "readyReplicas": 1, "availableReplicas": 1,
		})
	}

	for range 2 {
		a.pass(ctx, t)
	}
	reported := (&sparkClusters{ctx: ctx, store: store}).reported
	if got := reported(t, starvedClusterID); got.Phase != clusterspec.PhaseStarting ||
		!strings.Contains(got.Message, "executor quota") || !strings.Contains(got.Message, "0 of 2 executors") {
		t.Errorf("the agent reports the starved cluster as %+v, want starting with a message naming the executor quota", got)
	}
	if got := reported(t, fitsClusterID); got.Phase != clusterspec.PhaseRunning || got.Message != "" {
		t.Errorf("the agent reports the cluster whose executor exists as %+v, want running with no message", got)
	}
	if got := reported(t, tooBigClusterID); got.Phase != clusterspec.PhaseError || !strings.Contains(got.Message, "executor quota") {
		t.Errorf("the agent reports the cluster bigger than the quota as %+v, want error naming the executor quota", got)
	}
	if _, status, err := k8s.Get(ctx, q.deployment(sparkTooBigName)); err != nil || status != http.StatusNotFound {
		t.Errorf("GET the too-big cluster's driver Deployment: HTTP %d, %v; want 404, no driver ever created", status, err)
	}
}

// quotaCluster creates the pods the kubelet and Spark would in the test's
// namespace.
type quotaCluster struct {
	ctx context.Context
	ns  string
	k8s *k8sclient.Client
}

func (q quotaCluster) deployment(name string) string {
	return "/apis/apps/v1/namespaces/" + q.ns + "/deployments/" + name
}

// driverLabels are the labels the agent's Deployment gives a cluster's
// driver pods.
func driverLabels(clusterID string) map[string]string {
	return map[string]string{"app": "spark-cluster", "cluster-id": clusterID, "managed-by": "platform-agent"}
}

// createPod creates a pod named name with labels and one container, plus
// spec when not nil, writes phase as its status, and returns its UID.
func (q quotaCluster) createPod(t *testing.T, name string, labels map[string]string, spec map[string]any, phase string) string {
	t.Helper()
	return q.createPodWithMeta(t, map[string]any{"name": name, "labels": labels}, spec, phase)
}

// createExecutor creates an executor pod as a driver creates one: labelled
// spark-role=executor, owned by the driver pod with driverUID alone,
// carrying the executor class, with one core and a 1g executor's memory as
// its requests and limits.
func (q quotaCluster) createExecutor(t *testing.T, name, driverUID, phase string) {
	t.Helper()
	resources := map[string]string{"cpu": "1", "memory": executorLimitMemory}
	q.createPodWithMeta(t, map[string]any{
		"name":   name,
		"labels": map[string]string{"spark-role": "executor"},
		"ownerReferences": []map[string]any{{
			"apiVersion": "v1", "kind": "Pod", "name": "driver", "uid": driverUID,
		}},
	}, map[string]any{
		"priorityClassName": executorClass,
		"containers": []map[string]any{{
			"name": "spark-kubernetes-executor", "image": "spark:test",
			"resources": map[string]any{"requests": resources, "limits": resources},
		}},
	}, phase)
}

func (q quotaCluster) createPodWithMeta(t *testing.T, metadata, spec map[string]any, phase string) string {
	t.Helper()
	if spec == nil {
		spec = map[string]any{"containers": []map[string]any{{"name": "main", "image": "spark:test"}}}
	}
	pods := "/api/v1/namespaces/" + q.ns + "/pods"
	createObject(q.ctx, t, q.k8s, pods, map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": metadata, "spec": spec})
	name, _ := metadata["name"].(string)
	patchStatus(q.ctx, t, q.k8s, pods+"/"+name, map[string]any{"phase": phase})
	var pod struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(waitForObject(q.ctx, t, q.k8s, pods+"/"+name), &pod); err != nil {
		t.Fatalf("decode pod %s: %v", name, err)
	}
	return pod.Metadata.UID
}

// ensurePriorityClass creates the cluster-scoped PriorityClass the executor
// pods name, as the chart does, since the API server refuses a pod naming a
// class that does not exist. It removes it when the test ends if it created
// it.
func ensurePriorityClass(ctx context.Context, t *testing.T, k8s *k8sclient.Client, name string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass",
		"metadata": map[string]any{"name": name}, "value": 0, "preemptionPolicy": "Never",
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	const classes = "/apis/scheduling.k8s.io/v1/priorityclasses"
	status, err := k8s.Post(ctx, classes, body)
	switch {
	case err != nil:
		t.Fatalf("POST PriorityClass %s: %v", name, err)
	case status == http.StatusCreated:
		t.Cleanup(func() { _ = k8s.Delete(context.Background(), classes+"/"+name) })
	case status != http.StatusConflict:
		t.Fatalf("POST PriorityClass %s: HTTP %d", name, status)
	}
}
