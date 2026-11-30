package symptom

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/reconciler"
)

const (
	// brokenClusterID is the Spark cluster each subtest breaks; its driver
	// Deployment and container are named sparkBrokenName, as the agent names
	// them after the ID.
	brokenClusterID = "sc-broken-01"
	sparkBrokenName = "spark-sc-broke"
	// steadyClusterID is the control: a cluster nothing is wrong with, whose
	// driver has simply not become ready yet.
	steadyClusterID = "sc-steady-01"
	sparkSteadyName = "spark-sc-stead"
	// containerWrote stands for anything the driver container wrote into its
	// own status, which must never reach the control plane.
	containerWrote = "PLANTED-container-wrote-this"
)

// Symptom: a user's Spark cluster whose driver keeps crashing, or never
// becomes ready, is reported to the control plane as starting forever, so the
// user sees a spinner instead of an error. The customer does not operate the
// Kubernetes underneath, so the reported status is all they see. Through the
// agent's real reconcile loop and executor against a real API server, a
// cluster whose driver pod the kubelet reports in CrashLoopBackOff after
// several short runs, or whose Deployment passed its progress deadline, must
// be reported as error with the kubelet's or the Deployment controller's
// reason, and nothing the container wrote. The control: a second cluster
// whose driver crashed twice at startup and is running again, not yet ready,
// is still starting, and the broken
// cluster is left in place for the kubelet to keep retrying, never deleted.
//
// envtest has no kubelet and no controller manager, so the test creates the
// driver pod and writes the pod's and the Deployment's status as they would.
func TestBrokenSparkClusterIsReportedAsError(t *testing.T) {
	t.Run("crash-looping driver", func(t *testing.T) {
		s := startSparkClusters(t)
		s.createDriverPod(t, brokenClusterID, sparkBrokenName, map[string]any{
			"name": sparkBrokenName, "image": "spark:test", "imageID": "", "ready": false,
			"restartCount": 4,
			"state": map[string]any{"waiting": map[string]string{
				"reason": "CrashLoopBackOff", "message": containerWrote,
			}},
			"lastState": shortRun(containerWrote),
		})

		s.requireBrokenReported(t, func(message string) bool {
			return strings.Contains(message, "restarted 4 times") && strings.Contains(message, "Error (exit code 3)")
		})
	})

	t.Run("progress deadline exceeded", func(t *testing.T) {
		s := startSparkClusters(t)
		patchStatus(s.ctx, t, s.k8s, s.deployment(sparkBrokenName), map[string]any{
			"readyReplicas": 0,
			"conditions": []map[string]string{{
				"type": "Progressing", "status": "False", "reason": "ProgressDeadlineExceeded", "message": containerWrote,
			}},
		})

		s.requireBrokenReported(t, func(message string) bool {
			return strings.Contains(message, "progress deadline")
		})
	})
}

// sparkClusters is a broken and a steady Spark cluster the control plane
// asked for, created by the agent's real wiring and reconciled by it.
type sparkClusters struct {
	ctx   context.Context
	ns    string
	k8s   *k8sclient.Client
	store *reconciler.SpecStore
	agent *agent
	// brokenUID is the broken cluster's driver Deployment before it broke.
	brokenUID string
}

// startSparkClusters applies a spec with both clusters, runs an agent until
// it has created their driver Deployments, and checks that both read as
// starting before anything is broken.
func startSparkClusters(t *testing.T) *sparkClusters {
	t.Helper()
	store, ns := newSpecStore(t)
	s := &sparkClusters{ctx: timeout(t, 60*time.Second), ns: ns, k8s: k8stest.Client(t), store: store}
	spec := &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{
		{ID: brokenClusterID, Name: "etl", ExecutorInstances: 1, ExecutorMemory: "1g"},
		{ID: steadyClusterID, Name: "adhoc", ExecutorInstances: 1, ExecutorMemory: "1g"},
	}}
	if err := store.ApplySpec(s.ctx, spec); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
	s.agent = newAgent(t, ns, store, rolloutCase{
		setImage: func(cfg *executor.Config, image string) { cfg.SparkImage = image },
	}, "spark:test")
	runReconciler(t, s.agent.reconciler)

	var dep struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(waitForObject(s.ctx, t, s.k8s, s.deployment(sparkBrokenName)), &dep); err != nil {
		t.Fatalf("decode %s: %v", sparkBrokenName, err)
	}
	s.brokenUID = dep.Metadata.UID
	// The steady driver has crashed twice at startup and is running again,
	// short of the restarts that make a crash loop: a dependency that was
	// briefly unreachable, which must read as starting, not as broken.
	s.createDriverPod(t, steadyClusterID, sparkSteadyName, map[string]any{
		"name": sparkSteadyName, "image": "spark:test", "imageID": "", "ready": false,
		"restartCount": 2,
		"state": map[string]any{"running": map[string]string{
			"startedAt": time.Now().Add(-5 * time.Second).UTC().Format(time.RFC3339),
		}},
		"lastState": shortRun(""),
	})
	s.agent.pass(s.ctx, t)
	for _, id := range []string{brokenClusterID, steadyClusterID} {
		if got := s.reported(t, id); got.Phase != clusterspec.PhaseStarting {
			t.Fatalf("before anything broke, the agent reports %s as %+v, want starting", id, got)
		}
	}
	return s
}

// createDriverPod creates the cluster's driver pod, named after name and
// labelled as the agent's Deployment labels it, and writes the status its
// kubelet would report for its one container.
func (s *sparkClusters) createDriverPod(t *testing.T, clusterID, name string, container map[string]any) {
	t.Helper()
	pods := "/api/v1/namespaces/" + s.ns + "/pods"
	createObject(s.ctx, t, s.k8s, pods, map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": name + "-0", "labels": map[string]string{
			"app": "spark-cluster", "cluster-id": clusterID, "managed-by": "platform-agent",
		}},
		"spec": map[string]any{"containers": []map[string]any{{"name": name, "image": "spark:test"}}},
	})
	patchStatus(s.ctx, t, s.k8s, pods+"/"+name+"-0", map[string]any{
		"phase":             "Running",
		"conditions":        []map[string]string{{"type": "Ready", "status": "False", "reason": "ContainersNotReady"}},
		"containerStatuses": []map[string]any{container},
	})
}

// shortRun is a container's lastState after a run that exited with Error
// (exit code 3) five seconds after it started, a few seconds ago, carrying
// message as what the container wrote.
func shortRun(message string) map[string]any {
	finished := time.Now().Add(-10 * time.Second)
	terminated := map[string]any{
		"reason": "Error", "exitCode": 3,
		"startedAt":  finished.Add(-5 * time.Second).UTC().Format(time.RFC3339),
		"finishedAt": finished.UTC().Format(time.RFC3339),
	}
	if message != "" {
		terminated["message"] = message
	}
	return map[string]any{"terminated": terminated}
}

func (s *sparkClusters) deployment(name string) string {
	return "/apis/apps/v1/namespaces/" + s.ns + "/deployments/" + name
}

// requireBrokenReported runs passes on what the test broke and requires the
// broken cluster in error with a message describing it, the steady one
// still starting, nothing the container wrote anywhere in the observed
// status, and the broken cluster's Deployment the one it started with.
func (s *sparkClusters) requireBrokenReported(t *testing.T, describes func(message string) bool) {
	t.Helper()
	for range 2 {
		s.agent.pass(s.ctx, t)
	}
	if got := s.reported(t, brokenClusterID); got.Phase != clusterspec.PhaseError || !describes(got.Message) {
		t.Fatalf("the agent reports the broken cluster as %+v, want error saying why", got)
	}
	if got := s.reported(t, steadyClusterID); got.Phase != clusterspec.PhaseStarting {
		t.Fatalf("the agent reports the steady cluster as %+v, want starting", got)
	}
	observed, err := s.store.ObservedStatus(s.ctx)
	if err != nil {
		t.Fatalf("ObservedStatus: %v", err)
	}
	if raw, _ := json.Marshal(observed); strings.Contains(string(raw), containerWrote) {
		t.Fatalf("the observed status carries text the container wrote: %s", raw)
	}
	body := waitForObject(s.ctx, t, s.k8s, s.deployment(sparkBrokenName))
	if !strings.Contains(string(body), `"uid":"`+s.brokenUID+`"`) {
		t.Fatalf("the broken cluster's Deployment was recreated, want it left in place: %s", body)
	}
}

// reported is the cluster's status in what the agent last wrote for the
// control plane, the status its connector streams up.
func (s *sparkClusters) reported(t *testing.T, id string) clusterspec.SparkClusterStatus {
	t.Helper()
	observed, err := s.store.ObservedStatus(s.ctx)
	if err != nil {
		t.Fatalf("ObservedStatus: %v", err)
	}
	for _, c := range observed.SparkClusters {
		if c.ID == id {
			return c
		}
	}
	return clusterspec.SparkClusterStatus{}
}

// patchStatus merges status into the status of the object at path, as its
// kubelet or controller would write it.
func patchStatus(ctx context.Context, t *testing.T, k8s *k8sclient.Client, path string, status map[string]any) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"status": status})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := k8s.Patch(ctx, path+"/status", body); err != nil {
		t.Fatalf("patch status %s: %v", path, err)
	}
}
