package symptom

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/allodium-co/contract/agentpb"
	"github.com/allodium-co/contract/agentpbtest"
	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/connector"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/usagebuffer"
	"github.com/allodium-co/dataplane/internal/usagereporter"
)

const (
	usageClusterID      = "sc-usage-1"
	sparkDriverSA       = "spark-driver"
	sparkExecutorSA     = "spark-executor"
	sparkExecutorImage  = "spark:test"
	sparkExecutorRole   = "executor"
	bytesPerGiB         = 1 << 30
	usageSampleInterval = 200 * time.Millisecond
)

// Symptom: a user's Spark cluster runs unbilled. The control plane asks for a
// Spark cluster, the agent starts it, its driver and the executors the driver
// creates run, and every usage report the control plane receives from the
// agent still has no Spark lines. Through the agent's real reconcile loop and
// its real usage path — reporter, durable buffer and connector — against a
// real API server and a fake control plane, the reports must bill the
// cluster's driver at the requests the agent gave it, and its executors at
// their summed requests, each attributed to the cluster by its owner
// reference to the driver pod. The control: an executor no driver owns, left
// running from an older install, is not billed.
//
// envtest runs no controllers and no kubelet, so the test plays them: it
// creates the driver pod from the Deployment the agent rendered, creates the
// executors as Spark would, and marks every pod Running and Ready.
func TestSparkClusterIsBilled(t *testing.T) {
	ns, template := startSparkCluster(t)
	k8s := k8stest.Client(t)
	ctx := timeout(t, 60*time.Second)
	for _, sa := range []string{sparkDriverSA, sparkExecutorSA} {
		createObject(ctx, t, k8s, "/api/v1/namespaces/"+ns+"/serviceaccounts",
			map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": sa}})
	}

	driverUID := runPod(ctx, t, k8s, ns, "driver", template.Metadata.Labels, template.Spec)
	owner := map[string]any{"apiVersion": "v1", "kind": "Pod", "name": "driver", "uid": driverUID, "controller": true}
	runPod(ctx, t, k8s, ns, "exec-1", executorPodLabels(), executorPodSpec("1", "2Gi"), owner)
	runPod(ctx, t, k8s, ns, "exec-2", executorPodLabels(), executorPodSpec("2", "4Gi"), owner)
	runPod(ctx, t, k8s, ns, "exec-unowned", executorPodLabels(), executorPodSpec("4", "8Gi"))

	cp := agentpbtest.NewFakeControlPlane(t)
	runUsagePath(t, ns, cp)
	stream, err := cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	soon, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	frame, err := stream.WaitFor(soon, hasSparkUsage(usageClusterID))
	if err != nil {
		t.Fatalf("no usage report billed Spark cluster %s within 15s: %v; last usage report: %s",
			usageClusterID, err, lastUsage(stream.Received()))
	}

	cpu, mem := templateRequests(t, template.Spec)
	driver := usageLine(t, frame.Usage, "driver")
	wantResource(t, driver, "CPU", cpu, 1)
	wantResource(t, driver, "MEMORY", mem, 1)
	// The two owned executors only: 1+2 vCPU, 2+4 GiB. The unowned one would
	// make it three replicas.
	executors := usageLine(t, frame.Usage, "executor")
	wantResource(t, executors, "CPU", 3, 2)
	wantResource(t, executors, "MEMORY", 6, 2)
	// Only the unowned executor is unattributed: the driver and the executors
	// it owns are billed, not counted.
	if got := frame.Usage.UnattributedPods; got != 1 {
		t.Errorf("usage report counts %d unattributed pods, want 1 (the unowned executor)", got)
	}
}

// Symptom: compute runs that the agent bills to nobody, and nobody hears of
// it. An executor pod that no driver owns runs in the agent's namespace; the
// reporter cannot attribute it, so it is never billed, and the count of such
// pods only reached the agent's log. Through the agent's real usage path —
// reporter, durable buffer and connector — against a real API server and a
// fake control plane, the usage report the control plane receives must count
// that pod, so the control plane can alert on it, and must still not bill it.
func TestUnattributedPodIsReported(t *testing.T) {
	ns := k8stest.Namespace(t)
	k8s := k8stest.Client(t)
	ctx := timeout(t, 60*time.Second)
	createObject(ctx, t, k8s, "/api/v1/namespaces/"+ns+"/serviceaccounts",
		map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": sparkExecutorSA}})
	runPod(ctx, t, k8s, ns, "exec-unowned", executorPodLabels(), executorPodSpec("4", "8Gi"))

	cp := agentpbtest.NewFakeControlPlane(t)
	runUsagePath(t, ns, cp)
	stream, err := cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	soon, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	frame, err := stream.WaitFor(soon, func(m *agentpb.AgentMessage) bool { return m.Usage != nil })
	if err != nil {
		t.Fatalf("no usage report within 15s: %v", err)
	}
	if got := frame.Usage.UnattributedPods; got != 1 {
		t.Errorf("usage report counts %d unattributed pods, want 1 (the unowned executor)", got)
	}
	if len(frame.Usage.Workloads) != 0 {
		t.Errorf("the unowned executor was billed: %+v", frame.Usage.Workloads)
	}
}

// podTemplate is the part of the driver Deployment's pod template a pod is
// created from.
type podTemplate struct {
	Metadata struct {
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec map[string]any `json:"spec"`
}

// startSparkCluster has the control plane ask for a Spark cluster and runs
// the agent's reconciler until it has created the driver Deployment, and
// returns the namespace and that Deployment's pod template.
func startSparkCluster(t *testing.T) (string, podTemplate) {
	t.Helper()
	store, ns := newSpecStore(t)
	ctx := timeout(t, 60*time.Second)
	spec := &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{{
		ID: usageClusterID, Name: "etl", ExecutorInstances: 2, DriverVCPUs: 2, DriverMemoryGB: 3,
	}}}
	if err := store.ApplySpec(ctx, spec); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
	cfg := executor.Config{
		Namespace:                   ns,
		SparkImage:                  sparkExecutorImage,
		SparkServiceAccount:         sparkDriverSA,
		SparkExecutorServiceAccount: sparkExecutorSA,
		SparkExecutorPriorityClass:  "allodium-spark-executor",
		CatalogName:                 "lakehouse",
		// What a cluster refuses to start without. The Secrets are only named
		// in the pod spec, never read, so none is created.
		S3CredentialsSecret:      executor.S3CredentialsSecret{Name: "object-store-credentials"},
		CatalogCredentialsSecret: executor.CatalogCredentialsSecret{Name: "polaris-catalog-credentials"},
	}
	admitSpark(t, &cfg)
	exec := executor.NewWithClient(cfg, k8stest.Client(t), nil)
	runReconciler(t, app.NewReconciler(app.ReconcilerConfig{AgentVersion: "test"}, store, exec, nil))

	path := "/apis/apps/v1/namespaces/" + ns + "/deployments/spark-" + usageClusterID[:8]
	var dep struct {
		Spec struct {
			Template podTemplate `json:"template"`
		} `json:"spec"`
	}
	decodeInto(t, waitForObject(ctx, t, k8stest.Client(t), path), &dep)
	return ns, dep.Spec.Template
}

// executorPodLabels are the labels the admission policy makes Spark put on
// every pod a driver creates.
func executorPodLabels() map[string]string {
	return map[string]string{"spark-role": sparkExecutorRole, "spark-app-name": "etl"}
}

// executorPodSpec is an executor pod as Spark builds it, requesting cpu and
// mem.
func executorPodSpec(cpu, mem string) map[string]any {
	return map[string]any{
		"serviceAccountName":           sparkExecutorSA,
		"automountServiceAccountToken": false,
		"containers": []map[string]any{{
			"name":      "spark-kubernetes-executor",
			"image":     sparkExecutorImage,
			"resources": map[string]any{"requests": map[string]any{"cpu": cpu, "memory": mem}},
		}},
	}
}

// runPod creates a pod as a controller would and marks it Running and Ready
// as its kubelet would, and returns its UID.
func runPod(ctx context.Context, t *testing.T, k8s *k8sclient.Client, ns, name string, labels map[string]string, spec map[string]any, owners ...map[string]any) string {
	t.Helper()
	meta := map[string]any{"name": name, "labels": labels}
	if len(owners) > 0 {
		meta["ownerReferences"] = owners
	}
	pods := "/api/v1/namespaces/" + ns + "/pods"
	createObject(ctx, t, k8s, pods, map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec})
	status, _ := json.Marshal(map[string]any{"status": map[string]any{
		"phase":      "Running",
		"conditions": []map[string]any{{"type": "Ready", "status": "True"}},
	}})
	if err := k8s.Patch(ctx, pods+"/"+name+"/status", status); err != nil {
		t.Fatalf("mark pod %s Running/Ready: %v", name, err)
	}
	var pod struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	decodeInto(t, waitForObject(ctx, t, k8s, pods+"/"+name), &pod)
	return pod.Metadata.UID
}

func createObject(ctx context.Context, t *testing.T, k8s *k8sclient.Client, path string, obj map[string]any) {
	t.Helper()
	body, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if st, err := k8s.Post(ctx, path, body); err != nil || st != http.StatusCreated {
		t.Fatalf("POST %s: HTTP %d, %v", path, st, err)
	}
}

// runUsagePath wires the agent's usage path as production does — reporter
// sampling into the durable buffer, the connector draining it to the control
// plane — and runs it until the test ends.
func runUsagePath(t *testing.T, ns string, cp *agentpbtest.FakeControlPlane) {
	t.Helper()
	buf, err := usagebuffer.Open(t.TempDir() + "/usage.db")
	if err != nil {
		t.Fatalf("open usage buffer: %v", err)
	}
	reporter := usagereporter.New(usagereporter.Config{
		Namespace: ns, AgentID: "agent-1", WorkspaceID: "ws-1", Region: "eu-se-1", Interval: usageSampleInterval,
	}, k8stest.Client(t))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		reporter.RunSampler(ctx, buf.Append)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		if err := buf.Close(); err != nil {
			t.Errorf("close usage buffer: %v", err)
		}
	})
	// The connector replays what is buffered as soon as its stream opens and
	// then polls every few seconds; a sample already waiting is delivered at
	// once.
	waitBuffered(t, buf)
	runAgent(t, connector.New(cp.Addr(), "agent-1", "ws-1", "", "test", false, nil, buf, nil, nil))
}

// waitBuffered waits until buf holds a sample.
func waitBuffered(t *testing.T, buf *usagebuffer.Buffer) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for buf.Len() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the reporter buffered no usage sample within 10s")
		}
		time.Sleep(usageSampleInterval / 4)
	}
}

// hasSparkUsage matches a usage report that bills both components of Spark
// cluster id.
func hasSparkUsage(id string) func(*agentpb.AgentMessage) bool {
	return func(m *agentpb.AgentMessage) bool {
		return m.Usage != nil && findUsage(m.Usage, id, "driver") != nil && findUsage(m.Usage, id, "executor") != nil
	}
}

func findUsage(rep *agentpb.UsageReport, id, component string) *agentpb.WorkloadUsage {
	for i, w := range rep.Workloads {
		if w.WorkloadID == id && w.WorkloadKind == "spark" && w.Component == component {
			return &rep.Workloads[i]
		}
	}
	return nil
}

func usageLine(t *testing.T, rep *agentpb.UsageReport, component string) *agentpb.WorkloadUsage {
	t.Helper()
	w := findUsage(rep, usageClusterID, component)
	if w == nil {
		t.Fatalf("usage report has no spark %s line for %s: %+v", component, usageClusterID, rep.Workloads)
	}
	return w
}

// wantResource checks that w bills rt at a summed request of total over
// replicas pods.
func wantResource(t *testing.T, w *agentpb.WorkloadUsage, rt string, total float64, replicas int) {
	t.Helper()
	for _, r := range w.Resources {
		if r.ResourceType != rt {
			continue
		}
		if r.ReplicaCount != replicas || math.Abs(r.Quantity*float64(r.ReplicaCount)-total) > 1e-9 {
			t.Errorf("spark %s %s = %v x %d replicas, want %v in total over %d", w.Component, rt, r.Quantity, r.ReplicaCount, total, replicas)
		}
		return
	}
	t.Errorf("spark %s has no %s line: %+v", w.Component, rt, w.Resources)
}

// templateRequests sums the CPU (vCPU) and memory (GiB) requests of every
// container in a pod spec.
func templateRequests(t *testing.T, spec map[string]any) (cpu, mem float64) {
	t.Helper()
	var s struct {
		Containers []struct {
			Resources struct {
				Requests map[string]resource.Quantity `json:"requests"`
			} `json:"resources"`
		} `json:"containers"`
	}
	raw, _ := json.Marshal(spec)
	decodeInto(t, raw, &s)
	for _, c := range s.Containers {
		if q, ok := c.Resources.Requests["cpu"]; ok {
			cpu += q.AsApproximateFloat64()
		}
		if q, ok := c.Resources.Requests["memory"]; ok {
			mem += q.AsApproximateFloat64() / bytesPerGiB
		}
	}
	return cpu, mem
}

// lastUsage renders the workloads of the newest usage report among frames,
// and how many usage reports there were, for a failure message.
func lastUsage(frames []*agentpb.AgentMessage) string {
	var last *agentpb.UsageReport
	n := 0
	for _, f := range frames {
		if f.Usage != nil {
			last, n = f.Usage, n+1
		}
	}
	if last == nil {
		return "none received"
	}
	b, _ := json.Marshal(last.Workloads)
	return fmt.Sprintf("workloads %s (of %d usage reports received)", b, n)
}
