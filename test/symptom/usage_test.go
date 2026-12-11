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

	cpu, mem := templateBillableResources(t, template.Spec)
	if cpu != 2 {
		t.Fatalf("spark driver template billable CPU = %v, want 2 (DriverVCPUs limit)", cpu)
	}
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

func templateBillableResources(t *testing.T, spec map[string]any) (cpu, mem float64) {
	t.Helper()
	var s struct {
		Containers []struct {
			Resources struct {
				Requests map[string]resource.Quantity `json:"requests"`
				Limits   map[string]resource.Quantity `json:"limits"`
			} `json:"resources"`
		} `json:"containers"`
	}
	raw, _ := json.Marshal(spec)
	decodeInto(t, raw, &s)
	if len(s.Containers) == 0 {
		return 0, 0
	}
	primary := s.Containers[0]
	if q, ok := primary.Resources.Limits["cpu"]; ok && q.AsApproximateFloat64() > 0 {
		cpu = q.AsApproximateFloat64()
	} else if q, ok := primary.Resources.Requests["cpu"]; ok {
		cpu = q.AsApproximateFloat64()
	}
	if q, ok := primary.Resources.Requests["memory"]; ok {
		mem = q.AsApproximateFloat64() / bytesPerGiB
	}
	return cpu, mem
}

const (
	sizedWarehouseID  = "wh-sized-1"
	legacyWarehouseID = "wh-legacy-1"
)

func TestTrinoWarehouseReportsSizeVCPUAndEveryContainerHasCPULimit(t *testing.T) {
	ns, sizedCoord, sizedWorker, legacyCoord := startTrinoWarehouses(t)
	assertTrinoTemplateCPULimits(t, "sized coordinator", sizedCoord.Spec, "4")
	assertTrinoTemplateCPULimits(t, "sized worker", sizedWorker.Spec, "8")
	assertTrinoTemplateCPULimits(t, "legacy coordinator", legacyCoord.Spec, "2")

	k8s := k8stest.Client(t)
	ctx := timeout(t, 60*time.Second)
	runPod(ctx, t, k8s, ns, "sized-coord", sizedCoord.Metadata.Labels, sizedCoord.Spec)
	runPod(ctx, t, k8s, ns, "sized-worker-1", sizedWorker.Metadata.Labels, sizedWorker.Spec)
	runPod(ctx, t, k8s, ns, "sized-worker-2", sizedWorker.Metadata.Labels, sizedWorker.Spec)
	runPod(ctx, t, k8s, ns, "legacy-coord", legacyCoord.Metadata.Labels, legacyCoord.Spec)

	cp := agentpbtest.NewFakeControlPlane(t)
	runUsagePath(t, ns, cp)
	stream, err := cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	soon, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	frame, err := stream.WaitFor(soon, hasTrinoUsage(sizedWarehouseID, legacyWarehouseID))
	if err != nil {
		t.Fatalf("no usage report billed Trino warehouses within 15s: %v; last usage report: %s",
			err, lastUsage(stream.Received()))
	}

	wantTrinoResource(t, frame.Usage, sizedWarehouseID, "coordinator", "CPU", 4, 1)
	wantTrinoResource(t, frame.Usage, sizedWarehouseID, "coordinator", "MEMORY", 4.5, 1)
	wantTrinoResource(t, frame.Usage, sizedWarehouseID, "worker", "CPU", 16, 2)
	wantTrinoResource(t, frame.Usage, sizedWarehouseID, "worker", "MEMORY", 17, 2)
	wantTrinoResource(t, frame.Usage, legacyWarehouseID, "coordinator", "CPU", 2, 1)
	wantTrinoResource(t, frame.Usage, legacyWarehouseID, "coordinator", "MEMORY", 4.5, 1)
	if got := frame.Usage.UnattributedPods; got != 0 {
		t.Errorf("usage report counts %d unattributed pods, want 0", got)
	}
}

func startTrinoWarehouses(t *testing.T) (string, podTemplate, podTemplate, podTemplate) {
	t.Helper()
	store, ns := newSpecStore(t)
	ctx := timeout(t, 60*time.Second)
	spec := &clusterspec.ClusterSpec{Warehouses: []clusterspec.WarehouseSpec{
		{
			ID:                sizedWarehouseID,
			Name:              "analytics",
			Profile:           "md",
			HeapSizeGb:        4,
			VCPUs:             4,
			WorkerMode:        clusterspec.WorkerModeStatic,
			WorkerProfile:     "lg",
			WorkerHeapSizeGb:  8,
			WorkerVCPUs:       8,
			WorkerMaxReplicas: 2,
		},
		{
			ID:         legacyWarehouseID,
			Name:       "legacy",
			Profile:    "md",
			HeapSizeGb: 4,
			WorkerMode: clusterspec.WorkerModeNone,
		},
	}}
	if err := store.ApplySpec(ctx, spec); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
	cfg := executor.Config{
		Namespace:                ns,
		TrinoImage:               "trino:test",
		CatalogName:              "lakehouse",
		S3CredentialsSecret:      executor.S3CredentialsSecret{Name: "object-store-credentials"},
		CatalogCredentialsSecret: executor.CatalogCredentialsSecret{Name: "polaris-catalog-credentials"},
	}
	exec := executor.NewWithClient(cfg, k8stest.Client(t), nil)
	runReconciler(t, app.NewReconciler(app.ReconcilerConfig{AgentVersion: "test"}, store, exec, nil))

	base := "/apis/apps/v1/namespaces/" + ns + "/deployments/"
	sizedCoord := waitDeploymentTemplate(ctx, t, base+"trino-"+sizedWarehouseID[:8])
	sizedWorker := waitDeploymentTemplate(ctx, t, base+"trino-"+sizedWarehouseID[:8]+"-worker")
	legacyCoord := waitDeploymentTemplate(ctx, t, base+"trino-"+legacyWarehouseID[:8])
	return ns, sizedCoord, sizedWorker, legacyCoord
}

func waitDeploymentTemplate(ctx context.Context, t *testing.T, path string) podTemplate {
	t.Helper()
	var dep struct {
		Spec struct {
			Template podTemplate `json:"template"`
		} `json:"spec"`
	}
	decodeInto(t, waitForObject(ctx, t, k8stest.Client(t), path), &dep)
	return dep.Spec.Template
}

func assertTrinoTemplateCPULimits(t *testing.T, what string, spec map[string]any, wantTrinoCPU string) {
	t.Helper()
	var s struct {
		Containers []struct {
			Name      string `json:"name"`
			Resources struct {
				Requests map[string]string `json:"requests"`
				Limits   map[string]string `json:"limits"`
			} `json:"resources"`
		} `json:"containers"`
	}
	raw, _ := json.Marshal(spec)
	decodeInto(t, raw, &s)
	if len(s.Containers) == 0 {
		t.Fatalf("%s has no containers", what)
	}
	for _, c := range s.Containers {
		if c.Resources.Limits["cpu"] == "" {
			t.Errorf("%s container %q rendered without a CPU limit", what, c.Name)
		}
	}
	trino := s.Containers[0]
	if trino.Resources.Requests["cpu"] != wantTrinoCPU || trino.Resources.Limits["cpu"] != wantTrinoCPU {
		t.Errorf("%s trino CPU request=%q limit=%q, want %q for both",
			what, trino.Resources.Requests["cpu"], trino.Resources.Limits["cpu"], wantTrinoCPU)
	}
}

func hasTrinoUsage(sizedID, legacyID string) func(*agentpb.AgentMessage) bool {
	return func(m *agentpb.AgentMessage) bool {
		return m.Usage != nil &&
			findTrinoUsage(m.Usage, sizedID, "coordinator") != nil &&
			findTrinoUsage(m.Usage, sizedID, "worker") != nil &&
			findTrinoUsage(m.Usage, legacyID, "coordinator") != nil
	}
}

func findTrinoUsage(rep *agentpb.UsageReport, id, component string) *agentpb.WorkloadUsage {
	for i, w := range rep.Workloads {
		if w.WorkloadKind == "trino" && w.WorkloadID == id && w.Component == component {
			return &rep.Workloads[i]
		}
	}
	return nil
}

func wantTrinoResource(t *testing.T, rep *agentpb.UsageReport, id, component, rt string, total float64, replicas int) {
	t.Helper()
	w := findTrinoUsage(rep, id, component)
	if w == nil {
		t.Fatalf("usage report has no trino %s line for %s: %+v", component, id, rep.Workloads)
	}
	for _, r := range w.Resources {
		if r.ResourceType != rt {
			continue
		}
		if r.ReplicaCount != replicas || math.Abs(r.Quantity*float64(r.ReplicaCount)-total) > 1e-9 {
			t.Errorf("trino %s/%s %s = %v x %d replicas, want %v in total over %d",
				id, component, rt, r.Quantity, r.ReplicaCount, total, replicas)
		}
		return
	}
	t.Errorf("trino %s/%s has no %s line: %+v", id, component, rt, w.Resources)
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
