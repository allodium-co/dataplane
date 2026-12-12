package usagereporter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/contract/agentpb"

	"github.com/allodium-co/dataplane/internal/domain"
)

// fakeK8s answers the reporter's two pod lists: body, status and err for the
// list of the agent's own pods, executors for the Spark executor list. It
// records every path it was asked for, in order.
type fakeK8s struct {
	body   []byte
	status int
	err    error
	// executors answers the executor list; nil is an empty list.
	executors *fakeResponse
	gotURLs   []string
}

type fakeResponse struct {
	body   []byte
	status int
	err    error
}

func (f *fakeK8s) Get(_ context.Context, path string) ([]byte, int, error) {
	f.gotURLs = append(f.gotURLs, path)
	if !strings.HasSuffix(path, "labelSelector="+executorSelector) {
		return f.body, f.status, f.err
	}
	if f.executors == nil {
		return []byte(`{"items":[]}`), http.StatusOK, nil
	}
	return f.executors.body, f.executors.status, f.executors.err
}

// podListJSON builds a k8s PodList body from a compact spec.
func podListJSON(t *testing.T, pods []map[string]any) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"items": pods})
	if err != nil {
		t.Fatalf("marshal pods: %v", err)
	}
	return body
}

func mkPod(labels map[string]string, phase, ready string, cpu, mem string) map[string]any {
	return map[string]any{
		"metadata": map[string]any{"labels": labels},
		"spec": map[string]any{
			"containers": []map[string]any{
				{"resources": map[string]any{"requests": map[string]any{"cpu": cpu, "memory": mem}}},
			},
		},
		"status": map[string]any{
			"phase":      phase,
			"conditions": []map[string]any{{"type": "Ready", "status": ready}},
		},
	}
}

// mkMultiPod is mkPod with one container per {cpu, mem} request pair, for pods
// that run sidecars.
func mkMultiPod(labels map[string]string, phase, ready string, requests ...[2]string) map[string]any {
	p := mkPod(labels, phase, ready, "", "")
	containers := make([]map[string]any, 0, len(requests))
	for _, r := range requests {
		containers = append(containers,
			map[string]any{"resources": map[string]any{"requests": map[string]any{"cpu": r[0], "memory": r[1]}}})
	}
	p["spec"] = map[string]any{"containers": containers}
	return p
}

// toolLabels are the labels the executor stamps on a tool session pod.
func toolLabels(sessionID, tool string) map[string]string {
	return map[string]string{
		domain.ToolSessionLabelApp:       domain.ToolSessionAppValue,
		domain.ToolSessionLabelManagedBy: domain.ToolSessionManagedByValue,
		domain.ToolSessionLabelID:        sessionID,
		domain.ToolSessionLabelTool:      tool,
		domain.ToolSessionLabelVolume:    "tool-" + tool + "-0123456789",
	}
}

func newReporter(k8s k8sGetter) *Reporter {
	r := New(Config{Namespace: "tenant-x", AgentID: "agent-1", WorkspaceID: "ws-1", Region: "eu-se-1"}, k8s)
	r.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
	return r
}

func findWorkload(rep *agentpb.UsageReport, id, comp string) *agentpb.WorkloadUsage {
	for i := range rep.Workloads {
		if rep.Workloads[i].WorkloadID == id && rep.Workloads[i].Component == comp {
			return &rep.Workloads[i]
		}
	}
	return nil
}

func resQty(w *agentpb.WorkloadUsage, rt string) (float64, int, bool) {
	for _, r := range w.Resources {
		if r.ResourceType == rt {
			return r.Quantity, r.ReplicaCount, true
		}
	}
	return 0, 0, false
}

func TestSample_TrinoCoordinatorAndAutoscaledWorkers(t *testing.T) {
	pods := []map[string]any{
		// coordinator: 1 pod, 1 vCPU, 2Gi
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "managed-by": "platform-agent"},
			"Running", "True", "1", "2Gi"),
		// three Running/Ready workers (KEDA scaled), 500m + 1Gi each
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "role": "worker", "managed-by": "platform-agent"},
			"Running", "True", "500m", "1Gi"),
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "role": "worker", "managed-by": "platform-agent"},
			"Running", "True", "500m", "1Gi"),
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "role": "worker", "managed-by": "platform-agent"},
			"Running", "True", "500m", "1Gi"),
		// a fourth worker that is NOT ready — must be excluded from the billed count
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "role": "worker", "managed-by": "platform-agent"},
			"Running", "False", "500m", "1Gi"),
		// a pending worker — also excluded
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "role": "worker", "managed-by": "platform-agent"},
			"Pending", "False", "500m", "1Gi"),
	}
	r := newReporter(&fakeK8s{body: podListJSON(t, pods), status: http.StatusOK})

	rep, err := r.Sample(context.Background())
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}

	coord := findWorkload(rep, "wh-1", "coordinator")
	if coord == nil {
		t.Fatal("no coordinator workload")
	}
	if q, n, ok := resQty(coord, "CPU"); !ok || q != 1 || n != 1 {
		t.Errorf("coordinator CPU = %v x %d, want 1 x 1", q, n)
	}
	if q, n, ok := resQty(coord, "MEMORY"); !ok || q != 2 || n != 1 {
		t.Errorf("coordinator MEMORY = %v x %d, want 2 x 1", q, n)
	}

	worker := findWorkload(rep, "wh-1", "worker")
	if worker == nil {
		t.Fatal("no worker workload")
	}
	// Only the 3 Running/Ready workers count — not the NotReady or Pending ones.
	if q, n, ok := resQty(worker, "CPU"); !ok || q != 0.5 || n != 3 {
		t.Errorf("worker CPU = %v x %d, want 0.5 x 3", q, n)
	}
	if q, n, ok := resQty(worker, "MEMORY"); !ok || q != 1 || n != 3 {
		t.Errorf("worker MEMORY = %v x %d, want 1 x 3", q, n)
	}
}

func TestSample_FrameFields(t *testing.T) {
	pods := []map[string]any{
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "managed-by": "platform-agent"},
			"Running", "True", "2", "4Gi"),
	}
	r := newReporter(&fakeK8s{body: podListJSON(t, pods), status: http.StatusOK})

	rep, err := r.Sample(context.Background())
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}
	if rep.AgentID != "agent-1" || rep.WorkspaceID != "ws-1" || rep.Region != "eu-se-1" {
		t.Errorf("frame identity fields wrong: %+v", rep)
	}
	if rep.IntervalSecs != 60 {
		t.Errorf("IntervalSecs = %d, want 60", rep.IntervalSecs)
	}
	if rep.SampleID != "agent-1:1700000000" {
		t.Errorf("SampleID = %q, want stable agent-1:1700000000", rep.SampleID)
	}
	if wl := findWorkload(rep, "wh-1", "coordinator"); wl == nil || wl.WorkloadKind != "trino" {
		t.Fatalf("trino workload missing/wrong: %+v", rep.Workloads)
	}
}

func TestSample_IgnoresUnrecognisedPods(t *testing.T) {
	pods := []map[string]any{
		// no billable labels → skipped
		mkPod(map[string]string{"app": "some-customer-thing", "managed-by": "platform-agent"},
			"Running", "True", "8", "16Gi"),
	}
	r := newReporter(&fakeK8s{body: podListJSON(t, pods), status: http.StatusOK})
	rep, err := r.Sample(context.Background())
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}
	if len(rep.Workloads) != 0 {
		t.Errorf("expected no billable workloads, got %+v", rep.Workloads)
	}
}

func TestSample_ToolSessionBilled(t *testing.T) {
	pods := []map[string]any{
		mkMultiPod(toolLabels("ts-1", "marimo"), "Running", "True",
			[2]string{"1", "2Gi"}, [2]string{"250m", "512Mi"}),
	}
	r := newReporter(&fakeK8s{body: podListJSON(t, pods), status: http.StatusOK})

	rep, err := r.Sample(context.Background())
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}
	if len(rep.Workloads) != 1 {
		t.Fatalf("workloads = %+v, want exactly one", rep.Workloads)
	}
	wl := findWorkload(rep, "ts-1", "marimo")
	if wl == nil || wl.WorkloadKind != "tool" {
		t.Fatalf("tool workload missing/wrong: %+v", rep.Workloads)
	}
	if q, n, ok := resQty(wl, "CPU"); !ok || q != 1 || n != 1 {
		t.Errorf("tool CPU = %v x %d, want 1 x 1", q, n)
	}
	if q, n, ok := resQty(wl, "MEMORY"); !ok || q != 2 || n != 1 {
		t.Errorf("tool MEMORY = %v x %d, want 2 x 1", q, n)
	}
}

// Only a Running/Ready tool pod reserves capacity we charge for, and a pod that
// names no session cannot be attributed to one.
func TestSample_ToolSessionNotBilled(t *testing.T) {
	noID := toolLabels("", "marimo")
	delete(noID, domain.ToolSessionLabelID)
	cases := map[string]map[string]any{
		"not ready":        mkPod(toolLabels("ts-1", "marimo"), "Running", "False", "1", "2Gi"),
		"pending":          mkPod(toolLabels("ts-1", "marimo"), "Pending", "False", "1", "2Gi"),
		"no session id":    mkPod(noID, "Running", "True", "1", "2Gi"),
		"empty session id": mkPod(toolLabels("", "marimo"), "Running", "True", "1", "2Gi"),
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			r := newReporter(&fakeK8s{body: podListJSON(t, []map[string]any{p}), status: http.StatusOK})
			rep, err := r.Sample(context.Background())
			if err != nil {
				t.Fatalf("Sample: %v", err)
			}
			if len(rep.Workloads) != 0 {
				t.Errorf("expected no billable workloads, got %+v", rep.Workloads)
			}
		})
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name               string
		labels             map[string]string
		id, kind, compWant string
	}{
		{"trino coordinator", map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1"}, "wh-1", "trino", "coordinator"},
		{"trino worker", map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "role": "worker"}, "wh-1", "trino", "worker"},
		{"trino by warehouse-id alone", map[string]string{"warehouse-id": "wh-9"}, "wh-9", "trino", "coordinator"},
		{"trino by app alone", map[string]string{"app": "trino-warehouse"}, "", "trino", "coordinator"},
		{"spark driver", sparkDriverLabels("sc-9"), "sc-9", "spark", "driver"},
		{"spark-cluster app without cluster id", map[string]string{"app": "spark-cluster", "managed-by": "platform-agent"}, "", "", ""},
		{"cluster id without spark-cluster app", map[string]string{"app": "other", "cluster-id": "sc-1"}, "", "", ""},
		{"spark executor labels", executorLabels(), "", "", ""},
		{"tool session", toolLabels("ts-1", "marimo"), "ts-1", "tool", "marimo"},
		{"component is whichever tool the session runs", toolLabels("ts-2", "some-other-tool"), "ts-2", "tool", "some-other-tool"},
		{"tool session without id", map[string]string{"app": "tool-session", "tool": "marimo"}, "", "", ""},
		{"session id without tool-session app", map[string]string{"app": "other", "tool-session-id": "ts-1"}, "", "", ""},
		{"unrecognised", map[string]string{"app": "some-customer-thing"}, "", "", ""},
		{"no labels", nil, "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, kind, comp := classify(tc.labels)
			if id != tc.id || kind != tc.kind || comp != tc.compWant {
				t.Errorf("classify(%v) = (%q, %q, %q), want (%q, %q, %q)",
					tc.labels, id, kind, comp, tc.id, tc.kind, tc.compWant)
			}
		})
	}
}

func TestParseCPU(t *testing.T) {
	cases := map[string]float64{"500m": 0.5, "1": 1, "2000m": 2, "250m": 0.25, "": 0, "bogus": 0}
	for in, want := range cases {
		if got := parseCPU(in); got != want {
			t.Errorf("parseCPU(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestParseMemGiB(t *testing.T) {
	cases := map[string]float64{
		"2Gi":        2,
		"512Mi":      0.5,
		"1024Mi":     1,
		"1Gi":        1,
		"1073741824": 1, // plain bytes
	}
	for in, want := range cases {
		if got := parseMemGiB(in); math.Abs(got-want) > 1e-9 {
			t.Errorf("parseMemGiB(%q) = %v, want %v", in, got, want)
		}
	}
}

// ALL-145: an idle agent (no billable workloads observed) must still buffer a
// sample every interval — that empty report is the "agent last seen"
// heartbeat, so RunSampler must not skip it.
func TestRunSampler_DeliversEmptyReportAsHeartbeat(t *testing.T) {
	r := New(Config{
		Namespace: "tenant-x", AgentID: "agent-1", WorkspaceID: "ws-1", Region: "eu-se-1",
		Interval: 10 * time.Millisecond,
	}, &fakeK8s{body: podListJSON(t, nil), status: http.StatusOK})

	var mu sync.Mutex
	var got []*agentpb.UsageReport
	sink := func(rep *agentpb.UsageReport) error {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, rep)
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	r.RunSampler(ctx, sink)

	mu.Lock()
	defer mu.Unlock()
	if len(got) == 0 {
		t.Fatal("RunSampler delivered no reports for an idle cluster, want at least one heartbeat")
	}
	for _, rep := range got {
		if len(rep.Workloads) != 0 {
			t.Errorf("expected empty-workload heartbeat report, got %+v", rep.Workloads)
		}
	}
}

// T6: the JSON codec round-trips a Usage frame on the AgentMessage envelope.
func TestUsageFrameRoundTrips(t *testing.T) {
	r := newReporter(&fakeK8s{
		body:   podListJSON(t, []map[string]any{mkPod(map[string]string{"warehouse-id": "wh-9"}, "Running", "True", "1", "1Gi")}),
		status: http.StatusOK,
	})
	rep, _ := r.Sample(context.Background())
	data, err := json.Marshal(&agentpb.AgentMessage{Usage: rep})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back agentpb.AgentMessage
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.Usage == nil || back.Status != nil || back.Observed != nil {
		t.Fatalf("envelope routing wrong: %s", data)
	}
	if len(back.Usage.Workloads) != 1 || back.Usage.Workloads[0].WorkloadID != "wh-9" {
		t.Errorf("round-trip lost workload: %s", data)
	}
}

func TestSample_ListPodsGetError(t *testing.T) {
	r := newReporter(&fakeK8s{err: errors.New("dial tcp: connection refused")})
	_, err := r.Sample(context.Background())
	if err == nil || !strings.Contains(err.Error(), "list pods") {
		t.Fatalf("Sample err = %v, want wrapped \"list pods\" error", err)
	}
}

func TestSample_ListPodsNonOKStatus(t *testing.T) {
	r := newReporter(&fakeK8s{body: []byte(`{}`), status: http.StatusForbidden})
	_, err := r.Sample(context.Background())
	if err == nil || !strings.Contains(err.Error(), "list pods: HTTP 403") {
		t.Fatalf("Sample err = %v, want \"list pods: HTTP 403\"", err)
	}
}

func TestSample_ListPodsBadJSON(t *testing.T) {
	r := newReporter(&fakeK8s{body: []byte("not json"), status: http.StatusOK})
	_, err := r.Sample(context.Background())
	if err == nil || !strings.Contains(err.Error(), "decode pods") {
		t.Fatalf("Sample err = %v, want wrapped \"decode pods\" error", err)
	}
}

// A billable pod that declares no CPU/memory requests at all contributes no
// resource lines, so the whole workload is skipped — nothing to bill.
func TestSample_PodWithNoRequestsSkipped(t *testing.T) {
	pods := []map[string]any{
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-2", "managed-by": "platform-agent"},
			"Running", "True", "", ""),
	}
	r := newReporter(&fakeK8s{body: podListJSON(t, pods), status: http.StatusOK})
	rep, err := r.Sample(context.Background())
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}
	if len(rep.Workloads) != 0 {
		t.Errorf("expected workload with no requests to be skipped, got %+v", rep.Workloads)
	}
}

// Pins the full UsageReport shape for a mixed pod list — several workloads,
// replicas, non-ready and unrecognised pods, a billable pod without requests,
// and a Spark cluster whose executors differ in size next to one no driver
// owns — so a future refactor of Sample cannot silently change what crosses
// the gRPC channel to the control plane (docs/TRUST-BOUNDARY.md).
func TestSample_FullReportPinnedForMixedPodList(t *testing.T) {
	pods := []map[string]any{
		// coordinator: 1 pod, 1 vCPU, 2Gi
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "managed-by": "platform-agent"},
			"Running", "True", "1", "2Gi"),
		// two Running/Ready workers, 500m + 1Gi each
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "role": "worker", "managed-by": "platform-agent"},
			"Running", "True", "500m", "1Gi"),
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "role": "worker", "managed-by": "platform-agent"},
			"Running", "True", "500m", "1Gi"),
		// not ready — excluded
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "role": "worker", "managed-by": "platform-agent"},
			"Running", "False", "500m", "1Gi"),
		// pending — excluded
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "role": "worker", "managed-by": "platform-agent"},
			"Pending", "False", "500m", "1Gi"),
		// unrecognised workload — no billable labels, not billed, counted unattributed
		mkPod(map[string]string{"app": "some-customer-thing", "managed-by": "platform-agent"},
			"Running", "True", "8", "16Gi"),
		// billable but declares no requests — group formed, then dropped
		mkPod(map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-2", "managed-by": "platform-agent"},
			"Running", "True", "", ""),
		// tool session: tool container + sidecar, requests summed
		mkMultiPod(toolLabels("ts-1", "marimo"), "Running", "True",
			[2]string{"1", "2Gi"}, [2]string{"250m", "512Mi"}),
		// not-ready tool session — excluded
		mkPod(toolLabels("ts-2", "marimo"), "Running", "False", "1", "2Gi"),
		// Spark driver
		withUID(mkPod(sparkDriverLabels("sc-1"), "Running", "True", "250m", "2Gi"), "driver-uid"),
	}
	executors := []map[string]any{
		ownedBy(mkPod(executorLabels(), "Running", "True", "1", "2Gi"), "v1", "Pod", "driver-uid"),
		ownedBy(mkPod(executorLabels(), "Running", "True", "2", "4Gi"), "v1", "Pod", "driver-uid"),
		// owned by no driver — never billed, counted unattributed
		mkPod(executorLabels(), "Running", "True", "8", "16Gi"),
	}
	r := newReporter(&fakeK8s{
		body: podListJSON(t, pods), status: http.StatusOK,
		executors: &fakeResponse{body: podListJSON(t, executors), status: http.StatusOK},
	})

	rep, err := r.Sample(context.Background())
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}

	want := &agentpb.UsageReport{
		SampleID:     "agent-1:1700000000",
		AgentID:      "agent-1",
		WorkspaceID:  "ws-1",
		Region:       "eu-se-1",
		ObservedAt:   time.Unix(1_700_000_000, 0).UTC(),
		IntervalSecs: 60,
		// The running unrecognised agent pod and the unowned executor.
		UnattributedPods: 2,
		Workloads: []agentpb.WorkloadUsage{
			{
				WorkloadID: "wh-1", WorkloadKind: "trino", Component: "coordinator",
				Resources: []agentpb.ResourceUsage{
					{ResourceType: "CPU", Quantity: 1, Unit: "vcpu", ReplicaCount: 1},
					{ResourceType: "MEMORY", Quantity: 2, Unit: "gib", ReplicaCount: 1},
				},
			},
			{
				WorkloadID: "wh-1", WorkloadKind: "trino", Component: "worker",
				Resources: []agentpb.ResourceUsage{
					{ResourceType: "CPU", Quantity: 0.5, Unit: "vcpu", ReplicaCount: 2},
					{ResourceType: "MEMORY", Quantity: 1, Unit: "gib", ReplicaCount: 2},
				},
			},
			{
				WorkloadID: "ts-1", WorkloadKind: "tool", Component: "marimo",
				Resources: []agentpb.ResourceUsage{
					{ResourceType: "CPU", Quantity: 1, Unit: "vcpu", ReplicaCount: 1},
					{ResourceType: "MEMORY", Quantity: 2, Unit: "gib", ReplicaCount: 1},
				},
			},
			{
				WorkloadID: "sc-1", WorkloadKind: "spark", Component: "driver",
				Resources: []agentpb.ResourceUsage{
					{ResourceType: "CPU", Quantity: 0.25, Unit: "vcpu", ReplicaCount: 1},
					{ResourceType: "MEMORY", Quantity: 2, Unit: "gib", ReplicaCount: 1},
				},
			},
			{
				WorkloadID: "sc-1", WorkloadKind: "spark", Component: "executor",
				Resources: []agentpb.ResourceUsage{
					{ResourceType: "CPU", Quantity: 1.5, Unit: "vcpu", ReplicaCount: 2},
					{ResourceType: "MEMORY", Quantity: 3, Unit: "gib", ReplicaCount: 2},
				},
			},
		},
	}
	if !reflect.DeepEqual(rep, want) {
		t.Errorf("Sample report mismatch:\n got  %+v\n want %+v", rep, want)
	}
}

// sparkDriverLabels are the labels the executor stamps on a Spark cluster's
// driver Deployment, and so on its pod.
func sparkDriverLabels(clusterID string) map[string]string {
	return map[string]string{"app": "spark-cluster", "cluster-id": clusterID, "managed-by": "platform-agent"}
}

// executorLabels are labels a driver puts on an executor. They are tenant
// written, so they carry a cluster's name to show attribution ignores them.
func executorLabels() map[string]string {
	return map[string]string{"spark-role": "executor", "spark-app-name": "sc-1", "spark-app-selector": "spark-123"}
}

func withUID(p map[string]any, uid string) map[string]any {
	p["metadata"].(map[string]any)["uid"] = uid
	return p
}

// ownedBy gives p one owner reference per uid, each of apiVersion and kind.
func ownedBy(p map[string]any, apiVersion, kind string, uids ...string) map[string]any {
	refs := make([]map[string]any, 0, len(uids))
	for _, uid := range uids {
		refs = append(refs, map[string]any{
			"apiVersion": apiVersion, "kind": kind, "name": "owner-" + uid, "uid": uid, "controller": true,
		})
	}
	p["metadata"].(map[string]any)["ownerReferences"] = refs
	return p
}

// sampleSpark runs one sample over managed (the agent's own pods) and
// executors (the executor list) and returns the report and the unattributed
// count it carries.
func sampleSpark(t *testing.T, managed, executors []map[string]any) (*agentpb.UsageReport, int) {
	t.Helper()
	r := newReporter(&fakeK8s{
		body: podListJSON(t, managed), status: http.StatusOK,
		executors: &fakeResponse{body: podListJSON(t, executors), status: http.StatusOK},
	})
	rep, err := r.Sample(context.Background())
	if err != nil {
		t.Fatalf("sample: %v", err)
	}
	return rep, rep.UnattributedPods
}

// wantLine fails the test unless w has a line for rt of quantity q over n
// replicas.
func wantLine(t *testing.T, w *agentpb.WorkloadUsage, rt string, q float64, n int) {
	t.Helper()
	got, gotN, ok := resQty(w, rt)
	if !ok || math.Abs(got-q) > 1e-9 || gotN != n {
		t.Errorf("%s/%s %s = %v x %d (present %v), want %v x %d", w.WorkloadID, w.Component, rt, got, gotN, ok, q, n)
	}
}

// A running Spark cluster bills its driver by the agent's labels and its
// executors, whatever their sizes, through their owner reference to that
// driver: one line per component and resource, quantity × replicas being the
// component's summed request.
func TestSample_SparkClusterBilled(t *testing.T) {
	managed := []map[string]any{
		withUID(mkPod(sparkDriverLabels("sc-1"), "Running", "True", "500m", "2Gi"), "driver-uid"),
	}
	executors := []map[string]any{
		ownedBy(mkPod(executorLabels(), "Running", "True", "1", "4Gi"), "v1", "Pod", "driver-uid"),
		ownedBy(mkPod(executorLabels(), "Running", "True", "2", "8Gi"), "v1", "Pod", "driver-uid"),
	}
	rep, unattributed := sampleSpark(t, managed, executors)

	if unattributed != 0 {
		t.Errorf("unattributed = %d, want 0", unattributed)
	}
	if len(rep.Workloads) != 2 {
		t.Fatalf("workloads = %+v, want a driver and an executor line", rep.Workloads)
	}
	driver := findWorkload(rep, "sc-1", "driver")
	if driver == nil || driver.WorkloadKind != "spark" {
		t.Fatalf("spark driver missing/wrong: %+v", rep.Workloads)
	}
	wantLine(t, driver, "CPU", 0.5, 1)
	wantLine(t, driver, "MEMORY", 2, 1)
	exec := findWorkload(rep, "sc-1", "executor")
	if exec == nil || exec.WorkloadKind != "spark" {
		t.Fatalf("spark executors missing/wrong: %+v", rep.Workloads)
	}
	wantLine(t, exec, "CPU", 1.5, 2)
	wantLine(t, exec, "MEMORY", 6, 2)
}

// An executor is billed only through exactly one owner reference to a pod the
// agent created as a Spark driver. Any other executor holding capacity is
// counted as unattributed and never billed, even when its tenant-written
// labels name the cluster.
func TestSample_UnattributableExecutorNotBilled(t *testing.T) {
	driver := withUID(mkPod(sparkDriverLabels("sc-1"), "Running", "True", "500m", "2Gi"), "driver-uid")
	notADriver := withUID(mkPod(toolLabels("ts-1", "marimo"), "Running", "True", "1", "1Gi"), "tool-uid")
	running := func() map[string]any { return mkPod(executorLabels(), "Running", "True", "4", "8Gi") }
	cases := map[string]map[string]any{
		"no owner":                         running(),
		"owner is no pod listed":           ownedBy(running(), "v1", "Pod", "unknown-uid"),
		"owner is an agent pod not driver": ownedBy(running(), "v1", "Pod", "tool-uid"),
		"two owners, one the driver":       ownedBy(running(), "v1", "Pod", "driver-uid", "unknown-uid"),
		"owner kind is not Pod":            ownedBy(running(), "apps/v1", "ReplicaSet", "driver-uid"),
		"owner kind Pod in another group":  ownedBy(running(), "example.com/v1", "Pod", "driver-uid"),
	}
	for name, executor := range cases {
		t.Run(name, func(t *testing.T) {
			rep, unattributed := sampleSpark(t, []map[string]any{driver, notADriver}, []map[string]any{executor})
			if unattributed != 1 {
				t.Errorf("unattributed = %d, want 1", unattributed)
			}
			if w := findWorkload(rep, "sc-1", "executor"); w != nil {
				t.Errorf("unattributable executor billed: %+v", w)
			}
			if findWorkload(rep, "sc-1", "driver") == nil {
				t.Errorf("driver not billed: %+v", rep.Workloads)
			}
		})
	}
}

// A driver that is not Ready — crash-looping, or still starting — is not
// billed itself, but the executors it owns hold capacity while they run, so
// they are.
func TestSample_ExecutorOfNotReadyDriverBilled(t *testing.T) {
	drivers := map[string]map[string]any{
		"crash-looping": mkPod(sparkDriverLabels("sc-1"), "Running", "False", "500m", "2Gi"),
		"pending":       mkPod(sparkDriverLabels("sc-1"), "Pending", "False", "500m", "2Gi"),
	}
	for name, driver := range drivers {
		t.Run(name, func(t *testing.T) {
			executor := ownedBy(mkPod(executorLabels(), "Running", "True", "1", "4Gi"), "v1", "Pod", "driver-uid")
			rep, unattributed := sampleSpark(t, []map[string]any{withUID(driver, "driver-uid")}, []map[string]any{executor})
			if unattributed != 0 {
				t.Errorf("unattributed = %d, want 0", unattributed)
			}
			if w := findWorkload(rep, "sc-1", "driver"); w != nil {
				t.Errorf("not-ready driver billed: %+v", w)
			}
			exec := findWorkload(rep, "sc-1", "executor")
			if exec == nil {
				t.Fatalf("executor of a not-ready driver not billed: %+v", rep.Workloads)
			}
			wantLine(t, exec, "CPU", 1, 1)
			wantLine(t, exec, "MEMORY", 4, 1)
		})
	}
}

// An executor that is not Running/Ready holds no capacity we charge for, so
// it is neither billed nor counted, attributable or not.
func TestSample_NotReadyExecutorNeitherBilledNorCounted(t *testing.T) {
	driver := withUID(mkPod(sparkDriverLabels("sc-1"), "Running", "True", "500m", "2Gi"), "driver-uid")
	executors := []map[string]any{
		ownedBy(mkPod(executorLabels(), "Pending", "False", "1", "4Gi"), "v1", "Pod", "driver-uid"),
		ownedBy(mkPod(executorLabels(), "Running", "False", "1", "4Gi"), "v1", "Pod", "driver-uid"),
		mkPod(executorLabels(), "Pending", "False", "1", "4Gi"),
	}
	rep, unattributed := sampleSpark(t, []map[string]any{driver}, executors)
	if unattributed != 0 {
		t.Errorf("unattributed = %d, want 0", unattributed)
	}
	if w := findWorkload(rep, "sc-1", "executor"); w != nil {
		t.Errorf("not-ready executor billed: %+v", w)
	}
}

// One of the agent's own pods that no classifier recognises is not billed;
// when it runs it is counted as unattributed, since the agent creates nothing
// it does not bill for.
func TestSample_UnrecognisedAgentPodCounted(t *testing.T) {
	managed := []map[string]any{
		mkPod(map[string]string{"app": "some-customer-thing", "managed-by": "platform-agent"}, "Running", "True", "8", "16Gi"),
		mkPod(map[string]string{"app": "some-customer-thing", "managed-by": "platform-agent"}, "Pending", "False", "8", "16Gi"),
	}
	rep, unattributed := sampleSpark(t, managed, nil)
	if unattributed != 1 {
		t.Errorf("unattributed = %d, want 1 (the running one)", unattributed)
	}
	if len(rep.Workloads) != 0 {
		t.Errorf("unrecognised pod billed: %+v", rep.Workloads)
	}
}

// A pod returned by both lists is taken once, as the agent's own pod.
func TestSample_PodInBothListsTakenOnce(t *testing.T) {
	driver := withUID(mkPod(sparkDriverLabels("sc-1"), "Running", "True", "500m", "2Gi"), "driver-uid")
	rep, unattributed := sampleSpark(t, []map[string]any{driver}, []map[string]any{driver})
	if unattributed != 0 {
		t.Errorf("unattributed = %d, want 0", unattributed)
	}
	w := findWorkload(rep, "sc-1", "driver")
	if w == nil {
		t.Fatalf("driver not billed: %+v", rep.Workloads)
	}
	wantLine(t, w, "CPU", 0.5, 1)
}

// The agent's own pods are listed before the executors, so an executor's
// driver is already known when the executor is read, and both lists are of
// the agent's namespace only.
func TestSample_ListsAgentPodsThenExecutorsInItsNamespace(t *testing.T) {
	f := &fakeK8s{body: podListJSON(t, nil), status: http.StatusOK}
	if _, err := newReporter(f).Sample(context.Background()); err != nil {
		t.Fatalf("Sample: %v", err)
	}
	want := []string{
		"/api/v1/namespaces/tenant-x/pods?labelSelector=managed-by=platform-agent",
		"/api/v1/namespaces/tenant-x/pods?labelSelector=spark-role=executor",
	}
	if !reflect.DeepEqual(f.gotURLs, want) {
		t.Errorf("paths read = %q, want %q", f.gotURLs, want)
	}
}

func TestSample_ExecutorListFails(t *testing.T) {
	cases := map[string]*fakeResponse{
		"get error": {err: errors.New("dial tcp: connection refused")},
		"non-OK":    {body: []byte(`{}`), status: http.StatusForbidden},
		"bad JSON":  {body: []byte("not json"), status: http.StatusOK},
	}
	for name, resp := range cases {
		t.Run(name, func(t *testing.T) {
			r := newReporter(&fakeK8s{body: podListJSON(t, nil), status: http.StatusOK, executors: resp})
			_, err := r.Sample(context.Background())
			if err == nil || !strings.Contains(err.Error(), executorSelector) {
				t.Fatalf("Sample err = %v, want an error naming %s", err, executorSelector)
			}
		})
	}
}

// Replicas of one group that differ in size report their mean request with
// the replica count, so quantity × replicas is the group's summed request.
func TestSample_MixedSizeGroupReportsMeanTimesReplicas(t *testing.T) {
	worker := map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "role": "worker", "managed-by": "platform-agent"}
	managed := []map[string]any{
		mkPod(worker, "Running", "True", "250m", "1Gi"),
		mkPod(worker, "Running", "True", "1", "2Gi"),
		mkPod(worker, "Running", "True", "1750m", "6Gi"),
	}
	rep, _ := sampleSpark(t, managed, nil)
	w := findWorkload(rep, "wh-1", "worker")
	if w == nil {
		t.Fatalf("worker group missing: %+v", rep.Workloads)
	}
	for rt, sum := range map[string]float64{"CPU": 3, "MEMORY": 9} {
		q, n, ok := resQty(w, rt)
		if !ok || n != 3 || math.Abs(q*float64(n)-sum) > 1e-9 {
			t.Errorf("%s = %v x %d, want quantity x 3 replicas = %v", rt, q, n, sum)
		}
	}
}

// Identical replicas report their own request exactly, not one rounded by
// summing and dividing.
func TestSample_IdenticalReplicasReportExactRequest(t *testing.T) {
	worker := map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "role": "worker", "managed-by": "platform-agent"}
	managed := []map[string]any{
		mkPod(worker, "Running", "True", "100m", "1Gi"),
		mkPod(worker, "Running", "True", "100m", "1Gi"),
		mkPod(worker, "Running", "True", "100m", "1Gi"),
	}
	rep, _ := sampleSpark(t, managed, nil)
	if q, n, _ := resQty(findWorkload(rep, "wh-1", "worker"), "CPU"); q != 0.1 || n != 3 {
		t.Errorf("CPU = %v x %d, want exactly 0.1 x 3", q, n)
	}
}

// captureLogs routes slog to a buffer for the rest of the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// Every sample logs its unattributed count, a warning when it is not zero and
// the debug line otherwise, and the report handed to the sink carries it.
func TestSampleOnce_LogsUnattributedCount(t *testing.T) {
	cases := []struct {
		name      string
		executors []map[string]any
		wantCount int
		want      []string
		wantNot   string
	}{
		{
			name:      "an executor no driver owns",
			executors: []map[string]any{mkPod(executorLabels(), "Running", "True", "1", "1Gi")},
			wantCount: 1,
			want:      []string{"level=WARN", "unattributed_pods=1", "level=DEBUG"},
		},
		{
			name:    "every pod attributed",
			want:    []string{"level=DEBUG", "unattributed_pods=0"},
			wantNot: "level=WARN",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			r := newReporter(&fakeK8s{
				body: podListJSON(t, nil), status: http.StatusOK,
				executors: &fakeResponse{body: podListJSON(t, tc.executors), status: http.StatusOK},
			})
			var got []*agentpb.UsageReport
			r.sampleOnce(context.Background(), func(rep *agentpb.UsageReport) error {
				got = append(got, rep)
				return nil
			})
			if len(got) != 1 || len(got[0].Workloads) != 0 || got[0].UnattributedPods != tc.wantCount {
				t.Fatalf("sink got %+v, want one report with no workloads and %d unattributed pods", got, tc.wantCount)
			}
			for _, w := range tc.want {
				if !strings.Contains(logs.String(), w) {
					t.Errorf("logs lack %q:\n%s", w, logs)
				}
			}
			if tc.wantNot != "" && strings.Contains(logs.String(), tc.wantNot) {
				t.Errorf("logs hold %q:\n%s", tc.wantNot, logs)
			}
		})
	}
}

// A failed sample is logged and nothing reaches the sink; a failed append is
// logged instead of the buffered line.
func TestSampleOnce_Failures(t *testing.T) {
	t.Run("sample fails", func(t *testing.T) {
		logs := captureLogs(t)
		r := newReporter(&fakeK8s{err: errors.New("dial tcp: connection refused")})
		r.sampleOnce(context.Background(), func(*agentpb.UsageReport) error {
			t.Error("sink called for a failed sample")
			return nil
		})
		if !strings.Contains(logs.String(), "sample failed") {
			t.Errorf("logs lack the failed sample:\n%s", logs)
		}
	})
	t.Run("append fails", func(t *testing.T) {
		logs := captureLogs(t)
		r := newReporter(&fakeK8s{body: podListJSON(t, nil), status: http.StatusOK})
		r.sampleOnce(context.Background(), func(*agentpb.UsageReport) error { return errors.New("disk full") })
		if !strings.Contains(logs.String(), "buffer append failed") || strings.Contains(logs.String(), "buffered usage sample") {
			t.Errorf("logs do not show only the failed append:\n%s", logs)
		}
	})
}

func TestSample_CPUUsesLimitWithRequestFallbackAndIgnoresSidecars(t *testing.T) {
	trinoCoord := map[string]any{
		"metadata": map[string]any{"labels": map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-1", "managed-by": "platform-agent"}},
		"spec": map[string]any{
			"containers": []map[string]any{
				{
					"name": "trino",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "2", "memory": "2560Mi"},
						"limits":   map[string]any{"cpu": "2", "memory": "3072Mi"},
					},
				},
				{
					"name": "opa",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "50m", "memory": "128Mi"},
						"limits":   map[string]any{"cpu": "200m", "memory": "256Mi"},
					},
				},
			},
		},
		"status": map[string]any{"phase": "Running", "conditions": []map[string]any{{"type": "Ready", "status": "True"}}},
	}
	sparkDriver := map[string]any{
		"metadata": map[string]any{"uid": "drv-1", "labels": sparkDriverLabels("sc-1")},
		"spec": map[string]any{
			"containers": []map[string]any{
				{
					"name": "spark-sc-1",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "500m", "memory": "3Gi"},
						"limits":   map[string]any{"cpu": "2", "memory": "3Gi"},
					},
				},
				{
					"name": "auth-proxy",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "50m", "memory": "64Mi"},
						"limits":   map[string]any{"cpu": "200m", "memory": "128Mi"},
					},
				},
			},
		},
		"status": map[string]any{"phase": "Running", "conditions": []map[string]any{{"type": "Ready", "status": "True"}}},
	}
	toolNoCPULimit := map[string]any{
		"metadata": map[string]any{"labels": toolLabels("ts-1", "marimo")},
		"spec": map[string]any{
			"containers": []map[string]any{
				{
					"name": "tool",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "250m", "memory": "512Mi"},
						"limits":   map[string]any{"memory": "2Gi"},
					},
				},
				{
					"name": "identity",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "10m", "memory": "48Mi"},
						"limits":   map[string]any{"memory": "96Mi"},
					},
				},
			},
		},
		"status": map[string]any{"phase": "Running", "conditions": []map[string]any{{"type": "Ready", "status": "True"}}},
	}
	emptyContainers := map[string]any{
		"metadata": map[string]any{"labels": map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-empty", "managed-by": "platform-agent"}},
		"spec":     map[string]any{"containers": []map[string]any{}},
		"status":   map[string]any{"phase": "Running", "conditions": []map[string]any{{"type": "Ready", "status": "True"}}},
	}

	r := newReporter(&fakeK8s{
		body:   podListJSON(t, []map[string]any{trinoCoord, sparkDriver, toolNoCPULimit, emptyContainers}),
		status: http.StatusOK,
	})
	rep, err := r.Sample(context.Background())
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}

	coord := findWorkload(rep, "wh-1", "coordinator")
	if coord == nil {
		t.Fatalf("missing wh-1 coordinator: %+v", rep.Workloads)
	}
	wantLine(t, coord, "CPU", 2, 1)
	wantLine(t, coord, "MEMORY", 2.5, 1)

	drv := findWorkload(rep, "sc-1", "driver")
	if drv == nil {
		t.Fatalf("missing sc-1 driver: %+v", rep.Workloads)
	}
	wantLine(t, drv, "CPU", 2, 1)
	wantLine(t, drv, "MEMORY", 3, 1)

	tool := findWorkload(rep, "ts-1", "marimo")
	if tool == nil {
		t.Fatalf("missing ts-1 tool: %+v", rep.Workloads)
	}
	wantLine(t, tool, "CPU", 0.25, 1)
	wantLine(t, tool, "MEMORY", 0.5, 1)

	if findWorkload(rep, "wh-empty", "coordinator") != nil {
		t.Errorf("pod with empty containers should be skipped: %+v", rep.Workloads)
	}
}

func TestReporterAliveDetectsStalledSampler(t *testing.T) {
	now := time.Unix(1_750_000_000, 0).UTC()
	r := New(Config{
		Namespace: "tenant-a",
		Interval:  time.Minute,
	}, &fakeK8s{body: podListJSON(t, nil), status: http.StatusOK})
	r.now = func() time.Time { return now }
	r.beat()

	if !r.Alive() {
		t.Fatal("fresh reporter reported not alive")
	}

	now = now.Add(5 * time.Minute)
	if !r.Alive() {
		t.Fatal("reporter at exact stale boundary reported not alive")
	}

	now = now.Add(time.Second)
	if r.Alive() {
		t.Fatal("reporter past stale threshold still reported alive")
	}

	r.sampleOnce(context.Background(), func(*agentpb.UsageReport) error { return nil })
	if !r.Alive() {
		t.Fatal("reporter after sampleOnce still reported not alive")
	}
}
