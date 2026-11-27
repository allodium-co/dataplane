package usagereporter

import (
	"context"
	"encoding/json"
	"errors"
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

// fakeK8s returns a canned pod-list body (or error) for any Get.
type fakeK8s struct {
	body   []byte
	status int
	err    error
	gotURL string
}

func (f *fakeK8s) Get(_ context.Context, path string) ([]byte, int, error) {
	f.gotURL = path
	return f.body, f.status, f.err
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

// A tool session pod is billed as one workload: the session, under the tool's
// name, with the tool container's and the sidecar's requests summed.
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
	if q, n, ok := resQty(wl, "CPU"); !ok || q != 1.25 || n != 1 {
		t.Errorf("tool CPU = %v x %d, want 1.25 x 1", q, n)
	}
	if q, n, ok := resQty(wl, "MEMORY"); !ok || q != 2.5 || n != 1 {
		t.Errorf("tool MEMORY = %v x %d, want 2.5 x 1", q, n)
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

// --- listPods error branches (ALL-167 split) ---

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
// replicas, non-ready and unrecognised pods, and a billable pod without
// requests — so a future refactor of Sample cannot silently change what
// crosses the gRPC channel to the control plane (docs/TRUST-BOUNDARY.md).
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
		// unrecognised workload — no billable labels, skipped entirely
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
	}
	r := newReporter(&fakeK8s{body: podListJSON(t, pods), status: http.StatusOK})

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
					{ResourceType: "CPU", Quantity: 1.25, Unit: "vcpu", ReplicaCount: 1},
					{ResourceType: "MEMORY", Quantity: 2.5, Unit: "gib", ReplicaCount: 1},
				},
			},
		},
	}
	if !reflect.DeepEqual(rep, want) {
		t.Errorf("Sample report mismatch:\n got  %+v\n want %+v", rep, want)
	}
}
