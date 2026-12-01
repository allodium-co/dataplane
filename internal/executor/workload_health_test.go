package executor

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

// plantedText stands for anything a container wrote into its own status. It
// is planted in every message field the tests' pods carry, and must never
// reach a status message.
const plantedText = "SECRET-FROM-CONTAINER"

// testNow is the agent's clock in these tests; fixture timestamps are set
// relative to it.
var testNow = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

func ago(d time.Duration) string { return testNow.Add(-d).Format(time.RFC3339) }

// containerJSON is a container status; state and last are JSON objects, or
// empty to leave the field out.
func containerJSON(name string, restarts int, state, last string) string {
	s := fmt.Sprintf(`{"name":%q,"restartCount":%d`, name, restarts)
	if state != "" {
		s += `,"state":` + state
	}
	if last != "" {
		s += `,"lastState":` + last
	}
	return s + "}"
}

func waitingJSON(reason string) string {
	return `{"waiting":{"reason":"` + reason + `","message":"` + plantedText + `"}}`
}

func runningForJSON(d time.Duration) string {
	return `{"running":{"startedAt":"` + ago(d) + `"}}`
}

// terminatedJSON is a last run that started startedAgo before testNow and
// lasted ran, with text of its own in its message.
func terminatedJSON(reason string, code int, startedAgo, ran time.Duration) string {
	start := testNow.Add(-startedAgo)
	return fmt.Sprintf(`{"terminated":{"reason":%q,"exitCode":%d,"message":%q,"startedAt":%q,"finishedAt":%q}}`,
		reason, code, plantedText, start.Format(time.RFC3339), start.Add(ran).Format(time.RFC3339))
}

// shortOOM is a last run killed for memory 20s after it started, 2m ago.
var shortOOM = terminatedJSON("OOMKilled", 137, 2*time.Minute, 20*time.Second)

// crashedTrino is a trino container in back-off after n short runs, each
// killed for running out of memory.
func crashedTrino(n int) string {
	return containerJSON("trino", n, waitingJSON("CrashLoopBackOff"), shortOOM)
}

func podJSON(extra string, containers ...string) string {
	return `{"metadata":{` + extra + `},"status":{"containerStatuses":[` + strings.Join(containers, ",") + `]}}`
}

func podsJSON(pods ...string) []byte {
	return []byte(`{"items":[` + strings.Join(pods, ",") + `]}`)
}

const (
	notReadyDep = `{"spec":{"progressDeadlineSeconds":600},"status":{"readyReplicas":0,
		"conditions":[{"type":"Progressing","status":"True","reason":"ReplicaSetUpdated","message":"` + plantedText + `"}]}}`
	deadlineDep = `{"spec":{"progressDeadlineSeconds":600},"status":{"readyReplicas":0,
		"conditions":[{"type":"Available","status":"False","reason":"MinimumReplicasUnavailable"},
		{"type":"Progressing","status":"False","reason":"ProgressDeadlineExceeded","message":"` + plantedText + `"}]}}`
)

const day = 24 * time.Hour

// TestWarehousePhase_PodHealth pins what an unready coordinator's pods and
// Deployment conditions make of its phase and message, and that nothing a
// container wrote reaches the message.
func TestWarehousePhase_PodHealth(t *testing.T) {
	const id = "wh-abc12345"
	depPath := "/apis/apps/v1/namespaces/ns/deployments/" + whShortName(id)
	podsPath := "/api/v1/namespaces/ns/pods?labelSelector=app=trino-warehouse,warehouse-id=" + id + ",role=coordinator"
	ok := func(body []byte) fakeGetResp { return fakeGetResp{status: http.StatusOK, body: body} }
	onePod := func(containers ...string) fakeGetResp { return ok(podsJSON(podJSON("", containers...))) }

	tests := []struct {
		name        string
		dep         string
		pods        fakeGetResp
		wantPhase   clusterspec.Phase
		wantMessage string
	}{
		{
			name: "three short runs in back-off is a crash loop", dep: notReadyDep,
			pods:        onePod(crashedTrino(3)),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator keeps crashing: restarted 3 times, last exit OOMKilled (exit code 137)",
		},
		{
			name: "two restarts is still starting", dep: notReadyDep,
			pods:      onePod(crashedTrino(2)),
			wantPhase: clusterspec.PhaseStarting,
		},
		{
			name: "a short run in progress is the running half of a crash loop", dep: notReadyDep,
			pods:        onePod(containerJSON("trino", 4, runningForJSON(20*time.Second), shortOOM)),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator keeps crashing: restarted 4 times, last exit OOMKilled (exit code 137)",
		},
		{
			name: "a container that never started is a crash loop", dep: notReadyDep,
			pods: onePod(containerJSON("trino", 3, waitingJSON("CrashLoopBackOff"),
				`{"terminated":{"reason":"StartError","exitCode":128,"message":"`+plantedText+`",
				"startedAt":"1970-01-01T00:00:00Z","finishedAt":"`+ago(time.Minute)+`"}}`)),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator keeps crashing: restarted 3 times, last exit StartError (exit code 128)",
		},
		{
			name: "restarts after a long last run, now in back-off, are starting", dep: notReadyDep,
			pods:      onePod(containerJSON("trino", 4, waitingJSON("CrashLoopBackOff"), terminatedJSON("OOMKilled", 137, 3*day, 3*day-time.Minute))),
			wantPhase: clusterspec.PhaseStarting,
		},
		{
			name: "restarts after a long last run, now restarting, are starting", dep: notReadyDep,
			pods:      onePod(containerJSON("trino", 4, runningForJSON(20*time.Second), terminatedJSON("OOMKilled", 137, 3*day, 3*day-time.Minute))),
			wantPhase: clusterspec.PhaseStarting,
		},
		{
			name: "a readiness blip after days of running is starting", dep: notReadyDep,
			pods:      onePod(containerJSON("trino", 4, runningForJSON(2*day), terminatedJSON("Error", 1, 2*day+time.Minute, 20*time.Second))),
			wantPhase: clusterspec.PhaseStarting,
		},
		{
			name: "restarts with no recorded termination are starting", dep: notReadyDep,
			pods:      onePod(containerJSON("trino", 3, waitingJSON("CrashLoopBackOff"), "")),
			wantPhase: clusterspec.PhaseStarting,
		},
		{
			name: "an init container's crash loop counts and it is named", dep: notReadyDep,
			pods: ok(podsJSON(`{"status":{
				"initContainerStatuses":[` + containerJSON("wait-for-catalog", 4, waitingJSON("CrashLoopBackOff"), terminatedJSON("Error", 1, time.Minute, 5*time.Second)) + `],
				"containerStatuses":[` + containerJSON("trino", 0, waitingJSON("PodInitializing"), "") + `]}}`)),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator keeps crashing: container wait-for-catalog restarted 4 times, last exit Error (exit code 1)",
		},
		{
			name: "a crash-looping init container is not hidden by older, long-run restarts", dep: notReadyDep,
			pods: ok(podsJSON(`{"status":{
				"initContainerStatuses":[` + containerJSON("wait-for-catalog", 3, waitingJSON("CrashLoopBackOff"), terminatedJSON("Error", 1, time.Minute, 5*time.Second)) + `],
				"containerStatuses":[` + containerJSON("trino", 40, waitingJSON("PodInitializing"), terminatedJSON("OOMKilled", 137, 3*day, 3*day-time.Hour)) + `]}}`)),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator keeps crashing: container wait-for-catalog restarted 3 times, last exit Error (exit code 1)",
		},
		{
			name: "a terminating pod is ignored", dep: notReadyDep,
			pods: ok(podsJSON(
				podJSON(`"deletionTimestamp":"2026-11-27T10:00:00Z"`, crashedTrino(9)),
				podJSON("", containerJSON("trino", 0, "", "")),
			)),
			wantPhase: clusterspec.PhaseStarting,
		},
		{
			name: "the most restarted crash loop across pods is reported", dep: notReadyDep,
			pods:        ok(podsJSON(podJSON("", crashedTrino(3)), podJSON("", crashedTrino(7)))),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator keeps crashing: restarted 7 times, last exit OOMKilled (exit code 137)",
		},
		{
			name: "deadline exceeded quotes a waiting reason", dep: deadlineDep,
			pods:        onePod(containerJSON("trino", 0, waitingJSON("ImagePullBackOff"), "")),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator did not become ready within its 600s progress deadline (ImagePullBackOff)",
		},
		{
			name: "deadline exceeded quotes the scheduler's reason", dep: deadlineDep,
			pods: ok(podsJSON(`{"status":{"phase":"Pending","conditions":[
				{"type":"PodScheduled","status":"False","reason":"Unschedulable","message":"` + plantedText + `"}]}}`)),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator did not become ready within its 600s progress deadline (Unschedulable)",
		},
		{
			name: "deadline exceeded with no reason from the pods", dep: deadlineDep,
			pods:        onePod(containerJSON("trino", 0, runningForJSON(time.Minute), "")),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator did not become ready within its 600s progress deadline",
		},
		{
			name:        "deadline exceeded without a deadline in the spec",
			dep:         `{"status":{"conditions":[{"type":"Progressing","status":"False","reason":"ProgressDeadlineExceeded"}]}}`,
			pods:        ok(podsJSON()),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator did not become ready within its progress deadline",
		},
		{
			name: "deadline exceeded and a failed pod list drops only the reason", dep: deadlineDep,
			pods:        fakeGetResp{err: errors.New("dial tcp: boom")},
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator did not become ready within its 600s progress deadline",
		},
		{
			name: "a crash loop is reported over the deadline it also ran into", dep: deadlineDep,
			pods:        onePod(crashedTrino(12)),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator keeps crashing: restarted 12 times, last exit OOMKilled (exit code 137)",
		},
		{
			name:      "a Progressing condition that is not the deadline is starting",
			dep:       `{"status":{"conditions":[{"type":"Progressing","status":"False","reason":"ReplicaSetCreateError"}]}}`,
			pods:      ok(podsJSON()),
			wantPhase: clusterspec.PhaseStarting,
		},
		{
			name: "a pod list transport error is starting", dep: notReadyDep,
			pods:      fakeGetResp{err: errors.New("dial tcp: boom")},
			wantPhase: clusterspec.PhaseStarting,
		},
		{
			name: "a pod list non-200 is starting", dep: notReadyDep,
			pods:      fakeGetResp{status: http.StatusForbidden},
			wantPhase: clusterspec.PhaseStarting,
		},
		{
			name: "an unparseable pod list is starting", dep: notReadyDep,
			pods:      ok([]byte("not json")),
			wantPhase: clusterspec.PhaseStarting,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeK8s{getByPath: map[string]fakeGetResp{
				depPath:  ok([]byte(tc.dep)),
				podsPath: tc.pods,
			}}
			e := newWithClient(Config{Namespace: "ns"}, fake)
			e.now = func() time.Time { return testNow }

			phase, message, err := e.WarehousePhase(context.Background(), id)
			if err != nil {
				t.Fatalf("err = %v, want none: the pods only add a diagnosis", err)
			}
			if phase != tc.wantPhase || message != tc.wantMessage {
				t.Errorf("got (%v, %q), want (%v, %q)", phase, message, tc.wantPhase, tc.wantMessage)
			}
			if strings.Contains(message, plantedText) {
				t.Errorf("message %q carries text the container wrote", message)
			}
			if len(fake.gets) != 2 || fake.gets[1] != podsPath {
				t.Errorf("gets = %v, want the Deployment then %s", fake.gets, podsPath)
			}
		})
	}
}

// TestSparkClusterPhase_PodHealth pins that a Spark driver's pods are read
// by the same rules as a warehouse's coordinator, named as the Spark driver.
// The driver's container is named after the cluster, so the message leaves it
// out only when it runs alone, without the auth-proxy sidecar.
func TestSparkClusterPhase_PodHealth(t *testing.T) {
	const id = "sc-abc12345"
	driver := scShortName(id)
	depPath := "/apis/apps/v1/namespaces/ns/deployments/" + driver
	podsPath := "/api/v1/namespaces/ns/pods?labelSelector=app=spark-cluster,cluster-id=" + id
	ok := func(body []byte) fakeGetResp { return fakeGetResp{status: http.StatusOK, body: body} }
	onePod := func(containers ...string) fakeGetResp { return ok(podsJSON(podJSON("", containers...))) }
	crashedDriver := containerJSON(driver, 4, waitingJSON("CrashLoopBackOff"), terminatedJSON("Error", 3, 2*time.Minute, 20*time.Second))
	healthyProxy := containerJSON("auth-proxy", 0, runningForJSON(5*time.Minute), "")

	tests := []struct {
		name        string
		dep         string
		pods        fakeGetResp
		wantPhase   clusterspec.Phase
		wantMessage string
	}{
		{
			name: "a crash-looping driver alone", dep: notReadyDep,
			pods:        onePod(crashedDriver),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Spark driver keeps crashing: restarted 4 times, last exit Error (exit code 3)",
		},
		{
			name: "a crash-looping driver beside the auth-proxy is named", dep: notReadyDep,
			pods:        onePod(crashedDriver, healthyProxy),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Spark driver keeps crashing: container " + driver + " restarted 4 times, last exit Error (exit code 3)",
		},
		{
			name: "deadline exceeded quotes a waiting reason", dep: deadlineDep,
			pods:        onePod(containerJSON(driver, 0, waitingJSON("ImagePullBackOff"), "")),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Spark driver did not become ready within its 600s progress deadline (ImagePullBackOff)",
		},
		{
			name: "a driver not yet ready is starting", dep: notReadyDep,
			pods:      onePod(containerJSON(driver, 0, runningForJSON(time.Minute), "")),
			wantPhase: clusterspec.PhaseStarting,
		},
		{
			name: "a failed driver pod list is starting", dep: notReadyDep,
			pods:      fakeGetResp{status: http.StatusForbidden},
			wantPhase: clusterspec.PhaseStarting,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeK8s{getByPath: map[string]fakeGetResp{
				depPath:  ok([]byte(tc.dep)),
				podsPath: tc.pods,
			}}
			e := newWithClient(Config{Namespace: "ns"}, fake)
			e.now = func() time.Time { return testNow }

			phase, message, err := e.SparkClusterPhase(context.Background(), domain.SparkClusterSpec{ID: id})
			if err != nil {
				t.Fatalf("err = %v, want none: the pods only add a diagnosis", err)
			}
			if phase != tc.wantPhase || message != tc.wantMessage {
				t.Errorf("got (%v, %q), want (%v, %q)", phase, message, tc.wantPhase, tc.wantMessage)
			}
			if strings.Contains(message, plantedText) {
				t.Errorf("message %q carries text the container wrote", message)
			}
		})
	}
}

// TestWarehousePhase_ReadyIgnoresPastCrashes pins that a coordinator which
// is ready is running however often it restarted, and its pods are not read.
func TestWarehousePhase_ReadyIgnoresPastCrashes(t *testing.T) {
	fake := &fakeK8s{getDefault: fakeGetResp{status: http.StatusOK, body: []byte(`{"status":{"readyReplicas":1,
		"conditions":[{"type":"Progressing","status":"False","reason":"ProgressDeadlineExceeded"}]}}`)}}
	e := newWithClient(Config{Namespace: "ns"}, fake)

	phase, message, err := e.WarehousePhase(context.Background(), "wh-abc12345")
	if err != nil || phase != clusterspec.PhaseRunning || message != "" {
		t.Errorf("got (%v, %q, %v), want (running, \"\", nil)", phase, message, err)
	}
	if len(fake.gets) != 1 {
		t.Errorf("gets = %v, want only the Deployment", fake.gets)
	}
}

// TestShortRun pins which last runs count towards a crash loop: one shorter
// than the window, and one that never started, whether its start reads as
// the epoch or was not recorded at all.
func TestShortRun(t *testing.T) {
	run := func(start time.Time, ran time.Duration) *containerTerminated {
		return &containerTerminated{StartedAt: start, FinishedAt: start.Add(ran)}
	}
	tests := []struct {
		name string
		t    *containerTerminated
		want bool
	}{
		{"no termination recorded", nil, false},
		{"never started, epoch start", run(neverStarted, 0), true},
		{"never started, no start", &containerTerminated{FinishedAt: testNow}, true},
		{"just under the window", run(testNow, crashLoopWindow-time.Second), true},
		{"the whole window", run(testNow, crashLoopWindow), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := shortRun(tc.t); got != tc.want {
				t.Errorf("shortRun = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestContainerLabel pins when a crash-loop message names the container: not
// for the role's main container alone in its pod, and otherwise always.
func TestContainerLabel(t *testing.T) {
	role := workloadRole{subject: "the engine", mainContainer: "main"}
	pod := func(names ...string) workloadPod {
		var p workloadPod
		for _, n := range names {
			p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, workloadContainerStatus{Name: n})
		}
		return p
	}
	tests := []struct {
		name      string
		p         workloadPod
		container string
		want      string
	}{
		{"main container alone", pod("main"), "main", ""},
		{"main container beside a sidecar", pod("main", "proxy"), "main", "container main "},
		{"another container", pod("main", "proxy"), "proxy", "container proxy "},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := containerLabel(role, tc.p, tc.container); got != tc.want {
				t.Errorf("containerLabel = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestCrashLoopMessage_ExitWithoutReason pins the message of a crash loop
// whose last run ended with no reason recorded, and that no pods is no crash
// loop.
func TestCrashLoopMessage_ExitWithoutReason(t *testing.T) {
	role := workloadRole{subject: "the engine", mainContainer: "main"}
	c := workloadContainerStatus{Name: "main", RestartCount: 5}
	c.LastState.Terminated = &containerTerminated{ExitCode: 2, StartedAt: testNow.Add(-time.Minute), FinishedAt: testNow.Add(-50 * time.Second)}
	var p workloadPod
	p.Status.ContainerStatuses = []workloadContainerStatus{c}

	if got, ok := crashLoopMessage(role, []workloadPod{p}, testNow); !ok || got != "the engine keeps crashing: restarted 5 times, last exit code 2" {
		t.Errorf("got (%q, %v), want the exit code alone", got, ok)
	}
	if got, ok := crashLoopMessage(role, nil, testNow); ok || got != "" {
		t.Errorf("no pods: got (%q, %v), want no crash loop", got, ok)
	}
}
