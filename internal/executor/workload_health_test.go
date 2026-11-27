package executor

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/allodium-co/contract/clusterspec"
)

// plantedText stands for anything a container wrote into its own status. It
// is planted in every message field the tests' pods carry, and must never
// reach a status message.
const plantedText = "SECRET-FROM-CONTAINER"

// crashedTrino is a trino container status that restarted n times, last
// killed for running out of memory, with text of its own in every message.
func crashedTrino(n string) string {
	return `{"name":"trino","restartCount":` + n + `,
		"state":{"waiting":{"reason":"CrashLoopBackOff","message":"` + plantedText + `"}},
		"lastState":{"terminated":{"reason":"OOMKilled","exitCode":137,"message":"` + plantedText + `"}}}`
}

func podJSON(extra, containers string) string {
	return `{"metadata":{` + extra + `},"status":{"containerStatuses":[` + containers + `]}}`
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

// TestWarehousePhase_PodHealth pins what an unready coordinator's pods and
// Deployment conditions make of its phase and message, and that nothing a
// container wrote reaches the message.
func TestWarehousePhase_PodHealth(t *testing.T) {
	const id = "wh-abc12345"
	depPath := "/apis/apps/v1/namespaces/ns/deployments/" + whShortName(id)
	podsPath := "/api/v1/namespaces/ns/pods?labelSelector=app=trino-warehouse,warehouse-id=" + id + ",role=coordinator"
	ok := func(body []byte) fakeGetResp { return fakeGetResp{status: http.StatusOK, body: body} }

	tests := []struct {
		name        string
		dep         string
		pods        fakeGetResp
		wantPhase   clusterspec.Phase
		wantMessage string
	}{
		{
			name: "three restarts is a crash loop", dep: notReadyDep,
			pods:        ok(podsJSON(podJSON("", crashedTrino("3")))),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator keeps crashing: restarted 3 times, last exit OOMKilled (exit code 137)",
		},
		{
			name: "two restarts is still starting", dep: notReadyDep,
			pods:      ok(podsJSON(podJSON("", crashedTrino("2")))),
			wantPhase: clusterspec.PhaseStarting,
		},
		{
			name: "an init container's restarts count and it is named", dep: notReadyDep,
			pods: ok(podsJSON(`{"status":{
				"initContainerStatuses":[{"name":"wait-for-catalog","restartCount":4,"lastState":{"terminated":{"reason":"Error","exitCode":1,"message":"` + plantedText + `"}}}],
				"containerStatuses":[{"name":"trino","restartCount":0,"state":{"waiting":{"reason":"PodInitializing"}}}]}}`)),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator keeps crashing: container wait-for-catalog restarted 4 times, last exit Error (exit code 1)",
		},
		{
			name: "a terminating pod is ignored", dep: notReadyDep,
			pods: ok(podsJSON(
				podJSON(`"deletionTimestamp":"2026-11-27T10:00:00Z"`, crashedTrino("9")),
				podJSON("", `{"name":"trino","restartCount":0}`),
			)),
			wantPhase: clusterspec.PhaseStarting,
		},
		{
			name: "the most restarted container across pods is reported", dep: notReadyDep,
			pods:        ok(podsJSON(podJSON("", crashedTrino("3")), podJSON("", crashedTrino("7")))),
			wantPhase:   clusterspec.PhaseError,
			wantMessage: "the Trino coordinator keeps crashing: restarted 7 times, last exit OOMKilled (exit code 137)",
		},
		{
			name: "deadline exceeded quotes a waiting reason", dep: deadlineDep,
			pods: ok(podsJSON(podJSON("", `{"name":"trino","restartCount":0,
				"state":{"waiting":{"reason":"ImagePullBackOff","message":"`+plantedText+`"}}}`))),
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
			pods:        ok(podsJSON(podJSON("", `{"name":"trino","restartCount":0,"state":{"running":{}}}`))),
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
			pods:        ok(podsJSON(podJSON("", crashedTrino("12")))),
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

// TestCrashLoopMessage_NoLastState pins the message of a container that
// restarted without a recorded termination, or one with no reason.
func TestCrashLoopMessage_NoLastState(t *testing.T) {
	role := workloadRole{subject: "the engine", mainContainer: "main"}
	var p workloadPod
	p.Status.ContainerStatuses = []workloadContainerStatus{{Name: "main", RestartCount: 5}}
	if got, ok := crashLoopMessage(role, []workloadPod{p}); !ok || got != "the engine keeps crashing: restarted 5 times" {
		t.Errorf("got (%q, %v), want the message without a last exit", got, ok)
	}

	c := &p.Status.ContainerStatuses[0]
	c.LastState.Terminated = &struct {
		Reason   string `json:"reason"`
		ExitCode int    `json:"exitCode"`
	}{ExitCode: 2}
	if got, _ := crashLoopMessage(role, []workloadPod{p}); got != "the engine keeps crashing: restarted 5 times, last exit code 2" {
		t.Errorf("got %q, want the exit code alone", got)
	}

	if got, ok := crashLoopMessage(role, nil); ok || got != "" {
		t.Errorf("no pods: got (%q, %v), want no crash loop", got, ok)
	}
}
