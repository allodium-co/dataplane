package podhealth

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func lastRun(ran time.Duration) *Terminated {
	finished := testNow.Add(-time.Minute)
	return &Terminated{Reason: "Error", ExitCode: 1, StartedAt: finished.Add(-ran), FinishedAt: finished}
}

func container(name string, restarts int, last *Terminated) ContainerStatus {
	status := ContainerStatus{Name: name, RestartCount: restarts}
	status.LastState.Terminated = last
	return status
}

func runningFor(status ContainerStatus, d time.Duration) ContainerStatus {
	status.State.Running = &Running{StartedAt: testNow.Add(-d)}
	return status
}

func ended(status ContainerStatus, run *Terminated) ContainerStatus {
	status.State.Terminated = run
	return status
}

func waitingFor(reason string) ContainerStatus {
	status := ContainerStatus{Name: "main"}
	status.State.Waiting = &Waiting{Reason: reason}
	return status
}

func podOf(name string, containers ...ContainerStatus) Pod {
	var pod Pod
	pod.Metadata.Name = name
	pod.Status.ContainerStatuses = containers
	return pod
}

func TestCrashLooping(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		status ContainerStatus
		want   bool
	}{
		"one crash at startup may recover":                        {container("main", 1, lastRun(time.Second)), false},
		"three short runs":                                        {container("main", 3, lastRun(time.Second)), true},
		"a short run now":                                         {runningFor(container("main", 3, lastRun(time.Second)), time.Minute), true},
		"a run as long as the kubelet's back-off reset":           {runningFor(container("main", 3, lastRun(time.Second)), CrashLoopWindow), false},
		"restarts over weeks, each after a long run":              {container("main", 9, lastRun(CrashLoopWindow)), false},
		"an init container that finished after short runs":        {ended(container("wait", 3, lastRun(time.Second)), &Terminated{Reason: "Completed"}), false},
		"a long run that ended after short runs":                  {ended(container("main", 3, lastRun(time.Second)), lastRun(CrashLoopWindow)), false},
		"a short run that just ended after a long one":            {ended(container("main", 3, lastRun(CrashLoopWindow)), lastRun(time.Second)), true},
		"restarts with no recorded end":                           {container("main", 9, nil), false},
		"a run that never started has the epoch as its start":     {container("main", 3, &Terminated{StartedAt: time.Unix(0, 0), FinishedAt: testNow}), true},
		"a run that never started may have no start recorded":     {container("main", 3, &Terminated{FinishedAt: testNow}), true},
		"a last run just under the window still counts as a loop": {container("main", 3, lastRun(CrashLoopWindow-time.Second)), true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tc.status.CrashLooping(testNow); got != tc.want {
				t.Errorf("CrashLooping = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestWorstCrashLoop(t *testing.T) {
	t.Parallel()
	initLoop := podOf("init", container("main", 0, nil))
	initLoop.Status.InitContainerStatuses = []ContainerStatus{container("wait", 4, lastRun(time.Second))}
	healthyWithOldRestarts := podOf("old", container("main", 40, lastRun(CrashLoopWindow)))
	running := podOf("running", runningFor(container("main", 7, lastRun(time.Second)), time.Second))
	pods := []Pod{healthyWithOldRestarts, initLoop, running}

	if pod, worst, found := WorstCrashLoop(pods, testNow); !found || pod.Metadata.Name != "running" || worst.RestartCount != 7 {
		t.Errorf("worst = %s/%+v, %t", pod.Metadata.Name, worst, found)
	}
	if pod, worst, found := WorstCrashLoopBetweenRuns(pods, testNow); !found || pod.Metadata.Name != "init" || worst.Name != "wait" {
		t.Errorf("worst between runs = %s/%+v, %t", pod.Metadata.Name, worst, found)
	}
	if _, _, found := WorstCrashLoop([]Pod{healthyWithOldRestarts}, testNow); found {
		t.Error("a container with old restarts counts as crash-looping")
	}
}

func TestCrashSummary(t *testing.T) {
	t.Parallel()
	for want, status := range map[string]ContainerStatus{
		"restarted 3 times, last exit Error (exit code 1)": container("main", 3, lastRun(time.Second)),
		"restarted 4 times, last exit code 2":              container("main", 4, &Terminated{ExitCode: 2}),
		"restarted 5 times, last exit code 9":              ended(container("main", 5, lastRun(time.Second)), &Terminated{ExitCode: 9}),
		"restarted 1 times":                                container("main", 1, nil),
	} {
		if got := status.CrashSummary(); got != want {
			t.Errorf("summary = %q, want %q", got, want)
		}
	}
}

func TestPendingReason(t *testing.T) {
	t.Parallel()
	unscheduled, scheduled := podOf("a"), podOf("b")
	unscheduled.Status.Conditions = []Condition{{Type: "Ready", Status: "False", Reason: "x"}, {Type: "PodScheduled", Status: "False", Reason: ReasonUnschedulable}}
	scheduled.Status.Conditions = []Condition{{Type: "PodScheduled", Status: "True"}}
	pulling := podOf("c", ContainerStatus{}, waitingFor(""), waitingFor("ImagePullBackOff"))
	cases := []struct {
		pods []Pod
		want string
	}{
		{nil, ""},
		{[]Pod{scheduled}, ""},
		{[]Pod{scheduled, unscheduled}, ReasonUnschedulable},
		{[]Pod{unscheduled, pulling}, "ImagePullBackOff"},
	}
	for _, tc := range cases {
		if got := PendingReason(tc.pods); got != tc.want {
			t.Errorf("PendingReason(%+v) = %q, want %q", tc.pods, got, tc.want)
		}
	}
}

func TestNoTypeHoldsTextAContainerMayHaveWritten(t *testing.T) {
	t.Parallel()
	for _, holder := range []reflect.Type{
		reflect.TypeFor[Condition](), reflect.TypeFor[Waiting](), reflect.TypeFor[Running](), reflect.TypeFor[Terminated](), reflect.TypeFor[ContainerStatus](),
	} {
		for field := range holder.Fields() {
			if strings.Contains(field.Tag.Get("json"), "message") {
				t.Errorf("%s.%s can hold text a container wrote, and the agent reports these to the control plane", holder, field.Name)
			}
		}
	}
}
