package releaseapplier

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/podhealth"
)

const (
	podsPath        = "/api/v1/namespaces/tenant-compute/pods"
	replicaSetsPath = "/apis/apps/v1/namespaces/tenant-compute/replicasets"
	computeEvents   = "/api/v1/namespaces/tenant-compute/events"
	databasePath    = "/apis/apps/v1/namespaces/tenant-compute/statefulsets/db"
)

func (h *harness) rfc3339(offset time.Duration) string {
	return formatTime(h.clock.Now().Add(offset))
}

func unschedulablePod(message string) map[string]any {
	return map[string]any{"status": map[string]any{"conditions": []any{
		map[string]any{"type": "PodScheduled", "status": "False", "reason": podhealth.ReasonUnschedulable, "message": message},
	}}}
}

func waitingPod(reason, message string) map[string]any {
	return map[string]any{"status": map[string]any{"containerStatuses": []any{
		map[string]any{"name": "main", "state": map[string]any{"waiting": map[string]any{"reason": reason, "message": message}}},
	}}}
}

func crashingPod(restarts int, finished string) map[string]any {
	return map[string]any{"status": map[string]any{"containerStatuses": []any{map[string]any{
		"name": "main", "restartCount": restarts,
		"state":     map[string]any{"waiting": map[string]any{"reason": "CrashLoopBackOff"}},
		"lastState": map[string]any{"terminated": map[string]any{"reason": "Error", "exitCode": 7, "startedAt": finished, "finishedAt": finished}},
	}}}}
}

func startedPod() map[string]any {
	return map[string]any{"status": map[string]any{
		"conditions":        []any{map[string]any{"type": "PodScheduled", "status": "True"}},
		"containerStatuses": []any{map[string]any{"name": "main", "state": map[string]any{"running": map[string]any{"startedAt": "2026-12-15T11:59:00Z"}}}},
	}}
}

func named(object map[string]any, name string, extra ...map[string]any) map[string]any {
	meta := map[string]any{"name": name}
	for _, fields := range extra {
		meta = mergeObjects(meta, fields)
	}
	return mergeObjects(object, map[string]any{"metadata": meta})
}

func ownedByUID(uid string) map[string]any {
	return map[string]any{"ownerReferences": []any{map[string]any{"uid": uid}}}
}

func (h *harness) uid(path string) string {
	object, _ := h.api.object(path)
	return text(object, "metadata", "uid")
}

func (h *harness) runOwned(ownerPath, name string, pod map[string]any, extra ...map[string]any) {
	h.t.Helper()
	h.api.put(h.t, podsPath+"/"+name, named(pod, name, append(extra, ownedByUID(h.uid(ownerPath)))...))
}

func revision(number string) map[string]any {
	return map[string]any{"annotations": map[string]any{deploymentRevisionAnnotation: number}}
}

func (h *harness) replicaSetOfWeb(number string, status map[string]any) string {
	h.t.Helper()
	name := "web-" + number
	h.api.put(h.t, replicaSetsPath+"/"+name, named(map[string]any{"status": status}, name, revision(number), ownedByUID(h.uid(webPath))))
	return replicaSetsPath + "/" + name
}

func (h *harness) setWebStatus(number string, status map[string]any) {
	h.api.edit(webPath, func(object map[string]any) {
		child(object, "metadata")["annotations"] = map[string]any{deploymentRevisionAnnotation: number}
		object["status"] = status
	})
}

func failingReplicas(status, reason string) map[string]any {
	return map[string]any{"conditions": []any{map[string]any{"type": "ReplicaFailure", "status": status, "reason": reason, "message": "exceeded quota"}}}
}

func (h *harness) onceWebIsApplied(arrange func()) {
	arranged := false
	h.api.onRequest(func(verb, path string) {
		if verb == http.MethodPost && path == jobsPath && !arranged {
			arranged = true
			arrange()
		}
	})
}

func (h *harness) publishStuckWeb(pods ...map[string]any) {
	h.t.Helper()
	h.publish("1.0.0", 1)
	h.api.rollout = false
	h.onceWebIsApplied(func() {
		h.setWebStatus("1", map[string]any{"observedGeneration": float64(1), "replicas": float64(2), "updatedReplicas": float64(2)})
		current := h.replicaSetOfWeb("1", nil)
		for i, pod := range pods {
			h.runOwned(current, "web-1-"+string(rune('a'+i)), pod)
		}
	})
}

func TestClassify(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	crashing := named(crashingPod(3, formatTime(now)), "p0")
	unschedulable := named(unschedulablePod("0/3 nodes are available"), "p1")
	badImage := named(waitingPod("ImagePullBackOff", "Back-off pulling image"), "p2")
	badInitImage := map[string]any{"metadata": map[string]any{"name": "p3"}, "status": map[string]any{
		"initContainerStatuses": []any{map[string]any{"name": "wait", "state": map[string]any{"waiting": map[string]any{"reason": "ErrImagePull"}}}},
		"containerStatuses":     []any{map[string]any{"name": "main", "state": map[string]any{"waiting": map[string]any{"reason": "PodInitializing"}}}},
	}}
	gated := map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "PodScheduled", "status": "False", "reason": "SchedulingGated"}}}}
	cases := map[string]struct {
		pods    []map[string]any
		refusal string
		blocked string
		detail  string
		crashed bool
	}{
		"nothing known":                      {nil, "", "", "", false},
		"a crash loop is the release's":      {[]map[string]any{badImage, unschedulable, crashing}, "quota", "", "container main of pod p0 keeps crashing: restarted 3 times, last exit Error (exit code 7)", true},
		"refused before unschedulable":       {[]map[string]any{unschedulable}, "exceeded quota", ReasonPodsRefused, "exceeded quota", false},
		"unschedulable before a failed pull": {[]map[string]any{badImage, unschedulable}, "", ReasonUnschedulable, "pod p1 cannot be scheduled: 0/3 nodes are available", false},
		"a failed pull":                      {[]map[string]any{badImage}, "", ReasonImagePullFailed, "container main of pod p2 cannot pull its image: ImagePullBackOff; Back-off pulling image", false},
		"a failed pull of an init container": {[]map[string]any{badInitImage}, "", ReasonImagePullFailed, "container wait of pod p3 cannot pull its image: ErrImagePull", false},
		"another waiting reason":             {[]map[string]any{waitingPod("CreateContainerConfigError", "secret not found")}, "", "", "its pods wait: CreateContainerConfigError", false},
		"held back on purpose":               {[]map[string]any{gated}, "", "", "its pods wait: SchedulingGated", false},
		"running, not ready":                 {[]map[string]any{startedPod()}, "", "", "", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := classify(tc.pods, tc.refusal, now)
			if err != nil || got.blocked != tc.blocked || got.crashLooping != tc.crashed || got.podsSeen != (len(tc.pods) > 0) ||
				!strings.Contains(got.detail, tc.detail) || (tc.detail == "") != (got.detail == "") {
				t.Errorf("classify = %+v, %v", got, err)
			}
		})
	}
	for _, reason := range imagePullReasons {
		if got, err := classify([]map[string]any{waitingPod(reason, "")}, "", now); err != nil || got.blocked != ReasonImagePullFailed {
			t.Errorf("%s = %+v, %v, want %s", reason, got, err, ReasonImagePullFailed)
		}
	}
	if _, err := classify([]map[string]any{{"status": "gone"}}, "", now); err == nil {
		t.Error("a pod that cannot be decoded was classified")
	}
}

func TestLastSeen(t *testing.T) {
	t.Parallel()
	const first, second, third = "2026-12-15T12:00:00Z", "2026-12-15T12:00:01.500000Z", "2026-12-15T12:00:02Z"
	series := map[string]any{"lastObservedTime": third}
	for want, event := range map[string]map[string]any{
		first:                  {"lastTimestamp": first, "eventTime": second, "series": series},
		second:                 {"lastTimestamp": nil, "eventTime": second, "series": series},
		third:                  {"series": series},
		"0001-01-01T00:00:00Z": {},
	} {
		if expected, _ := parseTime(want); !lastSeen(event).Equal(expected) {
			t.Errorf("lastSeen(%v) = %s, want %s", event, lastSeen(event), want)
		}
	}
}

func TestStuckWorkloadBlocksOrFails(t *testing.T) {
	t.Parallel()
	t.Run("a crash loop fails only once the step ran out of time", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.publishStuckWeb(crashingPod(5, h.rfc3339(0)))
		polls := 0
		arrange := h.api.before
		h.api.onRequest(func(verb, path string) {
			arrange(verb, path)
			if path == podsPath {
				polls++
				h.clock.advance(time.Minute)
			}
		})
		status := h.wantFailed(ReasonStepTimeout)
		if polls < 10 || !strings.Contains(status.Message, "restarted 5 times, last exit Error (exit code 7)") || !strings.Contains(status.Message, "Deployment tenant-compute/web") {
			t.Errorf("%d polls, message = %q", polls, status.Message)
		}
	})
	t.Run("blocked stays resumable and keeps the step's whole time", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.publishStuckWeb(startedPod(), unschedulablePod("Insufficient cpu"))
		first := h.wantBlocked(ReasonUnschedulable)
		if !strings.Contains(first.Message, "Insufficient cpu") || first.Failure != nil || first.Operation.BlockedReason != ReasonUnschedulable {
			t.Errorf("status = %+v operation = %+v", first, first.Operation)
		}
		h.clock.advance(2 * defaultStepTimeout)
		h.promote("1.0.0", 1, first.Operation.Digest)
		second := h.wantBlocked(ReasonUnschedulable)
		if second.Operation.ID != first.Operation.ID || second.Operation.StepStartedAt == first.Operation.StepStartedAt {
			t.Errorf("operation = %+v, want %+v with a restarted clock", second.Operation, first.Operation)
		}
		h.setWebStatus("1", rolledOut(1, 2))
		h.wantApplied("1.0.0")
	})
}

func (h *harness) deadlineExceeded(at string) map[string]any {
	return map[string]any{"observedGeneration": float64(1), "conditions": []any{
		map[string]any{"type": "Progressing", "status": "False", "reason": "ProgressDeadlineExceeded", "message": "timed out progressing", "lastUpdateTime": at},
	}}
}

func TestProgressDeadlineCountsOnlyForThisStep(t *testing.T) {
	t.Parallel()
	started := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		stalled, at, blocked string
		want                 bool
	}{
		"in this step":         {"stuck", formatTime(started), "", true},
		"no time recorded":     {"stuck", "", "", true},
		"before this step":     {"stuck", formatTime(started.Add(-time.Second)), "", false},
		"blocked in this step": {"stuck", formatTime(started), "uid-1", false},
		"not stuck":            {"", "", "", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &session{Applier: &Applier{}, state: PlatformState{Status: PlatformStatus{Operation: &Operation{StepStartedAt: formatTime(started), LastBlockedUID: tc.blocked}}}}
			if got := s.gaveUpDuringThisStep(waitProgress{stalled: tc.stalled, stalledAt: tc.at}); got != tc.want {
				t.Errorf("gaveUpDuringThisStep = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestProgressDeadlineThatIncludesBlockedTimeIsForgiven(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publishStuckWeb(unschedulablePod("Insufficient cpu"))
	h.wantBlocked(ReasonUnschedulable)
	h.clock.advance(30 * time.Second)
	h.runOwned(replicaSetsPath+"/web-1", "web-1-a", startedPod())
	polls := 0
	h.api.onRequest(func(_, path string) {
		if path != webPath {
			return
		}
		switch polls++; polls {
		case 4:
			h.clock.advance(5 * time.Second)
			h.setWebStatus("1", h.deadlineExceeded(h.rfc3339(0)))
		case 8:
			h.setWebStatus("1", rolledOut(1, 2))
		}
	})
	h.wantApplied("1.0.0")
	if polls < 8 {
		t.Errorf("%d polls, want the wait to outlive the deadline", polls)
	}
}

func TestOnlyPodsOfTheCurrentRevisionCount(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	s := &session{Applier: h.applier, state: PlatformState{Status: PlatformStatus{Operation: &Operation{StepStartedAt: h.rfc3339(-time.Minute), StartedAt: h.rfc3339(-time.Hour)}}}}
	key := objectKey{apiVersion: deploymentType.apiVersion, kind: deploymentType.kind, namespace: computeNamespace, name: "web"}
	names := func() []string {
		t.Helper()
		live, _ := h.api.object(webPath)
		pods, err := s.newClusterView().currentPods(t.Context(), key, live)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, pod := range pods {
			out = append(out, text(pod, "metadata", "name"))
		}
		return out
	}
	if got := names(); got != nil {
		t.Errorf("pods of a Deployment without a revision = %v", got)
	}
	h.setWebStatus("2", rolledOut(1, 2))
	if got := names(); got != nil {
		t.Errorf("pods without a current ReplicaSet = %v", got)
	}
	h.runOwned(h.replicaSetOfWeb("1", nil), "old", startedPod())
	current := h.replicaSetOfWeb("2", nil)
	h.runOwned(current, "new", startedPod())
	h.runOwned(current, "leaving", startedPod(), map[string]any{"deletionTimestamp": h.rfc3339(0)})
	h.api.put(t, podsPath+"/stray", named(startedPod(), "stray"))
	if got := names(); !slices.Equal(got, []string{"new"}) {
		t.Errorf("current pods = %v, want only the new one", got)
	}
	h.setWebStatus("2", rolledOut(0, 2))
	if got := names(); got != nil {
		t.Errorf("pods while the change is unobserved = %v, the revision is still the replaced one", got)
	}
	if refusal, err := s.newClusterView().refusal(t.Context(), key, map[string]any{}); refusal != "" || err != nil {
		t.Errorf("refusal of an unknown Deployment = %q, %v", refusal, err)
	}
}

func TestDeploymentWhosePodsAreRefused(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		current, replaced map[string]any
		blocked           string
	}{
		"its pods are refused":                 {failingReplicas("True", failedCreateReason), nil, ReasonPodsRefused},
		"they were refused":                    {failingReplicas("False", failedCreateReason), nil, ""},
		"a surplus pod cannot be deleted":      {failingReplicas("True", "FailedDelete"), nil, ""},
		"the replaced release's pods were not": {nil, failingReplicas("True", failedCreateReason), ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.api.put(t, webPath, named(map[string]any{}, "web"))
			h.setWebStatus("2", map[string]any{"observedGeneration": float64(1)})
			h.replicaSetOfWeb("1", tc.replaced)
			h.replicaSetOfWeb("2", tc.current)
			s := &session{Applier: h.applier, state: PlatformState{Status: PlatformStatus{Operation: &Operation{}}}}
			progress, err := s.workloadProgress(t.Context(), s.newClusterView(), objectKey{apiVersion: "apps/v1", kind: "Deployment", namespace: computeNamespace, name: "web"})
			if err != nil || progress.health.blocked != tc.blocked {
				t.Errorf("progress = %+v, %v, want blocked %q", progress, err, tc.blocked)
			}
		})
	}
}

func (h *harness) failedCreate(uid, message string, seen time.Duration) {
	h.t.Helper()
	h.api.put(h.t, computeEvents+"/refused", map[string]any{
		"metadata": map[string]any{"name": "refused"}, "reason": failedCreateReason, "message": message,
		"lastTimestamp": h.rfc3339(seen), "involvedObject": map[string]any{"uid": uid},
	})
}

func TestStatefulSetDiagnosis(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		pods    map[string]string
		events  func(h *harness, uid string)
		earlier string
		blocked string
	}{
		"all pods exist":                  {map[string]string{"db-0": "new", "db-1": "old"}, func(h *harness, uid string) { h.failedCreate(uid, "quota", 0) }, "", ""},
		"a pod is refused":                {map[string]string{"db-0": "old"}, func(h *harness, uid string) { h.failedCreate(uid, "quota", 0) }, "", ReasonPodsRefused},
		"refused before this step":        {map[string]string{"db-0": "old"}, func(h *harness, uid string) { h.failedCreate(uid, "quota", -2*time.Minute) }, "", ""},
		"still refused after a block":     {map[string]string{"db-0": "old"}, func(h *harness, uid string) { h.failedCreate(uid, "quota", -2*time.Minute) }, ReasonPodsRefused, ReasonPodsRefused},
		"refused in an older operation":   {map[string]string{"db-0": "old"}, func(h *harness, uid string) { h.failedCreate(uid, "quota", -2*time.Hour) }, ReasonPodsRefused, ""},
		"another object's pod is refused": {map[string]string{"db-0": "old"}, func(h *harness, _ string) { h.failedCreate("other", "quota", 0) }, "", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.api.put(t, databasePath, map[string]any{
				"metadata": map[string]any{"name": "db"}, "spec": map[string]any{"replicas": 2},
				"status": map[string]any{"observedGeneration": 1, "updateRevision": "new", "replicas": 2, "updatedReplicas": 1},
			})
			for pod, hash := range tc.pods {
				content := crashingPod(9, h.rfc3339(0))
				if hash == "new" {
					content = startedPod()
				}
				h.runOwned(databasePath, pod, content, map[string]any{"labels": map[string]any{statefulSetRevisionLabel: hash}})
			}
			tc.events(h, h.uid(databasePath))
			s := &session{Applier: h.applier, state: PlatformState{Status: PlatformStatus{Operation: &Operation{
				StepStartedAt: h.rfc3339(-time.Minute), StartedAt: h.rfc3339(-time.Hour), BlockedReason: tc.earlier,
			}}}}
			progress, err := s.workloadProgress(t.Context(), s.newClusterView(), objectKey{apiVersion: "apps/v1", kind: "StatefulSet", namespace: computeNamespace, name: "db"})
			if err != nil || progress.health.blocked != tc.blocked || progress.health.crashLooping {
				t.Errorf("progress = %+v, %v, want blocked %q", progress, err, tc.blocked)
			}
		})
	}
}

func TestTheWorstWorkloadSpeaksForTheStep(t *testing.T) {
	t.Parallel()
	done := waitProgress{done: true}
	starting := waitProgress{waiting: "starting"}
	seen := waitProgress{waiting: "seen", health: diagnosis{podsSeen: true}}
	crashing := waitProgress{waiting: "crashing", health: diagnosis{crashLooping: true, podsSeen: true}}
	stalled := waitProgress{waiting: "stalled", stalled: "gave up"}
	stuck := waitProgress{waiting: "stuck", health: diagnosis{blocked: ReasonUnschedulable, podsSeen: true}}
	for _, tc := range []struct {
		parts []waitProgress
		want  string
	}{
		{[]waitProgress{done, done}, ""},
		{[]waitProgress{done, starting, done}, "starting"},
		{[]waitProgress{starting, seen}, "starting"},
		{[]waitProgress{starting, crashing}, "crashing"},
		{[]waitProgress{crashing, stalled}, "stalled"},
		{[]waitProgress{crashing, stuck, stalled}, "stuck"},
	} {
		overall := done
		for _, part := range tc.parts {
			overall = overall.and(part)
		}
		if overall.waiting != tc.want || overall.done != (tc.want == "") {
			t.Errorf("%+v = %+v, want %q", tc.parts, overall, tc.want)
		}
	}
	if starting.and(seen).showsNoBlock() || !seen.and(crashing).showsNoBlock() || !done.showsNoBlock() || stuck.showsNoBlock() {
		t.Error("only pods seen of every unfinished workload show that nothing is blocked")
	}
}

func outOfTime(h *harness) map[string]any {
	return map[string]any{"conditions": []any{
		map[string]any{"type": "Failed", "status": "True", "reason": "DeadlineExceeded", "message": "Job was active longer than specified deadline", "lastTransitionTime": h.rfc3339(0)},
	}}
}

func TestJobThatCouldNotRunIsCreatedAgain(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.api.jobState = ""
	h.startMigrate(func() { h.runOwned(migratePath, "migrate-x", unschedulablePod("Insufficient memory")) })
	if status := h.wantBlocked(ReasonUnschedulable); status.Operation.StepName != "migrate-app" {
		t.Errorf("operation = %+v", status.Operation)
	}
	first := h.uid(migratePath)
	h.api.drop(podsPath + "/migrate-x")
	h.api.edit(migratePath, func(job map[string]any) { job["status"] = outOfTime(h) })
	h.api.jobState = "Complete"
	h.wantApplied("1.0.0")
	if h.uid(migratePath) == first {
		t.Error("the Job that never ran was not created again")
	}
}

func (h *harness) startMigrate(whenCreated func()) {
	started := false
	h.api.onRequest(func(verb, path string) {
		if _, exists := h.api.object(migratePath); exists && verb == http.MethodGet && path == migratePath && !started {
			started = true
			whenCreated()
		}
	})
}

func (h *harness) atPoll(number int, polled string, act func()) {
	polls := 0
	h.api.onRequest(func(verb, path string) {
		if verb == http.MethodGet && path == polled {
			if polls++; polls == number {
				act()
			}
		}
	})
}

func TestDeadlineThatIncludesBlockedTimeDoesNotFailTheRelease(t *testing.T) {
	t.Parallel()
	blockedThenStarting := func(t *testing.T) *harness {
		t.Helper()
		h := newHarness(t)
		h.publish("1.0.0", 1)
		h.api.jobState = ""
		h.startMigrate(func() { h.runOwned(migratePath, "migrate-x", unschedulablePod("Insufficient cpu")) })
		h.wantBlocked(ReasonUnschedulable)
		h.runOwned(migratePath, "migrate-x", waitingPod("ContainerCreating", ""))
		return h
	}
	runOutOfTime := func(h *harness) { h.api.edit(migratePath, func(job map[string]any) { job["status"] = outOfTime(h) }) }
	t.Run("a Job starts over", func(t *testing.T) {
		t.Parallel()
		h := blockedThenStarting(t)
		h.atPoll(4, migratePath, func() {
			runOutOfTime(h)
			h.api.jobState = "Complete"
		})
		h.wantApplied("1.0.0")
		h.wantWritten("DELETE "+migratePath, true)
	})
	t.Run("a Job starts over once", func(t *testing.T) {
		t.Parallel()
		h := blockedThenStarting(t)
		blocked := h.uid(migratePath)
		h.api.onRequest(func(verb, path string) {
			job, exists := h.api.object(migratePath)
			if !exists || verb != http.MethodGet || path != migratePath || h.status().Operation.BlockedReason != "" {
				return
			}
			if text(job, "metadata", "uid") != blocked {
				h.api.onRequest(nil)
			}
			runOutOfTime(h)
		})
		h.wantFailed(ReasonJobFailed)
		if h.uid(migratePath) == blocked {
			t.Error("the Job was not started over")
		}
	})
	t.Run("a Deployment goes on after the applier restarted", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.publishStuckWeb(unschedulablePod("Insufficient cpu"))
		h.wantBlocked(ReasonUnschedulable)
		h.runOwned(replicaSetsPath+"/web-1", "web-1-a", startedPod())
		h.atPoll(4, webPath, func() { h.api.fail(http.MethodGet, webPath, http.StatusServiceUnavailable) })
		_ = h.tickError()
		if op := h.status().Operation; op.BlockedReason != "" {
			t.Fatalf("operation = %+v, want it seen unblocked before the restart", op)
		}
		h.api.heal()
		h.restart()
		h.clock.advance(5 * time.Second)
		h.setWebStatus("1", h.deadlineExceeded(h.rfc3339(0)))
		h.atPoll(4, webPath, func() { h.setWebStatus("1", rolledOut(1, 2)) })
		h.wantApplied("1.0.0")
	})
}

func TestJobThatRanOutOfTimeFails(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.api.jobState = ""
	h.startMigrate(func() { h.api.edit(migratePath, func(job map[string]any) { job["status"] = outOfTime(h) }) })
	h.wantFailed(ReasonJobFailed)
	h.wantWritten("DELETE "+migratePath, false)
}

func TestJobWhosePodsAreRefusedIsBlocked(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.api.jobState = ""
	h.startMigrate(func() { h.failedCreate(h.uid(migratePath), "admission webhook denied the request", 0) })
	if status := h.wantBlocked(ReasonPodsRefused); !strings.Contains(status.Message, "admission webhook denied") {
		t.Errorf("message = %q", status.Message)
	}
	h.clock.advance(5 * time.Minute)
	h.wantBlocked(ReasonPodsRefused)
	h.runOwned(migratePath, "migrate-x", startedPod())
	polls := 0
	h.api.onRequest(func(_, path string) {
		if path == migratePath {
			if polls++; polls == 4 {
				h.api.edit(migratePath, func(job map[string]any) { job["status"] = jobStatus("Complete") })
			}
		}
	})
	h.wantApplied("1.0.0")
}

func TestHealthThatCannotBeReadIsAnError(t *testing.T) {
	t.Parallel()
	database := func(h *harness) objectKey {
		h.api.put(h.t, databasePath, map[string]any{"metadata": map[string]any{"name": "db"}, "spec": map[string]any{"replicas": 1}, "status": map[string]any{"observedGeneration": 1}})
		return objectKey{apiVersion: "apps/v1", kind: "StatefulSet", namespace: computeNamespace, name: "db"}
	}
	web := func(h *harness) objectKey {
		h.api.put(h.t, webPath, named(map[string]any{"status": map[string]any{}}, "web"))
		h.setWebStatus("1", map[string]any{"observedGeneration": float64(1)})
		h.replicaSetOfWeb("1", nil)
		return objectKey{apiVersion: "apps/v1", kind: "Deployment", namespace: computeNamespace, name: "web"}
	}
	for path, workload := range map[string]func(h *harness) objectKey{
		webPath: web, replicaSetsPath: web, podsPath: web, computeEvents: database,
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			key := workload(h)
			h.api.fail(http.MethodGet, path, http.StatusForbidden)
			s := &session{Applier: h.applier, state: PlatformState{Status: PlatformStatus{Operation: &Operation{}}}}
			if _, err := s.rolloutOf(t.Context(), s.newClusterView(), []objectKey{key}); err == nil {
				t.Error("an unreadable workload was judged")
			}
		})
	}
}

func TestRetriedReleaseStartsANewOperation(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1, withManifest(func(m *release.Manifest) { m.Steps[2].TimeoutSeconds = 1 }))
	h.api.rollout = false
	h.api.onRequest(func(_, path string) {
		if path == webPath {
			h.clock.advance(time.Second)
		}
	})
	failed := h.wantFailed(ReasonStepTimeout)
	h.wantFailed(ReasonStepTimeout)
	h.api.edit(statePath, func(state map[string]any) {
		child(state, "metadata")["annotations"] = map[string]any{RetryAnnotation: "1"}
	})
	if again := h.wantFailed(ReasonStepTimeout); again.Operation.ID == failed.Operation.ID {
		t.Error("the retry went on with the failed operation")
	}
}
