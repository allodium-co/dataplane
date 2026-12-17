package releaseapplier

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const clusterSpecPath = "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/tenant-compute/clusterspecs/default"

func watchingFor(period time.Duration) func(*Config) {
	return func(cfg *Config) { cfg.WatchPeriod = period }
}

func (h *harness) advanceEachPoll(d time.Duration, also func(watched time.Duration)) {
	var began time.Time
	h.api.onRequest(func(verb, path string) {
		state, _ := h.api.object(statePath)
		if verb != http.MethodGet || path != webPath || text(state, "status", "operation", "stepName") != watchStepName {
			return
		}
		if began.IsZero() {
			began = h.clock.Now()
		}
		h.clock.advance(d)
		if also != nil {
			also(h.clock.Now().Sub(began))
		}
	})
}

func TestReleaseIsAppliedOnlyAfterTheWatchPeriod(t *testing.T) {
	t.Parallel()
	h := newHarness(t, watchingFor(5*time.Minute))
	h.publish("1.0.0", 1)
	var watched time.Duration
	h.advanceEachPoll(20*time.Second, func(so time.Duration) {
		if watched = so; so < 5*time.Minute && h.status().Applied != nil {
			t.Error("recorded as applied before the watch period ended")
		}
	})
	h.wantApplied("1.0.0")
	if watched < 5*time.Minute || watched > 6*time.Minute {
		t.Errorf("watched for %s, want 5m", watched)
	}
}

func TestRestartContinuesTheSameWatch(t *testing.T) {
	t.Parallel()
	h := newHarness(t, watchingFor(5*time.Minute))
	h.publish("1.0.0", 1)
	h.advanceEachPoll(20*time.Second, func(so time.Duration) {
		if so >= 2*time.Minute {
			h.api.fail(http.MethodGet, webPath, http.StatusServiceUnavailable)
		}
	})
	_ = h.tickError()
	began := h.status().Operation.StepStartedAt
	h.api.onRequest(nil)
	h.api.heal()
	h.api.forgetWrites()
	h.restart()
	h.clock.advance(4 * time.Minute)
	status := h.wantApplied("1.0.0")
	if applied, _ := parseTime(status.Applied.AppliedAt); began == "" || applied.Sub(mustParse(t, began)) > 7*time.Minute {
		t.Errorf("the watch that began at %s ended at %s", began, status.Applied.AppliedAt)
	}
	if writes := h.api.platformWrites(); len(writes) != 1 || writes[0] != http.MethodPatch+" "+webPath || h.marker(webPath) == "" {
		t.Errorf("the continued watch wrote %v, want only the mark of the release", writes)
	}
}

func mustParse(t *testing.T, raw string) time.Time {
	t.Helper()
	parsed, ok := parseTime(raw)
	if !ok {
		t.Fatalf("%q is not a time", raw)
	}
	return parsed
}

func (h *harness) webRuns(pod map[string]any) {
	h.t.Helper()
	h.setWebStatus("1", rolledOut(1, 2))
	h.runOwned(h.replicaSetOfWeb("1", nil), "web-1-a", pod)
}

func TestCrashLoopDuringTheWatchFailsTheRelease(t *testing.T) {
	t.Parallel()
	h := newHarness(t, watchingFor(5*time.Minute))
	h.publish("1.0.0", 1)
	var failedAfter time.Duration
	h.advanceEachPoll(20*time.Second, func(so time.Duration) {
		if failedAfter = so; so == time.Minute || (so > time.Minute && so < 80*time.Second) {
			h.webRuns(crashingPod(3, h.rfc3339(0)))
		}
	})
	status := h.wantFailed(ReasonUnhealthy)
	if status.Applied != nil || status.Failure.Step != watchStepName || !strings.Contains(status.Message, "Deployment tenant-compute/web") || !strings.Contains(status.Message, "restarted 3 times") {
		t.Errorf("applied = %+v failure = %+v", status.Applied, status.Failure)
	}
	if failedAfter > 2*time.Minute {
		t.Errorf("failed only after %s", failedAfter)
	}
}

func TestContainerThatRecoveredBeforeTheWatchIsHealthy(t *testing.T) {
	t.Parallel()
	h := newHarness(t, watchingFor(time.Minute))
	h.publish("1.0.0", 1)
	h.advanceEachPoll(20*time.Second, func(so time.Duration) {
		if so < 30*time.Second {
			recovered := crashingPod(4, h.rfc3339(-time.Minute))
			child(recovered, "status")["containerStatuses"].([]any)[0].(map[string]any)["state"] = map[string]any{"running": map[string]any{"startedAt": h.rfc3339(-30 * time.Second)}}
			h.webRuns(recovered)
		}
	})
	h.wantApplied("1.0.0")
}

func terminated(exitCode int, started, finished string) map[string]any {
	return map[string]any{"terminated": map[string]any{"exitCode": exitCode, "startedAt": started, "finishedAt": finished}}
}

func TestContainerThatIsDownButDoesNotCrashLoopIsHealthy(t *testing.T) {
	t.Parallel()
	for name, pod := range map[string]func(h *harness) map[string]any{
		"an init container that finished after three failures": func(h *harness) map[string]any {
			pod, at := startedPod(), h.rfc3339(-5*time.Minute)
			child(pod, "status")["initContainerStatuses"] = []any{map[string]any{
				"name": "wait", "restartCount": 3, "state": terminated(0, at, at), "lastState": terminated(1, at, at),
			}}
			return pod
		},
		"one restart after weeks": func(h *harness) map[string]any {
			pod := crashingPod(3, h.rfc3339(-500*time.Hour))
			child(pod, "status")["containerStatuses"].([]any)[0].(map[string]any)["state"] = terminated(1, h.rfc3339(-499*time.Hour), h.rfc3339(0))
			return pod
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, watchingFor(time.Minute))
			h.publish("1.0.0", 1)
			h.advanceEachPoll(20*time.Second, func(time.Duration) { h.webRuns(pod(h)) })
			h.wantApplied("1.0.0")
		})
	}
}

func TestPlatformThatStaysUnhealthyFailsTheRelease(t *testing.T) {
	t.Parallel()
	h := newHarness(t, watchingFor(5*time.Minute))
	h.publish("1.0.0", 1)
	var watched time.Duration
	h.advanceEachPoll(20*time.Second, func(so time.Duration) {
		watched = so
		h.setWebStatus("1", map[string]any{"observedGeneration": float64(1), "replicas": float64(2), "updatedReplicas": float64(2), "readyReplicas": float64(1), "availableReplicas": float64(1)})
	})
	status := h.wantFailed(ReasonUnhealthy)
	if want := 5*time.Minute + defaultStepTimeout; watched < want || watched > want+time.Minute || !strings.Contains(status.Message, "1 of 2 replicas") {
		t.Errorf("failed after %s with %q, want %s", watched, status.Message, want)
	}
}

func TestBlockDuringTheWatchStartsItOver(t *testing.T) {
	t.Parallel()
	h := newHarness(t, watchingFor(5*time.Minute))
	h.publish("1.0.0", 1)
	h.putClusterSpec(h.rfc3339(0))
	h.advanceEachPoll(20*time.Second, func(so time.Duration) {
		if so > 2*time.Minute {
			h.webRuns(unschedulablePod("the node is gone"))
			h.setWebStatus("1", map[string]any{"observedGeneration": float64(1)})
		}
	})
	h.reconcileAgentEachPoll()
	first := h.wantBlocked(ReasonUnschedulable)
	if first.Operation.StepName != watchStepName || first.Operation.AgentReconciledAt == "" {
		t.Fatalf("operation = %+v", first.Operation)
	}
	h.clock.advance(time.Hour)
	h.promote("1.0.0", 1, first.Operation.Digest)
	h.webRuns(startedPod())
	var watched time.Duration
	h.advanceEachPoll(20*time.Second, func(so time.Duration) { watched = so })
	h.reconcileAgentEachPoll()
	h.wantApplied("1.0.0")
	if watched < 5*time.Minute {
		t.Errorf("watched for %s after the block, want the whole period", watched)
	}
}

func (h *harness) putClusterSpec(reconciledAt string, workloads ...map[string]any) {
	h.t.Helper()
	spec, status := map[string]any{}, map[string]any{}
	if reconciledAt != "" {
		status["lastReconcileTime"] = reconciledAt
	}
	for _, list := range []string{"warehouses", "sparkClusters"} {
		var desired, observed []any
		for _, workload := range workloads {
			if workload["list"] != list {
				continue
			}
			observed = append(observed, workload)
			if workload["removed"] == nil {
				desired = append(desired, map[string]any{"id": workload["id"]})
			}
		}
		spec[list], status[list] = desired, observed
	}
	h.api.put(h.t, clusterSpecPath, map[string]any{"metadata": map[string]any{"name": "default"}, "spec": spec, "status": status})
}

func (h *harness) reconcileAgentEachPoll() {
	before := h.api.before
	h.api.onRequest(func(verb, path string) {
		if before != nil {
			before(verb, path)
		}
		if verb == http.MethodGet && path == webPath {
			h.api.edit(clusterSpecPath, func(object map[string]any) {
				child(object, "status")["lastReconcileTime"] = h.rfc3339(0)
			})
		}
	})
}

func warehouse(id, phase string) map[string]any {
	return map[string]any{"list": "warehouses", "id": id, "phase": phase, "message": "the Trino coordinator keeps crashing"}
}

func sparkCluster(phase string) map[string]any {
	return map[string]any{"list": "sparkClusters", "id": "sc-1", "phase": phase}
}

func TestBrokenComputeFailsTheRelease(t *testing.T) {
	t.Parallel()
	removed := warehouse("wh-1", "error")
	removed["removed"] = true
	cases := map[string]struct {
		before, after []map[string]any
		message       string
	}{
		"a warehouse that ran":      {[]map[string]any{warehouse("wh-1", "running")}, []map[string]any{warehouse("wh-1", "error")}, "warehouse wh-1 ran before the update and is in error after it: the Trino coordinator keeps crashing"},
		"a Spark cluster that ran":  {[]map[string]any{sparkCluster("running")}, []map[string]any{sparkCluster("error")}, "Spark cluster sc-1 ran before"},
		"broken before":             {[]map[string]any{warehouse("wh-1", "error")}, []map[string]any{warehouse("wh-1", "error")}, ""},
		"starting before":           {[]map[string]any{warehouse("wh-1", "starting")}, []map[string]any{warehouse("wh-1", "error")}, ""},
		"created during the update": {nil, []map[string]any{warehouse("wh-1", "error")}, ""},
		"stopped by its user":       {[]map[string]any{warehouse("wh-1", "running")}, []map[string]any{warehouse("wh-1", "stopped")}, ""},
		"removed by its user":       {[]map[string]any{warehouse("wh-1", "running")}, []map[string]any{removed}, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, watchingFor(time.Minute))
			h.publish("1.0.0", 1)
			h.putClusterSpec(h.rfc3339(0), tc.before...)
			h.onceWebIsApplied(func() {
				h.putClusterSpec(h.rfc3339(0), tc.after...)
				h.advanceEachPoll(30*time.Second, nil)
				h.reconcileAgentEachPoll()
			})
			if tc.message == "" {
				h.wantApplied("1.0.0")
				return
			}
			if status := h.wantFailed(ReasonUnhealthy); !strings.Contains(status.Message, tc.message) {
				t.Errorf("message = %q, want %q", status.Message, tc.message)
			}
		})
	}
}

func TestComputeTheClusterDoesNotLetRunBlocks(t *testing.T) {
	t.Parallel()
	h := newHarness(t, watchingFor(time.Minute))
	h.publish("1.0.0", 1)
	h.putClusterSpec(h.rfc3339(0), warehouse("wh-1", "running"))
	const coordinator = "/apis/apps/v1/namespaces/tenant-compute/deployments/wh-1"
	const set = replicaSetsPath + "/wh-1-1"
	h.onceWebIsApplied(func() {
		h.putClusterSpec(h.rfc3339(0), warehouse("wh-1", "error"))
		h.api.rollout = false
		h.setWebStatus("1", rolledOut(1, 2))
		h.api.put(t, coordinator, named(map[string]any{"status": map[string]any{"observedGeneration": 1}}, "wh-1", revision("1"), map[string]any{"labels": map[string]any{"warehouse-id": "wh-1"}}))
		h.api.put(t, set, named(map[string]any{}, "wh-1-1", revision("1"), ownedByUID(h.uid(coordinator))))
		h.runOwned(set, "wh-1-1-a", unschedulablePod("Insufficient memory"))
		h.advanceEachPoll(20*time.Second, nil)
		h.reconcileAgentEachPoll()
	})
	if status := h.wantBlocked(ReasonUnschedulable); !strings.Contains(status.Message, "warehouse wh-1") || !strings.Contains(status.Message, "Insufficient memory") {
		t.Errorf("message = %q", status.Message)
	}
	h.api.edit(clusterSpecPath, func(object map[string]any) {
		child(object, "status")["warehouses"] = []any{warehouse("wh-1", "running")}
	})
	h.wantApplied("1.0.0")
}

func TestTheAgentMustReconcileDuringTheWatch(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		baseline string
		options  []releaseOption
		applied  bool
	}{
		"it reconciled only before": {"2026-12-15T11:59:00Z", nil, false},
		"it never reconciled":       {"", nil, false},
		"it never reconciled and the release runs nothing in the compute namespace": {"", []releaseOption{withTemplates(func(templates map[string]string) { delete(templates, "web") })}, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1, tc.options...)
			h.putClusterSpec(tc.baseline)
			h.advanceEachPoll(time.Minute, nil)
			if tc.applied {
				h.wantApplied("1.0.0")
				return
			}
			if status := h.wantFailed(ReasonUnhealthy); !strings.Contains(status.Message, "the agent has not reconciled") {
				t.Errorf("message = %q", status.Message)
			}
		})
	}
}

func TestRunningComputeOutlivesAReplacedOperation(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.putClusterSpec(h.rfc3339(0), warehouse("wh-1", "running"), warehouse("wh-2", "error"), sparkCluster("running"))
	h.api.jobState = "Failed"
	if status := h.wantFailed(ReasonJobFailed); !slices.Equal(status.Operation.RunningCompute, []string{"sc-1", "wh-1"}) {
		t.Fatalf("running = %v", status.Operation.RunningCompute)
	}
	h.putClusterSpec(h.rfc3339(0), warehouse("wh-1", "error"), warehouse("wh-2", "running"), sparkCluster("running"))
	h.publish("1.0.1", 2)
	h.reconfigure(h.cfg.Policy, "1.0.1")
	if status := h.wantFailed(ReasonJobFailed); status.Operation.Version != "1.0.1" || !slices.Equal(status.Operation.RunningCompute, []string{"sc-1", "wh-1", "wh-2"}) {
		t.Errorf("operation = %+v", status.Operation)
	}
}

func TestComputeThatCannotBeReadStopsTheTick(t *testing.T) {
	t.Parallel()
	const list = "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/tenant-compute/clusterspecs"
	for _, step := range []string{"", "wait-app", pruneStepName, watchStepName} {
		t.Run("after "+step, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			h.api.onRequest(func(_, path string) {
				state, _ := h.api.object(statePath)
				if path == list && text(state, "status", "operation", "stepName") == step {
					h.api.fail(http.MethodGet, list, http.StatusForbidden)
				}
			})
			if step == "wait-app" {
				h.wantApplied("1.0.0")
				return
			}
			if err := h.tickError(); !strings.Contains(err.Error(), "ClusterSpec") {
				t.Errorf("Tick = %v", err)
			}
			if status := h.status(); status.Applied != nil || status.Failure != nil || (step == "") != (status.Operation == nil) {
				t.Errorf("status = %+v", status)
			}
		})
	}
}

func TestWatchReadsEveryNeededObjectOrStops(t *testing.T) {
	t.Parallel()
	for _, path := range []string{podsPath, "/apis/apps/v1/namespaces/tenant-compute/deployments"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, watchingFor(time.Minute))
			h.publish("1.0.0", 1)
			h.putClusterSpec(h.rfc3339(0), warehouse("wh-1", "running"))
			h.advanceEachPoll(time.Second, func(time.Duration) {
				h.webRuns(startedPod())
				h.api.edit(clusterSpecPath, func(object map[string]any) {
					child(object, "status")["warehouses"] = []any{warehouse("wh-1", "error")}
				})
				h.api.fail(http.MethodGet, path, http.StatusForbidden)
			})
			h.reconcileAgentEachPoll()
			if err := h.tickError(); !strings.Contains(err.Error(), "403") && !strings.Contains(err.Error(), "not allowed") {
				t.Errorf("Tick = %v", err)
			}
		})
	}
}
