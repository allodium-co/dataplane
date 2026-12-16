package symptom

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
)

const (
	appliedEvent = "Normal " + releaseapplier.ReleaseAppliedEventReason
	failedEvent  = "Warning " + releaseapplier.ReleaseFailedEventReason
	blockedEvent = "Warning " + releaseapplier.ReleaseBlockedEventReason
)

func waitingHalfAMinute(r *testRelease) {
	for i, step := range r.manifest.Steps {
		if step.Kind == release.StepWait {
			r.manifest.Steps[i].TimeoutSeconds = 30
		}
	}
}

func newUpdateHarness(t *testing.T) *applierHarness {
	t.Helper()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	return h
}

func (h *applierHarness) wantStillOn(version string, status releaseapplier.PlatformStatus) {
	h.t.Helper()
	if status.Applied == nil || status.Applied.Version != version {
		h.t.Errorf("applied = %+v, want %s", status.Applied, version)
	}
}

func TestReleaseThatDoesNotRunWellFailsForGood(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		fate    podFate
		message string
	}{
		"its pods never become Ready": {neverReady(), "Deployment"},
		"its container crash-loops":   {crashLoops(), "container main of pod web-2-0 keeps crashing: restarted 5 times, last exit Error (exit code 3)"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newUpdateHarness(t)
			h.restart(withoutAutomaticRollback)
			h.kubelet.setPodFate(ofRelease("web", "1.1.0"), tc.fate)
			digest := h.offer("1.1.0", 2, waitingHalfAMinute)
			status := h.tickWhile(func(context.Context) {
				h.waitForStep("wait-app")
				eventually(t, "a release that "+tc.fate.name, func(context.Context) bool { return h.kubelet.anyPlayed(tc.fate) })
				h.clock.advance(time.Minute)
			})
			h.wantStillOn("1.0.0", status)
			if status.Phase != releaseapplier.PhaseFailed || status.Reason != releaseapplier.ReasonStepTimeout {
				t.Errorf("status = %s/%s %q", status.Phase, status.Reason, status.Message)
			}
			if status.Failure == nil || status.Failure.Digest != string(digest) || status.Failure.Step != "wait-app" || !strings.Contains(status.Message, tc.message) {
				t.Errorf("failure = %+v, want %q", status.Failure, tc.message)
			}

			h.kubelet.setPodFate(ofRelease("web", "1.1.0"), becomesReady())
			for range 3 {
				again := h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonStepTimeout)
				h.wantStillOn("1.0.0", again)
				if !reflect.DeepEqual(again.Failure, status.Failure) || again.Operation.ID != status.Operation.ID {
					t.Errorf("the failed release was tried again: %+v then %+v", status.Operation, again.Operation)
				}
			}
			h.wantOutcomeEvents(map[string]int{appliedEvent: 1, failedEvent: 1})
		})
	}
}

func TestReleaseTheClusterDoesNotLetRunWaitsAndCompletesByItself(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		fate    podFate
		reason  string
		message string
	}{
		"pods that cannot be scheduled":    {cannotBeScheduled(), releaseapplier.ReasonUnschedulable, "0/3 nodes are available"},
		"an image that cannot be pulled":   {imagePullFails(), releaseapplier.ReasonImagePullFailed, "403 Forbidden"},
		"pods the API server does not let": {isRefused(), releaseapplier.ReasonPodsRefused, "exceeded quota"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newUpdateHarness(t)
			h.kubelet.setPodFate(ofRelease("web", "1.1.0"), tc.fate)
			h.offer("1.1.0", 2, waitingHalfAMinute)
			var operation string
			for range 3 {
				status := h.wantRefused(tc.reason)
				h.wantStillOn("1.0.0", status)
				if status.Failure != nil || status.Operation == nil || !strings.Contains(status.Message, tc.message) {
					t.Fatalf("failure = %+v operation = %+v message = %q", status.Failure, status.Operation, status.Message)
				}
				if operation != "" && operation != status.Operation.ID {
					t.Error("a blocked release started over instead of waiting")
				}
				operation = status.Operation.ID
				h.clock.advance(15 * time.Minute)
				h.passProgressDeadlineOfWeb()
				h.verifierPoll()
			}
			h.restart()
			h.wantRefused(tc.reason)

			h.kubelet.setPodFate(ofRelease("web", "1.1.0"), becomesReady())
			h.wantOutcomeEvents(map[string]int{appliedEvent: 1, blockedEvent: 1})
			h.clock.advance(time.Minute)
			h.passProgressDeadlineOfWeb()
			h.tickUntilApplied("1.1.0")
			h.wantOutcomeEvents(map[string]int{appliedEvent: 2, blockedEvent: 1})
		})
	}
}

func (h *applierHarness) tickUntilApplied(version string) {
	h.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		status := h.tick()
		if status.Failure != nil {
			h.t.Fatalf("failure = %+v, want the release to complete by itself", status.Failure)
		}
		if status.Phase == releaseapplier.PhaseIdle && status.Applied.Version == version {
			return
		}
	}
	h.t.Fatalf("release %s never completed: %+v", version, h.status())
}

func TestJobTheClusterDoesNotLetRunWaitsAndCompletesByItself(t *testing.T) {
	t.Parallel()
	t.Run("its pod is refused", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		h.kubelet.setPodFate("migrate", isRefused())
		h.offer("1.1.0", 2)
		for range 3 {
			if status := h.wantRefused(releaseapplier.ReasonPodsRefused); status.Failure != nil || status.Operation.StepName != "migrate-app" || !strings.Contains(status.Message, "exceeded quota") {
				t.Errorf("failure = %+v operation = %+v message = %q", status.Failure, status.Operation, status.Message)
			}
			h.clock.advance(15 * time.Minute)
			h.verifierPoll()
		}
		h.kubelet.forgetPodFate("migrate")
		h.tickUntilApplied("1.1.0")
		h.wantOutcomeEvents(map[string]int{appliedEvent: 2, blockedEvent: 1})
	})
	t.Run("it hit its own deadline before its pod was scheduled", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		h.kubelet.setPodFate("migrate", cannotBeScheduled())
		h.offer("1.1.0", 2)
		h.wantRefused(releaseapplier.ReasonUnschedulable)
		neverRan := h.get(jobResource, h.computeNS, "migrate").Metadata.UID
		h.passActiveDeadlineOfMigrate()
		if status := h.wantRefused(releaseapplier.ReasonUnschedulable); status.Failure != nil {
			t.Errorf("failure = %+v", status.Failure)
		}
		h.kubelet.forgetPodFate("migrate")
		h.tickUntilApplied("1.1.0")
		if h.get(jobResource, h.computeNS, "migrate").Metadata.UID == neverRan {
			t.Error("the Job that never ran counts as done")
		}
		h.wantOutcomeEvents(map[string]int{appliedEvent: 2, blockedEvent: 1})
	})
}

func TestJobThatLostItsTimeToABlockStartsOver(t *testing.T) {
	t.Parallel()
	h := newUpdateHarness(t)
	h.kubelet.setPodFate("migrate", cannotBeScheduled())
	h.offer("1.1.0", 2)
	h.wantRefused(releaseapplier.ReasonUnschedulable)
	outOfTime := h.get(jobResource, h.computeNS, "migrate").Metadata.UID
	h.kubelet.setPodFate("migrate", neverReady())
	if err := h.kubelet.sync(timeout(t, 15*time.Second), h.computeNS); err != nil {
		t.Fatal(err)
	}
	status := h.tickWhile(func(context.Context) {
		eventually(t, "the Job's pod is seen running", func(context.Context) bool { return h.status().Operation.BlockedReason == "" })
		h.passActiveDeadlineOfMigrate()
		h.kubelet.forgetPodFate("migrate")
	})
	if status.Failure != nil {
		t.Errorf("failure = %+v, want the release to complete by itself", status.Failure)
	}
	h.wantStillOn("1.1.0", status)
	if h.get(jobResource, h.computeNS, "migrate").Metadata.UID == outOfTime {
		t.Error("the Job that ran out of time counts as done")
	}
	h.wantOutcomeEvents(map[string]int{appliedEvent: 2, blockedEvent: 1})
}

func watchingFor(period time.Duration) func(*releaseapplier.Config) {
	return func(cfg *releaseapplier.Config) { cfg.WatchPeriod = period }
}

func TestReleaseThatStartsCrashingWhileWatchedFails(t *testing.T) {
	t.Parallel()
	h := newUpdateHarness(t)
	h.restart(watchingFor(5*time.Minute), withoutAutomaticRollback)
	h.kubelet.setPodFate(ofRelease("web", "1.1.0"), becomesReady())
	h.offer("1.1.0", 2)
	status := h.tickWhile(func(context.Context) {
		h.waitForStep("watch")
		if during := h.status(); during.Phase != releaseapplier.PhaseApplying || during.Applied.Version != "1.0.0" {
			t.Errorf("while watched: %s with %+v applied", during.Phase, during.Applied)
		}
		h.kubelet.setPodFate(ofRelease("web", "1.1.0"), crashLoops())
	})
	h.wantStillOn("1.0.0", status)
	if status.Phase != releaseapplier.PhaseFailed || status.Reason != releaseapplier.ReasonUnhealthy || !strings.Contains(status.Message, "restarted 5 times") {
		t.Errorf("status = %s/%s %q", status.Phase, status.Reason, status.Message)
	}
	h.wantStillOn("1.0.0", h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonUnhealthy))
	h.wantOutcomeEvents(map[string]int{appliedEvent: 1, failedEvent: 1})
}

func TestWarehouseBrokenByTheUpdateFailsIt(t *testing.T) {
	t.Parallel()
	const id = "wh-1"
	updateWith := func(t *testing.T, before string) (*applierHarness, releaseapplier.PlatformStatus) {
		t.Helper()
		h := newUpdateHarness(t)
		h.createWarehouse(id, before)
		h.restart(watchingFor(5 * time.Minute))
		h.offer("1.1.0", 2)
		return h, h.tickWhile(func(context.Context) {
			h.waitForStep("watch")
			h.clock.advance(time.Minute)
			h.agentReports(id, "error")
			time.Sleep(500 * time.Millisecond)
			h.clock.advance(15 * time.Minute)
		})
	}
	t.Run("it ran before", func(t *testing.T) {
		t.Parallel()
		h, status := updateWith(t, "running")
		h.wantStillOn("1.0.0", status)
		if status.Phase != releaseapplier.PhaseFailed || status.Reason != releaseapplier.ReasonUnhealthy || !strings.Contains(status.Message, "warehouse "+id) {
			t.Errorf("status = %s/%s %q", status.Phase, status.Reason, status.Message)
		}
	})
	t.Run("it was broken before", func(t *testing.T) {
		t.Parallel()
		h, status := updateWith(t, "error")
		h.wantStillOn("1.1.0", status)
	})
}

func TestCrashingPodsOfTheReplacedReleaseDoNotMatter(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, watchingFor(time.Second))
	web := ofRelease("web", "1.0.0")
	h.kubelet.setPodFate(web, becomesReady())
	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.kubelet.setPodFate(web, crashLoops())
	if err := h.kubelet.sync(timeout(t, 15*time.Second), h.computeNS); err != nil {
		t.Fatal(err)
	}
	h.kubelet.setPodFate(ofRelease("web", "1.1.0"), becomesReady())
	h.offer("1.1.0", 2)
	h.wantApplied("1.1.0")
	pods, err := h.list(timeout(t, 15*time.Second), podResource, h.computeNS)
	if err != nil || len(pods) != 2 {
		t.Errorf("control: %d pods, %v, want the crashing old one beside the new one", len(pods), err)
	}
}
