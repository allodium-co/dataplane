package releaseapplier

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func (h *harness) wantEvents(want map[string]int) {
	h.t.Helper()
	for _, reason := range []string{ReleaseAppliedEventReason, ReleaseFailedEventReason, ReleaseBlockedEventReason, ReleaseRolledBackEventReason, RollbackFailedEventReason, RollbackHaltedEventReason} {
		if posted := h.api.postedEvents(reason); len(posted) != want[reason] {
			h.t.Errorf("%d %s events, want %d: %v", len(posted), reason, want[reason], posted)
		}
	}
}

func (h *harness) scrape() string {
	h.t.Helper()
	recorder := httptest.NewRecorder()
	h.applier.MetricsHandler().ServeHTTP(recorder, httptest.NewRequestWithContext(h.t.Context(), http.MethodGet, "/metrics", nil))
	body, err := io.ReadAll(recorder.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(body)
}

func (h *harness) wantMetrics(lines ...string) {
	h.t.Helper()
	body := h.scrape()
	for _, line := range lines {
		if !strings.Contains(body, line+"\n") {
			h.t.Errorf("metrics lack %q:\n%s", line, body)
		}
	}
}

func TestEachOutcomeIsReportedOnce(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.turnOffAutomaticRollback()
	h.publishStuckWeb(unschedulablePod("Insufficient cpu"))
	for range 3 {
		h.wantBlocked(ReasonUnschedulable)
	}
	h.wantEvents(map[string]int{ReleaseBlockedEventReason: 1})
	h.wantMetrics(
		`allodium_release_applier_outcomes_total{outcome="blocked",reason="unschedulable"} 1`,
		`allodium_release_applier_phase{phase="Blocked"} 1`,
		`allodium_release_applier_phase{phase="Applying"} 0`,
	)
	h.restart()
	h.wantBlocked(ReasonUnschedulable)
	h.wantEvents(map[string]int{ReleaseBlockedEventReason: 1})

	h.setWebStatus("1", rolledOut(1, 2))
	for range 3 {
		h.wantApplied("1.0.0")
	}
	h.wantEvents(map[string]int{ReleaseAppliedEventReason: 1, ReleaseBlockedEventReason: 1})
	h.wantMetrics(
		`allodium_release_applier_outcomes_total{outcome="applied",reason=""} 1`,
		`allodium_release_applier_phase{phase="Idle"} 1`,
	)

	h.api.rollout = true
	h.api.jobState = "Failed"
	h.publish("1.0.1", 2)
	for range 3 {
		h.wantFailed(ReasonJobFailed)
	}
	h.restart()
	h.wantFailed(ReasonJobFailed)
	h.wantEvents(map[string]int{ReleaseAppliedEventReason: 1, ReleaseFailedEventReason: 1, ReleaseBlockedEventReason: 1})
	event := h.api.postedEvents(ReleaseFailedEventReason)[0]
	if text(event, "type") != "Warning" || text(event, "involvedObject", "kind") != PlatformStateKind || !strings.Contains(text(event, "message"), "release 1.0.1 failed (job_failed)") {
		t.Errorf("event = %v", event)
	}
	if applied := h.api.postedEvents(ReleaseAppliedEventReason)[0]; text(applied, "type") != "Normal" || !strings.Contains(text(applied, "message"), "1.0.0") {
		t.Errorf("event = %v", applied)
	}
}

func TestResumedBlockIsNotReportedAgain(t *testing.T) {
	t.Parallel()
	for name, restart := range map[string]bool{"by the same process": false, "after a crash": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publishStuckWeb(unschedulablePod("Insufficient cpu"))
			h.wantBlocked(ReasonUnschedulable)
			h.api.fail(http.MethodGet, podsPath, http.StatusInternalServerError)
			_ = h.tickError()
			h.api.heal()
			if phase := h.status().Phase; phase != PhaseApplying {
				t.Fatalf("control: phase = %s, want the resumed operation's", phase)
			}
			if restart {
				h.restart()
			}
			h.wantBlocked(ReasonUnschedulable)
			h.wantEvents(map[string]int{ReleaseBlockedEventReason: 1})
		})
	}
}

func TestReportedBefore(t *testing.T) {
	t.Parallel()
	a := &Applier{}
	applying := PlatformStatus{Phase: PhaseApplying, Target: &Target{Version: "1.0.0"}, Operation: &Operation{Version: "1.0.0"}}
	if got := a.reportedBefore(applying); got.phase != PhaseApplying {
		t.Errorf("an operation never seen blocked = %+v", got)
	}
	a.lastReported = &reportedOutcome{phase: PhaseFailed}
	if got := a.reportedBefore(applying); got.phase != PhaseFailed {
		t.Errorf("a resumed operation = %+v, want what this process reported", got)
	}
	if got := a.reportedBefore(PlatformStatus{Phase: PhaseIdle}); got.phase != PhaseIdle {
		t.Errorf("a settled status = %+v, want the status itself", got)
	}
}

func TestUnreadableStateIsReportedOnce(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.api.edit(statePath, func(object map[string]any) { child(object, "status")["floors"] = "gone" })
	for range 2 {
		h.restart()
		if state, err := h.applier.Tick(t.Context()); err != nil || state.Status.Reason != ReasonTrustRecordUnreadable {
			t.Fatalf("Tick = %+v, %v", state.Status, err)
		}
	}
	h.wantEvents(map[string]int{ReleaseAppliedEventReason: 1, ReleaseBlockedEventReason: 1})
	h.wantMetrics(`allodium_release_applier_phase{phase="Blocked"} 1`)
}

type storeWithUndecodableAnswers struct{ StateStore }

func (s storeWithUndecodableAnswers) ReplaceStatus(context.Context, PlatformState) (PlatformState, error) {
	return PlatformState{}, ErrStateUndecodable
}

func TestUndecodableAnswerToAWriteBlocks(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.applier.deps.State = storeWithUndecodableAnswers{h.applier.deps.State}
	state, err := h.applier.Tick(t.Context())
	if err != nil || state.Status.Phase != PhaseBlocked || state.Status.Reason != ReasonTrustRecordUnreadable {
		t.Errorf("Tick = %+v, %v, want Blocked/%s", state.Status, err, ReasonTrustRecordUnreadable)
	}
	h.wantNoPlatformWrites()
}

func TestLostEventsStopNothing(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.api.fail(http.MethodPost, eventsPath, http.StatusForbidden)
	h.wantApplied("1.0.0")
	h.applier.deps.Events = nil
	h.api.drop(factsPath)
	h.wantBlocked(ReasonInstallConfigInvalid)
	h.wantMetrics(`allodium_release_applier_outcomes_total{outcome="blocked",reason="install_config_invalid"} 1`)
	if got := describeOutcome(reportedOutcome{reason: "r"}, "is blocked", "m"); got != "the updater is blocked (r): m" {
		t.Errorf("an outcome of no release = %q", got)
	}
}
