package releaseapplier

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func migratingFirst(m *release.Manifest) {
	m.Steps = []release.Step{m.Steps[1], m.Steps[0], m.Steps[2]}
}

func contracting(m *release.Manifest) {
	m.Migrations = []release.Migration{{ID: "0002-drop", Component: "app", Job: "migrate", Class: release.MigrationContract}}
}

func digestOf(letter string) string {
	return "sha256:" + strings.Repeat(letter, 64)
}

func (h *harness) failUpdate(version string, sequence int64, options ...releaseOption) string {
	h.t.Helper()
	digest := h.publish(version, sequence, options...)
	h.api.jobState = "Failed"
	h.wantFailed(ReasonJobFailed)
	h.api.jobState = "Complete"
	h.api.forgetWrites()
	return digest
}

func newFailedUpdate(t *testing.T, options ...releaseOption) *harness {
	t.Helper()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.failUpdate("1.1.0", 2, options...)
	return h
}

func (h *harness) wantRolledBack() PlatformStatus {
	h.t.Helper()
	const from, to = "1.1.0", "1.0.0"
	status := h.tick()
	if status.Phase != PhaseFailed || status.Reason != ReasonRolledBack || status.Target.Version != from || status.Applied.Version != to || status.Operation != nil {
		h.t.Fatalf("status = %s/%s %q applied %+v, want %s rolled back to %s", status.Phase, status.Reason, status.Message, status.Applied, from, to)
	}
	return status
}

func (h *harness) setWebOrigin(origin string) {
	h.api.edit(webPath, func(object map[string]any) {
		setMetadataEntry(child(object, "metadata"), "annotations", OriginAnnotation, origin)
	})
}

func TestUpdateThatChangedNothingIsRolledBackOnlyWithProof(t *testing.T) {
	t.Parallel()
	db := statefulSetsPath + "/db"
	cases := map[string]struct {
		arrange func(h *harness)
		reason  string
		finding string
	}{
		"mixed versions": {reason: ReasonOriginNotShown, finding: "1.0.0, 1.1.0", arrange: func(h *harness) {
			h.api.put(h.t, db, releaseWorkload("1.1.0", releaseverifier.OwnerLabelValue))
		}},
		"no version shown": {reason: ReasonOriginNotShown, finding: "no running workload shows", arrange: func(h *harness) { h.relabelWeb("app") }},
		"an equal version": {reason: ReasonOriginNotShown, finding: "is not older", arrange: func(h *harness) {
			h.editStatus(func(status *PlatformStatus) { status.Operation.Version = "1.0.0" })
		}},
		"an older failed version": {reason: ReasonOriginNotShown, finding: "is not older", arrange: func(h *harness) {
			h.editStatus(func(status *PlatformStatus) { status.Operation.Version = "0.9.0" })
		}},
		"another digest under the same version": {reason: string(releasetrust.ReasonRollback), finding: "does not follow the running release", arrange: func(h *harness) {
			h.editStatus(func(status *PlatformStatus) { status.Applied.Digest = digestOf("d") })
		}},
		"an origin on a workload without a version": {reason: ReasonOriginNotShown, finding: digestOf("e"), arrange: func(h *harness) {
			unlabelled := releaseWorkload("latest", releaseverifier.OwnerLabelValue)
			child(unlabelled, "metadata")["annotations"] = map[string]any{OriginAnnotation: digestOf("e")}
			h.api.put(h.t, db, unlabelled)
		}},
		"a revoked release": {reason: string(releasetrust.ReasonRevoked), arrange: func(h *harness) {
			h.feed.revoke(release.Revocation{Digest: release.Digest(h.status().Applied.Digest), MinReplacementSequence: 2, Reason: "bad", RevokedAt: h.clock.Now().Format(time.RFC3339)})
		}},
		"even with an approval": {reason: ReasonOriginNotShown, finding: "1.0.0, 1.1.0", arrange: func(h *harness) {
			h.api.put(h.t, db, releaseWorkload("1.1.0", releaseverifier.OwnerLabelValue))
			h.approve(h.status().Applied.Digest)
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newFailedUpdate(t, withManifest(migratingFirst))
			tc.arrange(h)
			status := h.wantFailed(tc.reason)
			if !strings.Contains(status.Message, tc.finding) || status.Rollback != nil || status.Operation.Trigger != TriggerRelease {
				t.Errorf("message = %q rollback = %+v operation = %+v, want %q and nothing begun", status.Message, status.Rollback, status.Operation, tc.finding)
			}
			h.wantNoPlatformWrites()
			h.wantEvents(map[string]int{RollbackHaltedEventReason: 1})
			h.wantMetrics(`allodium_release_applier_outcomes_total{outcome="rollback_halted",reason="` + tc.reason + `"} 1`)
		})
	}
	t.Run("control", func(t *testing.T) {
		t.Parallel()
		h := newFailedUpdate(t, withManifest(migratingFirst))
		h.wantRolledBack()
		h.wantEvents(map[string]int{ReleaseRolledBackEventReason: 1})
		h.wantMetrics(`allodium_release_applier_outcomes_total{outcome="rolled_back",reason=""} 1`)
	})
}

func TestUpdateThatChangedWorkloadsIsRolledBackOnlyByTheirOrigin(t *testing.T) {
	t.Parallel()
	cases := map[string]func(h *harness){
		"another origin": func(h *harness) { h.setWebOrigin(digestOf("e")) },
		"two origins": func(h *harness) {
			other := releaseWorkload("1.0.0", releaseverifier.OwnerLabelValue)
			child(other, "metadata")["annotations"] = map[string]any{OriginAnnotation: digestOf("e")}
			h.api.put(h.t, statefulSetsPath+"/db", other)
		},
		"no origin": func(h *harness) {
			h.api.edit(webPath, func(object map[string]any) { delete(child(object, "metadata", "annotations"), OriginAnnotation) })
		},
	}
	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newFailedUpdate(t)
			arrange(h)
			h.wantFailed(ReasonOriginNotShown)
			h.wantNoPlatformWrites()
		})
	}
	t.Run("control: one workload names the applied release", func(t *testing.T) {
		t.Parallel()
		h := newFailedUpdate(t)
		h.api.put(t, statefulSetsPath+"/db", releaseWorkload("9.9.9", releaseverifier.OwnerLabelValue))
		h.wantRolledBack()
	})
}

func TestOriginThatIsWritten(t *testing.T) {
	t.Parallel()
	db := statefulSetsPath + "/db"
	originOf := func(h *harness) string {
		h.publish("1.1.0", 2)
		h.wantApplied("1.1.0")
		applies := h.api.applies(webPath)
		return text(applies[len(applies)-1], "metadata", "annotations", OriginAnnotation)
	}
	cases := map[string]struct {
		arrange func(h *harness)
		want    func(applied string) string
	}{
		"the recorded release when only it runs": {func(*harness) {}, func(applied string) string { return applied }},
		"the origin already shown": {
			func(h *harness) { h.setWebOrigin(digestOf("e")) },
			func(string) string { return digestOf("e") },
		},
		"none with two origins": {
			func(h *harness) {
				h.setWebOrigin(digestOf("e"))
				other := releaseWorkload("1.0.0", releaseverifier.OwnerLabelValue)
				child(other, "metadata")["annotations"] = map[string]any{OriginAnnotation: digestOf("d")}
				h.api.put(h.t, db, other)
			},
			func(string) string { return "" },
		},
		"none when another release runs too": {
			func(h *harness) {
				h.api.put(h.t, db, releaseWorkload("1.0.1", releaseverifier.OwnerLabelValue))
			},
			func(string) string { return "" },
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			applied := h.wantApplied("1.0.0").Applied.Digest
			if first := h.api.applies(webPath); text(first[0], "metadata", "annotations", OriginAnnotation) != "" {
				t.Error("a first install carries an origin")
			}
			tc.arrange(h)
			if got := originOf(h); got != tc.want(applied) {
				t.Errorf("origin = %q, want %q", got, tc.want(applied))
			}
			live, _ := h.api.object(webPath)
			if left := text(live, "metadata", "annotations", OriginAnnotation); left != "" {
				t.Errorf("origin %s is left after the update", left)
			}
		})
	}
}

func TestOriginOfAWorkloadThatIsGoneStopsNothing(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.setWebOrigin(digestOf("e"))
	s := &session{Applier: h.applier, renewedAt: h.clock.Now()}
	h.api.fail(http.MethodPatch, webPath, http.StatusNotFound)
	if err := s.removeOrigins(t.Context()); err != nil {
		t.Errorf("removeOrigins = %v", err)
	}
	h.api.fail(http.MethodPatch, webPath, http.StatusForbidden)
	if err := s.removeOrigins(t.Context()); err == nil {
		t.Error("a refused write was ignored")
	}
}

func TestMigrationThatCannotBeUndoneStopsTheRollback(t *testing.T) {
	t.Parallel()
	marked := func(t *testing.T) *harness {
		t.Helper()
		h := newHarness(t)
		h.publish("1.0.0", 1)
		h.wantApplied("1.0.0")
		digest := h.publish("1.1.0", 2, withManifest(contracting), withManifest(migratingFirst))
		h.approve(digest)
		h.api.jobState = "Failed"
		h.wantFailed(ReasonJobFailed)
		h.api.jobState = "Complete"
		h.api.forgetWrites()
		return h
	}
	forgetRecord := func(h *harness) {
		h.editStatus(func(status *PlatformStatus) { status.Operation.PointOfNoReturn = "" })
	}
	cases := map[string]struct {
		arrange func(h *harness)
		names   string
	}{
		"only in the record": {func(h *harness) { h.api.drop(migratePath) }, "0002-drop"},
		"only on the Job":    {forgetRecord, "Job tenant-compute/migrate"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := marked(t)
			tc.arrange(h)
			if status := h.wantFailed(ReasonPointOfNoReturn); !strings.Contains(status.Message, tc.names) {
				t.Errorf("message = %q, want %q", status.Message, tc.names)
			}
			h.wantNoPlatformWrites()
		})
	}
	t.Run("not for another release than the one the Job names", func(t *testing.T) {
		t.Parallel()
		h := marked(t)
		forgetRecord(h)
		h.api.edit(migratePath, func(object map[string]any) {
			setMetadataEntry(child(object, "metadata"), "annotations", NoReturnAnnotation, digestOf("e"))
		})
		h.wantRolledBack()
	})
	t.Run("also once another update took over", func(t *testing.T) {
		t.Parallel()
		h := marked(t)
		h.failUpdate("1.1.1", 3)
		h.wantFailed(ReasonPointOfNoReturn)
		if live, _ := h.api.object(migratePath); text(live, "metadata", "annotations", NoReturnAnnotation) != h.status().Applied.Digest {
			t.Errorf("Job = %v, want it marked too", live["metadata"])
		}
	})
}

func TestMigrationsWithoutReturn(t *testing.T) {
	t.Parallel()
	manifest := release.Manifest{Migrations: []release.Migration{
		{ID: "0001", Class: release.MigrationExpand},
		{ID: "0002", Class: release.MigrationContract},
		{ID: "0003", Class: release.MigrationIrreversible},
	}}
	installed := &release.Manifest{Migrations: manifest.Migrations[:2]}
	cases := map[string]struct {
		left      string
		applied   *AppliedRelease
		installed *release.Manifest
		want      []string
	}{
		"a first install":                        {},
		"a settings change":                      {left: "new", applied: &AppliedRelease{Digest: "new"}, installed: installed},
		"an update":                              {left: "old", applied: &AppliedRelease{Digest: "old"}, installed: installed, want: []string{"0003"}},
		"an unknown installed manifest":          {left: "old", applied: &AppliedRelease{Digest: "old"}, want: []string{"0002", "0003"}},
		"a record that disagrees with workloads": {left: "old", applied: &AppliedRelease{Digest: "new"}, installed: installed, want: []string{"0002", "0003"}},
		"an emptied record":                      {left: "old", want: []string{"0002", "0003"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &session{state: PlatformState{Status: PlatformStatus{Applied: tc.applied}}}
			var got []string
			for _, migration := range s.migrationsWithoutReturn(verifiedRelease{digest: "new", manifest: manifest, installedManifest: tc.installed}, tc.left) {
				got = append(got, migration.ID)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("migrations = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestClusterThatDropsThePointOfNoReturnDoesNotMigrate(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.approve(h.publish("1.1.0", 2, withManifest(contracting), withManifest(migratingFirst)))
	h.api.drop(migratePath)
	h.api.pruned = "operation.pointOfNoReturn"
	h.api.forgetWrites()
	for range 2 {
		if status := h.wantBlocked(ReasonTrustRecordUnreadable); !strings.Contains(status.Message, "upgrade the CRD") {
			t.Errorf("message = %q", status.Message)
		}
	}
	h.wantNoPlatformWrites()
	h.api.pruned = ""
	h.wantApplied("1.1.0")
}

type storeWithoutRollbacks struct{ StateStore }

func (s storeWithoutRollbacks) ReplaceStatus(ctx context.Context, state PlatformState) (PlatformState, error) {
	if state.Status.Rollback != nil {
		return PlatformState{}, ErrStateInvalid
	}
	return s.StateStore.ReplaceStatus(ctx, state)
}

func TestClusterThatRefusesTheRecordOfARollbackHaltsIt(t *testing.T) {
	t.Parallel()
	h := newFailedUpdate(t)
	h.applier.deps.State = storeWithoutRollbacks{h.applier.deps.State}
	status := h.wantFailed(ReasonTrustRecordUnreadable)
	if !strings.Contains(status.Message, "upgrade the CRD") || status.Rollback != nil || status.Operation.Version != "1.1.0" {
		t.Errorf("message = %q rollback = %+v operation = %+v", status.Message, status.Rollback, status.Operation)
	}
	h.wantNoPlatformWrites()
	h.publish("1.1.1", 3)
	h.wantApplied("1.1.1")
}

func TestErrorsOfTheAPIServerAreNotARefusal(t *testing.T) {
	t.Parallel()
	for _, path := range []string{approvalsPath, deploymentsPath, jobsPath, allowListPath, factsPath} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			h := newFailedUpdate(t)
			before := h.status()
			h.crashOn(http.MethodGet, path)
			if status := h.status(); status.Phase != before.Phase || status.Reason != before.Reason || status.Rollback != nil {
				t.Errorf("status = %s/%s rollback = %+v, want it unchanged", status.Phase, status.Reason, status.Rollback)
			}
			h.wantRolledBack()
		})
	}
}

func TestChangedFactsStartTheRollbackOver(t *testing.T) {
	t.Parallel()
	h := newFailedUpdate(t)
	h.crashOn(http.MethodPatch, webPath)
	interrupted := h.status()
	if interrupted.Operation.Trigger != TriggerRollback {
		t.Fatalf("control: operation = %+v", interrupted.Operation)
	}
	h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
	status := h.wantRolledBack()
	if *status.Rollback != *interrupted.Rollback {
		t.Errorf("rollback = %+v, want %+v kept", status.Rollback, interrupted.Rollback)
	}
	settings, _ := h.api.object(settingsPath)
	if text(settings, "data", "domain") != "two.example.com" {
		t.Errorf("settings = %v", settings["data"])
	}
}

func TestRefusedRollbackInFlightGivesWayToANewerRelease(t *testing.T) {
	t.Parallel()
	h := newFailedUpdate(t)
	h.crashOn(http.MethodPatch, webPath)
	h.feed.writeHold(release.Digest(h.status().Applied.Digest))
	h.publish("1.0.1", 3)
	if status := h.wantBlocked(string(releasetrust.ReasonHeld)); status.Operation.Trigger != TriggerRollback {
		t.Errorf("operation = %+v", status.Operation)
	}
	h.wantNoPlatformWrites()
	h.publish("1.1.1", 4)
	if status := h.wantApplied("1.1.1"); status.Rollback != nil {
		t.Errorf("rollback = %+v", status.Rollback)
	}
}

func TestHaltedRollbackLeavesTheFailedReleaseToTheRetryAnnotation(t *testing.T) {
	t.Parallel()
	h := newFailedUpdate(t)
	h.feed.writeHold(release.Digest(h.status().Applied.Digest))
	h.wantFailed(string(releasetrust.ReasonHeld))
	h.publish("1.2.0", 3, withManifest(contracting))
	if status := h.wantFailed(string(releasetrust.ReasonHeld)); status.Target.Version != "1.1.0" {
		t.Errorf("target = %+v", status.Target)
	}
	h.wantNoPlatformWrites()
	h.api.edit(statePath, func(object map[string]any) {
		setMetadataEntry(child(object, "metadata"), "annotations", RetryAnnotation, "1")
	})
	h.wantApplied("1.1.0")
}

func TestHaltedRollbackNamesWhyANewerReleaseDoesNotHelp(t *testing.T) {
	t.Parallel()
	h := newFailedUpdate(t)
	h.feed.writeHold(release.Digest(h.status().Applied.Digest))
	h.api.drop(releasePath("1.1.0"))
	h.publish("1.2.0", 3, withManifest(contracting))
	status := h.wantFailed(string(releasetrust.ReasonHeld))
	if !strings.Contains(status.Message, "1.2.0 cannot replace it (approval_missing)") {
		t.Errorf("message = %q", status.Message)
	}
}

func TestFailedReleaseAndOlderOnesStayOutAfterARollback(t *testing.T) {
	t.Parallel()
	for _, policy := range []releaseverifier.UpdatePolicy{releaseverifier.UpdatePolicyAuto, releaseverifier.UpdatePolicyManual} {
		t.Run(string(policy), func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			h.wantApplied("1.0.0")
			between := h.publish("1.0.1", 2)
			failed := h.failUpdate("1.1.0", 3)
			h.wantRolledBack()
			h.approve(failed)
			for _, version := range []string{"1.1.0", "1.0.1"} {
				h.reconfigure(policy, version)
				h.wantRolledBack()
			}
			h.approve(between)
			h.wantRolledBack()
		})
	}
}

func TestRecordOfARollbackThatDoesNotAddUpIsRefused(t *testing.T) {
	t.Parallel()
	cases := map[string]func(status *PlatformStatus){
		"no failed release": func(status *PlatformStatus) { status.Rollback = nil },
		"nothing applied":   func(status *PlatformStatus) { status.Applied = nil },
		"another release":   func(status *PlatformStatus) { status.Operation.Digest = digestOf("e") },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newFailedUpdate(t)
			h.crashOn(http.MethodPatch, webPath)
			h.editStatus(edit)
			h.wantBlocked(ReasonTrustRecordUnreadable)
			h.wantNoPlatformWrites()
		})
	}
}

func (h *harness) putJob(name, owner, operation string, status map[string]any) {
	h.t.Helper()
	object := map[string]any{"metadata": map[string]any{
		"name": name, "labels": map[string]any{releaseverifier.OwnerLabelKey: owner}, "annotations": map[string]any{OperationAnnotation: operation},
	}}
	h.api.put(h.t, jobsPath+"/"+name, object)
	h.api.edit(jobsPath+"/"+name, func(job map[string]any) { job["status"] = status })
}

func TestRollbackStopsOnlyTheJobsOfOtherOperations(t *testing.T) {
	t.Parallel()
	h := newFailedUpdate(t)
	owner := releaseverifier.OwnerLabelValue
	running := map[string]any{"active": float64(1)}
	h.putJob("running", owner, "earlier", running)
	h.putJob("finished", owner, "earlier", jobStatus("Complete"))
	h.putJob("by-hand", "someone", "earlier", running)
	h.putJob("scheduled", owner, "", running)
	h.wantRolledBack()
	for name, want := range map[string]bool{"running": false, "finished": true, "by-hand": true, "scheduled": true} {
		if _, found := h.api.object(jobsPath + "/" + name); found != want {
			t.Errorf("Job %s exists = %t, want %t", name, found, want)
		}
	}
}

func TestRollbackWaitsOnlyForPodsOfReleaseJobs(t *testing.T) {
	t.Parallel()
	podOf := func(job, phase string) map[string]any {
		return map[string]any{
			"metadata": map[string]any{"name": job + "-x", "ownerReferences": []any{map[string]any{"apiVersion": "batch/v1", "kind": "Job", "name": job, "uid": "gone"}}},
			"status":   map[string]any{"phase": phase},
		}
	}
	for _, harmless := range []map[string]any{podOf("backup", "Running"), podOf("migrate", "Succeeded"), podOf("migrate", "Failed")} {
		h := newFailedUpdate(t)
		h.api.put(t, podsPath+"/p", harmless)
		h.wantRolledBack()
	}

	h := newFailedUpdate(t)
	h.api.put(t, podsPath+"/p", podOf("migrate", "Running"))
	polls := 0
	h.api.onRequest(func(verb, path string) {
		if verb == http.MethodGet && path == podsPath {
			if polls++; polls == 3 {
				h.clock.advance(defaultStepTimeout)
			}
		}
	})
	status := h.wantFailed(ReasonRollbackFailed)
	if status.Failure.Step != stopJobsStepName || !strings.Contains(status.Message, "Pod tenant-compute/migrate-x") {
		t.Errorf("failure = %+v, want the pod named", status.Failure)
	}
	h.wantNoPlatformWrites()
	h.wantEvents(map[string]int{RollbackFailedEventReason: 1})
	h.wantMetrics(`allodium_release_applier_outcomes_total{outcome="rollback_failed",reason="rollback_failed"} 1`)
}

func TestFloorsDoNotFallWhenTheAppliedReleaseIsAppliedAgain(t *testing.T) {
	t.Parallel()
	floors := []Floor{
		{RootFingerprint: "root1", ActiveRootFingerprint: "root2", Sequence: 5, Digest: "failed"},
		{RootFingerprint: "other", ActiveRootFingerprint: "other", Sequence: 9, Digest: "unrelated"},
	}
	for name, next := range map[string]Floor{
		"the root itself":         {RootFingerprint: "root1", ActiveRootFingerprint: "root2", Sequence: 4, Digest: "applied"},
		"a newly pinned rotation": {RootFingerprint: "root2", ActiveRootFingerprint: "root2", Sequence: 4, Digest: "applied"},
	} {
		if got := next.notBelow(floors); got.Sequence != 5 || got.Digest != "failed" {
			t.Errorf("%s: floor = %+v, want the failed release's", name, got)
		}
	}
	higher := Floor{RootFingerprint: "root1", Sequence: 6, Digest: "newer"}
	if got := higher.notBelow(floors); got != higher {
		t.Errorf("floor = %+v, want %+v", got, higher)
	}
}

func TestFloorOfAReleaseThatFailedUnderAnotherRoot(t *testing.T) {
	t.Parallel()
	failed := Operation{Sequence: 5, Digest: "failed", RootFingerprint: "root1"}
	cases := map[string]struct {
		status PlatformStatus
		want   Floor
	}{
		"a rotation of it": {
			PlatformStatus{Floors: []Floor{{RootFingerprint: "root1", ActiveRootFingerprint: "pinned"}}},
			Floor{RootFingerprint: "pinned", ActiveRootFingerprint: "active"},
		},
		"a rotation only the feed records know": {
			PlatformStatus{FeedRecords: []FeedRecord{{RootFingerprint: "pinned", ActiveRootFingerprint: "root1"}}},
			Floor{RootFingerprint: "pinned", ActiveRootFingerprint: "active"},
		},
		"an unrelated root": {
			PlatformStatus{FeedRecords: []FeedRecord{{RootFingerprint: "root1", ActiveRootFingerprint: "root1b"}}},
			Floor{RootFingerprint: "root1", ActiveRootFingerprint: "root1b"},
		},
		"an unrelated root without a record": {PlatformStatus{}, Floor{RootFingerprint: "root1", ActiveRootFingerprint: "root1"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tc.want.Sequence, tc.want.Digest = 5, "failed"
			s := &session{Applier: &Applier{pinned: "pinned"}, state: PlatformState{Status: tc.status}}
			if got := s.floorAt(failed, "active"); got != tc.want {
				t.Errorf("floor = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestReleasesKeptOutByARollback(t *testing.T) {
	t.Parallel()
	status := PlatformStatus{
		Applied:  &AppliedRelease{Digest: "applied", Sequence: 1},
		Rollback: &Rollback{Digest: "failed", Sequence: 5, RootFingerprint: "root1"},
		Floors:   []Floor{{RootFingerprint: "root1", ActiveRootFingerprint: "root1"}},
	}
	cases := []struct {
		digest   string
		sequence int64
		pinned   string
		want     bool
	}{
		{"applied", 1, "root1", false},
		{"failed", 5, "root1", true},
		{"failed", 5, "unrelated", true},
		{"older", 4, "root1", true},
		{"older", 4, "unrelated", false},
		{"newer", 6, "root1", false},
	}
	for _, tc := range cases {
		s := &session{Applier: &Applier{pinned: tc.pinned}, state: PlatformState{Status: status}}
		if got := s.isRolledBack(work{digest: tc.digest, sequence: tc.sequence}); got != tc.want {
			t.Errorf("%+v is kept out = %t", tc, got)
		}
	}
}

func TestAppliedReleaseMayReturnBelowTheFloorOfTheFailedOne(t *testing.T) {
	t.Parallel()
	failed := Floor{RootFingerprint: "root1", Sequence: 5, Digest: "failed"}
	other := Floor{RootFingerprint: "root2", Sequence: 7, Digest: "other"}
	s := &session{state: PlatformState{Status: PlatformStatus{
		Applied: &AppliedRelease{Digest: "applied"}, Floors: []Floor{failed, other}, Rollback: &Rollback{Digest: "failed"},
	}}}
	if got := s.floorsFor("applied"); !slices.Equal(got, []Floor{other}) {
		t.Errorf("floors for the applied release = %+v", got)
	}
	if got := s.floorsFor("another"); len(got) != 2 {
		t.Errorf("floors for another release = %+v", got)
	}
}

func TestReleaseVersionGoesBackByHand(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.publish("1.1.0", 2)
	h.crashOn(http.MethodPost, jobsPath)
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.0.0")
	h.feed.writeHold(release.Digest(h.status().Applied.Digest))
	status := h.wantBlocked(string(releasetrust.ReasonHeld))
	if !strings.Contains(status.Message, "1.1.0 is not complete and is not rolled back to 1.0.0") {
		t.Errorf("message = %q", status.Message)
	}
	h.wantNoPlatformWrites()
}

func TestRollbackByHandDoesNotInstallTheUnfinishedReleaseAgain(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.publish("1.1.0", 2)
	h.crashOn(http.MethodPost, jobsPath)
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.0.0")
	h.wantApplied("1.0.0")
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.1.0")
	if status := h.wantRolledBack(); !strings.Contains(status.Message, "1.1.0 was not completed and was rolled back") {
		t.Errorf("message = %q", status.Message)
	}
}
