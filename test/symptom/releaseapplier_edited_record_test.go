package symptom

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func appliedFrom(genuine releaseapplier.AppliedRelease, version string, sequence int64, digest release.Digest) releaseapplier.AppliedRelease {
	genuine.Version, genuine.Sequence, genuine.Digest = version, sequence, string(digest)
	return genuine
}

func beginAt(status *releaseapplier.PlatformStatus, trigger releaseapplier.Trigger, claimed releaseapplier.AppliedRelease, step int) {
	claimBegun(trigger)(status, claimed)
	status.Operation.StepIndex = step
}

func (h *applierHarness) wantNoReturnTo(old releaseapplier.AppliedRelease, running string) {
	h.t.Helper()
	h.remove(h.releasePath(running))
	h.editStatus(func(status *releaseapplier.PlatformStatus) {
		status.Failure, status.Rollback = nil, nil
		claimInstalled(status, old)
		beginAt(status, releaseapplier.TriggerFacts, old, 0)
	})
	h.settleWorkloads()
	before := h.platform()
	for range 2 {
		h.wantRefused(releaseapplier.ReasonPointOfNoReturn)
		h.wantWorkloadsLabelled(running)
	}
	h.wantPlatform(before)
}

func (h *applierHarness) wantWorkloadsLabelled(version string) {
	h.t.Helper()
	for _, workload := range h.workloads() {
		if chart := workload.Metadata.Labels["helm.sh/chart"]; chart != "app-"+version {
			h.t.Errorf("Deployment %s runs %s, want app-%s", workload.Metadata.Name, chart, version)
		}
	}
}

func (h *applierHarness) cutShortBeforeMigration() {
	h.t.Helper()
	var away atomic.Bool
	away.Store(true)
	h.refuseCalls(func(call apiCall) bool {
		return away.Load() && call.verb == http.MethodDelete && strings.HasSuffix(call.path, "/jobs/migrate")
	})
	h.tickThatCrashes()
	away.Store(false)
	h.settleWorkloads()
}

func (h *applierHarness) cutShortAfterMigration() {
	h.t.Helper()
	var away atomic.Bool
	away.Store(true)
	h.refuseCalls(func(call apiCall) bool {
		return away.Load() && call.writesState() && strings.Contains(call.body, `"stepName":"prune"`)
	})
	h.tickThatCrashes()
	away.Store(false)
	if _, ran := h.find(jobResource, h.computeNS, "migrate"); !ran {
		h.t.Fatal("control: the migration did not run before the update was cut short")
	}
	h.settleWorkloads()
}

func TestEditedRecordDoesNotHideAMigrationOfAnUpdateThatNeverCompletes(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		running string
		lead    func(h *applierHarness, next releaseapplier.AppliedRelease)
	}{
		"the same release applied again": {"1.1.0", func(h *applierHarness, next releaseapplier.AppliedRelease) {
			h.editStatus(func(status *releaseapplier.PlatformStatus) {
				claimInstalled(status, next)
				beginAt(status, releaseapplier.TriggerFacts, next, 0)
			})
		}},
		"a newer release with the same migration": {"1.1.1", func(h *applierHarness, next releaseapplier.AppliedRelease) {
			digest := h.offer("1.1.1", 3, contracting)
			h.approve("1.1.1", digest, "")
			h.editStatus(func(status *releaseapplier.PlatformStatus) {
				claimInstalled(status, next)
				beginAt(status, releaseapplier.TriggerRelease, appliedFrom(next, "1.1.1", 3, digest), 0)
			})
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newUpdateHarness(t)
			old := *h.status().Applied
			h.approve("1.0.0", release.Digest(old.Digest), "")
			digest := h.offer("1.1.0", 2, contracting)
			h.approve("1.1.0", digest, "")
			h.cutShortBeforeMigration()
			h.wantWorkloadsLabelled("1.1.0")
			h.expireJob("migrate")
			tc.lead(h, appliedFrom(old, "1.1.0", 2, digest))
			h.cutShortAfterMigration()
			h.wantNoReturnTo(old, tc.running)
		})
	}
}

func TestEditedRecordDoesNotHideAMigrationFromTheReleaseThatRanIt(t *testing.T) {
	t.Parallel()
	type attack struct {
		*applierHarness
		old  releaseapplier.AppliedRelease
		next releaseapplier.AppliedRelease
	}
	setUp := func(t *testing.T) attack {
		t.Helper()
		h := newUpdateHarness(t)
		old := *h.status().Applied
		h.approve("1.0.0", release.Digest(old.Digest), "")
		digest := h.offer("1.1.0", 2, contracting, migratingFirst)
		h.approve("1.1.0", digest, "")
		return attack{applierHarness: h, old: old, next: appliedFrom(old, "1.1.0", 2, digest)}
	}
	skipMigration := func(a attack) {
		a.t.Helper()
		a.editStatus(func(status *releaseapplier.PlatformStatus) {
			beginAt(status, releaseapplier.TriggerRelease, a.next, 1)
		})
		a.wantApplied("1.1.0")
	}
	cases := map[string]struct {
		running string
		migrate func(a *attack)
	}{
		"applied again by an edited operation": {"1.1.0", func(a *attack) {
			a.editStatus(func(status *releaseapplier.PlatformStatus) {
				claimInstalled(status, a.next)
				beginAt(status, releaseapplier.TriggerFacts, a.next, 0)
			})
			a.wantApplied("1.1.0")
		}},
		"applied again by a settings change": {"1.1.0", func(a *attack) {
			a.changeDomain("two.acme.internal")
			a.wantApplied("1.1.0")
			a.old.ConfigHash = a.status().Applied.ConfigHash
		}},
		"followed by a newer release with the same migration": {"1.1.1", func(a *attack) {
			a.approve("1.1.1", a.offer("1.1.1", 3, contracting, migratingFirst), "")
			a.wantApplied("1.1.1")
			a.remove(a.releasePath("1.1.0"))
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := setUp(t)
			skipMigration(a)
			if job, found := a.find(jobResource, a.computeNS, "migrate"); found && job.Metadata.Annotations[releaseapplier.NoReturnAnnotation] != "" {
				t.Fatalf("control: the Job carries %v, want the migration skipped", job.Metadata.Annotations)
			}
			tc.migrate(&a)
			a.wantNoReturnTo(a.old, tc.running)
		})
	}
	t.Run("the update has no proven start and is claimed as applied before its migration", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		old := *h.status().Applied
		h.approve("1.0.0", release.Digest(old.Digest), "")
		digest := h.offer("1.1.0", 2, contracting)
		h.approve("1.1.0", digest, "")
		next := appliedFrom(old, "1.1.0", 2, digest)
		h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Applied.Digest = unapprovedDigest })
		h.cutShortBeforeMigration()
		if origin := h.get(deploymentResource, h.computeNS, "web").Metadata.Annotations[releaseapplier.OriginAnnotation]; origin != "" {
			t.Fatalf("control: web carries origin %q, want none", origin)
		}
		h.editStatus(func(status *releaseapplier.PlatformStatus) {
			claimInstalled(status, next)
			beginAt(status, releaseapplier.TriggerFacts, next, 0)
		})
		h.wantApplied("1.1.0")
		h.wantNoReturnTo(old, "1.1.0")
	})
}

func TestEditedRecordDoesNotReplaceAnAdoptedReleaseWithAnOlderOne(t *testing.T) {
	t.Parallel()
	type adoption struct {
		*applierHarness
		older release.Digest
	}
	setUp := func(t *testing.T) adoption {
		t.Helper()
		h := newApplierHarness(t, installing("1.1.0"))
		older := h.publish("1.0.0", 1, installable)
		h.approve("1.0.0", older, "")
		h.installWithHelm(h.publish("1.1.0", 2, installable, contracting), 1)
		h.settleWorkloads()
		h.verifierPoll()
		return adoption{h, older}
	}
	t.Run("the adoption completed", func(t *testing.T) {
		t.Parallel()
		h := setUp(t)
		status := h.wantApplied("1.1.0")
		h.wantNoReturnTo(appliedFrom(*status.Applied, "1.0.0", 1, h.older), "1.1.0")
	})
	t.Run("the adoption was cut short once every object was taken over", func(t *testing.T) {
		t.Parallel()
		h := setUp(t)
		var away, taken atomic.Bool
		away.Store(true)
		h.refuseCalls(func(call apiCall) bool {
			takesOver := !call.dryRun && call.isJSONPatch() && strings.Contains(call.body, "managedFields")
			if takesOver && strings.Contains(call.path, "/deployments/") {
				taken.Store(true)
			}
			return away.Load() && taken.Load() && !takesOver && !call.dryRun && (call.writesState() || call.isJSONPatch())
		})
		h.tickThatCrashes()
		away.Store(false)
		half := h.status()
		if half.Applied != nil || half.Operation == nil {
			t.Fatalf("control: applied = %+v operation = %+v, want the adoption left open", half.Applied, half.Operation)
		}
		for _, workload := range h.workloads() {
			if workload.Metadata.Labels[releaseverifier.OwnerLabelKey] == "" {
				t.Fatalf("control: Deployment %s was not taken over", workload.Metadata.Name)
			}
		}
		op := half.Operation
		older := releaseapplier.AppliedRelease{
			Version: "1.0.0", Sequence: 1, Digest: string(h.older), Channel: op.Channel,
			RootFingerprint: op.RootFingerprint, ConfigHash: op.ConfigHash, AppliedAt: op.StartedAt,
		}
		forged, err := json.Marshal(map[string]any{"status": map[string]any{
			"applied": older,
			"floors":  []releaseapplier.Floor{{RootFingerprint: op.RootFingerprint, ActiveRootFingerprint: op.RootFingerprint, Sequence: older.Sequence, Digest: older.Digest}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		h.patch(h.statePath()+"/status", string(forged))
		h.wantNoReturnTo(older, "1.1.0")
	})
}

func TestMarkOfAnAdoptionOutlivesALaterApplyOfTheWorkload(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	digest := h.offer("1.0.0", 1, installable)
	h.installWithHelm(digest, 1)
	h.wantApplied("1.0.0")
	h.wantMarked("1.0.0", digest)
	h.offer("1.1.0", 2, installable)
	h.cutShortBeforeMigration()
	h.wantWorkloadsLabelled("1.1.0")
	h.wantMarked("1.0.0", digest)
}

func (h *applierHarness) updateIsLeftOpen() bool {
	h.t.Helper()
	return slices.ContainsFunc(h.workloads(), func(workload kubeObject) bool {
		return workload.Metadata.Annotations[releaseapplier.OriginAnnotation] != ""
	})
}

func (h *applierHarness) startUpdateAndCutItShort(cut func()) (old, next releaseapplier.AppliedRelease) {
	h.t.Helper()
	old = *h.status().Applied
	next = appliedFrom(old, "1.1.0", 2, h.offer("1.1.0", 2))
	cut()
	if !h.updateIsLeftOpen() {
		h.t.Fatal("control: the update left no proven start on the workloads")
	}
	return old, next
}

func failureOf(failed releaseapplier.AppliedRelease) *releaseapplier.Failure {
	return &releaseapplier.Failure{
		Version: failed.Version, Digest: failed.Digest, ConfigHash: failed.ConfigHash,
		Reason: releaseapplier.ReasonJobFailed, Message: "edited", FailedAt: failed.AppliedAt,
	}
}

func TestEditedRecordDoesNotKeepTheWayBackOpenAfterAnUpdate(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		cut  func(h *applierHarness)
		edit func(status *releaseapplier.PlatformStatus, next releaseapplier.AppliedRelease)
	}{
		"claimed as applied": {(*applierHarness).cutShortBeforeMigration, func(status *releaseapplier.PlatformStatus, next releaseapplier.AppliedRelease) {
			status.Operation, status.Failure = nil, nil
			claimInstalled(status, next)
		}},
		"claimed as applied and failed": {(*applierHarness).cutShortBeforeMigration, func(status *releaseapplier.PlatformStatus, next releaseapplier.AppliedRelease) {
			status.Operation, status.Failure = nil, failureOf(next)
			claimInstalled(status, next)
		}},
		"watched since a time in the future": {(*applierHarness).cutShortAfterWatch, func(status *releaseapplier.PlatformStatus, _ releaseapplier.AppliedRelease) {
			status.Operation.StepStartedAt = "2126-01-01T00:00:00Z"
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newUpdateHarness(t)
			old, next := h.startUpdateAndCutItShort(func() { tc.cut(h) })
			h.editStatus(func(status *releaseapplier.PlatformStatus) { tc.edit(status, next) })
			for range 3 {
				h.wantApplied("1.1.0")
				h.clock.advance(5 * time.Minute)
			}

			h.remove(h.releasePath("1.1.0"))
			h.editStatus(func(status *releaseapplier.PlatformStatus) {
				claimInstalled(status, old)
				beginAt(status, releaseapplier.TriggerRelease, next, 0)
				status.Failure = failureOf(next)
			})
			for range 2 {
				if status := h.tick(); status.Rollback != nil {
					t.Errorf("rollback = %+v, want none once the update has been running past its watch period", status.Rollback)
				}
				h.wantWorkloadsOf("1.1.0")
			}
		})
	}
}

func TestEditedFailureWithoutAnOperationHoldsNothingBack(t *testing.T) {
	t.Parallel()
	h := newUpdateHarness(t)
	next := appliedFrom(*h.status().Applied, "1.1.0", 2, h.offer("1.1.0", 2))
	h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Failure = failureOf(next) })
	h.wantApplied("1.1.0")
}

func (h *applierHarness) cutShortAfterWatch() {
	h.t.Helper()
	var away atomic.Bool
	away.Store(true)
	h.refuseCalls(func(call apiCall) bool { return away.Load() && call.removesOrigin() })
	h.tickThatCrashes()
	away.Store(false)
	if op := h.status().Operation; op == nil || op.StepName != "watch" {
		h.t.Fatalf("control: operation = %+v, want the update at its watch period", op)
	}
	h.settleWorkloads()
}

func TestStatusIsNotIdleWhileAnEditedOperationHoldsAnUpdateOpen(t *testing.T) {
	t.Parallel()
	nowhere := func(next releaseapplier.AppliedRelease) releaseapplier.AppliedRelease {
		return appliedFrom(next, "1.1.7", 7, release.Digest(unapprovedDigest))
	}
	cases := map[string]func(status *releaseapplier.PlatformStatus, old, next releaseapplier.AppliedRelease){
		"the update failed": func(status *releaseapplier.PlatformStatus, old, next releaseapplier.AppliedRelease) {
			claimInstalled(status, old)
			beginAt(status, releaseapplier.TriggerRelease, next, 0)
			status.Failure = failureOf(next)
		},
		"the applied release failed": func(status *releaseapplier.PlatformStatus, _, next releaseapplier.AppliedRelease) {
			claimInstalled(status, next)
			beginAt(status, releaseapplier.TriggerFacts, next, 0)
			status.Failure = failureOf(next)
		},
		"a release nobody published is under way": func(status *releaseapplier.PlatformStatus, _, next releaseapplier.AppliedRelease) {
			claimInstalled(status, next)
			beginAt(status, releaseapplier.TriggerRelease, nowhere(next), 0)
		},
		"a release nobody published failed": func(status *releaseapplier.PlatformStatus, _, next releaseapplier.AppliedRelease) {
			claimInstalled(status, next)
			beginAt(status, releaseapplier.TriggerRelease, nowhere(next), 0)
			status.Failure = failureOf(nowhere(next))
		},
		"another release failed than the one under way": func(status *releaseapplier.PlatformStatus, _, next releaseapplier.AppliedRelease) {
			claimInstalled(status, next)
			beginAt(status, releaseapplier.TriggerFacts, next, 0)
			status.Failure = failureOf(nowhere(next))
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newUpdateHarness(t)
			old, next := h.startUpdateAndCutItShort(h.cutShortBeforeMigration)
			for range 3 {
				h.editStatus(func(status *releaseapplier.PlatformStatus) {
					status.Rollback = nil
					edit(status, old, next)
				})
				if status := h.tick(); status.Phase == releaseapplier.PhaseIdle && h.updateIsLeftOpen() {
					t.Errorf("status = Idle %q applied %+v while the update is left open", status.Message, status.Applied)
				}
			}
		})
	}
}

func newTwoWorkloadHarness(t *testing.T) (*applierHarness, releaseapplier.AppliedRelease) {
	t.Helper()
	h := newApplierHarness(t)
	h.approve("1.0.0", h.offer("1.0.0", 1, withSecondWorkload), "")
	return h, *h.wantApplied("1.0.0").Applied
}

func (h *applierHarness) jumpToTheEndOfTheWatch(next releaseapplier.AppliedRelease, releaseSteps int) {
	h.t.Helper()
	h.editStatus(func(status *releaseapplier.PlatformStatus) {
		beginAt(status, releaseapplier.TriggerRelease, next, releaseSteps+1)
		status.Operation.StepName, status.Operation.StepStartedAt = "watch", "2020-01-01T00:00:00Z"
	})
}

func (h *applierHarness) cutShortBetweenWorkloads() {
	h.t.Helper()
	var away, changed atomic.Bool
	away.Store(true)
	h.refuseCalls(func(call apiCall) bool {
		if !away.Load() || call.dryRun || (!call.appliesWorkload() && !call.writesState()) {
			return false
		}
		return changed.Load() || (call.appliesWorkload() && changed.Swap(true))
	})
	h.tickThatCrashes()
	away.Store(false)
	h.observeWorkloads()
}

func bothMarks(older, newer releaseapplier.AppliedRelease) string {
	return older.Version + "@" + older.Digest + "," + newer.Version + "@" + newer.Digest
}

func (h *applierHarness) wantEveryMark(mark string) {
	h.t.Helper()
	for _, workload := range h.workloads() {
		if got := workload.Metadata.Annotations[releaseapplier.NoReturnAnnotation]; got != mark {
			h.t.Errorf("Deployment %s carries mark %q, want %q", workload.Metadata.Name, got, mark)
		}
	}
}

func (h *applierHarness) wantOldReleaseRefused(old releaseapplier.AppliedRelease) {
	h.t.Helper()
	h.editStatus(func(status *releaseapplier.PlatformStatus) {
		status.Failure, status.Rollback = nil, nil
		claimInstalled(status, old)
		beginAt(status, releaseapplier.TriggerFacts, old, 0)
	})
	before := h.platform()
	for range 2 {
		h.wantRefused(releaseapplier.ReasonPointOfNoReturn)
	}
	h.wantPlatform(before)
}

func TestEditedInventoryDoesNotKeepACompletedUpdateFromMarking(t *testing.T) {
	t.Parallel()
	h, old := newTwoWorkloadHarness(t)
	h.editStatus(func(status *releaseapplier.PlatformStatus) {
		status.Inventory = slices.DeleteFunc(status.Inventory, func(entry releaseapplier.InventoryEntry) bool { return entry.Name == "api" })
	})
	h.offer("1.1.0", 2)
	next := *h.wantApplied("1.1.0").Applied
	if api := h.get(deploymentResource, h.computeNS, "api"); api.Metadata.Labels["helm.sh/chart"] != "app-1.0.0" {
		t.Fatalf("control: api = %+v, want it left over from 1.0.0", api.Metadata)
	}
	h.wantEveryMark(bothMarks(old, next))

	promoted := h.releasePath("1.1.0")
	h.remove(promoted)
	h.wantOldReleaseRefused(old)

	h.editStatus(func(status *releaseapplier.PlatformStatus) {
		status.Operation = nil
		claimInstalled(status, next)
	})
	h.remove(deploymentResource.item(h.computeNS, "api"))
	h.changeDomain("two.acme.internal")
	h.wantApplied("1.1.0")
	h.wantMarked("1.1.0", release.Digest(next.Digest))
}

func TestSkippedStepsDoNotKeepACompletedUpdateFromMarking(t *testing.T) {
	t.Parallel()
	h, old := newTwoWorkloadHarness(t)
	next := appliedFrom(old, "1.1.0", 2, h.offer("1.1.0", 2, withSecondWorkload))
	h.cutShortBetweenWorkloads()
	var charts []string
	for _, workload := range h.workloads() {
		charts = append(charts, workload.Metadata.Labels["helm.sh/chart"])
	}
	slices.Sort(charts)
	if !slices.Equal(charts, []string{"app-1.0.0", "app-1.1.0"}) {
		t.Fatalf("control: the workloads run %v, want one of each release", charts)
	}
	h.jumpToTheEndOfTheWatch(next, 4)
	h.wantApplied("1.1.0")
	h.wantEveryMark(bothMarks(old, next))
	h.clock.advance(6 * time.Minute)
	if drift := h.checkedDrift(); !drift.Drifted {
		t.Error("the half-installed release is not reported as drift")
	}
	h.remove(h.releasePath("1.1.0"))
	h.wantOldReleaseRefused(old)
}

func TestInstallRecoversFromAWrongMark(t *testing.T) {
	t.Parallel()
	const marked, newer = "1.0.1", "1.0.2"
	type wrongMark struct {
		*applierHarness
		old  releaseapplier.AppliedRelease
		next releaseapplier.AppliedRelease
	}
	setUp := func(t *testing.T) wrongMark {
		t.Helper()
		h, old := newTwoWorkloadHarness(t)
		h.usePolicyGate(releaseverifier.UpdatePolicyAuto, 0)
		return wrongMark{applierHarness: h, old: old}
	}
	ofAReleaseThatNeverRan := func(t *testing.T) wrongMark {
		t.Helper()
		h := setUp(t)
		h.next = appliedFrom(h.old, marked, 2, h.offer(marked, 2, withSecondWorkload))
		h.jumpToTheEndOfTheWatch(h.next, 4)
		h.wantApplied(marked)
		h.wantWorkloadsOf("1.0.0")
		h.wantEveryMark(bothMarks(h.old, h.next))
		return h
	}
	besideALeftover := func(t *testing.T) wrongMark {
		t.Helper()
		h := setUp(t)
		h.editStatus(func(status *releaseapplier.PlatformStatus) {
			status.Inventory = slices.DeleteFunc(status.Inventory, func(entry releaseapplier.InventoryEntry) bool { return entry.Name == "api" })
		})
		h.next = appliedFrom(h.old, marked, 2, h.offer(marked, 2))
		h.wantApplied(marked)
		h.wantEveryMark(bothMarks(h.old, h.next))
		return h
	}
	offerNewer := func(h wrongMark, repair func(), changes ...func(*testRelease)) (string, release.Digest) {
		h.t.Helper()
		digest := h.publish(newer, 3, changes...)
		h.verifierPoll()
		gate := getReleaseFromEnvtest(h.t, h.updaterNS, releaseverifier.ReleaseObjectName(newer)).Status.Gate
		if gate == nil || gate.Promoted || !slices.Contains(gate.WaitingFor, releaseverifier.WaitReasonInstalledUnknown) {
			h.t.Fatalf("control: gate = %+v, want the newer release to wait for the repair", gate)
		}
		repair()
		h.verifierPoll()
		return newer, digest
	}
	repairRecord := func(h wrongMark) {
		h.editStatus(func(status *releaseapplier.PlatformStatus) { claimInstalled(status, h.old) })
	}
	cases := map[string]struct {
		setUp   func(t *testing.T) wrongMark
		recover func(h wrongMark) (version string, digest release.Digest)
	}{
		"repair the record, then a newer release": {ofAReleaseThatNeverRan, func(h wrongMark) (string, release.Digest) {
			return offerNewer(h, func() { repairRecord(h) }, withSecondWorkload)
		}},
		"remove the leftover workload, then a newer release": {besideALeftover, func(h wrongMark) (string, release.Digest) {
			return offerNewer(h, func() { h.remove(deploymentResource.item(h.computeNS, "api")) })
		}},
		"approve the marked release and change a setting": {ofAReleaseThatNeverRan, func(h wrongMark) (string, release.Digest) {
			h.approve(marked, release.Digest(h.next.Digest), "")
			h.verifierPoll()
			h.changeDomain("two.acme.internal")
			return marked, release.Digest(h.next.Digest)
		}},
		"repair the record, then name and approve the release that runs": {ofAReleaseThatNeverRan, func(h wrongMark) (string, release.Digest) {
			repairRecord(h)
			h.usePolicyGate(releaseverifier.UpdatePolicyManual, 0)
			h.restart(installing("1.0.0"))
			h.verifierPoll()
			h.changeDomain("two.acme.internal")
			return "1.0.0", release.Digest(h.old.Digest)
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := tc.setUp(t)
			version, digest := tc.recover(h)
			h.wantApplied(version)
			h.wantWorkloadsOf(version)
			h.wantMarked(version, digest)
		})
	}
}

func (h *applierHarness) cutShortDuringWatch() {
	h.t.Helper()
	var away, watching atomic.Bool
	away.Store(true)
	h.refuseCalls(func(call apiCall) bool {
		if !away.Load() {
			return false
		}
		return watching.Load() || (call.writesState() && strings.Contains(call.body, `"stepName":"watch"`) && watching.Swap(true))
	})
	h.tickThatCrashes()
	away.Store(false)
	if op := h.status().Operation; op == nil || op.StepName != "watch" {
		h.t.Fatalf("control: operation = %+v, want the update at its watch period", op)
	}
	h.settleWorkloads()
}

func (h *applierHarness) cutShortBeforeMark() {
	h.t.Helper()
	var away atomic.Bool
	away.Store(true)
	h.refuseCalls(func(call apiCall) bool {
		return away.Load() && call.isJSONPatch() && strings.Contains(call.body, "no-return-from")
	})
	h.tickThatCrashes()
	away.Store(false)
	h.settleWorkloads()
}

func TestReleaseRecordedAsInstalledIsMarkedHoweverTheRecordCameAbout(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		hideTheStart bool
		cut          func(h *applierHarness)
	}{
		"claimed during the watch period of an update without a proven start": {true, (*applierHarness).cutShortDuringWatch},
		"claimed after the write of the mark failed":                          {false, (*applierHarness).cutShortBeforeMark},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newUpdateHarness(t)
			old := *h.status().Applied
			h.approve("1.0.0", release.Digest(old.Digest), "")
			next := appliedFrom(old, "1.1.0", 2, h.offer("1.1.0", 2))
			if tc.hideTheStart {
				h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Applied.Digest = unapprovedDigest })
			}
			tc.cut(h)
			h.wantWorkloadsLabelled("1.1.0")
			if mark := h.get(deploymentResource, h.computeNS, "web").Metadata.Annotations[releaseapplier.NoReturnAnnotation]; strings.Contains(mark, next.Digest) {
				t.Fatalf("control: web carries mark %q, want none of 1.1.0", mark)
			}
			h.editStatus(func(status *releaseapplier.PlatformStatus) {
				status.Operation, status.Failure = nil, nil
				claimInstalled(status, next)
			})
			h.wantApplied("1.1.0")
			h.wantMarked("1.1.0", release.Digest(next.Digest))
			if h.updateIsLeftOpen() {
				t.Error("the recorded release left its update open")
			}
			h.wantNoReturnTo(old, "1.1.0")
		})
	}
}

func TestRecordThatContradictsTheWorkloadsIsNotIdle(t *testing.T) {
	t.Parallel()
	t.Run("an older release is recorded during the watch period", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		old := *h.status().Applied
		next := appliedFrom(old, "1.1.0", 2, h.offer("1.1.0", 2))
		h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Applied.Digest = unapprovedDigest })
		h.cutShortDuringWatch()
		h.editStatus(func(status *releaseapplier.PlatformStatus) {
			status.Operation = nil
			claimInstalled(status, next)
			status.Applied.Version, status.Applied.Digest = old.Version, old.Digest
		})
		h.wantBlockedUnchanged("1.1.0")
		h.editStatus(func(status *releaseapplier.PlatformStatus) { claimInstalled(status, next) })
		h.wantApplied("1.1.0")
		h.wantMarked("1.1.0", release.Digest(next.Digest))
	})
	duringTheWatch := func(t *testing.T) (h *applierHarness, old, next releaseapplier.AppliedRelease) {
		t.Helper()
		h = newUpdateHarness(t)
		old = *h.status().Applied
		h.approve("1.0.0", release.Digest(old.Digest), "")
		next = appliedFrom(old, "1.1.0", 2, h.offer("1.1.0", 2))
		h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Applied.Digest = unapprovedDigest })
		h.cutShortDuringWatch()
		return h, old, next
	}
	t.Run("the version of the newer release is recorded with the digest of the older one", func(t *testing.T) {
		t.Parallel()
		h, old, next := duringTheWatch(t)
		h.editStatus(func(status *releaseapplier.PlatformStatus) {
			status.Operation = nil
			claimInstalled(status, next)
			status.Applied.Digest = old.Digest
		})
		before := h.platform()
		for range 3 {
			if status := h.tick(); status.Phase != releaseapplier.PhaseBlocked {
				t.Errorf("status = %s/%s %q, want Blocked while no workload carries the mark of 1.1.0", status.Phase, status.Reason, status.Message)
			}
			h.clock.advance(5 * time.Minute)
		}
		h.wantPlatform(before)
		h.editStatus(func(status *releaseapplier.PlatformStatus) { claimInstalled(status, next) })
		h.wantApplied("1.1.0")
		h.wantMarked("1.1.0", release.Digest(next.Digest))
		h.wantNoReturnTo(old, "1.1.0")
	})
	t.Run("the older release is claimed to be at the end of its watch period", func(t *testing.T) {
		t.Parallel()
		h, old, _ := duringTheWatch(t)
		h.editStatus(func(status *releaseapplier.PlatformStatus) {
			claimInstalled(status, old)
			beginAt(status, releaseapplier.TriggerFacts, old, status.Operation.StepIndex)
			status.Operation.StepName, status.Operation.StepStartedAt = "watch", "2020-01-01T00:00:00Z"
		})
		h.remove(h.releasePath("1.1.0"))
		for range 2 {
			h.wantRefused(releaseapplier.ReasonRecordContradicted)
		}
		h.wantWorkloadsLabelled("1.1.0")
	})
	t.Run("the record is empty", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		digest := h.offer("1.1.0", 2)
		h.wantApplied("1.1.0")
		h.remove(h.releasePath("1.0.0"))
		h.remove(h.releasePath("1.1.0"))
		h.editStatus(func(status *releaseapplier.PlatformStatus) {
			*status = releaseapplier.PlatformStatus{Phase: releaseapplier.PhaseIdle}
		})
		h.wantBlockedUnchanged("1.1.0")
		h.restart(installing("1.1.0"))
		h.verifierPoll()
		h.wantApplied("1.1.0")
		h.wantMarked("1.1.0", digest)
	})
}

func (h *applierHarness) wantBlockedUnchanged(running string) {
	h.t.Helper()
	before := h.platform()
	for range 2 {
		h.wantRefused(releaseapplier.ReasonRecordContradicted)
		h.clock.advance(5 * time.Minute)
	}
	h.wantPlatform(before)
	h.wantWorkloadsLabelled(running)
}

func (h *applierHarness) cutShortBetweenMarkAndMigration() {
	h.t.Helper()
	var away atomic.Bool
	away.Store(true)
	h.refuseCalls(func(call apiCall) bool { return away.Load() && call.createsJob("migrate") })
	h.tickThatCrashes()
	away.Store(false)
	h.settleWorkloads()
}

func (h *applierHarness) wantMigrationRan(want bool) {
	h.t.Helper()
	if _, ran := h.find(jobResource, h.computeNS, "migrate"); ran != want {
		h.t.Fatalf("the migration Job exists = %t, want %t", ran, want)
	}
}

func TestMigrationSkippedByAnEditedRecordStillRunsLater(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		running string
		lead    func(h *applierHarness)
	}{
		"with a settings change": {"1.1.0", func(h *applierHarness) { h.changeDomain("two.acme.internal") }},
		"with a newer release that has the same migration": {"1.1.1", func(h *applierHarness) {
			h.approve("1.1.1", h.offer("1.1.1", 3, contracting), "")
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newUpdateHarness(t)
			old := *h.status().Applied
			h.approve("1.0.0", release.Digest(old.Digest), "")
			digest := h.offer("1.1.0", 2, contracting)
			h.approve("1.1.0", digest, "")
			h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Applied.Digest = unapprovedDigest })
			h.cutShortBetweenMarkAndMigration()
			h.wantMarked("1.1.0", digest)
			h.editStatus(func(status *releaseapplier.PlatformStatus) {
				status.Operation, status.Failure = nil, nil
				claimInstalled(status, appliedFrom(old, "1.1.0", 2, digest))
			})
			h.wantApplied("1.1.0")
			h.clock.advance(6 * time.Minute)
			if drift := h.checkedDrift(); drift.Drifted {
				t.Errorf("drift = %+v, want none: a Job that is gone is not drift", drift)
			}
			h.wantMigrationRan(false)
			tc.lead(h)
			old.ConfigHash = h.wantApplied(tc.running).Applied.ConfigHash
			h.wantMigrationRan(true)
			h.wantNoReturnTo(old, tc.running)
		})
	}
}
