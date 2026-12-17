package symptom

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
)

const (
	migrateStep = 3
	pruneStep   = 4
)

func renamingEveryWorkload(r *testRelease) {
	r.templates["front"] = deploymentYAML("front", appImage(appDigest))
	delete(r.templates, "web")
}

func (h *applierHarness) cutShortBeforeAnyWorkload() {
	h.t.Helper()
	h.cutShortAt(apiCall.appliesWorkload)
}

func (h *applierHarness) cutShortAt(last func(call apiCall) bool) {
	h.t.Helper()
	var away, dead atomic.Bool
	away.Store(true)
	h.refuseCalls(func(call apiCall) bool {
		if !away.Load() || call.dryRun {
			return false
		}
		return dead.Load() || (last(call) && !dead.Swap(true))
	})
	h.withKubelet(func(ctx context.Context) { _, _ = h.applier.Tick(ctx) })
	away.Store(false)
	h.observeWorkloads()
}

func (h *applierHarness) skipToStep(step int) {
	h.t.Helper()
	h.editStatus(func(status *releaseapplier.PlatformStatus) {
		if status.Operation == nil {
			h.t.Fatal("control: no update is under way")
		}
		status.Operation.StepIndex = step
	})
}

func (h *applierHarness) emptyTheRecord() {
	h.t.Helper()
	h.editStatus(func(status *releaseapplier.PlatformStatus) {
		*status = releaseapplier.PlatformStatus{Phase: releaseapplier.PhaseIdle}
	})
}

func (h *applierHarness) wantOnlyDeployment(name string) {
	h.t.Helper()
	if workloads := h.workloads(); len(workloads) != 1 || workloads[0].Metadata.Name != name {
		h.t.Errorf("Deployments = %+v, want only %s", workloads, name)
	}
}

func removesADeployment() func(call apiCall) bool {
	var removed atomic.Bool
	return func(call apiCall) bool {
		isRemoval := call.verb == http.MethodDelete && strings.Contains(call.path, "/deployments/")
		return !isRemoval && removed.Load() || isRemoval && removed.Swap(true)
	}
}

func TestUpdateThatRenamesEveryWorkload(t *testing.T) {
	t.Parallel()
	t.Run("completes", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		digest := h.offer("1.1.0", 2, renamingEveryWorkload)
		h.wantApplied("1.1.0")
		h.wantOnlyDeployment("front")
		h.wantMarked("1.1.0", digest)
		h.wantApplied("1.1.0")
	})
	t.Run("is rolled back when it never becomes ready", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		old := h.status().Applied.Digest
		h.kubelet.setPodFate(ofRelease("front", "1.1.0"), neverReady())
		h.offer("1.1.0", 2, waitingHalfAMinute, renamingEveryWorkload)
		status := h.tickWhile(func(context.Context) {
			h.waitForStep("wait-app")
			eventually(t, "a release that is never ready", func(context.Context) bool { return h.kubelet.anyPlayed(neverReady()) })
			h.clock.advance(time.Minute)
		})
		if status.Phase != releaseapplier.PhaseFailed {
			t.Fatalf("status = %s/%s %q, want the update failed", status.Phase, status.Reason, status.Message)
		}
		h.wantRolledBack("1.1.0", "1.0.0")
		h.wantOnlyDeployment("web")
		h.wantMarked("1.0.0", release.Digest(old))
	})
	t.Run("is rolled back after it removed the old workloads", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		old := h.status().Applied.Digest
		front := ofRelease("front", "1.1.0")
		h.kubelet.setPodFate(front, becomesReady())
		h.offer("1.1.0", 2, renamingEveryWorkload)
		h.cutShortAt(removesADeployment())
		h.wantOnlyDeployment("front")
		h.kubelet.setPodFate(front, crashLoops())
		if err := h.kubelet.sync(timeout(t, 15*time.Second), h.computeNS); err != nil {
			t.Fatal(err)
		}
		h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonUnhealthy)
		h.wantRolledBack("1.1.0", "1.0.0")
		h.wantOnlyDeployment("web")
		h.wantMarked("1.0.0", release.Digest(old))
	})
}

func TestSkippedStepsDoNotRemoveTheLastMark(t *testing.T) {
	t.Parallel()
	t.Run("of a completed release", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		old := release.Digest(h.status().Applied.Digest)
		completed := h.offer("1.1.0", 2)
		h.wantApplied("1.1.0")
		h.offer("1.2.0", 3, renamingEveryWorkload)
		h.cutShortBeforeAnyWorkload()
		h.skipToStep(pruneStep)
		h.cutShortAt(removesADeployment())
		h.emptyTheRecord()
		h.remove(h.releasePath("1.1.0"))
		h.offerOnlyOlder("1.0.0", 1, old, "1.2.0")
		for range 2 {
			h.wantRefused(releaseapplier.ReasonPointOfNoReturn)
		}
		h.wantOnlyDeployment("web")
		h.wantWorkloadsLabelled("1.1.0")
		h.wantMarked("1.1.0", completed)
	})
	t.Run("of a migration that cannot be undone, once its Job has expired", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		old := release.Digest(h.status().Applied.Digest)
		h.approve("1.0.0", old, "")
		next := h.offer("1.1.0", 2, contracting, renamingEveryWorkload)
		h.approve("1.1.0", next, "")
		h.cutShortBeforeAnyWorkload()
		h.skipToStep(migrateStep)
		h.cutShortAt(func(call apiCall) bool {
			return call.writesState() && strings.Contains(call.body, `"stepName":"prune"`)
		})
		h.wantMigrationRan(true)
		h.wantMarked("1.1.0", next)
		h.skipToStep(pruneStep)
		h.cutShortAt(removesADeployment())
		h.emptyTheRecord()
		h.expireJob("migrate")
		h.offerOnlyOlder("1.0.0", 1, old, "1.1.0")
		before := h.platform()
		for range 2 {
			h.wantRefused(releaseapplier.ReasonPointOfNoReturn)
		}
		h.wantPlatform(before)
	})
}

func TestReleaseWithoutItsWorkloadsIsNotIdle(t *testing.T) {
	t.Parallel()
	cutShortFirstInstall := func(t *testing.T) (*applierHarness, release.Digest) {
		t.Helper()
		h := newApplierHarness(t)
		digest := h.offer("1.0.0", 1)
		h.cutShortAt(func(call apiCall) bool { return call.writesPlatform() })
		if _, found := h.find(deploymentResource, h.computeNS, "web"); found || h.status().Operation == nil {
			t.Fatal("control: the install did not stop before its first write")
		}
		return h, digest
	}
	t.Run("when a first install is claimed before its first write", func(t *testing.T) {
		t.Parallel()
		h, digest := cutShortFirstInstall(t)
		h.editStatus(func(status *releaseapplier.PlatformStatus) {
			op := *status.Operation
			status.Operation = nil
			status.Applied = &releaseapplier.AppliedRelease{
				Version: op.Version, Sequence: op.Sequence, Digest: op.Digest, Channel: op.Channel,
				RootFingerprint: op.RootFingerprint, ConfigHash: op.ConfigHash, AppliedAt: op.StartedAt,
			}
			status.Floors = []releaseapplier.Floor{{RootFingerprint: op.RootFingerprint, ActiveRootFingerprint: op.RootFingerprint, Sequence: op.Sequence, Digest: op.Digest}}
		})
		for range 2 {
			h.wantRefused(releaseapplier.ReasonApprovalMissing)
		}
		h.approve("1.0.0", digest, "")
		h.wantApplied("1.0.0")
		h.wantMarked("1.0.0", digest)
	})
	t.Run("control: a first install cut short before its first write goes on by itself", func(t *testing.T) {
		t.Parallel()
		h, digest := cutShortFirstInstall(t)
		h.wantApplied("1.0.0")
		h.wantMarked("1.0.0", digest)
	})
	t.Run("when an administrator deleted every workload", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		digest := release.Digest(h.status().Applied.Digest)
		h.remove(deploymentResource.item(h.computeNS, "web"))
		status := h.wantRefused(releaseapplier.ReasonApprovalMissing)
		for _, part := range []string{"1.0.0", "no Deployment or StatefulSet of the platform exists", "To install it again", "ReleaseApproval"} {
			if !strings.Contains(status.Message, part) {
				t.Errorf("message = %q, want it to say %q", status.Message, part)
			}
		}
		h.approve("1.0.0", digest, "")
		h.wantApplied("1.0.0")
		h.wantMarked("1.0.0", digest)
	})
}
