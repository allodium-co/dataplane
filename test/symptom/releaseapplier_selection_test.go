package symptom

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func newApplierHarnessAt104(t *testing.T) *applierHarness {
	t.Helper()
	h := newApplierHarness(t, func(cfg *releaseapplier.Config) { cfg.ReleaseVersion = "1.0.4" })
	h.offer("1.0.4", 4)
	h.wantApplied("1.0.4")
	return h
}

func (h *applierHarness) wantPromoted(versions ...string) {
	h.t.Helper()
	for _, version := range versions {
		if rel := getReleaseFromEnvtest(h.t, h.updaterNS, releaseverifier.ReleaseObjectName(version)); rel.Status.Gate == nil || !rel.Status.Gate.Promoted {
			h.t.Fatalf("the verifier did not promote %s: %+v", version, rel.Status)
		}
	}
}

func (h *applierHarness) interruptDuringMigrate() {
	h.t.Helper()
	h.kubelet.setMigrateFate("")
	previous := h.get(jobResource, h.computeNS, "migrate").Metadata.UID
	h.withKubelet(func(ctx context.Context) {
		ctx, interrupt := context.WithCancel(ctx)
		defer interrupt()
		ended := make(chan error, 1)
		go func() {
			_, err := h.applier.Tick(ctx)
			ended <- err
		}()
		for ctx.Err() == nil {
			if job, found := h.find(jobResource, h.computeNS, "migrate"); found && job.Metadata.UID != previous {
				break
			}
			time.Sleep(kubeletSyncInterval)
		}
		interrupt()
		if err := <-ended; err == nil {
			h.t.Error("the interrupted Tick succeeded")
		}
	})
	h.kubelet.setMigrateFate("Complete")
}

func TestApplierInstallsTheOlderReleaseWhileTheNewerOneLacksAnApproval(t *testing.T) {
	t.Parallel()
	h := newApplierHarnessAt104(t)
	h.publish("1.0.5", 5)
	digest := h.offer("1.1.0", 6, irreversibleMigration)
	h.wantPromoted("1.0.5", "1.1.0")
	h.wantApplied("1.0.5")
	h.wantRefused(releaseapplier.ReasonApprovalMissing)
	h.approve("1.1.0", digest, "")
	h.wantApplied("1.1.0")
}

func TestApplierNeverInstallsAnOlderReleaseOverAHalfInstalledOne(t *testing.T) {
	t.Parallel()
	cases := map[string]func(h *applierHarness){
		"after a failed step": func(h *applierHarness) {
			h.restart(withoutAutomaticRollback)
			h.kubelet.setMigrateFate("Failed")
			h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonJobFailed)
			h.kubelet.setMigrateFate("Complete")
		},
		"after the install settings changed": func(h *applierHarness) {
			h.interruptDuringMigrate()
			h.changeDomain("moved.acme.internal")
		},
	}
	for name, breakOff := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarnessAt104(t)
			h.publish("1.0.5", 5)
			digest := h.offer("1.1.0", 6)
			h.wantPromoted("1.0.5", "1.1.0")
			breakOff(h)
			if op := h.status().Operation; op == nil || op.Version != "1.1.0" {
				t.Fatalf("operation = %+v, want 1.1.0 half-installed", op)
			}
			h.hold(digest)
			h.verifierPoll()
			h.wantPromoted("1.0.5")
			before := h.platform()
			status := h.wantRefused(releaseapplier.ReasonOperationIncomplete)
			if !strings.Contains(status.Message, "1.1.0") || !strings.Contains(status.Message, "1.0.5") {
				t.Errorf("message = %q, want it to name 1.1.0 and 1.0.5", status.Message)
			}
			if status.Applied.Version != "1.0.4" || status.Operation == nil || status.Operation.Version != "1.1.0" {
				t.Errorf("applied = %+v operation = %+v", status.Applied, status.Operation)
			}
			h.wantPlatform(before)
		})
	}
}

func TestApplierRefusesAPromotedMinorUnderPatchAutoWithoutAnApproval(t *testing.T) {
	t.Parallel()
	h := newApplierHarnessAt104(t)
	h.restart(func(cfg *releaseapplier.Config) { cfg.Policy = releaseverifier.UpdatePolicyPatchAuto })
	before := h.platform()
	digest := h.offer("1.1.0", 5)
	h.wantPromoted("1.1.0")
	h.wantRefused(releaseapplier.ReasonApprovalMissing)
	h.wantPlatform(before)
	h.approve("1.1.0", digest, "")
	h.wantApplied("1.1.0")
}

func TestApplierPrefersTheHigherVersionOverTheHigherSequence(t *testing.T) {
	t.Parallel()
	h := newApplierHarnessAt104(t)
	h.publish("1.1.0", 5)
	h.offer("1.0.5", 6)
	h.wantPromoted("1.0.5", "1.1.0")
	h.wantApplied("1.1.0")
	before := h.platform()
	h.wantPromoted("1.0.5")
	h.wantApplied("1.1.0")
	h.wantPlatform(before)
}

func TestApplierInstallsOnlyTheNamedReleaseOnAFreshPlatform(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, func(cfg *releaseapplier.Config) { cfg.ReleaseVersion = "" })
	named := h.publish("1.0.0", 1)
	newer := h.publish("1.1.0", 2)
	h.forgePromotion("1.0.0", 1, named)
	h.forgePromotion("1.1.0", 2, newer)
	h.forgeAllowList(appDigest)
	if status := h.wantEnded(releaseapplier.PhaseIdle, ""); status.Applied != nil || !strings.Contains(status.Message, "release_version") {
		t.Errorf("applied = %+v message = %q, want a request for release_version", status.Applied, status.Message)
	}
	h.wantEmptyPlatform()
	h.restart(func(cfg *releaseapplier.Config) { cfg.ReleaseVersion = "1.0.0" })
	h.wantApplied("1.0.0")
}
