package symptom

import (
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const longerThanTheSoak = releaseverifier.DefaultSoak + time.Hour

func (h *applierHarness) emptyRecord() {
	h.t.Helper()
	h.editStatus(func(status *releaseapplier.PlatformStatus) {
		*status = releaseapplier.PlatformStatus{Phase: releaseapplier.PhaseIdle}
	})
}

func (h *applierHarness) gateOf(version string) releaseverifier.PolicyGateStatus {
	h.t.Helper()
	status := getReleaseFromEnvtest(h.t, h.updaterNS, releaseverifier.ReleaseObjectName(version)).Status
	if status.Gate == nil {
		h.t.Fatalf("release %s has no gate: %+v", version, status)
	}
	return *status.Gate
}

func (h *applierHarness) wantSoaking(version string) {
	h.t.Helper()
	if gate := h.gateOf(version); gate.Promoted || !slices.Equal(gate.WaitingFor, []string{releaseverifier.WaitReasonSoak}) {
		h.t.Fatalf("control: gate of %s = %+v, want it to wait for the soak only", version, gate)
	}
}

func (h *applierHarness) endSoak(version string) {
	h.t.Helper()
	h.clock.advance(longerThanTheSoak)
	h.changeFeed(func(repo *testReleaseRepo) { extendPolicyRepoExpiry(repo, h.clock.Now().Add(24*time.Hour)) })
	h.verifierPoll()
	if gate := h.gateOf(version); !gate.Promoted {
		h.t.Fatalf("control: gate of %s = %+v, want it promoted after the soak", version, gate)
	}
}

func needingVersion(version string) func(*testRelease) {
	return func(r *testRelease) {
		r.addMigration(release.Migration{Class: release.MigrationExpand, RequiresFromVersion: version})
	}
}

func needingSequence(sequence int64) func(*testRelease) {
	return func(r *testRelease) { r.manifest.Requires.UpgradeFromSequence = sequence }
}

func TestARecordThatHidesWhatRunsDoesNotLetAReleaseSkipOne(t *testing.T) {
	t.Parallel()
	requirements := map[string]struct {
		require func(*testRelease)
		reason  string
		mention string
	}{
		"version":  {needingVersion("1.0.1"), releaseapplier.ReasonRequiresVersion, "needs 1.0.1, the install has 1.0.0"},
		"sequence": {needingSequence(2), releaseapplier.ReasonRequirementsUnmet, "upgrade_from_sequence needs 2"},
	}
	for name, tc := range requirements {
		t.Run("emptied, needs a "+name, func(t *testing.T) {
			t.Parallel()
			h := newUpdateHarness(t)
			needed := h.publish("1.0.1", 2)
			next := h.publish("1.0.2", 3, tc.require)
			h.emptyRecord()
			h.restart(installing("1.0.2"))
			h.wantApplierRefusesOnItsOwn("1.0.2", 3, next, tc.reason, tc.mention, "set release_version to 1.0.0")

			h.restart(installing("1.0.0"))
			h.wantApplied("1.0.0")
			h.wantApplierRefusesOnItsOwn("1.0.2", 3, next, tc.reason, "the install has 1")
			h.forgePromotion("1.0.1", 2, needed)
			h.wantApplied("1.0.1")
			h.wantApplied("1.0.2")
		})
		t.Run("names the needed release, needs a "+name, func(t *testing.T) {
			t.Parallel()
			h := newUpdateHarness(t)
			genuine := *h.status().Applied
			claimed := genuine
			claimed.Version, claimed.Sequence = "1.0.1", 2
			claimed.Digest = string(h.publish("1.0.1", 2))
			next := h.publish("1.0.2", 3, tc.require)
			h.editStatus(func(status *releaseapplier.PlatformStatus) { claimInstalled(status, claimed) })
			h.wantApplierRefusesOnItsOwn("1.0.2", 3, next, tc.reason, tc.mention, "release 1.0.0 still runs")
		})
	}
	t.Run("names a newer version with the digest that runs", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t, withoutAutomaticRollback)
		h.offer("1.0.0", 1)
		h.wantApplied("1.0.0")
		h.offer("1.0.1", 2)
		h.failMigrate()
		next := h.publish("1.0.6", 6, needingVersion("1.0.5"))
		h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Applied.Version = "1.0.5" })
		h.verifierPoll()
		if gate := h.gateOf("1.0.6"); gate.Promoted {
			t.Errorf("gate of 1.0.6 = %+v, want it not promoted", gate)
		}
		h.wantApplierRefusesOnItsOwn("1.0.6", 6, next, releaseapplier.ReasonRequiresVersion, "needs 1.0.5, the install has 1.0.1")
	})
	t.Run("names a higher sequence for the release that runs", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		next := h.publish("1.0.6", 6, needingSequence(5))
		h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Applied.Sequence = 5 })
		h.verifierPoll()
		if gate := h.gateOf("1.0.6"); gate.Promoted || !slices.Equal(gate.WaitingFor, []string{"requirements"}) {
			t.Errorf("gate of 1.0.6 = %+v, want it to wait for the requirements only", gate)
		}
		h.wantApplierRefusesOnItsOwn("1.0.6", 6, next, releaseapplier.ReasonRequirementsUnmet, "upgrade_from_sequence needs 5, the install has 1")
	})
	t.Run("control: emptied, the release needs no other", func(t *testing.T) {
		t.Parallel()
		h := newUpdateHarness(t)
		h.emptyRecord()
		h.restart(installing("1.0.1"))
		h.forgePromotion("1.0.1", 2, h.publish("1.0.1", 2))
		h.wantApplied("1.0.1")
	})
}

func TestARecordNamingAReleaseThatStillSoaksDoesNotInstallIt(t *testing.T) {
	t.Parallel()
	claims := map[string]struct {
		forge    statusForgery
		approved bool
		reason   string
	}{
		"in flight":                       {claimBegun(releaseapplier.TriggerRelease), false, releaseapplier.ReasonNotPromoted},
		"in flight, approved":             {claimBegun(releaseapplier.TriggerRelease), true, releaseapplier.ReasonNotPromoted},
		"a settings change in flight":     {claimBegun(releaseapplier.TriggerFacts), false, releaseapplier.ReasonNotPromoted},
		"applied":                         {claimApplied, false, releaseapplier.ReasonApprovalMissing},
		"applied, approved":               {claimApplied, true, releaseapplier.ReasonNotPromoted},
		"applied and in flight":           {claimAppliedAndBegun, false, releaseapplier.ReasonApprovalMissing},
		"applied and in flight, approved": {claimAppliedAndBegun, true, releaseapplier.ReasonNotPromoted},
	}
	for _, policy := range []releaseverifier.UpdatePolicy{releaseverifier.UpdatePolicyAuto, releaseverifier.UpdatePolicyPatchAuto} {
		for name, tc := range claims {
			t.Run(string(policy)+" "+name, func(t *testing.T) {
				t.Parallel()
				h := newApplierHarness(t, withPolicy(policy))
				h.offer("1.0.0", 1)
				genuine := h.wantApplied("1.0.0")
				h.gate = nil
				soaking := h.publish("1.0.1", 2)
				if tc.approved {
					h.approve("1.0.1", soaking, "")
				}
				h.verifierPoll()
				h.wantSoaking("1.0.1")
				before := h.platform()
				claimed := *genuine.Applied
				claimed.Version, claimed.Sequence, claimed.Digest = "1.0.1", 2, string(soaking)
				h.editStatus(func(status *releaseapplier.PlatformStatus) { tc.forge(status, claimed) })
				for range 2 {
					h.verifierPoll()
					status := h.wantRefused(tc.reason)
					if status.Target == nil || status.Target.Version != "1.0.1" {
						t.Errorf("target = %+v, want 1.0.1", status.Target)
					}
					h.wantPlatform(before)
				}

				h.editStatus(func(status *releaseapplier.PlatformStatus) {
					status.Applied, status.Floors = genuine.Applied, genuine.Floors
				})
				h.verifierPoll()
				h.wantSoaking("1.0.1")
				h.endSoak("1.0.1")
				h.wantApplied("1.0.1")
				h.wantWorkloadsOf("1.0.1")
			})
		}
	}
}

func (h *applierHarness) crashHalfway() {
	h.t.Helper()
	var applied atomic.Int32
	h.refuseCalls(func(call apiCall) bool { return call.appliesWorkload() && applied.Add(1) == 2 })
	h.tickThatCrashes()
	if op := h.status().Operation; op == nil || op.Version != "1.0.1" || applied.Load() != 2 {
		h.t.Fatalf("control: operation = %+v after %d workloads, want half of 1.0.1", op, applied.Load())
	}
	versions := map[string]bool{}
	for _, workload := range h.workloads() {
		versions[workload.Metadata.Labels["helm.sh/chart"]] = true
	}
	if !versions["app-1.0.0"] || !versions["app-1.0.1"] {
		h.t.Fatalf("control: workloads of %v, want both releases", versions)
	}
	h.restart()
}

func TestAnUpdateCutShortGoesOnWhateverIsOfferedMeanwhile(t *testing.T) {
	t.Parallel()
	begin := func(t *testing.T) *applierHarness {
		t.Helper()
		h := newApplierHarness(t)
		h.offer("1.0.0", 1, withSecondWorkload)
		h.wantApplied("1.0.0")
		h.offer("1.0.1", 2, withSecondWorkload, needingVersion("1.0.0"), needingSequence(1))
		h.crashHalfway()
		return h
	}
	t.Run("a newer release", func(t *testing.T) {
		t.Parallel()
		h := begin(t)
		h.offer("1.0.2", 3, withSecondWorkload)
		if gate := h.gateOf("1.0.1"); gate.Promoted {
			t.Fatalf("control: gate of 1.0.1 = %+v, want it withdrawn", gate)
		}
		h.wantApplied("1.0.1")
		h.wantWorkloadsOf("1.0.1")
		h.wantApplied("1.0.2")
		h.wantWorkloadsOf("1.0.2")
	})
	t.Run("nothing new", func(t *testing.T) {
		t.Parallel()
		h := begin(t)
		h.verifierPoll()
		h.wantApplied("1.0.1")
		h.wantWorkloadsOf("1.0.1")
	})
}

func TestARecordLostHalfwayAnUpdateIsMadeAgain(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, installing("0.9.5"))
	h.offer("0.9.5", 1, withSecondWorkload)
	h.wantApplied("0.9.5")
	h.restart(installing("1.0.0"))
	installed := h.offer("1.0.0", 2, withSecondWorkload, needingSequence(1))
	h.wantApplied("1.0.0")
	h.restart(installing("1.0.1"))
	h.offer("1.0.1", 3, withSecondWorkload, needingSequence(1))
	h.crashHalfway()
	h.emptyRecord()

	h.restart(installing("1.0.0"))
	h.approve("1.0.0", installed, "")
	h.configuredVersion = "1.0.0"
	h.verifierPoll()
	h.wantApplied("1.0.0")
	h.wantWorkloadsOf("1.0.0")
}

func TestAnUpdateUnderWayWhenThePinnedRootChangesCanBeCompleted(t *testing.T) {
	t.Parallel()
	for name, newer := range map[string]bool{"nothing newer": false, "a newer release is out": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t, withoutAutomaticRollback)
			h.offer("1.0.0", 1)
			h.wantApplied("1.0.0")
			h.offer("1.0.1", 2)
			h.failMigrate()
			h.changeFeed(func(repo *testReleaseRepo) { h.pin(repo.rotateRoot()) })
			if newer {
				h.publish("1.0.2", 3)
			}
			h.restart(withPolicy(releaseverifier.UpdatePolicyManual), installing("1.0.1"))
			h.gate = h.gateWithoutSoaks()
			h.verifierPoll()
			assertGate(t, getReleaseFromEnvtest(t, h.updaterNS, "release-1.0.1"), true)
			h.patch(h.statePath(), `{"metadata":{"annotations":{"`+releaseapplier.RetryAnnotation+`":"1"}}}`)
			h.wantApplied("1.0.1")
			h.wantWorkloadsOf("1.0.1")
		})
	}
}

func TestARecordWithALowerSequenceBringsNoEarlierReleaseBack(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.gate = h.gateWithoutSoaks()
	h.publish("1.0.0", 1)
	h.verifierPoll()
	h.wantApplied("1.0.0")
	h.publish("1.0.5", 5)
	h.verifierPoll()
	h.wantApplied("1.0.5")
	earlier := h.publish("1.1.0", 3)
	claimed := *h.status().Applied
	claimed.Sequence = 2
	h.editStatus(func(status *releaseapplier.PlatformStatus) { claimInstalled(status, claimed) })
	for range 2 {
		h.verifierPoll()
		for name, rel := range listEnvtestReleases(t, releaseverifier.NewK8sReleaseStore(h.admin, h.updaterNS)) {
			if rel.Status.Version == "1.1.0" && rel.Status.Gate != nil && rel.Status.Gate.Promoted {
				t.Errorf("%s is promoted", name)
			}
		}
	}
	before := h.platform()
	h.forgePromotion("1.1.0", 3, earlier)
	h.wantRefused(string(releasetrust.ReasonRollback))
	h.wantPlatform(before)
}
