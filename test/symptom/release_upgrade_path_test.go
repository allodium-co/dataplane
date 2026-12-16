package symptom

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func needsVersion(version string) func(*testRelease) {
	return func(r *testRelease) {
		r.addMigration(release.Migration{Class: release.MigrationExpand, RequiresFromVersion: version})
	}
}

func needsSequence(sequence int64) func(*testRelease) {
	return func(r *testRelease) { r.manifest.Requires.UpgradeFromSequence = sequence }
}

func newApplierHarnessAt100(t *testing.T) *applierHarness {
	t.Helper()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	return h
}

func (h *applierHarness) usePolicyGate(policy releaseverifier.UpdatePolicy, soak time.Duration) {
	h.t.Helper()
	gate, err := releaseverifier.NewU2PolicyGate(releaseverifier.U2PolicyGateConfig{
		PinnedRootFingerprint: h.pinnedFingerprint(),
		Approvals:             releaseverifier.NewK8sReleaseApprovalStore(h.admin, h.updaterNS),
		Soak:                  &soak,
		MinorSoak:             &soak,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.gate = gate
	h.restart(func(cfg *releaseapplier.Config) { cfg.Policy = policy })
}

func (h *applierHarness) releaseNames() []string {
	h.t.Helper()
	items, err := releaseverifier.NewK8sReleaseStore(h.admin, h.updaterNS).List(timeout(h.t, 15*time.Second))
	if err != nil {
		h.t.Fatal(err)
	}
	var names []string
	for _, item := range items {
		names = append(names, item.Metadata.Name)
	}
	return names
}

func (h *applierHarness) wantReleases(versions ...string) {
	h.t.Helper()
	names := h.releaseNames()
	for _, version := range versions {
		if !slices.Contains(names, releaseverifier.ReleaseObjectName(version)) {
			h.t.Errorf("releases = %v, want one for %s", names, version)
		}
	}
}

func (h *applierHarness) wantNoRelease(version string) {
	h.t.Helper()
	if names := h.releaseNames(); slices.Contains(names, releaseverifier.ReleaseObjectName(version)) {
		h.t.Errorf("releases = %v, want none for %s", names, version)
	}
}

func (h *applierHarness) wantReleaseBlocked(version string, mentions ...string) {
	h.t.Helper()
	status := getReleaseFromEnvtest(h.t, h.updaterNS, releaseverifier.ReleaseObjectName(version)).Status
	if status.Phase != releaseverifier.PhaseBlocked || status.Gate == nil || status.Gate.Promoted {
		h.t.Errorf("the verifier shows %s as %s, gate %+v, want Blocked and not promoted", version, status.Phase, status.Gate)
	}
	wantMentions(h.t, "verifier", status.Message, mentions)
}

func TestAReleaseThatNeedsAnEarlierOneIsReachedThroughIt(t *testing.T) {
	t.Parallel()
	for name, need := range map[string]func(*testRelease){
		"by version":  needsVersion("1.0.1"),
		"by sequence": needsSequence(2),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarnessAt100(t)
			h.publish("1.0.1", 2)
			h.publish("1.0.2", 3, need)
			h.verifierPoll()
			h.wantPromoted("1.0.1")
			h.wantReleaseBlocked("1.0.2", "release 1.0.1 is offered first")
			h.wantApplied("1.0.1")
			h.verifierPoll()
			h.wantApplied("1.0.2")
			h.wantReleases("1.0.0", "1.0.1", "1.0.2")
		})
	}
}

func TestAChainOfNeededReleasesIsInstalledInOrder(t *testing.T) {
	t.Parallel()
	h := newApplierHarnessAt100(t)
	h.publish("1.0.1", 2)
	h.publish("1.0.2", 3, needsVersion("1.0.1"))
	h.publish("1.0.3", 4, needsVersion("1.0.2"))
	h.verifierPoll()
	h.wantPromoted("1.0.1")
	h.wantReleaseBlocked("1.0.2", "release 1.0.1 is offered first")
	h.wantReleaseBlocked("1.0.3", "release 1.0.1 is offered first")
	h.wantApplied("1.0.1")
	h.verifierPoll()
	h.wantReleaseBlocked("1.0.3", "release 1.0.2 is offered first")
	h.wantApplied("1.0.2")
	h.verifierPoll()
	h.wantApplied("1.0.3")
}

func TestANeededMinorWaitsForItsOwnApproval(t *testing.T) {
	t.Parallel()
	h := newApplierHarnessAt100(t)
	h.usePolicyGate(releaseverifier.UpdatePolicyPatchAuto, 0)
	before := h.platform()
	needed := h.publish("1.1.0", 2)
	h.approve("1.2.0", h.publish("1.2.0", 3, needsVersion("1.1.0")), "")
	h.verifierPoll()
	waiting := getReleaseFromEnvtest(t, h.updaterNS, releaseverifier.ReleaseObjectName("1.1.0")).Status
	if waiting.Gate == nil || waiting.Gate.Promoted || !slices.Equal(waiting.Gate.WaitingFor, []string{releaseverifier.WaitReasonApproval}) {
		t.Errorf("gate of 1.1.0 = %+v, want it to wait for an approval only", waiting.Gate)
	}
	h.wantApplied("1.0.0")
	h.wantPlatform(before)

	h.approve("1.1.0", needed, "")
	h.verifierPoll()
	h.wantApplied("1.1.0")
	h.verifierPoll()
	h.wantApplied("1.2.0")
}

func TestTheSoaksOfAReleaseAndTheOneItNeedsOverlap(t *testing.T) {
	t.Parallel()
	const soak = 48 * time.Hour
	h := newApplierHarnessAt100(t)
	h.usePolicyGate(releaseverifier.UpdatePolicyAuto, soak)
	h.publish("1.0.1", 2)
	h.publish("1.0.2", 3, needsVersion("1.0.1"))
	h.verifierPoll()
	firstVerified := func(version string) string {
		return getReleaseFromEnvtest(t, h.updaterNS, releaseverifier.ReleaseObjectName(version)).Status.FirstVerifiedAt
	}
	if needed, newest := firstVerified("1.0.1"), firstVerified("1.0.2"); needed == "" || newest == "" {
		t.Fatalf("firstVerifiedAt = %q and %q, want both set by the first poll", needed, newest)
	}
	h.wantApplied("1.0.0")

	h.clock.advance(soak + time.Minute)
	h.verifierPoll()
	h.wantApplied("1.0.1")
	h.verifierPoll()
	h.wantApplied("1.0.2")
}

func TestAPinnedReleaseNamesTheOneToPinFirst(t *testing.T) {
	t.Parallel()
	h := newApplierHarnessAt100(t)
	h.restart(func(cfg *releaseapplier.Config) { cfg.Policy = releaseverifier.UpdatePolicyManual })
	h.publish("1.0.1", 2)
	h.publish("1.0.2", 3, needsVersion("1.0.1"))
	h.restart(installing("1.0.2"))
	h.verifierPoll()
	const pinFirst = "set release_version to 1.0.1 first"
	h.wantReleaseBlocked("1.0.2", pinFirst)
	wantMentions(t, "applier", h.wantApplied("1.0.0").Message, []string{"waiting for release 1.0.2", pinFirst})
	h.wantNoRelease("1.0.1")

	for _, version := range []string{"1.0.1", "1.0.2"} {
		h.restart(installing(version))
		h.verifierPoll()
		h.wantApplied(version)
	}
	h.wantReleases("1.0.0", "1.0.1", "1.0.2")
}

func (r *testReleaseRepo) changeHoldFile(d release.Digest, change func(raw []byte) []byte) {
	r.t.Helper()
	path, err := releasetrust.HoldPath(d)
	if err != nil {
		r.t.Fatal(err)
	}
	r.files[path] = change(r.files[path])
}

func (h *applierHarness) replayLiftedHold(digest release.Digest) {
	h.t.Helper()
	var lifted []byte
	h.changeFeed(func(repo *testReleaseRepo) {
		repo.hold(digest)
		repo.changeHoldFile(digest, func(raw []byte) []byte { lifted = slices.Clone(raw); return raw })
		repo.liftHold(digest)
		repo.changeHoldFile(digest, func([]byte) []byte { return lifted })
	})
}

func (h *applierHarness) alterHold(digest release.Digest) {
	h.t.Helper()
	h.changeFeed(func(repo *testReleaseRepo) {
		repo.hold(digest)
		repo.changeHoldFile(digest, func(raw []byte) []byte {
			return []byte(strings.Replace(string(raw), "halt rollout", "keep rolling", 1))
		})
	})
}

func TestOnlySignedDataMakesTheVerifierOfferAnOlderNeededRelease(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		withdraw func(h *applierHarness, digest release.Digest)
		offered  bool
	}{
		"revoked": {func(h *applierHarness, digest release.Digest) {
			h.changeFeed(func(repo *testReleaseRepo) { repo.revoke(digest) })
		}, true},
		"held":                         {(*applierHarness).hold, true},
		"held by an altered hold":      {(*applierHarness).alterHold, false},
		"a lifted hold served anew":    {(*applierHarness).replayLiftedHold, false},
		"its inclusion proof withheld": {func(h *applierHarness, _ release.Digest) { h.withholdProof("1.0.2") }, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarnessAt100(t)
			h.publish("1.0.1", 2)
			digest := h.publish("1.0.2", 3)
			h.publish("1.0.3", 4, needsVersion("1.0.1"))
			tc.withdraw(h, digest)
			h.verifierPoll()
			if tc.offered {
				h.wantReleaseBlocked("1.0.3", "release 1.0.1 is offered first")
				h.wantPromoted("1.0.1")
				h.wantApplied("1.0.1")
				h.verifierPoll()
				h.wantApplied("1.0.3")
				return
			}
			h.wantReleaseBlocked("1.0.3", "no release on this feed that leads to it can be installed now", "1.0.2: ")
			if status := getReleaseFromEnvtest(t, h.updaterNS, releaseverifier.ReleaseObjectName("1.0.2")).Status; status.Phase != releaseverifier.PhaseRefused {
				t.Errorf("the verifier shows 1.0.2 as %s, want Refused", status.Phase)
			}
			h.wantNoRelease("1.0.1")
			h.wantApplied("1.0.0")
		})
	}
}

func TestANeededReleaseRevokedAfterItWasOfferedIsShownAsRevoked(t *testing.T) {
	t.Parallel()
	h := newApplierHarnessAt100(t)
	digest := h.publish("1.0.1", 2)
	h.publish("1.0.2", 3, needsVersion("1.0.1"))
	h.verifierPoll()
	h.wantPromoted("1.0.1")
	h.changeFeed(func(repo *testReleaseRepo) { repo.revoke(digest) })
	h.verifierPoll()
	status := getReleaseFromEnvtest(t, h.updaterNS, releaseverifier.ReleaseObjectName("1.0.1")).Status
	if status.Phase != releaseverifier.PhaseRefused || status.Reason != string(releasetrust.ReasonRevoked) || status.Verified {
		t.Errorf("the verifier shows 1.0.1 as %s (%s), verified %t, want Refused as revoked", status.Phase, status.Reason, status.Verified)
	}
	h.wantReleaseBlocked("1.0.2", "1.0.1: revoked")
	h.wantApplied("1.0.0")
}

func (h *applierHarness) withholdProof(version string) {
	h.t.Helper()
	path, err := release.SigsumProofPath(release.ChannelStable, version)
	if err != nil {
		h.t.Fatal(err)
	}
	h.changeFeed(func(repo *testReleaseRepo) { delete(repo.files, "targets/"+path) })
}

func TestWithoutANeedOnlyTheNewestReleaseIsOffered(t *testing.T) {
	t.Parallel()
	h := newApplierHarnessAt100(t)
	h.publish("1.0.1", 2)
	h.publish("1.0.2", 3)
	h.verifierPoll()
	h.wantPromoted("1.0.2")
	h.wantNoRelease("1.0.1")
	h.wantApplied("1.0.2")
}
