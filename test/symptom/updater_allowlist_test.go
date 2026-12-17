package symptom

import (
	"maps"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func (h *policyGateHarness) assertVerified(want ...string) {
	h.t.Helper()
	spec := getEnvtestImageAllowListSpec(h.t, h.updaterNS, releaseverifier.AllowListObjectName)
	if got := spec.Verified[h.allowKey]; !slices.Equal(got, slices.Sorted(slices.Values(want))) {
		h.t.Fatalf("verified[%s] = %v, want %v", h.allowKey, got, want)
	}
}

func TestRecordNamingAReleaseThatDoesNotRunListsNothing(t *testing.T) {
	runs, claimed := feedEntry{"1.2.5", 10}, feedEntry{"1.3.0", 11}
	h := newInstalledReleaseHarness(t, "1.2.5", withoutSoaks(releaseverifier.UpdatePolicyPatchAuto, "1.2.5", ""),
		runs, claimed, feedEntry{"1.2.6", 12}, feedEntry{"1.3.1", 13})
	h.showRunning("1.2.5")
	h.writeRecord(claimed)
	for range 2 {
		h.pollAt(versionRuleStart)
		h.assertAllowList(h.images["1.2.5"])
		h.assertVerified()
		assertGate(t, h.release("release-1.3.1"), false, releaseverifier.WaitReasonInstalledUnknown)
		for name, rel := range listEnvtestReleases(t, releaseverifier.NewK8sReleaseStore(h.saClient, h.updaterNS)) {
			if rel.Status.Gate != nil && rel.Status.Gate.Promoted {
				t.Errorf("%s is promoted", name)
			}
		}
	}

	h.writeRecord(runs)
	h.pollAt(versionRuleStart)
	assertGate(t, h.release("release-1.2.6"), true)
	assertGate(t, h.release("release-1.3.1"), false, releaseverifier.WaitReasonApproval)
	h.assertAllowList(h.images["1.2.5"], h.images["1.2.6"])
	h.assertVerified(h.images["1.2.5"], h.images["1.2.6"])
}

func TestImagesOfARevokedReleaseAreNoLongerAllowed(t *testing.T) {
	const runs, bad, next = "1", "2", "3"
	cases := map[string]struct {
		bad, next string
		allowed   []string
		verified  []string
	}{
		"nothing else has them":                {bad, next, []string{runs, next}, []string{next}},
		"another listed release has them":      {bad, bad, []string{runs, bad}, []string{bad}},
		"a pod ran them at the first snapshot": {runs, next, []string{runs, next}, []string{next}},
	}
	imagesOf := func(digits []string) []string {
		var images []string
		for _, digit := range digits {
			images = append(images, versionRuleImage(digit))
		}
		return images
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			revoked := feedEntry{"1.2.6", 11}
			h := newInstalledReleaseHarness(t, "1.2.5", withoutSoaks(releaseverifier.UpdatePolicyPatchAuto, "1.2.5", ""), feedEntry{"1.2.5", 10})
			h.publishImage(revoked, versionRuleImage(tc.bad))
			h.pollAt(versionRuleStart)
			h.assertVerified(versionRuleImage(tc.bad))
			h.publishImage(feedEntry{"1.2.7", 12}, versionRuleImage(tc.next))
			h.pollAt(versionRuleStart)
			h.revoke(revoked)
			for range 2 {
				h.pollAt(versionRuleStart)
				h.assertAllowList(imagesOf(tc.allowed)...)
				h.assertVerified(imagesOf(tc.verified)...)
			}
		})
	}
}

func (h *applierHarness) wantAllowed(step string, images map[string]bool) {
	h.t.Helper()
	spec := getEnvtestImageAllowListSpec(h.t, h.updaterNS, releaseverifier.AllowListObjectName)
	for list, listed := range map[string]map[string][]string{"components": spec.Components, "verified": spec.Verified} {
		for image, want := range images {
			for _, workload := range []string{"web", "migrate"} {
				if got := slices.Contains(listed[releaseverifier.AllowListKey(h.computeNS, workload)], image); got != want {
					h.t.Errorf("%s: %s of %s has %s: %t, want %t", step, list, workload, image[:8], got, want)
				}
			}
		}
	}
}

func (h *applierHarness) wantCountedAsInstalled(step, version string) {
	h.t.Helper()
	if got := getReleaseFromEnvtest(h.t, h.updaterNS, releaseverifier.CurrentReleaseObjectName).Status.Version; got != version {
		h.t.Errorf("%s: the verifier counts %q as installed, want %q", step, got, version)
	}
}

func (h *applierHarness) stopAtSecondWorkload() {
	h.t.Helper()
	var applied atomic.Int32
	h.refuseCalls(func(call apiCall) bool { return call.appliesWorkload() && applied.Add(1) == 2 })
	h.tickThatCrashes()
	var shown []string
	for _, workload := range h.workloads() {
		shown = append(shown, workload.Metadata.Labels["helm.sh/chart"])
	}
	if slices.Sort(shown); len(slices.Compact(shown)) != 2 {
		h.t.Fatalf("control: the workloads show %v, want two releases", shown)
	}
	h.restart()
}

var (
	bothAllowed    = map[string]bool{appDigest: true, unapprovedDigest: true}
	onlyNewAllowed = map[string]bool{appDigest: false, unapprovedDigest: true}
)

func TestImagesOfTheOldReleaseStayAllowedUntilTheUpdateCompletes(t *testing.T) {
	t.Parallel()
	setUp := func(t *testing.T) (*applierHarness, *releaseverifier.Verifier) {
		t.Helper()
		h := newApplierHarness(t, withoutAutomaticRollback)
		verifier := h.newVerifier()
		h.publish("1.0.0", 1, withSecondWorkload)
		h.poll(verifier)
		h.wantApplied("1.0.0")
		h.poll(verifier)
		h.wantCountedAsInstalled("installed", "1.0.0")
		h.publish("1.1.0", 2, withSecondWorkload, withAnotherImage)
		h.poll(verifier)
		return h, verifier
	}
	wantStillAllowed := func(h *applierHarness, verifier *releaseverifier.Verifier, step string) {
		h.t.Helper()
		for range 2 {
			h.poll(verifier)
			h.wantCountedAsInstalled(step, "1.0.0")
			h.wantAllowed(step, bothAllowed)
		}
	}
	finish := func(h *applierHarness, verifier *releaseverifier.Verifier) {
		h.t.Helper()
		h.wantApplied("1.1.0")
		h.poll(verifier)
		h.wantCountedAsInstalled("completed", "1.1.0")
		h.wantAllowed("completed", onlyNewAllowed)
	}
	t.Run("some workloads updated", func(t *testing.T) {
		t.Parallel()
		h, verifier := setUp(t)
		h.stopAtSecondWorkload()
		wantStillAllowed(h, verifier, "halfway")
		finish(h, verifier)
	})
	t.Run("every workload updated", func(t *testing.T) {
		t.Parallel()
		h, verifier := setUp(t)
		h.failMigrate()
		wantStillAllowed(h, verifier, "after the last workload")
		h.patch(h.statePath(), `{"metadata":{"annotations":{"`+releaseapplier.RetryAnnotation+`":"1"}}}`)
		finish(h, verifier)
	})
	t.Run("halfway back", func(t *testing.T) {
		t.Parallel()
		h, verifier := setUp(t)
		h.failMigrate()
		h.restart(func(cfg *releaseapplier.Config) { cfg.DisableAutomaticRollback = false })
		h.stopAtSecondWorkload()
		wantStillAllowed(h, verifier, "halfway back")
		h.wantRolledBack("1.1.0", "1.0.0")
		wantStillAllowed(h, verifier, "back")
	})
}

func (h *applierHarness) gateWithoutSoaks() releaseverifier.PolicyGate {
	h.t.Helper()
	none := time.Duration(0)
	gate, err := releaseverifier.NewU2PolicyGate(releaseverifier.U2PolicyGateConfig{
		PinnedRootFingerprint: h.pinnedFingerprint(),
		Approvals:             releaseverifier.NewK8sReleaseApprovalStore(h.verifierClient, h.updaterNS),
		ReleaseVersion:        h.cfg.ReleaseVersion,
		Soak:                  &none,
		MinorSoak:             &none,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return gate
}

func TestPatchPublishedDuringAnUpdateIsStillPromoted(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyPatchAuto), withoutAutomaticRollback)
	h.gate = h.gateWithoutSoaks()
	verifier := h.newVerifier()
	h.approve("1.0.0", h.publish("1.0.0", 1), "")
	h.poll(verifier)
	h.wantApplied("1.0.0")
	h.publish("1.0.1", 2, withAnotherImage)
	h.poll(verifier)
	h.failMigrate()
	for _, workload := range h.workloads() {
		if label := workload.Metadata.Labels["helm.sh/chart"]; label != "app-1.0.1" {
			t.Fatalf("control: %s shows %s, want no workload left on the old release", workload.Metadata.Name, label)
		}
	}

	h.publish("1.0.2", 3)
	h.publish("1.1.0", 4)
	h.poll(verifier)
	assertGate(t, getReleaseFromEnvtest(t, h.updaterNS, "release-1.0.2"), true)
	assertGate(t, getReleaseFromEnvtest(t, h.updaterNS, "release-1.1.0"), false, releaseverifier.WaitReasonApproval)
	h.wantApplied("1.0.2")
}

func TestLeftoverOriginDoesNotBringAReplacedReleaseBack(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyPatchAuto))
	h.gate = h.gateWithoutSoaks()
	verifier := h.newVerifier()
	h.approve("1.0.0", h.publish("1.0.0", 1, withSecondWorkload), "")
	h.poll(verifier)
	replaced := *h.wantApplied("1.0.0").Applied
	h.approve("1.1.0", h.publish("1.1.0", 2, withSecondWorkload, withAnotherImage), "")
	h.poll(verifier)
	h.wantApplied("1.1.0")
	h.poll(verifier)
	h.publish("1.0.1", 3)
	h.publish("1.1.1", 4)
	h.wantAllowed("completed", onlyNewAllowed)

	for _, workload := range h.workloads() {
		h.patch(deploymentResource.item(h.computeNS, workload.Metadata.Name), `{"metadata":{"annotations":{"`+releaseapplier.OriginAnnotation+`":"`+replaced.Digest+`"}}}`)
	}
	h.editStatus(func(status *releaseapplier.PlatformStatus) { claimInstalled(status, replaced) })
	for name, polling := range map[string]*releaseverifier.Verifier{"the same verifier": verifier, "a restarted one": h.newVerifier()} {
		h.poll(polling)
		h.wantAllowed(name, onlyNewAllowed)
		assertGate(t, getReleaseFromEnvtest(t, h.updaterNS, "release-1.0.1"), false, releaseverifier.WaitReasonApproval)
		assertGate(t, getReleaseFromEnvtest(t, h.updaterNS, "release-1.1.1"), false, releaseverifier.WaitReasonApproval)
	}
	listed := getEnvtestImageAllowListSpec(t, h.updaterNS, releaseverifier.AllowListObjectName).VerifiedReleases
	if _, found := listed[replaced.Digest]; found || len(listed) != 1 {
		t.Errorf("listed releases = %v, want only 1.1.0 and not %s", slices.Collect(maps.Keys(listed)), release.Digest(replaced.Digest))
	}
}

func TestARecordWithTheVersionOfAnotherReleasePromotesNothing(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, withPolicy(releaseverifier.UpdatePolicyPatchAuto), withoutAutomaticRollback)
	h.gate = h.gateWithoutSoaks()
	verifier := h.newVerifier()
	h.approve("1.0.0", h.publish("1.0.0", 1), "")
	h.poll(verifier)
	h.wantApplied("1.0.0")
	h.publish("1.0.1", 2)
	h.poll(verifier)
	h.failMigrate()
	h.publish("1.1.1", 4, withAnotherImage)
	wantWaiting := func(step, reason string) {
		t.Helper()
		h.poll(verifier)
		assertGate(t, getReleaseFromEnvtest(t, h.updaterNS, "release-1.1.1"), false, reason)
		h.wantAllowed(step, map[string]bool{appDigest: true, unapprovedDigest: false})
	}
	wantWaiting("before", releaseverifier.WaitReasonApproval)
	h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Applied.Version = "1.1.0" })
	wantWaiting("forged", releaseverifier.WaitReasonInstalledUnknown)
	h.editStatus(func(status *releaseapplier.PlatformStatus) { status.Applied.Version = "1.0.0" })
	wantWaiting("restored", releaseverifier.WaitReasonApproval)
}

func TestAFixIsInstalledWhenTheUpdateFailedAndTheOldReleaseIsRevoked(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.gate = h.gateWithoutSoaks()
	verifier := h.newVerifier()
	revoked := h.publish("1.0.0", 1)
	h.poll(verifier)
	h.wantApplied("1.0.0")
	h.publish("1.0.1", 2, withAnotherImage)
	h.poll(verifier)
	h.revoke("1.0.0", 1, revoked)
	h.poll(verifier)
	h.failMigrate()
	h.publish("1.0.2", 3, withAnotherImage)
	for name, polling := range map[string]*releaseverifier.Verifier{"the same verifier": verifier, "a restarted one": h.newVerifier()} {
		h.poll(polling)
		h.wantAllowed(name, onlyNewAllowed)
		assertGate(t, getReleaseFromEnvtest(t, h.updaterNS, "release-1.0.2"), true)
	}
	h.wantApplied("1.0.2")
	h.wantWorkloadsOf("1.0.2")
}
