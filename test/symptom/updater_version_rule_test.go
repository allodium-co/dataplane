package symptom

import (
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

var versionRuleStart = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func versionRuleImage(digit string) string {
	return "sha256:" + strings.Repeat(digit, 64)
}

func withMigrations(m release.Manifest, migrations ...release.Migration) release.Manifest {
	m.Migrations = migrations
	return m
}

func versionRuleHarness(t *testing.T, cfg releaseverifier.Config, manifests ...release.Manifest) (*policyGateHarness, map[string]release.Digest) {
	t.Helper()
	repo := newTestReleaseRepo(t, versionRuleStart)
	digests := make(map[string]release.Digest, len(manifests))
	for _, m := range manifests {
		target := repo.publishRelease(m, repo.targetKeys[:2], true)
		digests[m.Version] = target.Digest()
	}
	extendPolicyRepoExpiry(repo, versionRuleStart.Add(30*24*time.Hour))
	_, httpRepo := newLiveFeedServer(t, repo)
	running := string(manifests[0].Components[0].Images[0].Digest)
	cfg.RunningVersion = manifests[0].Version
	return newPolicyGateHarness(t, repo, httpRepo, versionRuleStart, running, cfg), digests
}

func TestPatchInstallsItselfAndMinorWaitsForApproval(t *testing.T) {
	img125, img126, img131 := versionRuleImage("1"), versionRuleImage("2"), versionRuleImage("3")
	lateDelay := &release.Rollout{RingDelayHours: map[release.Ring]int{release.RingLate: 168}}
	patch := twoMinorVerifierManifest("1.2.6", 11, 1, img126)
	patch.Rollout = lateDelay
	minor := twoMinorVerifierManifest("1.3.1", 12, 1, img131)
	minor.Rollout = lateDelay
	h, digests := versionRuleHarness(t, releaseverifier.Config{
		UpdatePolicy: releaseverifier.UpdatePolicyPatchAuto,
		Ring:         release.RingLate,
	}, twoMinorVerifierManifest("1.2.5", 10, 1, img125), patch, minor)

	h.pollAt(versionRuleStart)
	h.pollAt(versionRuleStart.Add(72*time.Hour - time.Second))
	h.assertAllowList(img125)
	assertGate(t, h.release("release-1.2.6"), false, releaseverifier.WaitReasonSoak)

	h.pollAt(versionRuleStart.Add(72 * time.Hour))
	h.assertAllowList(img125, img126)
	assertGate(t, h.release("release-1.2.6"), true)

	minorSoaked := versionRuleStart.Add((72 + 168) * time.Hour)
	h.pollAt(minorSoaked)
	h.assertAllowList(img125, img126)
	assertGate(t, h.release("release-1.3.1"), false, releaseverifier.WaitReasonApproval)

	h.approve("approval-1.3.1", releaseverifier.ReleaseApprovalSpec{Version: "1.3.1", Digest: string(digests["1.3.1"])})
	h.pollAt(minorSoaked)
	h.assertAllowList(img125, img126, img131)
	assertGate(t, h.release("release-1.3.1"), true)
}

func TestOnlyMigrationsTheInstallLacksNeedApproval(t *testing.T) {
	migration := func(id string, class release.MigrationClass) release.Migration {
		return release.Migration{ID: id, Component: "agent", Database: "polaris", Job: "polaris-migrate", Class: class}
	}
	shared := migration("0001-drop-legacy", release.MigrationIrreversible)
	img125, img126 := versionRuleImage("1"), versionRuleImage("2")
	cases := map[string]struct {
		migrations   []release.Migration
		wantApproval bool
	}{
		"already installed irreversible": {[]release.Migration{shared}, false},
		"new irreversible":               {[]release.Migration{shared, migration("0002-drop-more", release.MigrationIrreversible)}, true},
		"new contract":                   {[]release.Migration{shared, migration("0002-tidy", release.MigrationContract)}, true},
	}
	for name, tc := range cases {
		for _, policy := range []releaseverifier.UpdatePolicy{releaseverifier.UpdatePolicyPatchAuto, releaseverifier.UpdatePolicyAuto} {
			t.Run(name+"/"+string(policy), func(t *testing.T) {
				h, digests := versionRuleHarness(t, releaseverifier.Config{UpdatePolicy: policy},
					withMigrations(twoMinorVerifierManifest("1.2.5", 10, 1, img125), shared),
					withMigrations(twoMinorVerifierManifest("1.2.6", 11, 1, img126), tc.migrations...))
				soaked := versionRuleStart.Add(168 * time.Hour)
				h.pollAt(versionRuleStart)
				h.pollAt(soaked)
				if tc.wantApproval {
					assertGate(t, h.release("release-1.2.6"), false, releaseverifier.WaitReasonApproval)
					h.assertAllowList(img125)
					h.approve("approval-1.2.6", releaseverifier.ReleaseApprovalSpec{Version: "1.2.6", Digest: string(digests["1.2.6"])})
					h.pollAt(soaked)
				}
				assertGate(t, h.release("release-1.2.6"), true)
				h.assertAllowList(img125, img126)
			})
		}
	}
}

func TestUpdaterFromBeforeTheVersionRuleRefusesOnlyTheNewRelease(t *testing.T) {
	const versionBeforeTheRule = 1
	requiring := func(m release.Manifest, updater int) release.Manifest {
		m.Requires.Updater = updater
		return m
	}
	img125 := versionRuleImage("1")
	h, _ := versionRuleHarness(t, releaseverifier.Config{
		UpdatePolicy:   releaseverifier.UpdatePolicyApprove,
		RunningUpdater: versionBeforeTheRule,
	},
		requiring(twoMinorVerifierManifest("1.2.5", 10, 1, img125), versionBeforeTheRule),
		requiring(twoMinorVerifierManifest("1.2.6", 11, 1, versionRuleImage("2")), versionBeforeTheRule),
		twoMinorVerifierManifest("1.3.0", 12, 1, versionRuleImage("3")))

	h.pollAt(versionRuleStart)
	assertEnvtestReleaseAvailable(t, h.updaterNS, "release-1.2.6")
	refused := h.release("release-1.3.0")
	if refused.Status.Phase != releaseverifier.PhaseRefused || refused.Status.Reason != string(releasetrust.ReasonUpdaterTooOld) {
		t.Fatalf("release-1.3.0 status = %+v, want Refused/%s", refused.Status, releasetrust.ReasonUpdaterTooOld)
	}
	items := listEnvtestReleases(t, releaseverifier.NewK8sReleaseStore(h.saClient, h.updaterNS))
	assertEnvtestReleaseAbsent(t, "one refused release", items, "feed-stable")
	h.assertAllowList(img125)
}
