package symptom

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

var everyUpdatePolicy = []releaseverifier.UpdatePolicy{
	releaseverifier.UpdatePolicyManual,
	releaseverifier.UpdatePolicyApprove,
	releaseverifier.UpdatePolicyPatchAuto,
	releaseverifier.UpdatePolicyAuto,
}

type feedEntry struct {
	version  string
	sequence int64
}

type installedReleaseHarness struct {
	*policyGateHarness

	feed    *liveFeedServer
	digests map[string]release.Digest
	images  map[string]string
}

func newInstalledReleaseHarness(t *testing.T, installed string, cfg releaseverifier.Config, entries ...feedEntry) *installedReleaseHarness {
	t.Helper()
	repo := newTestReleaseRepo(t, versionRuleStart)
	feed, httpRepo := newLiveFeedServer(t, repo)
	h := &installedReleaseHarness{
		feed:    feed,
		digests: make(map[string]release.Digest),
		images:  make(map[string]string),
	}
	for _, entry := range entries {
		h.publish(entry)
	}
	h.policyGateHarness = newPolicyGateHarness(t, repo, httpRepo, versionRuleStart, h.images[installed], cfg)
	return h
}

func (h *installedReleaseHarness) publish(entry feedEntry) {
	h.publishImage(entry, versionRuleImage("123456789"[len(h.images):len(h.images)+1]))
}

func (h *installedReleaseHarness) publishImage(entry feedEntry, image string) {
	h.feed.mu.Lock()
	defer h.feed.mu.Unlock()
	target := h.feed.repo.publishRelease(twoMinorVerifierManifest(entry.version, entry.sequence, 0, image), h.feed.repo.targetKeys[:2], true)
	extendPolicyRepoExpiry(h.feed.repo, versionRuleStart.Add(30*24*time.Hour))
	h.images[entry.version] = image
	h.digests[entry.version] = target.Digest()
}

func (h *installedReleaseHarness) revoke(entry feedEntry) {
	h.revokeReplacedFrom(entry, entry.sequence+1)
}

func (h *installedReleaseHarness) revokeReplacedFrom(entry feedEntry, minReplacement int64) {
	h.feed.mu.Lock()
	defer h.feed.mu.Unlock()
	h.feed.repo.writeRevocations(release.RevocationList{
		Schema:  release.CurrentSchemaVersion,
		Version: 2,
		Expires: versionRuleStart.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		Revoked: []release.Revocation{{
			Digest:                 h.digests[entry.version],
			Version:                entry.version,
			Sequence:               entry.sequence,
			MinReplacementSequence: minReplacement,
			Reason:                 "regression",
			RevokedAt:              versionRuleStart.Format(time.RFC3339),
		}},
	}, h.feed.repo.rootKeys[:2])
}

func (h *installedReleaseHarness) approveRelease(version string) {
	h.t.Helper()
	h.approve("approval-"+version, releaseverifier.ReleaseApprovalSpec{Version: version, Digest: string(h.digests[version])})
}

func (h *installedReleaseHarness) showRunning(version string) {
	h.t.Helper()
	labels := map[string]string{"app": "web", "helm.sh/chart": "app-" + version, releaseverifier.OwnerLabelKey: releaseverifier.OwnerLabelValue}
	platform := cluster{t: h.t, admin: k8stest.Client(h.t)}
	if _, running := platform.find(deploymentResource, h.computeNS, "web"); running {
		platform.patch(deploymentResource.item(h.computeNS, "web"), `{"metadata":{"labels":{"helm.sh/chart":"`+labels["helm.sh/chart"]+`"}}}`)
		return
	}
	platform.create(deploymentResource.collection(h.computeNS), map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web", "labels": labels},
		"spec": map[string]any{
			"selector": map[string]any{"matchLabels": map[string]string{"app": "web"}},
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]string{"app": "web"}},
				"spec":     map[string]any{"containers": []any{map[string]string{"name": "web", "image": "example.com/web:1"}}},
			},
		},
	})
}

func (h *installedReleaseHarness) recordApplied(entry feedEntry) {
	h.t.Helper()
	h.showRunning(entry.version)
	h.writeRecord(entry)
}

func (h *installedReleaseHarness) writeRecord(entry feedEntry) {
	h.t.Helper()
	store := releaseapplier.NewK8sStateStore(k8stest.Client(h.t), h.updaterNS)
	state, found, err := store.Get(timeout(h.t, 15*time.Second))
	if err == nil && !found {
		state, err = store.Create(timeout(h.t, 15*time.Second))
	}
	if err != nil {
		h.t.Fatalf("platform state: %v", err)
	}
	state.Status = releaseapplier.PlatformStatus{
		Phase: releaseapplier.PhaseIdle,
		Applied: &releaseapplier.AppliedRelease{
			Version:         entry.version,
			Sequence:        entry.sequence,
			Digest:          string(h.digests[entry.version]),
			Channel:         string(release.ChannelStable),
			RootFingerprint: string(release.DigestBytes(h.pinnedRoot)),
			ConfigHash:      versionRuleImage("f"),
			AppliedAt:       versionRuleStart.Format(time.RFC3339),
		},
	}
	if _, err := store.ReplaceStatus(timeout(h.t, 15*time.Second), state); err != nil {
		h.t.Fatalf("write platform state: %v", err)
	}
}

func (h *installedReleaseHarness) forbidPlatformState() {
	h.t.Helper()
	rules := slices.DeleteFunc(releaseverifier.UpdaterNamespaceRBACRules(), func(rule releaseverifier.PolicyRule) bool {
		return slices.Contains(rule.Resources, releaseverifier.PlatformStateResource)
	})
	patch, err := json.Marshal(map[string]any{"rules": rules})
	if err != nil {
		h.t.Fatal(err)
	}
	path := "/apis/rbac.authorization.k8s.io/v1/namespaces/" + h.updaterNS + "/roles/release-verifier-updater"
	if err := k8stest.Client(h.t).Patch(timeout(h.t, 15*time.Second), path, patch); err != nil {
		h.t.Fatalf("patch Role: %v", err)
	}
	statePath := "/apis/" + releaseverifier.APIVersion + "/namespaces/" + h.updaterNS + "/platformstates/platform"
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, st, err := h.saClient.Get(timeout(h.t, 5*time.Second), statePath)
		if err == nil && st == http.StatusForbidden {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("platform state still readable: HTTP %d, %v", st, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func brokenInstalledReader(t *testing.T) releaseverifier.InstalledReleaseReader {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	return releaseverifier.NewK8sInstalledReleaseReader(k8sclient.NewWithBaseURL(srv.URL, "token", srv.Client()), "updater")
}

func withoutSoaks(policy releaseverifier.UpdatePolicy, installed, pinned string) releaseverifier.Config {
	none := time.Duration(0)
	return releaseverifier.Config{UpdatePolicy: policy, RunningVersion: installed, ReleaseVersion: pinned, Soak: &none, MinorSoak: &none}
}

func TestNothingIsPromotedWhileTheInstalledReleaseIsUnknown(t *testing.T) {
	feed := []feedEntry{{"1.2.5", 10}, {"1.2.6", 11}}
	for _, policy := range everyUpdatePolicy {
		t.Run("status unreadable/"+string(policy), func(t *testing.T) {
			cfg := withoutSoaks(policy, "1.2.5", "1.2.6")
			cfg.Installed = brokenInstalledReader(t)
			h := newInstalledReleaseHarness(t, "1.2.5", cfg, feed...)
			h.approveRelease("1.2.6")
			h.pollAt(versionRuleStart)
			assertEnvtestReleaseAvailable(t, h.updaterNS, "release-1.2.6")
			assertGate(t, h.release("release-1.2.6"), false, releaseverifier.WaitReasonInstalledUnknown)
			h.assertAllowList(h.images["1.2.5"])
		})
		t.Run("status forbidden and no configured version/"+string(policy), func(t *testing.T) {
			h := newInstalledReleaseHarness(t, "1.2.5", withoutSoaks(policy, "", "1.2.6"), feed...)
			h.forbidPlatformState()
			h.approveRelease("1.2.6")
			h.pollAt(versionRuleStart)
			assertEnvtestReleaseAvailable(t, h.updaterNS, "release-1.2.6")
			assertGate(t, h.release("release-1.2.6"), false, releaseverifier.WaitReasonInstalledUnknown)
			h.assertAllowList(h.images["1.2.5"])
		})
	}
}

func TestConfiguredVersionIsInstalledUntilAStatusSaysOtherwise(t *testing.T) {
	for name, tc := range map[string]struct {
		forbidden          bool
		installed, offered string
	}{
		"status forbidden":              {true, "1.2.5", "1.2.6"},
		"no status":                     {false, "1.2.5", "1.2.6"},
		"status forbidden, prereleases": {true, "0.0.0-base.5", "0.0.0-dev.7"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newInstalledReleaseHarness(t, tc.installed, withoutSoaks(releaseverifier.UpdatePolicyAuto, tc.installed, ""),
				feedEntry{tc.installed, 10}, feedEntry{tc.offered, 11})
			if tc.forbidden {
				h.forbidPlatformState()
			}
			h.pollAt(versionRuleStart)
			offered := releaseverifier.ReleaseObjectName(tc.offered)
			assertEnvtestReleaseAvailable(t, h.updaterNS, offered)
			assertGate(t, h.release(offered), true)
			h.assertAllowList(h.images[tc.installed], h.images[tc.offered])
		})
	}
}

func TestLowerVersionIsNotPromotedEvenWithAHigherSequence(t *testing.T) {
	for _, policy := range everyUpdatePolicy {
		t.Run(string(policy), func(t *testing.T) {
			h := newInstalledReleaseHarness(t, "1.3.1", withoutSoaks(policy, "1.3.1", "1.2.7"),
				feedEntry{"1.3.1", 12}, feedEntry{"1.2.7", 14})
			h.approveRelease("1.2.7")
			h.pollAt(versionRuleStart)
			h.assertAllowList(h.images["1.3.1"])
			assertReleaseNotFound(t, h.updaterNS, "release-1.2.7")
		})
	}
}

func TestApprovedReleaseIsStillPromotedAfterALaterOneAppears(t *testing.T) {
	h := newInstalledReleaseHarness(t, "1.2.5", releaseverifier.Config{
		UpdatePolicy:   releaseverifier.UpdatePolicyApprove,
		RunningVersion: "1.2.5",
	}, feedEntry{"1.2.5", 10}, feedEntry{"1.3.0", 11})
	h.approveRelease("1.3.0")
	h.pollAt(versionRuleStart)
	assertGate(t, h.release("release-1.3.0"), false, releaseverifier.WaitReasonSoak)

	h.publish(feedEntry{"1.3.1", 12})
	h.pollAt(versionRuleStart.Add(72 * time.Hour))
	assertGate(t, h.release("release-1.3.0"), true)
	assertGate(t, h.release("release-1.3.1"), false, releaseverifier.WaitReasonSoak, releaseverifier.WaitReasonApproval)
	h.assertAllowList(h.images["1.2.5"], h.images["1.3.0"])
}

func TestManualPinBelowTheNewestSeenReleaseIsPromoted(t *testing.T) {
	h := newInstalledReleaseHarness(t, "1.2.5", releaseverifier.Config{
		UpdatePolicy:   releaseverifier.UpdatePolicyManual,
		RunningVersion: "1.2.5",
	}, feedEntry{"1.2.5", 10}, feedEntry{"1.2.6", 11}, feedEntry{"1.3.1", 12})
	h.pollAt(versionRuleStart)
	assertGate(t, h.release("release-1.3.1"), false, releaseverifier.WaitReasonManualVersion)

	h.startVerifier(releaseverifier.Config{
		UpdatePolicy:   releaseverifier.UpdatePolicyManual,
		RunningVersion: "1.2.5",
		ReleaseVersion: "1.2.6",
	})
	h.pollAt(versionRuleStart.Add(time.Hour))
	assertReleaseNotFound(t, h.updaterNS, "feed-stable")
	assertGate(t, h.release("release-1.2.6"), true)
	h.assertAllowList(h.images["1.2.5"], h.images["1.2.6"])
}

func TestRevokedReleaseThatNeverRanLeavesTheNextPatchOnOffer(t *testing.T) {
	seen := feedEntry{"1.3.1", 12}
	h := newInstalledReleaseHarness(t, "1.2.5", releaseverifier.Config{
		UpdatePolicy:   releaseverifier.UpdatePolicyPatchAuto,
		RunningVersion: "1.2.5",
	}, feedEntry{"1.2.5", 10}, feedEntry{"1.2.7", 11}, seen)
	h.pollAt(versionRuleStart)
	assertEnvtestReleaseAvailable(t, h.updaterNS, "release-1.3.1")

	h.revoke(seen)
	h.pollAt(versionRuleStart.Add(72 * time.Hour))
	assertReleaseNotFound(t, h.updaterNS, "feed-stable")
	assertGate(t, h.release("release-1.2.7"), true)
	h.assertAllowList(h.images["1.2.5"], h.images["1.2.7"])
	refused := h.release("release-1.3.1").Status
	if refused.Phase != releaseverifier.PhaseRefused || refused.Reason != string(releasetrust.ReasonRevoked) {
		t.Fatalf("release-1.3.1 status = %+v, want Refused/%s", refused, releasetrust.ReasonRevoked)
	}
}

func TestReplacementForTheRevokedInstalledReleaseStaysOnOffer(t *testing.T) {
	applied := feedEntry{"1.2.7", 12}
	h := newInstalledReleaseHarness(t, "1.2.7", withoutSoaks(releaseverifier.UpdatePolicyAuto, "1.2.7", ""),
		feedEntry{"1.3.0", 10}, feedEntry{"1.3.1", 11}, applied)
	h.recordApplied(applied)
	h.revokeReplacedFrom(applied, 11)
	for poll := range 2 {
		h.pollAt(versionRuleStart.Add(time.Duration(poll) * time.Hour))
		assertEnvtestReleaseAvailable(t, h.updaterNS, "release-1.3.1")
		assertGate(t, h.release("release-1.3.1"), true)
		assertReleaseNotFound(t, h.updaterNS, "release-1.3.0")
	}
}

func (h *installedReleaseHarness) assertReplaced(name, by string, named ...string) {
	h.t.Helper()
	rel := h.release(name)
	if rel.Status.Phase != releaseverifier.PhaseReplaced || !rel.Status.Verified || rel.Status.ReplacedBy != by {
		h.t.Fatalf("%s status = %+v, want Replaced by %q and still verified", name, rel.Status, by)
	}
	assertGate(h.t, rel, false)
	for _, want := range named {
		if !strings.Contains(rel.Status.Message, want) {
			h.t.Errorf("%s message %q does not name %s", name, rel.Status.Message, want)
		}
	}
}

func TestAppliedReleaseReplacesEarlierOnesWhileTheVerifierRuns(t *testing.T) {
	before, after := feedEntry{"1.2.5", 10}, feedEntry{"1.2.7", 12}
	h := newInstalledReleaseHarness(t, "1.2.5", releaseverifier.Config{
		UpdatePolicy:   releaseverifier.UpdatePolicyApprove,
		RunningVersion: "1.2.5",
	}, before, feedEntry{"1.3.1", 11}, after)
	h.recordApplied(before)
	h.approveRelease("1.3.1")
	h.pollAt(versionRuleStart)
	assertEnvtestReleaseAvailable(t, h.updaterNS, "release-1.3.1")

	h.recordApplied(after)
	soaked := versionRuleStart.Add(72 * time.Hour)
	h.pollAt(soaked)
	if current := h.release(releaseverifier.CurrentReleaseObjectName); current.Status.Version != "1.2.7" {
		t.Errorf("current release = %q, want the applied 1.2.7", current.Status.Version)
	}
	h.assertReplaced("release-1.3.1", "", "1.2.7", "no later release")
	h.assertAllowList(h.images["1.2.5"], h.images["1.2.7"])

	h.publish(feedEntry{"1.3.2", 13})
	h.pollAt(soaked)
	h.assertReplaced("release-1.3.1", "1.3.2", "1.2.7", "1.3.2")

	admin := k8stest.Client(t)
	_, err := releaseverifier.ApproveRelease(timeout(t, 15*time.Second),
		releaseverifier.NewK8sReleaseStore(admin, h.updaterNS),
		releaseverifier.NewK8sReleaseApprovalStore(admin, h.updaterNS),
		releaseverifier.ApproveOptions{Version: "1.3.1", SkipSoak: true})
	if err == nil || !strings.Contains(err.Error(), "replaced by 1.3.2") {
		t.Errorf("approving the replaced release: %v, want a refusal naming 1.3.2", err)
	}

	h.forbidPlatformState()
	h.pollAt(soaked.Add(time.Hour))
	assertGate(t, h.release("release-1.3.2"), false, releaseverifier.WaitReasonInstalledUnknown)
	h.assertReplaced("release-1.3.1", "1.3.2")
	h.assertAllowList(h.images["1.2.5"], h.images["1.2.7"])
}

func TestFreshInstallPromotesOnlyTheReleaseVersion(t *testing.T) {
	for _, policy := range everyUpdatePolicy {
		t.Run(string(policy), func(t *testing.T) {
			h := newInstalledReleaseHarness(t, "", releaseverifier.Config{UpdatePolicy: policy},
				feedEntry{"1.2.6", 11}, feedEntry{"1.3.1", 12})
			h.approveRelease("1.3.1")
			h.pollAt(versionRuleStart)
			assertEnvtestReleaseAvailable(t, h.updaterNS, "release-1.3.1")
			assertGate(t, h.release("release-1.3.1"), false, releaseverifier.WaitReasonManualVersion)
			h.assertAllowList()

			h.startVerifier(releaseverifier.Config{UpdatePolicy: policy, ReleaseVersion: "1.2.6"})
			if policy == releaseverifier.UpdatePolicyApprove {
				h.pollAt(versionRuleStart)
				assertGate(t, h.release("release-1.2.6"), false, releaseverifier.WaitReasonApproval)
				h.approveRelease("1.2.6")
			}
			h.pollAt(versionRuleStart)
			assertGate(t, h.release("release-1.2.6"), true)
			h.assertAllowList(h.images["1.2.6"])
		})
	}
}
