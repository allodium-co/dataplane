package releaseapplier

import (
	"crypto"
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

func TestCandidatesAreOrderedByVersionThenSequenceThenDigest(t *testing.T) {
	t.Parallel()
	want := []work{
		{version: "1.10.0", sequence: 3, digest: "a"},
		{version: "1.9.0", sequence: 9, digest: "b"},
		{version: "1.9.0", sequence: 8, digest: "a"},
		{version: "1.9.0", sequence: 8, digest: "c"},
		{version: "1.9.0-rc.1", sequence: 10, digest: "a"},
		{version: "newest", sequence: 99, digest: "a"},
		{version: "", sequence: 98, digest: "a"},
	}
	got := slices.Clone(want)
	slices.Reverse(got)
	slices.SortFunc(got, newestFirst)
	if !slices.Equal(got, want) {
		t.Errorf("order = %+v, want %+v", got, want)
	}
}

func sessionWith(policy releaseverifier.UpdatePolicy, pinned string, status PlatformStatus) *session {
	return &session{
		Applier: &Applier{cfg: Config{Policy: policy}, pinned: pinned},
		state:   PlatformState{Status: status},
	}
}

func TestReleasesBehindTheAppliedOneAreNoCandidates(t *testing.T) {
	t.Parallel()
	applied := &AppliedRelease{Version: "1.1.0", Sequence: 5, Digest: "d5", RootFingerprint: "root-1"}
	rotated := []Floor{{RootFingerprint: "root-1", ActiveRootFingerprint: "root-2", Sequence: 5}}
	cases := []struct {
		name    string
		policy  releaseverifier.UpdatePolicy
		pinned  string
		applied *AppliedRelease
		release work
		want    bool
	}{
		{"newer", releaseverifier.UpdatePolicyAuto, "root-1", applied, work{version: "1.1.1", sequence: 6, digest: "d6"}, false},
		{"applied itself", releaseverifier.UpdatePolicyAuto, "root-1", applied, work{version: "1.1.0", sequence: 5, digest: "d5"}, true},
		{"same sequence", releaseverifier.UpdatePolicyAuto, "root-1", applied, work{version: "1.2.0", sequence: 5, digest: "x"}, true},
		{"lower sequence", releaseverifier.UpdatePolicyApprove, "root-1", applied, work{version: "1.2.0", sequence: 4, digest: "d4"}, true},
		{"lower version", releaseverifier.UpdatePolicyPatchAuto, "root-1", applied, work{version: "1.0.9", sequence: 6, digest: "d6"}, true},
		{"lower version after a root rotation", releaseverifier.UpdatePolicyAuto, "root-2", applied, work{version: "1.0.9", sequence: 6, digest: "d6"}, true},
		{"lower version under an unrelated root", releaseverifier.UpdatePolicyAuto, "other", applied, work{version: "1.0.9", sequence: 1, digest: "d1"}, true},
		{"higher version under an unrelated root", releaseverifier.UpdatePolicyAuto, "other", applied, work{version: "1.1.1", sequence: 1, digest: "d1"}, false},
		{"applied itself under an unrelated root", releaseverifier.UpdatePolicyAuto, "other", applied, work{version: "1.1.0", sequence: 1, digest: "d5"}, true},
		{"lower version under manual", releaseverifier.UpdatePolicyManual, "root-1", applied, work{version: "1.0.9", sequence: 4, digest: "d4"}, false},
		{"applied itself under manual", releaseverifier.UpdatePolicyManual, "root-1", applied, work{version: "1.1.0", sequence: 5, digest: "d5"}, true},
		{"nothing applied", releaseverifier.UpdatePolicyAuto, "root-1", nil, work{version: "1.0.0", sequence: 1, digest: "d1"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := sessionWith(tc.policy, tc.pinned, PlatformStatus{Applied: tc.applied, Floors: rotated})
			if got := s.behindApplied(tc.release); got != tc.want {
				t.Errorf("behind = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestHalfInstalledReleaseGivesWayOnlyToANewerOne(t *testing.T) {
	t.Parallel()
	applied := &AppliedRelease{Version: "1.0.4", Sequence: 4, Digest: "d4", RootFingerprint: "root-1"}
	operation := &Operation{Version: "1.1.0", Sequence: 6, Digest: "d6", RootFingerprint: "root-1"}
	finished := &Operation{Version: "1.0.4", Sequence: 4, Digest: "d4", RootFingerprint: "root-1"}
	rotated := []Floor{{RootFingerprint: "root-1", ActiveRootFingerprint: "root-2", Sequence: 4}}
	older := work{version: "1.0.5", sequence: 5, digest: "d5"}
	newer := work{version: "1.1.1", sequence: 7, digest: "d7"}
	cases := []struct {
		name    string
		pinned  string
		status  PlatformStatus
		release work
		allowed bool
	}{
		{"same digest", "root-1", PlatformStatus{Applied: applied, Operation: operation}, work{version: "1.1.0", sequence: 6, digest: "d6"}, true},
		{"newer", "root-1", PlatformStatus{Applied: applied, Operation: operation}, newer, true},
		{"older", "root-1", PlatformStatus{Applied: applied, Operation: operation}, older, false},
		{"older, nothing applied", "root-1", PlatformStatus{Operation: operation}, older, false},
		{"same sequence, other digest", "root-1", PlatformStatus{Applied: applied, Operation: operation}, work{version: "1.1.0", sequence: 6, digest: "x"}, false},
		{"lower version with a higher sequence", "root-1", PlatformStatus{Applied: applied, Operation: operation}, work{version: "1.0.6", sequence: 7, digest: "d7"}, false},
		{"older after a failure", "root-1", PlatformStatus{Applied: applied, Operation: operation, Failure: &Failure{Digest: "d6"}}, older, false},
		{"newer after a root rotation", "root-2", PlatformStatus{Applied: applied, Operation: operation, Floors: rotated}, newer, true},
		{"older after a root rotation", "root-2", PlatformStatus{Applied: applied, Operation: operation, Floors: rotated}, older, false},
		{"newer under an unrelated root", "other", PlatformStatus{Applied: applied, Operation: operation}, newer, false},
		{"same digest under an unrelated root", "other", PlatformStatus{Applied: applied, Operation: operation}, work{version: "1.1.0", sequence: 1, digest: "d6"}, true},
		{"the applied release is being re-applied", "root-1", PlatformStatus{Applied: applied, Operation: finished}, older, true},
		{"no operation", "root-1", PlatformStatus{Applied: applied}, older, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := sessionWith(releaseverifier.UpdatePolicyManual, tc.pinned, tc.status).guardHalfInstalled(tc.release)
			if (err == nil) != tc.allowed {
				t.Fatalf("guard = %v, want allowed = %t", err, tc.allowed)
			}
			if err == nil {
				return
			}
			for _, part := range []string{ReasonOperationIncomplete, "release 1.1.0 is half-installed", "release " + tc.release.version + " is refused"} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("message = %q, want it to contain %q", err, part)
				}
			}
		})
	}
}

func newHarnessAt104(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, installing("1.0.4"))
	h.publish("1.0.4", 4)
	h.wantApplied("1.0.4")
	h.api.forgetWrites()
	return h
}

func (h *harness) revokeDigest(digest string) {
	h.feed.revoke(release.Revocation{Digest: release.Digest(digest), MinReplacementSequence: 2, Reason: "bad", RevokedAt: h.clock.Now().Format(time.RFC3339)})
}

func TestARefusalOfOneReleaseLetsTheNextOneIn(t *testing.T) {
	t.Parallel()
	offerNewest := func(change func(m *release.Manifest)) func(h *harness) {
		return func(h *harness) { h.publish("1.1.0", 6, withManifest(change)) }
	}
	cases := map[string]func(h *harness){
		ReasonApprovalMissing:   offerNewest(irreversible),
		ReasonRequirementsUnmet: offerNewest(func(m *release.Manifest) { m.Requires.ConfigSchema = 99 }),
		ReasonRequiresVersion: offerNewest(func(m *release.Manifest) {
			m.Migrations = []release.Migration{{ID: "0001-a", Component: "app", Job: "migrate", Class: release.MigrationExpand, RequiresFromVersion: "1.0.5"}}
		}),
		string(releasetrust.ReasonUpdaterTooOld): offerNewest(func(m *release.Manifest) { m.Requires.Updater = releasetrust.UpdaterVersion + 1 }),
		string(releasetrust.ReasonHeld):          func(h *harness) { h.feed.writeHold(release.Digest(h.publish("1.1.0", 6))) },
		string(releasetrust.ReasonRevoked):       func(h *harness) { h.revokeDigest(h.publish("1.1.0", 6)) },
	}
	for reason, offer := range cases {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			h := newHarnessAt104(t)
			offer(h)
			if status := h.wantBlocked(reason); status.Target.Version != "1.1.0" {
				t.Fatalf("target = %+v, want 1.1.0", status.Target)
			}
			h.publish("1.0.5", 5)
			h.wantApplied("1.0.5")
		})
	}
}

func TestAMissingCosignatureLetsTheCosignedReleaseIn(t *testing.T) {
	t.Parallel()
	key := newCosignKey(t)
	h := newHarnessAt104(t)
	h.cfg.CosignPublicKeys = []crypto.PublicKey{key.Public()}
	h.restart()
	h.publish("1.1.0", 6)
	digest := h.publish("1.0.5", 5)
	h.wantBlocked(ReasonCosignatureMissing)
	h.approve(digest)
	h.api.edit(approvalsPath+"/"+releaseverifier.ReleaseApprovalObjectName("1.0.0"), func(o map[string]any) {
		child(o, "spec")["cosignature"] = cosign(t, digest, 5, key)
	})
	h.wantApplied("1.0.5")
}

func TestAnyOtherRefusalStopsTheSelection(t *testing.T) {
	t.Parallel()
	otherDigest := "sha256:" + strings.Repeat("2", 64)
	cases := map[string]func(h *harness){
		ReasonDigestMismatch: func(h *harness) { h.publish("1.1.0", 6); h.promote("1.1.0", 6, otherDigest) },
		ReasonRenderFailed:   func(h *harness) { h.publish("1.1.0", 6, appendObject("{{ fail \"broken\" }}")) },
		ReasonObjectRefused:  func(h *harness) { h.publish("1.1.0", 6, appendObject(configMapNamed("x", updaterNamespace))) },
		ReasonImageNotAllowed: func(h *harness) {
			h.publish("1.1.0", 6)
			h.allowImages(otherDigest)
		},
		string(releasetrust.ReasonNoRelease): func(h *harness) { h.promote("1.1.0", 6, appImage) },
		string(releasetrust.ReasonHeld): func(h *harness) {
			digest := release.Digest(h.publish("1.1.0", 6))
			h.feed.writeHold(digest)
			path, err := releasetrust.HoldPath(digest)
			if err != nil {
				h.t.Fatal(err)
			}
			h.feed.files[path] = []byte("not the hold the index lists")
		},
		string(releasetrust.ReasonRepositoryUnavailable): func(h *harness) { h.publish("1.1.0", 6); h.feed.unreachable = true },
	}
	for reason, offer := range cases {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			h := newHarnessAt104(t)
			h.publish("1.0.5", 5)
			offer(h)
			if status := h.wantBlocked(reason); status.Target.Version != "1.1.0" || status.Applied.Version != "1.0.4" {
				t.Errorf("target = %+v applied = %+v", status.Target, status.Applied)
			}
			h.wantNoPlatformWrites()
		})
	}
}

func TestTheNewestRefusalIsReportedAndFactsStillReachTheAppliedRelease(t *testing.T) {
	t.Parallel()
	h := newHarnessAt104(t)
	h.feed.writeHold(release.Digest(h.publish("1.0.5", 5)))
	h.publish("1.1.0", 6, withManifest(irreversible))
	h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
	if status := h.wantBlocked(ReasonApprovalMissing); status.Target.Version != "1.1.0" {
		t.Errorf("target = %+v, want 1.1.0", status.Target)
	}
	h.wantDomain("two.example.com")
}

func TestABegunReleaseIsNeverFollowedByAnotherInTheSameTick(t *testing.T) {
	t.Parallel()
	h := newHarnessAt104(t)
	h.publish("1.0.5", 5)
	h.publish("1.1.0", 6)
	h.api.fail(http.MethodPatch, webPath, http.StatusUnprocessableEntity)
	for range 2 {
		if status := h.wantBlocked(ReasonWriteRefused); status.Operation.Version != "1.1.0" {
			t.Errorf("operation = %+v, want 1.1.0", status.Operation)
		}
	}
}

func TestAFailedReleaseIsNotReplacedByAnOlderOne(t *testing.T) {
	t.Parallel()
	h := newHarnessAt104(t)
	h.turnOffAutomaticRollback()
	h.publish("1.0.5", 5)
	h.publish("1.1.0", 6)
	h.api.jobState = "Failed"
	h.wantFailed(ReasonJobFailed)
	h.api.jobState = "Complete"
	h.api.forgetWrites()
	if status := h.wantFailed(ReasonJobFailed); status.Target.Version != "1.1.0" {
		t.Errorf("target = %+v, want the failed 1.1.0", status.Target)
	}
	h.wantNoPlatformWrites()
}

func TestARefusedResumeTriesOnlyNewerReleases(t *testing.T) {
	t.Parallel()
	h := newHarnessAt104(t)
	h.publish("1.0.5", 5)
	digest := h.publish("1.1.0", 6)
	h.crashOn(http.MethodPatch, webPath)
	h.feed.writeHold(release.Digest(digest))
	h.publish("1.0.6", 7)
	if status := h.wantBlocked(string(releasetrust.ReasonHeld)); status.Operation.Version != "1.1.0" {
		t.Errorf("operation = %+v, want 1.1.0 kept", status.Operation)
	}
	h.wantNoPlatformWrites()
	h.publish("1.2.0", 9, withManifest(irreversible))
	h.wantBlocked(ReasonApprovalMissing)
	h.wantNoPlatformWrites()
	h.publish("1.1.1", 8)
	h.wantApplied("1.1.1")
}

func TestAPinnedOlderReleaseIsRefusedOverAHalfInstalledOne(t *testing.T) {
	t.Parallel()
	h := newHarnessAt104(t)
	h.turnOffAutomaticRollback()
	h.publish("1.0.5", 5)
	h.publish("1.1.0", 6)
	h.api.jobState = "Failed"
	h.wantFailed(ReasonJobFailed)
	h.api.jobState = "Complete"
	h.api.forgetWrites()
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.0.5")
	h.wantBlocked(ReasonOperationIncomplete)
	h.wantNoPlatformWrites()
}

func TestAForgedSequenceDoesNotPassTheHalfInstalledGuard(t *testing.T) {
	t.Parallel()
	h := newHarnessAt104(t)
	digest := h.publish("1.2.0", 5)
	h.api.drop(releasePath("1.2.0"))
	h.publish("1.1.0", 6)
	h.crashOn(http.MethodPatch, webPath)
	h.api.drop(releasePath("1.1.0"))
	h.promote("1.2.0", 99, digest)
	h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
	h.wantBlocked(ReasonOperationIncomplete)
	h.wantNoPlatformWrites()
}

func TestAFirstInstallNeedsANamedRelease(t *testing.T) {
	t.Parallel()
	policies := []releaseverifier.UpdatePolicy{
		releaseverifier.UpdatePolicyManual, releaseverifier.UpdatePolicyApprove,
		releaseverifier.UpdatePolicyPatchAuto, releaseverifier.UpdatePolicyAuto,
	}
	for _, policy := range policies {
		t.Run(string(policy), func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.reconfigure(policy, "")
			h.publish("1.1.0", 2)
			if status := h.tick(); status.Phase != PhaseIdle || !strings.Contains(status.Message, "set release_version") {
				t.Errorf("status = %s %q, want Idle asking for release_version", status.Phase, status.Message)
			}
			h.reconfigure(policy, "1.0.0")
			if status := h.tick(); status.Phase != PhaseIdle || !strings.Contains(status.Message, "waiting for release 1.0.0") {
				t.Errorf("status = %s %q, want Idle waiting for 1.0.0", status.Phase, status.Message)
			}
			h.wantNoPlatformWrites()
			h.approve(h.publish("1.0.0", 1))
			h.wantApplied("1.0.0")
		})
	}
}

func TestAnInterruptedFirstInstallFollowsReleaseVersion(t *testing.T) {
	t.Parallel()
	h := newHarness(t, installing("1.1.0"))
	h.publish("1.0.0", 1)
	h.publish("1.1.0", 2)
	h.crashOn(http.MethodPatch, webPath)
	h.reconfigure(releaseverifier.UpdatePolicyAuto, "")
	if status := h.wantBlocked(ReasonOperationIncomplete); !strings.Contains(status.Message, "set release_version") {
		t.Errorf("message = %q, want it to ask for release_version", status.Message)
	}
	h.reconfigure(releaseverifier.UpdatePolicyAuto, "1.0.0")
	h.wantBlocked(ReasonOperationIncomplete)
	h.wantNoPlatformWrites()
	h.reconfigure(releaseverifier.UpdatePolicyAuto, "1.1.0")
	h.wantApplied("1.1.0")
}

func TestAnAttemptDoesNotRaiseTheFloor(t *testing.T) {
	t.Parallel()
	h := newHarnessAt104(t)
	h.publish("1.1.0", 6)
	h.api.jobState = "Failed"
	if status := h.wantFailed(ReasonJobFailed); len(status.Floors) != 1 || status.Floors[0].Sequence != 4 {
		t.Errorf("floors = %+v, want the applied sequence 4", status.Floors)
	}
}

func TestRevokedReleaseGivesWayToTheReplacementItsRevocationAllows(t *testing.T) {
	t.Parallel()
	h := newHarness(t, installing("1.1.0"))
	digest := h.publish("1.1.0", 9)
	h.wantApplied("1.1.0")
	h.publish("1.1.1", 5)
	h.api.forgetWrites()
	if status := h.tick(); status.Phase != PhaseIdle || status.Applied.Version != "1.1.0" {
		t.Fatalf("status = %s/%s applied %+v, want Idle on 1.1.0", status.Phase, status.Reason, status.Applied)
	}
	h.wantNoPlatformWrites()

	h.revokeDigest(digest)
	h.wantApplied("1.1.1")
}

func harnessOnRevokedRelease(t *testing.T, minReplacement int64) *harness {
	t.Helper()
	h := newHarness(t, installing("1.1.0"))
	digest := h.publish("1.1.0", 99)
	h.wantApplied("1.1.0")
	h.feed.revoke(release.Revocation{Digest: release.Digest(digest), MinReplacementSequence: minReplacement, Reason: "bad", RevokedAt: h.clock.Now().Format(time.RFC3339)})
	return h
}

func TestHeldReplacementForARevokedReleaseGivesWayToTheNext(t *testing.T) {
	t.Parallel()
	h := harnessOnRevokedRelease(t, 5)
	digest := h.publish("1.1.1", 13)
	h.crashOn(http.MethodPatch, webPath)
	h.feed.writeHold(release.Digest(digest))
	h.wantBlocked(string(releasetrust.ReasonHeld))
	h.publish("1.1.2", 14)
	h.wantApplied("1.1.2")
}

func TestReplacementBelowTheRevocationsFloorHidesNoOther(t *testing.T) {
	t.Parallel()
	h := harnessOnRevokedRelease(t, 11)
	h.publish("1.3.0", 10)
	digest := h.publish("1.1.1", 11, withManifest(irreversible))
	h.wantBlocked(ReasonApprovalMissing)
	h.approve(digest)
	h.wantApplied("1.1.1")
}
