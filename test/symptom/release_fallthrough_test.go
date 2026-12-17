package symptom

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	reasonMissingChart = "missing_chart"
	reasonInvalidChart = "invalid_chart"
)

func newApplierHarnessAt125(t *testing.T) *applierHarness {
	t.Helper()
	h := newApplierHarness(t, func(cfg *releaseapplier.Config) { cfg.ReleaseVersion = "1.2.5" })
	h.offer("1.2.5", 10)
	h.wantApplied("1.2.5")
	return h
}

func manifestFeedPath(version string, digest release.Digest) string {
	return "targets/releases/stable/" + digest.Hex() + "." + version + ".json"
}

func proofFeedPath(version string) string {
	return "targets/releases/stable/" + version + ".json.proof"
}

func chartFeedPath(version string) string {
	return "charts/app-" + version + ".tgz"
}

func holdFeedPath(t *testing.T, digest release.Digest) string {
	t.Helper()
	path, err := releasetrust.HoldPath(digest)
	if err != nil {
		t.Fatalf("HoldPath: %v", err)
	}
	return path
}

func (h *applierHarness) wantReleaseRefused(version, reason string) {
	h.t.Helper()
	status := getReleaseFromEnvtest(h.t, h.updaterNS, releaseverifier.ReleaseObjectName(version)).Status
	if status.Phase != releaseverifier.PhaseRefused || status.Verified || status.Reason != reason {
		h.t.Fatalf("release %s = %s/%s verified=%t (%q), want Refused/%s", version, status.Phase, status.Reason, status.Verified, status.Message, reason)
	}
}

func (h *applierHarness) wantFeedRefused(reason string) {
	h.t.Helper()
	status := getReleaseFromEnvtest(h.t, h.updaterNS, releaseverifier.FeedStatusObjectName(string(release.ChannelStable))).Status
	if status.Phase != releaseverifier.PhaseRefused || status.Verified || status.Reason != reason {
		h.t.Fatalf("feed-stable = %s/%s verified=%t (%q), want Refused/%s", status.Phase, status.Reason, status.Verified, status.Message, reason)
	}
}

func (h *applierHarness) wantNoFeedProblem() {
	h.t.Helper()
	assertNoFeedProblem(h.t, h.updaterNS)
}

func assertNoFeedProblem(t *testing.T, updaterNS string) {
	t.Helper()
	if status, found := rawFeedStatus(t, updaterNS); found {
		assertFeedStatusCleared(t, status)
	}
}

func assertFeedCleared(t *testing.T, updaterNS string) map[string]any {
	t.Helper()
	status, found := rawFeedStatus(t, updaterNS)
	if !found {
		t.Fatal("feed-stable is gone, want it kept and cleared")
	}
	assertFeedStatusCleared(t, status)
	return status
}

func rawFeedStatus(t *testing.T, updaterNS string) (map[string]any, bool) {
	t.Helper()
	path := "/apis/" + releaseverifier.APIVersion + "/namespaces/" + updaterNS + "/" + releaseverifier.ReleaseResource + "/feed-stable"
	raw, code, err := k8stest.Client(t).Get(timeout(t, 15*time.Second), path)
	if err == nil && code == http.StatusNotFound {
		return nil, false
	}
	if err != nil || code != http.StatusOK {
		t.Fatalf("GET %s: HTTP %d, %v", path, code, err)
	}
	var feed struct {
		Status map[string]any `json:"status"`
	}
	if err := json.Unmarshal(raw, &feed); err != nil {
		t.Fatalf("decode feed-stable: %v", err)
	}
	return feed.Status, true
}

func assertFeedStatusCleared(t *testing.T, status map[string]any) {
	t.Helper()
	if status["phase"] != string(releaseverifier.PhaseReplaced) || status["verified"] != false || status["stale"] != false {
		t.Fatalf("feed-stable = %v, want Replaced, not verified and not stale", status)
	}
	left := slices.Sorted(maps.Keys(status))
	want := []string{"channel", "lastCheckedAt", "message", "phase", "pinnedRootFingerprint", "rootFingerprint", "stale", "verified"}
	if !slices.Equal(left, want) {
		t.Fatalf("cleared feed-stable carries %v, want only %v", left, want)
	}
}

func TestFeedProblemIsClearedWhenTheFeedVerifiesAgainAndReturnsWithTheNextProblem(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	digest := h.publish("1.0.0", 1)
	feedRefusedAsHeld := func() (transition string) {
		t.Helper()
		h.hold(digest)
		h.verifierPoll()
		h.wantFeedRefused(string(releasetrust.ReasonHeld))
		status := getReleaseFromEnvtest(t, h.updaterNS, "feed-stable").Status
		if status.Hold == nil || len(status.Checks) == 0 || len(status.Conditions) != 1 || status.LastSuccessAt == "" {
			t.Fatalf("refused feed-stable = %+v, want a hold, checks, one condition and the last success", status)
		}
		if status.Conditions[0].LastTransitionTime != status.LastCheckedAt {
			t.Fatalf("condition = %+v, want a transition at this poll, %s", status.Conditions[0], status.LastCheckedAt)
		}
		return status.Conditions[0].LastTransitionTime
	}

	firstProblem := feedRefusedAsHeld()

	h.clock.advance(time.Minute)
	h.liftHold(digest)
	h.verifierPoll()
	cleared := assertFeedCleared(t, h.updaterNS)
	h.wantPromoted("1.0.0")

	h.clock.advance(time.Minute)
	h.verifierPoll()
	if again := assertFeedCleared(t, h.updaterNS); again["lastCheckedAt"] != cleared["lastCheckedAt"] {
		t.Errorf("a cleared feed-stable was written again: lastCheckedAt %v, then %v", cleared["lastCheckedAt"], again["lastCheckedAt"])
	}

	h.clock.advance(time.Minute)
	if secondProblem := feedRefusedAsHeld(); secondProblem == firstProblem {
		t.Errorf("the new problem claims to last since the first one, %s", firstProblem)
	}

	h.liftHold(digest)
	h.verifierPoll()
	assertFeedCleared(t, h.updaterNS)
	h.wantApplied("1.0.0")
}

type releaseFault struct {
	beforePublish func(*testRelease)
	afterPublish  func(h *applierHarness, version string, digest release.Digest)
	wantReason    string
}

func releaseFaultCases() map[string]releaseFault {
	return map[string]releaseFault{
		"missing proof": {
			afterPublish: func(h *applierHarness, version string, _ release.Digest) {
				h.withholdProof(version)
			},
			wantReason: string(releasetrust.ReasonMissingLogProof),
		},
		"corrupt proof": {
			afterPublish: func(h *applierHarness, version string, _ release.Digest) {
				h.changeFeed(func(repo *testReleaseRepo) {
					repo.files[proofFeedPath(version)] = []byte("not-a-sigsum-proof")
				})
			},
			wantReason: string(releasetrust.ReasonInvalidLogProof),
		},
		"missing manifest": {
			afterPublish: func(h *applierHarness, version string, digest release.Digest) {
				h.changeFeed(func(repo *testReleaseRepo) {
					delete(repo.files, manifestFeedPath(version, digest))
				})
			},
			wantReason: string(releasetrust.ReasonTampered),
		},
		"corrupt manifest": {
			afterPublish: func(h *applierHarness, version string, digest release.Digest) {
				h.changeFeed(func(repo *testReleaseRepo) {
					path := manifestFeedPath(version, digest)
					raw := append([]byte(nil), repo.files[path]...)
					raw[0] ^= 0xff
					repo.files[path] = raw
				})
			},
			wantReason: string(releasetrust.ReasonTampered),
		},
		"missing chart": {
			afterPublish: func(h *applierHarness, version string, _ release.Digest) {
				h.changeFeed(func(repo *testReleaseRepo) {
					delete(repo.files, chartFeedPath(version))
				})
			},
			wantReason: reasonMissingChart,
		},
		"corrupt chart": {
			afterPublish: func(h *applierHarness, version string, _ release.Digest) {
				h.changeFeed(func(repo *testReleaseRepo) {
					path := chartFeedPath(version)
					raw := append([]byte(nil), repo.files[path]...)
					raw[0] ^= 0xff
					repo.files[path] = raw
				})
			},
			wantReason: reasonInvalidChart,
		},
		"unmapped namespace": {
			beforePublish: func(r *testRelease) {
				r.manifest.Components[0].Namespace = "kube-system"
			},
			wantReason: string(releasetrust.ReasonUnmappedNamespace),
		},
	}
}

func publishWithFault(h *applierHarness, version string, sequence int64, fault releaseFault) release.Digest {
	h.t.Helper()
	var changes []func(*testRelease)
	if fault.beforePublish != nil {
		changes = append(changes, fault.beforePublish)
	}
	digest := h.publish(version, sequence, changes...)
	if fault.afterPublish != nil {
		fault.afterPublish(h, version, digest)
	}
	return digest
}

func TestAFaultyHigherMinorDoesNotHideAGoodPatch(t *testing.T) {
	t.Parallel()
	for _, approvedBehind := range []bool{false, true} {
		mode := "newest minor"
		if approvedBehind {
			mode = "approved behind 1.3.1"
		}
		for name, fault := range releaseFaultCases() {
			t.Run(mode+"/"+name, func(t *testing.T) {
				t.Parallel()
				h := newApplierHarnessAt125(t)
				if approvedBehind {
					h.usePolicyGate(releaseverifier.UpdatePolicyPatchAuto, 0)
				}
				h.publish("1.2.6", 11)
				badDigest := publishWithFault(h, "1.3.0", 12, fault)
				if approvedBehind {
					h.publish("1.3.1", 13)
					h.approve("1.3.0", badDigest, "")
				}
				h.verifierPoll()
				h.wantNoFeedProblem()
				h.wantPromoted("1.2.6")
				h.wantReleaseRefused("1.3.0", fault.wantReason)
				h.wantApplied("1.2.6")
			})
		}
	}
}

func TestAFaultyNewestPatchStopsThePollAndOffersNoOlderPatch(t *testing.T) {
	t.Parallel()
	for name, fault := range releaseFaultCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarnessAt125(t)
			before := h.platform()
			h.publish("1.2.6", 11)
			publishWithFault(h, "1.2.7", 12, fault)
			h.publish("1.3.0", 13)
			h.verifierPoll()
			h.wantFeedRefused(fault.wantReason)
			h.wantReleaseRefused("1.2.7", fault.wantReason)
			h.wantNoRelease("1.2.6")
			h.wantNoRelease("1.3.0")
			h.wantApplied("1.2.5")
			h.wantPlatform(before)
		})
	}
}

func TestHTTP500OnAnyReleaseFileStopsThePollWithoutChangingReleaseRecords(t *testing.T) {
	t.Parallel()
	cases := map[string]func(t *testing.T, d127, d130 release.Digest) string{
		"minor manifest": func(_ *testing.T, _, d130 release.Digest) string { return manifestFeedPath("1.3.0", d130) },
		"minor proof":    func(_ *testing.T, _, _ release.Digest) string { return proofFeedPath("1.3.0") },
		"minor chart":    func(_ *testing.T, _, _ release.Digest) string { return chartFeedPath("1.3.0") },
		"minor hold":     func(t *testing.T, _, d130 release.Digest) string { return holdFeedPath(t, d130) },
		"patch manifest": func(_ *testing.T, d127, _ release.Digest) string { return manifestFeedPath("1.2.7", d127) },
		"patch hold":     func(t *testing.T, d127, _ release.Digest) string { return holdFeedPath(t, d127) },
	}
	for name, targetPath := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarnessAt125(t)
			h.publish("1.2.6", 11)
			h.verifierPoll()
			h.wantPromoted("1.2.6")

			d127 := h.publish("1.2.7", 12)
			d130 := h.publish("1.3.0", 13)
			h.feed.setStatus(targetPath(t, d127, d130), http.StatusInternalServerError)
			h.verifierPoll()

			h.wantFeedRefused(string(releasetrust.ReasonRepositoryUnavailable))
			h.wantPromoted("1.2.6")
			h.wantNoRelease("1.2.7")
			h.wantNoRelease("1.3.0")
		})
	}
}

func TestSignedDataPassesOverNewerPatchesToOfferAndInstallTheNextOneDown(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		setup   func(h *applierHarness)
		refused map[string]string
	}{
		"listed valid hold": {
			setup: func(h *applierHarness) {
				h.publish("1.2.6", 11)
				d127 := h.publish("1.2.7", 12)
				h.hold(d127)
			},
			refused: map[string]string{"1.2.7": string(releasetrust.ReasonHeld)},
		},
		"needs a newer updater": {
			setup: func(h *applierHarness) {
				h.publish("1.2.6", 11)
				h.publish("1.2.7", 12, func(r *testRelease) {
					r.manifest.Requires.Updater = releasetrust.UpdaterVersion + 1
				})
			},
			refused: map[string]string{"1.2.7": string(releasetrust.ReasonUpdaterTooOld)},
		},
		"two held patches in a row": {
			setup: func(h *applierHarness) {
				h.publish("1.2.6", 11)
				d127 := h.publish("1.2.7", 12)
				d128 := h.publish("1.2.8", 13)
				h.hold(d127)
				h.hold(d128)
			},
			refused: map[string]string{
				"1.2.7": string(releasetrust.ReasonHeld),
				"1.2.8": string(releasetrust.ReasonHeld),
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarnessAt125(t)
			tc.setup(h)
			h.verifierPoll()
			h.wantNoFeedProblem()
			h.wantPromoted("1.2.6")
			for version, reason := range tc.refused {
				h.wantReleaseRefused(version, reason)
			}
			h.wantApplied("1.2.6")
		})
	}
}

func unprovenHolds() map[string]func(h *applierHarness, digest release.Digest) {
	return map[string]func(h *applierHarness, digest release.Digest){
		"junk oversized unlisted hold": func(h *applierHarness, digest release.Digest) {
			h.changeFeed(func(repo *testReleaseRepo) {
				repo.changeHoldFile(digest, func([]byte) []byte { return bytes.Repeat([]byte(" "), holdFileSizeLimit+1) })
			})
		},
		"listed hold file missing": func(h *applierHarness, digest release.Digest) {
			h.hold(digest)
			h.changeFeed(func(repo *testReleaseRepo) {
				delete(repo.files, holdFeedPath(h.t, digest))
			})
		},
		"listed hold file altered": (*applierHarness).alterHold,
		"unlisted signed hold":     (*applierHarness).replayLiftedHold,
	}
}

func TestAnUnprovenHoldEndsThePatchSearchWithoutHidingTheNextMinor(t *testing.T) {
	t.Parallel()
	for name, fakeHold := range unprovenHolds() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarnessAt125(t)
			h.publish("1.2.6", 11)
			d127 := h.publish("1.2.7", 12)
			h.publish("1.3.0", 13)
			fakeHold(h, d127)
			h.verifierPoll()
			h.wantNoFeedProblem()
			h.wantReleaseRefused("1.2.7", string(releasetrust.ReasonHeld))
			h.wantNoRelease("1.2.6")
			h.wantPromoted("1.3.0")
		})
	}
}

func TestAHoldLeadsTheApplierToAnOlderPatchOnlyWhenSignedDataProvesIt(t *testing.T) {
	t.Parallel()
	setUp := func(t *testing.T) (*applierHarness, release.Digest) {
		t.Helper()
		h := newApplierHarnessAt125(t)
		d126 := h.publish("1.2.6", 11)
		d127 := h.publish("1.2.7", 12)
		h.approve("1.2.6", d126, "")
		h.verifierPoll()
		h.wantPromoted("1.2.6", "1.2.7")
		return h, d127
	}
	for name, fakeHold := range unprovenHolds() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, d127 := setUp(t)
			before := h.platform()
			fakeHold(h, d127)
			for range 2 {
				status := h.wantRefused(string(releasetrust.ReasonHeld))
				h.wantStillOn("1.2.5", status)
				if status.Target == nil || status.Target.Version != "1.2.7" {
					t.Errorf("target = %+v, want the release that is said to be held", status.Target)
				}
			}
			h.wantPlatform(before)

			h.liftHold(d127)
			h.wantApplied("1.2.7")
		})
	}
	t.Run("control: listed valid hold", func(t *testing.T) {
		t.Parallel()
		h, d127 := setUp(t)
		h.hold(d127)
		h.wantApplied("1.2.6")
	})
	t.Run("control: revoked", func(t *testing.T) {
		t.Parallel()
		h, d127 := setUp(t)
		h.changeFeed(func(repo *testReleaseRepo) { repo.revoke(d127) })
		h.wantApplied("1.2.6")
	})
	t.Run("control: no hold", func(t *testing.T) {
		t.Parallel()
		h, _ := setUp(t)
		h.wantApplied("1.2.7")
	})
}

func TestAFaultReachedPastAHeldPatchEndsPatchesButStillOffersTheNextMinor(t *testing.T) {
	t.Parallel()
	h := newApplierHarnessAt125(t)
	h.publish("1.2.6", 11)
	h.publish("1.2.7", 12)
	d128 := h.publish("1.2.8", 13)
	h.publish("1.3.0", 14)
	h.hold(d128)
	h.withholdProof("1.2.7")

	h.verifierPoll()
	h.wantNoFeedProblem()
	h.wantReleaseRefused("1.2.8", string(releasetrust.ReasonHeld))
	h.wantReleaseRefused("1.2.7", string(releasetrust.ReasonMissingLogProof))
	h.wantNoRelease("1.2.6")
	h.wantPromoted("1.3.0")
}

func TestLiftingAHoldKeepsFirstVerifiedAtAcrossVerifierRestarts(t *testing.T) {
	t.Parallel()
	const soak = 48 * time.Hour
	h := newApplierHarnessAt125(t)
	h.usePolicyGate(releaseverifier.UpdatePolicyAuto, soak)
	d127 := h.publish("1.2.7", 11)

	h.verifierPoll()
	first := getReleaseFromEnvtest(t, h.updaterNS, releaseverifier.ReleaseObjectName("1.2.7")).Status.FirstVerifiedAt
	if first == "" {
		t.Fatal("firstVerifiedAt is empty after initial poll")
	}

	h.clock.advance(10 * time.Hour)
	h.hold(d127)
	h.verifierPoll()
	h.wantReleaseRefused("1.2.7", string(releasetrust.ReasonHeld))

	h.clock.advance(10 * time.Hour)
	h.liftHold(d127)
	h.verifierPoll()
	afterLift := getReleaseFromEnvtest(t, h.updaterNS, releaseverifier.ReleaseObjectName("1.2.7")).Status
	if afterLift.Phase != releaseverifier.PhaseAvailable || afterLift.FirstVerifiedAt != first {
		t.Fatalf("after lifting hold: phase=%s firstVerifiedAt=%q, want Available with %q", afterLift.Phase, afterLift.FirstVerifiedAt, first)
	}

	h.clock.advance(29 * time.Hour)
	h.verifierPoll()
	h.wantPromoted("1.2.7")
	h.wantApplied("1.2.7")
}

func TestApplierInstallsOlderPatchWhileNewerIsHeldAndRespectsHalfInstalledNewerPatch(t *testing.T) {
	t.Parallel()
	t.Run("installs 1.2.6 while 1.2.7 is held, then 1.2.7 after hold lifts", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarnessAt125(t)
		h.publish("1.2.6", 11)
		d127 := h.publish("1.2.7", 12)
		h.hold(d127)

		h.verifierPoll()
		h.wantPromoted("1.2.6")
		h.wantReleaseRefused("1.2.7", string(releasetrust.ReasonHeld))
		h.wantApplied("1.2.6")

		h.liftHold(d127)
		h.verifierPoll()
		h.wantPromoted("1.2.7")
		h.wantApplied("1.2.7")
	})

	t.Run("a half-installed 1.2.7 that is then held still blocks 1.2.6", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarnessAt125(t)
		h.publish("1.2.6", 11)
		d127 := h.publish("1.2.7", 12)
		h.verifierPoll()
		h.wantPromoted("1.2.7")

		h.restart(withoutAutomaticRollback)
		h.kubelet.setMigrateFate("Failed")
		h.wantEnded(releaseapplier.PhaseFailed, releaseapplier.ReasonJobFailed)
		h.kubelet.setMigrateFate("Complete")

		h.hold(d127)
		h.verifierPoll()
		h.wantPromoted("1.2.6")
		h.wantReleaseRefused("1.2.7", string(releasetrust.ReasonHeld))

		before := h.platform()
		h.wantRefused(releaseapplier.ReasonOperationIncomplete)
		h.wantPlatform(before)
	})
}

func TestStalePromotionIsWithdrawnWhenANewerPatchHasAFakedHoldOrMissingProof(t *testing.T) {
	t.Parallel()
	cases := map[string]func(h *applierHarness, d127 release.Digest){
		"faked hold": func(h *applierHarness, d127 release.Digest) {
			h.alterHold(d127)
		},
		"missing proof": func(h *applierHarness, _ release.Digest) {
			h.withholdProof("1.2.7")
		},
	}
	for name, breakNewest := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarnessAt125(t)
			before := h.platform()
			h.publish("1.2.6", 11)
			h.verifierPoll()
			h.wantPromoted("1.2.6")
			first := getReleaseFromEnvtest(t, h.updaterNS, releaseverifier.ReleaseObjectName("1.2.6")).Status.FirstVerifiedAt

			d127 := h.publish("1.2.7", 12)
			breakNewest(h, d127)
			h.verifierPoll()

			stale := getReleaseFromEnvtest(t, h.updaterNS, releaseverifier.ReleaseObjectName("1.2.6")).Status
			if stale.Phase != releaseverifier.PhaseAvailable || stale.Gate == nil || stale.Gate.Promoted {
				t.Fatalf("release-1.2.6 = %s gate=%+v, want Available with promotion withdrawn", stale.Phase, stale.Gate)
			}
			if stale.FirstVerifiedAt != first {
				t.Errorf("release-1.2.6 firstVerifiedAt = %q, want %q preserved", stale.FirstVerifiedAt, first)
			}
			h.wantApplied("1.2.5")
			h.wantPlatform(before)
		})
	}
}

func TestEarlierReleaseSearchDoesNotBypassAPatchWalkEndedByAFakedHold(t *testing.T) {
	t.Parallel()
	h := newApplierHarnessAt125(t)
	before := h.platform()
	d126 := h.publish("1.2.6", 11)
	h.publish("1.3.0", 12, needsSequence(11))
	d127 := h.publish("1.2.7", 13)
	h.alterHold(d127)

	h.verifierPoll()
	h.wantNoFeedProblem()
	h.wantReleaseRefused("1.2.7", string(releasetrust.ReasonHeld))
	h.wantNoRelease("1.2.6")
	h.wantReleaseBlocked("1.3.0", "no release on this feed")
	h.wantApplied("1.2.5")
	h.wantPlatform(before)

	h.approve("1.2.6", d126, "")
	h.verifierPoll()
	h.wantPromoted("1.2.6")
	h.wantApplied("1.2.6")
}

func TestRefusedCandidatesGetNoStepsAndAFaultyStepEndsTheStepSearch(t *testing.T) {
	t.Parallel()
	t.Run("a refused candidate with a missing chart gets no steps offered", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarnessAt125(t)
		h.publish("1.2.6", 11)
		h.publish("1.3.1", 12)
		h.publish("1.4.0", 13, needsVersion("1.3.1"))
		h.changeFeed(func(repo *testReleaseRepo) {
			delete(repo.files, chartFeedPath("1.4.0"))
		})

		h.verifierPoll()
		h.wantNoFeedProblem()
		h.wantPromoted("1.2.6")
		h.wantReleaseRefused("1.4.0", reasonMissingChart)
		h.wantNoRelease("1.3.1")
		h.wantApplied("1.2.6")
	})

	t.Run("a step with a missing chart is refused and stops the search for older steps", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarnessAt125(t)
		h.publish("1.2.6", 11)
		h.publish("1.3.0", 12)
		h.publish("1.3.1", 13)
		h.publish("1.4.0", 14, needsVersion("1.3.0"))
		h.changeFeed(func(repo *testReleaseRepo) {
			delete(repo.files, chartFeedPath("1.3.1"))
		})

		h.verifierPoll()
		h.wantNoFeedProblem()
		h.wantPromoted("1.2.6")
		h.wantReleaseRefused("1.3.1", reasonMissingChart)
		h.wantNoRelease("1.3.0")
		h.wantReleaseBlocked("1.4.0", "no release on this feed", "1.3.1")
	})
}

func TestWhenEveryReleaseIsRefusedEachIsRecordedRefusedAndNoneStaysPromoted(t *testing.T) {
	t.Parallel()
	h := newApplierHarnessAt125(t)
	before := h.platform()
	d126 := h.publish("1.2.6", 11)
	h.publish("1.3.0", 12)
	h.verifierPoll()
	h.wantPromoted("1.2.6", "1.3.0")

	h.alterHold(d126)
	h.withholdProof("1.3.0")
	h.verifierPoll()

	h.wantFeedRefused(string(releasetrust.ReasonHeld))
	h.wantReleaseRefused("1.2.6", string(releasetrust.ReasonHeld))
	h.wantReleaseRefused("1.3.0", string(releasetrust.ReasonMissingLogProof))
	h.wantApplied("1.2.5")
	h.wantPlatform(before)
}
