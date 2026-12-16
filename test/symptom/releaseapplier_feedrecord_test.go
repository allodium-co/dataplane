package symptom

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func TestRestartedApplierRefusesAnOlderFeed(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		stop, allow     func(h *applierHarness, digest release.Digest)
		stopped, replay releasetrust.Reason
	}{
		"from before a hold": {
			stop:    (*applierHarness).hold,
			allow:   (*applierHarness).liftHold,
			stopped: releasetrust.ReasonHeld,
			replay:  releasetrust.ReasonRollback,
		},
		"from before a revocation": {
			stop: func(h *applierHarness, digest release.Digest) {
				h.changeFeed(func(repo *testReleaseRepo) { repo.revoke(digest) })
			},
			allow: func(h *applierHarness, _ release.Digest) {
				h.changeFeed(func(repo *testReleaseRepo) { repo.revoke() })
			},
			stopped: releasetrust.ReasonRevoked,
			replay:  releasetrust.ReasonInvalidRevocationList,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			digest := h.offer("1.0.0", 1)
			older := h.repo.clone()
			tc.stop(h, digest)
			h.wantRefused(string(tc.stopped))

			h.restart()
			h.serve(older)
			h.wantRefused(string(tc.replay))
			h.wantEmptyPlatform()

			tc.allow(h, digest)
			h.serve(h.repo)
			h.wantApplied("1.0.0")
		})
	}
}

func TestRestartedApplierRefusesAFeedThatWithholdsARootItSaw(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, func(cfg *releaseapplier.Config) { cfg.Policy = releaseverifier.UpdatePolicyApprove })
	digest := h.offer("1.0.0", 1)
	withoutNewRoot := h.repo.clone()
	h.changeFeed(func(repo *testReleaseRepo) { repo.rotateRoot() })
	h.wantRefused(releaseapplier.ReasonApprovalMissing)
	h.approve("1.0.0", digest, "")

	h.restart()
	h.serve(withoutNewRoot)
	if status := h.wantRefused(string(releasetrust.ReasonRollback)); !strings.Contains(status.Message, "root version 1 is below recorded version 2") {
		t.Errorf("message = %q, want the withheld root named", status.Message)
	}
	h.wantEmptyPlatform()

	h.serve(h.repo)
	h.wantApplied("1.0.0")
}

func TestApplierLetsTimestampVersionsStartOverOnlyUnderNewKeys(t *testing.T) {
	t.Parallel()
	for _, restarted := range []bool{false, true} {
		for _, newKey := range []bool{true, false} {
			t.Run("restarted "+strconv.FormatBool(restarted)+" new key "+strconv.FormatBool(newKey), func(t *testing.T) {
				t.Parallel()
				h := newApplierHarness(t, installing("1.0.1"))
				h.publish("1.0.0", 1)
				h.offer("1.0.1", 2)
				h.wantApplied("1.0.1")
				before := h.platform()
				h.changeFeed(func(repo *testReleaseRepo) {
					if newKey {
						repo.tsKey = newTestEd25519Key(t)
					}
					repo.rotateRoot()
					repo.tsVersion = 0
				})
				h.offer("1.0.2", 3)
				if restarted {
					h.restart()
				}
				if newKey {
					h.wantApplied("1.0.2")
					return
				}
				h.wantRefused(string(releasetrust.ReasonRollback))
				h.wantPlatform(before)
			})
		}
	}
}

func TestApplierStopsWhenItsFeedRecordIsGone(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	before := h.platform()
	h.offer("1.1.0", 2)
	record, err := json.Marshal(map[string]any{"status": map[string]any{"feedRecords": h.status().FeedRecords}})
	if err != nil {
		t.Fatal(err)
	}
	h.patch(h.statePath()+"/status", `{"status":{"feedRecords":null}}`)
	for range 2 {
		status := h.wantRefused(releaseapplier.ReasonTrustRecordUnreadable)
		if !strings.Contains(status.Message, h.pinnedFingerprint()) || status.Applied.Version != "1.0.0" {
			t.Errorf("message = %q applied = %+v, want the root without a record named", status.Message, status.Applied)
		}
		h.restart()
	}
	h.wantPlatform(before)
	h.patch(h.statePath()+"/status", string(record))
	h.wantApplied("1.1.0")
}

func TestApplierKeepsItsFloorWhenThePinMoves(t *testing.T) {
	t.Parallel()
	t.Run("older release", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t, installing("1.1.0"))
		h.offer("1.1.0", 2)
		h.wantApplied("1.1.0")
		old := h.publish("1.1.5", 1)
		before := h.platform()
		h.changeFeed(func(repo *testReleaseRepo) { h.pin(repo.rotateRoot()) })
		h.offerOnlyOlder("1.1.5", 1, old, "1.1.0")
		if status := h.wantRefused(string(releasetrust.ReasonRollback)); !strings.HasSuffix(status.Message, h.resetSetting()) {
			t.Errorf("message = %q, want it to end with %s", status.Message, h.resetSetting())
		}
		h.wantPlatform(before)

		h.offer("1.2.0", 3)
		h.wantApplied("1.2.0")
	})
	t.Run("older revocation list", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t, installing("1.1.0"))
		h.offer("1.1.0", 2)
		older := h.repo.revocations
		h.changeFeed(func(repo *testReleaseRepo) { repo.revoke() })
		h.wantApplied("1.1.0")
		before := h.platform()
		latest := h.repo.revocations
		h.changeFeed(func(repo *testReleaseRepo) {
			h.pin(repo.rotateRoot())
			repo.writeRevocations(older, repo.rootKeys[:2])
		})
		h.offer("1.2.0", 3)
		if status := h.wantRefused(string(releasetrust.ReasonInvalidRevocationList)); !strings.HasSuffix(status.Message, h.resetSetting()) {
			t.Errorf("message = %q, want it to end with %s", status.Message, h.resetSetting())
		}
		h.wantPlatform(before)

		h.changeFeed(func(repo *testReleaseRepo) { repo.writeRevocations(latest, repo.rootKeys[:2]) })
		h.wantApplied("1.2.0")
	})
}

func (r *testReleaseRepo) rotateOnlineKeys() {
	r.tsKey, r.snapKey = newTestEd25519Key(r.t), newTestEd25519Key(r.t)
	r.rotateRoot()
}

func TestMovingThePinAcrossAKeyChangeDoesNotUndoAHold(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		change  func(h *applierHarness) (pinNext []byte, older *testReleaseRepo, held release.Digest)
		message string
	}{
		"forward to a root behind the one it saw": {func(h *applierHarness) ([]byte, *testReleaseRepo, release.Digest) {
			var next []byte
			h.changeFeed(func(repo *testReleaseRepo) { next = repo.rotateRoot() })
			held := h.offer("1.1.0", 2)
			older := h.repo.clone()
			h.changeFeed((*testReleaseRepo).rotateOnlineKeys)
			return next, older, held
		}, "root version 2 is below recorded version 3"},
		"back to the root it applied under": {func(h *applierHarness) ([]byte, *testReleaseRepo, release.Digest) {
			first := h.repo.pinnedRoot
			h.changeFeed(func(repo *testReleaseRepo) { h.pin(repo.rotateRoot()) })
			h.changeFeed((*testReleaseRepo).rotateOnlineKeys)
			held := h.offer("1.1.0", 2)
			return first, h.repo.clone(), held
		}, "timestamp version 2 is below recorded version 3"},
		"forward twice to a root behind the one it saw": {func(h *applierHarness) ([]byte, *testReleaseRepo, release.Digest) {
			var third []byte
			h.changeFeed(func(repo *testReleaseRepo) { h.pin(repo.rotateRoot()) })
			h.changeFeed(func(repo *testReleaseRepo) { third = repo.rotateRoot() })
			held := h.offer("1.1.0", 2)
			older := h.repo.clone()
			h.changeFeed((*testReleaseRepo).rotateOnlineKeys)
			return third, older, held
		}, "root version 3 is below recorded version 4"},
		"to a root it only saw the feed rotate to": {func(h *applierHarness) ([]byte, *testReleaseRepo, release.Digest) {
			var second []byte
			h.changeFeed(func(repo *testReleaseRepo) { second = repo.rotateRoot() })
			held := h.publish("1.1.0", 2)
			h.wantApplied("1.0.0")
			older := h.repo.clone()
			h.changeFeed(func(repo *testReleaseRepo) { h.pin(repo.rotateRoot()) })
			h.changeFeed((*testReleaseRepo).rotateOnlineKeys)
			h.forgePromotion("1.1.0", 2, held)
			return second, older, held
		}, "root version 2 is below recorded version 4"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			h.offer("1.0.0", 1)
			h.wantApplied("1.0.0")
			before := h.platform()
			next, older, held := tc.change(h)
			h.hold(held)
			h.wantRefused(string(releasetrust.ReasonHeld))

			h.pin(next)
			h.forgePromotion("1.1.0", 2, held)
			withoutTimestamp := older.clone()
			delete(withoutTimestamp.files, "metadata/timestamp.json")
			h.serve(withoutTimestamp)
			h.wantRefused(string(releasetrust.ReasonTampered))
			h.serve(older)
			if status := h.wantRefused(string(releasetrust.ReasonRollback)); !strings.Contains(status.Message, tc.message) {
				t.Errorf("message = %q, want %q", status.Message, tc.message)
			}
			h.wantPlatform(before)

			h.liftHold(held)
			h.serve(h.repo)
			h.verifierPoll()
			h.wantApplied("1.1.0")
		})
	}
}

func (h *applierHarness) wantRefusedAcrossRestarts(reason releasetrust.Reason) {
	h.t.Helper()
	for range 2 {
		for range 2 {
			if status := h.wantRefused(string(reason)); !strings.HasSuffix(status.Message, h.resetSetting()) {
				h.t.Errorf("message = %q, want it to end with %s", status.Message, h.resetSetting())
			}
		}
		h.restart()
	}
	h.wantEmptyPlatform()
}

func TestAReleaseRevokedBeforeTheFirstInstallStaysRefusedWhenThePinMoves(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	digest := h.offer("1.0.0", 1)
	older := h.repo.revocations
	h.changeFeed(func(repo *testReleaseRepo) { repo.revoke(digest) })
	latest := h.repo.revocations
	h.wantRefused(string(releasetrust.ReasonRevoked))

	h.changeFeed(func(repo *testReleaseRepo) {
		h.pin(repo.rotateRoot())
		repo.writeRevocations(older, repo.rootKeys[:2])
	})
	h.forgePromotion("1.0.0", 1, digest)
	h.wantRefusedAcrossRestarts(releasetrust.ReasonInvalidRevocationList)

	h.changeFeed(func(repo *testReleaseRepo) { repo.writeRevocations(latest, repo.rootKeys[:2]) })
	h.wantRefused(string(releasetrust.ReasonRevoked))
	h.restart(installing("1.0.1"))
	h.offer("1.0.1", 2)
	h.wantApplied("1.0.1")
}

func TestAnIdleApplierRemembersARevocationTheVerifierSawFirst(t *testing.T) {
	t.Parallel()
	for _, installed := range []bool{false, true} {
		t.Run("installed "+strconv.FormatBool(installed), func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			if installed {
				h.offer("1.0.0", 1)
				h.wantApplied("1.0.0")
			}
			before := h.platform()
			h.restart(installing("1.1.0"))
			digest := h.publish("1.1.0", 2)
			older := h.repo.revocations
			h.changeFeed(func(repo *testReleaseRepo) { repo.revoke(digest) })
			h.verifierPoll()
			status := h.wantEnded(releaseapplier.PhaseIdle, "")
			if len(status.FeedRecords) != 1 || status.FeedRecords[0].RevocationsVersion != h.repo.revocations.Version {
				t.Errorf("records = %+v, want revocation list %d", status.FeedRecords, h.repo.revocations.Version)
			}

			h.changeFeed(func(repo *testReleaseRepo) {
				h.pin(repo.rotateRoot())
				repo.writeRevocations(older, repo.rootKeys[:2])
			})
			h.verifierPoll()
			h.wantRefused(string(releasetrust.ReasonInvalidRevocationList))
			h.wantPlatform(before)
		})
	}
}

func TestAnIdleInstallSaysWhatIsWrongWithTheFeedAndStaysIdle(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1)
	older := h.repo.clone()
	h.changeFeed(func(repo *testReleaseRepo) { repo.revoke() })
	applied := h.wantApplied("1.0.0")
	before := h.platform()

	unreachable := h.repo.clone()
	unreachable.files = map[string][]byte{}
	for name, tc := range map[string]struct {
		feed    *testReleaseRepo
		message string
	}{
		"unreachable": {unreachable, "the feed was not accepted: "},
		"older":       {older, "revocation list version 1 is below recorded version 2"},
	} {
		h.serve(tc.feed)
		status := h.wantEnded(releaseapplier.PhaseIdle, "")
		if !strings.Contains(status.Message, tc.message) {
			t.Errorf("%s: message = %q, want %q in it", name, status.Message, tc.message)
		}
		if !reflect.DeepEqual(status.FeedRecords, applied.FeedRecords) || !slices.Equal(status.Floors, applied.Floors) {
			t.Errorf("%s: records = %+v floors = %+v, want them kept", name, status.FeedRecords, status.Floors)
		}
	}
	h.wantPlatform(before)
	h.serve(h.repo)
	if status := h.wantApplied("1.0.0"); status.Message != "" {
		t.Errorf("message = %q once the feed is back", status.Message)
	}
}

func TestARotationAfterVisitingAnotherRootKeepsItsOwnRecord(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	first := h.repo.pinnedRoot
	h.publish("1.0.0", 1)
	older := h.repo.revocations
	h.changeFeed(func(repo *testReleaseRepo) { repo.revoke() })
	h.wantEnded(releaseapplier.PhaseIdle, "")
	own := *h

	h.serveNewRoot(releasetrust.LogProofRequired)
	h.changeFeed(func(repo *testReleaseRepo) {
		for range 3 {
			repo.rotateRoot()
		}
	})
	h.pin(h.repo.pinnedRoot)
	h.wantEnded(releaseapplier.PhaseIdle, "")

	h.repo, h.feed, h.httpRepo = own.repo, own.feed, own.httpRepo
	var second []byte
	h.changeFeed(func(repo *testReleaseRepo) { second = repo.rotateRoot() })
	h.pin(second)
	h.verifierPoll()
	h.wantRefusedAcrossRestarts(releasetrust.ReasonRollback)

	h.pin(first)
	h.tick()
	firstFingerprint, secondFingerprint := h.pinnedFingerprint(), string(release.DigestBytes(second))
	if !slices.ContainsFunc(h.status().FeedRecords, func(record releaseapplier.FeedRecord) bool {
		return record.RootFingerprint == firstFingerprint && record.ActiveRootFingerprint == secondFingerprint
	}) {
		t.Fatalf("records = %+v, want the first root rotated to the second", h.status().FeedRecords)
	}

	h.pin(second)
	h.resetFloorForPinnedRoot()
	latest := h.repo.revocations
	h.changeFeed(func(repo *testReleaseRepo) { repo.writeRevocations(older, repo.rootKeys[:2]) })
	h.wantRefused(string(releasetrust.ReasonInvalidRevocationList))
	h.wantEmptyPlatform()
	h.changeFeed(func(repo *testReleaseRepo) { repo.writeRevocations(latest, repo.rootKeys[:2]) })
	h.wantApplied("1.0.0")
}

func TestAHoldBeforeTheFirstInstallSurvivesMovingThePinBack(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	first := h.repo.pinnedRoot
	digest := h.offer("1.0.0", 1)
	h.hold(digest)
	h.wantRefused(string(releasetrust.ReasonHeld))
	h.liftHold(digest)
	withoutLaterRoots := h.repo.clone()
	h.changeFeed(func(repo *testReleaseRepo) { h.pin(repo.rotateRoot()) })
	h.changeFeed((*testReleaseRepo).rotateOnlineKeys)
	h.hold(digest)
	h.forgePromotion("1.0.0", 1, digest)
	h.wantRefused(string(releasetrust.ReasonHeld))

	h.pin(first)
	h.forgePromotion("1.0.0", 1, digest)
	h.serve(withoutLaterRoots)
	h.wantRefusedAcrossRestarts(releasetrust.ReasonRollback)

	h.liftHold(digest)
	h.serve(h.repo)
	h.wantApplied("1.0.0")
}

func TestAnotherRootBeforeTheFirstInstallNeedsTheReset(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.changeFeed(func(repo *testReleaseRepo) { repo.revoke() })
	h.hold(h.offer("1.0.0", 1))
	h.wantRefused(string(releasetrust.ReasonHeld))

	h.serveNewRoot(releasetrust.LogProofRequired)
	h.pin(h.repo.pinnedRoot)
	h.restart(installing("1.1.0"))
	digest := h.offer("1.1.0", 1)
	h.wantRefusedAcrossRestarts(releasetrust.ReasonInvalidRevocationList)

	h.hold(digest)
	h.resetFloorForPinnedRoot()
	for range 2 {
		if status := h.wantRefused(string(releasetrust.ReasonHeld)); strings.Contains(status.Message, releaseapplier.ResetFloorVariable) {
			t.Errorf("message = %q, want nothing about a setting that is in effect", status.Message)
		}
	}
	if events := h.floorResetEvents(); len(events) != 1 || !strings.Contains(events[0], h.pinnedFingerprint()) || strings.Contains(events[0], "sequence") {
		t.Errorf("events = %v, want one that names the new root and no floor", events)
	}
	h.liftHold(digest)
	if status := h.wantApplied("1.1.0"); !strings.Contains(status.Message, releaseapplier.ResetFloorVariable+" is set but not needed") {
		t.Errorf("message = %q, want the spent setting named", status.Message)
	}
}

func TestReturningToTheRootOfTheAppliedReleaseNeedsNoReset(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	development := *h

	h.serveNewRoot(releasetrust.LogProofRequired)
	h.changeFeed(func(repo *testReleaseRepo) {
		repo.rotateRoot()
		for range 5 {
			repo.revoke()
		}
	})
	h.pin(h.repo.pinnedRoot)
	for sequence := int64(2); sequence < 8; sequence++ {
		h.publish("0.1."+strconv.FormatInt(sequence, 10), sequence)
	}
	h.hold(h.offer("1.1.0", 8))
	h.wantRefused(string(releasetrust.ReasonHeld))
	if records := h.status().FeedRecords; len(records) != 2 || records[1].RootVersion <= records[0].RootVersion || records[1].TargetsVersion <= records[0].TargetsVersion || records[1].RevocationsVersion <= records[0].RevocationsVersion {
		t.Fatalf("control: records = %+v, want the visited root ahead of the applied one", records)
	}

	h.remove(h.releasePath("1.1.0"))
	h.repo, h.feed, h.httpRepo = development.repo, development.feed, development.httpRepo
	h.pin(h.repo.pinnedRoot)
	h.offer("1.2.0", 2)
	h.wantApplied("1.2.0")
}

func (h *applierHarness) floorResetEvents() []string {
	h.t.Helper()
	raw, st, err := h.admin.Get(timeout(h.t, 15*time.Second), "/api/v1/namespaces/"+h.updaterNS+"/events")
	if err != nil || st != http.StatusOK {
		h.t.Fatalf("list events: HTTP %d, %v", st, err)
	}
	var list struct {
		Items []struct {
			Type           string `json:"type"`
			Reason         string `json:"reason"`
			Message        string `json:"message"`
			InvolvedObject struct {
				Kind string `json:"kind"`
				Name string `json:"name"`
			} `json:"involvedObject"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		h.t.Fatalf("decode events: %v", err)
	}
	var messages []string
	for _, event := range list.Items {
		if event.Reason != releaseapplier.FloorResetEventReason {
			continue
		}
		if event.Type != "Warning" || event.InvolvedObject.Kind != releaseapplier.PlatformStateKind || event.InvolvedObject.Name != releaseapplier.PlatformStateObjectName {
			h.t.Errorf("event = %+v, want a Warning on the PlatformState", event)
		}
		messages = append(messages, event.Message)
	}
	return messages
}

func newDevelopmentHarness(t *testing.T) *applierHarness {
	t.Helper()
	h := newApplierHarnessOnRoot(t, releasetrust.LogProofWarn, func(cfg *releaseapplier.Config) { cfg.AllowUnenforcedSigsum = true })
	h.changeFeed(func(repo *testReleaseRepo) { repo.revoke() })
	for i := range int64(3) {
		h.publish("0.9."+strconv.FormatInt(i+1, 10), timestampSequence+i)
	}
	h.offer("1.0.0", timestampSequence+10)
	h.wantApplied("1.0.0")
	return h
}

func (h *applierHarness) moveToAnotherRoot() {
	h.t.Helper()
	h.serveNewRoot(releasetrust.LogProofWarn)
	h.pin(h.repo.pinnedRoot)
}

func TestApplierChangesTrustRootOnlyWhenTold(t *testing.T) {
	t.Parallel()
	h := newDevelopmentHarness(t)
	development := *h
	developmentFloor := h.status().Floors[0]
	before := h.platform()

	h.moveToAnotherRoot()
	h.offer("1.1.0", smallSequence)
	if status := h.wantRefused(string(releasetrust.ReasonRollback)); !strings.HasSuffix(status.Message, h.resetSetting()) {
		t.Errorf("message = %q, want it to end with %s", status.Message, h.resetSetting())
	}
	h.wantPlatform(before)
	if events := h.floorResetEvents(); len(events) != 0 {
		t.Errorf("events = %v before the reset", events)
	}

	h.resetFloorForPinnedRoot()
	if status := h.wantApplied("1.1.0"); !slices.Contains(status.Floors, developmentFloor) || len(status.Floors) != 2 {
		t.Errorf("floors = %+v, want %+v kept", status.Floors, developmentFloor)
	}
	h.wantApplied("1.1.0")
	events := h.floorResetEvents()
	if len(events) != 1 || !strings.Contains(events[0], h.pinnedFingerprint()) || !strings.Contains(events[0], developmentFloor.RootFingerprint) ||
		!strings.Contains(events[0], strconv.FormatInt(developmentFloor.Sequence, 10)) {
		t.Errorf("events = %v, want one naming the old floor and the new root", events)
	}

	h.repo, h.feed, h.httpRepo = development.repo, development.feed, development.httpRepo
	h.pin(h.repo.pinnedRoot)
	h.offer("1.2.0", timestampSequence+11)
	if status := h.wantApplied("1.2.0"); !strings.Contains(status.Message, releaseapplier.ResetFloorVariable+" is set but not needed") {
		t.Errorf("message = %q, want the spent setting named", status.Message)
	}
	if events := h.floorResetEvents(); len(events) != 1 {
		t.Errorf("events = %v, want no second reset", events)
	}
}

func TestFloorResetHoldsForOneReleaseOnly(t *testing.T) {
	t.Parallel()
	h := newDevelopmentHarness(t)
	h.moveToAnotherRoot()
	h.offer("1.1.0", 2)
	h.resetFloorForPinnedRoot()
	h.wantApplied("1.1.0")
	old := h.publish("1.1.5", 1)
	h.restart(installing("1.1.5"), func(cfg *releaseapplier.Config) { cfg.Policy = releaseverifier.UpdatePolicyManual })
	before := h.platform()

	h.offerOnlyOlder("1.1.5", 1, old, "1.1.0")
	h.wantRefused(string(releasetrust.ReasonRollback))
	h.restart()
	h.wantRefused(string(releasetrust.ReasonRollback))
	h.wantPlatform(before)
}

func TestAnAdoptionRemembersTheFeedLikeAnInstall(t *testing.T) {
	t.Parallel()
	for _, adopting := range []bool{false, true} {
		t.Run("adopting "+strconv.FormatBool(adopting), func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			digest := h.offer("1.0.0", 1, installable)
			next := h.publish("1.1.0", 2, installable)
			beforeHold := h.repo.clone()
			h.hold(next)
			if adopting {
				h.installWithHelm(digest, installedRevision)
			}
			events := len(h.kubelet.events())
			status := h.wantApplied("1.0.0")
			if ranSteps := len(h.kubelet.events()) > events; ranSteps == adopting {
				t.Fatalf("control: steps ran = %v", ranSteps)
			}
			root := h.pinnedFingerprint()
			wantFloors := []releaseapplier.Floor{{RootFingerprint: root, ActiveRootFingerprint: root, Sequence: 1, Digest: string(digest)}}
			if !slices.Equal(status.Floors, wantFloors) {
				t.Errorf("floors = %+v, want %+v", status.Floors, wantFloors)
			}
			if len(status.FeedRecords) != 1 {
				t.Fatalf("feed records = %+v, want one", status.FeedRecords)
			}
			record := status.FeedRecords[0]
			if len(record.TimestampVersions) != 1 || len(record.SnapshotVersions) != 1 {
				t.Fatalf("feed record = %+v, want one version for each online role", record)
			}
			got := []int64{record.RootVersion, record.TimestampVersions[0].Version, record.SnapshotVersions[0].Version, record.TargetsVersion, record.RevocationsVersion}
			want := []int64{h.repo.rootVersion, h.repo.tsVersion, h.repo.snapVersion, h.repo.tgtVersion, h.repo.revocations.Version}
			if record.RootFingerprint != root || !slices.Equal(got, want) {
				t.Errorf("feed record = %+v, want versions %v under root %s", record, want, root)
			}
			before := h.platform()

			h.restart()
			h.serve(beforeHold)
			h.forgePromotion("1.1.0", 2, next)
			h.wantRefused(string(releasetrust.ReasonRollback))
			h.wantPlatform(before)

			h.liftHold(next)
			h.serve(h.repo)
			h.verifierPoll()
			h.wantApplied("1.1.0")
		})
	}
}
