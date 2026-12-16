package symptom

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const veryHighVersion = int64(1_000_000_000)

func (k testKey) underAnotherID() testKey {
	alias := &metadata.Key{Type: k.tufKey.Type, Scheme: k.tufKey.Scheme, Value: metadata.KeyVal{PublicKey: strings.ToUpper(k.tufKey.Value.PublicKey)}}
	id, err := alias.ID()
	if err != nil || id == k.keyID {
		panic(fmt.Sprintf("the alias has key ID %s (%v)", id, err))
	}
	return testKey{signer: k.signer, tufKey: alias, keyID: id}
}

func (r *testReleaseRepo) signing(role string) (*testKey, *int64) {
	if role == metadata.SNAPSHOT {
		return &r.snapKey, &r.snapVersion
	}
	return &r.tsKey, &r.tsVersion
}

func (r *testReleaseRepo) listKeys(role string, keys ...testKey) {
	if r.listedKeys == nil {
		r.listedKeys = make(map[string][]testKey)
	}
	r.listedKeys[role] = keys
}

func (r *testReleaseRepo) replaceKey(role string) {
	r.t.Helper()
	key, version := r.signing(role)
	*key, *version = newTestEd25519Key(r.t), 0
	r.listKeys(role, *key)
}

func (r *testReleaseRepo) resignTimestamp() {
	r.t.Helper()
	r.signTimestamp(r.now.Add(7 * 24 * time.Hour))
}

func (r *testReleaseRepo) resignSnapshot() {
	r.t.Helper()
	r.signSnapshotTimestamp(r.now.Add(30*24*time.Hour), r.now.Add(7*24*time.Hour))
}

func relabelSignature[T metadata.Roles](t *testing.T, raw []byte, meta *metadata.Metadata[T], keyID string) []byte {
	t.Helper()
	signed, err := meta.FromBytes(raw)
	if err != nil {
		t.Fatalf("read online metadata: %v", err)
	}
	signed.Signatures[0].KeyID = keyID
	relabelled, err := signed.ToBytes(false)
	if err != nil {
		t.Fatalf("write online metadata: %v", err)
	}
	return relabelled
}

func (r *testReleaseRepo) replaying(role string, older *testReleaseRepo) *testReleaseRepo {
	r.t.Helper()
	replay := older.clone()
	for version := older.rootVersion + 1; version <= r.rootVersion; version++ {
		path := fmt.Sprintf("metadata/%d.root.json", version)
		replay.files[path] = r.files[path]
	}
	if role == metadata.TIMESTAMP {
		replay.files["metadata/timestamp.json"] = relabelSignature(r.t, older.files["metadata/timestamp.json"], metadata.Timestamp(), r.tsKey.keyID)
		return replay
	}
	path := fmt.Sprintf("metadata/%d.snapshot.json", older.snapVersion)
	replay.files[path] = relabelSignature(r.t, older.files[path], metadata.Snapshot(), r.snapKey.keyID)
	replay.tsKey, replay.tsVersion = r.tsKey, r.tsVersion
	replay.resignTimestamp()
	r.tsVersion = replay.tsVersion
	return replay
}

func belowRecorded(role string, served, recorded int64) string {
	return fmt.Sprintf("%s version %d is below recorded version %d", role, served, recorded)
}

func (h *applierHarness) wantRollback(message string) {
	h.t.Helper()
	if status := h.wantRefused(string(releasetrust.ReasonRollback)); !strings.Contains(status.Message, message) {
		h.t.Errorf("message = %q, want %q in it", status.Message, message)
	}
}

func refusalFromMemory(role string, rootSeen bool) string {
	if role == metadata.SNAPSHOT && !rootSeen {
		return "holds-index.json version 1, got 2"
	}
	return "new " + role + " version 1 must be >= 2"
}

func TestAddingASigningKeyDoesNotUndoAHold(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		addedTo  []string
		replayed string
	}{
		{"timestamp", []string{metadata.TIMESTAMP}, metadata.TIMESTAMP},
		{"snapshot", []string{metadata.SNAPSHOT}, metadata.SNAPSHOT},
		{"timestamp and snapshot", onlineRoles, metadata.TIMESTAMP},
	} {
		for _, restarted := range []bool{false, true} {
			for _, rootSeen := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s restarted %t new root seen %t", tc.name, restarted, rootSeen), func(t *testing.T) {
					t.Parallel()
					h := newApplierHarness(t)
					digest := h.offer("1.0.0", 1)
					beforeHold := h.repo.clone()
					h.hold(digest)
					h.wantRefused(string(releasetrust.ReasonHeld))
					_, served := beforeHold.signing(tc.replayed)
					_, recorded := h.repo.signing(tc.replayed)
					message := belowRecorded(tc.replayed, *served, *recorded)

					h.changeFeed(func(repo *testReleaseRepo) {
						for _, role := range tc.addedTo {
							key, _ := repo.signing(role)
							repo.listKeys(role, *key, newTestEd25519Key(t))
						}
						if tc.replayed == metadata.SNAPSHOT {
							repo.replaceKey(metadata.TIMESTAMP)
							repo.resignTimestamp()
						}
						repo.rotateRoot()
					})
					if rootSeen {
						h.wantRefused(string(releasetrust.ReasonHeld))
					}
					if restarted {
						h.restart()
					} else {
						message = refusalFromMemory(tc.replayed, rootSeen)
					}
					h.serve(h.repo.replaying(tc.replayed, beforeHold))
					h.wantRollback(message)
					h.wantEmptyPlatform()

					h.liftHold(digest)
					h.serve(h.repo)
					h.wantApplied("1.0.0")
				})
			}
		}
	}
}

func TestListingTheSameSigningKeysDifferentlyDoesNotUndoAHold(t *testing.T) {
	t.Parallel()
	changes := map[string]func(repo *testReleaseRepo, role string, key *testKey, second testKey){
		"in another order": func(repo *testReleaseRepo, role string, key *testKey, second testKey) {
			repo.listKeys(role, second, *key)
		},
		"also under another key ID": func(repo *testReleaseRepo, role string, key *testKey, second testKey) {
			repo.listKeys(role, *key, second, key.underAnotherID())
		},
		"only under another key ID": func(repo *testReleaseRepo, role string, key *testKey, second testKey) {
			*key = key.underAnotherID()
			repo.listKeys(role, *key, second)
		},
	}
	for name, change := range changes {
		for _, role := range onlineRoles {
			t.Run(role+" "+name, func(t *testing.T) {
				t.Parallel()
				h := newApplierHarness(t)
				second := newTestEd25519Key(t)
				h.changeFeed(func(repo *testReleaseRepo) {
					key, _ := repo.signing(role)
					repo.listKeys(role, *key, second)
					repo.rotateRoot()
				})
				digest := h.offer("1.0.0", 1)
				beforeHold := h.repo.clone()
				h.hold(digest)
				h.wantRefused(string(releasetrust.ReasonHeld))
				_, served := beforeHold.signing(role)
				_, recorded := h.repo.signing(role)
				message := belowRecorded(role, *served, *recorded)

				h.changeFeed(func(repo *testReleaseRepo) {
					key, _ := repo.signing(role)
					change(repo, role, key, second)
					repo.rotateRoot()
				})
				h.restart()
				h.serve(h.repo.replaying(role, beforeHold))
				h.wantRollback(message)
				h.wantEmptyPlatform()

				h.liftHold(digest)
				h.serve(h.repo)
				h.wantApplied("1.0.0")
			})
		}
	}
}

func TestReplacingASigningKeyRecoversFromAVeryHighVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		signed    string
		replaced  []string
		restarted bool
	}{
		{metadata.TIMESTAMP, []string{metadata.TIMESTAMP}, false},
		{metadata.TIMESTAMP, []string{metadata.TIMESTAMP}, true},
		{metadata.SNAPSHOT, []string{metadata.SNAPSHOT}, false},
		{metadata.SNAPSHOT, []string{metadata.SNAPSHOT}, true},
		{metadata.SNAPSHOT, onlineRoles, false},
		{metadata.SNAPSHOT, onlineRoles, true},
	} {
		t.Run(fmt.Sprintf("%s signed, %v replaced, restarted %t", tc.signed, tc.replaced, tc.restarted), func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			h.offer("1.0.0", 1)
			h.wantApplied("1.0.0")
			h.changeFeed(func(repo *testReleaseRepo) {
				_, version := repo.signing(tc.signed)
				*version = veryHighVersion
				repo.resignSnapshot()
			})
			h.wantApplied("1.0.0")
			h.restart()
			h.wantApplied("1.0.0")

			h.changeFeed(func(repo *testReleaseRepo) {
				for _, role := range tc.replaced {
					repo.replaceKey(role)
				}
				repo.rotateRoot()
			})
			if tc.restarted {
				h.restart()
			}
			h.offer("1.1.0", 2)
			if _, version := h.repo.signing(tc.signed); *version != 1 {
				t.Fatalf("control: the feed starts at %s version %d, want 1", tc.signed, *version)
			}
			h.wantApplied("1.1.0")
		})
	}
}

func TestDroppingALeakedSecondKeyKeepsWhatTheFirstKeyRecordedAlone(t *testing.T) {
	t.Parallel()
	for _, role := range onlineRoles {
		t.Run(role, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			h.offer("1.0.0", 1)
			h.wantApplied("1.0.0")
			before := h.platform()
			digest := h.offer("1.1.0", 2)
			beforeHold := h.repo.clone()
			h.hold(digest)
			h.wantRefused(string(releasetrust.ReasonHeld))
			_, served := beforeHold.signing(role)
			key, version := h.repo.signing(role)
			first, recorded, leaked := *key, *version, newTestEd25519Key(t)

			h.changeFeed(func(repo *testReleaseRepo) {
				repo.listKeys(role, first, leaked)
				repo.rotateRoot()
				*key, *version = leaked, veryHighVersion
				repo.resignSnapshot()
			})
			h.wantRefused(string(releasetrust.ReasonHeld))

			h.changeFeed(func(repo *testReleaseRepo) {
				repo.listKeys(role, first, newTestEd25519Key(t))
				repo.rotateRoot()
				*key, *version = first, recorded
			})
			h.restart()
			h.serve(h.repo.replaying(role, beforeHold))
			h.wantRollback(belowRecorded(role, *served, recorded))
			h.wantPlatform(before)

			h.restart()
			h.liftHold(digest)
			h.serve(h.repo)
			h.wantApplied("1.1.0")
		})
	}
}

func TestARunningVerifierRemembersAHoldWhenASecondSnapshotKeyIsDropped(t *testing.T) {
	t.Parallel()
	for _, refreshFailed := range []bool{false, true} {
		t.Run(fmt.Sprintf("refresh failed %t", refreshFailed), func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			verifier := h.newVerifier()
			digest := h.publish("1.0.0", 1)
			h.poll(verifier)
			h.wantRelease(releaseverifier.ReleaseObjectName("1.0.0"), releaseverifier.PhaseAvailable, "")
			beforeHold := h.repo.clone()

			first := h.repo.snapKey
			h.changeFeed(func(repo *testReleaseRepo) {
				repo.snapKey = newTestEd25519Key(t)
				repo.listKeys(metadata.SNAPSHOT, first, repo.snapKey)
				repo.rotateRoot()
				repo.hold(digest)
			})
			h.poll(verifier)
			h.wantRelease(releaseverifier.ReleaseObjectName("1.0.0"), releaseverifier.PhaseRefused, releasetrust.ReasonHeld)

			h.changeFeed(func(repo *testReleaseRepo) {
				repo.snapKey = first
				repo.listKeys(metadata.SNAPSHOT, first)
				repo.rotateRoot()
			})
			replay := h.repo.replaying(metadata.TIMESTAMP, beforeHold)
			if refreshFailed {
				withoutTimestamp := replay.clone()
				delete(withoutTimestamp.files, "metadata/timestamp.json")
				h.serve(withoutTimestamp)
				h.poll(verifier)
				h.wantRelease("feed-stable", releaseverifier.PhaseRefused, releasetrust.ReasonTampered)
			}
			h.serve(replay)
			h.poll(verifier)
			h.wantRelease("feed-stable", releaseverifier.PhaseRefused, releasetrust.ReasonRollback)
			h.wantRelease(releaseverifier.ReleaseObjectName("1.0.0"), releaseverifier.PhaseRefused, releasetrust.ReasonHeld)

			h.liftHold(digest)
			h.serve(h.repo)
			h.poll(verifier)
			h.wantRelease(releaseverifier.ReleaseObjectName("1.0.0"), releaseverifier.PhaseAvailable, "")
		})
	}
}

func (h *applierHarness) wantRelease(name string, phase releaseverifier.Phase, reason releasetrust.Reason) {
	h.t.Helper()
	if status := getReleaseFromEnvtest(h.t, h.updaterNS, name).Status; status.Phase != phase || status.Reason != string(reason) {
		h.t.Fatalf("%s = %s/%s %q, want %s/%s", name, status.Phase, status.Reason, status.Message, phase, reason)
	}
}

func TestARunningVerifierRecoversFromALeakedSnapshotKey(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	verifier := h.newVerifier()
	h.changeFeed(func(repo *testReleaseRepo) { repo.snapVersion = veryHighVersion })
	h.publish("1.0.0", 1)
	h.poll(verifier)
	h.wantRelease(releaseverifier.ReleaseObjectName("1.0.0"), releaseverifier.PhaseAvailable, "")
	h.changeFeed(func(repo *testReleaseRepo) {
		repo.replaceKey(metadata.SNAPSHOT)
		repo.rotateRoot()
	})
	h.publish("1.0.1", 2)
	h.poll(verifier)
	h.wantRelease(releaseverifier.ReleaseObjectName("1.0.1"), releaseverifier.PhaseAvailable, "")
}

func (h *applierHarness) rawFeedRecords() []map[string]any {
	h.t.Helper()
	raw, st, err := h.admin.Get(timeout(h.t, 15*time.Second), h.statePath())
	if err != nil || st != http.StatusOK {
		h.t.Fatalf("read PlatformState: HTTP %d, %v", st, err)
	}
	var state struct {
		Status struct {
			FeedRecords []map[string]any `json:"feedRecords"`
		} `json:"status"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		h.t.Fatalf("decode PlatformState: %v", err)
	}
	return state.Status.FeedRecords
}

func (h *applierHarness) writeFeedRecords(records []map[string]any) {
	h.t.Helper()
	raw, err := json.Marshal(map[string]any{"status": map[string]any{"feedRecords": records}})
	if err != nil {
		h.t.Fatalf("marshal feed records: %v", err)
	}
	h.patch(h.statePath()+"/status", string(raw))
}

func TestARecordWithOneVersionPerRoleIsNotTakenForNothingSeen(t *testing.T) {
	t.Parallel()
	for _, installed := range []bool{false, true} {
		t.Run(fmt.Sprintf("installed %t", installed), func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			version := "1.0.0"
			digest := h.offer(version, 1)
			if installed {
				h.wantApplied(version)
				version = "1.1.0"
				digest = h.offer(version, 2)
			}
			before := h.platform()
			h.hold(digest)
			h.wantRefused(string(releasetrust.ReasonHeld))
			h.liftHold(digest)

			records := h.rawFeedRecords()
			if len(records) != 1 {
				t.Fatalf("records = %v, want one", records)
			}
			keySet := string(release.DigestBytes([]byte("the role's key IDs")))
			h.writeFeedRecords([]map[string]any{{
				"rootFingerprint":       records[0]["rootFingerprint"],
				"activeRootFingerprint": records[0]["activeRootFingerprint"],
				"rootVersion":           records[0]["rootVersion"],
				"timestampVersion":      1,
				"timestampKeys":         keySet,
				"snapshotVersion":       1,
				"snapshotKeys":          keySet,
				"targetsVersion":        records[0]["targetsVersion"],
				"revocationsVersion":    records[0]["revocationsVersion"],
			}})
			for range 2 {
				if status := h.wantRefused(releaseapplier.ReasonTrustRecordUnreadable); !strings.Contains(status.Message, h.pinnedFingerprint()) {
					t.Errorf("message = %q, want the root of the record named", status.Message)
				}
				h.wantPlatform(before)
				h.restart()
			}

			h.writeFeedRecords(records)
			h.wantApplied(version)
		})
	}
}
