package releaseapplier

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func fingerprint(name string) string {
	return string(release.DigestBytes([]byte(name)))
}

func acceptedVersions(version int64, keys ...string) []RoleVersion {
	entry := RoleVersion{Version: version}
	for _, key := range keys {
		entry.Keys = append(entry.Keys, fingerprint(key))
	}
	slices.Sort(entry.Keys)
	return []RoleVersion{entry}
}

func unseenFeedRecord(root string) FeedRecord {
	return newFeedRecord(fingerprint(root), releasetrust.MetadataVersions{Root: 1, RootDigest: release.Digest(fingerprint(root))})
}

func (r FeedRecord) served() releasetrust.ServedVersions {
	versions := r.versions()
	return releasetrust.ServedVersions{
		Root:          versions.Root,
		RootDigest:    versions.RootDigest,
		Timestamp:     versions.Timestamps[0].Version,
		TimestampKeys: versions.Timestamps[0].Keys,
		Snapshot:      versions.Snapshots[0].Version,
		SnapshotKeys:  versions.Snapshots[0].Keys,
		Targets:       versions.Targets,
		Revocations:   versions.Revocations,
	}
}

func feedRecord(root, active string, rootVersion, version int64) FeedRecord {
	return FeedRecord{
		RootFingerprint:       fingerprint(root),
		ActiveRootFingerprint: fingerprint(active),
		RootVersion:           rootVersion,
		TimestampVersions:     acceptedVersions(version, "timestamp key"),
		SnapshotVersions:      acceptedVersions(version, "snapshot key"),
		TargetsVersion:        version,
		RevocationsVersion:    version,
	}
}

func TestRaisingMovesEveryRecordOfTheLineage(t *testing.T) {
	t.Parallel()
	stranger := feedRecord("stranger", "stranger", 9, 90)
	records := []FeedRecord{feedRecord("root-1", "root-2", 2, 5), stranger, feedRecord("root-2", "root-2", 2, 7)}
	accepted := feedRecord("", "root-3", 3, 6).versions()

	got, own := raiseFeedRecords(records, fingerprint("root-2"), accepted)
	want := []FeedRecord{feedRecord("root-1", "root-3", 3, 7), stranger, feedRecord("root-2", "root-3", 3, 7)}
	if !reflect.DeepEqual(got, want) || !own.equal(want[2]) {
		t.Errorf("records = %+v own %+v, want %+v", got, own, want)
	}
	if again, _ := raiseFeedRecords(got, fingerprint("root-2"), accepted); !reflect.DeepEqual(again, want) {
		t.Errorf("raising twice = %+v", again)
	}

	got, own = raiseFeedRecords(want, fingerprint("root-0"), accepted)
	if wantOwn := feedRecord("root-0", "root-3", 3, 7); !own.equal(wantOwn) || !reflect.DeepEqual(got, append(want, wantOwn)) {
		t.Errorf("records = %+v, want a new one for the pinned ancestor at its lineage's versions", got)
	}
	if records[0].TargetsVersion != 5 {
		t.Error("raising changed the records it was given")
	}
}

func TestOnlyARootWithoutAnAppliedReleaseAnswersForEveryRecord(t *testing.T) {
	t.Parallel()
	seen, other := feedRecord("pinned", "pinned", 1, 2), feedRecord("other", "later", 4, 5)
	ancestor := feedRecord("ancestor", "pinned", 1, 2)
	floorOf := func(root string) []Floor {
		return []Floor{{RootFingerprint: fingerprint(root), ActiveRootFingerprint: fingerprint(root), Sequence: 7}}
	}
	rotatedFloor := []Floor{{RootFingerprint: fingerprint("ancestor"), ActiveRootFingerprint: fingerprint("pinned"), Sequence: 7}}
	cases := map[string]struct {
		status  PlatformStatus
		reset   bool
		foreign bool
		carried int
		floor   int64
	}{
		"nothing recorded":                         {PlatformStatus{}, false, false, 0, 0},
		"only its own record":                      {PlatformStatus{FeedRecords: []FeedRecord{seen}}, false, false, 0, 0},
		"seen as the active root of its ancestor":  {PlatformStatus{FeedRecords: []FeedRecord{ancestor}}, false, false, 0, 0},
		"another root recorded":                    {PlatformStatus{FeedRecords: []FeedRecord{other}}, false, true, 1, 0},
		"both recorded":                            {PlatformStatus{FeedRecords: []FeedRecord{other, seen}}, false, true, 2, 0},
		"both recorded and told to reset":          {PlatformStatus{FeedRecords: []FeedRecord{other, seen}}, true, true, 0, 0},
		"applied under another root":               {PlatformStatus{FeedRecords: []FeedRecord{other, seen}, Floors: floorOf("other")}, false, true, 2, 7},
		"only an active root of what was applied":  {PlatformStatus{FeedRecords: []FeedRecord{other, ancestor}, Floors: rotatedFloor}, false, true, 2, 7},
		"the same and told to reset":               {PlatformStatus{FeedRecords: []FeedRecord{other, ancestor}, Floors: rotatedFloor}, true, true, 0, 7},
		"applied under it":                         {PlatformStatus{FeedRecords: []FeedRecord{other, seen}, Floors: floorOf("pinned")}, false, false, 0, 7},
		"applied under it and still told to reset": {PlatformStatus{FeedRecords: []FeedRecord{other, seen}, Floors: floorOf("pinned")}, true, false, 0, 7},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &session{Applier: &Applier{pinned: fingerprint("pinned")}, state: PlatformState{Status: tc.status}}
			if tc.reset {
				s.cfg.ResetFloorForRoot = s.pinned
			}
			history := s.history()
			if s.pinnedRootIsForeign() != tc.foreign || len(history.carried) != tc.carried || history.floor.Sequence != tc.floor {
				t.Errorf("foreign %t history %+v, want foreign %t, %d records and floor %d", s.pinnedRootIsForeign(), history, tc.foreign, tc.carried, tc.floor)
			}
		})
	}
}

func TestActiveRootRecordsAreAFloorForAnAncestor(t *testing.T) {
	t.Parallel()
	records := []FeedRecord{feedRecord("root-2", "root-2", 2, 5), feedRecord("stranger", "stranger", 9, 90)}
	cases := []struct {
		name    string
		pinned  string
		served  FeedRecord
		refused bool
	}{
		{"older feed", "root-1", feedRecord("", "root-2", 2, 4), true},
		{"same feed", "root-1", feedRecord("", "root-2", 2, 5), false},
		{"own record is the trust package's to enforce", "root-2", feedRecord("", "root-2", 2, 4), false},
		{"unrelated root", "root-1", feedRecord("", "root-9", 1, 1), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkActiveRootRecords(records, fingerprint(tc.pinned), tc.served.served())
			if (err != nil) != tc.refused || (tc.refused && !strings.Contains(err.Error(), string(releasetrust.ReasonRollback))) {
				t.Errorf("check = %v, want refused %t", err, tc.refused)
			}
		})
	}
}

func TestAncestorPinCannotReplayTheActiveRootsFeed(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ancestor := h.cfg.PinnedRoot
	h.feed.writeRoot(2, releasetrust.LogProofRequired)
	h.cfg.PinnedRoot = h.feed.files["metadata/2.root.json"]
	h.restart()
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.editStatus(func(status *PlatformStatus) { status.FeedRecords[0].TargetsVersion = 40 })

	h.cfg.PinnedRoot = ancestor
	h.cfg.ResetFloorForRoot = string(release.DigestBytes(ancestor))
	h.restart()
	h.publish("1.1.0", 2)
	h.api.forgetWrites()
	if status := h.wantBlocked(string(releasetrust.ReasonRollback)); !strings.Contains(status.Message, "active root") || !strings.Contains(status.Message, "targets") {
		t.Errorf("message = %q", status.Message)
	}
	if status := h.wantBlocked(string(releasetrust.ReasonRollback)); status.FeedRecords[1].TargetsVersion != 40 {
		t.Errorf("records = %+v, want the ancestor to remember its lineage's versions", status.FeedRecords)
	}
}

func TestRefusedReleaseRecordsTheFeedAndItsRoot(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.feed.writeRoot(2, releasetrust.LogProofRequired)
	h.feed.writeHold(release.Digest(h.publish("1.1.0", 2)))
	status := h.wantBlocked(string(releasetrust.ReasonHeld))
	root := string(release.DigestBytes(h.feed.files["metadata/2.root.json"]))
	record := status.FeedRecords[0]
	if record.RootVersion != 2 || record.ActiveRootFingerprint != root || record.TargetsVersion != h.feed.tgtVersion || status.Floors[0].ActiveRootFingerprint != root {
		t.Errorf("record = %+v floor = %+v, want the rotated root and targets %d", record, status.Floors[0], h.feed.tgtVersion)
	}
}

func TestFeedRecordSurvivesAReconcileThatFailsAfterVerification(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(cfg *Config) { cfg.Policy = releaseverifier.UpdatePolicyApprove })
	h.publish("1.0.0", 1)
	h.api.fail(http.MethodGet, approvalsPath, http.StatusServiceUnavailable)
	if err := h.tickError(); !strings.Contains(err.Error(), "503") {
		t.Errorf("Tick: %v, want the approvals failure", err)
	}
	if records := h.status().FeedRecords; len(records) != 1 || records[0].TargetsVersion != h.feed.tgtVersion {
		t.Errorf("records = %+v, want what was accepted before the failure", records)
	}
	h.wantNoPlatformWrites()
}

func TestRefusedReleaseKeepsTheRevocationListInMemory(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	digest := release.Digest(h.publish("1.0.0", 1))
	h.feed.revoke(release.Revocation{Digest: digest, MinReplacementSequence: 1, Reason: "compromised", RevokedAt: "2026-12-15T11:00:00Z"})
	h.wantBlocked(string(releasetrust.ReasonRevoked))
	h.feed.revocations--
	h.feed.revoke()
	h.wantBlocked(string(releasetrust.ReasonInvalidRevocationList))
	h.wantNoPlatformWrites()
}

func TestIdleReadOfAnUnchangedFeedWritesNoExtraStatus(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	applied := h.wantApplied("1.0.0")
	h.tick()
	countIdleWrites := func() int {
		h.api.forgetWrites()
		h.tick()
		return h.api.countWrites(http.MethodPut, statePath+"/status")
	}
	unchanged := countIdleWrites()
	h.publish("1.1.0", 2)
	h.api.drop(releasePath("1.1.0"))
	if changed := countIdleWrites(); unchanged != 1 || changed != 2 {
		t.Errorf("status writes = %d on an unchanged feed and %d on a changed one, want 1 and 2", unchanged, changed)
	}
	if status := h.status(); !reflect.DeepEqual(status.Floors, applied.Floors) || !reflect.DeepEqual(status.Applied, applied.Applied) || status.FeedRecords[0].TargetsVersion != h.feed.tgtVersion {
		t.Errorf("floors = %+v applied = %+v records = %+v, want only the record raised", status.Floors, status.Applied, status.FeedRecords)
	}
}

func TestIdleReadThatCannotBeRecordedKeepsTheInstallIdle(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.api.drop(releasePath("1.0.0"))
	h.api.pruned = "feedRecords"
	if status := h.tick(); status.Phase != PhaseIdle || !strings.Contains(status.Message, "upgrade the CRD") {
		t.Errorf("status = %s %q, want Idle that names the CRD", status.Phase, status.Message)
	}
}

func TestRequestThatNeverReachedTheFeedIsNotRecorded(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.cfg.MinSequence = -1
	h.restart()
	h.publish("1.0.0", 1)
	if status := h.wantBlocked(ReasonVerificationFailed); status.FeedRecords != nil {
		t.Errorf("records = %+v, want none", status.FeedRecords)
	}
}

func TestClusterThatDropsFeedRecordsBlocks(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.api.pruned = "feedRecords"
	h.publish("1.0.0", 1)
	for range 2 {
		if status := h.wantBlocked(ReasonTrustRecordUnreadable); !strings.Contains(status.Message, "upgrade the CRD") {
			t.Errorf("message = %q", status.Message)
		}
	}
	h.wantNoPlatformWrites()
}

func TestUndecodableStateIsReportedAndKept(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.publish("1.1.0", 2)
	h.api.edit(statePath, func(object map[string]any) { child(object, "status")["floors"] = "gone" })
	h.api.forgetWrites()
	if _, err := h.applier.Tick(t.Context()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	object, _ := h.api.object(statePath)
	if text(object, "status", "phase") != string(PhaseBlocked) || text(object, "status", "reason") != ReasonTrustRecordUnreadable || text(object, "status", "message") == "" {
		t.Errorf("status = %v, want Blocked/%s", object["status"], ReasonTrustRecordUnreadable)
	}
	if text(object, "status", "floors") != "gone" || text(object, "status", "applied", "version") != "1.0.0" {
		t.Errorf("status = %v, want everything else as it was", object["status"])
	}
	h.wantNoPlatformWrites()

	h.api.fail(http.MethodPatch, statePath+"/status", http.StatusForbidden)
	if err := h.tickError(); !errors.Is(err, ErrStateUndecodable) {
		t.Errorf("Tick: %v, want the undecodable state named", err)
	}
}

func TestARecordWithoutAcceptedVersionsStillWritesItsLists(t *testing.T) {
	t.Parallel()
	unseen := unseenFeedRecord("root-1")
	raw, err := json.Marshal(unseen)
	if err != nil {
		t.Fatal(err)
	}
	for _, list := range []string{`"timestampVersions":[]`, `"snapshotVersions":[]`} {
		if !strings.Contains(string(raw), list) {
			t.Errorf("record = %s, want %s in it", raw, list)
		}
	}
	var stored FeedRecord
	if err := json.Unmarshal(raw, &stored); err != nil || !stored.equal(unseen) {
		t.Errorf("stored record = %+v (%v), want %+v", stored, err, unseen)
	}
	stored.TimestampVersions, stored.SnapshotVersions = nil, nil
	if raw, err = json.Marshal(stored); err != nil || strings.Contains(string(raw), "Versions") {
		t.Errorf("a record without the lists = %s (%v), want them left out", raw, err)
	}
}

func TestRaisingKeepsVersionsRecordedUnderDifferentKeys(t *testing.T) {
	t.Parallel()
	first := feedRecord("root-1", "root-1", 1, 100)
	leaked := feedRecord("root-1", "root-2", 2, 100)
	leaked.TimestampVersions = acceptedVersions(1_000_000_000, "timestamp key", "leaked key")

	records, own := raiseFeedRecords([]FeedRecord{first}, fingerprint("root-1"), leaked.versions())
	want := leaked
	want.TimestampVersions = slices.Concat(first.TimestampVersions, leaked.TimestampVersions)
	if !own.equal(want) || len(records) != 1 || !records[0].equal(want) {
		t.Errorf("records = %+v own %+v, want only %+v", records, own, want)
	}
}

func TestTrustRecordMustBeWhole(t *testing.T) {
	t.Parallel()
	root := fingerprint("root-1")
	cases := map[string]struct {
		change  func(status *PlatformStatus)
		problem string
	}{
		"whole":         {func(*PlatformStatus) {}, ""},
		"fresh install": {func(s *PlatformStatus) { *s = PlatformStatus{} }, ""},
		"first release refused": {func(s *PlatformStatus) {
			*s = PlatformStatus{FeedRecords: []FeedRecord{unseenFeedRecord("root-1")}}
		}, ""},
		"another root not fully seen yet": {func(s *PlatformStatus) {
			s.FeedRecords = append(s.FeedRecords, unseenFeedRecord("x"))
		}, ""},
		"floor known by a record's active root": {func(s *PlatformStatus) { s.FeedRecords[0].RootFingerprint = fingerprint("root-0") }, ""},
		"no floor":                              {func(s *PlatformStatus) { s.Floors = nil }, "no floor knows"},
		"no record":                             {func(s *PlatformStatus) { s.FeedRecords = nil }, "no feed record knows"},
		"no targets":                            {func(s *PlatformStatus) { s.FeedRecords[0].TargetsVersion = 0 }, "incomplete"},
		"no revocations":                        {func(s *PlatformStatus) { s.FeedRecords[0].RevocationsVersion = 0 }, "incomplete"},
		"timestamp never seen":                  {func(s *PlatformStatus) { s.FeedRecords[0].TimestampVersions = []RoleVersion{} }, "incomplete"},
		"snapshot never seen":                   {func(s *PlatformStatus) { s.FeedRecords[0].SnapshotVersions = []RoleVersion{} }, "incomplete"},
		"a version under keys the root no longer trusts beside a counting one": {func(s *PlatformStatus) {
			s.FeedRecords[0].TimestampVersions = append(s.FeedRecords[0].TimestampVersions, acceptedVersions(99, "dropped key")...)
		}, ""},
		"no timestamp list": {func(s *PlatformStatus) { s.FeedRecords[0].TimestampVersions = nil }, "has no timestampVersions"},
		"no snapshot list":  {func(s *PlatformStatus) { s.FeedRecords[0].SnapshotVersions = nil }, "has no snapshotVersions"},
		"no timestamp list before any release was applied": {func(s *PlatformStatus) {
			*s = PlatformStatus{FeedRecords: []FeedRecord{unseenFeedRecord("root-1")}}
			s.FeedRecords[0].TimestampVersions = nil
		}, "has no timestampVersions"},
		"no snapshot list before any release was applied": {func(s *PlatformStatus) {
			*s = PlatformStatus{FeedRecords: []FeedRecord{unseenFeedRecord("root-1")}}
			s.FeedRecords[0].SnapshotVersions = nil
		}, "has no snapshotVersions"},
		"timestamp version zero": {func(s *PlatformStatus) { s.FeedRecords[0].TimestampVersions[0].Version = 0 }, "a version below 1 in timestampVersions"},
		"negative snapshot":      {func(s *PlatformStatus) { s.FeedRecords[0].SnapshotVersions[0].Version = -1 }, "a version below 1 in snapshotVersions"},
		"no timestamp keys":      {func(s *PlatformStatus) { s.FeedRecords[0].TimestampVersions[0].Keys = nil }, "a version without keys in timestampVersions"},
		"no snapshot keys":       {func(s *PlatformStatus) { s.FeedRecords[0].SnapshotVersions[0].Keys = []string{} }, "a version without keys in snapshotVersions"},
		"malformed timestamp key": {func(s *PlatformStatus) {
			s.FeedRecords[0].TimestampVersions[0].Keys = append(s.FeedRecords[0].TimestampVersions[0].Keys, "x")
		}, "a version with an invalid key digest in timestampVersions"},
		"malformed snapshot key in a later entry": {func(s *PlatformStatus) {
			s.FeedRecords[0].SnapshotVersions = append(s.FeedRecords[0].SnapshotVersions, RoleVersion{Version: 4, Keys: []string{""}})
		}, "a version with an invalid key digest in snapshotVersions"},
		"no root version":       {func(s *PlatformStatus) { s.FeedRecords[0].RootVersion = 0 }, "no rootVersion"},
		"negative version":      {func(s *PlatformStatus) { s.FeedRecords[0].TargetsVersion = -1 }, "negative"},
		"malformed root":        {func(s *PlatformStatus) { s.FeedRecords[0].RootFingerprint = "x" }, "rootFingerprint"},
		"malformed active root": {func(s *PlatformStatus) { s.FeedRecords[0].ActiveRootFingerprint = "x" }, "activeRootFingerprint"},
		"root twice":            {func(s *PlatformStatus) { s.FeedRecords = append(s.FeedRecords, s.FeedRecords[0]) }, "twice"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			status := PlatformStatus{
				Applied:     &AppliedRelease{Version: "1.0.0", RootFingerprint: root},
				Floors:      []Floor{{RootFingerprint: root, ActiveRootFingerprint: root, Sequence: 1}},
				FeedRecords: []FeedRecord{feedRecord("root-1", "root-1", 1, 3)},
			}
			tc.change(&status)
			err := checkTrustRecord(status)
			if tc.problem == "" {
				if err != nil {
					t.Errorf("checkTrustRecord = %v, want no problem", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.problem) || !strings.Contains(err.Error(), ReasonTrustRecordUnreadable) {
				t.Errorf("checkTrustRecord = %v, want %q", err, tc.problem)
			}
		})
	}
}

func TestResetIsAnnouncedOnceAndNeverLowersAFloor(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 5)
	before := h.wantApplied("1.0.0")
	h.feed = newSignedFeed(t, h.clock.Now(), releasetrust.LogProofRequired)
	h.cfg.PinnedRoot = h.feed.pinnedRoot
	h.cfg.ResetFloorForRoot = string(release.DigestBytes(h.feed.pinnedRoot))
	h.restart()
	h.api.drop(releasePath("1.0.0"))
	digest := h.publish("1.1.0", 1)
	h.feed.writeHold(release.Digest(digest))
	for range 2 {
		if status := h.wantBlocked(string(releasetrust.ReasonHeld)); strings.Contains(status.Message, ResetFloorVariable) {
			t.Errorf("message = %q, want nothing about a setting that is in effect", status.Message)
		}
	}
	posted := h.api.countWrites(http.MethodPost, eventsPath)
	event := h.api.lastBody(http.MethodPost, eventsPath)
	message := text(event, "message")
	if posted != 1 || text(event, "type") != "Warning" || text(event, "reason") != FloorResetEventReason ||
		text(event, "involvedObject", "kind") != PlatformStateKind || text(event, "involvedObject", "name") != PlatformStateObjectName {
		t.Errorf("%d events, last %v, want one FloorReset warning on the PlatformState", posted, event)
	}
	for _, part := range []string{"sequence 5", before.Floors[0].RootFingerprint, h.applier.pinned} {
		if !strings.Contains(message, part) {
			t.Errorf("event message = %q, want %q in it", message, part)
		}
	}
	if status := h.status(); !reflect.DeepEqual(status.Floors, before.Floors) || !status.FeedRecords[0].equal(before.FeedRecords[0]) {
		t.Errorf("floors = %+v records = %+v, want the old root's kept", status.Floors, status.FeedRecords)
	}
}

func TestResetNamesOnlyAFloorItLifts(t *testing.T) {
	t.Parallel()
	kept := Floor{RootFingerprint: fingerprint("ancestor"), ActiveRootFingerprint: fingerprint("pinned"), Sequence: 9}
	lifted := Floor{RootFingerprint: fingerprint("other"), ActiveRootFingerprint: fingerprint("other"), Sequence: 4}
	for name, tc := range map[string]struct {
		floors []Floor
		want   Floor
	}{
		"no floor":           {nil, Floor{}},
		"only one it keeps":  {[]Floor{kept}, Floor{}},
		"one lower than its": {[]Floor{kept, lifted}, lifted},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &session{Applier: &Applier{pinned: fingerprint("pinned")}, state: PlatformState{Status: PlatformStatus{Floors: tc.floors}}}
			if got := s.floorLiftedByReset(); got != tc.want {
				t.Errorf("lifted floor = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestResetWorksWithoutItsEvent(t *testing.T) {
	t.Parallel()
	for name, hide := range map[string]func(h *harness){
		"refused":     func(h *harness) { h.api.fail(http.MethodPost, eventsPath, http.StatusForbidden) },
		"no recorder": func(h *harness) { h.applier.deps.Events = nil },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 5)
			h.wantApplied("1.0.0")
			h.feed = newSignedFeed(t, h.clock.Now(), releasetrust.LogProofRequired)
			h.cfg.PinnedRoot = h.feed.pinnedRoot
			h.cfg.ResetFloorForRoot = string(release.DigestBytes(h.feed.pinnedRoot))
			h.restart()
			hide(h)
			h.publish("1.1.0", 1)
			if status := h.wantApplied("1.1.0"); !strings.Contains(status.Message, "not needed") {
				t.Errorf("message = %q, want the spent setting named", status.Message)
			}
		})
	}
}

func TestUnneededResetIsNamedInEveryPhase(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(cfg *Config) { cfg.ResetFloorForRoot = fingerprint("elsewhere") })
	want := func(status PlatformStatus) {
		t.Helper()
		if !strings.Contains(status.Message, ResetFloorVariable+" is set but not needed") {
			t.Errorf("%s message = %q", status.Phase, status.Message)
		}
	}
	want(h.tick())
	h.publish("1.0.0", 1)
	h.crashOn(http.MethodPatch, webPath)
	if applying := h.status(); applying.Phase != PhaseApplying {
		t.Fatalf("phase = %s, want Applying", applying.Phase)
	}
	want(h.status())
	h.api.jobState = "Failed"
	want(h.wantFailed(ReasonJobFailed))
	h.writeFacts("one.example.com", "false")
	want(h.wantBlocked(ReasonHandoffNotReady))
}

func TestStatusMessageKeepsItsTailWithinTheLimit(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(cfg *Config) { cfg.ResetFloorForRoot = fingerprint("elsewhere") })
	s := &session{Applier: h.applier, state: PlatformState{Status: PlatformStatus{Floors: []Floor{{RootFingerprint: fingerprint("old")}}}}}
	hint := s.foreignRootHint()
	got := s.statusMessage(strings.Repeat("é", maxMessageLen), hint)
	if len(got) > maxMessageLen || !strings.HasSuffix(got, ResetFloorVariable+"="+h.applier.pinned) || !strings.Contains(got, "not needed") || !strings.HasPrefix(got, "éé") {
		t.Errorf("message of %d bytes = %q", len(got), got)
	}
	if got := s.statusMessage("", ""); got != s.unneededResetNotice() {
		t.Errorf("message = %q, want only the notice", got)
	}
}
