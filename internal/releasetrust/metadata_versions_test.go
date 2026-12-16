package releasetrust

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

type versionedFeed struct {
	*unitRepo
	req Request
}

func newVersionedFeed(t *testing.T) *versionedFeed {
	t.Helper()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	repo := newUnitRepo(t, now)
	for range 3 {
		repo.publish(unitManifest(release.ChannelStable, "1.4.0", 10), true)
	}
	return &versionedFeed{unitRepo: repo, req: Request{
		PinnedRoot: repo.pinnedRoot,
		Channel:    release.ChannelStable,
		Now:        func() time.Time { return now },
	}}
}

func (f *versionedFeed) verify(req Request) (Result, error) {
	return Verify(context.Background(), f.fsRepo(), req)
}

func (f *versionedFeed) accept(req Request) Result {
	f.t.Helper()
	res, err := f.verify(req)
	if err != nil {
		f.t.Fatalf("Verify: %v", err)
	}
	return res
}

func (f *versionedFeed) refused(req Request, want Reason, detail string) Result {
	f.t.Helper()
	res, err := f.verify(req)
	if reason, _ := ReasonOf(err); reason != want || !strings.Contains(err.Error(), detail) {
		f.t.Fatalf("Verify = %v, want %s naming %q", err, want, detail)
	}
	return res
}

func (f *versionedFeed) resign() { f.resignOnline(f.targetKeys[:2]) }

func (f *versionedFeed) rotateRoot() {
	f.writeRoot(f.rootVersion+1, f.now.Add(365*24*time.Hour), f.rootKeys[:2])
}

func (f *versionedFeed) revocationList(version int64, revoked ...release.Revocation) release.RevocationList {
	return release.RevocationList{
		Schema:  release.CurrentSchemaVersion,
		Version: version,
		Expires: f.now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		Revoked: append([]release.Revocation{}, revoked...),
	}
}

func keySetDigest(keys ...unitKey) release.Digest {
	var ids []string
	for _, key := range keys {
		ids = append(ids, key.keyID)
	}
	slices.Sort(ids)
	return release.DigestBytes([]byte(strings.Join(ids, "\n")))
}

func (f *versionedFeed) served() MetadataVersions {
	return MetadataVersions{
		Root:          f.rootVersion,
		RootDigest:    release.DigestBytes(f.files[fmt.Sprintf("metadata/%d.root.json", f.rootVersion)]),
		Timestamp:     f.tsVersion,
		TimestampKeys: keySetDigest(f.tsKey),
		Snapshot:      f.snapVersion,
		SnapshotKeys:  keySetDigest(f.snapKey),
		Targets:       f.tgtVersion,
		Revocations:   1,
	}
}

func (f *versionedFeed) servedState(prev State) State {
	next := prev
	next.Root = f.files[fmt.Sprintf("metadata/%d.root.json", f.rootVersion)]
	next.Timestamp = f.files["metadata/timestamp.json"]
	next.Snapshot = f.files[fmt.Sprintf("metadata/%d.snapshot.json", f.snapVersion)]
	next.Targets = f.files[fmt.Sprintf("metadata/%d.targets.json", f.tgtVersion)]
	return next
}

type acceptedRoles struct {
	root, timestamp, snapshot, targets, revocations bool
}

func (a acceptedRoles) expected(f *versionedFeed, prev Result, list *release.RevocationList) Result {
	want := Result{State: prev.State, Versions: prev.Versions}
	served, state := f.served(), f.servedState(prev.State)
	if a.root {
		want.State.Root = state.Root
		want.Versions.Root, want.Versions.RootDigest = served.Root, served.RootDigest
	}
	if a.timestamp {
		want.State.Timestamp = state.Timestamp
		want.Versions.Timestamp = served.Timestamp
	}
	if a.snapshot {
		want.State.Snapshot = state.Snapshot
		want.Versions.Snapshot = served.Snapshot
	}
	if a.targets {
		want.State.Targets = state.Targets
		want.Versions.Targets = served.Targets
	}
	if a.revocations {
		want.State.RevocationList = list
		want.Revocations = *list
		want.Versions.Revocations = list.Version
	}
	return want
}

func TestRefusalKeepsWhatWasAcceptedBeforeIt(t *testing.T) {
	t.Parallel()
	allMetadata := acceptedRoles{root: true, timestamp: true, snapshot: true, targets: true}
	everything := allMetadata
	everything.revocations = true
	cases := map[string]struct {
		change   func(f *versionedFeed, req *Request)
		reason   Reason
		accepted acceptedRoles
	}{
		"invalid request":     {func(_ *versionedFeed, req *Request) { req.MinSequence = -1 }, "", acceptedRoles{}},
		"unreadable pin":      {func(_ *versionedFeed, req *Request) { req.PinnedRoot = []byte("{") }, ReasonBrokenRootChain, acceptedRoles{}},
		"root with a bad key": {func(f *versionedFeed, _ *Request) { f.files["metadata/2.root.json"] = f.files["metadata/1.root.json"] }, ReasonBrokenRootChain, acceptedRoles{}},
		"no timestamp":        {func(f *versionedFeed, _ *Request) { delete(f.files, "metadata/timestamp.json") }, ReasonTampered, acceptedRoles{root: true}},
		"no snapshot": {func(f *versionedFeed, _ *Request) {
			delete(f.files, fmt.Sprintf("metadata/%d.snapshot.json", f.snapVersion))
		}, ReasonTampered, acceptedRoles{root: true, timestamp: true}},
		"no targets": {func(f *versionedFeed, _ *Request) {
			delete(f.files, fmt.Sprintf("metadata/%d.targets.json", f.tgtVersion))
		}, ReasonTampered, acceptedRoles{root: true, timestamp: true, snapshot: true}},
		"no holds index": {func(f *versionedFeed, _ *Request) { delete(f.files, HoldsIndexPath(f.snapVersion)) }, ReasonInvalidHoldsIndex, allMetadata},
		"no revocations": {func(f *versionedFeed, _ *Request) { delete(f.files, RevocationListPath(2)) }, ReasonInvalidRevocationList, allMetadata},
		"revocation list older than the snapshot lists": {func(f *versionedFeed, _ *Request) {
			older := f.files[RevocationListPath(1)]
			f.files[RevocationsPath], f.files[RevocationListPath(2)] = older, older
		}, ReasonInvalidRevocationList, allMetadata},
		"snapshot lists no revocation list": {func(f *versionedFeed, req *Request) {
			f.revocations.unlisted = true
			f.resign()
			req.State.Snapshot = nil
		}, ReasonInvalidRevocationList, allMetadata},
		"snapshot stops listing the revocation list": {func(f *versionedFeed, _ *Request) {
			f.revocations.unlisted = true
			f.resign()
		}, ReasonTampered, acceptedRoles{root: true, timestamp: true}},
		"no such release": {func(_ *versionedFeed, req *Request) {
			req.TargetPath = "releases/stable/9.9.9.json"
		}, ReasonNoRelease, everything},
		"held": {func(f *versionedFeed, req *Request) {
			digest := f.publish(unitManifest(release.ChannelStable, "1.4.1", 11), true).Digest()
			raw, err := SignHold(Hold{
				Schema:   release.CurrentSchemaVersion,
				Digest:   digest,
				Reason:   "halt rollout",
				IssuedAt: f.now.Add(-time.Minute).Format(time.RFC3339),
				Expires:  f.now.Add(time.Hour).Format(time.RFC3339),
			}, f.targetKeys[0].signer)
			if err != nil {
				f.t.Fatal(err)
			}
			f.placeListedHold(digest, raw)
			req.TargetPath = "releases/stable/1.4.1.json"
		}, ReasonHeld, everything},
		"no log policy": {func(f *versionedFeed, _ *Request) {
			f.embedSigsum = false
			f.rotateRoot()
		}, ReasonInvalidLogProof, everything},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newVersionedFeed(t)
			prev := f.accept(f.req)
			if want := f.served(); prev.Versions != want {
				t.Fatalf("versions = %+v, want %+v", prev.Versions, want)
			}
			list := f.revocationList(2)
			f.writeRevocations(list, f.rootKeys[:2])
			f.rotateRoot()
			f.resign()
			req := f.req
			req.State, req.Floor = prev.State, prev.Versions
			tc.change(f, &req)
			prev.State, prev.Versions = req.State, req.Floor

			res, err := f.verify(req)
			if reason, _ := ReasonOf(err); err == nil || reason != tc.reason {
				t.Fatalf("Verify = %v, want refusal %q", err, tc.reason)
			}
			if want := tc.accepted.expected(f, prev, &list); !reflect.DeepEqual(res, want) {
				t.Errorf("result after %v:\nversions %+v\nwant     %+v\nstate equal: %v", err, res.Versions, want.Versions, reflect.DeepEqual(res.State, want.State))
			}
		})
	}
}

type repoWithout struct {
	Repository
	suffix string
}

func (r repoWithout) Fetch(ctx context.Context, path string, limit int64) ([]byte, error) {
	if strings.HasSuffix(path, r.suffix) {
		return nil, errRepositoryFetch
	}
	return r.Repository.Fetch(ctx, path, limit)
}

func TestUnreachableInstalledManifestKeepsWhatWasAccepted(t *testing.T) {
	t.Parallel()
	f := newVersionedFeed(t)
	prev := f.accept(f.req)
	list := f.revocationList(2)
	f.writeRevocations(list, f.rootKeys[:2])
	f.publish(unitManifest(release.ChannelStable, "1.4.1", 11), true)
	req := f.req
	req.State, req.Floor = prev.State, prev.Versions
	req.RunningVersion, req.RunningSequence = "1.4.0", 10

	res, err := Verify(context.Background(), repoWithout{Repository: f.fsRepo(), suffix: ".1.4.0.json"}, req)
	if reason, _ := ReasonOf(err); reason != ReasonRepositoryUnavailable {
		t.Fatalf("Verify = %v, want %s", err, ReasonRepositoryUnavailable)
	}
	want := acceptedRoles{root: true, timestamp: true, snapshot: true, targets: true, revocations: true}.expected(f, prev, &list)
	if !reflect.DeepEqual(res, want) {
		t.Errorf("result = %+v, want %+v", res, want)
	}
}

func TestUnverifiableCachedRootLeavesTheStateAlone(t *testing.T) {
	t.Parallel()
	f := newVersionedFeed(t)
	req := f.req
	req.State = State{Root: []byte("{"), LastSeenSequence: 4}
	if res := f.refused(req, ReasonBrokenRootChain, "cached root"); !reflect.DeepEqual(res, Result{State: req.State}) {
		t.Errorf("result = %+v", res)
	}
	stranger := newVersionedFeed(t)
	stranger.writeRoot(1, stranger.now.Add(time.Hour), stranger.rootKeys[:1])
	req.State = State{Root: stranger.files["metadata/1.root.json"]}
	if res := f.refused(req, ReasonBrokenRootChain, "initial trusted root"); !reflect.DeepEqual(res, Result{State: req.State}) {
		t.Errorf("result = %+v", res)
	}
}

func TestFloorRefusesLowerVersions(t *testing.T) {
	t.Parallel()
	otherKeys := release.DigestBytes([]byte("other keys"))
	cases := map[string]struct {
		change func(floor *MetadataVersions)
		reason Reason
		detail string
	}{
		"equal":                            {func(*MetadataVersions) {}, "", ""},
		"root":                             {func(v *MetadataVersions) { v.Root++ }, ReasonRollback, "root version 1 is below recorded version 2"},
		"timestamp":                        {func(v *MetadataVersions) { v.Timestamp++ }, ReasonRollback, "timestamp version 3 is below recorded version 4"},
		"snapshot":                         {func(v *MetadataVersions) { v.Snapshot++ }, ReasonRollback, "snapshot version 3 is below recorded version 4"},
		"targets":                          {func(v *MetadataVersions) { v.Targets++ }, ReasonRollback, "targets version 3 is below recorded version 4"},
		"revocations":                      {func(v *MetadataVersions) { v.Revocations++ }, ReasonInvalidRevocationList, "revocation list version 1 is below recorded version 2"},
		"timestamp of other keys":          {func(v *MetadataVersions) { v.Timestamp, v.TimestampKeys = 99, otherKeys }, "", ""},
		"snapshot of other keys":           {func(v *MetadataVersions) { v.Snapshot, v.SnapshotKeys = 99, otherKeys }, "", ""},
		"timestamp beside a snapshot's":    {func(v *MetadataVersions) { v.Timestamp, v.SnapshotKeys = 99, otherKeys }, ReasonRollback, "timestamp"},
		"snapshot beside a timestamp's":    {func(v *MetadataVersions) { v.Snapshot, v.TimestampKeys = 99, otherKeys }, ReasonRollback, "snapshot"},
		"targets outlive every key change": {func(v *MetadataVersions) { v.Targets, v.TimestampKeys, v.SnapshotKeys = 99, otherKeys, otherKeys }, ReasonRollback, "targets"},
		"a withheld root hides nothing behind a key change": {func(v *MetadataVersions) {
			v.Root, v.Timestamp, v.Snapshot, v.TimestampKeys, v.SnapshotKeys = 2, 99, 99, otherKeys, otherKeys
		}, ReasonRollback, "root version 1"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newVersionedFeed(t)
			floor := f.served()
			tc.change(&floor)
			for field, req := range map[string]Request{"floor": {Floor: floor}, "carried": {Carried: []MetadataVersions{{}, floor, {}}}} {
				req.PinnedRoot, req.Channel, req.Now = f.req.PinnedRoot, f.req.Channel, f.req.Now
				if tc.reason == "" {
					f.accept(req)
					continue
				}
				res := f.refused(req, tc.reason, tc.detail)
				if tc.reason == ReasonRollback && !reflect.DeepEqual(res.State, State{}) {
					t.Errorf("%s: a violation kept the lower metadata", field)
				}
				if tc.reason == ReasonInvalidRevocationList && !reflect.DeepEqual(res.State, f.servedState(State{})) {
					t.Errorf("%s: state does not hold the accepted metadata without a revocation list", field)
				}
			}
		})
	}
}

func TestCarriedVersionsStayOutOfTheResult(t *testing.T) {
	t.Parallel()
	f := newVersionedFeed(t)
	req := f.req
	req.Carried = []MetadataVersions{{Targets: 1, Revocations: 1, Timestamp: 99, TimestampKeys: release.DigestBytes(nil)}}
	if got := f.accept(req).Versions; got != f.served() {
		t.Errorf("versions = %+v, want only the served %+v", got, f.served())
	}
	req.Carried[0].Targets = 50
	want := f.served()
	want.Revocations = 0
	if got := f.refused(req, ReasonRollback, "targets version 3 is below recorded version 50").Versions; got != want {
		t.Errorf("versions = %+v, want %+v", got, want)
	}
}

func TestVersionsNeverGoDown(t *testing.T) {
	t.Parallel()
	f := newVersionedFeed(t)
	req := f.req
	req.Floor = f.served()
	req.Floor.Root, req.Floor.Targets = 5, 1
	if got := f.refused(req, ReasonRollback, "root").Versions; got != req.Floor {
		t.Errorf("a withheld root changed the floor to %+v", got)
	}
	req.Floor = f.served()
	req.Floor.Timestamp, req.Floor.Targets, req.Floor.Revocations = 8, 1, 6
	want := f.served()
	want.Timestamp, want.Revocations = 8, 6
	if got := f.refused(req, ReasonRollback, "timestamp").Versions; got != want {
		t.Errorf("versions = %+v, want %+v", got, want)
	}
}

func TestNewTimestampKeyStartsItsVersionsOver(t *testing.T) {
	t.Parallel()
	f := newVersionedFeed(t)
	before := f.accept(f.req)
	f.tsKey, f.tsVersion = makeEd25519Key(t), 0
	f.rotateRoot()
	req := f.req
	req.Floor = before.Versions
	withheld := f.files["metadata/timestamp.json"]
	delete(f.files, "metadata/timestamp.json")
	failed := f.refused(req, ReasonTampered, "timestamp")
	rotated := f.served()
	want := before.Versions
	want.Root, want.RootDigest = rotated.Root, rotated.RootDigest
	want.Timestamp, want.TimestampKeys = 0, rotated.TimestampKeys
	if failed.Versions != want {
		t.Fatalf("versions = %+v, want the new root and no timestamp seen under its keys %+v", failed.Versions, want)
	}

	f.files["metadata/timestamp.json"] = withheld
	req.Floor = failed.Versions
	f.refused(req, ReasonInsufficientSignatures, "timestamp")
	f.resign()
	want = f.served()
	if got := f.accept(req).Versions; got != want || got.Timestamp != 1 {
		t.Errorf("versions = %+v, want %+v", got, want)
	}
}

func TestRoleKeysDigestIgnoresOrderAndDuplicates(t *testing.T) {
	t.Parallel()
	f := newVersionedFeed(t)
	trusted, err := trustedmetadata.New(f.pinnedRoot)
	if err != nil {
		t.Fatal(err)
	}
	want := keySetDigest(f.targetKeys...)
	role := trusted.Root.Signed.Roles["targets"]
	role.KeyIDs = append([]string{role.KeyIDs[2]}, role.KeyIDs...)
	if got := roleKeysDigest(trusted.Root, "targets"); got != want {
		t.Errorf("digest = %s, want %s", got, want)
	}
	if got := observedVersions(*trusted, nil); got != (MetadataVersions{}) {
		t.Errorf("versions without a stored root = %+v", got)
	}
}

func TestMergeVersions(t *testing.T) {
	t.Parallel()
	base := MetadataVersions{
		Root: 2, RootDigest: "r2", Timestamp: 5, TimestampKeys: "ta", Snapshot: 5, SnapshotKeys: "sa", Targets: 5, Revocations: 5,
	}
	cases := map[string]struct {
		other, want func(v *MetadataVersions)
	}{
		"itself":            {func(*MetadataVersions) {}, func(*MetadataVersions) {}},
		"nothing":           {func(v *MetadataVersions) { *v = MetadataVersions{} }, func(*MetadataVersions) {}},
		"higher everywhere": {func(v *MetadataVersions) { v.Timestamp, v.Snapshot, v.Targets, v.Revocations = 6, 7, 8, 9 }, func(v *MetadataVersions) { v.Timestamp, v.Snapshot, v.Targets, v.Revocations = 6, 7, 8, 9 }},
		"lower everywhere":  {func(v *MetadataVersions) { v.Timestamp, v.Snapshot, v.Targets, v.Revocations = 1, 1, 1, 1 }, func(*MetadataVersions) {}},
		"keys of a newer root": {
			func(v *MetadataVersions) {
				v.Root, v.RootDigest, v.Timestamp, v.TimestampKeys, v.Targets = 3, "r3", 1, "tb", 1
			},
			func(v *MetadataVersions) { v.Root, v.RootDigest, v.Timestamp, v.TimestampKeys = 3, "r3", 1, "tb" },
		},
		"keys of an older root": {func(v *MetadataVersions) { v.Root, v.RootDigest, v.Snapshot, v.SnapshotKeys = 1, "r1", 9, "sb" }, func(*MetadataVersions) {}},
		"a tie":                 {func(v *MetadataVersions) { v.RootDigest, v.Snapshot, v.SnapshotKeys = "other", 9, "sb" }, func(*MetadataVersions) {}},
		"a newer root with the same keys that saw no timestamp yet": {
			func(v *MetadataVersions) { v.Root, v.RootDigest, v.Timestamp = 3, "r3", 0 },
			func(v *MetadataVersions) { v.Root, v.RootDigest = 3, "r3" },
		},
		"a newer root with new keys that saw no timestamp yet": {
			func(v *MetadataVersions) { v.Root, v.RootDigest, v.Timestamp, v.TimestampKeys = 3, "r3", 0, "tb" },
			func(v *MetadataVersions) { v.Root, v.RootDigest, v.Timestamp, v.TimestampKeys = 3, "r3", 0, "tb" },
		},
		"the same root that saw no timestamp yet": {func(v *MetadataVersions) { v.Timestamp, v.Snapshot = 0, 0 }, func(*MetadataVersions) {}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			other, want := base, base
			tc.other(&other)
			tc.want(&want)
			if got := base.Merge(other); got != want {
				t.Errorf("Merge = %+v, want %+v", got, want)
			}
			if err := base.Merge(other).CheckNotBelow(base); err != nil {
				t.Errorf("the merge is below its receiver: %v", err)
			}
		})
	}
}

func TestCheckNotBelowCoversTheRevocationList(t *testing.T) {
	t.Parallel()
	var refusal *RefusalError
	err := MetadataVersions{Root: 1, Revocations: 1}.CheckNotBelow(MetadataVersions{Root: 1, Revocations: 2})
	if !errors.As(err, &refusal) || refusal.Reason != ReasonRollback || !strings.Contains(refusal.Detail, "revocation list version 1") {
		t.Errorf("CheckNotBelow = %v", err)
	}
	if err := (MetadataVersions{Root: 1}).CheckNotBelow(MetadataVersions{Root: 2}); err == nil {
		t.Error("a lower root was accepted")
	}
}
