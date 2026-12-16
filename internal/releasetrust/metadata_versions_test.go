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
	"github.com/theupdateframework/go-tuf/v2/metadata"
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

func keyDigests(t *testing.T, keys ...unitKey) []release.Digest {
	t.Helper()
	var digests []release.Digest
	for _, key := range keys {
		digest, err := PublicKeyDigest(key.tufKey)
		if err != nil {
			t.Fatal(err)
		}
		digests = append(digests, digest)
	}
	slices.Sort(digests)
	return digests
}

func (f *versionedFeed) served() ServedVersions {
	f.t.Helper()
	return ServedVersions{
		Root:          f.rootVersion,
		RootDigest:    release.DigestBytes(f.files[fmt.Sprintf("metadata/%d.root.json", f.rootVersion)]),
		Timestamp:     f.tsVersion,
		TimestampKeys: keyDigests(f.t, f.tsKey),
		Snapshot:      f.snapVersion,
		SnapshotKeys:  keyDigests(f.t, f.snapKey),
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
		want.Versions.Timestamps = []RoleVersion{{served.Timestamp, served.TimestampKeys}}
	}
	if a.snapshot {
		want.State.Snapshot = state.Snapshot
		want.Versions.Snapshots = []RoleVersion{{served.Snapshot, served.SnapshotKeys}}
	}
	if a.targets {
		want.State.Targets = state.Targets
		want.Versions.Targets = served.Targets
		want.Served = served
		want.Served.Revocations = 0
	}
	if a.revocations {
		want.State.RevocationList = list
		want.Revocations = *list
		want.Versions.Revocations = list.Version
		want.Served.Revocations = list.Version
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
			if want := f.served(); !reflect.DeepEqual(prev.Served, want) || !reflect.DeepEqual(prev.Versions, want.record()) {
				t.Fatalf("served %+v and recorded %+v, want %+v", prev.Served, prev.Versions, want)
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
			want := tc.accepted.expected(f, prev, &list)
			if name == "held" {
				if len(res.Refusals) != 1 || res.Refusals[0].Target.Custom.Version != "1.4.1" {
					t.Fatalf("refusals = %+v, want [1.4.1]", res.Refusals)
				}
				want.Refusals = res.Refusals
			}
			if !reflect.DeepEqual(res, want) {
				t.Errorf("result after %v:\nversions %+v\nwant     %+v\nserved %+v\nwant   %+v\nstate equal: %v", err, res.Versions, want.Versions, res.Served, want.Served, reflect.DeepEqual(res.State, want.State))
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
	const other = release.Digest("sha256:other")
	alsoUnder := func(recorded []RoleVersion, version int64, keys ...release.Digest) []RoleVersion {
		return append(recorded, RoleVersion{version, keys})
	}
	cases := map[string]struct {
		change func(floor *MetadataVersions)
		reason Reason
		detail string
	}{
		"equal":       {func(*MetadataVersions) {}, "", ""},
		"root":        {func(v *MetadataVersions) { v.Root++ }, ReasonRollback, "root version 1 is below recorded version 2"},
		"timestamp":   {func(v *MetadataVersions) { v.Timestamps[0].Version++ }, ReasonRollback, "timestamp version 3 is below recorded version 4"},
		"snapshot":    {func(v *MetadataVersions) { v.Snapshots[0].Version++ }, ReasonRollback, "snapshot version 3 is below recorded version 4"},
		"targets":     {func(v *MetadataVersions) { v.Targets++ }, ReasonRollback, "targets version 3 is below recorded version 4"},
		"revocations": {func(v *MetadataVersions) { v.Revocations++ }, ReasonInvalidRevocationList, "revocation list version 1 is below recorded version 2"},
		"timestamp under a dropped key": {func(v *MetadataVersions) {
			v.Timestamps = alsoUnder(v.Timestamps, 99, other)
		}, "", ""},
		"snapshot under a dropped key": {func(v *MetadataVersions) {
			v.Snapshots = alsoUnder(v.Snapshots, 99, other)
		}, "", ""},
		"timestamp under a kept and a dropped key": {func(v *MetadataVersions) {
			v.Timestamps = alsoUnder(v.Timestamps, 99, other, v.Timestamps[0].Keys[0])
		}, "", ""},
		"snapshot under a kept and a dropped key": {func(v *MetadataVersions) {
			v.Snapshots = alsoUnder(v.Snapshots, 99, other, v.Snapshots[0].Keys[0])
		}, "", ""},
		"the highest timestamp that counts is named": {func(v *MetadataVersions) {
			kept := v.Timestamps[0].Keys[0]
			v.Timestamps = []RoleVersion{{7, []release.Digest{kept}}, {5, []release.Digest{kept}}, {99, []release.Digest{other}}}
		}, ReasonRollback, "timestamp version 3 is below recorded version 7"},
		"the timestamp's keys do not count for the snapshot": {func(v *MetadataVersions) {
			v.Snapshots = alsoUnder(v.Snapshots, 99, v.Timestamps[0].Keys...)
		}, "", ""},
		"targets outlive every key change": {func(v *MetadataVersions) {
			v.Targets, v.Timestamps, v.Snapshots = 99, alsoUnder(nil, 1, other), alsoUnder(nil, 1, other)
		}, ReasonRollback, "targets"},
		"a withheld root hides nothing behind a key change": {func(v *MetadataVersions) {
			v.Root, v.Timestamps, v.Snapshots = 2, alsoUnder(nil, 99, other), alsoUnder(nil, 99, other)
		}, ReasonRollback, "root version 1"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newVersionedFeed(t)
			floor := f.served().record()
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
	req.Carried = []MetadataVersions{{Targets: 1, Revocations: 1, Timestamps: []RoleVersion{{99, []release.Digest{"sha256:other"}}}}}
	if got, want := f.accept(req).Versions, f.served().record(); !reflect.DeepEqual(got, want) {
		t.Errorf("versions = %+v, want only the served %+v", got, want)
	}
	req.Carried[0].Targets = 50
	want := f.served()
	want.Revocations = 0
	got := f.refused(req, ReasonRollback, "targets version 3 is below recorded version 50")
	if !reflect.DeepEqual(got.Versions, want.record()) || !reflect.DeepEqual(got.Served, want) {
		t.Errorf("versions = %+v served = %+v, want %+v", got.Versions, got.Served, want)
	}
}

func TestVersionsNeverGoDown(t *testing.T) {
	t.Parallel()
	f := newVersionedFeed(t)
	req := f.req
	req.Floor = f.served().record()
	req.Floor.Root, req.Floor.Targets = 5, 1
	if got := f.refused(req, ReasonRollback, "root").Versions; !reflect.DeepEqual(got, req.Floor) {
		t.Errorf("a withheld root changed the floor to %+v", got)
	}
	req.Floor = f.served().record()
	req.Floor.Timestamps[0].Version, req.Floor.Targets, req.Floor.Revocations = 8, 1, 6
	want := f.served().record()
	want.Timestamps[0].Version, want.Revocations = 8, 6
	refused := f.refused(req, ReasonRollback, "timestamp")
	if !reflect.DeepEqual(refused.Versions, want) {
		t.Errorf("versions = %+v, want %+v", refused.Versions, want)
	}
	if refused.Served.Timestamp != f.tsVersion {
		t.Errorf("served timestamp = %d, want what the feed showed, %d", refused.Served.Timestamp, f.tsVersion)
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
	if !reflect.DeepEqual(failed.Versions, want) {
		t.Fatalf("versions = %+v, want the new root and nothing recorded under its keys %+v", failed.Versions, want)
	}

	f.files["metadata/timestamp.json"] = withheld
	req.Floor = failed.Versions
	f.refused(req, ReasonInsufficientSignatures, "timestamp")
	f.resign()
	want = f.served().record()
	want.Timestamps = append(want.Timestamps, before.Versions.Timestamps...)
	if got := f.accept(req).Versions; !reflect.DeepEqual(got, want) || got.Timestamps[0].Version != 1 {
		t.Errorf("versions = %+v, want %+v", got, want)
	}
}

func TestOnlyADroppedSnapshotKeyForgetsTheCachedTimestamp(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		change func(f *versionedFeed)
		kept   bool
	}{
		"same keys":          {func(*versionedFeed) {}, true},
		"new timestamp key":  {func(f *versionedFeed) { f.tsKey = makeEd25519Key(f.t) }, true},
		"new snapshot key":   {func(f *versionedFeed) { f.snapKey = makeEd25519Key(f.t) }, false},
		"an unreadable root": {func(f *versionedFeed) { f.files["metadata/2.root.json"] = []byte("{") }, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newVersionedFeed(t)
			store, err := initMetadataStore(f.pinnedRoot, f.servedState(State{}))
			if err != nil {
				t.Fatal(err)
			}
			tc.change(f)
			if f.files["metadata/2.root.json"] == nil {
				f.rotateRoot()
			}
			if err := store.Persist(context.Background(), metadata.ROOT, f.files["metadata/2.root.json"]); err != nil {
				t.Fatal(err)
			}
			if kept := store.get(metadata.TIMESTAMP) != nil; kept != tc.kept || store.get(metadata.SNAPSHOT) == nil {
				t.Errorf("timestamp kept = %t, want %t beside the snapshot", kept, tc.kept)
			}
		})
	}
}

func TestTrustedKeysAreTheRolesKeyMaterial(t *testing.T) {
	t.Parallel()
	f := newVersionedFeed(t)
	trusted, err := trustedmetadata.New(f.pinnedRoot)
	if err != nil {
		t.Fatal(err)
	}
	root := trusted.Root
	want := keyDigests(t, f.targetKeys...)
	list := func(id string, key *metadata.Key) func() {
		return func() {
			root.Signed.Keys[id] = key
			root.Signed.Roles[metadata.TARGETS].KeyIDs = append(root.Signed.Roles[metadata.TARGETS].KeyIDs, id)
		}
	}
	original := f.targetKeys[0].tufKey
	for _, step := range []struct {
		name   string
		change func()
	}{
		{"as published", func() {}},
		{"in another order", func() { slices.Reverse(root.Signed.Roles[metadata.TARGETS].KeyIDs) }},
		{"with one listed twice", list(f.targetKeys[1].keyID, f.targetKeys[1].tufKey)},
		{"with one under another key ID", list("alias", &metadata.Key{Type: metadata.KeyTypeECDSA_SHA2_P256_COMPAT, Scheme: original.Scheme, Value: original.Value})},
		{"with one that cannot be parsed", list("unparsable", &metadata.Key{Type: original.Type, Scheme: original.Scheme, Value: metadata.KeyVal{PublicKey: "not a PEM"}})},
		{"with one that has no entry", list("missing", nil)},
	} {
		step.change()
		if got := trustedKeys(root, metadata.TARGETS); !slices.Equal(got, want) {
			t.Errorf("keys %s = %v, want %v", step.name, got, want)
		}
	}
	if got := observedVersions(*trusted, nil); !reflect.DeepEqual(got, ServedVersions{}) {
		t.Errorf("versions without a stored root = %+v", got)
	}
}

func TestPublicKeyDigestNamesWhyAKeyHasNone(t *testing.T) {
	t.Parallel()
	for want, key := range map[string]*metadata.Key{
		"listed for the role but missing from the root's keys": nil,
		"parse public key: ": {Type: metadata.KeyTypeEd25519, Scheme: metadata.KeySchemeEd25519, Value: metadata.KeyVal{PublicKey: "00"}},
	} {
		if digest, err := PublicKeyDigest(key); err == nil || !strings.HasPrefix(err.Error(), want) || digest != "" {
			t.Errorf("PublicKeyDigest = %q, %v, want %q", digest, err, want)
		}
	}
}

func under(version int64, keys ...release.Digest) RoleVersion {
	return RoleVersion{Version: version, Keys: keys}
}

func TestMergeRoleVersions(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		a, b, want []RoleVersion
	}{
		"nothing":                       {nil, []RoleVersion{}, nil},
		"the same entry":                {[]RoleVersion{under(5, "a")}, []RoleVersion{under(5, "a")}, []RoleVersion{under(5, "a")}},
		"a higher version":              {[]RoleVersion{under(5, "a")}, []RoleVersion{under(6, "a")}, []RoleVersion{under(6, "a")}},
		"an added key, same version":    {[]RoleVersion{under(5, "a")}, []RoleVersion{under(5, "a", "b")}, []RoleVersion{under(5, "a")}},
		"an added key, higher version":  {[]RoleVersion{under(5, "a")}, []RoleVersion{under(9, "a", "b")}, []RoleVersion{under(5, "a"), under(9, "a", "b")}},
		"a dropped key, higher version": {[]RoleVersion{under(5, "a", "b")}, []RoleVersion{under(9, "a")}, []RoleVersion{under(9, "a")}},
		"a replaced key":                {[]RoleVersion{under(5, "a")}, []RoleVersion{under(1, "b")}, []RoleVersion{under(1, "b"), under(5, "a")}},
		"overlapping keys":              {[]RoleVersion{under(5, "a", "b")}, []RoleVersion{under(5, "a", "c")}, []RoleVersion{under(5, "a", "b"), under(5, "a", "c")}},
		"one entry that covers several": {[]RoleVersion{under(5, "a", "b"), under(6, "a", "c")}, []RoleVersion{under(6, "a")}, []RoleVersion{under(6, "a")}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := mergeRoleVersions(tc.a, tc.b)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("merge = %v, want %v", got, tc.want)
			}
			if reversed := mergeRoleVersions(tc.b, tc.a); !reflect.DeepEqual(reversed, got) {
				t.Errorf("merged the other way = %v, want %v", reversed, got)
			}
			for _, again := range [][]RoleVersion{tc.a, tc.b, got} {
				if repeated := mergeRoleVersions(got, again); !reflect.DeepEqual(repeated, got) {
					t.Errorf("merging %v again = %v, want %v", again, repeated, got)
				}
			}
		})
	}
}

func TestMergingTheSameKeysInAnotherOrderForgetsNothing(t *testing.T) {
	t.Parallel()
	got := mergeRoleVersions([]RoleVersion{under(5, "a", "b")}, []RoleVersion{under(5, "b", "a"), under(4, "b", "a")})
	if want := []RoleVersion{under(5, "a", "b")}; !reflect.DeepEqual(got, want) {
		t.Errorf("merge = %v, want %v", got, want)
	}
}

func TestMergeVersions(t *testing.T) {
	t.Parallel()
	base := func() MetadataVersions {
		return MetadataVersions{
			Root: 2, RootDigest: "r2", Timestamps: []RoleVersion{under(5, "ta")}, Snapshots: []RoleVersion{under(5, "sa")}, Targets: 5, Revocations: 5,
		}
	}
	cases := map[string]struct {
		other, want func(v *MetadataVersions)
	}{
		"itself":  {func(*MetadataVersions) {}, func(*MetadataVersions) {}},
		"nothing": {func(v *MetadataVersions) { *v = MetadataVersions{} }, func(*MetadataVersions) {}},
		"higher everywhere": {
			func(v *MetadataVersions) {
				v.Timestamps[0].Version, v.Snapshots[0].Version, v.Targets, v.Revocations = 6, 7, 8, 9
			},
			func(v *MetadataVersions) {
				v.Timestamps[0].Version, v.Snapshots[0].Version, v.Targets, v.Revocations = 6, 7, 8, 9
			},
		},
		"lower everywhere": {
			func(v *MetadataVersions) {
				v.Timestamps[0].Version, v.Snapshots[0].Version, v.Targets, v.Revocations = 1, 1, 1, 1
			},
			func(*MetadataVersions) {},
		},
		"keys of a newer root": {
			func(v *MetadataVersions) {
				v.Root, v.RootDigest, v.Timestamps, v.Targets = 3, "r3", []RoleVersion{under(1, "tb")}, 1
			},
			func(v *MetadataVersions) {
				v.Root, v.RootDigest, v.Timestamps = 3, "r3", []RoleVersion{under(1, "tb"), under(5, "ta")}
			},
		},
		"keys of an older root": {
			func(v *MetadataVersions) {
				v.Root, v.RootDigest, v.Snapshots = 1, "r1", []RoleVersion{under(9, "sb")}
			},
			func(v *MetadataVersions) { v.Snapshots = []RoleVersion{under(5, "sa"), under(9, "sb")} },
		},
		"a newer root that saw no timestamp yet": {
			func(v *MetadataVersions) { v.Root, v.RootDigest, v.Timestamps = 3, "r3", nil },
			func(v *MetadataVersions) { v.Root, v.RootDigest = 3, "r3" },
		},
		"the same root that saw no timestamp yet": {func(v *MetadataVersions) { v.Timestamps, v.Snapshots = nil, nil }, func(*MetadataVersions) {}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			other, want := base(), base()
			tc.other(&other)
			tc.want(&want)
			got := base().Merge(other)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("Merge = %+v, want %+v", got, want)
			}
			if reversed := other.Merge(base()); !reflect.DeepEqual(reversed, got) {
				t.Errorf("merged the other way = %+v, want %+v", reversed, got)
			}
			if repeated := got.Merge(other); !reflect.DeepEqual(repeated, got) {
				t.Errorf("merged again = %+v, want %+v", repeated, got)
			}
		})
	}
	tied := base()
	tied.RootDigest = "other"
	if got := base().Merge(tied); got.RootDigest != "r2" {
		t.Errorf("root digest on a tie = %s, want the receiver's", got.RootDigest)
	}
}

func TestAServedFeedAdvancesTheRecord(t *testing.T) {
	t.Parallel()
	recorded := MetadataVersions{Root: 2, RootDigest: "r2", Timestamps: []RoleVersion{under(100, "a")}, Snapshots: []RoleVersion{under(100, "s")}, Targets: 5, Revocations: 5}
	withLeakedKey := recorded.advancedBy(ServedVersions{
		Root: 3, RootDigest: "r3", Timestamp: 1_000_000_000, TimestampKeys: []release.Digest{"a", "b"}, Snapshot: 101, SnapshotKeys: []release.Digest{"s"}, Targets: 5,
	})
	want := MetadataVersions{
		Root: 3, RootDigest: "r3", Targets: 5, Revocations: 5,
		Timestamps: []RoleVersion{under(100, "a"), under(1_000_000_000, "a", "b")},
		Snapshots:  []RoleVersion{under(101, "s")},
	}
	if !reflect.DeepEqual(withLeakedKey, want) {
		t.Fatalf("record = %+v, want %+v", withLeakedKey, want)
	}

	recovered := ServedVersions{Root: 4, TimestampKeys: []release.Digest{"a", "c"}, Snapshot: 101, SnapshotKeys: []release.Digest{"s"}, Targets: 5}
	for version, refused := range map[int64]bool{99: true, 100: false, 101: false} {
		recovered.Timestamp = version
		if err := recovered.checkMetadata(withLeakedKey); (err != nil) != refused {
			t.Errorf("timestamp %d without the leaked key: %v, want refused %t", version, err, refused)
		}
	}

	nothingAccepted := recorded.advancedBy(ServedVersions{Root: 3, RootDigest: "r3", TimestampKeys: []release.Digest{"b"}, SnapshotKeys: []release.Digest{"s"}})
	want = recorded
	want.Root, want.RootDigest = 3, "r3"
	if !reflect.DeepEqual(nothingAccepted, want) {
		t.Errorf("record = %+v, want only the root raised %+v", nothingAccepted, want)
	}
	if got := recorded.advancedBy(ServedVersions{Root: 1, Timestamp: 200, TimestampKeys: []release.Digest{"a"}, Targets: 9}); !reflect.DeepEqual(got, recorded) {
		t.Errorf("record = %+v, want a withheld root to change nothing", got)
	}
}

func TestCheckNotBelowCoversTheRevocationList(t *testing.T) {
	t.Parallel()
	var refusal *RefusalError
	err := ServedVersions{Root: 1, Revocations: 1}.CheckNotBelow(MetadataVersions{Root: 1, Revocations: 2})
	if !errors.As(err, &refusal) || refusal.Reason != ReasonRollback || !strings.Contains(refusal.Detail, "revocation list version 1") {
		t.Errorf("CheckNotBelow = %v", err)
	}
	if err := (ServedVersions{Root: 1}).CheckNotBelow(MetadataVersions{Root: 2}); err == nil {
		t.Error("a lower root was accepted")
	}
}
