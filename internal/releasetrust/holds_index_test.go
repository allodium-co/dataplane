package releasetrust

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const holdsIndexTestSnapshotVersion int64 = 7

func snapshotBindingHoldsIndex(raw []byte, adjust func(*metadata.MetaFiles)) *metadata.Metadata[metadata.SnapshotType] {
	snap := metadata.Snapshot(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	snap.Signed.Version = holdsIndexTestSnapshotVersion
	sum := sha256.Sum256(raw)
	meta := &metadata.MetaFiles{
		Version: holdsIndexTestSnapshotVersion,
		Length:  int64(len(raw)),
		Hashes:  metadata.Hashes{release.HashSHA256: sum[:]},
	}
	if adjust != nil {
		adjust(meta)
	}
	snap.Signed.Meta[HoldsIndexMetaKey] = meta
	return snap
}

func repoServingHoldsIndex(raw []byte) Repository {
	return NewFSRepository(fstest.MapFS{HoldsIndexPath(holdsIndexTestSnapshotVersion): {Data: raw}})
}

func TestLoadHoldsIndexRefusesEveryUnboundOrMalformedIndex(t *testing.T) {
	manifest := release.Digest("sha256:" + strings.Repeat("a", 64))
	holdFile := release.Digest("sha256:" + strings.Repeat("b", 64))
	valid := []byte(`{"schema":1,"holds":{"` + string(manifest) + `":"` + string(holdFile) + `"}}`)
	empty := []byte(`{"schema":1,"holds":{}}`)
	sameLengthOther := bytes.Replace(valid, []byte(holdFile), []byte("sha256:"+strings.Repeat("c", 64)), 1)
	oversized := bytes.Repeat([]byte(" "), maxHoldsIndexBytes+1)

	cases := []struct {
		name       string
		snapshot   *metadata.Metadata[metadata.SnapshotType]
		repo       Repository
		wantReason Reason
		wantHolds  int
	}{
		{name: "valid with one entry", snapshot: snapshotBindingHoldsIndex(valid, nil), repo: repoServingHoldsIndex(valid), wantHolds: 1},
		{name: "valid and empty", snapshot: snapshotBindingHoldsIndex(empty, nil), repo: repoServingHoldsIndex(empty)},
		{name: "nil snapshot", repo: repoServingHoldsIndex(empty), wantReason: ReasonInvalidHoldsIndex},
		{name: "snapshot without holds index meta", snapshot: metadata.Snapshot(), repo: repoServingHoldsIndex(empty), wantReason: ReasonInvalidHoldsIndex},
		{name: "meta version differs from snapshot", snapshot: snapshotBindingHoldsIndex(empty, func(m *metadata.MetaFiles) { m.Version++ }), repo: repoServingHoldsIndex(empty), wantReason: ReasonInvalidHoldsIndex},
		{name: "meta without length", snapshot: snapshotBindingHoldsIndex(empty, func(m *metadata.MetaFiles) { m.Length = 0 }), repo: repoServingHoldsIndex(empty), wantReason: ReasonInvalidHoldsIndex},
		{name: "meta length above cap", snapshot: snapshotBindingHoldsIndex(empty, func(m *metadata.MetaFiles) { m.Length = maxHoldsIndexBytes + 1 }), repo: repoServingHoldsIndex(empty), wantReason: ReasonInvalidHoldsIndex},
		{name: "meta without sha256", snapshot: snapshotBindingHoldsIndex(empty, func(m *metadata.MetaFiles) { m.Hashes = metadata.Hashes{"sha512": make([]byte, 64)} }), repo: repoServingHoldsIndex(empty), wantReason: ReasonInvalidHoldsIndex},
		{name: "index file missing", snapshot: snapshotBindingHoldsIndex(empty, nil), repo: NewFSRepository(fstest.MapFS{}), wantReason: ReasonInvalidHoldsIndex},
		{name: "index file oversized", snapshot: snapshotBindingHoldsIndex(empty, nil), repo: repoServingHoldsIndex(oversized), wantReason: ReasonInvalidHoldsIndex},
		{name: "index file length differs", snapshot: snapshotBindingHoldsIndex(empty, nil), repo: repoServingHoldsIndex(append(append([]byte(nil), empty...), ' ')), wantReason: ReasonInvalidHoldsIndex},
		{name: "index file hash differs at same length", snapshot: snapshotBindingHoldsIndex(valid, nil), repo: repoServingHoldsIndex(sameLengthOther), wantReason: ReasonInvalidHoldsIndex},
		{name: "repository fetch fails", snapshot: snapshotBindingHoldsIndex(empty, nil), repo: failingRepo{err: errRepositoryFetch}, wantReason: ReasonRepositoryUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idx, err := loadHoldsIndex(context.Background(), tc.repo, tc.snapshot)
			if reason, _ := ReasonOf(err); reason != tc.wantReason {
				t.Fatalf("reason = %q, want %q (err %v)", reason, tc.wantReason, err)
			}
			if err == nil && len(idx.Holds) != tc.wantHolds {
				t.Fatalf("holds = %v, want %d entries", idx.Holds, tc.wantHolds)
			}
		})
	}
}

func TestLoadHoldsIndexRefusesSnapshotBoundIndexWithInvalidContent(t *testing.T) {
	good := "sha256:" + strings.Repeat("a", 64)
	contents := map[string]string{
		"unknown top-level key":   `{"schema":1,"holds":{},"extra":true}`,
		"duplicate top-level key": `{"schema":1,"schema":1,"holds":{}}`,
		"duplicate holds key":     `{"schema":1,"holds":{"` + good + `":"` + good + `","` + good + `":"` + good + `"}}`,
		"holds missing":           `{"schema":1}`,
		"holds null":              `{"schema":1,"holds":null}`,
		"unsupported schema":      `{"schema":2,"holds":{}}`,
		"invalid manifest digest": `{"schema":1,"holds":{"sha256:AB":"` + good + `"}}`,
		"invalid hold digest":     `{"schema":1,"holds":{"` + good + `":"md5:00"}}`,
		"trailing data":           `{"schema":1,"holds":{}} {}`,
		"not an object":           `[]`,
	}
	for name, content := range contents {
		t.Run(name, func(t *testing.T) {
			raw := []byte(content)
			_, err := loadHoldsIndex(context.Background(), repoServingHoldsIndex(raw), snapshotBindingHoldsIndex(raw, nil))
			if reason, _ := ReasonOf(err); reason != ReasonInvalidHoldsIndex {
				t.Fatalf("reason = %q, want %q (err %v)", reason, ReasonInvalidHoldsIndex, err)
			}
		})
	}
}

type holdFixture struct {
	digest release.Digest
	now    time.Time
	root   *metadata.Metadata[metadata.RootType]
	repo   *unitRepo
}

func newHoldFixture(t *testing.T) holdFixture {
	t.Helper()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	repo := newUnitRepo(t, now)
	root, err := metadata.Root().FromBytes(repo.pinnedRoot)
	if err != nil {
		t.Fatal(err)
	}
	return holdFixture{digest: release.Digest("sha256:" + strings.Repeat("d", 64)), now: now, root: root, repo: repo}
}

func (f holdFixture) hold(reason string, issued, expires time.Time) Hold {
	return Hold{
		Schema:   release.CurrentSchemaVersion,
		Digest:   f.digest,
		Reason:   reason,
		IssuedAt: issued.Format(time.RFC3339),
		Expires:  expires.Format(time.RFC3339),
	}
}

func (f holdFixture) signEnvelope(t *testing.T, h Hold, signer unitKey) []byte {
	t.Helper()
	raw, err := SignEnvelope(h, signer.signer)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCheckHoldHonoursIndexListingAndSignedHoldFiles(t *testing.T) {
	f := newHoldFixture(t)
	signer := f.repo.targetKeys[0]
	active := f.signEnvelope(t, f.hold("soak pause", f.now.Add(-time.Hour), f.now.Add(time.Hour)), signer)
	otherActive := f.signEnvelope(t, f.hold("a different pause", f.now.Add(-time.Hour), f.now.Add(time.Hour)), signer)
	expired := f.signEnvelope(t, f.hold("over", f.now.Add(-3*time.Hour), f.now.Add(-time.Hour)), signer)
	beyondSevenDays := f.signEnvelope(t, f.hold("too long", f.now.Add(-time.Hour), f.now.Add(MaxHoldDuration)), signer)
	issuedBeyondSkew := f.signEnvelope(t, f.hold("future", f.now.Add(MaxHoldClockSkew+time.Second), f.now.Add(time.Hour)), signer)
	unknownSigner := f.signEnvelope(t, f.hold("forged", f.now.Add(-time.Hour), f.now.Add(time.Hour)), makeEd25519Key(t))
	otherDigestHold := f.hold("other", f.now.Add(-time.Hour), f.now.Add(time.Hour))
	otherDigestHold.Digest = release.Digest("sha256:" + strings.Repeat("e", 64))
	wrongDigest := f.signEnvelope(t, otherDigestHold, signer)
	garbage := []byte("not an envelope")
	oversized := bytes.Repeat([]byte("a"), maxHoldBytes+1)

	cases := []struct {
		name       string
		file       []byte
		listed     []byte
		fetchErr   error
		wantReason Reason
		wantHold   bool
	}{
		{name: "listed active hold matching hash", file: active, listed: active, wantReason: ReasonHeld, wantHold: true},
		{name: "listed hold file missing", listed: active, wantReason: ReasonHeld},
		{name: "listed hold file oversized", file: oversized, listed: active, wantReason: ReasonHeld},
		{name: "listed hold file differs from listed hash", file: otherActive, listed: active, wantReason: ReasonHeld},
		{name: "listed hold expired", file: expired, listed: expired},
		{name: "listed hold longer than seven days", file: beyondSevenDays, listed: beyondSevenDays, wantReason: ReasonHeld},
		{name: "listed hold issued beyond clock skew", file: issuedBeyondSkew, listed: issuedBeyondSkew, wantReason: ReasonHeld},
		{name: "listed hold signed by unknown key", file: unknownSigner, listed: unknownSigner, wantReason: ReasonHeld},
		{name: "listed hold for another digest", file: wrongDigest, listed: wrongDigest, wantReason: ReasonHeld},
		{name: "listed hold not an envelope", file: garbage, listed: garbage, wantReason: ReasonHeld},
		{name: "listed hold fetch fails", listed: active, fetchErr: errRepositoryFetch, wantReason: ReasonRepositoryUnavailable},
		{name: "unlisted and absent", wantReason: ""},
		{name: "unlisted active signed hold", file: active, wantReason: ReasonHeld, wantHold: true},
		{name: "unlisted oversized hold file", file: oversized, wantReason: ReasonHeld},
		{name: "unlisted expired hold", file: expired},
		{name: "unlisted hold longer than seven days", file: beyondSevenDays},
		{name: "unlisted hold issued beyond clock skew", file: issuedBeyondSkew},
		{name: "unlisted hold signed by unknown key", file: unknownSigner},
		{name: "unlisted garbage", file: garbage},
		{name: "unlisted fetch fails", fetchErr: errRepositoryFetch, wantReason: ReasonRepositoryUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			index := HoldsIndex{Schema: CurrentHoldsIndexSchemaVersion, Holds: map[release.Digest]release.Digest{}}
			if tc.listed != nil {
				index.Holds[f.digest] = release.DigestBytes(tc.listed)
			}
			err := checkHold(context.Background(), f.repoServingHold(t, tc.file, tc.fetchErr), f.digest, f.root, index, f.now)
			var ref *RefusalError
			reason, _ := ReasonOf(err)
			if reason != tc.wantReason {
				t.Fatalf("reason = %q, want %q (err %v)", reason, tc.wantReason, err)
			}
			if tc.wantReason == ReasonHeld && asRefusal(err, &ref) && (ref.Hold != nil) != tc.wantHold {
				t.Fatalf("hold populated = %v, want %v", ref.Hold != nil, tc.wantHold)
			}
			if tc.wantReason == ReasonHeld && ref.Digest != f.digest {
				t.Fatalf("held refusal digest = %q, want %q", ref.Digest, f.digest)
			}
		})
	}
}

func asRefusal(err error, target **RefusalError) bool {
	return errors.As(err, target)
}

func (f holdFixture) repoServingHold(t *testing.T, file []byte, fetchErr error) Repository {
	t.Helper()
	if fetchErr != nil {
		return failingRepo{err: fetchErr}
	}
	files := fstest.MapFS{}
	if file != nil {
		p, err := HoldPath(f.digest)
		if err != nil {
			t.Fatal(err)
		}
		files[p] = &fstest.MapFile{Data: file}
	}
	return NewFSRepository(files)
}

func TestVerifyRefusesReleaseWhoseListedHoldFileWasStripped(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	repo := newUnitRepo(t, now)
	tgt := repo.publish(unitManifest(release.ChannelStable, "1.4.2", 8, release.KindFeature), true)
	holdDoc, err := SignHold(Hold{
		Schema:   release.CurrentSchemaVersion,
		Digest:   tgt.Digest(),
		Reason:   "soak pause",
		IssuedAt: now.Add(-time.Hour).Format(time.RFC3339),
		Expires:  now.Add(time.Hour).Format(time.RFC3339),
	}, repo.targetKeys[0].signer)
	if err != nil {
		t.Fatal(err)
	}
	repo.placeListedHold(tgt.Digest(), holdDoc)
	req := Request{PinnedRoot: repo.pinnedRoot, Channel: release.ChannelStable, Now: func() time.Time { return now }}

	_, err = Verify(context.Background(), repo.fsRepo(), req)
	var ref *RefusalError
	if !asRefusal(err, &ref) || ref.Reason != ReasonHeld || ref.Hold == nil || ref.Hold.Reason != "soak pause" {
		t.Fatalf("listed hold present: err = %v, want held with hold populated", err)
	}

	holdPath, err := HoldPath(tgt.Digest())
	if err != nil {
		t.Fatal(err)
	}
	delete(repo.files, holdPath)
	_, err = Verify(context.Background(), repo.fsRepo(), req)
	if !asRefusal(err, &ref) || ref.Reason != ReasonHeld || ref.Hold != nil {
		t.Fatalf("listed hold stripped: err = %v, want held without hold details", err)
	}

	afterExpiry := req
	afterExpiry.Now = func() time.Time { return now.Add(2 * time.Hour) }
	repo.files[holdPath] = holdDoc
	if _, err := Verify(context.Background(), repo.fsRepo(), afterExpiry); err != nil {
		t.Fatalf("listed hold past expiry must not block: %v", err)
	}
}
