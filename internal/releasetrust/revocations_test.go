package releasetrust

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func snapshotListingRevocationsV2(raw []byte, adjust func(*metadata.MetaFiles)) *metadata.Metadata[metadata.SnapshotType] {
	snap := metadata.Snapshot(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	entry := snapshotEntryFor(2, raw)
	if adjust != nil {
		adjust(entry)
	}
	snap.Signed.Meta[RevocationsPath] = entry
	return snap
}

func repoServingRevocations(version int64, raw []byte) Repository {
	return NewFSRepository(fstest.MapFS{RevocationListPath(version): {Data: raw}})
}

func TestLoadRevocationListRefusesEveryListTheSnapshotDoesNotVouchFor(t *testing.T) {
	t.Parallel()
	f := newVersionedFeed(t)
	root, err := metadata.Root().FromBytes(f.pinnedRoot)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(list release.RevocationList, signers ...unitKey) []byte {
		f.writeRevocations(list, signers)
		return f.files[RevocationListPath(list.Version)]
	}
	older := f.files[RevocationListPath(1)]
	valid := sign(f.revocationList(2), f.rootKeys[:2]...)
	otherSignature := sign(f.revocationList(2), f.rootKeys[:2]...)
	halfSigned := sign(f.revocationList(2), f.rootKeys[0])
	expiredList := f.revocationList(2)
	expiredList.Expires = f.now.Add(-time.Minute).Format(time.RFC3339)
	expired := sign(expiredList, f.rootKeys[:2]...)
	flipped := bytes.Clone(valid)
	flipped[len(flipped)-1] ^= 1
	conflicting := f.revocationList(2, release.Revocation{
		Digest: release.Digest("sha256:" + strings.Repeat("a", 64)), MinReplacementSequence: 1, Reason: "bad", RevokedAt: f.now.Format(time.RFC3339),
	})
	entry := func(adjust func(*metadata.MetaFiles)) *metadata.Metadata[metadata.SnapshotType] {
		return snapshotListingRevocationsV2(valid, adjust)
	}
	topLevelOnly := NewFSRepository(fstest.MapFS{RevocationsPath: {Data: valid}})

	cases := []struct {
		name       string
		snapshot   *metadata.Metadata[metadata.SnapshotType]
		repo       Repository
		vreq       validatedRequest
		wantReason Reason
		wantDetail string
	}{
		{name: "valid", snapshot: entry(nil), repo: repoServingRevocations(2, valid)},
		{name: "nil snapshot", repo: repoServingRevocations(2, valid), wantReason: ReasonInvalidRevocationList, wantDetail: "snapshot does not list revocations.json"},
		{name: "snapshot without an entry", snapshot: metadata.Snapshot(), repo: repoServingRevocations(2, valid), wantReason: ReasonInvalidRevocationList, wantDetail: "snapshot does not list revocations.json"},
		{name: "entry version below 1", snapshot: entry(func(m *metadata.MetaFiles) { m.Version = 0 }), repo: repoServingRevocations(0, valid), wantReason: ReasonInvalidRevocationList, wantDetail: "must be at least 1"},
		{name: "entry without length", snapshot: entry(func(m *metadata.MetaFiles) { m.Length = 0 }), repo: repoServingRevocations(2, valid), wantReason: ReasonInvalidRevocationList, wantDetail: "must be within"},
		{name: "entry length above cap", snapshot: entry(func(m *metadata.MetaFiles) { m.Length = maxRevocationBytes + 1 }), repo: repoServingRevocations(2, valid), wantReason: ReasonInvalidRevocationList, wantDetail: "must be within"},
		{name: "entry without sha256", snapshot: entry(func(m *metadata.MetaFiles) { m.Hashes = metadata.Hashes{"sha512": make([]byte, 64)} }), repo: repoServingRevocations(2, valid), wantReason: ReasonInvalidRevocationList, wantDetail: "without a sha256 hash"},
		{name: "entry with a short sha256", snapshot: entry(func(m *metadata.MetaFiles) { m.Hashes[release.HashSHA256] = []byte{1} }), repo: repoServingRevocations(2, valid), wantReason: ReasonInvalidRevocationList, wantDetail: "without a sha256 hash"},
		{name: "copy missing beside the top-level file", snapshot: entry(nil), repo: topLevelOnly, wantReason: ReasonInvalidRevocationList, wantDetail: "missing or oversized"},
		{name: "copy oversized", snapshot: entry(nil), repo: repoServingRevocations(2, bytes.Repeat([]byte(" "), maxRevocationBytes+1)), wantReason: ReasonInvalidRevocationList, wantDetail: "missing or oversized"},
		{name: "copy length differs", snapshot: entry(nil), repo: repoServingRevocations(2, append(bytes.Clone(valid), ' ')), wantReason: ReasonInvalidRevocationList, wantDetail: "does not match snapshot length"},
		{name: "copy hash differs at the same length", snapshot: entry(nil), repo: repoServingRevocations(2, flipped), wantReason: ReasonInvalidRevocationList, wantDetail: "do not match snapshot sha256"},
		{name: "older signed list", snapshot: entry(nil), repo: repoServingRevocations(2, older), wantReason: ReasonInvalidRevocationList, wantDetail: "match snapshot"},
		{name: "same list under other signatures", snapshot: entry(nil), repo: repoServingRevocations(2, otherSignature), wantReason: ReasonInvalidRevocationList, wantDetail: "match snapshot"},
		{name: "list version differs from the entry", snapshot: snapshotListingRevocationsV2(older, nil), repo: repoServingRevocations(2, older), wantReason: ReasonInvalidRevocationList, wantDetail: "revocation list version 1 does not match snapshot entry version 2"},
		{name: "listed list lacks a root signature", snapshot: snapshotListingRevocationsV2(halfSigned, nil), repo: repoServingRevocations(2, halfSigned), wantReason: ReasonInvalidRevocationList, wantDetail: "verify revocation list"},
		{name: "listed list is malformed", snapshot: snapshotListingRevocationsV2([]byte("{}"), nil), repo: repoServingRevocations(2, []byte("{}")), wantReason: ReasonInvalidRevocationList, wantDetail: "verify revocation list"},
		{name: "listed list is expired", snapshot: snapshotListingRevocationsV2(expired, nil), repo: repoServingRevocations(2, expired), wantReason: ReasonStale, wantDetail: "expired"},
		{name: "listed list is below the floor", snapshot: entry(nil), repo: repoServingRevocations(2, valid), vreq: validatedRequest{floor: MetadataVersions{Revocations: 3}}, wantReason: ReasonInvalidRevocationList, wantDetail: "below recorded version 3"},
		{name: "listed list conflicts with the accepted one", snapshot: entry(nil), repo: repoServingRevocations(2, valid), vreq: validatedRequest{state: State{RevocationList: &conflicting}}, wantReason: ReasonInvalidRevocationList, wantDetail: "replay or conflict"},
		{name: "repository fetch fails", snapshot: entry(nil), repo: failingRepo{err: errRepositoryFetch}, wantReason: ReasonRepositoryUnavailable, wantDetail: "fetch revocation list"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			vreq := tc.vreq
			vreq.now = f.now
			list, err := loadRevocationList(context.Background(), tc.repo, trustContext{root: root, snapshot: tc.snapshot}, vreq)
			if reason, _ := ReasonOf(err); reason != tc.wantReason {
				t.Fatalf("reason = %q, want %q (err %v)", reason, tc.wantReason, err)
			}
			if err != nil && !strings.Contains(err.Error(), tc.wantDetail) {
				t.Fatalf("err = %v, want it to say %q", err, tc.wantDetail)
			}
			if err == nil && list.Version != 2 {
				t.Fatalf("list version = %d, want 2", list.Version)
			}
		})
	}
}
