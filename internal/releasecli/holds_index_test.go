package releasecli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func addSampleReleaseForHoldsTest(t *testing.T, f *stagingFixture, version string, seq int64, imgHex string) AddReleaseResult {
	t.Helper()
	t1, err := f.opener.OpenSigner(f.targSpecs[0])
	if err != nil {
		t.Fatalf("open T1: %v", err)
	}
	defer func() { _ = t1.Close() }()
	t2, err := f.opener.OpenSigner(f.targSpecs[1])
	if err != nil {
		t.Fatalf("open T2: %v", err)
	}
	defer func() { _ = t2.Close() }()

	raw := sampleManifestBytes(t, version, seq, imgHex)
	res, err := AddRelease(context.Background(), AddReleaseOptions{
		RepoDir:      f.repoDir,
		RawManifest:  raw,
		SigsumSubmit: f.sigsumLog,
		SigsumSigner: f.sigsumLog.submitSigner,
		Signers:      []Signer{t1, t2},
		Now:          f.now,
	})
	if err != nil {
		t.Fatalf("AddRelease %s: %v", version, err)
	}
	return res
}

func signHoldForTest(t *testing.T, f *stagingFixture, digest release.Digest, reason string, expiresDays int, now time.Time) HoldResult {
	t.Helper()
	t1, err := f.opener.OpenSigner(f.targSpecs[0])
	if err != nil {
		t.Fatalf("open T1: %v", err)
	}
	defer func() { _ = t1.Close() }()
	res, err := SignHold(HoldOptions{
		RepoDir:     f.repoDir,
		Digest:      digest,
		Reason:      reason,
		Signer:      t1,
		ExpiresDays: expiresDays,
		Now:         now,
	})
	if err != nil {
		t.Fatalf("SignHold: %v", err)
	}
	return res
}

func assertNoUnversionedHoldsIndex(t *testing.T, repoDir string) {
	t.Helper()
	unversioned := filepath.Join(metadataDir(repoDir), HoldsIndexMetaKey)
	if _, err := os.Stat(unversioned); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no unversioned %s, got stat err=%v", unversioned, err)
	}
	inHolds := filepath.Join(holdsDir(repoDir), HoldsIndexMetaKey)
	if _, err := os.Stat(inHolds); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no holds index inside holds/, got stat err=%v", err)
	}
}

func assertSnapshotHoldsIndexMeta(t *testing.T, repoDir string, snapVer int64, wantRaw []byte) {
	t.Helper()
	snapPath := filepath.Join(metadataDir(repoDir), fmt.Sprintf("%d.snapshot.json", snapVer))
	snap, err := metadata.Snapshot().FromFile(snapPath)
	if err != nil {
		t.Fatalf("load snapshot v%d: %v", snapVer, err)
	}
	meta := snap.Signed.Meta[HoldsIndexMetaKey]
	if meta == nil {
		t.Fatalf("snapshot v%d missing %s meta entry", snapVer, HoldsIndexMetaKey)
	}
	if meta.Version != snapVer {
		t.Fatalf("meta version = %d, want %d", meta.Version, snapVer)
	}
	if meta.Length != int64(len(wantRaw)) {
		t.Fatalf("meta length = %d, want %d", meta.Length, len(wantRaw))
	}
	wantSum := sha256.Sum256(wantRaw)
	if !bytes.Equal(meta.Hashes["sha256"], wantSum[:]) {
		t.Fatalf("meta sha256 mismatch: got %x, want %x", meta.Hashes["sha256"], wantSum)
	}
	gotRaw, err := os.ReadFile(holdsIndexPath(repoDir, snapVer))
	if err != nil {
		t.Fatalf("read holds index v%d: %v", snapVer, err)
	}
	if !bytes.Equal(gotRaw, wantRaw) {
		t.Fatalf("holds index bytes = %q, want %q", gotRaw, wantRaw)
	}
	assertNoUnversionedHoldsIndex(t, repoDir)
}

func resignCustomSnapshotAndTimestamp(t *testing.T, f *stagingFixture, mutate func(*metadata.Metadata[metadata.SnapshotType])) int64 {
	t.Helper()
	targets, targetsBytes, err := loadLatestTargetsWithBytes(f.repoDir)
	if err != nil {
		t.Fatalf("load targets: %v", err)
	}
	snap := metadata.Snapshot(f.now.AddDate(0, 0, DefaultSnapshotExpiryDays))
	snap.Signed.Version = latestMetadataVersion(f.repoDir, metadata.SNAPSHOT) + 1
	snap.Signed.Meta["targets.json"] = metaFilesForBytes(targets.Signed.Version, targetsBytes)
	list, err := readRevocationsFile(f.repoDir)
	if err != nil {
		t.Fatalf("read revocations: %v", err)
	}
	snap.Signed.Meta[RevocationsMetaKey] = metaFilesForBytes(list.version(), list.raw)
	if err := writeRepoFile(versionedRevocationsPath(f.repoDir, list.version()), list.raw); err != nil {
		t.Fatalf("write versioned revocations: %v", err)
	}
	mutate(snap)

	snapSigner, err := f.opener.OpenSigner(f.snapFile)
	if err != nil {
		t.Fatalf("open snap signer: %v", err)
	}
	defer func() { _ = snapSigner.Close() }()
	if err := signMetadataWith(snap, snapSigner); err != nil {
		t.Fatalf("sign custom snapshot: %v", err)
	}
	if _, _, err := writeVersionedMetadata(f.repoDir, metadata.SNAPSHOT, snap.Signed.Version, snap); err != nil {
		t.Fatalf("write custom snapshot: %v", err)
	}

	tsSigner, err := f.opener.OpenSigner(f.tsFile)
	if err != nil {
		t.Fatalf("open ts signer: %v", err)
	}
	defer func() { _ = tsSigner.Close() }()
	_, snapBytes, err := loadLatestSnapshotWithBytes(f.repoDir)
	if err != nil {
		t.Fatalf("read custom snapshot: %v", err)
	}
	ts := buildNextTimestamp(SignRoleOptions{RepoDir: f.repoDir, Now: f.now}, snap.Signed.Version, snapBytes)
	if err := signMetadataWith(ts, tsSigner); err != nil {
		t.Fatalf("sign timestamp: %v", err)
	}
	if err := writeTimestampMetadata(filepath.Join(metadataDir(f.repoDir), "timestamp.json"), ts); err != nil {
		t.Fatalf("write timestamp: %v", err)
	}
	return snap.Signed.Version
}

func TestSignSnapshotWritesEmptyHoldsIndexWhenHoldsAbsentOrEmpty(t *testing.T) {
	f := newStagingFixture(t)
	initSignedStagingRepo(t, f)
	addSampleReleaseForHoldsTest(t, f, "1.4.0", 10, "1111111111111111111111111111111111111111111111111111111111111111")

	if err := os.RemoveAll(holdsDir(f.repoDir)); err != nil {
		t.Fatalf("remove holds dir: %v", err)
	}
	signOnlineRoles(t, f, f.now)
	assertSnapshotHoldsIndexMeta(t, f.repoDir, 1, []byte(`{"schema":1,"holds":{}}`))
	vr, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now})
	if err != nil {
		t.Fatalf("VerifyRepo with absent holds dir: %v", err)
	}
	if len(vr.ActiveHolds) != 0 {
		t.Fatalf("want 0 active holds, got %d", len(vr.ActiveHolds))
	}

	if err := os.MkdirAll(holdsDir(f.repoDir), 0o750); err != nil {
		t.Fatalf("mkdir holds dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(holdsDir(f.repoDir), "README.txt"), []byte("ignore me"), 0o600); err != nil {
		t.Fatalf("write non-json file: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(holdsDir(f.repoDir), "subdir"), 0o750); err != nil {
		t.Fatalf("mkdir subdir: %v", err)
	}
	signOnlineRoles(t, f, f.now)
	assertSnapshotHoldsIndexMeta(t, f.repoDir, 2, []byte(`{"schema":1,"holds":{}}`))
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); err != nil {
		t.Fatalf("VerifyRepo with empty holds dir: %v", err)
	}
}

func TestSignSnapshotWritesDeterministicSortedActiveHoldsIndex(t *testing.T) {
	f := newStagingFixture(t)
	initSignedStagingRepo(t, f)
	r1 := addSampleReleaseForHoldsTest(t, f, "1.4.0", 10, "1111111111111111111111111111111111111111111111111111111111111111")
	r2 := addSampleReleaseForHoldsTest(t, f, "1.4.1", 11, "2222222222222222222222222222222222222222222222222222222222222222")

	h1 := signHoldForTest(t, f, r1.ManifestDigest, "hold one", 7, f.now)
	h1Raw, err := os.ReadFile(h1.Path)
	if err != nil {
		t.Fatalf("read hold 1: %v", err)
	}
	h1Sum := release.DigestBytes(h1Raw)
	signOnlineRoles(t, f, f.now)

	wantSingle := fmt.Sprintf(`{"schema":1,"holds":{%q:%q}}`, r1.ManifestDigest, h1Sum)
	assertSnapshotHoldsIndexMeta(t, f.repoDir, 1, []byte(wantSingle))
	vr1, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now})
	if err != nil {
		t.Fatalf("VerifyRepo single hold: %v", err)
	}
	if len(vr1.ActiveHolds) != 1 || vr1.ActiveHolds[0].Digest != r1.ManifestDigest {
		t.Fatalf("unexpected active holds: %+v", vr1.ActiveHolds)
	}

	h2 := signHoldForTest(t, f, r2.ManifestDigest, "hold two", 7, f.now)
	h2Raw, err := os.ReadFile(h2.Path)
	if err != nil {
		t.Fatalf("read hold 2: %v", err)
	}
	h2Sum := release.DigestBytes(h2Raw)
	signOnlineRoles(t, f, f.now)

	firstKey, firstVal := r1.ManifestDigest, h1Sum
	secondKey, secondVal := r2.ManifestDigest, h2Sum
	if firstKey > secondKey {
		firstKey, firstVal, secondKey, secondVal = secondKey, secondVal, firstKey, firstVal
	}
	wantMulti := fmt.Sprintf(`{"schema":1,"holds":{%q:%q,%q:%q}}`, firstKey, firstVal, secondKey, secondVal)
	assertSnapshotHoldsIndexMeta(t, f.repoDir, 2, []byte(wantMulti))

	idx := HoldsIndex{
		Schema: CurrentHoldsIndexSchemaVersion,
		Holds: map[release.Digest]release.Digest{
			r1.ManifestDigest: h1Sum,
			r2.ManifestDigest: h2Sum,
		},
	}
	for range 5 {
		enc, err := EncodeHoldsIndex(idx)
		if err != nil {
			t.Fatalf("EncodeHoldsIndex: %v", err)
		}
		if string(enc) != wantMulti {
			t.Fatalf("non-deterministic encode: got %s, want %s", enc, wantMulti)
		}
	}

	vr2, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now})
	if err != nil {
		t.Fatalf("VerifyRepo multiple holds: %v", err)
	}
	if len(vr2.ActiveHolds) != 2 {
		t.Fatalf("want 2 active holds, got %d", len(vr2.ActiveHolds))
	}
}

func TestSignSnapshotOmitsExpiredHoldsWithoutDeletingFiles(t *testing.T) {
	f := newStagingFixture(t)
	initSignedStagingRepo(t, f)
	r1 := addSampleReleaseForHoldsTest(t, f, "1.4.0", 10, "1111111111111111111111111111111111111111111111111111111111111111")
	r2 := addSampleReleaseForHoldsTest(t, f, "1.4.1", 11, "2222222222222222222222222222222222222222222222222222222222222222")

	expiredHold := signHoldForTest(t, f, r1.ManifestDigest, "expired hold", 1, f.now.AddDate(0, 0, -5))
	signOnlineRoles(t, f, f.now)
	assertSnapshotHoldsIndexMeta(t, f.repoDir, 1, []byte(`{"schema":1,"holds":{}}`))
	if _, err := os.Stat(expiredHold.Path); err != nil {
		t.Fatalf("expired hold file must not be deleted: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); err != nil {
		t.Fatalf("VerifyRepo with only expired hold: %v", err)
	}

	activeHold := signHoldForTest(t, f, r2.ManifestDigest, "active hold", 7, f.now)
	activeRaw, err := os.ReadFile(activeHold.Path)
	if err != nil {
		t.Fatalf("read active hold: %v", err)
	}
	signOnlineRoles(t, f, f.now)
	wantMixed := fmt.Sprintf(`{"schema":1,"holds":{%q:%q}}`, r2.ManifestDigest, release.DigestBytes(activeRaw))
	assertSnapshotHoldsIndexMeta(t, f.repoDir, 2, []byte(wantMixed))
	vr, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now})
	if err != nil {
		t.Fatalf("VerifyRepo with active+expired mix: %v", err)
	}
	if len(vr.ActiveHolds) != 1 || vr.ActiveHolds[0].Digest != r2.ManifestDigest {
		t.Fatalf("expected only active hold, got %+v", vr.ActiveHolds)
	}
}

func TestSignSnapshotRefusesInvalidOrForgedHoldFiles(t *testing.T) {
	f := newStagingFixture(t)
	initSignedStagingRepo(t, f)
	r1 := addSampleReleaseForHoldsTest(t, f, "1.4.0", 10, "1111111111111111111111111111111111111111111111111111111111111111")

	snapSigner, err := f.opener.OpenSigner(f.snapFile)
	if err != nil {
		t.Fatalf("open snap signer: %v", err)
	}
	defer func() { _ = snapSigner.Close() }()

	forgedHold := Hold{
		Schema:   CurrentHoldSchemaVersion,
		Digest:   r1.ManifestDigest,
		Reason:   "forged by snapshot key",
		IssuedAt: f.now.Format(time.RFC3339),
		Expires:  f.now.AddDate(0, 0, 7).Format(time.RFC3339),
	}
	forgedSig, err := SignCanonical(forgedHold, snapSigner)
	if err != nil {
		t.Fatalf("sign forged hold: %v", err)
	}
	forgedPath := holdFilePath(f.repoDir, r1.ManifestDigest)
	if err := writeJSONPretty(forgedPath, HoldEnvelope{Signed: forgedHold, Signatures: []metadata.Signature{forgedSig}}); err != nil {
		t.Fatalf("write forged hold: %v", err)
	}

	if _, err := SignRole(SignRoleOptions{RepoDir: f.repoDir, Role: metadata.SNAPSHOT, Signer: snapSigner, Now: f.now}); !errors.Is(err, ErrInvalidHold) {
		t.Fatalf("expected ErrInvalidHold for forged hold, got %v", err)
	}
	if _, err := os.Stat(holdsIndexPath(f.repoDir, 1)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no holds index written on sign snapshot refusal, got err=%v", err)
	}

	if err := os.WriteFile(forgedPath, []byte(`not-json`), 0o600); err != nil {
		t.Fatalf("write malformed hold: %v", err)
	}
	if _, err := SignRole(SignRoleOptions{RepoDir: f.repoDir, Role: metadata.SNAPSHOT, Signer: snapSigner, Now: f.now}); !errors.Is(err, ErrInvalidHold) {
		t.Fatalf("expected ErrInvalidHold for malformed hold, got %v", err)
	}
	_ = os.Remove(forgedPath)

	validHold := signHoldForTest(t, f, r1.ManifestDigest, "valid", 7, f.now)
	misnamed := filepath.Join(holdsDir(f.repoDir), "0000000000000000000000000000000000000000000000000000000000000000.json")
	if err := os.Rename(validHold.Path, misnamed); err != nil {
		t.Fatalf("rename hold: %v", err)
	}
	if _, err := SignRole(SignRoleOptions{RepoDir: f.repoDir, Role: metadata.SNAPSHOT, Signer: snapSigner, Now: f.now}); !errors.Is(err, ErrInvalidHold) {
		t.Fatalf("expected ErrInvalidHold for misnamed hold, got %v", err)
	}
}

func TestParseAndEncodeHoldsIndexValidation(t *testing.T) {
	validDigestA := release.Digest("sha256:1111111111111111111111111111111111111111111111111111111111111111")
	validDigestB := release.Digest("sha256:2222222222222222222222222222222222222222222222222222222222222222")
	validDigestC := release.Digest("sha256:3333333333333333333333333333333333333333333333333333333333333333")

	if _, err := EncodeHoldsIndex(HoldsIndex{Schema: 1, Holds: nil}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("EncodeHoldsIndex nil map: got %v, want ErrInvalidHoldsIndex", err)
	}
	if _, err := EncodeHoldsIndex(HoldsIndex{Schema: 2, Holds: map[release.Digest]release.Digest{}}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("EncodeHoldsIndex bad schema: got %v, want ErrInvalidHoldsIndex", err)
	}

	invalidInputs := []struct {
		name string
		raw  string
	}{
		{"empty", ``},
		{"truncated", `{"schema":1`},
		{"null", `null`},
		{"array", `[1,2]`},
		{"array with bad nested", `[{"a":1,"a":2}]`},
		{"bad schema 0", `{"schema":0,"holds":{}}`},
		{"bad schema 2", `{"schema":2,"holds":{}}`},
		{"missing holds", `{"schema":1}`},
		{"null holds", `{"schema":1,"holds":null}`},
		{"holds as array", `{"schema":1,"holds":[]}`},
		{"unknown field expires", `{"schema":1,"holds":{},"expires":"2026-12-31T00:00:00Z"}`},
		{"wrong case field", `{"Schema":1,"holds":{}}`},
		{"trailing data", `{"schema":1,"holds":{}} {}`},
		{"duplicate top key", `{"schema":1,"schema":1,"holds":{}}`},
		{"duplicate holds key", fmt.Sprintf(`{"schema":1,"holds":{%q:%q,%q:%q}}`, validDigestA, validDigestB, validDigestA, validDigestC)},
		{"invalid manifest digest", fmt.Sprintf(`{"schema":1,"holds":{"not-a-digest":%q}}`, validDigestB)},
		{"invalid hold digest", fmt.Sprintf(`{"schema":1,"holds":{%q:"not-a-digest"}}`, validDigestA)},
		{"null hold digest", fmt.Sprintf(`{"schema":1,"holds":{%q:null}}`, validDigestA)},
		{"numeric schema mismatch", `{"schema":"1","holds":{}}`},
	}
	for _, tc := range invalidInputs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseHoldsIndex([]byte(tc.raw)); !errors.Is(err, ErrInvalidHoldsIndex) {
				t.Fatalf("ParseHoldsIndex(%s) = %v, want ErrInvalidHoldsIndex", tc.name, err)
			}
		})
	}
}

func TestVerifyRepoHoldsIndexMetadataAndIntegrityRefusals(t *testing.T) {
	f := newStagingFixture(t)
	initSignedStagingRepo(t, f)
	addSampleReleaseForHoldsTest(t, f, "1.4.0", 10, "1111111111111111111111111111111111111111111111111111111111111111")

	resignCustomSnapshotAndTimestamp(t, f, func(_ *metadata.Metadata[metadata.SnapshotType]) {})
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("missing holds-index.json meta: got %v, want ErrInvalidHoldsIndex", err)
	}

	emptyBytes := []byte(`{"schema":1,"holds":{}}`)
	emptySum := sha256.Sum256(emptyBytes)

	v2 := resignCustomSnapshotAndTimestamp(t, f, func(s *metadata.Metadata[metadata.SnapshotType]) {
		s.Signed.Meta[HoldsIndexMetaKey] = &metadata.MetaFiles{
			Version: s.Signed.Version - 1,
			Length:  int64(len(emptyBytes)),
			Hashes:  metadata.Hashes{"sha256": metadata.HexBytes(emptySum[:])},
		}
	})
	_ = writeRepoFile(holdsIndexPath(f.repoDir, v2-1), emptyBytes)
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("meta version mismatch: got %v, want ErrInvalidHoldsIndex", err)
	}

	resignCustomSnapshotAndTimestamp(t, f, func(s *metadata.Metadata[metadata.SnapshotType]) {
		s.Signed.Meta[HoldsIndexMetaKey] = &metadata.MetaFiles{
			Version: s.Signed.Version,
			Length:  0,
			Hashes:  metadata.Hashes{"sha256": metadata.HexBytes(emptySum[:])},
		}
	})
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("zero length meta: got %v, want ErrInvalidHoldsIndex", err)
	}

	resignCustomSnapshotAndTimestamp(t, f, func(s *metadata.Metadata[metadata.SnapshotType]) {
		s.Signed.Meta[HoldsIndexMetaKey] = &metadata.MetaFiles{
			Version: s.Signed.Version,
			Length:  int64(len(emptyBytes)),
			Hashes:  metadata.Hashes{"sha256": metadata.HexBytes([]byte{1, 2, 3})},
		}
	})
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("short sha256 meta: got %v, want ErrInvalidHoldsIndex", err)
	}

	v5 := resignCustomSnapshotAndTimestamp(t, f, func(s *metadata.Metadata[metadata.SnapshotType]) {
		s.Signed.Meta[HoldsIndexMetaKey] = metaFilesForBytes(s.Signed.Version, emptyBytes)
	})
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("missing index file: got %v, want ErrInvalidHoldsIndex", err)
	}

	if err := writeRepoFile(holdsIndexPath(f.repoDir, v5), append(bytes.Clone(emptyBytes), ' ')); err != nil {
		t.Fatalf("write wrong-length index: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("length mismatch: got %v, want ErrInvalidHoldsIndex", err)
	}

	sameLenTampered := []byte(`{"schema":2,"holds":{}}`)
	if len(sameLenTampered) != len(emptyBytes) {
		t.Fatalf("test setup bug: lengths differ")
	}
	if err := writeRepoFile(holdsIndexPath(f.repoDir, v5), sameLenTampered); err != nil {
		t.Fatalf("write same-len tampered index: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("sha256 mismatch: got %v, want ErrInvalidHoldsIndex", err)
	}

	badJSON := []byte(`{"schema":2,"holds":{}}`)
	v6 := resignCustomSnapshotAndTimestamp(t, f, func(s *metadata.Metadata[metadata.SnapshotType]) {
		s.Signed.Meta[HoldsIndexMetaKey] = metaFilesForBytes(s.Signed.Version, badJSON)
	})
	if err := writeRepoFile(holdsIndexPath(f.repoDir, v6), badJSON); err != nil {
		t.Fatalf("write bad schema index: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("invalid index JSON: got %v, want ErrInvalidHoldsIndex", err)
	}
}

func TestVerifyRepoHoldsIndexBidirectionalMatchRefusals(t *testing.T) {
	f := newStagingFixture(t)
	initSignedStagingRepo(t, f)
	r1 := addSampleReleaseForHoldsTest(t, f, "1.4.0", 10, "1111111111111111111111111111111111111111111111111111111111111111")
	r2 := addSampleReleaseForHoldsTest(t, f, "1.4.1", 11, "2222222222222222222222222222222222222222222222222222222222222222")

	h1 := signHoldForTest(t, f, r1.ManifestDigest, "initial hold", 2, f.now)
	h1Saved, err := os.ReadFile(h1.Path)
	if err != nil {
		t.Fatalf("read hold 1: %v", err)
	}
	signOnlineRoles(t, f, f.now)
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); err != nil {
		t.Fatalf("VerifyRepo baseline: %v", err)
	}

	if err := os.Remove(h1.Path); err != nil {
		t.Fatalf("delete hold 1: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("deleted hold file: got %v, want ErrInvalidHoldsIndex", err)
	}

	if err := os.RemoveAll(holdsDir(f.repoDir)); err != nil {
		t.Fatalf("remove holds dir: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("removed holds dir: got %v, want ErrInvalidHoldsIndex", err)
	}

	if err := writeRepoFile(h1.Path, h1Saved); err != nil {
		t.Fatalf("restore hold 1: %v", err)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); err != nil {
		t.Fatalf("VerifyRepo after restore: %v", err)
	}

	afterHoldExpiry := f.now.AddDate(0, 0, 3)
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: afterHoldExpiry}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("expired hold still listed in index: got %v, want ErrInvalidHoldsIndex", err)
	}

	signHoldForTest(t, f, r1.ManifestDigest, "replaced hold reason", 2, f.now)
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("replaced hold bytes hash mismatch: got %v, want ErrInvalidHoldsIndex", err)
	}

	if err := writeRepoFile(h1.Path, h1Saved); err != nil {
		t.Fatalf("restore hold 1 again: %v", err)
	}
	signHoldForTest(t, f, r2.ManifestDigest, "unlisted second hold", 7, f.now)
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); !errors.Is(err, ErrInvalidHoldsIndex) {
		t.Fatalf("unlisted active hold: got %v, want ErrInvalidHoldsIndex", err)
	}
}

func TestHoldsIndexGoTUFClientCompatibilityAndLegacyUpgrade(t *testing.T) {
	f := newStagingFixture(t)
	initSignedStagingRepo(t, f)
	r1 := addSampleReleaseForHoldsTest(t, f, "1.4.0", 10, "1111111111111111111111111111111111111111111111111111111111111111")
	r2 := addSampleReleaseForHoldsTest(t, f, "1.4.1", 11, "2222222222222222222222222222222222222222222222222222222222222222")

	pinnedRoot, err := os.ReadFile(filepath.Join(metadataDir(f.repoDir), "1.root.json"))
	if err != nil {
		t.Fatalf("read pinned root: %v", err)
	}
	verifyWithClientErr := func(state releasetrust.State) (releasetrust.Result, error) {
		t.Helper()
		return releasetrust.Verify(context.Background(), releasetrust.NewFSRepository(os.DirFS(f.repoDir)), releasetrust.Request{
			PinnedRoot:     pinnedRoot,
			MinSequence:    1,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.0",
			State:          state,
			Now:            func() time.Time { return f.now },
		})
	}
	verifyWithClient := func(state releasetrust.State) releasetrust.Result {
		t.Helper()
		res, err := verifyWithClientErr(state)
		if err != nil {
			t.Fatalf("releasetrust.Verify: %v", err)
		}
		if res.SameMinor == nil || res.SameMinor.Manifest.Version != "1.4.1" {
			t.Fatalf("expected 1.4.1 candidate, got %+v", res.SameMinor)
		}
		return res
	}

	v1 := resignCustomSnapshotAndTimestamp(t, f, func(s *metadata.Metadata[metadata.SnapshotType]) {
		delete(s.Signed.Meta, RevocationsMetaKey)
	})
	if v1 != 1 {
		t.Fatalf("expected legacy snapshot v1, got v%d", v1)
	}
	persistedAtLegacySnapshot := stateVerifierPersistedAtLegacySnapshot(t, f.repoDir, v1)
	_, legacyErr := verifyWithClientErr(persistedAtLegacySnapshot)
	assertRefusalReason(t, legacyErr, releasetrust.ReasonInvalidHoldsIndex)

	signOnlineRoles(t, f, f.now)
	assertSnapshotHoldsIndexMeta(t, f.repoDir, 2, []byte(`{"schema":1,"holds":{}}`))
	v2Res := verifyWithClient(persistedAtLegacySnapshot)
	_ = verifyWithClient(releasetrust.State{})

	signHoldForTest(t, f, r1.ManifestDigest, "hold old release only", 7, f.now)
	signOnlineRoles(t, f, f.now)
	v3IndexRaw, err := os.ReadFile(holdsIndexPath(f.repoDir, 3))
	if err != nil {
		t.Fatalf("read v3 holds index: %v", err)
	}
	if !strings.Contains(string(v3IndexRaw), string(r1.ManifestDigest)) || strings.Contains(string(v3IndexRaw), string(r2.ManifestDigest)) {
		t.Fatalf("unexpected v3 holds index: %s", v3IndexRaw)
	}
	_ = verifyWithClient(v2Res.State)
	_ = verifyWithClient(releasetrust.State{})
}

func stateVerifierPersistedAtLegacySnapshot(t *testing.T, repoDir string, snapshotVersion int64) releasetrust.State {
	t.Helper()
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(metadataDir(repoDir), name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return raw
	}
	_, targetsBytes, err := loadLatestTargetsWithBytes(repoDir)
	if err != nil {
		t.Fatalf("load targets: %v", err)
	}
	return releasetrust.State{
		Root:      read("1.root.json"),
		Timestamp: read("timestamp.json"),
		Snapshot:  read(fmt.Sprintf("%d.snapshot.json", snapshotVersion)),
		Targets:   targetsBytes,
	}
}
