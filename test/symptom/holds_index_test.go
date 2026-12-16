package symptom

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/allodium-co/dataplane/internal/releasecli"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

func TestReleaseCLISnapshotHoldsIndexDetectsDroppedAndUnlistedHoldsAndPassesGoTUFClient(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	h := newCLIFeedHarness(t, now)

	m1 := sampleManifest("1.4.0", 10, releasetrust.UpdaterVersion)
	d1 := h.publish(m1)

	assertHoldsIndexSnapshotFile(t, h.repoDir, 1, []byte(`{"schema":1,"holds":{}}`))
	h.verifyRepo()

	h1Res := signSymptomHold(t, h, d1, "investigating regression in 1.4.0")
	h1Raw, err := os.ReadFile(h1Res.Path)
	if err != nil {
		t.Fatalf("read hold v1: %v", err)
	}
	h1Sum := release.DigestBytes(h1Raw)
	signSymptomOnlineRoles(t, h)

	wantV2 := fmt.Sprintf(`{"schema":1,"holds":{%q:%q}}`, d1, h1Sum)
	assertHoldsIndexSnapshotFile(t, h.repoDir, 2, []byte(wantV2))
	h.verifyRepo()

	if err := os.Remove(h1Res.Path); err != nil {
		t.Fatalf("drop hold file: %v", err)
	}
	if _, err := releasecli.VerifyRepo(releasecli.VerifyOptions{RepoDir: h.repoDir, Now: h.now}); err == nil {
		t.Fatal("expected VerifyRepo to refuse repository after hold file was dropped")
	}

	if err := os.WriteFile(h1Res.Path, h1Raw, 0o600); err != nil { //nolint:gosec // G703: test writes inside TempDir
		t.Fatalf("restore hold file: %v", err)
	}
	h.verifyRepo()

	m2 := sampleManifest("1.4.1", 11, releasetrust.UpdaterVersion)
	d2 := addSymptomReleaseOnly(t, h, m2)
	h2Res := signSymptomHold(t, h, d2, "investigating regression in 1.4.1")
	h2Raw, err := os.ReadFile(h2Res.Path)
	if err != nil {
		t.Fatalf("read hold v2: %v", err)
	}
	h2Sum := release.DigestBytes(h2Raw)

	if _, err := releasecli.VerifyRepo(releasecli.VerifyOptions{RepoDir: h.repoDir, Now: h.now}); err == nil {
		t.Fatal("expected VerifyRepo to refuse unlisted active hold before snapshot re-sign")
	}

	signSymptomOnlineRoles(t, h)
	firstKey, firstVal := d1, h1Sum
	secondKey, secondVal := d2, h2Sum
	if firstKey > secondKey {
		firstKey, firstVal, secondKey, secondVal = secondKey, secondVal, firstKey, firstVal
	}
	wantV3 := fmt.Sprintf(`{"schema":1,"holds":{%q:%q,%q:%q}}`, firstKey, firstVal, secondKey, secondVal)
	assertHoldsIndexSnapshotFile(t, h.repoDir, 3, []byte(wantV3))
	h.verifyRepo()

	m3 := sampleManifest("1.4.2", 12, releasetrust.UpdaterVersion)
	h.publish(m3)
	h.verifyRepo()

	freshRes := h.verifyOK(h.requestFor("1.4.0", releasetrust.State{}))
	assertCandidateSlot(t, "fresh go-tuf client with holds-index.json", freshRes.SameMinor, "1.4.2", 12)

	verifyLegacySnapshotUpgradeToHoldsIndex(t, now)
}

func verifyLegacySnapshotUpgradeToHoldsIndex(t *testing.T, now time.Time) {
	t.Helper()
	legacy := newCLIFeedHarness(t, now)
	m1 := sampleManifest("1.4.0", 10, releasetrust.UpdaterVersion)
	m2 := sampleManifest("1.4.1", 11, releasetrust.UpdaterVersion)
	d1 := addSymptomReleaseOnly(t, legacy, m1)
	addSymptomReleaseOnly(t, legacy, m2)

	writeLegacySnapshotV1(t, legacy)
	persistedAtLegacySnapshot := stateVerifierPersistedAtLegacySnapshotV1(t, legacy)
	_, legacyErr := releasetrust.Verify(context.Background(), legacy.fsRepo(), legacy.requestFor("1.4.0", persistedAtLegacySnapshot))
	assertRefusal(t, legacyErr, releasetrust.ReasonInvalidHoldsIndex)

	signSymptomOnlineRoles(t, legacy)
	assertHoldsIndexSnapshotFile(t, legacy.repoDir, 2, []byte(`{"schema":1,"holds":{}}`))
	upgradedRes := legacy.verifyOK(legacy.requestFor("1.4.0", persistedAtLegacySnapshot))
	assertCandidateSlot(t, "stateful upgrade v1 -> v2 with holds-index.json", upgradedRes.SameMinor, "1.4.1", 11)

	signSymptomHold(t, legacy, d1, "hold previous release")
	signSymptomOnlineRoles(t, legacy)
	nextRes := legacy.verifyOK(legacy.requestFor("1.4.0", upgradedRes.State))
	assertCandidateSlot(t, "stateful update v2 -> v3 with holds-index.json", nextRes.SameMinor, "1.4.1", 11)
}

func stateVerifierPersistedAtLegacySnapshotV1(t *testing.T, h *cliFeedHarness) releasetrust.State {
	t.Helper()
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(h.repoDir, "metadata", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return raw
	}
	return releasetrust.State{
		Root:      read("1.root.json"),
		Timestamp: read("timestamp.json"),
		Snapshot:  read("1.snapshot.json"),
		Targets:   read("2.targets.json"),
	}
}

func writeLegacySnapshotV1(t *testing.T, h *cliFeedHarness) {
	t.Helper()
	targetsPath := filepath.Join(h.repoDir, "metadata", "2.targets.json")
	targetsBytes, err := os.ReadFile(targetsPath)
	if err != nil {
		t.Fatalf("read targets v2: %v", err)
	}
	targetsSum := sha256.Sum256(targetsBytes)
	snap := metadata.Snapshot(h.now.AddDate(0, 0, 30))
	snap.Signed.Version = 1
	snap.Signed.Meta["targets.json"] = &metadata.MetaFiles{
		Version: 2,
		Length:  int64(len(targetsBytes)),
		Hashes:  metadata.Hashes{"sha256": metadata.HexBytes(targetsSum[:])},
	}
	sig, err := releasecli.SignCanonical(snap.Signed, h.snapSigner)
	if err != nil {
		t.Fatalf("sign legacy snapshot: %v", err)
	}
	snap.Signatures = []metadata.Signature{sig}
	rawSnap, err := snap.ToBytes(true)
	if err != nil {
		t.Fatalf("encode legacy snapshot: %v", err)
	}
	for _, name := range []string{"1.snapshot.json", "snapshot.json"} {
		if err := os.WriteFile(filepath.Join(h.repoDir, "metadata", name), rawSnap, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	snapSum := sha256.Sum256(rawSnap)
	ts := metadata.Timestamp(h.now.AddDate(0, 0, 7))
	ts.Signed.Version = 1
	ts.Signed.Meta["snapshot.json"] = &metadata.MetaFiles{
		Version: 1,
		Length:  int64(len(rawSnap)),
		Hashes:  metadata.Hashes{"sha256": metadata.HexBytes(snapSum[:])},
	}
	tsSig, err := releasecli.SignCanonical(ts.Signed, h.tsSigner)
	if err != nil {
		t.Fatalf("sign timestamp for legacy snapshot: %v", err)
	}
	ts.Signatures = []metadata.Signature{tsSig}
	if err := ts.ToFile(filepath.Join(h.repoDir, "metadata", "timestamp.json"), true); err != nil {
		t.Fatalf("write timestamp for legacy snapshot: %v", err)
	}
}

func addSymptomReleaseOnly(t *testing.T, h *cliFeedHarness, m release.Manifest) release.Digest {
	t.Helper()
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest %s: %v", m.Version, err)
	}
	res, err := releasecli.AddRelease(context.Background(), releasecli.AddReleaseOptions{
		RepoDir:      h.repoDir,
		RawManifest:  raw,
		SigsumSubmit: h.sigsum,
		SigsumSigner: h.sigsum.submitSigner,
		Signers:      h.targSigners[:2],
		Now:          h.now,
	})
	if err != nil {
		t.Fatalf("AddRelease %s: %v", m.Version, err)
	}
	return res.ManifestDigest
}

func signSymptomHold(t *testing.T, h *cliFeedHarness, digest release.Digest, reason string) releasecli.HoldResult {
	t.Helper()
	res, err := releasecli.SignHold(releasecli.HoldOptions{
		RepoDir: h.repoDir,
		Digest:  digest,
		Reason:  reason,
		Signer:  h.targSigners[0],
		Now:     h.now,
	})
	if err != nil {
		t.Fatalf("SignHold %s: %v", digest, err)
	}
	return res
}

func signSymptomOnlineRoles(t *testing.T, h *cliFeedHarness) {
	t.Helper()
	if _, err := releasecli.SignRole(releasecli.SignRoleOptions{
		RepoDir: h.repoDir,
		Role:    metadata.SNAPSHOT,
		Signer:  h.snapSigner,
		Now:     h.now,
	}); err != nil {
		t.Fatalf("SignRole snapshot: %v", err)
	}
	if _, err := releasecli.SignRole(releasecli.SignRoleOptions{
		RepoDir: h.repoDir,
		Role:    metadata.TIMESTAMP,
		Signer:  h.tsSigner,
		Now:     h.now,
	}); err != nil {
		t.Fatalf("SignRole timestamp: %v", err)
	}
}

func assertHoldsIndexSnapshotFile(t *testing.T, repoDir string, version int64, wantBytes []byte) {
	t.Helper()
	indexPath := filepath.Join(repoDir, "metadata", fmt.Sprintf("%d.holds-index.json", version))
	gotBytes, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("read %s: %v", indexPath, err)
	}
	if !bytes.Equal(gotBytes, wantBytes) {
		t.Fatalf("%s bytes = %q, want %q", indexPath, gotBytes, wantBytes)
	}
	unversionedPath := filepath.Join(repoDir, "metadata", "holds-index.json")
	if _, err := os.Stat(unversionedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no unversioned %s, got stat err=%v", unversionedPath, err)
	}

	snapPath := filepath.Join(repoDir, "metadata", fmt.Sprintf("%d.snapshot.json", version))
	snap, err := metadata.Snapshot().FromFile(snapPath)
	if err != nil {
		t.Fatalf("load %s: %v", snapPath, err)
	}
	meta := snap.Signed.Meta["holds-index.json"]
	if meta == nil {
		t.Fatalf("%s missing holds-index.json meta entry", snapPath)
	}
	if meta.Version != version {
		t.Fatalf("holds-index.json meta version = %d, want %d", meta.Version, version)
	}
	if meta.Length != int64(len(wantBytes)) {
		t.Fatalf("holds-index.json meta length = %d, want %d", meta.Length, len(wantBytes))
	}
	wantSum := sha256.Sum256(wantBytes)
	if !bytes.Equal(meta.Hashes["sha256"], wantSum[:]) {
		t.Fatalf("holds-index.json meta sha256 = %x, want %x", meta.Hashes["sha256"], wantSum)
	}
}
